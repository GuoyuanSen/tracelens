"""Private enterprise ticket handoffs. No network access or repair transitions."""
import json
import re
import uuid

from . import integration_registry, integration_tickets, integrations, repair_sla
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .incidents import checked_key
from .memory_index import pack
from .repairs import ENDED, Repairs
from .tdp import AppError
from .triage import fingerprint

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_tickets(
    scope TEXT,id TEXT,ref TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));"""
CONTROL = ('investigate', 'automate')
KINDS = ('jira', 'servicenow', 'webhook')
TASKS = {'upgrade': '升级至批准版本', 'mitigate': '落实缓解措施', 'review': '核对变更结果'}
COMMON = {'scope', 'actor', 'workspace', 'id', 'rev', 'order_rev', 'confirm'}
FIELDS = {
    'link': {'task', 'binding', 'binding_rev', 'ref'},
    'revoke': set(),
    'remind': {'stage'},
    'escalate': {'recipient'},
    'export': set(),
    'import': {'receipt'},
    'collect': {'binding_rev'},
}
TTL = 7 * 86400
MAX_HISTORY = 150
CHANGED = '工单、协同记录或绑定已变化，请刷新后重新确认。'
STALE = '回执早于本轮办理、已过期或与已有观测重复，请核对编号和时间。'
UNAVAILABLE = '集成已暂停、授权失效或配置有变，请核对绑定。'
FORMAT = 'tracelens.ticket/1'
RECEIPT = 'tracelens.ticket-result/1'
INSTRUCTIONS = ('仅返回填好的 receipt 对象，保留 format、delivery 和 ref。'
                'state 取 pending、running、succeeded、failed、cancelled 或 unknown。'
                'observed 填写本次办理的观测时间，须在交付后、过期前，所有时间均为 Unix 秒。'
                'version 可留空或填写数字分段版本。不要附带资产、凭据、报告或备注。')


def _same(value, expected):
    if type(value) is not int or value != expected:
        raise AppError(CHANGED, 409)


def _manual_ref(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{1,19}-[0-9]{1,18}|'
                                                      r'[A-Z]{2,12}[0-9]{1,18}|[a-f0-9]{32}', value):
        raise AppError('请填写脱敏工单编号，如 OPS-42、INC00042 或 ServiceNow 的 sys_id。')


def _issue(record, order, at, demo, link, workspace):
    delivery = uuid.uuid4().hex
    record['delivery'] = dict(key=delivery, issued=at, expires=at + TTL, workspace=workspace, order_rev=order['rev'],
                              binding_rev=link['rev'] if link else None)
    # Deliberately exclude the free-form repair goal, all evidence and all local identifiers.
    return dict(format=FORMAT, demo=demo, issued=at, expires=at + TTL, ref=record['ref'], instructions=INSTRUCTIONS,
                priority=order['priority'], due=order['due'], round=order['round'], task=TASKS[record['task']],
                receipt=dict(format=RECEIPT, delivery=delivery, ref=record['ref'],
                             state=None, observed=None, version=''))


def _valid_delivery(delivery, order, link, at, workspace):
    return (delivery and delivery['issued'] <= at < delivery['expires']
            and delivery['workspace'] == workspace and delivery['order_rev'] == order['rev']
            and delivery['binding_rev'] == (link['rev'] if link else None))


def _read_receipt(record, order, text, at, link, workspace):
    delivery = record['delivery']
    if not _valid_delivery(delivery, order, link, at, workspace):
        raise AppError('交付包已失效或已回收，请重新导出。', 409)
    try:
        if not isinstance(text, str) or len(text) > 4096 or len(text.encode()) > 4096:
            raise ValueError()
        data = integration_registry._json(text.encode())
    except (ValueError, OverflowError, RecursionError):
        raise AppError('回执须为 4 KiB 以内的单条 JSON，不能有重复字段。') from None
    if (data.pop('format', None) != RECEIPT or data.pop('delivery', None) != delivery['key']
            or data.get('ref') != record['ref']):
        raise AppError('回执格式、交付标识或原工单编号不匹配。', 409)
    # The existing receipt adapter validates a strict allowlist and never sends a request.
    result = integration_tickets.fetch({'kind': 'webhook'}, record['ref'], data, at)
    if result['observed'] < delivery['issued']:
        raise AppError(STALE, 409)
    return result


def _latest(history, ref):
    return max((e['observed'] for e in history if e['ref'] == ref and 'observed' in e), default=None)


def _fresh(order, history, result, at):
    observed = result['observed']
    prior = _latest(history, result['ref'])
    start = next(e['at'] for e in reversed(order['history']) if e['action'] in ('create', 'move', 'return'))
    if (type(observed) is not int or not at - TTL < observed <= at or observed < start
            or (prior is not None and observed <= prior)):
        raise AppError(STALE, 409)


def _receive(record, order, result, action, at):
    _fresh(order, record['history'], result, at)
    row = {k: result[k] for k in ('state', 'observed', 'version')}
    record.update(receipt=dict(row, via=action), delivery=None)
    return row


def _orders(db, scope, actor, key=None):
    # Never call Repairs.dashboard here. It can ingest a Desk receipt or update the ledger.
    query = """SELECT o.id,o.doc,o.active,v.doc,j.doc,t.doc FROM inc_repair_orders o
        LEFT JOIN inc_vulns v ON v.scope=o.scope AND v.id=o.vid
        LEFT JOIN desk.jobs j ON j.scope=? AND j.owner=? AND j.run=o.id AND j.id=o.job
        LEFT JOIN inc_tickets t ON t.scope=o.scope AND t.id=o.id WHERE o.scope=?"""
    args = (scope_key(scope), actor, scope)
    if key:
        query += ' AND o.id=?'
        args += (key,)
    else:
        query += ' AND (o.active=1 OR t.id IS NOT NULL) ORDER BY o.rowid DESC'
    for oid, raw, active, finding, job_doc, prior in db.execute(query, args):
        order = json.loads(raw)
        if order['owner'] != actor or order['id'] != oid:
            continue
        record = json.loads(prior) if prior else dict(owner=actor, rev=0, linked=False, history=[])
        if record['owner'] != actor:
            continue
        job = json.loads(job_doc) if job_doc else None
        expected = 'working' if order['state'] == 'assigned' else 'submitted'
        reason = ''
        if active != 1 or order['state'] in ENDED:
            reason = '整改工单已结束'
        elif not finding or order['stale'] or Repairs._changed(order, json.loads(finding)):
            reason = '报告依据已变化，请先核对整改工单'
        elif (not job or not job.get('repair') or job['owner'] != actor or job['run'] != oid
              or job['id'] != order['job'] or job['round'] != order['round'] or job['due'] != order['due']
              or job['assignee'] != order['assignee'] or job['status'] != expected
              or (expected == 'submitted' and (job['writer'] != order['assignee']
                  or job['performed'] != order['performed'] or job['opinion'] != order['receipt']))):
            reason = '协作任务已变化，请先在整改工单同步'
        elif record['linked'] and (record['job'] != order['job'] or record['assignee'] != order['assignee']
                                   or record['round'] != order['round']):
            reason = '办理人或轮次已变化，请解除原关联后重新关联'
        yield order, record, prior, job, reason


def _save(db, scope, key, record, prior):
    ref = record['ref'] if record['linked'] else None
    if prior is None:
        result = db.execute('INSERT OR IGNORE INTO inc_tickets VALUES(?,?,?,?)',
                            (scope, key, ref, pack(record)))
    else:
        result = db.execute('UPDATE inc_tickets SET ref=?,doc=? WHERE scope=? AND id=? AND doc=?',
                            (ref, pack(record), scope, key, prior))
    if result.rowcount != 1:
        raise AppError(CHANGED, 409)


def _recipients(desk, people, job):
    # A private Desk task must stay private. Only a shared task is visible to other leads.
    names = [n for n in people if job['shared'] and n != desk.actor and desk.lead(people, n)
             and desk.repair_member(people, n)]
    return names or [desk.actor]


def _sent(record, order, action, stage):
    return any(e['action'] == action and e['round'] == order['round'] and e['stage'] == stage
               and e['assignee'] == order['assignee'] for e in record['history'])


def _notice(desk, db, scope, order, job, record, people, action, body, stage):
    if order['state'] != 'assigned' or stage not in ('warning', 'overdue') or _sent(record, order, action, stage):
        raise AppError('尚未到催办时间、已收到办理回执或本阶段已通知。', 409)
    if action == 'remind':
        if body['stage'] != stage:
            raise AppError(CHANGED, 409)
        recipient, label, note = order['assignee'], 'repair_'+stage, '企业工单催办，请核对本轮办理进度。'
    else:
        if stage != 'overdue':
            raise AppError('仅逾期后可以升级。', 409)
        recipient = body['recipient']
        if recipient not in _recipients(desk, people, job):
            denied()
        label, note = 'expire', '企业工单已升级，请跟进逾期任务。'
    # Existing repair tasks force internal delivery, even when the user opted into other channels.
    desk.event(db, scope, job, label, note=note, recipients=[recipient])
    return dict(recipient=recipient)


class Tickets:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _context(self):
        team = self.desk.team
        return dict(team=bool(team), tenant=getattr(getattr(team, 'space', None), 'slug', None),
                    org_id=team.identity.org_id if team else None)

    def _access(self, db, scope, actor, rights=()):
        self.app.vulns.check(scope, *rights)
        if actor != self.desk.actor:
            denied()
        people = self.desk.directory(db, repairs=True)
        team = self.desk.team
        space = getattr(team, 'space', None)
        if space and not space.active:
            denied()
        generation = team.identity.generation(actor) if team else None
        workspace = fingerprint([self._context(), scope, actor, generation, people[actor]['rev']])
        return workspace, people

    def _can(self, people, *rights):
        team, actor = self.desk.team, self.desk.actor
        return self.desk.repair_member(people, actor) and (not team or team.identity.permits(actor, *rights))

    def _valid_handler(self, people, order):
        actor, who = self.desk.actor, order['assignee']
        return who == actor or (self.desk.lead(people, actor) and self.desk.repair_member(people, who, 'analyst'))

    def _binding(self, scope, link, cache):
        if link['paused'] or link['kind'] not in KINDS or not link.get('stamp') or link.get('expires', 0) > now():
            raise AppError(UNAVAILABLE, 409)
        tag = link['profile'], link['stamp']
        if tag not in cache:
            try:
                profile, _ = self.app.integrations._resolve(scope, *tag)
                cache[tag] = profile['kind']
            except AppError:
                cache[tag] = None
        if cache[tag] != link['kind']:
            raise AppError(UNAVAILABLE, 409)

    def _links(self, db, scope, actor):
        # Inspect the same private bindings as Integrations, including their non-public
        # profile fingerprints. A missing registry must not disable manual handoffs.
        links, cache = {}, {}
        for link in integrations._rows(db, scope, actor):
            if link['kind'] not in KINDS:
                continue
            public = {k: link[k] for k in ('id', 'rev', 'kind', 'profile', 'ref', 'failed', 'paused')}
            try:
                self._binding(scope, link, cache)
                public.update(available=True)
                if not link['failed']:
                    public.update({k: link[k] for k in ('observed', 'state', 'version')})
            except AppError:
                public.update(available=False)
            links.setdefault(link['order_id'], []).append(public)
        return links

    def dashboard(self):
        scope, actor, at = self.app.intel.scope(), self.desk.actor, now()
        with self.desk.connect() as db:
            workspace, people = self._access(db, scope, actor)
            manage = self._can(people, *CONTROL)
            export = manage and self._can(people, 'export')
            links = self._links(db, scope, actor)
            items = []
            for order, record, _, job, reason in _orders(db, scope, actor):
                sla = repair_sla.describe(order, at)
                row = {k: order[k] for k in ('id', 'assignee', 'goal', 'priority', 'due', 'job', 'state', 'round')}
                row.update(order_rev=order['rev'], sla=sla, bindings=links.get(order['id'], []),
                           rev=record['rev'], linked=record['linked'], history=record['history'])
                if not reason and not self._valid_handler(people, order):
                    reason = '办理授权已变化，请核对整改工单'
                if record['linked']:
                    row.update({k: record[k] for k in ('binding', 'ref', 'task', 'receipt')})
                    binding = next((b for b in row['bindings'] if b['id'] == record['binding']), None)
                    if record['binding'] and (not binding or not binding['available'] or binding['ref'] != row['ref']):
                        reason = reason or UNAVAILABLE
                    if record['round'] != order['round'] or record['assignee'] != order['assignee']:
                        # Keep prior evidence solely on the previous round's timeline.
                        row['receipt'] = None
                    delivery = record['delivery']
                    if delivery:
                        row['delivery'] = dict(expires=delivery['expires'], issued=delivery['issued'],
                                               valid=not reason and _valid_delivery(
                                                   delivery, order, binding, at, workspace))
                        if scope == DEMO_SOURCE and manage and row['delivery']['valid']:
                            row['delivery']['sample_key'] = delivery['key']
                    if not reason and binding and not binding['failed']:
                        try:
                            _fresh(order, record['history'], binding, at)
                            row['collectable'] = True
                        except AppError:
                            row['collectable'] = False
                    stage = sla['state']
                    due = not reason and manage and order['state'] == 'assigned' and stage in ('warning', 'overdue')
                    row['remind'] = due and not _sent(record, order, 'remind', stage)
                    row['escalate'] = (_recipients(self.desk, people, job) if due and stage == 'overdue'
                                       and not _sent(record, order, 'escalate', stage) else [])
                row['blocked'] = reason
                items.append(row)
            if self._access(db, scope, actor)[0] != workspace:
                denied()
        return dict(self._context(), scope=scope, actor=actor, demo=scope == DEMO_SOURCE,
                    workspace=workspace, now=at, can_manage=manage, can_export=export, tasks=TASKS, items=items)

    def _link(self, db, scope, actor, order, record, body):
        if record['linked']:
            raise AppError('请先解除当前关联。', 409)
        if not isinstance(body['task'], str) or body['task'] not in TASKS:
            raise AppError('请选择交付任务。')
        key, ref = body['binding'], body['ref']
        private = (order['id'], order['job'], order['vid'], order['baseline']['asset_id'], order['baseline']['node'])
        if ref in private:
            raise AppError('请使用外部工单编号，不能使用本地记录或资产标识。')
        if key is None:
            _manual_ref(ref)
            if body['binding_rev'] is not None:
                raise AppError('人工关联不接受集成版本。')
        else:
            link = self._load(db, scope, actor, order, checked_key(key), ref)
            _same(body['binding_rev'], link['rev'])
        rows = db.execute("""SELECT t.doc FROM inc_tickets t JOIN inc_repair_orders o
            ON o.scope=t.scope AND o.id=t.id WHERE t.scope=? AND t.ref=? AND o.active=1""", (scope, ref))
        if any(json.loads(raw)['owner'] == actor for raw, in rows):
            raise AppError('该外部编号已关联其他未结工单，请核对。', 409)
        record.update(linked=True, task=body['task'], ref=ref, binding=key, round=order['round'],
                      job=order['job'], assignee=order['assignee'], receipt=None, delivery=None)

    def _load(self, db, scope, actor, order, key, ref):
        link = integrations._load(db, scope, key, actor)
        if (not link or not link.get('rev') or link['order_id'] != order['id'] or link['id'] != key
                or link['ref'] != ref):
            raise AppError('未找到与本单及编号一致的绑定。', 404)
        self._binding(scope, link, {})
        return link

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in FIELDS:
            raise AppError('未知工单协同操作。', 404)
        if not isinstance(body, dict) or set(body) != COMMON | FIELDS[action] or body['confirm'] is not True:
            raise AppError('请核对工单参数并明确确认操作。')
        scope, actor = self.app.intel.check_scope(body), body['actor']
        key = checked_key(body['id'])
        rights = (*CONTROL, 'export') if action == 'export' else CONTROL
        with self.desk.connect(True) as db:
            workspace, people = self._access(db, scope, actor, rights)
            if workspace != body['workspace'] or not self._can(people, *rights):
                denied()
            found = next(_orders(db, scope, actor, key), None)
            if not found:
                raise AppError('未找到本人发起的整改工单。', 404)
            order, record, prior, job, reason = found
            _same(body['rev'], record['rev'])
            _same(body['order_rev'], order['rev'])
            if action != 'revoke':
                if reason:
                    raise AppError(reason, 409)
                if not self._valid_handler(people, order):
                    denied()
                # Keep room to collect the last issued packet, even after a reminder.
                if (len(record['history']) >= MAX_HISTORY and
                        not (action == 'import' and record.get('delivery'))):
                    raise AppError('协同记录已达上限，请在整改工单继续办理。', 409)
            if action != 'link' and not record['linked']:
                raise AppError(CHANGED, 409)
            link = None
            if action not in ('link', 'revoke') and record['binding']:
                link = self._load(db, scope, actor, order, record['binding'], record['ref'])
            at = now()
            stage = repair_sla.describe(order, at)['state']
            extra, result = {}, {}
            if action == 'link':
                self._link(db, scope, actor, order, record, body)
            elif action == 'revoke':
                record.update(linked=False, delivery=None, receipt=None)
            elif action in ('remind', 'escalate'):
                extra = _notice(self.desk, db, scope, order, job, record, people, action, body, stage)
            elif action == 'export':
                result['packet'] = _issue(record, order, at, scope == DEMO_SOURCE, link, workspace)
                extra['expires'] = at + TTL
            elif action == 'import':
                receipt = _read_receipt(record, order, body['receipt'], at, link, workspace)
                extra = _receive(record, order, receipt, action, at)
            elif action == 'collect':
                if not link or link['failed']:
                    raise AppError('没有可回收的集成观测，请先在集成中心手动同步。', 409)
                _same(body['binding_rev'], link['rev'])
                values = {k: link[k] for k in ('ref', 'observed', 'state', 'version')}
                receipt = integration_tickets.fetch({'kind': 'webhook'}, record['ref'], values, at)
                extra = _receive(record, order, receipt, action, at)
                extra['binding_rev'] = link['rev']
            record['rev'] += 1
            record['history'].append(dict(action=action, at=at, actor=actor, ref=record['ref'], stage=stage,
                                          binding=record['binding'], task=record['task'], rev=record['rev'],
                                          order_rev=order['rev'], round=order['round'], assignee=order['assignee'], **extra))
            _save(db, scope, key, record, prior)
            # Roll back the audit, delivery and any Desk notice together on revocation.
            if record['linked'] and record['binding']:
                self._load(db, scope, actor, order, record['binding'], record['ref'])
            current, roster = self._access(db, scope, actor, rights)
            if current != workspace or (action != 'revoke' and not self._valid_handler(roster, order)):
                denied()
            if action == 'escalate' and body['recipient'] not in _recipients(self.desk, roster, job):
                denied()
            return dict(result, id=key, rev=record['rev'], scope=scope, actor=actor,
                        workspace=workspace, order_rev=order['rev'], action=action,
                        demo=scope == DEMO_SOURCE, **self._context())
