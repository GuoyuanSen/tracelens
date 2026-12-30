"""Human-confirmed evidence links. Only a revocable, typed assignment crosses accounts."""
import hashlib
import json
import uuid
import zlib

from . import journey, repairs
from .curation import DEFAULT_TENANT, _author_db
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .hub import _viewer
from .intelligence import OFFLINE
from .memory_index import pack
from .repair_verify import _present, _seconds, _stable
from .tdp import AppError, validate_url
from .triage import fingerprint
from .vuln_links import _selector

SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_relations(
    scope TEXT,id TEXT,at INTEGER NOT NULL,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS relation_recent ON inc_relations(scope,at);
CREATE TABLE IF NOT EXISTS desk.inc_relation_grants(
    scope TEXT,id TEXT,owner TEXT NOT NULL,recipient TEXT NOT NULL,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS desk.relation_inbox ON inc_relation_grants(scope,recipient);
"""
CONTEXT = {'scope', 'actor', 'access'}
READ = {'preview': {'selection'}, 'detail': {'id'}, 'resolve': {'id'}, 'list': {'page', 'inbox'}}
WRITE = {'confirm': {'selection', 'basis', 'rev', 'reason'}, 'revoke': {'id', 'rev', 'reason'},
         'share': {'id', 'rev', 'recipient'}, 'unshare': {'id', 'rev', 'reason'},
         'respond': {'id', 'ticket', 'rev', 'decision'}}
CHANGED = '依据、关联版本或授权已变化，请刷新后重新核对。'
MISSING = '当前来源下没有可用的关联记录。'
INVALID = '原始记录缺失或格式异常，无法核对依据。'
BAD_DATA = (AttributeError, TypeError, IndexError, KeyError, ValueError, zlib.error, RecursionError, OverflowError)
PAGE = 12


def _require(ok, message=CHANGED):
    if not ok:
        raise AppError(message, 409)


def _selection(ids):
    if (not isinstance(ids, dict) or not ids or ids.keys() - {'case_id', 'run_id', 'order_id'}
            or not all(journey._key(v) for v in ids.values())):
        raise AppError('请选择调查、执行或工单，编号须为 32 位小写十六进制。')
    return ids


def _reason(text):
    if not isinstance(text, str) or not text.isprintable() or not 2 <= len(text.strip()) <= 240:
        raise AppError('请填写 2 至 240 字的单行原因，仅保存在个人记录中。')
    return text.strip()


def _seal(scope, doc):
    return pack(dict(doc, binding=fingerprint([scope, doc])))


def _open(scope, key, raw):
    doc = json.loads(raw)
    binding = doc.pop('binding')
    _require(doc['id'] == key and journey._key(key) and binding == fingerprint([scope, doc]), INVALID)
    return doc


def _key(space, actor, selection):
    return fingerprint([space, actor, selection])[:32]


def _private(db, space, actor, key):
    row = db.execute('SELECT doc FROM inc_relations WHERE scope=? AND id=?', (space, key)).fetchone()
    if not row:
        return None
    doc = _open(space, key, row[0])
    _require(doc['owner'] == actor and _key(space, actor, _selection(doc['selection'])) == key
             and doc['rev'] == len(doc['history']) and doc['version'] == len(doc['versions']), INVALID)
    return doc


def _versions(db, shared, scope, owner, ids, people):
    """Compare whole source revisions, including same-second edits and unsynced Desk receipts.

    For an incoming assignment db is the authorized author's read-only view. No row,
    native key or source digest from this check is returned to the recipient.
    """
    versions = {}
    if 'case_id' in ids:
        versions['case'] = fingerprint(db.execute('SELECT updated_at,document FROM cases WHERE id=?',
                                                  (ids['case_id'],)).fetchone())
    if 'run_id' in ids:
        row = db.execute("""SELECT c.cid,c.sid,c.owner,c.command,c.doc,p.book,p.version,p.owner,p.at,p.cache
            FROM collaborations c JOIN playbook_runs p ON p.scope=c.scope AND p.id=c.id
            WHERE c.scope=? AND c.id=?""", (scope, ids['run_id'])).fetchone()
        versions['run'] = fingerprint([row[:-1], hashlib.sha256(row[-1]).hexdigest()] if row else None)
    if 'order_id' in ids:
        params = (scope, ids['order_id'])
        row = db.execute("""SELECT o.vid,o.active,o.job,o.doc,v.doc FROM inc_repair_orders o
            LEFT JOIN inc_vulns v ON v.scope=o.scope AND v.id=o.vid WHERE o.scope=? AND o.id=?""", params).fetchone()
        latest = db.execute("""SELECT n.id FROM inc_repair_orders o JOIN inc_repair_orders n
            ON n.scope=o.scope AND n.vid=o.vid WHERE o.scope=? AND o.id=? ORDER BY n.rowid DESC LIMIT 1""",
                            params).fetchone()
        follow = db.execute("""SELECT id,vid,stamp,doc FROM inc_recurrences WHERE scope=? AND order_id=?
            ORDER BY stamp DESC,rowid DESC LIMIT 1""", params).fetchone()
        versions['order'] = fingerprint([row, latest, follow])
    for name in ('run', 'order'):
        if name + '_id' not in ids:
            continue
        params = (scope_key(scope), owner, ids[name + '_id'])
        jobs = list(shared.execute("""SELECT id,node,status,due,doc FROM desk.jobs
            WHERE scope=? AND owner=? AND run=? ORDER BY id""", params))
        events = list(shared.execute("""SELECT e.job,e.doc FROM desk.jobs j JOIN desk.events e
            ON j.id=e.job AND j.scope=e.scope WHERE j.scope=? AND j.owner=? AND j.run=? ORDER BY e.seq""", params))
        members = {owner}
        for row in jobs:
            job = json.loads(row[-1])
            members.update([job.get('assignee'), *job.get('reviewers', [])])
        grants = {m: people.get(m) for m in members if m}
        versions[name + '_tasks'] = fingerprint([jobs, events, grants])
    return versions


def _run_matches(data, alerts, at):
    run, snap = data['run'], data['snapshot']
    analysis = snap['analysis']
    if (run['status'] != 'finished' or not _seconds(run.get('ended_at'))
            or not snap['created_at'] <= run['started_at'] <= run['ended_at'] <= at
            or run['target'] != data['target'] or data['input_signature'] != fingerprint(analysis)
            or any(run[k] != analysis[k] for k in ('time_from', 'time_to'))
            or any(not task['allowed'] for task in data['jobs'].values())):
        return False
    refs = [r for r in run['evidence'].values() if r['provider'] == 'tdp']
    return bool(refs) and all(
        r['case_id'] == data['case_id'] and r['snapshot_id'] == snap['id']
        and (a := alerts.get(r['ref'])) and (r['time'], r['src_ip'], r['dest_ip']) == (a['at'], a['src'], a['dst'])
        for r in refs)


def _round_matches(data, at, demo):
    order, doc = data['order'], data.get('finding')
    base = order['baseline']
    task = data['repairs'].get(order['job'])
    if not doc or not task or not task['allowed'] or data.get('later') or order['stale']:
        return False
    job, row = task['job'], doc['row']
    return (not doc.get('conflicting') and not doc.get('needs_review') and base['confirmed'] is True
            and row['id'] == base['id'] == order['vid'] and journey._rev(row['rev']) and journey._rev(base['rev'])
            and order['basis'] == repairs._basis(base)
            and (order['state'] == 'closed' or (order['state'] in ('assigned', *repairs.RECEIVED)
                                               and not repairs.Repairs._changed(order, doc)))
            and journey._history(order, job, at) and job.get('repair') is True and job.get('trial') is demo
            and job['assignee'] == order['assignee'] and job['due'] == order['due']
            and job['status'] in ('working', 'submitted'))


def _compare(data, ctx, at):
    """Evidence identity only. Approval, closure and recurrence remain Journey decisions."""
    snap, run, order = data.get('snapshot'), data.get('run'), data.get('order')
    checks, facts = [], {}

    def check(label, ok, yes, no):
        checks.append(dict(label=label, ok=bool(ok), text=yes if ok else no))

    alerts = journey._evidence(data, ctx['scope'], at) if snap else {}
    identities = {(a['asset'], a['node'], a['sensor']) for a in alerts.values()}
    asset, node, sensor = next(iter(identities)) if len(identities) == 1 else ('', '', '')
    stable = (_stable(asset) and _present(node) and len(node) < 96 and len(asset.partition('=')[2]) < 150
              and all(_present(str(e['raw'].get('device_id') or '')) for e in snap['analysis']['evidence']
                      if e['ref'] in alerts))
    if snap:
        facts.update(snapshot=snap['id'], collected=snap['created_at'], asset=asset, node=node,
                     sensor=sensor[:12], refs=list(alerts)[:5])
        check('调查快照', stable, f'{len(alerts)} 条主机告警，资产与传感器唯一',
              '存在多个资产或传感器，无法唯一定位。' if len(identities) > 1 else
              '缺少可核实的主机、稳定资产或传感器，请检查快照覆盖和原文摘要。')
    else:
        check('调查快照', False, '', '请补选调查档案或从该档案发起的剧本执行。')
    if run:
        facts.update(book=run['book_version'], started=run['started_at'])
        check('执行引用', _run_matches(data, alerts, at), '执行输入、快照和证据引用一致',
              '执行未完成，或快照版本、执行时间、证据引用及任务授权无法核实。')
    if order:
        base = order['baseline']
        selector, gap = _selector(base)
        facts.update(component=base.get('component'), release=base.get('version'), order_rev=order.get('rev'),
                     round=order.get('round'), created=order.get('created'), first=base.get('first_seen'),
                     last=base.get('last_seen'), order_asset=base.get('asset_id'), order_node=base.get('node'))
        if snap or gap:
            check('资产与节点', stable and selector and (asset, node) == selector[:2]
                  and (not selector[2] or selector[2] == data['target']), '稳定资产、节点与传感器对应',
                  gap or '调查与工单的资产、节点或地址不一致，不能仅凭 IP 关联。')
        row = data.get('finding', {}).get('row', {})
        components = {e['raw']['component'] for e in snap['analysis']['evidence']
                      if e['ref'] in alerts and e['raw'].get('component')} if snap else set()
        check('组件基线', _present(facts['component']) and _present(facts['release'])
              and row.get('component') == facts['component'] and (not components or components == {facts['component']}),
              '告警、报告与工单组件一致' if components else '报告与工单组件一致，告警未标注组件',
              '组件或版本缺失，或组件与原报告、告警冲突。')
        first, last, created = (_seconds(facts[k]) for k in ('first', 'last', 'created'))
        if snap:
            refs = ({r['ref'] for r in run['evidence'].values() if r['provider'] == 'tdp'} if run else alerts.keys())
            overlap = any(first <= alerts[ref]['at'] <= last for ref in alerts.keys() & refs)
            check('时间顺序', first and first <= last <= created <= at and overlap
                  and snap['created_at'] <= created and (not run or 0 < _seconds(run.get('ended_at')) <= created),
                  '引用告警落在报告观测期内，调查和所选执行先于工单',
                  '缺少有效时间，告警不在报告观测期内，或工单早于调查、执行。')
        check('整改轮次', _round_matches(data, at, ctx['demo']), '工单、当前轮次与协作任务一致',
              '当前轮次、任务或报告缺失、已失效，或已有更新工单。')
    elif not run:
        check('关联对象', False, '', '请补选执行或整改工单。')
    ok = all(c['ok'] for c in checks)
    if ok:
        steps = journey._assess(data, ctx, 'records', at)['steps']
        facts['gap'] = next((s['key'] for s in steps if s['state'] != 'ok'), '')
    return dict(eligible=ok, checks=checks, facts=facts)


class _Session:
    def __init__(self, app, db, scope):
        self.app, self.db, self.scope = app, db, scope
        self.desk = desk = app.desk
        viewer = _viewer(app, scope)
        self.actor, self.tenant = viewer.actor, viewer.tenant
        if hasattr(db, 'tenant') and (db.tenant != viewer.tenant or db.account != viewer.actor):
            denied()
        self.people = desk.directory(db, repairs=True)
        org = ''
        if desk.team:
            org = desk.team.identity.org_id
            uids = dict(db.execute('SELECT name,uid FROM desk.iam_users WHERE enabled=1'))
            for name, person in self.people.items():
                person['uid'] = uids.get(name)
        # A Team SQLite import retains its IAM org ID in the reserved default tenant.
        tenant = org if getattr(db, 'tenant', None) == DEFAULT_TENANT else self.tenant
        self.space = fingerprint([org, tenant, scope])
        self.write = viewer.investigate and desk.repair_member(self.people, self.actor)
        self.choices = [m for m in self.people if self.write and self._pair(self.actor, m)]
        self.ctx = dict(scope=scope, actor=self.actor, tenant=self.tenant, team=bool(desk.team),
                        demo=scope == DEMO_SOURCE, can_write=self.write,
                        access=fingerprint([self.space, viewer, self.people[self.actor],
                                            {m: self.people[m] for m in self.choices}]))

    def _pair(self, owner, recipient):
        p, desk = self.people, self.desk
        if not desk.team or owner == recipient or owner not in p:
            return False
        space = desk.team.space
        leader = 'lead' in p[owner]['roles'] or (p[owner]['admin'] and (not space or owner in space.admins))
        return bool(leader
                    and desk.repair_member(p, owner) and desk.repair_member(p, recipient, 'analyst')
                    and p[owner].get('uid') and p[recipient].get('uid'))

    def _proof(self, db, owner, ids):
        return _versions(db, self.db, self.scope, owner, ids, self.people)

    def _changes(self, db, doc):
        try:
            versions = self._proof(db, doc['owner'], doc['selection'])
            saved = doc['versions'][-1]['sources']
            return [key for key in versions if versions[key] != saved.get(key)]
        except BAD_DATA:
            return ['invalid']

    def _status(self, db, doc):
        if doc['revoked']:
            return 'revoked'
        return 'stale' if self._changes(db, doc) else 'active'

    def _record(self, key):
        doc = _private(self.db, self.space, self.actor, key)
        if not doc:
            raise AppError(MISSING, 404)
        return doc

    def _check(self, ids, at):
        # A run always pins a particular case and snapshot. Only its own case may be added.
        ids = dict(ids)
        if 'run_id' in ids:
            cid, = journey._one(self.db, 'SELECT cid FROM collaborations WHERE scope=? AND id=?',
                                (self.scope, ids['run_id']))
            _require(journey._key(cid) and ids.get('case_id', cid) == cid, '执行起点与调查档案冲突，请核对原始快照。')
            ids['case_id'] = cid
        before = self._proof(self.db, self.actor, ids) if hasattr(self.db, 'tenant') else None
        data = journey._read(self.app, self.db, self.ctx, ids)
        result = _compare(data, self.ctx, at)
        sources = self._proof(self.db, self.actor, ids)
        _require(before is None or before == sources)
        key = _key(self.space, self.actor, ids)
        existing = _private(self.db, self.space, self.actor, key)
        rev = existing['rev'] if existing else 0
        basis = fingerprint([self.space, key, rev, sources, result])
        if existing and not existing['revoked'] and existing['versions'][-1]['sources'] == sources:
            result['eligible'] = False
            result['checks'].append(dict(label='已保存', ok=False, text='当前依据已经确认，请打开已保存的关联。'))
        return dict(result, selection=ids, id=key, rev=rev, sources=sources, basis=basis), existing

    def preview(self, ids):
        at = now()
        result, _ = self._check(ids, at)
        recent = journey._recent(self.db, self.ctx)
        candidates = []
        # Propose combinations without saving them. Selection and confirmation both re-read originals.
        for field, rows in recent.items():
            if field in result['selection']:
                continue
            for item in rows:
                if field == 'run_id' and 'case_id' in ids and item['case_id'] != ids['case_id']:
                    continue
                option = {**ids, field: item['id']}
                try:
                    candidate, _ = self._check(option, at)
                    failed = next((c for c in candidate['checks'] if not c['ok']), None)
                    facts = candidate['facts']
                    candidates.append(dict(field=field, id=item['id'], at=item['at'], ok=not failed,
                                           saved=bool(failed and failed['label'] == '已保存'),
                                           text=failed['text'] if failed else '依据匹配，待人工确认',
                                           component=facts.get('component'), round=facts.get('round'),
                                           node=facts.get('node'), asset=facts.get('asset')))
                except (AppError, *BAD_DATA) as exc:
                    if isinstance(exc, AppError) and exc.status not in (400, 403, 404, 409):
                        raise
                    candidates.append(dict(field=field, id=item['id'], at=item['at'], ok=False, text=INVALID))
        result['candidates'] = sorted(candidates, key=lambda c: (not c['ok'], -c['at']))
        return result

    def _grant(self, doc):
        if not doc.get('ticket'):
            return None
        row = self.db.execute('''SELECT recipient,doc FROM desk.inc_relation_grants
            WHERE scope=? AND id=? AND owner=?''', (self.space, doc['id'], self.actor)).fetchone()
        _require(row, INVALID)
        grant = _open(self.space, doc['id'], row[1])
        _require(grant['owner'] == self.actor and grant['recipient'] == row[0]
                 and grant['ticket'] == doc['ticket'] and grant['version'] == doc['version'], INVALID)
        return grant

    def _allowed(self, g):
        owner, recipient = g['owner'], g['recipient']
        return (self._pair(owner, recipient)
                and g['grants'] == fingerprint([self.people[owner], self.people[recipient]]))

    def _summary(self, doc):
        last = doc['versions'][-1]
        grant = self._grant(doc)
        delivery = None
        if grant:
            delivery = dict(recipient=grant['recipient'], state=grant['state'], history=grant['history'],
                            authorized=self._allowed(grant))
        changes = [] if doc['revoked'] else self._changes(self.db, doc)
        status = 'revoked' if doc['revoked'] else 'stale' if changes else 'active'
        return dict(id=doc['id'], rev=doc['rev'], version=doc['version'], selection=doc['selection'],
                    at=doc['history'][-1]['at'], status=status, changes=changes,
                    facts=last['facts'], delivery=delivery)

    def detail(self, key):
        doc = self._record(key)
        return dict(self._summary(doc), history=doc['history'], versions=doc['versions'])

    def resolve(self, key):
        """Journey may resolve an owner-only selection inside its own Desk transaction."""
        _require(journey._key(key))
        doc = self._record(key)
        _require(self._status(self.db, doc) == 'active')
        return dict(selection=doc['selection'], id=key, version=doc['version'])

    def _received(self, grant):
        # Author and key must both come from the stored assignment. Re-check the private
        # binding before projecting only the enumerated next step and version numbers.
        owner, key = grant['owner'], grant['id']
        if grant['recipient'] != self.actor or not self.write or not self._allowed(grant):
            return None
        try:
            with _author_db(self.app, self.db, owner) as private:
                doc = _private(private, self.space, owner, key)
                if (not doc or doc['revoked'] or doc['ticket'] != grant['ticket']
                        or doc['version'] != grant['version']):
                    return None
                status = self._status(private, doc)
        except AppError as exc:
            if exc.status in (400, 403, 404, 409):
                return None
            raise
        result = {k: grant[k] for k in ('id', 'owner', 'ticket', 'rev', 'version', 'state', 'at')}
        if status != 'active':
            return dict(result, status=status)
        facts = doc['versions'][-1]['facts']
        return dict(result, status=status, book=facts.get('book'), round=facts.get('round'), gap=facts['gap'])

    def listing(self, page, inbox):
        if type(page) is not int or not 0 <= page < 100000 or type(inbox) is not bool:
            raise AppError('请重新选择关联列表。')
        params = (self.space, PAGE + 1, page * PAGE)
        if inbox:
            rows = list(self.db.execute("""SELECT id,owner,doc FROM desk.inc_relation_grants
                WHERE scope=? AND recipient=? ORDER BY rowid DESC LIMIT ? OFFSET ?""",
                                        (self.space, self.actor, PAGE + 1, page * PAGE)))
            items = []
            for key, owner, raw in rows[:PAGE]:
                grant = _open(self.space, key, raw)
                _require(owner == grant['owner'], INVALID)
                item = self._received(grant)
                if item:
                    items.append(item)
        else:
            rows = list(self.db.execute("""SELECT id FROM inc_relations WHERE scope=?
                ORDER BY at DESC,rowid DESC LIMIT ? OFFSET ?""", params))
            items = [self._summary(self._record(key)) for key, in rows[:PAGE]]
        return dict(items=items, page=page, more=len(rows) > PAGE)

    def _save(self, doc, action, **fields):
        at, rev = now(), doc['rev']
        doc['rev'] += 1
        doc['history'].append(dict(action=action, at=at, version=doc['version'], **fields))
        self.db.execute('INSERT OR REPLACE INTO inc_relations VALUES(?,?,?,?)',
                        (self.space, doc['id'], at, _seal(self.space, doc)))
        return dict(id=doc['id'], rev=rev + 1, version=doc['version'])

    def _withdraw(self, doc):
        grant = self._grant(doc)
        if not grant:
            return {}
        deleted = self.db.execute('DELETE FROM desk.inc_relation_grants WHERE scope=? AND id=? AND owner=?',
                                  (self.space, doc['id'], self.actor))
        _require(deleted.rowcount == 1)
        doc['ticket'] = ''
        return dict(recipient=grant['recipient'], progress=grant['history'])

    def confirm(self, body):
        proof, doc = self._check(body['selection'], now())
        _require(proof['eligible'] and proof['basis'] == body['basis'] and proof['rev'] == body['rev'])
        if not doc:
            doc = dict(id=proof['id'], owner=self.actor, selection=proof['selection'], rev=0, version=0,
                       history=[], versions=[], ticket='')
        old = self._withdraw(doc)
        doc.update(version=doc['version'] + 1, revoked=False)
        doc['versions'].append({k: proof[k] for k in ('basis', 'sources', 'facts', 'checks')})
        return self._save(doc, 'confirm', reason=_reason(body['reason']), **old)

    def change(self, action, body):
        doc = self._record(body['id'])
        _require(doc['rev'] == body['rev'] and not doc['revoked'])
        if action in ('unshare', 'revoke'):
            _require(action == 'revoke' or doc['ticket'])
            old = self._withdraw(doc)
            doc['revoked'] = action == 'revoke'
            return self._save(doc, action, reason=_reason(body['reason']), **old)
        recipient = body['recipient']
        if recipient not in self.choices:
            denied()
        _require(not doc['ticket'] and self._status(self.db, doc) == 'active')
        doc['ticket'] = uuid.uuid4().hex
        grant = dict(id=doc['id'], owner=self.actor, recipient=recipient, ticket=doc['ticket'],
                     version=doc['version'], at=now(), rev=1, state='pending', history=[],
                     grants=fingerprint([self.people[self.actor], self.people[recipient]]))
        result = self.db.execute('INSERT OR IGNORE INTO desk.inc_relation_grants VALUES(?,?,?,?,?)',
                                 (self.space, doc['id'], self.actor, recipient, _seal(self.space, grant)))
        _require(result.rowcount == 1)
        return self._save(doc, 'share', recipient=recipient)

    def respond(self, body):
        row = self.db.execute('''SELECT owner,doc FROM desk.inc_relation_grants
            WHERE scope=? AND id=? AND recipient=?''', (self.space, body['id'], self.actor)).fetchone()
        if not row:
            denied()
        grant = _open(self.space, body['id'], row[1])
        if grant['owner'] != row[0] or grant['ticket'] != body['ticket']:
            denied()
        item = self._received(grant)
        if not item:
            denied()
        decision = body['decision']
        transitions = {'pending': ('working', 'return'), 'working': ('reviewed', 'return')}
        _require(item['status'] == 'active' and item['rev'] == body['rev']
                 and decision in transitions.get(item['state'], ()))
        grant.update(state=decision, rev=item['rev'] + 1)
        grant['history'].append(dict(state=decision, at=now()))
        updated = self.db.execute('''UPDATE desk.inc_relation_grants SET doc=?
            WHERE scope=? AND id=? AND recipient=? AND doc=?''',
                                  (_seal(self.space, grant), self.space, grant['id'], self.actor, row[1]))
        _require(updated.rowcount == 1)
        return dict(id=grant['id'], state=decision, rev=grant['rev'])

    def run(self, action, body):
        if action == 'dashboard':
            return dict(recent=journey._recent(self.db, self.ctx), members=self.choices,
                        mine=self.listing(0, False), incoming=self.listing(0, True))
        if action == 'list':
            return self.listing(body['page'], body['inbox'])
        if action == 'preview':
            return self.preview(body['selection'])
        if action == 'detail':
            return self.detail(body['id'])
        if action == 'resolve':
            return self.resolve(body['id'])
        if action == 'respond':
            return self.respond(body)
        if action == 'confirm':
            return self.confirm(body)
        return self.change(action, body)


class Relations:
    def __init__(self, app):
        self.app = app
        with app.desk.connect() as db:
            db.executescript(SCHEMA)

    def dashboard(self):
        return self._request('dashboard', {})

    def dispatch(self, action, body):
        if action not in READ and action not in WRITE:
            raise AppError('未知证据关联操作。', 404)
        fields = READ[action] if action in READ else WRITE[action] | {'confirm'}
        if not isinstance(body, dict) or body.keys() != CONTEXT | fields:
            raise AppError('请从证据关联与交接工作区重新操作。')
        if 'id' in fields and not journey._key(body['id']):
            raise AppError('关联编号无效。')
        if 'selection' in fields:
            _selection(body['selection'])
        if action in WRITE and (body['confirm'] is not True or type(body['rev']) is not int or body['rev'] < 0):
            raise AppError('请核对版本并明确确认操作。')
        return self._request(action, body)

    def _request(self, action, body):
        app = self.app
        team, storage = app.desk.team, app.storage
        scope = app.intel.scope()
        if scope not in (OFFLINE, DEMO_SOURCE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对工作区来源。', 409)
        try:
            with app.desk.connect(action in WRITE) as db:
                session = _Session(app, db, scope)
                if body:
                    app.intel.check_scope(body)
                    if (body['actor'] != session.actor or body['access'] != session.ctx['access']
                            or action in WRITE and not session.write):
                        denied()
                result = session.run(action, body)
                # Keep the check inside the transaction so a context switch rolls back a write.
                current = _Session(app, db, scope)
                if (app.desk.team is not team or app.storage is not storage or session.ctx != current.ctx
                        or session.people != current.people):
                    denied()
                return dict(session.ctx, **result)
        except AppError:
            raise
        except BAD_DATA:
            raise AppError(INVALID, 409) from None
        except Exception:
            raise AppError('无法读取或保存关联记录，请检查工作区台账后重试。', 503) from None
