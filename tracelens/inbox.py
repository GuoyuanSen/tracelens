"""Read-only, source-bound action list. Never reconcile a business ledger on a read."""
from datetime import datetime, timezone
from heapq import nsmallest
import json
import re

from . import exceptions, hub, incidents, repairs
from .demo import DEMO_SOURCE
from .desk import HUMAN, LIVE, SIGN, denied, now, scope_key
from .exception_approval import KINDS
from .identity import USER
from .intelligence import OFFLINE
from .repair_verify import _seconds
from .tdp import AppError, validate_url
from .triage import fingerprint


_LIMIT = 500
_SCAN = 5000
_FILTERS = ('all', 'mine', 'review', 'overdue', 'soon', 'team', 'repairs', 'evidence')
_ROUTES = {'desk': 'desk/task', 'approval': 'desk/task', 'repair': 'repairs/detail',
           'exception': 'exceptions/detail', 'recurrence': 'recurrences/detail', 'asset': 'assets/detail',
           'access': 'access/detail', 'cloud': 'cloud/detail', 'incident': 'incidents',
           'change': 'changes/detail', 'integration': 'integrations/detail'}
_PRIORITY = {'high': 'P2', 'normal': 'P3', 'low': 'P4'}
_ID = re.compile('[0-9a-f]{32}')
_LAST = 'history.-1.at history.-1.action history.-1.actor history.-1.due'
# The projection is fixed, including the last event fields. No note, title, evidence,
# asset name, external reference, case, connection or raw document is returned.
_LEDGERS = {
    'repair': ('inc_repair_orders', 'id vid rev state created due assignee priority job round stale performed '
               'verification.state history.-1.at', 'active job vid'),
    'exception': ('inc_exceptions', 'id rev state created review_at until kind priority history.-1.at', 'active until_at'),
    'recurrence': ('inc_recurrences', 'id vid rev state observed history.-1.at', 'stamp vid'),
    'asset': ('inc_asset_reviews', _LAST, ''),
    'access': ('inc_access_reviews', 'id ' + _LAST, ''),
    'cloud': ('inc_cloud_resources', 'binding row.id row.kind row.basis history.-1.basis history.-1.rev '
              'history.-1.at history.-1.actor', ''),
    'incident': ('inc_events', 'assessment.priority assessment.protected assessment.partial assessment.count',
                 'state rev last_at'),
    'change': ('inc_changes', 'id rev state updated history.-1.wave', ''),
    'integration': ('inc_integrations', 'id rev failed checked expires', ''),
}
_NAMES = dict(repair='整改工单', exception='风险例外', recurrence='疑似复发', asset='资产复核', access='权限复核',
              cloud='云与容器复核', incident='高优先级事件', change='变更观察', integration='回执同步', desk='协作任务')


def _require(value):
    if not value:
        raise ValueError('inconsistent inbox metadata')


def _positive(value):
    return type(value) is int and value > 0


def _stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def ticket_number(label):
    """A change number at the start of a task label is safe to show on its own."""
    match = re.match(r'^(?:CHG|REQ|INC|TASK)-[0-9]{2,12}(?=$|[ ·｜])', str(label))
    return match.group(0) if match else ''


def _sort(item):
    tags = item['filters']
    return ('overdue' not in tags, item['priority'] != 'P1', 'soon' not in tags, 'review' not in tags,
            item['priority'], item['due'] or 10**10, 'mine' not in tags, -item['updated'], item['id'])


def _project(alias, fields, pg):
    """Only constant paths. Preserve JSON booleans distinct from 0 and 1 on both engines."""
    col = alias + '.doc'
    if pg:
        args = ','.join(col + "::jsonb #> '{" + f.replace('.', ',') + "}'" for f in fields.split())
        return f'CASE WHEN {col} IS JSON OBJECT THEN json_build_array({args})::text END'
    args = ','.join("'$." + f.replace('.-1', '[#-1]') + "'" for f in fields.split())
    return f'CASE WHEN json_valid({col}) THEN json_extract({col},{args}) END'


def _repair_checks(pg):
    # Compare the original report fields inside the database. Neither payload
    # nor receipt text crosses the projection, even for unsynced Desk replies.
    original = _project('r', ' '.join('baseline.' + k for k in repairs.BASIS), pg)
    current = _project('v', ' '.join('row.' + k for k in repairs.BASIS), pg)

    def value(alias, field):
        col = alias + '.doc'
        if pg:
            return f"CASE WHEN {col} IS JSON OBJECT THEN {col}::jsonb ->> '{field}' END"
        return f"CASE WHEN json_valid({col}) THEN json_extract({col},'$.{field}') END"

    opinion = value('j', 'opinion')
    receipt = value('r', 'receipt')
    return f"{original}={current}, length(trim({opinion}))>0, {opinion}={receipt}"


def _ledger(db, kind, scope, actor):
    """Bound each table before the driver buffers rows. Joins never leave this workspace."""
    table, fields, columns = _LEDGERS[kind]
    pg = hasattr(db, 'tenant')
    paths = 'scope tenant owner ' + fields
    select = ['r.id', _project('r', paths, pg)] + ['r.' + k for k in columns.split()]
    joins, where, args = '', 'r.scope=?', []
    finding = 'scope tenant owner row.scope input.scope row.id row.status'
    if kind == 'repair':
        where += ' AND r.active=1'
        joins = """LEFT JOIN desk.jobs j ON j.id=r.job AND j.run=r.id AND j.scope=? AND j.owner=?
                   LEFT JOIN inc_vulns v ON v.scope=r.scope AND v.id=r.vid"""
        args = [scope_key(scope), actor]
        select.extend(['j.status', _project('j', 'id owner run repair round assignee due writer performed updated status', pg),
                       _project('v', finding + ' conflicting needs_review', pg), _repair_checks(pg)])
    elif kind == 'exception':
        where += ' AND r.active IS NOT NULL'
    elif kind == 'incident':
        where += " AND r.state IN ('open','working')"
    elif kind == 'cloud':
        joins = 'LEFT JOIN inc_cloud_reviews h ON h.scope=r.scope AND h.id=r.id'
        select.extend(['h.id', _project('h', 'scope tenant owner binding history.-1.basis history.-1.rev ' + _LAST, pg)])
    elif kind == 'recurrence':
        joins = """LEFT JOIN inc_vulns v ON v.scope=r.scope AND v.id=r.vid
                   LEFT JOIN inc_repair_orders o ON o.scope=r.scope AND o.id=r.order_id AND o.vid=r.vid
                   LEFT JOIN inc_repair_orders a ON a.scope=r.scope AND a.vid=r.vid AND a.active=1"""
        select.extend(['a.id', _project('o', 'owner state stale verification.state', pg),
                       _project('v', finding + ' row.confirmed exception_id', pg)])
    query = f"""SELECT {','.join(select)} FROM {table} r {joins}
                WHERE {where} ORDER BY r.rowid DESC LIMIT ?"""
    return db.execute(query, (*args, scope, _SCAN + 1))


def _grants(db, scope, jobs):
    # Desk redacts the grant snapshot after computing a signer's actions.
    # Recheck the same approval rule for leads/issuers and already-voted signers.
    ids = [j['id'] for j in jobs if j.get('exception') or 'rollout' in j]
    projection = _project('j', 'rev grants', hasattr(db, 'tenant'))
    result = {}
    for start in range(0, len(ids), 400):
        batch = ids[start:start + 400]
        marks = ','.join('?' for _ in batch)
        for key, raw in db.execute(f"""SELECT j.id,{projection} FROM desk.jobs j
                WHERE j.scope=? AND j.status='review' AND j.id IN ({marks})""", (scope_key(scope), *batch)):
            result[key] = json.loads(raw)
    return result


class _Queue:
    def __init__(self, app, scope, viewer, at):
        self.desk = app.desk
        self.scope, self.viewer, self.at = scope, viewer, at
        self.actor = viewer.actor
        self.lead = bool(self.desk.team and viewer.lead)
        self.items = {}
        self.gaps = []
        self.truncated = False
        self.own_jobs = {}

    def gap(self, label):
        message = label + '有记录无法核实，请以原台账为准。'
        if message not in self.gaps:
            self.gaps.append(message)

    def limit(self, label):
        self.truncated = True
        self.gaps.append(f'{label}超过读取上限，仅核对最近写入的 {_SCAN} 条。')

    def add(self, kind, key, title, status, reason, action, *, priority='pending', due=0, updated=0,
            owner=None, assignee='', mine=True, team=False, review=False, evidence=False,
            repair=False, supplement=False, job=None, facts=(), risk=''):
        _require(_ID.fullmatch(key) and (job is None or _ID.fullmatch(job)))
        _require(owner is None or USER.fullmatch(owner))
        _require(assignee == '' or USER.fullmatch(assignee))
        _require(type(due) is int and (due == 0 or _seconds(due)))
        priority = _PRIORITY.get(priority, priority)
        if priority not in ('P1', 'P2', 'P3', 'P4'):
            priority = 'pending'
        flags = dict(all=True, mine=mine, review=review and mine, team=team and self.lead,
                     overdue=0 < due <= self.at, soon=self.at < due <= self.at + 86400,
                     repairs=repair or kind == 'repair', evidence=evidence)
        tags = [k for k in _FILTERS if flags[k]]
        updated = _seconds(updated)
        origin = owner or self.actor
        relation = '我办理' if mine else '我发起' if origin == self.actor else '团队跟进'
        route = 'desk/task/' + job if job else _ROUTES[kind] + '/' + key
        object_key = (kind, key)
        self.items[object_key] = dict(
            id=fingerprint(['inbox', self.viewer.tenant, self.actor, self.scope, kind, key])[:32],
            source_id=key, kind=kind, title=title + ' · ' + key[:8], summary=relation + ' · ' + status,
            priority=priority, status=status, owner=origin, assignee=assignee, due=due,
            updated=updated if updated <= self.at else 0,
            reason=reason, risk=risk, action=action, path=route, filters=tags, supplement=supplement,
            facts=[dict(label=label, value=str(value)) for label, value in facts])

        # Retain a sentinel past the display limit, without keeping every
        # materialized card or dropping urgent items from a later ledger.
        if len(self.items) > 2 * _LIMIT:
            keep = nsmallest(_LIMIT + 1, self.items, key=lambda k: _sort(self.items[k]))
            self.items = {k: self.items[k] for k in keep}

    def shared(self, j, people, grants):
        desk = self.desk
        owner, state, key = j['owner'], j['status'], j['id']
        own, team = owner == self.actor, self.lead and j['shared']
        _require(_ID.fullmatch(key) and _seconds(j['due']) and _positive(j['round'])
                 and j['kind'] in HUMAN and type(j['shared']) is bool)
        if not desk.visible(people, j):
            return
        if j.get('repair') and own:
            # Owner follows the *order* across rounds. Its live task can
            # still be the right destination when the owner handles it.
            self.own_jobs[key] = j
            return
        repair = bool(j.get('repair'))
        approval = j['kind'] in SIGN
        expired = j['due'] <= self.at and not repair
        actions = set(j['actions'])
        if j.get('exception') or 'rollout' in j:
            revision, grant = grants.get(key, (None, None))
            if expired or revision != j['rev'] or not desk.approval_open(people, dict(j, grants=grant)):
                return
        elif not repair:
            # Desk transitions late or invalid jobs at its next housekeeping
            # pass. Never run that pass or suggest a now-forbidden signature.
            valid = (desk.repair_member(people, owner) and (not j['shared'] or desk.lead(people, owner))
                     and all(desk.eligible(people, j, u, 'reviewer') and desk.repair_member(people, u)
                             for u in j['reviewers']))
            if state in ('working', 'returned'):
                valid = (valid and desk.eligible(people, j, j['assignee'], 'analyst')
                         and desk.repair_member(people, j['assignee']))
            if state == 'queued':
                valid = valid and any(desk.repair_member(people, u) for u in desk.group(people, j['unit']))
            if expired or not valid:
                state = 'overdue'
        mine = bool(actions.intersection(('take', 'submit', 'revise', 'approve')))
        if state == 'overdue':
            mine = bool(actions.intersection(('move', 'replace', 'cancel'))) and (not j['shared'] or self.lead)
        if not (mine or own or team):
            return
        evidence = state == 'returned' or (j['kind'] == 'supply' and state != 'overdue')
        assignee = j['assignee']
        facts = [('当前轮次', j['round'])]
        if j.get('exception'):
            title = KINDS.get(j['exception'].get('kind'), '风险例外') + '审批'
        elif 'rollout' in j:
            title = '离线整改模拟审批'
        elif j.get('policy'):
            title = '单次调查审批'
        elif approval:
            title = '多人会签' if j['kind'] == 'cosign' else '协作审批'
        elif repair:
            title = '整改回执'
        elif j.get('remedy'):
            title = '事件处置回执'
        else:
            title = '人工补证' if evidence else '协作核查'
        if state == 'overdue':
            status = '待重新分派'
            reason = '已到办理期限，本轮不能再提交。' if expired else '当前分派需要重新核对成员资格。'
            action = '核对任务并重新分派' if mine and not j.get('policy') else '核对任务状态'
            assignee = ''
        elif state == 'review':
            _require(approval and _positive(j['quorum']) and len(j['votes']) < j['quorum'])
            remaining = [u for u in j['reviewers'] if u not in j['votes']]
            assignee = self.actor if mine else remaining[0] if len(remaining) == 1 else ''
            facts.append(('审批进度', f"{len(j['votes'])} / {j['quorum']} 票"))
            status = '待我审批' if mine else '等待审批'
            reason = '本轮仍需独立审批人签署。' if j['independent'] else '本轮尚未达到所需票数。'
            action = '核对依据并表决' if mine else '跟进审批进度'
        elif state == 'queued':
            status, reason = '待领取', '分组任务尚无人领取。'
            action = '领取任务' if mine else '跟进分组分派'
        elif evidence:
            status = '待补证'
            reason = '审批已退回，需补充依据后重新提交。' if state == 'returned' else '任务要求补充核查依据。'
            action = '补充依据并提交' if mine else '跟进补证'
        else:
            status = '待回执' if repair or j.get('remedy') else '办理中'
            reason = '当前办理人尚未提交本轮结果。'
            action = ('提交办理回执' if status == '待回执' else '提交核查结果') if mine else '跟进办理进度'
        self.add('approval' if approval else 'desk', key, title, status, reason, action,
                 priority=j['priority'], owner=owner, assignee=assignee, updated=j['updated'], due=j['due'],
                 mine=mine, review=state == 'review', evidence=evidence, team=team, repair=repair, facts=facts)

    def finding(self, raw, vid):
        scope, tenant, owner, row_scope, input_scope, key, *metadata = json.loads(raw)
        _require(self.belongs(scope, tenant, owner) and row_scope in (None, self.scope)
                 and input_scope in (None, self.scope) and key == vid and _ID.fullmatch(key))
        return metadata

    def repair(self, key, row, extra, people):
        state, who, due = row['state'], row['assignee'], row['due']
        active, task, vid, status, job, finding, same, has_reply, matches = extra
        if state in repairs.ENDED or status == 'cancelled':
            return
        _require(active == 1 and state in ('assigned', *repairs.RECEIVED)
                 and 0 < _seconds(row['created']) <= self.at and row['created'] < _seconds(due)
                 and type(row['stale']) is bool and _positive(row['round']))
        jid, owner, run, repair, number, assigned, deadline, writer, performed, updated, stage = json.loads(job)
        _require(jid == task == row['job'] and _ID.fullmatch(jid) and stage == status and vid == row['vid']
                 and owner == self.actor and run == key and repair is True
                 and _positive(number) and number == row['round'] and who == assigned and deadline == due)
        current, conflict, changed = self.finding(finding, vid)
        stale = row['stale'] or not same or current != 'reviewing' or conflict or changed
        eligible = who == self.actor or (self.lead and self.desk.repair_member(people, who, 'analyst'))
        facts = [('当前轮次', number)]
        job_id, mine = None, True
        if status == 'submitted':
            _require(has_reply and writer == who and 0 < _seconds(performed) <= _seconds(updated) <= self.at)
            # A late receipt can be newer than the private order. Do not run
            # Repairs._sync or depend on Desk's 500-row closed history window.
            if state == 'assigned':
                state = 'submitted'
            else:
                _require(matches and performed == row['performed'])
            _require(row['verification.state'] == (None if state == 'submitted' else state))
            facts.append(('处置完成', _stamp(performed)))
        else:
            _require(status == 'working' and state == 'assigned')
        if stale:
            label, reason, action = '依据已变化', '当前报告与分派时的依据不一致。', '核对依据并撤销重建'
        elif not eligible:
            label, reason, action = '分派待核对', '办理人的当前授权不足。', '核对授权与分派'
        elif state == 'assigned':
            task_row = self.own_jobs.get(task)
            mine = who == self.actor
            if mine:
                _require(task_row and task_row.get('run') == key and 'submit' in task_row['actions'])
                job_id = task
            label, reason = '待回执', '本轮尚未收到办理回执。'
            action = '提交办理回执' if mine else '跟进回执或改派'
        elif state == 'submitted':
            label, reason, action = '待复测', '已收到办理回执，尚无本轮复测结论。', '补充复测报告'
        elif state == 'inconclusive':
            label, reason, action = '待补证', '本轮复测依据不足或存在冲突。', '核对证据缺口'
        elif state == 'failed':
            label, reason, action = '复测未通过', '复测仍报告受影响。', '复查结果或退回重办'
        else:
            label, reason, action = '待人工复核', '复测已通过，仍需发起人确认。', '核对证据并关闭'
        # A receipt, a deadline and an approval are not evidence of remediation.
        # Keep the risk assessment separate from the current workflow stage.
        risk = '依据已变化，原结论待核实' if stale else {
            'assigned': '整改结果尚未核实', 'submitted': '已收到回执，风险尚未排除',
            'inconclusive': '复测证据不足，风险尚未排除', 'failed': '复测仍显示受影响',
            'verified': '本轮复测通过，尚未关闭'
        }[state]
        supplement = bool(eligible and not stale and state in ('submitted', 'inconclusive'))
        self.add('repair', key, '整改工单', label, reason, action, priority=row['priority'], due=due,
                 updated=max(_seconds(updated), _seconds(row['history.-1.at'])), assignee=who, mine=mine,
                 team=who != self.actor and status == 'working' and task in self.own_jobs,
                 evidence=supplement, supplement=supplement, job=job_id, facts=facts, risk=risk)

    def exception(self, key, row, extra):
        state, review, due = row['state'], row['review_at'], row['until']
        if state not in exceptions.LIVE:
            return
        _require(extra == [exceptions.LIVE[state], due] and 0 < _seconds(row['created']) <= self.at
                 and row['created'] < _seconds(review) < _seconds(due))
        if due <= self.at:
            status = '审批已超期' if state == 'pending' else '有效期已结束'
            reason = '申请已过期，不能继续审批。' if state == 'pending' else '有效期已过，请核对风险是否恢复。'
        elif state == 'active' and review <= self.at:
            status, reason = '到期复核', '已到复核时间，例外仍在有效期内。'
        else:
            return
        self.add('exception', key, KINDS.get(row['kind'], '风险例外'), status, reason, '核对例外与补偿措施',
                 priority=row['priority'], due=due, updated=row['history.-1.at'],
                 facts=[('复核时间', _stamp(review)), ('有效期至', _stamp(due))])

    def assignment(self, kind, key, row, extra):
        action, actor = row.get('history.-1.action'), row['history.-1.actor']
        at, due = _seconds(row['history.-1.at']), _seconds(row.get('history.-1.due'))
        if kind == 'cloud':
            binding = fingerprint([self.scope, self.actor, self.viewer.tenant, key])
            if row['binding'] != binding:
                return
        _require(actor == self.actor and 0 < at <= self.at)
        reason = '最近一次分派后尚未记录复核意见。'
        title = _NAMES[kind]
        if kind == 'cloud':
            basis = row['row.basis']
            _require(row['row.id'] == key and re.fullmatch('[0-9a-f]{64}', basis)
                     and row['history.-1.basis'] == basis and _positive(row['history.-1.rev']))
            title = '容器复核' if row['row.kind'] == 'container' else '云资源复核'
            reason = '当前快照暂无复核意见。'
            if extra[0] is not None:
                scope, tenant, owner, link, prior, rev, edit, action, actor, deadline = json.loads(extra[1])
                if link != binding or not self.belongs(scope, tenant, owner):
                    return
                _require(_positive(rev) and re.fullmatch('[0-9a-f]{64}', prior)
                         and actor == self.actor and 0 < _seconds(edit) <= self.at)
                at = max(at, edit)
                if action == 'review':
                    if prior == basis:
                        return
                    reason = '资源快照已更新，上次复核意见对应旧快照。'
                else:
                    _require(action == 'assign' and _seconds(deadline) > edit)
                    due = deadline
                    reason = '当前分派尚未记录复核意见。'
        else:
            if action == 'review':
                return
            _require(action == 'assign' and due > at)
        action = {'asset': '核实资产归属与风险', 'access': '核对授权与独立复核安排', 'cloud': '复核资源快照'}[kind]
        self.add(kind, key, title, '待复核', reason, action, due=due, updated=at)

    def belongs(self, scope, tenant, owner):
        return (scope in (None, self.scope) and tenant in (None, self.viewer.tenant)
                and owner in (None, self.actor))

    def private(self, kind, key, raw, extra, people):
        scope, tenant, owner, *values = json.loads(raw)
        if not self.belongs(scope, tenant, owner) or (kind == 'access' and tenant != self.viewer.tenant):
            return
        if kind not in ('incident', 'cloud') and owner != self.actor:
            return
        row = dict(zip(_LEDGERS[kind][1].split(), values))
        _require(_ID.fullmatch(key) and row.get('id', key) == key)
        if kind == 'integration' and row['rev'] is None and _seconds(row['expires']):
            return  # Unpublished binding lease.
        if 'rev' in row:
            _require(_positive(row['rev']))
        if kind == 'repair':
            self.repair(key, row, extra, people)
        elif kind == 'exception':
            self.exception(key, row, extra)
        elif kind in ('asset', 'access', 'cloud'):
            self.assignment(kind, key, row, extra)
        elif kind == 'recurrence' and row['state'] == 'suspected':
            stamp, vid, active, previous, current = extra
            _require(0 < _seconds(stamp) <= self.at and stamp == row['observed'] and vid == row['vid'])
            if active or json.loads(previous) != [self.actor, 'closed', False, 'verified']:
                return
            status, confirmed, exception = self.finding(current, vid)
            if status == 'resolved' and confirmed is True and not exception:
                self.add(kind, key, '疑似复发', '待确认', '关闭后再次观测到受影响记录，仍需人工判断。',
                         '对照关闭时的复测与新观测', updated=row['history.-1.at'], facts=[('再次观测', _stamp(stamp))])
        elif kind == 'incident':
            state, rev, last = extra
            rank = row['assessment.priority']
            _require(_positive(rev) and _positive(rank) and rank <= 4)
            if rank >= 3 and state in incidents.PENDING:
                _require(row['assessment.protected'] is True)
                facts = [('关联告警', row['assessment.count'])] if _positive(row['assessment.count']) else []
                if 0 < _seconds(last) <= self.at:
                    facts.append(('最近观测', _stamp(last)))
                reason = '采集覆盖不完整，需核对缺失证据。' if row['assessment.partial'] is True else '事件尚未完成研判。'
                self.add(kind, key, '紧急事件' if rank == 4 else '高优先级事件', incidents.STATES[state],
                         reason, '核对告警与影响范围', priority='P1' if rank == 4 else 'P2', facts=facts)
        elif kind == 'change' and row['state'] in ('paused', 'rollback'):
            rollback = row['state'] == 'rollback'
            wave = row['history.-1.wave']
            self.add(kind, key, '变更观察', '待核对回退' if rollback else '观察暂停',
                     '当前批次触发回退条件。' if rollback else '观察已暂停，需核对业务健康及回执。',
                     '核对回退记录' if rollback else '检查暂停原因', priority='P1' if rollback else 'P2',
                     updated=row['updated'], facts=[('当前批次', wave)] if _positive(wave) else [])
        elif kind == 'integration':
            _require(type(row['failed']) is bool and 0 < _seconds(row['checked']) <= self.at)
            if row['failed']:
                self.add(kind, key, '回执同步', '读取失败', '最近一次读取失败，外部执行结果未知。',
                         '检查绑定与连接授权', updated=row['checked'])

    def collect(self, board, db):
        if hasattr(db, 'tenant') and (db.account != self.actor or db.tenant != self.viewer.tenant):
            denied()
        people = self.desk.directory(db, repairs=True)
        if not self.desk.repair_member(people, self.actor):
            denied()
        # Reuse the authorized Desk projection. Do not put arbitrary task text on the board.
        tickets = {j['id']: ticket_number(j.get('label')) for j in board['jobs']
                   if j.get('repair') and j['owner'] == self.actor}
        jobs = [j for j in board['jobs'] if j['status'] in LIVE]
        if len(jobs) > _SCAN:
            jobs = jobs[:_SCAN]
            self.limit(_NAMES['desk'])
        grants = _grants(db, self.scope, jobs)
        for job in jobs:
            try:
                self.shared(job, people, grants)
            except (KeyError, TypeError, ValueError, RecursionError):
                self.gap(_NAMES['desk'])
        for kind in _LEDGERS:
            if kind == 'access' and not self.viewer.admin:
                continue
            if not self.viewer.can_follow(_ROUTES[kind].split('/')[0]):
                continue
            for index, (key, raw, *extra) in enumerate(_ledger(db, kind, self.scope, self.actor)):
                if index == _SCAN:
                    self.limit(_NAMES[kind])
                    break
                try:
                    self.private(kind, key, raw, extra, people)
                    if kind == 'repair' and tickets.get(extra[1]) and (kind, key) in self.items:
                        self.items[kind, key]['title'] = '整改工单 · ' + tickets[extra[1]]
                except (KeyError, TypeError, ValueError, RecursionError):
                    self.gap(_NAMES[kind])

    def result(self, roles):
        items = sorted(self.items.values(), key=_sort)
        if len(items) > _LIMIT:
            self.truncated = True
            self.gaps.append(f'仅展示排序靠前的 {_LIMIT} 条，筛选与计数限于这些待办。')
            items = items[:_LIMIT]
        counts = {tag: sum(tag in item['filters'] for item in items) for tag in _FILTERS}
        if not self.viewer.investigate:
            self.gaps.append('当前账号为只读视角，不展示业务待办。')
        elif not items and not self.gaps:
            self.gaps.append('当前来源暂无可核实的待办，仅统计已入账记录和已索引事件。')
        default = roles[0]
        if counts['review'] and 'reviewer' in roles:
            default = 'reviewer'
        elif 'operator' in roles and any('mine' in i['filters'] and i['kind'] in ('desk', 'repair') for i in items):
            default = 'operator'
        return dict(scope=self.scope, actor=self.actor, team=bool(self.desk.team), demo=self.scope == DEMO_SOURCE,
                    now=self.at, roles=roles, default_role=default, items=items, counts=counts,
                    truncated=self.truncated, gaps=self.gaps)


def _roles(viewer, board):
    if not viewer.investigate:
        return ['auditor']
    if not board['team']:
        return ['analyst', 'lead', 'operator', 'reviewer', 'executive']
    roles = ['analyst']
    if 'analyst' in board['roles']:
        roles.append('operator')
    if 'reviewer' in board['roles']:
        roles.insert(0, 'reviewer')
    if viewer.lead:
        roles.insert(0, 'lead')
        roles.append('executive')
    if viewer.admin:
        roles.insert(0, 'admin')
    return roles


class Inbox:
    def __init__(self, app):
        self.app = app

    def dashboard(self, *, desk_snapshot=None):
        app = self.app
        scope = app.intel.scope()
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对当前工作区的数据来源。', 409)
        storage, desk = app.storage, app.desk
        team = desk.team
        viewer = hub._viewer(app, scope)
        queue = _Queue(app, scope, viewer, now())
        board = None
        if viewer.investigate:
            try:
                board = desk.dashboard(scope) if desk_snapshot is None else desk_snapshot
                if (board['actor'] != viewer.actor or board['team'] != bool(team) or board['scope'] != scope
                        or (team and (board['admin'] != viewer.admin or board['lead'] != viewer.lead))):
                    denied()
                with desk.connect() as db:
                    queue.collect(board, db)
            except AppError:
                raise
            except Exception:
                raise AppError('无法读取统一待办，请检查工作区台账。', 503) from None
        result = queue.result(_roles(viewer, board))
        if (storage is not app.storage or desk is not app.desk or team is not desk.team
                or hub._viewer(app, scope) != viewer):
            denied()
        return result
