"""Time-limited exceptions for private findings, authorized by a separate Desk task."""
import json
import re
import sqlite3
import time
import uuid

from . import repair_desk, repairs, vuln_store
from .desk import denied, scope_key
from .memory_index import pack
from .repair_verify import _present
from .tdp import AppError
from .triage import fingerprint


SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_exceptions (
    scope TEXT,id TEXT,vid TEXT NOT NULL,active INTEGER,until_at INTEGER NOT NULL,
    doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE UNIQUE INDEX IF NOT EXISTS exception_active ON inc_exceptions(scope,vid,active);
CREATE INDEX IF NOT EXISTS exception_until ON inc_exceptions(scope,until_at);
"""
LIVE = {'active': 1, 'pending': 2}
STATUS = {'accept': 'accepted', 'pause': 'accepted', 'false_positive': 'false_positive'}
MAX_TERM = 365 * 86400


def active_exception(db, scope, vid):
    """Prefer the grant over its pending renewal. Block until expiry is reconciled."""
    try:
        row = db.execute("""SELECT doc FROM inc_exceptions WHERE scope=? AND vid=?
                            AND active IS NOT NULL ORDER BY active LIMIT 1""", (scope, vid)).fetchone()
    except sqlite3.OperationalError as exc:
        if str(exc) == 'no such table: inc_exceptions':
            return None
        raise
    return json.loads(row[0]) if row else None


def _record(db, scope, ex, at, actor, action, note):
    ex['history'].append(dict(at=at, actor=actor, action=action, note=note))
    ex['rev'] += 1
    active = LIVE.get(ex['state'])
    if ex['rev'] == 1:
        db.execute('INSERT INTO inc_exceptions VALUES(?,?,?,?,?,?)',
                   (scope, ex['id'], ex['vid'], active, ex['until'], pack(ex)))
    else:
        db.execute('UPDATE inc_exceptions SET active=?,doc=? WHERE scope=? AND id=?',
                   (active, pack(ex), scope, ex['id']))
    vuln_store._quota(db)
    audit = vuln_store._audit(scope, ex['vid'], actor, 'exception_' + action,
                              f"例外 {ex['id']} · {ex['kind']} · {note}")
    db.execute('INSERT INTO inc_vuln_history VALUES(?,?,?,?,?,?,?)', audit)


def _materials(body, kind, now):
    until, review = body.get('until'), body.get('review_at')
    if type(until) is not int or not now < until <= now + MAX_TERM:
        raise AppError('请设置未来 365 天内的例外期限。')
    if type(review) is not int or not now < review < until:
        raise AppError('复核时间须晚于当前时间且早于到期时间。')
    responsible = repairs._required(body.get('responsible'), 128, '业务责任人')
    reason = repairs._required(body.get('reason'), 1000, '申请理由', True)
    controls = vuln_store._text(body.get('controls', ''), 1000, '补偿措施', True)
    reference = vuln_store._text(body.get('reference', ''), 256, '依据编号')
    if not _present(responsible) or not _present(reason):
        raise AppError('请明确填写业务责任人和申请理由。')
    if kind == 'false_positive':
        if not _present(reference):
            raise AppError('请提供误报依据编号。')
    elif not _present(controls):
        raise AppError('请填写补偿措施。')
    names = body.get('reviewers')
    if (not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names)
            or len(set(names)) != len(names)):
        raise AppError('请明确选择审批人，审批人不能重复。')
    return dict(responsible=responsible, reason=reason, controls=controls, reference=reference,
                until=until, review_at=review, reviewers=list(names))


def _source(doc, active):
    # The queue deliberately demotes accepted findings to P4. Never use that
    # display priority for review, renewal or determining the number of votes.
    row = doc['row']
    if active and active['kind'] in STATUS and doc.get('exception_id') == active['id']:
        return dict(row, status=active['original_status'])
    return row


def _basis(db, scope, doc, item):
    # A favorite, an owner change or a note is not new proof. Include original
    # timestamps too: the projected last_seen is a high-water mark.
    row = {k: v for k, v in doc['row'].items() if k not in ('rev', 'favorite', 'status', 'owner')}
    raw = {k: v for k, v in doc['input'].items() if k != 'owner'}
    risk = item['risk']
    intel = item.get('intel', {})
    facts = {k: v for k, v in intel.items() if k in ('kev', 'epss', 'cvss') or k.endswith('_listed')}
    # A changed report followed by a replay of the original is still new
    # evidence. Identical imports produce no audit event and keep the binding.
    evidence = db.execute("""SELECT id FROM inc_vuln_history WHERE scope=? AND vid=?
                             AND action IN ('import','inventory') ORDER BY rowid DESC LIMIT 1""",
                          (scope, row['id'])).fetchone()
    return fingerprint([evidence, row, raw, doc.get('conflicting'), doc.get('needs_review', False),
                        risk['priority'], risk.get('severity'), risk.get('reasons'), facts, item.get('links')])


def _set_status(db, scope, ex, doc, restore=False):
    row, manual = doc['row'], doc['manual']
    override = STATUS[ex['kind']]
    if restore:
        if doc.get('exception_id') != ex['id']:
            return
        del doc['exception_id']
        # Only undo our own override. An import may already have projected a
        # conflict as pending, or replaced other fields while the grant was live.
        if manual.get('status') == override:
            del manual['status']
            if row['status'] == override:
                prior = ex['prior_manual']
                if doc.get('needs_review') or doc.get('conflicting'):
                    row['status'] = 'pending'
                elif prior in ('reviewing', 'pending') or (prior == 'open' and row['confirmed']):
                    row['status'] = manual['status'] = prior
                else:
                    row['status'] = 'open' if row['confirmed'] and row['asset_id'] else 'pending'
    else:
        doc['exception_id'] = ex['id']
        row['status'] = manual['status'] = override
    row['rev'] += 1
    db.execute('UPDATE inc_vulns SET doc=? WHERE scope=? AND id=?', (pack(doc), scope, ex['vid']))


def _order(db, scope, vid):
    key = repairs.active_order(db, scope, vid)
    if key:
        raw, = db.execute('SELECT doc FROM inc_repair_orders WHERE scope=? AND id=?', (scope, key)).fetchone()
        return json.loads(raw)


def _set_due(desk, db, scope, ex, order, now, actor, restore=False):
    if not order or order['id'] != ex['order_id'] or order['owner'] != desk.actor:
        return
    before, after = (ex['until'], ex['original_due']) if restore else (ex['prior_due'], ex['until'])
    if restore and order['due'] != before:
        return
    job = repair_desk.read(desk, db, scope, order)
    if (order['due'] != before or job['due'] != before or job['assignee'] != order['assignee']
            or job['status'] not in ('working', 'submitted')):
        raise AppError('协作任务与整改工单不一致，请刷新后核实。', 409)
    # Preserve created, minutes, all prior receipts and the original SLA alerts.
    order.setdefault('original_due', ex['original_due'])
    job['due'] = order['due'] = after
    # Desk.write stamps a new closed_ms on submitted receipts. Update only
    # this round's deadline and revision, retaining the original response time.
    job.update(updated=now, rev=job['rev'] + 1)
    changed = db.execute("""UPDATE desk.jobs SET due=?,doc=? WHERE scope=? AND owner=?
                            AND run=? AND id=? AND due=?""",
                         (after, pack(job), scope_key(scope), desk.actor, order['id'], job['id'], before))
    if changed.rowcount != 1:
        raise AppError('整改任务期限已变化，请刷新后核实。', 409)
    rev = order['rev']
    action = 'restore_due' if restore else 'extension'
    repairs._event(order, now, actor, action, f"例外 {ex['id']} · 截止时间 {before} → {after}",
                   exception_id=ex['id'], prior_due=before, due=after)
    repairs._save(db, scope, [(order, rev)])


def _valid(ex, doc, order, active, basis):
    if not doc or ex['basis'] != basis:
        return False
    row = doc['row']
    if ex['kind'] == 'extension':
        due = ex['until'] if ex['state'] == 'active' else ex['prior_due']
        return (order and order['owner'] == ex['owner'] and order['id'] == ex['order_id']
                and order['due'] == due and not order['stale'] and not repairs.Repairs._changed(order, doc))
    if order:
        return False
    if active:
        status = STATUS[active['kind']]
        return (doc.get('exception_id') == active['id'] and row['status'] == status
                and doc['manual'].get('status') == status)
    return row['status'] == ex['original_status']


class Exceptions:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        self.store = app.vulns.store
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _access(self, db, scope, write=False):
        self.app.intel.check_scope({'scope': scope})
        desk = self.desk
        allowed = ('auditor' not in desk.info(db)['roles']
                   and (not desk.team or desk.team.identity.permits(desk.actor, 'investigate')))
        if write and not allowed:
            denied()
        return allowed

    def _apply(self, db, scope, body, doc, now, parent=None):
        from . import exception_approval as approval, exception_review as review
        row = _source(doc, parent)
        kind = parent['kind'] if parent else body.get('kind')
        if kind not in (*STATUS, 'extension'):
            raise AppError('请选择有效的例外类型。')
        if row['status'] not in ('pending', 'open', 'reviewing') or doc.get('needs_review'):
            raise AppError('请先核实资产身份，并选择未结漏洞。', 409)
        values = _materials(body, kind, now)
        if parent and values['until'] <= parent['until']:
            raise AppError('续期截止时间必须晚于原期限。')
        item = self.app.vulns.items(scope, [row])[0]
        priority = item['risk']['priority']
        names = values['reviewers']
        if self.desk.team:
            if self.desk.actor in names or not self.desk.info(db)['lead']:
                denied()
            if priority == 'P1' and len(names) < 2:
                raise AppError('P1 风险须由至少两名不同的审批人会签。')
        elif names != [self.desk.actor]:
            raise AppError('Local 例外须明确选择本人复核。')
        eligible = approval.members(self.desk, db)
        if any(name not in eligible for name in names):
            denied()
        ex = dict(id=uuid.uuid4().hex, vid=row['id'], rev=0, state='pending', kind=kind,
                  owner=self.desk.actor, created=now, priority=priority, decided=0,
                  basis=_basis(db, scope, doc, item), original_status=row['status'],
                  prior_manual=parent['prior_manual'] if parent else doc['manual'].get('status'),
                  renew_of=parent['id'] if parent else '', history=[], notified=[], **values)
        ex.update({k: row[k] for k in ('cve', 'component', 'asset_id', 'ip', 'version', 'source')})
        order = _order(db, scope, row['id'])
        if kind == 'extension':
            if (not order or order['owner'] != ex['owner'] or order['stale']
                    or repairs.Repairs._changed(order, doc) or body.get('order_id', order['id']) != order['id']):
                raise AppError('延期须关联当前未结且依据有效的整改工单。', 409)
            if ex['until'] <= order['due']:
                raise AppError('延期截止时间须晚于当前工单期限。')
            ex.update(order_id=order['id'], prior_due=order['due'],
                      original_due=parent['original_due'] if parent else order['due'])
        elif order:
            raise AppError('已有未结整改工单，只可申请延期。', 409)
        previous = [json.loads(raw) for raw, in db.execute(
            'SELECT doc FROM inc_exceptions WHERE scope=? AND vid=? ORDER BY rowid DESC', (scope, row['id']))]
        ex['review'] = review.summarize(item, ex, previous, now)
        note = vuln_store._text(body.get('note', ''), 500, '申请说明', True)
        ex['job'] = approval.submit(self.desk, db, scope, ex)['id']
        _record(db, scope, ex, now, ex['owner'], 'renew' if parent else 'apply', note or ex['reason'])
        return ex

    def _notices(self, db, scope, ex, now):
        from . import exception_approval as approval, exception_review as review
        stages = ['invalidated'] if ex['state'] == 'invalidated' else review.due_notices(ex, now)
        for stage in stages:
            if stage not in ex['notified']:
                approval.notify(self.desk, db, scope, ex, stage)
                ex['notified'].append(stage)
                db.execute('UPDATE inc_exceptions SET doc=? WHERE scope=? AND id=?',
                           (pack(ex), scope, ex['id']))

    def _end(self, db, scope, ex, doc, order, now, state, note, actor='system'):
        from . import exception_approval as approval
        if ex['state'] == 'pending':
            approval.invalidate(self.desk, db, scope, ex, note)
        elif ex['kind'] == 'extension':
            # A completed extension remains the deadline for SLA measurement.
            # Revocation or changed evidence withdraws the extra time.
            if state != 'expired':
                _set_due(self.desk, db, scope, ex, order, now, actor, restore=True)
        elif doc:
            _set_status(db, scope, ex, doc, restore=True)
        ex.update(state=state, ended=now)
        _record(db, scope, ex, now, actor, state, note)
        if state in ('expired', 'invalidated'):
            self._notices(db, scope, ex, now)

    def _decide(self, db, scope, ex, active, doc, order, result, now):
        at, actor, note = result['at'], result['actor'], result['note']
        ex['decided'] = at
        if result['state'] == 'rejected':
            ex.update(state='rejected', ended=at)
            _record(db, scope, ex, at, actor, 'reject', note)
            return
        if active:
            # Release the unique active slot without dropping the original
            # status or briefly restoring the order's unextended deadline.
            active.update(state='superseded', ended=now, successor=ex['id'])
            _record(db, scope, active, now, actor, 'superseded', '续期获批 · ' + ex['id'])
        if ex['kind'] == 'extension':
            _set_due(self.desk, db, scope, ex, order, now, actor)
        else:
            _set_status(db, scope, ex, doc)
        ex.update(state='active', activated=now)
        _record(db, scope, ex, at, actor, 'approve', note)

    def _sync_pair(self, db, scope, pair, doc, basis, now):
        from . import exception_approval as approval
        active, pending = pair.get('active'), pair.get('pending')
        order = _order(db, scope, (active or pending)['vid'])
        invalid = '报告、风险、工单或审批依据已变化，请重新申请。'
        if active:
            if now >= active['until']:
                self._end(db, scope, active, doc, order, now, 'expired', '例外已到期。')
                active = None
            elif (not _valid(active, doc, order, active, basis)
                  or approval.decision(self.desk, db, scope, active)['state'] != 'approved'):
                self._end(db, scope, active, doc, order, now, 'invalidated', invalid)
                if pending:
                    self._end(db, scope, pending, doc, order, now, 'invalidated', invalid)
                return
        if pending:
            # Expiry wins over an unseen approval. A renewal still awaiting its
            # own vote never keeps the old grant effective past its deadline.
            if now >= pending['until']:
                self._end(db, scope, pending, doc, order, now, 'expired', '申请已过期，不能生效。')
            elif ((active and pending['renew_of'] != active['id'])
                  or not _valid(pending, doc, order, active, basis)):
                self._end(db, scope, pending, doc, order, now, 'invalidated', invalid)
            else:
                result = approval.decision(self.desk, db, scope, pending)
                if result['state'] in ('approved', 'rejected'):
                    self._decide(db, scope, pending, active, doc, order, result, now)
                    if pending['state'] == 'active':
                        active = pending
                elif result['state'] != 'pending':
                    self._end(db, scope, pending, doc, order, now, 'invalidated', invalid)
        if active:
            self._notices(db, scope, active, now)

    def _sync(self, db, scope, now, vid=None):
        query = 'SELECT doc FROM inc_exceptions WHERE scope=? AND active IS NOT NULL'
        args = (scope,)
        if vid is not None:
            query += ' AND vid=?'
            args += (vid,)
        pairs = {}
        for raw, in db.execute(query, args):
            ex = json.loads(raw)
            if ex['owner'] == self.desk.actor:
                pairs.setdefault(ex['vid'], {})[ex['state']] = ex
        # Resolve the local event index and threat intelligence once per batch.
        docs, rows = {}, []
        for key, pair in pairs.items():
            try:
                doc = self.store._fetch(db, scope, key)
            except AppError as error:
                if error.status != 404:
                    raise
                continue
            docs[key] = doc
            rows.append(_source(doc, pair.get('active')))
        items = self.app.vulns.items(scope, rows) if rows else []
        bases = {row['id']: _basis(db, scope, docs[row['id']], item) for row, item in zip(rows, items)}
        for key, pair in pairs.items():
            self._sync_pair(db, scope, pair, docs.get(key), bases.get(key), now)
        return pairs.get(vid, {})

    def _lookup(self, db, scope, key):
        if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{32}', key):
            raise AppError('例外标识无效。')
        row = db.execute('SELECT doc FROM inc_exceptions WHERE scope=? AND id=?', (scope, key)).fetchone()
        if not row or (ex := json.loads(row[0]))['owner'] != self.desk.actor:
            raise AppError('未找到例外记录。', 404)
        return ex

    def dispatch(self, action, b):
        if not isinstance(b, dict):
            raise AppError('请提供例外操作参数。')
        if action not in ('apply', 'renew', 'revoke'):
            raise AppError('没有此例外操作。', 404)
        scope = self.app.intel.check_scope(b)
        with self.desk.connect(True) as db:
            self._access(db, scope, True)
            now = int(time.time())
            if action == 'apply':
                vid = b.get('vid')
                doc = self.store._checked(db, scope, vid, b.get('rev'))
                if active_exception(db, scope, vid):
                    self._sync(db, scope, now, vid)
                    result = None
                else:
                    result = self._apply(db, scope, b, doc, now)
            else:
                target = self._lookup(db, scope, b.get('id'))
                vid = target['vid']
                pair = self._sync(db, scope, now, vid)
                ex = pair.get(target['state'])
                if (not ex or ex['id'] != target['id'] or ex['state'] not in LIVE
                        or ex['rev'] != target['rev'] or type(b.get('rev')) is not int
                        or b['rev'] != ex['rev']):
                    result = None
                elif action == 'renew':
                    if ex['state'] != 'active' or 'pending' in pair:
                        result = None
                    else:
                        result = self._apply(db, scope, b, self.store._fetch(db, scope, vid), now, ex)
                else:
                    note = repairs._required(b.get('note'), 500, '撤销原因', True)
                    doc = self.store._fetch(db, scope, vid)
                    order = _order(db, scope, vid)
                    if ex['state'] == 'active' and pair.get('pending', {}).get('state') == 'pending':
                        self._end(db, scope, pair['pending'], doc, order, now, 'invalidated', '原例外已撤销。')
                    self._end(db, scope, ex, doc, order, now, 'revoked', note, self.desk.actor)
                    result = ex
            self._access(db, scope, True)
        # A stale client must not roll back a just-observed expiry or decision.
        if result is None:
            raise AppError('例外已存在、已更新或已结束，请刷新后重新确认。', 409)
        return result

    def dashboard(self, scope):
        with self.desk.connect(True) as db:
            if self._access(db, scope):
                self._sync(db, scope, int(time.time()))
                self._access(db, scope, True)
            rows = db.execute('SELECT doc FROM inc_exceptions WHERE scope=? ORDER BY rowid DESC', (scope,))
            return [ex for raw, in rows if (ex := json.loads(raw))['owner'] == self.desk.actor]

    def tick(self, scope):
        if scope != self.app.intel.scope() or not self.app.watch.scheduler_allowed():
            return
        with self.app.storage.connect() as db:
            if not db.execute('SELECT 1 FROM inc_exceptions WHERE scope=? AND active IS NOT NULL LIMIT 1',
                              (scope,)).fetchone():
                return
        with self.desk.connect(True) as db:
            if self._access(db, scope):
                self._sync(db, scope, int(time.time()))
                self._access(db, scope, True)
