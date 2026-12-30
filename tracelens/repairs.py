"""Private repair orders for existing findings. Only Desk handles shared receipts."""
import json
import re
import sqlite3
import time
import uuid

from . import vuln_store
from .desk import denied, scope_key
from .memory_index import pack
from .tdp import AppError
from .triage import fingerprint
from .vuln_advisor import _has_asset_id, _present
from .vuln_links import canonical_asset_id

# Ended rows use NULL in the unique index, leaving room for a fresh order.
SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_repair_orders (
    scope TEXT,id TEXT,vid TEXT NOT NULL,active INTEGER,job TEXT NOT NULL,
    notice_at INTEGER,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE UNIQUE INDEX IF NOT EXISTS repair_active ON inc_repair_orders(scope,vid,active);
CREATE INDEX IF NOT EXISTS repair_next ON inc_repair_orders(scope,notice_at);
"""
MAX_ORDERS = 2000
MAX_STEPS = 100
NOTICE_LIMIT = 50
ENDED = ('closed', 'cancelled')
RECEIVED = ('submitted', 'verified', 'failed', 'inconclusive')
ACTIONS = {'move': ('assigned',), 'verify': ('submitted', 'failed', 'inconclusive'),
           'return': RECEIVED, 'close': ('verified',), 'cancel': ('assigned', *RECEIVED)}
BASIS = ('id', 'asset_id', 'ip', 'node', 'cve', 'component', 'version', 'fixed_version',
         'advisory', 'evidence', 'source', 'confirmed', 'first_seen', 'last_seen')


def active_order(db, scope, vid):
    """Check inside the caller's ledger write transaction."""
    try:
        row = db.execute('SELECT id FROM inc_repair_orders WHERE scope=? AND vid=? AND active=1',
                         (scope, vid)).fetchone()
    except sqlite3.OperationalError as exc:
        # The standalone SQLite VulnStore can exist before this module is installed.
        if str(exc) == 'no such table: inc_repair_orders':
            return None
        raise
    return row[0] if row else None


def _basis(row):
    # Assignment, bookmarks, notes and other unrelated revisions do not change the proof.
    return fingerprint({key: row[key] for key in BASIS})


def _required(value, limit, label, multiline=False):
    value = vuln_store._text(value, limit, label, multiline)
    if not value:
        raise AppError(f'请填写{label}。')
    return value


def _goal(value, doc):
    goal = _required(value, 120, '脱敏目标')
    row = doc['row']
    private = [row[k] for k in ('id', 'asset_id', 'ip', 'node', 'asset_name', 'advisory')]
    private.extend([canonical_asset_id(row['asset_id']).partition('=')[2], doc['input']['evidence']])
    # Short device codes can also be ordinary letters inside a word.
    def included(text):
        if text.isascii() and len(text) < 4:
            return re.search(r'(?<![a-z0-9])' + re.escape(text) + r'(?![a-z0-9])', goal, re.I)
        return text.casefold() in goal.casefold()

    if (any(s and included(s) for s in private)
            or re.search(r'://|@|\d{1,3}(?:\.\d{1,3}){3}\b', goal)):
        raise AppError('整改目标会共享给办理人，请移除资产标识、地址和报告原文。')
    return goal


def _eligible(doc):
    row = doc['row']
    stable = canonical_asset_id(row['asset_id']).partition('=')[2].strip()
    missing = {'0', '--', '无', '不详', '未提供', '未核实', '无记录', '节点缺失'}
    if (row['status'] not in ('open', 'reviewing') or row['confirmed'] is not True
            or doc.get('conflicting') or doc.get('needs_review')
            or stable in missing or not _has_asset_id({'asset_id': stable})
            or not all(_present(row, k) and row[k] not in missing for k in ('component', 'version'))):
        raise AppError('请先核实影响范围、独立资产标识、组件与版本，并选择未结漏洞。', 409)


def _event(order, at, actor, action, note, **extra):
    order['rev'] += 1
    order['history'].append(dict(at=at, actor=actor, action=action, note=note,
                                 round=order['round'], job=order['job'], **extra))


def _store(db, scope, order, create=False):
    from .repair_sla import describe
    active = 1 if order['state'] not in ENDED else None
    notice = None
    if active and 'overdue' not in order['notified']:
        notice = (order['due'] if 'warning' in order['notified']
                  else describe(order, order['created'])['warning_at'])
    if create:
        db.execute('INSERT INTO inc_repair_orders VALUES(?,?,?,?,?,?,?)',
                   (scope, order['id'], order['vid'], active, order['job'], notice, pack(order)))
    else:
        db.execute('UPDATE inc_repair_orders SET active=?,job=?,notice_at=?,doc=? WHERE scope=? AND id=?',
                   (active, order['job'], notice, pack(order), scope, order['id']))


def _save(db, scope, changes):
    # Each state transition appends one event and advances the revision once.
    # One quota check covers all new receipts in a dashboard refresh.
    audits = [vuln_store._audit(scope, order['vid'], e['actor'], 'repair_' + e['action'],
                                f"工单 {order['id']} · 第 {e['round']} 轮 · {e['note']}")
              for order, prior_rev in changes for e in order['history'][prior_rev:]]
    vuln_store._quota(db, audits=len(audits))
    db.executemany('INSERT INTO inc_vuln_history VALUES(?,?,?,?,?,?,?)', audits)
    for order, prior_rev in changes:
        _store(db, scope, order, create=prior_rev == 0)


def _ledger(db, scope, order, doc):
    row, manual = doc['row'], doc['manual']
    if order['state'] == 'cancelled':
        # Undo only the two overrides made by this order. A new identity conflict
        # must stay pending, and newer imported ownership must survive cancellation.
        for field in ('owner', 'status'):
            manual.pop(field, None)
        manual.update(order['prior'])
        key = vuln_store._key(scope, doc['input'], True)
        asset = db.execute('SELECT doc FROM inc_vuln_assets WHERE scope=? AND id=?', (scope, key)).fetchone()
        stable = row['asset_id']
        assets = {stable: json.loads(asset[0])['input']} if asset else {}
        restored = vuln_store._project(doc, assets, {stable} if doc.get('conflicting') else set())
        row.update(status=restored['status'], owner=restored['owner'])
    else:
        status = 'resolved' if order['state'] == 'closed' else 'reviewing'
        manual.update(owner=order['assignee'], status=status)
        row.update(owner=order['assignee'], status=status)
    row['rev'] += 1
    db.execute('UPDATE inc_vulns SET doc=? WHERE scope=? AND id=?', (pack(doc), scope, order['vid']))


class Repairs:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _access(self, db, scope, write=False):
        from .repair_desk import members
        self.app.intel.check_scope({'scope': scope})
        desk = self.desk
        # Desk checks the live roster, analyst role and effective profile, and
        # returns no choices for read-only accounts, including auditors.
        choices = members(desk, db)
        if desk.team and not desk.team.identity.permits(desk.actor, 'investigate'):
            choices = []
        if write and desk.actor not in choices:
            denied()
        return choices

    @staticmethod
    def _assignee(choices, name):
        if not isinstance(name, str) or name not in choices:
            raise AppError('请重新选择有办理权限的成员。', 403)
        return name

    def _create(self, db, scope, body, now, choices):
        from . import repair_desk, repair_sla
        vid = body.get('vid')
        doc = self.app.vulns.store._checked(db, scope, vid, body.get('rev'))
        _eligible(doc)
        guard = self.app.vulns.store.active_exception
        if guard and guard(db, scope, vid):
            raise AppError('当前漏洞已有例外申请，请先复核或撤销。', 409)
        if active_order(db, scope, vid):
            raise AppError('这条漏洞已有未结整改工单。', 409)
        if db.execute('SELECT count(*) FROM inc_repair_orders').fetchone()[0] >= MAX_ORDERS:
            raise AppError(f'工作区整改工单不能超过 {MAX_ORDERS} 条。', 409)
        row = doc['row']
        assignee = self._assignee(choices, body.get('assignee'))
        goal = _goal(body.get('goal'), doc)
        priority = self.app.vulns.items(scope, [row])[0]['risk']['priority']
        if priority not in repair_sla.DEFAULTS:
            raise AppError('漏洞尚未定级，请先补充定级依据。', 409)
        minutes = repair_sla.minutes_for(priority, body.get('minutes'))
        order = dict(id=uuid.uuid4().hex, vid=vid, owner=self.desk.actor, assignee=assignee,
                     priority=priority, goal=goal, created=now, minutes=minutes, due=now + 60 * minutes,
                     state='assigned', round=1, rev=0, baseline=dict(row), basis=_basis(row), stale=False,
                     prior={k: v for k, v in doc['manual'].items() if k in ('owner', 'status')},
                     performed=0, receipt='', verification=None, closed=0, history=[], notified=[])
        order['job'] = repair_desk.assign(self.desk, db, scope, order)['id']
        _event(order, now, order['owner'], 'create', f'分派给 {assignee} · {goal}')
        _ledger(db, scope, order, doc)
        _save(db, scope, [(order, 0)])
        return order

    def _sync(self, db, scope, order, doc, now):
        """Import a Desk receipt exactly once, never a client-supplied result."""
        from .repair_desk import read
        if order['state'] in ENDED:
            return
        job = read(self.desk, db, scope, order)
        if job['assignee'] != order['assignee'] or job['due'] != order['due']:
            raise AppError('当前任务与工单不一致，请核对分派记录。', 409)
        if job['status'] == 'cancelled':
            order.update(state='cancelled', closed=job['ended'])
            _event(order, job['ended'], order['owner'], 'cancel', '协作任务已撤销')
            return
        if job['status'] == 'submitted':
            if job['writer'] != order['assignee']:
                raise AppError('回执提交人与当前办理人不一致。', 409)
            if order['state'] == 'assigned':
                order.update(state='submitted', performed=job['performed'], receipt=job['opinion'])
                _event(order, job['ended'], job['writer'], 'submit', order['receipt'], performed=job['performed'])
            elif order['performed'] != job['performed'] or order['receipt'] != job['opinion']:
                raise AppError('本轮回执已变化，请重新核实。', 409)
        elif job['status'] != 'working' or order['state'] != 'assigned':
            raise AppError('本轮协作任务状态不一致。', 409)
        if not order['stale'] and self._changed(order, doc):
            order['stale'] = True
            _event(order, now, 'system', 'stale', '原报告依据已变化，请撤销并重新发起。')

    @staticmethod
    def _changed(order, doc):
        return (doc['row']['status'] != 'reviewing' or doc.get('conflicting') or doc.get('needs_review')
                or _basis(doc['row']) != order['basis'])

    def _transition(self, db, scope, order, doc, action, body, now, choices):
        from . import repair_desk
        if order['state'] not in ACTIONS[action]:
            raise AppError('当前工单状态不支持此操作，请刷新后重试。', 409)
        if order['stale'] and action != 'cancel':
            raise AppError('原报告依据已变化，请撤销后重新发起。', 409)
        if order['rev'] >= MAX_STEPS and action not in ('close', 'cancel'):
            raise AppError('工单操作记录已达上限，请完成复核或撤销后重新发起。', 409)
        if action in ('verify', 'close'):
            self._assignee(choices, order['assignee'])
        if action == 'verify':
            from .repair_verify import verify
            proof = verify(order['baseline'], order['performed'], body.get('evidence'), now)
            if order['round'] > 1 and proof['state'] == 'verified':
                # An old observation cannot certify a new round, even under a new report ID.
                returned = next(e['at'] for e in reversed(order['history']) if e['action'] == 'return')
                if proof['evidence']['observed_at'] < returned:
                    raise AppError('复测早于本轮退回时间，请提供重办后的新报告。', 409)
            if proof['state'] == 'verified' and any(
                    e['action'] == 'verify' and e['round'] != order['round']
                    and e['verification']['evidence'] == proof['evidence'] for e in order['history']):
                raise AppError('请为本轮重办提供新的复测证据。', 409)
            order.update(state=proof['state'], verification=proof)
            _event(order, now, order['owner'], action, proof['summary'], verification=proof)
            return

        note = _required(body.get('note'), 500, '处理说明', True)
        if action in ('move', 'return'):
            who = self._assignee(choices, body.get('assignee'))
            if action == 'move':
                job = repair_desk.move(self.desk, db, scope, order, who, note)
                order['assignee'] = job['assignee']
            else:
                order.update(round=order['round'] + 1, state='assigned', assignee=who,
                             performed=0, receipt='', verification=None)
                order['job'] = repair_desk.assign(self.desk, db, scope, order)['id']
            note = f'{who} · {note}'
        elif action == 'cancel':
            repair_desk.cancel(self.desk, db, scope, order, note)
            order.update(state='cancelled', closed=now)
        elif action == 'close':
            if not order['verification'] or order['verification']['state'] != 'verified':
                raise AppError('请先通过本轮复测验证。', 409)
            order.update(state='closed', closed=now)
        _event(order, now, order['owner'], action, note)
        _ledger(db, scope, order, doc)

    def dispatch(self, action, b):
        from .repair_sla import describe
        if not isinstance(b, dict):
            raise AppError('请提供工单操作参数。')
        scope = self.app.intel.check_scope(b)
        if action not in ('create', 'detail', *ACTIONS):
            raise AppError('没有此工单操作。', 404)
        write = action != 'detail'
        with self.desk.connect(True) as db:
            choices = self._access(db, scope, write)
            now = int(time.time())
            if action == 'create':
                order = self._create(db, scope, b, now, choices)
            else:
                key = b.get('id')
                if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{32}', key):
                    raise AppError('工单标识无效。')
                row = db.execute('SELECT doc FROM inc_repair_orders WHERE scope=? AND id=?',
                                 (scope, key)).fetchone()
                if not row or (order := json.loads(row[0]))['owner'] != self.desk.actor:
                    raise AppError('未找到整改工单。', 404)
                prior_rev = order['rev']
                doc = self.app.vulns.store._fetch(db, scope, order['vid'])
                self._sync(db, scope, order, doc, now)
                if write:
                    if type(b.get('rev')) is not int or b['rev'] != order['rev'] or prior_rev != order['rev']:
                        raise AppError('工单或回执已更新，请刷新后重新确认。', 409)
                    self._transition(db, scope, order, doc, action, b, now, choices)
                    if action in ('return', 'verify', 'close', 'cancel'):
                        self.app.supplements.changed(db, scope, order)
                if choices and order['rev'] != prior_rev:
                    if not write and order['state'] == 'cancelled':
                        _ledger(db, scope, order, doc)
                    _save(db, scope, [(order, prior_rev)])
            if write:
                current = self._access(db, scope, True)
                if action != 'cancel':
                    self._assignee(current, order['assignee'])
            else:
                self.app.intel.check_scope({'scope': scope})
            result = dict(order, sla=describe(order, now))
            if action == 'detail' and choices:
                result['handoffs'] = self.app.supplements.for_order(db, scope, order['id'])
            return result

    def _board(self, scope, write, compact):
        from . import repair_sla
        with self.desk.connect(write) as db:
            changes = []
            who = self.desk.actor
            now = int(time.time())
            items = []
            # The joined status is just a change hint. Read receipts through the
            # bridge under the same write lock as Desk before recording anything.
            rows = db.execute("""SELECT o.doc,v.doc,j.status FROM inc_repair_orders o
                LEFT JOIN inc_vulns v ON o.active=1 AND v.scope=o.scope AND v.id=o.vid
                LEFT JOIN desk.jobs j ON o.active=1 AND j.scope=? AND j.owner=? AND j.run=o.id AND j.id=o.job
                WHERE o.scope=? ORDER BY o.rowid DESC LIMIT ?""", (scope_key(scope), who, scope, MAX_ORDERS))
            # Acquire the private and attached database read locks in writer order
            # before the roster query touches Desk alone.
            members = self._access(db, scope)
            for raw, finding, status in rows:
                order = json.loads(raw)
                if order['owner'] != who:
                    continue
                if order['state'] not in ENDED:
                    if not finding:
                        raise AppError('未找到关联漏洞记录。', 409)
                    doc = json.loads(finding)
                    expected = 'working' if order['state'] == 'assigned' else 'submitted'
                    if status != expected or (not order['stale'] and self._changed(order, doc)):
                        if members and not write:
                            return None
                        rev = order['rev']
                        self._sync(db, scope, order, doc, now)
                        if members and order['rev'] != rev:
                            if order['state'] == 'cancelled':
                                _ledger(db, scope, order, doc)
                            changes.append((order, rev))
                if compact:
                    # The list only needs searchable fields. Evidence and timelines are fetched on demand.
                    keys = ('id','vid','rev','created','due','minutes','priority','assignee','goal',
                            'owner','job','round','state','stale','closed')
                    brief = {k: order[k] for k in keys}
                    brief['baseline'] = {k: order['baseline'][k] for k in
                                         ('cve','title','asset_id','asset_name','ip','component','version')}
                else:
                    brief = order
                items.append(dict(brief, sla=repair_sla.describe(order, now)))
            if changes:
                _save(db, scope, changes)
                members = self._access(db, scope, True)
            else:
                self.app.intel.check_scope({'scope': scope})
            preferences = self.app.workspace.preferences(db, scope, 'repairs') if compact else {'actor': who}
            return dict(scope=scope, **preferences, team=bool(self.desk.team), members=members,
                        defaults=dict(repair_sla.DEFAULTS), now=now, items=items,
                        stats=repair_sla.summary(items, now))

    def dashboard(self, *, compact=False):
        scope = self.app.intel.scope()
        # An unchanged dashboard needs no writer lock or per-order job queries.
        return self._board(scope, False, compact) or self._board(scope, True, compact)

    def tick(self, scope):
        from . import repair_desk, repair_sla
        now = int(time.time())
        if scope != self.app.intel.scope() or not self.app.watch.scheduler_allowed():
            return
        with self.app.storage.connect() as db:
            if not db.execute('SELECT 1 FROM inc_repair_orders WHERE scope=? AND notice_at<=? LIMIT 1',
                              (scope, now)).fetchone():
                return
        with self.desk.connect(True) as db:
            if not self._access(db, scope):
                return
            rows = db.execute("""SELECT doc FROM inc_repair_orders WHERE scope=? AND notice_at<=?
                                 ORDER BY notice_at,id LIMIT ?""", (scope, now, NOTICE_LIMIT)).fetchall()
            for raw, in rows:
                order = json.loads(raw)
                if order['owner'] != self.desk.actor:
                    continue
                stage = repair_sla.due_notice(order, now)
                if stage:
                    repair_desk.notify(self.desk, db, scope, order, stage)
                    order['notified'].append(stage)
                    _store(db, scope, order)
