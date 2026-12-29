"""Private governance of supplied offline cloud and container snapshots."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import threading
from typing import NamedTuple

from . import cloud_import, cloud_posture
from .demo import DEMO_SOURCE
from .desk import denied, now
from .incidents import checked_key
from .memory_index import pack
from .repair_verify import _present, _seconds
from .repairs import _required
from .tdp import AppError
from .triage import fingerprint
from .vuln_store import _text

SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_cloud_resources(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS inc_cloud_reviews(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));
"""
ACTIONS = {
    'preview': {'scope', 'content'},
    'import': {'scope', 'content', 'digest', 'confirm'},
    'demo': {'scope', 'confirm'},
    'assign': {'scope', 'id', 'rev', 'basis', 'responsible', 'due', 'note'},
    'review': {'scope', 'id', 'rev', 'basis', 'note'},
    'export': {'scope'},
}
CHANGED = '资源快照或复核记录已变化，请刷新后重新核对。'
MAX_RESOURCES = 5000
PREVIEW_TTL = 300


class _Workspace(NamedTuple):
    scope: str
    actor: str
    tenant: str

    def binding(self, key):
        return fingerprint([self.scope, self.actor, self.tenant, key])


def _workspace(app, scope):
    actor, team = app.desk.actor, app.desk.team
    space = getattr(team, 'space', None)
    if (getattr(app.storage, 'account', actor) != actor
            or getattr(app.storage, 'space', None) is not space):
        denied()
    tenant = (space.slug if space else team.identity.org_id) if team else ''
    return _Workspace(scope, actor, tenant)


class _Entry(NamedTuple):
    row: dict
    imports: list
    edits: list

    @property
    def rev(self):
        return len(self.imports) + len(self.edits)

    def item(self, at):
        assignment = next((e for e in reversed(self.edits) if e['action'] == 'assign'), {})
        review = next((e for e in reversed(self.edits) if e['action'] == 'review'), None)
        state = 'pending'
        if review and review['basis'] != self.row['basis']:
            state = 'stale'
        elif review and self.edits[-1]['action'] == 'review':
            state = 'reviewed'
        # Several actions may share a Unix second. Order the two logs by revision.
        history = sorted(self.imports + self.edits, key=lambda e: e['rev'])
        return dict(self.row, rev=self.rev, rating=cloud_posture.assess(self.row, at),
                    responsible=assignment.get('responsible', ''), due=assignment.get('due', 0),
                    review_state=state,
                    history=[{k: e[k] for k in ('at', 'actor', 'action', 'note')} for e in history])


def _ledger(db, workspace, key=None):
    # One statement gives a consistent view of both tables even at READ COMMITTED.
    sql = """SELECT r.id,r.doc,h.doc FROM inc_cloud_resources r
             LEFT JOIN inc_cloud_reviews h ON h.scope=r.scope AND h.id=r.id
             WHERE r.scope=?"""
    args = (workspace.scope,)
    if key is not None:
        sql += ' AND r.id=?'
        args += (key,)
    ledger = {}
    for key, raw, log in db.execute(sql + ' ORDER BY r.id', args):
        resource, reviews = json.loads(raw), json.loads(log) if log else None
        binding = workspace.binding(key)
        if resource.get('binding') != binding or (reviews and reviews.get('binding') != binding):
            continue
        entry = _Entry(resource['row'], resource['history'], reviews['history'] if reviews else [])
        if (entry.row['id'] != key or not entry.imports
                or entry.imports[-1]['basis'] != entry.row['basis']):
            raise AppError(CHANGED, 409)
        ledger[key] = entry
    return ledger


def _items(db, workspace, at):
    return [entry.item(at) for entry in _ledger(db, workspace).values()]


def _plan(ledger, rows):
    changes = []
    created = 0
    for row in rows:
        prior = ledger.get(row['id'])
        if prior is None:
            created += 1
        elif prior.row == row:
            continue
        elif row['observed'] <= prior.row['observed']:
            raise AppError('观测时间早于已有快照，或同一时刻的记录冲突。请核对整批清单。', 409)
        changes.append(row)
    if len(ledger) + created > MAX_RESOURCES:
        raise AppError(f'当前来源的云与容器清单不能超过 {MAX_RESOURCES} 条。', 409)
    return changes, dict(created=created, updated=len(changes) - created, unchanged=len(rows) - len(changes))


def _save(db, table, workspace, key, doc, create):
    data = pack(dict(doc, binding=workspace.binding(key)))
    # Never replace a row that was absent from this viewer's private snapshot.
    if create:
        result = db.execute(f'INSERT OR IGNORE INTO {table} VALUES(?,?,?)', (workspace.scope, key, data))
    else:
        result = db.execute(f'UPDATE {table} SET doc=? WHERE scope=? AND id=?', (data, workspace.scope, key))
    if result.rowcount != 1:
        raise AppError(CHANGED, 409)


class _Previews:
    """Require an actual preview even if a client can compute the snapshot hash."""

    def __init__(self, storage):
        self.shared = getattr(storage, 'transient', None)
        self.lock = threading.Lock()
        self.pending = {}

    def issue(self, digest, at):
        if self.shared:
            self.shared.put('cloud/' + digest, True, PREVIEW_TTL)
            return
        with self.lock:
            self.pending.pop(digest, None)
            if len(self.pending) >= 64:
                self.pending.pop(next(iter(self.pending)))
            self.pending[digest] = at + PREVIEW_TTL

    def consume(self, digest, at):
        if self.shared:
            return self.shared.get('cloud/' + digest, consume=True) is True
        with self.lock:
            return self.pending.pop(digest, 0) > at


def _observation(row, prior):
    # Keep the evidence behind each review readable after a later import.
    observed = datetime.fromtimestamp(row['observed'], timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    policy = {'pass': '通过', 'fail': '未通过', 'unknown': '未知'}
    parts = [f'观测于 {observed}', '策略' + policy[row['policy']],
             {True: '允许公开访问', False: '非公开访问', None: '公开范围未知'}[row['public']],
             {True: '已加密', False: '未加密', None: '加密状态未知'}[row['encrypted']],
             {True: '有特权', False: '无特权', None: '特权状态未知'}[row['privileged']]]
    if prior and prior.row['owner'] != row['owner']:
        parts.append('快照归属人已变化')
    if prior and prior.row['name'] != row['name']:
        parts.append('资源名称已变化')
    return '，'.join(parts) + '。'


def _ingest(db, workspace, action, body, rows, at, previews):
    ledger = _ledger(db, workspace)
    if action != 'demo':
        # Bind the exact input (including rows outside the sample) and every
        # resource's evidence and revision, including edits on unrelated rows.
        snapshot = [(key, entry.row['basis'], entry.rev) for key, entry in ledger.items()]
        checksum = sha256(body['content'].encode()).hexdigest()
        digest = fingerprint([workspace, checksum, [row['basis'] for row in rows], snapshot])
        if action == 'import' and (body.get('digest') != digest or not previews.consume(digest, at)):
            raise AppError('预览已失效，或清单内容、台账已变化，请重新预览。', 409)
    changes, counts = _plan(ledger, rows)
    if action == 'preview':
        return dict(counts, digest=digest, items=rows[:10])
    for row in changes:
        key = row['id']
        prior = ledger.get(key)
        history = prior.imports if prior else []
        history.append(dict(action='update' if prior else action, rev=prior.rev + 1 if prior else 1,
                            at=at, actor=workspace.actor, basis=row['basis'], observed=row['observed'],
                            note=_observation(row, prior)))
        _save(db, 'inc_cloud_resources', workspace, key, dict(row=row, history=history), prior is None)
    return counts


def _edit(db, workspace, action, body, at):
    key = checked_key(body.get('id'))
    entry = _ledger(db, workspace, key).get(key)
    if not entry:
        raise AppError('当前工作区未找到该资源。', 404)
    if (type(body.get('rev')) is not int or body['rev'] != entry.rev
            or body.get('basis') != entry.row['basis']):
        raise AppError(CHANGED, 409)
    event = dict(action=action, rev=entry.rev + 1, at=at, actor=workspace.actor, basis=entry.row['basis'])
    if action == 'assign':
        responsible = _required(body.get('responsible'), 128, '治理责任人')
        if not _present(responsible):
            raise AppError('请填写明确的治理责任人。')
        due = _seconds(body.get('due'))
        if due <= at:
            raise AppError('请设置未来的复核期限，时间单位为秒。')
        event.update(responsible=responsible, due=due, note=_text(body.get('note', ''), 1000, '分派说明', True))
    else:
        event['note'] = _required(body.get('note'), 1000, '复核意见', True)
    create = not entry.edits
    entry.edits.append(event)
    _save(db, 'inc_cloud_reviews', workspace, key, dict(history=entry.edits), create)
    return entry.item(at)


class Cloud:
    def __init__(self, app):
        self.app = app
        self.previews = _Previews(app.storage)
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _check(self, workspace, *rights):
        self.app.intel.check_scope({'scope': workspace.scope})
        self.app.vulns.check(workspace.scope, *rights)
        if _workspace(self.app, workspace.scope) != workspace:
            denied()

    def _can(self, workspace, right):
        try:
            self._check(workspace, right)
        except AppError as exc:
            if exc.status != 403:
                raise
            return False
        return True

    def dashboard(self):
        workspace = _workspace(self.app, self.app.intel.scope())
        self._check(workspace)
        with self.app.desk.connect() as db:
            at = now()
            items = _items(db, workspace, at)
            metrics = cloud_posture.metrics(items, at)
            can_manage = self._can(workspace, 'investigate')
            can_export = self._can(workspace, 'export')
            self._check(workspace)
        return dict(scope=workspace.scope, actor=workspace.actor, team=bool(self.app.desk.team),
                    demo=workspace.scope == DEMO_SOURCE, now=at, can_manage=can_manage,
                    can_export=can_export, items=items, metrics=metrics)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知云与容器治理操作。', 404)
        if not isinstance(body, dict) or body.keys() - ACTIONS[action]:
            raise AppError('云与容器治理参数无效。')
        scope = self.app.intel.check_scope(body)
        workspace = _workspace(self.app, scope)
        right = 'export' if action == 'export' else 'investigate'
        self._check(workspace, right)
        if action in ('import', 'demo') and body.get('confirm') is not True:
            raise AppError('请明确确认本次导入。')
        if action in ('preview', 'import'):
            if scope == DEMO_SOURCE:
                raise AppError('合成演练只允许载入演练数据。', 403)
            if not isinstance(body.get('content'), str):
                raise AppError('请提供 UTF-8 JSON 数组或 CSV 文本。')
            rows = cloud_import.parse(body['content'])
        elif action == 'demo':
            if scope != DEMO_SOURCE:
                raise AppError('仅在合成演练中可以载入示例。', 403)
            rows = cloud_import.demo(self.app.demo_anchor)

        # Desk uses BEGIN IMMEDIATE for writes, covering both personal tables
        # and membership. Recheck authorization before returning or committing.
        with self.app.desk.connect(action not in ('preview', 'export')) as db:
            self._check(workspace, right)
            at = now()
            if action == 'export':
                items = _items(db, workspace, at)
                result = dict(markdown=cloud_posture.markdown(items, at))
            elif action in ('assign', 'review'):
                result = _edit(db, workspace, action, body, at)
            else:
                result = _ingest(db, workspace, action, body, rows, at, self.previews)
            self._check(workspace, right)
            if action == 'preview':
                self.previews.issue(result['digest'], at)
            return result
