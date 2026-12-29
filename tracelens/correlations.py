"""Private reviews of current cross-platform evidence. Never modify source records."""
import json
from typing import NamedTuple

from .demo import DEMO_SOURCE
from .desk import denied, now
from .incidents import checked_key
from .memory_index import pack
from .repairs import _required
from .tdp import AppError
from .triage import fingerprint

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_correlation_reviews(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
STATES = {'confirm': 'confirmed', 'dismiss': 'dismissed', 'reopen': 'pending'}
FIELDS = {'scope', 'id', 'rev', 'basis', 'note', 'confirm'}
CHANGED = '关联依据或复核记录已变化，请刷新后重新核对。'
MISSING = '当前工作区未找到该关联。'


class _Workspace(NamedTuple):
    scope: str
    actor: str
    tenant: str
    org: str

    def binding(self, key):
        return fingerprint([self, key])


def _workspace(app, scope):
    if not isinstance(scope, str) or not 0 < len(scope) <= 2048 or not scope.isprintable():
        raise AppError('请核对当前工作区的数据来源。', 409)
    actor, team = app.desk.actor, app.desk.team
    space = getattr(app.storage, 'space', None)
    if (app.desk.store is not app.storage or actor != app.vulns.store.actor
            or getattr(app.storage, 'account', actor) != actor
            or space is not getattr(team, 'space', None)
            or (space and (not space.active or space.team is not team or space.slug == 'platform'))):
        denied()
    return _Workspace(scope, actor, space.slug if space else '', team.identity.org_id if team else '')


def _groups(app, workspace):
    from . import correlation_engine, correlation_inputs
    facts = correlation_inputs.collect(app, workspace.scope)
    groups = {}
    for group in correlation_engine.correlate(facts):
        key = checked_key(group['id'])
        if key in groups or type(group['conflict']) is not bool:
            raise AppError(CHANGED, 409)
        # Identical evidence (notably training data) may exist in two accounts.
        # Bind the client snapshot to this workspace as well as the evidence.
        basis = fingerprint([workspace.binding(key), checked_key(group['basis'], 64), group['conflict']])
        groups[key] = dict(group, basis=basis)
    return groups


def _history(raw, workspace, key):
    try:
        doc = json.loads(raw)
        if doc['binding'] != workspace.binding(key):
            return None
        history = doc['history']
        if (isinstance(history, list) and history and
                all(e['actor'] == workspace.actor and e['action'] in STATES
                    and type(e['at']) is int and isinstance(e['note'], str)
                    and isinstance(e['basis'], str) for e in history)):
            return history
    except (ValueError, TypeError, KeyError, RecursionError):
        pass
    raise AppError('关联复核记录无效，请核对本地台账。', 409)


def _state(group, history):
    if not history or history[-1]['action'] == 'reopen':
        return 'pending'
    if history[-1]['basis'] != group['basis']:
        return 'stale'
    return STATES[history[-1]['action']]


def _item(group, history):
    return dict(group, rev=len(history), state=_state(group, history),
                history=[{k: e[k] for k in ('at', 'actor', 'action', 'note')} for e in history])


def _items(db, workspace, groups):
    # Historical groups can disappear from the current evidence window.
    # Only read reviews for the groups still visible, in bounded SQL batches.
    keys, histories = list(groups), {}
    for start in range(0, len(keys), 300):
        batch = keys[start:start + 300]
        marks = ','.join('?' for _ in batch)
        sql = f'SELECT id,doc FROM inc_correlation_reviews WHERE scope=? AND id IN ({marks})'
        for key, raw in db.execute(sql, (workspace.scope, *batch)):
            histories[key] = _history(raw, workspace, key) or []
    return [_item(group, histories.get(key, [])) for key, group in groups.items()]


def _edit(db, workspace, group, action, rev, note):
    key = group['id']
    row = db.execute('SELECT doc FROM inc_correlation_reviews WHERE scope=? AND id=?',
                     (workspace.scope, key)).fetchone()
    history = _history(row[0], workspace, key) if row else []
    if history is None:
        raise AppError(MISSING, 404)
    if rev != len(history):
        raise AppError(CHANGED, 409)
    pending = _state(group, history) == 'pending'
    if action == 'reopen' and pending:
        raise AppError('该关联已在等待复核。', 409)
    if action != 'reopen' and not pending:
        raise AppError('请先重新打开该关联，再按当前依据复核。', 409)
    if action == 'confirm' and group['conflict']:
        raise AppError('证据存在冲突，不能确认关联。', 409)

    history.append(dict(at=now(), actor=workspace.actor, action=action, note=note, basis=group['basis']))
    data = pack(dict(binding=workspace.binding(key), history=history))
    if row:
        saved = db.execute('UPDATE inc_correlation_reviews SET doc=? WHERE scope=? AND id=? AND doc=?',
                           (data, workspace.scope, key, row[0]))
    else:
        saved = db.execute('INSERT OR IGNORE INTO inc_correlation_reviews VALUES(?,?,?)',
                           (workspace.scope, key, data))
    if saved.rowcount != 1:
        raise AppError(CHANGED, 409)
    return _item(group, history)


class Correlations:
    def __init__(self, app):
        self.app = app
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
        from . import correlation_engine
        workspace = _workspace(self.app, self.app.intel.scope())
        self._check(workspace)
        with self.app.storage.lock, self.app.desk.connect() as db:
            at = now()
            items = _items(db, workspace, _groups(self.app, workspace))
            metrics = correlation_engine.metrics(items, at)
            can_manage = self._can(workspace, 'investigate')
            can_export = self._can(workspace, 'export')
            self._check(workspace)
        return dict(scope=workspace.scope, actor=workspace.actor, team=bool(self.app.desk.team),
                    demo=workspace.scope == DEMO_SOURCE, now=at, can_manage=can_manage,
                    can_export=can_export, items=items, metrics=metrics)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in (*STATES, 'export'):
            raise AppError('未知关联复核操作。', 404)
        write = action != 'export'
        if not isinstance(body, dict) or body.keys() - (FIELDS if write else {'scope'}):
            raise AppError('关联复核参数无效。')
        workspace = _workspace(self.app, self.app.intel.check_scope(body))
        right = 'investigate' if write else 'export'
        self._check(workspace, right)
        if write:
            if body.get('confirm') is not True:
                raise AppError('请明确确认本次复核操作。')
            key = checked_key(body.get('id'))
            rev, basis = body.get('rev'), body.get('basis')
            if (type(rev) is not int or not 0 <= rev < 2**53 - 1
                    or not isinstance(basis, str) or len(basis) != 64):
                raise AppError(CHANGED, 409)
            note = _required(body.get('note'), 1000, '复核意见', True)

        # Follow the lock order used by source selection and incident writes.
        # Desk acquires BEGIN IMMEDIATE before we collect the current facts.
        # Losing the source or authorization before commit rolls back the edit.
        with self.app.storage.lock, self.app.desk.connect(write) as db:
            self._check(workspace, right)
            groups = _groups(self.app, workspace)
            if write:
                if key not in groups:
                    raise AppError(MISSING, 404)
                if basis != groups[key]['basis']:
                    raise AppError(CHANGED, 409)
                result = _edit(db, workspace, groups[key], action, rev, note)
            else:
                from . import correlation_engine
                result = dict(markdown=correlation_engine.markdown(_items(db, workspace, groups), now()))
            self._check(workspace, right)
            return result
