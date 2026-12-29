"""Personal runs of local analysts against a pinned, existing evidence snapshot."""
from copy import deepcopy
import json

from . import orchestration_source, orchestration_steps
from .analysts import SPECIALISTS
from .demo import DEMO_SOURCE
from .desk import denied, now
from .incidents import checked_key, uid
from .memory_index import pack
from .repairs import _required
from .tdp import AppError
from .vuln_store import _text

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_orchestrations(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
CONTROL = ('investigate', 'automate')
TRANSITIONS = {
    'start': ('draft',),
    'next': ('running',),
    'pause': ('running',),
    'resume': ('paused',),
    'cancel': ('draft', 'running', 'paused'),
}
FIELDS = {
    'create': {'scope', 'name', 'source_id', 'basis', 'roles', 'confirm'},
    'export': {'scope', 'id', 'rev'},
    **dict.fromkeys(TRANSITIONS, {'scope', 'id', 'rev', 'confirm', 'note'}),
}
MAX_RUNS = 500
MAX_PAUSES = 100
CHANGED = '编排记录已更新，请刷新后重试。'
STALE = '证据快照已变化或不再可用，请核对来源并新建编排。'


def _roles(roles):
    if (not isinstance(roles, list) or not 1 <= len(roles) <= len(SPECIALISTS)
            or any(not isinstance(role, str) or role not in SPECIALISTS for role in roles)
            or len(set(roles)) != len(roles)):
        raise AppError('请选择 1 至 4 个不同的分析角色，交叉复核将自动追加。')
    return [*roles, 'review']


def _record(run, state, action, note=''):
    at = now()
    if action == 'create':
        run['created'] = at
    run.update(state=state, updated=at, rev=run['rev'] + 1)
    run['history'].append(dict(at=at, actor=run['owner'], action=action, note=note))
    return run


def _load(db, scope, actor, body):
    key = checked_key(body.get('id'))
    row = db.execute('SELECT doc FROM inc_orchestrations WHERE scope=? AND id=?', (scope, key)).fetchone()
    run = json.loads(row[0]) if row else None
    if not run or run['owner'] != actor or run['id'] != key:
        raise AppError('未找到编排记录。', 404)
    if type(body.get('rev')) is not int or body['rev'] < 1 or body['rev'] != run['rev']:
        raise AppError(CHANGED, 409)
    return run, row[0]


def _save(db, scope, run, prior):
    if prior is None:
        result = db.execute('INSERT OR IGNORE INTO inc_orchestrations VALUES(?,?,?)',
                            (scope, run['id'], pack(run)))
    else:
        result = db.execute('UPDATE inc_orchestrations SET doc=? WHERE scope=? AND id=? AND doc=?',
                            (pack(run), scope, run['id'], prior))
    if result.rowcount != 1:
        raise AppError(CHANGED, 409)


class Orchestration:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _check(self, scope, actor, *rights):
        self.app.intel.check_scope({'scope': scope})
        self.app.vulns.check(scope, *rights)
        if actor != self.desk.actor:
            denied()

    def _can(self, scope, *rights):
        try:
            self.app.vulns.check(scope, *rights)
            return True
        except AppError as exc:
            if exc.status != 403:
                raise
            return False

    def dashboard(self):
        scope, actor = self.app.intel.scope(), self.desk.actor
        self._check(scope, actor)
        sources = orchestration_source.list_sources(self.app, scope)
        with self.app.storage.connect() as db:
            rows = db.execute('SELECT doc FROM inc_orchestrations WHERE scope=? ORDER BY rowid DESC', (scope,))
            runs = [run for raw, in rows if (run := json.loads(raw))['owner'] == actor]
        at = now()
        board = dict(scope=scope, actor=actor, team=bool(self.desk.team), demo=scope == DEMO_SOURCE,
                     now=at, can_manage=self._can(scope, *CONTROL), can_export=self._can(scope, 'export'),
                     sources=sources, roles=orchestration_steps.catalog(), runs=runs,
                     metrics=orchestration_steps.metrics(runs, at))
        self._check(scope, actor)
        return board

    def _create(self, db, scope, actor, body):
        name = _required(body.get('name'), 80, '编排名称')
        roles = _roles(body.get('roles'))
        key = checked_key(body.get('source_id'))
        basis = checked_key(body.get('basis'), 64)
        if db.execute('SELECT count(*) FROM inc_orchestrations WHERE scope=?', (scope,)).fetchone()[0] >= MAX_RUNS:
            raise AppError('当前来源的编排记录数已达到上限。', 409)
        source = orchestration_source.read_source(self.app, scope, key)
        if not source or source['id'] != key or source['basis'] != basis:
            raise AppError(STALE, 409)
        run = dict(id=uid(), rev=0, owner=actor, name=name, source_id=key, basis=basis,
                   roles=roles, results=[], history=[])
        return _record(run, 'draft', 'create')

    def _current(self, scope, run):
        try:
            source = orchestration_source.read_source(self.app, scope, run['source_id'])
        except AppError as exc:
            # A missing/expired snapshot ends this run. Access failures and
            # transient errors must roll back instead of invalidating evidence.
            if exc.status not in (404, 409, 410):
                raise
            return None
        if source and source['id'] == run['source_id'] and source['basis'] == run['basis']:
            return source
        return None

    def _advance(self, scope, run, action, body):
        note = _text(body.get('note', ''), 500, '操作说明', True)
        if run['state'] not in TRANSITIONS[action]:
            raise AppError('当前编排状态不支持此操作，请刷新后核对。', 409)
        if action == 'cancel':
            return _record(run, 'cancelled', action, note)
        if action == 'pause':
            # Bound the replay without dropping history or blocking completion.
            if sum(h['action'] == 'pause' for h in run['history']) >= MAX_PAUSES:
                raise AppError('暂停次数已达到上限，请继续完成或取消编排。', 409)
            return _record(run, 'paused', action, note)

        source = self._current(scope, run)
        if source is None:
            return _record(run, 'stale', 'stale', STALE)
        if action in ('start', 'resume'):
            return _record(run, 'running', action, note)

        previous = run['results']
        role = run['roles'][len(previous)]
        result = orchestration_steps.execute(role, source, deepcopy(previous))
        if (not isinstance(result, dict) or result.get('role') != role
                or not isinstance(result.get('summary'), str) or not isinstance(result.get('gaps'), list)
                or not isinstance(result.get('findings'), list)
                or any(not isinstance(item, dict) or not isinstance(item.get('refs'), list)
                       for item in result['findings'])):
            raise AppError('分析结果与当前编排步骤不符。', 409)
        # A concurrent snapshot replacement must never contribute a mixed result.
        if self._current(scope, run) is None:
            return _record(run, 'stale', 'stale', STALE)
        previous.append(result)
        return _record(run, 'completed' if role == 'review' else 'running', action, note)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in FIELDS:
            raise AppError('未知编排操作。', 404)
        if not isinstance(body, dict) or body.keys() - FIELDS[action]:
            raise AppError('编排参数无效。')
        scope, actor = self.app.intel.check_scope(body), self.desk.actor
        write = action != 'export'
        if write and body.get('confirm') is not True:
            raise AppError('请核对授权范围并明确确认本次操作。')
        rights = CONTROL if write else ('export',)
        with self.desk.connect(write) as db:
            self._check(scope, actor, *rights)
            prior = None
            if action == 'create':
                result = self._create(db, scope, actor, body)
            else:
                run, prior = _load(db, scope, actor, body)
                if write:
                    result = self._advance(scope, run, action, body)
                else:
                    result = dict(markdown=orchestration_steps.markdown(run, now()))
            self._check(scope, actor, *rights)
            if write:
                _save(db, scope, result, prior)
        return result
