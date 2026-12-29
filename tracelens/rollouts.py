"""Workspace-private, simulated change plans. No target connection or real repair write."""
from contextlib import contextmanager
import json
import time
import uuid

from . import fix_outcomes, fix_planner, rollout, rollout_approval
from .demo import DEMO_SOURCE
from .desk import denied
from .memory_index import pack
from .models import number
from .repairs import _required
from .tdp import AppError
from .vuln_links import canonical_asset_id
from .vulns import check_id

SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_rollout_runs (
    scope TEXT, id TEXT, live INTEGER NOT NULL, doc TEXT NOT NULL, PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS rollout_live ON inc_rollout_runs(scope,live);
CREATE TABLE IF NOT EXISTS inc_rollout_templates (
    scope TEXT, id TEXT, doc TEXT NOT NULL, PRIMARY KEY(scope,id));
"""
LIVE = rollout.LIVE
CONTROL = ('investigate', 'automate')
ACTIONS = ('step', 'pause', 'resume', 'reconcile', 'cancel')
MAX_SELECTION = 50
MAX_TEMPLATES = 50
MAX_RUNS = 500
WINDOW = 30 * 86400


def selection(body):
    vids = body.get('vids')
    if not isinstance(vids, list) or not 1 <= len(vids) <= MAX_SELECTION:
        raise AppError('请选择 1–50 条漏洞记录。')
    keys = [check_id(vid) for vid in vids]
    if len(set(keys)) != len(keys):
        raise AppError('不能重复选择同一条漏洞记录。')
    return keys


def _rows(db, scope, actor, live_only=False):
    sql = 'SELECT doc FROM inc_rollout_runs WHERE scope=?'
    if live_only:
        sql += ' AND live=1'
    return [r for raw, in db.execute(sql + ' ORDER BY rowid DESC', (scope,))
            if (r := json.loads(raw))['owner'] == actor]


def _write(db, scope, run):
    db.execute('INSERT OR REPLACE INTO inc_rollout_runs VALUES(?,?,?,?)',
               (scope, run['id'], int(run['state'] in LIVE), pack(run)))


def _templates(db, scope):
    return [dict(json.loads(raw), id=key) for key, raw in db.execute(
        'SELECT id,doc FROM inc_rollout_templates WHERE scope=? ORDER BY rowid DESC', (scope,))]


class Rollouts:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _can(self, db, *rights):
        desk = self.desk
        info = desk.info(db)
        if 'auditor' in info['roles']:
            return False
        return not desk.team or (('automate' not in rights or info['lead'])
                                 and desk.team.identity.permits(desk.actor, *rights))

    def _authorize(self, db, scope, rights):
        self.app.vulns.check(scope, *rights)
        if rights and not self._can(db, *rights):
            denied()

    def _inputs(self, db, scope, vids):
        # Resolve evidence and linked incidents once per selection. The selected
        # revisions, version evidence and risks always come from the private ledger.
        rows, blocked = {}, {}
        for start in range(0, len(vids), 300):
            batch = vids[start:start+300]
            marks = ','.join('?' for _ in batch)
            args = (scope, *batch)
            for vid, raw in db.execute('SELECT id,doc FROM inc_vulns WHERE scope=? AND id IN (' + marks + ')', args):
                doc = json.loads(raw)
                # An inconsistent live record cannot stand in for a missing
                # selection in the combined lookup.
                if doc['row'].get('id') != vid:
                    continue
                rows[vid] = doc['row']
                if doc.get('needs_review') or doc.get('conflicting') or doc.get('conflict'):
                    blocked[vid] = '资产身份冲突，请核对报告。'
            for table, condition, reason in (
                    ('inc_repair_orders', 'active=1', '已有未结整改工单，请在原工单跟进。'),
                    ('inc_exceptions', 'active IS NOT NULL', '已有待审或生效的例外，请先核对例外台账。')):
                sql = f'SELECT vid FROM {table} WHERE scope=? AND {condition} AND vid IN ({marks})'
                for vid, in db.execute(sql, args):
                    blocked[vid] = reason
        items = self.app.vulns.items(scope, [rows[v] for v in vids if v in rows])
        return {i['id']: i for i in items}, blocked

    def _plan(self, db, scope, body, runs):
        vids = selection(body)
        items, blocked = self._sync(db, scope, runs, int(time.time()), vids)
        if any(vid not in items for vid in vids):
            raise AppError('部分漏洞记录不存在，请重新选择。', 404)
        occupied = {canonical_asset_id(i['asset_id']) for r in runs if r['state'] in LIVE
                    for i in r['plan']['items'] if i['eligible']}
        for vid in vids:
            if canonical_asset_id(items[vid]['asset_id']) in occupied:
                blocked[vid] = '同一资产已有未结束的模拟计划。'
        return fix_planner.build_plan([items[v] for v in vids], blocked, body.get('template'))

    def _sync(self, db, scope, runs, now, selected=()):
        # Resolve the current selection and live candidates in one pass. Only
        # originally eligible rows can affect an existing plan's validity.
        vids = {v for r in runs if r['state'] in LIVE for v in r['plan']['eligible']}
        vids.update(selected)
        if not vids:
            return {}, {}
        items, blocked = self._inputs(db, scope, sorted(vids))
        for index, run in enumerate(runs):
            if run['state'] not in LIVE:
                continue
            stale = any(i['vid'] in blocked or i['vid'] not in items
                        or items[i['vid']]['basis'] != i['basis']
                        or items[i['vid']]['rev'] != i['rev']
                        for i in run['plan']['items'] if i['eligible'])
            decision = rollout_approval.decision(self.desk, db, scope, run)
            changed = rollout.sync(run, decision, now, stale=stale)
            if changed['rev'] != run['rev']:
                if changed['state'] in ('invalidated', 'expired'):
                    rollout_approval.invalidate(self.desk, db, scope, run, '审批依据或变更窗口已失效。')
                _write(db, scope, changed)
                runs[index] = changed
        return items, blocked

    @contextmanager
    def _dashboard_rows(self, scope, actor):
        with self.desk.connect() as db:
            can_manage = self._can(db, *CONTROL)
            # Check the live index first to avoid reading a long history twice.
            if not can_manage or not db.execute(
                    'SELECT 1 FROM inc_rollout_runs WHERE scope=? AND live=1 LIMIT 1', (scope,)).fetchone():
                runs = _rows(db, scope, actor)
                # A live plan may have appeared between reads under READ COMMITTED.
                if not can_manage or not any(r['state'] in LIVE for r in runs):
                    yield db, runs, can_manage
                    return
        # Never upgrade a read snapshot. Recheck rights and reload under the
        # same writer lock used for approval, expiry and cancellation.
        with self.desk.connect(True) as db:
            self.app.vulns.check(scope)
            can_manage = self._can(db, *CONTROL)
            yield db, _rows(db, scope, actor), can_manage

    def dashboard(self):
        scope = self.app.intel.scope()
        self.app.vulns.check(scope)
        self.app.governance.refresh(scope)
        actor = self.desk.actor
        with self._dashboard_rows(scope, actor) as (db, runs, can_manage):
            can_export = self._can(db, 'export')
            now = int(time.time())
            if can_manage:
                self._sync(db, scope, runs, now)
            reviewers = rollout_approval.members(self.desk, db) if can_manage else []
            templates = _templates(db, scope)
            self._authorize(db, scope, CONTROL if can_manage else ())
            if actor != self.desk.actor:
                denied()
        return dict(scope=scope, demo=scope == DEMO_SOURCE, actor=actor, team=bool(self.desk.team),
                    now=now, can_manage=can_manage, can_export=can_export, reviewers=reviewers,
                    templates=templates, runs=runs, metrics=fix_outcomes.metrics(runs, now))

    def _template(self, db, scope, action, body):
        saved = _templates(db, scope)
        if action == 'remove_template':
            key = check_id(body.get('id'))
            if not any(t['id'] == key for t in saved):
                raise AppError('模板已删除或不存在。', 404)
            db.execute('DELETE FROM inc_rollout_templates WHERE scope=? AND id=?', (scope, key))
            return dict(ok=True)
        spec = fix_planner.validate_template(body.get('template'))
        if len(saved) >= MAX_TEMPLATES:
            raise AppError('模板数量达到上限，请先移除不需要的模板。', 409)
        if any(t['name'].casefold() == spec['name'].casefold() for t in saved):
            raise AppError('已存在同名模板，请更换名称。', 409)
        key = uuid.uuid4().hex
        db.execute('INSERT INTO inc_rollout_templates VALUES(?,?,?)', (scope, key, pack(spec)))
        return dict(spec, id=key)

    def _create(self, db, scope, body, plan, now):
        if body.get('confirm') is not True or body.get('digest') != plan['digest']:
            raise AppError('请重新预览并确认模拟范围和变更依据。', 409)
        if not plan['eligible']:
            raise AppError('没有满足预检条件的记录。', 409)
        if db.execute('SELECT count(*) FROM inc_rollout_runs WHERE scope=?', (scope,)).fetchone()[0] >= MAX_RUNS:
            raise AppError('模拟计划数达到上限。', 409)
        starts = number(body.get('starts'), now - 86400, now + WINDOW)
        ends = number(body.get('ends'), max(starts, now) + 1, now + WINDOW)
        reviewers = body.get('reviewers')
        if (not isinstance(reviewers, list) or not reviewers or
                any(not isinstance(v, str) or not v for v in reviewers) or
                len(set(reviewers)) != len(reviewers)):
            raise AppError('请选择审批人，不能重复。')
        values = dict(name=_required(body.get('name'), 80, '计划名称'), starts=starts,
                      ends=ends, reviewers=reviewers)
        run = rollout.new_run(plan, self.desk.actor, now, values)
        run['job'] = rollout_approval.submit(self.desk, db, scope, run)['id']
        _write(db, scope, run)
        return run

    def dispatch(self, action, body):
        if not isinstance(body, dict):
            raise AppError('模拟整改参数无效。')
        if action not in (*ACTIONS, 'preview', 'create', 'export', 'save_template', 'remove_template'):
            raise AppError('未知模拟整改操作。', 404)
        scope = self.app.intel.check_scope(body)
        rights = ('export',) if action == 'export' else CONTROL
        self.app.vulns.check(scope, *rights)
        self.app.governance.refresh(scope)
        with self.desk.connect(True) as db:
            self._authorize(db, scope, rights)
            if action in ('save_template', 'remove_template'):
                result = self._template(db, scope, action, body)
            elif action in ('preview', 'create'):
                runs = _rows(db, scope, self.desk.actor, True)
                plan = self._plan(db, scope, body, runs)
                result = plan if action == 'preview' else self._create(db, scope, body, plan, int(time.time()))
            else:
                key = check_id(body.get('id'))
                raw = db.execute('SELECT doc FROM inc_rollout_runs WHERE scope=? AND id=?',
                                 (scope, key)).fetchone()
                if not raw or (run := json.loads(raw[0]))['owner'] != self.desk.actor:
                    raise AppError('未找到模拟整改计划。', 404)
                current = [run]
                if self._can(db, *CONTROL):
                    self._sync(db, scope, current, int(time.time()))
                run = current[0]
                if type(body.get('rev')) is not int or body['rev'] != run['rev']:
                    # Commit a just-observed expiry or withdrawal before reporting conflict.
                    result = None
                elif action == 'export':
                    result = dict(markdown=fix_outcomes.markdown(run))
                else:
                    values = {k: body[k] for k in ('note', 'scenario') if k in body}
                    result = rollout.advance(run, action, values, self.desk.actor, int(time.time()))
                    if result['state'] == 'cancelled':
                        rollout_approval.invalidate(self.desk, db, scope, run, '发起人已取消本次模拟。')
                    _write(db, scope, result)
            self._authorize(db, scope, rights)
        if result is None:
            raise AppError('计划、审批或依据已经变化，请刷新后核对。', 409)
        return result
