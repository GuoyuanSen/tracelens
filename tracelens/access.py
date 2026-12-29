"""Private access reviews against the current directory. Never change IAM."""
import json
from typing import NamedTuple

from . import access_inventory, access_risk
from .demo import DEMO_SOURCE
from .desk import denied, now
from .incidents import checked_key
from .memory_index import pack
from .repair_verify import _present, _seconds
from .repairs import _required
from .tdp import AppError
from .vuln_store import _text

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_access_reviews(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
ACTIONS = {
    'assign': {'scope', 'id', 'rev', 'basis', 'responsible', 'due', 'note'},
    'review': {'scope', 'id', 'rev', 'basis', 'decision', 'note'},
    'export': {'scope'},
}
ACCOUNT = ('id', 'name', 'roles', 'unit', 'profile', 'capabilities', 'enabled', 'admin', 'synthetic', 'basis')
CHANGED = '成员权限或治理记录已变化，请刷新后重新核对。'
MISSING = '当前工作区未找到该成员。'


class _Viewer(NamedTuple):
    actor: str
    tenant: str
    team: bool
    admin: bool

    def owns(self, doc, key):
        return doc['owner'] == self.actor and doc['tenant'] == self.tenant and doc['id'] == key


def _viewer(app):
    actor, team = app.desk.actor, app.desk.team
    space = getattr(team, 'space', None)
    if (getattr(app.storage, 'account', actor) != actor
            or getattr(app.storage, 'space', None) is not space):
        denied()
    if not team:
        return _Viewer(actor, '', False, False)
    admin = actor in team.review_admins and (not space or actor in space.admins)
    return _Viewer(actor, space.slug if space else team.identity.org_id, True, admin)


def _accounts(app, scope, viewer):
    demo = scope == DEMO_SOURCE
    for raw in access_inventory.collect(app, scope):
        if raw['synthetic'] is not demo:
            raise AppError(CHANGED, 409)
        if demo or viewer.admin or raw['name'] == viewer.actor:
            yield raw


def _item(raw, history, at):
    assignment = next((e for e in reversed(history) if e['action'] == 'assign'), {})
    review = next((e for e in reversed(history) if e['action'] == 'review'), None)
    state, decision = 'pending', 'pending'
    # A new assignment starts the next review. It cannot renew a stale decision.
    if review and review['basis'] != raw['basis']:
        state = 'stale'
    elif review and history[-1]['action'] == 'review':
        state, decision = 'reviewed', review['decision']
    item = {k: raw[k] for k in ACCOUNT}
    return dict(item, rating=access_risk.assess(raw, at), rev=len(history),
                responsible=assignment.get('responsible', ''), due=assignment.get('due', 0),
                decision=decision, review_state=state,
                history=[{k: e[k] for k in ('at', 'actor', 'action', 'note')} for e in history])


def _event(action, body, viewer, raw, at):
    event = dict(at=at, actor=viewer.actor, action=action, basis=raw['basis'])
    if action == 'assign':
        responsible = _required(body.get('responsible'), 128, '复核负责人')
        if not _present(responsible):
            raise AppError('请填写明确的复核负责人。')
        due = _seconds(body.get('due'))
        if due <= at:
            raise AppError('请设置未来的复核期限，时间单位为秒。')
        return dict(event, responsible=responsible, due=due,
                    note=_text(body.get('note', ''), 1000, '分派说明', True))
    if viewer.team and not raw['synthetic'] and raw['name'] == viewer.actor:
        raise AppError('不能复核自己的权限，请由其他管理员独立复核。', 403)
    decision = body.get('decision')
    if decision not in ('retain', 'reduce', 'revoke'):
        raise AppError('请选择保留、缩减或撤销权限的建议。')
    note = _required(body.get('note'), 1000, '复核意见', True)
    if not viewer.team and not raw['synthetic']:
        note = '【Local 单人自查，未经独立复核】' + note
    return dict(event, decision=decision, note=note)


class Access:
    def __init__(self, app):
        self.app = app
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _check(self, scope, viewer, *rights):
        self.app.intel.check_scope({'scope': scope})
        self.app.vulns.check(scope, *rights)
        if viewer != _viewer(self.app) or ('investigate' in rights and viewer.team and not viewer.admin):
            denied()

    def _can(self, scope, viewer, right):
        try:
            self._check(scope, viewer, right)
        except AppError as exc:
            if exc.status != 403:
                raise
            return False
        return True

    def _items(self, db, scope, viewer, at):
        histories = {}
        if not viewer.team or viewer.admin:
            for key, data in db.execute('SELECT id,doc FROM inc_access_reviews WHERE scope=?', (scope,)):
                doc = json.loads(data)
                if viewer.owns(doc, key):
                    histories[key] = doc['history']
        return [_item(raw, histories.get(raw['id'], []), at)
                for raw in _accounts(self.app, scope, viewer)]

    def dashboard(self):
        scope, viewer = self.app.intel.scope(), _viewer(self.app)
        self._check(scope, viewer)
        with self.app.desk.connect() as db:
            at = now()
            items = self._items(db, scope, viewer, at)
            metrics = access_risk.metrics(items, at)
            can_manage = self._can(scope, viewer, 'investigate')
            can_export = self._can(scope, viewer, 'export')
            self._check(scope, viewer)
        return dict(scope=scope, actor=viewer.actor, team=viewer.team, demo=scope == DEMO_SOURCE,
                    now=at, can_manage=can_manage, can_export=can_export, items=items, metrics=metrics)

    def _edit(self, db, scope, viewer, action, body):
        key = checked_key(body.get('id'))
        # Desk's write transaction covers the private ledger and membership changes.
        raw = next((r for r in _accounts(self.app, scope, viewer) if r['id'] == key), None)
        if not raw:
            raise AppError(MISSING, 404)
        row = db.execute('SELECT doc FROM inc_access_reviews WHERE scope=? AND id=?', (scope, key)).fetchone()
        doc = json.loads(row[0]) if row else dict(owner=viewer.actor, tenant=viewer.tenant, id=key, history=[])
        if not viewer.owns(doc, key):
            raise AppError(MISSING, 404)
        history = doc['history']
        if (type(body.get('rev')) is not int or body['rev'] != len(history)
                or body.get('basis') != raw['basis']):
            raise AppError(CHANGED, 409)
        at = now()
        history.append(_event(action, body, viewer, raw, at))
        item = _item(raw, history, at)
        self._check(scope, viewer, 'investigate')
        if row:
            saved = db.execute('UPDATE inc_access_reviews SET doc=? WHERE scope=? AND id=? AND doc=?',
                               (pack(doc), scope, key, row[0]))
        else:
            saved = db.execute('INSERT OR IGNORE INTO inc_access_reviews VALUES(?,?,?)',
                               (scope, key, pack(doc)))
        if saved.rowcount != 1:
            raise AppError(CHANGED, 409)
        return item

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知权限治理操作。', 404)
        if not isinstance(body, dict) or set(body) - ACTIONS[action]:
            raise AppError('权限治理参数无效。')
        scope, viewer = self.app.intel.check_scope(body), _viewer(self.app)
        write = action != 'export'
        self._check(scope, viewer, 'investigate' if write else 'export')
        with self.app.desk.connect(write) as db:
            if write:
                return self._edit(db, scope, viewer, action, body)
            at = now()
            report = access_risk.markdown(self._items(db, scope, viewer, at), at)
            self._check(scope, viewer, 'export')
            return dict(markdown=report)
