"""Personal, source-bound knowledge cards. Publishing never creates a shared task."""
import json
from typing import NamedTuple

from . import knowledge_cards, knowledge_search
from .demo import DEMO_SOURCE
from .desk import denied, now
from .incidents import checked_key
from .memory_index import pack
from .tdp import AppError
from .triage import fingerprint

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_runbooks(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
CONTENT = {'title', 'category', 'tags', 'situation', 'steps', 'references', 'expires'}
REVIEW = ('submit', 'approve', 'reject', 'retire')
ACTIONS = {
    'create': {'scope', *CONTENT},
    'revise': {'scope', 'id', 'rev', 'note', *CONTENT},
    **dict.fromkeys(REVIEW, {'scope', 'id', 'rev', 'note', 'confirm'}),
    'search': {'scope', 'q'},
    'export': {'scope', 'id', 'rev'},
}
CHANGED = '知识条目已更新，请刷新后重新核对。'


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


def _decode(workspace, key, raw):
    card = json.loads(raw)
    if (card.pop('binding', None) == workspace.binding(key)
            and card.get('owner') == workspace.actor and card.get('id') == key):
        return card
    return None


def _items(db, workspace):
    rows = db.execute('SELECT id,doc FROM inc_runbooks WHERE scope=? ORDER BY rowid DESC', (workspace.scope,))
    return [card for key, raw in rows if (card := _decode(workspace, key, raw)) is not None]


def _load(db, workspace, body):
    key = checked_key(body.get('id'))
    row = db.execute('SELECT doc FROM inc_runbooks WHERE scope=? AND id=?', (workspace.scope, key)).fetchone()
    card = _decode(workspace, key, row[0]) if row else None
    if card is None:
        raise AppError('未找到知识条目。', 404)
    rev = body.get('rev')
    if type(rev) is not int or rev < 1 or rev != card['rev']:
        raise AppError(CHANGED, 409)
    return card, row[0]


def _save(db, workspace, card, prior=None):
    key = checked_key(card['id'])
    data = pack(dict(card, binding=workspace.binding(key)))
    if prior is None:
        result = db.execute('INSERT OR IGNORE INTO inc_runbooks VALUES(?,?,?)', (workspace.scope, key, data))
    else:
        result = db.execute('UPDATE inc_runbooks SET doc=? WHERE scope=? AND id=? AND doc=?',
                            (data, workspace.scope, key, prior))
    if result.rowcount != 1:
        raise AppError(CHANGED, 409)


class Runbooks:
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
        workspace = _workspace(self.app, self.app.intel.scope())
        self._check(workspace)
        with self.app.desk.connect() as db:
            items = _items(db, workspace)
            at = now()
            metrics = knowledge_search.metrics(items, at)
            can_manage = self._can(workspace, 'investigate')
            can_export = self._can(workspace, 'export')
            self._check(workspace)
        return dict(scope=workspace.scope, actor=workspace.actor, team=bool(self.app.desk.team),
                    demo=workspace.scope == DEMO_SOURCE, now=at, can_manage=can_manage,
                    can_export=can_export, items=items, metrics=metrics)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知知识条目操作。', 404)
        if not isinstance(body, dict) or body.keys() - ACTIONS[action]:
            raise AppError('知识条目参数无效。')
        workspace = _workspace(self.app, self.app.intel.check_scope(body))
        right = 'export' if action == 'export' else 'investigate'
        self._check(workspace, right)
        if action in REVIEW and body.get('confirm') is not True:
            raise AppError('请明确确认本次操作。')

        # Desk acquires BEGIN IMMEDIATE before reading the current revision.
        # A late permission or workspace change rolls the entire write back.
        with self.app.desk.connect(action not in ('search', 'export')) as db:
            self._check(workspace, right)
            result = _apply(db, workspace, action, body)
            self._check(workspace, right)
        return result


def _apply(db, workspace, action, body):
    if action == 'search':
        q = body.get('q')
        if not isinstance(q, str) or len(q) > 256:
            raise AppError('请提供不超过 256 个字符的检索词。')
        return dict(items=knowledge_search.search(_items(db, workspace), q, now()))

    values = {k: v for k, v in body.items() if k not in ('scope', 'id', 'rev')}
    if action == 'create':
        result = knowledge_cards.create(values, workspace.actor, now())
        _save(db, workspace, result)
    else:
        card, prior = _load(db, workspace, body)
        if action == 'export':
            return dict(markdown=knowledge_search.markdown(card, now()))
        result = knowledge_cards.advance(card, action, values, workspace.actor, now())
        _save(db, workspace, result, prior)
    return result
