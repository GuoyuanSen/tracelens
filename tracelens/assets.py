"""Private asset assignments and evidence-bound reviews of existing local records."""
import json

from . import asset_inventory, asset_rating
from .demo import DEMO_SOURCE
from .desk import denied, now
from .incidents import checked_key
from .memory_index import pack
from .repair_verify import _present, _seconds
from .repairs import _required
from .tdp import AppError
from .vuln_store import _text

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_asset_reviews(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
ACTIONS = {
    'assign': {'scope', 'id', 'rev', 'basis', 'responsible', 'label', 'due', 'note'},
    'review': {'scope', 'id', 'rev', 'basis', 'note'},
    'export': {'scope'},
}
FINDING = ('id', 'cve', 'component', 'version', 'status', 'risk')
CHANGED = '资产证据或治理记录已经变化，请刷新后重新核对。'


def _item(raw, history, at):
    # Each successful edit appends exactly one event. A later assignment must
    # never revalidate a review of earlier evidence.
    assignment = next((e for e in reversed(history) if e['action'] == 'assign'), {})
    review = next((e for e in reversed(history) if e['action'] == 'review'), None)
    state = 'pending'
    if review:
        state = 'reviewed' if review['basis'] == raw['basis'] else 'stale'
    rating = asset_rating.assess(raw, at)
    findings = [{k: row[k] for k in FINDING} for row in raw['findings']]
    return dict(raw, findings=findings, rating=rating, rev=len(history),
                responsible=assignment.get('responsible', ''), label=assignment.get('label', ''),
                due=assignment.get('due', 0), review_state=state,
                history=[{k: e[k] for k in ('at', 'actor', 'action', 'note')} for e in history])


def _impact(item):
    rating = item['rating']
    score = rating['score']
    return (score is None, -(score or 0), -rating['priority_count'], -rating['open_count'], item['id'])


def _event(action, body, actor, basis, at):
    event = dict(at=at, actor=actor, action=action, basis=basis)
    if action == 'review':
        event['note'] = _required(body.get('note'), 1000, '复核意见', True)
    else:
        due = _seconds(body.get('due'))
        if due <= at:
            raise AppError('请设置未来的复核期限，时间单位为秒。')
        responsible = _required(body.get('responsible'), 128, '治理负责人')
        if not _present(responsible):
            raise AppError('请填写明确的治理负责人。')
        event.update(responsible=responsible,
                     label=_text(body.get('label', ''), 80, '业务标签'), due=due,
                     note=_text(body.get('note', ''), 1000, '分派说明', True))
    return event


class Assets:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _check(self, scope, actor, *rights):
        self.app.vulns.check(scope, *rights)
        if self.desk.actor != actor:
            denied()

    def _items(self, db, scope, actor, at):
        histories = {}
        for key, data in db.execute('SELECT id,doc FROM inc_asset_reviews WHERE scope=?', (scope,)):
            doc = json.loads(data)
            if doc['owner'] == actor:
                histories[key] = doc['history']
        query = asset_inventory.Query(scope, db)
        items = [_item(raw, histories.get(raw['id'], []), at)
                 for raw in asset_inventory.collect(self.app, query)]
        return sorted(items, key=_impact)

    def dashboard(self):
        scope, actor = self.app.intel.scope(), self.desk.actor
        self._check(scope, actor)
        with self.desk.connect() as db:
            at = now()
            items = self._items(db, scope, actor, at)
            metrics = asset_rating.metrics(items, at)
            team = self.desk.team
            allowed = 'auditor' not in self.desk.info(db)['roles']
            can_manage = allowed and (not team or team.identity.permits(actor, 'investigate'))
            can_export = allowed and (not team or team.identity.permits(actor, 'export'))
            self._check(scope, actor)
        return dict(scope=scope, actor=actor, team=bool(team), demo=scope == DEMO_SOURCE,
                    now=at, can_manage=can_manage, can_export=can_export, items=items, metrics=metrics)

    def _edit(self, db, scope, actor, action, body):
        key = checked_key(body.get('id'))
        row = db.execute('SELECT doc FROM inc_asset_reviews WHERE scope=? AND id=?',
                         (scope, key)).fetchone()
        doc = json.loads(row[0]) if row else dict(owner=actor, history=[])
        # Collect inside the write transaction, after concurrent ledger edits
        # have committed. Only assets still present in this workspace are writable.
        query = asset_inventory.Query(scope, db, key)
        raw = next((r for r in asset_inventory.collect(self.app, query) if r['id'] == key), None)
        if not raw or doc['owner'] != actor:
            raise AppError('当前工作区未找到该资产。', 404)
        history = doc['history']
        if (type(body.get('rev')) is not int or body['rev'] != len(history)
                or body.get('basis') != raw['basis']):
            raise AppError(CHANGED, 409)
        at = now()
        history.append(_event(action, body, actor, raw['basis'], at))
        item = _item(raw, history, at)
        self._check(scope, actor, 'investigate')
        if row:
            saved = db.execute('UPDATE inc_asset_reviews SET doc=? WHERE scope=? AND id=? AND doc=?',
                               (pack(doc), scope, key, row[0]))
        else:
            saved = db.execute('INSERT OR IGNORE INTO inc_asset_reviews VALUES(?,?,?)',
                               (scope, key, pack(doc)))
        if saved.rowcount != 1:
            raise AppError(CHANGED, 409)
        return item

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知资产治理操作。', 404)
        if not isinstance(body, dict) or set(body) - ACTIONS[action]:
            raise AppError('资产治理参数无效。')
        scope, actor = self.app.intel.check_scope(body), self.desk.actor
        write = action != 'export'
        self._check(scope, actor, 'investigate' if write else 'export')
        with self.desk.connect(write) as db:
            if write:
                return self._edit(db, scope, actor, action, body)
            at = now()
            items = self._items(db, scope, actor, at)
            report = asset_rating.markdown(items, at)
            self._check(scope, actor, 'export')
            return dict(markdown=report)
