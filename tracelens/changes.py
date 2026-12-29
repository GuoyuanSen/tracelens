"""Private change observations. Only inc_changes is writable by this service."""
import json

from . import change_gate, change_metrics, change_tracking
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .incidents import checked_key
from .memory_index import pack
from .repairs import Repairs
from .tdp import AppError
from .triage import fingerprint
from .vuln_links import canonical_asset_id

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_changes(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
CONTROL = ('investigate', 'automate')
LIVE = ('watching', 'paused', 'rollback')
SETTINGS = ('name', 'batch_size', 'rollback', 'acceptance')
ACTIONS = {
    'preview': {'ids'},
    'create': {'ids', 'digest', 'confirm', *SETTINGS},
    'review': {'id', 'rev', 'confirm', 'note', 'health'},
    'pause': {'id', 'rev', 'confirm', 'note'},
    'resume': {'id', 'rev', 'confirm', 'note'},
    'cancel': {'id', 'rev', 'confirm', 'note'},
    'revert': {'id', 'rev', 'confirm', 'note', 'reference'},
    'export': {'id', 'rev'},
}
CHANGED = '变更观察记录已更新，请刷新后重试。'


def _selection(ids):
    if not isinstance(ids, list) or not 1 <= len(ids) <= 50:
        raise AppError('请选择 1–50 张整改工单。')
    if len({checked_key(key) for key in ids}) != len(ids):
        raise AppError('请勿重复选择同一张工单。')
    return ids


def _runs(db, scope, actor):
    for raw, in db.execute('SELECT doc FROM inc_changes WHERE scope=? ORDER BY rowid DESC', (scope,)):
        run = json.loads(raw)
        if run['owner'] == actor:
            yield run


def _load(db, scope, actor, body):
    key = checked_key(body.get('id'))
    row = db.execute('SELECT doc FROM inc_changes WHERE scope=? AND id=?', (scope, key)).fetchone()
    run = json.loads(row[0]) if row else None
    if not run or run['owner'] != actor or run['id'] != key:
        raise AppError('未找到变更观察记录。', 404)
    if type(body.get('rev')) is not int or body['rev'] < 1 or body['rev'] != run['rev']:
        raise AppError(CHANGED, 409)
    return run, row[0]


def _save(db, scope, run, prior):
    if prior is None:
        result = db.execute('INSERT OR IGNORE INTO inc_changes VALUES(?,?,?)',
                            (scope, run['id'], pack(run)))
    else:
        result = db.execute('UPDATE inc_changes SET doc=? WHERE scope=? AND id=? AND doc=?',
                            (pack(run), scope, run['id'], prior))
    if result.rowcount != 1:
        raise AppError(CHANGED, 409)


def _orders(db, scope, actor, ids):
    # Repairs.dashboard may ingest receipts. Check its change hints in place,
    # without updating the finding, order or shared Desk task.
    marks = ','.join('?' for _ in ids)
    rows = db.execute(f"""SELECT o.id,o.doc,o.active,v.doc,j.status FROM inc_repair_orders o
        LEFT JOIN inc_vulns v ON v.scope=o.scope AND v.id=o.vid
        LEFT JOIN desk.jobs j ON j.scope=? AND j.owner=? AND j.run=o.id AND j.id=o.job
        WHERE o.scope=? AND o.id IN ({marks})""", (scope_key(scope), actor, scope, *ids))
    orders = {}
    for key, raw, active, finding, status in rows:
        order = json.loads(raw)
        if order['owner'] != actor or order['id'] != key:
            continue
        expected = 'working' if order['state'] == 'assigned' else 'submitted'
        if active != 1 or status != expected or not finding or Repairs._changed(order, json.loads(finding)):
            order['stale'] = True
        orders[key] = order
    if len(orders) != len(ids):
        raise AppError('未找到本人发起的整改工单，请重新选择。', 404)
    return orders


def _plan(db, scope, actor, orders, links):
    plan = change_gate.plan(list(orders.values()), links)
    assets = {canonical_asset_id(i['asset_id']) for i in plan['items'] if i['eligible']}
    occupied, previous = set(), {}
    history = _runs(db, scope, actor) if assets else ()
    for run in history:
        for item in run['plan']['items']:
            asset = canonical_asset_id(item['asset_id'])
            if item['eligible'] and asset in assets:
                previous.setdefault(asset, run['id'])
                if run['state'] in LIVE:
                    occupied.add(asset)
        # Newest first. Once every candidate is reserved, older runs cannot
        # change either the blockers or the last observation bound to the digest.
        if occupied == assets:
            break
    if occupied:
        for item in plan['items']:
            if item['eligible'] and canonical_asset_id(item['asset_id']) in occupied:
                item.update(eligible=False, target='', blockers=['同一资产已有未结束的变更观察。'])
        # Re-select the pilot if it was occupied. Never promote a blocked item.
        remaining = [orders[i['order_id']] for i in plan['items'] if i['eligible']]
        selected = change_gate.plan(remaining, links)
        selected['items'].extend(i for i in plan['items'] if not i['eligible'])
        plan = selected
    # Bind the confirmation to the last observation on each asset too. Replaying
    # an old create after cancellation must not silently start a second run.
    plan['digest'] = fingerprint([scope, actor, plan['items'], plan['eligible'], previous])
    return plan


def _recheck(run, orders, links, by_order, at):
    # Binding identities and order revisions are frozen. The receipts themselves
    # must change, so never compare their sync revisions with the preview.
    current = change_gate.plan(list(orders.values()), links)
    original = {i['order_id']: i['basis'] for i in run['plan']['items'] if i['eligible']}
    if (current['eligible'] != run['plan']['eligible']
            or any(original.get(i['order_id']) != i['basis'] for i in current['items'])):
        raise AppError('原工单、报告或集成绑定已变化，请核对并重新预检。', 409)
    for wave in run['waves']:
        if wave['state'] != 'passed':
            break
        for key in wave['orders']:
            result = change_gate.assess(orders[key], by_order[key], wave['started'], at)
            if result['state'] != 'pass':
                raise AppError('先前批次的回执已不能确认通过，请暂停并重新核对。', 409)


class Changes:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _can(self, db, *rights):
        info = self.desk.info(db)
        if 'auditor' in info['roles']:
            return False
        team = self.desk.team
        return not team or (('automate' not in rights or info['lead'])
                            and team.identity.permits(self.desk.actor, *rights))

    def _check(self, db, scope, actor, rights=()):
        self.app.intel.check_scope({'scope': scope})
        self.app.vulns.check(scope, *rights)
        if actor != self.desk.actor or (rights and not self._can(db, *rights)):
            denied()

    def dashboard(self):
        scope, actor = self.app.intel.scope(), self.desk.actor
        self.app.vulns.check(scope)
        with self.desk.connect() as db:
            runs = list(_runs(db, scope, actor))
            can_manage = self._can(db, *CONTROL)
            can_export = self._can(db, 'export')
            at = now()
            metrics = change_metrics.metrics(runs, at)
            self._check(db, scope, actor)
        return dict(scope=scope, actor=actor, team=bool(self.desk.team), demo=scope == DEMO_SOURCE,
                    now=at, can_manage=can_manage, can_export=can_export, runs=runs, metrics=metrics)

    def _links(self, db, scope, actor, orders):
        # The integration dashboard only reads saved observations. Never
        # sync here or trust a cached success after its profile was disabled.
        board = self.app.integrations.dashboard(transaction=db, order_ids=orders.keys())
        if board['scope'] != scope or board['actor'] != actor or board['demo'] != (scope == DEMO_SOURCE):
            raise AppError('集成工作区已切换，请刷新后重试。', 409)
        if not board['can_manage']:
            denied()
        enabled = {(p['id'], p['kind']) for p in board['profiles'] if p['enabled']}
        return [i if (i['profile'], i['kind']) in enabled else dict(i, paused=True)
                for i in board['items'] if i['order_id'] in orders]

    def _advance(self, db, scope, actor, run, action, body):
        values = {k: body[k] for k in ('health', 'note', 'reference', 'confirm') if k in body}
        if action not in ('review', 'resume'):
            # Pausing, cancelling and documenting a rollback remain possible
            # even if the original order or integration is no longer available.
            return change_tracking.advance(run, actor, action, values, {}, now())

        orders = _orders(db, scope, actor, run['plan']['eligible'])
        links = self._links(db, scope, actor, orders)
        by_order = {key: [] for key in orders}
        for link in links:
            by_order[link['order_id']].append(link)
        at = now()
        results = {}
        if action == 'review':
            wave = next((w for w in run['waves'] if w['state'] == 'watching'), None)
            if not wave:
                raise AppError('没有正在观察的批次，请刷新。', 409)
            results = {key: change_gate.assess(orders[key], by_order[key], wave['started'], at)
                       for key in wave['orders']}
        updated = change_tracking.advance(run, actor, action, values, results, at)
        if updated['state'] in ('watching', 'completed'):
            _recheck(run, orders, links, by_order, at)
        return updated

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知变更观察操作。', 404)
        if not isinstance(body, dict) or set(body) - ACTIONS[action] - {'scope'}:
            raise AppError('变更观察参数无效。')
        scope, actor = self.app.intel.check_scope(body), self.desk.actor
        write = action not in ('preview', 'export')
        if write and body.get('confirm') is not True:
            raise AppError('请核实授权范围并明确确认本次操作。')
        rights = ('export',) if action == 'export' else CONTROL
        with self.desk.connect(write) as db:
            self._check(db, scope, actor, rights)
            prior = None
            if action in ('preview', 'create'):
                orders = _orders(db, scope, actor, _selection(body.get('ids')))
                result = _plan(db, scope, actor, orders, self._links(db, scope, actor, orders))
                if action == 'create':
                    if body.get('digest') != result['digest'] or not result['eligible']:
                        raise AppError('预检依据已变化或没有可观察工单，请重新预检。', 409)
                    settings = {k: body.get(k) for k in SETTINGS}
                    result = change_tracking.new_run(result, actor, settings, now())
            else:
                run, prior = _load(db, scope, actor, body)
                if action == 'export':
                    result = dict(markdown=change_metrics.markdown(run))
                else:
                    result = self._advance(db, scope, actor, run, action, body)
            self._check(db, scope, actor, rights)
            if write:
                _save(db, scope, result, prior)
        return result
