"""Per-workspace governance facade. Only confirmed report data enters recurrence review."""
import json
import time

from . import exception_approval, exception_review, repairs
from .demo import DEMO_SOURCE
from .desk import denied
from .exceptions import Exceptions, active_exception
from .recurrence import Recurrences
from .repair_verify import verify
from .tdp import AppError
from .triage import fingerprint
from .vulns import check_id


class Governance:
    def __init__(self, app):
        self.app = app
        app.recurrences = Recurrences(app)
        app.exceptions = Exceptions(app)
        self.reviewer = exception_review.ExceptionReviewer(app)
        app.vulns.store.observe = app.recurrences.observe
        app.vulns.store.active_exception = active_exception

    def _can(self, *rights):
        desk = self.app.desk
        return ('auditor' not in desk.info()['roles']
                and (not desk.team or desk.team.identity.permits(desk.actor, *rights)))

    def refresh(self, scope):
        # Reconcile votes, expiry and changed evidence on the author's next visit,
        # including workspaces without a background scheduler.
        with self.app.storage.connect() as db:
            if not db.execute('SELECT 1 FROM inc_exceptions WHERE scope=? AND active IS NOT NULL LIMIT 1',
                              (scope,)).fetchone():
                return
        if self._can('investigate'):
            self.app.exceptions.dashboard(scope)

    def dashboard(self):
        app = self.app
        scope = app.intel.scope()
        app.vulns.check(scope)
        desk = app.desk
        info = desk.info()
        can_apply = self._can('investigate') and (not desk.team or info['lead'])
        with desk.connect() as db:
            reviewers = exception_approval.members(desk, db) if can_apply else []
        exceptions = app.exceptions.dashboard(scope)
        recurrences = app.recurrences.dashboard(scope)
        orders = app.repairs.dashboard()['items']
        now = int(time.time())
        stats = exception_review.metrics(orders, recurrences, exceptions, now)
        profiles = []
        if (scope != DEMO_SOURCE and not app.sources.offline() and self._can('investigate', 'model')):
            profiles = [dict(id=k, name=v['name']) for k, v in app.models.public().items()
                        if v['enabled'] and v['permitted']]
        app.vulns.check(scope)
        return dict(scope=scope, demo=scope == DEMO_SOURCE, team=bool(desk.team), actor=desk.actor,
                    now=now, can_apply=can_apply, reviewers=reviewers, profiles=profiles,
                    recurrences=recurrences, exceptions=exceptions, metrics=stats)

    def _review(self, action, scope, body):
        app = self.app
        if scope == DEMO_SOURCE or app.sources.offline():
            denied()
        key = check_id(body.get('id'))

        def current():
            item = next((e for e in app.exceptions.dashboard(scope) if e['id'] == key), None)
            if not item:
                raise AppError('未找到风险例外。',404)
            if type(body.get('rev')) is not int or item['rev'] != body['rev'] or item['state'] != 'pending':
                raise AppError('申请状态已变化，请刷新后重新核对。',409)
            row = app.vulns.store.get(scope, item['vid'])
            return app.vulns.items(scope, [row])[0], item

        row, item = current()
        if action == 'preview_model':
            return self.reviewer.preview(scope, row, item, body)
        result = self.reviewer.review(scope, row, item, body)
        app.vulns.check(scope, 'investigate', 'model')
        latest, _ = current()
        if latest['basis'] != row['basis']:
            raise AppError('证据已变化，模型建议未采用。',409)
        app.vulns.store.log(scope,row['id'],row['rev'],app.desk.actor,'exception_review',
                            '已执行一次授权风险复核，审批状态未改变。')
        return result

    def dispatch(self, action, body):
        app = self.app
        scope = app.intel.check_scope(body)
        rights = ('investigate','model') if action in ('ai','preview_model') else ('investigate',)
        app.vulns.check(scope, *rights)
        self.refresh(scope)
        if action in ('apply','renew','revoke'):
            result = app.exceptions.dispatch(action,body)
        elif action == 'decide':
            result = app.recurrences.decide(scope,body)
        elif action == 'demo':
            if scope != DEMO_SOURCE or body.get('confirm') is not True:
                raise AppError('请在合成演练中确认载入。',403)
            result = self._training_case()
        elif action in ('ai','preview_model'):
            result = self._review(action,scope,body)
        else:
            raise AppError('未知风险治理操作。',404)
        app.vulns.check(scope, *rights)
        return result

    def _training_case(self):
        """A labelled historical fixture in the demo partition, never an approval on real data."""
        scope = DEMO_SOURCE
        app = self.app
        actor = app.desk.actor
        key = fingerprint(['recurrence-demo-v1',actor,scope])[:32]
        store = app.vulns.store
        now = int(time.time())
        day = 86400
        closed = now-4*day
        initial = dict(cve='CVE-2099-0701',title='[合成] 归档组件更新',component='演练归档组件',
                       asset_id='training-archive-01',asset_name='演练归档服务',ip='192.0.2.71',node='演练节点',
                       version='1.2.0',fixed_version='1.2.1',severity='high',confirmed=True,
                       source='合成观测',evidence='合成复核记录；修复版本：1.2.1',
                       first_seen=closed-day,last_seen=closed-day)

        def ingest(db, rows):
            data=dict(kind='report',content=json.dumps(rows,ensure_ascii=False),source='复发检测演练')
            plan = store._import(scope, data, False, transaction=db)
            if plan['errors']:
                raise AppError(plan['errors'][0])
            store._import(scope, dict(data, digest=plan['digest']), True, transaction=db)
            return plan['items'][0]['id']

        # A repeated click or failed second report cannot leave a half-created example.
        with app.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM inc_repair_orders WHERE scope=? AND id=?', (scope,key)).fetchone():
                return dict(id=key, created=False)
            vid = ingest(db, [initial])
            doc = store._fetch(db,scope,vid)
            row = doc['row']
            if (row['status'] != 'open' or repairs.active_order(db, scope, vid)
                    or active_exception(db, scope, vid)):
                raise AppError('演练样例已存在，未覆盖原记录。',409)
            performed=closed-3600
            proof=verify(row,performed,dict(asset_id=row['asset_id'],cve=row['cve'],component=row['component'],
                         version=row['fixed_version'],observed_at=closed-60,result='clear',source='合成复测',
                         reference='DEMO-CHECK-071'),closed)
            if proof['state']!='verified':
                raise AppError('合成复测样例不完整，未载入历史工单。',409)
            order=dict(id=key,vid=vid,owner=actor,assignee=actor,priority='P2',goal='[合成] 归档服务变更',
                       created=closed-7200,minutes=4320,due=closed-7200+3*day,state='closed',rev=0,
                       baseline=dict(row),basis=repairs._basis(row),stale=False,prior={},round=1,job=key,
                       receipt='合成历史回执',performed=performed,verification=proof,closed=closed,
                       history=[],notified=[],synthetic_history=True)
            repairs._event(order,order['created'],actor,'create','演练历史 · 发起整改')
            repairs._event(order,performed,actor,'submit',order['receipt'],performed=performed)
            repairs._event(order,closed-60,actor,'verify',proof['summary'],verification=proof)
            repairs._event(order,closed,actor,'close','演练历史 · 复核关闭')
            repairs._ledger(db,scope,order,doc)
            repairs._save(db,scope,[(order,0)])
            ingest(db, [dict(initial, last_seen=now-120)])
        return dict(id=key,created=True)
