"""Synthetic private-ledger, shared Desk and repair state machine transactions."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens import repairs, vuln_store
from tracelens.demo import DEMO_SOURCE
from tracelens.repairs import Repairs, active_order
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


REPORT = dict(cve='CVE-2099-1234', asset_id='synthetic-box', ip='192.0.2.11', node='demo-edge',
              asset_name='演练主机', component='演练组件', version='1.1', fixed_version='1.2',
              evidence='合成记录；修复版本：1.2', confirmed=True, source='合成报告',
              owner='演练组', exposure='external', severity='critical', first_seen=1700000000, last_seen=1700003600)


def load(app, **changes):
    body = dict(kind='report', content=json.dumps([dict(REPORT, **changes)]))
    store = app.vulns.store
    preview = store.preview(DEMO_SOURCE, body)
    store.commit(DEMO_SOURCE, dict(body, digest=preview['digest'], confirm=True))
    return preview['items'][0]


def setup_app(app):
    app.post('/api/mode', dict(mode='demo'))
    if not hasattr(app, 'repairs'):
        app.repairs = Repairs(app)
    return app


def create(app, row, **values):
    body = dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'], assignee=app.desk.actor, goal='核查变更结果')
    return app.repairs.dispatch('create', {**body, **values})


def submit(app, order, **values):
    job = next(j for j in app.desk.dashboard(DEMO_SOURCE)['jobs'] if j['id'] == order['job'])
    body = dict(scope=DEMO_SOURCE, id=job['id'], revision=job['rev'], action='submit',
                performed=int(time.time()) - 60, note='演练变更已完成')
    app.desk.dispatch('act', {**body, **values})


def evidence(**changes):
    item = dict(asset_id=REPORT['asset_id'], component=REPORT['component'], cve=REPORT['cve'],
                version='1.2', source='合成复测', reference='RETEST-01', result='clear',
                observed_at=int(time.time()) - 10)
    return dict(item, **changes)


class Orders(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = setup_app(Application(Storage(self.root / 'private')))
        self.row = load(self.app)

    def act(self, order, action='detail', **values):
        body = dict(scope=DEMO_SOURCE, id=order['id'], rev=order['rev'])
        return self.app.repairs.dispatch(action, {**body, **values})

    def current(self):
        return self.app.vulns.store.get(DEMO_SOURCE, self.row['id'])

    def active(self):
        with self.app.storage.connect() as db:
            return active_order(db, DEMO_SOURCE, self.row['id'])

    def test_explicit_review_only_and_audit(self):
        order = create(self.app, self.row, priority='P4', due=1, owner='forged', state='closed', performed=1)
        self.assertEqual(order['priority'], 'P1')
        self.assertEqual(order['due'] - order['created'], 1440 * 60)
        self.assertEqual(order['baseline'], self.row)
        self.assertEqual((order['owner'], order['performed'], order['state']), ('local', 0, 'assigned'))
        self.assertEqual((self.current()['status'], self.current()['owner']), ('reviewing', 'local'))
        self.assertEqual(self.active(), order['id'])
        for action in ('verify', 'close', 'return', 'submit'):
            with self.assertRaises(AppError):
                self.act(order, action, evidence=evidence(), note='跳过回执', assignee='local')
        submit(self.app, order)
        with self.assertRaises(AppError):
            self.act(order, 'verify', evidence=evidence())
        board = self.app.repairs.dashboard()
        self.assertEqual((board['actor'], board['team'], board['members']), ('local', False, ['local']))
        self.assertEqual(board['stats']['awaiting'], 1)
        item = board['items'][0]
        self.assertEqual((item['state'], item['rev'], item['receipt']), ('submitted', 2, '演练变更已完成'))
        self.assertEqual(self.act(order)['history'], item['history'])
        with patch.object(self.app.desk, 'connect', wraps=self.app.desk.connect) as connect:
            self.assertEqual(self.app.repairs.dashboard()['items'][0]['rev'], 2)
            connect.assert_called_once_with(False)
        with self.assertRaises(AppError):
            self.act(item, 'close', note='跳过验证', verification={'state': 'verified'})
        checked = self.act(item, 'verify', evidence=evidence(), performed=123, receipt='伪造')
        self.assertEqual(checked['state'], 'verified')
        self.assertEqual(checked['performed'], item['performed'])
        self.assertEqual(self.current()['status'], 'reviewing')
        for note in ('', '  ', None):
            with self.assertRaises(AppError):
                self.act(checked, 'close', note=note)
        closed = self.act(checked, 'close', note='人工复核通过')
        self.assertEqual((closed['state'], closed['sla']['state']), ('closed', 'met'))
        self.assertEqual(self.current()['status'], 'resolved')
        self.assertIsNone(self.active())
        for action in ('cancel', 'close', 'return', 'verify'):
            with self.assertRaises(AppError):
                self.act(closed, action, note='重复', assignee='local', evidence=evidence())
        self.assertEqual([h['action'] for h in closed['history']], ['create', 'submit', 'verify', 'close'])
        audit = self.app.vulns.store.history(DEMO_SOURCE, order['vid'])
        self.assertEqual([a['action'] for a in reversed(audit)],
                         ['import', 'repair_create', 'repair_submit', 'repair_verify', 'repair_close'])
        self.assertEqual(self.app.repairs.dashboard()['stats']['rate'], 100.0)

    def test_concurrent_dashboard_refresh_imports_each_receipt_once(self):
        orders = [create(self.app, load(self.app, cve=f'CVE-2099-{n}')) for n in range(2000, 2004)]
        for order in orders:
            submit(self.app, order)
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda _: self.app.repairs.dashboard(), range(3)))
        for board in results:
            self.assertEqual(board['stats']['awaiting'], len(orders))
            self.assertTrue(all(o['rev'] == 2 and len(o['history']) == 2 for o in board['items']))
        with self.app.storage.connect() as db:
            count = db.execute("SELECT count(*) FROM inc_vuln_history WHERE action='repair_submit'").fetchone()[0]
            self.assertEqual(count, len(orders))
        with sqlite3.connect(':memory:') as db:
            self.assertIsNone(active_order(db, DEMO_SOURCE, self.row['id']))

    def test_retest_and_return_preserve_private_evidence_and_deadline(self):
        order = create(self.app, self.row, minutes=7)
        submit(self.app, order)
        item = self.act(order)
        missing = self.act(item, 'verify', evidence={})
        self.assertEqual(missing['state'], 'inconclusive')
        failed = self.act(missing, 'verify', evidence=evidence(result='affected'))
        self.assertEqual(failed['state'], 'failed')
        with self.assertRaises(AppError):
            self.act(failed, 'close', note='错误关闭')
        old = evidence()
        passed = self.act(failed, 'verify', evidence=old)
        again = self.act(passed, 'return', note='请补做第二次变更', assignee='local', minutes=999)
        self.assertEqual((again['due'], again['round'], again['state']), (order['due'], 2, 'assigned'))
        self.assertNotEqual(again['job'], order['job'])
        self.assertEqual((again['verification'], again['performed'], again['receipt']), (None, 0, ''))
        checks = [h['verification'] for h in again['history'] if h['action'] == 'verify']
        self.assertEqual([p['state'] for p in checks], ['inconclusive', 'failed', 'verified'])
        self.assertEqual(checks[-1], passed['verification'])
        self.assertTrue(all(h['job'] == order['job'] for h in again['history'][:-1]))
        with self.assertRaises(AppError):
            self.act(again, 'close', note='沿用旧结果')
        submit(self.app, again, note='第二轮处置')
        current = self.act(again)
        with self.assertRaises(AppError):
            self.act(current, 'verify', evidence=old)
        with self.assertRaises(AppError) as early:
            self.act(current, 'verify', evidence=dict(old, reference='RENAMED'))
        self.assertEqual(early.exception.status, 409)
        checked = self.act(current, 'verify', evidence=evidence(reference='RETEST-02', observed_at=int(time.time())))
        self.assertEqual((checked['state'], checked['receipt']), ('verified', '第二轮处置'))

    def test_reimport_invalidates_proof_but_favorite_does_not(self):
        order = create(self.app, self.row)
        submit(self.app, order)
        passed = self.act(self.act(order), 'verify', evidence=evidence())
        self.assertEqual(passed['state'], 'verified')
        self.app.vulns.store.update(DEMO_SOURCE, self.row['id'], self.current()['rev'],
                                    dict(favorite=True, note='保留收藏'), 'local')
        self.assertFalse(self.act(order)['stale'])
        load(self.app, version='1.1.1', owner='演练组乙')
        with self.assertRaises(AppError):
            self.act(passed, 'close', note='原依据已过期')
        stale = self.app.repairs.dashboard()['items'][0]
        self.assertTrue(stale['stale'])
        self.assertEqual(self.act(stale)['rev'], stale['rev'])
        for action in ('verify', 'return', 'close'):
            with self.assertRaises(AppError):
                self.act(stale, action, assignee='local', evidence=evidence(), note='重用依据')
        cancelled = self.act(stale, 'cancel', note='重新核实')
        self.assertEqual(cancelled['sla']['state'], 'excluded')
        self.assertTrue(self.current()['favorite'])
        self.assertEqual((self.current()['status'], self.current()['owner']), ('open', '演练组乙'))
        self.assertIsNone(self.active())
        new = create(self.app, self.current())
        self.assertEqual(new['baseline']['version'], '1.1.1')
        self.assertNotEqual(order['id'], new['id'])
        self.assertEqual(self.active(), new['id'])

    def test_cancelling_does_not_override_new_identity_conflict_or_prior_manual_review(self):
        row = self.app.vulns.store.update(DEMO_SOURCE, self.row['id'], self.row['rev'],
                                         dict(status='reviewing', owner='私有组', note='核实中'), 'local')
        self.act(create(self.app, row), 'cancel', note='撤销')
        self.assertEqual((self.current()['status'], self.current()['owner']), ('reviewing', '私有组'))
        order = create(self.app, self.current())
        load(self.app, ip='192.0.2.22')
        self.act(self.act(order), 'cancel', note='资产冲突')
        self.assertEqual(self.current()['status'], 'pending')
        with self.assertRaises(AppError):
            create(self.app, self.current())

    def test_input_and_eligibility(self):
        for body in (dict(rev=True), dict(rev=99), dict(vid='0'), dict(assignee='someone'),
                     dict(goal=' '), dict(goal='x' * 121), dict(goal='检查 ' + REPORT['ip']),
                     dict(goal=REPORT['asset_id']), dict(goal=REPORT['evidence']),
                     dict(minutes=False), dict(minutes=43201),
                     dict(minutes=0), dict(minutes=2.5), dict(scope='another')):
            with self.subTest(body=body), self.assertRaises(AppError):
                create(self.app, self.row, **body)
        for i, change in enumerate((dict(confirmed=False), dict(asset_id=''), dict(asset_id='192.0.2.66'),
                                    dict(version=''), dict(component=''), dict(severity='unknown'),
                                    dict(component='unknown'), dict(asset_id='id=192.0.2.55'))):
            item = load(self.app, **dict(dict(asset_id=f'box-{i}', ip=f'192.0.2.{i + 30}'), **change))
            with self.subTest(change=change), self.assertRaises(AppError):
                create(self.app, item)
        self.assertFalse(self.app.repairs.dashboard()['items'])
        self.assertFalse(self.app.desk.dashboard(DEMO_SOURCE)['jobs'])

    def test_racing_creation_and_cancellation_are_serialized(self):
        def race(fn):
            def attempt(_):
                try:
                    fn()
                    return 200
                except AppError as error:
                    return error.status
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(pool.map(attempt, range(2)), [200, 409])
        race(lambda: create(self.app, self.row))
        order, = self.app.repairs.dashboard()['items']
        with self.assertRaises(AppError):
            create(self.app, self.current())
        with self.assertRaises(AppError):
            self.act(order, 'cancel', rev=True, note='布尔版本号')
        with self.app.storage.connect() as db, self.assertRaises(sqlite3.IntegrityError):
            db.execute("""INSERT INTO inc_repair_orders
                SELECT scope,?,vid,active,job,notice_at,doc FROM inc_repair_orders""", ('0' * 32,))
        race(lambda: self.act(order, 'cancel', note='撤销'))
        self.assertIsNone(self.active())
        jobs = self.app.desk.dashboard(DEMO_SOURCE)['jobs']
        self.assertEqual([j['status'] for j in jobs], ['cancelled'])

    def test_audit_quota_and_failure_roll_back_shared_and_private_writes(self):
        with patch.object(vuln_store, 'MAX_HISTORY', 1), self.assertRaises(AppError):
            create(self.app, self.row)
        self.assertEqual(self.current(), self.row)
        self.assertFalse(self.app.desk.dashboard(DEMO_SOURCE)['jobs'])
        order = create(self.app, self.row)
        with self.app.storage.connect() as db:
            db.execute("""CREATE TRIGGER stop_audit BEFORE INSERT ON inc_vuln_history
                          BEGIN SELECT RAISE(ABORT, 'test quota'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.act(order, 'cancel', note='事务应回滚')
        self.assertEqual(self.active(), order['id'])
        self.assertEqual(self.current()['status'], 'reviewing')
        self.assertEqual(self.app.desk.dashboard(DEMO_SOURCE)['jobs'][0]['status'], 'working')
        self.assertEqual(self.act(order)['rev'], order['rev'])

    def test_tick_is_bounded_deduplicated_and_late_receipts_are_allowed(self):
        first = create(self.app, self.row, minutes=1)
        other = create(self.app, load(self.app, cve='CVE-2099-1235'), minutes=1)
        due = max(first['due'], other['due'])
        with patch('time.time', return_value=due - 2), patch.object(repairs, 'NOTICE_LIMIT', 1):
            self.app.repairs.tick('other')
            self.app.repairs.tick(DEMO_SOURCE)
            self.assertEqual(sum(bool(o['notified']) for o in self.app.repairs.dashboard()['items']), 1)
            self.app.repairs.tick(DEMO_SOURCE)
            self.app.repairs.tick(DEMO_SOURCE)
            self.act(other, 'cancel', note='已撤销')
        with patch('time.time', return_value=due + 120):
            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(self.app.repairs.tick, [DEMO_SOURCE] * 2))
            late = self.act(first)
            self.assertEqual(late['notified'], ['warning', 'overdue'])
            self.assertEqual(late['state'], 'assigned')
            submit(self.app, late)
            checked = self.act(self.act(late), 'verify', evidence=evidence())
            self.assertEqual(self.act(checked, 'close', note='确认')['sla']['state'], 'missed')
            self.app.repairs.tick(DEMO_SOURCE)
        with self.app.desk.connect() as db:
            notices = [json.loads(doc)['action'] for doc, in db.execute('SELECT doc FROM desk.events')]
            self.assertEqual(notices.count('repair_warning'), 2)
            self.assertEqual(notices.count('repair_overdue'), 1)
            self.assertEqual(db.execute('SELECT DISTINCT delivery FROM desk.inbox').fetchall(), [('internal',)])

    def test_scope_and_restart(self):
        order = create(self.app, self.row)
        self.app.post('/api/mode', dict(mode='live'))
        self.assertFalse(self.app.repairs.dashboard()['items'])
        for scope in (self.app.intel.scope(), DEMO_SOURCE):
            with self.assertRaises(AppError):
                self.act(order, scope=scope)
        self.app = setup_app(Application(Storage(self.root / 'private')))
        self.assertEqual(self.act(order)['baseline'], self.row)

    def test_team_move_revocation_and_owner_only_review(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'team', 'https://example.org', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.app, bob, carol = [setup_app(team.workspace(k)) for k in ('alice', 'bob', 'carol')]
        self.row = load(self.app)

        def roles(person, *names):
            rev = self.app.desk.info()['members'][person]['rev']
            self.app.desk.dispatch('configure', dict(scope=DEMO_SOURCE, member=person,
                                                    roles=list(names), revision=rev))
        roles('bob', 'analyst')
        roles('carol', 'analyst')
        order = create(self.app, self.row, assignee='bob')
        self.assertEqual(self.current()['owner'], 'bob')
        self.assertFalse(bob.repairs.dashboard()['items'])
        with self.assertRaises(AppError):
            bob.repairs.dispatch('detail', dict(scope=DEMO_SOURCE, id=order['id']))
        with self.assertRaises(AppError):
            create(bob, load(bob), assignee='carol')
        job = bob.desk.dashboard(DEMO_SOURCE)['jobs'][0]
        self.assertNotIn(REPORT['asset_id'], str(job))
        roles('bob')
        with self.assertRaises(AppError):
            self.act(order, 'move', assignee='bob', note='不再有权限')
        with patch('time.time', return_value=order['created'] + 30):
            moved = self.act(order, 'move', assignee='carol', note='私有改派原因')
        self.assertEqual((moved['due'], moved['job']), (order['due'], order['job']))
        self.assertEqual(self.current()['owner'], 'carol')
        self.assertNotIn('私有改派原因', str(carol.desk.dashboard(DEMO_SOURCE)))
        roles('bob', 'analyst')
        with self.assertRaises(AppError):
            bob.desk.dispatch('act', dict(scope=DEMO_SOURCE, id=job['id'], action='submit', revision=job['rev'] + 1,
                                          note='旧办理人', performed=int(time.time())))
        submit(carol, moved)
        received = self.act(moved)
        self.assertEqual(received['history'][-1]['actor'], 'carol')
        verified = self.act(received, 'verify', evidence=evidence())
        roles('carol', 'auditor')
        with self.assertRaises(AppError):
            self.act(verified, 'close', note='办理人已撤权')
        with self.assertRaises(AppError):
            create(carol, load(carol))
        returned = self.act(verified, 'return', assignee='bob', note='重新办理')
        self.assertEqual(returned['due'], order['due'])
        roster.write_text('bob\ncarol\n')
        with self.assertRaises(AppError):
            self.act(returned, 'cancel', note='发起人已停用')

    def test_postgres_private_schema_parity(self):
        spec = json.loads(Path(repairs.__file__).with_name('pgschema.json').read_text())['inc_repair_orders']
        self.assertFalse(spec['shared'])
        with self.app.storage.connect() as db:
            info = db.execute('PRAGMA table_info(inc_repair_orders)').fetchall()
            self.assertEqual(spec['columns'], [r[1] for r in info])
            self.assertEqual(spec['types'], [r[2] for r in info])
            self.assertEqual(spec['required'], [r[1] for r in info if r[3]])
            self.assertEqual(spec['pk'], [r[1] for r in info if r[5]])
            indexes = [[bool(i[2]), [c[2] for c in db.execute(f'PRAGMA index_info({i[1]})')]]
                       for i in db.execute('PRAGMA index_list(inc_repair_orders)') if i[3] != 'pk']
            self.assertCountEqual(spec['indexes'], indexes)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresOrders(unittest.TestCase):
    def test_same_finding_separate_accounts_and_tenants(self):
        from test_postgres import PostgresTests
        PostgresTests.setUpClass()
        self.addCleanup(PostgresTests.tearDownClass)
        fixture = PostgresTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        apps = [setup_app(space.team.workspace(name)) for space, name in
                ((fixture.a, 'alice'), (fixture.a, 'bob'), (fixture.b, 'alice'))]
        with self.assertRaises(AppError) as error:
            create(apps[1], load(apps[1]))
        self.assertEqual(error.exception.status, 403)
        identity = fixture.a.team.identity
        with identity.connect() as db:
            before = identity.member(db, 'bob')
        identity.manage(dict(user='alice'), 'member', dict(member='bob', profile='operator', roles=['analyst'],
                                                          rev=before['rev'], revision=before['revision']))
        orders = []
        for app in apps:
            self.assertFalse(app.repairs.dashboard()['items'])
            for previous in orders:
                with self.assertRaises(AppError):
                    app.repairs.dispatch('detail', dict(scope=DEMO_SOURCE, id=previous['id']))
            order = create(app, load(app))
            orders.append(order)
            submit(app, order)
        self.assertEqual(len({o['vid'] for o in orders}), 1)
        for app, order in zip(apps, orders):
            current, = app.repairs.dashboard()['items']
            self.assertEqual((current['id'], current['state']), (order['id'], 'submitted'))
            args = dict(scope=DEMO_SOURCE, id=order['id'], rev=current['rev'])
            checked = app.repairs.dispatch('verify', dict(args, evidence=evidence()))
            closed = app.repairs.dispatch('close', dict(args, rev=checked['rev'], note='演练复核'))
            self.assertEqual(closed['state'], 'closed')
