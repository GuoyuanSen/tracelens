"""Disposable synthetic ledgers, actual repair transitions, no production services."""
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens import outcomes
from tracelens.demo import DEMO_SOURCE as DEMO
from tracelens.identity import permissions
from tracelens.intelligence import OFFLINE
from tracelens.memory_index import pack
from tracelens.outcomes import DAY, Outcomes
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def request(board, snapshot=True):
    fields = ['scope', 'actor', 'days', 'workspace'] + (['revision', 'now'] if snapshot else [])
    return {k: board[k] for k in fields}


def attribute(board, key, **extra):
    return {**request(board), 'id': key, 'rev': board['observations'][key]['rev'],
            'cause': 'rollback', 'reference': 'PRIVATE-413', 'confirm': True, **extra}


def stats(board, period=-1):
    return board['periods'][period]['stats']


class OutcomeTests(unittest.TestCase):
    def setUp(self):
        self.guard(patch.dict(os.environ, {}, clear=True))
        self.guard(patch('tracelens.watch.Watch.start'))
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            block = self.guard(patch(target, side_effect=AssertionError('no outbound connections')))
            self.addCleanup(block.assert_not_called)
        self.end = int(time.time())
        self.clock = self.guard(patch('time.time', return_value=self.end))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.app = Application(Storage(self.root / 'private'))
        self.scope = OFFLINE
        self.addresses = {}
        self.service = Outcomes(self.app)

    def guard(self, mock):
        result = mock.start()
        self.addCleanup(mock.stop)
        return result

    def reject(self, status, fn, *args):
        with self.assertRaises(AppError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn('PRIVATE', str(caught.exception))

    def post(self, action, body):
        return self.service.dispatch(action, body)

    def board(self, days=30):
        board = self.service.dashboard()
        if days != 30:
            board = self.post('report', dict(request(board, False), days=days))
        self.assertEqual(board['scope'], self.scope)
        return board

    def load(self, asset, **changes):
        now = self.clock.return_value
        address = self.addresses.setdefault(asset, '192.0.2.' + str(80 + len(self.addresses)))
        source = dict(cve='CVE-2099-7111', asset_id=asset, ip=address, component='PRIVATE-lib',
                      confirmed=True, version='1.0', fixed_version='1.1', evidence='PRIVATE；修复版本：1.1',
                      severity='high', source='PRIVATE-feed', first_seen=now-3600, last_seen=now-300)
        body = dict(kind='report', content=pack([{**source, **changes}]))
        store = self.app.vulns.store
        plan = store.preview(self.scope, body)
        self.assertFalse(plan['errors'])
        store.commit(self.scope, dict(body, digest=plan['digest'], confirm=True))
        return next(row for row in store.list(self.scope) if row['asset_id'] == asset)

    def create(self, asset, assignee=None):
        row = self.load(asset)
        return self.app.repairs.dispatch('create', dict(scope=self.scope, vid=row['id'], rev=row['rev'],
                                         goal='核对演练变更', assignee=assignee or self.app.desk.actor, minutes=60))

    def act(self, o, action, **values):
        return self.app.repairs.dispatch(action, dict(scope=self.scope, id=o['id'], rev=o['rev'], **values))

    def submit(self, o, app=None):
        desk = (app or self.app).desk
        job = next(j for j in desk.dashboard(self.scope)['jobs'] if j['id'] == o['job'])
        desk.dispatch('act', dict(scope=self.scope, id=job['id'], revision=job['rev'], action='submit',
                                  performed=self.clock.return_value-60, note='PRIVATE-receipt'))

    def check(self, o, result='clear'):
        asset = o['baseline']['asset_id']
        evidence = dict(asset_id=asset, cve='CVE-2099-7111', component='PRIVATE-lib', version='1.1',
                        observed_at=self.clock.return_value-2, result=result, source='PRIVATE-check',
                        reference='PRIVATE-retest')
        return self.act(o, 'verify', evidence=evidence)

    def close(self, asset):
        o = self.create(asset)
        self.submit(o)
        proof = self.check(self.act(o, 'detail'))
        self.assertEqual(proof['state'], 'verified')
        return self.act(proof, 'close', note='PRIVATE-checked')

    def decide(self, item, decision='confirm'):
        return self.app.recurrences.decide(self.scope, dict(id=item['id'], rev=item['rev'],
                                           decision=decision, note='PRIVATE-decision'))

    def demo(self):
        self.scope = DEMO
        self.app.post('/api/mode', dict(mode='demo'))
        self.app.governance.dispatch('demo', dict(scope=DEMO, confirm=True))
        item, = self.app.recurrences.dashboard(DEMO)
        return item

    def test_empty_unknown_strict_arguments(self):
        board = self.board()
        for period in board['periods']:
            for key in ('coverage', 'relapse_rate', 'on_time', 'follow_rate'):
                self.assertIsNone(period['stats'][key])
        self.assertIn('没有个人样本', self.post('export', request(board))['markdown'])
        for value in (True, '7', 0, None, 365, 7.0):
            self.reject(400, self.post, 'report', dict(request(board, False), days=value))
        self.reject(403, self.post, 'export', dict(request(board), actor='other'))
        self.reject(403, self.post, 'export', dict(request(board), workspace='a'*64))
        self.reject(400, self.post, 'export', dict(request(board), markdown='PRIVATE'))
        self.reject(409, self.post, 'export', dict(request(board), revision='0'*64))
        self.reject(409, self.post, 'export', dict(request(board), now=True))
        self.reject(404, self.post, 'delete', {})
        self.clock.return_value += 3601
        self.reject(409, self.post, 'export', request(board))

    def test_http_routing_and_caps(self):
        if not hasattr(self.app, 'outcomes'):
            self.skipTest('requires application wiring')
        board = self.app.get('/api/outcomes')
        self.assertEqual(board, self.board())
        result = self.app.post('/api/outcomes/export', request(board))
        self.assertEqual(result['revision'], board['revision'])
        for action, caps in (('report', set()), ('attribute', {'investigate'}), ('export', {'export'})):
            self.assertEqual(permissions('/api/outcomes/'+action, 'POST', {}), caps)
        self.assertEqual(permissions('/api/outcomes', 'GET', {}), set())
        self.reject(404, permissions, '/api/outcomes/attribute', 'GET', {})

    def test_period_boundaries_sla_cancellation_and_real_rounds(self):
        self.clock.return_value = self.end - 7*DAY
        prior = self.close('PRIVATE-prior')
        pending = self.create('PRIVATE-open')
        self.clock.return_value += 1
        self.submit(pending)
        o = self.act(pending, 'detail')
        o = self.check(o, 'affected')
        self.assertEqual(o['state'], 'failed')
        o = self.act(o, 'return', note='重办', assignee='local')
        self.clock.return_value += 100
        self.submit(o)
        gap = self.check(self.act(o, 'detail'), 'unknown')
        self.assertEqual(gap['state'], 'inconclusive')
        self.assertEqual(stats(self.board(7))['insufficient'], 1)
        self.clock.return_value = self.end
        passed = self.check(gap)
        self.act(passed, 'close', note='复测核对通过')
        self.act(self.create('PRIVATE-cancel'), 'cancel', note='撤销')
        self.create('PRIVATE-new')
        board = self.board(7)
        before, after = stats(board, -2), stats(board)
        self.assertEqual((before['sample'], before['open'], before['closed'], before['coverage']), (2, 1, 1, 50))
        self.assertEqual((after['sample'], after['open'], after['closed'], after['checks']), (2, 1, 1, 3))
        self.assertEqual((after['waiting'], after['cancelled'], after['covered'], after['on_time']), (1, 1, 1, 0))
        self.assertEqual((after['mature'], after['unseen'], after['immature']), (1, 1, 1))
        self.assertIsNone(after['relapse_rate'])
        self.assertEqual(board['orders'][prior['id']]['closed'], board['periods'][-1]['start'])
        self.assertEqual(len(self.board(90)['periods']), 6)

    def test_projection_preserves_private_ledger_and_unsynced_receipt(self):
        o = self.create('PRIVATE-unsynced')
        self.submit(o)
        files = [self.app.storage.db_path, self.app.desk.path]
        original = [p.read_bytes() for p in files]
        board = self.board()
        self.assertEqual(stats(board)['missing'], 1)
        self.assertEqual(self.post('export', request(board))['revision'], board['revision'])
        self.assertEqual(original, [p.read_bytes() for p in files])
        self.assertNotIn('PRIVATE-receipt', str(board))
        self.assertNotIn('PRIVATE-feed', str(board))
        received = self.act(o, 'detail')
        self.check(received, 'affected')
        self.assertEqual(stats(self.board())['failed'], 1)
        self.reject(409, self.post, 'export', request(board))

    def test_follow_window_observation_vs_decision_and_asset_isolation(self):
        self.clock.return_value -= 10*DAY
        left = self.close('PRIVATE-left')
        self.close('PRIVATE-right')
        self.close('PRIVATE-late')
        self.clock.return_value += DAY
        self.load('PRIVATE-left')
        first, = self.app.recurrences.dashboard(self.scope)
        self.decide(first)
        self.load('PRIVATE-right', confirmed=False, version='1.1', evidence=pack(dict(result='clear', reference='R2')))
        self.load('PRIVATE-late')
        late = next(i for i in self.app.recurrences.dashboard(self.scope) if i['asset_id'] == 'PRIVATE-late')
        self.clock.return_value = self.end
        self.decide(late)
        data = self.board(7)
        s = stats(data)
        self.assertEqual((s['mature'], s['decisive'], s['relapsed'], s['unresolved']), (3, 2, 1, 1))
        self.assertEqual((s['relapse_rate'], s['follow_rate']), (50, 66.7))
        self.assertEqual((stats(data, -2)['confirmed'], stats(data, -2)['causes']['unknown']), (2, 2))
        self.assertEqual(data['observations'][first['id']]['order'], left['id'])
        by_asset = {group['asset']: group['stats'] for group in data['periods'][-1]['assets']}
        self.assertEqual(by_asset['PRIVATE-left']['relapse_rate'], 100)
        self.assertEqual(by_asset['PRIVATE-right']['relapse_rate'], 0)
        self.assertIsNone(by_asset['PRIVATE-late']['relapse_rate'])
        self.assertEqual(stats(data)['observed'], 0)

    def test_repeated_reports_history_and_unknown_separate_from_unattributed(self):
        self.clock.return_value -= 10*DAY
        self.close('PRIVATE-sample')
        self.clock.return_value += DAY
        self.load('PRIVATE-sample', last_seen=0)
        self.load('PRIVATE-sample', last_seen=self.end-11*DAY, first_seen=self.end-12*DAY)
        self.load('PRIVATE-sample')
        self.load('PRIVATE-sample')
        self.clock.return_value = self.end
        data = self.board()
        s = stats(data)
        self.assertEqual((s['observed'], s['unverified'], s['causes']['unknown'], data['historical']), (2, 2, 0, 1))
        self.assertEqual((s['unresolved'], s['inconclusive'], s['suspected']), (1, 1, 1))
        self.assertIsNone(s['relapse_rate'])

    def test_manual_attribution_revisions_export_restart_and_source_isolation(self):
        item = self.demo()
        key = item['id']
        self.reject(409, self.post, 'attribute', attribute(self.board(), key))
        self.decide(item)
        before = self.board()
        valid = attribute(before, key)
        for changes in (dict(cause='made-up'), dict(confirm=1), dict(reference=''), dict(reference='https://wrong')):
            self.reject(400, self.post, 'attribute', dict(valid, **changes))
        self.reject(409, self.post, 'attribute', dict(valid, rev=True))
        self.assertEqual(self.post('attribute', valid)['rev'], 1)
        self.reject(409, self.post, 'attribute', valid)
        self.reject(409, self.post, 'export', request(before))
        self.service = Outcomes(self.app)
        after = self.board()
        self.assertEqual(stats(after)['causes']['rollback'], 1)
        self.assertEqual(stats(after)['causes']['unknown'], 0)
        md = self.post('export', request(after))['markdown']
        for private in (key, 'PRIVATE', 'training-archive', '192.0.2.', 'CVE-', 'DEMO-CHECK', 'local', DEMO):
            self.assertNotIn(private, md)
        for label in ('合成演练', 'A001', '证据覆盖', '版本回退', '不代表全公司'):
            self.assertIn(label, md)
        self.post('attribute', attribute(after, key, cause='unknown', reference='撤回-2'))
        self.assertEqual(self.board()['observations'][key]['rev'], 2)
        self.assertEqual(stats(self.board())['causes']['unknown'], 1)
        self.app.post('/api/mode', dict(mode='live'))
        self.scope = OFFLINE
        self.assertFalse(self.board()['orders'])
        self.reject(409, self.post, 'export', request(after))

    def test_revocation_inside_write_rolls_back_private_history(self):
        item = self.demo()
        self.decide(item)
        board = self.board()
        first = self.service._access(self.scope, 'attribute')
        with patch.object(self.service, '_access', side_effect=[first, AppError('已撤权', 403)]):
            self.reject(403, self.post, 'attribute', attribute(board, item['id']))
        self.assertEqual(self.board(), board)
        with self.app.storage.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM inc_outcomes').fetchone()[0], 0)

    def test_same_order_with_two_decisions_is_one_mature_sample(self):
        self.clock.return_value -= 7*DAY
        self.close('PRIVATE-repeat')
        self.clock.return_value += DAY
        self.load('PRIVATE-repeat')
        first, = self.app.recurrences.dashboard(self.scope)
        self.decide(first, 'dismiss')
        self.clock.return_value = self.end
        self.load('PRIVATE-repeat', last_seen=self.end)
        second, _ = self.app.recurrences.dashboard(self.scope)
        self.decide(second)
        s = stats(self.board(7))
        self.assertEqual((s['observed'], s['dismissed'], s['confirmed']), (2, 1, 1))
        self.assertEqual((s['relapsed'], s['mature'], s['decisive'], s['relapse_rate']), (1, 1, 1, 100))

    def test_malformed_records_and_read_errors_are_not_zero(self):
        self.demo()
        with patch.object(outcomes, '_private', side_effect=sqlite3.OperationalError('PRIVATE')):
            self.reject(503, self.board)
        with self.app.storage.connect() as db:
            order = json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])
            order['verification']['state'] = 'failed'
            db.execute('UPDATE inc_repair_orders SET doc=?', (pack(order),))
        self.reject(409, self.board)
        with patch.object(self.app.desk, 'actor', 'other'):
            self.reject(403, self.board)

    def team(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'team', 'https://synthetic.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        self.app = team.workspace('alice')
        self.service = Outcomes(self.app)
        with team.identity.connect(True) as db:
            db.execute("""INSERT INTO members VALUES('bob','["analyst"]','',1)""")
        return team

    def test_shared_tasks_use_live_desk_visibility_never_private_owner_data(self):
        team = self.team()
        bob, carol = team.workspace('bob'), team.workspace('carol')
        order = self.create('PRIVATE-host', 'bob')
        self.create('PRIVATE-local')
        self.submit(order, bob)
        reader = Outcomes(bob)
        data = reader.dashboard()
        self.assertFalse(data['orders'])
        self.assertEqual(data['periods'][-1]['shared'], [dict(id=order['job'], state='submitted')])
        self.assertEqual(Outcomes(carol).dashboard()['periods'][-1]['shared'], [])
        for leak in ('PRIVATE', 'alice', order['vid'], order['id']):
            self.assertNotIn(leak, str(data))
        with team.identity.connect(True) as db:
            db.execute("UPDATE members SET roles='[]',rev=rev+1 WHERE name='bob'")
        self.assertEqual(reader.dashboard()['periods'][-1]['shared'], [])
        self.reject(403, reader.dispatch, 'export', request(data))
        with patch.object(self.app, 'storage', bob.storage):
            self.reject(403, self.board)

    def test_read_only_audit_revocation_and_permission_change_during_export(self):
        team = self.team()
        self.app = team.workspace('bob')
        self.service = Outcomes(self.app)
        item = self.demo()
        self.decide(item)
        data = self.board()
        self.assertTrue(data['can_export'])
        original = outcomes._markdown

        # Change permissions on the final access check, outside a SQLite reader lock.
        with patch.object(team.identity, 'permits', wraps=team.identity.permits) as permits:
            def change(board):
                result = original(board)
                permits.side_effect = lambda name, *caps, **kw: not caps
                return result
            with patch.object(outcomes, '_markdown', side_effect=change):
                self.reject(403, self.post, 'export', request(data))
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET rev=rev+1,profile='read' WHERE name='bob'")
        for roles in ('[]', '["auditor"]'):
            with team.identity.connect(True) as db:
                db.execute("UPDATE members SET roles=? WHERE name='bob'", (roles,))
            view = self.board()
            self.assertEqual(stats(view)['confirmed'], 1)
            self.assertFalse(view['can_export'] or view['can_attribute'])
            self.reject(403, self.post, 'export', request(view))
            self.reject(403, self.post, 'attribute', attribute(view, item['id']))
        team.roster.write_text('alice\n')
        self.reject(403, self.board)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresOutcomeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_same_actor_scope_different_tenant_and_read_only_peer(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        sessions = [f.login(actor, tenant) for actor, tenant in (
            ('alice', f.east), ('alice', f.south), ('bob', f.east))]
        owner, other, reader = sessions
        for session in sessions:
            f.call('/api/mode', session, dict(mode='demo'))
        f.call('/api/governance/demo', owner, dict(scope=DEMO, confirm=True))
        board = f.call('/api/outcomes', owner)[1]
        item, = board['observations'].values()
        f.call('/api/governance/decide', owner, dict(scope=DEMO, id=item['id'], rev=1,
                                                    decision='confirm', note='合成核对'))
        board = f.call('/api/outcomes', owner)[1]
        body = attribute(board, item['id'])
        f.call('/api/outcomes/attribute', owner, body)
        f.call('/api/outcomes/attribute', owner, body, status=409)
        updated = f.call('/api/outcomes', owner)[1]
        self.assertEqual(stats(updated)['causes']['rollback'], 1)
        self.assertNotIn('PRIVATE', f.call('/api/outcomes/export', owner, request(updated))[1]['markdown'])
        for session, actor, tenant in ((reader, 'bob', f.east), (other, 'alice', f.south)):
            result = f.call('/api/outcomes', session, HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.east)[1]
            self.assertFalse(result['orders'] or result['observations'])
            self.assertEqual((result['actor'], result['tenant']), (actor, tenant))
            f.call('/api/outcomes/attribute', session, body, status=403)
            f.call('/api/outcomes/export', session, request(updated), status=403)
            with f.db.connect(tenant, actor) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM inc_outcomes').fetchone()[0], 0)
