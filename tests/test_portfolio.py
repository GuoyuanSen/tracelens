"""Isolated local and Team ledgers. All jobs and evidence are synthetic."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens import portfolio
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.intelligence import OFFLINE
from tracelens.memory_index import pack
from tracelens.portfolio import DAY
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def request(board, action='export', **changes):
    fields = portfolio.CONTEXT | (set() if action == 'report' else portfolio.SNAPSHOT)
    body = {k: board[k] for k in fields}
    if action == 'export':
        body['group'] = ''
    if action in ('share', 'revoke'):
        body.update(id=board['rows'][0]['id'], confirm=True)
    return dict(body, **changes)


def view(app, name='mine', days=30):
    service = app.portfolio
    return service.dispatch('report', request(service.dashboard(), 'report', view=name, days=days))


def load(app, asset, **changes):
    scope = app.intel.scope()
    at = int(time.time())
    row = dict(cve='CVE-2099-7171', asset_id=asset, component='PRIVATE-library', confirmed=True,
               version='1.0', fixed_version='1.1', evidence='PRIVATE；修复版本：1.1', severity='high',
               source='PRIVATE-feed', first_seen=at-3600, last_seen=at-300)
    body = dict(kind='report', content=pack([{**row, **changes}]))
    store = app.vulns.store
    plan = store.preview(scope, body)
    store.commit(scope, dict(body, digest=plan['digest'], confirm=True))
    return next(r for r in store.list(scope) if r['asset_id'] == asset)


def create(app, asset='PRIVATE-host', who=None):
    row = load(app, asset)
    return app.repairs.dispatch('create', dict(scope=app.intel.scope(), vid=row['id'], rev=row['rev'],
                                goal='合成任务目标', assignee=who or app.desk.actor, minutes=60))


def act(app, order, action, **args):
    return app.repairs.dispatch(action, dict(scope=app.intel.scope(), id=order['id'], rev=order['rev'], **args))


def submit(app, order):
    scope = app.intel.scope()
    job = next(j for j in app.desk.dashboard(scope)['jobs'] if j['id'] == order['job'])
    app.desk.dispatch('act', dict(scope=scope, id=job['id'], revision=job['rev'], action='submit',
                                 performed=int(time.time())-60, note='PRIVATE-receipt'))


def verify(app, order, result='clear'):
    evidence = dict(asset_id=order['baseline']['asset_id'], cve='CVE-2099-7171', component='PRIVATE-library',
                    version='1.1', observed_at=int(time.time())-2, result=result, source='PRIVATE-check',
                    reference='PRIVATE-retest')
    return act(app, act(app, order, 'detail'), 'verify', evidence=evidence)


class PortfolioTests(unittest.TestCase):
    def setUp(self):
        self.guard(patch.dict(os.environ, {}, clear=True))
        self.guard(patch('tracelens.watch.Watch.start'))
        for fn in ('socket.getaddrinfo', 'socket.socket.connect'):
            block = self.guard(patch(fn, side_effect=AssertionError('external request')))
            self.addCleanup(block.assert_not_called)
        self.clock = self.guard(patch('time.time', return_value=int(time.time())))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = Application(Storage(self.root / 'local'))

    def guard(self, mock):
        result = mock.start()
        self.addCleanup(mock.stop)
        return result

    def team(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\ndave\n')
        self.org = Team(self.root / 'team', 'https://synthetic.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(self.org.stop)
        self.app, self.bob, self.carol, self.dave = map(self.org.workspace, ('alice', 'bob', 'carol', 'dave'))
        with self.org.identity.connect(True) as db:
            for name, role, unit in [('bob', 'analyst', 'BLUE-OPS'), ('carol', 'lead', 'RED-OPS'),
                                     ('dave', 'analyst', 'GREEN-OPS')]:
                db.execute('INSERT INTO members VALUES(?,?,?,1)', (name, pack([role]), unit))

    def reject(self, status, fn, *args):
        with self.assertRaises(AppError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.status, status, str(caught.exception))
        self.assertNotIn('PRIVATE', str(caught.exception))

    def publish(self, action='share'):
        current = view(self.app)
        return self.app.portfolio.dispatch(action, request(current, action))

    def test_protocol_and_unknown_empty_sample(self):
        board = self.app.get('/api/portfolio')
        self.assertEqual(board['view'], 'mine')
        self.assertEqual(board['rows'], [])
        result = self.app.post('/api/portfolio/export', request(board))
        self.assertIn('无分母', result['markdown'])
        self.assertNotIn('0.0%', result['markdown'])
        self.assertIn('无法评价', result['markdown'])
        path = '/api/portfolio'
        self.assertEqual(permissions(path, 'GET', {}), set())
        for action, expected in [('report', set()), ('export', {'export'}), ('share', {'investigate'}),
                                 ('revoke', {'investigate'})]:
            self.assertEqual(permissions(path+'/'+action, 'POST', {}), expected)
        self.reject(404, permissions, path+'/share', 'GET', {})
        self.reject(404, self.app.portfolio.dispatch, 'unknown', {})
        for code, change in [(400, {'days': True}), (400, {'tenant': 'other'}), (400, {'view': 'bad'}),
                             (403, {'actor': 'alice'}), (403, {'workspace': None}), (403, {'view': 'team'}),
                             (409, {'scope': DEMO_SOURCE}), (409, {'now': True}), (409, {'group': 'PRIVATE'}),
                             (409, {'now': board['now']-3601}), (409, {'revision': 'x'})]:
            self.reject(code, self.app.portfolio.dispatch, 'export', dict(request(board), **change))

    def test_exercise_never_reads_or_writes_private_records(self):
        create(self.app)
        exercise = request(self.app.portfolio.dashboard(), 'report', view='exercise')
        with patch('tracelens.outcomes._private', side_effect=AssertionError('private read')):
            with patch.object(portfolio, '_latest', side_effect=AssertionError('task read')):
                b = self.app.portfolio.dispatch('report', exercise)
                report = self.app.portfolio.dispatch('export', request(b, group=b['groups'][0]['code']))
        self.assertTrue(b['demo'])
        self.assertEqual(b['stats']['groups_missing'], 1)
        self.assertIn('合成演练', report['markdown'])
        self.assertNotIn('G02', report['markdown'])
        self.assertNotIn('PRIVATE', str(b))
        self.assertEqual(len(view(self.app)['rows']), 1)

    def test_real_demo_and_source_isolation(self):
        order = create(self.app)
        before = view(self.app)
        self.app.post('/api/mode', dict(mode='demo'))
        self.app.post('/api/governance/demo', dict(scope=DEMO_SOURCE, confirm=True))
        b = view(self.app)
        self.assertNotIn(order['id'], str(b))
        self.assertTrue(b['demo'])
        self.assertEqual((b['stats']['covered'], b['stats']['suspected']), (1, 1))
        self.assertTrue(b['rows'][0]['observation'])
        self.reject(409, self.app.portfolio.dispatch, 'export', request(before))
        self.clock.return_value += 31 * DAY
        self.assertFalse(view(self.app)['rows'])
        self.assertEqual(view(self.app, days=90)['stats']['closed'], 1)

    def test_multi_round_receipts_and_private_return_remove_prior_team_evidence(self):
        self.team()
        order = create(self.app, who='bob')
        create(self.app, 'PRIVATE-local')
        self.assertEqual(len(view(self.app)['rows']), 2)
        self.assertEqual(len(self.app.portfolio.dashboard()['rows']), 1)
        submit(self.bob, order)
        first = verify(self.app, order, 'affected')
        owner = view(self.app)
        self.app.portfolio.dispatch('share', request(owner, 'share', id=order['id']))
        old = self.carol.portfolio.dashboard()
        self.assertEqual(old['stats']['failed'], 1)
        second = act(self.app, first, 'return', assignee='dave', note='PRIVATE-return')
        self.assertFalse(self.bob.portfolio.dashboard()['rows'])
        self.reject(409, self.carol.portfolio.dispatch, 'export', request(old))
        self.clock.return_value += 300
        submit(self.dave, second)
        received = self.carol.portfolio.dashboard()
        self.assertEqual((received['stats']['sample'], received['stats']['hidden']), (1, 1))
        self.assertEqual(received['rows'][0]['round'], 2)
        self.assertNotIn(order['job'], str(received))
        self.assertEqual(received['stats']['covered'], 0)
        current = act(self.app, second, 'detail')
        self.assertEqual(view(self.app)['stats']['missing'], 1)
        private = act(self.app, current, 'return', assignee='alice', note='PRIVATE-back')
        self.assertEqual(private['round'], 3)
        for app in (self.app, self.carol, self.dave):
            self.assertFalse(app.portfolio.dashboard()['rows'])
        self.assertEqual(view(self.app)['stats']['sample'], 2)

    def test_share_is_opt_in_minimal_and_revocable(self):
        self.team()
        order = create(self.app, who='bob')
        submit(self.bob, order)
        # A dashboard may project the receipt but must not write it to Repairs.
        before = view(self.app)
        self.assertTrue(before['rows'][0]['eligible'])
        with self.app.storage.connect() as db:
            self.assertEqual(json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])['state'], 'assigned')
        self.reject(400, self.app.portfolio.dispatch, 'share', request(before, 'share', confirm=1))
        self.reject(403, self.bob.portfolio.dispatch, 'share', request(before, 'share'))
        self.reject(403, self.app.portfolio.dispatch, 'share', request(before, 'share', id='a'*32))
        verify(self.app, order, 'affected')
        self.reject(409, self.app.portfolio.dispatch, 'share', request(before, 'share'))
        data = self.bob.portfolio.dashboard()
        self.assertEqual(data['stats']['hidden'], 1)
        self.assertEqual(data['stats']['assessable'], 0)
        self.assertFalse(self.dave.portfolio.dashboard()['rows'])
        share = request(view(self.app), 'share')
        self.app.portfolio.dispatch('share', share)
        after = self.bob.portfolio.dashboard()
        self.assertEqual(after['stats']['failed'], 1)
        with self.bob.desk.connect() as db:
            raw = db.execute('SELECT doc FROM desk.inc_portfolio').fetchone()[0]
        for private in ('PRIVATE', 'alice', '合成任务目标', order['id'], order['vid'], OFFLINE):
            self.assertNotIn(private, raw)
        for private in ('PRIVATE', 'alice', order['id'], order['vid'], '合成任务目标'):
            self.assertNotIn(private, str(after))
        self.assertEqual(after['rows'][0]['id'], order['job'])
        self.publish('revoke')
        self.assertEqual(self.bob.portfolio.dashboard()['stats']['hidden'], 1)
        self.reject(409, self.bob.portfolio.dispatch, 'export', request(after))
        self.reject(409, self.app.portfolio.dispatch, 'share', share)
        self.publish()
        self.clock.return_value += portfolio.TTL
        self.assertEqual(self.carol.portfolio.dashboard()['stats']['hidden'], 1)

    def test_coverage_and_confirmation_do_not_multiply_observations(self):
        self.team()
        order = create(self.app, who='bob')
        submit(self.bob, order)
        closed = act(self.app, verify(self.app, order), 'close', note='PRIVATE-closed')
        self.publish()
        self.assertEqual(self.carol.portfolio.dashboard()['stats']['unseen'], 1)
        for _ in range(2):
            self.clock.return_value += 1000
            load(self.app, 'PRIVATE-host')
        latest = self.app.recurrences.dashboard(OFFLINE)[0]
        self.app.recurrences.decide(OFFLINE, dict(id=latest['id'], rev=latest['rev'],
                                               decision='confirm', note='PRIVATE-follow'))
        own = view(self.app)
        self.assertEqual(own['rows'][0]['observation'], latest['id'])
        self.assertEqual(own['stats']['confirmed'], 1)
        # Publication is a frozen projection, never a live grant to a private ledger.
        self.assertEqual(self.carol.portfolio.dashboard()['stats']['confirmed'], 0)
        self.publish()
        data = self.carol.portfolio.dashboard()
        self.assertEqual([data['stats'][k] for k in ('sample', 'closed', 'covered', 'confirmed', 'decisive')], [1]*5)
        self.assertNotIn(latest['id'], str(data))
        report = self.carol.portfolio.dispatch('export', request(data))['markdown']
        self.assertIn('确认复发占明确结论 1/1', report)
        self.assertNotIn('合成演练', report)
        for token in ('PRIVATE', 'BLUE', 'GREEN', 'alice', 'bob', OFFLINE, closed['id'], closed['job'], 'CVE-'):
            self.assertNotIn(token, report)

    def test_due_inclusive_group_denominators_and_cancelled(self):
        self.team()
        o = create(self.app, who='bob')
        cancel = create(self.app, 'PRIVATE-revoked', 'dave')
        act(self.app, cancel, 'cancel', note='PRIVATE')
        self.clock.return_value = o['due']
        b = self.carol.portfolio.dashboard()
        s = b['stats']
        self.assertEqual([s[k] for k in ('sample', 'open', 'overdue', 'missing_receipt', 'due',
                                         'groups_due', 'groups_missing')], [1]*7)
        self.assertEqual([g['stats']['sample'] for g in b['groups']], [1, 0])
        submit(self.bob, o)
        s = self.carol.portfolio.dashboard()['stats']
        self.assertEqual([s[k] for k in ('missing_receipt', 'overdue', 'open', 'closed', 'gaps')], [0]*5)
        self.assertEqual(s['hidden'], 1)
        self.publish()
        s = self.carol.portfolio.dashboard()['stats']
        self.assertEqual((s['gaps'], s['overdue'], s['missing']), (1, 1, 1))

    def test_read_only_roster_and_revoked_roles(self):
        self.team()
        order = create(self.app, who='bob')
        submit(self.bob, order)
        self.publish()
        old = self.carol.portfolio.dashboard()
        with self.org.identity.connect(True) as db:
            db.execute("UPDATE members SET roles='[\"auditor\"]',rev=rev+1 WHERE name='carol'")
        audit = self.carol.portfolio.dashboard()
        self.assertTrue(audit['rows'])
        self.assertFalse(audit['can_export'] or audit['can_share'])
        self.reject(403, self.carol.portfolio.dispatch, 'export', request(audit))
        self.reject(403, self.carol.portfolio.dispatch, 'export', request(old))
        self.reject(403, self.carol.portfolio.dispatch, 'share', request(audit, 'share', view='mine'))
        actor = self.bob.portfolio.dashboard()
        with self.org.identity.connect(True) as db:
            db.execute("UPDATE members SET roles='[]',rev=rev+1 WHERE name='bob'")
        self.assertFalse(self.bob.portfolio.dashboard()['rows'])
        self.assertFalse(self.carol.portfolio.dashboard()['rows'])
        self.reject(403, self.bob.portfolio.dispatch, 'export', request(actor))
        self.org.roster.write_text('alice\n')
        self.reject(403, self.carol.portfolio.dashboard)

    def test_revocation_during_render_never_returns_old_markdown(self):
        self.team()
        o = create(self.app, who='bob')
        submit(self.bob, o)
        self.publish()
        report = request(self.carol.portfolio.dashboard())
        original = portfolio._markdown

        def revoke(board, selected):
            output = original(board, selected)
            self.publish('revoke')
            return output

        with patch.object(portfolio, '_markdown', side_effect=revoke):
            self.reject(409, self.carol.portfolio.dispatch, 'export', report)

        def restrict(board, selected):
            with self.org.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='carol'")
            return original(board, selected)

        with patch.object(portfolio, '_markdown', side_effect=restrict):
            self.reject(403, self.carol.portfolio.dispatch, 'export', request(self.carol.portfolio.dashboard()))

    def test_corrupt_inputs_and_wrong_workspace_fail_closed(self):
        self.team()
        create(self.app, who='bob')
        with patch.object(self.app, 'storage', self.bob.storage):
            self.reject(403, self.app.portfolio.dashboard)
        with self.app.desk.connect(True) as db:
            db.execute('UPDATE desk.jobs SET due=due+1')
        self.reject(409, self.app.portfolio.dashboard)
        self.reject(409, view, self.app)
        with patch.object(portfolio, '_latest', side_effect=RuntimeError('PRIVATE')):
            self.reject(503, self.bob.portfolio.dashboard)


@unittest.skipUnless(os.getenv('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresPortfolioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_same_actor_and_demo_scope_different_customers(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner = f.login('alice', f.east)
        peer = f.login('bob', f.east)
        other = f.login('alice', f.south)
        for session in (owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        path = '/api/portfolio'
        readonly = f.call(path, peer)[1]
        self.assertFalse(readonly['can_export'])
        f.call(path+'/export', peer, request(readonly), status=403)
        user = next(m for m in f.call('/api/identity', owner)[1]['members'] if m['name'] == 'bob')
        f.call('/api/identity/member', owner, dict(member='bob', roles=['analyst'], unit='BLUE-OPS',
                                                  profile='operator', rev=user['rev'], revision=user['revision']))
        peer = f.login('bob', f.east)
        alice, bob = f.a.team.workspace('alice'), f.a.team.workspace('bob')
        order = create(alice, who='bob')
        submit(bob, order)
        verify(alice, order, 'affected')
        board = f.call(path, owner)[1]
        self.assertEqual(board['stats']['hidden'], 1)
        mine = f.call(path+'/report', owner, request(board, 'report', view='mine'))[1]
        f.call(path+'/share', owner, request(mine, 'share'))
        peer_data = f.call(path, peer)[1]
        self.assertEqual(peer_data['stats']['failed'], 1)
        self.assertNotIn('PRIVATE', str(peer_data))
        self.assertNotIn('BLUE-OPS', f.call(path+'/export', peer, request(peer_data))[1]['markdown'])
        empty = f.call(path, other, HTTP_X_TRACELENS_TENANT=f.east)[1]
        self.assertEqual((empty['tenant'], empty['rows']), (f.south, []))
        f.call(path+'/export', other, request(board), status=403)
        f.call(path+'/share', other, request(mine, 'share'), status=403)
        with f.db.connect(f.south, 'alice') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM inc_portfolio').fetchone()[0], 0)
        f.call(path+'/revoke', owner, request(view(alice), 'revoke'))
        f.call(path+'/export', peer, request(peer_data), status=409)
