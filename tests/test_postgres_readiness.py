"""Readiness through real Team sessions on the opt-in, disposable PostgreSQL fixture."""
import unittest
from unittest.mock import patch

import test_postgres
from test_asset_flow import assignment, finance
from tracelens import __version__
from tracelens.demo import DEMO_SOURCE
from tracelens.tdp import AppError

API = '/api/readiness'
EXPORT = API + '/export'


def states(board):
    return {item['id']: item['state'] for item in board['items']}


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresReadiness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        guard = patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call'))
        outbound = guard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(outbound.assert_not_called)
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.owner = self.demo('alice', self.f.east)

    def demo(self, actor, tenant):
        session = self.f.login(actor, tenant)
        self.f.call('/api/mode', session, dict(mode='demo'))
        return session

    def grant(self, profile, role='analyst'):
        members = self.f.call('/api/identity', self.owner)[1]['members']
        bob = next(m for m in members if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', roles=[role], unit='SOC',
                    profile=profile, rev=bob['rev'], revision=bob['revision']))
        return self.f.login('bob', self.f.east)

    def board(self, session, **headers):
        board = self.f.call(API, session, **headers)[1]
        self.assertTrue(board['team'])
        self.assertEqual(board['version'], __version__)
        self.assertEqual(states(board)['schema'], 'ok')
        self.assertEqual(board['demo'], board['scope'] == DEMO_SOURCE)
        items = board['items']
        self.assertTrue(items)
        self.assertEqual(len({i['id'] for i in items}), len(items))
        counts = dict(total=len(items), ok=0, attention=0, unknown=0)
        for item in items:
            self.assertIn(item['state'], ('ok', 'attention', 'unknown'))
            counts[item['state']] += 1
        self.assertEqual(board['metrics'], counts)
        return board

    def test_export_requires_a_current_non_auditor_grant(self):
        f = self.f
        platform = f.login('ops', '')
        args = dict(scope=DEMO_SOURCE)
        f.call(API, platform, status=403)
        f.call(EXPORT, platform, args, status=403)
        viewer = self.demo('bob', f.east)
        forged = dict(HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.south)
        board = self.board(viewer, **forged)
        self.assertEqual((board['actor'], board['can_export']), ('bob', False))
        f.call(EXPORT, viewer, args, status=403, **forged)

        export_only = f.call('/api/identity/profile', self.owner,
                             dict(label='诊断报告导出', caps=['export']))[1]['id']
        reporter = self.grant(export_only)
        self.assertTrue(self.board(reporter)['can_export'])
        f.call(EXPORT, (reporter[0], 'invalid'), args, status=403)
        self.assertTrue(f.call(EXPORT, reporter, args)[1]['markdown'].strip())
        workspace = f.a.team.workspace('bob')
        auditor = self.grant('operator', 'auditor')
        f.call(API, reporter, status=401)
        f.call(EXPORT, reporter, args, status=401)
        self.assertFalse(self.board(auditor)['can_export'])
        f.call(EXPORT, auditor, args, status=403, **forged)
        # A resolved Application must recheck authorization even without the Team gate.
        with self.assertRaises(AppError) as denied:
            workspace.post(EXPORT, args)
        self.assertEqual(denied.exception.status, 403)

    def test_same_scope_checks_are_private_by_account_and_tenant(self):
        f = self.f
        peers = [(self.demo('bob', f.east), f.east, 'bob'),
                 (self.demo('alice', f.south), f.south, 'alice')]
        empty = [self.board(session)['items'] for session, _, _ in peers]
        original = self.board(self.owner)
        self.assertTrue(original['demo'] and original['can_export'])
        for key in ('evidence', 'volume', 'reviews', 'sync', 'watch'):
            self.assertEqual(states(original)[key], 'unknown')
        created = f.call('/api/vulns/demo', self.owner, dict(scope=DEMO_SOURCE, confirm=True))[1]
        self.assertEqual(created['created'], 6)

        # No WHERE clause: exercise the PostgreSQL binding used by the aggregate queries.
        def ledger(tenant, actor):
            with f.db.connect(tenant, actor) as tx:
                return tx.db.execute('SELECT id,doc FROM inc_vulns ORDER BY id').fetchall()

        rows = ledger(f.east, 'alice')
        self.assertEqual(len(rows), 6)
        asset = finance(f.call('/api/assets', self.owner)[1])
        due = original['now'] + 86400
        args = assignment(asset, '合成负责人甲', due)
        assigned = f.call('/api/assets/assign', self.owner, args)[1]
        populated = self.board(self.owner, HTTP_X_TRACELENS_TENANT=f.south, HTTP_TRACELENSUSER='bob')
        self.assertEqual(states(populated)['evidence'], 'attention')
        self.assertEqual(states(populated)['volume'], 'ok')
        self.assertEqual(states(populated)['reviews'], 'ok')
        self.assertEqual(populated['actor'], 'alice')
        with patch('tracelens.readiness.now', return_value=due):
            self.assertEqual(states(self.board(self.owner))['reviews'], 'attention')
        report = f.call(EXPORT, self.owner, dict(scope=DEMO_SOURCE))[1]['markdown']
        self.assertTrue(report.strip())
        for item in populated['items']:
            self.assertIn(item['detail'], report)
        for value in ('alice', f.east, f.south, str(f.root), DEMO_SOURCE, '192.0.2.', '周宁',
                      args['responsible'], args['note'], args['label'], assigned['id'],
                      '财务报表服务', 'CVE-2099', 'vendor.example.org', self.owner[1], rows[0][0]):
            self.assertNotIn(value, report)
            self.assertNotIn(value, str(populated['items']))
        for (session, tenant, actor), before in zip(peers, empty):
            with self.subTest(tenant=tenant, actor=actor):
                self.assertEqual(ledger(tenant, actor), [])
                peer = self.board(session)
                self.assertEqual((peer['scope'], peer['actor']), (DEMO_SOURCE, actor))
                self.assertEqual(peer['items'], before)
                if peer['can_export']:
                    other = f.call(EXPORT, session, dict(scope=DEMO_SOURCE))[1]['markdown']
                    for item in peer['items']:
                        self.assertIn(item['detail'], other)
                    self.assertNotEqual(other, report)
        self.assertEqual(ledger(f.east, 'alice'), rows)
        self.assertEqual(finance(f.call('/api/assets', self.owner)[1]), assigned)
        self.assertEqual(self.board(self.owner)['items'], populated['items'])

    def test_old_scope_and_session_cannot_export_after_switch(self):
        f = self.f
        f.call('/api/vulns/demo', self.owner, dict(scope=DEMO_SOURCE, confirm=True))
        demo = self.board(self.owner)
        f.call('/api/mode', self.owner, dict(mode='live'))
        current = self.board(self.owner)
        self.assertFalse(current['demo'])
        self.assertEqual(states(current)['evidence'], 'unknown')
        self.assertEqual(states(current)['volume'], 'unknown')
        f.call(EXPORT, self.owner, dict(scope=demo['scope']), status=409)
        report = f.call(EXPORT, self.owner, dict(scope=current['scope']))[1]['markdown']
        self.assertNotIn('east.example.org', report)
        f.call('/api/mode', self.owner, dict(mode='demo'))
        self.assertEqual(self.board(self.owner)['items'], demo['items'])
        f.call(EXPORT, self.owner, dict(scope=current['scope']), status=409)
        f.call('/api/tenants/switch', self.owner, dict(slug=f.south))
        f.call(API, self.owner, status=401)
        f.call(EXPORT, self.owner, dict(scope=DEMO_SOURCE), status=401)
