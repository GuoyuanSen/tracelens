"""Opt-in Team WSGI and row-level checks on the disposable PostgreSQL fixture."""
import unittest
from unittest.mock import patch

import test_postgres
from test_orchestration_flow import API, CONTROL, TARGET, evidence, key, plan, step
from tracelens.demo import DEMO_SOURCE
from tracelens.tdp import AppError


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresOrchestration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        block = patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call'))
        outbound = block.start()
        self.addCleanup(block.stop)
        self.addCleanup(outbound.assert_not_called)
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.owner = self.f.login('alice', self.f.east)

    def board(self, session):
        return self.f.call(API, session)[1]

    def grant(self, profile):
        members = self.f.call('/api/identity', self.owner)[1]['members']
        bob = next(m for m in members if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', roles=['analyst'], unit='SOC',
                    profile=profile, rev=bob['rev'], revision=bob['revision']))
        return self.f.login('bob', self.f.east)

    def start(self, session, board):
        draft = self.f.call(API + '/create', session, plan(board))[1]
        run = self.f.call(API + '/start', session, step(board, draft))[1]
        self.assertEqual((run['owner'], run['state'], run['results']), (board['actor'], 'running', []))
        return run

    def test_personal_snapshots_are_not_selectable_by_a_peer(self):
        peer = self.grant('operator')
        board = self.board(self.owner)
        self.assertEqual(board['scope'], self.board(peer)['scope'])
        app = self.f.a.team.workspace('alice')
        app.storage.create(TARGET, board['scope'], evidence(board['now'], True))
        saved = self.board(self.owner)
        self.assertEqual(len(saved['sources']), 1)
        self.assertEqual(self.board(peer)['sources'], [])
        self.f.call(API + '/create', peer, plan(saved), status=404)
        self.assertEqual(self.board(peer)['runs'], [])
        self.start(self.owner, saved)

    def test_same_scope_private_by_account_and_tenant_even_without_sql_filters(self):
        f = self.f
        peer, other = self.grant('operator'), f.login('alice', f.south)
        for session in (self.owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        board = self.board(self.owner)
        self.assertTrue(board['team'] and board['demo'] and board['can_manage'] and board['can_export'])
        active = self.start(self.owner, board)

        def visible(tenant, actor):
            with f.db.connect(tenant, actor) as tx:
                return [row[0] for row in tx.db.execute('SELECT id FROM inc_orchestrations').fetchall()]

        for session, tenant, actor in ((peer, f.east, 'bob'), (other, f.south, 'alice')):
            personal = self.board(session)
            self.assertEqual((personal['scope'], personal['actor'], personal['runs']), (DEMO_SOURCE, actor, []))
            self.assertEqual(personal['metrics']['total'], 0)
            self.assertEqual(visible(tenant, actor), [])
            f.call(API + '/create', session, plan(board), status=404)
            f.call(API + '/next', session, step(board, active), status=404)
            f.call(API + '/cancel', session, step(board, active), status=404)
            f.call(API + '/export', session, key(board, active), status=404)
            own = self.start(session, personal)
            self.assertNotEqual(own['id'], active['id'])
            self.assertEqual(visible(tenant, actor), [own['id']])
        self.assertEqual(visible(f.east, 'alice'), [active['id']])
        self.assertEqual(self.board(self.owner)['runs'], [active])
        with f.db.raw() as db:
            self.assertIsNone(db.execute('SELECT id FROM inc_orchestrations LIMIT 1').fetchone())

    def test_control_and_export_are_independently_revocable_mid_run(self):
        f = self.f
        f.call(API, f.login('ops', ''), status=403)
        viewer = f.login('bob', f.east)
        f.call('/api/mode', viewer, dict(mode='demo'))
        readonly = self.board(viewer)
        self.assertFalse(readonly['can_manage'] or readonly['can_export'])
        for action in CONTROL + ('export',):
            f.call(API + '/' + action, viewer, dict(scope=DEMO_SOURCE), status=403)

        def profile(label, *caps):
            return f.call('/api/identity/profile', self.owner, dict(label=label, caps=caps))[1]['id']

        analyst = profile('合成调查', 'investigate')
        control = profile('合成本地编排', 'investigate', 'automate')
        export = profile('合成报告导出', 'export')
        operator = self.grant(control)
        board = self.board(operator)
        self.assertEqual((board['can_manage'], board['can_export']), (True, False))
        active = self.start(operator, board)
        pending = step(board, active)
        workspace = f.a.team.workspace('bob')

        # A previously resolved workspace must enforce revocation even without the WSGI gate.
        investigator = self.grant(analyst)
        f.call(API + '/next', operator, pending, status=401)
        f.call(API + '/next', investigator, pending, status=403)
        f.call(API + '/create', investigator, plan(board), status=403)
        self.assertFalse(self.board(investigator)['can_manage'])
        with self.assertRaises(AppError) as denied:
            workspace.post(API + '/next', pending)
        self.assertEqual(denied.exception.status, 403)
        self.assertEqual(self.board(investigator)['runs'], [active])

        operator = self.grant(control)
        first = f.call(API + '/next', operator, pending)[1]
        f.call(API + '/next', operator, pending, status=409)
        done = f.call(API + '/next', operator, step(board, first))[1]
        self.assertEqual((done['state'], [r['role'] for r in done['results']]), ('completed', ['network', 'review']))
        args = key(board, done)
        f.call(API + '/export', operator, args, status=403)
        reporter = self.grant(export)
        current = self.board(reporter)
        self.assertEqual((current['can_manage'], current['can_export'], current['runs']), (False, True, [done]))
        f.call(API + '/create', reporter, plan(board), status=403)
        report = f.call(API + '/export', reporter, args)[1]['markdown']
        self.assertTrue(report.strip())
        self.assertNotIn(done['name'], report)
        reader = self.grant('read')
        f.call(API + '/export', reporter, args, status=401)
        f.call(API + '/export', reader, args, status=403)
        self.assertEqual(self.board(reader)['runs'], [done])
