"""Opt-in Team WSGI and row-level isolation checks on the disposable PostgreSQL fixture."""
import unittest
from unittest.mock import patch

import test_postgres
from test_runbooks_flow import decision, key, sample
from tracelens.demo import DEMO_SOURCE
from tracelens.tdp import AppError


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresRunbooks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        guard = patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call'))
        outbound = guard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(outbound.assert_not_called)
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.owner = self.f.login('alice', self.f.east)

    def board(self, session):
        return self.f.call('/api/runbooks', session)[1]

    def grant(self, profile):
        members = self.f.call('/api/identity', self.owner)[1]['members']
        bob = next(m for m in members if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', roles=['analyst'], unit='SOC',
                    profile=profile, rev=bob['rev'], revision=bob['revision']))
        return self.f.login('bob', self.f.east)

    def publish(self, session, board):
        draft = self.f.call('/api/runbooks/create', session, sample(board))[1]
        submit = decision(board, draft, '待复核的交接记录')
        pending = self.f.call('/api/runbooks/submit', session, submit)[1]
        approve = decision(board, pending, '已核对交接单依据')
        card = self.f.call('/api/runbooks/approve', session, approve)[1]
        self.assertEqual((card['state'], card['owner']), ('published', board['actor']))
        self.f.call('/api/runbooks/approve', session, approve, status=409)
        return card

    def test_same_source_private_by_account_and_tenant(self):
        f = self.f
        peer, other = self.grant('operator'), f.login('alice', f.south)
        for session in (self.owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        board = self.board(self.owner)
        self.assertTrue(board['team'] and board['demo'] and board['can_manage'] and board['can_export'])
        card = self.publish(self.owner, board)
        args = key(board, card)
        query = dict(scope=DEMO_SOURCE, q='交接班')

        # Check database isolation before any application-level filtering by owner or source.
        def visible_ids(tenant, actor):
            with f.db.connect(tenant, actor) as tx:
                return [row[0] for row in tx.db.execute('SELECT id FROM inc_runbooks').fetchall()]

        for session, tenant, actor in ((peer, f.east, 'bob'), (other, f.south, 'alice')):
            self.assertEqual(visible_ids(tenant, actor), [])
            personal = self.board(session)
            self.assertEqual((personal['scope'], personal['actor'], personal['items']), (DEMO_SOURCE, actor, []))
            self.assertEqual(personal['metrics']['total'], 0)
            self.assertEqual(f.call('/api/runbooks/search', session, query)[1]['items'], [])
            self.assertEqual(f.call('/api/desk', session)[1]['jobs'], [])
            f.call('/api/runbooks/export', session, args, status=404)
            f.call('/api/runbooks/retire', session, decision(board, card, '复核已结束'), status=404)
            own = self.publish(session, personal)
            self.assertNotEqual(own['id'], card['id'])
            self.assertEqual(visible_ids(tenant, actor), [own['id']])
            hit, = f.call('/api/runbooks/search', session, query)[1]['items']
            self.assertEqual(hit['id'], own['id'])
        self.assertEqual(visible_ids(f.east, 'alice'), [card['id']])
        self.assertEqual(self.board(self.owner)['items'], [card])
        self.assertIn(card['title'], f.call('/api/runbooks/export', self.owner, args)[1]['markdown'])

    def test_investigate_and_export_grants_are_independent_and_revocable(self):
        f = self.f
        f.call('/api/runbooks', f.login('ops', ''), status=403)
        viewer = f.login('bob', f.east)
        readonly = self.board(viewer)
        self.assertFalse(readonly['can_manage'] or readonly['can_export'])
        for action in ('create', 'submit', 'approve', 'reject', 'revise', 'retire', 'search', 'export'):
            f.call('/api/runbooks/' + action, viewer, dict(scope=readonly['scope']), status=403)

        edit = f.call('/api/identity/profile', self.owner, dict(label='合成个人复核', caps=['investigate']))[1]
        export = f.call('/api/identity/profile', self.owner, dict(label='合成条目导出', caps=['export']))[1]
        editor = self.grant(edit['id'])
        f.call('/api/runbooks', viewer, status=401)
        board = self.board(editor)
        self.assertTrue(board['can_manage'])
        self.assertFalse(board['can_export'])
        card = self.publish(editor, board)
        query = dict(scope=board['scope'], q='')
        hit, = f.call('/api/runbooks/search', editor, query)[1]['items']
        self.assertEqual(hit['id'], card['id'])
        args = key(board, card)
        f.call('/api/runbooks/export', editor, args, status=403)
        self.assertEqual(self.board(self.owner)['items'], [])

        workspace = f.a.team.workspace('bob')
        request = decision(board, card, '权限变化前打开的表单')
        reporter = self.grant(export['id'])
        f.call('/api/runbooks/retire', editor, request, status=401)
        f.call('/api/runbooks/retire', reporter, request, status=403)
        f.call('/api/runbooks/search', reporter, query, status=403)
        with self.assertRaises(AppError) as error:
            workspace.post('/api/runbooks/retire', request)
        self.assertEqual(error.exception.status, 403)
        current = self.board(reporter)
        self.assertEqual((current['can_manage'], current['can_export'], current['items']), (False, True, [card]))
        report = f.call('/api/runbooks/export', reporter, args)[1]['markdown']
        self.assertIn(card['title'], report)
        self.assertIn(card['references'][0], report)
