"""Opt-in Team regressions using the disposable PostgreSQL tenant fixture."""
import unittest
from unittest.mock import patch

import test_postgres
from test_asset_flow import assignment, finance, review
from tracelens.demo import DEMO_SOURCE


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresAssets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        guard = patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call'))
        calls = guard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(calls.assert_not_called)
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.owner = self.f.login('alice', self.f.east)
        self.seed(self.owner)

    def seed(self, session):
        self.f.call('/api/mode', session, dict(mode='demo'))
        self.f.call('/api/vulns/demo', session, dict(scope=DEMO_SOURCE, confirm=True))

    def board(self, session):
        return self.f.call('/api/assets', session)[1]

    def grant(self, role):
        members = self.f.call('/api/identity', self.owner)[1]['members']
        bob = next(m for m in members if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', roles=[role], unit='SOC',
                    profile='operator', rev=bob['rev'], revision=bob['revision']))
        return self.f.login('bob', self.f.east)

    def test_read_only_and_auditor_cannot_reuse_edit_rights(self):
        f = self.f
        viewer = f.login('bob', f.east)
        f.call('/api/mode', viewer, dict(mode='demo'))
        owner = self.board(self.owner)
        self.assertTrue(owner['team'] and owner['can_manage'] and owner['can_export'])
        self.assertEqual(owner['actor'], 'alice')
        self.assertFalse(self.board(viewer)['items'])
        due = owner['now'] + 86400
        forged = dict(HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.south)
        f.call('/api/assets/assign', viewer, assignment(finance(owner), 'alice', due), status=403, **forged)
        f.call('/api/assets/export', viewer, dict(scope=DEMO_SOURCE), status=403, **forged)

        analyst = self.grant('analyst')
        self.seed(analyst)
        asset = finance(self.board(analyst))
        args = assignment(asset, 'bob', due)
        assigned = f.call('/api/assets/assign', analyst, args)[1]
        f.call('/api/assets/assign', analyst, args, status=409)
        request = review(assigned, '权限变更前打开的复核表单')
        auditor = self.grant('auditor')
        f.call('/api/assets/review', analyst, request, status=401)
        readonly = self.board(auditor)
        self.assertFalse(readonly['can_manage'])
        self.assertFalse(readonly['can_export'])
        self.assertEqual(finance(readonly)['rev'], assigned['rev'])
        f.call('/api/assets/assign', auditor, assignment(assigned, 'bob', due), status=403)
        f.call('/api/assets/review', auditor, request, status=403, **forged)
        f.call('/api/assets/export', auditor, dict(scope=DEMO_SOURCE), status=403)
        self.assertEqual(finance(self.board(auditor)), assigned)

    def test_same_demo_asset_has_private_history_by_account_and_tenant(self):
        f = self.f
        peer = self.grant('analyst')
        other = f.login('alice', f.south)
        board = self.board(self.owner)
        due = board['now'] + 86400
        assigned = f.call('/api/assets/assign', self.owner, assignment(finance(board), 'alice', due))[1]
        request = review(assigned, '仅东区甲账号可见的复核意见')
        done = f.call('/api/assets/review', self.owner, request)[1]
        f.call('/api/assets/review', self.owner, request, status=409)
        self.assertEqual(self.board(self.owner)['metrics']['reviewed'], 1)
        report = f.call('/api/assets/export', self.owner, dict(scope=DEMO_SOURCE))[1]['markdown']
        self.assertNotIn(request['note'], report)

        for session, space, actor in ((peer, f.a, 'bob'), (other, f.b, 'alice')):
            f.call('/api/mode', session, dict(mode='demo'))
            self.assertEqual(self.board(session)['items'], [])
            # Even a query without predicates must not see another workspace's review.
            with space.team.workspace(actor).storage.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM inc_asset_reviews').fetchone()[0], 0)
            self.seed(session)
            view = self.board(session)
            item = finance(view)
            self.assertEqual(view['actor'], actor)
            self.assertEqual(item['asset_id'], done['asset_id'])
            self.assertNotEqual(item['id'], done['id'])
            self.assertEqual((item['rev'], item['history'], view['metrics']['reviewed']), (0, [], 0))
            f.call('/api/assets/review', session, request, status=404)
            own = f.call('/api/assets/assign', session, assignment(item, actor, due))[1]
            self.assertEqual(own['rev'], 1)
            self.assertNotIn(request['note'], str(self.board(session)))
        self.assertEqual(finance(self.board(self.owner)), done)
