"""Opt-in cloud regressions through the disposable PostgreSQL Team WSGI fixture."""
import json
import unittest
from unittest.mock import patch

import test_postgres
from test_cloud_flow import change, counts, snapshot
from tracelens.demo import DEMO_SOURCE
from tracelens.tdp import AppError


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresCloud(unittest.TestCase):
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

    def board(self, session):
        return self.f.call('/api/cloud', session)[1]

    def grant(self, profile):
        members = self.f.call('/api/identity', self.owner)[1]['members']
        bob = next(m for m in members if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', roles=['analyst'], unit='SOC',
                    profile=profile, rev=bob['rev'], revision=bob['revision']))
        return self.f.login('bob', self.f.east)

    def test_separate_edit_and_export_grants_and_revocation(self):
        f = self.f
        f.call('/api/cloud', f.login('ops', ''), status=403)
        viewer = f.login('bob', f.east)
        readonly = self.board(viewer)
        self.assertFalse(readonly['can_manage'] or readonly['can_export'])
        scope = dict(scope=readonly['scope'])
        forged = dict(HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.south)
        for action in ('preview', 'import', 'demo', 'assign', 'review', 'export'):
            f.call('/api/cloud/' + action, viewer, scope, status=403, **forged)

        edit = f.call('/api/identity/profile', self.owner, dict(label='合成清单维护', caps=['investigate']))[1]
        export = f.call('/api/identity/profile', self.owner, dict(label='合成摘要导出', caps=['export']))[1]
        editor = self.grant(edit['id'])
        f.call('/api/cloud', viewer, status=401)
        board = self.board(editor)
        self.assertTrue(board['team'] and board['can_manage'])
        self.assertFalse(board['can_export'])
        request = dict(scope, content=json.dumps(snapshot(board['now'])))
        preview = f.call('/api/cloud/preview', editor, request)[1]
        self.assertEqual(counts(preview), (2, 0, 0))
        self.assertEqual(self.board(editor)['items'], [])
        confirm = dict(request, digest=preview['digest'], confirm=True)
        # Both east ledgers are empty and the source and payload match. Only the actor differs.
        self.assertEqual(self.board(self.owner)['scope'], board['scope'])
        f.call('/api/cloud/import', self.owner, confirm, status=409)
        self.assertEqual(counts(f.call('/api/cloud/import', editor, confirm)[1]), (2, 0, 0))
        f.call('/api/cloud/export', editor, scope, status=403)
        row = self.board(editor)['items'][0]
        args = change(board, row, '仅东区乙账号可见的分派记录', responsible='合成值班组', due=board['now'] + 86400)
        assigned = f.call('/api/cloud/assign', editor, args)[1]
        decision = change(board, assigned, '权限变更前打开的复核表单')
        self.assertEqual(self.board(self.owner)['items'], [])

        workspace = f.a.team.workspace('bob')
        reporter = self.grant(export['id'])
        f.call('/api/cloud/review', editor, decision, status=401)
        f.call('/api/cloud/review', reporter, decision, status=403, **forged)
        f.call('/api/cloud/preview', reporter, request, status=403)
        with self.assertRaises(AppError) as error:
            workspace.post('/api/cloud/review', decision)
        self.assertEqual(error.exception.status, 403)
        report = f.call('/api/cloud/export', reporter, scope)[1]['markdown']
        self.assertTrue(report.strip())
        for value in (row['resource_id'], row['account'], args['note'], args['responsible']):
            self.assertNotIn(value, report)
        current = self.board(reporter)
        self.assertTrue(current['can_export'])
        self.assertFalse(current['can_manage'])
        self.assertIn(assigned, current['items'])

    def test_same_demo_resources_have_private_reviews_by_account_and_tenant(self):
        f = self.f
        peer, other = self.grant('operator'), f.login('alice', f.south)
        for session in (self.owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        seed = dict(scope=DEMO_SOURCE, confirm=True)
        f.call('/api/cloud/demo', self.owner, seed)
        board = self.board(self.owner)
        self.assertTrue(board['team'] and board['can_manage'] and board['can_export'])
        target = board['items'][0]
        args = change(board, target, '合成记录分派', responsible='东区复核组', due=board['now'] + 86400)
        assigned = f.call('/api/cloud/assign', self.owner, args)[1]
        decision = change(board, assigned, '仅东区甲账号可见的复核意见')
        reviewed = f.call('/api/cloud/review', self.owner, decision)[1]
        f.call('/api/cloud/review', self.owner, decision, status=409)
        self.assertEqual(self.board(self.owner)['metrics']['reviewed'], 1)

        # Queries without WHERE must still be isolated by the database itself.
        def totals(slug, actor):
            with f.db.connect(slug, actor) as tx:
                return tx.db.execute('SELECT (SELECT count(*) FROM inc_cloud_resources), '
                                     '(SELECT count(*) FROM inc_cloud_reviews)').fetchone()

        # One history row per resource with edits, including both assignment and review.
        self.assertEqual(totals(f.east, 'alice'), (5, 1))
        for session, slug, actor in ((peer, f.east, 'bob'), (other, f.south, 'alice')):
            self.assertEqual(totals(slug, actor), (0, 0))
            self.assertEqual(self.board(session)['items'], [])
            f.call('/api/cloud/assign', session, args, status=404)
            f.call('/api/cloud/review', session, decision, status=404)
            f.call('/api/cloud/demo', session, seed)
            self.assertEqual(totals(slug, actor), (5, 0))
            personal = self.board(session)
            self.assertEqual((personal['actor'], personal['scope'], personal['metrics']['reviewed']),
                             (actor, DEMO_SOURCE, 0))
            self.assertNotIn(decision['note'], str(personal))
            item, = [r for r in personal['items'] if r['resource_id'] == target['resource_id']]
            self.assertEqual(item['review_state'], 'pending')
            own = change(personal, item, '独立分派给' + actor, responsible=actor, due=args['due'])
            f.call('/api/cloud/assign', session, own)
            self.assertEqual(totals(slug, actor), (5, 1))
        self.assertIn(reviewed, self.board(self.owner)['items'])
