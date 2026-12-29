"""Opt-in access governance checks through the disposable Team WSGI fixture."""
import unittest
from unittest.mock import patch

import test_postgres
from test_access_flow import account, assignment, change
from tracelens.access_risk import markdown
from tracelens.demo import DEMO_SOURCE


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresAccess(unittest.TestCase):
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
        return self.f.call('/api/access', session)[1]

    def members(self):
        return self.f.call('/api/identity', self.owner)[1]['members']

    def grant(self, roles):
        bob = next(m for m in self.members() if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', rev=bob['rev'],
                    revision=bob['revision'], unit='SOC', profile='operator', roles=roles))

    def test_admin_review_does_not_change_iam_or_disclose_private_history(self):
        f = self.f
        viewer = f.login('bob', f.east)
        readonly = self.board(viewer)
        self.assertFalse(readonly['can_manage'] or readonly['can_export'])
        f.call('/api/access/export', viewer, dict(scope=readonly['scope']), status=403)
        self.grant(['lead', 'reviewer'])
        f.call('/api/access', viewer, status=401)
        peer = f.login('bob', f.east)
        board = self.board(self.owner)
        self.assertTrue(board['team'] and board['can_manage'] and board['can_export'])
        self.assertFalse(board['demo'])
        self.assertCountEqual([r['name'] for r in board['items']], ['alice', 'bob'])
        self.assertEqual([r['name'] for r in self.board(f.login('alice', f.south))['items']], ['alice'])
        f.call('/api/access', f.login('ops', ''), status=403)
        me, bob = account(board, 'alice'), account(board, 'bob')
        self.assertTrue(me['admin'])
        self.assertTrue(bob['rating']['conflict'])
        self.assertIn('automate', bob['capabilities'])
        before = self.members()
        f.call('/api/access/review', self.owner, change(board, me, decision='retain', note='本人确认'), status=403)
        assigned = f.call('/api/access/assign', self.owner, assignment(board, bob))[1]
        request = change(board, assigned, decision='revoke', note='东区复核单 B-038 建议撤销')
        reviewed = f.call('/api/access/review', self.owner, request)[1]
        self.assertEqual((reviewed['decision'], reviewed['review_state']), ('revoke', 'reviewed'))
        self.assertEqual(self.members(), before)
        report = f.call('/api/access/export', self.owner, dict(scope=board['scope']))[1]['markdown']
        for value in ('alice', 'bob', 'SOC', assigned['responsible'], request['note'], bob['id'], bob['basis']):
            self.assertNotIn(value, report)

        # The peer has investigate, export and desk lead rights, but is not a tenant admin.
        forged = dict(HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.south)
        personal = f.call('/api/access', peer, **forged)[1]
        self.assertEqual((personal['actor'], personal['can_manage']), ('bob', False))
        self.assertTrue(personal['can_export'])
        own, = personal['items']
        self.assertIn('investigate', own['capabilities'])
        self.assertEqual((own['name'], own['history'], own['rev'], personal['metrics']['reviewed']), ('bob', [], 0, 0))
        self.assertNotIn(request['note'], str(personal))
        private_report = f.call('/api/access/export', peer, dict(scope=personal['scope']))[1]['markdown']
        self.assertEqual(private_report, markdown([own], personal['now']))
        self.assertNotIn(request['note'], private_report)
        f.call('/api/access/assign', peer, assignment(personal, own), status=403, **forged)
        f.call('/api/access/review', peer, request, status=403, **forged)
        self.assertEqual(account(self.board(self.owner), 'bob'), reviewed)

    def test_restored_roles_cannot_revalidate_old_snapshot(self):
        f = self.f
        self.grant(['reviewer'])
        board = self.board(self.owner)
        assigned = f.call('/api/access/assign', self.owner, assignment(board, account(board, 'bob')))[1]
        review = change(board, assigned, decision='reduce', note='按原岗位缩减权限')
        done = f.call('/api/access/review', self.owner, review)[1]
        self.grant(['analyst'])
        self.grant(['reviewer'])
        current = self.board(self.owner)
        stale = account(current, 'bob')
        self.assertEqual(stale['roles'], done['roles'])
        self.assertNotEqual(stale['basis'], done['basis'])
        self.assertEqual((stale['review_state'], current['metrics']['reviewed']), ('stale', 0))
        self.assertIn(review['note'], [e['note'] for e in stale['history']])
        # Use the latest id and rev to isolate the evidence check.
        fresh = change(current, stale, decision='retain', note='按恢复后的授权重新复核')
        f.call('/api/access/review', self.owner, dict(fresh, basis=done['basis']), status=409)
        f.call('/api/access/assign', self.owner, dict(assignment(current, stale), basis=done['basis']), status=409)
        self.assertEqual(account(self.board(self.owner), 'bob'), stale)
        renewed = f.call('/api/access/review', self.owner, fresh)[1]
        self.assertEqual((renewed['rev'], renewed['review_state']), (stale['rev'] + 1, 'reviewed'))

    def test_private_rows_across_identical_demo_scopes_and_admin_handover(self):
        f = self.f
        peer, other = f.login('bob', f.east), f.login('alice', f.south)
        for session in (self.owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        board = self.board(self.owner)
        target = board['items'][0]
        assigned = f.call('/api/access/assign', self.owner, assignment(board, target))[1]
        request = change(board, assigned, decision='retain', note='东区私有演练纪要 E-617')
        saved = f.call('/api/access/review', self.owner, request)[1]
        for session, slug, user, expected in ((self.owner, f.east, 'alice', 1), (peer, f.east, 'bob', 0),
                                              (other, f.south, 'alice', 0)):
            # An unfiltered SQL read must be isolated even before the service filters by owner.
            with f.db.connect(slug, user) as tx:
                self.assertEqual(tx.db.execute('SELECT count(*) FROM inc_access_reviews').fetchone()[0], expected)
            current = self.board(session)
            self.assertEqual((current['scope'], current['metrics']['reviewed']), (DEMO_SOURCE, expected))
            self.assertEqual(len(current['items']), 5)
            self.assertTrue(all(item['synthetic'] for item in current['items']))
            if not expected:
                row = account(current, target['name'])
                self.assertEqual((row['rev'], row['history']), (0, []))
                self.assertNotIn(request['note'], str(current))
        south = self.board(other)
        self.assertNotEqual(account(south, target['name'])['id'], target['id'])
        f.call('/api/access/assign', other, assignment(board, target), status=404)
        f.call('/api/access/review', other, request, status=404)
        f.call('/api/access/assign', other, assignment(south, account(south, target['name'])))
        self.assertEqual(account(self.board(self.owner), target['name']), saved)

        ops = f.login('ops', '')
        f.call('/api/tenants/admin', ops, dict(slug=f.east, admin='bob', revision=1))
        f.call('/api/access/review', self.owner, change(board, saved, decision='reduce', note='旧会话'), status=401)
        former = f.login('alice', f.east)
        demoted = self.board(former)
        self.assertFalse(demoted['can_manage'])
        self.assertNotIn(request['note'], str(demoted))
        f.call('/api/access/assign', former, assignment(board, saved), status=403)
        successor = self.board(f.login('bob', f.east))
        self.assertTrue(successor['can_manage'])
        self.assertEqual(account(successor, target['name'])['history'], [])
        self.assertNotIn(request['note'], str(successor))
