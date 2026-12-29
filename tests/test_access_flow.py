"""Exercise access reviews through Application with isolated, synthetic records."""
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import test_identity
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def account(board, name):
    item, = [row for row in board['items'] if row['name'] == name]
    return item


def change(board, item, **fields):
    return dict(scope=board['scope'], id=item['id'], rev=item['rev'], basis=item['basis'], **fields)


def assignment(board, item):
    return change(board, item, responsible='权限复核组甲', due=board['now'] + 86400, note='核对合成授权单 A-230')


class AccessFlow(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        guard = patch.dict('os.environ', clear=True)
        guard.start()
        self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            network = patch(target, side_effect=AssertionError('unexpected outbound call'))
            outbound = network.start()
            self.addCleanup(network.stop)
            self.addCleanup(outbound.assert_not_called)
        clock = patch('time.time', return_value=int(time.time()))
        self.now = clock.start()
        self.addCleanup(clock.stop)
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))

    def board(self):
        return self.app.get('/api/access')

    def demo(self):
        self.app.post('/api/mode', dict(mode='demo'))
        return self.board()

    def rejected(self, action, body, status):
        with self.assertRaises(AppError) as error:
            self.app.post('/api/access/' + action, body)
        self.assertEqual(error.exception.status, status)

    def test_route_permissions_and_closed_action_set(self):
        self.assertEqual(permissions('/api/access', 'GET', {}), set())
        for action in ('assign', 'review'):
            self.assertEqual(permissions('/api/access/' + action, 'POST', {}), {'investigate'})
        self.assertEqual(permissions('/api/access/export', 'POST', {}), {'export'})
        for method, path in (('POST', '/api/access'), ('GET', '/api/access/review'), ('POST', '/api/access/grant')):
            with self.subTest(path=path):
                with self.assertRaises(AppError) as error:
                    permissions(path, method, {})
                self.assertEqual(error.exception.status, 404)
        self.rejected('grant', dict(scope=OFFLINE), 404)

    def test_assignment_review_restart_and_redacted_report(self):
        board = self.demo()
        self.assertEqual((board['scope'], board['actor']), (DEMO_SOURCE, 'local'))
        self.assertTrue(board['demo'] and board['can_manage'] and board['can_export'])
        rows, metrics = board['items'], board['metrics']
        self.assertEqual((len(rows), len({r['id'] for r in rows}), metrics['total']), (5, 5, 5))
        self.assertTrue(all(r['synthetic'] for r in rows))
        self.assertEqual(metrics['privileged'], sum(r['rating']['privileged'] for r in rows))
        self.assertEqual(metrics['conflicts'], sum(r['rating']['conflict'] for r in rows))
        target = next(r for r in rows if r['rating']['conflict'])
        self.assertRegex(target['id'], r'^[0-9a-f]{32}$')
        self.assertRegex(target['basis'], r'^[0-9a-f]{64}$')
        self.assertTrue(target['rating']['reasons'] and target['rating']['actions'])
        self.assertEqual((target['rev'], target['decision'], target['review_state']), (0, 'pending', 'pending'))

        args = assignment(board, target)
        assigned = self.app.post('/api/access/assign', args)
        self.assertEqual((assigned['rev'], assigned['due'], assigned['responsible']),
                         (1, args['due'], args['responsible']))
        self.rejected('assign', args, 409)
        decision = change(board, assigned, decision='revoke', note='复核单 A-230 建议撤销，交由管理员另行处理')
        done = self.app.post('/api/access/review', decision)
        self.assertEqual((done['rev'], done['review_state'], done['decision']), (2, 'reviewed', 'revoke'))
        self.assertCountEqual([(e['action'], e['actor'], e['note']) for e in done['history']],
                              [('assign', board['actor'], args['note']), ('review', board['actor'], decision['note'])])
        self.rejected('review', decision, 409)
        self.app = Application(Storage(self.root))
        saved = self.board()
        self.assertEqual(account(saved, target['name']), done)
        self.assertEqual((saved['metrics']['reviewed'], saved['metrics']['coverage']), (1, 20))
        for field in ('basis', 'roles', 'profile', 'capabilities', 'admin', 'enabled'):
            self.assertEqual(done[field], target[field], field)
        report = self.app.post('/api/access/export', dict(scope=board['scope']))['markdown']
        self.assertTrue(report.strip())
        for row in rows:
            for value in (row['name'], row['id'], row['basis']):
                self.assertNotIn(value, report)
        for value in (args['responsible'], args['note'], decision['note']):
            self.assertNotIn(value, report)

    def test_due_date_and_source_switch_do_not_cross_workspaces(self):
        local = self.board()
        self.assertEqual((local['scope'], local['team'], local['demo']), (OFFLINE, False, False))
        me, = local['items']
        self.assertEqual(me['name'], local['actor'])
        self.assertFalse(me['synthetic'])
        board = self.demo()
        target = board['items'][0]
        assigned = self.app.post('/api/access/assign', assignment(board, target))
        self.assertEqual(self.board()['metrics']['overdue'], 0)
        self.now.return_value = assigned['due'] + 1
        overdue = self.board()
        self.assertEqual(overdue['metrics']['overdue'], 1)
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(self.board()['items'], [me])
        self.assertEqual(self.board()['metrics']['overdue'], 0)
        self.rejected('assign', assignment(overdue, assigned), 409)
        self.rejected('review', change(board, assigned, decision='retain', note='来源已切换'), 409)
        self.rejected('export', dict(scope=board['scope']), 409)
        self.assertEqual(account(self.demo(), target['name']), assigned)

    def test_only_one_review_commits_for_the_same_snapshot(self):
        board = self.demo()
        assigned = self.app.post('/api/access/assign', assignment(board, board['items'][0]))
        request = change(board, assigned, decision='retain', note='复核说明')
        for field, value in (('admin', True), ('enabled', False), ('capabilities', ['configure'])):
            self.rejected('review', dict(request, **{field: value}), 400)

        def submit(app, decision):
            try:
                return app.post('/api/access/review', dict(request, decision=decision))
            except AppError as error:
                self.assertEqual(error.status, 409)

        clients = (self.app, Application(Storage(self.root)))
        with ThreadPoolExecutor(2) as pool:
            accepted = [row for row in pool.map(submit, clients, ('retain', 'reduce')) if row]
        saved = account(self.board(), assigned['name'])
        self.assertEqual(accepted, [saved])
        self.assertEqual(saved['rev'], assigned['rev'] + 1)
        self.assertEqual(sum(e['action'] == 'review' for e in saved['history']), 1)

    def test_profile_edit_invalidates_open_review_without_reassigning_member(self):
        team = test_identity.IdentityTests()
        self.addCleanup(team.doCleanups)
        team.setUp()
        admin = team.login('alice')

        def call(path, body=None, status=200):
            return team.request('/api/' + path, *admin, body, status)[1]

        profile = call('identity/profile', dict(label='合成调查岗', caps=['investigate']))
        bob = next(m for m in call('identity')['members'] if m['name'] == 'bob')
        call('identity/member', dict(member='bob', roles=['reviewer'], profile=profile['id'],
                                     rev=bob['rev'], revision=bob['revision']))
        peer = team.login('bob')
        board = call('access')
        initial = account(board, 'bob')
        self.assertFalse(initial['rating']['conflict'])
        review = change(board, initial, decision='retain', note='已核对审批职责')
        done = call('access/review', review)
        call('identity/profile', dict(profile, label='合成调查岗', caps=['investigate', 'automate']))
        team.request('/api/access', *peer, status=401)
        changed = call('access')
        stale = account(changed, 'bob')
        self.assertEqual((stale['id'], stale['profile'], stale['roles']), (done['id'], done['profile'], done['roles']))
        self.assertTrue(stale['rating']['conflict'])
        self.assertNotEqual(stale['basis'], done['basis'])
        self.assertEqual((stale['review_state'], changed['metrics']['reviewed']), ('stale', 0))
        call('access/review', dict(review, rev=stale['rev']), status=409)
        self.assertEqual(account(call('access'), 'bob'), stale)
