"""Offline cloud governance through the real application and a temporary SQLite store."""
from concurrent.futures import ThreadPoolExecutor
import json
from tempfile import TemporaryDirectory
from threading import Barrier
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def snapshot(now):
    cloud = dict(kind='cloud', provider='fixture-host', account='acct-250', region='zone-250',
                 cluster='', namespace='', resource_id='ledger-250', name='合成报表存储', owner='合成台账组',
                 public=True, encrypted=False, privileged=None, policy='fail', observed=now-120)
    container = dict(cloud, kind='container', cluster='lab-250', namespace='reports-250',
                     name='合成报表任务', public=False, encrypted=None, privileged=None, policy='unknown')
    return [cloud, container]


def change(board, item, note, **fields):
    return dict(scope=board['scope'], id=item['id'], rev=item['rev'], basis=item['basis'], note=note, **fields)


def counts(result):
    return result['created'], result['updated'], result['unchanged']


class CloudFlow(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        guard = patch.dict('os.environ', clear=True)
        guard.start()
        self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            network = patch(target, side_effect=AssertionError('unexpected outbound call'))
            calls = network.start()
            self.addCleanup(network.stop)
            self.addCleanup(calls.assert_not_called)
        clock = patch('time.time', return_value=int(time.time()))
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.rows = snapshot(self.clock.return_value)

    def board(self):
        return self.app.get('/api/cloud')

    def post(self, action, body):
        return self.app.post('/api/cloud/' + action, body)

    def reject(self, action, body, status):
        with self.assertRaises(AppError) as error:
            self.post(action, body)
        self.assertEqual(error.exception.status, status)

    def preview(self, rows, expected):
        request = dict(scope=OFFLINE, content=json.dumps(rows, ensure_ascii=False))
        result = self.post('preview', request)
        self.assertEqual(counts(result), expected)
        self.assertEqual(len(result['items']), min(10, len(rows)))
        self.assertTrue(result['digest'])
        return dict(request, digest=result['digest'], confirm=True)

    def ingest(self, rows, expected):
        self.assertEqual(counts(self.post('import', self.preview(rows, expected))), expected)
        return self.board()

    def test_only_documented_routes_and_capabilities(self):
        self.assertEqual(permissions('/api/cloud', 'GET', {}), set())
        for action in ('preview', 'import', 'demo', 'assign', 'review'):
            self.assertEqual(permissions('/api/cloud/' + action, 'POST', {}), {'investigate'})
        self.assertEqual(permissions('/api/cloud/export', 'POST', {}), {'export'})
        for method, path in (('POST', '/api/cloud'), ('GET', '/api/cloud/preview'), ('POST', '/api/cloud/sync')):
            with self.assertRaises(AppError) as error:
                permissions(path, method, {})
            self.assertEqual(error.exception.status, 404)
        self.reject('sync', dict(scope=OFFLINE), 404)

    def test_preview_binds_the_full_batch_and_current_inventory(self):
        rows = [dict(self.rows[1], namespace='reports-%d' % n) for n in range(12)]
        request = self.preview(rows, (12, 0, 0))
        self.reject('import', dict(request, confirm=False), 400)
        altered = rows[:-1] + [dict(rows[-1], policy='pass')]
        self.reject('import', dict(request, content=json.dumps(altered, ensure_ascii=False)), 409)
        self.assertEqual(self.board()['items'], [])
        self.ingest(rows[:1], (1, 0, 0))
        self.reject('import', request, 409)
        self.assertEqual(self.board()['metrics']['total'], 1)
        board = self.ingest(rows, (11, 0, 1))
        self.assertEqual(len({r['id'] for r in board['items']}), 12)
        self.assertCountEqual([r['namespace'] for r in board['items']], [r['namespace'] for r in rows])
        self.assertEqual(self.ingest(rows, (0, 0, 12))['items'], board['items'])

    def test_out_of_order_batch_and_intervening_assignment_require_fresh_preview(self):
        cloud, container = self.rows
        board = self.ingest([cloud], (1, 0, 0))
        for offset in (-1, 0):
            conflict = dict(cloud, observed=cloud['observed'] + offset, policy='pass')
            self.reject('preview', dict(scope=OFFLINE, content=json.dumps([container, conflict])), 409)
        self.assertEqual(self.board()['items'], board['items'])
        # A review edit on a different row also invalidates a pending confirmation.
        request = self.preview([container], (1, 0, 0))
        args = change(board, board['items'][0], '合成复核安排', responsible='合成组甲', due=board['now'] + 3600)
        assigned = self.post('assign', args)
        self.reject('import', request, 409)
        self.assertEqual(self.board()['items'], [assigned])
        self.assertIn(assigned, self.ingest([container], (1, 0, 0))['items'])

    def test_review_restart_redaction_and_reassessment(self):
        board = self.ingest(self.rows, (2, 0, 0))
        self.assertEqual((board['scope'], board['actor'], board['team'], board['demo']), (OFFLINE, 'local', False, False))
        self.assertTrue(board['can_manage'] and board['can_export'])
        metrics = board['metrics']
        self.assertEqual((metrics['total'], metrics['cloud'], metrics['containers']), (2, 1, 1))
        self.assertEqual((metrics['high'], metrics['unknown']), (1, 1))
        items = {r['kind']: r for r in board['items']}
        target = items['cloud']
        self.assertEqual(target['rating']['level'], 'high')
        self.assertTrue(items['container']['rating']['gaps'])
        self.assertRegex(target['id'], r'^[0-9a-f]{32}$')
        self.assertRegex(target['basis'], r'^[0-9a-f]{64}$')
        self.assertGreater(target['rev'], 0)
        self.assertEqual(target['review_state'], 'pending')

        args = change(board, target, '核对合成工单 C-250', responsible='合成复核组', due=board['now'] + 86400)
        assigned = self.post('assign', args)
        self.assertEqual((assigned['rev'], assigned['responsible'], assigned['due']),
                         (target['rev'] + 1, args['responsible'], args['due']))
        self.reject('assign', args, 409)
        decision = change(board, assigned, '合成复核意见 C-251')
        self.reject('review', dict(decision, policy='pass'), 400)
        done = self.post('review', decision)
        self.reject('review', decision, 409)
        self.assertEqual((done['rev'], done['review_state']), (assigned['rev'] + 1, 'reviewed'))
        for key in (*self.rows[0], 'basis', 'rating'):
            self.assertEqual(done[key], target[key], key)
        for action, body in (('assign', args), ('review', decision)):
            entry, = [e for e in done['history'] if e['action'] == action]
            self.assertEqual((entry['actor'], entry['note'], entry['at']), ('local', body['note'], board['now']))

        self.app = Application(Storage(self.root))
        saved = self.ingest(self.rows, (0, 0, 2))
        self.assertIn(done, saved['items'])
        self.assertEqual(saved['metrics']['reviewed'], 1)
        report = self.post('export', dict(scope=OFFLINE))['markdown']
        self.assertTrue(report.strip())
        for row in saved['items']:
            for key in ('id', 'basis', 'provider', 'account', 'region', 'cluster', 'namespace', 'resource_id', 'name', 'owner'):
                if row[key]:
                    self.assertNotIn(row[key], report)
        for value in (args['responsible'], args['note'], decision['note']):
            self.assertNotIn(value, report)

        newer = dict(self.rows[0], policy='pass', public=False, encrypted=True, observed=board['now'] - 1)
        updated = self.ingest([newer], (0, 1, 0))
        self.assertIn(items['container'], updated['items'])
        stale, = [r for r in updated['items'] if r['id'] == done['id']]
        self.assertNotEqual(stale['basis'], done['basis'])
        self.assertEqual((stale['review_state'], updated['metrics']['reviewed']), ('stale', 0))
        self.assertIn(decision['note'], [e['note'] for e in stale['history']])
        # Use the current revision to isolate the check on obsolete evidence.
        self.reject('review', dict(decision, rev=stale['rev']), 409)
        self.reject('assign', dict(args, rev=stale['rev']), 409)
        self.assertEqual(self.board()['items'], updated['items'])
        renewed = self.post('review', change(updated, stale, '已重新核对合成快照'))
        self.assertEqual(renewed['review_state'], 'reviewed')

    def test_competing_reviews_do_not_overwrite_each_other(self):
        board = self.ingest(self.rows[:1], (1, 0, 0))
        target, = board['items']
        args = change(board, target, '分派合成记录', responsible='合成组乙', due=board['now'] + 3600)
        assigned = self.post('assign', args)
        self.assertEqual(self.board()['metrics']['overdue'], 0)
        self.clock.return_value = args['due'] + 1
        self.assertEqual(self.board()['metrics']['overdue'], 1)
        ready = Barrier(2, timeout=10)

        def submit(client, note):
            ready.wait()
            try:
                return client.post('/api/cloud/review', change(board, assigned, note))
            except AppError as error:
                self.assertEqual(error.status, 409)

        clients = self.app, Application(Storage(self.root))
        with ThreadPoolExecutor(2) as pool:
            accepted = [r for r in pool.map(submit, clients, ('第一组意见', '第二组意见')) if r]
        saved, = self.board()['items']
        self.assertEqual(accepted, [saved])
        self.assertEqual(saved['rev'], assigned['rev'] + 1)
        self.assertEqual(sum(e['action'] == 'review' for e in saved['history']), 1)

    def test_demo_and_offline_records_cannot_cross_sources(self):
        self.reject('demo', dict(scope=OFFLINE, confirm=True), 403)
        local = self.ingest(self.rows, (2, 0, 0))
        request = self.preview(self.rows, (0, 0, 2))
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.board()['items'], [])
        self.reject('import', request, 409)
        self.reject('preview', dict(scope=DEMO_SOURCE, content=request['content']), 403)
        self.reject('import', dict(request, scope=DEMO_SOURCE), 403)
        self.post('demo', dict(scope=DEMO_SOURCE, confirm=True))
        demo = self.board()
        self.assertTrue(demo['demo'])
        self.assertEqual((demo['scope'], len(demo['items']), demo['metrics']['total']), (DEMO_SOURCE, 5, 5))
        self.app.post('/api/mode', dict(mode='live'))
        self.reject('review', change(demo, demo['items'][0], '演练复核'), 409)
        self.reject('export', dict(scope=DEMO_SOURCE), 409)
        self.assertEqual(self.board()['items'], local['items'])
