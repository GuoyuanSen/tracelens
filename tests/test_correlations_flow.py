"""Offline correlation reviews through Application and a fresh SQLite workspace."""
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


API = '/api/correlations'


def candidate(board):
    return next(item for item in board['items'] if not item['conflict'])


def decision(board, item, note):
    return dict(scope=board['scope'], id=item['id'], basis=item['basis'], rev=item['rev'],
                note=note, confirm=True)


class CorrelationsFlow(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = temp.name
        self.now = int(time.time())
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=self.now)):
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            guard = patch(target, side_effect=AssertionError('unexpected outbound call'))
            calls = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(calls.assert_not_called)
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))

    def board(self):
        return self.app.get(API)

    def post(self, action, body):
        return self.app.post(API + '/' + action, body)

    def reject(self, action, body, status):
        with self.assertRaises(AppError) as error:
            self.post(action, body)
        self.assertEqual(error.exception.status, status)

    def test_only_documented_routes_and_capabilities(self):
        self.assertEqual(permissions(API, 'GET', {}), set())
        for action in ('confirm', 'dismiss', 'reopen'):
            self.assertEqual(permissions(API + '/' + action, 'POST', {}), {'investigate'})
        self.assertEqual(permissions(API + '/export', 'POST', {}), {'export'})
        for method, path in (('POST', API), ('GET', API + '/confirm'), ('POST', API + '/sync')):
            with self.assertRaises(AppError) as error:
                permissions(path, method, {})
            self.assertEqual(error.exception.status, 404)
        self.reject('sync', dict(scope=OFFLINE), 404)

    def ingest(self, source, *rows, scope=OFFLINE):
        request = dict(scope=scope, source=source, format='json', data=json.dumps(rows), confirm=True)
        self.assertEqual(self.app.post('/api/telemetry/import', request)['created'], len(rows))

    def test_saved_observations_require_identity_and_current_evidence(self):
        common = dict(client_ip='192.0.2.78', time=self.now-100, domain='ledger.example.org')
        dns = dict(common, device_id='lab-device-78')
        endpoint = dict(dns, type='network', time=self.now-90)
        # Same address, domain and time, without asset identity. A repeated DNS
        # observation with identity is still only one platform.
        self.ingest('onedns', common, dns, dict(dns, time=self.now-99))
        self.ingest('onesec', dict(common, type='network'))
        self.assertEqual(self.board()['items'], [])
        self.ingest('onesec', endpoint)
        board = self.board()
        item, = board['items']
        self.assertFalse(board['demo'] or item['conflict'])
        self.assertEqual(item['indicator'], common['domain'])
        self.assertEqual(len(set(item['platforms'])), 2)
        self.assertTrue(all(f['asset_id'] == item['asset_id'] for f in item['timeline']))
        request = decision(board, item, '已核对两份离线记录')
        done = self.post('confirm', request)
        self.assertEqual(done['state'], 'confirmed')

        # A second tab has a current revision, but the underlying facts change.
        old = decision(board, done, '旧快照中的复核意见')
        self.ingest('onesec', dict(endpoint, time=self.now-80))
        self.reject('reopen', old, 409)
        current = self.board()
        stale, = current['items']
        self.assertEqual((stale['id'], stale['state']), (item['id'], 'stale'))
        self.assertNotEqual(stale['basis'], item['basis'])
        self.assertEqual(stale['history'], done['history'])
        self.assertEqual((current['metrics']['confirmed'], current['metrics']['pending']), (0, 1))
        reopened = self.post('reopen', decision(current, stale, '核对新增的端点记录'))
        self.assertEqual((reopened['state'], reopened['rev']), ('pending', 2))
        self.reject('confirm', dict(request, rev=reopened['rev']), 409)
        renewed = self.post('confirm', decision(current, reopened, '已核对新依据'))
        self.assertEqual((renewed['state'], renewed['rev']), ('confirmed', 3))

    def test_review_history_restart_export_and_unchanged_sources(self):
        self.app.post('/api/mode', dict(mode='demo'))
        self.app.post('/api/investigate', dict(ip='192.0.2.10', time_from=self.now-86400, time_to=self.now))
        events = self.app.get('/api/incidents')['items']
        host = dict(client_ip='192.0.2.10', device_id='synthetic-192.0.2.10', domain='login-demo.example.com')
        self.ingest('onedns', dict(host, time=self.now-7205), scope=DEMO_SOURCE)
        self.ingest('onesec', dict(host, time=self.now-7190, type='network'), scope=DEMO_SOURCE)
        group, = self.board()['items']
        source, = [f['source_id'] for f in group['timeline'] if f['platform'] == 'tdp']
        self.assertIn(source, {e['id'] for e in events})
        key = dict(scope=DEMO_SOURCE, eid=source)
        task = self.app.post('/api/remedy/query', key)
        self.app.post('/api/remedy/assign', dict(key, rev=task['rev'], asset=task['assets'][0]['key'],
                                                owner='local', goal='合成处置回执', minutes=60))

        def originals():
            with self.app.storage.connect() as db:
                return {table: db.execute('SELECT * FROM ' + table + ' ORDER BY rowid').fetchall()
                        for table in ('cases', 'inc_events', 'inc_alerts', 'inc_history', 'inc_remedy', 'observations')}

        before = originals()
        board = self.board()
        self.assertEqual((board['scope'], board['actor'], board['team']), (DEMO_SOURCE, 'local', False))
        self.assertTrue(board['demo'] and board['can_manage'] and board['can_export'])
        items = board['items']
        self.assertEqual(board['metrics']['total'], len(items))
        self.assertEqual(board['metrics']['conflicts'], 0)
        item = candidate(board)
        self.assertEqual((item['rev'], item['state'], item['history']), (0, 'pending', []))
        self.assertRegex(item['id'], r'^[a-f0-9]{32}$')
        self.assertRegex(item['basis'], r'^[a-f0-9]{64}$')
        facts = item['timeline']
        self.assertCountEqual(item['platforms'], ('tdp', 'onedns', 'onesec'))
        self.assertEqual(set(item['platforms']), {f['platform'] for f in facts})
        observed = [f['observed'] for f in facts]
        self.assertEqual(observed, sorted(observed))
        self.assertEqual((item['start'], item['end']), (observed[0], observed[-1]))
        self.assertTrue(item['asset_id'] and item['indicator'] and item['reasons'])
        attempt = decision(board, item, '尚未确认')
        self.reject('confirm', dict(attempt, confirm=False), 400)
        self.reject('confirm', dict(attempt, basis='0'*64), 409)
        self.assertEqual(self.board()['items'], items)

        history = []
        for action, state, note in (('confirm', 'confirmed', '已逐项核对合成记录'),
                                    ('reopen', 'pending', '复查资产归属'),
                                    ('dismiss', 'dismissed', '这些记录属于不同业务操作')):
            request = decision(board, item, note)
            saved = self.post(action, request)
            self.assertEqual((saved['state'], saved['rev']), (state, item['rev'] + 1))
            self.assertEqual(saved['timeline'], facts)
            history.append(dict(action=action, actor=board['actor'], note=note, at=self.now))
            self.assertEqual(saved['history'], history)
            self.reject(action, request, 409)
            current = self.board()
            self.assertIn(saved, current['items'])
            for metric in ('confirmed', 'dismissed'):
                self.assertEqual(current['metrics'][metric], int(metric == state))
            item = saved

        self.app = Application(Storage(self.root))
        self.assertIn(item, self.board()['items'])
        report = self.post('export', dict(scope=DEMO_SOURCE))['markdown']
        self.assertTrue(report.strip())
        private = [item['id'], item['basis'], item['asset_id'], item['indicator']]
        private.extend(entry['note'] for entry in history)
        private.extend(f[k] for f in facts for k in ('ip', 'title', 'id', 'source_id'))
        for value in filter(None, private):
            self.assertNotIn(value, report)
        self.assertEqual(originals(), before)

        self.app.post('/api/mode', dict(mode='live'))
        offline = self.board()
        self.assertEqual((offline['scope'], offline['items']), (OFFLINE, []))
        self.reject('reopen', decision(board, item, '过期页面'), 409)
        self.reject('export', dict(scope=DEMO_SOURCE), 409)
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertIn(item, self.board()['items'])

    def test_demo_conflict_is_not_confirmable(self):
        self.app.post('/api/mode', dict(mode='demo'))
        board = self.board()
        conflicts = [row for row in board['items'] if row['conflict']]
        self.assertTrue(conflicts)
        self.assertEqual(board['metrics']['conflicts'], len(conflicts))
        for item in conflicts:
            self.assertTrue(item['gaps'])
            self.reject('confirm', decision(board, item, '冲突未解决'), 409)
        self.assertEqual(self.board()['items'], board['items'])

    def test_concurrent_first_reviews_have_one_winner(self):
        self.app.post('/api/mode', dict(mode='demo'))
        board = self.board()
        item = candidate(board)
        ready = Barrier(2, timeout=10)

        def submit(client, action):
            body = decision(board, item, '并发意见 ' + action)
            ready.wait()
            try:
                return client.post(API + '/' + action, body)
            except AppError as error:
                self.assertEqual(error.status, 409)

        clients = (self.app, Application(Storage(self.root)))
        with ThreadPoolExecutor(2) as pool:
            winners = [r for r in pool.map(submit, clients, ('confirm', 'dismiss')) if r]
        saved, = [r for r in self.board()['items'] if r['id'] == item['id']]
        self.assertEqual(winners, [saved])
        self.assertEqual((saved['rev'], len(saved['history'])), (1, 1))
