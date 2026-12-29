"""Exercise asset governance through the application with private, synthetic records."""
from concurrent.futures import ThreadPoolExecutor
import json
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def finance(board):
    asset, = [item for item in board['items'] if item['asset_id'] == 'synthetic-192.0.2.10']
    return asset


def review(asset, note):
    return dict(scope=DEMO_SOURCE, id=asset['id'], rev=asset['rev'], basis=asset['basis'], note=note)


def assignment(asset, responsible, due):
    return dict(review(asset, '核对合成台账的业务归属'), responsible=responsible, label='报表业务甲', due=due)


class AssetFlow(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.now = int(time.time())
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=self.now)):
            guard.start()
            self.addCleanup(guard.stop)
        outbound = patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call'))
        calls = outbound.start()
        self.addCleanup(outbound.stop)
        self.addCleanup(calls.assert_not_called)
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))

    def board(self):
        return self.app.get('/api/assets')

    def demo(self):
        self.app.post('/api/mode', dict(mode='demo'))
        result = self.app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
        self.assertEqual(result['created'], 6)

    def conflict(self, action, body):
        with self.assertRaises(AppError) as error:
            self.app.post('/api/assets/' + action, body)
        self.assertEqual(error.exception.status, 409)

    def test_route_permissions_are_explicit(self):
        self.assertEqual(permissions('/api/assets', 'GET', {}), set())
        for action in ('assign', 'review'):
            self.assertEqual(permissions('/api/assets/' + action, 'POST', {}), {'investigate'})
        self.assertEqual(permissions('/api/assets/export', 'POST', {}), {'export'})
        for path, method in (('/api/assets/review', 'GET'), ('/api/assets/score', 'POST')):
            with self.assertRaises(AppError) as error:
                permissions(path, method, {})
            self.assertEqual(error.exception.status, 404)

    def test_demo_counts_each_finding_and_shared_incident_once(self):
        self.demo()
        self.app.post('/api/investigate', dict(ip='192.0.2.10', time_from=self.now-86400, time_to=self.now))
        self.app.get('/api/incidents')
        repeated = self.app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
        self.assertEqual(repeated['unchanged'], 6)
        rows = self.app.get('/api/vulns')['items']
        board = self.board()
        self.assertEqual(board['scope'], DEMO_SOURCE)
        self.assertTrue(board['demo'] and board['can_manage'] and board['can_export'])
        self.assertEqual(board['metrics']['total'], 4)
        self.assertEqual(len({item['id'] for item in board['items']}), 4)
        self.assertCountEqual([v['id'] for item in board['items'] for v in item['findings']],
                              [v['id'] for v in rows])
        asset = finance(board)
        self.assertRegex(asset['id'], r'^[0-9a-f]{32}$')
        self.assertRegex(asset['basis'], r'^[0-9a-f]{64}$')
        linked = [v for v in rows if v['asset_id'] == asset['asset_id']]
        self.assertEqual(len(linked), 2)
        self.assertCountEqual([v['id'] for v in asset['findings']], [v['id'] for v in linked])
        events = [e['id'] for v in linked for e in v['links']['events']]
        self.assertGreater(len(events), len(set(events)))
        self.assertEqual(asset['events'], len(set(events)))
        self.assertEqual(asset['rating']['open_count'], 2)
        unknown, = [item for item in board['items'] if not item['stable']]
        self.assertEqual(unknown['rating']['level'], 'pending')
        self.assertIsNone(unknown['rating']['score'])

    def test_shared_address_and_inventory_only_records_stay_unverified(self):
        scope = self.board()['scope']

        def ingest(kind, rows):
            data = dict(scope=scope, kind=kind, source='合成台账', content=json.dumps(rows))
            preview = self.app.post('/api/vulns/preview', data)
            self.assertEqual(preview['errors'], [])
            self.app.post('/api/vulns/import', dict(data, confirm=True, digest=preview['digest']))

        ingest('inventory', [dict(asset_id='synthetic-idle', node='edge', ip='192.0.2.81')])
        common = dict(ip='192.0.2.80', node='edge', cve='CVE-2099-0090', component='fixture',
                      version='1.0', confirmed=True)
        ingest('report', [dict(common, asset_id=key) for key in ('lab-a', 'lab-b', '')])
        items = self.board()['items']
        unobserved, = [a for a in items if a['asset_id'] == 'synthetic-idle']
        self.assertEqual(unobserved['findings'], [])
        self.assertEqual(sorted(len(a['findings']) for a in items), [0, 1, 1, 1])
        self.assertCountEqual([a['asset_id'] for a in items if a['conflict']], ['lab-a', 'lab-b'])
        for item in items:
            self.assertEqual(item['rating']['level'], 'pending')
            self.assertIsNone(item['rating']['score'])

    def test_review_cannot_set_the_score_or_resolve_findings(self):
        self.demo()
        asset = finance(self.board())
        for field, value in (('score', 0), ('rating', {'level': 'low'}), ('status', 'resolved')):
            with self.subTest(field=field):
                body = review(asset, '仅供复核')
                body[field] = value
                with self.assertRaises(AppError) as error:
                    self.app.post('/api/assets/review', body)
                self.assertEqual(error.exception.status, 400)
        self.assertEqual(finance(self.board()), asset)

    def test_review_survives_restart_and_expires_on_new_order(self):
        self.demo()
        before = self.app.get('/api/vulns')['items']
        asset = finance(self.board())
        self.assertEqual((asset['rev'], asset['review_state']), (0, 'pending'))
        args = assignment(asset, '合成负责人甲', self.now+86400)
        assigned = self.app.post('/api/assets/assign', args)
        self.assertEqual(assigned['rev'], 1)
        for field in ('responsible', 'label', 'due'):
            self.assertEqual(assigned[field], args[field])
        self.conflict('assign', args)
        decision = review(assigned, '财务组确认仍需核实版本')
        done = self.app.post('/api/assets/review', decision)
        self.assertEqual((done['rev'], done['review_state']), (2, 'reviewed'))
        self.assertCountEqual(self.app.get('/api/vulns')['items'], before)

        self.app = Application(Storage(self.root))
        saved = self.board()
        self.assertEqual(saved['metrics']['reviewed'], 1)
        self.assertEqual(saved['metrics']['coverage'], 25)
        self.assertEqual(finance(saved), done)
        summary = self.app.post('/api/assets/export', dict(scope=DEMO_SOURCE))['markdown']
        self.assertTrue(summary.strip())
        for value in (asset['id'], asset['asset_id'], asset['ip'], asset['name'], asset['basis'],
                      asset['findings'][0]['id'], args['responsible'], args['label'], args['note'], decision['note']):
            self.assertNotIn(value, summary)

        row = next(v for v in before if v['asset_id'] == asset['asset_id'] and v['fixed_version'])
        self.app.post('/api/repairs/create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                      assignee='local', goal='核对报表组件版本'))
        current = self.board()
        stale = finance(current)
        self.assertEqual(current['metrics']['reviewed'], 0)
        self.assertEqual((stale['review_state'], stale['open_orders']), ('stale', 1))
        self.assertNotEqual(stale['basis'], done['basis'])
        self.assertIn(decision['note'], [event['note'] for event in stale['history']])
        # Use the latest revision so only the obsolete evidence can reject the write.
        self.conflict('review', dict(review(stale, '旧依据'), basis=done['basis']))
        self.conflict('assign', dict(args, rev=stale['rev'], basis=done['basis']))
        self.assertEqual(finance(self.board()), stale)
        renewed = self.app.post('/api/assets/review', review(stale, '已核对新增工单，仍待复测'))
        self.assertEqual(renewed['review_state'], 'reviewed')
        self.assertEqual(self.app.get('/api/repairs')['items'][0]['state'], 'assigned')
        detail = self.app.post('/api/vulns/detail', dict(scope=DEMO_SOURCE, id=row['id']))
        self.assertEqual(detail['item']['status'], 'reviewing')

    def test_competing_reviews_and_source_switch(self):
        self.demo()
        assigned = self.app.post('/api/assets/assign', assignment(finance(self.board()), 'local', self.now+86400))

        def submit(note):
            try:
                return self.app.post('/api/assets/review', review(assigned, note))
            except AppError as error:
                self.assertEqual(error.status, 409)

        notes = ['第一组复核意见', '第二组复核意见']
        with ThreadPoolExecutor(2) as pool:
            accepted = [result for result in pool.map(submit, notes) if result]
        self.assertEqual(len(accepted), 1)
        saved = finance(self.board())
        self.assertEqual(saved, accepted[0])
        self.assertEqual(saved['rev'], assigned['rev']+1)
        self.assertEqual(sum(event['note'] in notes for event in saved['history']), 1)
        self.app.post('/api/mode', dict(mode='live'))
        empty = self.board()
        self.assertNotEqual(empty['scope'], DEMO_SOURCE)
        self.assertEqual(empty['items'], [])
        self.assertEqual(empty['metrics']['reviewed'], 0)
        self.conflict('review', review(saved, '来源已切换'))
        self.conflict('assign', assignment(saved, 'local', self.now+86400))
        self.conflict('export', dict(scope=DEMO_SOURCE))
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(finance(self.board()), saved)
