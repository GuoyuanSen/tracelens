"""Run the personal knowledge lifecycle through Application using only synthetic records."""
from concurrent.futures import ThreadPoolExecutor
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


def sample(board):
    return dict(scope=board['scope'], title='交接班记录复核', category='调查方法',
                tags=['交接班', 'Handover'], situation='前后两个班次的交接记录有差异',
                steps=['对照交接单的时间范围', '记录差异并标注复核依据'],
                references=['OPS-260'], expires=board['now'] + 7 * 86400)


def key(board, card):
    return dict(scope=board['scope'], id=card['id'], rev=card['rev'])


def decision(board, card, note):
    return dict(key(board, card), note=note, confirm=True)


class RunbooksFlow(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        guard = patch.dict('os.environ', clear=True)
        guard.start()
        self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            block = patch(target, side_effect=AssertionError('unexpected outbound call'))
            calls = block.start()
            self.addCleanup(block.stop)
            self.addCleanup(calls.assert_not_called)
        clock = patch('time.time', return_value=int(time.time()))
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))

    def board(self):
        return self.app.get('/api/runbooks')

    def post(self, action, body):
        return self.app.post('/api/runbooks/' + action, body)

    def denied(self, action, body, status):
        with self.assertRaises(AppError) as error:
            self.post(action, body)
        self.assertEqual(error.exception.status, status)

    def search(self, board, q=''):
        return self.post('search', dict(scope=board['scope'], q=q))['items']

    def publish(self, board, draft):
        pending = self.post('submit', decision(board, draft, '提交个人复核'))
        self.assertEqual(pending['state'], 'pending')
        self.assertEqual(self.search(board), [])
        self.denied('export', key(board, pending), 409)
        return self.post('approve', decision(board, pending, '已核对内部依据'))

    def test_only_documented_routes_and_permissions(self):
        self.assertEqual(permissions('/api/runbooks', 'GET', {}), set())
        for action in ('create', 'revise', 'submit', 'approve', 'reject', 'retire', 'search'):
            self.assertEqual(permissions('/api/runbooks/' + action, 'POST', {}), {'investigate'})
        self.assertEqual(permissions('/api/runbooks/export', 'POST', {}), {'export'})
        for method, path in (('POST', '/api/runbooks'), ('GET', '/api/runbooks/search'),
                             ('POST', '/api/runbooks/share'), ('POST', '/api/runbooks/export/extra')):
            with self.subTest(path=path):
                with self.assertRaises(AppError) as error:
                    permissions(path, method, {})
                self.assertEqual(error.exception.status, 404)
        self.denied('share', dict(scope=OFFLINE), 404)

    def test_self_review_search_export_restart_and_retirement(self):
        board = self.board()
        self.assertEqual((board['actor'], board['scope'], board['team'], board['demo']),
                         ('local', OFFLINE, False, False))
        self.assertTrue(board['can_manage'] and board['can_export'])
        payload = sample(board)
        draft = self.post('create', payload)
        self.assertRegex(draft['id'], r'^[0-9a-f]{32}$')
        self.assertEqual((draft['owner'], draft['state']), ('local', 'draft'))
        self.assertGreater(draft['rev'], 0)
        self.assertEqual(self.search(board), [])
        self.denied('export', key(board, draft), 409)
        submit = decision(board, draft, '请核对来源')
        self.denied('submit', dict(submit, confirm=False), 400)
        self.assertEqual(self.board()['items'], [draft])
        pending = self.post('submit', submit)
        self.denied('submit', submit, 409)
        rejected = self.post('reject', decision(board, pending, '请补充交接单编号'))
        self.assertEqual(rejected['state'], 'rejected')
        self.assertEqual(self.search(board), [])
        self.denied('export', key(board, rejected), 409)
        change = dict(payload, **key(board, rejected), references=['OPS-261'], note='补充交接单编号')
        revised = self.post('revise', change)
        self.assertEqual(revised['state'], 'draft')
        published = self.publish(board, revised)
        self.assertEqual((published['id'], published['state']), (draft['id'], 'published'))
        self.assertEqual(self.board()['metrics']['published'], 1)
        for word in ('交接班', 'handover'):
            hit, = self.search(board, word)
            self.assertEqual((hit['id'], hit['title'], hit['version']),
                             (draft['id'], payload['title'], published['version']))
            self.assertTrue(hit['matched'])
            self.assertGreater(hit['score'], 0)
        report = self.post('export', key(board, published))['markdown']
        self.assertIn(payload['title'], report)
        self.assertIn('OPS-261', report)
        self.assertNotIn('OPS-260', report)
        self.app = Application(Storage(self.root))
        self.assertEqual(self.board()['items'], [published])
        retired = self.post('retire', decision(board, published, '停止使用旧交接规范'))
        self.assertEqual(retired['state'], 'retired')
        self.assertEqual(self.board()['metrics']['retired'], 1)
        self.assertEqual(self.search(board), [])
        self.denied('export', key(board, retired), 409)
        self.assertEqual([event['action'] for event in retired['history']],
                         ['create', 'submit', 'reject', 'revise', 'submit', 'approve', 'retire'])
        self.assertTrue(all(event['actor'] == board['actor'] for event in retired['history']))

    def test_expiry_requires_review_and_preserves_the_previous_publication(self):
        board = self.board()
        original = self.publish(board, self.post('create', sample(board)))
        self.clock.return_value = original['expires'] - 1
        self.assertEqual([r['id'] for r in self.search(board)], [original['id']])
        self.clock.return_value = original['expires']
        expired = self.board()
        self.assertEqual(expired['metrics']['expired'], 1)
        self.assertEqual(self.search(board), [])
        self.denied('export', key(board, original), 409)
        self.assertEqual(expired['items'], [original])
        renewal = dict(sample(expired), **key(board, original), title='次班交接复核', note='更新复核期限')
        draft = self.post('revise', renewal)
        self.assertEqual(draft['state'], 'draft')
        self.assertEqual(self.search(board), [])
        renewed = self.publish(board, draft)
        self.assertEqual(renewed['version'], original['version'] + 1)
        previous, = renewed['versions']
        for field in ('version', 'title', 'references', 'expires'):
            self.assertEqual(previous[field], original[field])
        self.denied('export', key(board, original), 409)
        hit, = self.search(board)
        self.assertEqual((hit['title'], hit['version']), (renewal['title'], renewed['version']))
        self.assertEqual(self.board()['metrics']['expired'], 0)

    def test_expiry_while_review_is_open_prevents_publication(self):
        board = self.board()
        draft = self.post('create', sample(board))
        pending = self.post('submit', decision(board, draft, '提交复核'))
        request = decision(board, pending, '按提交时的期限确认')
        self.clock.return_value = pending['expires']
        self.denied('approve', request, 409)
        self.assertEqual(self.board()['items'], [pending])
        self.assertEqual(self.search(board), [])

    def test_legacy_case_search_and_source_switch_are_independent(self):
        self.app.post('/api/mode', dict(mode='demo'))
        self.app.post('/api/memory/example', {})
        query = dict(q='远控', verdict='incident')
        history = self.app.post('/api/memory/history', query)
        self.assertEqual(history['total'], 1)
        demo = self.board()
        self.assertEqual((demo['scope'], demo['items']), (DEMO_SOURCE, []))
        case, = history['items']
        payload = dict(sample(demo), references=[case['case_id']])
        card = self.publish(demo, self.post('create', payload))
        report = self.post('export', key(demo, card))['markdown']
        self.assertIn(case['case_id'], report)
        for value in (case['target'], case['snapshot_id'], case['decision']['reason']):
            self.assertNotIn(value, report)
        self.assertEqual(self.app.post('/api/memory/history', query), history)
        self.assertEqual(self.app.post('/api/memory/entries', dict(q=card['title']))['items'], [])
        self.app.post('/api/mode', dict(mode='live'))
        local = self.board()
        self.assertEqual((local['scope'], local['items']), (OFFLINE, []))
        self.denied('search', dict(scope=DEMO_SOURCE, q=''), 409)
        self.denied('create', sample(demo), 409)
        self.denied('retire', decision(demo, card, '旧窗口'), 409)
        self.denied('export', key(demo, card), 409)
        self.denied('export', key(local, card), 404)
        self.post('create', sample(local))
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.board()['items'], [card])

    def test_competing_reviews_commit_once(self):
        board = self.board()
        draft = self.post('create', sample(board))
        pending = self.post('submit', decision(board, draft, '个人复核'))
        clients = [self.app, Application(Storage(self.root))]
        ready = Barrier(2, timeout=10)

        def review(client, action):
            ready.wait()
            try:
                return client.post('/api/runbooks/' + action, decision(board, pending, '交接依据核对'))
            except AppError as error:
                self.assertEqual(error.status, 409)

        with ThreadPoolExecutor(2) as pool:
            accepted = [card for card in pool.map(review, clients, ['approve', 'reject']) if card]
        saved, = self.board()['items']
        self.assertEqual(accepted, [saved])
        self.assertEqual(saved['rev'], pending['rev'] + 1)
        self.assertEqual(len(saved['history']), len(pending['history']) + 1)
