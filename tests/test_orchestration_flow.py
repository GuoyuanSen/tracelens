"""Exercise local orchestration through Application, with synthetic saved snapshots only."""
from concurrent.futures import ThreadPoolExecutor
import json
from tempfile import TemporaryDirectory
from threading import Barrier
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.evidence import enrich
from tracelens.identity import permissions
from tracelens.intelligence import OFFLINE
from tracelens.investigation import analyze
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


API = '/api/orchestration'
CONTROL = ('create', 'start', 'next', 'pause', 'resume', 'cancel')
TARGET = '192.0.2.84'
PEER = '198.51.100.38'
PRIVATE = 'raw-only-flow-84'


def evidence(now, connected):
    row = dict(id='event-84', time=now - 30, direction='out', machine=TARGET,
               net=dict(src_ip=TARGET, dest_ip=PEER), detail=PRIVATE,
               threat=dict(name='合成外连', type='network', ioc='flow.example.org',
                           result='success' if connected else 'failed', is_connected=connected))
    return analyze(TARGET, now - 600, now, dict(data=[row], total=1))


def plan(board, roles=('network',)):
    source = board['sources'][0]
    return dict(scope=board['scope'], source_id=source['id'], basis=source['basis'],
                name='核对合成记录 FLOW-84', roles=list(roles), confirm=True)


def key(board, run):
    return dict(scope=board['scope'], id=run['id'], rev=run['rev'])


def step(board, run, **changes):
    return dict(key(board, run), confirm=True, **changes)


class OrchestrationFlow(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.root = folder.name
        self.addCleanup(folder.cleanup)
        self.now = int(time.time())
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=self.now)):
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            block = patch(target, side_effect=AssertionError('unexpected outbound call'))
            outbound = block.start()
            self.addCleanup(block.stop)
            self.addCleanup(outbound.assert_not_called)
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

    def test_routes_require_both_control_capabilities_and_separate_export(self):
        self.assertEqual(permissions(API, 'GET', {}), set())
        for action in CONTROL:
            self.assertEqual(permissions(API + '/' + action, 'POST', {}), {'investigate', 'automate'})
        self.assertEqual(permissions(API + '/export', 'POST', {}), {'export'})
        for method, path in (('POST', API), ('GET', API + '/next'), ('POST', API + '/execute'),
                             ('POST', API + '/next/extra')):
            with self.assertRaises(AppError) as error:
                permissions(path, method, {})
            self.assertEqual(error.exception.status, 404)
        self.reject('execute', dict(scope=OFFLINE), 404)

    def test_order_pause_replay_persistence_and_source_switch(self):
        local = self.board()
        self.assertEqual((local['scope'], local['sources'], local['runs']), (OFFLINE, [], []))
        self.app.post('/api/mode', dict(mode='demo'))
        board = self.board()
        self.assertEqual((board['scope'], board['actor'], board['team']), (DEMO_SOURCE, 'local', False))
        self.assertTrue(board['demo'] and board['can_manage'] and board['can_export'])
        roles = ['endpoint', 'network', 'intel', 'dns']
        self.assertCountEqual([role['id'] for role in board['roles']], roles + ['review'])
        request = plan(board, roles)
        for invalid in ([], ['network', 'network'], ['review'], ['network', 'review'], ['custom']):
            self.reject('create', dict(request, roles=invalid), 400)
        self.reject('create', dict(request, confirm=False), 400)
        self.reject('create', dict(request, basis='0' * 64), 409)
        self.assertEqual(self.board()['runs'], [])

        run = self.post('create', request)
        self.assertRegex(run['id'], r'^[0-9a-f]{32}$')
        self.assertEqual((run['owner'], run['state'], run['results']), ('local', 'draft', []))
        self.assertEqual((run['roles'], run['source_id'], run['basis']),
                         (roles + ['review'], request['source_id'], request['basis']))
        self.assertGreater(run['rev'], 0)
        self.reject('next', step(board, run), 409)
        self.reject('start', dict(step(board, run), confirm=False), 400)
        history = ['create']
        actions = ('start', 'next', 'pause', 'resume', 'next', 'next', 'next', 'next')
        for action in actions:
            prior = run
            body = step(board, prior)
            if action == 'pause':
                body['note'] = '等待交接 FLOW-HOLD-84'
            run = self.post(action, body)
            history.append(action)
            size = history.count('next')
            expected = 'paused' if action == 'pause' else 'completed' if size == len(run['roles']) else 'running'
            self.assertEqual((run['state'], run['id'], run['rev']), (expected, prior['id'], prior['rev'] + 1))
            self.assertEqual([r['role'] for r in run['results']], run['roles'][:size])
            self.assertEqual(run['results'][:len(prior['results'])], prior['results'])
            self.reject(action, body, 409)
            saved = self.board()
            self.assertEqual(saved['runs'], [run])
            self.assertEqual((saved['metrics']['total'], saved['metrics'][expected]), (1, 1))
            if action == 'pause':
                self.reject('next', step(board, run), 409)
                self.assertEqual(run['history'][-1]['note'], body['note'])
                self.app = Application(Storage(self.root))
                self.assertEqual(self.board()['runs'], [run])
        self.assertEqual([h['action'] for h in run['history']], history)
        self.assertTrue(all(h['actor'] == 'local' and h['at'] == self.now for h in run['history']))
        self.assertTrue(all(r['summary'] for r in run['results']))
        # The training fixture contains opposing verdicts on a single indicator.
        intel, review = run['results'][2], run['results'][-1]
        conflict, = [f for f in intel['findings'] if f['status'] == 'conflicted']
        self.assertEqual(len(set(conflict['refs'])), 2)
        self.assertIn(conflict['refs'], [f['refs'] for f in review['findings'] if f['status'] == 'conflicted'])
        self.reject('next', step(board, run), 409)
        self.reject('export', key(board, prior), 409)
        report = self.post('export', key(board, run))['markdown']
        self.assertTrue(report.strip())
        for value in (run['name'], 'FLOW-HOLD-84'):
            self.assertNotIn(value, report)

        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(self.board()['runs'], [])
        self.reject('create', request, 409)
        self.reject('export', key(board, run), 409)
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.board()['runs'], [run])

    def test_saved_connection_changes_the_finding_and_invalidates_pending_review(self):
        # Keep the case, snapshot, event ID and timestamps fixed. Only the connection outcome changes.
        case = self.app.storage.create(TARGET, OFFLINE, evidence(self.now, True))
        board = self.board()
        source, = board['sources']
        self.assertEqual(set(source), {'id', 'name', 'basis', 'count', 'observed'})
        self.assertRegex(source['id'], r'^[0-9a-f]{32}$')
        self.assertRegex(source['basis'], r'^[0-9a-f]{64}$')
        self.assertEqual(source['count'], 1)
        self.assertNotIn(PRIVATE, json.dumps(board))

        def network(view):
            run = self.post('create', plan(view))
            active = self.post('start', step(view, run))
            return self.post('next', step(view, active))

        first = network(board)
        result, = first['results']
        self.assertEqual(result['role'], 'network')
        supported = [f for f in result['findings'] if f['status'] == 'supported']
        self.assertTrue(supported and all(f['refs'] for f in supported))
        self.assertEqual(self.app.storage.get(case['id']), case)

        def correct(saved):
            saved['snapshots'][-1]['analysis'] = enrich(evidence(self.now, False), OFFLINE, self.now)

        corrected = self.app.storage.mutate(case['id'], correct)
        response = self.post('next', step(board, first))
        self.assertEqual((response['state'], response['history'][-1]['action']), ('stale', 'stale'))
        self.app = Application(Storage(self.root))
        changed = self.board()
        stale, = changed['runs']
        self.assertEqual((stale['state'], stale['results'], stale['basis']), ('stale', first['results'], first['basis']))
        self.assertEqual(stale, response)
        self.assertEqual(stale['rev'], first['rev'] + 1)
        self.assertEqual(changed['metrics']['running'], 0)
        self.assertNotEqual(changed['sources'][0]['basis'], source['basis'])
        self.reject('next', step(changed, stale), 409)
        self.reject('create', plan(board), 409)

        second = network(changed)
        findings = second['results'][0]['findings']
        self.assertFalse(any(f['status'] == 'supported' for f in findings))
        self.assertTrue(any(f['status'] == 'insufficient' for f in findings))
        final = self.post('next', step(changed, second))
        self.assertEqual((final['state'], final['results'][-1]['role']), ('completed', 'review'))
        self.assertTrue(any(r['gaps'] for r in final['results']))
        self.assertGreaterEqual(self.board()['metrics']['with_gaps'], 1)
        public = json.dumps(self.board())
        report = self.post('export', key(changed, final))['markdown']
        self.assertNotIn(final['name'], report)
        for value in (TARGET, PEER, 'flow.example.org', PRIVATE, 'event-84'):
            self.assertNotIn(value, public)
            self.assertNotIn(value, report)
        self.assertEqual(self.app.storage.get(case['id']), corrected)

    def test_concurrent_steps_advance_once_and_cancellation_is_terminal(self):
        self.app.post('/api/mode', dict(mode='demo'))
        board = self.board()
        draft = self.post('create', plan(board))
        active = self.post('start', step(board, draft))
        ready = Barrier(2, timeout=10)

        def advance(client):
            ready.wait()
            try:
                return client.post(API + '/next', step(board, active))
            except AppError as conflict:
                self.assertEqual(conflict.status, 409)

        clients = (self.app, Application(Storage(self.root)))
        with ThreadPoolExecutor(2) as pool:
            winners = [r for r in pool.map(advance, clients) if r]
        saved, = self.board()['runs']
        self.assertEqual(winners, [saved])
        self.assertEqual((saved['rev'], len(saved['results'])), (active['rev'] + 1, 1))
        cancelled = self.post('cancel', step(board, saved, note='停止演练'))
        self.assertEqual((cancelled['state'], cancelled['results']), ('cancelled', saved['results']))
        for action in ('resume', 'start', 'next'):
            self.reject(action, step(board, cancelled), 409)
        self.assertEqual(self.board()['runs'], [cancelled])
