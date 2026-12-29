"""Exercise the personal ledger with synthetic sources and deterministic local steps."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from tracelens import orchestration, orchestration_steps
from tracelens.demo import DEMO_SOURCE
from tracelens.orchestration import Orchestration
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


class OrchestrationLedger(unittest.TestCase):
    def mock(self, context):
        obj = context.start()
        self.addCleanup(context.stop)
        return obj

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.mock(patch.object(os, 'environ', {}))
        self.mock(patch('tracelens.watch.Watch.start'))
        for target in ('socket.socket.connect', 'socket.getaddrinfo', 'tracelens.server.Application.client'):
            guard = self.mock(patch(target, side_effect=AssertionError('unexpected external access')))
            self.addCleanup(guard.assert_not_called)
        self.at = 1800000000
        self.mock(patch.object(orchestration, 'now', side_effect=lambda: self.at))
        self.inventory = self.mock(patch.object(orchestration, 'orchestration_source'))
        self.steps = self.mock(patch.object(orchestration, 'orchestration_steps', wraps=orchestration_steps))
        self.meta = dict(id='f' * 32, name='合成快照', basis='b' * 64, count=1, observed=self.at - 10)
        row = dict(ref='N001', provider='tdp', direction='out', connected=True, result='success',
                   indicator='example.invalid', time=self.at - 10, detail='fixture-private-raw')
        self.source = dict(id=self.meta['id'], name=self.meta['name'], basis=self.meta['basis'],
                           records=[row], flags={})
        self.inventory.list_sources.return_value = [self.meta]
        self.inventory.read_source.return_value = self.source
        self.plan = dict(scope=DEMO_SOURCE, name='合成编排', source_id=self.meta['id'],
                         basis=self.meta['basis'], roles=['dns', 'network'], confirm=True)
        self.use(Application(Storage(self.root / 'personal')))

    def use(self, app):
        self.app = app
        self.service = Orchestration(app)
        app.post('/api/mode', dict(mode='demo'))

    def create(self, **changes):
        return self.service.dispatch('create', dict(self.plan, **changes))

    def act(self, run, action, **changes):
        body = dict(scope=DEMO_SOURCE, id=run['id'], rev=run['rev'])
        if action != 'export':
            body['confirm'] = True
        return self.service.dispatch(action, dict(body, **changes))

    def rejects(self, status, fn, *args, **changes):
        with self.assertRaises(AppError) as error:
            fn(*args, **changes)
        self.assertEqual(error.exception.status, status, str(error.exception))

    def test_pinned_sequence_replay_and_export(self):
        board = self.service.dashboard()
        self.assertEqual((board['scope'], board['actor'], board['team']), (DEMO_SOURCE, 'local', False))
        self.assertTrue(board['demo'] and board['can_manage'] and board['can_export'])
        self.assertEqual(board['sources'], [self.meta])
        self.assertEqual(board['roles'], orchestration_steps.catalog())
        self.inventory.list_sources.assert_called_once_with(self.app, DEMO_SOURCE)
        draft = self.create(name=' 合成编排 ')
        self.assertRegex(draft['id'], '^[0-9a-f]{32}$')
        self.assertEqual((draft['owner'], draft['rev'], draft['state'], draft['name']), ('local', 1, 'draft', '合成编排'))
        self.assertEqual((draft['created'], draft['updated']), (self.at, self.at))
        self.assertEqual(draft['roles'], ['dns', 'network', 'review'])
        self.assertEqual(self.plan['roles'], ['dns', 'network'])
        self.inventory.read_source.assert_called_once_with(self.app, DEMO_SOURCE, self.meta['id'])
        active = self.act(draft, 'start')
        self.steps.execute.assert_not_called()
        self.assertEqual((active['state'], active['results']), ('running', []))
        first = self.act(active, 'next')
        self.steps.execute.assert_called_once_with('dns', self.source, [])
        self.assertTrue(first['results'][0]['gaps'])
        paused = self.act(first, 'pause', note=' 待交接 ')
        self.assertEqual(paused['history'][-1]['note'], '待交接')
        self.assertEqual(paused['state'], 'paused')
        self.service = Orchestration(self.app)
        resumed = self.act(paused, 'resume')
        self.assertEqual(resumed['results'], first['results'])
        self.assertEqual(self.steps.execute.call_count, 1)
        second = self.act(resumed, 'next')
        self.steps.execute.assert_called_with('network', self.source, first['results'])
        self.assertEqual(second['state'], 'running')
        self.assertTrue(any(f['status'] == 'supported' and f['refs'] == ['N001']
                            for f in second['results'][1]['findings']))
        self.at += 12
        done = self.act(second, 'next')
        self.steps.execute.assert_called_with('review', self.source, second['results'])
        self.assertEqual((done['state'], done['updated'], done['rev']), ('completed', self.at, 7))
        self.assertEqual([r['role'] for r in done['results']], done['roles'])
        self.assertEqual([h['action'] for h in done['history']],
                         ['create', 'start', 'next', 'pause', 'resume', 'next', 'next'])
        self.assertTrue(all(h['actor'] == 'local' for h in done['history']))
        self.assertEqual(done['history'][-1]['at'], self.at)
        report = self.act(done, 'export')['markdown']
        self.assertTrue(report.strip())
        for value in ('合成编排', '待交接', 'example.invalid', 'fixture-private-raw'):
            self.assertNotIn(value, report)
        self.steps.markdown.assert_called_once_with(done, self.at)
        saved = self.service.dashboard()
        self.assertEqual(saved['runs'], [done])
        self.steps.metrics.assert_called_with([done], self.at)
        self.assertEqual((saved['metrics']['completed'], saved['metrics']['with_gaps']), (1, 1))
        self.assertNotIn('fixture-private-raw', json.dumps(saved))
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_orchestrations').fetchone()
        self.assertNotIn('fixture-private-raw', raw)
        for action in orchestration.TRANSITIONS:
            self.rejects(409, self.act, done, action)

    def test_strict_fields_and_revision(self):
        for action in ('execute', 'review', 'delete', None, []):
            self.rejects(404, self.service.dispatch, action, {})
        self.rejects(400, self.service.dispatch, 'create', [])
        self.rejects(409, self.create, scope='another')
        for roles in ([], 'dns', ['review'], ['dns', 'dns'], ['dns', 'review'], ['custom'], [{}],
                      ['dns', 'network', 'intel', 'endpoint', 'dns']):
            self.rejects(400, self.create, roles=roles)
        for fields in (dict(name=' '), dict(name='x' * 81), dict(name='x\x00'), dict(name=1),
                       dict(source_id='A' * 32), dict(basis='x' * 64), dict(source_id='f' * 33),
                       dict(basis='1' * 63), dict(confirm=1), dict(confirm=False), dict(owner='bob'),
                       dict(state='running'), dict(records=[]), dict(script='custom')):
            self.rejects(400, self.create, **fields)
        self.inventory.read_source.assert_not_called()
        self.rejects(409, self.create, basis='0' * 64)
        self.rejects(409, self.create, source_id='1' * 32)
        self.assertEqual(self.service.dashboard()['runs'], [])
        run = self.create()
        for value in (None, False, True, 0, 1.0, -1, '1', 2, 10**100):
            self.rejects(409, self.act, run, 'start', rev=value)
            self.rejects(409, self.act, run, 'export', rev=value)
        for fields in (dict(id='F' * 32), dict(id=[]), dict(note='a' * 501), dict(note=False),
                       dict(note='\0'), dict(confirm=1), dict(confirm=None), dict(role='dns'),
                       dict(results=[]), dict(source_id=self.meta['id']), dict(basis=self.meta['basis'])):
            self.rejects(400, self.act, run, 'start', **fields)
        self.rejects(404, self.act, run, 'start', id='0' * 32)
        self.rejects(400, self.act, run, 'export', confirm=True)
        self.assertEqual(self.service.dashboard()['runs'], [run])
        self.steps.execute.assert_not_called()

    def test_pause_cancel_and_limits_preserve_history(self):
        draft = self.create()
        for action in ('next', 'pause', 'resume'):
            self.rejects(409, self.act, draft, action)
        self.assertEqual(self.act(draft, 'cancel')['state'], 'cancelled')
        active = self.act(self.create(), 'start')
        for action in ('start', 'resume'):
            self.rejects(409, self.act, active, action)
        paused = self.act(active, 'pause')
        for action in ('start', 'pause', 'next'):
            self.rejects(409, self.act, paused, action)
        with patch.object(orchestration, 'MAX_PAUSES', 1):
            resumed = self.act(paused, 'resume')
            self.rejects(409, self.act, resumed, 'pause')
            self.assertEqual(self.act(resumed, 'cancel')['state'], 'cancelled')
        with patch.object(orchestration, 'MAX_RUNS', 2):
            self.rejects(409, self.create)
        paused = self.act(self.act(self.create(), 'start'), 'pause')
        self.inventory.read_source.side_effect = AssertionError('cancellation must remain available')
        cancelled = self.act(paused, 'cancel', note='终止核对')
        self.assertEqual(cancelled['history'][:-1], paused['history'])
        self.assertEqual(cancelled['state'], 'cancelled')
        for action in orchestration.TRANSITIONS:
            self.rejects(409, self.act, cancelled, action)
        self.steps.execute.assert_not_called()

    def test_snapshot_replaced_before_or_during_step_is_terminal(self):
        draft = self.create()
        active = self.act(self.create(), 'start')
        paused = self.act(self.act(self.create(), 'start'), 'pause')
        first = self.act(self.act(self.create(), 'start'), 'next')
        changed = dict(self.source, basis='c' * 64)
        self.inventory.read_source.return_value = changed
        for run, action in ((draft, 'start'), (active, 'next'), (paused, 'resume')):
            stale = self.act(run, action)
            self.assertEqual((stale['state'], stale['rev'], stale['results']), ('stale', run['rev'] + 1, []))
            self.assertEqual(stale['history'][-1]['action'], 'stale')
        self.assertEqual(self.steps.execute.call_count, 1)
        self.inventory.read_source.side_effect = [self.source, changed]
        stale = self.act(first, 'next')
        self.assertEqual((stale['state'], stale['results'], stale['basis']), ('stale', first['results'], first['basis']))
        self.assertEqual(self.steps.execute.call_count, 2)
        self.inventory.read_source.side_effect = None
        self.inventory.read_source.return_value = self.source
        runs = Orchestration(self.app).dashboard()['runs']
        self.assertIn(stale, runs)
        self.assertTrue(all(r['state'] == 'stale' for r in runs))
        for action in orchestration.TRANSITIONS:
            self.rejects(409, self.act, stale, action)

    def test_unavailable_snapshot_vs_failed_attempt(self):
        active = self.act(self.create(), 'start')
        for status in (403, 503):
            self.inventory.read_source.side_effect = AppError('拒绝或暂不可用', status)
            self.rejects(status, self.act, active, 'next')
        self.inventory.read_source.side_effect = None
        self.steps.execute.side_effect = AppError('分析中断', 409)
        self.rejects(409, self.act, active, 'next')
        self.steps.execute.side_effect = None
        for result in (dict(role='review', summary='', gaps=[], findings=[]), dict(role='dns')):
            self.steps.execute.return_value = result
            self.rejects(409, self.act, active, 'next')
        self.assertEqual(self.service.dashboard()['runs'], [active])
        self.inventory.read_source.side_effect = AppError('快照已移除', 404)
        stale = self.act(active, 'next')
        self.assertEqual(stale['state'], 'stale')
        self.assertEqual(self.service.dashboard()['runs'], [stale])
        self.rejects(404, self.create)

    def test_concurrent_next_executes_one_role_once(self):
        active = self.act(self.create(), 'start')
        ready = Barrier(2, timeout=10)

        def issue(service):
            ready.wait()
            try:
                return service.dispatch('next', dict(scope=DEMO_SOURCE, id=active['id'], rev=active['rev'], confirm=True))
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            responses = list(pool.map(issue, [self.service, Orchestration(self.app)]))
        self.assertIn(409, responses)
        saved, = self.service.dashboard()['runs']
        self.assertIn(saved, responses)
        self.assertEqual((saved['rev'], len(saved['results'])), (active['rev'] + 1, 1))
        self.steps.execute.assert_called_once_with('dns', self.source, [])
        self.rejects(409, self.act, active, 'export')
        with patch.object(orchestration, 'uid', return_value=saved['id']):
            self.rejects(409, self.create)
        self.assertEqual(self.service.dashboard()['runs'], [saved])

    def test_scope_owner_and_mid_step_workspace_switch(self):
        active = self.act(self.create(), 'start')
        with patch.object(self.app.desk, 'actor', 'bob'):
            self.assertEqual(self.service.dashboard()['runs'], [])
            self.rejects(404, self.act, active, 'next')
            self.rejects(404, self.act, active, 'export')
        self.app.post('/api/mode', dict(mode='live'))
        other = self.service.dashboard()
        self.assertEqual(other['runs'], [])
        self.rejects(409, self.act, active, 'export')
        self.rejects(404, self.act, active, 'next', scope=other['scope'])
        self.app.post('/api/mode', dict(mode='demo'))

        def switch(*args):
            self.app.post('/api/mode', dict(mode='live'))
            return orchestration_steps.execute(*args)

        self.steps.execute.side_effect = switch
        self.rejects(409, self.act, active, 'next')
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.service.dashboard()['runs'], [active])

    def test_team_capabilities_and_mid_step_revocation(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://example.invalid', roster=roster)
        self.addCleanup(team.stop)
        self.use(team.workspace('alice'))
        active = self.act(self.create(), 'start')
        bob = team.workspace('bob')
        bob.post('/api/mode', dict(mode='demo'))
        self.assertEqual(Orchestration(bob).dashboard()['runs'], [])
        for role, caps in (('analyst', []), ('analyst', ['investigate']), ('analyst', ['automate']),
                           ('analyst', ['export']), ('auditor', ['investigate', 'automate', 'export']),
                           ('analyst', ['investigate', 'automate'])):
            with team.identity.connect(True) as db:
                db.execute("INSERT OR REPLACE INTO members VALUES('alice',?,'',1)", (json.dumps([role]),))
                db.execute("INSERT OR REPLACE INTO iam_profiles VALUES('test','合成权限',?,1)", (json.dumps(caps),))
                db.execute("UPDATE iam_users SET profile='test' WHERE name='alice'")
            board = self.service.dashboard()
            self.assertTrue(board['team'])
            self.assertEqual(board['runs'], [active])
            self.assertEqual(board['can_manage'], role != 'auditor' and {'investigate', 'automate'} <= set(caps))
            self.assertEqual(board['can_export'], role != 'auditor' and 'export' in caps)
            if not board['can_manage']:
                self.rejects(403, self.create)
                for action in orchestration.TRANSITIONS:
                    self.rejects(403, self.act, active, action)
            if board['can_export']:
                self.assertIn('markdown', self.act(active, 'export'))
            else:
                self.rejects(403, self.act, active, 'export')

        def revoke(*args):
            roster.write_text('bob\n')
            return orchestration_steps.execute(*args)

        self.steps.execute.side_effect = revoke
        self.rejects(403, self.act, active, 'next')
        self.rejects(403, self.service.dashboard)
        roster.write_text('alice\nbob\n')
        self.assertEqual(self.service.dashboard()['runs'], [active])
