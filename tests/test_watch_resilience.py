"""Synthetic workspaces only. No scheduler test may enter a real transport."""
import json
import os
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock, patch

from tracelens.cluster_state import CURRENT, LostLease
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.watch import DAY, LEASE

SECRET = 'https://private.invalid/fixture-credential'


class Resilience(unittest.TestCase):
    def setUp(self):
        self.mock(patch.object(os, 'environ', {}))
        self.network = self.mock(patch('socket.create_connection', side_effect=AssertionError('network')))
        self.send = self.mock(patch('tracelens.notify.deliver'))
        self.logs = self.mock(patch.object(TDPClient, 'logs', side_effect=AssertionError('live query')))
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Storage(tmp.name)
        self.app = Application(self.store)
        self.app.post('/api/mode', {'mode': 'demo'})
        self.watch = self.app.watch
        self.hub = self.app.workflows
        self.addCleanup(self.watch.stop)
        self.now = self.app.demo_anchor
        self.watch.clock = lambda: self.now

    def mock(self, context):
        value = context.start()
        self.addCleanup(context.stop)
        return value

    def tearDown(self):
        self.watch.stop()
        self.network.assert_not_called()
        self.send.assert_not_called()
        self.logs.assert_not_called()

    def create(self, ip='192.0.2.10', **kwargs):
        case = self.app.post('/api/investigate', dict(ip=ip, time_from=self.now-DAY, time_to=self.now-5601))
        self.params = dict(case_id=case['id'], snapshot_id=case['snapshots'][0]['id'])
        return self.watch.create(dict(self.params, **kwargs))['id']

    def claim(self, key):
        with self.store.connect() as db:
            return db.execute('SELECT token,expires,due,doc FROM watch_tasks WHERE id=?', (key,)).fetchone()

    def timer(self):
        self.create()
        key = self.hub.bind(DEMO_SOURCE, dict(self.params, kind='timer', id='outbound', consent=True))['id']
        with self.store.connect() as db:
            db.execute('UPDATE playbook_triggers SET due=0 WHERE id=?', (key,))
        return key

    def test_bad_maintenance_does_not_starve_sync_or_handoffs(self):
        with patch.object(self.app.desk, 'housekeeping', side_effect=OSError(SECRET)), \
                patch.object(self.app.exceptions, 'tick', side_effect=AppError(SECRET, 403)), \
                patch.object(self.app.repairs, 'tick', side_effect=ValueError(SECRET)), \
                patch.object(self.app.integrations, 'tick', side_effect=RuntimeError(SECRET)) as sync, \
                patch.object(self.hub, 'pump') as pump:
            self.hub.tick()
        sync.assert_called_once_with(DEMO_SOURCE)
        pump.assert_called_once_with(DEMO_SOURCE)
        errors = self.watch.dashboard()['scheduler_errors']
        self.assertEqual({e['stage'] for e in errors}, {'housekeeping', 'exceptions', 'repairs', 'integrations'})
        self.assertTrue(all(e['at'] == self.now for e in errors))
        self.assertNotIn(SECRET, json.dumps(errors))
        self.app.post('/api/mode', {'mode': 'live'})
        self.assertEqual(self.watch.dashboard()['scheduler_errors'], [])

    def test_watch_isolates_services_and_individual_tasks(self):
        one = self.create()
        self.now += 1
        two = self.create('192.0.2.40')
        self.now += 3600
        run = self.watch.run

        def review(key):
            if key == one:
                raise RuntimeError(SECRET)
            return run(key)

        with patch.object(self.app.incidents, 'sync', side_effect=RuntimeError(SECRET)), \
                patch.object(self.app.remedy, 'tick', side_effect=RuntimeError(SECRET)), \
                patch.object(self.app.autonomy, 'tick', side_effect=AppError(SECRET)) as policies, \
                patch.object(self.watch, 'run', side_effect=review) as calls:
            self.watch.tick()
        policies.assert_called_once_with(DEMO_SOURCE)
        self.assertEqual(calls.call_count, 2)
        self.assertEqual(self.watch.last_index_error, self.now)
        self.assertFalse(self.watch.history(one))
        self.assertEqual(len(self.watch.history(two)), 1)
        self.assertNotIn(SECRET, json.dumps(self.watch.dashboard()))

    def test_failed_publication_rolls_back_and_releases_own_claim(self):
        key = self.create()
        self.now += 3600
        before = self.claim(key)
        with patch.object(self.hub, 'enqueue', side_effect=RuntimeError(SECRET)), \
                self.assertRaises(AppError) as caught:
            self.watch.run(key)
        self.assertNotIn(SECRET, str(caught.exception))
        token, expires, due, doc = self.claim(key)
        self.assertEqual((token, expires, doc), (None, 0, before[3]))
        self.assertGreater(due, self.now)
        self.assertEqual(len(self.store.list()), 1)
        self.assertFalse(self.watch.history(key))
        self.watch.tick()
        self.assertFalse(self.watch.history(key))
        self.assertFalse(self.watch.run(key, manual=True)['failed'])

    def test_stop_during_query_discards_unpublished_results(self):
        key = self.create(follow=True)
        before = self.claim(key)
        query = self.watch._query

        def stop(*args):
            result = query(*args)
            self.watch.stop()
            return result

        with patch.object(self.watch, '_query', side_effect=stop), patch.object(self.app.agent, 'start') as start:
            with self.assertRaises(AppError):
                self.watch.run(key, manual=True)
            start.assert_not_called()
        self.assertEqual(self.claim(key), before)
        self.assertEqual(len(self.store.list()), 1)
        self.assertFalse(self.watch.history(key))

    def test_revocation_during_trigger_preparation_keeps_due_event(self):
        key = self.timer()
        prepare = self.hub.prepare

        def revoke(*args, **kwargs):
            result = prepare(*args, **kwargs)
            self.watch.scheduler_allowed = lambda: False
            return result

        with patch.object(self.hub, 'prepare', side_effect=revoke):
            self.hub.tick()
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT due,last FROM playbook_triggers WHERE id=?', (key,)).fetchone(),
                             (0, None))
            self.assertFalse(db.execute('SELECT 1 FROM investigation_lease').fetchone())
        self.assertFalse(self.hub.recent(DEMO_SOURCE))

    def test_due_sync_survives_a_broken_neighbor_and_runs_only_once(self):
        self.app.vulns.demo(DEMO_SOURCE, dict(confirm=True))
        row = next(i for i in self.app.vulns.dashboard()['items'] if i['fixed_version'] and i['confirmed'])
        order = self.app.repairs.dispatch('create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                                                       goal='演练变更复核', assignee='local'))
        system = self.app.integrations
        with patch('tracelens.integrations.now', side_effect=lambda: self.now), \
                patch('tracelens.integration_tickets.fetch', side_effect=lambda profile, ref, payload, at:
                      dict(ref=ref, state='running', observed=at)) as reader:
            binding = system.dispatch('bind', dict(scope=DEMO_SOURCE, confirm=True, order_id=order['id'],
                                                   profile='demo-jira', ref='OPS-42', automatic=True))
            self.now = binding['next_at']
            with patch.object(self.app.exceptions, 'tick', side_effect=OSError(SECRET)):
                self.hub.tick()
            self.hub.tick()
            self.assertEqual(reader.call_count, 2)  # Binding plus a single scheduled read.
            item, = system.dashboard()['items']
            self.assertEqual((item['rev'], item['next_at']), (2, self.now + 900))
            system.dispatch('pause', dict(scope=DEMO_SOURCE, confirm=True, id=item['id'], rev=2))
            self.now += 1800
            self.hub.tick()
            self.assertEqual(reader.call_count, 2)

    def test_failures_do_not_cross_poll_steps_and_stop_is_terminal(self):
        self.store.save_config(dict(mode='live', tdp_url='https://fixture.invalid'))
        with patch.object(self.watch, 'tick', side_effect=OSError(SECRET)) as watch, \
                patch.object(self.hub, 'tick', side_effect=AppError(SECRET, 403)) as workflow, \
                patch.object(self.app.exchange.taxii, 'tick', side_effect=RuntimeError(SECRET)) as taxii, \
                patch.object(self.app.desk, 'deliver_one') as deliver, \
                self.assertLogs('tracelens.watch', level='WARNING') as logs:
            self.watch._cycle()
            self.watch.stop()
            self.watch._cycle()
            self.watch.start()
        self.assertIsNone(self.watch.worker)
        self.assertNotIn(SECRET, str(logs.output))
        for stage in (watch, workflow, taxii, deliver):
            self.assertEqual(stage.call_count, 1)
        deliver.assert_called_once_with('https://fixture.invalid')

    def test_stop_from_scheduler_does_not_join_itself_or_dispatch_more_work(self):
        called = threading.Event()

        def stop():
            self.watch.stop()
            called.set()

        with patch.object(self.watch, 'tick', side_effect=stop), patch.object(self.hub, 'tick') as tick:
            self.watch.start()
            self.assertTrue(called.wait(3))
            self.watch.worker.join(3)
            self.assertFalse(self.watch.worker.is_alive())
            tick.assert_not_called()

    def test_disabled_source_offline_or_inactive_tenant_blocks_scheduled_reads(self):
        self.store.save_config(dict(mode='live', tdp_url='https://fixture.invalid'))
        with patch.object(self.app.integrations, 'tick') as sync, patch.object(self.hub, '_trigger') as trigger, \
                patch.object(self.app.exchange.taxii, 'tick') as taxii, patch.object(self.app.desk, 'deliver_one') as send, \
                patch.object(self.app.remedy, 'tick') as remedy, patch.object(self.watch, '_due') as due:
            self.app.sources.mode(True)
            self.watch._cycle()
            self.app.sources.mode(False)
            self.app.sources.save(dict(id='primary', name='fixture', enabled=False))
            self.watch._cycle()
            self.app.sources.save(dict(id='primary', name='fixture', enabled=True))
            with patch.object(self.store, 'space', Mock(active=False), create=True):
                self.watch._cycle()
            for stage in (sync, trigger, taxii, send, remedy, due):
                stage.assert_not_called()

    def test_revocation_or_switch_aborts_remaining_steps(self):
        def revoke(scope):
            self.watch.scheduler_allowed = lambda: False

        with patch.object(self.app.integrations, 'tick') as sync, patch.object(self.hub, 'pump') as pump:
            with patch.object(self.app.repairs, 'tick', side_effect=revoke):
                self.hub.tick()
            self.watch.scheduler_allowed = lambda: True
            with patch.object(self.app.repairs, 'tick', side_effect=lambda scope: self.store.save_config({'mode':'live'})):
                self.hub.tick()
            sync.assert_not_called()
            pump.assert_not_called()

    def test_lost_cluster_fence_aborts_whole_pass(self):
        with patch.object(self.app.repairs, 'tick', side_effect=LostLease), \
                patch.object(self.app.integrations, 'tick') as sync:
            with self.assertRaises(LostLease):
                self.watch._cycle()
            sync.assert_not_called()

    def test_cluster_claim_for_other_tenant_or_account_is_not_reused(self):
        with patch.object(self.store, 'space', Mock(active=True, slug='one'), create=True), \
                patch.object(self.store, 'account', 'alice', create=True), \
                patch.object(self.store, 'cluster', True, create=True), \
                patch.object(self.app.integrations, 'tick') as sync:
            for tenant, account in (('two', 'alice'), ('one', 'bob')):
                token = CURRENT.set(Mock(info=dict(tenant_id=tenant, account_id=account)))
                try:
                    self.hub.tick()
                finally:
                    CURRENT.reset(token)
            sync.assert_not_called()

    def test_unclaimable_first_ten_do_not_block_later_due_task(self):
        keys = []
        for i in range(11):
            keys.append(self.create('192.0.2.' + str(i+1)))
            self.now += 1
        self.now += 3600
        run = self.watch.run

        def review(key):
            if key != keys[-1]:
                raise AppError('busy', 409)
            return run(key)

        with patch.object(self.watch, 'run', side_effect=review) as calls:
            self.watch.tick()
            self.assertEqual(calls.call_count, 10)
            self.watch.tick()
            self.assertEqual(calls.call_count, 11)
        self.assertEqual(len(self.watch.history(keys[-1])), 1)

    def test_expired_worker_cannot_publish_or_clear_successor(self):
        key = self.create()
        before = self.claim(key)
        query = self.watch._query
        successor = []

        def overrun(*args):
            result = query(*args)
            self.now += LEASE
            if successor:
                self.watch._claim(key, True)
                successor.append(self.claim(key))
            return result

        with patch.object(self.watch, '_query', side_effect=overrun):
            with self.assertRaises(AppError):
                self.watch.run(key, manual=True)
            self.assertEqual(self.claim(key), before)
            successor.append(True)
            with self.assertRaises(AppError):
                self.watch.run(key, manual=True)
        self.assertIsNotNone(successor[-1][0])
        self.assertEqual(self.claim(key), successor[-1])
        self.assertFalse(self.watch.history(key))

    def test_follow_consent_is_live_and_post_commit_failure_cannot_replay_query(self):
        key = self.create(follow=True)
        with patch.object(self.app.agent, 'start', return_value={'status':'running'}) as start:
            self.watch.run(key, manual=True)
        allowed = start.call_args.kwargs['authorize']
        self.assertTrue(allowed())
        self.watch.control(key, 'pause', {})
        self.assertFalse(allowed())
        self.watch.control(key, 'resume', {})
        self.now += 300

        def attention(task, run):
            run['attention'] = True
            return None, None

        with patch.object(self.watch, '_follow', side_effect=OSError(SECRET)) as follow, \
                patch.object(self.watch, '_query', side_effect=attention) as query:
            self.watch.tick()
            self.watch.tick()
            query.assert_called_once()
            follow.assert_called_once()
        self.assertEqual(len(self.watch.history(key)), 2)

    def test_trigger_preparation_failure_rotates_without_dropping_an_event(self):
        first = self.timer()
        second = self.hub.bind(DEMO_SOURCE, dict(self.params, kind='timer', id='dns', consent=True))['id']
        with self.store.connect() as db:
            db.execute('UPDATE playbook_triggers SET due=1 WHERE id=?', (second,))
        with patch.object(self.hub, 'prepare', side_effect=OSError(SECRET)) as prepare:
            self.hub.tick()
            self.hub.tick()
        self.assertEqual([call.args[1]['id'] for call in prepare.call_args_list], ['outbound', 'dns'])
        with self.store.connect() as db:
            rows = db.execute('SELECT id,due,last FROM playbook_triggers ORDER BY due').fetchall()
        self.assertEqual(rows, [(first, 0, None), (second, 1, None)])

    def test_pause_during_event_preparation_rolls_back_dequeue(self):
        key = self.create()
        self.hub.bind(DEMO_SOURCE, dict(kind='watch', id='outbound', task=key, consent=True))
        event = self.watch.run(key, manual=True)
        prepare = self.hub.prepare

        def pause(*args, **kwargs):
            result = prepare(*args, **kwargs)
            self.watch.control(key, 'pause', {})
            return result

        with patch.object(self.hub, 'prepare', side_effect=pause) as mock:
            self.hub.tick()
            self.hub.tick()
            mock.assert_called_once()
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT rid FROM playbook_queue').fetchall(), [(event['id'],)])
            self.assertFalse(db.execute('SELECT 1 FROM investigation_lease').fetchone())
        self.assertFalse(self.hub.recent(DEMO_SOURCE))

    def test_shutdown_wakes_paused_playbook_and_releases_workspace(self):
        self.timer()
        entered, released = threading.Event(), threading.Event()
        load = self.hub._load

        def pause(scope, run, cache):
            load(scope, run, cache)
            self.app.collab.control(scope, run['id'], 'pause')

        commit = self.hub._commit

        def observe(run, cache, phase, *args):
            commit(run, cache, phase, *args)
            if phase == 'paused':
                entered.set()
            if phase == 'final':
                released.set()

        with patch.object(self.hub, '_load', side_effect=pause), patch.object(self.hub, '_commit', side_effect=observe):
            self.hub.tick()
            self.assertTrue(entered.wait(3))
            self.watch.stop()
            self.assertTrue(released.wait(3))
        with self.store.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM investigation_lease').fetchone())
        run, = self.hub.recent(DEMO_SOURCE)
        self.assertEqual(run['status'], 'stopped')

    def test_cancel_trigger_after_launch_stops_before_refresh(self):
        key = self.timer()
        done = threading.Event()
        worker = self.hub._worker

        def cancel(*args):
            self.hub.unbind(DEMO_SOURCE, key)
            worker(*args)
            done.set()

        with patch.object(self.hub, '_worker', side_effect=cancel), patch.object(self.hub, '_load') as load:
            self.hub.tick()
            self.assertTrue(done.wait(3))
            load.assert_not_called()
        run, = self.hub.recent(DEMO_SOURCE)
        self.assertEqual(run['status'], 'stopped')

    def test_thread_start_failure_releases_claim_without_replaying_trigger(self):
        self.timer()
        with patch('tracelens.workflow.threading.Thread.start', side_effect=RuntimeError(SECRET)) as start:
            self.hub.tick()
            self.hub.tick()
            start.assert_called_once()
        with self.store.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM investigation_lease').fetchone())
        run, = self.hub.recent(DEMO_SOURCE)
        self.assertEqual(run['status'], 'interrupted')
        self.assertNotIn(SECRET, json.dumps(run))

    def test_poll_reader_rechecks_configuration_between_steps_and_closes(self):
        self.store.save_config(dict(mode='live', tdp_url='https://fixture.invalid'))
        writes = []

        def disable(scope):
            writes.append(self.watch._poll_reader.db.in_transaction)
            self.app.sources.save(dict(id='primary', name='fixture', enabled=False))

        with patch.object(self.app.desk, 'housekeeping', side_effect=disable), \
                patch.object(self.app.integrations, 'tick') as sync, \
                patch.object(self.app.exchange.taxii, 'tick') as taxii:
            self.watch._cycle()
        self.assertEqual(writes, [False])
        self.assertFalse(hasattr(self.watch._poll_reader, 'db'))
        self.assertFalse(self.app.sources.selected()['enabled'])
        sync.assert_not_called()
        taxii.assert_not_called()

    def test_idle_sqlite_connection_budget(self):
        for mode, poll, dashboard in (('demo', 22, 17), ('live', 28, 18)):
            self.store.save_config(dict(mode=mode, tdp_url='https://fixture.invalid'))
            with self.subTest(mode=mode), patch.object(self.store, 'connect', wraps=self.store.connect) as connect:
                self.watch._cycle()
                self.assertLessEqual(connect.call_count, poll)
                connect.reset_mock()
                board = self.watch.dashboard()
                self.assertEqual(board['scheduler_errors'], [])
                self.assertEqual(len(board['trend']), 7)
                self.assertLessEqual(connect.call_count, dashboard)

    def test_final_write_failure_never_leaves_a_thread_trace_or_lease(self):
        self.timer()
        finished = threading.Event()
        worker = self.hub._worker
        commit = self.hub._commit

        def fail_at_end(run, cache, phase, *args):
            if phase == 'final':
                raise OSError(SECRET)
            return commit(run, cache, phase, *args)

        def observe(*args):
            worker(*args)
            finished.set()

        with patch.object(self.hub, '_worker', side_effect=observe), \
                patch.object(self.hub, '_commit', side_effect=fail_at_end), \
                self.assertLogs('tracelens.watch', level='WARNING') as logs:
            self.hub.tick()
            self.assertTrue(finished.wait(4))
        self.assertNotIn(SECRET, str(logs.output))
        with self.store.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM investigation_lease').fetchone())
        run, = self.hub.recent(DEMO_SOURCE)
        self.assertEqual(run['status'], 'interrupted')
        self.assertNotIn(SECRET, json.dumps(run))
