"""Synthetic integrations in temporary personal workspaces, with no outbound calls."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import tracelens
from tracelens import integrations
from tracelens.demo import DEMO_SOURCE
from tracelens.integrations import Integrations
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


REFS = dict(jira='OPS-42', servicenow='a' * 32, webhook='EV-42', gitlab='42', jenkins='42', patch='PATCH-42')
PRIVATE = 'https://private.invalid/only-in-fixture'
SECRET = 'synthetic-secret'


def order_for(app):
    app.post('/api/mode', dict(mode='demo'))
    app.vulns.demo(DEMO_SOURCE, dict(confirm=True))
    row = next(i for i in app.vulns.dashboard()['items'] if i['fixed_version'] and i['confirmed'])
    return app.repairs.dispatch('create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                                                goal='演练变更复核', assignee=app.desk.actor))


class Sync(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mock(patch.object(os, 'environ', {}))
        self.mock(patch('tracelens.watch.Watch.start'))
        self.network = self.mock(patch('socket.create_connection', side_effect=AssertionError('network')))
        self.app = Application(Storage(self.root / 'private'))
        self.order = order_for(self.app)
        self.ix = Integrations(self.app)
        self.at = self.app.demo_anchor + 10
        self.mock(patch.object(integrations, 'now', side_effect=lambda: self.at))
        self.profiles = {'demo-' + kind: dict(id='demo-' + kind, kind=kind, name=kind, enabled=True,
                         project='7', demo=True, base_url=PRIVATE, headers={'Authorization': SECRET})
                         for kind in REFS}
        registry = SimpleNamespace(list_profiles=lambda app, scope: list(self.profiles.values()),
                                   resolve=self.resolve)
        self.mock(patch.object(tracelens, 'integration_registry', registry, create=True))
        self.tickets, self.builds = Mock(side_effect=self.record), Mock(side_effect=self.record)
        self.mock(patch.dict(sys.modules, {
            'tracelens.integration_tickets': SimpleNamespace(fetch=self.tickets),
            'tracelens.integration_builds': SimpleNamespace(fetch=self.builds)}))

    def mock(self, context):
        value = context.start()
        self.addCleanup(context.stop)
        return value

    def tearDown(self):
        self.network.assert_not_called()

    def resolve(self, app, scope, key):
        if key not in self.profiles or not self.profiles[key]['enabled']:
            raise AppError(SECRET, 403)
        return dict(self.profiles[key])

    @staticmethod
    def record(profile, ref, payload, at):
        result = payload if payload is not None else dict(ref=ref, state='pending', observed=at)
        return dict(result, summary=PRIVATE, raw=SECRET)

    def bind(self, kind='jira', **changes):
        body = dict(scope=DEMO_SOURCE, order_id=self.order['id'], profile='demo-' + kind,
                    ref=REFS[kind], automatic=False, confirm=True)
        return self.ix.dispatch('bind', dict(body, **changes))

    def act(self, item, action='sync', **changes):
        body = dict(scope=DEMO_SOURCE, id=item['id'], rev=item['rev'], confirm=True)
        return self.ix.dispatch(action, dict(body, **changes))

    def current(self):
        item, = self.ix.dashboard()['items']
        return item

    def raw(self, table='inc_integrations'):
        with self.app.storage.connect() as db:
            return list(db.execute(f'SELECT doc FROM {table} ORDER BY rowid'))

    def rejects(self, status, function, *args, **kwargs):
        with self.assertRaises(AppError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertNotIn(PRIVATE, str(caught.exception))

    def test_six_adapters_idempotent_binding_and_read_only_dashboard(self):
        before = [self.raw(table) for table in ('inc_repair_orders', 'inc_vulns')]
        for kind in REFS:
            item = self.bind(kind)
            self.assertEqual(self.bind(kind), item)
            self.assertRegex(item['id'], '^[a-f0-9]{32}$')
            self.assertEqual((item['rev'], item['kind'], item['checked'], item['next_at']), (1, kind, self.at, 0))
            self.assertEqual(item['history'][0]['action'], 'bind')
            self.assertEqual(set(item), set(integrations.PUBLIC))
        raw = self.raw()
        board = Integrations(self.app).dashboard()
        self.assertEqual(self.raw(), raw)
        self.assertEqual((board['actor'], board['team'], board['scope']), ('local', False, DEMO_SOURCE))
        self.assertTrue(board['demo'] and board['can_manage'])
        self.assertEqual(len(board['items']), 6)
        self.assertEqual(set(board['profiles'][0]), {'id', 'name', 'kind', 'enabled'})
        for field in (SECRET, PRIVATE, 'Authorization', self.order['goal']):
            self.assertNotIn(field, json.dumps([raw, board], ensure_ascii=False))
        self.assertEqual({c.args[0]['kind'] for c in self.builds.call_args_list}, {'patch', 'gitlab', 'jenkins'})
        self.assertEqual({c.args[0]['kind'] for c in self.tickets.call_args_list}, {'webhook', 'jira', 'servicenow'})
        self.assertEqual((self.tickets.call_count, self.builds.call_count), (3, 3))
        self.assertEqual(before, [self.raw(table) for table in ('inc_repair_orders', 'inc_vulns')])

    def test_validate_requests_before_read(self):
        for change in (dict(confirm=1), dict(confirm=False), dict(automatic='yes'), dict(order_id='x'),
                       dict(ref=PRIVATE), dict(ref=23), dict(profile=[]), dict(payload={}), dict(url=PRIVATE)):
            self.rejects(400, self.bind, **change)
        self.rejects(400, self.ix.dispatch, 'bind', [])
        self.rejects(404, self.ix.dispatch, 'run', {})
        self.rejects(409, self.bind, scope='elsewhere')
        self.rejects(404, self.bind, order_id='f' * 32)
        self.rejects(403, self.bind, profile='missing')
        for kind in ('webhook', 'patch'):
            self.rejects(400, self.bind, kind, automatic=True)
            self.rejects(400, self.bind, kind, payload=[])
            self.rejects(400, self.bind, kind, payload={'secret': SECRET})
        self.tickets.assert_not_called()
        self.builds.assert_not_called()
        self.assertFalse(self.raw())
        item = self.bind()
        self.rejects(409, self.bind, automatic=True)
        for action in ('sync', 'pause', 'resume'):
            self.rejects(400, self.act, item, action, confirm=1)
            self.rejects(400, self.act, item, action, id='bad')
            self.rejects(409, self.act, item, action, rev=True)
            self.rejects(409, self.act, item, action, rev=2)
            self.rejects(409, self.act, item, action, scope='elsewhere')
            self.rejects(400, self.act, item, action, payload={})
        self.assertEqual(item, self.current())

    def test_import_replay_conflicts_and_recovery_do_not_repair(self):
        before = [self.raw(table) for table in ('inc_repair_orders', 'inc_vulns')]
        receipt = dict(ref='PATCH-42', observed=self.at - 3, state='running', version='1.1')
        item = self.bind('patch', payload=receipt)
        item = self.act(item, payload=receipt)
        self.assertEqual(len(item['history']), 1)
        result = dict(receipt, observed=self.at - 1, state='succeeded', version='2.4.3')
        self.rejects(409, self.bind, 'patch', payload=result)
        old = item
        item = self.act(item, payload=result)
        self.assertEqual((item['state'], item['version'], len(item['history'])), ('succeeded', '2.4.3', 2))
        self.rejects(409, self.act, old, payload=result)
        self.assertEqual(self.bind('patch', payload=receipt), item)
        for bad in (receipt, dict(result, state='failed'), dict(result, version='2.4.4')):
            self.at += 2
            self.rejects(409, self.act, item, payload=bad)
            item = self.current()
            self.assertEqual(item['history'][-1]['action'], 'failed')
            self.assertEqual((item['checked'], item['failed']), (self.at, True))
            self.assertEqual({k: item[k] for k in result}, result)
        recovered = self.act(item, payload=dict(result, observed=self.at))
        self.assertFalse(recovered['failed'])
        self.assertEqual(before, [self.raw(table) for table in ('inc_repair_orders', 'inc_vulns')])

    def test_bad_response_cannot_create_or_replace_evidence(self):
        valid = dict(ref='OPS-42', state='pending', observed=self.at)
        for bad in (None, dict(valid, ref='OPS-43'), dict(valid, observed=True), dict(valid, observed=self.at + 1),
                    dict(valid, state=SECRET), dict(valid, version=PRIVATE), dict(valid, version=SECRET)):
            self.tickets.side_effect = None
            self.tickets.return_value = bad
            with self.assertRaises(AppError):
                self.bind()
            self.assertFalse(self.raw())
        self.tickets.return_value = valid
        item = self.bind()
        for error in (OSError(PRIVATE), AppError(SECRET, 502)):
            self.tickets.side_effect = error
            self.rejects(502, self.act, item)
            item = self.current()
            self.assertEqual((item['state'], item['failed']), ('pending', True))
            self.assertNotIn(SECRET, str(self.raw()))
            self.assertNotIn(PRIVATE, str(self.raw()))

    def test_version_events_and_retention_keep_original_binding(self):
        first = self.bind('patch')
        item = first
        with patch.object(integrations, 'HISTORY', 3):
            for version in ('1.0', '1.1', '1.2'):
                self.at += 1
                payload = dict(ref='PATCH-42', state='pending', observed=self.at, version=version)
                item = self.act(item, payload=payload)
        self.assertEqual(item['history'][0], first['history'][0])
        self.assertEqual([e['at'] for e in item['history'][1:]], [self.at - 1, self.at])
        self.assertTrue(all('版本' in e['note'] for e in item['history'][1:]))
        self.assertEqual(item, self.current())

    def test_revalidate_profile_for_import_and_resume_but_always_allow_pause(self):
        item = self.bind('webhook')
        profile = self.profiles['demo-webhook']
        profile['headers']['Authorization'] = 'rotated'
        self.rejects(409, self.act, item, payload=dict(ref='EV-42', observed=self.at, state='running'))
        self.rejects(409, self.bind, 'webhook')
        item = self.current()
        profile['enabled'] = False
        self.rejects(403, self.act, item)
        paused = self.act(self.current(), 'pause')
        self.rejects(403, self.act, paused, 'resume')
        profile['enabled'] = True
        self.rejects(409, self.act, paused, 'resume')
        self.assertEqual(self.tickets.call_count, 1)

    def test_config_and_scope_switch_during_fetch_discard_late_result(self):
        original = self.bind()
        self.at += 1

        def changed(*args):
            self.profiles['demo-jira']['project'] = '8'
            return dict(self.record(*args), state='succeeded')

        self.tickets.side_effect = changed
        self.rejects(409, self.act, original)
        item = self.current()
        self.assertTrue(item['failed'])
        self.assertEqual(item['state'], 'pending')
        self.profiles['demo-jira']['project'] = '7'

        def switched(*args):
            self.app.post('/api/mode', dict(mode='live'))
            return dict(self.record(*args), state='succeeded')

        self.tickets.side_effect = switched
        self.rejects(409, self.act, item)
        self.assertEqual(self.ix.dashboard()['items'], [])
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.current(), item)

    def test_only_due_authorized_opt_in_once_per_round(self):
        manual = self.bind()
        first = self.bind('gitlab', automatic=True)
        self.at += 1
        second = self.bind('jenkins', automatic=True)
        self.at += 898
        self.ix.tick(DEMO_SOURCE)
        self.at += 2
        self.ix.tick('other')
        with patch.object(self.app.watch, 'scheduler_allowed', return_value=False):
            self.ix.tick(DEMO_SOURCE)
        self.assertEqual(self.builds.call_count, 2)
        self.builds.side_effect = OSError(SECRET)
        self.ix.tick(DEMO_SOURCE)
        self.assertEqual(self.builds.call_count, 3)
        items = {r['id']: r for r in self.ix.dashboard()['items']}
        failed = items[first['id']]
        self.assertEqual((failed['failed'], failed['next_at']), (True, self.at + 900))
        self.assertEqual(items[second['id']], second)
        self.builds.side_effect = self.record
        self.ix.tick(DEMO_SOURCE)
        self.ix.tick(DEMO_SOURCE)
        self.assertEqual(self.builds.call_count, 4)
        self.assertIn(manual, self.ix.dashboard()['items'])
        self.tickets.assert_called_once()

    def block_reader(self):
        entered, release = Event(), Event()

        def wait(profile, ref, payload, at):
            # A second writer can acquire the workspace while the adapter is busy.
            with self.app.storage.connect() as db:
                db.execute('BEGIN IMMEDIATE')
            entered.set()
            if not release.wait(5):
                raise TimeoutError()
            return dict(ref=ref, state='succeeded', observed=at)

        self.tickets.side_effect = wait
        return entered, release

    def test_simultaneous_bind_has_only_one_reader_and_no_provisional_item(self):
        peer = Integrations(self.app)
        entered, release = self.block_reader()
        with ThreadPoolExecutor(max_workers=1) as pool:
            request = pool.submit(self.bind)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(peer.dashboard()['items'], [])
                self.assertNotIn('OPS-42', str(self.raw()))
                self.rejects(409, peer.dispatch, 'bind', dict(scope=DEMO_SOURCE, order_id=self.order['id'],
                             profile='demo-jira', ref='OPS-42', automatic=False, confirm=True))
            finally:
                release.set()
            item = request.result()
        self.assertEqual(item, self.bind())
        self.tickets.assert_called_once()

    def test_pause_cancels_inflight_tick_and_resume_waits_full_interval(self):
        item = self.bind(automatic=True)
        self.at = item['next_at']
        peer = Integrations(self.app)
        entered, release = self.block_reader()
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(peer.tick, DEMO_SOURCE)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.current()['next_at'], self.at + 900)
                self.ix.tick(DEMO_SOURCE)
                self.rejects(409, self.act, item)
                paused = self.act(item, 'pause')
            finally:
                release.set()
            task.result()
        self.assertEqual(self.current(), paused)
        self.assertEqual((paused['state'], paused['next_at']), ('pending', 0))
        self.rejects(409, self.act, paused)
        self.rejects(409, self.act, item, 'pause')
        self.at += 1000
        self.ix.tick(DEMO_SOURCE)
        resumed = self.act(paused, 'resume')
        self.assertEqual(resumed['next_at'], self.at + 900)
        self.at += 899
        self.ix.tick(DEMO_SOURCE)
        self.assertEqual(self.tickets.call_count, 2)
        self.at += 1
        self.ix.tick(DEMO_SOURCE)
        self.assertEqual(self.current()['state'], 'succeeded')
        self.assertEqual(self.tickets.call_count, 3)

    def test_expired_claim_cannot_overwrite_newer_result(self):
        item = self.bind()
        self.at += 5
        entered, release = self.block_reader()
        with ThreadPoolExecutor(max_workers=1) as pool:
            request = pool.submit(self.act, item)
            try:
                self.assertTrue(entered.wait(3))
                self.at += integrations.LEASE + 1
                self.tickets.side_effect = self.record
                updated = self.act(item)
            finally:
                release.set()
            self.rejects(409, request.result)
        self.assertEqual(self.current(), updated)
        self.assertEqual((updated['state'], updated['observed']), ('pending', self.at))

    def test_team_personal_read_requires_live_membership_and_writes_need_both_rights(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'org', 'https://org.invalid', roster=roster)
        self.addCleanup(team.stop)
        self.app = team.workspace('alice')
        self.order = order_for(self.app)
        self.ix = Integrations(self.app)
        self.assertTrue(self.ix.dashboard()['team'])
        item = self.bind(automatic=True)
        with patch.object(self.app.desk, 'actor', 'bob'):
            self.assertFalse(self.ix.dashboard()['items'])
            self.rejects(404, self.bind)
            self.rejects(404, self.act, item)
        self.at = item['next_at']
        for caps in (['automate'], ['investigate'], []):
            with team.identity.connect(True) as db:
                db.execute("INSERT OR REPLACE INTO iam_profiles VALUES('one','演练',?,1)", (json.dumps(caps),))
                db.execute("UPDATE iam_users SET profile='one' WHERE name='alice'")
            board = self.ix.dashboard()
            self.assertFalse(board['can_manage'])
            self.assertEqual(board['items'], [item])
            for action in ('pause', 'resume', 'sync'):
                self.rejects(403, self.act, item, action)
            self.rejects(403, self.bind)
            self.ix.tick(DEMO_SOURCE)
        self.tickets.assert_called_once()
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='standard' WHERE name='alice'")

        def demote(*args):
            with team.identity.connect(True) as db:
                db.execute('INSERT INTO members VALUES(?,?,?,1)', ('alice', '["auditor"]', ''))
            return dict(self.record(*args), state='succeeded')

        self.tickets.side_effect = demote
        self.rejects(403, self.act, item)
        self.assertEqual(self.current()['state'], 'pending')
        self.assertFalse(self.ix.dashboard()['can_manage'])
        self.rejects(403, self.bind)
        roster.write_text('bob\n')
        self.rejects(403, self.ix.dashboard)

    def test_no_demo_fallback_for_non_demo_workspace(self):
        from tracelens.vulns import sample
        scope = 'https://synthetic.invalid'
        self.app.storage.save_config(dict(mode='live', tdp_url=scope))
        store = self.app.vulns.store
        body = sample(self.app.demo_anchor)
        view = store.preview(scope, body)
        store.commit(scope, dict(body, digest=view['digest'], confirm=True))
        row = next(i for i in store.list(scope) if i['fixed_version'] and i['confirmed'])
        self.order = self.app.repairs.dispatch('create', dict(scope=scope, vid=row['id'], rev=row['rev'],
                                                    goal='演练变更复核', assignee='local'))
        self.rejects(403, self.bind, 'webhook', scope=scope)
        self.profiles['receipt'] = dict(self.profiles['demo-webhook'], id='receipt', demo=False)
        self.rejects(400, self.bind, 'webhook', profile='receipt', scope=scope)
        receipt = dict(ref='EV-42', state='running', observed=self.at)
        item = self.bind('webhook', profile='receipt', payload=receipt, scope=scope)
        self.rejects(400, self.act, item, scope=scope)
        self.tickets.assert_called_once()
