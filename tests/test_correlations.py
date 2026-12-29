"""Offline service tests with synthetic facts and a real, temporary SQLite ledger."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import tracelens
from tracelens.correlations import Correlations
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


NOW = 1_800_000_000


def request(item, scope=OFFLINE, note='已核对合成记录'):
    return dict(scope=scope, id=item['id'], basis=item['basis'], rev=item['rev'], note=note, confirm=True)


def current(service):
    item, = service.dashboard()['items']
    return item


class Reviews(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for guard in (patch.object(os, 'environ', {}), patch('time.time', return_value=NOW),
                      patch('tracelens.watch.Watch.start')):
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            guard = patch(target, side_effect=AssertionError('unexpected external call'))
            calls = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(calls.assert_not_called)

        self.facts = [dict(id=k * 32, platform=platform, asset_id='lab-device', ip='192.0.2.3',
                           indicator='lab.example.org', kind='domain', title='合成观测',
                           observed=NOW - age, source_id='lab-' + k, basis=k * 64)
                      for k, platform, age in [('a', 'onedns', 90), ('b', 'onesec', 30)]]
        self.group = dict(id='1' * 32, basis='2' * 64, platforms=['onedns', 'onesec'],
                          asset_id='lab-device', indicator='lab.example.org', start=NOW - 90, end=NOW - 30,
                          timeline=self.facts, reasons=['合成依据'], gaps=[], conflict=False)
        self.inputs = SimpleNamespace(collect=Mock(return_value=self.facts))
        self.engine = SimpleNamespace(correlate=Mock(return_value=[self.group]),
                                      metrics=Mock(return_value=dict(total=1, pending=1, confirmed=0,
                                                                     dismissed=0, conflicts=0)),
                                      markdown=Mock(return_value='合成脱敏摘要'))
        for name, module in [('correlation_inputs', self.inputs), ('correlation_engine', self.engine)]:
            guard = patch.object(tracelens, name, module, create=True)
            guard.start()
            self.addCleanup(guard.stop)
        self.app = Application(Storage(self.root / 'personal'))
        self.service = Correlations(self.app)
        self.item = current(self.service)
        self.body = request(self.item)

    def raw(self):
        with self.app.storage.connect() as db:
            return db.execute('SELECT scope,id,doc FROM inc_correlation_reviews ORDER BY scope,id').fetchall()

    def reject(self, status, action, body, service=None):
        with self.assertRaises(AppError) as caught:
            (service or self.service).dispatch(action, body)
        self.assertEqual(caught.exception.status, status)

    def team(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://example.invalid', roster=roster)
        self.addCleanup(team.stop)
        return team

    def test_read_only_dashboard_and_export_use_current_personal_evidence(self):
        self.inputs.collect.assert_called_once_with(self.app, OFFLINE)
        self.engine.correlate.assert_called_once_with(self.facts)
        self.engine.metrics.assert_called_once_with([self.item], NOW)
        board = self.service.dashboard()
        self.assertEqual(board, dict(scope=OFFLINE, actor='local', team=False, demo=False, now=NOW,
                                     can_manage=True, can_export=True, items=[self.item],
                                     metrics=self.engine.metrics.return_value))
        self.assertEqual(self.item, dict(self.group, basis=self.item['basis'], rev=0, state='pending', history=[]))
        self.assertRegex(self.item['basis'], '^[a-f0-9]{64}$')
        self.assertFalse(self.raw())
        done = self.service.dispatch('confirm', self.body)
        before = self.raw()
        self.group.update(basis='3' * 64)
        result = self.service.dispatch('export', dict(scope=OFFLINE))
        self.assertEqual(result, dict(markdown='合成脱敏摘要'))
        stale = current(self.service)
        self.engine.markdown.assert_called_once_with([stale], NOW)
        self.assertEqual(stale['state'], 'stale')
        self.assertEqual(stale['history'], done['history'])
        self.assertEqual(self.raw(), before)

    def test_history_survives_restart_and_same_second_edits_without_copying_facts(self):
        history = []
        item = self.item
        for action, state in [('confirm', 'confirmed'), ('reopen', 'pending'), ('dismiss', 'dismissed'),
                              ('reopen', 'pending')]:
            body = request(item, note='  合成意见\n' + action + '  ')
            item = self.service.dispatch(action, body)
            history.append(dict(at=NOW, action=action, actor='local', note=body['note'].strip()))
            self.assertEqual(item, dict(self.item, rev=len(history), state=state, history=history))
            self.reject(409, action, body)
            self.assertEqual(current(Correlations(self.app)), item)
        scope, key, raw = self.raw()[0]
        self.assertEqual((scope, key), (OFFLINE, item['id']))
        self.assertEqual(json.loads(raw)['history'], [dict(e, basis=item['basis']) for e in history])
        for private in ('lab-device', 'lab.example.org', '192.0.2.3', '合成观测', 'lab-a', 'timeline'):
            self.assertNotIn(private, raw)
        restarted = Application(Storage(self.root / 'personal'))
        self.assertEqual(current(Correlations(restarted)), item)

    def test_conflict_allows_dismissal_and_reopening_but_never_confirmation(self):
        self.group['conflict'] = True
        self.reject(409, 'confirm', self.body)
        row = current(self.service)
        self.reject(409, 'confirm', request(row))
        self.reject(409, 'reopen', request(row))
        self.assertFalse(self.raw())
        dismissed = self.service.dispatch('dismiss', request(row))
        self.assertEqual(dismissed['state'], 'dismissed')
        for action in ('confirm', 'dismiss'):
            self.reject(409, action, request(dismissed))
        pending = self.service.dispatch('reopen', request(dismissed))
        self.reject(409, 'confirm', request(pending))
        self.assertEqual(current(self.service), pending)

    def test_changed_and_removed_evidence_do_not_inherit_or_erase_old_decisions(self):
        self.group['basis'] = '4' * 64
        for action in ('confirm', 'dismiss'):
            self.reject(409, action, self.body)
        done = self.service.dispatch('confirm', request(current(self.service)))
        self.group['basis'] = '5' * 64
        stale = current(self.service)
        self.assertEqual((stale['state'], stale['rev'], stale['history']), ('stale', 1, done['history']))
        self.reject(409, 'reopen', request(done))
        self.reject(409, 'confirm', request(stale))
        before = self.raw()
        self.engine.correlate.return_value = []
        self.assertEqual(self.service.dashboard()['items'], [])
        self.reject(404, 'reopen', request(stale))
        self.assertEqual(self.raw(), before)
        self.engine.correlate.return_value = [self.group]
        pending = self.service.dispatch('reopen', request(stale))
        fresh = self.service.dispatch('dismiss', request(pending))
        self.assertEqual((fresh['state'], fresh['rev']), ('dismissed', 3))
        self.assertEqual(fresh['history'][:1], done['history'])
        self.assertEqual([e['basis'] for e in json.loads(self.raw()[0][2])['history']],
                         [done['basis'], stale['basis'], stale['basis']])

    def test_invalid_requests_cannot_create_or_replace_history(self):
        for action in ('delete', 'sync', 'confirm/more', [], None):
            self.reject(404, action, self.body)
        self.reject(400, 'confirm', [])
        self.reject(400, 'export', self.body)
        self.reject(409, 'export', dict(scope=DEMO_SOURCE))
        self.reject(404, 'dismiss', dict(self.body, id='f' * 32))
        for field in ('actor', 'tenant', 'history', 'state', 'conflict', 'timeline', 'at'):
            self.reject(400, 'confirm', dict(self.body, **{field: True}))
        cases = [('id', 400, [None, [], 'A' * 32, 'b' * 33]),
                 ('confirm', 400, [1, False, None, 'true']),
                 ('note', 400, [None, {}, ' \n ', '\x00', '\ud800', '字' * 1001]),
                 ('rev', 409, [False, -1, 0.0, '0', None, 1, 2**63]),
                 ('basis', 409, [[], None, 'a' * 65, '0' * 64]),
                 ('scope', 409, [None, [], 's' * 2049, DEMO_SOURCE])]
        for field, status, values in cases:
            for value in values:
                with self.subTest(field=field, value=value):
                    self.reject(status, 'confirm', dict(self.body, **{field: value}))
        self.assertFalse(self.raw())
        row = self.service.dispatch('confirm', dict(self.body, note='字' * 1000))
        self.reject(409, 'reopen', dict(request(row), rev=True))
        self.reject(400, 'reopen', dict(request(row), confirm=1))
        self.assertEqual(current(self.service), row)

    def test_scope_switch_during_collection_aborts_reads_export_and_commit(self):
        with patch.object(self.app.intel, 'scope', return_value=OFFLINE) as source:
            def switch(app, scope):
                source.return_value = DEMO_SOURCE
                return self.facts

            self.inputs.collect.side_effect = switch
            with self.assertRaises(AppError) as error:
                self.service.dashboard()
            self.assertEqual(error.exception.status, 409)
            for action, body in [('export', dict(scope=OFFLINE)), ('confirm', self.body)]:
                source.return_value = OFFLINE
                self.reject(409, action, body)
        self.assertFalse(self.raw())

    def test_only_visible_groups_load_reviews_in_engine_order_across_batches(self):
        saved = self.service.dispatch('confirm', self.body)
        groups = [dict(self.group, id=f'{i:032x}') for i in range(302)] + [self.group]
        self.engine.correlate.return_value = groups
        rows = self.service.dashboard()['items']
        self.assertEqual([r['id'] for r in rows], [g['id'] for g in groups])
        self.assertEqual(rows[-1], saved)
        self.assertTrue(all(r['rev'] == 0 and r['history'] == [] for r in rows[:-1]))
        self.engine.correlate.return_value = [self.group, dict(self.group, conflict=True)]
        self.reject(409, 'reopen', request(saved))
        self.engine.correlate.return_value = [self.group]
        self.assertEqual(current(self.service), saved)

    def test_corrupt_history_is_neither_exposed_nor_replaced(self):
        saved = self.service.dispatch('dismiss', self.body)
        doc = json.loads(self.raw()[0][2])
        doc['history'][0]['actor'] = 'other'
        for invalid in (json.dumps(doc), 'broken', None):
            with self.app.storage.connect() as db:
                db.execute('UPDATE inc_correlation_reviews SET doc=?', (invalid,))
            with self.assertRaises(AppError) as error:
                self.service.dashboard()
            self.assertEqual(error.exception.status, 409)
            self.reject(409, 'reopen', request(saved))
            self.assertEqual(self.raw()[0][2], invalid)

    def test_identical_facts_are_private_across_sources_accounts_and_organizations(self):
        self.app.post('/api/mode', dict(mode='demo'))
        demo = self.service.dashboard()
        self.assertTrue(demo['demo'])
        self.reject(409, 'confirm', dict(self.body, scope=DEMO_SOURCE))
        self.service.dispatch('dismiss', request(demo['items'][0], DEMO_SOURCE))
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(current(self.service), self.item)
        team = self.team()
        alice, bob = [Correlations(team.workspace(name)) for name in ('alice', 'bob')]
        body = request(current(alice), note='仅甲可见')
        saved = alice.dispatch('confirm', body)
        self.assertEqual(saved['history'][0]['actor'], 'alice')
        self.assertTrue(bob.dashboard()['team'])
        self.reject(409, 'confirm', body, bob)
        self.assertEqual(current(bob)['history'], [])
        bob.dispatch('dismiss', request(current(bob)))
        with patch.object(team.identity, 'org_id', 'other'):
            other = current(alice)
            self.assertEqual(other['history'], [])
            self.reject(404, 'confirm', request(other), alice)
        self.assertEqual(current(alice), saved)

    def test_independent_permissions_auditor_and_loss_of_authority(self):
        team = self.team()
        app = team.workspace('alice')
        service = Correlations(app)
        body = request(current(service))
        for right in ('investigate', 'export'):
            with patch.object(team.identity, 'permits', side_effect=lambda actor, *rights: set(rights) <= {right}):
                board = service.dashboard()
                self.assertEqual((board['can_manage'], board['can_export']),
                                 (right == 'investigate', right == 'export'))
                if right == 'export':
                    self.reject(403, 'confirm', body, service)
                    self.assertTrue(service.dispatch('export', dict(scope=OFFLINE))['markdown'])
                else:
                    self.reject(403, 'export', dict(scope=OFFLINE), service)
        with patch.object(app.desk, 'info', return_value=dict(roles=['auditor'])):
            board = service.dashboard()
            self.assertFalse(board['can_manage'] or board['can_export'])
            self.reject(403, 'dismiss', body, service)
            self.reject(403, 'export', dict(scope=OFFLINE), service)
        with patch.object(team.identity, 'permits', return_value=True) as permits:
            def revoke(app, scope):
                permits.return_value = False
                return self.facts

            self.inputs.collect.side_effect = revoke
            self.reject(403, 'confirm', body, service)
        self.assertEqual(current(service)['history'], [])

    def test_concurrent_first_and_later_edits_only_append_once(self):
        other = Correlations(Application(Storage(self.root / 'personal')))
        ready = Barrier(2, timeout=10)

        def save(service, action):
            ready.wait()
            try:
                return service.dispatch(action, request(item))['rev']
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(2) as pool:
            for rev, actions in enumerate([('confirm', 'dismiss'), ('reopen', 'reopen'), ('dismiss', 'confirm')]):
                item = current(self.service)
                self.assertCountEqual(pool.map(save, (self.service, other), actions), [rev + 1, 409])
                self.assertEqual(len(current(other)['history']), rev + 1)
