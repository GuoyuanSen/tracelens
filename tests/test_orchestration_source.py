"""Only temporary, synthetic workspaces. Never call a collector, model or platform."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens.analysts import ANALYSTS, review
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.investigation import analyze
from tracelens.orchestration_source import list_sources, read_source
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.telemetry import parse


NOW = 1800000000
TARGET = '192.0.2.13'
PEER = '203.0.113.23'
DOMAIN = 'update.example.org'
OTHER = 'https://other.example.org'


def analysis(connected=True, total=1):
    raw = dict(id='private-original', time=NOW - 60, direction='out', machine=TARGET,
               net=dict(src_ip=TARGET, dest_ip=PEER), detail='private-log',
               threat=dict(name='private-name', type='network', ioc=DOMAIN,
                           result='success' if connected else 'failed', is_connected=connected))
    return analyze(TARGET, NOW - 120, NOW, dict(data=[raw], total=total))


class OrchestrationSourceTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict('os.environ', clear=True))
        stack.enter_context(patch('time.time', return_value=NOW))
        for method in ('socket.getaddrinfo', 'socket.socket.connect', 'tracelens.connectors.Sources.execute',
                       'tracelens.server.Application.client', 'tracelens.telemetry.Telemetry.fetch',
                       'tracelens.demo.DemoClient.logs', 'tracelens.intelligence.Intelligence.query'):
            block = stack.enter_context(patch(method, side_effect=AssertionError(method)))
            stack.callback(block.assert_not_called)
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        self.app = self.application('alice')

    def application(self, actor):
        return Application(Storage(self.root / actor), account=actor)

    def save(self, scope=OFFLINE, **options):
        return self.app.storage.create(TARGET, scope, analysis(**options))

    def observe(self, source, scope=OFFLINE, **changes):
        event = dict(time=NOW - 65, client_ip=TARGET, device_id='station', domain=DOMAIN,
                     hostname='private-host', name='private-alert')
        event.update(changes)
        self.app.telemetry.save(scope, parse(source, [event], {}, 0))

    @contextmanager
    def readonly(self):
        store = self.app.storage
        connect = store.connect

        @contextmanager
        def reader():
            with connect() as db:
                db.execute('PRAGMA query_only=ON')
                yield db

        with patch.object(store, 'connect', reader), patch.object(
                self.app.memory, 'sync', side_effect=AssertionError('index write')):
            yield

    def resolve(self, meta, scope=OFFLINE):
        self.assertEqual(set(meta), {'id', 'name', 'count', 'observed', 'basis'})
        self.assertRegex(meta['id'], '^[0-9a-f]{32}$')
        self.assertRegex(meta['basis'], '^[0-9a-f]{64}$')
        self.assertIs(type(meta['observed']), int)
        for marker in (TARGET, PEER, DOMAIN, 'private-', 'station', 'demo.example.com'):
            self.assertNotIn(marker, str(meta))
        source = read_source(self.app, scope, meta['id'])
        self.assertEqual(set(source), {'id', 'name', 'basis', 'records', 'flags'})
        for field in ('id', 'name', 'basis'):
            self.assertEqual(source[field], meta[field])
        self.assertEqual(set(source['flags']), {'partial', 'limited', 'missing', 'failed'})
        self.assertIsInstance(source['records'], list)
        self.assertEqual(len(source['records']), meta['count'])
        self.assertEqual(len({r['ref'] for r in source['records']}), meta['count'])
        self.assertNotIn('private-', str(source))
        for row in source['records']:
            self.assertRegex(row['ref'], r'^[NDHI][0-9]+$')
            self.assertFalse(set(row) & {'raw', 'provenance', 'case_id', 'snapshot_id', 'user', 'path', 'hostname'})
        return source

    def missing(self, key, scope=OFFLINE, app=None):
        with self.assertRaises(AppError) as caught:
            read_source(app or self.app, scope, key)
        self.assertEqual(caught.exception.status, 404)

    @staticmethod
    def findings(source):
        records = {r['ref']: r for r in source['records']}
        flags = source['flags']
        facts = [fact for analyst in ANALYSTS.values() for fact in analyst(records, flags)]
        facts.extend(review(records, facts, flags))
        return {f['code']: f for f in facts}

    def test_demo_is_fixed_private_and_never_combines_local_imports(self):
        self.assertEqual(list_sources(self.app, OFFLINE), [])
        self.app.storage.save_config(dict(mode='demo'))
        with self.readonly():
            meta, = list_sources(self.app, DEMO_SOURCE)
            source = self.resolve(meta, DEMO_SOURCE)
        self.assertIn('合成演练', meta['name'])
        self.assertEqual(self.app.storage.list(), [])
        facts = self.findings(source)
        self.assertEqual(facts['intel_conflict']['status'], 'conflicted')
        self.assertEqual(facts['before_block']['support'], ['D001', 'H001', 'D002'])
        self.assertIn('36 秒', facts['before_block']['text'])
        self.assertEqual(facts['connection']['support'], ['N001'])
        before = deepcopy(source)
        source['records'][0]['answers'].clear()
        source['flags']['missing'] = True
        self.save(DEMO_SOURCE)
        self.observe('onedns', DEMO_SOURCE, blocked=True)
        with patch('time.time', return_value=NOW + 86400):
            self.app = self.application('alice')
            exercise, saved = list_sources(self.app, DEMO_SOURCE)
            self.assertEqual(exercise, meta)
            self.assertEqual(self.resolve(meta, DEMO_SOURCE), before)
            self.assertNotEqual(saved['id'], meta['id'])
        peer = self.application('bob')
        peer.storage.save_config(dict(mode='demo'))
        self.missing(meta['id'], DEMO_SOURCE, peer)
        self.assertNotEqual(list_sources(peer, DEMO_SOURCE)[0]['basis'], meta['basis'])

    def test_existing_snapshot_telemetry_and_local_intel_are_read_only(self):
        case = self.save(total=3)
        self.save(OTHER)
        self.observe('onedns', answers=[PEER], blocked=False)
        self.observe('edr', type='network', time=NOW - 60, dest_ip=PEER, process='sample',
                     path='private-path', user='private-user')
        self.observe('onedns', time=NOW - 20, blocked=True)
        self.observe('onesec', time=NOW - 121, type='alert')
        self.observe('onesec', OTHER, type='alert')
        feed = [dict(indicator=DOMAIN, source='private-feed', verdict='malicious', expires_at=NOW + 30),
                dict(indicator=DOMAIN, source='private-old', verdict='clean', last_seen=NOW - 30, expires_at=NOW)]
        self.app.intel.import_feed(dict(scope=OFFLINE, text=json.dumps(feed), format='json', confirm=True))
        with self.readonly():
            meta, = list_sources(self.app, OFFLINE)
            source = self.resolve(meta)
            self.assertEqual(source, self.resolve(meta))
        self.assertEqual(self.app.storage.get(case['id']), case)
        self.assertEqual(meta['observed'], NOW)
        self.assertEqual(meta['count'], 5)
        self.assertTrue(source['flags']['partial'])
        facts = self.findings(source)
        self.assertEqual(facts['before_block']['status'], 'supported')
        self.assertEqual(facts['reputation']['status'], 'suspicious')
        self.assertIn('incomplete', facts)
        self.assertNotIn('alert', facts)
        with patch('time.time', return_value=NOW + 30):
            changed, = list_sources(self.app, OFFLINE)
            self.assertEqual(changed['id'], meta['id'])
            self.assertNotEqual(changed['basis'], meta['basis'])
            self.assertIn('intel_gap', self.findings(self.resolve(changed)))

    def test_basis_tracks_evidence_not_notes_and_recheck_retires_old_selector(self):
        case = self.save()
        first, = list_sources(self.app, OFFLINE)
        self.app.storage.mutate(case['id'], lambda c: c['notes'].append(dict(text='private-note')))
        self.assertEqual(list_sources(self.app, OFFLINE), [first])
        self.app.storage.mutate(case['id'], lambda c: c['snapshots'][-1].update(analysis=analysis(False)))
        changed, = list_sources(self.app, OFFLINE)
        self.assertEqual(changed['id'], first['id'])
        self.assertNotEqual(changed['basis'], first['basis'])
        self.assertIn('attempt', self.findings(self.resolve(changed)))
        self.observe('onedns', blocked=True)
        refreshed, = list_sources(self.app, OFFLINE)
        self.assertNotEqual(refreshed['basis'], changed['basis'])
        new = dict(case['snapshots'][0], id='d' * 32, kind='recheck', expires_at=NOW + 1)
        self.app.storage.mutate(case['id'], lambda c: c['snapshots'].append(new))
        replacement, = list_sources(self.app, OFFLINE)
        self.assertNotEqual(replacement['id'], first['id'])
        self.missing(first['id'])
        with patch('time.time', return_value=NOW + 1):
            self.assertEqual(list_sources(self.app, OFFLINE), [])
            self.missing(replacement['id'])

    def test_same_document_in_another_workspace_and_changed_scope(self):
        case = self.save()
        meta, = list_sources(self.app, OFFLINE)
        peer = self.application('bob')
        with peer.storage.connect() as db:
            db.execute('INSERT INTO cases VALUES(?,?,?)', (case['id'], json.dumps(case), NOW))
        self.missing(meta['id'], app=peer)
        other, = list_sources(peer, OFFLINE)
        self.assertNotEqual(other['id'], meta['id'])
        self.assertNotEqual(other['basis'], meta['basis'])
        for obj, field, wrong in ((self.app.desk, 'actor', 'bob'), (self.app, 'storage', peer.storage),
                                  (self.app.telemetry, 'store', peer.storage)):
            with patch.object(obj, field, wrong), self.assertRaises(AppError) as caught:
                read_source(self.app, OFFLINE, meta['id'])
            self.assertEqual(caught.exception.status, 403)
        with patch.object(self.app.intel, 'scope', side_effect=[OFFLINE, DEMO_SOURCE]), self.assertRaises(AppError):
            list_sources(self.app, OFFLINE)
        self.app.storage.save_config(dict(mode='demo'))
        with self.assertRaises(AppError) as caught:
            read_source(self.app, OFFLINE, meta['id'])
        self.assertEqual(caught.exception.status, 409)
        self.missing(meta['id'], DEMO_SOURCE)

    def test_tenant_binding_and_invalid_identifiers(self):
        self.app.storage.save_config(dict(mode='demo'))
        team = SimpleNamespace()
        team.space = SimpleNamespace(team=team, slug='east', active=True)
        with patch.object(self.app.desk, 'team', team), patch.object(self.app.storage, 'space', team.space, create=True):
            meta, = list_sources(self.app, DEMO_SOURCE)
            team.space.slug = 'west'
            self.missing(meta['id'], DEMO_SOURCE)
            team.space.active = False
            with self.assertRaises(AppError) as denied:
                list_sources(self.app, DEMO_SOURCE)
            self.assertEqual(denied.exception.status, 403)
        for key in (None, [], True, 'a' * 31, 'A' * 32, 'a' * 32 + '\n'):
            with self.subTest(key=key), self.assertRaises(AppError):
                read_source(self.app, DEMO_SOURCE, key)

    def test_unavailable_cases_do_not_hide_an_older_valid_snapshot(self):
        case = self.save()
        meta, = list_sources(self.app, OFFLINE)
        # Cross a page boundary with foreign, corrupted and unsuccessful documents.
        for _ in range(8):
            self.save(OTHER)
        invalid = self.save()
        self.app.storage.mutate(invalid['id'], lambda c: c['snapshots'][0]['analysis'].update(time_to=False))
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO cases VALUES(?,?,?)', ('e' * 32, '{', NOW))
        with self.readonly():
            self.assertEqual(list_sources(self.app, OFFLINE), [meta])
            self.resolve(meta)
        with self.app.storage.connect() as db:
            db.execute('DELETE FROM cases WHERE id=?', (case['id'],))
        self.missing(meta['id'])

    def test_arbitrary_log_data_is_not_an_indicator_and_term_limits_are_reported(self):
        raw = analysis()['evidence'][0]['raw']
        del raw['threat']['ioc']
        records = [dict(raw, data='https://example.org/private-path')]
        records.extend(dict(raw, data='lab-%02d.example.org' % n) for n in range(26))
        data = analyze(TARGET, NOW - 120, NOW, dict(data=records, total=len(records)))
        self.app.storage.create(TARGET, OFFLINE, data)
        meta, = list_sources(self.app, OFFLINE)
        source = self.resolve(meta)
        self.assertTrue(source['flags']['limited'])
        self.assertEqual(source['records'][0]['indicator'], '')
        self.assertEqual(len(source['records']), 27)

    def test_corrupt_failed_foreign_and_empty_snapshots_are_not_selectable(self):
        case = self.save()
        meta, = list_sources(self.app, OFFLINE)
        mutations = [
            lambda c, s, a: c.update(id='0' * 32),
            lambda c, s, a: c.update(owner='bob'),
            lambda c, s, a: c.update(snapshots=[]),
            lambda c, s, a: s.update(status='failed'),
            lambda c, s, a: s.update(success=False),
            lambda c, s, a: s.update(expires=NOW),
            lambda c, s, a: s.update(created_at=True),
            lambda c, s, a: a.update(source=OTHER),
            lambda c, s, a: a.update(mode='demo'),
            lambda c, s, a: a.update(time_from=NOW + 1),
            lambda c, s, a: a['evidence'][0]['raw'].update(detail='altered'),
            lambda c, s, a: a['evidence'][0]['provenance'].update(source=OTHER),
            lambda c, s, a: a['evidence'][0].update(connected='true'),
            lambda c, s, a: a['evidence'][0].update(connected=False),
            lambda c, s, a: s.update(analysis=analyze(TARGET, NOW - 120, NOW, dict(data=[], total=0))),
        ]
        for change in mutations:
            saved = deepcopy(case)
            snap = saved['snapshots'][0]
            change(saved, snap, snap['analysis'])
            with self.subTest(change=change):
                with self.app.storage.connect() as db:
                    db.execute('UPDATE cases SET document=? WHERE id=?', (json.dumps(saved), case['id']))
                self.assertEqual(list_sources(self.app, OFFLINE), [])
                self.missing(meta['id'])
