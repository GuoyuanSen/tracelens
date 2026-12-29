"""Local, synthetic tests for private cross-platform evidence."""
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_incidents import TARGET, alert
from tracelens.correlation_inputs import collect, PER_PLATFORM
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.investigation import analyze
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.telemetry import parse


NOW = 1800000000
ROW = dict(time=100, device_id='endpoint-a', client_ip=TARGET, domain='c2.example.org')
FIELDS = set('id platform asset_id ip indicator kind title observed source_id basis'.split())


class CorrelationInputs(unittest.TestCase):
    def setUp(self):
        fixture = ExitStack()
        self.addCleanup(fixture.close)
        fixture.enter_context(patch.dict('os.environ', clear=True))
        fixture.enter_context(patch('time.time', return_value=NOW))
        fixture.enter_context(patch('tracelens.watch.Watch.start'))
        for method in ('socket.getaddrinfo', 'socket.socket.connect'):
            guard = fixture.enter_context(patch(method, side_effect=AssertionError('unexpected network')))
            fixture.callback(guard.assert_not_called)
        self.root = Path(fixture.enter_context(TemporaryDirectory()))
        self.app = self.application()

    def application(self, account='alice'):
        return Application(Storage(self.root / account, managed={'tdp_url': '', 'ai_url': ''}), account=account)

    def index(self, *records, scope=OFFLINE):
        result = analyze(TARGET, 1, 100000, dict(data=list(records), total=len(records)))
        case = self.app.storage.create(TARGET, scope, result)
        with self.app.incidents.transaction(True) as db:
            self.app.incidents.append(db, scope, case, case['snapshots'][0])

    def save(self, platform, *rows, scope=OFFLINE, offset=0, method='import'):
        return self.app.telemetry.save(scope, parse(platform, list(rows), {}, offset), method=method)

    def facts(self, scope=OFFLINE):
        result = collect(self.app, scope)
        self.assertEqual(len(result), len({r['id'] for r in result}))
        self.assertEqual(result, sorted(result, key=lambda r: (r['observed'], r['id'])))
        for fact in result:
            self.assertEqual(set(fact), FIELDS)
            self.assertRegex(fact['id'], '^[0-9a-f]{32}$')
            self.assertRegex(fact['basis'], '^[0-9a-f]{64}$')
            self.assertIs(type(fact['observed']), int)
            if scope != DEMO_SOURCE:
                self.assertRegex(fact['source_id'], '^[0-9a-f]{32}$')
                self.assertNotIn('演练', fact['title'])
        return result

    def test_provenance_no_sync_credentials_or_private_text(self):
        raw = alert()
        raw['threat'].update(name='private-report', ioc='C2.Example.ORG.')
        self.index(raw)
        self.index(raw)
        self.save('onedns', dict(ROW, name='private-name', event_id='private-ref', blocked=True))
        endpoint = dict(ROW, type='network', time=108, user='private-user', path='private-path')
        self.save('onesec', endpoint, offset=-3)
        self.save('edr', endpoint, method='gateway')
        self.assertEqual(self.save('edr', endpoint)['created'], 0)
        app = self.app
        connect = app.storage.connect
        with connect() as db:
            eid, = db.execute('SELECT id FROM inc_events').fetchone()
            refs = dict(db.execute('SELECT source,ref FROM observations'))
        statements = []

        @contextmanager
        def readonly():
            with connect() as db:
                db.execute('PRAGMA query_only=ON')
                db.set_trace_callback(statements.append)
                yield db

        with ExitStack() as guards:
            guards.enter_context(patch.object(app.storage, 'connect', readonly))
            for obj, field in ((app.storage, 'config'), (app.storage, 'get'), (app.sources, 'profiles'),
                               (app.incidents, 'sync'), (app.memory, 'sync'), (app.telemetry, 'fetch'),
                               (app, 'client')):
                guards.enter_context(patch.object(obj, field, side_effect=AssertionError(field)))
            result = self.facts()
            self.assertEqual(self.facts(), result)
        self.assertTrue(all(s.startswith(('BEGIN', 'SELECT', 'COMMIT')) for s in statements))
        self.assertNotRegex(' '.join(statements), r'\b(cases|connector|inc_remedy|inc_history)\b')
        self.assertNotIn('private-', str(result))
        self.assertEqual(len(result), 4)
        self.assertEqual({r['platform']: r['source_id'] for r in result}, dict(refs, tdp=eid))
        self.assertEqual([r['observed'] for r in result], [100, 100, 105, 108])
        self.assertEqual({(r['asset_id'], r['indicator'], r['ip']) for r in result},
                         {('asset_id=endpoint-a', ROW['domain'], TARGET)})

    def test_event_revision_merge_and_destination_do_not_copy_identity(self):
        inbound = alert(2, 120, net={'dest_ip': TARGET, 'src_ip': '192.0.2.77'}, direction='in',
                        assets={'asset_id': 'wrong-side'}, dest_assets={'uuid': 'endpoint-b'})
        inbound['threat']['ioc'] = 'other.example.org'
        self.index(alert(), inbound)
        first, second = self.facts()
        self.assertEqual(second['asset_id'], 'uuid=endpoint-b')
        self.app.incidents.change(OFFLINE, 'merge', dict(id=first['source_id'], rev=1,
                                  other=second['source_id'], other_rev=1, note='合成事件合并'))
        merged = self.facts()
        self.assertEqual({r['source_id'] for r in merged}, {first['source_id']})
        for old, current in zip((first, second), merged):
            self.assertEqual((old['id'], old['asset_id'], old['indicator']),
                             (current['id'], current['asset_id'], current['indicator']))
            self.assertNotEqual(old['basis'], current['basis'])

    def test_only_explicit_indicators_and_devices(self):
        self.index(alert(1, assets={'asset_id': ['a', 'b']}), alert(2, attacker=TARGET, victim=TARGET),
                   alert(3, device_id=''), alert(4, assets={'asset_id': 'x' * 150}),
                   alert(5, threat={'ioc': TARGET}), alert(6, threat={'ioc': 'https://example.org/a'}))
        weak = ('', '-', '0', '0000-0000', 'unknown', '待核实', TARGET, 'uuid=' + TARGET, 'id=2001:db8::1',
                'ip:' + TARGET, 'hostname:workstation',
                'asset_id=none', 'device<invalid>', 'x' * 150)
        self.save('onedns', *(dict(ROW, device_id=v, hostname='endpoint-a') for v in weak))
        self.save('onesec', dict(ROW, type='network', domain='', dest_ip='192.0.2.9'),
                  dict(ROW, type='login'), dict(ROW, type='action'), dict(ROW, type='asset'))
        self.assertEqual(self.facts(), [])
        self.save('edr', dict(ROW, type='network', client_ip='', hash='AB' * 32))
        a, b = self.facts()
        self.assertEqual(a['source_id'], b['source_id'])
        self.assertEqual({a['indicator'], b['indicator']}, {ROW['domain'], 'ab' * 32})
        self.assertEqual((a['ip'], b['ip']), ('', ''))

    def test_scope_and_account_isolation(self):
        self.index(alert(), scope='local://other')
        self.save('onedns', dict(ROW, device_id='other'), scope='local://other')
        self.assertEqual(self.facts(), [])
        self.save('onedns', ROW)
        one, = self.facts()
        self.assertEqual(one['asset_id'], 'asset_id=endpoint-a')
        peer = self.application('bob')
        self.assertEqual(collect(peer, OFFLINE), [])
        self.assertTrue({f['id'] for f in self.facts(DEMO_SOURCE)}.isdisjoint(
            f['id'] for f in collect(peer, DEMO_SOURCE)))
        for field, value in (('actor', 'bob'), ('store', peer.storage)):
            with patch.object(self.app.desk, field, value), self.assertRaises(AppError) as caught:
                collect(self.app, OFFLINE)
            self.assertEqual(caught.exception.status, 403)
        for invalid in (None, '', '  ', 'scope\n', 'x' * 2049):
            with self.assertRaises(AppError):
                collect(self.app, invalid)

    def test_each_feed_has_a_deterministic_limit(self):
        self.save('onedns', *(dict(ROW, time=i+1) for i in range(PER_PLATFORM+9)))
        self.save('edr', dict(ROW, type='network', time=1))
        result = self.facts()
        self.assertEqual(len(result), PER_PLATFORM + 1)
        self.assertEqual(result[0]['platform'], 'edr')
        self.assertEqual(result[1]['observed'], 10)
        self.assertEqual(self.facts(), result)

    def test_invalid_observations_fail_closed_without_echoing_raw_text(self):
        self.save('onedns', ROW)
        self.save('edr', dict(ROW, type='network'))
        with self.app.storage.connect() as db:
            raw, = db.execute("SELECT doc FROM observations WHERE source='edr'").fetchone()
        original = json.loads(raw)
        damaged = ['{"private-data":', '[]', raw[:-1] + ', "time":100}', raw + '\0hidden',
                   raw[:-1] + ', "n":NaN}', raw[:-1] + ', "n":' + '1' * 500 + '}',
                   raw[:-1] + ', "extra":"' + '界' * 6000 + '"}', '[' * 1500 + ']' * 1500]
        for field, value in (('ref', '0' * 32), ('batch', 'a' * 32), ('source', 'onesec'),
                             ('time', True), ('offset', 1), ('original_time', 100000),
                             ('scope', 'local://other'), ('device_id', 'private-data'),
                             ('method', 'demo'), ('sha256', 'x'), ('fingerprint', '1' * 64)):
            damaged.append(json.dumps(dict(original, **{field: value})))
        for index, doc in enumerate(damaged):
            with self.subTest(index=index):
                with self.app.storage.connect() as db:
                    db.execute("UPDATE observations SET doc=? WHERE source='edr'", (doc,))
                with self.assertRaises(AppError) as caught:
                    self.facts()
                self.assertEqual(caught.exception.status, 409)
                self.assertNotIn('private-data', str(caught.exception))

    def test_event_mismatches_and_unknown_origin_never_become_evidence(self):
        self.save('onesec', dict(ROW, type='network'))
        with self.app.storage.connect() as db:
            db.execute("UPDATE observations SET source='other'")
        self.assertEqual(self.facts(), [])
        self.index(alert())
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_alerts').fetchone()
        for field, value in (('scope', DEMO_SOURCE), ('id', 'b' * 64), ('event_id', 'c' * 32),
                             ('source', 'onesec'), ('at', 101), ('reliable', 1)):
            with self.subTest(field=field):
                with self.app.storage.connect() as db:
                    doc = dict(json.loads(raw), **{field: value})
                    db.execute('UPDATE inc_alerts SET doc=?', (json.dumps(doc),))
                with self.assertRaises(AppError) as caught:
                    self.facts()
                self.assertEqual(caught.exception.status, 409)

    def test_stable_training_examples_and_existing_demo_records(self):
        self.assertEqual(self.facts(), [])
        self.app.post('/api/mode', {'mode': 'demo'})
        sample = self.facts(DEMO_SOURCE)
        self.assertTrue(all(r['source_id'].startswith('demo-') and '合成演练' in r['title'] for r in sample))
        self.assertEqual(len({f['source_id'] for f in sample}), len(sample))
        self.assertEqual({r['platform'] for r in sample if r['indicator'] == 'updates.example.org'},
                         {'tdp', 'onedns', 'onesec'})
        self.assertEqual(len({r['asset_id'] for r in sample if r['indicator'] == 'shared.example.org'}), 2)
        self.assertEqual({r['platform'] for r in sample if r['indicator'] == 'other.example.org'}, {'onesec'})
        sample[0]['asset_id'] = 'changed'
        original = self.facts(DEMO_SOURCE)
        self.assertNotIn('changed', str(original))
        self.app.post('/api/investigate', dict(ip=TARGET, time_from=NOW-86400, time_to=NOW))
        self.app.get('/api/incidents')
        self.app.telemetry.exercise()
        with patch('time.time', return_value=NOW+50000), patch('tracelens.demo.DemoClient.logs',
                                                              side_effect=AssertionError):
            self.app = self.application()
            rows = self.facts(DEMO_SOURCE)
        self.assertGreater(len(rows), len(original))
        self.assertEqual([r for r in rows if r['source_id'].startswith('demo-')], original)
        self.assertEqual(self.facts(), [])

    def test_training_suppressed_by_any_import_or_nonfixture_incident(self):
        # Missing identity does not turn an imported log into an empty workspace.
        self.save('onedns', dict(ROW, device_id=''), scope=DEMO_SOURCE)
        self.assertEqual(self.facts(DEMO_SOURCE), [])
        self.save('onesec', dict(ROW, type='network'), scope=DEMO_SOURCE)
        one, = self.facts(DEMO_SOURCE)
        self.assertEqual(one['platform'], 'onesec')
        self.assertFalse(one['source_id'].startswith('demo-'))
        self.app = self.application('bob')
        self.index(alert(node_name='演练节点', device_id='synthetic-sensor-01'), scope=DEMO_SOURCE)
        one, = self.facts(DEMO_SOURCE)
        self.assertRegex(one['source_id'], '^[0-9a-f]{32}$')
