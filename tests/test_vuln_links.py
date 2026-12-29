"""Synthetic, offline checks for private finding links and Team ingress."""
from contextlib import contextmanager
import json
import tempfile
import unittest
from unittest.mock import patch

import test_identity
from test_incidents import TARGET, alert
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.investigation import analyze
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.vuln_links import correlate


def finding(i=1, **fields):
    return dict(dict(id='%032x' % i, ip=TARGET, asset_id='endpoint-a', node='edge',
                     source='合成报告', confirmed=True, status='open', rev=1), **fields)


class LinkTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Storage(folder.name, managed={'tdp_url': '', 'ai_url': ''})
        self.app = Application(self.store)
        self.app.post('/api/mode', {'mode': 'demo'})

    def index(self, *records):
        target = records[0]['machine']
        analysis = analyze(target, 1, 100000, dict(data=list(records), total=len(records)))
        self.store.create(target, DEMO_SOURCE, analysis)
        return self.app.get('/api/incidents')['items']

    def links(self, **fields):
        row = finding(**fields)
        return correlate(self.app, DEMO_SOURCE, [row])[row['id']]

    def assertGap(self, links):
        self.assertIsNone(links['asset'])
        self.assertEqual(links['events'], [])
        self.assertTrue(links['gaps'])

    def test_exact_chain_key_event_projection_and_read_only_batch(self):
        events = self.index(alert(), alert(2, 101), alert(3, 5000))
        profile = self.app.post('/api/chain/query', dict(scope=DEMO_SOURCE))['items'][0]
        rows = [finding(i, asset_id='asset_id=endpoint-a' if i % 2 else 'endpoint-a') for i in range(2000)]
        statements = []
        connect = self.store.connect

        @contextmanager
        def traced():
            with connect() as db:
                db.set_trace_callback(statements.append)
                yield db

        with patch.object(self.store, 'connect', traced), patch.object(self.app.incidents, 'sync') as sync:
            result = correlate(self.app, DEMO_SOURCE, rows)
            sync.assert_not_called()
        self.assertEqual(sum('inc_alerts' in s for s in statements), 1)
        self.assertEqual(sum('inc_events' in s for s in statements), 1)
        self.assertTrue(all(s.lstrip().startswith('SELECT') for s in statements))
        self.assertEqual(set(result), {r['id'] for r in rows})
        actual = result[rows[0]['id']]
        self.assertTrue(all(x == actual for x in result.values()))
        self.assertEqual(actual['gaps'], [])
        self.assertEqual(actual['asset'], {k: profile[k] for k in ('key', 'ip', 'stable', 'node')})
        self.assertEqual(actual['events'], [{k: e[k] for k in ('id', 'title', 'priority', 'last', 'state')}
                                            for e in sorted(events, key=lambda e: -e['last'])])
        self.assertEqual(len(actual['events']), 2)

    def test_no_ip_or_name_fallback_and_no_cross_node_or_source(self):
        self.index(alert())
        for fields in (dict(asset_id='', node=''), dict(asset_id='', asset_name='endpoint-a'),
                       dict(asset_id='unknown'), dict(asset_id='uuid=endpoint-a'), dict(node=''),
                       dict(node='EDGE'), dict(asset_id='Endpoint-A'), dict(ip='192.0.2.11'),
                       dict(ip='example.org'), dict(scope='demo://other')):
            with self.subTest(fields=fields):
                self.assertGap(self.links(**fields))
        self.assertTrue(self.links(ip='')['asset'])

    def test_ip_repeated_in_id_column_is_not_independent_evidence(self):
        self.index(alert(assets={'asset_id': TARGET}))
        self.assertGap(self.links(asset_id=TARGET))
        self.assertGap(self.links(asset_id='asset_id=' + TARGET, ip=''))

    def test_same_address_different_devices_and_distinct_node_partitions(self):
        self.index(alert(), alert(2, 200, assets={'asset_id': 'endpoint-b'}),
                   alert(3, 300, node_name='branch'), alert(4, 400, assets={'uuid': 'endpoint-a'}))
        rows = [finding(), finding(2, asset_id='endpoint-b'), finding(3, node='branch'),
                finding(4, asset_id='uuid=endpoint-a')]
        links = correlate(self.app, DEMO_SOURCE, rows)
        self.assertEqual(len({item['asset']['key'] for item in links.values()}), 4)
        for i, row in enumerate(rows, 1):
            self.assertEqual([e['last'] for e in links[row['id']]['events']], [i * 100])

    def test_same_label_different_sensor_invalidates_previously_unique_match(self):
        self.index(alert())
        self.assertTrue(self.links()['asset'])
        self.index(alert(2, device_id='other'))
        self.assertGap(self.links())
        self.assertGap(self.links(ip=''))

    def test_address_change_and_ipv6_normalization(self):
        self.index(alert())
        ip = '2001:db8::5'
        self.index(alert(2, 110, machine=ip, net=dict(src_ip=ip, dest_ip='2001:db8::6')))
        self.assertGap(self.links(ip=''))
        self.assertEqual(self.links(ip='2001:0db8:0:0::5')['asset']['ip'], ip)
        self.assertEqual([e['last'] for e in self.links()['events']], [100])

    def test_label_without_device_id_is_not_a_sensor(self):
        self.index(alert(device_id=''), alert(2, device_id=None))
        self.assertGap(self.links())
        self.index(alert(3, node_name='', device_id='sensor-b'))
        self.assertTrue(self.links(node='sensor-b')['asset'])

    def test_legacy_missing_sensor_and_unreliable_alerts(self):
        self.index(alert(victim=TARGET, attacker=TARGET), alert(2, assets={}),
                   alert(3, assets={'asset_id': ['endpoint-a', 'endpoint-b']}))
        self.assertGap(self.links())
        self.index(alert(4))
        with self.store.connect() as db:
            for aid, raw in db.execute('SELECT id,doc FROM inc_alerts').fetchall():
                doc = json.loads(raw)
                doc.pop('sensor')
                db.execute('UPDATE inc_alerts SET doc=? WHERE id=?', (json.dumps(doc), aid))
        self.assertGap(self.links())
        self.index(alert(5, device_id='other'))
        self.assertGap(self.links())

    def test_split_merge_and_review_follow_current_membership(self):
        original = self.index(alert(), alert(2, 101))[0]
        detail = self.app.post('/api/incidents/detail', dict(scope=DEMO_SOURCE, id=original['id']))
        self.app.post('/api/incidents/split', dict(scope=DEMO_SOURCE, id=original['id'], rev=original['rev'],
                      alerts=[detail['alerts'][0]['id']], note='合成拆分'))
        a, b = self.app.get('/api/incidents')['items']
        self.assertEqual({e['id'] for e in self.links()['events']}, {a['id'], b['id']})
        self.app.post('/api/incidents/merge', dict(scope=DEMO_SOURCE, id=a['id'], rev=a['rev'],
                      other=b['id'], other_rev=b['rev'], note='合成合并'))
        row = self.app.get('/api/incidents')['items'][0]
        self.app.post('/api/incidents/review', dict(scope=DEMO_SOURCE, id=row['id'], rev=row['rev'],
                      state='closed', note='合成复核'))
        self.assertEqual([(e['id'], e['state']) for e in self.links()['events']], [(a['id'], 'closed')])

    def test_source_change_before_or_during_lookup(self):
        self.index(alert())
        with patch.object(self.app.intel, 'scope', side_effect=[DEMO_SOURCE, 'other']):
            with self.assertRaises(AppError) as stale:
                self.links()
        self.assertEqual(stale.exception.status, 409)
        self.app.post('/api/mode', {'mode': 'live'})
        with self.assertRaises(AppError) as stale:
            self.links()
        self.assertEqual(stale.exception.status, 409)
        scope = self.app.intel.scope()
        self.assertGap(correlate(self.app, scope, [finding()])[finding()['id']])


class VulnPermissions(unittest.TestCase):
    def test_route_matrix(self):
        self.assertEqual(permissions('/api/vulns', 'GET', {}), set())
        for actions, expected in [('detail', set()), ('preview import demo update batch', {'investigate'}),
                                  ('intel sync', {'configure', 'investigate'}), ('export', {'export'}),
                                  ('preview_model ai', {'model', 'investigate'})]:
            for action in actions.split():
                with self.subTest(action=action):
                    self.assertEqual(permissions('/api/vulns/' + action, 'POST', {'role': 'admin'}), expected)
        for path, method in [('/api/vulns/unknown', 'POST'), ('/api/vulns/update', 'GET'),
                             ('/api/vulns', 'POST'), ('/api/vulns/other/detail', 'POST')]:
            with self.assertRaises(AppError) as unknown:
                permissions(path, method, {})
            self.assertEqual(unknown.exception.status, 404)

    def team_fixture(self):
        fixture = test_identity.IdentityTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        return fixture

    def test_identical_finding_and_scope_stay_in_personal_workspace(self):
        team = self.team_fixture().team
        alice, bob = (team.workspace(name) for name in ('alice', 'bob'))
        for app in (alice, bob):
            app.post('/api/mode', {'mode': 'demo'})
        alice.storage.create(TARGET, DEMO_SOURCE, analyze(TARGET, 1, 200, dict(data=[alert()], total=1)))
        eid = alice.get('/api/incidents')['items'][0]['id']
        row = finding()
        for app, expected in [(alice, [eid]), (bob, []), (alice, [eid])]:
            links = correlate(app, DEMO_SOURCE, [row])[row['id']]
            self.assertEqual([e['id'] for e in links['events']], expected)

    def test_team_session_revoked_and_auditor_reads_only(self):
        fixture = self.team_fixture()
        admin, old = fixture.login('alice'), fixture.login('bob')
        fixture.request('/api/identity/member', *admin, dict(member='bob', profile='standard',
                        roles=['auditor'], rev=0, revision=0))
        fixture.request('/api/vulns', *old, status=401)
        user = fixture.login('bob')
        app = fixture.team.workspace('bob')
        with patch.object(app, 'get', return_value={}) as read, patch.object(app, 'post', return_value={}) as dispatch:
            fixture.request('/api/vulns', *user)
            fixture.request('/api/vulns/detail', *user, {})
            for action in ('preview', 'import', 'demo', 'update', 'batch', 'export', 'intel', 'sync', 'preview_model', 'ai'):
                fixture.request('/api/vulns/' + action, *user, {}, 403)
            read.assert_called_once_with('/api/vulns')
            dispatch.assert_called_once_with('/api/vulns/detail', {})
