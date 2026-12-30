"""Search only synthetic records in disposable, offline workspaces."""
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens import lookup
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.lookup import Lookup
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


AT = 1_800_000_000
PRIVATE = '仅原始材料可见'
ROUTES = dict(case='case', desk='desk/task', vuln='vulns/detail', asset='assets/detail',
              repair='repairs/detail', integration='integrations/detail', incident='incidents',
              exception='exceptions/detail', cloud='cloud/detail', runbook='runbooks/detail')


@contextmanager
def read_only():
    original, statements = sqlite3.connect, []

    def connect(*args, **kwargs):
        db = original(*args, **kwargs)
        db.execute('PRAGMA query_only=ON')
        db.set_trace_callback(statements.append)
        return db

    with patch('sqlite3.connect', side_effect=connect):
        yield statements


class SearchTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.mock(patch.dict('os.environ', clear=True))
        self.mock(patch('tracelens.watch.Watch.start'))
        self.clock = self.mock(patch('time.time', return_value=AT))
        for name in ('socket.socket.connect', 'socket.getaddrinfo', 'tracelens.integration_registry.get_json'):
            guard = self.mock(patch(name, side_effect=AssertionError('unexpected network access')))
            self.addCleanup(guard.assert_not_called)
        self.app = Application(Storage(self.root / 'private'))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.app.post('/api/mode', dict(mode='demo'))

    def mock(self, patcher):
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def post(self, path, **body):
        return self.app.post('/api/' + path, dict(scope=DEMO_SOURCE, **body))

    def search(self, q, app=None, scope=DEMO_SOURCE):
        app = app or self.app
        result = Lookup(app).query(dict(scope=scope, q=q))
        self.assertEqual(set(result), {'scope', 'actor', 'items', 'truncated', 'gaps'})
        self.assertEqual((result['scope'], result['actor']), (scope, app.desk.actor))
        self.assertIs(type(result['truncated']), bool)
        self.assertTrue(all(isinstance(gap, str) and gap for gap in result['gaps']))
        self.assertLessEqual(len(result['items']), 50)
        self.assertEqual(len({r['path'] for r in result['items']}), len(result['items']))
        for row in result['items']:
            self.assertEqual(set(row), {'id', 'kind', 'title', 'subtitle', 'path', 'exact'})
            self.assertIs(type(row['exact']), bool)
            self.assertRegex(row['id'], r'^[0-9a-f]{32}$')
            path = ROUTES[row['kind']] + '/' + row['id']
            if row['kind'] == 'case':
                self.assertRegex(row['path'], '^' + path + '/overview/[0-9a-f]{32}$')
            else:
                self.assertEqual(row['path'], path)
            self.assertTrue(0 < len(row['title']) <= 96)
            self.assertTrue(0 < len(row['subtitle']) <= 120)
        for marker in (PRIVATE, app.token, str(self.root), 'vendor.example.org', 'preview.exe'):
            self.assertNotIn(marker, str(result))
        return result

    def hits(self, q, **options):
        return self.search(q, **options)['items']

    def reject(self, status, body, app=None):
        with self.assertRaises(AppError) as error:
            Lookup(app or self.app).query(body)
        self.assertEqual(error.exception.status, status)
        self.assertNotIn(PRIVATE, str(error.exception))

    def case(self, title, key='a' * 32, snapshot='b' * 32, scope=DEMO_SOURCE, **fields):
        item = dict(id=key, source=scope, title=title, ip='192.0.2.7', notes=[PRIVATE],
                    snapshots=[dict(id='c' * 32), dict(id=snapshot, analysis=dict(raw=PRIVATE))], **fields)
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO cases VALUES(?,?,?)', (key, json.dumps(item), AT))
        return key

    def load(self, records, kind='report'):
        store = self.app.vulns.store
        body = dict(kind=kind, content=json.dumps(records))
        preview = store.preview(DEMO_SOURCE, body)
        self.assertFalse(preview['errors'])
        store.commit(DEMO_SOURCE, dict(body, digest=preview['digest'], confirm=True))

    def order(self, assignee=None):
        self.post('vulns/demo', confirm=True)
        row = next(r for r in self.app.vulns.store.list(DEMO_SOURCE) if r['cve'] == 'CVE-2099-0001')
        return self.post('repairs/create', vid=row['id'], rev=row['rev'], assignee=assignee or self.app.desk.actor,
                         minutes=10, goal='合成核实组')

    def card(self):
        card = self.post('runbooks/create', title='区域交接', category='值班', tags=['Shift', '演练'],
                         situation=PRIVATE, steps=[PRIVATE], references=['OPS-493'], expires=AT + 60)
        self.assertFalse(self.hits('Shift'))
        for action in ('submit', 'approve'):
            card = self.post('runbooks/' + action, id=card['id'], rev=card['rev'], note='核对', confirm=True)
        return card

    def test_validation_and_literal_unicode_query(self):
        for body in (None, [], {}, {'q': 'test'}, dict(q='test', scope=1),
                     dict(q='test', scope=DEMO_SOURCE, actor='local'),
                     dict(q='test', scope=DEMO_SOURCE, tenant='a')):
            self.reject(400, body)
        for term in [True, {}, [], None, '', ' 　', 'a\n', 'a\x00', '\ud801', 'a\u202e', '字' * 161]:
            self.reject(400, dict(q=term, scope=DEMO_SOURCE))
        self.assertFalse(self.hits('字' * 160))
        self.case('合成 Straße %_ [x].* <标题> ' + '长' * 160)
        self.case('合成测试', key='d' * 32)
        for term in ('ＳＴＲＡＳＳＥ　合成  合成', '%_', '[x].*', '<标题>'):
            row, = self.hits(term)
            self.assertEqual(row['id'], 'a' * 32)
            self.assertNotIn('<', row['title'])
            self.assertTrue(row['title'].endswith('…'))
            self.assertTrue(row['path'].endswith('/' + 'b' * 32))
        for term in ('%x', "' OR 1=1 --", '合成 missing', PRIVATE, 'c' * 32):
            self.assertFalse(self.hits(term))

    def test_bad_identifiers_and_sensitive_fields_are_never_routes_or_search_keys(self):
        self.case('完整', path='//foreign.invalid', token=PRIVATE)
        self.case('越界', key='d' * 32, snapshot='a' * 32 + '/../../')
        self.case('越界', key='c' * 32 + '#case/')
        self.case('越界', key='e' * 32, tenant='other')
        self.case('token=' + PRIVATE, key='f' * 32)
        self.assertEqual(len(self.hits('调查档案')), 2)
        for term in (PRIVATE, '越界', 'foreign.invalid', 'token='):
            self.assertFalse(self.hits(term))

    def test_exact_ids_win_before_truncation_and_ties_are_stable(self):
        self.load([dict(asset_id='asset-one', cve='RPT-4' + str(i), component='合成') for i in range(50)])
        self.assertFalse(self.search('RPT-4')['truncated'])
        self.load([dict(asset_id='asset-one', cve='RPT-4', component='合成')])
        first = self.search('ＲＰＴ－４')
        self.assertEqual(first, self.search('rpt-4'))
        self.assertTrue(first['truncated'])
        self.assertEqual(len(first['items']), 50)
        self.assertEqual([r['exact'] for r in first['items']], [True] + [False] * 49)
        self.assertEqual(first['items'][0]['title'], 'RPT-4')
        self.assertEqual(self.hits('asset-one')[0]['kind'], 'asset')
        with patch.object(lookup, '_SCAN', 3):
            partial = self.search('asset-one')
            self.assertTrue(partial['truncated'])
            self.assertTrue(partial['gaps'])
            self.assertEqual([r['kind'] for r in partial['items']], ['vuln'] * 3)

    def test_asset_group_ids_conflicts_and_current_label_match_governance(self):
        device = dict(asset_id='endpoint-7', asset_name='合成财务系统', ip='192.0.2.77', node='probe')
        self.load([device, dict(asset_id='spare', asset_name='仅台账')], 'inventory')
        self.load([dict(asset_id='endpoint-7', cve='SCAN-1', component='Service', evidence=PRIVATE),
                   dict(asset_id='endpoint-7', cve='SCAN-2', component='Other')])
        original = self.app.assets.dashboard()['items']
        target = next(row for row in original if row['asset_id'] == 'endpoint-7')
        self.assertEqual(len(self.hits('仅台账')), 1)
        self.assertEqual(self.hits('asset_id=endpoint-7')[0]['id'], target['id'])
        for label in ['原标签', '新标签']:
            target = self.post('assets/assign', id=target['id'], rev=target['rev'], basis=target['basis'],
                               responsible='合成组', label=label, due=AT + 60, note=PRIVATE)
        self.post('assets/review', id=target['id'], rev=target['rev'], basis=target['basis'], note=PRIVATE)
        self.assertFalse(self.hits('原标签'))
        self.assertFalse(self.hits(PRIVATE))
        row, = self.hits('＃新标签  probe 财务')
        self.assertEqual((row['id'], row['kind']), (target['id'], 'asset'))
        self.load([dict(device, asset_id='different', cve='SCAN-3', component='Conflict')])
        expected = {a['id'] for a in self.app.assets.dashboard()['items']}
        self.assertEqual({r['id'] for r in self.hits('资产治理')}, expected)
        self.assertNotIn(target['id'], expected)
        self.assertFalse(self.hits('新标签'))

    def test_case_and_indexed_incident_short_ids_without_sync(self):
        case = self.post('investigate', ip='192.0.2.10', time_from=AT - 86400, time_to=AT)
        with patch.object(self.app.incidents, 'sync', side_effect=AssertionError):
            row, = self.hits('192.0.2.10')
            self.assertEqual((row['id'], row['exact']), (case['id'], True))
            self.assertTrue(row['path'].endswith(case['snapshots'][-1]['id']))
        event = self.app.get('/api/incidents')['items'][0]
        code = 'INC-' + event['id'][:10].upper()
        row, = self.hits(code)
        self.assertEqual((row['id'], row['exact']), (event['id'], True))
        self.assertIn(code, row['subtitle'])
        with self.app.storage.connect() as db:
            db.execute("UPDATE inc_events SET state='merged' WHERE id=?", (event['id'],))
        self.assertFalse(self.hits(code))

    def test_repairs_tasks_external_numbers_and_exception(self):
        order = self.order()
        binding = self.post('integrations/bind', order_id=order['id'], profile='demo-patch',
                            ref='PATCH-42', automatic=False, confirm=True)
        v = next(r for r in self.app.vulns.store.list(DEMO_SOURCE) if r['cve'] == 'CVE-2099-0002')
        ex = self.post('governance/apply', vid=v['id'], rev=v['rev'], kind='accept', reviewers=['local'],
                       until=AT + 120, review_at=AT + 60, reason=PRIVATE, controls=PRIVATE, responsible='合成组')
        self.assertEqual([r['kind'] for r in self.hits('合成核实组')], ['desk', 'repair'])
        for term, key, kind in [('TL-' + order['job'][:7], order['job'], 'desk'),
                                ('#' + order['id'][:8], order['id'], 'repair'),
                                ('ＰＡＴＣＨ-42', binding['id'], 'integration'),
                                (ex['id'], ex['id'], 'exception')]:
            row = self.hits(term)[0]
            self.assertEqual((row['id'], row['kind'], row['exact']), (key, kind, True))
        self.assertEqual([r['kind'] for r in self.hits(order['id'])], ['repair', 'integration'])
        self.assertEqual([r['kind'] for r in self.hits('cve-2099-0001')], ['vuln', 'vuln', 'repair'])
        self.assertFalse(self.hits(PRIVATE))
        with self.app.storage.connect() as db:
            db.execute("UPDATE inc_integrations SET doc=json_set(doc,'$.rev',0)")
        self.assertFalse(self.hits('PATCH-42'))

    def test_publication_expiry_and_cloud_binding(self):
        card = self.card()
        self.post('cloud/demo', confirm=True)
        self.assertEqual(self.hits('演练 ｓｈｉｆｔ')[0]['id'], card['id'])
        self.assertTrue(self.hits('#SHIFT')[0]['exact'])
        self.assertFalse(self.hits(PRIVATE))
        cloud, = self.hits('demo-worker')
        self.assertEqual((cloud['kind'], cloud['exact']), ('cloud', True))
        self.clock.return_value += 60
        self.assertFalse(self.hits('shift'))
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO inc_cloud_reviews VALUES(?,?,?)',
                       (DEMO_SOURCE, cloud['id'], json.dumps(dict(binding='other'))))
        self.assertFalse(self.hits('demo-worker'))

    def team(self, folder='org'):
        roster = self.root / (folder + '-roster')
        roster.write_text('alice\nbob\ncarol\ndave\neve\n')
        team = Team(self.root / folder, 'https://synthetic.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        apps = [team.workspace(n) for n in roster.read_text().splitlines()]
        for app in apps:
            app.post('/api/mode', dict(mode='demo'))
        for name, role in [('bob', 'analyst'), ('carol', 'reviewer'), ('dave', 'lead'), ('eve', 'auditor')]:
            apps[0].desk.dispatch('configure', dict(scope=DEMO_SOURCE, member=name, roles=[role],
                                                    revision=0, unit='lab' if name == 'bob' else ''))
        return apps

    def task(self, name, kind='assign', **config):
        desk = self.app.desk
        run = dict(id='d' * 32, dry=True, book_version=1)
        node = dict(id=name, label=name, type=kind, config=config)
        with desk.connect(True) as db:
            return desk.create(db, DEMO_SOURCE, run, node, dict(refs=[], facts=[], human=[dict(note=PRIVATE)]), {})

    def test_only_current_desk_visibility_and_no_private_pivot(self):
        self.app, analyst, reviewer, lead, auditor = apps = self.team()
        self.case('专属调查档案')
        order = self.order('bob')
        self.task('私有任务')
        self.task('组内任务', unit='lab')
        self.task('独立审批任务', kind='approve', user='carol', independent=True)
        for app in apps:
            expected = {item['id'] for item in app.desk.dashboard(DEMO_SOURCE)['jobs']}
            actual = self.hits('协作任务', app=app)
            self.assertEqual({row['id'] for row in actual}, expected)
            self.assertFalse(self.hits(PRIVATE, app=app))
            if app is self.app:
                continue
            self.assertFalse(self.hits('专属调查档案', app=app))
            self.assertFalse(self.hits(order['id'], app=app))
            self.assertFalse(self.hits('CVE-2099', app=app))
            self.assertNotIn(order['id'], str(actual))
        self.assertFalse(self.hits('独立审批任务', app=analyst))
        self.assertFalse(self.hits('合成核实组', app=reviewer))
        self.assertFalse(self.hits('私有任务', app=lead))
        self.assertTrue(self.hits('私有任务', app=auditor))
        self.assertTrue(self.hits('合成核实组', app=analyst))
        team = analyst.desk.team
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='bob'")
            db.execute("UPDATE members SET roles='[]',rev=rev+1 WHERE name='carol'")
        self.assertFalse(self.hits('合成核实组', app=analyst))
        self.assertFalse(self.hits('独立审批任务', app=reviewer))

    def test_read_only_profiles_keep_personal_reads_but_not_restricted_search(self):
        self.app = self.team()[1]
        self.case('个人档案')
        self.card()
        self.post('vulns/demo', confirm=True)
        for profile, roles in [('read', []), ('standard', ['auditor'])]:
            with self.app.desk.team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET profile=?,rev=rev+1 WHERE name='bob'", (profile,))
                db.execute("UPDATE members SET roles=?,rev=rev+1 WHERE name='bob'", (json.dumps(roles),))
            with read_only() as statements:
                self.assertTrue(self.hits('个人档案'))
                self.assertTrue(self.hits('CVE-2099'))
                self.assertFalse(self.hits('Shift'))
            self.assertFalse(any('inc_runbooks' in text for text in statements))

    def test_source_switch_offline_and_different_origins(self):
        self.case('演练专属')
        self.order()
        self.app.post('/api/mode', dict(mode='live'))
        self.reject(409, dict(q='演练专属', scope=DEMO_SOURCE))
        self.assertFalse(self.hits('演练专属', scope=OFFLINE))
        self.assertFalse(self.hits('合成核实组', scope=OFFLINE))
        one, two = 'https://one.invalid', 'https://two.invalid'
        self.app.storage.save_config(dict(tdp_url=one))
        self.case('离线保留资料', key='e' * 32, scope=one)
        self.assertTrue(self.hits('离线保留资料', scope=one))
        self.app.storage.save_config(dict(tdp_url=two))
        self.reject(409, dict(scope=one, q='资料'))
        self.assertFalse(self.hits('离线保留资料', scope=two))
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertTrue(self.hits('演练专属'))
        self.assertFalse(self.hits('离线保留资料'))

    def test_same_account_in_another_organization_and_mismatched_storage(self):
        self.app = self.team('east')[0]
        other = self.team('west')[0]
        self.case('东区专属')
        self.card()
        self.post('cloud/demo', confirm=True)
        self.order()
        # Simulate a stale row copied into a different tenant with the same login.
        with self.app.storage.connect() as origin, other.storage.connect() as dest:
            for table in ('inc_cloud_resources', 'inc_runbooks'):
                records = origin.execute('SELECT scope,id,doc FROM ' + table).fetchall()
                dest.executemany('INSERT INTO ' + table + ' VALUES(?,?,?)', records)
        for term in ('东区专属', 'Shift', 'demo-worker', '合成核实组', 'CVE-2099'):
            self.assertTrue(self.hits(term))
            self.assertFalse(self.hits(term, app=other))
        body = dict(scope=DEMO_SOURCE, q='东区专属')
        with patch.object(self.app, 'storage', other.storage):
            self.reject(403, body)
        with patch.object(self.app.desk, 'team', other.desk.team):
            self.reject(403, body)
        with patch.object(self.app.desk, 'actor', 'bob'):
            self.reject(403, body)

    def test_expired_identity_and_late_permission_or_source_change_drop_results(self):
        self.app = self.team()[1]
        self.case('合成交接')
        team = self.app.desk.team
        body = dict(scope=DEMO_SOURCE, q='合成交接')
        original = lookup._search

        def changed(*args):
            result = original(*args)
            self.assertTrue(result['items'])
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET rev=rev+1 WHERE name='bob'")
            return result

        with patch.object(lookup, '_search', side_effect=changed):
            self.reject(403, body)
        with patch.object(self.app.intel, 'scope', side_effect=[DEMO_SOURCE] * 3 + [OFFLINE]):
            self.reject(409, body)
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET subject='synthetic',policy=?,until_at=? WHERE name='bob'",
                       (team.identity.policy, AT + 1))
        with patch.object(team.identity, 'provider', object()):
            self.assertTrue(self.hits('合成交接'))
            self.clock.return_value += 1
            with patch.object(lookup, '_search') as query:
                self.reject(403, body)
                query.assert_not_called()

    def test_read_only_constant_query_count_no_raw_fields_and_sanitized_errors(self):
        self.case('合成档案')
        with read_only() as small:
            self.hits('合成')
        self.order()
        self.load([dict(asset_id='demo-' + str(i), cve='REPORT-' + str(i), title='合成',
                        evidence=PRIVATE, mitigation=PRIVATE) for i in range(100)])
        paths = (self.app.storage.db_path, self.app.desk.path)
        before = [p.read_bytes() for p in paths]
        with read_only() as large, patch.object(self.app.desk, 'dashboard', side_effect=AssertionError), \
                patch.object(self.app.repairs, 'dashboard', side_effect=AssertionError), \
                patch.object(self.app.incidents, 'sync', side_effect=AssertionError):
            self.assertEqual(len(self.hits('合成')), 50)
        self.assertEqual(before, [p.read_bytes() for p in paths])
        self.assertEqual(len(small), len(large))
        self.assertEqual(sum('inc_vulns' in text for text in large), 1)
        for field in ('inc_alerts', 'desk.events', 'evidence', 'mitigation', 'inc_vuln_history', PRIVATE, '合成'):
            self.assertNotIn(field, '\n'.join(large))
        with patch.object(lookup, '_private', side_effect=sqlite3.OperationalError(PRIVATE)):
            self.reject(503, dict(scope=DEMO_SOURCE, q='合成'))

    def test_reassignment_during_search_drops_stale_task(self):
        self.app, analyst = self.team()[:2]
        task = self.task('改派期间', user='bob')
        original = lookup._search

        def handoff(*args):
            result = original(*args)
            self.assertEqual([item['id'] for item in result['items']], [task['id']])
            with self.app.desk.connect(True) as db:
                self.app.desk.act(db, DEMO_SOURCE, dict(id=task['id'], action='move',
                                  revision=task['rev'], member='alice'))
            return result

        with patch.object(lookup, '_search', side_effect=handoff):
            self.reject(403, dict(scope=DEMO_SOURCE, q='改派期间'), analyst)
        self.assertFalse(self.hits('改派期间', app=analyst))
        self.assertTrue(self.hits('改派期间'))

    def test_database_binding_must_match_before_reading_any_rows(self):
        self.app = self.team()[0]
        org = self.app.desk.team.identity.org_id
        for tenant, actor in ((org, 'bob'), ('other', 'alice')):
            @contextmanager
            def transaction():
                class Database:
                    def execute(self, *args):
                        raise AssertionError('must not read foreign rows')
                tx = Database()
                tx.account, tx.tenant = actor, tenant
                yield tx

            with patch.object(self.app.desk, 'connect', transaction):
                self.reject(403, dict(scope=DEMO_SOURCE, q='合成'))
