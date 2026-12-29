"""Offline asset projection over synthetic reports and disposable SQLite workspaces."""
from contextlib import contextmanager
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_incidents import TARGET, alert
from tracelens.asset_inventory import collect
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.investigation import analyze
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


NOW = 1_800_000_000
ASSET = dict(asset_id='endpoint-a', asset_name='合成台账设备', ip=TARGET, node='edge',
             owner='台账组', criticality='medium', exposure='internal')
REPORT = dict(asset_id='endpoint-a', cve='CVE-2099-0081', component='演练组件', version='1.0',
              confirmed=True, severity='high', last_seen=NOW-500, source='合成报告')


class InventoryTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for guard in (patch.dict('os.environ', clear=True),
                      patch('socket.socket.connect', side_effect=AssertionError('unexpected connection')),
                      patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS lookup'))):
            guard.start()
            self.addCleanup(guard.stop)
        clock = patch('time.time', return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.app = self.application()

    def application(self, account=None):
        storage = Storage(self.root / (account or 'local'), managed={'tdp_url': '', 'ai_url': ''})
        app = Application(storage, account=account)
        app.post('/api/mode', dict(mode='demo'))
        return app

    def load(self, *rows, kind='report', app=None, scope=SCOPE):
        store = (app or self.app).vulns.store
        body = dict(kind=kind, content=json.dumps(rows, ensure_ascii=False))
        plan = store.preview(scope, body)
        self.assertEqual(plan['errors'], [])
        return store.commit(scope, dict(body, digest=plan['digest'], confirm=True))

    def one(self):
        asset, = collect(self.app, SCOPE)
        return asset

    def index(self, *records):
        result = analyze(TARGET, 1, 100000, dict(data=list(records), total=len(records)))
        self.app.storage.create(TARGET, SCOPE, result)
        return self.app.get('/api/incidents')['items']

    @contextmanager
    def read_only(self):
        statements = []
        app = self.app
        connect = app.storage.connect

        @contextmanager
        def guarded():
            with connect() as db:
                db.execute('PRAGMA query_only=ON')
                db.set_trace_callback(statements.append)
                yield db

        with patch.object(app.storage, 'connect', guarded), \
                patch.object(app.repairs, 'dashboard', side_effect=AssertionError), \
                patch.object(app.exceptions, 'dashboard', side_effect=AssertionError), \
                patch.object(app.incidents, 'sync', side_effect=AssertionError):
            yield statements
        allowed = ('SELECT', 'ATTACH', 'BEGIN', 'COMMIT', 'ROLLBACK')
        self.assertTrue(all(s.lstrip().startswith(allowed) for s in statements))

    def test_inventory_only_then_findings_deduplicate_and_keep_observation_time(self):
        self.assertEqual(collect(self.app, SCOPE), [])
        self.load(ASSET, ASSET, kind='inventory')
        initial = self.one()
        self.assertRegex(initial['id'], '^[0-9a-f]{32}$')
        self.assertRegex(initial['basis'], '^[0-9a-f]{64}$')
        self.assertTrue(initial['stable'])
        self.assertFalse(initial['conflict'])
        self.assertEqual(initial['findings'], [])
        for field in ('events', 'open_orders', 'overdue', 'exceptions', 'recurrences', 'last_seen'):
            self.assertEqual(initial[field], 0)
        other = dict(REPORT, component='另一组件', owner='临时办理人', asset_name='报告名称',
                     exposure='external', criticality='high', last_seen=NOW-400)
        self.load(REPORT, other, REPORT)
        asset = self.one()
        self.assertEqual(asset['id'], initial['id'])
        self.assertNotEqual(asset['basis'], initial['basis'])
        self.assertEqual((asset['owner'], asset['name'], asset['ip'], asset['node']),
                         ('台账组', ASSET['asset_name'], TARGET, 'edge'))
        self.assertEqual((asset['exposure'], asset['criticality'], asset['last_seen']),
                         ('external', 'high', NOW-400))
        self.assertCountEqual(asset['findings'], self.app.get('/api/vulns')['items'])
        self.assertEqual(self.load(other, REPORT, REPORT)['unchanged'], 3)
        self.clock.return_value += 30
        self.assertEqual(self.one(), asset)
        self.load(dict(ASSET, evidence='新台账依据'), kind='inventory')
        updated = self.one()
        self.assertEqual((updated['id'], updated['last_seen']), (asset['id'], asset['last_seen']))
        self.assertNotEqual(updated['basis'], asset['basis'])

    def test_events_on_inventory_and_many_findings_are_read_once_per_selector(self):
        self.load(ASSET, kind='inventory')
        empty = self.one()
        events = self.index(alert(), alert(2, 101), alert(3, 5000))
        self.assertEqual(len(events), 2)
        with self.read_only():
            linked = self.one()
        self.assertEqual((linked['events'], linked['findings']), (2, []))
        self.assertNotEqual(empty['basis'], linked['basis'])
        self.load(*(dict(REPORT, component='演练组件-%d' % i) for i in range(100)))
        with self.read_only() as statements, patch.object(self.app.vulns, 'items', wraps=self.app.vulns.items) as items:
            combined = self.one()
        items.assert_called_once()
        self.assertEqual(sum('inc_alerts' in s for s in statements), 1)
        self.assertEqual(sum('inc_events' in s for s in statements), 1)
        self.assertEqual(len(combined['findings']), 100)
        self.assertEqual(combined['events'], 2)
        self.assertTrue(all(len(f['links']['events']) == 2 for f in combined['findings']))
        self.app.post('/api/incidents/review', dict(scope=SCOPE, id=events[0]['id'], rev=events[0]['rev'],
                                                  state='closed', note='合成复核'))
        changed = self.one()
        self.assertEqual(changed['events'], 2)
        self.assertNotEqual(changed['basis'], combined['basis'])
        self.index(alert(4, 5100, device_id='other-sensor'))
        self.assertEqual(self.one()['events'], 0)

    def test_weak_id_never_links_by_address_name_or_placeholder(self):
        self.index(alert())
        self.load(ASSET, dict(ASSET, asset_id=''), kind='inventory')
        same = dict(REPORT, ip=TARGET, node='edge', asset_name=ASSET['asset_name'])
        weak = ('', '0', '未知', 'uuid=none', TARGET, 'asset_id=' + TARGET, 'id=2001:db8::1')
        self.load(*(dict(same, asset_id=value, component='合成-%d' % i) for i, value in enumerate(weak)))
        assets = collect(self.app, SCOPE)
        self.assertEqual(len({a['id'] for a in assets}), len(weak)+2)
        independent, = [a for a in assets if a['stable'] and not a['conflict']]
        self.assertEqual((independent['events'], independent['findings']), (1, []))
        for a in assets:
            if a is not independent:
                self.assertFalse(a['stable'])
                self.assertLessEqual(len(a['findings']), 1)
                self.assertEqual(a['events'], 0)

    def test_ip_in_id_column_cannot_transfer_inventory_fields_to_a_finding(self):
        self.load(dict(ASSET, asset_id=TARGET), kind='inventory')
        self.load(dict(REPORT, asset_id=TARGET, ip=TARGET))
        assets = collect(self.app, SCOPE)
        self.assertEqual(len(assets), 2)
        self.assertFalse(any(a['stable'] for a in assets))
        reported, = [a for a in assets if a['findings']]
        self.assertEqual((reported['owner'], reported['name'], reported['node']), ('', '', ''))
        self.assertEqual((reported['criticality'], reported['exposure']), ('unknown', 'unknown'))

    def test_conflicted_records_are_separate_even_with_matching_events(self):
        self.index(alert())
        self.load(ASSET, kind='inventory')
        self.load(dict(REPORT, ip=TARGET, node='edge'), dict(REPORT, component='乙', node='other'),
                  dict(REPORT, asset_id='device-b', ip=TARGET, node='edge'))
        assets = collect(self.app, SCOPE)
        self.assertEqual(len({a['id'] for a in assets}), 4)
        self.assertEqual(sorted(len(a['findings']) for a in assets), [0, 1, 1, 1])
        self.assertTrue(all(a['conflict'] and not a['events'] for a in assets))
        self.assertTrue(all(not a['owner'] for a in assets if a['findings']))

    def test_aliases_share_only_their_own_namespace_and_history_conflicts_survive(self):
        self.load(ASSET, kind='inventory')
        self.load(*(dict(REPORT, asset_id=key) for key in ('asset_id=endpoint-a', 'uuid=endpoint-a',
                                                          'id=endpoint-a', 'Endpoint-a')))
        assets = collect(self.app, SCOPE)
        self.assertEqual(len(assets), 4)
        self.assertTrue(all(len(a['findings']) == 1 for a in assets))
        self.assertEqual(sum(a['owner'] == ASSET['owner'] for a in assets), 1)
        self.load(dict(ASSET, ip='192.0.2.11'), kind='inventory')
        conflicts = [a for a in collect(self.app, SCOPE) if a['conflict']]
        self.assertEqual(len(conflicts), 2)
        self.assertEqual(sorted(len(a['findings']) for a in conflicts), [0, 1])

    def test_order_deadline_revision_and_cancellation(self):
        self.load(REPORT)
        before = self.one()
        row, = before['findings']
        action = self.app.repairs.dispatch
        order = action('create', dict(scope=SCOPE, vid=row['id'], rev=row['rev'], assignee='local',
                                      goal='核查合成服务', minutes=5))
        with self.read_only():
            active = self.one()
            self.clock.return_value = order['due']-1
            self.assertEqual(self.one(), active)
            self.clock.return_value += 1
            overdue = self.one()
        self.assertEqual((active['open_orders'], active['overdue']), (1, 0))
        self.assertEqual((overdue['open_orders'], overdue['overdue']), (1, 1))
        self.assertEqual(len({a['basis'] for a in (before, active, overdue)}), 3)
        action('cancel', dict(scope=SCOPE, id=order['id'], rev=order['rev'], note='取消演练'))
        after = self.one()
        self.assertEqual((after['open_orders'], after['overdue']), (0, 0))
        self.assertEqual(after['id'], before['id'])
        self.assertNotEqual(after['basis'], before['basis'])

    def grant(self, kind='accept'):
        row, = self.app.vulns.store.list(SCOPE)
        args = dict(scope=SCOPE, vid=row['id'], rev=row['rev'], kind=kind, reason='合成变更窗口',
                    controls='每日核对记录', responsible='业务组', reviewers=['local'],
                    until=NOW+86400, review_at=NOW+3600)
        ex = self.app.exceptions.dispatch('apply', args)
        self.assertEqual(self.one()['exceptions'], 0)
        job = next(j for j in self.app.desk.dashboard(SCOPE)['jobs'] if j['id'] == ex['job'])
        self.app.desk.dispatch('act', dict(scope=SCOPE, id=job['id'], revision=job['rev'],
                                           action='approve', note='合成审批'))
        # Only the existing governance service may activate a vote.
        with self.read_only():
            self.assertEqual(self.one()['exceptions'], 0)
        grant, = self.app.exceptions.dashboard(SCOPE)
        self.assertEqual(grant['state'], 'active')
        return grant

    def test_grant_is_counted_only_while_effective_and_never_reconciled_on_read(self):
        self.load(REPORT)
        ex = self.grant()
        with self.read_only():
            active = self.one()
            self.assertEqual(active['exceptions'], 1)
            self.clock.return_value = ex['until']
            expired = self.one()
        self.assertEqual(expired['exceptions'], 0)
        self.assertNotEqual(expired['basis'], active['basis'])
        self.assertEqual(expired['findings'][0]['status'], 'accepted')
        with self.app.storage.connect() as db:
            stored, = db.execute('SELECT doc FROM inc_exceptions WHERE scope=?', (SCOPE,)).fetchone()
        self.assertEqual(json.loads(stored), ex)

    def test_changed_report_invalidates_a_grant_before_governance_refresh(self):
        self.load(REPORT)
        self.grant()
        self.assertEqual(self.one()['exceptions'], 1)
        self.load(dict(REPORT, version='1.1', last_seen=NOW-1))
        with self.read_only():
            self.assertEqual(self.one()['exceptions'], 0)

    def test_approved_extension_uses_actual_order_due(self):
        self.load(REPORT)
        row, = self.app.vulns.store.list(SCOPE)
        order = self.app.repairs.dispatch('create', dict(scope=SCOPE, vid=row['id'], rev=row['rev'],
                                                       assignee='local', goal='合成延期', minutes=5))
        ex = self.grant('extension')
        with self.read_only():
            self.clock.return_value = order['due']
            active = self.one()
            self.assertEqual((active['open_orders'], active['overdue'], active['exceptions']), (1, 0, 1))
            self.clock.return_value = ex['until']
            expired = self.one()
            self.assertEqual((expired['open_orders'], expired['overdue'], expired['exceptions']), (1, 1, 0))

    def test_recurrence_excludes_stale_and_dismissed_and_binds_decision(self):
        for decision in ('confirm', 'dismiss', 'stale'):
            with self.subTest(decision=decision):
                app = self.application(decision)
                app.post('/api/governance/demo', dict(scope=SCOPE, confirm=True))
                event, = app.recurrences.dashboard(SCOPE)
                suspect, = collect(app, SCOPE)
                self.assertEqual((suspect['recurrences'], suspect['open_orders']), (1, 0))
                if decision == 'stale':
                    row, = suspect['findings']
                    app.vulns.store.update(SCOPE, row['id'], row['rev'],
                                           dict(status='open', note='重新核对原报告'), decision)
                else:
                    app.recurrences.decide(SCOPE, dict(id=event['id'], rev=event['rev'],
                                                       decision=decision, note='核对合成报告'))
                checked, = collect(app, SCOPE)
                self.assertEqual(checked['recurrences'], int(decision == 'confirm'))
                self.assertNotEqual(suspect['basis'], checked['basis'])
                self.assertEqual(suspect['id'], checked['id'])

    def test_same_source_different_account_and_same_account_different_source(self):
        other = 'local://synthetic'
        account = self.application('second')
        self.load(ASSET, kind='inventory')
        self.load(REPORT)
        self.load(dict(ASSET, owner='另一个来源'), kind='inventory', scope=other)
        self.load(dict(ASSET, owner='另一位成员'), kind='inventory', app=account)
        self.index(alert())
        current = self.one()
        second, = collect(account, SCOPE)
        with self.assertRaises(AppError) as error:
            collect(self.app, other)
        self.assertEqual(error.exception.status, 409)
        with patch.object(self.app.intel, 'scope', return_value=other):
            alternate, = collect(self.app, other)
        self.assertEqual(len({a['id'] for a in (current, second, alternate)}), 3)
        self.assertEqual(len({a['basis'] for a in (current, second, alternate)}), 3)
        self.assertEqual([a['owner'] for a in (current, second, alternate)], ['台账组', '另一位成员', '另一个来源'])
        self.assertEqual([a['events'] for a in (current, second, alternate)], [1, 0, 0])
        self.assertEqual([len(a['findings']) for a in (current, second, alternate)], [1, 0, 0])
        self.assertEqual(self.one(), current)

    def test_actor_or_source_change_during_collection_fails_closed(self):
        self.load(REPORT)
        original = self.app.recurrences.dashboard

        def switch(scope):
            result = original(scope)
            self.app.desk.actor = 'other'
            return result

        with patch.object(self.app.intel, 'scope', side_effect=[SCOPE, 'other']):
            with self.assertRaises(AppError) as error:
                self.one()
            self.assertEqual(error.exception.status, 409)
        with patch.object(self.app.recurrences, 'dashboard', switch):
            with self.assertRaises(AppError) as error:
                self.one()
            self.assertEqual(error.exception.status, 409)

    def test_foreign_ledger_key_rejected_before_projecting_any_finding(self):
        self.load(ASSET, kind='inventory')
        self.load(REPORT, scope='local://elsewhere')
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_vulns SET scope=?', (SCOPE,))
        with self.read_only(), patch.object(self.app.vulns, 'items', side_effect=AssertionError):
            with self.assertRaises(AppError) as error:
                self.one()
        self.assertEqual(error.exception.status, 409)
        self.assertNotIn(REPORT['asset_id'], str(error.exception))

    def test_private_order_does_not_affect_another_asset_or_account(self):
        other = dict(REPORT, asset_id='endpoint-b')
        self.load(REPORT, other)
        before = {a['asset_id']: a for a in collect(self.app, SCOPE)}
        row, = before['endpoint-a']['findings']
        self.app.repairs.dispatch('create', dict(scope=SCOPE, vid=row['id'], rev=row['rev'],
                                               assignee='local', goal='核对合成记录'))
        after = {a['asset_id']: a for a in collect(self.app, SCOPE)}
        self.assertEqual(after['endpoint-b'], before['endpoint-b'])
        self.assertEqual(after['endpoint-a']['open_orders'], 1)
        other_app = self.application('second')
        self.load(REPORT, app=other_app)
        with other_app.storage.connect() as db:
            with self.app.storage.connect() as source:
                order = source.execute('SELECT * FROM inc_repair_orders').fetchone()
            db.execute('INSERT INTO inc_repair_orders VALUES(?,?,?,?,?,?,?)', order)
        with other_app.desk.connect(True):
            isolated, = collect(other_app, SCOPE)
        self.assertEqual(isolated['open_orders'], 0)
