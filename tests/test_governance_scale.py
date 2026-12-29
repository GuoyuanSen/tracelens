"""Count work on synthetic ledgers. No production configuration or outbound requests."""
from collections import Counter
from contextlib import contextmanager
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_asset_flow import review
from test_change_flow import start_args
from test_integration_flow import binding
from test_repairs import REPORT, create
from test_rollouts import confirm, selection
from tracelens import asset_inventory, change_gate, changes, integrations
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.memory_index import pack
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError

NOW = 1_800_000_000


@contextmanager
def measure(app):
    counts = Counter()
    connect = app.storage.connect
    items = app.vulns.items
    public = integrations._public

    def trace(sql):
        if sql.startswith('BEGIN IMMEDIATE'):
            counts['writers'] += 1
        if sql.startswith('SELECT'):
            for table in ('inc_vulns', 'inc_vuln_feed', 'inc_alerts', 'inc_changes', 'inc_integrations',
                          'inc_vuln_history', 'desk.jobs'):
                if 'FROM ' + table + ' ' in sql:
                    counts[table] += 1

    @contextmanager
    def traced():
        with connect() as db:
            counts['connections'] += 1
            db.set_trace_callback(trace)
            yield db

    def project(scope, rows):
        counts['findings'] += len(rows)
        return items(scope, rows)

    def expose(item, **kwargs):
        counts['bindings'] += 1
        result = public(item, **kwargs)
        counts['history_entries'] += len(result.get('history', ()))
        return result

    with patch.object(app.storage, 'connect', traced), patch.object(app.vulns, 'items', project), \
            patch.object(integrations, '_public', expose):
        yield counts


def report(index):
    return dict(REPORT, asset_id='synthetic-%d' % index, ip='2001:db8::%x' % (index+1), last_seen=NOW-60)


class GovernanceScale(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=NOW),
                      patch('tracelens.watch.Watch.start'),
                      patch('socket.socket.connect', side_effect=AssertionError('network')),
                      patch('socket.getaddrinfo', side_effect=AssertionError('DNS')),
                      patch('tracelens.integration_registry.get_json', side_effect=AssertionError('external read'))):
            guard.start()
            self.addCleanup(guard.stop)
        self.app = Application(Storage(tmp.name, managed={'tdp_url': '', 'ai_url': ''}))
        self.app.post('/api/mode', dict(mode='demo'))

    def load(self, rows, kind='report'):
        store = self.app.vulns.store
        body = dict(kind=kind, content=json.dumps(rows, ensure_ascii=False))
        plan = store.preview(SCOPE, body)
        self.assertFalse(plan['errors'])
        store.commit(SCOPE, dict(body, digest=plan['digest'], confirm=True))
        return store.list(SCOPE)

    def test_single_review_recomputes_only_the_selected_group(self):
        self.load([report(i) for i in range(1000)] + [dict(report(0), component='第二组件')])
        with measure(self.app) as board_cost:
            board = self.app.assets.dashboard()
        self.assertEqual(len(board['items']), 1000)
        target = next(item for item in board['items'] if len(item['findings']) == 2)
        with measure(self.app) as cost:
            done = self.app.assets.dispatch('review', review(target, '合成复核'))
        self.assertEqual(done, next(i for i in self.app.assets.dashboard()['items'] if i['id'] == target['id']))
        self.assertEqual((board_cost['findings'], cost['findings']), (1001, 2))
        self.assertEqual((board_cost['writers'], cost['writers']), (0, 1))

    def test_single_review_checks_its_grant_and_detects_expiry(self):
        for row in self.load([report(i) for i in range(10)]):
            self.app.exceptions.dispatch('apply', dict(
                scope=SCOPE, vid=row['id'], rev=row['rev'], kind='accept', reason='合成变更窗口',
                controls='每日核对记录', responsible='业务组', reviewers=['local'],
                until=NOW+86400, review_at=NOW+3600))
        for job in self.app.desk.dashboard(SCOPE)['jobs']:
            self.app.desk.dispatch('act', dict(scope=SCOPE, id=job['id'], revision=job['rev'],
                                               action='approve', note='合成审批'))
        self.app.exceptions.dashboard(SCOPE)
        items = self.app.assets.dashboard()['items']
        self.assertEqual(sum(i['exceptions'] for i in items), 10)
        with measure(self.app) as cost:
            done = self.app.assets.dispatch('review', review(items[0], '核对合成例外'))
        self.assertEqual((cost['inc_vuln_history'], cost['desk.jobs'], done['exceptions']), (1, 1, 1))
        with patch('time.time', return_value=NOW+86400), self.assertRaises(AppError) as ex:
            self.app.assets.dispatch('review', review(done, '旧依据'))
        self.assertEqual(ex.exception.status, 409)

    def test_targeted_evidence_matches_full_view_for_large_weak_and_inventory_groups(self):
        rows = self.load([dict(report(0), component='合成组件%d' % i) for i in range(301)]
                         + [dict(report(1), asset_id='未知')])
        create(self.app, next(r for r in rows if r['asset_id'] == 'synthetic-0'))
        self.load([dict(asset_id='only-inventory', node='edge', ip='192.0.2.3')], kind='inventory')
        expected = asset_inventory.collect(self.app, SCOPE)
        self.assertEqual(sorted(len(i['findings']) for i in expected), [0, 1, 301])
        self.assertEqual(sum(i['open_orders'] for i in expected), 1)
        with self.app.desk.connect() as db:
            for item in expected:
                query = asset_inventory.Query(SCOPE, db, item['id'])
                self.assertEqual(asset_inventory.collect(self.app, query), [item])

    def test_new_address_conflict_outside_selection_prevents_stale_review(self):
        self.load([report(0)])
        target, = self.app.assets.dashboard()['items']
        self.load([dict(report(1), ip=report(0)['ip'])])
        with self.assertRaises(AppError) as ex:
            self.app.assets.dispatch('review', review(target, '旧资产'))
        self.assertEqual(ex.exception.status, 404)
        self.assertTrue(all(i['conflict'] and not i['history'] for i in self.app.assets.dashboard()['items']))

    def rollout(self, rows):
        args = dict(scope=SCOPE, **selection([r['id'] for r in rows]))
        plan = self.app.rollouts.dispatch('preview', args)
        self.assertEqual(len(plan['eligible']), len(rows))
        return self.app.rollouts.dispatch('create', dict(args, **confirm(plan, ['local'])))

    def overlapping_selection(self):
        rows = self.load([report(i) for i in range(75)])
        self.rollout(rows[:50])
        args = dict(scope=SCOPE, **selection([r['id'] for r in rows[25:]]))
        return args, [r['id'] for r in rows[50:]]

    def test_preview_overlapping_live_selection_reads_one_batch(self):
        args, eligible = self.overlapping_selection()
        with measure(self.app) as cost:
            plan = self.app.rollouts.dispatch('preview', args)
        self.assertCountEqual(plan['eligible'], eligible)
        self.assertEqual((cost['findings'], cost['inc_vulns'], cost['inc_vuln_feed'], cost['inc_alerts']),
                         (75, 1, 1, 1))
        with measure(self.app) as create_cost:
            run = self.app.rollouts.dispatch('create', dict(args, **confirm(plan, ['local'])))
        self.assertEqual(run['plan'], plan)
        self.assertEqual(create_cost['findings'], 75)

    def test_union_crosses_batch_boundary_without_substituting_a_live_row_for_a_missing_id(self):
        rows = self.load([report(i) for i in range(301)])
        for start in range(0, 300, 50):
            self.rollout(rows[start:start+50])
        args = dict(scope=SCOPE, **selection([rows[-1]['id']]))
        with measure(self.app) as cost:
            plan = self.app.rollouts.dispatch('preview', args)
        self.assertEqual(plan['eligible'], args['vids'])
        self.assertEqual((cost['findings'], cost['inc_vulns'], cost['inc_alerts']), (301, 2, 1))
        with self.assertRaises(AppError) as ex:
            self.app.rollouts.dispatch('preview', dict(args, vids=['f'*32]))
        self.assertEqual(ex.exception.status, 404)

    def test_live_row_with_mismatched_key_cannot_supply_missing_selection(self):
        rows = self.load([report(0)])
        self.rollout(rows)
        missing = 'f'*32
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_vulns WHERE scope=?', (SCOPE,)).fetchone()
            doc = json.loads(raw)
            doc['row']['id'] = missing
            db.execute('UPDATE inc_vulns SET doc=? WHERE scope=?', (pack(doc), SCOPE))
        with self.assertRaises(AppError) as ex:
            self.app.rollouts.dispatch('preview', dict(scope=SCOPE, **selection([missing])))
        self.assertEqual(ex.exception.status, 404)

    def test_terminal_dashboard_needs_no_writer(self):
        run = self.rollout(self.load([report(0)]))
        ended = self.app.rollouts.dispatch('cancel', dict(scope=SCOPE, id=run['id'], rev=1, note='结束演练'))
        with measure(self.app) as cost:
            board = self.app.rollouts.dashboard()
        self.assertEqual(board['runs'], [ended])
        self.assertEqual(cost['writers'], 0)

    def test_read_only_view_and_cancellation_between_read_and_write(self):
        run = self.rollout(self.load([report(0)]))
        with patch.object(self.app.desk, 'info', return_value={'roles': ['auditor']}), measure(self.app) as cost:
            board = self.app.rollouts.dashboard()
        self.assertFalse(board['can_manage'])
        self.assertEqual((board['runs'], cost['writers']), ([run], 0))
        connect = self.app.desk.connect
        cancelled = []

        @contextmanager
        def interleave(write=False):
            if write and not cancelled:
                with patch.object(self.app.desk, 'connect', connect):
                    cancelled.append(self.app.rollouts.dispatch(
                        'cancel', dict(scope=SCOPE, id=run['id'], rev=run['rev'], note='并发取消')))
            with connect(write) as db:
                yield db

        with patch.object(self.app.desk, 'connect', interleave):
            board = self.app.rollouts.dashboard()
        self.assertEqual(len(cancelled), 1)
        self.assertEqual(board['runs'], cancelled)

    def unrelated_bindings(self):
        row, = self.load([report(0)])
        order = create(self.app, row)
        item = self.app.integrations.dispatch('bind', binding(order, 'patch'))
        body = dict(scope=SCOPE, ids=[order['id']])
        expected = self.app.changes.dispatch('preview', body)
        self.assertEqual(expected['eligible'], body['ids'])
        with self.app.storage.connect() as db:
            db.executemany('INSERT INTO inc_integrations VALUES(?,?,?)', (
                (SCOPE, key, pack(dict(item, owner='local', id=key, order_id=key, history=item['history'] * 50)))
                for key in ('%032x' % i for i in range(1000))))
        return body, expected

    def test_change_preview_skips_unrelated_bindings_and_history(self):
        body, expected = self.unrelated_bindings()
        with measure(self.app) as cost:
            self.assertEqual(self.app.changes.dispatch('preview', body), expected)
        self.assertEqual(len(self.app.integrations.dashboard()['items']), 1001)
        self.assertEqual((cost['bindings'], cost['inc_integrations'], cost['writers']), (1, 1, 0))
        self.assertEqual(cost['history_entries'], 0)

    def test_change_occupancy_shortcuts_do_not_lose_the_last_digest(self):
        row, = self.load([report(0)])
        order = create(self.app, row)
        args = dict(scope=SCOPE, ids=[order['id']])
        dispatch = self.app.changes.dispatch
        with measure(self.app) as cost:
            self.assertFalse(dispatch('preview', args)['eligible'])
        self.assertEqual(cost['inc_changes'], 0)
        self.app.integrations.dispatch('bind', binding(order, 'patch'))
        first = start_args(args['ids'], dispatch('preview', args)['digest'])
        prior = dispatch('create', first)
        dispatch('cancel', dict(scope=SCOPE, id=prior['id'], rev=1, confirm=True, note='合成取消'))
        with self.assertRaises(AppError) as ex:
            dispatch('create', first)
        self.assertEqual(ex.exception.status, 409)
        current = dispatch('create', start_args(args['ids'], dispatch('preview', args)['digest']))
        runs = changes._runs
        seen = []

        def counted(*values):
            for run in runs(*values):
                seen.append(run['id'])
                yield run

        with patch.object(changes, '_runs', counted):
            self.assertFalse(dispatch('preview', args)['eligible'])
        self.assertEqual(seen, [current['id']])

    def test_wave_checks_see_only_their_own_receipts(self):
        orders = [create(self.app, row) for row in self.load([report(i) for i in range(4)])]
        for order in orders:
            self.app.integrations.dispatch('bind', binding(order, 'patch'))
        args = dict(scope=SCOPE, ids=[o['id'] for o in orders])
        dispatch = self.app.changes.dispatch
        run = dispatch('create', start_args(args['ids'], dispatch('preview', args)['digest']))
        with patch.object(change_gate, 'assess', wraps=change_gate.assess) as assess:
            dispatch('review', dict(scope=SCOPE, id=run['id'], rev=1, health='ok', note='核查', confirm=True))
        self.assertTrue(assess.called)
        for call in assess.call_args_list:
            order, links = call.args[:2]
            self.assertEqual([link['order_id'] for link in links], [order['id']])


def benchmark():
    """Optional local measurement. Keep timing and allocation sampling out of assertions."""
    import gc
    from statistics import median
    from time import perf_counter
    import tracemalloc

    def sample(label, app, call):
        call()
        with measure(app) as counts:
            call()
        times = []
        for _ in range(7):
            gc.collect()
            start = perf_counter()
            call()
            times.append((perf_counter()-start)*1000)
        gc.collect()
        tracemalloc.start()
        try:
            call()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        print(label, dict(counts), 'median_ms', round(median(times), 2), 'peak_KiB', round(peak/1024))

    for label in ('review', 'rollout', 'change'):
        case = GovernanceScale()
        try:
            case.setUp()
            app = case.app
            if label == 'review':
                case.load([report(i) for i in range(1000)] + [dict(report(0), component='第二组件')])
                target = next(i for i in app.assets.dashboard()['items'] if len(i['findings']) == 2)

                def update():
                    nonlocal target
                    target = app.assets.dispatch('review', review(target, '合成复核'))

                sample(label, app, update)
            elif label == 'rollout':
                args, _ = case.overlapping_selection()
                sample(label, app, lambda: app.rollouts.dispatch('preview', args))
            else:
                body, _ = case.unrelated_bindings()
                sample(label, app, lambda: app.changes.dispatch('preview', body))
        finally:
            case.doCleanups()


if __name__ == '__main__':
    benchmark()
