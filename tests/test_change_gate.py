"""Synthetic, offline checks for change preflight and per-wave observations."""
from copy import deepcopy
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens.change_gate import assess, plan
from tracelens.demo import DEMO_SOURCE
from tracelens.integrations import PUBLIC
from tracelens.repairs import _basis
from tracelens.server import Application
from tracelens.stixio import fingerprint
from tracelens.storage import Storage
from tracelens.tdp import AppError


START = 1_800_000_000
NOW = START + 100
PRIVATE = 'synthetic-private'


def order(number=1, priority='P2', **fields):
    row = dict(id='%032x' % (1000 + number), rev=1, cve='CVE-2099-%04d' % number,
               asset_id='demo-%d' % number, ip='192.0.2.%d' % number, node=PRIVATE,
               component='Demo', version='2.4.1', fixed_version='2.4.3', confirmed=True,
               source=PRIVATE, evidence=PRIVATE + '；修复版本：2.4.3', advisory='',
               status='open', criticality='medium', first_seen=START-300, last_seen=START-200)
    row.update(fields)
    return dict(id='%032x' % number, rev=1, owner='local', assignee='demo', state='assigned',
                closed=0, round=1, stale=False, priority=priority, vid=row['id'], baseline=row,
                basis=_basis(row), goal=PRIVATE, receipt=PRIVATE, history=[dict(note=PRIVATE)])


def link(ticket, number=1, **fields):
    item = dict(id=fingerprint([ticket['id'], number])[:32], rev=1, order_id=ticket['id'],
                profile=PRIVATE, ref=PRIVATE + '-' + str(number), kind='patch', version='2.4.3',
                paused=False, failed=False, state='succeeded', observed=START+10, checked=NOW,
                summary=PRIVATE, automatic=False, next_at=0, history=[dict(note=PRIVATE)])
    item.update(fields)
    return item


class Preflight(unittest.TestCase):
    def preview(self, *orders):
        rows = list(orders)
        links = [link(o) for o in rows]
        result = plan(rows, links)
        self.assertEqual(result, plan(rows[::-1], links[::-1]))
        return result

    def test_pilot_priority_ties_shape_redaction_and_purity(self):
        rows = [order(1, 'P2'), order(2, 'P1', criticality='high'), order(3, 'P4', criticality='low'),
                order(4, 'P1', criticality='unknown'), order(5, 'P1', fixed_version='')]
        links = [link(o, state='unknown') for o in rows] + [link(rows[0], 2, kind='jira', version='')]
        before = deepcopy((rows, links))
        result = plan(rows, links)
        self.assertEqual(set(result), {'items', 'eligible', 'digest'})
        self.assertEqual(result, plan(rows[::-1], links[::-1]))
        self.assertEqual(result, json.loads(json.dumps(result, allow_nan=False)))
        self.assertEqual(result['digest'], fingerprint({k: result[k] for k in ('items', 'eligible')}))
        self.assertEqual(result['eligible'], [rows[i]['id'] for i in (2, 1, 3, 0)])
        self.assertEqual([i['order_id'] for i in result['items'] if i['eligible']], result['eligible'])
        self.assertNotIn(PRIVATE, str(result))
        for item in result['items']:
            self.assertEqual(set(item), {'order_id', 'cve', 'component', 'asset_id', 'target', 'owner',
                                         'priority', 'ref_count', 'eligible', 'blockers', 'basis'})
            self.assertRegex(item['basis'], '^[a-f0-9]{64}$')
            self.assertEqual(item['target'], '2.4.3' if item['eligible'] else '')
            self.assertEqual(item['ref_count'], 2 if item['order_id'] == rows[0]['id'] else 1)
        result['items'][0]['blockers'].append('changed')
        self.assertEqual((rows, links), before)

    def test_ineligible_orders_and_unsubstantiated_targets(self):
        ticket = order()
        for change in (dict(state='cancelled'), dict(state='closed'), dict(state='unrecognized'),
                       dict(stale=True), dict(vid='a'*32), dict(priority='pending'), dict(closed=START)):
            with self.subTest(change=change):
                self.assertFalse(self.preview(dict(ticket, **change))['eligible'])
        for field, values in {
            'asset_id': ['', '0', 'id=未知', 'asset_id=待核实', '192.0.2.1', 'uuid=2001:db8::1'],
            'version': ['', '2.4.x', 'latest', 'v2.4.3'], 'component': ['', '未知'], 'source': ['', '无记录'],
            'confirmed': [False, 1], 'status': ['pending', 'resolved'], 'cve': [''], 'id': ['bad'], 'rev': [True],
            'fixed_version': ['', '2.x', '2.4.4'],
            'evidence': ['', '2.4.3', '修复版本：2.4.30', '修复版本：2.4.3；fixed_version=2.4.4'],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    item, = self.preview(order(**{field: value}))['items']
                    self.assertFalse(item['eligible'])
                    self.assertTrue(item['blockers'])
                    self.assertFalse(item['target'])

    def test_canonical_asset_deduplication_and_identity_conflicts(self):
        first = order(1, 'P3')
        other = dict(asset_id='asset_id=demo-1', ip='192.0.2.1')
        for component in ('demo', 'Another'):
            second = order(2, 'P1', component=component, **other)
            result = self.preview(first, second)
            self.assertEqual(result['eligible'], [second['id']])
            self.assertIn('同一资产', str(result['items'][1]['blockers']))
        for fields in (dict(node='other'), dict(ip='192.0.2.20'), dict(asset_id='demo-2'),
                       dict(component='demo', version='2.4.0'),
                       dict(fixed_version='2.4.4', evidence='修复版本：2.4.4')):
            with self.subTest(fields=fields):
                result = self.preview(first, order(2, 'P1', **dict(other, **fields)), order(3))
                self.assertEqual(result['eligible'], [order(3)['id']])
                for item in result['items'][1:]:
                    self.assertIn('冲突', str(item['blockers']))

    def test_digest_pins_order_and_binding_identity_across_polls(self):
        ticket = order()
        initial = link(ticket, observed=START-1)
        result = plan([ticket], [initial])
        fresh = dict(initial, rev=2, observed=NOW, state='failed')
        self.assertEqual(plan([ticket], [fresh, link(order(9))]), result)
        for latest in (dict(ticket, rev=2), dict(ticket, basis='f'*64), order(node='other')):
            self.assertNotEqual(result['digest'], plan([latest], [initial])['digest'])
        for changed in (link(ticket, 2), dict(initial, profile='other'), dict(initial, ref='other')):
            self.assertNotEqual(result['digest'], plan([ticket], [changed])['digest'])

    def test_invalid_id_revision_duplicate_and_limits(self):
        ticket = order()
        for rows in (None, [None], [ticket, ticket], [dict(ticket, id='A'*32)], [dict(ticket, rev=True)],
                     [dict(ticket, rev=0)], [dict(ticket, baseline=None)], [dict(ticket, priority=[])],
                     [order(i) for i in range(1, 52)]):
            with self.assertRaises(AppError):
                plan(rows, [])
        for links in (None, [None], [link(ticket, id='bad')], [link(ticket, rev=True)],
                      [link(ticket), link(ticket, rev=2)]):
            with self.assertRaises(AppError):
                plan([ticket], links)
        self.assertEqual(len(self.preview(*(order(i) for i in range(1, 51)))['eligible']), 50)


class Observations(unittest.TestCase):
    def setUp(self):
        self.ticket = order()

    def check(self, *links):
        rows = list(links)
        before = deepcopy((self.ticket, rows))
        result = assess(self.ticket, rows, START, NOW)
        self.assertEqual(result, assess(self.ticket, rows[::-1], START, NOW))
        self.assertEqual((self.ticket, rows), before)
        self.assertNotIn(PRIVATE, str(result))
        return result

    def test_do_not_borrow_other_orders_or_rehearsal_results(self):
        self.ticket['verification'] = dict(state='verified')
        self.ticket['receipt'] = 'succeeded'
        for item in (link(order(2)), link(self.ticket, scope='elsewhere'), link(self.ticket, owner='other'),
                     link(self.ticket, kind=PRIVATE), link(self.ticket, simulated=True),
                     link(self.ticket, scenario='pass'), dict(vid=self.ticket['vid'], simulated=True, state='passed')):
            with self.subTest(item=item):
                self.assertEqual(plan([self.ticket], [item])['eligible'], [])
                self.assertEqual(self.check(item), self.check())
        result = self.check()
        self.assertEqual((result['state'], result['refs'], result['observed']), ('wait', [], 0))
        self.assertIn('缺少', result['reason'])

    def test_last_sync_time_does_not_refresh_old_results(self):
        for at in (START-1, START):
            for state in ('succeeded', 'failed'):
                result = self.check(link(self.ticket, observed=at, checked=NOW, state=state))
                self.assertEqual(result['state'], 'wait')
                self.assertIn('过期', result['reason'])
        for at in (0, None, NOW+1, str(NOW), True, NOW*1000):
            result = self.check(link(self.ticket, observed=at))
            self.assertEqual((result['state'], result['observed']), ('wait', 0))
        for start, now in ((START, START-1), (True, NOW), (START, NOW*1000), (0, NOW)):
            with self.assertRaises(AppError):
                assess(self.ticket, [], start, now)

    def test_ambiguous_or_interrupted_observations_never_pass(self):
        for change, reason in ((dict(paused=True), '暂停'), (dict(failed=True), '同步失败'),
                               (dict(state='unknown'), '未知'), (dict(state='pending'), '待处理'),
                               (dict(state='running'), '进行中'), (dict(state='expired'), '过期'),
                               (dict(state='passed'), '未知'), (dict(state=PRIVATE), '未知')):
            with self.subTest(change=change):
                result = self.check(link(self.ticket, **change), link(self.ticket, 2, observed=NOW))
                self.assertEqual(result['state'], 'wait')
                self.assertIn(reason, result['reason'])

    def test_failures_and_exact_version_mismatch_override_success_and_gaps(self):
        for change, reason in ((dict(state='failed'), '失败'), (dict(state='cancelled'), '取消'),
                               (dict(state='failed', failed=True, paused=True), '失败'),
                               (dict(version='2.4.4'), '版本'), (dict(version='v2.4.3'), '版本')):
            with self.subTest(change=change):
                result = self.check(link(self.ticket, **change), link(self.ticket, 2, observed=NOW),
                                    link(self.ticket, 3, state='unknown'))
                self.assertEqual((result['state'], result['observed']), ('stop', START+10))
                self.assertIn(reason, result['reason'])

    def test_success_only_confirms_external_status_and_uses_redacted_types(self):
        kinds = ['gitlab', 'jenkins', 'jira', 'patch', 'servicenow', 'webhook']
        links = [link(self.ticket, n, kind=kind, version='2.4.3' if kind in ('webhook', 'patch') else '')
                 for n, kind in enumerate(kinds)]
        self.assertEqual(set(links[0]), set(PUBLIC))
        ticket_only = self.check(link(self.ticket, kind='jira', version=''))
        self.assertEqual((ticket_only['state'], ticket_only['order_id']), ('pass', self.ticket['id']))
        self.assertIn('独立复测', ticket_only['reason'])
        result = self.check(*links, link(self.ticket, 9, observed=NOW), link(order(2), state='failed'))
        self.assertEqual((result['state'], result['observed'], result['refs']), ('pass', NOW, kinds))
        self.assertIn('独立复测', result['reason'])
        self.assertNotIn('2.4.3', str(result))
        for change in (dict(state='closed'), dict(stale=True)):
            invalid = dict(self.ticket, **change)
            self.assertEqual(assess(invalid, links, START, NOW)['state'], 'stop')

    def test_demo_needs_new_observation_after_binding_and_never_writes_an_order(self):
        with TemporaryDirectory() as root, patch.object(os, 'environ', {}), patch('tracelens.watch.Watch.start'), \
                patch('socket.socket', side_effect=AssertionError('unexpected network')), \
                patch('subprocess.Popen', side_effect=AssertionError('unexpected process')), \
                patch('tracelens.integration_registry.get_json', side_effect=AssertionError('unexpected read')), \
                patch('tracelens.integrations.now', return_value=START-1) as clock:
            app = Application(Storage(root))
            app.post('/api/mode', dict(mode='demo'))
            app.vulns.demo(DEMO_SOURCE, dict(confirm=True))
            row = next(i for i in app.vulns.dashboard()['items'] if i['fixed_version'] == '2.4.3')
            app.repairs.dispatch('create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                                                goal='核对变更回执', assignee=app.desk.actor))
            ticket, = app.repairs.dashboard()['items']
            bound = app.integrations.dispatch('bind', dict(scope=DEMO_SOURCE, profile='demo-patch',
                                               ref='PATCH-42', order_id=ticket['id'], confirm=True))
            links = app.integrations.dashboard()['items']
            preview = plan([ticket], links)
            self.assertEqual(preview['eligible'], [ticket['id']])
            self.assertEqual(assess(ticket, links, START, NOW)['state'], 'wait')
            clock.return_value = NOW
            app.integrations.dispatch('sync', dict(scope=DEMO_SOURCE, id=bound['id'], rev=bound['rev'], confirm=True))
            latest = app.integrations.dashboard()['items']
            self.assertEqual(plan([ticket], latest), preview)
            self.assertEqual(assess(ticket, latest, START, NOW)['state'], 'pass')
            with app.storage.connect() as db:
                saved, = db.execute('SELECT doc FROM inc_repair_orders WHERE id=?', (ticket['id'],)).fetchone()
            self.assertEqual(json.loads(saved), {k: v for k, v in ticket.items() if k != 'sla'})
