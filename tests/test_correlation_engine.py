"""Synthetic records only. Exercise the offline engine without an application or store."""
from copy import deepcopy
from itertools import permutations, repeat
import unittest
from unittest.mock import patch

from tracelens.correlation_engine import MAX_FACTS, WINDOW, correlate, markdown, metrics
from tracelens.tdp import AppError


NOW = 1_800_000_000
PRIVATE = '仅限合成测试\n![link](https://example.invalid) | <script>x</script>'


def setUpModule():
    for name in ('socket.getaddrinfo', 'socket.socket.connect'):
        guard = patch(name, side_effect=AssertionError('unexpected external call'))
        calls = guard.start()
        unittest.addModuleCleanup(guard.stop)
        unittest.addModuleCleanup(calls.assert_not_called)


def fact(number, platform='onedns', offset=0, **fields):
    row = dict(id='%032x' % number, platform=platform, asset_id='asset_id=lab-A',
               ip='192.0.2.10', indicator='sync.example.org', kind='dns' if platform == 'onedns' else 'network',
               title='合成记录 %d' % number, observed=NOW + offset, source_id='lab-%d' % number, basis='%064x' % number)
    return dict(row, **fields)


class CorrelationTests(unittest.TestCase):
    def test_order_projection_deduplication_and_stable_snapshot(self):
        rows = [fact(1), fact(3, 'tdp', 30), fact(2, 'onesec', 30)]
        before = deepcopy(rows)
        group, = correlate(rows)
        self.assertEqual(set(group), {'id', 'basis', 'platforms', 'asset_id', 'indicator', 'start', 'end',
                                      'timeline', 'reasons', 'gaps', 'conflict'})
        self.assertRegex(group['id'], r'^[a-f0-9]{32}$')
        self.assertRegex(group['basis'], r'^[a-f0-9]{64}$')
        self.assertEqual(group['platforms'], ['onedns', 'onesec', 'tdp'])
        self.assertEqual(group['timeline'], [rows[0], rows[2], rows[1]])
        self.assertEqual((group['start'], group['end']), (NOW, NOW + 30))
        self.assertFalse(group['conflict'])
        self.assertIn('资产标识', ''.join(group['reasons']))
        self.assertIn('不能证明', ''.join(group['gaps']))
        duplicate = dict(rows[1], id='f' * 32)
        for order in permutations(rows):
            self.assertEqual(correlate(iter([*order, rows[0], duplicate, dict(rows[2], report=PRIVATE)])), [group])
        group['timeline'][0]['title'] = '本地改动'
        self.assertEqual(rows, before)

    def test_evidence_changes_invalidate_the_basis_only_for_that_group(self):
        first, second = fact(1), fact(2, 'onesec', 30)
        group, = correlate([first, second])
        for change in (dict(basis='e' * 64), dict(observed=NOW + 40), dict(platform='tdp'),
                       dict(source_id='other-source'), dict(title='新观测'), dict(ip='192.0.2.20')):
            with self.subTest(change=change):
                changed, = correlate([first, dict(second, **change)])
                self.assertEqual(group['id'], changed['id'])
                self.assertNotEqual(group['basis'], changed['basis'])
        more, = correlate([first, second, fact(3, 'edr', 60)])
        self.assertEqual(group['id'], more['id'])
        self.assertNotEqual(group['basis'], more['basis'])
        self.assertEqual(correlate([first, second, fact(4, 'tdp', 10, indicator='other.example.org')]), [group])

    def test_normalization_preserves_identity_namespaces_and_case(self):
        rows = [fact(1, indicator='Sync.Example.ORG.', asset_id='lab-A'),
                fact(2, 'edr', ip='::ffff:192.0.2.10')]
        group, = correlate(rows)
        self.assertEqual(group['asset_id'], 'asset_id=lab-A')
        self.assertEqual(group['indicator'], 'sync.example.org')
        self.assertFalse(group['conflict'])
        for value in ('uuid=lab-A', 'id=lab-A', 'lab-a'):
            self.assertEqual(correlate([rows[0], dict(rows[1], asset_id=value, ip='192.0.2.20')]), [])
        for length in (32, 40, 64):
            token = 'aB' * (length // 2)
            group, = correlate([fact(1, 'onesec', indicator=token), fact(2, 'edr', indicator=token.lower())])
            self.assertEqual(group['indicator'], token.lower())
            self.assertFalse(group['conflict'])

    def test_do_not_infer_platform_from_a_label_title_or_kind(self):
        for platform in ('onedns', ' OneDNS ', '', 'unknown', 'onedns-2', 'report', 'dns'):
            with self.subTest(platform=platform):
                self.assertEqual(correlate([fact(1), fact(2, platform, kind='incident', title='TDP')]), [])
        for field in ('basis', 'source_id'):
            self.assertEqual(correlate([fact(1), fact(2, 'tdp', **{field: ' '})]), [])

    def test_relabeling_one_source_observation_cannot_supply_corroboration(self):
        first = fact(1)
        copy = dict(first, id='f' * 32, kind='incident', title='合成副本')
        group, = correlate([copy, first, fact(2, 'tdp', 10)])
        self.assertEqual(group['timeline'], [first, fact(2, 'tdp', 10)])
        with self.assertRaises(AppError) as error:
            correlate([first, dict(copy, platform='tdp')])
        self.assertEqual(error.exception.status, 409)

    def test_weak_identities_addresses_and_unrelated_indicators_do_not_link(self):
        for asset in ('', '0', '--', '未知', 'asset_id=unknown', 'uuid=none', 'id=待核实', 'na', '未指定',
                      'uuid=00000000-0000-0000-0000-000000000000', 'ip:192.0.2.10', 'hostname:device',
                      '192.0.2.10', 'asset_id=192.0.2.10', 'uuid=2001:db8::1', 'ip=192.0.2.10', 'a' * 150):
            with self.subTest(asset=asset):
                self.assertEqual(correlate([fact(1, asset_id=asset), fact(2, 'edr', asset_id=asset)]), [])
                self.assertEqual(correlate([fact(1), fact(2, 'edr', asset_id=asset)]), [])
        for value in ('', '-', 'n/a', '未知', 'localhost', '0' * 64, '192.0.2.10', '::1', '203.0.113.1',
                      'https://sync.example.org', '*.example.org', 'sync.example.org..'):
            with self.subTest(value=value):
                self.assertEqual(correlate([fact(1, indicator=value), fact(2, 'tdp', indicator=value)]), [])
        self.assertEqual(correlate([fact(1), fact(2, 'tdp', indicator='example.org')]), [])
        self.assertEqual(correlate([fact(1), fact(2, 'edr', ip='invalid')]), [])

    def test_limit_is_inclusive_and_adjacent_observations_never_extend_it(self):
        self.assertEqual(WINDOW, 300)
        self.assertEqual(correlate([fact(1), fact(2, 'onesec', WINDOW + 1)]), [])
        rows = [fact(1), fact(2, 'onesec', WINDOW), fact(3, 'tdp', WINDOW + 1), fact(4, 'edr', 2 * WINDOW)]
        later, earlier = correlate(reversed(rows))
        self.assertEqual(earlier['timeline'], rows[:2])
        self.assertEqual(later['timeline'], rows[2:])
        self.assertNotEqual(earlier['id'], later['id'])
        # A lone early observation cannot swallow a later valid pair.
        rows = [fact(1), fact(2, offset=WINDOW), fact(3, 'tdp', WINDOW + 1)]
        group, = correlate(rows)
        self.assertEqual(group['timeline'], rows[1:])

    def test_addresses_are_optional_and_contradictions_block_confirmation(self):
        missing, = correlate([fact(1), fact(2, 'edr', ip='')])
        self.assertFalse(missing['conflict'])
        self.assertIn('缺少', ''.join(missing['gaps']))
        changed, = correlate([fact(1), fact(2, 'edr', ip='192.0.2.11')])
        self.assertTrue(changed['conflict'])
        self.assertIn('地址冲突', ''.join(changed['gaps']))
        separate, = correlate([fact(1), fact(2, 'edr', asset_id='asset_id=lab-B')])
        self.assertTrue(separate['conflict'])
        self.assertEqual(separate['asset_id'], '')
        self.assertIn('身份冲突', ''.join(separate['gaps']))
        self.assertEqual(correlate([fact(1), fact(2, asset_id='asset_id=lab-B')]), [])

    def test_shared_ip_blocks_matching_identifiers_without_merging_other_devices(self):
        rows = [fact(1), fact(2, 'onesec', 50)]
        group, = correlate(rows)
        for delta in (-WINDOW, WINDOW + 50):
            third = fact(3, 'edr', delta, asset_id='asset_id=lab-B')
            blocked, = correlate([third, *rows])
            self.assertTrue(blocked['conflict'])
            self.assertIn('edr', ''.join(blocked['gaps']))
            self.assertEqual(blocked['timeline'], rows)
            self.assertEqual(blocked['id'], group['id'])
            self.assertNotEqual(blocked['basis'], group['basis'])
            self.assertEqual(correlate([dict(third, indicator='other.example.org'), *rows]), [group])
            self.assertEqual(correlate([dict(third, observed=NOW + delta * 2), *rows]), [group])
        rows.extend([fact(3, 'edr', 20, asset_id='lab-B'), fact(4, 'tdp', 25, asset_id='lab-B')])
        groups = correlate(rows)
        self.assertEqual(len(groups), 2)
        self.assertTrue(all(g['conflict'] for g in groups))
        self.assertCountEqual([f['id'] for g in groups for f in g['timeline']], [r['id'] for r in rows])

    def test_many_shared_addresses_do_not_expand_into_pairs(self):
        rows = [fact(i, 'onesec' if i % 2 else 'tdp', asset_id='lab-%d' % i) for i in range(2000)]
        group, = correlate(reversed(rows))
        self.assertTrue(group['conflict'])
        self.assertEqual(len(group['timeline']), len(rows))
        self.assertEqual(correlate(fact(i, offset=i) for i in range(2000)), [])

    def test_reject_bad_shapes_duplicate_id_conflicts_and_excess_input(self):
        for rows in (None, {}, 'text', [None], [{}], [fact(1, id='A' * 32)], [fact(1, title='x' * 513)],
                     [fact(1, asset_id={})], [fact(1, indicator='\ud800')], [fact(1, source_id='x\n')]):
            with self.subTest(rows=rows), self.assertRaises(AppError):
                correlate(rows)
        for observed in (False, 0, -1, NOW * 1000, 1.5, str(NOW)):
            with self.subTest(observed=observed), self.assertRaises(AppError):
                correlate([fact(1, observed=observed)])
        with self.assertRaises(AppError) as error:
            correlate([fact(1), fact(1, 'edr')])
        self.assertEqual(error.exception.status, 409)
        with self.assertRaises(AppError):
            correlate(repeat(fact(1), MAX_FACTS + 1))


class SummaryTests(unittest.TestCase):
    def test_review_states_stale_and_overlapping_conflicts(self):
        rows = [dict(state='confirmed', conflict=False), dict(state='pending', conflict=True),
                dict(state='stale', conflict=False), dict(state='dismissed', conflict=True)]
        self.assertEqual(metrics(iter(rows), NOW), dict(total=4, pending=2, confirmed=1, dismissed=1, conflicts=2))
        self.assertEqual(metrics([], NOW), dict(total=0, pending=0, confirmed=0, dismissed=0, conflicts=0))
        self.assertEqual(metrics(correlate([fact(1), fact(2, 'edr')]), NOW)['pending'], 1)
        report = markdown(reversed(rows), NOW)
        for text in ('脱敏', '共 4 组', '证据冲突 2 组', '已失效） | 2', '已确认 | 1', '已排除 | 1', '不能证明'):
            self.assertIn(text, report)

    def test_export_never_interpolates_report_text_or_identifiers(self):
        group, = correlate([fact(1), fact(2, 'edr')])
        dirty = dict(group, platforms=[PRIVATE], reasons=[PRIVATE], gaps=[PRIVATE], state='dismissed',
                     history=[dict(actor=PRIVATE, note=PRIVATE, at=NOW)], report=PRIVATE)
        report = markdown([dirty], NOW)
        self.assertEqual(report, markdown([dict(state='dismissed', conflict=False)], NOW + 1))
        for value in ('合成测试', 'https://', group['id'], group['basis'], str(NOW), group['asset_id'],
                      group['indicator'], fact(1)['ip'], fact(1)['source_id'], fact(1)['title']):
            self.assertNotIn(value, report)

    def test_invalid_states_flags_and_timestamps(self):
        for method in (metrics, markdown):
            for rows in (None, {}, [None], [{}], [dict(state='confirmed', conflict=1)],
                         [dict(state=PRIVATE, conflict=False)]):
                with self.subTest(rows=rows), self.assertRaises(AppError):
                    method(rows, NOW)
            for now in (False, -1, NOW * 1000, 1.5, str(NOW)):
                with self.subTest(now=now), self.assertRaises(AppError):
                    method([], now)
