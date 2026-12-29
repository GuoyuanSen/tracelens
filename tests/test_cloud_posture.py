"""Synthetic offline snapshots. No application, storage, credentials or network."""
from copy import deepcopy
from itertools import product
import unittest
from unittest.mock import patch

from tracelens import cloud_posture
from tracelens.tdp import AppError


NOW = 1_800_000_000
DAY = 86400
PRIVATE = 'private-fixture\n![link](https://example.invalid) | <script>x</script>'


def setUpModule():
    network = patch('socket.socket', side_effect=AssertionError('unexpected network call'))
    network.start()
    unittest.addModuleCleanup(network.stop)


def snapshot(kind='cloud', **fields):
    container = kind == 'container'
    raw = dict(kind=kind, provider='example', account='synthetic', region='test-region',
               cluster='cluster-a' if container else '', namespace='ns-a' if container else '',
               resource_id='fixture-01', name='合成资源', owner='合成责任人', public=False,
               encrypted=True, privileged=False, policy='pass', observed=NOW, id='a' * 32, basis='b' * 64)
    return dict(raw, **fields)


def item(number, **fields):
    row = snapshot(id='%032x' % number, resource_id='fixture-%d' % number, **fields)
    return dict(row, rating=cloud_posture.assess(row, NOW), rev=1,
                responsible=row.get('responsible', ''), due=row.get('due', 0),
                review_state=row.get('review_state', 'pending'), history=[])


class AssessmentTests(unittest.TestCase):
    def test_priorities_and_explanations(self):
        for fields, level, reason, action in (
                ({}, 'low', '策略检查通过', '下次复核'),
                (dict(public=True), 'medium', '公开访问', '授权对象'),
                (dict(encrypted=False), 'medium', '未加密', '数据分类'),
                (dict(public=True, encrypted=False), 'high', '同时存在', '公开访问'),
                (dict(policy='fail'), 'high', '策略检查未通过', '策略条目'),
                (dict(privileged=True), 'high', '特权', '云资源'),
                (dict(kind='container', privileged=True), 'high', '特权', '容器特权运行')):
            with self.subTest(fields=fields):
                result = cloud_posture.assess(snapshot(**fields), NOW)
                self.assertEqual(set(result), {'level', 'reasons', 'gaps', 'actions', 'stale'})
                self.assertEqual(result['level'], level)
                self.assertIs(result['stale'], False)
                self.assertEqual(result['gaps'], [])
                self.assertIn(reason, ''.join(result['reasons']))
                self.assertIn(action, ''.join(result['actions']))

    def test_only_complete_favorable_observations_can_be_low(self):
        flags = (False, True, None)
        for kind, policy, public, encrypted, privileged in product(
                ('cloud', 'container'), ('pass', 'fail', 'unknown'), flags, flags, flags):
            with self.subTest(kind=kind, policy=policy, public=public, encrypted=encrypted, privileged=privileged):
                raw = snapshot(kind, policy=policy, public=public, encrypted=encrypted, privileged=privileged)
                result = cloud_posture.assess(raw, NOW)
                self.assertTrue(result['reasons'] and result['actions'])
                self.assertIs(result['stale'], False)
                self.assertEqual(len(result['gaps']), (policy == 'unknown') +
                                 (public, encrypted, privileged).count(None))
                self.assertEqual(result['level'] == 'low', raw == snapshot(kind))
                self.assertEqual(cloud_posture.assess(raw, NOW + 31 * DAY)['level'],
                                 'pending' if result['level'] == 'low' else result['level'])

    def test_absent_and_null_values_do_not_mean_false_or_pass(self):
        for key, label in (('policy', '策略'), ('encrypted', '加密'), ('public', '公开访问'),
                           ('privileged', '特权'), ('observed', '观测时间')):
            with self.subTest(key=key):
                raw = snapshot()
                del raw[key]
                result = cloud_posture.assess(raw, NOW)
                self.assertEqual(result, cloud_posture.assess(dict(raw, **{key: None}), NOW))
                self.assertEqual(result['level'], 'pending')
                self.assertIn(label, ''.join(result['gaps']))
                self.assertIn(label, ''.join(result['actions']))
        self.assertEqual(cloud_posture.assess(snapshot(policy='unknown'), NOW)['level'], 'pending')
        self.assertNotIn('检查通过', ''.join(cloud_posture.assess(dict(kind='cloud'), NOW)['reasons']))

    def test_stale_observations_and_time_boundaries(self):
        for observed in (NOW, NOW - 30 * DAY):
            result = cloud_posture.assess(snapshot(observed=observed), NOW)
            self.assertEqual((result['level'], result['stale'], result['gaps']), ('low', False, []))
        for observed in (0, NOW + 1, NOW - 30 * DAY - 1):
            result = cloud_posture.assess(snapshot(observed=observed), NOW)
            self.assertEqual((result['level'], result['stale']), ('pending', True))
            self.assertTrue(result['gaps'] and result['actions'])

    def test_known_concerns_remain_visible_with_gaps_and_after_review(self):
        raw = snapshot('container', policy='fail', public=True, privileged=True, encrypted=None,
                       observed=NOW - 31 * DAY, owner=PRIVATE)
        before = deepcopy(raw)
        result = cloud_posture.assess(raw, NOW)
        self.assertEqual(raw, before)
        self.assertEqual((result['level'], result['stale']), ('high', True))
        for label in ('策略检查未通过', '公开访问', '特权'):
            self.assertIn(label, ''.join(result['reasons']))
        for label in ('30 天', '加密状态未知'):
            self.assertIn(label, ''.join(result['gaps']))
        self.assertEqual(result, cloud_posture.assess(dict(raw, review_state='reviewed', responsible=PRIVATE,
                                                          history=[dict(note=PRIVATE)], name=PRIVATE), NOW))
        self.assertNotIn('private-fixture', str(result))
        partial = snapshot(public=True, encrypted=None, policy='unknown', privileged=None)
        self.assertEqual(cloud_posture.assess(partial, NOW)['level'], 'medium')

    def test_invalid_shapes_and_types_are_not_coerced(self):
        for raw in (None, [], {}, snapshot(kind=PRIVATE), snapshot(policy=PRIVATE), snapshot(policy=[]),
                    snapshot(public=0), snapshot(encrypted=1), snapshot(privileged='false'),
                    snapshot(observed=-1), snapshot(observed=True), snapshot(observed=NOW * 1000)):
            with self.subTest(raw=raw), self.assertRaises(AppError) as error:
                cloud_posture.assess(raw, NOW)
            self.assertNotIn('private-fixture', str(error.exception))
        for now in (True, -1, NOW * 1000, str(NOW), 1.5):
            with self.subTest(now=now), self.assertRaises(AppError):
                cloud_posture.assess(snapshot(), now)


class SummaryTests(unittest.TestCase):
    def test_counts_separate_observation_age_review_validity_and_due_dates(self):
        rows = [item(1, policy='fail', public=True, privileged=True, due=NOW, owner=''),
                item(2, kind='container', privileged=True, due=NOW - 1, review_state='reviewed'),
                item(3, kind='container', public=True, due=NOW - 1, review_state='stale', responsible='甲'),
                item(4, due=NOW + 1), item(5, policy='unknown'),
                item(6, observed=NOW - 31 * DAY, review_state='reviewed'),
                item(7, observed=NOW - 31 * DAY, due=0)]
        before = deepcopy(rows)
        self.assertEqual(cloud_posture.metrics(iter(rows), NOW),
                         dict(total=7, cloud=5, containers=2, high=2, unknown=3, overdue=2, reviewed=2))
        self.assertEqual(cloud_posture.metrics(rows, NOW + 1)['overdue'], 3)
        report = cloud_posture.markdown(reversed(rows), NOW)
        self.assertEqual(report, cloud_posture.markdown(rows, NOW))
        self.assertEqual(rows, before)
        for text in ('共 7 条记录', '云资源 5 条', '容器 2 条', '| 高风险 | 2 |', '| 中风险 | 1 |',
                     '| 低风险 | 1 |', '| 待核实 | 3 |', '复核逾期 2 条', '原复核已失效 1 条',
                     '已复核 2 条', '时间存疑 2 条', '快照归属人不明 1 条', '未指定治理责任人 6 条'):
            self.assertIn(text, report)

    def test_empty_workspace(self):
        self.assertEqual(cloud_posture.metrics([], NOW),
                         dict(total=0, cloud=0, containers=0, high=0, unknown=0, overdue=0, reviewed=0))
        self.assertIn('共 0 条记录', cloud_posture.markdown([], NOW))

    def test_export_uses_only_labels_and_counts(self):
        clean = item(1, kind='container', policy='unknown', responsible='甲')
        dirty = dict(clean, **{key: PRIVATE for key in ('provider', 'account', 'region', 'cluster', 'namespace',
                                                        'resource_id', 'name', 'owner', 'responsible', 'scope')})
        dirty.update(history=[dict(at=NOW, actor=PRIVATE, action=PRIVATE, note=PRIVATE)], due=NOW + 1,
                     rating=dict(clean['rating'], level=PRIVATE, reasons=[PRIVATE], gaps=[PRIVATE], actions=[PRIVATE]))
        report = cloud_posture.markdown([dirty], NOW)
        self.assertEqual(report, cloud_posture.markdown([clean], NOW))
        for text in ('private-fixture', 'https://', '<script>', clean['id'], clean['basis'], clean['account'],
                     clean['name'], clean['resource_id'], clean['namespace'], str(NOW), str(NOW + 1)):
            self.assertNotIn(text, report)

    def test_invalid_summary_records_and_times(self):
        for rows in (None, {}, '', [None], [{}], [dict(item(1), kind='other')], [item(1, due=True)],
                     [item(1, due=-1)], [item(1, due='1')], [dict(item(1), rating=None)],
                     [dict(item(1), rating=dict(level='high', stale=0))]):
            with self.subTest(rows=rows), self.assertRaises(AppError):
                cloud_posture.metrics(rows, NOW)
        with self.assertRaises(AppError):
            cloud_posture.markdown([], NOW * 1000)
