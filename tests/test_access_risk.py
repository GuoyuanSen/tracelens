"""Synthetic directory and review snapshots. No platform, credentials or database."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from tracelens import access_risk
from tracelens.tdp import AppError


NOW = 1_800_000_000
PRIVATE = 'private-fixture\n![link](https://example.invalid) | <script>x</script>'


def setUpModule():
    network = patch('socket.socket', side_effect=AssertionError('unexpected network call'))
    network.start()
    unittest.addModuleCleanup(network.stop)


def account(**fields):
    raw = dict(id='a' * 32, name='合成成员', roles=['analyst'], unit='合成组', profile='b' * 32,
               capabilities=['investigate'], enabled=True, admin=False, rev=1, basis='c' * 64, synthetic=True)
    return dict(raw, **fields)


def item(number, **fields):
    row = account(id='%032x' % number, rev=0, review_state='pending', decision='pending', due=0,
                  history=[], responsible='')
    row.update(fields)
    return dict(row, rating=access_risk.assess(row, NOW))


class AssessmentTests(unittest.TestCase):
    def test_basic_access_and_investigation_do_not_imply_approval(self):
        for raw in (account(), account(roles=[], profile='read', capabilities=[]),
                    account(roles=['auditor'], profile='read', capabilities=[])):
            with self.subTest(raw=raw):
                result = access_risk.assess(raw, NOW)
                self.assertEqual(set(result), {'level', 'privileged', 'conflict', 'reasons', 'gaps', 'actions'})
                self.assertEqual((result['level'], result['privileged'], result['conflict']), ('low', False, False))
                self.assertTrue(result['reasons'] and result['actions'])
                self.assertEqual(result['gaps'], [])
        self.assertIn('调查', ''.join(access_risk.assess(account(), NOW)['reasons']))

    def test_explicit_key_grants_have_explanations(self):
        for fields, label in ((dict(roles=['lead']), '分派'), (dict(roles=['reviewer']), '审批'),
                              (dict(capabilities=['investigate', 'automate']), '值守'),
                              (dict(capabilities=['configure']), '配置'), (dict(capabilities=['mcp']), 'MCP'),
                              (dict(capabilities=['export']), '导出'), (dict(capabilities=['model']), '模型')):
            with self.subTest(fields=fields):
                result = access_risk.assess(account(**fields), NOW)
                self.assertEqual((result['level'], result['privileged'], result['conflict']), ('medium', True, False))
                self.assertIn(label, ''.join(result['reasons']))
                self.assertTrue(result['actions'])
        partial = access_risk.assess(account(capabilities=['automate']), NOW)
        self.assertIn('调查权限', ''.join(partial['actions']))

    def test_admin_needs_justification_but_is_not_implicitly_a_reviewer(self):
        result = access_risk.assess(account(admin=True, roles=['lead'], profile='standard',
                                            capabilities=['investigate', 'configure', 'automate']), NOW)
        self.assertEqual((result['level'], result['privileged'], result['conflict']), ('high', True, False))
        self.assertIn('管理员', ''.join(result['reasons']))
        self.assertIn('授权依据', ''.join(result['gaps']))
        self.assertIn('其他管理员', ''.join(result['actions']))

    def test_separation_of_duties_depends_on_combination_not_profile_or_history(self):
        for capability, label in (('automate', '自动化'), ('configure', '配置')):
            with self.subTest(capability=capability):
                raw = account(roles=['reviewer'], capabilities=['investigate', capability])
                result = access_risk.assess(raw, NOW)
                self.assertEqual((result['level'], result['privileged'], result['conflict']), ('high', True, True))
                self.assertIn(label + '与审批', ''.join(result['reasons']))
                self.assertIn('独立审批', ''.join(result['actions']))
                self.assertEqual(result, access_risk.assess(dict(raw, name=PRIVATE, profile=PRIVATE,
                    review_state='reviewed', decision='revoke', history=[dict(note=PRIVATE)]), NOW))
                self.assertFalse(access_risk.assess(dict(raw, roles=['analyst']), NOW)['conflict'])

    def test_auditor_must_remain_read_only(self):
        for fields in (dict(roles=['auditor', 'analyst'], capabilities=[]),
                       dict(roles=['auditor']), dict(roles=['auditor'], admin=True, capabilities=[])):
            with self.subTest(fields=fields):
                result = access_risk.assess(account(**fields), NOW)
                self.assertEqual((result['level'], result['conflict']), ('high', True))
                self.assertIn('只读审计', ''.join(result['reasons']))

    def test_duplicate_grants_and_order_do_not_change_assessment_or_hide_known_conflicts(self):
        raw = account(roles=['reviewer', 'analyst'], capabilities=['automate', 'investigate', 'configure'])
        before = deepcopy(raw)
        result = access_risk.assess(raw, NOW)
        self.assertEqual(raw, before)
        self.assertEqual(result, access_risk.assess(dict(raw, roles=raw['roles'][::-1] * 2,
                                                        capabilities=raw['capabilities'][::-1] * 2), NOW))
        mixed = access_risk.assess(dict(raw, capabilities=raw['capabilities'] + [PRIVATE]), NOW)
        self.assertEqual((mixed['level'], mixed['conflict']), ('high', True))
        self.assertEqual(mixed['reasons'], result['reasons'])
        self.assertTrue(mixed['gaps'])
        self.assertNotIn('private-fixture', str(mixed))
        for label in ('自动化与审批', '配置与审批'):
            self.assertIn(label, ''.join(result['reasons']))

    def test_unknown_and_missing_grants_are_distinct_from_an_empty_list(self):
        for raw in ({}, account(roles=[PRIVATE]), account(capabilities=[PRIVATE]),
                    account(roles=None), account(capabilities=None), account(admin=None)):
            with self.subTest(raw=raw):
                result = access_risk.assess(raw, NOW)
                self.assertEqual((result['level'], result['privileged'], result['conflict']), ('pending', False, False))
                self.assertTrue(result['gaps'] and result['actions'])
                self.assertNotIn('private-fixture', str(result))
        mixed = access_risk.assess(account(roles=['lead', PRIVATE]), NOW)
        self.assertEqual((mixed['level'], mixed['privileged']), ('pending', True))

    def test_disabled_or_unconfirmed_status_cannot_establish_active_access(self):
        for enabled in (False, None):
            result = access_risk.assess(account(enabled=enabled, admin=True, roles=['reviewer'],
                                                capabilities=['investigate', 'automate']), NOW)
            self.assertEqual((result['level'], result['privileged'], result['conflict']), ('pending', False, False))
            self.assertTrue(result['gaps'] and result['actions'])

    def test_invalid_shapes_and_times(self):
        for raw in (None, [], account(roles='reviewer'), account(roles=[{}]), account(capabilities=[1]),
                    account(capabilities='automate'), account(admin=1), account(enabled='false')):
            with self.subTest(raw=raw), self.assertRaises(AppError):
                access_risk.assess(raw, NOW)
        for now in (True, -1, NOW * 1000, '0', 1.5):
            with self.subTest(now=now), self.assertRaises(AppError):
                access_risk.assess(account(), now)


class SummaryTests(unittest.TestCase):
    def test_deadline_boundary_stale_decisions_and_multiple_conflicts(self):
        rows = [item(1, roles=['reviewer'], capabilities=['investigate', 'automate', 'configure'], due=NOW),
                item(2, admin=True, review_state='reviewed', decision='revoke', due=NOW - 1),
                item(3, roles=['lead'], review_state='stale', decision='reduce', due=NOW - 1),
                item(4, due=NOW + 1), item(5, enabled=False),
                item(6, review_state='reviewed', decision='reduce')]
        before = deepcopy(rows)
        self.assertEqual(access_risk.metrics(iter(rows), NOW),
                         dict(total=6, privileged=3, conflicts=1, overdue=2, reviewed=2, coverage=33.3))
        self.assertEqual(access_risk.metrics(rows, NOW + 1)['overdue'], 3)
        report = access_risk.markdown(reversed(rows), NOW)
        self.assertEqual(report, access_risk.markdown(rows, NOW))
        self.assertEqual(before, rows)
        for text in ('特权账号 3 个', '职责冲突 1 个', '| 高风险 | 2 |', '| 中风险 | 1 |', '| 低风险 | 2 |',
                     '| 待核实 | 1 |', '复核逾期 2 个', '原复核已失效 1 个', '复核覆盖率 33.3%',
                     '建议缩减权限 1 个', '建议撤销权限 1 个', '不能证明发生过滥用', '不会修改 IAM 权限'):
            self.assertIn(text, report)

    def test_empty_and_complete_coverage(self):
        self.assertEqual(access_risk.metrics([], NOW),
                         dict(total=0, privileged=0, conflicts=0, overdue=0, reviewed=0, coverage=None))
        self.assertIn('复核覆盖率 —', access_risk.markdown([], NOW))
        self.assertEqual(access_risk.metrics([item(1)], NOW)['coverage'], 0)
        rows = [item(1, roles=['reviewer'], capabilities=['configure'], review_state='reviewed',
                     decision='retain', due=NOW)]
        self.assertEqual(access_risk.metrics(rows, NOW),
                         dict(total=1, privileged=1, conflicts=1, reviewed=1, overdue=0, coverage=100))

    def test_export_contains_only_aggregate_numbers_and_fixed_labels(self):
        clean = item(1, enabled=False, review_state='reviewed', decision='retain')
        dirty = dict(clean, name=PRIVATE, unit=PRIVATE, profile=PRIVATE, roles=[PRIVATE], capabilities=[PRIVATE],
                     responsible=PRIVATE, history=[dict(actor=PRIVATE, action=PRIVATE, note=PRIVATE, at=NOW)],
                     due=NOW - 1, decision=PRIVATE, rating=dict(clean['rating'], level=PRIVATE,
                                                              reasons=[PRIVATE], gaps=[PRIVATE], actions=[PRIVATE]))
        report = access_risk.markdown([dirty], NOW)
        self.assertEqual(report, access_risk.markdown([clean], NOW))
        for text in ('private-fixture', 'https://', '<script>', dirty['id'], dirty['basis'], str(NOW - 1),
                     str(NOW), clean['name'], clean['profile'], clean['unit']):
            self.assertNotIn(text, report)

    def test_invalid_summary_shapes_and_timestamps(self):
        for rows in (None, {}, '', [None], [{}], [item(1, due=True)], [item(1, due=-1)], [item(1, due='1')],
                     [dict(item(1), rating=dict(level='low', privileged='false', conflict=False))],
                     [dict(item(1), rating=dict(level='low', privileged=True, conflict=1))]):
            with self.subTest(rows=rows), self.assertRaises(AppError):
                access_risk.metrics(rows, NOW)
        with self.assertRaises(AppError):
            access_risk.markdown([], NOW * 1000)
