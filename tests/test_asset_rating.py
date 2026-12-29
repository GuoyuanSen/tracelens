"""Synthetic inventory snapshots. No application, storage or external requests."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens import asset_rating, vuln_risk
from tracelens.tdp import AppError


NOW = 1_800_000_000
DAY = 86400
PRIVATE = 'fixture-secret\n![x](https://example.invalid) | <script>x</script>'


def finding(priority='P4', status='open', **fields):
    row = dict(status=status, risk=dict(priority=priority), confirmed=True, cve='CVE-2099-9999',
               component='合成组件', version='4.5.6')
    return dict(row, **fields)


def asset(**fields):
    raw = dict(id='1' * 32, asset_id='synthetic-a', name='合成资产', ip='192.0.2.27', node='合成节点',
               owner='台账责任人', exposure='internal', criticality='low', stable=True, conflict=False,
               findings=[finding()], events=0, open_orders=0, overdue=0, exceptions=0, recurrences=0,
               last_seen=NOW, basis='a' * 64)
    return dict(raw, **fields)


def item(level, **fields):
    return dict(asset(rating=dict(level=level), review_state='pending', due=0, responsible='', rev=0), **fields)


class RatingTests(unittest.TestCase):
    def test_local_priority_levels_and_thresholds(self):
        for p, extra, score, level in (
                ('P4', {}, 10, 'low'), ('P4', dict(criticality='high'), 20, 'medium'),
                ('P3', {}, 25, 'medium'), ('P2', {}, 45, 'high'), ('P1', {}, 60, 'high'),
                ('P1', dict(exposure='external'), 75, 'urgent')):
            with self.subTest(priority=p, extra=extra):
                result = asset_rating.assess(asset(findings=[finding(p)], **extra), NOW)
                self.assertEqual((result['score'], result['level']), (score, level))
                self.assertIn(p, ''.join(result['reasons']))
                self.assertTrue(result['actions'])
                self.assertEqual(result['gaps'], [])

    def test_counts_match_the_local_queue_and_inactive_statuses_do_not_add_weight(self):
        rows = []
        for status in ('open', 'reviewing', 'pending', 'accepted', 'false_positive', 'resolved'):
            row = dict(finding(status=status), severity='critical', asset_id='synthetic-a',
                       exposure='external', criticality='high')
            with patch.object(vuln_risk.time, 'time', return_value=NOW):
                row['risk'] = vuln_risk.assess(row, {}, {})
            rows.append(row)
        result = asset_rating.assess(asset(findings=rows, exposure='external', criticality='high'), NOW)
        self.assertEqual((result['open_count'], result['priority_count']), (3, 2))
        self.assertEqual((result['score'], result['level']), (90, 'urgent'))
        self.assertIn('1 条未结报告', ''.join(result['gaps']))

    def test_explain_score_cap_and_do_not_infer_exploitation_or_repairs(self):
        rows = [finding(p) for p in ('P4', 'P3', 'P2', 'P1')]
        raw = asset(findings=rows, exposure='external', criticality='high', events=6, open_orders=3,
                    overdue=2, recurrences=4, exceptions=1)
        before = deepcopy(raw)
        with patch('socket.socket', side_effect=AssertionError('network access')):
            result = asset_rating.assess(raw, NOW)
            self.assertEqual(asset_rating.assess(dict(raw, findings=rows[::-1]), NOW), result)
        self.assertEqual(raw, before)
        self.assertEqual((result['level'], result['score']), ('urgent', 100))
        self.assertEqual((result['open_count'], result['priority_count']), (4, 2))
        reasons, actions = ''.join(result['reasons']), ''.join(result['actions'])
        for text in ('P1', '对外暴露', '业务重要性高', '不能据此认定漏洞已被利用', '不能证明已修复', '120 分'):
            self.assertIn(text, reasons)
        for text in ('2 张逾期工单', '6 起关联事件', '4 条复发记录', '1 项例外', '2 条 P1/P2'):
            self.assertIn(text, actions)

    def test_independent_signals_are_bounded_and_exceptions_never_discount_risk(self):
        for fields, delta in ((dict(exposure='external'), 15), (dict(criticality='medium'), 5),
                              (dict(criticality='high'), 10), (dict(events=90), 5), (dict(recurrences=50), 10),
                              (dict(open_orders=7, overdue=4), 10), (dict(open_orders=1), 0),
                              (dict(exceptions=5), 0), (dict(findings=[finding()] * 50), 10)):
            with self.subTest(fields=fields):
                result = asset_rating.assess(asset(**fields), NOW)
                self.assertEqual(result['score'], 10 + delta)
        follow = asset_rating.assess(asset(open_orders=1), NOW)
        self.assertIn('1 张未结工单', ''.join(follow['actions']))

    def test_unreliable_identity_blocks_attribution_even_for_strong_signals(self):
        for fields in (dict(stable=False), dict(conflict=True), dict(asset_id=''), dict(asset_id='192.0.2.27'),
                       dict(asset_id='uuid=2001:db8::1'), dict(asset_id='unknown')):
            with self.subTest(fields=fields):
                raw = asset(findings=[finding('P1')], events=5, exposure='external', **fields)
                result = asset_rating.assess(raw, NOW)
                self.assertEqual((result['level'], result['score']), ('pending', None))
                self.assertTrue(result['gaps'])
                self.assertIn('标识', ''.join(result['actions']))
                self.assertNotIn('关联事件', ''.join(result['reasons']))

    def test_missing_observation_or_unresolved_context_is_never_low(self):
        for fields in (dict(findings=[]), dict(last_seen=0), dict(last_seen=NOW + 1),
                       dict(last_seen=NOW - 30 * DAY - 1), dict(exposure='unknown'), dict(criticality=''),
                       dict(findings=[finding(last_seen=NOW - 31 * DAY)]),
                       dict(findings=[finding('P1', 'pending')]), dict(findings=[finding('pending')]),
                       dict(findings=[finding('P2', confirmed=False)]), dict(findings=[finding(risk={})]),
                       dict(findings=[finding(), finding('pending')]),
                       dict(findings=[finding('P1', s) for s in ('accepted', 'resolved', 'false_positive')])):
            with self.subTest(fields=fields):
                result = asset_rating.assess(asset(**fields), NOW)
                self.assertEqual((result['level'], result['score']), ('pending', None))
                self.assertTrue(result['gaps'] and result['actions'])
                self.assertNotIn('（+', ''.join(result['reasons']))
        result = asset_rating.assess(asset(last_seen=NOW - 30 * DAY), NOW)
        self.assertEqual(result['level'], 'low')

    def test_partial_context_preserves_known_urgency_and_reports_gaps(self):
        result = asset_rating.assess(asset(criticality='unknown', last_seen=NOW - 31 * DAY,
                                           exposure='external', findings=[finding('P1'), finding('pending')]), NOW)
        self.assertEqual((result['score'], result['level']), (75, 'urgent'))
        self.assertEqual((result['open_count'], result['priority_count']), (2, 1))
        for text in ('30 天', '重要性未知', '待核实'):
            self.assertIn(text, ''.join(result['gaps']))

    def test_malformed_input_is_not_interpreted_as_evidence(self):
        for raw in (None, asset(events=True), asset(overdue=-1), asset(recurrences=1.5),
                    asset(findings=[None]), asset(findings={})):
            with self.subTest(raw=raw), self.assertRaises(AppError):
                asset_rating.assess(raw, NOW)
        for now in (True, -1, NOW * 1000, '0'):
            with self.subTest(now=now), self.assertRaises(AppError):
                asset_rating.assess(asset(), now)


class SummaryTests(unittest.TestCase):
    def test_overdue_reviews_are_separate_from_late_orders(self):
        items = [item('urgent', responsible='甲', due=NOW),
                 item('high', responsible='乙', due=NOW-1, review_state='reviewed'),
                 item('pending', responsible=' ', due=NOW-1, review_state='stale', overdue=2),
                 item('low', responsible='丙', due=NOW+1), item('medium', overdue=3),
                 item('pending', responsible='丁', review_state='reviewed')]
        before = deepcopy(items)
        self.assertEqual(asset_rating.metrics(iter(items), NOW),
                         dict(total=6, urgent=1, unknown=2, unassigned=2, overdue=2, reviewed=2, coverage=33.3))
        self.assertEqual(asset_rating.metrics(items, NOW + 1)['overdue'], 3)
        self.assertEqual(asset_rating.metrics([item('high', review_state='reviewed', overdue=2)], NOW)['overdue'], 0)
        report = asset_rating.markdown(reversed(items), NOW)
        self.assertEqual(items, before)
        self.assertIn('33.3%', report)
        self.assertIn('| 待核实 | 2 |', report)
        self.assertIn('复核逾期 2 条', report)
        self.assertIn('有逾期整改工单的资产记录共 2 条', report)
        self.assertIn('旧复核已失效 1 条', report)

    def test_empty_and_unreviewed_populations(self):
        self.assertEqual(asset_rating.metrics([], NOW),
                         dict(total=0, urgent=0, unknown=0, unassigned=0, overdue=0, reviewed=0, coverage=None))
        self.assertIn('复核覆盖率 —', asset_rating.markdown([], NOW))
        self.assertEqual(asset_rating.metrics([item('pending')], NOW)['coverage'], 0)
        self.assertEqual(asset_rating.metrics([item('low', review_state='reviewed')], NOW)['coverage'], 100)

    def test_no_imported_text_addresses_ids_or_review_notes_leave_the_summary(self):
        row = finding(risk=dict(priority='P1', reasons=[PRIVATE]), evidence=PRIVATE)
        raw = asset(name=PRIVATE, node=PRIVATE, owner=PRIVATE, findings=[row], rating=dict(level='low'))
        rating = asset_rating.assess(raw, NOW)
        self.assertNotIn(PRIVATE, json.dumps(rating, ensure_ascii=False))
        self.assertEqual(rating['level'], 'high')
        dirty = dict(raw, rating=dict(rating, actions=[PRIVATE], reasons=[PRIVATE], gaps=[PRIVATE]),
                     responsible=PRIVATE, label=PRIVATE, history=[dict(actor=PRIVATE, note=PRIVATE)], due=NOW+1)
        clean = item('high', responsible='甲')
        with patch('socket.socket', side_effect=AssertionError('network access')):
            report = asset_rating.markdown([dirty], NOW)
            self.assertEqual(report, asset_rating.markdown([clean], NOW))
        for value in (raw['id'], raw['asset_id'], raw['ip'], raw['basis'], str(NOW+1), row['component'],
                      row['cve'], row['version'], 'fixture-secret', 'https://', '<script>'):
            self.assertNotIn(value, report)
        self.assertEqual(asset_rating.markdown([item(PRIVATE)], NOW), asset_rating.markdown([item('pending')], NOW))

    def test_summary_rejects_invalid_times_and_shapes(self):
        for rows in (None, {}, [None], [{}], [item('low', due=True)], [item('low', due='1')]):
            with self.subTest(rows=rows), self.assertRaises(AppError):
                asset_rating.metrics(rows, NOW)
        with self.assertRaises(AppError):
            asset_rating.markdown([], NOW * 1000)
