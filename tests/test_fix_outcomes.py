"""Synthetic rollout snapshots only. No service, account or live report is needed."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens.fix_outcomes import markdown, metrics, simulate
from tracelens.tdp import AppError


START = 1_800_000_000
NOW = START + 600
PRIVATE = 'synthetic-private'
ATTACK = '\n# ' + PRIVATE + '\n![x](https://example.invalid/) | <script>alert(1)</script>'


def item(number=1, **changes):
    return dict(dict(vid='%032x' % number, rev=1, asset_id=PRIVATE + str(number),
                     component=PRIVATE, ip='192.0.2.45', cve='CVE-2099-9000',
                     version='1.2.3', target='1.2.5', eligible=True, blockers=[],
                     plan=dict(rollback=ATTACK, references=[PRIVATE])), **changes)


def stored(state, *stages, key=1, interval=60):
    """Each stage is a preset, a pair of original and supplemental presets, or waiting."""
    items, waves = [], []
    history = [dict(at=START, actor=PRIVATE, action='create', note=ATTACK)]
    at = START
    for n, stage in enumerate(stages, 1):
        group = [item(len(items) + i + 1) for i in range(1 if n == 1 else 2)]
        items.extend(group)
        wave = dict(number=n, vids=[i['vid'] for i in group], state='waiting',
                    started=0, finished=0, checks=[], scenario='')
        waves.append(wave)
        if not stage:
            continue
        for scenario in (stage if isinstance(stage, tuple) else (stage,)):
            at += interval
            action = 'reconcile' if wave['checks'] else 'step'
            history.append(dict(at=at, actor=PRIVATE, action=action, note=ATTACK))
            wave['checks'].extend(simulate(i, scenario, at) for i in group)
            wave.update(started=wave['started'] or at, scenario=scenario,
                        state={'pass': 'passed', 'timeout': 'unknown', 'missing': 'missing'}.get(scenario, 'failed'),
                        finished=0 if scenario in ('timeout', 'missing') else at)
    plan = dict(items=items, eligible=[i['vid'] for i in items], template=dict(name=ATTACK))
    if state == 'expired':
        at = START + 500
    ended = 0 if state in ('pending', 'ready', 'running', 'paused') else at
    return dict(id='%032x' % (key + 100), name=ATTACK, owner=PRIVATE, reviewers=[PRIVATE],
                rev=len(history), state=state, created=START, updated=at, starts=START - 60,
                ends=START + 500, started=waves[0]['started'], ended=ended,
                plan=plan, history=history, waves=waves)


class SimulationTests(unittest.TestCase):
    def test_presets_do_not_invent_receipts_or_turn_gaps_into_success(self):
        expected = {
            'pass': [True, True, True, True, True],
            'health_failed': [True, True, True, False, None],
            'affected': [True, True, True, True, False],
            'timeout': [True, None, None, None, None],
            'missing': [True, True, True, True, None],
        }
        record = item(source=ATTACK, evidence=ATTACK, checks=[ATTACK], summary=ATTACK, state='closed')
        original = deepcopy(record)
        for scenario, flags in expected.items():
            with self.subTest(scenario=scenario):
                result = simulate(record, scenario, NOW)
                self.assertEqual(result, simulate(record, scenario, NOW))
                self.assertEqual(result['vid'], record['vid'])
                self.assertEqual(result['scenario'], scenario)
                self.assertEqual(result['at'], NOW)
                self.assertEqual(result['state'], 'passed' if scenario == 'pass' else scenario)
                self.assertIs(result['simulated'], True)
                self.assertIn('仅模拟', result['summary'])
                self.assertIn('回退', result['rollback'])
                self.assertFalse({'evidence', 'receipt', 'verified', 'job'} & result.keys())
                self.assertNotIn(PRIVATE, json.dumps(result))
                self.assertEqual([c['label'] for c in result['checks']],
                                 ['资产身份', '模拟回执', '版本核对', '业务健康', '模拟复测'])
                for check, flag in zip(result['checks'], flags):
                    self.assertIs(check['ok'], flag)
                    self.assertTrue(check['detail'])
        self.assertEqual(record, original)

    def test_reject_unapproved_or_ambiguous_inputs(self):
        for scenario in (None, True, 'passed', 'PASS', 'pass ', ATTACK, [], {}):
            with self.subTest(scenario=scenario), self.assertRaises(AppError):
                simulate(item(), scenario, NOW)
        for record in (None, [], {}, item(vid='A' * 32), item(vid=ATTACK), item(eligible=1),
                       item(eligible=False), item(blockers=['待审批']), item(asset_id='192.0.2.45'),
                       item(asset_id='未知'), item(component=''), item(cve=''), item(version='unknown'),
                       item(target=None), item(target='v1.2.3'), item(target='1.2.x'), item(target=ATTACK)):
            with self.subTest(record=record), self.assertRaises(AppError):
                simulate(record, 'pass', NOW)

    def test_strict_clocks(self):
        for stamp in (True, False, None, 0, -1, str(NOW), float(NOW), NOW * 1000, 10**10):
            with self.subTest(stamp=stamp):
                self.assertRaises(AppError, simulate, item(), 'pass', stamp)
                self.assertRaises(AppError, metrics, [], stamp)

    def test_pure_and_offline(self):
        with patch('socket.socket', side_effect=AssertionError('network')), \
                patch('subprocess.Popen', side_effect=AssertionError('process')), \
                patch('sqlite3.connect', side_effect=AssertionError('database')), \
                patch('time.time', side_effect=AssertionError('wall clock')):
            run = stored('completed', 'pass', ('timeout', 'pass'))
            before = deepcopy(run)
            self.assertEqual(metrics([run], NOW), metrics([run], NOW))
            self.assertEqual(markdown(run), markdown(run))
            self.assertEqual(run, before)


class MetricTests(unittest.TestCase):
    def test_no_attempts_and_waiting_plans(self):
        empty = dict(total=0, completed=0, attempted=0, passed=0, failed=0, unresolved=0,
                     pass_rate=None, mean_minutes=None, failures=[])
        self.assertEqual(metrics([], NOW), empty)
        for state in ('pending', 'ready', 'paused', 'rejected', 'cancelled', 'invalidated', 'expired'):
            with self.subTest(state=state):
                self.assertEqual(metrics([stored(state, '', '')], NOW), dict(empty, total=1))

    def test_attempts_partition_across_distinct_plans_including_partial_waves(self):
        runs = [stored('completed', 'pass', key=1),
                stored('failed', 'health_failed', '', key=2),
                stored('failed', 'pass', 'affected', key=3),
                stored('paused', 'pass', 'timeout', '', key=4),
                stored('cancelled', 'missing', key=5),
                stored('running', 'pass', '', key=6)]
        result = metrics(iter(runs), NOW)
        self.assertEqual(result, dict(total=6, completed=1, attempted=10, passed=4, failed=3,
                                     unresolved=3, pass_rate=40, mean_minutes=1, failures=[
                                         dict(label='业务健康检查失败', count=1),
                                         dict(label='模拟复测仍受影响', count=2)]))
        self.assertEqual(result, metrics(reversed(runs), NOW))
        unresolved = metrics([runs[3]], NOW)
        self.assertEqual(unresolved['pass_rate'], 33.3)
        self.assertEqual(unresolved['failures'], [])
        self.assertIsNone(unresolved['mean_minutes'])
        self.assertEqual(metrics([runs[4]], NOW)['pass_rate'], 0)

    def test_reconciliation_counts_each_item_once_even_in_the_same_second(self):
        for first in ('timeout', 'missing'):
            for final in ('pass', 'affected', 'health_failed'):
                with self.subTest(first=first, final=final):
                    paused = stored('paused', 'pass', first, interval=0)
                    passed = final == 'pass'
                    updated = stored('completed' if passed else 'failed', 'pass', (first, final), interval=0)
                    result = metrics([paused, updated, deepcopy(updated), paused], START)
                    self.assertEqual(result['total'], 1)
                    self.assertEqual(result['attempted'], 3)
                    self.assertEqual(result['unresolved'], 0)
                    self.assertEqual(result['passed'], 3 if passed else 1)
                    self.assertEqual(result['failed'], 0 if passed else 2)
                    self.assertEqual(result['mean_minutes'], 0 if passed else None)
                    self.assertIn('补证后', markdown(updated))

    def test_only_completed_plans_contribute_creation_to_final_round_time(self):
        runs = [stored('completed', 'pass', key=1, interval=30),
                stored('completed', 'pass', ('missing', 'pass'), key=2),
                stored('paused', 'pass', 'missing', key=3)]
        result = metrics(runs, NOW)
        self.assertEqual(result['completed'], 2)
        self.assertEqual(result['mean_minutes'], 1.75)
        self.assertEqual(metrics(runs[:2], NOW)['pass_rate'], 100)

    def test_bad_snapshot_keys_revisions_and_future_events(self):
        run = stored('completed', 'pass')
        self.assertRaises(AppError, metrics, [run], START + 59)
        for bad in (None, True, {}, ''):
            self.assertRaises(AppError, metrics, bad, NOW)
        for invalid in (None, {}, dict(run, id=ATTACK), dict(run, rev=True), dict(run, rev=0)):
            with self.subTest(invalid=invalid), self.assertRaises(AppError):
                metrics([invalid], NOW)
        self.assertRaises(AppError, metrics, [run, dict(run, state='paused')], NOW)


class ReportTests(unittest.TestCase):
    def test_report_uses_only_local_labels_and_derived_numbers(self):
        run = stored('failed', 'pass', ('timeout', 'affected'), '')
        run['plan']['items'].append(item(6, eligible=False, blockers=[ATTACK]))
        report = markdown(run)
        for phrase in ('仅模拟', '模拟范围', '预检 6 项，排除 1 项，纳入模拟 5 项', '阶段', '试点', '第 2 批', '第 3 批',
                       '模拟回执超时', '补证后模拟复测仍受影响', '模拟结论', '尚未尝试 2 项',
                       '已尝试 3 项', '通过 1 项', '失败 2 项', '复核重点', '回退', '未修改漏洞台账或工单'):
            self.assertIn(phrase, report)
        for private in (PRIVATE, run['id'], *run['plan']['eligible'], '192.0.2.45', 'CVE-2099-9000',
                        '1.2.3', '1.2.5', 'https://', '<script>', '已修复'):
            self.assertNotIn(private, report)
        run.update(name=ATTACK, priority=ATTACK, owner=ATTACK, reviewers=[ATTACK], job=ATTACK)
        run['plan'].update(digest=ATTACK, template=dict(rollback=ATTACK, acceptance=ATTACK))
        for row in run['plan']['items']:
            row.update(asset_id=ATTACK, cve=ATTACK, component=ATTACK, version=ATTACK, target=ATTACK,
                       evidence=ATTACK, source=ATTACK, warnings=[ATTACK])
        for wave in run['waves']:
            for result in wave['checks']:
                result.update(summary=ATTACK, rollback=ATTACK, reference=ATTACK)
                for check in result['checks']:
                    check.update(label=ATTACK, detail=ATTACK)
        self.assertEqual(markdown(run), report)
        self.assertNotIn(PRIVATE, json.dumps(metrics([run], NOW), ensure_ascii=False))

    def test_incomplete_and_stopped_reports_describe_only_observed_stages(self):
        cases = [('pending', '', '待审批'), ('expired', 'timeout', '窗口已结束'),
                 ('invalidated', 'missing', '已失效'), ('paused', 'timeout', '结果未知'),
                 ('cancelled', 'pass', '已取消'), ('failed', 'health_failed', '健康检查失败')]
        for state, pilot, expected in cases:
            with self.subTest(state=state):
                text = markdown(stored(state, pilot, ''))
                self.assertIn(expected, text)
                self.assertIn('待模拟', text)
                self.assertNotIn('模拟已完成', text)

    def assertInvalid(self, run):
        with self.assertRaises(AppError) as caught:
            markdown(run)
        self.assertNotIn(PRIVATE, str(caught.exception))
        self.assertRaises(AppError, metrics, [run], NOW)

    def test_refuse_injected_states_and_impossible_timestamps(self):
        base = stored('completed', 'pass', ('missing', 'pass'))
        for change in (dict(state=ATTACK), dict(state=[]), dict(state='running'),
                       dict(created=True), dict(starts=ATTACK), dict(ends=float(START + 500)),
                       dict(ends=START), dict(ends=base['ended']), dict(started=True),
                       dict(started=START - 1), dict(ended=base['ended'] + 1),
                       dict(updated=START - 1), dict(history=[dict(at=START + 20), dict(at=START)]),
                       dict(plan={}), dict(waves=[]), dict(waves=[None])):
            with self.subTest(change=change):
                self.assertInvalid(dict(base, **change))
        for change in (dict(number=True), dict(number=ATTACK), dict(state='failed'),
                       dict(state=ATTACK), dict(scenario=[]), dict(started=START - 1),
                       dict(started=START + 59), dict(finished=True), dict(finished=START + 501),
                       dict(vids=[]), dict(checks=[])):
            with self.subTest(change=change):
                run = deepcopy(base)
                run['waves'][1].update(change)
                self.assertInvalid(run)
        for change in (dict(at=True), dict(at=START), dict(scenario='pass'), dict(state=ATTACK),
                       dict(vid='f' * 32), dict(vid=[]), dict(state='passed'), dict(simulated=False)):
            with self.subTest(change=change):
                run = deepcopy(base)
                run['waves'][1]['checks'][0].update(change)
                self.assertInvalid(run)

    def test_refuse_missing_duplicate_and_out_of_order_evidence(self):
        for run in (stored('completed', 'pass', ('pass', 'pass')),
                    stored('completed', ('affected', 'pass')),
                    stored('paused', ('timeout', 'missing')),
                    stored('completed', 'missing', 'pass'),
                    stored('completed', '', 'pass'),
                    stored('completed', 'pass', ''),
                    stored('running', 'timeout', ''),
                    stored('failed', 'missing')):
            with self.subTest(state=run['state']):
                self.assertInvalid(run)
        run = stored('completed', 'pass', 'pass')
        batch = run['waves'][-1]
        batch['checks'][1] = batch['checks'][0]
        self.assertInvalid(run)
        batch['checks'].pop()
        self.assertInvalid(run)
        self.assertInvalid(stored('pending', 'pass', ''))
        run = stored('ready', '', '')
        run['waves'][0]['checks'].append(simulate(item(), 'pass', START))
        self.assertInvalid(run)

    def test_pass_requires_consistent_check_flags(self):
        for value in (False, None, 1, 'true'):
            with self.subTest(value=value):
                run = stored('completed', 'pass')
                run['waves'][0]['checks'][0]['checks'][-1]['ok'] = value
                self.assertInvalid(run)
        run = stored('completed', 'pass')
        run['waves'][0]['checks'][0]['checks'].pop()
        self.assertInvalid(run)
