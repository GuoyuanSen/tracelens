"""Synthetic change observations only. No service, external call or stored data."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens.change_metrics import markdown, metrics
from tracelens.tdp import AppError


START = 1_800_000_000
NOW = START + 1800
PRIVATE = 'synthetic-private'
INJECTION = PRIVATE + '\n![x](https://example.invalid/) | <script>alert(1)</script>'
PASS = ('ok', 'pass')
WAIT = ('ok', 'wait')
STOP = ('ok', 'stop')


def stored(state, *rounds, key=1, first=1, pilot=False, waiting=0, interval=60, same_second=False):
    """Optional passed pilot, then a batch with explicit review rounds and unstarted orders."""
    size = len(rounds[-1]) - 1 if rounds else 1
    orders = ['%032x' % i for i in range(first, first + int(pilot) + size + waiting)]
    items = [dict(order_id=k, eligible=True, blockers=[], asset_id=PRIVATE, cve='CVE-2099-9000',
                  target='1.2.3', component=PRIVATE) for k in orders]
    items.append(dict(order_id='f' * 32, eligible=False, blockers=[INJECTION]))
    plan = dict(eligible=orders, items=items, digest='a' * 64)
    groups = [orders[:1]] + [orders[i:i + size] for i in range(1, len(orders), size)]
    waves = [dict(number=i, orders=group, state='waiting', started=0, finished=0, results=[])
             for i, group in enumerate(groups, 1)]
    at = START
    history = []

    def event(action, status, **extra):
        history.append(dict(at=at, actor=PRIVATE, action=action, note=INJECTION, state=status, **extra))

    def review(wave, row, status):
        health, *values = row
        wave['health'] = health
        for order_id, value in zip(wave['orders'], values):
            wave['results'].append(dict(order_id=order_id, at=at, health=health, state=value, reason=INJECTION,
                                        observed=0 if value == 'wait' else at, refs=[PRIVATE]))
        event('review', status, health=health, wave=wave['number'])

    event('create', 'watching')
    if pilot:
        at += interval
        waves[0].update(state='passed', started=START, finished=at)
        review(waves[0], PASS, 'watching')
    wave = waves[int(pilot)]
    phase = dict(watching='watching', paused='held', completed='passed',
                 rollback='failed', cancelled='held', reverted='reverted')[state]
    wave.update(started=at, state=phase)
    for index, row in enumerate(rounds):
        if index:
            event('resume', 'watching')
        if not index or not same_second:
            at += interval
        status = dict(completed='completed', reverted='rollback', rollback='rollback').get(state, 'paused')
        review(wave, row, status if index == len(rounds) - 1 else 'paused')
    if state == 'paused' and not rounds:
        event('pause', state)
    if state == 'watching' and rounds:
        event('resume', state)
    if state in ('reverted', 'cancelled'):
        at += interval
        if state == 'reverted':
            event('revert', state, confirm=True, reference=INJECTION)
        else:
            event('cancel', state)
    if state not in ('paused', 'watching'):
        wave['finished'] = at
    return dict(id='%032x' % (key + 1000), rev=len(history), plan=plan, owner=PRIVATE, name=INJECTION,
                batch_size=size, rollback=INJECTION, acceptance=INJECTION, created=START, updated=at,
                state=state, waves=waves, history=history)


class MetricTests(unittest.TestCase):
    def test_no_review_is_not_a_zero_pass_rate(self):
        empty = dict(total=0, completed=0, reverted=0, held=0, rollback=0, cancelled=0, reviewed=0,
                     passed=0, failed=0, unresolved=0, pass_rate=None, mean_minutes=None, failures=[])
        self.assertEqual(metrics([], NOW), empty)
        runs = [stored('watching', waiting=2), stored('paused', key=2), stored('cancelled', key=3)]
        self.assertEqual(metrics(runs, NOW), dict(empty, total=3, held=1, cancelled=1))

    def test_plan_counts_are_distinct_from_reviewed_orders_and_completion_time(self):
        runs = [stored('completed', PASS, interval=30),
                stored('completed', WAIT, PASS, key=2, first=2, pilot=True),
                stored('rollback', ('bad', 'stop', 'pass'), key=3, first=4, pilot=True, waiting=2),
                stored('reverted', STOP, key=4, first=9),
                stored('paused', WAIT, key=5, first=10),
                stored('cancelled', ('unknown', 'pass'), key=6, first=11)]
        result = metrics(iter(runs), NOW)
        self.assertEqual(result, dict(total=6, completed=2, reverted=1, held=2, rollback=1, cancelled=1,
                                     reviewed=9, passed=4, failed=3, unresolved=2, pass_rate=44.4,
                                     mean_minutes=1.75, failures=[dict(label='工单或回执核对未通过', count=2),
                                                                 dict(label='业务健康异常', count=1)]))
        self.assertEqual(metrics(reversed(runs), NOW), result)

    def test_only_whole_batches_with_business_confirmation_pass(self):
        for state, row in [('paused', WAIT), ('paused', ('unknown', 'pass')), ('watching', WAIT),
                           ('cancelled', WAIT), ('rollback', ('bad', 'pass')), ('reverted', STOP)]:
            with self.subTest(state=state, row=row):
                result = metrics([stored(state, row)], NOW)
                self.assertEqual((result['reviewed'], result['passed'], result['pass_rate']), (1, 0, 0))
                self.assertIsNone(result['mean_minutes'])
                self.assertEqual(result['failed'], int(state in ('rollback', 'reverted')))
        for state, other in [('paused', 'wait'), ('rollback', 'stop')]:
            result = metrics([stored(state, ('ok', 'pass', other), pilot=True, waiting=2)], NOW)
            self.assertEqual((result['reviewed'], result['passed'], result['pass_rate']), (3, 1, 33.3))
            self.assertEqual(result['unresolved'], 2 if other == 'wait' else 1)

    def test_revision_and_same_second_rechecks_count_only_the_last_full_round(self):
        held = stored('paused', ('ok', 'pass', 'wait'), pilot=True)
        final = stored('completed', ('ok', 'pass', 'wait'), ('ok', 'wait', 'pass'),
                       ('ok', 'pass', 'pass'), pilot=True, same_second=True)
        result = metrics([held, final, deepcopy(final), held], NOW)
        self.assertEqual((result['total'], result['completed'], result['held']), (1, 1, 0))
        self.assertEqual((result['reviewed'], result['passed'], result['pass_rate']), (3, 3, 100))
        self.assertEqual(result['mean_minutes'], 2)
        self.assertIn('业务健康未确认暂停 2 次', markdown(final))
        with self.assertRaises(AppError) as caught:
            metrics([final, dict(final, name=PRIVATE)], NOW)
        self.assertEqual(caught.exception.status, 409)
        # Conflicting obsolete copies cannot affect the selected newer snapshot.
        obsolete = dict(held, name=PRIVATE)
        for runs in ([held, obsolete, final], [final, held, obsolete]):
            self.assertEqual(metrics(runs, NOW), result)

    def test_same_order_across_plans_uses_review_time_not_later_revert_or_input_order(self):
        failed = stored('reverted', STOP)
        passed = stored('completed', PASS, interval=90, key=2)
        idle = stored('watching', key=3)
        for runs in ([failed, idle, passed], [passed, idle, failed]):
            result = metrics(runs, NOW)
            self.assertEqual((result['total'], result['reviewed'], result['passed']), (3, 1, 1))
            self.assertEqual(result['failures'], [])
        tied = stored('completed', PASS, key=4)
        self.assertEqual(metrics([failed, tied], NOW), metrics([tied, failed], NOW))
        self.assertEqual(metrics([failed, tied], NOW)['failed'], 1)

    def test_reject_invalid_or_future_inputs(self):
        run = stored('completed', PASS)
        for stamp in (True, 0, -1, None, NOW * 1000, str(NOW), float(NOW), START):
            self.assertRaises(AppError, metrics, [run], stamp)
        for invalid in (None, {}, True, '', [None], [dict(run, id=PRIVATE)], [dict(run, rev=True)]):
            self.assertRaises(AppError, metrics, invalid, NOW)


class ReportTests(unittest.TestCase):
    def test_report_distinguishes_holds_manual_confirmation_and_unstarted_orders(self):
        cases = [('watching', (), '观察中'), ('paused', (), '人工暂停 1 次'),
                 ('paused', (('unknown', 'pass'),), '未确认'), ('cancelled', (WAIT,), '取消观察不能证明已回退'),
                 ('rollback', (('bad', 'pass'),), '尚无回退确认记录'), ('reverted', (STOP,), '已记录人工回退核对'),
                 ('completed', (PASS,), '观察已完成')]
        for state, rounds, phrase in cases:
            with self.subTest(state=state):
                report = markdown(stored(state, *rounds))
                for text in ('变更观察报告（脱敏）', '分批结果', '试点', '停批与回退', '复盘建议',
                             '系统不执行变更或回退', '不能替代独立复测', phrase):
                    self.assertIn(text, report)
        report = markdown(stored('reverted', ('bad', 'stop', 'pass'), pilot=True, waiting=2))
        for text in ('共 3 批，纳入 5 张工单', '已复核 3 张，其中 1 张所在批次已通过。另有 2 张尚未复核',
                     '第 2 批因工单或回执核对未通过、业务健康异常停批', '第 3 批 | 2 | 未开始 | 未复核'):
            self.assertIn(text, report)

    def test_both_outputs_exclude_narrative_ids_and_private_data(self):
        run = stored('reverted', ('bad', 'pass', 'stop'), pilot=True)
        report = markdown(run)
        result = metrics([run], NOW)
        for secret in (PRIVATE, run['id'], *run['plan']['eligible'], run['plan']['digest'], 'CVE-2099-9000',
                       '1.2.3', 'https://', '<script>', str(START), '已修复'):
            self.assertNotIn(secret, report + json.dumps(result, ensure_ascii=False))
        run.update(owner=INJECTION, scope=INJECTION, name=PRIVATE, rollback=PRIVATE, acceptance=PRIVATE)
        for item in run['plan']['items']:
            item.update(asset_id=INJECTION, target=INJECTION, owner=INJECTION, basis=INJECTION)
        for event in run['history']:
            event.update(actor=INJECTION, note=PRIVATE, reference=PRIVATE)
        for wave in run['waves']:
            for check in wave['results']:
                check.update(reason=PRIVATE, refs=[INJECTION])
        self.assertEqual(report, markdown(run))
        self.assertEqual(result, metrics([run], NOW))

    def test_pure_offline_and_deterministic(self):
        run = stored('completed', WAIT, PASS)
        before = deepcopy(run)
        with patch('socket.socket', side_effect=AssertionError('network')), \
                patch('subprocess.Popen', side_effect=AssertionError('process')), \
                patch('sqlite3.connect', side_effect=AssertionError('database')), \
                patch('time.time', side_effect=AssertionError('clock')):
            self.assertEqual(markdown(run), markdown(run))
            self.assertEqual(metrics([run], NOW), metrics([run], NOW))
        self.assertEqual(run, before)


class InvalidSnapshotTests(unittest.TestCase):
    def assertInvalid(self, run):
        for fn, args in ((markdown, (run,)), (metrics, ([run], NOW))):
            with self.assertRaises(AppError) as error:
                fn(*args)
            self.assertNotIn(PRIVATE, str(error.exception))

    def test_invalid_scope_timeline_or_lifecycle_is_not_reportable(self):
        base = stored('completed', ('ok', 'pass', 'pass'), pilot=True)
        for change in (dict(id='A' * 32), dict(rev=0), dict(state=INJECTION), dict(state=[]),
                       dict(created=True), dict(updated=START), dict(batch_size=False), dict(plan={}),
                       dict(waves=[]), dict(waves=[None, None]), dict(history=[])):
            with self.subTest(change=change):
                self.assertInvalid(dict(base, **change))
        for change in (dict(number=True), dict(number=INJECTION), dict(state=INJECTION), dict(state='waiting'),
                       dict(started=START), dict(finished=START), dict(orders=[]), dict(health='unknown'),
                       dict(results=[]), dict(results=None)):
            with self.subTest(change=change):
                run = deepcopy(base)
                run['waves'][1].update(change)
                self.assertInvalid(run)
        run = deepcopy(base)
        run['plan']['eligible'][1] = run['plan']['eligible'][0]
        self.assertInvalid(run)
        run = deepcopy(base)
        run['history'][0]['at'] = run['updated']
        self.assertInvalid(run)
        run = stored('paused', WAIT, waiting=1)
        run['waves'][1]['results'] = run['waves'][0]['results']
        self.assertInvalid(run)

    def test_no_partial_duplicate_foreign_or_simulated_records(self):
        base = stored('completed', ('ok', 'pass', 'pass'), pilot=True)
        for change in (dict(order_id='f' * 32), dict(health='bad'), dict(health=[]), dict(state='wait'),
                       dict(state=INJECTION), dict(state='stop'), dict(simulated=True), dict(scenario='pass'),
                       dict(refs=[]), dict(refs=['']), dict(observed=START), dict(observed=START + 60),
                       dict(observed=NOW), dict(at=NOW), dict(at=START + 119), dict(at=True)):
            with self.subTest(change=change):
                run = deepcopy(base)
                run['waves'][1]['results'][0].update(change)
                self.assertInvalid(run)
        run = deepcopy(base)
        checks = run['waves'][1]['results']
        checks[0] = checks[1]
        self.assertInvalid(run)
        checks.pop()
        self.assertInvalid(run)
        missing = stored('completed', WAIT, PASS)
        missing['waves'][0]['results'].pop(0)
        self.assertInvalid(missing)
        self.assertInvalid(stored('completed', PASS, PASS))
        self.assertInvalid(stored('completed', STOP, PASS))

    def test_cannot_infer_business_acceptance_or_a_verified_reversion(self):
        for failed in (stored('completed', ('unknown', 'pass')), stored('completed', ('bad', 'pass')),
                       stored('rollback', WAIT), stored('paused', STOP), stored('reverted', PASS)):
            self.assertInvalid(failed)
        for change in (dict(confirm=1), dict(reference='  '), dict(action='cancel'), dict(note=None)):
            run = stored('reverted', STOP)
            run['history'][-1].update(change)
            self.assertInvalid(run)
