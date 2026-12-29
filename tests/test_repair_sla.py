"""Offline SLA checks with synthetic orders and a caller-supplied clock."""
from copy import deepcopy
from datetime import datetime
import unittest

from tracelens import repair_sla as sla
from tracelens.tdp import AppError


START = 1735689600
DUE = START + 600
WARNING = DUE - 120


def order(state='assigned', minutes=10, **fields):
    return {
        'state': state, 'created': START, 'due': START + minutes * 60, 'minutes': minutes,
        'closed': 0, 'notified': [], **fields}


class DurationTests(unittest.TestCase):
    def test_priority_defaults_and_overrides(self):
        expected = {'P1': 1440, 'P2': 4320, 'P3': 10080, 'P4': 43200}
        self.assertEqual(sla.DEFAULTS, expected)
        for priority, minutes in expected.items():
            self.assertEqual(sla.minutes_for(priority), minutes)
            self.assertEqual(sla.minutes_for(priority, None), minutes)
            for custom in (1, 37, 43200):
                self.assertEqual(sla.minutes_for(priority, custom), custom)
        self.assertEqual(sla.DEFAULTS, expected)

    def test_reject_invalid_priority_and_non_integer_or_out_of_range_minutes(self):
        for priority in ('', 'P0', 'P5', 'p1', None, True, ['P1'], {}):
            with self.subTest(priority=priority), self.assertRaises(AppError):
                sla.minutes_for(priority, 10)
        for value in (0, -1, 43201, True, False, 1.0, 1.5, '1', '', [], {}):
            with self.subTest(minutes=value), self.assertRaises(AppError):
                sla.minutes_for('P1', value)


class ClockTests(unittest.TestCase):
    def test_one_minute_to_the_second(self):
        item = order(minutes=1)
        for seconds, stage in [(0, 'normal'), (47, 'normal'), (48, 'warning'),
                               (59, 'warning'), (60, 'overdue'), (61, 'overdue')]:
            with self.subTest(seconds=seconds):
                self.assertEqual(sla.describe(item, START + seconds), {
                    'state': stage, 'remaining': 60 - seconds,
                    'warning_at': START + 48, 'elapsed': seconds})

    def test_warning_window_caps_at_one_day(self):
        for minutes, window in [(1440, 17280), (7199, 86388), (7200, 86400),
                                (7201, 86400), (10080, 86400), (43200, 86400)]:
            item = order(minutes=minutes)
            at = item['due'] - window
            with self.subTest(minutes=minutes):
                self.assertEqual(sla.describe(item, at - 1)['state'], 'normal')
                self.assertEqual(sla.describe(item, at)['warning_at'], at)
                self.assertEqual(sla.due_notice(item, at), 'warning')

    def test_elapsed_across_offset_change_and_reassignment(self):
        start = int(datetime.fromisoformat('2025-03-09T01:55:00-05:00').timestamp())
        later = int(datetime.fromisoformat('2025-03-09T03:04:00-04:00').timestamp())
        item = order(created=start, due=start + 600, round=1, assignee='a')
        before = sla.describe(item, later)
        item.update(round=2, assignee='b', updated=later, performed=later - 1)
        self.assertEqual(sla.describe(item, later), before)
        self.assertEqual(before, dict(state='warning', remaining=60, elapsed=540, warning_at=start + 480))

    def test_only_review_closes_the_clock(self):
        item = order('verified', performed=START + 1, verification={'state': 'verified'})
        self.assertEqual(sla.describe(item, DUE + 1)['state'], 'overdue')
        for delta, outcome in [(-1, 'met'), (0, 'met'), (1, 'missed')]:
            item.update(state='closed', closed=DUE + delta)
            with self.subTest(delta=delta):
                self.assertEqual(sla.describe(item, DUE + 86400), {
                    'state': outcome, 'remaining': -delta,
                    'warning_at': WARNING, 'elapsed': 600 + delta})
                self.assertIsNone(sla.due_notice(item, DUE + 86400))

    def test_invalid_clock_or_state_cannot_count_as_met(self):
        for item in (None, order(created=True), order(due=START), order(due=float(DUE)),
                     order('closed'), order('closed', closed=START - 1),
                     order('closed', closed=True), order('unknown')):
            with self.subTest(item=item), self.assertRaises(AppError):
                sla.describe(item, DUE)
        with self.assertRaises(AppError):
            sla.describe(order(), float(DUE))


class DashboardTests(unittest.TestCase):
    def test_counts_overlap_only_within_open_orders(self):
        items = [order(minutes=30), order('submitted', minutes=12), order('verified'),
                 order('failed', minutes=5), order('inconclusive', minutes=11),
                 order('closed', closed=START + 1), order('closed', closed=DUE),
                 order('closed', minutes=5, closed=DUE - 1), order('cancelled', minutes=5)]
        self.assertEqual(sla.summary(iter(items), DUE), {
            'total': 9, 'active': 5, 'warning': 2, 'overdue': 2, 'awaiting': 4,
            'closed': 3, 'met': 2, 'missed': 1, 'cancelled': 1, 'rate': 66.7})

    def test_no_closures_and_rate_extremes(self):
        empty = sla.summary([], DUE)
        self.assertIsNone(empty.pop('rate'))
        self.assertFalse(any(empty.values()))
        items = [order(), order('cancelled', closed=DUE)]
        self.assertIsNone(sla.summary(items, DUE + 1)['rate'])
        for closed, rate in [(DUE + 1, 0.0), (DUE, 100.0)]:
            result = sla.summary(items + [order('closed', closed=closed)], DUE + 1)
            self.assertEqual(result['rate'], rate)

    def test_notice_without_delivery_history_and_invalid_history(self):
        item = order()
        del item['notified']
        self.assertEqual(sla.due_notice(item, WARNING), 'warning')
        with self.assertRaises(AppError):
            sla.due_notice(order(notified='warning'), WARNING)

    def test_notices_use_current_time_and_caller_recorded_delivery(self):
        item = order('submitted', sla={'state': 'normal'})
        original = deepcopy(item)
        self.assertIsNone(sla.due_notice(item, WARNING - 1))
        self.assertEqual(sla.due_notice(item, WARNING), 'warning')
        self.assertEqual(sla.due_notice(item, DUE), 'overdue')
        sla.summary([item], DUE)
        self.assertEqual(item, original)
        item['notified'].append('warning')
        item.update(round=2, state='assigned', assignee='b')
        self.assertIsNone(sla.due_notice(item, DUE - 1))
        self.assertEqual(sla.due_notice(item, DUE), 'overdue')
        item['notified'].append('overdue')
        self.assertIsNone(sla.due_notice(item, DUE + 1))

    def test_no_backfill_or_cancelled_notices(self):
        item = order(notified=['overdue'])
        self.assertIsNone(sla.due_notice(item, DUE + 1))
        self.assertIsNone(sla.due_notice(item, WARNING))
        for ended in (0, START + 1):
            cancelled = order('cancelled', closed=ended)
            self.assertEqual(sla.describe(cancelled, DUE)['state'], 'excluded')
            self.assertIsNone(sla.due_notice(cancelled, WARNING))
            self.assertIsNone(sla.due_notice(cancelled, DUE))
