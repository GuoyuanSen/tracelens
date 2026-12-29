"""Synthetic snapshots only. No ledger, connectors or execution."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens.change_tracking import advance, new_run
from tracelens.tdp import AppError


NOW = 1_800_000_000
OWNER = 'local'
SETTINGS = dict(name='业务观察', batch_size=2, rollback='错误率上升即停批', acceptance='业务方核实健康指标')
NOTE = dict(note='人工核对记录')
OK = dict(NOTE, health='ok')
REVERT = dict(note='已人工核实恢复记录', reference='BACK-001', confirm=True)


def plan(count=6):
    ids = ['%032x' % n for n in range(1, count + 1)]
    items = [dict(order_id=key, eligible=True, blockers=[], basis='合成依据') for key in reversed(ids)]
    return dict(items=items, eligible=ids, digest='b' * 64)


def start(count=6, **changes):
    return new_run(plan(count), OWNER, dict(SETTINGS, **changes), NOW)


def receipt(state='pass', at=NOW + 1, **extra):
    return dict(dict(state=state, reason='合成回执核对', observed=at, refs=['patch']), **extra)


def perform(run, action='review', body=OK, results=None, now=NOW + 10):
    if action == 'review' and results is None:
        wave = next(w for w in run['waves'] if w['state'] == 'watching')
        results = {key: receipt(at=now) for key in reversed(wave['orders'])}
    return advance(run, OWNER, action, body, results, now)


class ChangeTrackingTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.socket', 'sqlite3.connect', 'subprocess.Popen'):
            guard = patch(target, side_effect=AssertionError('不应触发外部调用'))
            guard.start()
            self.addCleanup(guard.stop)

    def assertConflict(self, run, action='review', body=OK, results=None, now=NOW + 30):
        before = deepcopy(run)
        with self.assertRaises(AppError) as error:
            advance(run, OWNER, action, body, results or {}, now)
        self.assertEqual(error.exception.status, 409)
        self.assertEqual(run, before)

    def assertTerminal(self, run, state):
        self.assertEqual(run['state'], state)
        self.assertEqual(run['rev'], len(run['history']))
        self.assertEqual(run['updated'], run['history'][-1]['at'])
        for action in ('review', 'pause', 'resume', 'cancel', 'revert'):
            self.assertConflict(run, action, dict(REVERT, health='ok'), now=run['updated'])

    def test_frozen_selection_and_single_pilot(self):
        source = plan()
        source['items'].append(dict(order_id='a' * 32, eligible=False, blockers=['无关联回执']))
        body = dict(SETTINGS, name='  合成观察  ', rollback='回退\n条件 ', acceptance=' 人工核对 ',
                    owner='other', state='completed', id='c' * 32, rev=15, waves=[], history=[])
        before = deepcopy((source, body))
        run = new_run(source, OWNER, body, NOW)
        self.assertEqual(before, (source, body))
        self.assertRegex(run['id'], '^[a-f0-9]{32}$')
        self.assertEqual((run['name'], run['rollback'], run['acceptance']), ('合成观察', '回退\n条件', '人工核对'))
        self.assertEqual((run['owner'], run['rev'], run['state']), (OWNER, 1, 'watching'))
        self.assertEqual((run['created'], run['updated'], run['history'][0]['action']), (NOW, NOW, 'create'))
        ids = source['eligible']
        for n, keys in enumerate((ids[:1], ids[1:3], ids[3:5], ids[5:]), 1):
            self.assertEqual(run['waves'][n-1], dict(number=n, orders=keys, results=[], finished=0,
                                                     state='watching' if n == 1 else 'waiting',
                                                     started=NOW if n == 1 else 0))
        source['items'][-1]['blockers'].clear()
        source['eligible'].clear()
        self.assertEqual(run['plan'], before[0])
        self.assertEqual(run['waves'][0]['orders'], before[0]['eligible'][:1])
        self.assertEqual(json.loads(json.dumps(run)), run)

    def test_selection_and_batch_limits(self):
        for count, size, expected in ((1, 10, [1]), (3, 1, [1, 1, 1]), (50, 10, [1, 10, 10, 10, 10, 9])):
            run = start(count, batch_size=size)
            self.assertEqual([len(w['orders']) for w in run['waves']], expected)
        for value in (False, True, 0, 11, '2', 2.0, [], None):
            self.assertRaises(AppError, start, batch_size=value)
        for source in (None, {}, plan(0), plan(51), dict(plan(), digest=' '), dict(plan(), eligible=[]),
                       dict(plan(), eligible=['A' * 32]), dict(plan(), eligible=plan()['eligible'][:-1])):
            self.assertRaises(AppError, new_run, source, OWNER, SETTINGS, NOW)
        for change in (dict(eligible=False), dict(eligible=1), dict(blockers=['不可观察']),
                       dict(order_id='A' * 32), dict(order_id=plan()['eligible'][0])):
            source = plan()
            source['items'][0].update(change)
            self.assertRaises(AppError, new_run, source, OWNER, SETTINGS, NOW)
        source = plan()
        source['eligible'][1] = source['eligible'][0]
        self.assertRaises(AppError, new_run, source, OWNER, SETTINGS, NOW)

    def test_required_settings_actor_and_unix_seconds(self):
        for field, limit in (('name', 80), ('rollback', 500), ('acceptance', 500)):
            for invalid in (None, [], 0, '', '  ', '\x00', 'x' * (limit + 1)):
                self.assertRaises(AppError, start, **{field: invalid})
        self.assertRaises(AppError, start, name='试\n点')
        for actor in ('', ' a', 'a\n', 0, None, {}):
            self.assertRaises(AppError, new_run, plan(), actor, SETTINGS, NOW)
            self.assertRaises(AppError, advance, start(), actor, 'pause', NOTE, {}, NOW)
        for at in (0, True, float(NOW), NOW * 1000, '0', None):
            self.assertRaises(AppError, new_run, plan(), OWNER, SETTINGS, at)
            self.assertRaises(AppError, perform, start(), 'pause', NOTE, now=at)
        self.assertConflict(start(), now=NOW - 1)
        self.assertConflict(perform(start()), now=NOW + 9)

    def test_exactly_one_wave_per_review_and_no_aliases(self):
        run = start()
        for n in range(4):
            before = deepcopy(run)
            at = NOW + n + 1
            updated = perform(run, now=at)
            self.assertEqual(run, before)
            self.assertIsNot(run['history'][0], updated['history'][0])
            self.assertIsNot(run['plan']['items'], updated['plan']['items'])
            self.assertEqual(updated['history'][:-1], run['history'])
            self.assertEqual(updated['rev'], run['rev'] + 1)
            self.assertEqual(updated['id'], run['id'])
            self.assertEqual(updated['state'], 'completed' if n == 3 else 'watching')
            wave = updated['waves'][n]
            self.assertEqual((wave['state'], wave['started'], wave['finished']), ('passed', at - 1, at))
            self.assertEqual([row['order_id'] for row in wave['results']], wave['orders'])
            self.assertEqual(updated['waves'][:n], run['waves'][:n])
            if n < 3:
                active = updated['waves'][n + 1]
                self.assertEqual((active['state'], active['started'], active['results']), ('watching', at, []))
                self.assertEqual(updated['waves'][n + 2:], run['waves'][n + 2:])
            run = updated
        self.assertTerminal(run, 'completed')
        self.assertTerminal(perform(start(1)), 'completed')

    def test_absent_stale_or_unconfirmed_evidence_does_not_pass(self):
        run = start()
        key = run['plan']['eligible'][0]
        for result, health in ((None, 'ok'), (receipt('wait'), 'ok'), (receipt(at=NOW - 1), 'ok'),
                               (receipt(at=NOW), 'ok'), (receipt(refs=[]), 'ok'), (receipt(), 'unknown')):
            with self.subTest(result=result, health=health):
                body = dict(NOTE, health=health, results={key: receipt()}, state='completed', wave=3)
                updated = perform(run, body=body, results={} if result is None else {key: result})
                wave = updated['waves'][0]
                self.assertEqual((updated['state'], wave['state'], wave['finished']), ('paused', 'held', 0))
                self.assertEqual(wave['results'][0]['state'], 'pass' if health == 'unknown' else 'wait')
                self.assertEqual(updated['waves'][1:], run['waves'][1:])
                self.assertEqual(updated['history'][-1]['health'], health)
                self.assertConflict(updated)
                resumed = perform(updated, 'resume', NOTE)
                self.assertEqual(resumed['waves'][0]['started'], NOW)
                self.assertEqual(resumed['waves'][0]['results'], wave['results'])
                self.assertEqual(perform(resumed, now=NOW + 11)['waves'][1]['started'], NOW + 11)

    def test_partial_successes_cannot_be_combined_across_reviews(self):
        run = perform(start(3))
        keys = run['waves'][1]['orders']
        for key in keys:
            paused = perform(run, results={key: receipt(at=NOW + 11)}, now=NOW + 11)
            self.assertEqual(paused['state'], 'paused')
            run = perform(paused, 'resume', NOTE, now=NOW + 11)
        checks = run['waves'][1]['results']
        self.assertEqual([r['order_id'] for r in checks], keys * 2)
        self.assertEqual([r['state'] for r in checks], ['pass', 'wait', 'wait', 'pass'])
        complete = perform(run, now=NOW + 11)
        self.assertTerminal(complete, 'completed')
        self.assertEqual(complete['waves'][1]['results'][:4], checks)
        self.assertEqual(complete['waves'][1]['started'], NOW + 10)
        self.assertEqual([h['action'] for h in complete['history']],
                         ['create', 'review', 'review', 'resume', 'review', 'resume', 'review'])

    def test_failure_overrides_wait_and_blocks_all_but_revert(self):
        run = perform(start())
        first, second = run['waves'][1]['orders']
        for health, results in (('bad', {}), ('bad', {k: receipt(at=NOW + 11) for k in (first, second)}),
                                ('unknown', {second: receipt('stop', NOW + 11)}),
                                ('ok', {first: receipt(at=NOW + 11), second: receipt('stop', 0, refs=[])})):
            with self.subTest(health=health, results=results):
                stopped = perform(run, body=dict(NOTE, health=health), results=results, now=NOW + 11)
                self.assertEqual(stopped['state'], 'rollback')
                self.assertEqual([w['state'] for w in stopped['waves']], ['passed', 'failed', 'waiting', 'waiting'])
                self.assertEqual(stopped['waves'][1]['finished'], NOW + 11)
                self.assertEqual(stopped['history'][-1]['health'], health)
                self.assertEqual(stopped['waves'][2:], run['waves'][2:])
                for action in ('pause', 'resume', 'cancel', 'review'):
                    self.assertConflict(stopped, action)

    def test_revert_requires_separate_explicit_manual_record(self):
        run = start()
        self.assertConflict(run, 'revert', REVERT)
        failed = perform(run, body=dict(REVERT, health='bad'))
        self.assertNotIn('reference', failed['history'][-1])
        before = deepcopy(failed)
        for invalid in (None, False, 1, 'true', [], {}):
            self.assertRaises(AppError, perform, failed, 'revert', dict(REVERT, confirm=invalid))
        for value in (None, ' ', '--', '未知', {}, '号\n码', 'x' * 257):
            self.assertRaises(AppError, perform, failed, 'revert', dict(REVERT, reference=value))
        self.assertRaises(AppError, perform, failed, 'revert', dict(REVERT, note=' '))
        done = advance(failed, 'reviewer', 'revert', REVERT, {}, NOW + 20)
        self.assertTerminal(done, 'reverted')
        self.assertEqual(failed, before)
        self.assertEqual(done['waves'][0]['state'], 'reverted')
        self.assertEqual(done['waves'][0]['results'], failed['waves'][0]['results'])
        self.assertEqual(done['waves'][1:], failed['waves'][1:])
        self.assertEqual(done['history'][:-1], failed['history'])
        self.assertEqual(done['history'][-1], dict(REVERT, action='revert', at=NOW + 20, wave=1,
                                                   actor='reviewer', state='reverted'))

    def test_manual_pause_resume_and_cancel(self):
        for run in (start(), perform(start())):
            paused = perform(run, 'pause', NOTE)
            self.assertEqual(paused['state'], 'paused')
            self.assertConflict(paused)
            self.assertConflict(paused, 'pause')
            self.assertConflict(paused, 'revert', REVERT)
            self.assertConflict(run, 'resume')
            resumed = perform(paused, 'resume', NOTE, now=NOW + 20)
            self.assertEqual(resumed['state'], 'watching')
            self.assertEqual(resumed['waves'], run['waves'])
            self.assertEqual(resumed['rev'], run['rev'] + 2)
            for active in (run, paused):
                cancelled = perform(active, 'cancel', NOTE)
                self.assertTerminal(cancelled, 'cancelled')
                self.assertEqual(cancelled['waves'][-1], run['waves'][-1])

    def test_receipts_are_projected_and_copied(self):
        run = start(1)
        key = run['plan']['eligible'][0]
        evidence = {key: receipt(ref='private', payload={'text': 'private'}, health='bad', at=NOW + 1)}
        body = dict(OK, note='  已核对  ', owner='other', actor='other', reference='private')
        before = deepcopy((body, evidence))
        updated = perform(run, body=body, results=evidence)
        self.assertEqual((body, evidence), before)
        self.assertNotIn('private', json.dumps(updated))
        evidence[key]['refs'].clear()
        self.assertEqual(updated['waves'][0]['results'], [dict(receipt(), order_id=key, health='ok', at=NOW + 10)])
        self.assertEqual(updated['history'][-1]['note'], '已核对')
        self.assertEqual(updated['history'][-1]['actor'], OWNER)

    def test_malformed_simulated_and_out_of_scope_receipts_are_rejected(self):
        run = start()
        key, later = run['plan']['eligible'][:2]
        self.assertConflict(run, results={key: receipt(), later: receipt()})
        for wrong in (receipt(order_id=later), receipt(simulated=True), receipt(scenario='pass'),
                      receipt(state='passed'), receipt(at=NOW + 31), receipt(at=True), receipt(refs=['']),
                      receipt(refs='patch'), receipt(refs=[{}]), {}, 'pass'):
            with self.subTest(result=wrong):
                self.assertConflict(run, results={key: wrong})
        for invalid in (None, [], 1, 'pass'):
            self.assertRaises(AppError, advance, run, OWNER, 'review', OK, invalid, NOW + 1)

    def test_action_and_note_validation(self):
        run = start()
        paused = perform(run, 'pause', NOTE)
        for action in ('skip', 'step', 'create', '', [], None):
            self.assertRaises(AppError, perform, run, action, NOTE)
        for args in ((run, 'pause'), (paused, 'resume'), (run, 'review'), (paused, 'cancel')):
            for note in (None, {}, 1, '', ' \n\t', '\x00', 'a' * 501):
                self.assertRaises(AppError, perform, *args, dict(OK, note=note))
        for health in (None, {}, [], 0, True, 'pass', 'ok ', 'OK'):
            self.assertRaises(AppError, perform, run, body=dict(NOTE, health=health))
        self.assertRaises(AppError, perform, run, body=[])

    def test_inconsistent_snapshots_cannot_skip_a_wave_or_overwrite_history(self):
        run = perform(start())
        for wrong in (dict(run, rev=True), dict(run, rev=1), dict(run, history=[]),
                      dict(run, updated=NOW + 12), dict(run, waves=run['waves'][1:])):
            self.assertConflict(wrong)
        for n, changes in ((0, dict(state='waiting')), (0, dict(results=[])), (0, dict(health='unknown')),
                           (1, dict(number=3)), (1, dict(orders=[])),
                           (1, dict(started=NOW)), (1, dict(finished=NOW + 1)), (1, dict(results={})),
                           (2, dict(state='watching')), (2, dict(results=[receipt()]))):
            wrong = deepcopy(run)
            wrong['waves'][n].update(changes)
            self.assertConflict(wrong)
        for change in (dict(observed=NOW), dict(simulated=True), dict(state='wait'), dict(health='bad')):
            wrong = deepcopy(run)
            wrong['waves'][0]['results'][0].update(change)
            self.assertConflict(wrong)
