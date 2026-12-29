"""Synthetic state transitions only. No Desk, ledger or external systems."""
from copy import deepcopy
import json
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tracelens.rollout import advance, new_run, sync
from tracelens.tdp import AppError


NOW = 1_800_000_000
END = NOW + 3600
OWNER = 'local'
APPROVED = dict(state='approved', at=NOW + 1, actor=OWNER, note='仅同意模拟')
PASS = dict(scenario='pass')
NOTE = dict(note='人工核实')


def plan(count=6, size=2):
    ids = ['%032x' % n for n in range(1, count + 1)]
    items = [dict(vid=vid, rev=1, eligible=True, blockers=[], priority='P2', version='1.0', target='1.1',
                  plan=dict(rollback='复核回退预案')) for vid in reversed(ids)]
    template = dict(name='合成模板', batch_size=size, precheck='预检', rollback='回退', acceptance='验收')
    return dict(items=items, eligible=ids, priority='P2', digest='a' * 64, template=template)


def body(**changes):
    return dict(dict(name='合成演练', starts=NOW - 60, ends=END, reviewers=[OWNER]), **changes)


def pending(count=6, size=2, **changes):
    run = new_run(plan(count, size), OWNER, NOW, body(**changes))
    run['job'] = 'b' * 32
    return run


def ready(*args, **kwargs):
    return sync(pending(*args, **kwargs), APPROVED, NOW + 1)


def perform(run, action='step', values=PASS, now=NOW + 10):
    return advance(run, action, values, OWNER, now)


def simulate(item, scenario, now):
    state = 'passed' if scenario == 'pass' else scenario
    return dict(vid=item['vid'], scenario=scenario, at=now, state=state, summary='合成结果',
                checks=[dict(label='合成检查', ok=None, detail='模拟')], rollback='合成预案')


class RolloutTests(unittest.TestCase):
    def setUp(self):
        self.simulate = Mock(side_effect=simulate)
        outcomes = SimpleNamespace(simulate=self.simulate)
        mock = patch.dict(sys.modules, {'tracelens.fix_outcomes': outcomes})
        mock.start()
        self.addCleanup(mock.stop)

    def assertConflict(self, run, action='step', values=PASS, now=NOW + 20):
        before = deepcopy(run)
        with self.assertRaises(AppError) as error:
            perform(run, action, values, now)
        self.assertEqual(error.exception.status, 409)
        self.assertEqual(run, before)

    def assertTerminal(self, run, state):
        self.assertEqual(run['state'], state)
        self.assertEqual(run['ended'], run['history'][-1]['at'])
        self.assertEqual(run['rev'], len(run['history']))
        self.assertEqual(sync(run, APPROVED, run['ended']), run)
        for decision in (APPROVED, dict(state='pending'), dict(state='invalidated')):
            result = sync(run, decision, END + 1, stale=True)
            self.assertEqual(result, run)
            self.assertIsNot(result['waves'], run['waves'])
        for action in ('step', 'reconcile', 'pause', 'resume', 'cancel'):
            self.assertConflict(run, action, dict(NOTE, **PASS))

    def test_snapshot_uses_only_eligible_ids_in_planner_order(self):
        source = plan()
        source['items'].insert(0, dict(vid='f' * 32, eligible=False, blockers=['待核实']))
        values = body(name='  试点  ', state='completed', priority='P4', waves=[], rev=99, job='bad')
        before = deepcopy((source, values))
        run = new_run(source, OWNER, NOW, values)
        self.assertEqual((source, values), before)
        self.assertRegex(run['id'], '^[a-f0-9]{32}$')
        self.assertEqual((run['state'], run['priority'], run['job'], run['rev']), ('pending', 'P2', '', 1))
        self.assertEqual((run['name'], run['owner'], run['created']), ('试点', OWNER, NOW))
        self.assertEqual(run['history'][0]['action'], 'create')
        self.assertIn('模拟', run['history'][0]['note'])
        ids = source['eligible']
        for n, group in enumerate([ids[:1], ids[1:3], ids[3:5], ids[5:]], 1):
            self.assertEqual(run['waves'][n - 1], dict(number=n, vids=group, state='waiting', started=0,
                                                        finished=0, scenario='', checks=[]))
        self.assertEqual(json.loads(json.dumps(run)), run)
        source['items'][-1]['plan'].clear()
        source['eligible'].clear()
        values['reviewers'].clear()
        self.assertEqual(run['plan'], before[0])
        self.assertEqual(run['reviewers'], [OWNER])
        self.assertEqual(run['waves'][0]['vids'], before[0]['eligible'][:1])
        self.simulate.assert_not_called()

    def test_singleton_and_batch_limits(self):
        for count, size, lengths in ((1, 1, [1]), (3, 1, [1, 1, 1]), (50, 10, [1, 10, 10, 10, 10, 9])):
            run = pending(count, size)
            self.assertEqual([len(w['vids']) for w in run['waves']], lengths)
        for source in (plan(0), plan(51), plan(size=0), plan(size=True), plan(size=11), plan(size=2.0),
                       dict(plan(), eligible=[]), dict(plan(), digest='bad'), dict(plan(), priority='pending')):
            self.assertRaises(AppError, new_run, source, OWNER, NOW, body())
        for change in (dict(eligible=False), dict(eligible=1), dict(blockers=['禁止派发']),
                       dict(vid='A' * 32), dict(vid='1'.zfill(32))):
            source = plan()
            source['items'][0].update(change)
            self.assertRaises(AppError, new_run, source, OWNER, NOW, body())
        source = plan()
        source['eligible'][1] = source['eligible'][0]
        self.assertRaises(AppError, new_run, source, OWNER, NOW, body())

    def test_invalid_creation_fields(self):
        for changes in (dict(name=' '), dict(name='a' * 81), dict(name='a\nb'), dict(starts=END),
                        dict(starts=True), dict(starts=0), dict(ends=float(END)), dict(ends=NOW),
                        dict(ends=NOW + 30 * 86400 + 1), dict(reviewers='local'), dict(reviewers=[]),
                        dict(reviewers=[' ']), dict(reviewers=[{}]), dict(reviewers=['one', 'one'])):
            with self.subTest(changes=changes), self.assertRaises(AppError):
                pending(**changes)
        self.assertEqual(pending(ends=NOW + 30 * 86400)['state'], 'pending')
        self.assertRaises(AppError, new_run, plan(), '', NOW, body())
        self.assertRaises(AppError, new_run, plan(), OWNER, NOW * 1000, body())

    def test_approval_and_rejection_are_recorded_once(self):
        run = pending()
        before = deepcopy(run)
        self.assertEqual(sync(run, dict(state='pending'), NOW), run)
        for action in ('step', 'pause', 'reconcile', 'resume'):
            self.assertConflict(run, action, dict(NOTE, **PASS))
        approved = sync(run, APPROVED, NOW + 10)
        self.assertEqual((approved['rev'], approved['state']), (2, 'ready'))
        self.assertEqual(approved['history'][-1], dict(at=NOW + 1, actor=OWNER, action='approve', note='仅同意模拟'))
        self.assertEqual(sync(approved, APPROVED, NOW + 11), approved)
        rejected = sync(run, dict(APPROVED, state='rejected', note='需复核'), NOW + 10)
        self.assertEqual(rejected['history'][-1]['note'], '需复核')
        self.assertTerminal(rejected, 'rejected')
        self.assertEqual(before, run)
        self.simulate.assert_not_called()

    def test_expiry_and_withdrawal_in_every_live_state(self):
        for run in (pending(), ready(), perform(ready()), perform(ready(), 'pause', NOTE),
                    perform(ready(), values=dict(scenario='timeout'))):
            with self.subTest(state=run['state']):
                before = deepcopy(run)
                expired = sync(run, APPROVED, END, stale=True)
                self.assertTerminal(expired, 'expired')
                self.assertEqual(expired['waves'], run['waves'])
                self.assertTerminal(sync(run, APPROVED, NOW + 11, stale=True), 'invalidated')
                self.assertTerminal(sync(run, dict(state='invalidated'), NOW + 11), 'invalidated')
                if run['state'] != 'pending':
                    self.assertEqual(sync(run, APPROVED, NOW + 11), run)
                    for result in ('pending', 'rejected'):
                        self.assertTerminal(sync(run, dict(APPROVED, state=result), NOW + 11), 'invalidated')
                self.assertEqual(run, before)
        for result in (None, {}, dict(APPROVED, at=NOW - 1), dict(APPROVED, at=END),
                       dict(APPROVED, actor='other'), dict(APPROVED, note=[])):
            for run in (pending(), ready()):
                self.assertTerminal(sync(run, result, NOW + 11), 'invalidated')

    def test_window_boundaries_and_clock_reversal(self):
        run = ready(starts=NOW + 10)
        self.assertConflict(run, now=NOW + 9)
        running = perform(run, now=NOW + 10)
        self.assertConflict(running, now=NOW + 9)
        self.assertRaises(AppError, sync, running, APPROVED, NOW + 9, stale=True)
        self.assertEqual(perform(running, now=END - 1)['state'], 'running')
        self.assertEqual(self.simulate.call_count, 3)
        for action in ('step', 'pause', 'resume', 'cancel', 'reconcile'):
            self.assertConflict(running, action, dict(NOTE, **PASS), END)
        for value in (None, True, float(NOW), NOW * 1000):
            self.assertRaises(AppError, perform, run, now=value)
            self.assertRaises(AppError, sync, run, APPROVED, value)

    def test_exactly_one_wave_per_step_and_no_side_effects(self):
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError), \
                patch('sqlite3.connect', side_effect=AssertionError):
            run = ready()
            for n, total in enumerate((1, 3, 5, 6), 1):
                before = deepcopy(run)
                updated = perform(run, values=dict(PASS, vids=['f' * 32], checks=['unsafe'], wave=4), now=NOW + n)
                self.assertEqual(before, run)
                self.assertIsNot(updated['plan']['items'], run['plan']['items'])
                self.assertEqual(updated['rev'], run['rev'] + 1)
                self.assertEqual(updated['state'], 'running' if n < 4 else 'completed')
                self.assertEqual(self.simulate.call_count, total)
                self.assertEqual([w['state'] for w in updated['waves']], ['passed'] * n + ['waiting'] * (4 - n))
                wave = updated['waves'][n - 1]
                self.assertEqual((wave['started'], wave['finished']), (NOW + n, NOW + n))
                self.assertEqual([c['vid'] for c in wave['checks']], wave['vids'])
                run = updated
        self.assertEqual([call.args[0]['vid'] for call in self.simulate.call_args_list], run['plan']['eligible'])
        self.assertIn('实际结果仍需独立复测', run['history'][-1]['note'])
        self.assertTerminal(run, 'completed')
        self.assertTerminal(perform(ready(1)), 'completed')

    def test_failure_stops_before_any_later_wave(self):
        for scenario in ('health_failed', 'affected'):
            run = perform(perform(ready()), values=dict(scenario=scenario))
            self.assertEqual([w['state'] for w in run['waves']], ['passed', 'failed', 'waiting', 'waiting'])
            self.assertEqual([c['state'] for c in run['waves'][1]['checks']], [scenario] * 2)
            self.assertTerminal(run, 'failed')
        self.assertEqual(self.simulate.call_count, 6)

    def test_manual_pause_resume_and_cancel_never_dispatch(self):
        for run in (ready(starts=NOW + 60), perform(ready())):
            paused = perform(run, 'pause', NOTE)
            self.assertEqual(paused['state'], 'paused')
            self.assertConflict(paused)
            self.assertConflict(paused, 'pause', NOTE)
            self.assertConflict(paused, 'reconcile', dict(NOTE, **PASS))
            self.assertConflict(run, 'resume', NOTE)
            resumed = perform(paused, 'resume', NOTE)
            self.assertEqual((resumed['state'], resumed['waves']), (run['state'], run['waves']))
            self.assertEqual(resumed['rev'], run['rev'] + 2)
            for active in (run, paused):
                self.assertTerminal(perform(active, 'cancel', NOTE), 'cancelled')
        self.assertTerminal(perform(pending(), 'cancel', NOTE), 'cancelled')
        self.assertEqual(self.simulate.call_count, 1)

    def test_reconciliation_preserves_first_observation_and_cannot_skip_or_retry(self):
        for scenario, state in (('timeout', 'unknown'), ('missing', 'missing')):
            run = perform(perform(ready()), values=dict(scenario=scenario))
            wave = run['waves'][1]
            self.assertEqual((run['state'], wave['state'], wave['finished']), ('paused', state, 0))
            self.assertConflict(run)
            self.assertConflict(run, 'resume', NOTE)
            self.assertConflict(run, 'pause', NOTE)
            for invalid in ('timeout', 'missing', 'unknown', None):
                self.assertRaises(AppError, perform, run, 'reconcile', dict(NOTE, scenario=invalid))
            self.assertTerminal(perform(run, 'cancel', NOTE), 'cancelled')
            fixed = perform(run, 'reconcile', dict(NOTE, **PASS), NOW + 30)
            current = fixed['waves'][1]
            self.assertEqual((fixed['state'], current['state']), ('running', 'passed'))
            self.assertEqual((current['started'], current['finished']), (wave['started'], NOW + 30))
            self.assertEqual(current['checks'][:2], wave['checks'])
            self.assertEqual([c['vid'] for c in current['checks']], wave['vids'] * 2)
            self.assertEqual(fixed['waves'][2:], run['waves'][2:])
            self.assertEqual(fixed['history'][-1]['note'], NOTE['note'])
            self.assertConflict(fixed, 'reconcile', dict(NOTE, **PASS), NOW + 31)
            self.assertEqual(perform(fixed, now=NOW + 31)['waves'][2]['state'], 'passed')
        self.assertEqual(self.simulate.call_count, 14)

    def test_reconcile_final_wave_can_complete_or_fail(self):
        paused = perform(ready(1), values=dict(scenario='timeout'))
        for scenario in ('pass', 'health_failed', 'affected'):
            run = perform(paused, 'reconcile', dict(NOTE, scenario=scenario))
            self.assertEqual(run['rev'], paused['rev'] + 1)
            self.assertEqual([c['scenario'] for c in run['waves'][0]['checks']], ['timeout', scenario])
            self.assertTerminal(run, 'completed' if scenario == 'pass' else 'failed')

    def test_notes_and_presets_are_strict(self):
        run = ready()
        paused = perform(run, 'pause', NOTE)
        unknown = perform(run, values=dict(scenario='missing'))
        for source, action in ((run, 'pause'), (paused, 'resume'), (pending(), 'cancel'), (unknown, 'reconcile')):
            for value in (None, '', ' \t\n', 1, {}, 'x' * 501, '\x00'):
                self.assertRaises(AppError, perform, source, action, dict(PASS, note=value))
        for value in (None, {}, [], 1, 'passed', 'custom', 'pass '):
            self.assertRaises(AppError, perform, run, values=dict(scenario=value))
        self.assertRaises(AppError, perform, run, 'skip')
        self.assertRaises(AppError, perform, run, 'step', [])
        self.assertEqual(self.simulate.call_count, 1)

    def test_unexpected_outcome_cannot_pass_a_wave(self):
        run = ready()
        before = deepcopy(run)
        self.simulate.side_effect = lambda item, scenario, now: simulate(item, 'missing', now)
        self.assertConflict(run)
        self.assertEqual(run, before)
