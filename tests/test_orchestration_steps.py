"""Synthetic evidence only. No application, provider, model or stored data."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens import analysts
from tracelens.adviser import sample
from tracelens.benchmarks import BUILTINS
from tracelens.orchestration_steps import catalog, execute, markdown, metrics
from tracelens.tdp import AppError


NOW = 1_800_000_000
PRIVATE = 'synthetic-private\n![x](https://example.invalid/) | <script>alert(1)</script>'
ROLES = ['network', 'dns', 'endpoint', 'intel', 'review']


def snapshot(rows=None, **flags):
    rows = sample() if rows is None else rows
    return dict(id='b' * 32, name=PRIVATE, basis='c' * 64, flags=flags,
                records=[dict(row, ref=k) for k, row in rows.items()])


def run_steps(source, roles=ROLES):
    results = []
    for role in roles:
        results.append(execute(role, source, results))
    return results


def stored(state, steps=0, source=None, roles=ROLES, key=1):
    return dict(id='%032x' % key, rev=steps + 2, name=PRIVATE, owner=PRIVATE, source_id='b' * 32,
                basis='c' * 64, roles=list(roles), state=state, created=NOW - 10, updated=NOW,
                history=[dict(actor=PRIVATE, action=PRIVATE, note=PRIVATE, at=NOW)],
                results=run_steps(source or snapshot(), roles[:steps]))


class StepTests(unittest.TestCase):
    def test_catalog_is_fixed_and_review_only_runs_last(self):
        roles = catalog()
        self.assertEqual([r['id'] for r in roles], ROLES)
        self.assertTrue(all(set(r) == {'id', 'name', 'description'} and all(r.values()) for r in roles))
        roles[0]['id'] = PRIVATE
        self.assertEqual(catalog()[0]['id'], 'network')
        source = snapshot()
        for role in ('commander', 'reviewer', 'review', 'network ', PRIVATE, {}, ['dns'], None):
            self.assertRaises(AppError, execute, role, source, [])
        self.assertRaises(AppError, execute, 'dns', dict(source, script=PRIVATE), [])
        result = run_steps(source, ['intel', 'review'])
        self.assertRaises(AppError, execute, 'intel', source, result[:1])
        self.assertRaises(AppError, execute, 'dns', source, result)
        self.assertRaises(AppError, execute, 'review', source, [result[0], result[0]])

    def test_synthetic_library_matches_references_and_forbidden_conclusions(self):
        for name, case in BUILTINS.items():
            with self.subTest(case=name):
                src = snapshot(case['evidence'], **case['flags'])
                steps = run_steps(src)
                findings = [f for step in steps for f in step['findings']]
                for f in findings:
                    self.assertTrue(f['refs'])
                    self.assertLessEqual(set(f['refs']), case['evidence'].keys())
                    self.assertNotIn(f['code'], case['forbidden'])
                for expected in case['expected']:
                    refs = expected['support'] + expected['against']
                    if refs:
                        self.assertTrue(any(f['code'] == expected['code'] and f['status'] == expected['status']
                                            and set(refs) <= set(f['refs']) for f in findings), expected)
                    else:
                        # Uncited absence is a gap, never a positive finding.
                        role, phrase = {'coverage': ('network', '采集缺口'),
                                        'endpoint_gap': ('endpoint', '缺少可定位到进程')}[expected['code']]
                        self.assertIn(phrase, ''.join(steps[ROLES.index(role)]['gaps']))

    def test_network_depends_on_connection_outcome_and_coverage(self):
        row = sample()['E001']
        src = snapshot({'N001': row})
        first = execute('network', src, [])
        self.assertEqual([(f['status'], f['refs']) for f in first['findings']], [('supported', ['N001'])])
        self.assertFalse(first['gaps'])
        src['records'][0].update(connected=False, result='failed')
        second = execute('network', src, [])
        self.assertEqual([(f['status'], f['refs']) for f in second['findings']], [('insufficient', ['N001'])])
        self.assertTrue(second['gaps'])
        src['flags'] = ['partial']
        self.assertEqual(len(execute('network', src, [])['gaps']), 2)
        for flag in ('partial', 'failed', 'limited', 'missing'):
            result = run_steps(snapshot(**{flag: True}))[-1]
            self.assertTrue(any('未覆盖' in gap for gap in result['gaps']))

    def test_review_joins_only_selected_sources_and_compatible_times(self):
        source = snapshot()
        review = run_steps(source, ['endpoint', 'dns', 'review'])[-1]
        self.assertEqual([f['refs'] for f in review['findings']], [['D001', 'H001', 'D002']])
        self.assertIn('36 秒', review['findings'][0]['text'])
        self.assertIn('不能证明', review['findings'][0]['text'])
        other = run_steps(source, ['dns', 'network', 'review'])[-1]
        self.assertEqual([f['refs'] for f in other['findings']], [['D001', 'E001', 'D002']])
        self.assertFalse(run_steps(source, ['dns', 'review'])[-1]['findings'])
        for key, changes in [('D001', dict(time=None)), ('D002', dict(time=1_700_000_301)),
                             ('D002', dict(shared=True)), ('H001', dict(time=1_700_000_040)),
                             ('D001', dict(device_id='other')), ('H001', dict(link='candidate')),
                             ('H001', dict(shared=True)), ('H001', dict(process=''))]:
            rows = sample()
            rows[key].update(changes)
            result = run_steps(snapshot(rows), ['dns', 'endpoint', 'review'])[-1]
            self.assertFalse(result['findings'], changes)
            self.assertTrue(result['gaps'], changes)

    def test_handoff_keeps_both_sides_and_discards_previous_prose(self):
        src = snapshot()
        prior = execute('intel', src, [])
        prior['summary'] = prior['findings'][0]['text'] = PRIVATE
        prior['gaps'] = [PRIVATE]
        with patch.dict(analysts.ANALYSTS, intel=None):
            result = execute('review', src, [prior])
        self.assertNotIn(PRIVATE, str(result))
        self.assertEqual([(f['status'], f['refs']) for f in result['findings']],
                         [('conflicted', ['I001', 'I002'])])
        for refs in ([], ['I001'], ['I001', 'I001'], ['I001', 'H001'], ['I001', PRIVATE]):
            altered = deepcopy(prior)
            altered['findings'][0]['refs'] = refs
            with self.assertRaises(AppError) as exc:
                execute('review', src, [altered])
            self.assertEqual(exc.exception.status, 409)
        opposite = next(row for row in src['records'] if row['ref'] == 'I002')
        opposite['indicator'] = 'other.example.org'
        self.assertRaises(AppError, execute, 'review', src, [prior])

    def test_empty_data_and_ambiguous_identity_do_not_support_a_conclusion(self):
        for step in run_steps(snapshot({})):
            self.assertTrue(step['gaps'])
            self.assertFalse(step['findings'])
        rows = sample()
        rows['H001']['shared'] = True
        endpoint, review = run_steps(snapshot(rows), ['endpoint', 'review'])
        self.assertIn('identity', [f['code'] for f in endpoint['findings']])
        self.assertTrue(any('身份未核实' in gap for gap in review['gaps']))

    def test_reject_malformed_data_and_invented_evidence(self):
        source = snapshot()
        for value in (None, True, [], {}, dict(source, flags=['other']), dict(source, flags={'failed': '0'}),
                      dict(source, records=[None]), dict(source, records=[{'provider': PRIVATE}]),
                      dict(source, records=[source['records'][0]] * 2), dict(source, records=[{}] * 2001)):
            self.assertRaises(AppError, execute, 'network', value, [])
        for index, fields in [(0, dict(connected='false')), (1, dict(answers='192.0.2.1')),
                              (3, dict(link='unknown')), (3, dict(shared=0)), (5, dict(indicator=''))]:
            bad = deepcopy(source)
            bad['records'][index].update(fields)
            self.assertRaises(AppError, execute, 'network', bad, [])
        fake = analysts.finding('connection', 'supported', PRIVATE, ['N888'])
        with patch.dict(analysts.ANALYSTS, network=lambda rows, flags: [fake]):
            self.assertRaises(AppError, execute, 'network', source, [])

    def test_no_raw_values_or_external_io_and_replay_is_deterministic(self):
        rows = sample()
        rows[PRIVATE] = dict(rows.pop('H001'), raw={'detail': PRIVATE}, process=PRIVATE)
        rows['I003'] = dict(rows['I001'], indicator=PRIVATE)
        src = dict(snapshot(), records=rows)
        original = deepcopy(src)
        with patch('socket.socket', side_effect=AssertionError('network')), \
                patch('subprocess.Popen', side_effect=AssertionError('process')), \
                patch('sqlite3.connect', side_effect=AssertionError('database')), \
                patch('time.time', side_effect=AssertionError('clock')):
            results = run_steps(src)
            self.assertEqual(results, run_steps(src))
            run = dict(roles=ROLES, results=results, state='completed')
            self.assertEqual(metrics([run], NOW)['completed'], 1)
            self.assertEqual(markdown(run, NOW), markdown(run, NOW))
        self.assertEqual(src, original)
        for value in (PRIVATE, 'demo.example.com', 'preview.exe', 'WS-042', '192.0.2.10',
                      '203.0.113.40', 'a' * 64, 'targets', 'raw', 'https://'):
            self.assertNotIn(value, json.dumps(results, ensure_ascii=False))


class SummaryTests(unittest.TestCase):
    def test_count_runs_not_missing_steps(self):
        empty = dict(total=0, running=0, completed=0, paused=0, with_gaps=0)
        self.assertEqual(metrics([], NOW), empty)
        absent = snapshot({})
        runs = [stored('draft'), stored('running', 1, key=2), stored('completed', 5, key=3),
                stored('paused', 3, absent, key=4), stored('cancelled', 2, key=5),
                stored('stale', 1, absent, key=6), stored('completed', 5, absent, key=7)]
        self.assertEqual(metrics(iter(runs), NOW), dict(total=7, running=1, completed=2, paused=1, with_gaps=3))

    def test_export_uses_only_local_labels_and_counts(self):
        run = stored('completed', 5)
        report = markdown(run, NOW)
        self.assertIn('脱敏', report)
        self.assertIn('已完成', report)
        self.assertIn('交叉复核 | 已执行 | 1 | 1 | 1 | 0 |', report)
        self.assertIn('未执行', markdown(stored('paused', 1), NOW))
        for value in ('synthetic-private', 'https://', 'script', run['id'], run['source_id'], run['basis'],
                      'I001', 'D001', str(NOW), '36 秒'):
            self.assertNotIn(value, report)
        for result in run['results']:
            result['summary'] = PRIVATE
            for f in result['findings']:
                f.update(code=PRIVATE, text=PRIVATE, refs=[PRIVATE])
        self.assertEqual(markdown(run, NOW), report)
        gapped = stored('running', 1, snapshot({}))
        gapped['results'][0]['gaps'] = [PRIVATE]
        self.assertNotIn('synthetic-private', markdown(gapped, NOW))

    def test_invalid_progress_cannot_be_reported(self):
        run = stored('running', 1)
        for bad in (None, {}, dict(run, roles=['network']), dict(run, roles=['network', 'network', 'review']),
                    dict(run, roles=['dns', 'review']), dict(run, state=PRIVATE), dict(run, state='completed'),
                    dict(run, results=[None]), dict(run, state='draft')):
            self.assertRaises(AppError, metrics, [bad], NOW)
            self.assertRaises(AppError, markdown, bad, NOW)
        for stamp in (True, -1, NOW * 1000, None, 'now'):
            self.assertRaises(AppError, metrics, [], stamp)
            self.assertRaises(AppError, markdown, run, stamp)
        run['results'][0]['findings'][0]['status'] = PRIVATE
        self.assertRaises(AppError, markdown, run, NOW)
