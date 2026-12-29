"""Synthetic, offline checks for the repair evidence comparison."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens.repair_verify import verify
from tracelens.tdp import AppError
from tracelens.vulns import sample


PERFORMED = 1_800_000_000
NOW = PERFORMED + 30


class RepairVerifyTests(unittest.TestCase):
    def setUp(self):
        self.row = json.loads(sample(PERFORMED - 60)['content'])[0]
        self.row.update(id='a' * 32, rev=1, status='reviewing')
        self.report = {key: self.row[key] for key in ('cve', 'asset_id', 'component')}
        self.report.update(version=self.row['fixed_version'], observed_at=NOW, result='clear',
                           source='合成复测', reference='RETEST-001')

    def review(self, **changes):
        return verify(self.row, PERFORMED, dict(self.report, **changes), NOW)

    def assertIncomplete(self, result):
        self.assertEqual(result['state'], 'inconclusive')
        self.assertTrue(result['gaps'])
        self.assertTrue(any(not check['ok'] for check in result['checks']))

    def test_read_only_contract_and_explicit_review(self):
        before = deepcopy((self.row, self.report))
        with patch('socket.socket', side_effect=AssertionError('unexpected network')), \
                patch('subprocess.Popen', side_effect=AssertionError('unexpected process')), \
                patch('tracelens.vuln_advisor.request_json') as remote:
            result = verify(self.row, PERFORMED, self.report, NOW)
        remote.assert_not_called()
        self.assertEqual((self.row, self.report), before)
        self.assertEqual(set(result), {'state', 'summary', 'checks', 'gaps', 'evidence', 'digest'})
        self.assertEqual(result['state'], 'verified')
        self.assertIn('人工复核', result['summary'])
        self.assertEqual(result['evidence'], self.report)
        self.assertEqual(result['gaps'], [])
        self.assertRegex(result['digest'], r'^[a-f0-9]{64}$')
        self.assertTrue(result['checks'])
        for check in result['checks']:
            self.assertEqual(set(check), {'label', 'ok', 'reason'})
            self.assertIs(check['ok'], True)
            self.assertTrue(check['label'] and check['reason'])
        result['evidence']['version'] = '0.0'
        self.assertEqual((self.row, self.report), before)

    def test_explicit_affected_requires_an_attributable_observation(self):
        for version in (self.row['version'], self.row['fixed_version']):
            result = self.review(result='affected', version=version)
            self.assertEqual(result['state'], 'failed')
            self.assertIn('仍报告', result['summary'])
        for change in (dict(asset_id='other'), dict(observed_at=PERFORMED),
                       dict(reference=''), dict(source='unknown'), dict(version='')):
            with self.subTest(change=change):
                self.assertIncomplete(self.review(result='affected', **change))

    def test_no_record_and_incomplete_observations(self):
        for raw in (None, {}, {'result': 'clear'}):
            self.assertIncomplete(verify(self.row, PERFORMED, raw, NOW))
        for key in self.report:
            with self.subTest(key=key):
                report = dict(self.report)
                del report[key]
                self.assertIncomplete(verify(self.row, PERFORMED, report, NOW))
        for result in ('unknown', '无记录', 'not_found', 'verified', ''):
            self.assertIncomplete(self.review(result=result))
        for key in ('source', 'reference'):
            for value in (' ', 'N/A', '未知', '无记录', 'None', '不可靠', '???', '未复测', 'no data'):
                self.assertIncomplete(self.review(**{key: value}))

    def test_exact_asset_and_optional_location(self):
        ip, node = self.row['ip'], self.row['node']
        self.assertEqual(self.review(ip=ip, node=node)['state'], 'verified')
        for change in (dict(ip='192.0.2.20'), dict(node='其他节点'), dict(asset_id='', ip=ip),
                       dict(asset_id='other', ip=ip, node=node), dict(asset_id='id=' + self.row['asset_id']),
                       dict(asset_id='asset_id=' + self.row['asset_id'], ip=ip, node=node),
                       dict(cve='CVE-2099-1000'), dict(component=self.row['component'] + '-other')):
            with self.subTest(change=change):
                self.assertIncomplete(self.review(**change))
        for value in ('', 'unknown', '0', 'asset_id=未知', ip, 'id=' + ip, 'uuid=2001:db8::1'):
            with self.subTest(value=value):
                self.row['asset_id'] = value
                self.assertIncomplete(self.review(asset_id=value, ip=ip, node=node))

    def test_strict_unix_seconds_and_boundary(self):
        self.assertEqual(self.review(observed_at=PERFORMED + 1)['state'], 'verified')
        for value in (None, -1, 0, True, '1800000001', NOW * 1000, float(NOW), PERFORMED - 1, PERFORMED, NOW + 1):
            with self.subTest(observed_at=value):
                self.assertIncomplete(self.review(observed_at=value))
        for value in (None, False, True, 0, -1, str(PERFORMED), float(PERFORMED), NOW + 1):
            with self.subTest(performed=value):
                self.assertIncomplete(verify(self.row, value, self.report, NOW))
        self.assertIncomplete(verify(self.row, PERFORMED, self.report, NOW - 1))

    def test_retest_cannot_predate_original_finding(self):
        for key in ('first_seen', 'last_seen'):
            for value in (NOW + 1, True, -1, 'invalid'):
                row = dict(self.row, **{key: value})
                self.assertIncomplete(verify(row, PERFORMED, self.report, NOW))
        self.row.update(first_seen=0, last_seen=NOW)
        self.assertEqual(self.review()['state'], 'verified')

    def test_only_explicit_corroborated_fix(self):
        version = self.row['fixed_version']
        for change in (dict(confirmed=1), dict(confirmed=False), dict(status='pending'), dict(source=''),
                       dict(version=''), dict(version=version), dict(version='v' + version), dict(fixed_version=''),
                       dict(evidence=''), dict(evidence=version), dict(evidence='修复版本：2.4.30'),
                       dict(evidence='fixed_version=2.4.3\nfixed version=2.4.4'),
                       dict(evidence='修复版本：2.4.x', fixed_version='2.4.x')):
            with self.subTest(change=change):
                row = dict(self.row, **change)
                self.assertIncomplete(verify(row, PERFORMED, self.report, NOW))
        for actual in ('2.4.1', '2.4.30', '3.0.0', 'v2.4.3', '>=2.4.3', '2.4.3-beta', '未知'):
            with self.subTest(actual=actual):
                self.assertIncomplete(self.review(version=actual))
        self.row['fixed_version'] = ''
        self.assertIncomplete(self.review(result='affected'))

    def test_normalization_allowlist_and_digest_binding(self):
        self.row.update(ip='2001:db8::1', cve='LAB-2099.1')
        expected = self.review(ip=self.row['ip'], cve=self.row['cve'])
        result = self.review(ip='2001:0db8:0:0:0:0:0:1', cve=' lab-2099.1 ', reference=' RETEST-001 ',
                             node='', state='closed', checks=['PRIVATE'], digest='PRIVATE',
                             evidence='PRIVATE', fixed_version='PRIVATE', payload={'token': 'PRIVATE'})
        self.assertEqual(result['state'], 'verified')
        self.assertEqual(result, expected)
        self.assertNotIn('PRIVATE', str(result))
        digest = result['digest']
        report = result['evidence']
        self.assertEqual(verify(self.row, PERFORMED, report, NOW + 1)['digest'], digest)
        self.assertNotEqual(verify(self.row, PERFORMED - 1, report, NOW)['digest'], digest)
        self.assertNotEqual(verify(dict(self.row, source='合成二'), PERFORMED, report, NOW)['digest'], digest)
        self.assertNotEqual(verify(self.row, PERFORMED, dict(report, reference='RETEST-002'), NOW)['digest'], digest)

    def test_bad_shapes_and_limits(self):
        for raw in ('', [], [self.report], {'version': 2.4}, {'source': 'x' * 161}, {'reference': 'x' * 257},
                    {'ip': 'invalid'}, {'ip': '2001:db8::1%eth0'}, {'reference': 'line\nbreak'}, {'result': {}}):
            with self.subTest(raw=raw), self.assertRaises(AppError):
                verify(self.row, PERFORMED, raw, NOW)
