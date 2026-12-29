"""Synthetic fixtures only. All HTTP connections are replaced before each test."""
from copy import deepcopy
from email.message import Message
from io import BytesIO
import json
import ssl
import unittest
from unittest.mock import patch

from tracelens import vuln_risk as risk
from tracelens.tdp import AppError


A = 'CVE-2099-90001'
B = 'CVE-2099-90002'
C = 'CVE-2099-90003'
NOW = 1735689600  # 2025-01-01 UTC
DAY = 86400
HIDDEN = 'untrusted-extra-field'


class Synthetic(unittest.TestCase):
    def setUp(self):
        clock = patch.object(risk.time, 'time', return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        https = patch.object(risk, 'HTTPSConnection')
        self.https = https.start()
        self.addCleanup(https.stop)


class ImportTests(Synthetic):
    def tearDown(self):
        self.https.assert_not_called()

    def test_kev_allowlist_and_snapshot_date(self):
        raw = {'dateReleased': '2025-01-01T00:00:00.000Z', 'vulnerabilities': [
            {'cveID': A.lower(), 'dateAdded': '2020-01-01', 'notes': HIDDEN,
             'requiredAction': HIDDEN, 'shortDescription': HIDDEN, 'epss': 1, 'cvss': 10,
             'links': [{'label': HIDDEN, 'url': 'https://example.invalid'}]}]}
        items = risk.parse_intel('kev', json.dumps(raw))
        self.assertEqual(list(items), [A])
        item = items[A]
        self.assertEqual((item['cve'], item['kev'], item['epss'], item['cvss']), (A, True, None, None))
        self.assertEqual(item['updated'], NOW)
        self.assertEqual(item['kev_updated'], NOW)
        self.assertEqual(item['links'], [{'label': 'CISA KEV',
            'url': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search=' + A}])
        self.assertNotIn(HIDDEN, json.dumps(item))

    def test_source_timestamp_precision(self):
        for fraction in ('1', '000', '1234', '000001', '123456789'):
            doc = {'dateReleased': '2025-01-01T00:00:00.' + fraction + 'Z',
                   'vulnerabilities': [{'cveID': A}]}
            self.assertEqual(risk.parse_intel('kev', json.dumps(doc))[A]['updated'], NOW)

    def test_kev_csv_and_explicit_nonmembership(self):
        items = risk.parse_intel('kev', '\ufeffcveID,dateAdded,notes\r\n%s,2024-12-31,"a,b"\r\n' % A)
        self.assertEqual(items[A]['updated'], NOW - DAY)
        self.assertIs(items[A]['kev'], True)
        self.assertNotIn(B, items)
        item = risk.parse_intel('kev', 'cve,kev,updated\n%s,false,%d' % (B, NOW))[B]
        self.assertIs(item['kev'], False)
        self.assertIs(item['kev_listed'], False)
        self.assertEqual(item['updated'], NOW)

    def test_epss_daily_csv_and_api_json(self):
        body = ('\ufeff#model_version:synthetic,score_date:2025-01-01T01:00:00+0100\r\n'
                'cve,epss,percentile\r\n%s,0,0.15\r\n%s,1.0,0.99\r\n' % (A.lower(), B))
        items = risk.parse_intel('epss', body)
        self.assertEqual(items[A]['epss'], 0.0)
        self.assertEqual(items[B]['epss'], 1.0)
        self.assertEqual(items[A]['updated'], NOW)
        item = risk.parse_intel('epss', json.dumps({'data': [
            {'cve': A, 'date': '2024-12-31', 'epss': '0.173', 'percentile': 1, 'kev': True}]}))[A]
        self.assertEqual((item['epss'], item['updated'], item['kev']), (0.173, NOW - DAY, None))
        self.assertNotIn('percentile', item)

    def test_nvd_newest_then_primary_and_unscored(self):
        def metric(score, source='Primary'):
            return {'type': source, 'cvssData': {'baseScore': score, 'vectorString': HIDDEN}}
        metrics = {'cvssMetricV40': [metric(10, 'Secondary'), metric(8.4)],
                   'cvssMetricV31': [metric(9.8)], 'cvssMetricV2': [metric(9)]}
        raw = {'timestamp': '2025-01-01T00:00:00.000', 'vulnerabilities': [
            {'cve': {'id': A, 'metrics': metrics, 'lastModified': '2020-01-01',
                     'descriptions': [HIDDEN], 'references': [HIDDEN], 'cisaExploitAdd': HIDDEN}},
            {'cve': {'id': B, 'metrics': {}}},
            {'cve': {'id': C, 'metrics': metrics, 'vulnStatus': 'Rejected'}}]}
        items = risk.parse_intel('nvd', json.dumps(raw))
        self.assertEqual((items[A]['cvss'], items[A]['updated'], items[A]['kev']), (8.4, NOW, None))
        self.assertIsNone(items[B]['cvss'])
        self.assertIsNone(items[C]['cvss'])
        self.assertNotIn(HIDDEN, json.dumps(items))
        self.assertEqual(items[A]['links'][0]['url'], 'https://nvd.nist.gov/vuln/detail/' + A)
        for name in ['cvssMetricV2', 'cvssMetricV30', 'cvssMetricV31']:
            doc = {'id': A, 'metrics': {name: [metric(6.8)]}, 'lastModified': '2024-12-31'}
            item = risk.parse_intel('nvd', json.dumps(doc))[A]
            self.assertEqual((item['cvss'], item['updated']), (6.8, NOW - DAY))

    def test_flat_extract_missing_date_is_not_refreshed(self):
        self.assertEqual(risk.parse_intel('nvd', 'CVE,baseScore\n%s,0' % A)[A]['cvss'], 0)
        doc = json.dumps([{'cve': A.lower(), 'cvss': '10.0'}])
        item = risk.parse_intel('nvd', doc)[A]
        self.assertEqual((item['cvss'], item['updated']), (10, 0))

    def test_invalid_rows_reject_entire_input_without_echo(self):
        cases = [
            ('other', '{}'), ([], '{}'), ('kev', b'[]'), ('kev', '[]'), ('kev', '{'),
            ('kev', '[[]]'), ('kev', '[' * 1200 + ']' * 1200), ('kev', '\ud800'),
            ('kev', '{"cveID":"%s","updated":%s}' % (A, '9' * 100)),
            ('kev', 'cveID,notes\n%s' % A), ('kev', 'cveID,cveid\n%s,%s' % (A, B)),
            ('kev', 'cveID\n%s\n%s' % (A, A.lower())), ('kev', 'cve,epss\n%s,1' % A),
            ('kev', 'cve,kev\n%s,maybe' % A), ('kev', json.dumps({'cveID': A, 'cve': B})),
            ('kev', '{"cveID":"%s","cveID":"%s"}' % (A, B)),
            ('kev', 'cveID\n%s\n%s' % (A, HIDDEN)), ('kev', 'cveID\n' + A + '\x00'),
            ('epss', '{"status":"ERROR","data":[]}'), ('epss', '{"data":1}'),
            ('epss', 'cve,epss,date\n%s,0.5,2024-02-31' % A),
            ('epss', 'cve,epss,updated\n%s,0.5,%s' % (A, NOW + DAY)),
            ('nvd', json.dumps({'id': A, 'metrics': {'cvssMetricV31': [{}]}})),
            ('nvd', json.dumps({'cve': A, 'epss': 1}))]
        for kind, key, maximum in [('epss', 'epss', 1), ('nvd', 'cvss', 10)]:
            for value in [True, -0.001, maximum + .01, 'nan', float('inf'), float('nan'), {}, []]:
                cases.append((kind, json.dumps({'cve': A, key: value})))
        for kind, content in cases:
            with self.subTest(kind=kind, content=str(content)[:80]):
                with self.assertRaises(AppError) as error:
                    risk.parse_intel(kind, content)
                self.assertNotIn(HIDDEN, str(error.exception))

    def test_row_and_byte_limits(self):
        for content in ['文' * (risk._LIMIT // 3 + 1),
                        'cveID\n' + (A + '\n') * (risk._ROWS + 1)]:
            with self.assertRaises(AppError):
                risk.parse_intel('kev', content)


class SyncTests(Synthetic):
    def reply(self, body, status=200, media='application/json', **headers):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        response = BytesIO(data)
        response.headers = Message()
        response.headers['Content-Type'] = media
        for name, value in headers.items():
            response.headers[name] = value
        response.getheader = response.headers.get
        response.status = status
        self.https.return_value.getresponse.return_value = response
        return response

    def check_request(self, host, path):
        connection = self.https.return_value
        self.https.assert_called_once()
        self.assertEqual(self.https.call_args.args, (host,))
        options = self.https.call_args.kwargs
        self.assertTrue(0 < options['timeout'] <= 10)
        self.assertEqual(options['context'].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(options['context'].check_hostname)
        connection.request.assert_called_once_with('GET', path, headers={
            'Accept': 'application/json', 'User-Agent': 'TraceLens'})
        connection.close.assert_called_once()

    def test_kev_full_catalog_filters_locally(self):
        self.reply({'dateReleased': '2024-12-31', 'count': 2,
                    'vulnerabilities': [{'cveID': A}, {'cveID': C}]})
        items = risk.fetch_intel('kev', [A, B])
        self.assertEqual(list(items), [A, B])
        self.assertIs(items[A]['kev'], True)
        self.assertIs(items[B]['kev'], False)
        self.assertEqual(items[B]['updated'], NOW - DAY)
        self.check_request('www.cisa.gov', '/sites/default/files/feeds/known_exploited_vulnerabilities.json')

    def test_epss_one_get_only_selected_ids(self):
        self.reply({'status': 'OK', 'total': 1, 'data': [{'cve': A, 'epss': '0.11', 'date': '2024-12-30'}]})
        items = risk.fetch_intel('epss', [A, B])
        self.assertEqual(items[A]['epss'], 0.11)
        self.assertEqual(items[A]['epss_updated'], NOW - 2 * DAY)
        self.assertIsNone(items[B]['epss'])
        self.assertIs(items[B]['epss_listed'], False)
        self.assertIsNone(items[B]['kev'])
        self.check_request('api.first.org', '/data/v1/epss?cve=' + A + ',' + B)

    def test_missing_scores_survive_sync_to_assessment(self):
        row = {'cve': A, 'severity': 'medium', 'asset_id': 'demo', 'confirmed': True, 'status': 'open'}
        for kind, body, phrase in [('epss', {'total': 0, 'data': []}, '未收录'),
                                   ('nvd', {'totalResults': 0, 'vulnerabilities': []}, '未收录'),
                                   ('nvd', {'totalResults': 1, 'vulnerabilities': [
                                       {'cve': {'id': A, 'metrics': {}}}]}, '暂无可用评分')]:
            with self.subTest(kind=kind, body=body):
                self.reply(body)
                intel = risk.fetch_intel(kind, [A])[A]
                result = risk.assess(row, intel, {})
                self.assertEqual(result['priority'], 'P3')
                self.assertIn(phrase, ''.join(result['gaps']))

    def test_nvd_batched_id_lookup_no_raw_metadata(self):
        self.reply({'totalResults': 1, 'vulnerabilities': [
            {'cve': {'id': B, 'metrics': {}, 'references': [HIDDEN]}}]})
        items = risk.fetch_intel('nvd', [A, B])
        self.assertIs(items[A]['nvd_listed'], False)
        self.assertIs(items[B]['nvd_listed'], True)
        self.assertIsNone(items[B]['cvss'])
        self.assertNotIn(HIDDEN, json.dumps(items))
        self.check_request('services.nvd.nist.gov', '/rest/json/cves/2.0?cveIds=' + A + ',' + B)

    def test_reject_invalid_selection_before_open(self):
        for invalid in [A, [], None, {}, [A, A], [A.lower()], [True], [{}], [A, A + '\n'], [' ' + A],
                        [A + '&q=x'], ['CVE-２０９９-9999'], ['CVE-2099-123'], ['CVE-2099-' + '9' * 20],
                        ['CVE-2099-%04d' % n for n in range(11)]]:
            with self.subTest(ids=invalid), self.assertRaises(AppError):
                risk.fetch_intel('nvd', invalid)
        with self.assertRaises(AppError):
            risk.fetch_intel('https://example.invalid', [A])
        self.https.assert_not_called()

    def test_no_redirect_including_same_host(self):
        for location in ['https://example.invalid/' + HIDDEN, '/other']:
            self.https.reset_mock()
            response = self.reply({}, 302, Location=location)
            with self.assertRaises(AppError) as error:
                risk.fetch_intel('kev', [A])
            self.assertEqual(error.exception.status, 502)
            self.assertNotIn(HIDDEN, str(error.exception))
            self.assertTrue(response.closed)
            self.https.return_value.request.assert_called_once()

    def test_bad_or_partial_responses_never_imply_absence(self):
        for kind, raw in [('kev', {'count': 0, 'vulnerabilities': []}),
                          ('kev', {'count': 2, 'vulnerabilities': [{'cveID': C}]}),
                          ('kev', {'count': 1, 'vulnerabilities': [{'cveID': C}]}),
                          ('kev', {'count': 1, 'vulnerabilities': [{'cveID': A, 'kev': False}]}),
                          ('kev', [{'cveID': C}]), ('kev', {'vulnerabilities': [{'cveID': C}]}),
                          ('epss', {'total': 1, 'data': [{'cve': C, 'epss': 0.4}]}),
                          ('epss', {'total': 1, 'data': []}),
                          ('epss', {'status-code': 404, 'total': 0, 'data': []}),
                          ('nvd', {'totalResults': 1, 'vulnerabilities': [{'cve': {'id': C}}]}),
                          ('nvd', {'totalResults': False, 'vulnerabilities': []})]:
            with self.subTest(raw=raw):
                self.reply(raw)
                with self.assertRaises(AppError) as error:
                    risk.fetch_intel(kind, [A])
                self.assertEqual(error.exception.status, 502)

    def test_read_limits_deadline_and_sanitized_errors(self):
        valid = {'total': 0, 'data': []}
        for body, options in [(b'\xff', {}), (HIDDEN.encode(), {}), (valid, {'status': 429}),
                              (valid, {'Content-Length': '100'}), (valid, {'media': 'text/html'}),
                              (valid, {'Content-Encoding': 'gzip'}), (b' ' * (risk._LIMIT + 1), {}),
                              (valid, {'Content-Length': str(risk._LIMIT + 1)})]:
            with self.subTest(options=options):
                self.reply(body, **options)
                with self.assertRaises(AppError) as error:
                    risk.fetch_intel('epss', [A])
                self.assertEqual(error.exception.status, 502)
                self.assertNotIn(HIDDEN, str(error.exception))
        self.reply(valid)
        with patch.object(risk.time, 'monotonic', side_effect=[0, 13]), self.assertRaises(AppError):
            risk.fetch_intel('epss', [A])
        for exc in [TimeoutError(HIDDEN), ssl.SSLError(HIDDEN), risk.HTTPException(HIDDEN)]:
            self.https.reset_mock()
            self.https.return_value.request.side_effect = exc
            with self.assertRaises(AppError) as error:
                risk.fetch_intel('nvd', [B])
            self.assertNotIn(HIDDEN, str(error.exception))
            self.https.return_value.close.assert_called_once()


class AssessmentTests(Synthetic):
    def setUp(self):
        super().setUp()
        self.row = {'cve': A, 'asset_id': 'sample', 'node': 'zone', 'component': 'demo', 'version': '1.0',
                    'confirmed': True, 'status': 'open', 'severity': 'medium', 'cvss': None,
                    'exposure': 'internal', 'criticality': 'medium', 'evidence': HIDDEN, 'owner': HIDDEN}
        self.intel = {'cve': A, 'kev': False, 'epss': 0.0, 'cvss': 4.0, 'updated': NOW}
        self.event = {'id': 'sample', 'title': HIDDEN, 'priority': 3, 'last': NOW, 'state': 'working'}
        self.links = {'asset': {'stable': 'asset_id=sample', 'node': 'zone'}, 'events': [self.event], 'gaps': []}

    def tearDown(self):
        self.https.assert_not_called()

    def test_high_confidence_and_no_free_text_or_mutation(self):
        args = self.row, self.intel, self.links
        before = deepcopy(args)
        result = risk.assess(*args)
        self.assertEqual(args, before)
        self.assertEqual(result, risk.assess(*args))
        self.assertEqual(set(result), {'priority', 'confidence', 'severity', 'reasons', 'gaps'})
        self.assertEqual((result['priority'], result['severity'], result['confidence']), ('P2', 'medium', 'high'))
        self.assertEqual(result['gaps'], [])
        self.assertNotIn(HIDDEN, json.dumps(result))
        reasons = ''.join(result['reasons'])
        self.assertIn('未收录', reasons)
        self.assertIn('EPSS', reasons)
        self.assertIn('不能证明', reasons)

    def test_pending_gates_even_for_known_exploitation(self):
        self.intel.update(kev=True, epss=1, cvss=10)
        for change in [{'confirmed': False}, {'confirmed': 'true'}, {'status': 'pending'},
                       {'asset_id': '', 'ip': '192.0.2.1'}]:
            with self.subTest(change=change):
                result = risk.assess({**self.row, **change}, self.intel, {})
                self.assertEqual((result['priority'], result['confidence']), ('pending', 'low'))
                self.assertIn('已知被利用', ''.join(result['reasons']))
                self.assertTrue(result['gaps'])
        for field, value in [('asset_id', 'other'), ('node', 'other')]:
            result = risk.assess({**self.row, field: value}, self.intel, self.links)
            self.assertEqual(result['priority'], 'pending')
            self.assertIn('身份冲突', ''.join(result['gaps']))

    def test_current_kev_not_listed_unknown_and_stale(self):
        self.row['severity'] = 'low'
        intel = {'cve': A, 'updated': NOW, 'kev': True}
        self.assertEqual(risk.assess(self.row, intel, {})['priority'], 'P1')
        for change, phrase in [({'kev': False}, '未收录'), ({'kev': None}, '信息未知'),
                               ({'updated': NOW - 31 * DAY}, '过时'), ({'updated': 0}, '更新时间未知'),
                               ({'updated': NOW + DAY}, '异常'), ({'cve': C}, '编号与报告不符')]:
            with self.subTest(change=change):
                result = risk.assess(self.row, {**intel, **change}, {})
                self.assertEqual(result['priority'], 'P4')
                self.assertIn(phrase, ''.join(result['reasons'] + result['gaps']))

    def test_independent_expiration_and_thresholds(self):
        self.intel.update(kev=True, kev_updated=NOW - 31 * DAY, epss=0.1, epss_updated=NOW - 7 * DAY,
                          cvss=9.9, nvd_updated=NOW - 31 * DAY)
        result = risk.assess(self.row, self.intel, {})
        self.assertEqual((result['priority'], result['severity']), ('P2', 'medium'))
        self.assertEqual(sum('过时' in gap for gap in result['gaps']), 2)
        self.assertTrue(any('已知被利用' in gap and '过时' in gap for gap in result['gaps']))
        self.intel['epss_updated'] -= 1
        self.assertEqual(risk.assess(self.row, self.intel, {})['priority'], 'P3')
        self.intel.update(epss_updated=NOW, epss=0.09999)
        result = risk.assess(self.row, self.intel, {})
        self.assertEqual(result['priority'], 'P3')
        self.assertIn('9.999%', ''.join(result['reasons']))

    def test_local_event_needs_link_recent_time_priority_and_state(self):
        for change in [{'last': NOW - 30 * DAY - 1}, {'last': NOW + 1}, {'priority': 2},
                       {'state': 'benign'}, {'state': 'closed'}, {'state': 'merged'}]:
            with self.subTest(change=change):
                links = {**self.links, 'events': [{**self.event, **change}]}
                self.assertEqual(risk.assess(self.row, {}, links)['priority'], 'P3')
        self.links.update(asset=None, gaps=[HIDDEN])
        result = risk.assess(self.row, {}, self.links)
        self.assertEqual(result['priority'], 'P3')
        self.assertIn('资产匹配', ''.join(result['gaps']))
        self.assertNotIn(HIDDEN, json.dumps(result))

    def test_cvss_boundaries_and_severity_conflict(self):
        self.row['severity'] = 'unknown'
        for score, level, priority in [(0, 'low', 'P4'), (3.9, 'low', 'P4'), (4, 'medium', 'P3'),
                                       (6.9, 'medium', 'P3'), (7, 'high', 'P2'), (8.9, 'high', 'P2'),
                                       (9, 'critical', 'P2'), (10, 'critical', 'P2'), (None, 'unknown', 'pending')]:
            with self.subTest(score=score):
                result = risk.assess({**self.row, 'cvss': score}, {}, {})
                self.assertEqual((result['severity'], result['priority']), (level, priority))
        self.row['severity'] = 'high'
        result = risk.assess(self.row, self.intel, {})
        self.assertEqual(result['severity'], 'high')
        self.assertIn('不一致', ''.join(result['gaps']))
        self.intel['cvss'] = 9.5
        self.assertEqual(risk.assess(self.row, self.intel, {})['severity'], 'critical')

    def test_context_and_report_only_identifiers(self):
        self.row.update(cve='REPORT-8', severity='high', exposure='external', status='reviewing')
        self.intel.update(kev=True)
        result = risk.assess(self.row, self.intel, {})
        self.assertIn('标准 CVE', ''.join(result['gaps']))
        self.assertEqual(result['priority'], 'P2')
        self.row['criticality'] = 'high'
        self.assertEqual(risk.assess(self.row, {}, {})['priority'], 'P1')
        self.row.update(severity='critical', criticality='low')
        self.assertEqual(risk.assess(self.row, {}, {})['priority'], 'P1')
        self.row.update(severity='low', criticality='high')
        self.assertEqual(risk.assess(self.row, {}, self.links)['priority'], 'P3')

    def test_completed_work_is_not_reopened_by_public_data(self):
        self.intel.update(kev=True, cvss=9.9)
        for status in ['accepted', 'resolved', 'false_positive']:
            result = risk.assess({**self.row, 'status': status}, self.intel, self.links)
            self.assertEqual((result['priority'], result['severity']), ('P4', 'critical'))
            self.assertIn('末级', result['reasons'][0])

    def test_missing_coverage_and_untrusted_cache_values(self):
        self.row.update(component='', version='', exposure='unknown', criticality='unknown', evidence='', owner='')
        self.intel.update(epss=True, cvss=float('nan'), kev=1)
        result = risk.assess(self.row, self.intel, {})
        self.assertEqual((result['priority'], result['confidence']), ('P3', 'medium'))
        self.assertEqual(sum('数据异常' in gap for gap in result['gaps']), 3)
        for phrase in ['组件', '版本', '暴露面', '重要性', '责任人']:
            self.assertIn(phrase, ''.join(result['gaps']))
