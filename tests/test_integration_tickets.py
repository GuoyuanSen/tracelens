"""Synthetic single-ticket responses. No configuration, credentials or network."""
from copy import deepcopy
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from tracelens.integration_tickets import fetch
from tracelens.tdp import AppError


UPDATED = 1_704_067_200  # 2024-01-01 00:00:00 UTC
NOW = UPDATED + 30
SYS_ID = 'a' * 32
JIRA = dict(kind='jira', project='OPS')
CHANGE = dict(kind='servicenow', project='change_request')
INCIDENT = dict(kind='servicenow', project='incident')
WEBHOOK = dict(kind='webhook')
RECEIPT = dict(ref='EV-42', state='running', observed=UPDATED)


class TicketTests(unittest.TestCase):
    def setUp(self):
        registry = ModuleType('tracelens.integration_registry')
        self.get = registry.get_json = Mock()
        for guard in (patch.dict('sys.modules', {registry.__name__: registry}),
                      patch('socket.socket', side_effect=AssertionError('unexpected network'))):
            guard.start()
            self.addCleanup(guard.stop)

    def assertRecord(self, record, ref, state, observed=NOW, version=''):
        self.assertEqual(set(record), {'ref', 'state', 'observed', 'summary', 'version'})
        self.assertEqual((record['ref'], record['state'], record['observed'], record['version']),
                         (ref, state, observed, version))
        self.assertRegex(record['summary'], r'^[\u4e00-\u9fff，。]+$')
        self.assertNotIn('PRIVATE', str(record))

    def test_demo_is_offline_and_explicit_receipt_takes_precedence(self):
        for profile, ref, state, version in ((JIRA, 'OPS-42', 'running', ''),
                                             (CHANGE, SYS_ID, 'pending', ''),
                                             (INCIDENT, SYS_ID, 'pending', ''),
                                             (WEBHOOK, 'EV-42', 'succeeded', '2.4.3')):
            self.assertRecord(fetch(dict(profile, demo=True), ref, None, NOW), ref, state, NOW, version)
        demo = dict(WEBHOOK, demo=True)
        self.assertRecord(fetch(demo, 'EV-42', RECEIPT, NOW), 'EV-42', 'running', UPDATED)
        with self.assertRaises(AppError):
            fetch(demo, 'EV-42', {}, NOW)
        self.get.assert_not_called()

    def test_bad_input_never_reaches_transport(self):
        invalid = [None, 42, [], {}, '', ' ', 'https://PRIVATE.invalid', '../42', '%2f', 'OPS-42\n']
        for profile, refs in ((JIRA, ['OPS-0', 'OPS-01', 'OPS-４２', 'ops-42', 'OTHER-42', 'OPS-42?x',
                                     'OPS-42/extra', 'OPS-' + '1' * 19, ' OPS-42']),
                              (CHANGE, ['a' * 31, 'a' * 33, 'A' * 32, 'g' * 32, SYS_ID + '#', 'CHG42']),
                              (WEBHOOK, ['a' * 65, 'EV-42@PRIVATE', 'EV 42', 'EV-42\n', 'EV-42?x'])):
            for ref in invalid + refs:
                payload = dict(RECEIPT, ref=ref) if profile == WEBHOOK else None
                with self.subTest(ref=ref), self.assertRaises(AppError):
                    fetch(profile, ref, payload, NOW)
        for profile in (None, {}, [], {'kind': []}, {'kind': 'patch'}, {'kind': 'jira'},
                        dict(JIRA, enabled=False), dict(JIRA, demo='yes'), dict(JIRA, project='OPS/42')):
            with self.subTest(profile=profile), self.assertRaises(AppError):
                fetch(profile, 'OPS-42', None, NOW)
        for table in (None, 'task', 'incident/../sys_user', [], 'change_request?x'):
            with self.subTest(table=table), self.assertRaises(AppError):
                fetch(dict(CHANGE, project=table), SYS_ID, None, NOW)
        for now in (None, True, 0, -1, float(NOW), NOW * 1000):
            with self.subTest(now=now), self.assertRaises(AppError):
                fetch(JIRA, 'OPS-42', None, now)
        for profile, ref in ((JIRA, 'OPS-42'), (INCIDENT, SYS_ID)):
            for payload in ({}, RECEIPT, '', False, []):
                with self.subTest(payload=payload), self.assertRaises(AppError):
                    fetch(profile, ref, payload, NOW)
        self.get.assert_not_called()

    def test_jira_single_read_offset_and_redaction(self):
        profile = dict(JIRA, headers={'Authorization': 'Bearer PRIVATE'}, base_url='https://PRIVATE.invalid')
        fields = dict(status=dict(statusCategory=dict(key='indeterminate'), name='PRIVATE'),
                      updated='2024-01-01T08:00:00.999+0800', summary='PRIVATE', comment='PRIVATE',
                      fixVersions=[{'name': 'PRIVATE'}])
        issue = self.get.return_value = dict(key='OPS-42', fields=fields, self='https://PRIVATE.invalid')
        before = deepcopy((profile, issue))
        record = fetch(profile, 'OPS-42', None, NOW)
        self.get.assert_called_once_with(profile, '/rest/api/3/issue/OPS-42?fields=status,resolution,updated')
        self.assertRecord(record, 'OPS-42', 'running', UPDATED)
        self.assertEqual((profile, issue), before)

    def test_read_time_when_update_field_is_absent(self):
        ref = 'OPS-' + '1' * 18
        self.get.return_value = dict(key=ref, fields=dict(status=dict(name='Open')))
        self.assertRecord(fetch(JIRA, ref, None, NOW), ref, 'pending')
        self.get.return_value = dict(result=dict(sys_id=SYS_ID, state='2'))
        self.assertRecord(fetch(INCIDENT, SYS_ID, None, NOW), SYS_ID, 'running')

    def test_jira_done_includes_negative_outcomes(self):
        for key, name, reason, state in (
            ('new', 'PRIVATE', None, 'pending'), ('done', 'Done', None, 'succeeded'),
            ('done', 'Closed', 'Fixed', 'succeeded'), ('done', 'Canceled', None, 'cancelled'),
            ('done', 'Failed', None, 'failed'), ('done', 'Closed', "Won't Fix", 'cancelled'),
            ('done', 'Closed', 'PRIVATE', 'unknown'), ('custom', 'PRIVATE', None, 'unknown'),
            ('', 'In Progress', None, 'running'),
        ):
            with self.subTest(name=name, reason=reason):
                status = dict(name=name, statusCategory=dict(key=key))
                fields = dict(status=status, resolution=dict(name=reason) if reason else None,
                              updated='2024-01-01T00:00:00Z')
                self.get.return_value = dict(key='OPS-42', fields=fields)
                self.assertRecord(fetch(JIRA, 'OPS-42', None, NOW), 'OPS-42', state, UPDATED)

    def test_rejects_moved_or_malformed_issues(self):
        fields = dict(status=dict(name='Done'))
        issue = dict(key='OPS-42', fields=fields)
        for result in (None, [], {}, dict(issue, key='OPS-43'), dict(issue, key='OTHER-42'),
                       dict(issue, fields=dict(fields, project={'key': 'OTHER'})),
                       dict(issue, fields=[]), dict(issue, fields={}), dict(issue, fields={'status': {}}),
                       dict(issue, fields={'status': {'statusCategory': []}}),
                       dict(issue, fields=dict(fields, resolution='PRIVATE'))):
            with self.subTest(result=result), self.assertRaises(AppError) as err:
                self.get.return_value = result
                fetch(JIRA, 'OPS-42', None, NOW)
            self.assertEqual(err.exception.status, 502)
            self.assertNotIn('PRIVATE', str(err.exception))

    def test_servicenow_single_read_utc_and_table_specific_state(self):
        for profile, code, close, state in (
            (INCIDENT, '1', '', 'pending'), (INCIDENT, 2, '', 'running'),
            (INCIDENT, '3', '', 'pending'), (INCIDENT, '6', '', 'succeeded'),
            (INCIDENT, '7', '', 'succeeded'), (INCIDENT, '8', '', 'cancelled'),
            (CHANGE, '-5', '', 'pending'), (CHANGE, -1, '', 'running'), (CHANGE, 0, '', 'running'),
            (CHANGE, '3', 'successful', 'succeeded'), (CHANGE, '3', 'unsuccessful', 'failed'),
            (CHANGE, '3', '', 'unknown'), (CHANGE, '3', 'successful_issues', 'unknown'),
            (CHANGE, '4', '', 'cancelled'), (CHANGE, 'PRIVATE', '', 'unknown'),
        ):
            table = profile['project']
            with self.subTest(table=table, code=code, close=close):
                self.get.reset_mock()
                row = dict(sys_id=SYS_ID, sys_class_name=table, state=code, close_code=close,
                           sys_updated_on='2024-01-01 00:00:00', description='PRIVATE')
                self.get.return_value = dict(result=row)
                self.assertRecord(fetch(profile, SYS_ID, None, NOW), SYS_ID, state, UPDATED)
                path = '/api/now/table/' + table + '/' + SYS_ID
                path += '?sysparm_fields=sys_id,sys_class_name,state,sys_updated_on'
                self.get.assert_called_once_with(profile, path + (',close_code' if profile == CHANGE else ''))

    def test_servicenow_rejects_wrong_id_table_lists_and_malformed_states(self):
        row = dict(sys_id=SYS_ID, state='7')
        for result in ([row], {}, None, dict(row, sys_id='b' * 32), dict(row, sys_class_name='change_request'),
                       dict(row, state=None), dict(row, state=True), dict(row, state={})):
            with self.subTest(result=result), self.assertRaises(AppError) as err:
                self.get.return_value = dict(result=result)
                fetch(INCIDENT, SYS_ID, None, NOW)
            self.assertEqual(err.exception.status, 502)

    def test_invalid_or_future_source_time_is_not_replaced_with_now(self):
        for value in (None, '', 0, True, 'PRIVATE', '2024-01-01T00:00:31Z', '2024-01-01 00:00:31'):
            with self.subTest(value=value, kind='jira'), self.assertRaises(AppError):
                self.get.return_value = dict(key='OPS-42', fields=dict(status=dict(name='Done'), updated=value))
                fetch(JIRA, 'OPS-42', None, NOW)
            with self.subTest(value=value, kind='servicenow'), self.assertRaises(AppError):
                self.get.return_value = dict(result=dict(sys_id=SYS_ID, state='2', sys_updated_on=value))
                fetch(INCIDENT, SYS_ID, None, NOW)

    def test_transport_failure_does_not_expose_url_or_credentials(self):
        for exc in (AppError('Bearer PRIVATE', 503, True), OSError('https://PRIVATE.invalid')):
            with self.subTest(exc=exc), self.assertRaises(AppError) as err:
                self.get.side_effect = exc
                fetch(JIRA, 'OPS-42', None, NOW)
            self.assertNotIn('PRIVATE', str(err.exception))
            if isinstance(exc, AppError):
                self.assertEqual((err.exception.status, err.exception.retryable), (503, True))

    def test_receipt_all_states_and_optional_version(self):
        for state in ('pending', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'):
            payload = dict(RECEIPT, state=state, version='v2.4.3', observed=NOW)
            before = dict(payload)
            self.assertRecord(fetch(WEBHOOK, 'EV-42', payload, NOW), 'EV-42', state, NOW, 'v2.4.3')
            self.assertEqual(payload, before)
        self.assertRecord(fetch(WEBHOOK, 'EV-42', RECEIPT, NOW), 'EV-42', 'running', UPDATED)
        for version in ('', '1.2', 'v1.2.3.4', '10.0.300.1'):
            result = fetch(WEBHOOK, 'EV-42', dict(RECEIPT, version=version), NOW)
            self.assertRecord(result, 'EV-42', 'running', UPDATED, version)
        self.get.assert_not_called()

    def test_receipt_fields_and_types_are_strict(self):
        invalid = [None, [], {}, 'PRIVATE', dict(RECEIPT, extra='PRIVATE'), dict(RECEIPT, ref='EV-43')]
        invalid += [{k: v for k, v in RECEIPT.items() if k != field} for field in RECEIPT]
        invalid += [dict(RECEIPT, state=v) for v in (None, [], 'done', 'FAILED', 'PRIVATE')]
        invalid += [dict(RECEIPT, observed=v) for v in (0, -1, True, NOW + 1, str(NOW), float(NOW), NOW * 1000)]
        invalid += [dict(RECEIPT, version=v) for v in (None, 2, [], 'PRIVATE', 'v2.3\n', '192.0.2.1',
                                                      'https://PRIVATE.invalid')]
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(AppError) as err:
                fetch(WEBHOOK, 'EV-42', payload, NOW)
            self.assertNotIn('PRIVATE', str(err.exception))
        self.get.assert_not_called()
