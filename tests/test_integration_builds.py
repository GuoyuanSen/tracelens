"""Offline CI and patch receipts. The only transport is a synthetic registry."""
from copy import deepcopy
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from tracelens.integration_builds import fetch
from tracelens.tdp import AppError


UPDATED = 1_735_689_600  # 2025-01-01 00:00:00 UTC
NOW = UPDATED + 60
GITLAB = dict(kind='gitlab', project='7', base_url='https://git.invalid',
              headers={'PRIVATE-TOKEN': 'PRIVATE'})
JENKINS = dict(kind='jenkins', project='Build_2.1-rc', base_url='https://ci.invalid/prefix',
               headers={'Authorization': 'Bearer PRIVATE'})
PATCH = dict(kind='patch')
PIPELINE = dict(id=42, project_id=7, status='success')
BUILD = dict(number=42, url='https://ci.invalid/prefix/job/Build_2.1-rc/42/', building=False, result='SUCCESS')
RECEIPT = dict(ref='PATCH-42', state='succeeded', observed=UPDATED)


class IntegrationBuildsTests(unittest.TestCase):
    def setUp(self):
        registry = ModuleType('tracelens.integration_registry')
        self.read = registry.get_json = Mock()
        for guard in (patch.dict(sys.modules, {registry.__name__: registry}),
                      patch('socket.socket', side_effect=AssertionError('unexpected network'))):
            guard.start()
            self.addCleanup(guard.stop)

    def check_record(self, record, state='succeeded', observed=NOW, ref='42', version=''):
        self.assertEqual(set(record), {'ref', 'state', 'observed', 'summary', 'version'})
        self.assertEqual(record['ref'], ref)
        self.assertEqual(record['state'], state)
        self.assertIs(type(record['observed']), int)
        self.assertEqual(record['observed'], observed)
        self.assertEqual(record['version'], version)
        self.assertRegex(record['summary'], r'[\u4e00-\u9fff]')
        for token in ('PRIVATE', 'https://', 'Build_2.1-rc'):
            self.assertNotIn(token, str(record))

    def test_gitlab_reads_only_the_pipeline_id_and_preserves_observation(self):
        for project in ('7', 7):
            for stamp in ('2025-01-01T00:00:00Z', '2025-01-01T08:00:00.999+08:00'):
                profile = dict(GITLAB, project=project)
                data = dict(PIPELINE, updated_at=stamp, ref='PRIVATE', iid=12, user={'name': 'PRIVATE'},
                            sha='PRIVATE', web_url='https://private.invalid', version='9.9')
                before = deepcopy((profile, data))
                self.read.reset_mock()
                self.read.return_value = data
                self.check_record(fetch(profile, '42', None, NOW), observed=UPDATED)
                self.read.assert_called_once_with(profile, '/api/v4/projects/7/pipelines/42')
                self.assertEqual((profile, data), before)

    def test_gitlab_status_and_missing_update_time(self):
        groups = {'pending': ('created', 'waiting_for_resource', 'preparing', 'waiting_for_callback',
                              'pending', 'manual', 'scheduled'),
                  'running': ('running', 'canceling'), 'failed': ('failed',), 'cancelled': ('canceled',),
                  'unknown': ('skipped', 'PRIVATE')}
        for state, statuses in groups.items():
            for status in statuses:
                with self.subTest(status=status):
                    self.read.return_value = dict(PIPELINE, status=status)
                    self.check_record(fetch(GITLAB, '42', None, NOW), state)

    def test_gitlab_rejects_wrong_identity_malformed_status_and_bad_dates(self):
        for change in (dict(id=43, iid=42), dict(id='42'), dict(id=42.0), dict(project_id=8),
                       dict(project_id=None), dict(project_id=7.0), dict(status=[]), dict(status='')):
            with self.subTest(change=change), self.assertRaises(AppError):
                self.read.return_value = dict(PIPELINE, **change)
                fetch(GITLAB, '42', None, NOW)
        for stamp in (None, NOW, 'PRIVATE', '2025-01-01T00:00:00', '1970-01-01T00:00:00Z',
                      '2025-01-01T00:01:01Z', '2025-02-30T12:00:00Z'):
            with self.subTest(stamp=stamp), self.assertRaises(AppError) as error:
                self.read.return_value = dict(PIPELINE, updated_at=stamp)
                fetch(GITLAB, '42', None, NOW)
            self.assertNotIn('PRIVATE', str(error.exception))

    def test_jenkins_single_read_uses_observation_time_and_ignores_extras(self):
        self.read.return_value = dict(BUILD, fullDisplayName='PRIVATE', timestamp=UPDATED * 1000,
                                      actions=[{'parameters': ['PRIVATE']}], artifacts=['PRIVATE'])
        self.check_record(fetch(JENKINS, '42', None, NOW))
        self.read.assert_called_once_with(JENKINS, '/job/Build_2.1-rc/42/api/json')

    def test_jenkins_provisional_result_cannot_report_success(self):
        for building, result, state in ((True, 'SUCCESS', 'running'), (True, None, 'running'),
                                        (False, 'FAILURE', 'failed'), (False, 'UNSTABLE', 'failed'),
                                        (False, 'ABORTED', 'cancelled'), (False, 'NOT_BUILT', 'unknown'),
                                        (False, None, 'unknown'), (False, 'PRIVATE', 'unknown')):
            with self.subTest(building=building, result=result):
                self.read.return_value = dict(BUILD, url=BUILD['url'][:-1], building=building, result=result)
                self.check_record(fetch(JENKINS, '42', None, NOW), state)

    def test_jenkins_requires_the_configured_job_origin_prefix_and_number(self):
        for url in (None, [], BUILD['url'].replace('ci.invalid', 'PRIVATE.invalid'),
                    BUILD['url'].replace('/prefix', ''), BUILD['url'].replace('Build_2.1-rc', 'Other'),
                    BUILD['url'].replace('/42/', '/43/'), BUILD['url'] + '?token=PRIVATE'):
            with self.subTest(url=url), self.assertRaises(AppError) as error:
                self.read.return_value = dict(BUILD, url=url, fullDisplayName='Build_2.1-rc #42')
                fetch(JENKINS, '42', None, NOW)
            self.assertNotIn('PRIVATE', str(error.exception))
        for change in (dict(number=43), dict(number='42'), dict(number=42.0),
                       dict(building=0), dict(building=None), dict(result={})):
            with self.subTest(change=change), self.assertRaises(AppError):
                self.read.return_value = dict(BUILD, **change)
                fetch(JENKINS, '42', None, NOW)

    def test_invalid_paths_and_inline_ci_payloads_fail_before_transport(self):
        for profile in (GITLAB, JENKINS):
            for value in (None, True, 42, [], '0', '042', '-1', '+42', '42.0', '4e2', '４２', '42\n',
                          ' 42', '42?x=1', '42#', 'latest', '../42', '%2F', 'https://other.invalid', '1' * 20):
                with self.subTest(ref=value), self.assertRaises(AppError):
                    fetch(profile, value, None, NOW)
            for payload in ({}, [], '', False, RECEIPT):
                with self.assertRaises(AppError):
                    fetch(profile, '42', payload, NOW)
            for project in (None, True, [], '', '..', 'a/b', 'a%2Fb', 'x?y', 'x#y', 'x\n', 'x' * 129):
                with self.subTest(project=project), self.assertRaises(AppError):
                    fetch(dict(profile, project=project), '42', None, NOW)
        for project in ('0', '01', -1, 0, 7.0, 'group', '٧', 10**19):
            with self.assertRaises(AppError):
                fetch(dict(GITLAB, project=project), '42', None, NOW)
        self.read.assert_not_called()

    def test_bad_profile_or_clock(self):
        for profile in (None, [], {}, dict(kind=[]), dict(kind='jira'), dict(GITLAB, enabled=False),
                        dict(JENKINS, demo='true'), dict(JENKINS, base_url='')):
            with self.assertRaises(AppError):
                fetch(profile, '42', None, NOW)
        for value in (None, True, -1, 0, str(NOW), float(NOW), NOW * 1000):
            with self.assertRaises(AppError):
                fetch(GITLAB, '42', None, value)
        self.read.assert_not_called()

    def test_transport_errors_are_sanitized_and_bad_envelopes_rejected(self):
        for failure in (AppError('PRIVATE', 409, True), OSError('PRIVATE'), ValueError('PRIVATE')):
            self.read.side_effect = failure
            with self.assertRaises(AppError) as error:
                fetch(GITLAB, '42', None, NOW)
            self.assertNotIn('PRIVATE', str(error.exception))
            if isinstance(failure, AppError):
                self.assertEqual(error.exception.status, 409)
                self.assertTrue(error.exception.retryable)
        self.read.side_effect = None
        for value in (None, {}, [PIPELINE], 'PRIVATE'):
            self.read.return_value = value
            with self.assertRaises(AppError) as error:
                fetch(GITLAB, '42', None, NOW)
            self.assertEqual(error.exception.status, 502)

    def test_patch_preserves_exact_version_and_requires_no_remote_service(self):
        for state in ('pending', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'):
            for version in ('', '2.4', '2.4.3', 'v02.4.3.0'):
                payload = dict(RECEIPT, state=state, version=version)
                before = payload.copy()
                self.check_record(fetch(PATCH, 'PATCH-42', payload, NOW), state, UPDATED, 'PATCH-42', version)
                self.assertEqual(before, payload)
        self.check_record(fetch(PATCH, 'PATCH-42', RECEIPT, UPDATED), observed=UPDATED, ref='PATCH-42')
        self.read.assert_not_called()

    def test_patch_rejects_unmatched_unknown_or_sensitive_fields(self):
        for ref in ('', '-42', 'PATCH-42\n', 'PATCH/42', 'https://private.invalid', 'p' * 65):
            with self.assertRaises(AppError):
                fetch(PATCH, ref, dict(RECEIPT, ref=ref), NOW)
        invalid = [None, {}, [RECEIPT], 'PRIVATE', dict(RECEIPT, ref='PATCH-43'),
                   dict(RECEIPT, token='PRIVATE'), dict(RECEIPT, summary='PRIVATE')]
        for key, values in (('state', ([], True, 'success', 'PRIVATE')),
                            ('observed', (0, -1, True, '42', float(NOW), NOW * 1000, NOW + 1)),
                            ('version', (None, 2.4, [], '1.2\n', 'v1', '1.2.3.4.5', '1234567.0',
                                         'https://private.invalid', 'PRIVATE', '>=2.4.3'))):
            invalid.extend(dict(RECEIPT, **{key: value}) for value in values)
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(AppError) as error:
                fetch(PATCH, 'PATCH-42', payload, NOW)
            self.assertNotIn('PRIVATE', str(error.exception))
        self.read.assert_not_called()

    def test_demo_uses_only_synthetic_records_and_validates_supplied_receipts(self):
        with patch.dict(sys.modules, {'tracelens.integration_registry': None}):
            for kind in ('gitlab', 'jenkins'):
                self.check_record(fetch(dict(kind=kind, demo=True), '42', None, NOW))
            profile = dict(PATCH, demo=True)
            self.check_record(fetch(profile, 'PATCH-42', None, NOW), ref='PATCH-42', version='2.4.3')
            payload = dict(RECEIPT, state='failed')
            self.check_record(fetch(profile, 'PATCH-42', payload, NOW), 'failed', UPDATED, 'PATCH-42')
            with self.assertRaises(AppError):
                fetch(profile, 'PATCH-42', {}, NOW)
