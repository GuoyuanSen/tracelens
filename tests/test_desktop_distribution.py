"""Only mocked platform tools and an empty synthetic bundle. No certificate access."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from desktop import check_distribution as gate


class DistributionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = Path(tmp.name) / 'space in path' / 'TraceLens.app'
        self.app.mkdir(parents=True)
        self.team = 'SYNTHETIC0'
        run = patch.object(gate.subprocess, 'run')
        self.run = run.start()
        self.addCleanup(run.stop)
        self.run.return_value.returncode = 0

    def test_unconfigured_is_explicit_skip_and_strict_mode_fails(self):
        for strict in (False, True):
            args = ['check_distribution.py', str(self.app)] + (['--require'] if strict else [])
            with patch.object(gate.sys, 'argv', args), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(gate.main(), int(strict))
            report = json.loads(output.getvalue())
            self.assertEqual((report['status'], report['signature']), ('skipped', 'skipped'))
            self.assertFalse(report['submitted'])
        self.run.assert_not_called()

    @patch.object(gate.sys, 'platform', 'linux')
    def test_wrong_platform_skips_and_malformed_identity_fails(self):
        self.assertEqual(gate.check(self.app, self.team, 'preflight')['status'], 'skipped')
        self.assertEqual(gate.check(self.app, 'invalid" or true', 'preflight')['status'], 'failed')
        self.run.assert_not_called()

    @patch.object(gate.sys, 'platform', 'darwin')
    def test_uses_only_verification_and_policy_tools(self):
        for phase, action in [('preflight', 'notary-submission'), ('distribution', 'distribution')]:
            self.run.reset_mock()
            result = gate.check(self.app, self.team, phase)
            self.assertEqual(result['status'], 'passed')
            self.assertEqual(result['notarization'], 'not_verified')
            self.assertFalse(result['signed_by_tool'] or result['submitted'])
            verify, policy = self.run.call_args_list
            command = verify.args[0]
            self.assertEqual(command[:2], ['/usr/bin/codesign', '--verify'])
            self.assertIn('--deep', command)
            self.assertIn(self.team, command[-2])
            self.assertEqual(command[-1], str(self.app.resolve()))
            self.assertEqual(policy.args[0], ['/usr/bin/syspolicy_check', action, str(self.app.resolve())])
            for call in (verify, policy):
                self.assertEqual(set(call.kwargs['env']), {'PATH'})
                self.assertEqual(call.kwargs['stdin'], subprocess.DEVNULL)
                self.assertFalse(call.kwargs.get('shell'))
                self.assertNotIn(self.team, json.dumps(result))

    @patch.object(gate.sys, 'platform', 'darwin')
    def test_missing_tool_never_reports_success(self):
        self.run.side_effect = [subprocess.CompletedProcess([], 0), FileNotFoundError()]
        result = gate.check(self.app, self.team, 'distribution')
        self.assertEqual((result['status'], result['signature'], result['policy']), ('skipped', 'passed', 'skipped'))

    @patch.object(gate.sys, 'platform', 'darwin')
    def test_invalid_signature_or_timeout_stops_before_policy(self):
        self.run.side_effect = [subprocess.CompletedProcess([], 1), subprocess.TimeoutExpired('test', 1)]
        for _ in range(2):
            result = gate.check(self.app, self.team, 'preflight')
            self.assertEqual((result['status'], result['policy']), ('failed', 'skipped'))
        self.assertEqual(self.run.call_count, 2)
