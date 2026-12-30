"""Offline tests of the packaging configuration. No keychain or CA access."""
import tempfile
from pathlib import Path
import unittest

from desktop.sign_windows import commands


class WindowsSigning(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name).resolve()
        (root/'dist'/'TraceLens').mkdir(parents=True)
        for name in ('TraceLens.exe', 'TraceLens-MCP.exe'):
            (root/'dist'/'TraceLens'/name).touch()
        self.tool = root/'signtool.exe'
        self.tool.touch()

    def plan(self, phase='app', version='3.9.0', tool=None, key='A'*40, timestamp='https://tsa.example.invalid/sign'):
        return commands(self.root, version, phase, tool or self.tool, key, timestamp)

    def test_only_fixed_outputs_and_verify_each(self):
        plan = self.plan()
        self.assertEqual([row[1] for row in plan], ['sign','verify']*2)
        for sign, verify in zip(plan[::2], plan[1::2]):
            self.assertEqual(sign[-1], verify[-1])
            self.assertEqual(sign.count('SHA256'), 2)
        folder = self.root/'installers'
        folder.mkdir()
        (folder/'TraceLens-Windows-x64-v3.9.0-Setup.exe').touch()
        self.assertEqual(len(self.plan('installer')), 2)
        with self.assertRaises(ValueError):
            self.plan('installer', version='4.0.0')

    def test_reject_unsafe_inputs_before_signing(self):
        for fields in [dict(timestamp='http://tsa.example.invalid'),dict(timestamp='https://a:b@example.invalid'),
                       dict(timestamp='https://tsa.example.invalid?key=private'),dict(key='none'),
                       dict(phase='custom'),dict(tool=Path('signtool.exe')),dict(version='../../sample')]:
            with self.assertRaises(ValueError):
                self.plan(**fields)
