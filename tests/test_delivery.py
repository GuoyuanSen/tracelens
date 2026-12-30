"""Enterprise handoff checks use only packaging inputs and disposable synthetic copies."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts import delivery

ROOT = Path(__file__).resolve().parents[1]


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def cli(self, *args, directory=ROOT, status=0):
        # The inherited configuration would try to use an unrelated directory and backend.
        env = {key: os.environ[key] for key in ('PATH', 'SystemRoot', 'LANG') if key in os.environ}
        env.update({key: str(self.root) for key in ('HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP')})
        unused = self.root / 'unused'
        env.update(TRACELENS_MODE='live', TRACELENS_DATA_DIR=str(unused), TEAM_BACKEND='postgres',
                   TEAM_AUTH_MODE='oidc', TEAM_OIDC_SECRET_FILE=str(unused), TRACELENS_TDP_KEY='synthetic-value',
                   TRACELENS_MAC_SIGN_IDENTITY='synthetic-value', TEAM_DB_PASSWORD='synthetic-value')
        proc = subprocess.run([sys.executable, '-ISB', str(directory / 'scripts/delivery.py'), *args],
                              cwd=self.root, env=env, capture_output=True, timeout=100)
        self.assertEqual(proc.returncode, status, (proc.stdout, proc.stderr))
        self.assertFalse(unused.exists())
        self.assertFalse(list(self.root.glob('tracelens-delivery-*')))
        if status == 2:
            return
        self.assertFalse(proc.stderr)
        for value in (str(self.root), 'synthetic-value', '192.0.2.10', '合成验收记录', 'delivery.invalid'):
            self.assertNotIn(value, proc.stdout.decode())
        doc = json.loads(proc.stdout)
        self.assertEqual(doc['ok'], status == 0)
        self.assertFalse(doc['admission']['allowed'])
        states = {row['id']: row['status'] for row in doc['admission']['checks']}
        self.assertTrue({'configuration', 'credential_protection', 'backup_protection', 'license', 'support',
                         'windows_certificate', 'windows_signature', 'mac_signature', 'mac_certificate',
                         'mac_notarization'} <= states.keys())
        self.assertEqual(set(states.values()), {'not_verified'})
        self.assertEqual(set(states), set(doc['admission']['blockers']))
        return doc

    def test_independent_installations_and_legacy_migrations(self):
        for edition in ('Local', 'Team'):
            with self.subTest(edition=edition):
                doc = self.cli('drill', '--edition', edition, '--cases', '201')
                self.assertTrue(doc['synthetic'])
                self.assertEqual(doc['source'], 'checkout_preview')
                self.assertEqual([row['copy'] for row in doc['runs']], [1, 2])
                self.assertEqual(len({row['install']['snapshot_sha256'] for row in doc['runs']}), 2)
                for run in doc['runs']:
                    self.assertEqual(run['edition'], edition)
                    self.assertEqual(run['version'], doc['version'])
                    self.assertGreater(run['assets'], 0)
                    install, upgrade = run['install'], run['upgrade']
                    self.assertEqual(install['files'], 5 if edition == 'Team' else 3)
                    self.assertGreater(install['readiness']['unknown'], 0)
                    self.assertGreater(install['archive_bytes'], 0)
                    self.assertGreater(install['workspace_bytes'], 0)
                    self.assertEqual(install['rejected'], ['checksum_mismatch', 'destination_exists'])
                    for key in ('investigation', 'note_preserved', 'post_snapshot_write_excluded'):
                        self.assertTrue(install[key])
                    if edition == 'Team':
                        self.assertTrue(install['account_isolation'] and install['revocation'])
                    self.assertEqual(upgrade['cases'], 201)
                    self.assertFalse(upgrade['historical_binary'])
                    for key in ('idempotent', 'rollback_byte_identical', 'post_upgrade_write_excluded'):
                        self.assertTrue(upgrade[key])

    def test_gate_blocks_even_after_successful_drills(self):
        doc = self.cli('gate', '--edition', 'Local', '--cases', '1', status=1)
        self.assertEqual(doc['error'], 'external_review_required')
        self.assertEqual(len(doc['runs']), 2)
        self.assertTrue(all(run['ok'] for run in doc['runs']))

    def test_no_real_targets_or_waivers(self):
        for args in [('--copies', '1'), ('--copies', '6'), ('--cases', '0'), ('--cases', '1001'),
                     ('--url', 'https://delivery.invalid'), ('--data-dir', str(self.root)),
                     ('--cert', 'example'), ('--approve',), ('--edition', 'Desktop')]:
            with self.subTest(args=args):
                self.cli('drill', *args, status=2)

    def test_template_and_dependency_drift(self):
        for edition, name, old, replacement in [
            ('Local', '.env.example', b'TRACELENS_AI_KEY=', b'TRACELENS_AI_KEY=0'),
            ('Team', 'deploy/team.env.example', b'TEAM_BIND=127.0.0.1', b'TEAM_BIND=0.0.0.0'),
            ('Team', 'deploy/team.env.example', b'TEAM_OIDC_SECRET=', b'TEAM_OIDC_SECRET=synthetic-value'),
            ('Team', 'deploy/team.env.example', b'TEAM_THREATBOOK_ENABLED=0', b'TEAM_THREATBOOK_ENABLED=1'),
            ('Team', 'Dockerfile', b'waitress==', b'waitress>='),
        ]:
            with self.subTest(name=name, setting=old):
                doc, files = delivery.preview(ROOT, edition)
                files[name] = files[name].replace(old, replacement)
                with self.assertRaises(delivery.CheckError) as error:
                    delivery.metadata(edition, doc['version'], files)
                self.assertNotIn('synthetic-value', str(error.exception))

    def test_required_runtime_entries_and_edition_separation(self):
        for edition, name, wrong in [('Local', 'start.command', 'tracelens/team.py'),
                                     ('Team', 'tracelens/static/login.js', 'run.py')]:
            doc, files = delivery.preview(ROOT, edition)
            with self.assertRaisesRegex(delivery.CheckError, 'mixed_edition'):
                delivery.metadata(edition, doc['version'], {**files, wrong: b'x'})
            del files[name]
            with self.assertRaisesRegex(delivery.CheckError, 'required_files'):
                delivery.metadata(edition, doc['version'], files)

    def test_generated_manifest_matches_files_and_detects_corruption_before_execution(self):
        doc, files = delivery.preview(ROOT, 'Local')
        dest = self.root / 'release'
        with ZipFile(io.BytesIO(), 'w') as z:
            for name, raw in files.items():
                z.writestr('release/' + name, raw)
            manifest = delivery.archive_manifest(z, 'release', 'Local', doc['version'])
            self.assertEqual(manifest, delivery.encode(doc))
            z.writestr('release/' + delivery.MANIFEST, manifest)
            z.extractall(self.root)
        report = self.cli('inspect', directory=dest)
        self.assertEqual(report['source'], 'distribution')
        self.assertEqual(report['manifest_sha256'], delivery.digest(manifest))
        self.assertEqual(report['dependencies']['direct'], [])
        self.cli('drill', '--edition', 'Local', directory=dest, status=1)
        target = dest / 'tracelens/static/app.js'
        target.write_bytes(b'synthetic-value')
        failed = self.cli('drill', directory=dest, status=1)
        self.assertEqual(failed['error'], 'manifest_mismatch')
        self.assertEqual(failed['runs'], [])
        target.unlink()
        self.assertEqual(self.cli('inspect', directory=dest, status=1)['error'], 'FileNotFoundError')

    def test_reject_unsafe_manifest_before_opening_any_member(self):
        path = self.root / delivery.MANIFEST
        for name in ('../run.py', '/run.py', 'scripts/../run.py', r'docs\x.md', '.env', 'deploy/users',
                     'deploy/secrets/cert.pem', 'tracelens/config.json', 'tracelens/key.p12'):
            path.write_bytes(delivery.encode(dict(edition='Local', files={name: {}})))
            with patch.object(delivery, 'load_files', side_effect=AssertionError('unexpected read')):
                with self.assertRaisesRegex(delivery.CheckError, 'manifest_files'):
                    delivery.distribution(self.root)
        path.write_bytes(b'{"files": {}, "files": {}}')
        with self.assertRaisesRegex(delivery.CheckError, 'duplicate_key'):
            delivery.distribution(self.root)

    def test_reject_unlisted_data_without_opening(self):
        (self.root / delivery.MANIFEST).write_bytes(delivery.encode(dict(edition='Local', files={'run.py': {}})))
        (self.root / '.env').write_bytes(b'synthetic-value')
        with patch.object(delivery, 'load_files', side_effect=AssertionError('unexpected read')):
            with self.assertRaisesRegex(delivery.CheckError, 'unexpected_file'):
                delivery.distribution(self.root)

    @unittest.skipIf(os.name == 'nt', 'POSIX links')
    def test_reject_symlinked_folders_and_hardlinked_members(self):
        (self.root / 'other').mkdir()
        (self.root / 'scripts').symlink_to(self.root / 'other', target_is_directory=True)
        with self.assertRaisesRegex(delivery.CheckError, 'linked_directory'):
            delivery.read(self.root, 'scripts/delivery.py', 1024)
        path = self.root / 'run.py'
        path.write_bytes(b'synthetic-value')
        os.link(path, self.root / 'another')
        with self.assertRaisesRegex(delivery.CheckError, 'file_type_or_size'):
            delivery.read(self.root, 'run.py', 1024)
