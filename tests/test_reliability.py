"""Disposable drills and hostile backup inputs. Never load a configured workspace."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from scripts import reliability, workspace_backup as backup
from tracelens.storage import Storage

ROOT = Path(__file__).resolve().parents[1]


class TemporaryRoot(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()


class Drills(TemporaryRoot):
    def run_cli(self, *args, status=0):
        # Any use of inherited configuration would invalidate the exercise.
        env = {key: os.environ[key] for key in ('PATH', 'SystemRoot', 'LANG') if key in os.environ}
        unused = self.root / 'unused'
        env.update(HOME=str(self.root), USERPROFILE=str(self.root), TMPDIR=str(self.root), TEMP=str(self.root),
                   TMP=str(self.root), TRACELENS_DATA_DIR=str(unused), TRACELENS_MODE='live',
                   TRACELENS_INTEGRATIONS_FILE=str(unused), TEAM_BACKEND='postgres')
        proc = subprocess.run([sys.executable, '-IB', str(ROOT / 'scripts/reliability.py'), *args],
                              cwd=self.root, env=env, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, status, (proc.stdout, proc.stderr))
        self.assertFalse(unused.exists())
        self.assertFalse(list(self.root.glob('tracelens-drill-*')))
        if status != 2:
            result = json.loads(proc.stdout)
            self.assertEqual(result['ok'], status == 0)
            self.assertTrue(result['synthetic'])
            self.assertEqual(result['action'], args[0])
            self.assertNotIn(str(self.root), proc.stdout.decode())
            return result

    def test_restore_preserves_cross_file_references(self):
        report = self.run_cli('recovery')
        self.assertEqual(report['files'], 3)
        for check in ('byte_identical', 'snapshot_preserved', 'post_snapshot_writes_excluded',
                      'shared_job_link', 'source_unchanged'):
            self.assertTrue(report[check])

    def test_upgrade_indexes_beyond_list_limit_and_rolls_back(self):
        report = self.run_cli('upgrade', '--cases', '211')
        self.assertEqual(report['cases'], 211)
        for check in ('preserved', 'idempotent', 'rollback_byte_identical', 'post_upgrade_write_excluded'):
            self.assertTrue(report[check])

    def test_concurrent_http_and_reopen(self):
        report = self.run_cli('load', '--cases', '12', '--workers', '5', '--requests', '50', '--seed', '7')
        self.assertEqual((report['requests'], report['failed'], report['writes']), (50, 0, 10))
        self.assertTrue(report['writes_match'])
        self.assertEqual({key: r['requests'] for key, r in report['routes'].items()},
                         dict(note=10, detail=20, overview=10, list=10))
        self.assertLessEqual(report['p50_ms'], report['p95_ms'])
        self.assertLessEqual(report['p95_ms'], report['p99_ms'])
        self.assertGreater(report['successful_rps'], 0)

    def test_measurements_include_failed_requests(self):
        samples = [('detail', i, None if i < 100 else 'http_500') for i in range(1, 101)]
        result = reliability.metrics(samples)
        self.assertEqual(result, dict(requests=100, failed=1, errors=dict(http_500=1),
                                      p50_ms=50, p95_ms=95, p99_ms=99, max_ms=100))

    def test_cli_cannot_target_a_service_or_workspace(self):
        for args in [('load', '--url', 'http://127.0.0.1'), ('upgrade', '--cases', '0'),
                     ('recovery', '--data-dir', str(self.root)), ('load', '--workers', '33'),
                     ('load', '--requests', '5', '--workers', '6'), ('load', '--requests', '5001')]:
            with self.subTest(args=args):
                self.run_cli(*args, status=2)

    def test_guard_denies_non_drill_destinations_without_opening_them(self):
        guard = reliability.Isolation(self.root)
        guard.address = ('127.0.0.1', 12345)
        guard('socket.connect', (None, guard.address))
        guard('sqlite3.connect', ((self.root / 'cases.sqlite3').as_uri() + '?mode=ro',))
        self.assertFalse(guard.blocked)
        for event, args in [('socket.bind', (None, ('0.0.0.0', 0))),
                            ('socket.connect', (None, ('127.0.0.1', 12346))),
                            ('socket.getaddrinfo', ('synthetic.invalid', 443)),
                            ('socket.sendto', (None, ('192.0.2.1', 53))),
                            ('sqlite3.connect', (self.root / '..' / 'other.sqlite3',))]:
            with self.assertRaises(PermissionError):
                guard(event, args)
        self.assertTrue(guard.blocked)


class RecoverySafety(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.store = Storage(self.root / 'source')
        self.src = self.store.directory
        self.archive = self.root / 'archive.zip'
        self.out = self.root / 'restored'

    def make_archive(self, entries, manifest=None):
        hashes = {name: hashlib.sha256(data).hexdigest() for name, data in entries.items()}
        with zipfile.ZipFile(self.archive, 'w', zipfile.ZIP_DEFLATED) as z:
            for name, data in entries.items():
                z.writestr(name, data)
            z.writestr(backup.MANIFEST, manifest or json.dumps(dict(schema=backup.SCHEMA, files=hashes)))

    def reject(self, **options):
        with self.assertRaises((ValueError, sqlite3.Error, zipfile.BadZipFile)):
            backup.restore(self.archive, self.out, **options)
        self.assertFalse(self.out.exists())

    def test_reject_duplicate_keys_duplicate_members_and_zip_links(self):
        name = 'cases.sqlite3'
        data = self.store.db_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        duplicate = '{"schema":"%s","files":{"%s":"%s","%s":"%s"}}' % (backup.SCHEMA, name, digest, name, digest)
        self.make_archive({name: data}, duplicate)
        self.reject()
        self.make_archive({name: data})
        with warnings.catch_warnings(), zipfile.ZipFile(self.archive, 'a') as z:
            warnings.simplefilter('ignore', UserWarning)
            z.writestr(name, data)
        self.reject()
        with zipfile.ZipFile(self.archive, 'w') as z:
            entry = zipfile.ZipInfo(name)
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(entry, data)
            z.writestr(backup.MANIFEST, json.dumps(dict(schema=backup.SCHEMA, files={name: digest})))
        self.reject()

    def test_reject_mismatched_digest_corruption_and_unknown_format(self):
        name, data = 'cases.sqlite3', self.store.db_path.read_bytes()
        for value in ('0' * 64, True, 'not-a-digest'):
            self.make_archive({name: data}, json.dumps(dict(schema=backup.SCHEMA, files={name: value})))
            self.reject()
        self.make_archive({name: data[:100]})
        self.reject()
        self.make_archive({name: data}, '{"schema":"future","files":{}}')
        self.reject()
        self.archive.write_bytes(b'PK')
        self.reject()

    def test_reject_wrong_columns_and_broken_foreign_keys_even_with_matching_hash(self):
        with self.store.connect() as db:
            db.execute('ALTER TABLE cases RENAME TO original')
            db.execute('CREATE TABLE cases(id TEXT)')
        self.make_archive({'cases.sqlite3': self.store.db_path.read_bytes()})
        self.reject()
        with self.store.connect() as db:
            db.execute('PRAGMA foreign_keys=OFF')
            db.execute('DROP TABLE cases')
            db.execute('ALTER TABLE original RENAME TO cases')
            db.execute('CREATE TABLE orphan(id TEXT REFERENCES cases(id))')
            db.execute("INSERT INTO orphan VALUES('missing')")
        with self.assertRaisesRegex(ValueError, 'foreign key'):
            backup.backup(self.src, self.archive.with_name('invalid.zip'))
        self.assertFalse(self.archive.with_name('invalid.zip').exists())

    def test_limits_checked_before_extract_or_publish(self):
        config = b'{"data":"' + b'x' * backup.MIB + b'"}'
        self.store.config_path.write_bytes(config)
        with self.assertRaises(ValueError):
            backup.backup(self.src, self.archive, max_mib=1)
        self.assertFalse(self.archive.exists())
        self.make_archive({'cases.sqlite3': self.store.db_path.read_bytes(), 'config.json': config})
        with patch.object(backup, 'copy_and_hash', side_effect=AssertionError('unexpected extraction')):
            self.reject(max_mib=1)
        self.assertEqual(backup.restore(self.archive, self.out, max_mib=2), 2)

    def test_no_partial_archive_or_overwrite_when_source_or_destination_changes(self):
        copy = backup.copy_and_hash

        def change(*args):
            result = copy(*args)
            self.store.config_path.write_text('{}')
            return result

        with patch.object(backup, 'copy_and_hash', change), self.assertRaises(ValueError):
            backup.backup(self.src, self.archive)
        self.assertFalse(self.archive.exists())
        publish = os.link

        def race(src, dst):
            self.archive.write_bytes(b'keep')
            publish(src, dst)

        with patch.object(os, 'link', race), self.assertRaises(FileExistsError):
            backup.backup(self.src, self.archive)
        self.assertEqual(self.archive.read_bytes(), b'keep')

    @unittest.skipIf(os.name == 'nt', 'POSIX symlinks and FIFO')
    def test_no_links_or_special_files(self):
        self.store.config_path.symlink_to(self.store.db_path)
        with self.assertRaises(ValueError):
            backup.backup(self.src, self.archive)
        self.store.config_path.unlink()
        os.mkfifo(self.store.config_path)
        with self.assertRaises(ValueError):
            backup.backup(self.src, self.archive)
        self.store.config_path.unlink()
        os.link(self.store.db_path, self.root / 'link')
        with self.assertRaises(ValueError):
            backup.backup(self.src, self.archive)
        self.assertFalse(self.archive.exists())

    def test_incomplete_team_snapshot_is_not_restorable(self):
        self.make_archive({'alpha/cases.sqlite3': self.store.db_path.read_bytes()})
        self.reject()

    def test_team_inventory_restores_both_accounts_and_review(self):
        with closing(sqlite3.connect(self.root / 'shared')) as db:
            db.execute('CREATE TABLE jobs(id TEXT PRIMARY KEY, scope TEXT, owner TEXT, doc TEXT)')
        data = self.store.db_path.read_bytes()
        entries = {'alpha/cases.sqlite3': data, 'beta/cases.sqlite3': data, 'alpha/config.json': b'{}',
                   '.review.sqlite3': (self.root / 'shared').read_bytes()}
        self.make_archive(entries)
        self.assertEqual(backup.restore(self.archive, self.out), 4)
        for name, content in entries.items():
            out = self.out / name
            self.assertEqual(out.read_bytes(), content)
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        for name in ('../outside', '/cases.sqlite3', 'cases.sqlite3', 'gamma/config.json', 'alpha/cases.sqlite3-wal'):
            self.make_archive({**entries, name: data})
            with self.assertRaises(ValueError):
                backup.restore(self.archive)
        self.assertFalse((self.root / 'outside').exists())
