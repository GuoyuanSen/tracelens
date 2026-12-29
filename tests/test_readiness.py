"""Private diagnostics with disposable SQLite workspaces and synthetic evidence."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens import __version__, readiness, vuln_store
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.readiness import Readiness
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team

AT = 1_800_000_000
PRIVATE = '合成姓名 https://sync.invalid/only /tmp/private/demo Bearer synthetic-secret'


@contextmanager
def trace_reads():
    statements = []
    connect = sqlite3.connect

    def read_only(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.execute('PRAGMA query_only=ON')
        db.set_trace_callback(statements.append)
        return db

    with patch('sqlite3.connect', side_effect=read_only):
        yield statements


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.mock(patch.object(os, 'environ', {}))
        self.mock(patch('time.time', return_value=AT))
        self.mock(patch('tracelens.watch.Watch.start'))
        connect = self.mock(patch('socket.socket.connect', side_effect=AssertionError('unexpected network')))
        self.addCleanup(connect.assert_not_called)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = Application(Storage(self.root / 'demo'))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.app.post('/api/mode', dict(mode='demo'))
        self.service = Readiness(self.app)

    def mock(self, guard):
        result = guard.start()
        self.addCleanup(guard.stop)
        return result

    def reject(self, status, method, *args):
        with self.assertRaises(AppError) as caught:
            method(*args)
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn('synthetic-secret', str(caught.exception))

    def export(self):
        result = self.service.dispatch('export', dict(scope=DEMO_SOURCE))
        self.assertEqual(set(result), {'markdown'})
        return result['markdown']

    def items(self):
        board = self.service.dashboard()
        counts = dict(total=len(board['items']), ok=0, attention=0, unknown=0)
        for item in board['items']:
            self.assertEqual(set(item), {'id', 'state', 'title', 'detail', 'hint', 'route'})
            self.assertRegex(item['id'], '^[a-z]+$')
            self.assertTrue(all(item.values()))
            counts[item['state']] += 1
        self.assertEqual(counts, board['metrics'])
        index = {i['id']: i for i in board['items']}
        self.assertEqual(len(index), counts['total'])
        return index

    def seed(self):
        return self.app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))

    def integration(self, n, scope=DEMO_SOURCE, **fields):
        key = '%032x' % n
        doc = dict(id=key, rev=1, owner=self.app.desk.actor, checked=AT, failed=False, state='failed',
                   history=[dict(note=PRIVATE)], ref=PRIVATE)
        doc.update(fields)
        with self.app.storage.connect() as db:
            db.execute('INSERT OR REPLACE INTO inc_integrations VALUES(?,?,?)', (scope, key, json.dumps(doc)))

    def test_empty_is_unknown_and_schema_checks_columns_without_repairing_them(self):
        board = self.service.dashboard()
        self.assertEqual((board['scope'], board['demo'], board['team'], board['actor'], board['now'],
                          board['version'], board['can_export']), (DEMO_SOURCE, True, False, 'local', AT, __version__, True))
        index = self.items()
        self.assertEqual(index['schema']['state'], 'ok')
        self.assertEqual({i['state'] for k, i in index.items() if k != 'schema'}, {'unknown'})
        self.assertIn('未知', self.export())
        self.seed()
        with self.app.storage.connect() as db:
            db.execute('ALTER TABLE inc_integrations RENAME COLUMN doc TO missing')
            db.execute('DROP TABLE inc_vuln_assets')
        index = self.items()
        self.assertEqual(index['schema']['state'], 'attention')
        self.assertIn('2 张', index['schema']['detail'])
        self.assertEqual((index['sync']['state'], index['volume']['state']), ('unknown', 'unknown'))
        self.assertEqual(index['evidence']['state'], 'attention')
        self.assertEqual(index, self.items())

    def test_deadlines_and_expiration_do_not_reconcile_or_write(self):
        self.seed()
        rows = self.app.vulns.store.list(DEMO_SOURCE)
        row = next(r for r in rows if r['cve'] == 'CVE-2099-0003')
        order = self.app.repairs.dispatch('create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                                                       assignee='local', goal='演练复测', minutes=1))
        other = next(r for r in rows if r['cve'] == 'CVE-2099-0002')
        ex = self.app.governance.dispatch('apply', dict(scope=DEMO_SOURCE, vid=other['id'], rev=other['rev'],
            kind='accept', reviewers=['local'], until=AT + 120, review_at=AT + 60,
            reason='等待演练复核', controls='核对日志', responsible='合成甲组'))
        job = next(j for j in self.app.get('/api/desk')['jobs'] if j['id'] == ex['job'])
        self.app.post('/api/desk/act', dict(scope=DEMO_SOURCE, id=job['id'], revision=job['rev'],
                                           action='approve', note='核对补偿措施'))
        self.assertEqual(self.app.governance.dashboard()['exceptions'][0]['state'], 'active')
        asset = self.app.assets.dashboard()['items'][0]
        self.app.assets.dispatch('assign', dict(scope=DEMO_SOURCE, id=asset['id'], rev=asset['rev'],
            basis=asset['basis'], responsible='合成乙组', label='演练服务', due=AT + 60))

        files = [self.app.storage.db_path, self.app.desk.path]
        before = [f.read_bytes() for f in files]
        with trace_reads() as statements:
            keys = ('exceptions', 'reviews', 'repairs')
            board = self.items()
            self.assertEqual({board[k]['state'] for k in keys}, {'ok'})
            with patch('time.time', return_value=order['due']):
                board = self.items()
                self.assertEqual({board[k]['state'] for k in keys}, {'attention'})
                self.assertIn('已到复核时间 1 项，已过期 0 项', board['exceptions']['detail'])
            with patch('time.time', return_value=ex['until']):
                self.assertIn('已到复核时间 0 项，已过期 1 项', self.export())
        self.assertFalse(any(s.upper().startswith(('BEGIN IMMEDIATE', 'INSERT', 'UPDATE', 'DELETE',
                                                   'REPLACE', 'CREATE', 'DROP', 'ALTER')) for s in statements))
        self.assertEqual(before, [f.read_bytes() for f in files])

    def test_watch_due_lease_failure_and_pause(self):
        watch = self.app.watch
        watch.clock = lambda: AT
        task = watch.exercise()
        self.assertEqual(self.items()['watch']['state'], 'ok')
        with self.app.storage.connect() as db:
            db.execute('UPDATE watch_tasks SET due=?,expires=?', (AT, AT + 1))
        self.assertEqual(self.items()['watch']['state'], 'ok')
        with patch('time.time', return_value=AT + 1):
            self.assertEqual(self.items()['watch']['state'], 'attention')
        with self.app.storage.connect() as db:
            doc = json.loads(db.execute('SELECT doc FROM watch_tasks').fetchone()[0])
            doc.update(failures=1)
            db.execute('UPDATE watch_tasks SET due=?,expires=0,doc=?', (AT + 60, json.dumps(doc)))
        item = self.items()['watch']
        self.assertEqual(item['state'], 'attention')
        self.assertIn('失败 1 项', item['detail'])
        watch.control(task['id'], 'pause', {})
        self.assertEqual(self.items()['watch']['state'], 'unknown')
        with self.app.storage.connect() as db:
            doc.update(last=None, failures=0)
            db.execute("UPDATE watch_tasks SET state='active',doc=?", (json.dumps(doc),))
        self.assertEqual(self.items()['watch']['state'], 'unknown')

    def test_watch_references_are_batched_and_must_belong_to_the_same_source(self):
        with self.app.storage.connect() as db:
            for n in range(401):
                key, last = '%032x' % n, '%032x' % (n + 500)
                doc = dict(id=key, source=DEMO_SOURCE, last=last, failures=0)
                db.execute('INSERT INTO watch_tasks VALUES(?,?,?,?,?,NULL,0,?)',
                           (key, DEMO_SOURCE, str(n), 'active', AT + 10, json.dumps(doc)))
                db.execute('INSERT INTO watch_runs VALUES(?,?,?,?,?,?)',
                           (last, key, DEMO_SOURCE, '2027-01-15', AT, '{}'))
        with trace_reads() as statements:
            self.assertEqual(self.items()['watch']['state'], 'ok')
        self.assertEqual(sum('FROM watch_runs' in s for s in statements), 2)
        with self.app.storage.connect() as db:
            db.execute('UPDATE watch_runs SET source=? WHERE id=?', (OFFLINE, last))
        self.assertEqual(self.items()['watch']['state'], 'unknown')

    def test_only_published_sync_results_for_the_current_owner_and_scope(self):
        self.integration(1, failed=True, owner='peer')
        self.integration(2, scope=OFFLINE, failed=True)
        with self.app.storage.connect() as db:
            key = 'f' * 32
            claim = dict(id=key, owner='local', token=PRIVATE, expires=AT + 30)
            db.execute('INSERT INTO inc_integrations VALUES(?,?,?)', (DEMO_SOURCE, key, json.dumps(claim)))
        self.assertEqual(self.items()['sync']['state'], 'unknown')
        self.integration(3, state='failed')
        self.assertEqual(self.items()['sync']['state'], 'ok')
        self.integration(3, rev=2, failed=True, state='succeeded')
        item = self.items()['sync']
        self.assertEqual(item['state'], 'attention')
        self.assertIn('已绑定 1 项，其中最近同步失败 1 项', item['detail'])
        self.integration(3, rev=3, failed=False)
        self.assertEqual(self.items()['sync']['state'], 'ok')

    def test_evidence_counts_and_report_contain_no_workspace_fields(self):
        self.seed()
        self.integration(1, failed=True)
        index = self.items()
        self.assertEqual(index['evidence']['state'], 'attention')
        self.assertIn('证据待核实 1 条', index['evidence']['detail'])
        self.assertEqual(index['volume']['state'], 'ok')
        self.assertIn('报告 6 条', index['volume']['detail'])
        report = self.export()
        self.assertIn('运行诊断', report)
        self.assertIn('需关注', report)
        for secret in (DEMO_SOURCE, OFFLINE, 'local', '192.0.2.', '周宁', 'CVE-2099', '财务报表服务',
                       'vendor.example.org', self.app.token, str(self.root), *PRIVATE.split(),
                       *(r['id'] for r in self.app.vulns.store.list(DEMO_SOURCE))):
            self.assertNotIn(secret, report)
            self.assertNotIn(secret, str(index))
        self.app.post('/api/mode', dict(mode='live'))
        index = self.items()
        self.assertEqual({index[k]['state'] for k in ('volume', 'evidence', 'sync')}, {'unknown'})
        self.reject(409, self.export)

    def test_invalid_or_excess_rows_never_pass_or_hide_unrelated_checks(self):
        self.seed()
        for value in (dict(rev=True), dict(failed='no'), dict(checked=AT + 1), dict(id='a' * 32)):
            self.integration(1, **value)
            self.assertEqual(self.items()['sync']['state'], 'unknown')
        self.integration(1)
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_vulns SET doc=?', (PRIVATE,))
        self.assertEqual(self.items()['evidence']['state'], 'unknown')
        self.assertNotIn(PRIVATE, self.export())
        with patch.object(readiness, '_LIMIT', 1):
            self.assertEqual(self.items()['sync']['state'], 'ok')
            self.integration(2)
            self.assertEqual(self.items()['sync']['state'], 'unknown')
        self.assertEqual(self.items()['volume']['state'], 'ok')

    def test_full_ledger_counts_without_per_finding_queries(self):
        self.seed()
        with trace_reads() as baseline:
            small = self.items()
        with self.app.storage.connect() as db:
            doc = json.loads(db.execute('SELECT doc FROM inc_vulns LIMIT 1').fetchone()[0])

            def record(n):
                doc['input']['asset_id'] = doc['row']['asset_id'] = 'test-%d' % n
                key = doc['row']['id'] = vuln_store._key(DEMO_SOURCE, doc['input'], False)
                return DEMO_SOURCE, key, json.dumps(doc)

            db.executemany('INSERT INTO inc_vulns VALUES(?,?,?)',
                           (record(n) for n in range(vuln_store.MAX_ROWS - 6)))
        with trace_reads() as scaled:
            full = self.items()
        self.assertEqual(len(scaled), len(baseline))
        self.assertEqual(small['volume']['state'], 'ok')
        self.assertEqual(full['volume']['state'], 'attention')
        self.assertIn('达到工作区上限', full['volume']['detail'])
        self.assertIn(f"报告记录 {vuln_store.MAX_ROWS} 条", full['evidence']['detail'])

    def test_request_validation_and_late_workspace_change(self):
        for body in (None, [], dict(scope=DEMO_SOURCE, actor='peer'), dict(scope=DEMO_SOURCE, items=[]),
                     dict(scope=DEMO_SOURCE, url=PRIVATE)):
            self.reject(400, self.service.dispatch, 'export', body)
        self.reject(404, self.service.dispatch, 'probe', {})
        self.reject(409, self.service.dispatch, 'export', {})
        with patch.object(self.app.desk, 'actor', 'peer'):
            self.reject(403, self.service.dashboard)
            self.reject(403, self.export)
        with patch.object(readiness, '_markdown', side_effect=lambda _: self.app.post('/api/mode', dict(mode='live'))):
            self.reject(409, self.export)
        with patch.object(self.app.intel, 'scope', side_effect=[OFFLINE, OFFLINE, DEMO_SOURCE]):
            self.reject(409, self.service.dashboard)

    def test_team_export_only_auditor_revocation_and_private_ledgers(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'org', 'https://org.invalid', roster=roster)
        self.addCleanup(team.stop)
        self.app = team.workspace('alice')
        other = team.workspace('bob')
        for app in (self.app, other):
            app.post('/api/mode', dict(mode='demo'))
        self.service = Readiness(self.app)
        self.seed()
        self.assertTrue(self.service.dashboard()['team'])
        self.assertNotIn('alice', self.export())
        self.assertEqual(Readiness(other).dashboard()['metrics']['attention'], 0)
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read' WHERE name='alice'")
        self.assertFalse(self.service.dashboard()['can_export'])
        self.reject(403, self.export)
        with team.identity.connect(True) as db:
            db.execute('INSERT INTO iam_profiles VALUES(?,?,?,1)', ('one', '演练', '["export"]'))
            db.execute("UPDATE iam_users SET profile='one' WHERE name='alice'")
        self.assertTrue(self.service.dashboard()['can_export'])
        self.assertTrue(self.export())

        def demote(items):
            with team.identity.connect(True) as db:
                db.execute('INSERT INTO members VALUES(?,?,?,1)', ('alice', '["auditor"]', ''))
            return PRIVATE

        with patch.object(readiness, '_markdown', side_effect=demote):
            self.reject(403, self.export)
        self.assertFalse(self.service.dashboard()['can_export'])
        self.reject(403, self.export)
        roster.write_text('bob\n')
        self.reject(403, self.service.dashboard)
        self.reject(403, self.export)
