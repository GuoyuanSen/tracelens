"""Only synthetic telemetry in temporary storage. No connector or model calls."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

from tracelens import quality
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.quality import Quality
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def request(board, source='onedns'):
    item = next(r for r in board['items'] if r['source'] == source)
    return dict(scope=board['scope'], context=board['context'], source=source, rev=item['rev'])


class SyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.now = int(time.time())
        for guard in [patch.dict(os.environ, {}, clear=True), patch('time.time', return_value=self.now),
                      patch('tracelens.watch.Watch.start')]:
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.socket.connect', 'socket.getaddrinfo', 'tracelens.connectors.Sources.execute'):
            guard = patch(target, side_effect=AssertionError('outbound'))
            calls = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(calls.assert_not_called)
        self.app = Application(Storage(self.root / 'local'))
        self.app.sources.mode(True)
        self.service = Quality(self.app)
        self.dns = dict(time=self.now-10, client_ip='192.0.2.10', domain='demo.example.org', event_id='evt-a')
        self.invalid = dict(self.dns, time='invalid', event_id='evt-b')
        self.other = dict(self.invalid, time=self.now-9)

    def reject(self, status, action, body=None, service=None):
        service = service or self.service
        with self.assertRaises(AppError) as caught:
            if action == 'get':
                service.dashboard()
            else:
                service.dispatch(action, body)
        self.assertEqual(caught.exception.status, status, str(caught.exception))

    def row(self, source='onedns'):
        return next(r for r in self.service.dashboard()['items'] if r['source'] == source)

    def body(self, *rows, source='onedns'):
        return dict(request(self.service.dashboard(), source), format='json', data=json.dumps(rows))

    def confirm(self, body):
        result = self.service.dispatch('preview', body)
        return dict(body, ticket=result['ticket'], confirm=True)

    def ingest(self, *rows, source='onedns', action='import'):
        return self.service.dispatch(action, self.confirm(self.body(*rows, source=source)))

    def test_prefix_persists_across_restart_and_late_events_are_not_dropped(self):
        old = dict(self.dns, time=self.now-86400)
        late = dict(self.dns, time=old['time']-1)
        body = self.body(old, self.invalid, old, late, self.dns)
        preview = self.service.dispatch('preview', body)
        self.assertEqual((preview['done'], preview['total'], preview['created']), (1, 5, 1))
        self.assertIsNone(self.row()['records'])
        self.assertFalse(self.app.telemetry.dashboard()['recent'])
        result = self.service.dispatch('import', dict(body, ticket=preview['ticket'], confirm=True))
        self.assertEqual(result['status'], 'failed')
        self.app = Application(Storage(self.root / 'local'))
        self.service = Quality(self.app)
        r = self.row()
        self.assertEqual((r['rev'], r['pending'], r['freshness'], r['watermark']), (1, True, 'stale', old['time']))
        for rows in [(self.other,), (self.dns, self.other, old, late, self.dns)]:
            self.reject(409, 'preview', self.body(*rows))
        new = self.body(old, self.other, old, late, self.dns)
        self.reject(409, 'import', self.confirm(new))
        saved = self.service.dispatch('retry', self.confirm(new))
        self.assertEqual((saved['start'], saved['created'], saved['duplicates'], saved['late']), (1, 3, 1, 1))
        self.assertEqual((self.row()['watermark'], self.row()['freshness']), (self.other['time'], 'recent'))
        again = self.ingest(old, self.other, old, late, self.dns)
        self.assertEqual((again['created'], again['duplicates']), (0, 5))
        rows, cut = self.app.telemetry.observed(OFFLINE, self.dns['domain'], self.now-90000, self.now)
        self.assertFalse(cut)
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r['blocked'] is None for r in rows))
        with patch('time.time', return_value=self.now+86400):
            self.assertEqual(self.row()['freshness'], 'stale')

    def test_repeated_failures_retraction_and_discard_do_not_advance_the_wrong_cursor(self):
        result = self.ingest(self.invalid, self.invalid, self.other)
        self.assertEqual((result['done'], result['watermark']), (0, None))
        result = self.ingest(self.dns, self.invalid, self.other, action='retry')
        self.assertEqual((result['start'], result['done'], result['status']), (0, 1, 'failed'))
        batch = self.app.telemetry.dashboard()['recent'][0]['batch']
        self.app.telemetry.dispatch('remove', dict(scope=OFFLINE, batch=batch, confirm=True))
        self.assertIsNone(self.row()['records'])
        self.reject(409, 'preview', self.body(self.dns, self.other, self.other))
        args = request(self.service.dashboard())
        self.reject(400, 'discard', args)
        saved = self.service.dispatch('discard', dict(args, confirm=True))
        self.assertEqual((saved['status'], saved['created']), ('discarded', None))
        self.reject(409, 'discard', dict(args, confirm=True))
        self.assertFalse(self.row()['pending'])
        self.assertEqual(self.ingest(self.dns)['created'], 1)

    def test_existing_evidence_csv_and_json_share_fingerprints_and_reference_changes_expire_preview(self):
        csv = f"\ufefftime,domain,ip,id\n{self.dns['time']},demo.example.org,192.0.2.10,evt-a"
        body = dict(request(self.service.dashboard()), format='csv', data=csv)
        old = self.confirm(body)
        prior = self.app.telemetry.dispatch('import', dict(body, confirm=True))
        self.reject(409, 'import', old)
        self.assertEqual(self.row()['records'], 1)
        duplicate = self.confirm(self.body(self.dns))
        self.app.telemetry.dispatch('remove', dict(scope=OFFLINE, batch=prior['batch'], confirm=True))
        self.app.telemetry.dispatch('import', dict(body, confirm=True))
        self.reject(409, 'import', duplicate)
        self.assertEqual(self.ingest(self.dns)['duplicates'], 1)
        for source in ('onesec', 'edr'):
            row = dict(time=self.now, type='process', device_id='fixture', pid=42)
            self.assertEqual(self.ingest(row, row, source=source)['created'], 1)
            self.assertEqual(self.row(source)['records'], 1)
        self.assertEqual(self.row()['records'], 1)

    def test_empty_unknown_and_stale_are_independent(self):
        first = self.row()
        self.assertEqual((first['records'], first['freshness'], first['history']), (None, 'unknown', []))
        empty = self.ingest()
        self.assertEqual((empty['status'], empty['created'], empty['watermark']), ('empty', 0, None))
        self.assertEqual(self.row()['freshness'], 'unknown')
        old = dict(self.dns, time=self.now-2*86400)
        self.ingest(old)
        for _ in range(13):
            self.ingest()
        self.assertEqual((self.row()['watermark'], self.row()['freshness']), (old['time'], 'stale'))
        self.assertEqual(len(self.row()['history']), 12)
        self.assertEqual(self.row()['rev'], 15)
        self.assertEqual(self.ingest(dict(self.dns, time=self.now+1))['status'], 'failed')

    def test_reject_ambiguous_or_excessive_input_and_unconfirmed_writes(self):
        body = self.body(self.dns)
        for fmt, data in [('csv', ''), ('csv', 'time,time,domain,ip'), ('csv', 'time,ip,token,domain'),
                          ('json', '{}'), ('json', '[{"ip":1,"ip":2}]'), ('json', '["\\ud800"]'),
                          ('json', '[NaN]'), ('json', json.dumps([{}]*1001)), ('other', '[]')]:
            self.reject(400, 'preview', dict(body, data=data, format=fmt))
        self.reject(413, 'preview', dict(body, data='x'*524289))
        self.reject(400, 'preview', dict(body, actor='other'))
        self.reject(400, 'preview', dict(body, source='tdp'))
        self.reject(404, 'connect', body)
        self.reject(409, 'preview', dict(body, rev=False))
        self.reject(409, 'preview', dict(body, scope=DEMO_SOURCE))
        self.reject(409, 'import', dict(body, confirm=True, ticket='a'*64))
        valid = self.confirm(body)
        for flag in [1, False, 'true', None]:
            self.reject(400, 'import', dict(valid, confirm=flag))
        self.reject(409, 'import', dict(valid, data=valid['data']+' '))
        self.reject(409, 'import', valid)
        expire = self.confirm(body)
        with patch('time.time', return_value=self.now+300):
            self.reject(409, 'import', expire)
        self.assertEqual(self.row()['rev'], 0)

    def test_atomic_rollback_including_index_and_no_duplicate_commit(self):
        body = self.body(self.dns)
        before = self.confirm(body)
        with patch.object(quality, '_record', side_effect=AppError('interrupted', 503)):
            self.reject(503, 'import', before)
        with self.app.storage.connect() as db:
            for table in ('inc_quality', 'observations', 'observation_keys'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0], 0)
        other = Quality(Application(Storage(self.root / 'local')))
        second = dict(body, ticket=other.dispatch('preview', body)['ticket'], confirm=True)
        def save(pair):
            try:
                return pair[0].dispatch('import', pair[1])['status']
            except AppError as exc:
                return exc.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(save, [(self.service, self.confirm(body)), (other, second)]))
        self.assertCountEqual(results, ['ok', 409])
        self.assertEqual(self.row()['records'], 1)
        with self.app.storage.connect() as db:
            db.execute("UPDATE inc_quality SET doc='{}'")
        self.reject(409, 'get')

    def test_demo_is_server_generated_scoped_and_replayable(self):
        self.ingest(self.dns)
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.service.dashboard()['checks'], {})
        self.assertIsNone(self.row()['records'])
        self.reject(403, 'preview', self.body(self.dns))
        for action, expected in [('import', (1, 0, 0)), ('retry', (2, 1, 1)), ('import', (0, 4, 0))]:
            args = self.confirm(request(self.service.dashboard()))
            result = self.service.dispatch(action, args)
            self.assertEqual((result['created'], result['duplicates'], result['late']), expected)
        self.assertEqual(self.row()['records'], 3)
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(self.row()['records'], 1)
        self.reject(409, 'preview', dict(request(self.service.dashboard()), scope=DEMO_SOURCE))

    def test_selected_platform_scope_secrets_and_pending_preview(self):
        self.ingest(self.dns)
        prior = self.confirm(self.body(self.other))
        secret = 'synthetic-hidden-value'
        platform = 'https://lab.example.org'
        self.app.storage.save_config(dict(tdp_url=platform, tdp_key=secret, tdp_secret=secret))
        self.reject(409, 'import', prior)
        board = self.service.dashboard()
        self.assertEqual(board['checks']['tdp'], 'configured')
        self.assertIsNone(self.row()['records'])
        self.assertNotIn(secret, str(board))
        failed = self.ingest(dict(self.dns, name=secret, domain='invalid'))
        self.assertNotIn(secret, str(failed))
        self.assertNotIn(secret, str(self.service.dashboard()))
        self.app.sources.mode(False)
        self.reject(409, 'preview', dict(request(board), rev=1, data='[]', format='json'))
        with patch.object(self.app.desk, 'actor', 'other'):
            self.reject(403, 'get')

    def test_shared_receipt_works_across_workers_and_holds_no_input(self):
        cache = {}
        shared = Mock()
        shared.put.side_effect = lambda key, value, ttl: cache.update({key: value})
        shared.get.side_effect = lambda key, consume: cache.pop(key, None)
        with patch.object(self.app.storage, 'transient', shared, create=True):
            self.service = Quality(self.app)
            other = Quality(self.app)
            args = self.confirm(self.body(self.dns))
            self.assertNotIn(self.dns['domain'], str(cache))
            self.assertEqual(other.dispatch('import', args)['created'], 1)
            self.assertEqual(cache, {})
            self.reject(409, 'import', args)

    def test_team_generation_isolation_auditor_and_revocation_inside_transaction(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://example.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        other = Quality(team.workspace('alice'))
        self.app = team.workspace('bob')
        self.service = Quality(self.app)
        with team.identity.connect(True) as db:
            team.identity.ensure(db, 'bob')
        self.ingest(self.dns)
        self.assertIsNone(other.dashboard()['items'][0]['records'])
        args = self.confirm(self.body(self.other))
        with team.identity.connect(True) as db:
            team.identity.revoke_in(db, 'bob')
        self.reject(409, 'import', args)
        args = self.confirm(self.body(self.other))
        original = quality._record
        def revoke(*values):
            result = original(*values)
            roster.write_text('alice\n')
            return result
        with patch.object(quality, '_record', side_effect=revoke):
            self.reject(403, 'import', args)
        self.reject(403, 'get')
        roster.write_text('alice\nbob\n')
        self.assertEqual(self.row()['records'], 1)
        self.assertEqual(self.row()['rev'], 1)
        for profile, roles in [('read', []), ('standard', ['auditor'])]:
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET profile=? WHERE name='bob'", (profile,))
                db.execute("INSERT OR REPLACE INTO members VALUES('bob',?,'',1)", (json.dumps(roles),))
            board = self.service.dashboard()
            self.assertFalse(board['can_manage'] or board['can_configure'])
            self.assertEqual(set(board['checks'].values()), {'denied'})
            for action in ('preview', 'import', 'retry', 'discard'):
                self.reject(403, action, request(board))
        with patch.object(team.identity, 'org_id', 'unrelated-tenant'):
            self.reject(409, 'get')
        with patch.object(self.app.desk, 'actor', 'alice'):
            self.reject(403, 'get')

    def test_private_schema_parity(self):
        spec = json.loads(Path(quality.__file__).with_name('pgschema.json').read_text())['inc_quality']
        self.assertFalse(spec['shared'])
        with self.app.storage.connect() as db:
            rows = list(db.execute('PRAGMA table_info(inc_quality)'))
        self.assertEqual(spec['columns'], [r[1] for r in rows])
        self.assertEqual(spec['types'], [r[2] for r in rows])
        self.assertEqual(spec['pk'], [r[1] for r in rows if r[5]])


@unittest.skipUnless(os.getenv('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresQuality(unittest.TestCase):
    def test_isolation_and_retry(self):
        import test_postgres
        suite = test_postgres.PostgresTests
        suite.setUpClass()
        self.addCleanup(suite.tearDownClass)
        f = suite()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner = f.login('alice', f.east)
        peer = f.login('bob', f.east)
        other = f.login('alice', f.south)
        for user in (owner, other):
            f.call('/api/mode', user, dict(mode='demo'))
        f.call('/api/quality/preview', peer, {}, status=403)
        for action in ('import', 'retry'):
            args = request(f.call('/api/quality', owner)[1])
            ticket = f.call('/api/quality/preview', owner, args)[1]['ticket']
            posted = dict(args, ticket=ticket, confirm=True)
            f.call('/api/quality/'+action, other, posted, status=409)
            f.call('/api/quality/'+action, owner, posted)
        for slug, account, expected in [(f.east, 'alice', (1, 3)), (f.east, 'bob', (0, 0)), (f.south, 'alice', (0, 0))]:
            with f.db.connect(slug, account) as db:
                self.assertEqual(db.db.execute('SELECT (SELECT count(*) FROM inc_quality),'
                                               '(SELECT count(*) FROM observations)').fetchone(), expected)


if __name__ == '__main__':
    unittest.main()
