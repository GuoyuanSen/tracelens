"""Service invariants on synthetic snapshots in temporary, offline workspaces."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import Mock, patch

from tracelens import cloud, cloud_import, cloud_posture
from tracelens.cloud import Cloud
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team

NOW = 1_800_000_000
ROW = dict(kind='cloud', provider='fixture', account='test-account', region='lab-east',
           resource_id='bucket-001', name='合成存储', owner='合成资产组', policy='fail',
           public=True, encrypted=False, privileged=False, observed=NOW - 60)
OTHER = dict(ROW, kind='container', cluster='lab', namespace='sample', privileged=True)


def batch(*rows):
    return dict(scope=OFFLINE, content=json.dumps(rows, ensure_ascii=False))


def confirmed(service, request):
    preview = service.dispatch('preview', request)
    return dict(request, digest=preview['digest'], confirm=True)


def edit(item, **fields):
    return dict(scope=OFFLINE, id=item['id'], rev=item['rev'], basis=item['basis'], **fields)


class Fixture(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.root = Path(root.name)
        self.addCleanup(root.cleanup)
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=NOW),
                      patch('tracelens.watch.Watch.start')):
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            guard = patch(target, side_effect=AssertionError('unexpected network call'))
            calls = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(calls.assert_not_called)

    def reject(self, status, action, body, service=None):
        with self.assertRaises(AppError) as error:
            (service or self.service).dispatch(action, body)
        self.assertEqual(error.exception.status, status)

    def ingest(self, *rows):
        return self.service.dispatch('import', confirmed(self.service, batch(*rows)))

    def item(self):
        item, = self.service.dashboard()['items']
        return item


class SnapshotLedger(Fixture):
    def setUp(self):
        super().setUp()
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.service = Cloud(self.app)

    def test_preview_is_exact_read_only_short_lived_and_single_use(self):
        rows = [dict(ROW, resource_id='bucket-%d' % i) for i in range(12)]
        body = batch(*rows)
        preview = self.service.dispatch('preview', body)
        self.assertEqual(preview['items'], cloud_import.parse(body['content'])[:10])
        self.assertRegex(preview['digest'], '^[a-f0-9]{64}$')
        self.assertEqual(self.service.dashboard()['items'], [])
        request = dict(body, confirm=True, digest=preview['digest'])
        for flag in (False, 1, 'true', None):
            self.reject(400, 'import', dict(request, confirm=flag))
        for digest in ('', None, '0'*64, [], 'x'*4096):
            self.reject(409, 'import', dict(request, digest=digest))
        self.reject(409, 'import', dict(request, content=body['content'] + '\n'))
        self.reject(409, 'import', dict(request, **batch(*rows[:-1], OTHER)))
        self.reject(409, 'import', request, Cloud(self.app))
        with patch('time.time', return_value=NOW + cloud.PREVIEW_TTL):
            self.reject(409, 'import', request)
        self.assertEqual(self.service.dashboard()['items'], [])
        self.assertEqual(self.ingest(*rows), dict(created=12, updated=0, unchanged=0))
        repeat = confirmed(self.service, body)
        self.assertEqual(self.service.dispatch('import', repeat), dict(created=0, updated=0, unchanged=12))
        self.reject(409, 'import', repeat)
        self.assertTrue(all(r['rev'] == 1 for r in self.service.dashboard()['items']))

    def test_cluster_receipt_is_shared_without_storing_input(self):
        cache = {}
        shared = Mock()
        shared.put.side_effect = lambda k, v, ttl: cache.update({k: v})
        shared.get.side_effect = lambda k, consume: cache.pop(k, None) if consume else cache.get(k)
        with patch.object(self.app.storage, 'transient', shared, create=True):
            first, second = Cloud(self.app), Cloud(self.app)
            request = confirmed(first, batch(ROW))
            self.assertEqual(cache, {'cloud/' + request['digest']: True})
            self.assertEqual(second.dispatch('import', request)['created'], 1)
            self.assertEqual(cache, {})

    def test_csv_and_json_have_same_evidence_but_different_confirmations(self):
        csv = dict(scope=OFFLINE, content=','.join(ROW) + '\n' + ','.join(
            str(v).lower() if isinstance(v, bool) else str(v) for v in ROW.values()))
        request = confirmed(self.service, csv)
        self.reject(409, 'import', dict(request, **batch(ROW)))
        self.assertEqual(self.service.dispatch('import', request)['created'], 1)
        initial = self.item()
        self.assertEqual(self.ingest(ROW)['unchanged'], 1)
        self.assertEqual(self.item(), initial)

    def test_same_second_history_preserves_assignment_and_invalidates_only_old_evidence(self):
        self.ingest(ROW)
        initial = self.item()
        self.assertEqual((initial['rev'], initial['review_state'], initial['due']), (1, 'pending', 0))
        args = dict(responsible='值班组甲', due=NOW + 100)
        assigned = self.service.dispatch('assign', edit(initial, **args))
        old_preview = confirmed(self.service, batch(OTHER))
        reviewed = self.service.dispatch('review', edit(assigned, note='  核对合成证据\n保留原结论  '))
        self.reject(409, 'import', old_preview)
        self.assertEqual(reviewed['review_state'], 'reviewed')
        self.assertEqual(reviewed['rating'], initial['rating'])
        self.assertEqual(self.ingest(ROW)['unchanged'], 1)
        self.assertEqual(self.item(), reviewed)
        newer = dict(ROW, observed=NOW - 1, public=False, policy='pass')
        self.assertEqual(self.ingest(newer), dict(created=0, updated=1, unchanged=0))
        stale = self.item()
        self.assertEqual((stale['rev'], stale['review_state'], stale['owner']), (4, 'stale', ROW['owner']))
        self.assertEqual((stale['responsible'], stale['due']), (args['responsible'], args['due']))
        self.reject(409, 'review', dict(edit(stale, note='旧依据'), basis=initial['basis']))
        self.reject(409, 'assign', dict(edit(stale, **args), rev=initial['rev']))
        again = self.service.dispatch('assign', edit(stale, **args))
        self.assertEqual(again['review_state'], 'stale')
        renewed = self.service.dispatch('review', edit(again, note='已核对新快照'))
        self.assertEqual(self.service.dashboard()['metrics']['reviewed'], 1)
        next_round = self.service.dispatch('assign', edit(renewed, responsible='值班组乙', due=NOW + 200))
        self.assertEqual(next_round['review_state'], 'pending')
        history = next_round['history']
        self.assertEqual([e['action'] for e in history],
                         ['import', 'assign', 'review', 'update', 'assign', 'review', 'assign'])
        self.assertIn('策略未通过', history[0]['note'])
        self.assertIn('策略通过', history[3]['note'])
        self.assertEqual(history[2], dict(action='review', at=NOW, actor='local', note='核对合成证据\n保留原结论'))
        self.assertEqual(next_round['rev'], len(history))
        with self.app.storage.connect() as db:
            doc, = db.execute('SELECT doc FROM inc_cloud_reviews').fetchone()
        events = json.loads(doc)['history']
        self.assertEqual([e['rev'] for e in events], [2, 3, 5, 6, 7])
        self.assertEqual([e['basis'] for e in events], [initial['basis']]*2 + [stale['basis']]*3)
        self.assertEqual([e['due'] for e in events if e['action'] == 'assign'], [NOW+100, NOW+100, NOW+200])
        self.assertEqual(Cloud(self.app).dashboard()['items'], [next_round])
        report = self.service.dispatch('export', dict(scope=OFFLINE))
        self.assertEqual(report, dict(markdown=cloud_posture.markdown([next_round], NOW)))
        for value in (initial['id'], ROW['owner'], next_round['responsible'], history[2]['note']):
            self.assertNotIn(value, report['markdown'])

    def test_invalid_actions_and_typed_inputs_are_rejected_without_edits(self):
        for action in ('delete', 'import/more', None, []):
            self.reject(404, action, {})
        self.reject(400, 'export', [])
        self.reject(400, 'export', dict(scope=OFFLINE, items=[]))
        self.reject(409, 'preview', {'content': '[]'})
        for content in ([], None, b'[]', '\ud800', '[{}]', '[]'):
            self.reject(400, 'preview', dict(scope=OFFLINE, content=content))
        self.reject(413, 'preview', dict(scope=OFFLINE, content='a'*(1024*1024+1)))
        self.ingest(ROW)
        initial = self.item()
        review = edit(initial, note='核对意见')
        assign = edit(initial, responsible='合成复核人', due=NOW+60)
        self.reject(404, 'review', dict(review, id='0'*32))
        for field in ('actor', 'owner', 'tenant', 'policy', 'rating', 'review_state', 'history'):
            self.reject(400, 'review', dict(review, **{field: 'override'}))
        for field, values in [('id', ['A'*32, '1'*33, None, []]), ('note', ['', '\n', '\0', '\ud800', None, '字'*1001])]:
            for value in values:
                self.reject(400, 'review', dict(review, **{field: value}))
        for field, values in [('rev', [True, 1.0, '1', None, 0, -1, 2**64]), ('basis', [None, [], 'a'*64])]:
            for value in values:
                self.reject(409, 'review', dict(review, **{field: value}))
        for field, values in [('responsible', [None, '未知', '--', 'a\nb', '字'*129]),
                              ('due', [True, NOW, NOW-1, NOW+0.5, NOW*1000, '1']),
                              ('note', ['\x1b', '字'*1001, {}])]:
            for value in values:
                self.reject(400, 'assign', dict(assign, **{field: value}))
        self.assertEqual(self.item(), initial)

    def test_conflict_quota_and_concurrent_imports_are_whole_batch(self):
        self.ingest(ROW)
        initial = self.item()
        for offset in (-1, 0):
            self.reject(409, 'preview', batch(OTHER, dict(ROW, name='变更', observed=ROW['observed']+offset)))
        with patch.object(cloud, 'MAX_RESOURCES', 1):
            self.reject(409, 'preview', batch(OTHER))
        self.assertEqual(self.item(), initial)
        barrier = Barrier(2, timeout=10)

        def race(n):
            service = Cloud(self.app)
            request = confirmed(service, batch(dict(OTHER, namespace='test-%d' % n), dict(ROW, observed=NOW-n)))
            barrier.wait()
            try:
                return service.dispatch('import', request)
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(list(pool.map(race, (1, 2))), [409, dict(created=1, updated=1, unchanged=0)])
        items = {r['kind']: r for r in self.service.dashboard()['items']}
        self.assertEqual(items['container']['namespace'], 'test-%d' % (NOW - items['cloud']['observed']))

    def test_demo_is_separate_and_cannot_import_an_arbitrary_payload(self):
        self.reject(403, 'demo', dict(scope=OFFLINE, confirm=True))
        self.ingest(ROW)
        live = self.item()
        self.app.post('/api/mode', dict(mode='demo'))
        seed = dict(scope=DEMO_SOURCE, confirm=True)
        self.reject(400, 'demo', dict(seed, confirm=1))
        self.reject(400, 'demo', dict(seed, content='[]'))
        self.reject(403, 'preview', dict(batch(ROW), scope=DEMO_SOURCE))
        self.reject(403, 'import', dict(seed, content='[]', digest='a'*64))
        self.assertEqual(self.service.dispatch('demo', seed)['created'], 5)
        item = self.service.dashboard()['items'][0]
        done = self.service.dispatch('review', dict(edit(item, note='合成意见'), scope=DEMO_SOURCE))
        self.assertEqual(self.service.dispatch('demo', seed)['unchanged'], 5)
        self.assertIn(done, self.service.dashboard()['items'])
        with self.app.storage.connect() as db:
            for table, count in (('inc_cloud_resources', 5), ('inc_cloud_reviews', 1)):
                actual, = db.execute(f'SELECT count(*) FROM {table} WHERE scope=?', (DEMO_SOURCE,)).fetchone()
                self.assertEqual(actual, count)
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(self.item(), live)

    def test_scope_switch_after_save_rolls_back_and_discards_sensitive_reads(self):
        self.ingest(ROW)
        original = self.item()
        assess = cloud_posture.assess
        with patch.object(self.app.intel, 'scope', return_value=OFFLINE) as active:
            def switch(row, at):
                active.return_value = DEMO_SOURCE
                return assess(row, at)

            with patch.object(cloud_posture, 'assess', side_effect=switch):
                with self.assertRaises(AppError) as error:
                    self.service.dashboard()
                self.assertEqual(error.exception.status, 409)
                for action, body in [('review', edit(original, note='即将切换')), ('export', dict(scope=OFFLINE))]:
                    active.return_value = OFFLINE
                    self.reject(409, action, body)
        self.assertEqual(self.item(), original)


class TeamIsolation(Fixture):
    def setUp(self):
        super().setUp()
        roster = self.root / 'roster'
        roster.write_text('first\nsecond\n')
        self.team = Team(self.root / 'team', 'https://example.invalid', roster=roster,
                         review_admins=['first', 'second'])
        self.addCleanup(self.team.stop)
        self.app = self.team.workspace('first')
        self.service = Cloud(self.app)
        self.peer = Cloud(self.team.workspace('second'))

    def test_aliases_cannot_read_or_overwrite_another_private_ledger(self):
        body = batch(ROW)
        first = confirmed(self.service, body)
        second = confirmed(self.peer, body)
        self.assertNotEqual(first['digest'], second['digest'])
        self.reject(409, 'import', first, self.peer)
        self.service.dispatch('import', first)
        original = self.service.dispatch('review', edit(self.item(), note='仅甲可见'))
        self.assertEqual(self.peer.dashboard()['items'], [])
        self.reject(404, 'review', edit(original, note='不可见'), self.peer)
        self.peer.dispatch('import', second)
        peer, = self.peer.dashboard()['items']
        self.assertEqual((original['id'], peer['rev']), (peer['id'], 1))
        self.assertNotIn('仅甲可见', str(peer))
        # Even a reused SQLite file with the same row identifiers must not expose
        # the original owner's history. A collision cancels earlier batch writes.
        for alias in (patch.object(self.app.desk, 'actor', 'second'),
                      patch.object(self.team.identity, 'org_id', 'different-org')):
            with alias:
                self.assertEqual(self.service.dashboard()['items'], [])
                self.reject(404, 'assign', edit(original, responsible='测试组', due=NOW+100))
                request = confirmed(self.service, batch(OTHER, dict(ROW, observed=NOW)))
                self.reject(409, 'import', request)
        self.assertEqual(self.item(), original)
        with self.app.storage.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM inc_cloud_resources').fetchone()[0], 1)

    def test_capabilities_are_independent_and_auditors_cannot_change_or_export(self):
        self.ingest(ROW)
        row = self.item()
        request = confirmed(self.service, batch(OTHER))
        operations = [('preview', batch(ROW)), ('import', request), ('demo', dict(scope=OFFLINE, confirm=True)),
                      ('assign', edit(row, responsible='测试组', due=NOW+1)), ('review', edit(row, note='核对'))]
        for rights in ({'investigate'}, {'export'}, set()):
            with patch.object(self.team.identity, 'permits', side_effect=lambda actor, *caps: set(caps) <= rights):
                board = self.service.dashboard()
                self.assertEqual((board['team'], board['actor']), (True, 'first'))
                self.assertEqual(board['can_manage'], 'investigate' in rights)
                self.assertEqual(board['can_export'], 'export' in rights)
                if 'investigate' not in rights:
                    for action, body in operations:
                        self.reject(403, action, body)
                if 'export' not in rights:
                    self.reject(403, 'export', dict(scope=OFFLINE))
                else:
                    self.assertTrue(self.service.dispatch('export', dict(scope=OFFLINE))['markdown'])
        with patch.object(self.app.desk, 'info', return_value=dict(roles=['auditor'])):
            board = self.service.dashboard()
            self.assertFalse(board['can_manage'] or board['can_export'])
            for action, body in operations + [('export', dict(scope=OFFLINE))]:
                self.reject(403, action, body)
        self.assertEqual(self.item(), row)

    def test_authorization_is_rechecked_at_the_commit_boundary(self):
        request = confirmed(self.service, batch(ROW, OTHER))
        allowed = True
        save = cloud._save

        def revoke(*args):
            nonlocal allowed
            save(*args)
            allowed = False

        with patch.object(self.team.identity, 'permits', side_effect=lambda actor, *caps: allowed), \
             patch.object(cloud, '_save', side_effect=revoke):
            self.reject(403, 'import', request)
        self.assertEqual(self.service.dashboard()['items'], [])
