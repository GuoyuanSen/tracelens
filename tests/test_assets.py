"""Asset ledger regressions using only temporary, synthetic workspaces."""
from concurrent.futures import ThreadPoolExecutor
import json
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens import asset_inventory, asset_rating
from tracelens.assets import Assets
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def request(item, **values):
    return dict(scope=DEMO_SOURCE, id=item['id'], rev=item['rev'], basis=item['basis'], **values)


class AssetReviews(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.now = 1_800_000_000
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=self.now),
                      patch('socket.create_connection', side_effect=AssertionError('unexpected network call'))):
            guard.start()
            self.addCleanup(guard.stop)
        self.app = Application(Storage(root.name))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.app.post('/api/mode', dict(mode='demo'))
        self.app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
        self.service = Assets(self.app)
        self.board = self.service.dashboard()
        self.item = self.board['items'][0]
        self.assign = request(self.item, responsible='合成负责人', label='演练业务', due=self.now+60)
        self.review = request(self.item, note='核对报告依据，等待独立复测')

    def reject(self, status, action, body):
        with self.assertRaises(AppError) as error:
            self.service.dispatch(action, body)
        self.assertEqual(error.exception.status, status)

    def current(self):
        return next(i for i in self.service.dashboard()['items'] if i['id'] == self.item['id'])

    def test_order_and_finding_projection_do_not_depend_on_input_order(self):
        raw = asset_inventory.collect(self.app, DEMO_SOURCE)
        first = next(r for r in raw if r['id'] == self.item['id'])
        same_score = dict(first, id='0'*32)
        with patch.object(asset_inventory, 'collect', return_value=[*reversed(raw), same_score]):
            board = self.service.dashboard()
        self.assertEqual(board['items'][0]['id'], same_score['id'])
        self.assertEqual(board['items'][1:], self.board['items'])
        scores = [item['rating']['score'] for item in board['items']]
        self.assertIsNone(scores[-1])
        self.assertEqual(scores[:-1], sorted(scores[:-1], reverse=True))
        self.assertEqual(board['metrics'], asset_rating.metrics(board['items'], self.now))
        self.assertEqual(self.item['rating'], asset_rating.assess(first, self.now))
        self.assertIn('evidence', first['findings'][0])
        for row in self.item['findings']:
            self.assertEqual(set(row), {'id', 'cve', 'component', 'version', 'status', 'risk'})

    def test_review_of_uncertain_asset_cannot_promote_it_or_close_a_finding(self):
        pending = next(i for i in self.board['items'] if i['rating']['level'] == 'pending')
        before = self.app.vulns.store.list(DEMO_SOURCE)
        with patch.object(self.app.governance, 'refresh', side_effect=AssertionError('unexpected reconciliation')):
            done = self.service.dispatch('review', request(pending, note='  尚缺标识\n请补证  '))
            self.assertEqual(done, next(i for i in self.service.dashboard()['items'] if i['id'] == pending['id']))
            report = self.service.dispatch('export', dict(scope=DEMO_SOURCE))
        self.assertEqual((done['rev'], done['review_state'], done['responsible']), (1, 'reviewed', ''))
        self.assertEqual(done['history'], [dict(at=self.now, actor='local', action='review', note='尚缺标识\n请补证')])
        self.assertEqual(done['rating'], pending['rating'])
        self.assertEqual(self.app.vulns.store.list(DEMO_SOURCE), before)
        self.assertEqual(list(report), ['markdown'])
        for secret in (pending['id'], pending['basis'], pending['ip'], '尚缺标识', '请补证'):
            self.assertNotIn(secret, report['markdown'])

    def test_assignments_do_not_renew_old_reviews(self):
        assigned = self.service.dispatch('assign', self.assign)
        self.assertEqual((assigned['rev'], assigned['review_state']), (1, 'pending'))
        done = self.service.dispatch('review', dict(self.review, rev=1))
        self.assertEqual(done['review_state'], 'reviewed')
        vid = done['findings'][0]['id']
        finding = self.app.vulns.store.get(DEMO_SOURCE, vid)
        self.app.post('/api/vulns/update', dict(scope=DEMO_SOURCE, id=vid, rev=finding['rev'],
                                                status='reviewing', note='收到新报告，重新核实'))
        changed = self.current()
        self.assertEqual((changed['rev'], changed['review_state']), (2, 'stale'))
        self.assertEqual(changed['history'], done['history'])
        for action, args in (('assign', self.assign), ('review', self.review)):
            self.reject(409, action, dict(args, rev=2))
            self.reject(409, action, dict(args, basis=changed['basis']))
        reassigned = self.service.dispatch('assign', request(changed, responsible='业务乙组', due=self.now+120,
                                                              note='重新分派'))
        self.assertEqual((reassigned['label'], reassigned['review_state']), ('', 'stale'))
        with patch('time.time', return_value=reassigned['due']):
            self.assertEqual(self.service.dashboard()['metrics']['overdue'], 1)
            renewed = self.service.dispatch('review', request(reassigned, note='已核实变更'))
            self.assertEqual(self.service.dashboard()['metrics']['overdue'], 0)
        self.assertEqual((renewed['rev'], renewed['review_state']), (4, 'reviewed'))
        self.assertEqual(renewed['history'][:2], done['history'])
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_asset_reviews WHERE scope=? AND id=?',
                              (DEMO_SOURCE, self.item['id'])).fetchone()
        entries = json.loads(raw)['history']
        self.assertEqual([e['basis'] for e in entries], [done['basis']]*2 + [changed['basis']]*2)
        self.assertEqual([e['responsible'] for e in entries if e['action'] == 'assign'], ['合成负责人', '业务乙组'])
        self.assertNotIn(vid, raw)

    def test_untrusted_values_never_enter_the_ledger(self):
        self.reject(404, 'score', self.review)
        self.reject(400, 'review', None)
        self.reject(400, 'export', dict(scope=DEMO_SOURCE, items=[]))
        self.reject(404, 'review', dict(self.review, id='a'*32))
        for key, values in [('id', ['A'*32, 'a'*31, [], None]), ('note', ['', ' \n', '\x00', {}, '甲'*1001]),
                            ('score', [0]), ('risk', [{}]), ('rating', [{}]), ('actor', ['alice']),
                            ('status', ['resolved']), ('review_state', ['reviewed']), ('history', [[]])]:
            for value in values:
                with self.subTest(key=key, value=value):
                    self.reject(400, 'review', dict(self.review, **{key: value}))
        for key, values in [('rev', [False, -1, 0.0, '0', None]), ('basis', [None, 'b'*64, []])]:
            for value in values:
                self.reject(409, 'review', dict(self.review, **{key: value}))
        for key, values in [('responsible', ['', '未知', 'a\nb', 'x'*129, 1]), ('label', ['x'*81, 'a\tb', {}]),
                            ('due', [True, self.now, self.now-1, self.now*1000, self.now+0.5, '1']),
                            ('note', ['a'*1001, '\x1b'])]:
            for value in values:
                with self.subTest(key=key, value=value):
                    self.reject(400, 'assign', dict(self.assign, **{key: value}))
        self.assertEqual(self.service.dashboard(), self.board)
        with self.app.storage.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM inc_asset_reviews').fetchone()[0], 0)

    def test_missing_asset_and_reused_keys_cannot_expose_private_history(self):
        raw = asset_inventory.collect(self.app, DEMO_SOURCE)
        done = self.service.dispatch('review', self.review)
        with patch.object(asset_inventory, 'collect', return_value=[]):
            self.assertEqual(self.service.dashboard()['items'], [])
            self.reject(404, 'assign', dict(self.assign, rev=1))
        # Deliberately reuse the same synthetic identifier across workspaces.
        with patch.object(asset_inventory, 'collect', return_value=raw):
            with patch.object(self.app.intel, 'scope', return_value=OFFLINE):
                self.reject(409, 'review', self.review)
                self.assertEqual(self.current()['history'], [])
                other = self.service.dispatch('review', dict(self.review, scope=OFFLINE, note='另一个来源'))
                self.assertEqual(other['rev'], 1)
            with patch.object(self.app.desk, 'actor', 'another'):
                self.assertEqual(self.current()['history'], [])
                self.reject(404, 'review', self.review)
        self.assertEqual(self.current(), done)

    def test_role_changes_and_separate_export_permission(self):
        granted = {'export'}
        identity = SimpleNamespace(permits=lambda actor, *rights: set(rights) <= granted)
        team = SimpleNamespace(identity=identity, roster=None, review_admins=set())
        export = dict(scope=DEMO_SOURCE)
        with patch.object(self.app.desk, 'team', team):
            board = self.service.dashboard()
            self.assertTrue(board['team'] and board['can_export'])
            self.assertFalse(board['can_manage'])
            self.reject(403, 'assign', self.assign)
            self.assertTrue(self.service.dispatch('export', export)['markdown'])
            granted.clear()
            granted.add('investigate')
            board = self.service.dashboard()
            self.assertTrue(board['can_manage'])
            self.assertFalse(board['can_export'])
            self.reject(403, 'export', export)
            granted.add('export')
            with patch.object(self.app.desk, 'info', return_value=dict(roles=['auditor'])):
                board = self.service.dashboard()
                self.assertFalse(board['can_manage'] or board['can_export'])
                self.reject(403, 'review', self.review)
                self.reject(403, 'assign', self.assign)
                self.reject(403, 'export', export)

            def revoke(raw, at):
                granted.clear()
                return self.item['rating']

            with patch.object(asset_rating, 'assess', side_effect=revoke):
                self.reject(403, 'review', self.review)
        self.assertEqual(self.current(), self.item)

    def test_source_switch_during_collection_discards_reads_and_writes(self):
        rows = asset_inventory.collect(self.app, DEMO_SOURCE)
        with patch.object(self.app.intel, 'scope') as active:
            def switch(app, scope):
                active.return_value = OFFLINE
                return rows

            with patch.object(asset_inventory, 'collect', side_effect=switch):
                active.return_value = DEMO_SOURCE
                with self.assertRaises(AppError) as error:
                    self.service.dashboard()
                self.assertEqual(error.exception.status, 409)
                for action, body in [('assign', self.assign), ('review', self.review),
                                     ('export', dict(scope=DEMO_SOURCE))]:
                    active.return_value = DEMO_SOURCE
                    self.reject(409, action, body)
        self.assertEqual(self.service.dashboard(), self.board)

    def test_first_writer_wins_even_when_different_actions_compete(self):
        def edit(args):
            try:
                return self.service.dispatch(*args)['rev']
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(2) as pool:
            for rev in (0, 1):
                edits = [('assign', dict(self.assign, rev=rev)), ('review', dict(self.review, rev=rev))]
                self.assertCountEqual(pool.map(edit, edits), [rev+1, 409])
                self.assertEqual(len(self.current()['history']), rev+1)
