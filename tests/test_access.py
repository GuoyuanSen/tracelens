"""Access ledger regressions on synthetic, offline SQLite workspaces."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens import access_inventory, access_risk
from tracelens.access import Access
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team

NOW = 1_800_000_000


def request(row, scope=DEMO_SOURCE, **fields):
    return dict(scope=scope, id=row['id'], basis=row['basis'], rev=row['rev'], **fields)


def member(service, name):
    return next(r for r in service.dashboard()['items'] if r['name'] == name)


class Fixture(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for guard in (patch.dict('os.environ', clear=True), patch('time.time', return_value=NOW),
                      patch('tracelens.watch.Watch.start'),
                      patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')),
                      patch('socket.socket.connect', side_effect=AssertionError('unexpected network call'))):
            guard.start()
            self.addCleanup(guard.stop)

    def reject(self, status, action, body, service=None):
        with self.assertRaises(AppError) as error:
            (service or self.service).dispatch(action, body)
        self.assertEqual(error.exception.status, status)


class PersonalAccess(Fixture):
    def setUp(self):
        super().setUp()
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.app.post('/api/mode', dict(mode='demo'))
        self.service = Access(self.app)
        self.board = self.service.dashboard()
        self.row = self.board['items'][0]
        self.assign = request(self.row, responsible='合成复核组', due=NOW + 60)
        self.review = request(self.row, decision='reduce', note='  核对岗位依据\n建议缩减  ')

    def test_roster_revision_is_separate_from_append_only_history(self):
        raw = access_inventory.collect(self.app, DEMO_SOURCE)[0]
        self.assertEqual(self.row['rev'], 0)
        self.assertEqual(self.row['rating'], access_risk.assess(raw, NOW))
        with patch.object(access_inventory, 'collect', return_value=[dict(raw, rev=42, private='hidden')]):
            self.assertEqual(self.service.dashboard()['items'], [self.row])
        assigned = self.service.dispatch('assign', self.assign)
        self.assertEqual((assigned['rev'], assigned['decision'], assigned['review_state']), (1, 'pending', 'pending'))
        with patch('time.time', return_value=assigned['due']):
            self.assertEqual(self.service.dashboard()['metrics']['overdue'], 1)
            done = self.service.dispatch('review', dict(self.review, rev=1))
            self.assertEqual(self.service.dashboard()['metrics']['overdue'], 0)
            again = self.service.dispatch('assign', dict(self.assign, rev=2, responsible='复核组乙', due=NOW+120))
        self.assertEqual((done['decision'], done['review_state']), ('reduce', 'reviewed'))
        self.assertEqual(done['history'], [
            dict(at=NOW, actor='local', action='assign', note=''),
            dict(at=NOW+60, actor='local', action='review', note=self.review['note'].strip()),
        ])
        self.assertEqual((again['rev'], again['decision'], again['review_state']), (3, 'pending', 'pending'))
        self.assertEqual(again['history'][:2], done['history'])
        self.assertEqual(again['rating'], self.row['rating'])
        self.assertEqual(member(Access(self.app), self.row['name']), again)
        with self.app.storage.connect() as db:
            payload, = db.execute('SELECT doc FROM inc_access_reviews').fetchone()
        events = json.loads(payload)['history']
        self.assertEqual([e['basis'] for e in events], [self.row['basis']] * 3)
        self.assertEqual([e['responsible'] for e in events if e['action'] == 'assign'], ['合成复核组', '复核组乙'])
        self.assertEqual([e['due'] for e in events if e['action'] == 'assign'], [NOW+60, NOW+120])
        self.assertEqual(events[1]['decision'], 'reduce')
        for private in (self.row['name'], self.row['unit'], 'capabilities', 'rating'):
            self.assertNotIn(private, payload)

    def test_single_user_self_check_is_labelled_and_separate_from_demo(self):
        self.app.post('/api/mode', dict(mode='live'))
        row, = self.service.dashboard()['items']
        done = self.service.dispatch('review', request(row, OFFLINE, decision='retain', note='离线核对说明'))
        self.assertIn('单人自查', done['history'][0]['note'])
        self.assertEqual(done['review_state'], 'reviewed')
        self.assertEqual(done['capabilities'], row['capabilities'])
        self.reject(409, 'assign', self.assign)
        report = self.service.dispatch('export', dict(scope=OFFLINE))
        self.assertEqual(report, dict(markdown=access_risk.markdown([done], NOW)))
        for private in (row['id'], row['basis'], row['name'], '离线核对说明'):
            self.assertNotIn(private, report['markdown'])
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.service.dashboard(), self.board)
        self.reject(409, 'export', dict(scope=OFFLINE))

    def test_invalid_requests_do_not_create_or_mutate_rows(self):
        for action in ('delete', 'grant', 'review/more', None, []):
            self.reject(404, action, self.review)
        self.reject(400, 'assign', [])
        self.reject(400, 'export', dict(scope=DEMO_SOURCE, items=[]))
        self.reject(404, 'review', dict(self.review, id='a'*32))
        for key in ('actor', 'owner', 'admin', 'enabled', 'roles', 'rating', 'history', 'synthetic', 'review_state'):
            self.reject(400, 'review', dict(self.review, **{key: True}))
        for key, values in [('id', ['A'*32, 'a'*31, [], None]), ('decision', ['pending', 'grant', None, []]),
                            ('note', ['', ' \n ', '\0', {}, '字'*1001, '\ud800'])]:
            for value in values:
                with self.subTest(field=key, value=value):
                    self.reject(400, 'review', dict(self.review, **{key: value}))
        for key, values in [('responsible', ['', '未知', '--', 'a\nb', '字'*129, []]),
                            ('due', [True, NOW, NOW-1, NOW*1000, NOW+0.5, '1']),
                            ('note', ['\x1b', '字'*1001, None])]:
            for value in values:
                with self.subTest(field=key, value=value):
                    self.reject(400, 'assign', dict(self.assign, **{key: value}))
        for key, values in [('rev', [False, -1, 0.0, '0', None, 2**63]), ('basis', ['b'*64, 'a'*65, None, []])]:
            for value in values:
                self.reject(409, 'review', dict(self.review, **{key: value}))
        with self.app.storage.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM inc_access_reviews').fetchone()[0], 0)

    def test_scope_change_during_collection_discards_reads_and_writes(self):
        rows = access_inventory.collect(self.app, DEMO_SOURCE)
        with patch.object(self.app.intel, 'scope', return_value=DEMO_SOURCE) as active:
            def switch(app, scope):
                active.return_value = OFFLINE
                return rows

            with patch.object(access_inventory, 'collect', side_effect=switch):
                with self.assertRaises(AppError) as error:
                    self.service.dashboard()
                self.assertEqual(error.exception.status, 409)
                for action, body in [('assign', self.assign), ('review', self.review),
                                     ('export', dict(scope=DEMO_SOURCE))]:
                    active.return_value = DEMO_SOURCE
                    self.reject(409, action, body)
        self.assertEqual(self.service.dashboard(), self.board)

    def test_two_editors_cannot_overwrite_the_same_revision(self):
        def save(args):
            try:
                return self.service.dispatch(*args)['rev']
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(2) as pool:
            for rev in (0, 1):
                edits = [('assign', dict(self.assign, rev=rev)), ('review', dict(self.review, rev=rev))]
                self.assertCountEqual(pool.map(save, edits), [rev+1, 409])
                self.assertEqual(len(member(self.service, self.row['name'])['history']), rev+1)


class TeamAccess(Fixture):
    def setUp(self):
        super().setUp()
        roster = self.root / 'roster'
        roster.write_text('admin\npeer\nanalyst\n')
        self.team = Team(self.root / 'team', 'https://example.invalid', roster=roster, review_admins=['admin', 'peer'])
        self.addCleanup(self.team.stop)
        self.ids = self.team.identity
        self.app = self.team.workspace('admin')
        self.service = Access(self.app)
        self.row = member(self.service, 'analyst')
        self.review = request(self.row, OFFLINE, decision='revoke', note='合成授权单待撤销')
        self.assign = request(self.row, OFFLINE, responsible='演练复核岗', due=NOW + 120)

    def change(self, action, **fields):
        with self.ids.connect() as db:
            before = self.ids.member(db, 'analyst')
        values = dict(member='analyst', rev=before['rev'], revision=before['revision'], **fields)
        self.ids.manage(dict(user='admin'), action, values)

    def test_review_is_private_and_never_updates_iam_or_assigns_a_task(self):
        me = member(self.service, 'admin')
        planned = self.service.dispatch('assign', request(me, OFFLINE, responsible='其他管理员', due=NOW+60))
        for decision in ('retain', 'reduce', 'revoke'):
            self.reject(403, 'review', request(planned, OFFLINE, decision=decision, note='本人确认'))
        before = access_inventory.collect(self.app, OFFLINE)
        done = self.service.dispatch('review', self.review)
        self.assertEqual((done['decision'], done['enabled']), ('revoke', True))
        self.assertEqual(access_inventory.collect(self.app, OFFLINE), before)
        with self.app.desk.connect() as db:
            for table in ('desk.jobs', 'desk.events', 'desk.inbox', 'desk.iam_events'):
                self.assertEqual(db.execute('SELECT count(*) FROM ' + table).fetchone()[0], 0)
        peer = Access(self.team.workspace('peer'))
        self.assertEqual(member(peer, 'analyst')['history'], [])
        self.assertEqual(member(peer, 'admin')['responsible'], '')
        self.change('member', roles=['lead', 'reviewer'], profile='operator')
        lead = Access(self.team.workspace('analyst'))
        board = lead.dashboard()
        self.assertFalse(board['can_manage'])
        self.assertTrue(board['can_export'])
        own, = board['items']
        self.assertEqual((own['name'], own['history'], own['rev']), ('analyst', [], 0))
        self.assertNotIn(self.review['note'], str(board))
        self.reject(403, 'assign', self.assign, lead)
        self.reject(403, 'review', self.review, lead)
        report = lead.dispatch('export', dict(scope=OFFLINE))
        self.assertEqual(report['markdown'], access_risk.markdown([own], NOW))
        self.change('member', roles=['auditor'], profile='read')
        self.assertFalse(lead.dashboard()['can_export'])
        self.reject(403, 'export', dict(scope=OFFLINE), lead)

    def test_grant_restore_and_deactivation_make_the_original_basis_stale(self):
        done = self.service.dispatch('review', self.review)
        self.change('member', roles=['reviewer'], profile='operator')
        self.change('member', roles=[], profile='standard')
        stale = member(self.service, 'analyst')
        self.assertEqual(stale['capabilities'], done['capabilities'])
        self.assertNotEqual(stale['basis'], done['basis'])
        self.assertEqual((stale['review_state'], stale['decision'], stale['rev']), ('stale', 'pending', 1))
        self.assertEqual(stale['history'], done['history'])
        for action, values in [('review', self.review), ('assign', self.assign)]:
            self.reject(409, action, dict(values, rev=1))
            self.reject(409, action, dict(values, basis=stale['basis']))
        assigned = self.service.dispatch('assign', dict(self.assign, basis=stale['basis'], rev=1))
        self.assertEqual(assigned['review_state'], 'stale')
        fresh = self.service.dispatch('review', request(assigned, OFFLINE, decision='retain', note='重新核实'))
        self.assertEqual((fresh['review_state'], fresh['rev']), ('reviewed', 3))
        self.change('enabled', enabled=False)
        disabled = member(self.service, 'analyst')
        self.assertFalse(disabled['enabled'])
        self.assertEqual(disabled['review_state'], 'stale')
        self.assertEqual(self.service.dashboard()['metrics']['reviewed'], 0)
        with patch.object(self.team, 'local_accounts', return_value={'admin', 'peer'}):
            self.assertNotIn('analyst', [r['name'] for r in self.service.dashboard()['items']])
            self.reject(404, 'review', request(disabled, OFFLINE, decision='reduce', note='原成员已不在目录'))

    def test_reused_keys_cannot_disclose_or_overwrite_another_owner_or_tenant(self):
        done = self.service.dispatch('review', self.review)
        rows = access_inventory.collect(self.app, OFFLINE)
        with patch.object(access_inventory, 'collect', return_value=rows):
            for change in (patch.object(self.app.desk, 'actor', 'peer'), patch.object(self.ids, 'org_id', 'other')):
                with change:
                    self.assertEqual(member(self.service, 'analyst')['history'], [])
                    self.reject(404, 'review', self.review)
            with patch.object(self.app.intel, 'scope', return_value='https://other.invalid'):
                self.assertEqual(member(self.service, 'analyst')['history'], [])
                self.reject(409, 'review', self.review)
        self.assertEqual(member(self.service, 'analyst'), done)

    def test_investigation_and_export_are_checked_independently(self):
        export = dict(scope=OFFLINE)
        for right in ('investigate', 'export'):
            with patch.object(self.ids, 'permits', side_effect=lambda actor, *rights: set(rights) <= {right}):
                board = self.service.dashboard()
                self.assertEqual((board['can_manage'], board['can_export']),
                                 (right == 'investigate', right == 'export'))
                if right == 'investigate':
                    self.reject(403, 'export', export)
                else:
                    self.reject(403, 'review', self.review)
                    self.reject(403, 'assign', self.assign)
                    self.assertTrue(self.service.dispatch('export', export)['markdown'])

    def test_demo_never_accepts_real_members_or_bypasses_team_admin_checks(self):
        real = access_inventory.collect(self.app, OFFLINE)
        self.app.post('/api/mode', dict(mode='demo'))
        with patch.object(access_inventory, 'collect', return_value=real):
            with self.assertRaises(AppError) as error:
                self.service.dashboard()
            self.assertEqual(error.exception.status, 409)
            self.reject(409, 'review', dict(self.review, scope=DEMO_SOURCE))
        row = self.service.dashboard()['items'][0]
        reviewed = self.service.dispatch('review', request(row, decision='retain', note='原管理员的演练记录'))
        self.team.review_admins.remove('admin')
        board = self.service.dashboard()
        self.assertFalse(board['can_manage'])
        self.assertTrue(all(r['synthetic'] and not r['history'] for r in board['items']))
        self.assertEqual(board['metrics']['reviewed'], 0)
        self.reject(403, 'review', request(reviewed, decision='revoke', note='权限已变'))
        self.reject(403, 'assign', request(reviewed, responsible='交接组', due=NOW+10))

    def test_admin_loss_during_processing_discards_sensitive_results_and_edits(self):
        assess = access_risk.assess

        def demote(raw, at):
            self.team.review_admins.discard('admin')
            return assess(raw, at)

        with patch.object(access_risk, 'assess', side_effect=demote):
            with self.assertRaises(AppError) as error:
                self.service.dashboard()
            self.assertEqual(error.exception.status, 403)
            for action, values in [('review', self.review), ('assign', self.assign), ('export', dict(scope=OFFLINE))]:
                self.team.review_admins.add('admin')
                self.reject(403, action, values)
        board = self.service.dashboard()
        self.assertEqual([r['name'] for r in board['items']], ['admin'])
        self.assertFalse(board['can_manage'])
        self.team.review_admins.add('admin')
        self.assertEqual(member(self.service, 'analyst'), self.row)
