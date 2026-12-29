"""Private knowledge ledger in synthetic, offline SQLite workspaces."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from tracelens import knowledge_cards, knowledge_search, runbooks
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.runbooks import Runbooks
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team

NOW = 1_800_000_000


def content(**changes):
    fields = dict(scope=OFFLINE, title='交班差异复核', category='调查方法', tags=['交接班', 'Shift'],
                  situation='交接记录中的班次不一致', steps=['对照两班的记录时间', '记录差异和处理结论'],
                  references=['OPS-260'], expires=NOW + 7 * 86400)
    return dict(fields, **changes)


def key(card):
    return dict(scope=OFFLINE, id=card['id'], rev=card['rev'])


def decision(card, **changes):
    return dict(dict(key(card), note='已核对交接记录', confirm=True), **changes)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mock(patch.dict('os.environ', clear=True))
        self.mock(patch('tracelens.watch.Watch.start'))
        self.clock = self.mock(patch.object(runbooks, 'now', return_value=NOW))
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            calls = self.mock(patch(target, side_effect=AssertionError('unexpected network call')))
            self.addCleanup(calls.assert_not_called)

    def mock(self, guard):
        value = guard.start()
        self.addCleanup(guard.stop)
        return value

    def reject(self, status, action, body, service=None):
        with self.assertRaises(AppError) as caught:
            (service or self.service).dispatch(action, body)
        self.assertEqual(caught.exception.status, status)

    def publish(self):
        draft = self.service.dispatch('create', content())
        pending = self.service.dispatch('submit', decision(draft))
        return self.service.dispatch('approve', decision(pending))

    def raw(self):
        with self.app.storage.connect() as db:
            return list(db.execute('SELECT scope,id,doc FROM inc_runbooks ORDER BY rowid'))


class PersonalLedger(Fixture):
    def setUp(self):
        super().setUp()
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.service = Runbooks(self.app)

    def test_same_second_actions_persist_and_expiry_never_changes_the_record(self):
        card = self.publish()
        self.assertEqual((card['owner'], card['rev'], card['state']), ('local', 3, 'published'))
        self.assertEqual([e['action'] for e in card['history']], ['create', 'submit', 'approve'])
        self.assertTrue(all(e['actor'] == 'local' and e['at'] == NOW for e in card['history']))
        self.assertNotIn('binding', card)
        before = self.raw()
        self.assertEqual(before[0][:2], (OFFLINE, card['id']))
        service = Runbooks(Application(Storage(self.root)))
        board = service.dashboard()
        self.assertEqual((board['actor'], board['scope'], board['now']), ('local', OFFLINE, NOW))
        self.assertFalse(board['team'] or board['demo'])
        self.assertTrue(board['can_manage'] and board['can_export'])
        self.assertEqual(board['items'], [card])
        self.assertEqual(board['metrics'], knowledge_search.metrics([card], NOW))
        self.clock.return_value = card['expires'] - 1
        query = dict(scope=OFFLINE, q='')
        hit, = service.dispatch('search', query)['items']
        self.assertEqual(hit['id'], card['id'])
        self.assertIn(card['title'], service.dispatch('export', key(card))['markdown'])
        self.clock.return_value += 1
        self.assertEqual(service.dashboard()['metrics']['expired'], 1)
        self.assertEqual(service.dispatch('search', query), dict(items=[]))
        self.reject(409, 'export', key(card), service)
        self.assertEqual(service.dashboard()['items'], [card])
        self.assertEqual(self.raw(), before)

    def test_revision_protects_export_and_preserves_previous_publication(self):
        original = self.publish()
        change = content(**key(original), title='交接时段核对', note='调整复核口径')
        revised = self.service.dispatch('revise', change)
        self.assertEqual((revised['state'], revised['rev']), ('draft', original['rev'] + 1))
        self.reject(409, 'revise', change)
        self.reject(409, 'export', key(original))
        self.reject(409, 'export', key(revised))
        self.assertEqual(self.service.dispatch('search', dict(scope=OFFLINE, q='')), dict(items=[]))
        pending = self.service.dispatch('submit', decision(revised))
        current = self.service.dispatch('approve', decision(pending))
        self.assertEqual(current['version'], original['version'] + 1)
        self.assertEqual(current['versions'][0]['title'], original['title'])
        self.assertEqual(self.service.dashboard()['items'], [current])

    def test_invalid_envelopes_cannot_smuggle_state_or_bypass_confirmation(self):
        for action in ('share', 'delete', '', [], None):
            self.reject(404, action, {})
        self.reject(400, 'create', [])
        self.reject(409, 'create', content(scope=DEMO_SOURCE))
        for field in ('owner', 'actor', 'tenant', 'id', 'rev', 'binding', 'state', 'version', 'history', 'versions'):
            self.reject(400, 'create', content(**{field: 'override'}))
        for change in (dict(expires=True), dict(steps='wrong'), dict(title='字' * 5000), dict(tags=[{}])):
            self.reject(400, 'create', content(**change))
        for q in (None, [], 0, '字' * 5000):
            self.reject(400, 'search', dict(scope=OFFLINE, q=q))
        self.assertEqual(self.raw(), [])
        draft = self.service.dispatch('create', content())
        before = self.raw()
        for action in ('submit', 'approve', 'reject', 'retire'):
            for confirm in (1, 'true', None, False):
                self.reject(400, action, decision(draft, confirm=confirm))
            self.reject(400, action, decision(draft, state='published'))
        for invalid in ('A' * 32, 'a' * 31, 'a' * 33, None, 1, []):
            self.reject(400, 'submit', decision(draft, id=invalid))
        self.reject(404, 'submit', decision(draft, id='0' * 32))
        for invalid in (True, 1.0, '1', 0, -1, 2**64, None):
            self.reject(409, 'submit', decision(draft, rev=invalid))
        self.reject(400, 'revise', content(**key(draft), note='修改', history=[]))
        self.reject(400, 'export', dict(key(draft), version=1))
        self.reject(400, 'search', dict(scope=OFFLINE, q='', owner='local'))
        self.assertEqual(self.raw(), before)

    def test_scope_switch_and_row_copy_do_not_move_cards(self):
        card = self.publish()
        self.app.post('/api/mode', dict(mode='demo'))
        board = self.service.dashboard()
        self.assertEqual((board['scope'], board['demo'], board['items']), (DEMO_SOURCE, True, []))
        self.reject(409, 'retire', decision(card))
        self.reject(409, 'search', dict(scope=OFFLINE, q=''))
        self.reject(409, 'export', key(card))
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO inc_runbooks SELECT ?,id,doc FROM inc_runbooks WHERE scope=?',
                       (DEMO_SOURCE, OFFLINE))
        self.assertEqual(self.service.dashboard()['items'], [])
        self.assertEqual(self.service.dispatch('search', dict(scope=DEMO_SOURCE, q='')), dict(items=[]))
        self.reject(404, 'export', dict(key(card), scope=DEMO_SOURCE))
        self.reject(404, 'retire', decision(card, scope=DEMO_SOURCE))
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(self.service.dashboard()['items'], [card])

    def test_late_source_change_discards_results_and_rolls_back_writes(self):
        card = self.publish()
        before = self.raw()
        with patch.object(self.app.intel, 'scope', return_value=OFFLINE) as source:
            def switching(function):
                def switch(*args):
                    result = function(*args)
                    source.return_value = DEMO_SOURCE
                    return result
                return switch

            with patch.object(knowledge_search, 'metrics', switching(knowledge_search.metrics)):
                with self.assertRaises(AppError) as error:
                    self.service.dashboard()
                self.assertEqual(error.exception.status, 409)
            for module, name, action, body in (
                    (knowledge_search, 'search', 'search', dict(scope=OFFLINE, q='')),
                    (knowledge_search, 'markdown', 'export', key(card)),
                    (runbooks, '_save', 'retire', decision(card))):
                source.return_value = OFFLINE
                with patch.object(module, name, switching(getattr(module, name))):
                    self.reject(409, action, body)
        self.assertEqual(self.raw(), before)

    def test_simultaneous_edits_commit_one_history_event(self):
        original = self.publish()
        services = [self.service, Runbooks(Application(Storage(self.root)))]
        ready = Barrier(2, timeout=10)

        def revise(i):
            body = content(**key(original), title='交接核对方案' + str(i), note='修改复核步骤')
            ready.wait()
            try:
                return services[i].dispatch('revise', body)
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(revise, (0, 1)))
        saved, = self.service.dashboard()['items']
        self.assertCountEqual(results, [saved, 409])
        self.assertEqual(saved['rev'], original['rev'] + 1)
        self.assertEqual(saved['history'][:-1], original['history'])


class TeamLedger(Fixture):
    def setUp(self):
        super().setUp()
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        self.team = Team(self.root / 'org', 'https://example.invalid', roster=roster)
        self.addCleanup(self.team.stop)
        self.app = self.team.workspace('alice')
        self.service = Runbooks(self.app)

    def test_private_even_for_same_source_and_reused_database(self):
        card = self.publish()
        before = self.raw()
        peer = Runbooks(self.team.workspace('bob'))
        self.assertEqual(peer.dashboard()['items'], [])
        self.reject(404, 'export', key(card), peer)
        self.reject(404, 'retire', decision(card), peer)
        for alias in (patch.object(self.app.desk, 'actor', 'bob'),
                      patch.object(self.team.identity, 'org_id', 'other-org')):
            with alias:
                self.assertEqual(self.service.dashboard()['items'], [])
                self.assertEqual(self.service.dispatch('search', dict(scope=OFFLINE, q='')), dict(items=[]))
                self.reject(404, 'retire', decision(card))
                self.reject(404, 'export', key(card))
                with patch.object(knowledge_cards, 'create', return_value=dict(card, owner=self.app.desk.actor)):
                    self.reject(409, 'create', content())
        self.assertEqual(self.raw(), before)
        self.assertEqual(self.service.dashboard()['items'], [card])

    def test_capabilities_are_independent_and_auditors_read_only(self):
        card = self.publish()
        query = dict(scope=OFFLINE, q='')
        operations = [('create', content()), ('revise', content(**key(card), note='复核')),
                      ('search', query)] + [(a, decision(card)) for a in ('submit', 'approve', 'reject', 'retire')]
        for rights in ({'investigate'}, {'export'}, set()):
            with patch.object(self.team.identity, 'permits', side_effect=lambda actor, *caps: set(caps) <= rights):
                board = self.service.dashboard()
                self.assertEqual((board['team'], board['actor'], board['items']), (True, 'alice', [card]))
                self.assertEqual(board['can_manage'], 'investigate' in rights)
                self.assertEqual(board['can_export'], 'export' in rights)
                if 'investigate' in rights:
                    self.assertEqual(self.service.dispatch('search', query)['items'][0]['id'], card['id'])
                else:
                    for action, body in operations:
                        self.reject(403, action, body)
                if 'export' in rights:
                    self.assertTrue(self.service.dispatch('export', key(card))['markdown'])
                else:
                    self.reject(403, 'export', key(card))
        with patch.object(self.app.desk, 'info', return_value=dict(roles=['auditor'])):
            board = self.service.dashboard()
            self.assertFalse(board['can_manage'] or board['can_export'])
            for action, body in operations + [('export', key(card))]:
                self.reject(403, action, body)
        self.assertEqual(self.service.dashboard()['items'], [card])

    def test_revocation_after_save_aborts_commit(self):
        save = runbooks._save
        allowed = True

        def revoke(*args):
            nonlocal allowed
            save(*args)
            allowed = False

        with patch.object(self.team.identity, 'permits', side_effect=lambda actor, *caps: allowed), \
             patch.object(runbooks, '_save', side_effect=revoke):
            self.reject(403, 'create', content())
            with self.assertRaises(AppError) as error:
                self.service.dashboard()
            self.assertEqual(error.exception.status, 403)
        self.assertEqual(self.raw(), [])
