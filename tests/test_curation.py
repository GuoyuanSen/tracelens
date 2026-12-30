"""Only synthetic cases and disposable Team accounts. PostgreSQL is opt-in."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Barrier
import time
import unittest
from unittest.mock import patch

import test_postgres
from test_runbooks_flow import decision, sample
from tracelens import curation
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def context(board):
    return {k: board[k] for k in curation.CONTEXT}


def key(doc):
    return {k: doc[k] for k in curation.KEY}


def content(**changes):
    return dict(dict(title='值班记录差异核查', situation='仅适用于交接班时段',
                     steps='核对两侧时间并标明缺失项', audience='team',
                     expires=int(time.time()) + 7200), **changes)


def personal(app):
    board = app.runbooks.dashboard()
    card = app.runbooks.dispatch('create', sample(board))
    for action in ('submit', 'approve'):
        card = app.runbooks.dispatch(action, decision(board, card, '私人复核记录'))
    return card


def evidence(app):
    app.post('/api/mode', dict(mode='demo'))
    return app.post('/api/investigate', dict(ip='192.0.2.10', time_from=app.demo_anchor-86400, time_to=app.demo_anchor))


def grant(team, name, roles, profile='operator'):
    ids = team.identity
    with ids.connect() as db:
        old = ids.member(db, name)
    ids.manage(dict(user='alice'), 'member', dict(member=name, roles=roles, profile=profile,
                                                rev=old['rev'], revision=old['revision']))


def post(app, action, **payload):
    return app.post('/api/curation/' + action, dict(context(app.get('/api/curation')), **payload))


def save(app, **fields):
    if 'source' not in fields:
        fields['source'] = app.get('/api/curation')['sources'][0]['source']
    return post(app, 'draft', **dict(dict(content=content()), **fields))


def submit(app, draft):
    return post(app, 'submit', **key(draft), confirm=True, reviewer='bob')


def advance(app, action, doc):
    return post(app, action, **key(doc), note='已核对脱敏字段', confirm=True)


class Fixture(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for guard in (patch.dict('os.environ', clear=True), patch('tracelens.watch.Watch.start'),
                      patch('socket.create_connection', side_effect=AssertionError('unexpected outbound traffic'))):
            guard.start()
            self.addCleanup(guard.stop)

    def fails(self, code, function, *args, **kwargs):
        with self.assertRaises(AppError) as error:
            function(*args, **kwargs)
        self.assertEqual(error.exception.status, code, str(error.exception))


class Local(Fixture):
    def test_upgrade_local_preview_and_no_approval(self):
        app = Application(Storage(self.root))
        private = personal(app)
        # Simulate a pre-feature workspace with an existing published personal card.
        with app.desk.connect() as db:
            db.execute('DROP TABLE inc_curation_drafts')
            db.execute('DROP TABLE desk.inc_curation')
        app = Application(Storage(self.root))
        board = app.get('/api/curation')
        self.assertTrue(board['can_draft'])
        self.assertFalse(board['team'] or board['can_search'] or board['can_review'] or board['reviewers'])
        self.assertEqual(board['sources'][0]['label'], private['title'])
        draft = save(app)
        revised = save(app, **key(draft))
        self.assertEqual(revised['rev'], 2)
        self.fails(409, save, app, **key(draft))
        self.fails(403, submit, app, revised)
        for action in ('approve', 'reject', 'withdraw', 'search', 'cite'):
            self.fails(403, advance, app, action, revised)
        restarted = Application(Storage(self.root))
        self.assertEqual(restarted.get('/api/curation')['mine'][0]['content']['title'], content()['title'])
        self.assertEqual(restarted.runbooks.dashboard()['items'], [private])
        with restarted.desk.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM desk.inc_curation').fetchone(), (0,))

    def test_route_allowlist(self):
        self.assertEqual(permissions('/api/curation', 'GET', {}), set())
        for action in curation.ACTIONS:
            self.assertEqual(permissions('/api/curation/' + action, 'POST', {}), {'investigate'})
        for method, path in (('GET', '/api/curation/search'), ('POST', '/api/curation/approve/extra'),
                             ('POST', '/api/curation/export'), ('POST', '/api/curation')):
            self.fails(404, permissions, path, method, {})


class Sharing(Fixture):
    def setUp(self):
        super().setUp()
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\ndave\nerin\nfred\n')
        self.team = Team(self.root / 'org', 'https://example.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(self.team.stop)
        grant(self.team, 'bob', ['reviewer'])
        grant(self.team, 'carol', ['analyst', 'reviewer'])
        grant(self.team, 'dave', ['auditor'])
        grant(self.team, 'erin', ['analyst'], 'read')
        self.admin, self.b, self.a, self.audit, self.read, self.none = [
            self.team.workspace(n) for n in ('alice', 'bob', 'carol', 'dave', 'erin', 'fred')]
        self.private = personal(self.a)

    def publish(self, **fields):
        return advance(self.b, 'approve', submit(self.a, save(self.a, **fields)))

    def search(self, app, q=''):
        return post(app, 'search', q=q)['items']

    def test_separation_rejection_resubmission_audit_and_withdrawal(self):
        draft = save(self.a)
        self.assertEqual(self.b.get('/api/curation')['pending'], [])
        self.fails(403, post, self.a, 'submit', **key(draft), confirm=True, reviewer='carol')
        self.fails(403, post, self.a, 'submit', **key(draft), confirm=True, reviewer='alice')
        self.fails(400, post, self.a, 'submit', **key(draft), confirm=1, reviewer='bob')
        pending = submit(self.a, draft)
        self.fails(409, submit, self.a, draft)
        self.fails(409, save, self.a, **key(pending))
        self.fails(403, advance, self.a, 'approve', pending)
        self.fails(403, advance, self.admin, 'approve', pending)
        self.fails(403, advance, self.admin, 'withdraw', pending)
        self.fails(400, post, self.b, 'approve', **key(pending), confirm=True, note='通过', content=content())
        self.assertEqual(self.search(self.admin), [])
        self.assertEqual(self.admin.get('/api/curation')['pending'], [])
        queue, = self.b.get('/api/curation')['pending']
        self.assertEqual(key(queue), key(pending))
        self.assertEqual(queue['content']['steps'], content()['steps'])
        rejected = advance(self.b, 'reject', pending)
        self.assertEqual(self.a.get('/api/curation')['mine'][0]['history'][-1]['action'], 'reject')
        self.fails(409, advance, self.b, 'approve', pending)
        fresh = save(self.a, **key(rejected))
        self.assertEqual(fresh['version'], 2)
        approved = advance(self.b, 'approve', submit(self.a, fresh))
        self.fails(409, post, self.admin, 'cite', **key(pending))
        hit, = self.search(self.admin, '值班 缺失')
        self.assertNotIn('steps', hit)
        self.assertEqual(key(hit), key(approved))
        self.assertEqual(self.search(self.admin, 'OPS-260'), [])
        citation = post(self.admin, 'cite', **key(hit))
        self.assertEqual(citation['content']['title'], content()['title'])
        with self.a.desk.connect() as db:
            shared = ''.join(row[0] for row in db.execute('SELECT doc FROM desk.inc_curation'))
        for text in (shared, json.dumps([queue, hit, citation], ensure_ascii=False)):
            for forbidden in (self.private['id'], self.private['title'], self.private['steps'][0], '私人复核记录',
                              'OPS-260', 'references', 'source', 'snapshot'):
                self.assertNotIn(forbidden, text)
        advance(self.a, 'withdraw', approved)
        self.assertEqual(self.search(self.admin), [])
        self.fails(404, post, self.admin, 'cite', **key(hit))
        log = self.audit.get('/api/curation')
        self.assertEqual([i['action'] for i in reversed(log['audit'])],
                         ['submit', 'reject', 'submit', 'approve', 'withdraw'])
        self.assertNotIn(content()['title'], json.dumps(log, ensure_ascii=False))

    def test_readonly_role_access_and_authority_revocation(self):
        publication = self.publish(content=content(audience='leads'))
        self.assertEqual(self.search(self.b), [])
        self.fails(404, post, self.b, 'cite', **key(publication))
        for app in (self.none, self.read, self.audit):
            board = app.get('/api/curation')
            self.assertFalse(board['can_search'] or board['can_review'] or board['can_draft'])
            self.assertEqual(board['mine'] + board['pending'] + board['sources'], [])
            self.fails(403, self.search, app)
            self.fails(403, post, app, 'cite', **key(publication))
        self.assertEqual(len(self.search(self.admin)), 1)
        request = dict(context(self.b.get('/api/curation')), q='')
        grant(self.team, 'bob', ['analyst'])
        self.fails(409, self.b.post, '/api/curation/search', request)
        grant(self.team, 'bob', ['reviewer'])
        self.assertEqual(self.search(self.admin), [])
        self.fails(404, post, self.admin, 'cite', **key(publication))
        self.assertEqual(self.a.get('/api/curation')['mine'][0]['availability'], 'revoked')
        advance(self.a, 'withdraw', publication)
        item = self.publish()
        grant(self.team, 'carol', ['analyst'])
        self.fails(404, post, self.admin, 'cite', **key(item))
        self.assertEqual(self.search(self.admin), [])

    def test_source_integrity_scope_expiry_and_redaction(self):
        ref = self.a.get('/api/curation')['sources'][0]['source']
        self.fails(409, save, self.admin, source=ref)
        self.fails(409, save, self.a, source=dict(ref, stamp=''))
        self.fails(400, save, self.a, content=content(expires=self.private['expires']+1))
        for bad in (dict(title='含地址 192.0.2.1'), dict(steps='token: abc'), dict(title=self.private['title']),
                    dict(situation='核对 OPS-260'), dict(references=['private']), dict(audience='everyone'),
                    dict(expires=True), dict(expires=int(time.time())), dict(situation='')):
            self.fails(400, save, self.a, content=content(**bad))
        expiry = int(time.time()) + 120
        doc = self.publish(content=content(expires=expiry))
        with patch.object(curation, 'now', return_value=expiry):
            self.assertEqual(self.search(self.admin), [])
            self.fails(404, post, self.admin, 'cite', **key(doc))
            self.assertEqual(self.a.get('/api/curation')['mine'][0]['availability'], 'expired')
        pending = submit(self.a, save(self.a))
        self.a.runbooks.dispatch('retire', decision(self.a.runbooks.dashboard(), self.private, '不再适用'))
        self.fails(409, advance, self.b, 'approve', pending)
        self.assertEqual(self.b.get('/api/curation')['pending'], [])
        self.fails(404, post, self.admin, 'cite', **key(doc))
        self.assertEqual(self.search(self.admin), [])

    def test_evidence_card_never_exposes_private_snapshot(self):
        case = evidence(self.a)
        for app in (self.b, self.admin):
            app.post('/api/mode', dict(mode='demo'))
        source = self.a.get('/api/curation')['sources'][0]['source']
        self.fails(409, save, self.a, source=dict(source, ref='E999'))
        self.fails(409, save, self.admin, source=source)
        publication = self.publish()
        result = post(self.admin, 'cite', **key(publication))
        self.assertEqual(result['kind'], 'evidence')
        with self.admin.desk.connect() as db:
            raw, = db.execute('SELECT doc FROM desk.inc_curation').fetchone()
        for needle in (case['id'], source['snapshot'], source['ref'], source['stamp'], case['ip'], 'raw', 'sha256'):
            self.assertNotIn(needle, raw + json.dumps(result))
        old = context(self.admin.get('/api/curation'))
        self.admin.post('/api/mode', dict(mode='live'))
        self.fails(409, self.admin.post, '/api/curation/cite', dict(old, **key(publication)))
        self.assertEqual(self.search(self.admin), [])
        self.a.storage.mutate(case['id'], lambda c: c['snapshots'][0]['analysis']['evidence'][0]['raw'].update(x=1))
        self.fails(404, post, self.b, 'cite', **key(publication))
        board = self.a.get('/api/curation')
        self.assertTrue(board['incomplete'])
        self.assertEqual(board['mine'][0]['availability'], 'stale')
        advance(self.a, 'withdraw', publication)

    def test_revision_race_actor_and_late_revocation_rollback(self):
        pending = submit(self.a, save(self.a))
        args = dict(context(self.b.get('/api/curation')), **key(pending), note='已检查', confirm=True)
        self.fails(403, self.b.post, '/api/curation/approve', dict(args, actor='carol'))
        self.fails(409, self.b.post, '/api/curation/approve', dict(args, version=True))
        self.fails(409, self.b.post, '/api/curation/approve', dict(args, workspace='stale'))
        transition = curation._transition
        actual = self.team.identity.permits
        live = True

        def revoke(*params):
            nonlocal live
            transition(*params)
            live = False

        with patch.object(curation, '_transition', revoke), patch.object(
                self.team.identity, 'permits', side_effect=lambda *p: live and actual(*p)):
            self.fails(403, self.b.post, '/api/curation/approve', args)
        self.assertEqual(len(self.b.get('/api/curation')['pending']), 1)
        barrier = Barrier(2, timeout=10)

        def vote(action):
            barrier.wait()
            try:
                self.b.post('/api/curation/' + action, args)
                return 200
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(vote, ['reject', 'approve']), [200, 409])
        self.assertEqual(len(self.audit.get('/api/curation')['audit']), 2)

    def test_late_scope_switch_rolls_back_and_clears_wrong_actor(self):
        board = self.a.get('/api/curation')
        args = dict(context(board), content=content(), source=board['sources'][0]['source'])
        save_fn = curation._save
        with patch.object(self.a.intel, 'scope', return_value=board['scope']) as source:
            def switched(*params):
                save_fn(*params)
                source.return_value = 'demo://other'

            with patch.object(curation, '_save', switched):
                self.fails(409, self.a.post, '/api/curation/draft', args)
        self.assertEqual(self.a.get('/api/curation')['mine'], [])
        with patch.object(self.a.desk, 'actor', 'alice'):
            self.fails(403, self.a.get, '/api/curation')

    def test_missing_or_tampered_rows_are_not_empty_success(self):
        doc = self.publish()
        with self.a.desk.connect(True) as db:
            db.execute('UPDATE desk.inc_curation SET doc=? WHERE id=?', ('{}', doc['id']))
        self.fails(409, self.search, self.admin)
        self.fails(409, self.admin.get, '/api/curation')


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresCuration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_rls_ws_and_review_revocation(self):
        f = self.f
        east = f.login('alice', f.east)
        south = f.login('alice', f.south)
        grant(f.a.team, 'bob', ['reviewer'])
        bob = f.login('bob', f.east)
        for s in (east, bob, south):
            f.call('/api/mode', s, dict(mode='demo'))
        alice = f.a.team.workspace('alice')
        personal(alice)
        pending = submit(alice, save(alice))
        with f.db.connect(f.east, 'bob') as tx:
            self.assertEqual(tx.execute('SELECT COUNT(*) FROM inc_curation_drafts').fetchone(), (0,))
            self.assertEqual(tx.execute('SELECT COUNT(*) FROM inc_curation').fetchone(), (1,))
        with f.db.connect(f.south, 'alice') as tx:
            self.assertEqual(tx.execute('SELECT COUNT(*) FROM inc_curation').fetchone(), (0,))
        board = lambda s: f.call('/api/curation', s)[1]
        self.assertEqual(board(south)['mine'] + board(south)['audit'], [])
        self.assertEqual(key(board(bob)['pending'][0]), key(pending))
        request = dict(context(board(bob)), **key(pending), confirm=True, note='已检查')
        approved = f.call('/api/curation/approve', bob, request)[1]
        f.call('/api/curation/cite', south, dict(context(board(south)), **key(approved)), 404)
        f.call('/api/curation/cite', south, dict(context(board(east)), **key(approved)), 409)
        f.call('/api/curation/cite', bob, dict(context(board(bob)), **key(approved)))
        f.call('/api/curation', f.login('ops', ''), status=403)
        grant(f.a.team, 'bob', ['reviewer'], 'read')
        f.call('/api/curation', bob, status=401)
        f.call('/api/curation/cite', east, dict(context(board(east)), **key(approved)), 404)
        self.assertEqual(board(east)['mine'][0]['availability'], 'revoked')

    def test_offline_transfer_and_repeated_install(self):
        from tracelens import migrate, postgres
        f = self.f
        postgres.install(postgres.credentials(True), postgres.credentials()['password'])
        roster = f.root / 'legacy-users'
        roster.write_text('alice\nbob\n')
        team = Team(f.root/'prior', test_postgres.ORIGIN, roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        grant(team, 'bob', ['reviewer'])
        app = team.workspace('alice')
        evidence(app)
        pending = submit(app, save(app))
        target = 'curation-' + secrets.token_hex(4)
        args = (team.root, {'alice', 'bob'}, {'alice'}, {'ops'})
        with patch.object(migrate, 'DEFAULT', target):
            report = migrate.transfer(*args)
            self.assertEqual(migrate.transfer(*args, 'import', f.db), report)
            self.assertEqual(migrate.transfer(*args, 'verify', f.db), report)
        with patch.object(curation, 'DEFAULT_TENANT', target):
            migrated = f.fleet.load(target).team
            owner = migrated.workspace('alice')
            self.assertEqual(key(owner.get('/api/curation')['mine'][0]), key(pending))
            reviewer = migrated.workspace('bob')
            reviewer.post('/api/mode', dict(mode='demo'))
            approved = advance(reviewer, 'approve', pending)
            self.assertEqual(key(post(owner, 'cite', **key(approved))), key(approved))
        with f.db.connect(target, 'alice') as tx:
            self.assertEqual(tx.execute('SELECT COUNT(*) FROM inc_curation_drafts').fetchone(), (1,))
            self.assertEqual(tx.execute('SELECT COUNT(*) FROM inc_curation').fetchone(), (1,))
