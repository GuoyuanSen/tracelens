"""Synthetic grading records only. No model, live source, or persistent user workspace."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens import assurance
from tracelens.assurance import Assurance
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def fixture(left='v1', right='v2'):
    fact = dict(code='connection', status='supported', support=['PRIVATE-REF'], against=[])
    claim = dict(fact, text='PRIVATE-CLAIM')
    sample = dict(id='PRIVATE-ID', title='PRIVATE-TITLE', evidence={'PRIVATE-REF': 'PRIVATE-EVIDENCE'},
                  expected=[fact], forbidden=['safe', 'compromised'], outputs=[[claim], [claim.copy()]])
    return dict(title='PRIVATE-BATCH', models=['PRIVATE-'+left, 'PRIVATE-'+right], samples=[sample])


def args(info, **kw):
    return dict(scope=info['scope'], context=info['context'], **kw)


def saved(app, data=None, demo=False):
    body = args(app.grading.dashboard(), source='demo') if demo else args(
        app.grading.dashboard(), source='import', data=json.dumps(data or fixture()), authorized=True)
    batch = app.grading.dispatch('preview', body)['batch']
    return app.grading.dispatch('save', dict(body, confirm=True, digest=batch['digest']))['batch']


def service(app):
    return getattr(app, 'assurance', None) or Assurance(app)


def call(svc, action, **kw):
    return svc.dispatch(action, args(svc.dashboard(), **kw))


def plan(svc, batch, users=None):
    body = args(svc.dashboard(), batch=batch['id'], version=batch['rev'])
    preview = svc.dispatch('preview', body)['preview']
    return dict(body, confirm=True, reviewers=users or [], digest=preview['digest'])


def vote(record, decision='approve'):
    return dict(id=record['id'], rev=record['rev'], sample=1, decision=decision,
                reason='verified' if decision == 'approve' else 'labels')


def publication(record):
    return dict(id=record['id'], rev=record['rev'], head=record['base'], confirm=True)


def assign(team, name, roles):
    with team.identity.connect(True) as db:
        row = db.execute('SELECT rev FROM members WHERE name=?', (name,)).fetchone()
        db.execute("INSERT OR REPLACE INTO members VALUES(?,?,'',?)",
                   (name, json.dumps(roles), row[0]+1 if row else 1))


class AssuranceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for guard in [patch.dict(os.environ, {}, clear=True), patch('tracelens.watch.Watch.start')]:
            guard.start()
            self.addCleanup(guard.stop)
        for name in ('socket.socket.connect', 'socket.getaddrinfo', 'tracelens.adviser.request_json',
                     'tracelens.ai.request_json', 'tracelens.connectors.Sources.execute'):
            guard = patch(name, side_effect=AssertionError('outbound'))
            calls = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(calls.assert_not_called)
        self.roster = self.root / 'roster'
        self.roster.write_text('alice\nbob\ncarol\ndave\n')
        self.team = Team(self.root/'team', 'https://example.invalid', roster=self.roster, review_admins=['alice'])
        self.addCleanup(self.team.stop)
        for u in ('alice', 'bob', 'carol'):
            assign(self.team, u, ['reviewer'])
        self.app = self.team.workspace('alice')
        self.a, self.b, self.c, self.d = [service(self.team.workspace(u)) for u in ('alice','bob','carol','dave')]
        self.users = ['bob', 'carol']

    def reject(self, status, func, *a, **kw):
        with self.assertRaises(AppError) as caught:
            func(*a, **kw)
        self.assertEqual(caught.exception.status, status, str(caught.exception))

    def freeze(self, data=None, blocked=False):
        body = plan(self.a, saved(self.app, data), [] if blocked else self.users)
        return self.a.dispatch('freeze', body)['record']

    def approved(self, data=None):
        r = self.freeze(data)
        r = call(self.b, 'review', **vote(r))['record']
        return call(self.c, 'review', **vote(r))['record']

    def test_breakdown_and_missing_data_not_passing(self):
        data = fixture()
        s = data['samples'][0]
        ok = s['outputs'][0]
        bad = [dict(ok[0], code='safe', support=['missing']), dict(ok[0], code='compromised')]
        data['samples'] = [dict(s, id=str(i), outputs=pair) for i, pair in enumerate(
            [(bad, ok), (ok, bad), (ok, []), (ok, None)])]
        r = self.freeze(data, True)
        self.assertEqual(r['state'], 'blocked')
        report = r['report']
        self.assertEqual((report['pairs'], report['n']), (3, 4))
        self.assertEqual(report['totals'][1], dict(false_allow=1, missed=2, citation=2, false_block=1,
                                                    abstain=1, other=0, unchecked=0))
        self.assertCountEqual(report['stops'], ['incomplete', 'regression', 'unsafe'])
        self.assertEqual(report['samples'][-1]['arms'][1]['gap'], 'missing')
        self.assertIsNone(report['samples'][-1]['arms'][1]['counts'])
        self.assertFalse(self.b.dashboard()['history'])
        self.reject(403, call, self.a, 'publish', **publication(r))
        self.assertEqual(self.a.dashboard()['releases'], [])

    def test_saved_investigation_unlabelled_then_mapped_preserves_original(self):
        key = 'd'*32
        f = dict(code='connection', status='supported', support=['N001'], against=[])
        claim = dict(status='supported', support=['N001'], against=[], conclusion='合成外连')
        run = dict(id=key, started_at=1, target='192.0.2.20', status='finished', steps=[],
                   findings=[dict(f, text='外连')], evidence={'N001':dict(provider='tdp')},
                   advice={'network':dict(model='合成策略', model_rev=2, claims=[claim])})
        scope = self.app.intel.scope()
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO collaborations VALUES (?,?,?,?,?,?,?)',
                       (key, scope, '', '', '', '', json.dumps(run)))
        grading = self.app.grading
        body = args(grading.dashboard(), source='run/'+key+'/network')
        preview = grading.dispatch('preview', body)['batch']
        original = grading.dispatch('save', dict(body, digest=preview['digest'], confirm=True))['batch']
        r = self.a.dispatch('freeze', plan(self.a, original))['record']
        self.assertEqual(r['report']['pairs'], 0)
        self.assertTrue(all(v is None for arm in r['report']['totals'] for v in arm.values()))
        mapped = grading.dispatch('annotate', args(grading.dashboard(), id=original['id'], rev=1,
            sample=key, expected=[f], forbidden=['safe'], codes=[['connection'],['connection']],
            reason='核对外连依据'))['batch']
        record = self.a.dispatch('freeze', plan(self.a, mapped, self.users))['record']
        self.assertEqual(record['report']['pairs'], 1)
        self.assertEqual(record['state'], 'pending')
        self.assertEqual(record['batch']['samples'][0]['outputs'], original['samples'][0]['outputs'])
        self.assertNotIn('192.0.2.20', str(call(self.b, 'detail', id=record['id'])))

    def test_independent_review_redaction_and_return(self):
        batch = saved(self.app)
        body = plan(self.a, batch, self.users)
        for users in ([], ['bob'], ['alice','bob'], ['bob','bob'], ['bob','dave']):
            self.reject(403, self.a.dispatch, 'freeze', dict(body, reviewers=users))
        for args1 in [dict(confirm=1), dict(actor='bob'), dict(report={})]:
            self.reject(400, self.a.dispatch, 'freeze', dict(body, **args1))
        self.reject(409, self.a.dispatch, 'freeze', dict(body, digest='0'*64))
        r = self.a.dispatch('freeze', body)['record']
        self.reject(409, self.a.dispatch, 'freeze', body)
        self.assertEqual(r['state'], 'pending')
        self.assertEqual(r['batch']['samples'][0]['outputs'], batch['samples'][0]['outputs'])
        self.reject(403, call, self.a, 'review', **vote(r))
        self.reject(403, call, self.d, 'review', **vote(r))
        self.reject(404, call, self.d, 'detail', id=r['id'])
        self.reject(403, call, self.b, 'preview', batch=batch['id'], version=1)
        self.reject(400, call, self.b, 'review', **dict(vote(r), reason='untrusted note'))
        self.reject(409, call, self.b, 'review', **dict(vote(r), rev=True))
        first = call(self.b, 'review', **vote(r))['record']
        self.reject(409, call, self.b, 'review', **vote(first))
        self.reject(409, call, self.c, 'review', **vote(r))
        self.reject(409, call, self.a, 'publish', **publication(first))
        hidden = call(self.c, 'detail', id=r['id'])['record']
        self.assertEqual(len(hidden['history']), 1)
        with self.app.desk.connect() as db:
            shared = db.execute('SELECT doc FROM desk.inc_assurance').fetchone()[0]
        for obj in (first, hidden, shared, self.b.dashboard()):
            self.assertNotIn('PRIVATE-', str(obj))
        self.assertNotIn('grants', hidden)
        result = call(self.c, 'review', **vote(hidden, 'return'))['record']
        self.assertEqual(result['state'], 'returned')
        self.reject(409, call, self.a, 'publish', **publication(result))
        self.assertFalse(self.a.dashboard()['releases'])
        new = self.a.dispatch('freeze', plan(self.a, batch, self.users))['record']
        self.assertNotEqual(new['id'], r['id'])
        self.assertEqual(new['history'][0]['actor'], 'alice')
        self.assertEqual(self.a.dashboard()['history'][1]['state'], 'returned')

    def test_paired_regression_cannot_be_offset_and_keeps_previous(self):
        data = fixture()
        sample = data['samples'][0]
        wrong = [dict(sample['outputs'][0][0], support=['unknown'])]
        good = sample['outputs'][0]
        data['samples'].append(dict(sample, id='two', outputs=[wrong, wrong]))
        first = self.approved(data)
        call(self.a, 'publish', **publication(first))
        data['models'] = ['PRIVATE-v2', 'PRIVATE-v3']
        data['samples'][0]['outputs'] = [good, wrong]
        data['samples'][1]['outputs'] = [wrong, good]
        block = self.freeze(data, True)
        a, b = block['report']['totals']
        self.assertEqual(a, b)
        self.assertEqual(block['report']['stops'], ['regression'])
        self.reject(403, call, self.a, 'publish', **publication(block))
        self.assertEqual(self.a.dashboard()['releases'][-1]['after']['name'], 'PRIVATE-v2')

    def test_publish_chain_concurrent_head_baseline_and_historical_rollback(self):
        first = self.approved()
        stale = self.approved(fixture(right='alternate'))
        self.reject(403, call, self.b, 'publish', **publication(first))
        self.reject(409, call, self.a, 'publish', **dict(publication(first), head=True))
        r = call(self.a, 'publish', **publication(first))['record']
        self.assertEqual(r['state'], 'published')
        self.assertEqual([e['actor'] for e in r['history']], ['alice','bob','carol','alice'])
        self.reject(409, call, self.a, 'publish', **publication(stale))
        self.assertTrue(call(self.a, 'detail', id=stale['id'])['record']['stale'])
        drift = fixture('v2', 'v3')
        drift['samples'][0]['evidence']['PRIVATE-REF'] = 'other evidence'
        self.assertIn('baseline', self.freeze(drift, True)['report']['stops'])
        changed = fixture('v2', 'v3')
        changed['samples'][0]['outputs'][0][0]['text'] = 'changed'
        self.assertIn('baseline', self.freeze(changed, True)['report']['stops'])
        next_record = self.approved(fixture('v2', 'v3'))
        call(self.a, 'publish', **publication(next_record))
        def rollback(head, target):
            return call(self.a, 'rollback', head=head, target=target, confirm=True, reason='risk')['release']
        self.reject(409, rollback, 1, 0)
        self.reject(400, rollback, 2, True)
        self.reject(400, rollback, 2, 2)
        for n, target, model in [(2,1,'v2'), (3,0,'v1'), (4,2,'v3'), (5,4,'v1'), (6,3,'v2'), (7,6,'v1')]:
            event = rollback(n, target)
            self.assertEqual(event['after']['name'], 'PRIVATE-'+model)
        releases = Assurance(self.app).dashboard()['releases']
        self.assertEqual(len(releases), 8)
        self.assertEqual([r['previous'] for r in releases[1:]], [r['binding'] for r in releases[:-1]])
        self.assertFalse(self.b.dashboard()['releases'])
        with self.app.storage.connect() as db:
            db.execute("UPDATE inc_assurance_releases SET doc='{}' WHERE seq=1")
        self.reject(409, self.a.dashboard)

    def test_withdrawn_then_restored_role_iam_generation_and_roster_removal(self):
        r = self.approved()
        assign(self.team, 'bob', [])
        self.assertFalse(self.b.dashboard()['history'])
        self.reject(404, call, self.b, 'detail', id=r['id'])
        self.reject(403, call, self.a, 'publish', **publication(r))
        assign(self.team, 'bob', ['reviewer'])
        self.reject(403, call, self.a, 'publish', **publication(r))
        second = self.approved(fixture(right='second'))
        with self.team.identity.connect(True) as db:
            self.team.identity.revoke_in(db, 'carol')
        self.reject(403, call, self.a, 'publish', **publication(second))
        third = self.approved(fixture(right='third'))
        original = assurance._store
        def remove(*a, **kw):
            original(*a, **kw)
            self.roster.write_text('alice\nbob\n')
        with patch.object(assurance, '_store', side_effect=remove):
            self.reject(409, call, self.a, 'publish', **publication(third))
        self.assertFalse(self.a.dashboard()['releases'])
        self.reject(403, self.c.dashboard)

    def test_grading_edit_source_switch_and_private_snapshot_integrity(self):
        r = self.approved()
        old = args(self.a.dashboard(), id=r['id'])
        self.app.post('/api/mode', dict(mode='demo'))
        self.reject(409, self.a.dispatch, 'detail', old)
        self.reject(404, call, self.a, 'detail', id=r['id'])
        self.app.post('/api/mode', dict(mode='live'))
        batch = self.a.dispatch('detail', old)['record']['batch']
        self.app.grading.dispatch('correct', args(self.app.grading.dashboard(), id=batch['id'], rev=1,
            sample='PRIVATE-ID', arm=0, reason='check', text='corrected', verdict='citation',
            support=['PRIVATE-REF'], against=[]))
        self.reject(409, call, self.a, 'preview', batch=batch['id'], version=1)
        self.reject(409, call, self.a, 'publish', **publication(r))
        detail = self.a.dispatch('detail', old)['record']
        self.assertEqual(detail['batch'], batch)
        self.assertTrue(detail['stale'])
        preview = call(self.a, 'preview', batch=batch['id'], version=2)['preview']
        self.assertIn('pending', preview['report']['stops'])
        with self.app.storage.connect() as db:
            db.execute("UPDATE inc_assurance_freezes SET doc=?", (b'bad',))
        self.reject(409, self.a.dispatch, 'detail', old)

    def test_parallel_vote_is_atomic_and_readonly_actor_cannot_write(self):
        r = self.freeze()
        def review(svc):
            try:
                call(svc, 'review', **vote(r))
                return 200
            except AppError as exc:
                return exc.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(review, [self.b,self.c]), [200,409])
        assign(self.team, 'alice', ['auditor'])
        self.assertFalse(self.a.dashboard()['can_manage'])
        self.assertEqual(call(self.a, 'detail', id=r['id'])['record']['rev'], 2)
        self.reject(403, call, self.a, 'publish', **publication(r))
        with self.team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read' WHERE name='bob'")
        self.reject(403, call, self.b, 'review', **vote(r))
        with patch.object(self.app.desk, 'actor', 'other'):
            self.reject(403, self.a.dashboard)

    def test_local_and_team_demo_are_exercises_only_and_schema_matches(self):
        local = Application(Storage(self.root/'local'))
        for app, demo in [(local,False), (self.app,True)]:
            if demo:
                app.post('/api/mode', dict(mode='demo'))
            svc = service(app)
            self.assertFalse(svc.dashboard()['formal'])
            body = plan(svc, saved(app, demo=demo))
            self.reject(400, svc.dispatch, 'freeze', dict(body, reviewers=self.users))
            r = svc.dispatch('freeze', body)['record']
            self.assertIn(r['state'], ('exercise','blocked'))
            self.reject(403, call, svc, 'review', **vote(r))
            self.reject(403, call, svc, 'publish', **publication(r))
            self.reject(403, call, svc, 'rollback', head=0, target=0, reason='version', confirm=True)
            self.reject(404, svc.dispatch, 'switch', {})
        specs = json.loads(Path(assurance.__file__).with_name('pgschema.json').read_text())
        with local.desk.connect() as db:
            for table in ('inc_assurance', 'inc_assurance_freezes', 'inc_assurance_releases'):
                shared = table == 'inc_assurance'
                rows = list(db.execute(f"PRAGMA {'desk' if shared else 'main'}.table_info({table})"))
                self.assertEqual(specs[table]['shared'], shared)
                self.assertEqual(specs[table]['columns'], [r[1] for r in rows])
                self.assertEqual(specs[table]['types'], [r[2] for r in rows])
                self.assertEqual(specs[table]['pk'], [r[1] for r in rows if r[5]])


@unittest.skipUnless(os.getenv('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresAssurance(unittest.TestCase):
    def test_reviewer_visibility_rls_scope_and_other_tenant(self):
        import test_postgres
        suite = test_postgres.PostgresTests
        suite.setUpClass()
        self.addCleanup(suite.tearDownClass)
        f = suite()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.fleet.manage('ops', 'edit', dict(slug=f.east, revision=1, seats=3, agents=1, storage=1, label='临时'))
        f.fleet.invite(f.a, 'alice', {'member':'carol'})
        for name in ('bob', 'carol'):
            assign(f.a.team, name, ['reviewer'])
        self.assertEqual(service(f.a.team.workspace('alice')).dashboard()['reviewers'], [])
        with f.a.team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='operator',rev=rev+1 WHERE name IN ('bob','carol')")
        owner, one, two = [service(f.a.team.workspace(n)) for n in ('alice', 'bob', 'carol')]
        foreign = service(f.b.team.workspace('alice'))
        batch = saved(f.a.team.workspace('alice'))
        body = plan(owner, batch, ['bob','carol'])
        r = owner.dispatch('freeze', body)['record']
        self.assertEqual(foreign.dashboard()['history'], [])
        with self.assertRaises(AppError):
            foreign.dispatch('freeze', body)
        self.assertNotIn('PRIVATE-', str(call(one, 'detail', id=r['id'])))
        r = call(one, 'review', **vote(r))['record']
        r = call(two, 'review', **vote(r))['record']
        call(owner, 'publish', **publication(r))
        call(owner, 'rollback', head=1, target=0, confirm=True, reason='risk')
        for slug, actor, shared, private in [(f.east,'alice',1,1),(f.east,'bob',1,0),(f.south,'alice',0,0)]:
            with f.db.connect(slug, actor) as db:
                self.assertEqual(db.db.execute('SELECT count(*) FROM inc_assurance').fetchone()[0], shared)
                self.assertEqual(db.db.execute('SELECT count(*) FROM inc_assurance_freezes').fetchone()[0], private)
                self.assertEqual(db.db.execute('SELECT count(*) FROM inc_assurance_releases').fetchone()[0], private*2)
