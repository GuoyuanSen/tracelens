"""Offline exception approvals using a synthetic report and isolated Desk transactions."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from tracelens import exception_approval as approval
from tracelens.desk import scope_key
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


REPORT = dict(asset_id='asset_id=box-private', ip='192.0.2.140', asset_name='合成主机', node='node-private',
              cve='CVE-2099-1234', title='合成私有标题', component='component-private', version='1.2',
              source='report-private', evidence='raw-private', confirmed=True, severity='critical')


class Fixture(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def report(self, **changes):
        store = self.app.vulns.store
        body = dict(kind='report', content=json.dumps([dict(REPORT, **changes)]))
        preview = store.preview(self.scope, body)
        store.commit(self.scope, dict(body, digest=preview['digest'], confirm=True))
        return preview['items'][0]

    def start(self, app, reviewers, priority='P1'):
        self.app = app
        self.desk = app.desk
        self.scope = app.intel.scope()
        row = self.report()
        now = int(time.time())
        self.ex = dict(id=uuid.uuid4().hex, vid=row['id'], owner=self.desk.actor, rev=1, kind='accept',
                       created=now, until=now+3600, review_at=now+1800, state='pending',
                       reason='等待合成变更窗口', controls='临时隔离\n每日复核', reference='CHG-012',
                       responsible='private-person', history=[dict(note='private-history')],
                       review=dict(advice='请复核剩余风险。', reasons=['private-reason'], model='private-model'),
                       priority=priority, reviewers=reviewers, **REPORT)

    def members(self, app):
        with app.desk.connect() as db:
            return approval.members(app.desk, db)

    def submit(self, **changes):
        self.ex.update(changes)
        with self.desk.connect(True) as db:
            job = approval.submit(self.desk, db, self.scope, self.ex)
        self.ex['job'] = job['id']
        return job

    def decision(self, **changes):
        with self.desk.connect() as db:
            return approval.decision(self.desk, db, self.scope, dict(self.ex, **changes))

    def act(self, app, job, action='approve', **changes):
        body = dict(scope=self.scope, id=job['id'], revision=job['rev'], action=action, note='合成复核意见')
        return app.post('/api/desk/act', dict(body, **changes))

    def task(self, app):
        return next(j for j in app.get('/api/desk')['jobs'] if j['id'] == self.ex['job'])

    def opt_in(self, *names):
        with self.desk.connect(True) as db:
            for name in names:
                db.execute('INSERT INTO desk.optin VALUES(?,?,?)', (name, scope_key(self.scope), 'fake'))


class LocalTests(Fixture):
    def setUp(self):
        super().setUp()
        self.start(Application(Storage(self.root, managed=dict(tdp_url='', ai_url=''))), ['local'])

    def test_explicit_review_no_workflow_and_only_internal_notices(self):
        self.assertEqual(self.members(self.app), ['local'])
        self.opt_in('local')
        job = self.submit()
        self.assertEqual(job['due'], self.ex['until'])
        self.assertFalse(job['trial'] or job['independent'] or job['votes'])
        self.assertEqual(self.task(self.app)['actions'], ['approve', 'reject'])
        self.assertEqual(self.decision(), dict(state='pending', at=0, actor='', note=''))
        for changes in (dict(note=' '), dict(note='a'*501), dict(note='192.0.2.2'), dict(revision=True),
                        dict(scope='other'), dict(refs=['private']), dict(revision=0)):
            with self.subTest(changes=changes), self.assertRaises(AppError):
                self.act(self.app, job, **changes)
        with patch.object(self.app.workflows, 'pump') as pump:
            result = self.act(self.app, job, note='合成依据\n已核验')
            pump.assert_not_called()
        self.assertEqual(result['run_id'], self.ex['id'])
        with self.desk.connect(True) as db:
            approval.invalidate(self.desk, db, self.scope, self.ex, 'private-reason')
            for stage in ('review', 'review', 'expired', 'invalidated'):
                approval.notify(self.desk, db, self.scope, self.ex, stage)
            with self.assertRaises(AppError):
                approval.notify(self.desk, db, self.scope, self.ex, 'other')
        self.assertEqual(self.decision(), dict(state='approved', at=self.task(self.app)['ended'],
                                               actor='local', note='合成依据\n已核验'))
        notices = self.app.get('/api/desk')['notices']
        self.assertCountEqual([n['action'] for n in notices],
                              ['review', 'approve', 'exception_review', 'exception_expired', 'exception_invalidated'])
        self.assertTrue(all(n['delivery'] == 'internal' for n in notices))
        self.assertEqual(self.app.vulns.store.get(self.scope, self.ex['vid'])['status'], 'open')

    def test_bad_requests_redaction_and_rollback(self):
        for changes in (dict(reviewers=[]), dict(reviewers=['other']), dict(owner='other'), dict(priority='P0'),
                        dict(kind='other'), dict(until=self.ex['created']), dict(reason=''), dict(controls=[]),
                        dict(reference='https://example.invalid'), dict(reason='名称是合成主机'),
                        dict(controls='证据 raw-private'), dict(reason='box-private'), dict(reference='token=abc'),
                        dict(controls='地址 2001:db8::1'), dict(reason=REPORT['ip']), dict(vid='0'*32),
                        dict(kind='false_positive', reference=''), dict(reason='禁止使用192.0.2.7地址')):
            with self.subTest(changes=changes), self.assertRaises(AppError), self.desk.connect(True) as db:
                approval.submit(self.desk, db, self.scope, dict(self.ex, **changes))
        with self.assertRaisesRegex(RuntimeError, 'abort'), self.desk.connect(True) as db:
            job = approval.submit(self.desk, db, self.scope, self.ex)
            approval.invalidate(self.desk, db, self.scope, dict(self.ex, job=job['id']), 'private-note')
            raise RuntimeError('abort')
        data = self.app.get('/api/desk')
        self.assertFalse(data['jobs'] or data['events'] or data['notices'])
        job = self.submit(review=dict(advice='raw-private'))
        self.assertNotIn('advice', job['exception'])
        with self.assertRaises(AppError):
            self.submit()

    def test_source_binding_and_time_checked_again_after_approval(self):
        job = self.submit()
        self.act(self.app, job)
        for changes in (dict(id='a'*32), dict(vid='b'*32), dict(job='c'*32), dict(until=job['due']+5),
                        dict(reviewers=['other']), dict(reason='新理由'), dict(priority='P3'), dict(basis='new')):
            self.assertEqual(self.decision(**changes)['state'], 'invalidated')
        with self.desk.connect() as db:
            self.assertEqual(approval.decision(self.desk, db, 'other', self.ex)['state'], 'invalidated')
        with patch('tracelens.desk.now', return_value=job['due']):
            self.assertEqual(self.decision()['state'], 'invalidated')
        self.assertEqual(self.decision(rev=3, state='active')['state'], 'approved')
        self.report(version='1.3', evidence='updated-private')
        self.assertEqual(self.decision()['state'], 'invalidated')

    def test_summary_change_and_foreign_scope_never_authorize(self):
        with self.assertRaises(AppError), self.desk.connect(True) as db:
            approval.submit(self.desk, db, 'other', self.ex)
        job = self.submit(kind='false_positive', controls='')
        with self.desk.connect(True) as db:
            job['exception']['reference'] = 'CHG-999'
            self.desk.write(db, self.scope, job)
        self.assertEqual(self.decision()['state'], 'invalidated')

    def test_deadline_cancels_only_open_tasks_and_no_reassignment(self):
        job = self.submit()
        with patch('tracelens.desk.now', return_value=job['due']):
            self.assertFalse(self.task(self.app)['actions'])
            with self.assertRaises(AppError):
                self.act(self.app, job)
            current = self.task(self.app)
            self.assertEqual(current['status'], 'cancelled')
            self.assertTrue(current['expired'])
            self.assertEqual(self.decision()['state'], 'invalidated')


class TeamTests(Fixture):
    def setUp(self):
        super().setUp()
        self.roster = self.root/'roster'
        names = ('admin', 'lead', 'bob', 'carol', 'eve', 'audit', 'reader', 'analyst')
        self.roster.write_text('\n'.join(names))
        self.team = Team(self.root/'team', 'https://example.org', roster=self.roster, review_admins=['admin'])
        self.addCleanup(self.team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.admin, lead, self.bob, self.carol, self.eve, self.audit, self.reader, self.analyst = (
                self.team.workspace(n) for n in names)
        self.grant('lead', ['lead', 'reviewer'])
        for n in ('bob', 'carol', 'eve'):
            self.grant(n, ['reviewer'])
        self.grant('audit', ['auditor'])
        self.grant('reader', ['reviewer'], 'read')
        self.grant('analyst', ['analyst'])
        self.start(lead, ['bob', 'carol'])

    def grant(self, name, roles, profile='standard'):
        ids = self.team.identity
        with ids.connect() as db:
            before = ids.member(db, name)
        ids.manage(dict(user='admin'), 'member', dict(member=name, roles=roles, profile=profile,
                   rev=before['rev'], revision=before['revision']))

    def test_eligibility_independence_and_private_boundaries(self):
        self.assertEqual(self.members(self.app), ['bob', 'carol', 'eve'])
        self.assertEqual(self.members(self.bob), [])
        self.assertEqual(self.members(self.audit), [])
        for users in (['lead', 'bob'], ['bob'], ['bob', 'bob'], ['audit', 'bob'], ['reader', 'bob'],
                      ['analyst', 'carol'], ['unknown', 'bob'], ['admin', 'bob'], ['bob', []], 'bob'):
            with self.subTest(users=users), self.assertRaises(AppError), self.desk.connect(True) as db:
                approval.submit(self.desk, db, self.scope, dict(self.ex, reviewers=users))
        with self.bob.desk.connect(True) as db, self.assertRaises(AppError):
            approval.submit(self.bob.desk, db, self.scope, dict(self.ex, owner='bob', reviewers=['carol', 'eve']))
        job = self.submit()
        self.assertTrue(job['independent'] and job['shared'])
        self.assertEqual((job['kind'], job['quorum']), ('cosign', 2))
        self.assertFalse(self.task(self.app)['actions'])
        self.assertFalse(self.bob.desk.dashboard('other')['jobs'])
        for app in (self.analyst, self.reader, self.eve):
            self.assertFalse(app.get('/api/desk')['jobs'])
        for app in (self.admin, self.bob, self.audit, self.carol):
            task = self.task(app)
            self.assertEqual(task['actions'], ['approve', 'reject'] if app in (self.bob, self.carol) else [])
            self.assertFalse({'run', 'grants', 'binding'} & task.keys())
            summary = task['exception']
            self.assertEqual(summary['advice'], self.ex['review']['advice'])
            for field in ('reason', 'reference', 'controls', 'review_at', 'until', 'kind'):
                self.assertEqual(summary[field], self.ex[field])
            visible = json.dumps(app.get('/api/desk'), ensure_ascii=False)
            for value in (self.ex['id'], self.ex['vid'], 'private', REPORT['ip'], REPORT['title'],
                          REPORT['asset_name'], REPORT['cve']):
                self.assertNotIn(value, visible)
            with app.desk.connect() as db, self.assertRaises(AppError):
                approval.decision(app.desk, db, self.scope, self.ex)
        for app in (self.app, self.admin, self.audit, self.analyst, self.reader, self.eve):
            with self.assertRaises(AppError):
                self.act(app, job)
        for action in ('replace', 'move', 'cancel', 'return', 'revise', 'take', 'submit'):
            for app in (self.app, self.bob, self.admin):
                with self.subTest(action=action), self.assertRaises(AppError):
                    self.act(app, job, action, reviewers=['bob', 'eve'], member='eve')

    def test_concurrent_votes_count_once_and_require_every_signer(self):
        self.opt_in('lead', 'bob', 'carol', 'eve')
        job = self.submit(reviewers=['bob', 'carol', 'eve'])

        def send(note):
            try:
                return self.act(self.bob, job, note=note)['status']
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(send, ['合成 A', '合成 B']), ['review', 409])
        current = self.task(self.bob)
        self.assertEqual(current['votes'], ['bob'])
        self.assertFalse(current['actions'])
        with self.assertRaises(AppError):
            self.act(self.bob, current)
        result = self.act(self.carol, current, quorum=1, reviewers=['carol'])
        self.assertIsNone(result['run_id'])
        self.assertEqual(self.decision()['state'], 'pending')
        self.assertEqual(self.task(self.eve)['votes'], ['bob', 'carol'])
        with patch.object(self.app.workflows, 'pump') as pump:
            self.assertEqual(self.act(self.eve, self.task(self.eve))['status'], 'approved')
            pump.assert_not_called()
        self.assertEqual(self.decision(), dict(state='approved', actor='eve', at=self.task(self.app)['ended'],
                                               note='合成复核意见'))
        for app in (self.app, self.bob, self.carol, self.eve):
            notices = app.get('/api/desk')['notices']
            self.assertTrue(notices and all(n['delivery'] == 'internal' for n in notices))
        self.grant('carol', [], 'read')
        self.assertEqual(self.decision()['state'], 'invalidated')
        self.grant('carol', ['reviewer'])
        self.assertEqual(self.decision()['state'], 'invalidated')

    def test_rejection_is_final_and_only_pending_can_be_cancelled(self):
        self.act(self.bob, self.submit())
        self.act(self.carol, self.task(self.carol), 'reject', note='缺少复核依据')
        with self.desk.connect(True) as db:
            approval.invalidate(self.desk, db, self.scope, self.ex, 'private-note')
        self.assertEqual(self.decision(), dict(state='rejected', actor='carol', at=self.task(self.app)['ended'],
                                               note='缺少复核依据'))
        old = self.ex.copy()
        job = self.submit(id=uuid.uuid4().hex)
        self.act(self.bob, job)
        with self.desk.connect(True) as db:
            for _ in range(2):
                approval.invalidate(self.desk, db, self.scope, self.ex, 'private-note')
            self.assertEqual(approval.decision(self.desk, db, self.scope, old)['state'], 'rejected')
        current = self.task(self.carol)
        self.assertFalse(current['votes'] or current['actions'])
        self.assertEqual(current['status'], 'cancelled')
        self.assertEqual(self.decision()['state'], 'invalidated')
        self.assertNotIn('private-note', json.dumps(self.carol.get('/api/desk')))
        with self.assertRaises(AppError):
            self.act(self.carol, current)

    def test_single_reviewer_for_other_priorities(self):
        for priority in ('P2', 'P3', 'P4', 'pending'):
            job = self.submit(id=uuid.uuid4().hex, priority=priority, reviewers=['carol'])
            self.assertEqual((job['kind'], job['quorum']), ('approve', 1))
            self.act(self.carol, job)
            self.assertEqual(self.decision()['state'], 'approved')

    def test_custom_profile_change_invalidates_earlier_signature(self):
        ids = self.team.identity
        profile = ids.manage({'user': 'admin'}, 'profile', dict(label='审批组', caps=['investigate']))
        self.grant('bob', ['reviewer'], profile['id'])
        self.act(self.bob, self.submit())
        ids.manage({'user': 'admin'}, 'profile', dict(profile, label='只读组', caps=[]))
        self.assertNotIn('bob', self.members(self.app))
        self.assertFalse(self.bob.get('/api/desk')['jobs'])
        self.assertEqual(self.decision()['state'], 'invalidated')
        with self.assertRaises(AppError):
            self.act(self.carol, self.task(self.carol))

    def test_revocation_before_last_vote(self):
        for name, roles, profile in (('lead', [], 'standard'), ('bob', [], 'standard'),
                                     ('lead', ['lead'], 'read'), ('bob', ['reviewer'], 'read')):
            job = self.submit(id=uuid.uuid4().hex)
            self.act(self.bob, job)
            current = self.task(self.carol)
            self.grant(name, roles, profile)
            self.assertFalse(self.task(self.carol)['actions'])
            with self.assertRaises(AppError):
                self.act(self.carol, current)
            self.assertEqual(self.decision()['state'], 'invalidated')
            self.desk.housekeeping(self.scope)
            self.assertEqual(self.task(self.app)['status'], 'cancelled')
            self.grant(name, ['lead'] if name == 'lead' else ['reviewer'])
        self.submit(id=uuid.uuid4().hex)
        self.roster.write_text('admin\nlead\nbob')
        self.assertEqual(self.decision()['state'], 'invalidated')


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires isolated PostgreSQL')
class PostgresTests(Fixture):
    def test_isolated_tenant_and_reviewer(self):
        from test_postgres import PostgresTests as Tenants
        Tenants.setUpClass()
        self.addCleanup(Tenants.tearDownClass)
        fixture = Tenants()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        alice, bob, other = (fixture.a.team.workspace('alice'), fixture.a.team.workspace('bob'),
                             fixture.b.team.workspace('alice'))
        for app in (alice, bob, other):
            app.post('/api/mode', dict(mode='demo'))
        fixture.a.team.identity.manage(dict(user='alice'), 'member', dict(member='bob', roles=['reviewer'],
                                      revision=0, rev=0, profile='operator'))
        self.start(alice, ['bob'], 'P2')
        job = self.submit()
        self.assertTrue(job['trial'])
        self.assertFalse(other.get('/api/desk')['jobs'])
        with self.assertRaises(AppError):
            self.act(other, job)
        self.assertNotIn(self.ex['id'], json.dumps(bob.get('/api/desk')))
        self.act(bob, job)
        self.assertEqual(self.decision()['state'], 'approved')
        self.assertFalse(other.get('/api/desk')['events'])
