"""Synthetic offline approvals in real Desk transactions, with no workflow or target."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from tracelens import rollout_approval as approval
from tracelens.desk import scope_key
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def synthetic(owner, reviewers, priority='P1'):
    now = int(time.time())
    vids = [uuid.uuid4().hex for _ in range(3)]
    items = [dict(vid=vid, eligible=True, priority=priority, asset_id='private-asset', ip='192.0.2.55',
                  component='private-lib', plan=dict(goal='private-report')) for vid in vids]
    plan = dict(digest='1234567890ab' + 'c' * 52, eligible=vids, items=items, priority=priority,
                template=dict(name='private-template', batch_size=2, rollback='private-text'))
    return dict(id=uuid.uuid4().hex, job='', owner=owner, reviewers=reviewers, name='private-name',
                plan=plan, priority=priority, starts=now+60, ends=now+3600, created=now, rev=1, state='pending',
                waves=[dict(number=1, vids=vids[:1], state='waiting'), dict(number=2, vids=vids[1:], state='waiting')],
                history=[dict(note='private-history')])


class Fixture(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def start(self, app, users):
        self.app, self.desk, self.scope = app, app.desk, app.intel.scope()
        self.plan = synthetic(self.desk.actor, users)
        with self.desk.connect(True) as db:
            for user in self.desk.directory(db):
                db.execute('INSERT INTO desk.optin VALUES(?,?,?)', (user, scope_key(self.scope), 'fake'))

    def members(self, app):
        with app.desk.connect() as db:
            return approval.members(app.desk, db)

    def submit(self, **changes):
        self.plan.update(changes)
        with self.desk.connect(True) as db:
            job = approval.submit(self.desk, db, self.scope, self.plan)
        self.plan['job'] = job['id']
        return job

    def decision(self, **changes):
        with self.desk.connect() as db:
            return approval.decision(self.desk, db, self.scope, dict(self.plan, **changes))

    def invalidate(self):
        with self.desk.connect(True) as db:
            approval.invalidate(self.desk, db, self.scope, self.plan, 'private-cancellation')

    def act(self, app, job, action='approve', **changes):
        body = dict(id=job['id'], revision=job['rev'], scope=self.scope, action=action)
        return app.post('/api/desk/act', dict(body, **changes))

    def task(self, app):
        return next(j for j in app.get('/api/desk')['jobs'] if j['id'] == self.plan['job'])

    def check_private(self, app):
        data = app.get('/api/desk')
        self.assertTrue(data['notices'])
        self.assertTrue(all(n['delivery'] == 'internal' for n in data['notices']))
        task = self.task(app)
        self.assertFalse({'binding', 'grants'} & task.keys())
        hidden = ['private-', '192.0.2.55', self.plan['plan']['digest'], *self.plan['plan']['eligible']]
        if app is not self.app:
            hidden.append(self.plan['id'])
            self.assertNotIn('run', task)
        shared = json.dumps(data, ensure_ascii=False)
        for value in hidden:
            self.assertNotIn(value, shared)


class LocalTests(Fixture):
    def setUp(self):
        super().setUp()
        self.start(Application(Storage(self.root, managed=dict(tdp_url='', ai_url=''))), ['local'])

    def test_explicit_simulation_only_no_free_text_or_workflow(self):
        self.assertEqual(self.members(self.app), ['local'])
        j = self.submit()
        self.assertIn('本人审批', j['label'])
        self.assertTrue(j['trial'])
        self.assertFalse(j['independent'] or j['shared'] or j['votes'] or j['basis'] or j['evidence'])
        self.assertEqual(j['rollout'], dict(simulation=True, count=3, batches=[1, 2],
                                            starts=self.plan['starts'], ends=self.plan['ends'], digest='1234567890ab'))
        self.assertEqual(j['due'], self.plan['ends'])
        self.assertEqual(self.decision(), dict(state='pending', actor='', at=0, note=''))
        self.assertEqual(self.task(self.app)['actions'], ['approve', 'reject'])
        for changes in (dict(scope='other'), dict(revision=True), dict(revision=0), dict(refs=['private-ref'])):
            with self.assertRaises(AppError):
                self.act(self.app, j, **changes)
        with patch.object(self.app.workflows, 'pump') as pump:
            result = self.act(self.app, j, note='private-opinion')
            pump.assert_not_called()
        self.assertEqual(result['run_id'], self.plan['id'])
        self.invalidate()
        self.assertEqual(self.decision(), dict(state='approved', at=self.task(self.app)['ended'],
                                               actor='local', note='仅同意本次离线模拟。'))
        self.check_private(self.app)
        with self.assertRaises(AppError):
            self.submit()

    def test_invalid_submission_and_atomic_rollback(self):
        p = self.plan['plan']
        for changes in (dict(owner='other'), dict(reviewers=[]), dict(reviewers=['other']),
                        dict(reviewers=['local', 'local']), dict(priority='P0'), dict(ends=self.plan['starts']),
                        dict(starts=True), dict(waves=[]), dict(waves=self.plan['waves'][1:]),
                        dict(plan=dict(p, digest='private-input')), dict(plan=dict(p, eligible=[]))):
            with self.subTest(changes=changes), self.assertRaises(AppError), self.desk.connect(True) as db:
                approval.submit(self.desk, db, self.scope, dict(self.plan, **changes))
        with self.assertRaisesRegex(RuntimeError, 'abort'), self.desk.connect(True) as db:
            approval.submit(self.desk, db, self.scope, self.plan)
            raise RuntimeError('abort')
        data = self.app.get('/api/desk')
        self.assertFalse(data['jobs'] or data['notices'] or data['events'])

    def test_binding_rechecks_private_plan_and_order_but_allows_progress(self):
        j = self.submit()
        self.act(self.app, j)
        p = self.plan['plan']
        waves = deepcopy(self.plan['waves'])
        waves[0].update(state='passed', checks=[dict(summary='private-result')])
        self.assertEqual(self.decision(waves=waves, rev=4, state='running', history=[])['state'], 'approved')
        waves[1]['vids'].reverse()
        for changes in (dict(waves=waves), dict(id='0'*32), dict(job='1'*32), dict(priority='P2'),
                        dict(starts=self.plan['starts']+1), dict(ends=j['due']+1), dict(name='changed'),
                        dict(reviewers=['other']), dict(plan=dict(p, digest=p['digest'][:-1]+'e')),
                        dict(plan=dict(p, template=dict(p['template'], rollback='changed')))):
            with self.subTest(changes=changes):
                self.assertEqual(self.decision(**changes)['state'], 'invalidated')
        with self.desk.connect(True) as db:
            self.assertEqual(approval.decision(self.desk, db, 'other', self.plan)['state'], 'invalidated')
            approval.invalidate(self.desk, db, 'other', self.plan, 'private-reason')
        with patch('tracelens.desk.now', return_value=j['due']):
            self.assertEqual(self.decision()['state'], 'approved')  # Window expiry belongs to rollout.sync.
        with self.desk.connect(True) as db:
            db.execute('DELETE FROM desk.events WHERE job=?', (j['id'],))
        self.assertEqual(self.decision()['state'], 'invalidated')

    def test_deadline_stops_new_votes_and_cancels_open_task(self):
        j = self.submit()
        with patch('tracelens.desk.now', return_value=j['due']):
            self.assertFalse(self.task(self.app)['actions'])
            with self.assertRaises(AppError):
                self.act(self.app, j)
            current = self.task(self.app)
            self.assertTrue(current['expired'])
            self.assertEqual(current['status'], 'cancelled')
            self.assertEqual(self.decision()['state'], 'invalidated')

    def test_edited_summary_or_unrecorded_vote_cannot_authorize(self):
        j = self.submit()
        with self.desk.connect(True) as db:
            j['rollout']['count'] = 2
            self.desk.write(db, self.scope, j)
        self.assertEqual(self.decision()['state'], 'invalidated')
        with self.desk.connect(True) as db:
            j['rollout']['count'] = 3
            j.update(status='approved', votes=['local'], ended=j['created'])
            self.desk.write(db, self.scope, j)
        self.assertEqual(self.decision()['state'], 'invalidated')


class TeamTests(Fixture):
    def setUp(self):
        super().setUp()
        roster = self.root/'roster'
        names = ('admin', 'lead', 'bob', 'carol', 'eve', 'audit', 'reader')
        roster.write_text('\n'.join(names))
        self.team = Team(self.root/'team', 'https://example.org', roster=roster, review_admins=['admin'])
        self.addCleanup(self.team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.admin, lead, self.bob, self.carol, self.eve, self.audit, self.reader = (
                self.team.workspace(n) for n in names)
        self.grant('lead', ['lead', 'reviewer'])
        for name in ('bob', 'carol', 'eve'):
            self.grant(name, ['reviewer'])
        self.grant('reader', ['reviewer'], 'read')
        self.grant('audit', ['auditor'])
        self.start(lead, ['bob', 'carol'])

    def grant(self, name, roles, profile='standard'):
        iam = self.team.identity
        with iam.connect() as db:
            before = iam.member(db, name)
        iam.manage(dict(user='admin'), 'member', dict(member=name, roles=roles, profile=profile,
                   rev=before['rev'], revision=before['revision']))

    def test_independent_qualified_reviewers_and_visibility(self):
        self.assertEqual(self.members(self.app), ['bob', 'carol', 'eve'])
        self.assertEqual(self.members(self.bob), [])
        for users in (['lead', 'bob'], ['bob'], ['bob', 'bob'], ['admin', 'bob'], ['reader', 'bob'],
                      ['audit', 'bob'], ['absent', 'carol'], ['bob', []], 'bob'):
            with self.subTest(users=users), self.assertRaises(AppError), self.desk.connect(True) as db:
                approval.submit(self.desk, db, self.scope, dict(self.plan, reviewers=users))
        with self.bob.desk.connect(True) as db, self.assertRaises(AppError):
            approval.submit(self.bob.desk, db, self.scope, synthetic('bob', ['carol', 'eve']))
        with self.desk.connect(True) as db, self.assertRaises(AppError):
            downgraded = synthetic('lead', ['bob'], 'P2')
            downgraded['plan']['items'][-1]['priority'] = 'P1'
            approval.submit(self.desk, db, self.scope, downgraded)
        j = self.submit()
        self.assertTrue(j['independent'] and j['shared'])
        self.assertEqual((j['kind'], j['quorum']), ('cosign', 2))
        self.assertFalse(self.bob.desk.dashboard('other')['jobs'])
        for app in (self.eve, self.reader):
            self.assertFalse(app.get('/api/desk')['jobs'])
        for app in (self.app, self.admin, self.audit, self.reader, self.eve):
            with self.assertRaises(AppError):
                self.act(app, j)
        for app in (self.bob, self.carol, self.admin, self.audit):
            actions = self.task(app)['actions']
            self.assertEqual(actions, ['approve', 'reject'] if app in (self.bob, self.carol) else [])
            with app.desk.connect() as db, self.assertRaises(AppError):
                approval.decision(app.desk, db, self.scope, self.plan)
        for action in ('replace', 'move', 'return', 'revise', 'take', 'submit', 'cancel'):
            for app in (self.app, self.bob, self.admin):
                with self.subTest(action=action), self.assertRaises(AppError):
                    self.act(app, j, action, reviewers=['carol', 'eve'], member='eve')

    def test_concurrent_vote_counts_once_and_every_signer_is_required(self):
        j = self.submit(reviewers=['bob', 'carol', 'eve'])

        def vote(_):
            try:
                return self.act(self.bob, j, note='private-vote')['status']
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(vote, range(2)), ['review', 409])
        current = self.task(self.bob)
        self.assertEqual(current['votes'], ['bob'])
        self.assertFalse(current['actions'])
        with self.assertRaises(AppError):
            self.act(self.bob, current, 'reject')
        result = self.act(self.carol, current, quorum=1, reviewers=['carol'])
        self.assertIsNone(result['run_id'])
        self.assertEqual(self.decision()['state'], 'pending')
        self.assertEqual(self.decision(reviewers=['bob', 'carol'])['state'], 'invalidated')
        with patch.object(self.app.workflows, 'pump') as pump:
            self.assertEqual(self.act(self.eve, self.task(self.eve))['status'], 'approved')
            pump.assert_not_called()
        self.assertEqual(self.decision(), dict(state='approved', actor='eve', at=self.task(self.eve)['ended'],
                                               note='仅同意本次离线模拟。'))
        for app in (self.app, self.bob, self.carol, self.eve):
            self.check_private(app)
        self.grant('carol', [])
        self.grant('carol', ['reviewer'])
        self.assertEqual(self.decision()['state'], 'invalidated')

    def test_any_rejection_is_final_and_cancellation_only_withdraws_open_votes(self):
        self.act(self.bob, self.submit())
        self.act(self.carol, self.task(self.carol), 'reject', note='private-reason')
        self.invalidate()
        self.assertEqual(self.decision(), dict(state='rejected', actor='carol', at=self.task(self.app)['ended'],
                                               note='驳回本次离线模拟。'))
        self.plan = synthetic('lead', ['bob', 'carol'])
        self.act(self.bob, self.submit())
        self.invalidate()
        self.invalidate()
        current = self.task(self.carol)
        self.assertFalse(current['votes'] or current['actions'])
        self.assertEqual(current['status'], 'cancelled')
        self.assertEqual(self.decision()['state'], 'invalidated')
        self.check_private(self.carol)
        with self.assertRaises(AppError):
            self.act(self.carol, current)

    def test_revoked_and_restored_permissions_stop_remaining_votes(self):
        for name, roles in (('lead', ['lead']), ('bob', ['reviewer'])):
            self.plan = synthetic('lead', ['bob', 'carol'])
            self.act(self.bob, self.submit())
            current = self.task(self.carol)
            self.grant(name, roles, 'read')
            self.assertFalse(self.task(self.carol)['actions'])
            self.grant(name, roles)
            with self.assertRaises(AppError):
                self.act(self.carol, current)
            self.assertEqual(self.decision()['state'], 'invalidated')
            self.desk.housekeeping(self.scope)
            self.assertEqual(self.task(self.app)['status'], 'cancelled')

    def test_desk_role_revision_alone_invalidates_a_signed_plan(self):
        self.act(self.bob, self.submit())
        self.act(self.carol, self.task(self.carol))
        self.assertEqual(self.decision()['state'], 'approved')
        generation = self.team.identity.generation('bob')
        for roles in ([], ['reviewer']):
            revision = self.admin.desk.info()['members']['bob']['rev']
            self.admin.desk.dispatch('configure', dict(scope=self.scope, member='bob', roles=roles, revision=revision))
        self.assertEqual(self.team.identity.generation('bob'), generation)
        self.assertIn('bob', self.members(self.app))
        self.assertEqual(self.decision()['state'], 'invalidated')

    def test_owner_must_retain_automation_even_after_single_signoff(self):
        iam = self.team.identity
        profile = iam.manage({'user': 'admin'}, 'profile', dict(label='合成组', caps=['investigate']))
        self.grant('lead', ['lead'], profile['id'])
        self.assertEqual(self.members(self.app), [])
        self.plan = synthetic('lead', ['bob'], 'P2')
        with self.assertRaises(AppError):
            self.submit()
        profile = iam.manage({'user': 'admin'}, 'profile', dict(profile, label='合成组', caps=['investigate', 'automate']))
        self.grant('bob', ['reviewer'], 'operator')
        job = self.submit()
        self.assertEqual((job['kind'], job['quorum']), ('approve', 1))
        self.act(self.bob, job)
        self.assertEqual(self.decision()['state'], 'approved')
        profile = iam.manage({'user': 'admin'}, 'profile', dict(profile, label='合成组', caps=['investigate']))
        self.assertEqual(self.decision()['state'], 'invalidated')
        iam.manage({'user': 'admin'}, 'profile', dict(profile, label='合成组', caps=['investigate', 'automate']))
        self.assertEqual(self.decision()['state'], 'invalidated')
