"""Synthetic findings, private exception grants and shared Desk transactions."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from test_repairs import create, load, setup_app, submit
from tracelens import vuln_store
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.exceptions import active_exception
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def prepare(app):
    setup_app(app)
    return app


def job(app, ex):
    return next(j for j in app.desk.dashboard(SCOPE)['jobs'] if j['id'] == ex['job'])


def vote(app, ex, action='approve'):
    task = job(app, ex)
    return app.desk.dispatch('act', dict(scope=SCOPE, id=task['id'], revision=task['rev'],
                                         action=action, note='合成审批意见'))


class ExceptionLifecycle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = int(time.time())
        clock = patch('time.time', return_value=self.now)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.app = prepare(Application(Storage(self.root / 'private')))
        self.row = load(self.app)

    def current(self):
        return self.app.vulns.store.get(SCOPE, self.row['id'])

    def guard(self):
        with self.app.storage.connect() as db:
            return active_exception(db, SCOPE, self.row['id'])

    def request(self, parent=None, **fields):
        body = dict(scope=SCOPE, reviewers=['local'], responsible='合成业务组', reason='等待合成变更窗口',
                    controls='隔离测试环境并逐日复核', reference='CHG-007',
                    review_at=self.now + 300, until=self.now + 600)
        if parent:
            body.update(id=parent['id'], rev=parent['rev'], until=parent['until'] + 600)
        else:
            body.update(vid=self.row['id'], rev=self.current()['rev'], kind='accept')
        return self.app.exceptions.dispatch('renew' if parent else 'apply', {**body, **fields})

    def revoke(self, ex, **changes):
        body = dict(scope=SCOPE, id=ex['id'], rev=ex['rev'], note='控制已撤回')
        return self.app.exceptions.dispatch('revoke', {**body, **changes})

    def read(self, ex):
        return next(item for item in self.app.exceptions.dashboard(SCOPE) if item['id'] == ex['id'])

    def approve(self, ex):
        vote(self.app, ex)
        active = self.read(ex)
        self.assertEqual(active['state'], 'active')
        return active

    def test_local_explicit_approval_notices_and_expiry(self):
        ex = self.request(priority='P4', owner='other', state='active', decided=1, review={})
        self.assertEqual((ex['owner'], ex['priority'], ex['state'], ex['decided']), ('local', 'P1', 'pending', 0))
        self.assertTrue(ex['review']['advice'])
        self.assertEqual(self.guard(), ex)
        self.assertEqual(self.current(), self.row)
        self.assertEqual(job(self.app, ex)['status'], 'review')
        vote(self.app, ex)
        self.app.exceptions.tick('other')
        self.assertEqual(self.guard()['state'], 'pending')
        self.app.exceptions.tick(SCOPE)
        active = self.guard()
        self.assertEqual((active['decided'], active['state'], self.current()['status']),
                         (self.now, 'active', 'accepted'))
        self.assertEqual(self.read(ex), active)
        self.clock.return_value = ex['review_at']
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(self.app.exceptions.tick, [SCOPE] * 3))
        self.assertEqual(self.read(ex)['notified'], ['review'])
        self.clock.return_value = ex['until']
        with ThreadPoolExecutor(max_workers=2) as pool:
            boards = list(pool.map(self.app.exceptions.dashboard, [SCOPE] * 2))
        self.assertEqual(boards[0], boards[1])
        expired = boards[0][0]
        self.assertEqual((expired['state'], expired['notified']), ('expired', ['review', 'expired']))
        self.assertEqual((self.current()['rev'], self.current()['status']), (3, 'open'))
        self.assertIsNone(self.guard())
        with self.app.desk.connect() as db:
            actions = [e['action'] for e in self.app.desk.records(db, SCOPE, ex['job'])]
            for stage in ('review', 'expired'):
                self.assertEqual(actions.count('exception_' + stage), 1)
            self.assertEqual(db.execute('SELECT DISTINCT delivery FROM desk.inbox').fetchall(), [('internal',)])
        audit = self.app.vulns.store.history(SCOPE, ex['vid'])
        self.assertEqual([e['action'] for e in reversed(audit)],
                         ['import', 'exception_apply', 'exception_approve', 'exception_expired'])

    def test_rejection_revocation_and_expired_approval_do_not_grant(self):
        rejected = self.request()
        vote(self.app, rejected, 'reject')
        item = self.read(rejected)
        self.assertEqual((item['state'], item['history'][-1]['note']), ('rejected', '合成审批意见'))
        pending = self.request(kind='pause')
        self.assertEqual(self.revoke(pending)['state'], 'revoked')
        self.assertEqual(job(self.app, pending)['status'], 'cancelled')
        with self.assertRaises(AppError):
            vote(self.app, pending)
        late = self.request()
        vote(self.app, late)
        self.clock.return_value = late['until']
        self.assertEqual(self.read(late)['state'], 'expired')
        self.assertEqual(self.current(), self.row)
        self.assertIsNone(self.guard())

    def test_renewal_retains_original_manual_status_and_independent_history(self):
        self.app.vulns.store.update(SCOPE, self.row['id'], self.row['rev'],
                                    dict(status='reviewing', note='需要人工研判'), 'local')
        first = self.approve(self.request(kind='pause'))
        self.assertEqual(self.current()['status'], 'accepted')
        self.assertEqual(self.app.vulns.items(SCOPE, [self.current()])[0]['risk']['priority'], 'P4')
        rejected = self.request(first)
        self.assertEqual(rejected['priority'], 'P1')
        vote(self.app, rejected, 'reject')
        self.assertEqual(self.read(rejected)['state'], 'rejected')
        self.assertEqual(self.guard(), first)
        renewal = self.request(first)
        self.assertNotEqual(renewal['job'], first['job'])
        self.assertEqual(self.guard(), first)
        with self.assertRaises(AppError):
            self.request(first)
        second = self.approve(renewal)
        self.assertEqual(self.guard(), second)
        self.assertEqual(self.read(first)['state'], 'superseded')
        self.assertEqual(self.read(first)['until'], first['until'])
        self.assertEqual(self.read(first)['review'], first['review'])
        self.app.vulns.store.update(SCOPE, first['vid'], self.current()['rev'],
                                    dict(favorite=True, note='保留书签'), 'local')
        self.assertEqual(self.read(second), second)
        pending = self.request(second)
        self.revoke(second)
        self.assertEqual(self.read(pending)['state'], 'invalidated')
        self.assertEqual(job(self.app, pending)['status'], 'cancelled')
        self.assertIsNone(self.guard())
        self.assertEqual((self.current()['status'], self.current()['favorite']), ('reviewing', True))
        load(self.app)
        self.assertEqual(self.current()['status'], 'reviewing')

    def test_pending_renewal_does_not_bridge_a_gap(self):
        original = self.approve(self.request(kind='false_positive', controls=''))
        self.assertEqual(self.current()['status'], 'false_positive')
        renewal = self.request(original, review_at=self.now + 900, controls='')
        self.clock.return_value = original['until']
        self.app.exceptions.tick(SCOPE)
        self.assertEqual(self.guard()['id'], renewal['id'])
        self.assertEqual(self.current()['status'], 'open')
        new = self.approve(renewal)
        self.assertEqual(self.read(original)['state'], 'expired')
        self.assertEqual(self.current()['status'], 'false_positive')
        self.revoke(new)
        self.assertEqual(self.current()['status'], 'open')

    def test_material_change_invalidates_votes_without_losing_new_evidence(self):
        pending = self.request()
        vote(self.app, pending)
        load(self.app, version='1.1.1', evidence='新合成报告')
        self.assertEqual(self.read(pending)['state'], 'invalidated')
        self.assertEqual((self.current()['version'], self.current()['status']), ('1.1.1', 'open'))
        active = self.approve(self.request())
        renewal = self.request(active)
        load(self.app, ip='192.0.2.99', owner='合成乙组', confirmed=False)
        self.app.exceptions.tick(SCOPE)
        for item in (active, renewal):
            self.assertEqual(self.read(item)['state'], 'invalidated')
        self.assertEqual(job(self.app, renewal)['status'], 'cancelled')
        current = self.current()
        self.assertEqual((current['status'], current['ip'], current['owner']), ('pending', '192.0.2.99', '合成乙组'))
        with self.app.storage.connect() as db:
            doc = self.app.vulns.store._fetch(db, SCOPE, active['vid'])
            self.assertNotIn('status', doc['manual'])
            self.assertTrue(doc['needs_review'])

    def test_risk_change_same_priority_and_stale_action_commit_invalidation(self):
        active = self.approve(self.request())
        cve = active['cve']
        self.app.vulns.save_feed(SCOPE, 'kev', {cve: dict(kev=True, updated=self.now)}, {cve}, 'demo')
        with self.assertRaises(AppError) as stale:
            self.request(active)
        self.assertEqual(stale.exception.status, 409)
        self.assertIsNone(self.guard())
        self.assertEqual(self.current()['status'], 'open')
        self.assertEqual(self.read(active)['state'], 'invalidated')
        pending = self.request()
        load(self.app, severity='high')
        self.assertEqual(self.read(pending)['state'], 'invalidated')
        self.assertEqual(job(self.app, pending)['status'], 'cancelled')

    def test_evidence_replay_does_not_resurrect_a_ticket(self):
        pending = self.request()
        load(self.app)
        self.assertEqual(self.read(pending), pending)
        vote(self.app, pending)
        load(self.app, evidence='另一份合成报告')
        load(self.app)
        self.assertEqual(self.read(pending)['state'], 'invalidated')
        self.assertEqual(self.current()['status'], 'open')

    def test_unconfirmed_reviewing_returns_to_manual_review(self):
        load(self.app, confirmed=False)
        self.app.vulns.store.update(SCOPE, self.row['id'], self.current()['rev'],
                                    dict(status='reviewing', note='人工研判中'), 'local')
        ex = self.approve(self.request(kind='false_positive', controls=''))
        self.revoke(ex)
        self.assertEqual(self.current()['status'], 'reviewing')
        load(self.app, confirmed=False)
        self.assertEqual(self.current()['status'], 'reviewing')

    def order(self, original, due):
        order = next(o for o in self.app.repairs.dashboard()['items'] if o['id'] == original['id'])
        self.assertEqual((order['created'], order['minutes']), (original['created'], original['minutes']))
        self.assertEqual(order['due'], due)
        self.assertEqual(job(self.app, order)['due'], due)
        return order

    def test_extension_synchronizes_renewal_revoke_and_overdue(self):
        with self.assertRaises(AppError):
            self.request(kind='extension')
        original = create(self.app, self.row, minutes=1)
        for kind in ('accept', 'pause', 'false_positive'):
            with self.subTest(kind=kind), self.assertRaises(AppError):
                self.request(kind=kind)
        with self.assertRaises(AppError):
            self.request(kind='extension', until=original['due'], review_at=self.now + 10)
        pending = self.request(kind='extension')
        self.order(original, original['due'])
        active = self.approve(pending)
        self.assertEqual(active['order_id'], original['id'])
        self.assertEqual(self.current()['status'], 'reviewing')
        extended = self.order(original, active['until'])
        self.assertEqual(extended['rev'], original['rev'] + 1)
        submit(self.app, extended)
        submitted = job(self.app, extended)
        second = self.approve(self.request(active))
        renewed = self.order(original, second['until'])
        self.assertEqual((renewed['state'], renewed['original_due']), ('submitted', original['due']))
        self.assertEqual(second['original_due'], original['due'])
        self.assertEqual(job(self.app, renewed)['closed_ms'], submitted['closed_ms'])
        self.clock.return_value = original['due'] + 1
        self.revoke(second)
        restored = self.order(original, original['due'])
        self.assertEqual(restored['sla']['state'], 'overdue')
        self.assertEqual(restored['receipt'], renewed['receipt'])
        self.assertEqual(restored['history'][-1]['action'], 'restore_due')
        final = self.approve(self.request(kind='extension'))
        self.clock.return_value = final['until']
        self.assertEqual(self.read(final)['state'], 'expired')
        late = self.order(original, final['until'])
        self.assertEqual(late['sla']['state'], 'overdue')
        self.assertEqual(late['sla']['elapsed'], final['until'] - original['created'])
        self.assertEqual(self.current()['status'], 'reviewing')

    def test_no_extension_can_transfer_to_a_different_order(self):
        first = create(self.app, self.row, minutes=1)
        ex = self.request(kind='extension')
        vote(self.app, ex)
        self.app.repairs.dispatch('cancel', dict(scope=SCOPE, id=first['id'], rev=first['rev'], note='取消整改'))
        self.assertEqual(self.read(ex)['state'], 'invalidated')
        replacement = create(self.app, self.current(), minutes=2)
        with self.assertRaises(AppError):
            self.request(kind='extension', order_id=first['id'])
        self.assertEqual(self.order(replacement, replacement['due'])['rev'], 1)
        applied = self.approve(self.request(kind='extension'))
        load(self.app, version='2.0')
        self.assertEqual(self.read(applied)['state'], 'invalidated')
        self.assertTrue(self.order(replacement, replacement['due'])['stale'])

    def test_validation_scope_and_restart(self):
        for changes in (dict(kind=[]), dict(kind='permanent'), dict(rev=True), dict(rev=2),
                        dict(vid='1'), dict(scope='other'), dict(until=True), dict(until=self.now),
                        dict(until=self.now + 365 * 86400 + 1), dict(review_at=self.now),
                        dict(review_at=self.now + 600), dict(responsible=' '), dict(reason=''),
                        dict(controls=''), dict(controls='无'), dict(responsible='--'), dict(reason='未知'),
                        dict(kind='false_positive', reference=''), dict(reviewers=[]),
                        dict(reviewers=[[]]), dict(reviewers=['other']), dict(reviewers=['local'] * 2)):
            with self.subTest(changes=changes), self.assertRaises(AppError):
                self.request(**changes)
        self.assertFalse(self.app.desk.dashboard(SCOPE)['jobs'])
        ex = self.request()
        for changes in (dict(rev=True), dict(rev=2), dict(note=''), dict(id='0' * 32)):
            with self.assertRaises(AppError):
                self.revoke(ex, **changes)
        self.app.post('/api/mode', dict(mode='live'))
        self.assertFalse(self.app.exceptions.dashboard(self.app.intel.scope()))
        with self.assertRaises(AppError):
            self.revoke(ex)
        self.app = prepare(Application(Storage(self.root / 'private')))
        self.assertEqual(self.read(ex), ex)
        with sqlite3.connect(':memory:') as db:
            self.assertIsNone(active_exception(db, SCOPE, self.row['id']))

    def test_concurrent_apply_renew_and_revoke(self):
        def race(action):
            def attempt(_):
                try:
                    action()
                    return 200
                except AppError as exc:
                    return exc.status
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(pool.map(attempt, range(2)), [200, 409])
        race(self.request)
        active = self.approve(self.guard())
        race(lambda: self.request(active))
        self.assertEqual(len(self.app.desk.dashboard(SCOPE)['jobs']), 2)
        race(lambda: self.revoke(active))
        self.assertIsNone(self.guard())
        self.assertEqual(self.current()['status'], 'open')
        self.assertCountEqual([e['state'] for e in self.app.exceptions.dashboard(SCOPE)],
                              ['revoked', 'invalidated'])

    def test_transaction_rollback_covers_approval_order_job_and_audits(self):
        with patch.object(vuln_store, 'MAX_HISTORY', 1), self.assertRaises(AppError):
            self.request()
        self.assertIsNone(self.guard())
        self.assertFalse(self.app.desk.dashboard(SCOPE)['jobs'])
        original = create(self.app, self.row, minutes=1)
        ex = self.request(kind='extension')
        vote(self.app, ex)
        # One slot for the repair event, none for the exception. Both must roll back.
        with patch.object(vuln_store, 'MAX_HISTORY', 4), self.assertRaises(AppError):
            self.app.exceptions.tick(SCOPE)
        self.assertEqual(self.guard(), ex)
        self.assertEqual(self.order(original, original['due'])['rev'], 1)
        self.assertEqual(len(self.app.vulns.store.history(SCOPE, ex['vid'])), 3)
        self.assertEqual(self.read(ex)['state'], 'active')
        self.assertEqual(self.order(original, ex['until'])['rev'], 2)

    def test_team_independence_account_isolation_and_revoked_votes(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'team', 'https://example.org', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.app, bob, carol = [prepare(team.workspace(name)) for name in ('alice', 'bob', 'carol')]
        self.row = load(self.app)
        load(bob)

        def roles(name, *values):
            revision = self.app.desk.info()['members'][name]['rev']
            self.app.desk.dispatch('configure', dict(scope=SCOPE, member=name, revision=revision,
                                                     roles=list(values)))
        roles('bob', 'reviewer')
        roles('carol', 'reviewer')
        both = ['bob', 'carol']
        for reviewers in (['alice', 'carol'], ['bob'], ['bob', 'bob']):
            with self.assertRaises(AppError):
                self.request(priority='P4', reviewers=reviewers)
        ex = self.request(reviewers=both)
        self.assertEqual(ex['priority'], 'P1')
        self.assertFalse(bob.exceptions.dashboard(SCOPE))
        with self.assertRaises(AppError):
            bob.exceptions.dispatch('revoke', dict(scope=SCOPE, id=ex['id'], rev=ex['rev'], note='跨账号'))
        with self.assertRaises(AppError):
            vote(self.app, ex)
        vote(bob, ex)
        self.assertEqual(self.read(ex)['state'], 'pending')
        self.assertEqual(self.current()['status'], 'open')
        vote(carol, ex)
        self.assertEqual(self.read(ex)['state'], 'active')
        self.assertEqual(bob.vulns.store.get(SCOPE, ex['vid'])['status'], 'open')
        with self.assertRaises(AppError):
            self.request(self.guard(), reviewers=['bob'])
        renewed = self.request(self.guard(), reviewers=both)
        vote(bob, renewed)
        roles('bob', 'auditor')
        self.assertEqual(self.read(ex)['state'], 'invalidated')
        self.assertEqual(self.read(renewed)['state'], 'invalidated')
        self.assertEqual(self.current()['status'], 'open')
        self.assertIsNone(self.guard())
