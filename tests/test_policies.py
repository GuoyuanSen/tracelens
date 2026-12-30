"""Isolated acceptance records. No production data, network calls or live model."""
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from test_exceptions import vote
from test_journey import PRIVATE, create_order, seed, states
from test_repairs import REPORT, create, evidence, load, submit
from tracelens import policies
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.policies import Policies
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def apply_exception(app, row, **options):
    start = int(time.time())
    body = dict(scope=SCOPE, vid=row['id'], rev=row['rev'], kind='accept', responsible=PRIVATE, reason=PRIVATE,
                controls='每日模拟复核', reference='CASE-001', until=start+7200, review_at=start+3600,
                reviewers=[app.desk.actor])
    return app.exceptions.dispatch('apply', {**body, **options})


def grant(app, row, **options):
    ex = apply_exception(app, row, **options)
    vote(app, ex)
    app.exceptions.tick(SCOPE)
    return ex


def fixture(app):
    ids = seed(app)
    ids['exception_id'] = grant(app, load(app))['id']
    return ids


def payload(app, scenario, **selection):
    board = Policies(app).dashboard()
    return dict(scenario=scenario, selection=selection, **{k:board[k] for k in ('actor','scope','access','version')})


def query(app, scenario, **selection):
    return Policies(app).dispatch('query', payload(app, scenario, **selection))


class PoliciesTests(unittest.TestCase):
    def setUp(self):
        self.mock(patch.dict(os.environ, {}, clear=True))
        self.mock(patch('tracelens.watch.Watch.start'))
        for name in ('socket.getaddrinfo', 'socket.socket.connect', 'tracelens.adviser.request_json'):
            block = self.mock(patch(name, side_effect=AssertionError('Outbound request')))
            self.addCleanup(block.assert_not_called)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = Application(Storage(self.root / 'private'))
        self.app.post('/api/mode', dict(mode='demo'))
        self.service = Policies(self.app)
        self.clock = self.mock(patch('tracelens.policies.now', return_value=int(time.time())+120))

    def mock(self, guard):
        result = guard.start()
        self.addCleanup(guard.stop)
        return result

    def reject(self, body, status, action='query', app=None):
        with self.assertRaises(AppError) as raised:
            Policies(app or self.app).dispatch(action, body)
        self.assertEqual(raised.exception.status, status)
        self.assertNotIn(PRIVATE, str(raised.exception))

    def test_no_playbook_native_clear_then_old_observation(self):
        app = self.app
        order = create(app, load(app))
        t = order['created']
        body = dict(scope=SCOPE, id=order['id'])
        with patch('time.time', return_value=t+10):
            submit(app, order, performed=t+1)
            current = app.repairs.dispatch('detail', body)
            verified = app.repairs.dispatch('verify', dict(body, rev=current['rev'], evidence=evidence(observed_at=t+5)))
            app.repairs.dispatch('close', dict(body, rev=verified['rev'], note=PRIVATE))
        request = payload(app, 'direct', order_id=order['id'])
        empty = self.service.dispatch('query', request)
        self.assertEqual(states(empty)['follow'], 'missing')
        self.assertEqual(empty['outcome'], 'unknown')
        self.assertEqual(set(states(empty)[k] for k in policies.INVESTIGATION), {'na'})
        self.assertEqual(states(empty)['verify'], 'ok')
        with patch('time.time', return_value=t+60):
            def observe(offset, ref):
                load(app, version=REPORT['fixed_version'], confirmed=False, last_seen=t+offset,
                     evidence=json.dumps(dict(result='clear', reference=ref)))
                return self.service.dispatch('query', request)
            self.assertEqual(states(observe(20, 'RETEST-01'))['follow'], 'expired')
            result = observe(30, 'new-observation')
            self.assertTrue(result['complete'], states(result))
            self.assertEqual(result['outcome'], 'clear')
            self.assertEqual(states(observe(40, 'NEW-OBSERVATION'))['follow'], 'expired')
        self.assertEqual(self.service.dispatch('query', dict(request, basis=result['basis']))['comparison'], 'changed')

    def test_native_three_scenarios_and_review_under_query_only(self):
        ids = fixture(self.app)
        original = sqlite3.connect

        def reader(*args, **kwargs):
            db = original(*args, **kwargs)
            db.execute('PRAGMA query_only=ON')
            return db

        with patch('sqlite3.connect', side_effect=reader):
            board = self.service.dashboard()
            for scene, rule in board['rules'].items():
                selected = {k:ids[k] for k in rule['fields']}
                for field, key in selected.items():
                    self.assertEqual(board['recent'][field][0]['id'], key)
                p = payload(self.app, scene, **selected)
                result = self.service.dispatch('query', p)
                self.assertTrue(result['complete'], states(result))
                self.assertEqual(result['outcome'], 'exception' if scene=='exception' else 'confirmed')
                self.assertEqual({k for k,v in states(result).items() if v=='ok'}, set(rule['required']))
                self.assertNotIn(PRIVATE, str(result))
                self.assertNotIn('192.0.2.', str(result))
                self.assertNotIn('CVE-', str(result))
                self.assertEqual(self.service.dispatch('query', dict(p, basis=result['basis']))['comparison'], 'same')
                self.assertIn('vulns/detail/', str(result))
            for sample, scene in policies.SAMPLES.items():
                result = query(self.app, scene, sample=sample)
                self.assertEqual(result['complete'], sample in ('clear','recurrence','accepted'))
                self.assertFalse(any(s['path'] for s in result['steps']+result['timeline']))
            self.assertEqual(board, self.service.dashboard())

    def test_missing_vote_and_cross_asset_are_not_optional(self):
        ids = seed(self.app)
        selection = dict(order_id=ids['order_id'], run_id=ids['run_id'])
        other = create_order(self.app, REPORT)
        mismatch = query(self.app, 'incident', order_id=other['id'], run_id=ids['run_id'])
        self.assertEqual(states(mismatch)['order'], 'conflict')
        with self.app.desk.connect(True) as db:
            db.execute("DELETE FROM desk.events WHERE job IN (SELECT id FROM desk.jobs WHERE status='approved')")
        result = query(self.app, 'incident', **selection)
        self.assertFalse(result['complete'])
        self.assertNotIn(states(result)['approval'], ('ok','na'))
        self.assertEqual(result['outcome'], 'unknown')
        with self.app.storage.connect() as db:
            db.execute("DELETE FROM inc_vuln_history WHERE action='import'")
        result = query(self.app, 'direct', order_id=ids['order_id'])
        self.assertEqual(states(result)['report'], 'missing')
        self.assertFalse(result['complete'])

    def test_no_receipt_sync_or_recycled_retest_across_orders(self):
        app = self.app
        order = create(app, load(app))
        start = order['created']
        for i in range(2):
            t = start+20*i
            with patch('time.time', return_value=t+10):
                if i:
                    order = create(app, app.vulns.store.get(SCOPE, order['vid']))
                submit(app, order, performed=t+10)
                body = dict(scope=SCOPE, id=order['id'])
                result = query(app, 'direct', order_id=order['id'])
                self.assertEqual(result['revision'], 1)
                self.assertEqual(states(result)['receipt'], 'missing')
                current = app.repairs.dispatch('detail', body)
            with patch('time.time', return_value=t+18):
                verified = app.repairs.dispatch('verify', dict(body, rev=current['rev'], evidence=evidence(observed_at=t+15)))
                result = query(app, 'direct', order_id=order['id'])
                self.assertEqual(states(result)['verify'], 'expired' if i else 'ok')
                if not i:
                    first = order['id']
                    app.repairs.dispatch('cancel', dict(body, rev=verified['rev'], note=PRIVATE))
        self.assertEqual(states(query(app, 'direct', order_id=first))['order'], 'expired')

    def test_unactivated_expired_changed_and_revoked_exception(self):
        app = self.app
        ex = apply_exception(app, load(app))
        def read():
            return query(app, 'exception', exception_id=ex['id'])
        self.assertEqual(states(read())['votes'], 'missing')
        vote(app, ex)
        self.assertEqual(states(read())['grant'], 'missing')
        app.exceptions.tick(SCOPE)
        active = read()
        self.assertTrue(active['complete'], states(active))
        self.assertEqual(states(active)['verify'], 'na')
        for at in (ex['review_at'], ex['until']):
            self.clock.return_value = at
            late = read()
            self.assertEqual(states(late)['grant'], 'expired')
            self.assertNotEqual(late['basis'], active['basis'])
        with app.storage.connect() as db:
            self.assertEqual(db.execute('SELECT active FROM inc_exceptions').fetchone()[0], 1)
        self.clock.return_value = ex['created']+60
        app.exceptions.dispatch('revoke', dict(scope=SCOPE, id=ex['id'], rev=2, note='合成控制已结束'))
        self.assertEqual(states(read())['grant'], 'conflict')
        ex = grant(app, app.vulns.store.get(SCOPE, ex['vid']))
        load(app, version='2.0')
        load(app)
        self.assertEqual(states(read())['report'], 'expired')
        self.assertFalse(read()['complete'])

    def test_extension_and_false_positive(self):
        row = load(self.app)
        ex = grant(self.app, row, kind='false_positive', controls='')
        self.assertTrue(query(self.app, 'exception', exception_id=ex['id'])['complete'])
        self.app.exceptions.dispatch('revoke', dict(scope=SCOPE, id=ex['id'], rev=2, note=PRIVATE))
        create(self.app, self.app.vulns.store.get(SCOPE, row['id']), minutes=1)
        active = grant(self.app, self.app.vulns.store.get(SCOPE, row['id']), kind='extension')
        self.assertTrue(query(self.app, 'exception', exception_id=active['id'])['complete'])

    def test_read_only_team_and_revoked_signer_even_if_restored(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'team', 'https://org.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        alice, bob, carol = (team.workspace(n) for n in ('alice','bob','carol'))
        for app in (alice,bob,carol):
            app.post('/api/mode', dict(mode='demo'))
        def roles(name, role):
            revision = alice.desk.info()['members'][name]['rev']
            alice.desk.dispatch('configure', dict(scope=SCOPE, member=name, revision=revision, roles=[role]))
        roles('bob', 'reviewer')
        roles('carol', 'reviewer')
        ex = apply_exception(alice, load(alice), reviewers=['bob','carol'])
        for reviewer in (bob,carol):
            vote(reviewer, ex)
        alice.exceptions.tick(SCOPE)
        request = payload(alice, 'exception', exception_id=ex['id'])
        self.assertTrue(Policies(alice).dispatch('query', request)['complete'])
        self.assertNotIn(ex['id'], str(Policies(bob).dashboard()))
        self.reject(request, 403, app=bob)
        self.reject(payload(bob, 'exception', exception_id=ex['id']), 404, app=bob)
        previous = payload(bob, 'direct', sample='clear')
        roles('bob', 'auditor')
        self.reject(previous, 403, app=bob)
        self.assertTrue(query(bob, 'direct', sample='clear')['complete'])
        for role in ('auditor', 'reviewer'):
            if role=='reviewer':
                roles('bob', role)
            result = Policies(alice).dispatch('query', request)
            self.assertEqual(states(result)['votes'], 'denied')
            self.assertFalse(result['complete'])
        self.reject(previous, 403, app=bob)
        with patch.object(bob, 'storage', alice.storage), self.assertRaises(AppError):
            Policies(bob).dashboard()
        original = policies._assess
        def revoke(*args):
            result = original(*args)
            roster.write_text('alice\ncarol\n')
            return result
        with patch.object(policies, '_assess', side_effect=revoke):
            self.reject(payload(bob, 'direct', sample='clear'), 403, app=bob)

    def test_reject_untrusted_overrides_scope_and_stale_tenant(self):
        order = create(self.app, load(self.app))
        p = payload(self.app, 'direct', order_id=order['id'])
        for bad in (dict(skip=['verify']), dict(tenant='other'), dict(scenario='incident'), dict(basis=True),
                    dict(selection=dict(sample='clear', order_id=order['id'])), dict(selection=dict(order_id='../')),
                    dict(selection=dict(sample='recurrence')), dict(selection=dict(order_id='a'*32, run_id='b'*32))):
            self.reject(dict(p, **bad), 400)
        self.reject(dict(p, version='0'), 409)
        self.reject(dict(p, actor='other'), 403)
        self.reject(dict(p, access='0'*64), 403)
        self.reject(dict(p, selection=dict(order_id='f'*32)), 404)
        self.reject(p, 404, 'approve')
        with self.app.storage.connect() as db:
            doc = json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])
            db.execute('UPDATE inc_repair_orders SET doc=?', (json.dumps(dict(doc, tenant='foreign')),))
        self.reject(p, 403)
        self.assertFalse(self.service.dashboard()['recent']['order_id'])
        original = policies._assess
        def switch(*args):
            result = original(*args)
            self.app.post('/api/mode', dict(mode='live'))
            return result
        with patch.object(policies, '_assess', side_effect=switch):
            self.reject(payload(self.app, 'direct', sample='clear'), 409)
        self.reject(p, 409)
        self.assertEqual(self.service.dashboard()['scope'], 'local://offline')


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires isolated PostgreSQL')
class PostgresPolicies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_same_user_other_tenant_and_revoked_session(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        alice, bob, south = f.login('alice', f.east), f.login('bob', f.east), f.login('alice', f.south)
        for session in (alice, bob, south):
            f.call('/api/mode', session, dict(mode='demo'))
        owner = f.a.team.workspace('alice')
        with patch('socket.getaddrinfo', side_effect=AssertionError), patch('socket.socket.connect', side_effect=AssertionError):
            ids = seed(owner)
        with patch('tracelens.policies.now', return_value=int(time.time())+90):
            request = payload(owner, 'incident', run_id=ids['run_id'], order_id=ids['order_id'])
            self.assertTrue(Policies(owner).dispatch('query', request)['complete'])
            for peer in (f.b.team.workspace('alice'), f.a.team.workspace('bob')):
                self.assertNotIn(ids['order_id'], str(Policies(peer).dashboard()))
                with self.assertRaises(AppError):
                    Policies(peer).dispatch('query', request)
                with self.assertRaises(AppError):
                    query(peer, 'direct', order_id=ids['order_id'])
            if hasattr(owner, 'policies'):
                self.assertTrue(f.call('/api/policies/query', alice, request)[1]['complete'])
                f.call('/api/policies/query', south, request, status=403)
                member = next(m for m in f.call('/api/identity', alice)[1]['members'] if m['name']=='bob')
                f.call('/api/identity/member', alice, dict(member='bob', roles=['auditor'], unit='SOC',
                       profile='read', rev=member['rev'], revision=member['revision']))
                f.call('/api/policies', bob, status=401)
                self.assertFalse(f.call('/api/policies', f.login('bob', f.east))[1]['recent']['order_id'])
