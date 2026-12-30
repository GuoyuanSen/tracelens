"""Synthetic acceptance, using real investigation, human gates and repair transactions."""
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens import journey
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.journey import Journey
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team
from tracelens.vulns import sample


PRIVATE = 'private-only-QA-141'


def ingest(app, report):
    store = app.vulns.store
    body = dict(kind='report', content=json.dumps([report]), source='合成演练')
    preview = store.preview(SCOPE, body)
    store.commit(SCOPE, dict(body, digest=preview['digest'], confirm=True))
    return preview['items'][0]


def investigate(app, host='192.0.2.10'):
    t = app.demo_anchor
    return app.post('/api/investigate', dict(ip=host, time_from=t-86400, time_to=t))


def review(app, case, reject=False):
    seed = app.workflows.start(SCOPE, dict(id='escalated_review', case_id=case['id'],
                                           snapshot_id=case['snapshots'][0]['id']))
    until = time.monotonic() + 8
    while time.monotonic() < until:
        run = app.workflows.get(SCOPE, seed['id'])
        if run['status'] in ('stopped', 'finished'):
            return seed['id']
        if run['status'] == 'waiting_human':
            for j in app.desk.dashboard(SCOPE)['jobs']:
                if j.get('run') != seed['id'] or j['status'] not in ('working','review'):
                    continue
                submit = j['status'] == 'working'
                app.post('/api/desk/act', dict(scope=SCOPE, id=j['id'], revision=j['rev'], note=PRIVATE,
                         action='submit' if submit else 'reject' if reject else 'approve',
                         refs=[j['evidence'][0]['ref']] if submit else []))
        time.sleep(.02)
    raise AssertionError(run['status'])


def create_order(app, report):
    row = ingest(app, report)
    return app.repairs.dispatch('create', dict(scope=SCOPE, vid=row['id'], rev=row['rev'],
                                               goal=PRIVATE, assignee=app.desk.actor))


def seed(app):
    """Also used by the Chrome check. Time advances only in this disposable fixture."""
    case = investigate(app)
    run_id = review(app, case)
    report = json.loads(sample(app.demo_anchor)['content'])[0]
    order = create_order(app, report)
    t = order['created']
    with patch('time.time', return_value=t+10):
        app.desk.dispatch('act', dict(scope=SCOPE, id=order['job'], action='submit',
                                      revision=1, performed=t+5, note=PRIVATE))
        current = app.repairs.dispatch('detail', dict(scope=SCOPE, id=order['id']))
        proof = dict(asset_id=report['asset_id'], cve=report['cve'], component=report['component'],
                     version=report['fixed_version'], reference=PRIVATE, source='合成复测',
                     result='clear', observed_at=t+9)
        verified = app.repairs.dispatch('verify', dict(scope=SCOPE, id=order['id'], rev=current['rev'], evidence=proof))
        app.repairs.dispatch('close', dict(scope=SCOPE, id=order['id'], rev=verified['rev'], note=PRIVATE))
    with patch('time.time', return_value=t+20):
        ingest(app, dict(report, last_seen=t+15))
        item = app.recurrences.dashboard(SCOPE)[0]
        app.recurrences.decide(SCOPE, dict(id=item['id'], rev=item['rev'], decision='confirm', note=PRIVATE))
    return dict(case_id=case['id'], run_id=run_id, order_id=order['id'], recurrence_id=item['id'])


def request(app, ids):
    board = Journey(app).dashboard()
    return dict(scope=board['scope'], actor=board['actor'], access=board['access'], selection=ids)


def states(result):
    return {s['key']: s['state'] for s in result['steps']}


class JourneyTests(unittest.TestCase):
    def setUp(self):
        self.mock(patch.dict(os.environ, {}, clear=True))
        self.mock(patch('tracelens.watch.Watch.start'))
        for target in ('socket.getaddrinfo', 'socket.socket.connect', 'tracelens.adviser.request_json'):
            block = self.mock(patch(target, side_effect=AssertionError('Unexpected outbound call')))
            self.addCleanup(block.assert_not_called)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = Application(Storage(self.root / 'private'))
        self.app.post('/api/mode', dict(mode='demo'))
        self.service = Journey(self.app)
        self.mock(patch('tracelens.journey.now', return_value=int(time.time())+60))

    def mock(self, guard):
        result = guard.start()
        self.addCleanup(guard.stop)
        return result

    def query(self, ids):
        return self.service.dispatch('query', request(self.app, ids))

    def reject(self, action, body, status):
        with self.assertRaises(AppError) as caught:
            self.service.dispatch(action, body)
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn(PRIVATE, str(caught.exception))

    def test_full_native_chain_and_minimized_download(self):
        ids = seed(self.app)
        result = self.query(ids)
        self.assertEqual(set(states(result).values()), {'ok'}, states(result))
        self.assertEqual(result['outcome'], 'confirmed')
        self.assertTrue(result['complete'])
        self.assertNotIn(PRIVATE, str(result))
        self.assertTrue(self.query(dict(run_id=ids['run_id'], order_id=ids['order_id']))['complete'])
        self.assertTrue(self.query(dict(run_id=ids['run_id'], recurrence_id=ids['recurrence_id']))['complete'])
        times = [e['at'] for e in result['timeline']]
        self.assertEqual(times, sorted(times))
        self.assertTrue(any(e['path'].startswith('case/'+ids['case_id']+'/timeline/') for e in result['timeline']))
        self.assertIn('recurrences/detail/'+ids['recurrence_id'], str(result))
        payload = dict(request(self.app, ids), basis=result['basis'])
        sheet = self.service.dispatch('export', payload)['checklist']
        self.assertEqual(len(sheet['steps']), 8)
        for secret in (*ids.values(), PRIVATE, SCOPE, 'local', '192.0.2.', 'CVE-', 'path', '财务', 'access'):
            self.assertNotIn(secret, str(sheet))
        self.reject('export', dict(payload, basis='0'*64), 409)
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_repair_orders').fetchone()
            data = json.loads(raw)
            data['verification']['evidence']['version'] = 'old'
            db.execute('UPDATE inc_repair_orders SET doc=?', (json.dumps(data),))
        self.assertEqual(states(self.query(ids))['verify'], 'gap')
        self.reject('export', payload, 409)

    def test_scenarios_in_isolation_read_only(self):
        original = sqlite3.connect

        def reader(*args, **kwargs):
            db = original(*args, **kwargs)
            db.execute('PRAGMA query_only=ON')
            return db

        ids = seed(self.app)
        with patch('sqlite3.connect', side_effect=reader):
            self.assertTrue(self.query(ids)['complete'])
            before = self.service.dashboard()
            for name in ('missing', 'recurrence'):
                selection = dict(sample=name)
                result = self.query(selection)
                self.assertEqual(result['complete'], name == 'recurrence')
                self.assertEqual(result['basis'], self.query(selection)['basis'])
                self.assertTrue(all(not s['links'] and not s['path'] for s in result['steps']))
                self.assertTrue(all(not e['path'] for e in result['timeline']))
                if name == 'missing':
                    self.assertEqual(states(result)['verify'], 'gap')
                download = self.service.dispatch('export', dict(request(self.app, selection), basis=result['basis']))
                self.assertIn('内存模拟', download['checklist']['source'])
            self.assertEqual(before, self.service.dashboard())

    def test_wrong_asset_snapshot_rejected_votes_and_missing_raw(self):
        case = investigate(self.app)
        other = investigate(self.app, '192.0.2.20')
        run = review(self.app, case)
        order = create_order(self.app, json.loads(sample(self.app.demo_anchor)['content'])[1])
        self.reject('query', request(self.app, dict(case_id=other['id'], run_id=run)), 409)
        result = states(self.query(dict(run_id=run, order_id=order['id'])))
        self.assertEqual((result['approval'], result['order']), ('ok', 'gap'))
        failed = review(self.app, case, reject=True)
        self.assertEqual(states(self.query(dict(run_id=failed)))['approval'], 'gap')
        with self.app.storage.connect() as db:
            case['snapshots'][0]['analysis']['evidence'][0]['raw']['time'] -= 10
            db.execute('UPDATE cases SET document=? WHERE id=?', (json.dumps(case), case['id']))
        self.assertNotIn('ok', states(self.query(dict(run_id=run))).values())

    def test_pending_unsynced_cancelled_and_orphan_history(self):
        order = create_order(self.app, json.loads(sample(self.app.demo_anchor)['content'])[0])
        ids = dict(order_id=order['id'])
        self.assertNotIn('ok', states(self.query(ids)).values())
        self.app.desk.dispatch('act', dict(scope=SCOPE, id=order['job'], action='submit', revision=1,
                                          performed=order['created'], note=PRIVATE))
        self.assertEqual(states(self.query(ids))['receipt'], 'gap')
        with self.app.storage.connect() as db:
            self.assertEqual(json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])['rev'], 1)
        current = self.app.repairs.dispatch('detail', dict(scope=SCOPE, id=order['id']))
        self.assertEqual(states(self.query(ids))['receipt'], 'blocked')
        self.app.repairs.dispatch('cancel', dict(scope=SCOPE, id=order['id'], rev=current['rev'], note=PRIVATE))
        self.assertEqual(states(self.query(ids))['receipt'], 'gap')
        history = self.app.governance.dispatch('demo', dict(scope=SCOPE, confirm=True))
        self.assertNotIn('ok', states(self.query(dict(order_id=history['id']))).values())

    def test_drop_desk_evidence_and_skip_stale_observation(self):
        ids = seed(self.app)
        with self.app.desk.connect(True) as db:
            db.execute('DELETE FROM desk.events WHERE job IN (SELECT job FROM inc_repair_orders)')
        result = self.query(ids)
        self.assertEqual(states(result)['receipt'], 'gap')
        self.assertNotIn('ok', list(states(result).values())[4:])
        with self.app.storage.connect() as db:
            db.execute('DELETE FROM inc_recurrences')
        self.reject('query', request(self.app, ids), 404)

    def test_return_needs_new_job_receipt_and_performed_time(self):
        case = investigate(self.app)
        run = review(self.app, case)
        order = create_order(self.app, json.loads(sample(self.app.demo_anchor)['content'])[0])
        body = dict(scope=SCOPE, id=order['id'])
        ids = dict(run_id=run, order_id=order['id'])
        t = order['created']
        self.app.desk.dispatch('act', dict(scope=SCOPE, id=order['job'], revision=1,
                                          action='submit', performed=t, note=PRIVATE))
        current = self.app.repairs.dispatch('detail', body)
        self.assertEqual(states(self.query(ids))['receipt'], 'ok')
        with patch('time.time', return_value=t+10):
            new = self.app.repairs.dispatch('return', dict(body, rev=current['rev'], assignee='local', note=PRIVATE))
            self.assertNotEqual(new['job'], order['job'])
            self.assertEqual(states(self.query(ids))['receipt'], 'gap')
            self.app.desk.dispatch('act', dict(scope=SCOPE, id=new['job'], revision=1,
                                              action='submit', performed=t, note=PRIVATE))
            self.app.repairs.dispatch('detail', body)
            self.assertEqual(states(self.query(ids))['receipt'], 'gap')

    def test_changed_observation_and_missing_vote_are_gaps(self):
        ids = seed(self.app)
        result = self.query(ids)
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_recurrences').fetchone()
            item = json.loads(raw)
            item['report_basis'] = 'f'*64
            db.execute('UPDATE inc_recurrences SET doc=?', (json.dumps(item),))
        updated = self.query(ids)
        self.assertEqual(states(updated)['follow'], 'gap')
        self.assertEqual(updated['outcome'], 'unknown')
        self.reject('export', dict(request(self.app, ids), basis=result['basis']), 409)
        with self.app.desk.connect(True) as db:
            db.execute("DELETE FROM desk.events WHERE job IN (SELECT id FROM desk.jobs WHERE status='approved')")
        self.assertEqual(states(self.query(ids))['approval'], 'gap')

    def test_scope_changes_mid_read_and_stale_tenant_binding(self):
        ids = seed(self.app)
        payload = request(self.app, ids)
        original = journey._assess

        def switch(*args):
            result = original(*args)
            self.app.post('/api/mode', dict(mode='live'))
            return result

        with patch.object(journey, '_assess', side_effect=switch):
            self.reject('query', payload, 409)
        self.assertEqual(self.service.dashboard()['recent'], dict(case_id=[], run_id=[], order_id=[]))
        self.app.post('/api/mode', dict(mode='demo'))
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_repair_orders').fetchone()
            order = dict(json.loads(raw), tenant='other-tenant')
            db.execute('UPDATE inc_repair_orders SET doc=?', (json.dumps(order),))
        self.assertFalse(self.service.dashboard()['recent']['order_id'])
        self.reject('query', payload, 403)

    def test_team_privacy_readonly_and_revocation(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://org.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        alice, bob = (team.workspace(name) for name in ('alice', 'bob'))
        for app in (alice, bob):
            app.post('/api/mode', dict(mode='demo'))
        order = create_order(alice, json.loads(sample(alice.demo_anchor)['content'])[0])
        self.app, self.service = bob, Journey(bob)
        self.assertNotIn(order['id'], str(self.service.dashboard()))
        self.reject('query', request(bob, dict(order_id=order['id'])), 404)
        self.reject('query', request(alice, dict(sample='missing')), 403)
        selection = dict(sample='recurrence')
        payload = request(bob, selection)
        result = self.query(selection)
        self.assertTrue(result['can_export'])
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='bob'")
        self.reject('export', dict(payload, basis=result['basis']), 403)
        self.reject('query', payload, 403)
        readonly = self.query(selection)
        self.assertFalse(readonly['can_export'])
        self.reject('export', dict(request(bob, selection), basis=readonly['basis']), 403)
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='standard',rev=rev+1 WHERE name='bob'")
        self.reject('query', payload, 403)
        original = journey._assess

        def revoke(*args):
            data = original(*args)
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET rev=rev+1 WHERE name='bob'")
            return data

        with patch.object(journey, '_assess', side_effect=revoke):
            self.reject('query', request(bob, selection), 403)
        with patch.object(bob, 'storage', alice.storage), self.assertRaises(AppError):
            self.service.dashboard()
        roster.write_text('alice\n')
        with self.assertRaises(AppError):
            self.service.dashboard()

    def test_invalid_parameters_and_source_change(self):
        p = request(self.app, dict(sample='missing'))
        for ids in ({}, [], {'case_id': True}, {'order_id':'../'}, {'sample':'missing','order_id':'a'*32}):
            self.reject('query', dict(p, selection=ids), 400)
        self.reject('query', dict(p, actor='somebody'), 403)
        self.reject('query', dict(p, tenant='x'), 400)
        self.reject('query', dict(p, steps=[]), 400)
        self.reject('delete', p, 404)
        self.reject('query', request(self.app, dict(order_id='f'*32)), 404)
        self.app.post('/api/mode', dict(mode='live'))
        self.reject('query', p, 409)
        self.assertEqual(self.service.dashboard()['scope'], 'local://offline')
        self.assertEqual(self.query(dict(sample='recurrence'))['mode'], 'recurrence')


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires isolated PostgreSQL')
class PostgresJourney(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_same_actor_other_tenant_and_revoked_session(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        alice = f.login('alice', f.east)
        reader = f.login('bob', f.east)
        south = f.login('alice', f.south)
        for session in (alice, reader, south):
            f.call('/api/mode', session, dict(mode='demo'))
        owner = f.a.team.workspace('alice')
        with patch('socket.getaddrinfo', side_effect=AssertionError), patch('socket.socket.connect', side_effect=AssertionError):
            ids = seed(owner)
        with patch('tracelens.journey.now', return_value=int(time.time())+60):
            payload = request(owner, ids)
            self.assertTrue(Journey(owner).dispatch('query', payload)['complete'])
            for peer in (f.b.team.workspace('alice'), f.a.team.workspace('bob')):
                self.assertNotIn(ids['case_id'], str(Journey(peer).dashboard()))
                with self.assertRaises(AppError):
                    Journey(peer).dispatch('query', payload)
                with self.assertRaises(AppError):
                    Journey(peer).dispatch('query', request(peer, ids))
            if hasattr(owner, 'journey'):
                result = f.call('/api/journey/query', alice, payload)[1]
                export = dict(payload, basis=result['basis'])
                self.assertIn('checklist', f.call('/api/journey/export', alice, export)[1])
                f.call('/api/journey/export', reader, export, status=403)
                f.call('/api/journey/query', south, payload, status=403)
                member = next(m for m in f.call('/api/identity', alice)[1]['members'] if m['name']=='bob')
                f.call('/api/identity/member', alice, dict(member='bob', roles=['auditor'], unit='SOC',
                       profile='read', rev=member['rev'], revision=member['revision']))
                f.call('/api/journey', reader, status=401)
                self.assertFalse(f.call('/api/journey', f.login('bob', f.east))[1]['can_export'])
