"""Real synthetic investigations, playbook runs, repair rounds and disposable identities."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from test_journey import PRIVATE, SCOPE, create_order, investigate, review, seed
from tracelens import relations
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team
from tracelens.vulns import sample


def service(app):
    return getattr(app, 'relations', None) or relations.Relations(app)


def context(app):
    board = service(app).dashboard()
    return {k: board[k] for k in relations.CONTEXT}


def post(app, action, **fields):
    return service(app).dispatch(action, dict(context(app), **fields))


def confirm(app, selection):
    proof = post(app, 'preview', selection=selection)
    return post(app, 'confirm', selection=selection, rev=proof['rev'], reason=PRIVATE,
                basis=proof['basis'], confirm=True)


def change(app, doc, action, **fields):
    return post(app, action, id=doc['id'], rev=doc['rev'], confirm=True, **fields)


def assign(team, name='bob', roles=('analyst',), profile='operator'):
    ids = team.identity
    with ids.connect() as db:
        old = ids.member(db, name)
    ids.manage(dict(user='alice'), 'member', dict(member=name, roles=list(roles), profile=profile,
                                                rev=old['rev'], revision=old['revision']))


def fixture(app):
    case = investigate(app)
    run = review(app, case)
    order = create_order(app, json.loads(sample(app.demo_anchor)['content'])[0])
    return dict(case_id=case['id'], run_id=run, order_id=order['id'])


def edit_case(app, fn):
    with app.storage.connect() as db:
        row, = db.execute('SELECT document FROM cases LIMIT 1').fetchone()
        case = json.loads(row)
        fn(case)
        db.execute('UPDATE cases SET document=? WHERE id=?', (json.dumps(case), case['id']))


class RelationsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for guard in (patch.dict(os.environ, {}, clear=True), patch('tracelens.watch.Watch.start'),
                      patch('tracelens.relations.now', return_value=int(time.time()) + 90)):
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.getaddrinfo', 'socket.socket.connect', 'tracelens.adviser.request_json'):
            guard = patch(target, side_effect=AssertionError('unexpected network or model call'))
            spy = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(spy.assert_not_called)
        self.app = Application(Storage(self.root / 'private'))
        self.app.post('/api/mode', dict(mode='demo'))

    def team(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'team', 'https://example.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        assign(team)
        assign(team, 'carol')
        apps = tuple(team.workspace(name) for name in ('alice', 'bob', 'carol'))
        for app in apps:
            app.post('/api/mode', dict(mode='demo'))
        return apps

    def reject(self, code, fn, *args, **kwargs):
        with self.assertRaises(AppError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.status, code, str(caught.exception))
        self.assertNotIn(PRIVATE, str(caught.exception))

    def test_journey_revalidates_saved_selection_and_revocation(self):
        app=self.app
        ids=seed(app)
        doc=confirm(app,{k:ids[k] for k in ('run_id','order_id')})
        boot=app.get('/api/journey')
        request={k:boot[k] for k in ('scope','actor','access')}
        request['selection']=dict(relation_id=doc['id'])
        result=app.post('/api/journey/query',request)
        self.assertEqual(result['linked']['selection']['order_id'],ids['order_id'])
        self.assertNotIn(doc['id'],json.dumps(app.post('/api/journey/export',dict(request,basis=result['basis']))))
        self.reject(400,app.post,'/api/journey/query',dict(request,selection=dict(request['selection'],order_id=ids['order_id'])))
        change(app,doc,'revoke',reason='关联错误')
        self.reject(409,app.post,'/api/journey/query',request)
        self.reject(409,app.post,'/api/journey/export',dict(request,basis=result['basis']))

    def test_native_versions_reopen_resolve_revoke(self):
        app = self.app
        ids = seed(app)
        del ids['recurrence_id']
        by_order = post(app, 'preview', selection=dict(order_id=ids['order_id']))
        self.assertFalse(by_order['eligible'])
        self.assertEqual({c['field'] for c in by_order['candidates'] if c['ok']}, {'run_id', 'case_id'})
        by_run = post(app, 'preview', selection=dict(run_id=ids['run_id']))
        self.assertTrue(by_run['eligible'])
        self.assertEqual(by_run['candidates'][0]['id'], ids['order_id'])
        self.assertEqual(service(app).dashboard()['mine']['items'], [])
        doc = confirm(app, {k: ids[k] for k in ('run_id', 'order_id')})
        self.reject(409, confirm, app, ids)
        self.reject(403, change, app, doc, 'share', recipient='local')
        restarted = Application(Storage(app.storage.directory))
        self.assertEqual(post(restarted, 'resolve', id=doc['id'])['selection'], ids)
        with restarted.desk.connect() as db:
            resolved = relations._Session(restarted, db, SCOPE).resolve(doc['id'])
            self.assertEqual(resolved, dict(selection=ids, id=doc['id'], version=1))
        self.assertEqual(post(restarted, 'detail', id=doc['id'])['facts']['gap'], '')
        edit_case(app, lambda case: case.update(title='同秒内编辑'))
        stale = service(app).dashboard()['mine']['items'][0]
        self.assertEqual((stale['status'], stale['changes']), ('stale', ['case']))
        self.reject(409, post, app, 'resolve', id=doc['id'])
        updated = confirm(app, ids)
        self.assertEqual(updated['version'], 2)
        self.reject(409, change, app, doc, 'revoke', reason=PRIVATE)
        self.reject(400, change, app, updated, 'revoke', reason='   ')
        change(app, updated, 'revoke', reason='选择有误')
        self.reject(409, post, app, 'resolve', id=doc['id'])
        d = post(app, 'detail', id=doc['id'])
        self.assertEqual(d['status'], 'revoked')
        self.assertEqual([e['action'] for e in d['history']], ['confirm', 'confirm', 'revoke'])
        self.assertEqual(d['history'][-1]['reason'], '选择有误')
        self.assertNotEqual(d['versions'][0]['sources']['case'], d['versions'][1]['sources']['case'])
        self.assertEqual(confirm(app, ids)['version'], 3)
        with app.desk.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM desk.inc_relation_grants').fetchone()[0], 0)

    def test_conflicts_including_same_ip_missing_component_sensor_time_and_round(self):
        app = self.app
        ids = fixture(app)
        other = investigate(app, '192.0.2.20')
        self.reject(409, post, app, 'preview', selection=dict(ids, case_id=other['id']))
        with app.storage.connect() as db:
            order = json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])
        for change_set, label in ((dict(asset_id=order['baseline']['ip']), '资产与节点'),
                                  (dict(component=''), '组件基线'), (dict(node='其它节点'), '资产与节点'),
                                  (dict(first_seen=app.demo_anchor), '时间顺序'), (dict(round=2), '整改轮次')):
            altered = json.loads(json.dumps(order))
            (altered if 'round' in change_set else altered['baseline']).update(change_set)
            with app.storage.connect() as db:
                db.execute('UPDATE inc_repair_orders SET doc=?', (json.dumps(altered),))
            # A changed identity can also invalidate the ledger key before comparison.
            try:
                proof = post(app, 'preview', selection=ids)
            except AppError as exc:
                self.assertEqual(exc.status, 409)
                self.assertIn(label, ('资产与节点', '组件基线'))
            else:
                self.assertFalse(proof['eligible'])
                self.assertIn(label, [c['label'] for c in proof['checks'] if not c['ok']])
            self.reject(409, confirm, app, ids)
        with app.storage.connect() as db:
            db.execute('UPDATE inc_repair_orders SET doc=?', (json.dumps(order),))
        edit_case(app, lambda case: case['snapshots'][0]['analysis']['evidence'][0]['raw'].pop('device_id'))
        self.reject(409, confirm, app, ids)
        self.assertFalse(service(app).dashboard()['mine']['items'])

    def test_version_races_and_unsynced_receipt(self):
        app = self.app
        ids = fixture(app)
        p = post(app, 'preview', selection=ids)
        payload = dict(context(app), selection=ids, basis=p['basis'], confirm=True, reason=PRIVATE, rev=0)
        self.reject(409, service(app).dispatch, 'confirm', dict(payload, basis='0'*64))

        def attempt(_):
            try:
                return service(app).dispatch('confirm', payload)['version']
            except AppError as e:
                return e.status

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(attempt, (1, 2)), [1, 409])
        with app.storage.connect() as db:
            order = json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])
        app.desk.dispatch('act', dict(scope=SCOPE, id=order['job'], action='submit', revision=1,
                                      performed=order['created'], note=PRIVATE))
        self.assertEqual(post(app, 'detail', id=p['id'])['status'], 'stale')
        current = app.repairs.dispatch('detail', dict(scope=SCOPE, id=order['id']))
        proof = post(app, 'preview', selection=ids)
        app.repairs.dispatch('return', dict(scope=SCOPE, id=order['id'], rev=current['rev'], assignee='local',
                                            note=PRIVATE))
        self.reject(409, service(app).dispatch, 'confirm', dict(payload, basis=proof['basis'], rev=1))
        self.assertEqual(post(app, 'preview', selection=ids)['facts']['round'], 2)
        with app.storage.connect() as db:
            db.execute('DELETE FROM cases')
        self.assertEqual(post(app, 'detail', id=p['id'])['status'], 'stale')
        change(app, dict(id=p['id'], rev=1), 'revoke', reason='记录缺失')

    def test_context_and_rollback(self):
        app = self.app
        ids = fixture(app)
        req = dict(context(app), selection=ids)
        r = service(app)
        self.reject(403, r.dispatch, 'preview', dict(req, actor='alice'))
        self.reject(400, r.dispatch, 'preview', dict(req, selection=dict(run_id='../')))
        self.reject(400, r.dispatch, 'preview', dict(req, owner='bob'))
        self.reject(404, r.dispatch, 'remove', req)
        self.reject(404, post, app, 'detail', id='e'*32)
        original = relations._Session._save

        def switch(session, *args, **kwargs):
            result = original(session, *args, **kwargs)
            app.post('/api/mode', dict(mode='live'))
            return result

        with patch.object(relations._Session, '_save', switch):
            self.reject(409, confirm, app, ids)
        self.reject(409, r.dispatch, 'preview', req)
        self.assertFalse(r.dashboard()['recent']['case_id'])
        app.post('/api/mode', dict(mode='demo'))
        self.assertFalse(r.dashboard()['mine']['items'])
        if hasattr(app, 'relations'):
            for action in relations.READ:
                self.assertEqual(permissions('/api/relations/' + action, 'POST', {}), set())
            for action in relations.WRITE:
                self.assertEqual(permissions('/api/relations/' + action, 'POST', {}), {'investigate'})
            self.reject(404, permissions, '/api/relations/share/extra', 'POST', {})

    def test_private_grant_receipt_withdraw_and_regrant(self):
        alice, bob, carol = self.team()
        ids = fixture(alice)
        doc = confirm(alice, ids)
        self.reject(404, post, bob, 'detail', id=doc['id'])
        self.reject(404, post, bob, 'preview', selection=ids)
        self.reject(403, change, alice, doc, 'share', recipient='alice')
        shared = change(alice, doc, 'share', recipient='bob')
        with alice.desk.connect() as db:
            raw = db.execute('SELECT doc FROM desk.inc_relation_grants').fetchone()[0]
        received = service(bob).dashboard()
        for secret in (*ids.values(), PRIVATE, '192.0.2.', '报表组件', '演练节点', 'snapshot', 'evidence'):
            self.assertNotIn(secret, str(received) + raw)
        self.assertNotIn(doc['id'], str(service(carol).dashboard()))
        self.reject(404, post, bob, 'resolve', id=doc['id'])
        with bob.desk.connect() as db:
            self.reject(404, relations._Session(bob, db, SCOPE).resolve, doc['id'])
        item = received['incoming']['items'][0]
        self.reject(403, change, carol, item, 'respond', ticket=item['ticket'], decision='working')
        self.reject(409, change, bob, item, 'respond', ticket=item['ticket'], decision='reviewed')
        working = change(bob, item, 'respond', ticket=item['ticket'], decision='working')
        change(bob, working, 'respond', ticket=item['ticket'], decision='reviewed')
        self.assertEqual(post(alice, 'detail', id=doc['id'])['delivery']['state'], 'reviewed')
        private = change(alice, shared, 'unshare', reason=PRIVATE)
        self.assertNotIn(doc['id'], str(service(bob).dashboard()))
        again = change(alice, private, 'share', recipient='bob')
        self.reject(403, change, bob, item, 'respond', ticket=item['ticket'], decision='working')
        current = service(bob).dashboard()['incoming']['items'][0]
        edit_case(alice, lambda case: case.update(title='新版'))
        self.assertEqual(service(bob).dashboard()['incoming']['items'][0]['status'], 'stale')
        self.reject(409, change, bob, current, 'respond', ticket=current['ticket'], decision='return')
        change(alice, again, 'revoke', reason=PRIVATE)
        self.assertFalse(service(bob).dashboard()['incoming']['items'])

    def test_read_only_and_revoked_authority(self):
        alice, bob, _ = self.team()
        private = fixture(bob)
        own = confirm(bob, private)
        self.reject(403, change, bob, own, 'share', recipient='carol')
        doc = confirm(alice, fixture(alice))
        change(alice, doc, 'share', recipient='bob')
        req = dict(context(bob), selection=private)
        item = service(bob).dashboard()['incoming']['items'][0]
        assign(alice.desk.team, roles=('auditor',), profile='read')
        self.reject(403, service(bob).dispatch, 'preview', req)
        board = service(bob).dashboard()
        self.assertFalse(board['can_write'] or board['incoming']['items'])
        self.assertEqual(post(bob, 'detail', id=own['id'])['selection'], private)
        self.reject(403, change, bob, own, 'revoke', reason=PRIVATE)
        self.reject(403, change, bob, item, 'respond', ticket=item['ticket'], decision='working')
        assign(alice.desk.team)
        self.assertFalse(service(bob).dashboard()['incoming']['items'])
        self.assertFalse(post(alice, 'detail', id=doc['id'])['delivery']['authorized'])
        with patch.object(bob, 'storage', alice.storage):
            self.reject(403, service(bob).dashboard)
        alice.desk.team.roster.write_text('alice\n')
        self.reject(403, service(bob).dashboard)


@unittest.skipUnless(os.getenv('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresRelations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_tenant_private_rows_and_recipient(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        for user, slug in [('alice', f.east), ('alice', f.south), ('bob', f.east)]:
            f.call('/api/mode', f.login(user, slug), dict(mode='demo'))
        alice, bob = (f.a.team.workspace(name) for name in ('alice', 'bob'))
        south = f.b.team.workspace('alice')
        assign(f.a.team)
        doc = confirm(alice, fixture(alice))
        shared = change(alice, doc, 'share', recipient='bob')
        for other in (bob, south):
            with other.storage.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM inc_relations').fetchone()[0], 0)
            with self.assertRaises(AppError):
                post(other, 'detail', id=doc['id'])
        self.assertNotIn(doc['id'], str(service(south).dashboard()))
        item = service(bob).dashboard()['incoming']['items'][0]
        change(bob, item, 'respond', ticket=item['ticket'], decision='working')
        self.assertEqual(post(alice, 'detail', id=doc['id'])['delivery']['state'], 'working')
        change(alice, shared, 'unshare', reason=PRIVATE)
        self.assertFalse(service(bob).dashboard()['incoming']['items'])
