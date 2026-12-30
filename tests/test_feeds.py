"""Synthetic, offline connector acceptance including real local projections."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens import feeds
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def envelope(board):
    return {k: board[k] for k in feeds.COMMON}


def grant(board, kind='cmdb', source='lab', op='grant'):
    return dict(envelope(board), kind=kind, source=source, op=op, reference='AUTH-101')


def ingest(board, rows, kind='cmdb', source='lab', **extra):
    payload = dict(format=feeds.FORMAT, kind=kind, source=source, demo=board['demo'], records=rows)
    return dict(envelope(board), kind=kind, source=source, op='retry' if extra else 'ingest',
                content=json.dumps(payload, ensure_ascii=False), **extra)


def ci(at, **updates):
    row = dict(key='CI-10', observed=at, asset_id='synthetic-192.0.2.10',
               org_id='D01', org_name='组织一', person_id='E01', person_name='周宁')
    return dict(row, **updates)


def setup(app):
    app.post('/api/mode', dict(mode='demo'))
    app.post('/api/vulns/demo', dict(scope=SCOPE, confirm=True))
    return app


class Offline(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for guard in (patch.dict(os.environ, {}, clear=True), patch('tracelens.watch.Watch.start', lambda self: None),
                      patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')),
                      patch('socket.socket.connect', side_effect=AssertionError('unexpected connection'))):
            mock = guard.start()
            self.addCleanup(guard.stop)
            if hasattr(mock, 'assert_not_called'):
                self.addCleanup(mock.assert_not_called)
        self.app = setup(Application(Storage(self.root / 'local')))
        self.at = int(time.time())
        clock = patch.object(feeds, 'now', side_effect=lambda: self.at)
        clock.start()
        self.addCleanup(clock.stop)

    def board(self):
        return self.app.get('/api/feeds')

    def post(self, action, data):
        return self.app.post('/api/feeds/' + action, data)

    def page(self, view='issues', page=1, kind=''):
        return self.post('page', dict(envelope(self.board()), view=view, page=page, kind=kind))['listing']

    def error(self, status, action, data):
        with self.assertRaises(AppError) as result:
            self.post(action, data)
        self.assertEqual(result.exception.status, status, str(result.exception))

    def run_batch(self, data):
        plan = self.post('preview', data)
        result = self.post('commit', dict(data, digest=plan['digest'], confirm=True))
        self.assertEqual(result['stats'], plan['stats'])
        self.assertEqual(result['rev'], data['rev'] + int(plan['changed']))
        return plan

    def authorize(self, kind='cmdb'):
        self.run_batch(grant(self.board(), kind))

    def new_order(self, submit=False):
        row = next(r for r in self.app.vulns.store.list(SCOPE)
                   if r['asset_id'].endswith('.10') and r['fixed_version'])
        order = self.app.post('/api/repairs/create', dict(scope=SCOPE, vid=row['id'], rev=row['rev'],
                              assignee=self.app.desk.actor, goal='核对演练变更'))
        if submit:
            job = next(j for j in self.app.desk.dashboard(SCOPE)['jobs'] if j['id'] == order['job'])
            self.app.desk.dispatch('act', dict(scope=SCOPE, id=job['id'], action='submit', revision=job['rev'],
                                              performed=self.at - 30, note='演练回执'))
            order = self.app.post('/api/repairs/detail', dict(scope=SCOPE, id=order['id']))
        self.at = max(order['created'], self.at)
        return order

    def link(self, order):
        board = self.app.get('/api/tickets')
        data = dict(envelope(board | {'rev': 0}), id=order['id'], order_rev=order['rev'], confirm=True)
        self.app.post('/api/tickets/link', dict(data, ref='OPS-42', binding=None, binding_rev=None, task='review'))
        return dict(data, rev=1)

    def test_private_cmdb_deltas_late_replay_and_no_implicit_decision(self):
        self.authorize()
        t = self.at - 10
        row = ci(t)
        request = ingest(self.board(), [row, row])
        plan = self.post('preview', request)
        self.assertEqual(plan['stats'], dict(applied=1, duplicate=1, isolated=0, historical=0, late=0))
        self.assertFalse(self.app.ownership.dashboard()['rows'])
        confirmed = dict(request, digest=plan['digest'], confirm=True)
        self.assertEqual(self.post('commit', confirmed), self.post('commit', confirmed))
        snapshot = self.app.get('/api/ownership')
        self.assertEqual(snapshot['rows'][0]['id'], plan['rows'][0]['asset'])
        item = next(r for r in snapshot['items'] if r['id'] == plan['rows'][0]['asset'])
        self.assertEqual(item['state'], 'pending')
        self.assertFalse(self.run_batch(ingest(self.board(), [row]))['changed'])
        self.assertEqual(self.app.ownership.dashboard(), snapshot)
        late = ci(t-1, key='CI-20', asset_id='synthetic-192.0.2.20')
        plan = self.run_batch(ingest(self.board(), [late, ci(t-3, person_id='E02')]))
        self.assertEqual(plan['stats'], dict(applied=1, historical=1, late=2, isolated=0, duplicate=0))
        self.assertEqual(plan['watermark'], t)
        self.assertEqual(len(self.app.ownership.dashboard()['rows']), 2)
        self.run_batch(ingest(self.board(), [ci(t+1, person_id='E03')]))
        rows = self.app.ownership.dashboard()['rows']
        self.assertEqual({r['person_id'] for r in rows}, {'E01', 'E03'})
        self.assertEqual(self.page('audit')['items'][0]['watermark'], t+1)
        self.assertEqual(self.page('records', kind='cmdb')['total'], 5)
        self.assertEqual(self.page('records', page=2)['items'], [])
        self.assertEqual(self.page('records', kind='ticket')['total'], 0)
        self.assertEqual(feeds.Feeds(self.app).dashboard()['rev'], 4)

    def test_quarantine_and_retry_without_replaying_success(self):
        self.authorize()
        row = ci(self.at - 20)
        bad = ci(self.at, key='CI-20', asset_id='synthetic-192.0.2.20', token='never-store-fixture')
        plan = self.run_batch(ingest(self.board(), [row, bad]))
        self.assertEqual(plan['stats']['isolated'], 1)
        self.assertEqual(self.board()['channels'][0]['watermark'], row['observed'])
        issue, = self.page()['items']
        self.assertNotIn('never-store-fixture', str(plan))
        with self.app.storage.connect() as db:
            self.assertNotIn('never-store-fixture', str(db.execute('SELECT doc FROM inc_feeds').fetchall()))
        bad.pop('token')
        self.error(400, 'preview', ingest(self.board(), [row], issue=issue['issue']))
        self.error(409, 'preview', ingest(self.board(), [bad, bad], issue=issue['issue']))
        self.run_batch(ingest(self.board(), [bad], issue=issue['issue']))
        self.assertFalse(self.page()['items'])
        self.error(409, 'preview', ingest(self.board(), [bad], issue=issue['issue']))
        self.assertEqual(self.app.ownership.dashboard()['version'], 2)
        self.assertEqual(self.run_batch(ingest(self.board(), [row, bad]))['stats']['duplicate'], 2)
        failure = self.run_batch(ingest(self.board(), [ci(self.at, asset_id='synthetic-192.0.2.20')]))
        self.assertIn('禁止改绑', failure['rows'][0]['note'])

    def test_input_versions_missing_identity_and_source_binding(self):
        self.authorize()
        row = ci(self.at)
        data = ingest(self.board(), [row])
        for raw in ('[]', '{"format":"a","format":"b"}', 'x' * (feeds.MAX_BYTES + 1),
                    data['content'].replace('"demo": true', '"demo": false'),
                    data['content'].replace('"lab"', '"other"'), '{"records":[NaN]}'):
            self.error(400, 'preview', dict(data, content=raw))
        self.error(400, 'preview', dict(data, url='https://synthetic.invalid'))
        self.error(400, 'preview', ingest(self.board(), [row] * (feeds.MAX_ROWS + 1)))
        self.error(403, 'preview', dict(data, source='other'))
        invalid = [None, {}, dict(row, observed=True), dict(row, observed=self.at+1),
                   dict(row, asset_id='192.0.2.10'), dict(row, person_id='token=removed'),
                   dict(row, ip='192.0.2.42'), dict(row, key=['x'])]
        for raw in invalid:
            p = self.post('preview', ingest(self.board(), [raw]))
            self.assertEqual(p['stats']['isolated'], 1)
            self.assertIsNone(p['watermark'])
        plan = self.run_batch(ingest(self.board(), [row, dict(row, person_name='其他人')]))
        self.assertEqual(plan['stats']['isolated'], 2)
        self.assertFalse(self.app.ownership.dashboard()['rows'])
        self.run_batch(data | envelope(self.board()))
        self.assertFalse(self.page()['items'])
        conflict = self.run_batch(ingest(self.board(), [dict(row, person_id='E90')]))
        self.assertEqual(conflict['stats']['isolated'], 1)
        self.assertEqual(self.app.ownership.dashboard()['rows'][0]['person_id'], 'E01')

    def test_concurrent_commit_and_stale_previews(self):
        self.authorize()
        a = ingest(self.board(), [ci(self.at)])
        b = ingest(self.board(), [ci(self.at, person_id='E02')])
        pa, pb = (self.post('preview', data) for data in (a, b))
        self.error(409, 'commit', dict(b, digest=pa['digest'], confirm=True))
        self.error(400, 'commit', dict(b, digest=pb['digest'], confirm=1))
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.post('commit', dict(a, digest=pa['digest'], confirm=True)), range(2)))
        self.assertEqual(results[0], results[1])
        self.assertEqual(self.app.ownership.dashboard()['version'], 1)
        self.error(409, 'commit', dict(b, digest=pb['digest'], confirm=True))
        data = ingest(self.board(), [ci(self.at-10, key='CI-20', asset_id='synthetic-192.0.2.20')])
        plan = self.post('preview', data)
        self.new_order()
        self.error(409, 'commit', dict(data, digest=plan['digest'], confirm=True))

    def test_revoke_actor_scope_and_explicit_access(self):
        for action in ('preview', 'commit'):
            self.assertEqual(permissions('/api/feeds/'+action, 'POST', {}), {'investigate', 'automate'})
        self.assertEqual(permissions('/api/feeds', 'GET', {}), set())
        self.assertEqual(permissions('/api/feeds/page', 'POST', {}), set())
        with self.assertRaises(AppError):
            permissions('/api/feeds/close', 'POST', {})
        self.authorize()
        data = ingest(self.board(), [ci(self.at)])
        self.error(403, 'preview', dict(data, actor='other'))
        self.error(403, 'preview', dict(data, workspace='wrong'))
        self.error(400, 'preview', dict(data, rev=True))
        self.error(404, 'close', data)
        plan = self.post('preview', data)
        self.run_batch(grant(self.board(), op='revoke'))
        self.error(409, 'commit', dict(data, digest=plan['digest'], confirm=True))
        self.error(403, 'preview', data | envelope(self.board()))
        self.assertEqual(self.page('audit')['items'][0]['op'], 'revoke')
        self.app.post('/api/mode', dict(mode='live'))
        self.app.sources.mode(True)
        self.assertEqual(self.board()['rev'], 0)
        self.error(409, 'preview', data)
        self.authorize()
        self.error(400, 'preview', data | envelope(self.board()))
        self.assertNotIn('sample', self.board()['channels'][0])

    def test_ticket_requires_existing_link_preserves_delivery_and_local_state(self):
        order = self.new_order()
        self.authorize('ticket')
        row = dict(order_id=order['id'], round=1, key='OPS-42', asset_id=order['baseline']['asset_id'],
                   observed=self.at, state='succeeded')
        self.assertEqual(self.run_batch(ingest(self.board(), [row], 'ticket'))['stats']['isolated'], 1)
        request = self.link(order)
        for bad in (dict(round=2), dict(asset_id='synthetic-192.0.2.20'), dict(order_id='a'*32),
                    dict(state='closed'), dict(version='192.0.2.1'), dict(observed=self.at-864000)):
            preview = self.post('preview', ingest(self.board(), [dict(row, **bad)], 'ticket'))
            self.assertEqual(preview['stats']['isolated'], 1, bad)
        self.run_batch(ingest(self.board(), [row], 'ticket'))
        self.assertEqual(self.app.get('/api/tickets')['items'][0]['receipt']['state'], 'succeeded')
        self.assertEqual(self.app.get('/api/repairs')['items'][0]['state'], 'assigned')
        self.assertFalse(self.page()['items'])
        self.at += 10
        data = ingest(self.board(), [dict(row, observed=self.at)], 'ticket')
        preview = self.post('preview', data)
        self.app.post('/api/tickets/export', dict(request, rev=2))
        self.error(409, 'commit', dict(data, digest=preview['digest'], confirm=True))
        self.assertIn('在途', self.run_batch(data)['rows'][0]['note'])
        self.assertTrue(self.app.get('/api/tickets')['items'][0]['delivery']['valid'])

    def test_retest_comparison_and_no_auto_close(self):
        order = self.new_order(True)
        self.authorize('retest')
        row = self.board()['channels'][2]['sample']['records'][0]
        for bad in (dict(component='another'), dict(cve='OTHER'), dict(round=2),
                    dict(observed=order['performed']), dict(result='closed')):
            p = self.post('preview', ingest(self.board(), [dict(row, **bad)], 'retest'))
            self.assertEqual(p['stats']['isolated'], 1, bad)
        failed = dict(row, result='affected', key='QA-1')
        self.assertEqual(self.run_batch(ingest(self.board(), [failed], 'retest'))['rows'][0]['verdict'], 'failed')
        self.at += 1
        older = self.run_batch(ingest(self.board(), [dict(row, key='QA-OLD')], 'retest'))
        self.assertEqual(older['stats']['isolated'], 1)
        data = ingest(self.board(), [dict(row, observed=self.at)], 'retest')
        before = self.app.get('/api/repairs')['items'][0]
        self.assertEqual(before['state'], 'failed')
        plan = self.run_batch(data)
        self.assertEqual(plan['rows'][0]['verdict'], 'verified')
        current = self.app.post('/api/repairs/detail', dict(scope=SCOPE, id=order['id']))
        self.assertEqual(current['verification']['digest'], plan['rows'][0]['proof'])
        self.assertEqual(current['verification']['evidence']['reference'], row['key'])
        self.assertEqual((current['state'], current['closed']), ('verified', 0))
        self.assertEqual(self.app.vulns.store.get(SCOPE, order['vid'])['status'], 'reviewing')
        self.assertEqual(self.run_batch(data | envelope(self.board()))['stats']['duplicate'], 1)

    def test_manual_snapshot_replacement_never_overwrites_newer_ownership(self):
        self.authorize()
        self.run_batch(ingest(self.board(), [ci(self.at-20)]))
        current = self.app.get('/api/ownership')
        change = dict(current['rows'][0], person_id='E77', person_name='林远')
        row = {k: change[k] for k in feeds.ownership.FIELDS}
        data = dict(scope=SCOPE, workspace=current['workspace'], rev=current['rev'], version=current['version']+1,
                    content=json.dumps([row]), mapping={k: k for k in row})
        plan = self.app.post('/api/ownership/preview', data)
        self.app.post('/api/ownership/import', dict(data, digest=plan['digest'], confirm=True))
        previous = self.app.get('/api/ownership')
        result = self.run_batch(ingest(self.board(), [ci(self.at, person_id='E02')]))
        self.assertEqual(result['stats']['isolated'], 1)
        self.assertEqual(self.app.get('/api/ownership'), previous)
        self.assertEqual(self.board()['channels'][0]['watermark'], self.at-20)

    def test_conflicting_retests_and_distinct_sources(self):
        order = self.new_order(True)
        self.authorize('retest')
        self.error(400, 'preview', grant(self.board(), 'ticket', 'LAB'))
        row = self.board()['channels'][2]['sample']['records'][0]
        contrary = dict(row, key='QA-CONFLICT', result='affected')
        plan = self.run_batch(ingest(self.board(), [row, contrary], 'retest'))
        self.assertEqual(plan['stats']['isolated'], 2)
        self.assertIsNone(plan['watermark'])
        current = self.app.post('/api/repairs/detail', dict(scope=SCOPE, id=order['id']))
        self.assertEqual(current['state'], 'submitted')
        self.assertIsNone(current['verification'])
        self.assertEqual(self.page()['total'], 2)

    def test_partial_failure_idempotence_and_ticket_history(self):
        order = self.new_order()
        self.link(order)
        self.authorize('ticket')
        self.at += 60
        row = dict(order_id=order['id'], round=1, key='OPS-42', asset_id=order['baseline']['asset_id'],
                   observed=self.at, state='succeeded')
        wrong = dict(row, order_id='a'*32, key='OPS-43')
        self.run_batch(ingest(self.board(), [row, wrong], 'ticket'))
        repeat = self.run_batch(ingest(self.board(), [row, wrong], 'ticket'))
        self.assertFalse(repeat['changed'])
        early = dict(row, state='pending', observed=self.at-20)
        plan = self.run_batch(ingest(self.board(), [early], 'ticket'))
        self.assertEqual(plan['stats']['historical'], 1)
        self.assertEqual(plan['watermark'], self.at)
        receipt = self.app.get('/api/tickets')['items'][0]['receipt']
        self.assertEqual((receipt['state'], receipt['observed']), ('succeeded', self.at))

    def test_revocation_after_projection_rolls_back_both_records(self):
        order = self.new_order(True)
        self.authorize('retest')
        data = ingest(self.board(), self.board()['channels'][2]['sample']['records'], 'retest')
        plan = self.post('preview', data)
        with patch.object(self.app.feeds, '_recheck', side_effect=AppError('权限已撤销', 403)):
            self.error(403, 'commit', dict(data, digest=plan['digest'], confirm=True))
        self.assertEqual(self.board()['rev'], 1)
        self.assertEqual(self.app.post('/api/repairs/detail', dict(scope=SCOPE, id=order['id']))['rev'], order['rev'])

    def test_team_auditor_private_history_and_grant_generation(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://synthetic.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        self.app = setup(team.workspace('alice'))
        self.authorize()
        bob = setup(team.workspace('bob'))
        self.assertEqual(bob.get('/api/feeds')['rev'], 0)
        request = ingest(self.board(), [ci(self.at)])
        with team.identity.connect(True) as db:
            db.execute("INSERT INTO members VALUES('alice','[\"auditor\"]','',1)")
        self.assertFalse(self.board()['can_manage'])
        self.assertEqual(self.page('audit')['total'], 1)
        self.error(403, 'preview', request)
        with team.identity.connect(True) as db:
            db.execute("UPDATE members SET roles='[]',rev=2 WHERE name='alice'")
        self.assertEqual(self.board()['channels'][0]['state'], 'expired')
        self.error(403, 'preview', request | envelope(self.board()))
        self.authorize()
        self.assertEqual(self.run_batch(request | envelope(self.board()))['stats']['applied'], 1)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresFeeds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_tenant_and_account_isolation(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        east, south, bob = f.login('alice', f.east), f.login('alice', f.south), f.login('bob', f.east)
        for session in (east, south, bob):
            f.call('/api/mode', session, dict(mode='demo'))
        f.call('/api/vulns/demo', east, dict(scope=SCOPE, confirm=True))

        def board():
            return f.call('/api/feeds', east)[1]

        def apply(data):
            preview = f.call('/api/feeds/preview', east, data)[1]
            return f.call('/api/feeds/commit', east, dict(data, digest=preview['digest'], confirm=True))[1]

        apply(grant(board()))
        request = ingest(board(), [ci(int(time.time()))])
        self.assertEqual(apply(request)['stats']['applied'], 1)
        self.assertEqual(len(f.call('/api/ownership', east)[1]['rows']), 1)
        row = next(r for r in f.call('/api/vulns', east)[1]['items']
                   if r['asset_id'].endswith('.10') and r['fixed_version'])
        order = f.call('/api/repairs/create', east, dict(scope=SCOPE, vid=row['id'], rev=row['rev'],
                       assignee='alice', goal='核对演练任务'))[1]
        t = f.call('/api/tickets', east)[1]
        f.call('/api/tickets/link', east, dict(scope=SCOPE, actor='alice', workspace=t['workspace'], rev=0,
               id=order['id'], order_rev=order['rev'], confirm=True, ref='OPS-42', task='review',
               binding=None, binding_rev=None))
        apply(grant(board(), 'ticket', 'tracker'))
        ticket = board()['channels'][1]['sample']['records']
        self.assertEqual(apply(ingest(board(), ticket, 'ticket', 'tracker'))['stats']['applied'], 1)
        self.assertEqual(f.call('/api/tickets', east)[1]['items'][0]['receipt']['state'], 'running')
        job = next(j for j in f.call('/api/desk', east)[1]['jobs'] if j['id'] == order['job'])
        f.call('/api/desk/act', east, dict(scope=SCOPE, id=job['id'], action='submit', revision=job['rev'],
               performed=int(time.time())-60, note='演练办理完成'))
        details = dict(scope=SCOPE, id=order['id'])
        self.assertEqual(f.call('/api/repairs/detail', east, details)[1]['state'], 'submitted')
        apply(grant(board(), 'retest', 'review'))
        report = board()['channels'][2]['sample']['records']
        self.assertEqual(apply(ingest(board(), report, 'retest', 'review'))['stats']['applied'], 1)
        self.assertEqual(f.call('/api/repairs/detail', east, details)[1]['state'], 'verified')
        for other in (south, bob):
            f.call('/api/feeds/preview', other, request, status=403)
            self.assertEqual(f.call('/api/feeds', other)[1]['rev'], 0)
            self.assertFalse(f.call('/api/ownership', other)[1]['rows'])
