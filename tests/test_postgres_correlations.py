"""Team authorization and row isolation in the opt-in, disposable PostgreSQL fixture."""
import json
import unittest
from unittest.mock import patch

import test_postgres
from test_correlations_flow import API, candidate, decision
from tracelens.demo import DEMO_SOURCE
from tracelens.tdp import AppError


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresCorrelations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        guard = patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call'))
        calls = guard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(calls.assert_not_called)
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.owner = self.f.login('alice', self.f.east)

    def board(self, session):
        return self.f.call(API, session)[1]

    def grant(self, profile, role='analyst'):
        members = self.f.call('/api/identity', self.owner)[1]['members']
        bob = next(m for m in members if m['name'] == 'bob')
        self.f.call('/api/identity/member', self.owner, dict(member='bob', roles=[role], unit='SOC',
                    profile=profile, rev=bob['rev'], revision=bob['revision']))
        return self.f.login('bob', self.f.east)

    def test_split_permissions_and_revocation(self):
        f = self.f
        f.call(API, f.login('ops', ''), status=403)
        viewer = f.login('bob', f.east)
        f.call('/api/mode', viewer, dict(mode='demo'))
        board = self.board(viewer)
        self.assertTrue(board['team'] and board['demo'])
        self.assertFalse(board['can_manage'] or board['can_export'])
        item = candidate(board)
        review = decision(board, item, '只读账号不可复核')
        scope = dict(scope=DEMO_SOURCE)
        forged = dict(HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.south)
        for action in ('confirm', 'dismiss', 'reopen'):
            f.call(API + '/' + action, viewer, review, status=403, **forged)
        f.call(API + '/export', viewer, scope, status=403, **forged)

        edit = f.call('/api/identity/profile', self.owner, dict(label='合成关联复核', caps=['investigate']))[1]
        export = f.call('/api/identity/profile', self.owner, dict(label='合成关联摘要', caps=['export']))[1]
        editor = self.grant(edit['id'])
        f.call(API, viewer, status=401)
        current = self.board(editor)
        self.assertTrue(current['can_manage'])
        self.assertFalse(current['can_export'])
        f.call(API + '/export', editor, scope, status=403)
        request = decision(current, candidate(current), '仅乙账号可见的关联复核意见')
        done = f.call(API + '/confirm', editor, request)[1]
        self.assertEqual((done['state'], done['history'][0]['actor']), ('confirmed', 'bob'))
        reopen = decision(current, done, '权限变更前的表单')
        workspace = f.a.team.workspace('bob')

        reporter = self.grant(export['id'])
        f.call(API + '/reopen', editor, reopen, status=401)
        f.call(API + '/reopen', reporter, reopen, status=403, **forged)
        with self.assertRaises(AppError) as denied:
            workspace.post(API + '/reopen', reopen)
        self.assertEqual(denied.exception.status, 403)
        view = self.board(reporter)
        self.assertTrue(view['can_export'])
        self.assertFalse(view['can_manage'])
        report = f.call(API + '/export', reporter, scope)[1]['markdown']
        self.assertTrue(report.strip())
        for value in (done['asset_id'], done['indicator'], request['note']):
            self.assertNotIn(value, report)

        auditor = self.grant('operator', 'auditor')
        f.call(API + '/export', reporter, scope, status=401)
        f.call(API + '/export', auditor, scope, status=403)
        f.call(API + '/reopen', auditor, reopen, status=403)
        self.assertIn(done, self.board(auditor)['items'])

    def test_private_incident_revision_invalidates_only_its_own_review(self):
        f = self.f
        peer = self.grant('operator')
        other = f.login('alice', f.south)
        for session in (self.owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        now = f.a.team.workspace('alice').demo_anchor
        ip = '192.0.2.10'
        f.call('/api/investigate', self.owner, dict(ip=ip, time_from=now-86400, time_to=now))
        incidents = f.call('/api/incidents', self.owner)[1]['items']
        dns = dict(client_ip=ip, device_id='synthetic-' + ip, domain='login-demo.example.com', time=now-7205)
        f.call('/api/telemetry/import', self.owner, dict(scope=DEMO_SOURCE, source='onedns', format='json',
                                                        data=json.dumps([dns]), confirm=True))
        board = self.board(self.owner)
        item, = board['items']
        self.assertCountEqual(item['platforms'], ('tdp', 'onedns'))
        eid, = [r['source_id'] for r in item['timeline'] if r['platform'] == 'tdp']
        event, = [e for e in incidents if e['id'] == eid]
        saved = f.call(API + '/confirm', self.owner, decision(board, item, '东区已核对原事件'))[1]
        reopen = decision(board, saved, '先前页面的复核申请')
        for session in (peer, other):
            personal = self.board(session)
            for value in (eid, dns['domain'], saved['id'], saved['history'][0]['note']):
                self.assertNotIn(value, str(personal))
            f.call(API + '/reopen', session, reopen, status=404)
        f.call('/api/incidents/review', self.owner, dict(scope=DEMO_SOURCE, id=eid, rev=event['rev'],
                                                        state='working', note='更新合成事件研判'))
        f.call(API + '/reopen', self.owner, reopen, status=409)
        stale, = self.board(self.owner)['items']
        self.assertEqual((stale['state'], stale['history']), ('stale', saved['history']))
        self.assertNotEqual(stale['basis'], saved['basis'])

    def test_private_decisions_for_same_evidence_across_accounts_and_tenants(self):
        f = self.f
        peer = self.grant('operator')
        other = f.login('alice', f.south)
        for session in (self.owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))

        def rows(tenant, actor):
            # No WHERE clause. PostgreSQL itself must enforce both boundaries.
            with f.db.connect(tenant, actor) as tx:
                return tx.db.execute('SELECT scope,id FROM inc_correlation_reviews').fetchall()

        board = self.board(self.owner)
        self.assertTrue(board['can_manage'] and board['can_export'])
        request = decision(board, candidate(board), '东区甲账号确认关联')
        done = f.call(API + '/confirm', self.owner, request)[1]
        f.call(API + '/confirm', self.owner, request, status=409)
        self.assertEqual(rows(f.east, 'alice'), [(DEMO_SOURCE, done['id'])])
        saved = []
        for session, tenant, actor, note in ((peer, f.east, 'bob', '东区乙账号排除关联'),
                                              (other, f.south, 'alice', '南区甲账号排除关联')):
            self.assertEqual(rows(tenant, actor), [])
            personal = self.board(session)
            self.assertEqual((personal['actor'], personal['scope'], personal['metrics']['confirmed']),
                             (actor, DEMO_SOURCE, 0))
            self.assertNotIn(request['note'], str(personal))
            item = next(r for r in personal['items'] if not r['conflict'] and
                        (r['asset_id'], r['indicator']) == (done['asset_id'], done['indicator']))
            self.assertEqual((item['state'], item['rev'], item['history']), ('pending', 0, []))
            # The revision and ID match this workspace, but the basis came from another one.
            self.assertNotEqual(item['basis'], done['basis'])
            f.call(API + '/confirm', session, dict(request, id=item['id']), status=409)
            self.assertEqual(rows(tenant, actor), [])
            result = f.call(API + '/dismiss', session, decision(personal, item, note))[1]
            self.assertEqual((result['state'], result['rev']), ('dismissed', 1))
            self.assertEqual(rows(tenant, actor), [(DEMO_SOURCE, item['id'])])
            saved.append((session, result))
        for session, item in [*saved, (self.owner, done)]:
            current = self.board(session)
            self.assertIn(item, current['items'])
            self.assertEqual(len(item['history']), 1)
