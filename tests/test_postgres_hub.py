"""Team hub acceptance through the disposable PostgreSQL and WSGI fixture."""
import unittest
from unittest.mock import patch

import test_postgres
from tracelens.demo import DEMO_SOURCE

API = '/api/hub'
SEED = dict(scope=DEMO_SOURCE, confirm=True)


def metric(board, route):
    row, = [item for item in board['sections'] if item['route'] == route]
    return row['value'], row['state']


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresHub(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            guard = patch(target, side_effect=AssertionError('unexpected outbound call'))
            outbound = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(outbound.assert_not_called)
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.owner = self.demo('alice', self.f.east)

    def demo(self, actor, tenant):
        session = self.f.login(actor, tenant)
        self.f.call('/api/mode', session, dict(mode='demo'))
        return session

    def board(self, session, actor, **fields):
        data = self.f.call(API, session, **fields)[1]
        self.assertEqual((data['actor'], data['team'], data['scope'], data['demo']),
                         (actor, True, DEMO_SOURCE, True))
        self.assertGreater(data.pop('now'), 0)
        self.assertTrue(data['sections'])
        for marker in (self.f.east, self.f.south, session[1], str(self.f.root), '192.0.2.',
                       'CVE-2099-', '周宁', '财务报表服务', 'vendor.example.org'):
            self.assertNotIn(marker, str(data))
        return data

    def ledger(self, tenant, actor):
        # Omit WHERE deliberately. PostgreSQL must bind both tenant and account.
        with self.f.db.connect(tenant, actor) as tx:
            return tx.db.execute('SELECT id, doc FROM inc_vulns ORDER BY id').fetchall()

    def test_same_scope_private_by_account_and_tenant(self):
        f = self.f
        reader = self.demo('bob', f.east)
        other = self.demo('alice', f.south)
        self.assertEqual(f.a.team.identity.capabilities('bob'), [])
        before = self.board(self.owner, 'alice')
        empty_reader = self.board(reader, 'bob')
        empty_other = self.board(other, 'alice')

        self.assertEqual(f.call('/api/vulns/demo', self.owner, SEED)[1]['created'], 6)
        rows = self.ledger(f.east, 'alice')
        self.assertEqual(len(rows), 6)
        populated = self.board(self.owner, 'alice', HTTP_TRACELENSUSER='bob', HTTP_X_TRACELENS_TENANT=f.south)
        self.assertEqual(metric(before, 'vulns'), (None, 'unknown'))
        self.assertEqual(metric(populated, 'vulns'), (6, 'attention'))
        self.assertEqual([(a['route'], a['count']) for a in populated['actions']], [('vulns', 6)])
        f.call(API, self.owner, SEED, status=404)
        for key, _ in rows:
            self.assertNotIn(key, str(populated))

        forged = dict(HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.east)
        for session, tenant, actor, baseline in ((reader, f.east, 'bob', empty_reader),
                                                 (other, f.south, 'alice', empty_other)):
            with self.subTest(tenant=tenant, actor=actor):
                self.assertEqual(self.ledger(tenant, actor), [])
                self.assertEqual(self.board(session, actor, **forged), baseline)
                f.call('/api/vulns/detail', session, dict(scope=DEMO_SOURCE, id=rows[0][0]), status=404, **forged)
        f.call('/api/vulns/demo', reader, SEED, status=403, **forged)

        # Reverse the direction with a different kind of workload for the same login.
        self.assertEqual(f.call('/api/cloud/demo', other, SEED)[1]['created'], 5)
        south = self.board(other, 'alice')
        self.assertEqual(metric(south, 'cloud'), (5, 'attention'))
        self.assertEqual(metric(south, 'vulns'), (None, 'unknown'))
        self.assertEqual(metric(populated, 'cloud'), (None, 'unknown'))
        self.assertEqual(self.board(reader, 'bob'), empty_reader)
        self.assertEqual(self.board(self.owner, 'alice'), populated)
        self.assertEqual(self.ledger(f.east, 'alice'), rows)

    def test_revoked_session_cannot_reuse_investigator_access(self):
        f = self.f
        f.call(API, f.login('ops', ''), status=403)

        def grant(profile):
            members = f.call('/api/identity', self.owner)[1]['members']
            bob = next(member for member in members if member['name'] == 'bob')
            f.call('/api/identity/member', self.owner, dict(member='bob', roles=['analyst'], unit='SOC',
                   profile=profile, rev=bob['rev'], revision=bob['revision']))
            return f.login('bob', f.east)

        writer = grant('operator')
        f.call('/api/mode', writer, dict(mode='demo'))
        baseline = self.board(self.owner, 'alice')
        f.call('/api/vulns/demo', writer, SEED)
        rows = self.ledger(f.east, 'bob')
        self.assertEqual(len(rows), 6)
        self.assertTrue(self.board(writer, 'bob')['actions'])
        reader = grant('read')
        f.call(API, writer, status=401)
        f.call(API, (reader[0], writer[1]), status=403)
        readonly = self.board(reader, 'bob')
        self.assertEqual(metric(readonly, 'vulns'), (6, 'attention'))
        self.assertEqual(readonly['actions'], [])
        f.call('/api/vulns/demo', reader, SEED, status=403)
        self.assertEqual(self.ledger(f.east, 'bob'), rows)
        self.assertEqual(self.board(self.owner, 'alice'), baseline)

    def test_source_and_tenant_switch_discard_old_context(self):
        f = self.f
        f.call('/api/vulns/demo', self.owner, SEED)
        original = self.board(self.owner, 'alice')
        f.call('/api/mode', self.owner, dict(mode='live'))
        live = f.call(API, self.owner)[1]
        self.assertFalse(live['demo'])
        self.assertNotEqual(live['scope'], DEMO_SOURCE)
        self.assertEqual(metric(original, 'vulns'), (6, 'attention'))
        self.assertEqual(metric(live, 'vulns'), (None, 'unknown'))
        self.assertEqual(live['actions'], [])
        f.call('/api/mode', self.owner, dict(mode='demo'))
        self.assertEqual(self.board(self.owner, 'alice'), original)
        headers, _ = f.call('/api/tenants/switch', self.owner, dict(slug=f.south))
        f.call(API, self.owner, status=401)
        cookie = headers['Set-Cookie'].split(';')[0]
        boot = f.call('/api/bootstrap', (cookie, ''))[1]
        self.assertEqual(boot['tenant'], f.south)
        session = (cookie, boot['token'])
        f.call('/api/mode', session, dict(mode='demo'))
        self.assertEqual(metric(self.board(session, 'alice'), 'vulns'), (None, 'unknown'))
        self.assertEqual(self.ledger(f.south, 'alice'), [])
