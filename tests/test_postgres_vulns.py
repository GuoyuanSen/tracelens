"""Opt-in PostgreSQL checks using the disposable Team tenant fixture."""
import unittest

import test_postgres
from test_incidents import TARGET, alert
from tracelens.demo import DEMO_SOURCE
from tracelens.investigation import analyze
from tracelens.vuln_links import correlate


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresVulnLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        self.fixture = test_postgres.PostgresTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def test_same_asset_scope_and_alert_id_across_accounts_and_tenants(self):
        f = self.fixture
        apps = [f.a.team.workspace('alice'), f.a.team.workspace('bob'), f.b.team.workspace('alice')]
        row = dict(id='1' * 32, asset_id='endpoint-a', node='edge', ip=TARGET)

        def events(app):
            return correlate(app, DEMO_SOURCE, [row])[row['id']]['events']

        expected = []
        for app in apps:
            app.post('/api/mode', dict(mode='demo'))
            self.assertEqual(events(app), [])
            app.storage.create(TARGET, DEMO_SOURCE, analyze(TARGET, 1, 200, dict(data=[alert()], total=1)))
            expected.append(app.get('/api/incidents')['items'][0]['id'])
        self.assertEqual(len(set(expected)), 3)
        for app, key in zip(apps, expected):
            self.assertEqual([e['id'] for e in events(app)], [key])

        # The invited member is read-only. Forged tenant headers cannot confer
        # the other workspace's grants; reject before calling the application.
        bob = f.login('bob', f.east)
        for action in ('import', 'update', 'export', 'sync', 'preview_model', 'ai'):
            f.call('/api/vulns/' + action, bob, dict(scope=DEMO_SOURCE), status=403,
                   HTTP_X_TRACELENS_TENANT=f.south, HTTP_TRACELENSUSER='alice')

    def test_separate_finding_history_and_feed_by_tenant_and_account(self):
        f = self.fixture
        alice = f.login('alice', f.east)
        bob = f.login('bob', f.east)
        south = f.login('alice', f.south)
        for session in (alice, bob, south):
            f.call('/api/mode', session, dict(mode='demo'))
        f.call('/api/vulns/demo', alice, dict(scope=DEMO_SOURCE, confirm=True))
        findings = f.call('/api/vulns', alice)[1]['items']
        self.assertEqual(len(findings), 6)
        v = next(row for row in findings if row['intel'].get('kev'))
        args = dict(scope=DEMO_SOURCE, id=v['id'])
        revisions = {row['id']: row['rev'] for row in findings}
        result = f.call('/api/vulns/batch', alice, dict(scope=DEMO_SOURCE, ids=list(revisions), revs=revisions))[1]
        self.assertEqual(len(result['items']), len(findings))
        self.assertIn('batch', [e['action'] for e in f.call('/api/vulns/detail', alice, args)[1]['history']])
        f.call('/api/vulns/update', alice, dict(args, rev=v['rev'], owner='owner-east'))
        for session in (bob, south):
            self.assertEqual(f.call('/api/vulns', session)[1]['items'], [])
            f.call('/api/vulns/detail', session, args, status=404)
        f.call('/api/vulns/demo', south, dict(scope=DEMO_SOURCE, confirm=True))
        other = f.call('/api/vulns/detail', south, args)[1]
        self.assertNotEqual(other['item']['owner'], 'owner-east')
        self.assertNotIn('owner-east', str(other['history']))
        self.assertEqual(f.call('/api/vulns/detail', alice, args)[1]['item']['owner'], 'owner-east')
        with f.a.team.workspace('bob').storage.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM inc_vuln_feed').fetchone()[0], 0)
