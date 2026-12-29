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
