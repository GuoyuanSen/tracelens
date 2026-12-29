"""Exercise all six adapters through the application with only synthetic data."""
import json
import tempfile
import time
import unittest
from unittest.mock import patch

import test_postgres
from test_repairs import setup_app, create, load
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError

REFS = dict(jira='OPS-42', servicenow='a'*32, gitlab='42', jenkins='42', webhook='EV-42', patch='PATCH-42')


def binding(order, kind):
    return dict(scope=DEMO_SOURCE, profile='demo-'+kind, ref=REFS[kind], order_id=order['id'],
                automatic=False, confirm=True)


class IntegrationFlow(unittest.TestCase):
    def test_receipts_are_not_closure_evidence(self):
        # The response includes live SLA counters. Compare both complete snapshots
        # at the same instant even when a slow CI runner crosses a second boundary.
        clock = patch('time.time', return_value=int(time.time()))
        clock.start()
        self.addCleanup(clock.stop)
        with tempfile.TemporaryDirectory() as root, patch('tracelens.integration_registry.get_json',
                                                           side_effect=AssertionError('unexpected network')) as net:
            app = setup_app(Application(Storage(root)))
            order = create(app, load(app))
            before = app.get('/api/repairs')['items']
            for kind in REFS:
                result = app.post('/api/integrations/bind', binding(order, kind))
                self.assertEqual(result['kind'], kind)
                self.assertTrue(result['history'])
            self.assertEqual(app.get('/api/repairs')['items'], before)
            view = app.get('/api/integrations')
            self.assertEqual({i['kind'] for i in view['items']}, set(REFS))
            text = json.dumps(view)
            self.assertNotIn('Authorization', text)
            self.assertNotIn('headers', text)
            net.assert_not_called()
            first = view['items'][0]
            key = dict(scope=DEMO_SOURCE, id=first['id'], rev=first['rev'], confirm=True)
            with self.assertRaises(AppError):
                app.post('/api/integrations/sync', dict(key, scope='other'))
            self.assertEqual(len(app.get('/api/integrations')['items']), 6)


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresIntegrationFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def test_personal_bindings(self):
        f = test_postgres.PostgresTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner = f.login('alice', f.east)
        other, peer = f.login('alice', f.south), f.login('bob', f.east)
        for session in (owner, other, peer):
            f.call('/api/mode', session, dict(mode='demo'))
        f.call('/api/vulns/demo', owner, dict(scope=DEMO_SOURCE, confirm=True))
        row = next(r for r in f.call('/api/vulns', owner)[1]['items'] if r['cve']=='CVE-2099-0003')
        order = f.call('/api/repairs/create', owner, dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                       assignee='alice', goal='组件变更', minutes=60))[1]
        payload = binding(order, 'jira')
        item = f.call('/api/integrations/bind', owner, payload)[1]
        self.assertEqual(item['order_id'], order['id'])
        for session in (other, peer):
            self.assertFalse(f.call('/api/integrations', session)[1]['items'])
        f.call('/api/integrations/bind', peer, payload, status=403)
        self.assertEqual(len(f.call('/api/integrations', owner)[1]['items']), 1)
