"""Exercise scoped receipts and deliberate human decisions through the public facade."""
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
import unittest

import test_postgres
from test_integration_flow import binding
from tracelens.demo import DEMO_SOURCE
from tracelens.storage import Storage
from tracelens.server import Application
from tracelens.tdp import AppError


def start_args(ids, digest):
    return dict(scope=DEMO_SOURCE, ids=ids, digest=digest, confirm=True, name='报表组件窗口',
                batch_size=2, rollback='业务异常时停止后续批次并核实原变更', acceptance='业务方确认健康且已有独立回执')


def order_args(row, assignee):
    return dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'], assignee=assignee, minutes=60,
                goal='报表服务核对')


class ChangeFlow(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.clock = patch('time.time', return_value=int(time.time()))
        self.now = self.clock.start()
        self.addCleanup(self.clock.stop)
        self.app = Application(Storage(root.name))
        self.app.post('/api/mode', {'mode': 'demo'})
        self.app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
        self.links = {}
        for row in self.app.get('/api/vulns')['items']:
            if row['cve'] == 'CVE-2099-0001':
                order = self.app.post('/api/repairs/create', order_args(row, 'local'))
                args = binding(order, 'patch')
                args['ref'] = 'PATCH-'+str(len(self.links)+1)
                self.links[order['id']] = self.app.post('/api/integrations/bind', args)
        self.ids = list(self.links)
        self.assertEqual(len(self.ids), 2)
        self.now.return_value += 60

    def post(self, action, **args):
        return self.app.post('/api/changes/'+action, dict(scope=DEMO_SOURCE, **args))

    def start(self):
        plan = self.post('preview', ids=self.ids)
        self.assertEqual(set(plan['eligible']), set(self.ids))
        return self.app.post('/api/changes/create', start_args(self.ids, plan['digest']))

    def report(self, run, state):
        self.now.return_value += 60
        wave = next(w for w in run['waves'] if w['state'] not in ('passed', 'waiting'))
        item = self.links[wave['orders'][0]]
        args = dict(scope=DEMO_SOURCE, id=item['id'], rev=item['rev'], confirm=True,
                    payload=dict(ref=item['ref'], state=state, observed=self.now.return_value, version='2.4.3'))
        self.app.post('/api/integrations/sync', args)
        self.now.return_value += 60
        return self.post('review', id=run['id'], rev=run['rev'], confirm=True, health='ok', note='人工核对业务状态')

    def test_success_is_separate_from_closing_orders(self):
        first = self.start()
        self.assertFalse(self.post("preview", ids=self.ids)["eligible"])
        with self.assertRaises(AppError):
            self.app.post('/api/changes/create', start_args(self.ids, first['plan']['digest']))
        current = self.report(first, 'succeeded')
        self.assertEqual(current['waves'][0]['state'], 'passed')
        with self.assertRaises(AppError):
            self.post('review', id=first['id'], rev=first['rev'], health='ok', note='旧版', confirm=True)
        done = self.report(current, 'succeeded')
        self.assertEqual(done['state'], 'completed')
        self.assertEqual(self.app.get('/api/changes')['metrics']['completed'], 1)
        self.assertTrue(all(o['state']=='assigned' for o in self.app.get('/api/repairs')['items']))
        exported = self.post('export', id=done['id'], rev=done['rev'])['markdown']
        for value in ('192.0.2.', 'PATCH-1', done['name'], done['id']):
            self.assertNotIn(value, exported)

    def test_cached_success_cannot_release_a_pilot(self):
        run = self.start()
        held = self.post('review', id=run['id'], rev=run['rev'], confirm=True, health='ok', note='核对旧回执')
        self.assertEqual(held['state'], 'paused')
        self.assertEqual(held['waves'][0]['state'], 'held')
        self.assertEqual(held['waves'][1]['state'], 'waiting')
        with self.assertRaises(AppError):
            self.post('review', id=run['id'], rev=held['rev'], confirm=True, health='ok', note='不能跳过补证')

    def test_recheck_previous_wave_before_completing(self):
        first = self.start()
        current = self.report(first, 'succeeded')
        old = next(i for i in self.app.get('/api/integrations')['items']
                   if i['order_id'] == current['waves'][0]['orders'][0])
        self.now.return_value += 120
        self.app.post('/api/integrations/sync', dict(scope=DEMO_SOURCE, id=old['id'], rev=old['rev'],
                      confirm=True, payload=dict(ref=old['ref'], state='failed',
                                                observed=self.now.return_value, version='2.4.3')))
        with self.assertRaises(AppError):
            self.report(current, 'succeeded')
        latest = self.app.get('/api/changes')['runs'][0]
        self.assertNotEqual(latest['state'], 'completed')

    def test_rollback_never_advances_or_changes_the_source(self):
        run = self.report(self.start(), 'failed')
        self.assertEqual(run['state'], 'rollback')
        self.assertEqual(run['waves'][1]['state'], 'waiting')
        run = self.post('revert', id=run['id'], rev=run['rev'], confirm=True, reference='CHANGE-42', note='已核实回退凭据')
        self.assertEqual(run['state'], 'reverted')
        self.assertEqual(self.app.get('/api/changes')['metrics']['reverted'], 1)


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresChangeFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def test_isolated(self):
        f = test_postgres.PostgresTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner, peer, other = f.login('alice', f.east), f.login('bob', f.east), f.login('alice', f.south)
        for session in (owner, peer, other):
            f.call('/api/mode', session, dict(mode='demo'))
        f.call('/api/vulns/demo', owner, dict(scope=DEMO_SOURCE, confirm=True))
        row = next(r for r in f.call('/api/vulns', owner)[1]['items'] if r['cve']=='CVE-2099-0001')
        order = f.call('/api/repairs/create', owner, order_args(row,'alice'))[1]
        f.call('/api/integrations/bind', owner, binding(order, 'patch'))
        ids = [order['id']]
        plan = f.call('/api/changes/preview', owner, dict(scope=DEMO_SOURCE, ids=ids))[1]
        f.call('/api/changes/create', owner, start_args(ids, plan['digest']))
        self.assertEqual(len(f.call('/api/changes', owner)[1]['runs']), 1)
        for session in (other, peer):
            self.assertFalse(f.call('/api/changes', session)[1]['runs'])
        f.call('/api/changes/preview', peer, dict(scope=DEMO_SOURCE, ids=ids), status=403)
