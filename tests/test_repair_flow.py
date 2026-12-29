"""Integration coverage for private remediation and shared task boundaries."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


class RepairFlow(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.app = Application(Storage(self.root))
        self.app.post('/api/mode', {'mode':'demo'})
        self.app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
        self.row = next(row for row in self.app.get('/api/vulns')['items']
                        if row['fixed_version'] and row['ip']=='192.0.2.10')

    def action(self, name, **fields):
        return self.app.post('/api/repairs/'+name, dict(scope=DEMO_SOURCE, **fields))

    def create(self):
        return self.action('create', vid=self.row['id'], rev=self.row['rev'],
                           assignee='local', goal='演练变更单 CHG-011')

    def test_permissions_and_reporting_boundaries(self):
        self.assertFalse(permissions('/api/repairs', 'GET', {}))
        self.assertFalse(permissions('/api/repairs/detail', 'POST', {}))
        for action in ('create','cancel','move','verify','return','close'):
            self.assertEqual(permissions('/api/repairs/'+action,'POST',{}), {'investigate'})
        for method, path in [('GET','/api/repairs/verify'), ('POST','/api/repairs/force')]:
            with self.assertRaises(AppError):
                permissions(path, method, {})
        order = self.create()
        record = dict(scope=DEMO_SOURCE, id=self.row['id'])
        current = self.app.post('/api/vulns/detail',record)['item']
        self.assertEqual(current['repair_id'],order['id'])
        self.assertEqual(current['status'],'reviewing')
        for change in [dict(status='resolved'),dict(owner='other')]:
            with self.assertRaises(AppError) as blocked:
                self.app.post('/api/vulns/update',dict(record,rev=current['rev'],note='不得绕开工单',**change))
            self.assertEqual(blocked.exception.status,409)
        self.app.post('/api/vulns/update',dict(record,rev=current['rev'],favorite=True))
        self.assertFalse(self.action('detail',id=order['id'])['stale'])
        self.app.post('/api/mode', {'mode':'live'})
        self.assertFalse(self.app.get('/api/repairs')['items'])
        with self.assertRaises(AppError):
            self.action('detail',id=order['id'])
        self.app.post('/api/mode', {'mode':'demo'})
        cancelled = self.action('cancel',id=order['id'],rev=order['rev'],note='撤销演练')
        self.assertEqual(cancelled['state'],'cancelled')
        self.assertFalse(self.app.post('/api/vulns/detail',record)['item']['repair_id'])
        self.assertIsNone(self.app.get('/api/repairs')['stats']['rate'])

    def test_duplicate_creation_and_stale_receipts(self):
        def create_one(_):
            try:
                return self.create()
            except AppError as exc:
                self.assertEqual(exc.status,409)
        with ThreadPoolExecutor(2) as pool:
            accepted = [x for x in pool.map(create_one,range(2)) if x]
        self.assertEqual(len(accepted),1)
        order = accepted[0]
        self.app = Application(Storage(self.root))
        jobs = self.app.get('/api/desk')['jobs']
        self.assertEqual([j['id'] for j in jobs],[order['job']])
        self.assertEqual(self.app.get('/api/repairs')['stats']['active'],1)
        body = dict(scope=DEMO_SOURCE,id=order['job'],revision=jobs[0]['rev'],action='submit',
                    note='已登记回执',performed=int(time.time()))
        self.app.post('/api/desk/act',body)
        with self.assertRaises(AppError):
            self.app.post('/api/desk/act',body)
        received = self.action('detail',id=order['id'])
        self.assertEqual(received['state'],'submitted')
        self.assertEqual(received['rev'],self.action('detail',id=order['id'])['rev'])
        with self.assertRaises(AppError):
            self.action('close',id=order['id'],rev=received['rev'],note='仅有回执')
        with self.assertRaises(AppError):
            self.action('verify',id=order['id'],rev=order['rev'],evidence={})
        board = self.app.get('/api/repairs')
        self.assertEqual(board['stats']['awaiting'],1)
        self.assertNotIn('receipt',board['items'][0])
        self.assertNotIn('history',board['items'][0])
        self.assertNotIn('evidence',board['items'][0]['baseline'])
        self.assertEqual(received['receipt'],body['note'])

    def test_scheduler_visits_current_scope_only(self):
        with patch.object(self.app.repairs, 'tick') as tick:
            self.app.workflows.tick()
            tick.assert_called_once_with(DEMO_SOURCE)
            self.app.watch.scheduler_allowed=lambda: False
            self.app.workflows.tick()
            self.assertEqual(tick.call_count,1)
