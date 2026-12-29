"""Integrated vulnerability, remediation and exception workflows in a disposable workspace."""
import json
import time
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


class GovernanceFlow(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = Application(Storage(directory.name))
        self.app.post('/api/mode', dict(mode='demo'))
        self.post('vulns/demo', confirm=True)
        self.row = next(r for r in self.app.get('/api/vulns')['items'] if r['cve'] == 'CVE-2099-0003')
        self.now = int(time.time())

    def post(self, path, **values):
        return self.app.post('/api/' + path, dict(scope=DEMO_SOURCE, **values))

    def board(self):
        return self.app.get('/api/governance')

    def detail(self, key):
        return self.post('vulns/detail', id=key)['item']

    def vote(self, ex):
        job = next(j for j in self.app.get('/api/desk')['jobs'] if j['id'] == ex['job'])
        self.post('desk/act', id=job['id'], revision=job['rev'], action='approve', note='核对补偿措施和期限')

    def apply(self, kind, row):
        return self.post('governance/apply', vid=row['id'], rev=row['rev'], kind=kind,
                         reason='等待变更窗口', controls='每日核对访问记录', responsible='平台组',
                         reviewers=['local'], until=self.now+86400, review_at=self.now+43200)

    def create(self, row):
        return self.post('repairs/create', vid=row['id'], rev=row['rev'], assignee='local',
                         goal='归档服务更新', minutes=60)

    def test_manual_review_does_not_rewrite_old_order_or_create_new_work(self):
        old = self.post('governance/demo', confirm=True)
        self.assertFalse(self.post('governance/demo', confirm=True)['created'])
        board = self.board()
        r, = board['recurrences']
        self.assertEqual((r['state'], r['order_id']), ('suspected', old['id']))
        self.assertEqual(self.detail(r['vid'])['status'], 'resolved')
        self.assertEqual(board['metrics']['observed'], 1)
        self.assertEqual(self.detail(r['vid'])['recurrence_id'], r['id'])
        before = self.post('repairs/detail', id=old['id'])
        self.assertTrue(before['synthetic_history'])
        args = dict(id=r['id'], rev=r['rev'], decision='confirm', note='核对同一资产与版本回退记录')
        self.post('governance/decide', **args)
        with self.assertRaises(AppError):
            self.post('governance/decide', **args)
        self.assertEqual(self.board()['metrics']['recurrence_rate'], 100)
        self.assertEqual(self.post('repairs/detail', id=old['id'])['history'], before['history'])
        row = self.detail(r['vid'])
        self.assertEqual(row['status'], 'open')
        self.assertFalse(row['repair_id'])
        self.assertNotEqual(self.create(row)['id'], old['id'])

    def test_replayed_older_report_does_not_replace_latest_version(self):
        self.post('governance/demo', confirm=True)
        r, = self.board()['recurrences']
        store = self.app.vulns.store
        with self.app.storage.connect() as db:
            raw = store._fetch(db, DEMO_SOURCE, r['vid'])['input']
        old = dict(raw, version='1.0.0', last_seen=r['closed'] - 10)
        data = dict(kind='report', content=json.dumps([old]))
        plan = store.preview(DEMO_SOURCE, data)
        self.assertFalse(plan['errors'])
        store.commit(DEMO_SOURCE, dict(data, confirm=True, digest=plan['digest']))
        self.assertEqual(self.detail(r['vid'])['version'], r['version'])
        self.assertEqual([e['state'] for e in self.board()['recurrences']], ['suspected', 'historical'])

    def test_pending_grant_and_expiry_without_background_permissions(self):
        self.app.watch.scheduler_allowed = lambda: False
        row = self.row
        for status in ('accepted', 'false_positive'):
            with self.assertRaises(AppError):
                self.post('vulns/update', id=row['id'], rev=row['rev'], status=status, note='手工变更')
        ex = self.apply('accept', row)
        self.assertEqual(self.detail(row['id'])['status'], 'open')
        self.assertEqual(self.detail(row['id'])['exception_id'], ex['id'])
        with self.assertRaises(AppError):
            self.create(row)
        with self.assertRaises(AppError):
            self.post('governance/ai', id=ex['id'], rev=ex['rev'])
        self.vote(ex)
        self.assertEqual(self.detail(row['id'])['status'], 'accepted')
        self.assertEqual(self.board()['metrics']['accepted'], 1)
        with patch('time.time', return_value=ex['until']):
            self.assertEqual(self.detail(row['id'])['status'], 'open')
            self.assertFalse(self.detail(row['id'])['exception_id'])
            self.assertEqual(self.board()['exceptions'][0]['state'], 'expired')

    def test_extension_changes_deadline_only_after_approval_and_withdraws_cleanly(self):
        order = self.create(self.row)
        ex = self.apply('extension', self.detail(self.row['id']))
        detail = lambda: self.post('repairs/detail', id=order['id'])
        self.assertEqual(detail()['due'], order['due'])
        self.vote(ex)
        self.assertEqual(detail()['due'], ex['until'])
        grant, = self.board()['exceptions']
        self.post('governance/revoke', id=ex['id'], rev=grant['rev'], note='变更窗口提前')
        self.assertEqual(detail()['due'], order['due'])
        tasks = self.app.get('/api/desk')['jobs']
        self.assertEqual(next(t['due'] for t in tasks if t['id'] == order['job']), order['due'])
        self.assertEqual(detail()['created'], order['created'])
