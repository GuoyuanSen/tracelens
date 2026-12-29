"""Offline integration of planning, Desk, simulated evidence and private records."""
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def selection(vids):
    return dict(vids=vids, template=dict(name='组件试点', batch_size=2,
                precheck='确认变更范围与上游依赖', rollback='业务异常时评估回退',
                acceptance='核对独立复测和业务健康结果'))


def confirm(plan, reviewers):
    now = int(time.time())
    return dict(name='归档组件维护验证', starts=now-60, ends=now+3600,
                reviewers=reviewers, digest=plan['digest'], confirm=True)


class RolloutFlows(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.app = Application(Storage(root.name))
        self.app.post('/api/mode', dict(mode='demo'))
        self.post('vulns/demo', confirm=True)
        self.rows = self.app.get('/api/vulns')['items']
        self.row = next(r for r in self.rows if r['cve'] == 'CVE-2099-0003')
        self.args = selection([r['id'] for r in self.rows])

    def post(self, path, **body):
        return self.app.post('/api/' + path, dict(scope=DEMO_SOURCE, **body))

    def board(self):
        return self.app.get('/api/rollouts')

    def create(self):
        plan = self.post('rollouts/preview', **self.args)
        return self.post('rollouts/create', **self.args, **confirm(plan, ['local']))

    def authorize(self):
        run = self.create()
        job = next(j for j in self.app.get('/api/desk')['jobs'] if j['id'] == run['job'])
        self.post('desk/act', id=job['id'], action='approve', revision=job['rev'], note='同意模拟')
        approved = self.board()['runs'][0]
        self.assertEqual(approved['state'], 'ready')
        return approved

    def act(self, run, action='step', **body):
        return self.post('rollouts/'+action, id=run['id'], rev=run['rev'], **body)

    def test_simulated_completion_never_submits_a_real_receipt(self):
        run = self.authorize()
        self.assertEqual([len(w['vids']) for w in run['waves']], [1, 2])
        self.assertEqual(len(run['plan']['items']), 6)
        stopped = self.act(run, scenario='timeout')
        self.assertEqual(stopped['state'], 'paused')
        with self.assertRaises(AppError):
            self.act(stopped, scenario='pass')
        replayed = self.act(stopped, 'reconcile', scenario='pass', note='已按原编号核对演练回执')
        self.assertEqual(len(replayed['waves'][0]['checks']), 2)
        self.assertEqual(replayed['waves'][1]['state'], 'waiting')
        done = self.act(replayed, scenario='pass')
        self.assertEqual(done['state'], 'completed')
        board = self.board()
        self.assertEqual((board['metrics']['attempted'], board['metrics']['passed']), (3, 3))
        report = self.act(done, 'export')['markdown']
        self.assertIn('模拟', report)
        for r in self.rows:
            for value in (r['asset_id'], r['id'], r['ip'], r['evidence']):
                if value:
                    self.assertNotIn(value, report)
        self.assertEqual(self.app.get('/api/vulns')['items'], self.rows)
        self.assertEqual(self.app.get('/api/repairs')['items'], [])
        self.assertFalse(self.app.get('/api/governance')['recurrences'])
        with self.assertRaises(AppError):
            self.act(done, scenario='pass')

    def test_preview_revision_and_controlled_snapshot(self):
        plan = self.post('rollouts/preview', **self.args)
        changed = dict(self.args, template=dict(self.args['template'], batch_size=5))
        with self.assertRaises(AppError):
            self.post('rollouts/create', **changed, **confirm(plan, ['local']))
        run = self.create()
        with self.assertRaises(AppError):
            self.act(run, scenario='pass')
        with self.assertRaises(AppError):
            self.post('rollouts/create', **self.args, **confirm(plan, ['local']))
        self.assertFalse(self.post('rollouts/preview', **self.args)['eligible'])
        cancelled = self.act(run, 'cancel', note='模拟范围调整')
        self.assertEqual(cancelled['state'], 'cancelled')
        self.assertEqual(len(self.post('rollouts/preview', **self.args)['eligible']), 3)
        self.assertFalse(next(j['actions'] for j in self.app.get('/api/desk')['jobs'] if j['id']==run['job']))

    def test_existing_order_and_exception_are_excluded(self):
        row = self.row
        self.post('repairs/create', vid=row['id'], rev=row['rev'], assignee='local',
                  goal='维护演练', minutes=60)
        other = next(r for r in self.rows if r['risk']['priority'] == 'P1')
        now = int(time.time())
        self.post('governance/apply', kind='accept', vid=other['id'], rev=other['rev'],
                  reason='等待维护窗口', controls='定期复核', responsible='服务组',
                  until=now+3600, review_at=now+1800, reviewers=['local'])
        args = selection([row['id'], other['id']])
        preview = self.post('rollouts/preview', **args)
        self.assertFalse(preview['eligible'])
        self.assertTrue(all(i['blockers'] for i in preview['items']))

    def test_material_change_after_signoff_stops_later_waves(self):
        run = self.act(self.authorize(), scenario='pass')
        vid = run['waves'][1]['vids'][0]
        row = next(r for r in self.rows if r['id'] == vid)
        self.post('vulns/update', id=vid, rev=row['rev'], status='reviewing', note='补充复核')
        with self.assertRaises(AppError) as exc:
            self.act(run, scenario='pass')
        self.assertEqual(exc.exception.status, 409)
        ended = self.board()['runs'][0]
        self.assertEqual(ended['state'], 'invalidated')
        self.assertFalse(ended['waves'][1]['checks'])

    def test_concurrent_writes_cannot_skip_pilot(self):
        run = self.authorize()

        def advance(_):
            try:
                return self.act(run, scenario='pass')['state']
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(advance, range(2)), ['running', 409])
        current = self.board()['runs'][0]
        self.assertEqual(current['waves'][1]['state'], 'waiting')
        with patch('time.time', return_value=current['ends']):
            with self.assertRaises(AppError):
                self.act(current, scenario='pass')
            self.assertEqual(self.board()['runs'][0]['state'], 'expired')

    def test_approval_and_snapshot_are_independent_of_saved_templates(self):
        spec = self.args['template']
        t = self.post('rollouts/save_template', template=spec)
        with self.assertRaises(AppError):
            self.post('rollouts/save_template', template=spec)
        run = self.authorize()
        self.post('rollouts/remove_template', id=t['id'])
        self.assertFalse(self.board()['templates'])
        result = self.act(run, scenario='health_failed')
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(result['plan']['template'], spec)
        self.assertFalse(result['waves'][1]['checks'])

    def test_scope_selection_and_invalid_scenarios(self):
        with self.assertRaises(AppError):
            self.app.post('/api/rollouts/preview', dict(self.args, scope='different'))
        for ids in ([], ['a'*32], [self.row['id']]*2, [None], list(range(51))):
            with self.assertRaises(AppError):
                self.post('rollouts/preview', **selection(ids))
        run = self.authorize()
        with self.assertRaises(AppError):
            self.act(run, scenario='other')
        self.assertEqual(self.board()['runs'][0]['rev'], run['rev'])
