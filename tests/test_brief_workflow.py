"""One order, three independent projections, no model traffic or organizational data."""
import unittest
from unittest.mock import patch

import test_feeds
from test_feeds import SCOPE, ingest
from test_policies import payload
from tracelens.tdp import AppError


class AcceptanceAcrossServices(unittest.TestCase):
    def setUp(self):
        self.fixture = test_feeds.Offline()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.app = self.fixture.app

    def test_historic_completion_cannot_prove_current_round(self):
        # Earlier clients allow retrospective submissions. The receipt is saved,
        # but independent verification must surface the time conflict.
        order = self.fixture.new_order(True)
        body = payload(self.app, 'direct', order_id=order['id'])
        result = self.app.post('/api/policies/query', body)
        receipt = next(step for step in result['steps'] if step['key']=='receipt')
        self.assertEqual(receipt['state'], 'conflict')
        self.assertIn('早于本轮分派', receipt['reason'])
        self.assertFalse(result['complete'])

    def test_import_does_not_close_or_reuse_a_previous_assessment(self):
        f = self.fixture
        order = f.new_order(False)
        f.at = order['created'] + 60
        with patch('time.time', return_value=f.at):
            job = next(j for j in self.app.get('/api/desk')['jobs'] if j['id']==order['job'])
            self.app.post('/api/desk/act', dict(scope=SCOPE, id=job['id'], action='submit',
                          revision=job['rev'], performed=f.at-30, note='演练变更已完成'))
            order = self.app.post('/api/repairs/detail', dict(scope=SCOPE, id=order['id']))
        question = dict(scope=SCOPE, id=order['id'], kind='repair', question='这张工单为什么不能关闭？')
        def ask(**extra):
            return self.app.post('/api/context_ai/ask', dict(question, **extra))
        def current():
            return self.app.post('/api/repairs/detail', dict(scope=SCOPE, id=order['id']))
        def inspect():
            body = payload(self.app, 'direct', order_id=order['id'])
            return {step['key']: step['state'] for step in self.app.post('/api/policies/query', body)['steps']}

        f.authorize('retest')
        sample = f.board()['channels'][2]['sample']['records'][0]
        with patch('time.time', side_effect=lambda: f.at):
            first = ask()
            self.assertTrue(first['refs'])
            self.assertEqual(inspect()['verify'], 'missing')
            before = current()['rev']
            mismatch = dict(sample, round=order['round']+1)
            bad = f.run_batch(ingest(f.board(), [mismatch], 'retest'))
            self.assertEqual(bad['stats']['isolated'], 1)
            self.assertEqual(current()['rev'], before)
            f.at += 2
            report = dict(sample, key='QA-SYN-02', observed=f.at)
            accepted = f.run_batch(ingest(f.board(), [report], 'retest'))
            self.assertEqual(accepted['rows'][0]['verdict'], 'verified')
            self.assertEqual(current()['closed'], 0)
            self.assertEqual(inspect()['verify'], 'ok')
            self.assertNotEqual(inspect()['close'], 'ok')
            with self.assertRaises(AppError) as changed:
                ask(basis=first['basis'])
            self.assertEqual(changed.exception.status, 409)
            latest = ask()
            self.assertNotEqual(latest['basis'], first['basis'])
            self.assertEqual(current()['state'], 'verified')
            self.app.post('/api/repairs/close', dict(scope=SCOPE, id=order['id'],
                          rev=current()['rev'], note='已人工核对原件'))
            self.assertEqual(inspect()['close'], 'ok')
            self.assertEqual(inspect()['follow'], 'missing')
            self.assertIn('已关闭', ask()['answer'])
