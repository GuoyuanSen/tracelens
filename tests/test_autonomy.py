from concurrent.futures import ThreadPoolExecutor
import threading
import time
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.tdp import AppError
from test_remedy import Finance


class Policies(Finance):
    def create(self,**options):
        b=dict(consent=True,rule='priority',priority=3,reviewer='local',book='outbound',limit=1)
        b.update(options)
        return self.post('autonomy/create',**b)

    def policy(self):
        return self.post('autonomy/query')['items'][0]

    def step(self,action='step'):
        p=self.policy()
        return self.post('autonomy/'+action,id=p['id'],rev=p['rev'])

    def approve(self,action='approve'):
        j=self.policy()['jobs'][0]
        self.post('desk/act',id=j['approval'],revision=1,action=action,note='核对快照及只读范围')
        return j['id']

    def wait(self,key,status='finished'):
        for _ in range(200):
            run=self.app.workflows.get(DEMO_SOURCE,key)
            if run['status']==status:
                return run
            time.sleep(.025)
        self.fail(run['status']+' '+run['reason'])

    def test_approval_expiring_during_preparation(self):
        self.create()
        self.approve()
        with patch.object(self.app.autonomy,'approval',side_effect=['approved','invalid']):
            self.step()
        self.assertEqual(self.policy()['status'],'tripped')
        self.assertFalse(self.app.workflows.recent(DEMO_SOURCE))

    def test_manual_gate_once_and_replay(self):
        self.create()
        self.step()
        self.assertFalse(self.app.workflows.recent(DEMO_SOURCE))
        key=self.approve()
        self.step('pause')
        self.app.watch.tick()
        self.assertFalse(self.app.workflows.recent(DEMO_SOURCE))
        self.step('resume')
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(self.app.autonomy.tick,[DEMO_SOURCE]*2))
        r=self.wait(key)
        self.assertEqual(r['trigger'],'policy')
        self.assertEqual((r['budget'],r['used']),(0,0))
        self.app.watch.tick()
        p=self.policy()
        self.assertEqual((p['used'],p['status']),(1,'done'))
        self.assertEqual(len(self.app.workflows.recent(DEMO_SOURCE)),1)
        with self.app.storage.connect() as db:
            self.assertGreater(db.execute('SELECT count(*) FROM replay_events WHERE scope=? AND run=?',
                (DEMO_SOURCE,key)).fetchone()[0],2)

    def test_pause_running_and_resume(self):
        self.exercise_pause(False)

    def test_revoked_approval_blocks_resume(self):
        self.exercise_pause(True)

    def exercise_pause(self,revoke):
        self.create()
        key=self.approve()
        ready,go=threading.Event(),threading.Event()
        original=self.app.workflows._load
        def slow(*args):
            ready.set()
            go.wait(3)
            original(*args)
        with patch.object(self.app.workflows,'_load',side_effect=slow):
            self.step()
            self.assertTrue(ready.wait(2))
            self.step('pause')
            go.set()
            self.wait(key,'paused')
            if revoke:
                with patch.object(self.app.autonomy,'approval',return_value='invalid'):
                    self.step('resume')
                    self.wait(key,'stopped')
            else:
                self.step('resume')
                self.wait(key)

    def test_approval_with_stale_revision_or_rejection(self):
        self.create()
        self.approve()
        self.post('incidents/review',id=self.eid,state='closed',rev=self.event['rev'],note='changed')
        self.step()
        self.assertEqual(self.policy()['status'],'tripped')
        self.assertEqual(self.policy()['used'],0)
        self.create()
        self.approve('reject')
        self.step()
        self.assertEqual(self.policy()['jobs'][0]['state'],'rejected')
        self.assertFalse(self.app.workflows.recent(DEMO_SOURCE))

    def test_budget_denial_and_launch_failure(self):
        self.assertEqual(permissions('/api/autonomy/step','POST',{}),{'investigate','automate'})
        for invalid in [dict(book='draft'),dict(limit=21),dict(consent=False),dict(reviewer='bob')]:
            with self.assertRaises(AppError):
                self.create(**invalid)
        self.create()
        self.approve()
        with patch.object(self.app.workflows,'_launch',side_effect=RuntimeError):
            self.step()
        self.assertEqual(self.policy()['status'],'tripped')
        self.app.watch.tick()
        self.assertEqual(self.policy()['used'],1)
        self.assertFalse(self.app.workflows.recent(DEMO_SOURCE))

    def test_expired_and_cross_scope(self):
        self.create()
        self.approve()
        with patch('tracelens.autonomy.now',return_value=self.now+3700):
            self.step()
        self.assertEqual(self.policy()['status'],'tripped')
        self.app.post('/api/mode',dict(mode='live'))
        with self.assertRaises(AppError):
            self.policy()

    def test_recurrence_rule_uses_new_origin(self):
        self.submit_receipt()
        self.act('verify')
        self.act('close',note='人工确认')
        with patch('tracelens.remedy.now',return_value=self.now+5):
            self.act('simulate')
            self.act('verify')
        self.create(rule='recurrent',book='remediation')
        p=self.policy()
        case=self.app.storage.get(p['jobs'][0]['case'])
        self.assertIn('synthetic-recurrent',case['snapshots'][0]['analysis']['evidence'][0]['raw']['id'])
