import tempfile
import time
import unittest
from unittest.mock import patch
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.demo import DEMO_SOURCE, DemoClient
from tracelens.identity import permissions
from tracelens.remedy import compare
from tracelens.investigation import analyze
from tracelens.tdp import AppError


class Finance(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app=Application(Storage(temp.name))
        self.app.post('/api/mode',{'mode':'demo'})
        self.now=self.app.demo_anchor
        self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=self.now-86400,time_to=self.now))
        self.event=self.app.get('/api/incidents')['items'][0]
        self.eid=self.event['id']
        self.args=dict(owner='local',goal='核对终端远控外连',minutes=60)

    def post(self,path,**kw):
        return self.app.post('/api/'+path,dict(scope=DEMO_SOURCE,**kw))

    def task(self):
        return self.post('remedy/query')['items'][0]

    def assign(self):
        q=self.post('remedy/query',eid=self.eid)
        return self.post('remedy/assign',eid=self.eid,rev=q['rev'],asset=q['assets'][0]['key'],**self.args)

    def submit_receipt(self,offset=-1800):
        j=self.assign()
        self.post('desk/act',id=j['job'],revision=1,action='submit',note='演练工单完成',performed=self.now+offset)
        return self.task()

    def act(self,action,**kw):
        t=self.task()
        return self.post('remedy/'+action,id=t['id'],rev=t['rev'],**kw)


class Verification(Finance):
    def test_finance_recurrence_and_reopen(self):
        t=self.submit_receipt()
        self.assertEqual(t['state'],'ready')
        with self.assertRaises(AppError):
            self.assign()
        self.assertEqual(self.act('verify')['state'],'quiet')
        self.act('close',note='已复核终端记录')
        with patch('tracelens.remedy.now',return_value=self.now+300):
            self.act('simulate')
            self.assertEqual(self.act('verify')['state'],'recurrent')
        self.act('reopen',**self.args)
        self.assertEqual(self.task()['state'],'assigned')
        self.assertEqual(self.task()['rounds'][0]['review'],'已复核终端记录')
        self.assertNotEqual(self.task()['job'],t['job'])

    def test_revoke_while_query_in_flight(self):
        self.submit_receipt()
        with patch.object(self.app.watch,'allowed',side_effect=[True,False]):
            with self.assertRaises(AppError):
                self.act('verify')
        self.assertFalse(self.task()['checks'])
        self.assertNotIn('lease',self.task())
        self.assertEqual(self.act('verify')['state'],'quiet')

    def test_platform_switch_during_query_discards_result(self):
        self.submit_receipt()
        original=DemoClient.logs
        def switch(client,*args):
            self.app.post('/api/mode',dict(mode='live'))
            return original(client,*args)
        with patch.object(DemoClient,'logs',switch),self.assertRaises(AppError):
            self.act('verify')
        self.app.post('/api/mode',dict(mode='demo'))
        self.assertNotIn('lease',self.task())
        self.assertFalse(self.task()['checks'])

    def test_timing_and_schedule(self):
        self.submit_receipt(-4500)
        self.act('schedule',hours=1)
        with patch('tracelens.remedy.now',return_value=self.now+4000):
            self.app.watch.tick()
            self.app.watch.tick()
        t=self.task()
        self.assertEqual(t['state'],'persistent')
        self.assertEqual(len(t['checks']),1)
        self.assertEqual(t['checks'][0]['count'],1)
        with self.assertRaises(AppError):
            self.act('close',note='不能关闭')
        self.assertIn('automate',permissions('/api/remedy/schedule','POST',{}))

    def test_wrong_asset_missing_coverage_and_late(self):
        t=self.submit_receipt()
        t['verified_until']=self.now
        row=DemoClient(self.now).dataset()[2]
        row['time']=self.now-600
        def inspect_row(total):
            a=analyze('192.0.2.10',self.now-1800,self.now,dict(data=[row,row],total=total))
            return compare(t,a,[])
        self.assertTrue(inspect_row(2)['late'])
        self.assertEqual(inspect_row(2)['state'],'persistent')
        original=row['device_id']
        row['device_id']='another-sensor'
        self.assertEqual(inspect_row(2)['state'],'gap')
        row['device_id']=original
        row['assets']['asset_id']='other'
        self.assertEqual(inspect_row(2)['state'],'gap')
        self.assertEqual(len(inspect_row(4)['gaps']),2)

    def test_late_ingestion_blocks_closing_a_quiet_window(self):
        self.submit_receipt()
        self.assertEqual(self.act('verify')['state'],'quiet')
        raw=DemoClient(self.now).dataset()[2]
        raw.update(time=self.now-30,id='late')
        a=analyze(raw['machine'],self.now-60,self.now,dict(data=[raw],total=1))
        self.app.storage.create(raw['machine'],DEMO_SOURCE,a)
        self.app.get('/api/incidents')
        with self.assertRaises(AppError) as error:
            self.act('close',note='snapshot changed')
        self.assertEqual(error.exception.status,409)
        self.assertEqual(self.act('verify')['state'],'persistent')

    def test_stale_wrong_source_and_invalid_completion(self):
        job=self.assign()['job']
        with self.assertRaises(AppError):
            self.post('desk/act',id=job,revision=1,action='submit',note='回执',performed=self.now+86400)
        with self.assertRaises(AppError):
            self.post('remedy/verify',id=self.task()['id'],rev=99)
        self.app.post('/api/mode',dict(mode='live'))
        with self.assertRaises(AppError):
            self.task()
