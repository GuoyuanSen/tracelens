"""Incident boundaries, reversible analyst corrections and evidence-first prioritization."""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.investigation import analyze
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError

TARGET='192.0.2.10'
SCOPE='https://tdp.example.org'


def alert(i=1,at=100,**changes):
    record={'id':str(i),'time':at,'machine':TARGET,'device_id':'sensor','node_name':'edge',
        'net':{'src_ip':TARGET,'dest_ip':'203.0.113.8','dest_port':443,'type':'tcp'},
        'assets':{'asset_id':'endpoint-a'},'direction':'out',
        'threat':{'name':'Example record','suuid':'base','type':'recon',
                  'severity':1,'result':'failed','is_connected':0,'ioc':'c2.example.org'}}
    record.update(changes)
    return record


class IncidentsTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory=tmp.name
        self.store=Storage(tmp.name)
        self.app=Application(self.store)
        self.app.post('/api/mode',{'mode':'demo'})
        self.scope=DEMO_SOURCE

    def put(self,*records,total=None):
        analysis=analyze(TARGET,1,100000,dict(data=records and list(records) or [],total=len(records) if total is None else total))
        return self.store.create(TARGET,self.scope,analysis)

    def post(self,action,**values):
        return self.app.post('/api/incidents/'+action,dict(scope=self.scope,**values))

    def board(self,view='all'):
        return self.post('query',view=view)

    def first(self):
        return self.post('detail',id=self.board()['items'][0]['id'])

    def test_demo_ingestion_and_no_network(self):
        stamp=int(time.time())
        body=dict(confirm=True,time_from=stamp-86400,time_to=stamp,targets=['192.0.2.'+str(i) for i in (10,20,30,40)])
        with patch('tracelens.ai.request_json') as remote:
            self.post('collect',**body)
            result=self.app.get('/api/incidents')
            self.assertEqual([result['stats'][k] for k in ('input','alerts','bursts','events','partial')],[24,21,9,7,1])
            t=self.first()
            self.assertEqual((t['priority'],t['count'],t['bursts']),(4,14,3))
            self.assertTrue(set(t['assessment']['support'])<={a['id'] for a in t['alerts']})
            with self.assertRaises(AppError):
                self.post('preview',id=t['id'],rev=t['rev'])
            self.post('collect',**body)
            self.assertEqual(self.board()['stats']['events'],7)
            self.assertEqual(self.board()['stats']['input'],48)
            remote.assert_not_called()

    def test_immutable_provenance_duplicate_and_incomplete_scope(self):
        a=alert()
        self.put(a,copy.deepcopy(a))
        self.put(a,total=3)
        stats=self.board()['stats']
        self.assertEqual((stats['input'],stats['alerts'],stats['repeated']),(3,1,2))
        item=self.first()
        self.assertTrue(item['partial'])
        self.assertEqual(item['confidence'],'低')
        record=item['alerts'][0]
        self.assertEqual(len(record['origins']),2)
        for o in record['origins']:
            raw=self.post('evidence',id=item['id'],alert=record['id'],snapshot=o['snapshot'],ref=o['ref'])
            self.assertEqual(raw['record']['raw'],a)
        with self.assertRaises(AppError):
            self.post('evidence',id=item['id'],alert=record['id'],snapshot='a'*32,ref='E001')

    def test_one_hour_bounded_and_five_minute_fold(self):
        self.put(*[alert(n,t) for n,t in enumerate((1,301,302,3601,3602))])
        self.assertEqual(sorted((i['count'],i['bursts']) for i in self.board()['items']),[(1,1),(4,3)])
        self.assertEqual(self.board()['stats']['folded'],1)

    def test_different_assets_sensors_or_conflicting_roles_remain_separate(self):
        self.put(alert(),alert(2,assets={'asset_id':'endpoint-b'}),alert(3,device_id='another'),
                 alert(4,attacker=TARGET,victim=TARGET),alert(5,machine=''),alert(6,machine=''))
        self.assertEqual(self.board()['stats']['events'],6)
        self.assertEqual(sum(i['confidence']=='低' for i in self.board()['items']),3)

    def test_same_upstream_id_is_not_identity(self):
        one,two=alert(),alert()
        two['threat'].update(severity=4,result='success',type='c2',is_connected=1)
        self.put(one,two)
        t=self.first()
        self.assertEqual(t['count'],2)
        self.assertEqual(t['bursts'],2)
        self.assertEqual(t['priority'],4)
        self.assertTrue(t['assessment']['against'])
        self.assertTrue(t['assessment']['gaps'])
        with self.assertRaises(AppError):
            self.post('mute',id=t['id'],rev=t['rev'],days=1,note='invalid')

    def test_mute_expires_and_critical_evidence_surfaces(self):
        self.put(alert())
        t=self.first()
        self.post('mute',id=t['id'],rev=t['rev'],days=1,note='Verified maintenance')
        self.assertEqual(len(self.board('active')['items']),0)
        self.assertEqual(self.board()['stats']['muted'],1)
        with patch('tracelens.incidents.now',return_value=int(time.time())+86401):
            self.assertEqual(self.board()['stats']['active'],1)
        stronger=alert(2,at=130)
        stronger['threat'].update(severity=4,result='success')
        self.put(stronger)
        item=self.first()
        self.assertFalse(item['muted'])
        self.assertEqual(self.board()['stats']['active'],1)
        self.post('restore',id=item['id'],rev=item['rev'],signal=self.board()['rules'][0]['signal'],note='restore')
        self.assertEqual(self.board()['rules'],[])

    def test_analyst_split_merge_and_new_observations(self):
        self.put(alert(),alert(2,150))
        original=self.first()
        second=self.post('split',id=original['id'],rev=original['rev'],note='Separate jobs',alerts=[original['alerts'][1]['id']])
        self.assertEqual(self.board()['stats']['events'],2)
        with self.assertRaises(AppError) as conflict:
            self.post('review',id=original['id'],state='closed',rev=original['rev'],note='old')
        self.assertEqual(conflict.exception.status,409)
        a,b=self.board()['items']
        self.post('merge',id=a['id'],rev=a['rev'],other=b['id'],other_rev=b['rev'],note='Confirmed same activity')
        merged=self.first()
        self.assertTrue(merged['manual'])
        self.assertEqual(merged['count'],2)
        self.assertIn('人工合并',[e['action'] for e in merged['history']])
        self.put(alert(3,at=200))
        self.assertEqual(self.board()['stats']['events'],2)
        with self.assertRaises(AppError):
            self.post('detail',id=b['id'])
        self.assertIn(second['id'],(a['id'],b['id']))

    def test_invalid_split_rolls_back(self):
        self.put(alert(),alert(2))
        t=self.first()
        ids=[x['id'] for x in t['alerts']]
        for invalid in (ids,[],[ids[0],ids[0]],['a'*64],['bad']):
            with self.assertRaises(AppError):
                self.post('split',id=t['id'],rev=t['rev'],alerts=invalid,note='rejected')
        self.assertEqual(self.first()['rev'],t['rev'])
        self.assertEqual(len(self.first()['history']),1)

    def test_review_survives_restart_and_closed_does_not_hide_new_risk(self):
        self.put(alert())
        t=self.first()
        self.post('review',id=t['id'],rev=t['rev'],state='benign',note='Confirmed authorized')
        app=Application(Storage(self.directory))
        self.assertEqual(app.get('/api/incidents')['stats']['done'],1)
        self.put(alert(2,200))
        self.assertEqual(self.board()['stats']['events'],2)
        self.assertEqual(self.board()['stats']['active'],1)

    def test_scope_and_permissions(self):
        self.put(alert())
        t=self.first()
        self.app.post('/api/mode',dict(mode='live'))
        with self.assertRaises(AppError):
            self.post('detail',id=t['id'])
        self.assertEqual(self.app.get('/api/incidents')['stats']['events'],0)
        self.assertFalse(permissions('/api/incidents/detail','POST',{}))
        for action in ('mute','merge','review','collect','split'):
            self.assertEqual(permissions('/api/incidents/'+action,'POST',{}),{'investigate'})
        self.assertEqual(permissions('/api/incidents/ai','POST',{}),{'model','investigate'})

    def test_concurrent_index_and_review(self):
        self.put(*[alert(i,i+1) for i in range(30)])
        other=Application(Storage(self.directory))
        with ThreadPoolExecutor(2) as pool:
            boards=list(pool.map(lambda app:app.get('/api/incidents'),[self.app,other]))
        self.assertEqual([b['stats']['alerts'] for b in boards],[30,30])
        item=self.first()
        def vote(app):
            try:
                app.post('/api/incidents/review',dict(scope=self.scope,id=item['id'],rev=item['rev'],state='confirmed',note='confirm'))
                return True
            except AppError as e:
                self.assertEqual(e.status,409)
                return False
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(vote,[self.app,other])),1)

    def test_collection_limits(self):
        for targets in ([],['192.0.2.5']*2,['demo.example.org'],['192.0.2.'+str(i) for i in range(6)]):
            with self.assertRaises(AppError):
                self.post('collect',confirm=True,time_from=1,time_to=10,targets=targets)
        with self.assertRaises(AppError):
            self.post('collect',time_from=1,time_to=10,targets=[TARGET])

    def model_preview(self):
        self.app.post('/api/mode',dict(mode='live'))
        self.app.post('/api/config',dict(tdp_url=SCOPE,ai_url='https://models.example.org/v1',
                       ai_model='fixture',ai_key='synthetic-model-secret'))
        self.scope=SCOPE
        self.put(alert())
        t=self.first()
        return t,self.post('preview',id=t['id'],rev=t['rev'])

    def test_masked_one_time_model_ticket_with_citation_check(self):
        t,preview=self.model_preview()
        body=dict(id=t['id'],rev=t['rev'],approval=dict(consent=True,digest=preview['digest'],ticket=preview['ticket']))
        reply={'claims':[dict(status='supported',conclusion='Observed connection attempt',
            support=['E001'],against=[],gaps=['endpoint'],next_steps=['review'])]}
        with patch('tracelens.ai.request_json',return_value={'choices':[dict(finish_reason='stop',message={'content':json.dumps(reply)})]}) as send:
            self.post('ai',**body)
            packet=json.loads(send.call_args.args[1]['messages'][1]['content'])
            self.assertEqual(packet,preview['packet'])
            for sensitive in (TARGET,'c2.example.org','Example record','synthetic-model-secret','endpoint-a'):
                self.assertNotIn(sensitive,json.dumps(packet))
            with self.assertRaises(AppError):
                self.post('ai',**body)
            send.assert_called_once()
        self.assertEqual(self.first()['model']['claims'],reply['claims'])
        self.assertEqual(self.first()['state'],'open')

    def test_fabricated_model_reference_is_rejected(self):
        t,preview=self.model_preview()
        approval=dict(consent=True,digest=preview['digest'],ticket=preview['ticket'])
        reply={'claims':[dict(status='supported',conclusion='Invented citation',support=['E999'],
            against=[],gaps=['unknown'],next_steps=['review'])]}
        with patch('tracelens.ai.request_json',return_value={'choices':[dict(finish_reason='stop',message={'content':json.dumps(reply)})]}):
            with self.assertRaises(AppError):
                self.post('ai',id=t['id'],rev=t['rev'],approval=approval)
        self.assertIsNone(self.first()['model'])
