import json
from unittest.mock import patch

from test_remedy import Finance
from tracelens.demo import DEMO_SOURCE, DemoClient
from tracelens.identity import permissions
from tracelens.investigation import analyze
from tracelens.tdp import AppError


class Questions(Finance):
    def test_local_followup_and_evidence(self):
        with patch('tracelens.ai.request_json') as remote:
            a=self.post('copilot/ask',question='192.0.2.10 有哪些外连？')
            self.assertEqual(a['matched'],14)
            body=dict(id=a['id'],rev=a['rev'])
            r=self.post('copilot/ask',question='有什么反证？',**body)
            self.assertEqual(r['matched'],0)
            self.assertEqual(r['id'],a['id'])
            ref=a['refs'][0]
            self.post('incidents/evidence',id=a['id'],alert=ref['id'],**ref['origin'])
            for q in ['执行隔离','导出密码','查询 192.0.2.99']:
                with self.assertRaises(AppError):
                    self.post('copilot/ask',question=q,**body)
            with self.assertRaises(AppError):
                self.post('copilot/preview',question='核查风险',**body)
            remote.assert_not_called()
        self.assertFalse(permissions('/api/copilot/ask','POST',{}))
        self.assertEqual(permissions('/api/copilot/ai','POST',{}),{'model','investigate'})

    def test_explicit_address_never_falls_back_to_a_different_asset(self):
        context=dict(id=self.eid,rev=self.event['rev'])
        for target in ('2001:db8::a','[2001:db8::1]:443','::1','192.0.2.1','192.0.2.1:','demo.example.com',
                       '192.0.2.10 和 2001:db8::a','2001:db8::invalid'):
            with self.subTest(target=target),self.assertRaises(AppError):
                self.post('copilot/ask',question=target+' 有哪些外连？',**context)
        answer=self.post('copilot/ask',question='12:30:00 前有反证吗？',**context)
        self.assertEqual(answer['id'],self.eid)
        self.assertEqual(self.post('copilot/ask',question='C2-DEMO.EXAMPLE.COM 有哪些外连？')['id'],self.eid)

    def test_ipv6_event_switch_and_followup(self):
        host='2001:db8::a'
        row=DemoClient(self.now).dataset()[0]
        row['machine']=row['net']['src_ip']=host
        self.app.storage.create(host,DEMO_SOURCE,analyze(host,self.now-86400,self.now,dict(data=[row],total=1)))
        answer=self.post('copilot/ask',question='[2001:0db8:0:0:0:0:0:a] 有哪些外连？',
                         id=self.eid,rev=self.event['rev'])
        self.assertIn(host,answer['assets'])
        self.assertNotEqual(answer['id'],self.eid)
        follow=self.post('copilot/ask',question='有反证吗？',id=answer['id'],rev=answer['rev'])
        self.assertEqual(follow['id'],answer['id'])

    def test_preview_is_bound_and_read_only(self):
        scope='https://tdp.example.org'
        app=self.app
        app.post('/api/mode',dict(mode='live'))
        app.post('/api/config',dict(tdp_url=scope,ai_url='https://model.example.org/v1',ai_model='fixture',ai_key='fake-key'))
        host='192.0.2.10'
        app.storage.create(host,scope,analyze(host,self.now-86400,self.now,DemoClient(self.now).logs(host,self.now-86400,self.now)))
        event=app.get('/api/incidents')['items'][0]
        body=dict(scope=scope,id=event['id'],rev=event['rev'],question='PRIVATE 远控连接？')
        p=app.post('/api/copilot/preview',body)
        self.assertNotIn('PRIVATE',json.dumps(p))
        self.assertNotIn(host,json.dumps(p))
        body['approval']=dict(ticket=p['ticket'],digest=p['digest'],consent=True)
        reply=dict(claims=[dict(status='supported',conclusion='check',support=['E001'],against=[],gaps=['process'],next_steps=['review'])])
        response=dict(choices=[dict(finish_reason='stop',message=dict(content=json.dumps(reply)))])
        with patch('tracelens.ai.request_json',return_value=response) as send:
            result=app.post('/api/copilot/ai',body)
            self.assertEqual(result['claims'],reply['claims'])
            self.assertEqual(json.loads(send.call_args.args[1]['messages'][1]['content']),p['packet'])
            with self.assertRaises(AppError):
                app.post('/api/copilot/ai',body)
            send.assert_called_once()
        self.assertEqual(app.get('/api/incidents')['items'][0]['rev'],event['rev'])
