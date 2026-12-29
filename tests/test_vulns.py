"""Integration of the private finding store, intelligence, assessments and exports."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError

SAMPLES=Path(__file__).resolve().parents[1]/'docs'


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=folder.name
        self.app=Application(Storage(self.root))
        self.scope=self.board()['scope']

    def board(self):
        return self.app.get('/api/vulns')

    def post(self,operation,**args):
        return self.app.post('/api/vulns/'+operation,dict(scope=self.scope,**args))

    def load(self,kind,file):
        body=dict(kind=kind,content=(SAMPLES/('vuln-'+file)).read_text(encoding='utf-8'),source='测试来源')
        preview=self.post('preview',**body)
        self.assertEqual(preview['errors'],[])
        return self.post('import',**body,confirm=True,digest=preview['digest'])

    def test_stale_import_review_and_export(self):
        self.assertEqual(self.load('inventory','assets.csv')['created'],2)
        self.assertEqual(self.load('report','report.csv')['created'],3)
        self.assertEqual(self.load('cyclonedx','bom.json')['created'],1)
        rows=self.board()['items']
        self.assertEqual(len(rows),4)
        self.assertEqual(sum(r['risk']['priority']=='pending' for r in rows),2)
        high,low=sorted([r for r in rows if r['cve']=='CVE-2099-0101'],key=lambda r:r['ip'])
        self.assertEqual([high['risk']['priority'],low['risk']['priority']],['P1','P2'])
        self.assertEqual(high['owner'],'演练组甲')
        args=dict(id=high['id'],rev=high['rev'])
        with self.assertRaises(AppError):
            self.post('update',**args,status='resolved')
        self.post('update',**args,owner='私有责任人',status='reviewing',note='确认责任范围',favorite=True)
        old=dict(ids=[high['id']],revs={high['id']:high['rev']})
        for action in ('batch','export'):
            with self.assertRaises(AppError) as error:
                self.post(action,**old)
            self.assertEqual(error.exception.status,409)
        self.assertEqual(self.load('report','report.csv')['created'],0)
        detail=self.post('detail',id=high['id'])
        current=detail['item']
        self.assertTrue(current['favorite'])
        self.assertEqual(current['owner'],'私有责任人')
        self.assertEqual(len(detail['review']['agents']),4)
        self.assertIn('2.4.3',detail['review']['plan']['action'])
        batch=dict(ids=[current['id'],low['id']],revs={current['id']:current['rev'],low['id']:low['rev']})
        self.assertEqual(len(self.post('batch',**batch)['items']),2)
        report=self.post('export',**batch)['markdown']
        for value in ['演练组乙','私有责任人','192.0.2.','lab-finance','2.4.3','测试来源']:
            self.assertNotIn(value,report)
        self.assertIn('CVE-2099-0101',report)
        self.assertIn('export',[h['action'] for h in self.post('detail',id=high['id'])['history']])
        self.app=Application(Storage(self.root))
        self.assertTrue(self.post('detail',id=high['id'])['item']['favorite'])

    def test_batch_export_changed_before_audit_has_no_partial_entries(self):
        self.load('report','report.csv')
        first,second=self.board()['items'][:2]
        ids=[first['id'],second['id']]
        revisions={r['id']:r['rev'] for r in [first,second]}
        store=self.app.vulns.store
        original=store.log_many

        def race(*args):
            self.post('update',id=second['id'],rev=second['rev'],favorite=True)
            original(*args)

        with patch.object(store,'log_many',side_effect=race),self.assertRaises(AppError) as error:
            self.post('export',ids=ids,revs=revisions)
        self.assertEqual(error.exception.status,409)
        for key in ids:
            self.assertNotIn('export',[e['action'] for e in store.history(self.scope,key)])

    def test_demo_does_not_touch_other_sources_or_contact_feeds(self):
        self.load('report','report.csv')
        live=self.board()['items'][0]
        self.app.post('/api/mode',dict(mode='demo'))
        with self.assertRaises(AppError):
            self.post('detail',id=live['id'])
        self.scope=DEMO_SOURCE
        with patch('tracelens.vulns.fetch_intel') as call:
            for op in ('sync','intel','import','preview','preview_model','ai'):
                with self.assertRaises(AppError):
                    self.post(op,kind='kev',confirm=True,cves=['CVE-2099-0001'])
            self.assertEqual(self.post('demo',confirm=True)['created'],6)
            self.assertEqual(self.post('demo',confirm=True)['unchanged'],6)
            call.assert_not_called()
        now=self.app.demo_anchor
        self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=now-86400,time_to=now))
        self.app.get('/api/incidents')
        rows=self.board()['items']
        row=next(i for i in rows if i['ip']=='192.0.2.10' and i['cve']=='CVE-2099-0001')
        self.assertTrue(row['links']['events'])
        details=self.post('detail',id=row['id'])
        self.assertIn('2.4.3',details['review']['plan']['action'])
        self.assertNotIn('身份冲突',str(details['review']['warnings']))
        from tracelens.vuln_risk import assess
        from tracelens.vuln_advisor import local_review
        for namespace in ('uuid=', 'id='):
            links=dict(row['links'],asset=dict(row['links']['asset'],stable=namespace+row['asset_id']))
            self.assertEqual(assess(row,row['intel'],links)['priority'],'pending')
            self.assertNotIn('2.4.3',local_review(row,row['risk'],row['intel'],links)['plan']['action'])
        self.assertEqual(row['risk']['priority'],'P1')
        self.assertTrue(row['intel']['kev'])
        self.assertFalse(self.board()['sync_enabled'])
        self.app.post('/api/mode',dict(mode='live'))
        self.assertEqual(len(self.board()['items']),3)
        self.assertTrue(all(not r['intel'] for r in self.board()['items']))

    def test_feed_consent_known_identifiers_only_and_per_source_freshness(self):
        self.load('report','report.csv')
        cve='CVE-2099-0101'
        now=int(time.time())
        def read():
            return next(x for x in self.board()['items'] if x['cve']==cve)
        with patch('tracelens.vulns.fetch_intel') as get:
            with patch.dict(os.environ,TRACELENS_VULN_SYNC='0'):
                with self.assertRaises(AppError):
                    self.post('sync',kind='kev',cves=[cve],confirm=True)
            with patch.dict(os.environ,TRACELENS_VULN_SYNC='1'):
                for ids,confirm in [([cve],False),([cve,cve],True),(['CVE-2099-9999'],True),([],True)]:
                    with self.assertRaises(AppError):
                        self.post('sync',kind='kev',cves=ids,confirm=confirm)
                get.assert_not_called()
                get.return_value={cve:dict(cve=cve,updated=now,kev=True)}
                self.post('sync',kind='kev',cves=[cve],confirm=True)
                get.assert_called_once_with('kev',[cve])
        body=json.dumps([dict(cve=cve,epss=0,updated=now-50*86400)])
        self.post('intel',kind='epss',content=body,confirm=True)
        item=read()
        self.assertEqual(item['intel']['epss'],0)
        self.assertEqual(item['intel']['kev_updated'],now)
        self.assertIn('EPSS 情报已过时',' '.join(item['risk']['gaps']))
        self.assertIn('KEV 已收录',' '.join(item['risk']['reasons']))
        with self.assertRaises(AppError):
            self.post('intel',kind='epss',content='[]',confirm=True)

    def test_model_preview_same_revision_single_use_and_no_asset_payload(self):
        self.app.post('/api/config',dict(ai_url='https://model.example.org/v1',ai_model='fixture',ai_key='fake'))
        self.load('report','report.csv')
        row=next(x for x in self.board()['items'] if x['ip']=='192.0.2.10')
        body=dict(id=row['id'],rev=row['rev'],basis=row['basis'],role='analyst')
        with patch('tracelens.vuln_advisor.request_json') as send:
            preview=self.post('preview_model',**body)
            send.assert_not_called()
            choice=preview['packet']['options'][0]
            content=json.dumps(dict(focus=choice['code'],refs=choice['refs']))
            send.return_value=dict(choices=[dict(finish_reason='stop',message=dict(content=content))])
            approval=dict(ticket=preview['ticket'],digest=preview['digest'],consent=True)
            self.post('ai',**body,approval=approval)
            with self.assertRaises(AppError):
                self.post('ai',**body,approval=approval)
            self.assertEqual(send.call_count,1)
            message=json.dumps(send.call_args.args[1],ensure_ascii=False)
            for term in (row['cve'],row['ip'],row['owner'],row['asset_id'],row['source'],row['version']):
                if term:
                    self.assertNotIn(term,message)
            self.post('update',id=row['id'],rev=row['rev'],favorite=True)
            with self.assertRaises(AppError) as error:
                self.post('preview_model',**body)
            self.assertEqual(error.exception.status,409)
