from test_remedy import Finance
from tracelens.demo import DemoClient, DEMO_SOURCE
from tracelens.investigation import analyze
from tracelens.tdp import AppError


class Profiles(Finance):
    def test_history_and_citations(self):
        self.submit_receipt()
        d=self.post('chain/query',eid=self.eid)
        self.assertEqual(d['items'][0]['count'],17)
        self.assertEqual(d['items'][0]['score'],80)
        self.assertEqual(d['tasks'][0]['receipt'],'演练工单完成')
        self.assertEqual(sum(n for _,n in d['trend']),17)
        self.assertNotIn('inference',d['facts'][0])
        for i,r in enumerate(d['facts']):
            if i:
                self.assertEqual(r['inference']['previous'],d['facts'][i-1]['id'])
            result=self.post('incidents/evidence',id=r['eid'],alert=r['id'],ref=r['ref'],snapshot=r['snapshot'])
            self.assertEqual(r['at'],result['record']['time'])

    def test_identity_boundaries_and_filters(self):
        raw=DemoClient(self.now).dataset()[2]
        raw['assets']['asset_id']='changed'
        self.app.storage.create(raw['machine'],DEMO_SOURCE,analyze(raw['machine'],1,self.now,dict(data=[raw],total=1)))
        self.app.get('/api/incidents')
        d=self.post('chain/query',q='changed')
        self.assertEqual(len(d['facts']),1)
        self.assertFalse(d['tasks'])
        with self.assertRaises(AppError):
            self.post('chain/query',asset=d['asset'],eid=self.eid)
        self.app.post('/api/mode',dict(mode='live'))
        with self.assertRaises(AppError):
            self.post('chain/query')
