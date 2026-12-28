from unittest.mock import patch
from tracelens.tdp import AppError
from tracelens.identity import permissions
from test_remedy import Finance


class Dashboard(Finance):
    def test_drill_and_redact(self):
        self.args.update(goal='PRIVATE-GOAL')
        self.submit_receipt()
        self.act('verify')
        self.act('close',note='SECRET-REVIEW')
        d=self.post('value/query',asset='192.0.2.10')
        self.assertEqual(d['metrics']['verified']['display'],'100.0%')
        self.assertEqual(d['metrics']['response']['b'],1)
        self.assertEqual(d['metrics']['noise']['a'],11)
        self.assertEqual(d['metrics']['noise']['b'],17)
        self.assertEqual(len(d['rows']),4)
        report=self.post('value/export',digest=d['digest'],**d['filters'])['markdown']
        for s in ('PRIVATE','SECRET','192.0.2','local',self.eid,'财务','example.com'):
            self.assertNotIn(s,report)
        with patch('tracelens.remedy.now',return_value=self.now+100):
            self.act('simulate')
            self.act('verify')
        self.act('reopen',**self.args)
        with self.assertRaises(AppError):
            self.post('value/export',digest=d['digest'],**d['filters'])
        new=self.post('value/query',**d['filters'])
        self.assertEqual(new['metrics']['recurrent']['display'],'100.0%')
        self.assertEqual(new['metrics']['verified']['b'],1)

    def test_empty_filters_and_permissions(self):
        for options in [dict(asset='unknown'),dict(start=1,end=2)]:
            data=self.post('value/query',**options)
            self.assertFalse(data['rows'])
            self.assertEqual(data['metrics']['response']['display'],'—')
        self.assertEqual(permissions('/api/value/export','POST',{}),{'export'})
        with self.assertRaises(AppError):
            self.post('value/query',start=10,end=1)
