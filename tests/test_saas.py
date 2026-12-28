"""Deterministic subscription boundaries and amount validation for every supported Python."""
from datetime import date,datetime,timezone
import unittest

from tracelens.saas import as_date,code,end_at,period,spec
from tracelens.tdp import AppError


class SubscriptionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.now=int(datetime(2028,2,29,15,59,59,tzinfo=timezone.utc).timestamp())

    def test_inclusive_day_and_leap_month(self):
        self.assertEqual(as_date(self.now),date(2028,2,29))
        self.assertEqual(end_at('2028-02-29',self.now,True),self.now+1)
        self.assertEqual(period(self.now,''),(date(2028,2,1),date(2028,3,1)))
        self.assertEqual(period(self.now+1,'')[0],date(2028,3,1))
        self.assertEqual(period(self.now,'month=2027-12')[1],date(2028,1,1))

    def test_trial_requires_valid_future_end(self):
        self.assertIsNone(end_at('',self.now,False))
        for value in (None,'','2028-02-28','2028-02-30','2028-3-01',True):
            with self.subTest(value=value),self.assertRaises(AppError):
                end_at(value,self.now,True)

    def test_no_future_or_other_tenant_in_report_query(self):
        for raw in ('tenant=other','month=2028-03','month=2028-02&month=2028-01','month=2028-13','month='):
            with self.subTest(raw=raw),self.assertRaises(AppError):
                period(self.now,raw)

    def test_zero_unlimited_and_price_precision(self):
        plan=dict(label='Sample',price=12345,seats=20,storage=100,agents=5,
                  limits=dict(cases=0,playbooks=None,models=100))
        self.assertEqual(spec(plan),plan)
        for invalid in (dict(price=1.23),dict(price=-1),dict(agents=False),dict(limits={}),
                        dict(limits=dict(plan['limits'],models=-1))):
            with self.assertRaises(AppError):
                spec(dict(plan,**invalid))

    def test_strict_plan_identifier(self):
        self.assertEqual(code('trial-14'),'trial-14')
        for value in ('../unsafe','UPPER','=FORMULA',' x','a',None):
            with self.assertRaises(AppError):
                code(value)
