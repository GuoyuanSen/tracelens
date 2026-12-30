"""Private report handoffs, tested with the normal workbench and a disposable Team."""
from concurrent.futures import ThreadPoolExecutor
import json
from tempfile import TemporaryDirectory
import time
import unittest

import test_postgres
from test_repairs import create, load, setup_app, submit, evidence
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def request(order, who, rev):
    return dict(scope=SCOPE, confirm=True, order_id=order['id'], rev=rev, reason='time',
                due=int(time.time())+7200, assignee=who)


def action(task, name, **values):
    return dict(scope=SCOPE, confirm=True, action=name, id=task['id'], rev=task['rev'], **values)


class SupplementsTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = setup_app(Application(Storage(tmp.name)))
        self.order = create(self.app, load(self.app))
        self.meta = dict(scope=SCOPE, order_id=self.order['id'])

    def post(self, name, args):
        return self.app.post('/api/supplements/'+name, args)

    def start(self):
        submit(self.app, self.order)
        meta = self.post('options', self.meta)
        return self.post('create', request(self.order, 'local', meta['rev']))

    def test_hand_off_and_confirm_only_a_reference(self):
        with self.assertRaises(AppError):
            self.post('options',self.meta)
        task = self.start()
        self.assertEqual(task['state'], 'open')
        board = self.app.get('/api/workspace')['inbox']
        self.assertEqual(board['counts']['repairs'], 1)
        self.assertEqual(board['counts']['evidence'], 1)
        self.assertEqual(board['counts']['mine'], 1)
        self.assertEqual(self.app.get('/api/inbox')['items'],board['items'])
        with self.assertRaises(AppError):
            self.post('act',action(task,'respond',reference='QA-01'))
        accepted = self.post('act',action(task,'accept'))
        with self.assertRaises(AppError):
            self.post('act',action(accepted,'respond',reference='https://private.invalid/evidence'))
        result = self.post('act',action(accepted,'respond',reference='QA-01'))
        with self.assertRaises(AppError):
            self.post('act',action(accepted,'respond',reference='QA-02'))
        receipt = self.post('act', action(result,'verify'))
        self.assertEqual(receipt['state'],'received')
        self.assertEqual([h['state'] for h in receipt['history']],['open','accepted','submitted','received'])
        self.assertEqual(self.post('options',self.meta)['records'][0]['reference'],'QA-01')
        detail = self.app.post('/api/repairs/detail',dict(scope=SCOPE,id=self.order['id']))
        self.assertEqual((detail['state'],detail['due']),('submitted',self.order['due']))
        self.assertIsNone(detail['verification'])
        only, = self.app.get('/api/inbox')['items']
        self.assertEqual(only['kind'],'repair')
        self.assertTrue(only['supplement'])

    def test_concurrent_requests_and_cancel(self):
        submit(self.app,self.order)
        meta = self.post('options',self.meta)
        body = request(self.order,'local',meta['rev'])
        def try_post(_):
            try:
                return self.post('create',body)['id']
            except AppError as e:
                return e.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(try_post,range(2)))
        self.assertEqual(results.count(409),1)
        key = next(k for k in results if isinstance(k,str))
        row = self.post('detail',dict(scope=SCOPE,id=key))
        with self.assertRaises(AppError):
            self.post('act',dict(action(row,'accept'),scope='local://offline'))
        self.assertEqual(self.post('act',action(row,'cancel'))['state'],'cancelled')
        with self.assertRaises(AppError):
            self.post('act',action(row,'accept'))

    def test_input_bounds_and_order_revision(self):
        submit(self.app,self.order)
        meta = self.post('options',self.meta)
        body = request(self.order,'local',meta['rev'])
        for fields in (dict(rev=True),dict(rev=meta['rev']+1),dict(assignee='peer'),dict(confirm=False),
                       dict(reason='anything'),dict(due=0),dict(due=meta['now']+32*86400),dict(note='extra')):
            with self.subTest(fields=fields),self.assertRaises(AppError):
                self.post('create',dict(body, **fields))

    def test_real_retest_ends_the_earlier_request(self):
        task = self.start()
        order = self.app.post('/api/repairs/detail',dict(scope=SCOPE,id=self.order['id']))
        check = self.app.post('/api/repairs/verify',dict(scope=SCOPE,id=order['id'],rev=order['rev'],evidence=evidence()))
        self.assertEqual(check['state'],'verified')
        with self.assertRaises(AppError):
            self.post('act',action(task,'accept'))
        self.assertFalse(any(i['kind']=='supplement' for i in self.app.get('/api/inbox')['items']))


@unittest.skipUnless(test_postgres.ENABLED,'requires a disposable PostgreSQL instance')
class PostgresHandoffs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def test_team_handoffs_and_revocation(self):
        f=test_postgres.PostgresTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        alice, other = f.login('alice',f.east), f.login('alice',f.south)
        def grant(roles):
            bob=next(r for r in f.call('/api/identity',alice)[1]['members'] if r['name']=='bob')
            f.call('/api/identity/member',alice,dict(member='bob',roles=roles,profile='operator',unit='SOC',
                   rev=bob['rev'],revision=bob['revision']))
            return f.login('bob',f.east)
        bob=grant(['analyst'])
        for session in (alice,other,bob):
            f.call('/api/mode',session,dict(mode='demo'))
        f.call('/api/vulns/demo',alice,dict(scope=SCOPE,confirm=True))
        row=next(i for i in f.call('/api/vulns',alice)[1]['items'] if i['cve']=='CVE-2099-0003')
        order=f.call('/api/repairs/create',alice,dict(scope=SCOPE,vid=row['id'],rev=row['rev'],
                     assignee='alice',minutes=60,goal='归档服务复测'))[1]
        job=next(j for j in f.call('/api/desk',alice)[1]['jobs'] if j['id']==order['job'])
        f.call('/api/desk/act',alice,dict(scope=SCOPE,id=job['id'],action='submit',revision=job['rev'],
               performed=int(time.time())-5,note='变更登记完成'))
        opt=f.call('/api/supplements/options',alice,dict(scope=SCOPE,order_id=order['id']))[1]
        self.assertIn('bob',opt['members'])
        body=request(order,'bob',opt['rev'])
        task=f.call('/api/supplements/create',alice,body)[1]
        self.assertFalse(f.call('/api/inbox',other)[1]['items'])
        f.call('/api/supplements/detail',other,dict(scope=SCOPE,id=task['id']),status=404)
        inbox=f.call('/api/inbox',bob)[1]
        item=next(i for i in inbox['items'] if i['kind']=='supplement')
        self.assertEqual(item['response_action'],'accept')
        for private in (row['asset_id'],row['cve'],row['ip'],row['id'],order['id'],order['goal']):
            self.assertNotIn(private,json.dumps(item,ensure_ascii=False))
        f.call('/api/supplements/act',alice,action(task,'accept'),status=403)
        taken=f.call('/api/supplements/act',bob,action(task,'accept'))[1]
        report=f.call('/api/supplements/act',bob,action(taken,'respond',reference='CHG-002'))[1]
        f.call('/api/supplements/act',alice,action(report,'verify'))
        self.assertFalse(any(i['kind']=='supplement' for i in f.call('/api/inbox',bob)[1]['items']))
        second=f.call('/api/supplements/create',alice,body)[1]
        grant(['reviewer'])
        bob=grant(['analyst'])
        f.call('/api/supplements/act',bob,action(second,'accept'),status=403)
        f.call('/api/supplements/act',alice,action(second,'cancel'))
        empty=f.call('/api/search',bob,dict(scope=SCOPE,q=row['cve']))[1]
        self.assertFalse(empty['items'])
        self.assertEqual(f.call('/api/search',alice,dict(scope=SCOPE,q=row['cve']))[1]['items'][0]['kind'],'vuln')
