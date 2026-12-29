"""Offline Desk bridge tests, using fresh private stores and a synthetic Team roster."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from tracelens import repair_desk
from tracelens.desk import scope_key
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.at=int(time.time())-120
        self.order=dict(id=uuid.uuid4().hex,vid=uuid.uuid4().hex,round=1,created=self.at,
                        goal='合成工单 · 核对变更记录',priority='P1',due=self.at+60,minutes=1,
                        baseline=dict(asset_id='asset-private',ip='192.0.2.47',evidence='private-raw'),
                        history=[dict(note='private-note')])

    def start(self,app,assignee):
        self.app=app
        self.desk=app.desk
        self.scope=app.intel.scope()
        self.order.update(owner=self.desk.actor,assignee=assignee)

    def assign(self):
        with self.desk.connect(True) as db:
            j=repair_desk.assign(self.desk,db,self.scope,self.order)
        self.order['job']=j['id']
        return j

    def read(self):
        with self.desk.connect() as db:
            return repair_desk.read(self.desk,db,self.scope,self.order)

    def act(self,app,j,**changes):
        body=dict(scope=self.scope,id=j['id'],revision=j['rev'],performed=self.at+75,
                  note='已核对合成变更单',action='submit')
        return app.post('/api/desk/act',dict(body,**changes))

    def options(self,app):
        with app.desk.connect() as db:
            return repair_desk.members(app.desk,db)


class LocalTests(Fixture):
    def setUp(self):
        super().setUp()
        self.start(Application(Storage(self.root,managed=dict(tdp_url='',ai_url=''))),'local')

    def test_assignment_and_events_roll_back_together(self):
        self.assertEqual(self.options(self.app),['local'])
        for changes in (dict(owner='elsewhere'),dict(assignee='elsewhere'),dict(assignee=''),
                        dict(goal=' '),dict(goal='a'*121),dict(priority='other')):
            with self.assertRaises(AppError),self.desk.connect(True) as db:
                repair_desk.assign(self.desk,db,self.scope,dict(self.order,**changes))
        with self.assertRaisesRegex(RuntimeError,'abort'),self.desk.connect(True) as db:
            j=repair_desk.assign(self.desk,db,self.scope,self.order)
            order=dict(self.order,job=j['id'])
            self.assertEqual(repair_desk.read(self.desk,db,self.scope,order),j)
            repair_desk.notify(self.desk,db,self.scope,order,'warning')
            raise RuntimeError('abort')
        data=self.app.get('/api/desk')
        for key in ('jobs','events','notices'):
            self.assertEqual(data[key],[])

    def test_only_explicit_valid_receipt_even_when_late(self):
        j=self.assign()
        self.assertTrue(j['repair'])
        self.assertEqual((j['run'],j['owner'],j['due']),(self.order['id'],'local',self.order['due']))
        self.desk.housekeeping(self.scope)
        self.assertEqual(self.read(),j)
        data=self.app.get('/api/desk')
        self.assertEqual(data['jobs'][0]['actions'],['submit'])
        self.assertEqual(data['stats']['expired'],1)
        for action in ('cancel','move','replace','approve','reject','take','return','revise'):
            with self.subTest(action=action),self.assertRaises(AppError):
                self.act(self.app,j,action=action,member='local')
        for bad in [dict(performed=t) for t in (None,True,0,-1,1.0,'23',self.at+3600)]+[
                dict(note=' '),dict(note='x'*501),dict(refs=['private-raw']),dict(revision=True),
                dict(scope='other'),dict(revision=2)]:
            with self.subTest(bad=bad),self.assertRaises(AppError):
                self.act(self.app,j,**bad)
        self.assertEqual(self.read(),j)
        with patch.object(self.app.workflows,'pump') as pump:
            result=self.act(self.app,j)
            pump.assert_not_called()
        self.assertEqual(result['run_id'],self.order['id'])
        receipt=self.read()
        self.assertEqual((receipt['status'],receipt['writer'],receipt['performed'],receipt['opinion']),
                         ('submitted','local',self.at+75,'已核对合成变更单'))
        self.assertEqual(receipt['due'],j['due'])
        self.assertTrue(receipt['expired'])
        with self.assertRaises(AppError):
            self.act(self.app,receipt)
        with self.assertRaises(AppError),self.desk.connect(True) as db:
            repair_desk.move(self.desk,db,self.scope,self.order,'local','private-note')

    def test_one_receipt_per_round_and_no_reuse(self):
        j=self.assign()
        def send(note):
            try:
                return self.act(self.app,j,note=note)['status']
            except AppError as err:
                return err.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(send,['合成 A','合成 B']),['submitted',409])
        old=self.read()
        self.order['round']+=1
        second=self.assign()
        self.assertEqual(second['due'],old['due'])
        self.assertEqual(second['round'],2)
        self.assertNotEqual(second['id'],old['id'])
        self.assertNotEqual(second['node'],old['node'])
        self.assertFalse({'performed','writer','opinion'} & second.keys())
        with self.desk.connect() as db:
            self.assertEqual(repair_desk.read(self.desk,db,self.scope,dict(self.order,round=1,job=old['id'])),old)
            for scope,changes in [('other',{}),(self.scope,dict(id='0'*32)),(self.scope,dict(job=old['id']))]:
                with self.assertRaises(AppError):
                    repair_desk.read(self.desk,db,scope,dict(self.order,**changes))

    def test_subscribed_repairs_remain_internal(self):
        with self.desk.connect(True) as db:
            db.execute('INSERT INTO desk.optin VALUES(?,?,?)',('local',scope_key(self.scope),'fake'))
        j=self.assign()
        self.assertFalse(j['trial'])
        self.act(self.app,j)
        with self.desk.connect(True) as db:
            for stage in ('warning','overdue'):
                repair_desk.notify(self.desk,db,self.scope,self.order,stage)
            cancelled=repair_desk.cancel(self.desk,db,self.scope,self.order,'private-note')
            self.assertEqual(cancelled['status'],'cancelled')
            self.assertEqual(cancelled['opinion'],'已核对合成变更单')
            repair_desk.notify(self.desk,db,self.scope,self.order,'overdue')
        notices=self.app.get('/api/desk')['notices']
        self.assertCountEqual([n['action'] for n in notices],
                              ['assigned','submit','repair_warning','repair_overdue','cancel'])
        self.assertTrue(all(n['delivery']=='internal' for n in notices))


class TeamTests(Fixture):
    def setUp(self):
        super().setUp()
        self.roster=self.root/'roster'
        self.roster.write_text('admin\nlead\nbob\ncarol\nreview\naudit\n')
        self.team=Team(self.root/'team','https://example.org',roster=self.roster,review_admins=['admin'])
        self.addCleanup(self.team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.admin,lead,self.bob,self.carol,self.review,self.audit=[
                self.team.workspace(name) for name in self.roster.read_text().splitlines()]
        self.start(lead,'bob')
        for name,role in [('lead','lead'),('bob','analyst'),('carol','analyst'),('review','reviewer'),('audit','auditor')]:
            self.grant(name,[role])

    def grant(self,name,roles,profile='standard'):
        ids=self.team.identity
        with ids.connect() as db:
            user=ids.member(db,name)
        ids.manage({'user':'admin'},'member',dict(member=name,roles=roles,profile=profile,
                   revision=user['revision'],rev=user['rev']))

    def test_private_order_and_scope_never_cross_accounts(self):
        self.assertEqual(self.options(self.app),['lead','bob','carol'])
        self.assertEqual(self.options(self.bob),['bob'])
        self.assertEqual(self.options(self.audit),[])
        j=self.assign()
        self.assertEqual(self.app.get('/api/desk')['jobs'][0]['actions'],[])
        self.assertEqual(self.review.get('/api/desk')['jobs'],[])
        self.assertEqual(self.bob.desk.dashboard('other')['jobs'],[])
        for app in (self.admin,self.audit,self.bob):
            data=app.get('/api/desk')
            visible=data['jobs'][0]
            self.assertEqual(visible['actions'],['submit'] if app==self.bob else [])
            self.assertNotIn('run',visible)
            self.assertEqual(visible['label'],self.order['goal'])
            for value in (self.order['id'],self.order['vid'],'192.0.2.47','asset-private','private-raw','private-note'):
                self.assertNotIn(value,json.dumps(data))
            with app.desk.connect() as db,self.assertRaises(AppError):
                repair_desk.read(app.desk,db,self.scope,self.order)
        for app in (self.app,self.admin,self.audit,self.review,self.carol):
            with self.assertRaises(AppError):
                self.act(app,j)
        for action in ('move','cancel'):
            with self.assertRaises(AppError):
                self.act(self.bob,j,action=action,member='carol')
        result=self.act(self.bob,j)
        self.assertIsNone(result['run_id'])
        self.assertEqual(self.read()['writer'],'bob')

    def test_move_invalidates_old_access_and_keeps_deadline(self):
        j=self.assign()
        with self.desk.connect(True) as db:
            moved=repair_desk.move(self.desk,db,self.scope,self.order,'carol','private-note')
            self.order['assignee']='carol'
            repair_desk.notify(self.desk,db,self.scope,self.order,'overdue')
        self.assertEqual((moved['id'],moved['round'],moved['due']),(j['id'],1,j['due']))
        self.assertGreater(moved['rev'],j['rev'])
        old=self.bob.get('/api/desk')
        self.assertFalse(old['jobs'] or old['events'] or any(n['job'] for n in old['notices']))
        with self.assertRaises(AppError):
            self.act(self.bob,moved)
        with self.assertRaises(AppError):
            self.act(self.carol,j)
        for app in (self.app,self.carol):
            data=app.get('/api/desk')
            self.assertNotIn('private-note',json.dumps(data))
            self.assertEqual(data['notices'][0]['action'],'repair_overdue')
        self.act(self.carol,moved,note='变更已完成\n合成回执 12')
        self.assertEqual(self.read()['writer'],'carol')
        self.assertEqual(self.read()['opinion'],'变更已完成\n合成回执 12')

    def test_recheck_both_sides_and_allow_owner_to_cancel(self):
        j=self.assign()
        for name,roles,profile in [('bob',[],'standard'),('bob',['analyst'],'read'),
                                   ('lead',[],'standard'),('lead',['lead'],'read')]:
            self.grant(name,roles,profile)
            with self.subTest(name=name,profile=profile):
                self.assertNotIn('bob',self.options(self.app))
                self.assertEqual(self.bob.get('/api/desk')['jobs'],[])
                with self.assertRaises(AppError):
                    self.act(self.bob,j)
            self.grant(name,['lead' if name=='lead' else 'analyst'])
        ids=self.team.identity
        profile=ids.manage({'user':'admin'},'profile',dict(label='合成调查',caps=['investigate']))
        self.grant('bob',['analyst'],profile['id'])
        self.assertIn('bob',self.options(self.app))
        ids.manage({'user':'admin'},'profile',dict(profile,label='合成只读',caps=[]))
        with self.assertRaises(AppError):
            self.act(self.bob,j)
        self.grant('bob',['analyst'])
        self.roster.write_text('admin\nlead\ncarol\nreview\naudit\n')
        self.assertNotIn('bob',self.options(self.app))
        with self.assertRaises(AppError):
            self.act(self.bob,j)
        with self.desk.connect(True) as db:
            moved=repair_desk.move(self.desk,db,self.scope,self.order,'carol','private-note')
            self.order['assignee']='carol'
            repair_desk.cancel(self.desk,db,self.scope,self.order,'private-note')
        with self.assertRaises(AppError):
            self.act(self.carol,moved)
        self.assertEqual(self.read()['status'],'cancelled')
        self.assertNotIn('private-note',json.dumps(self.carol.get('/api/desk')))


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES')=='1','requires a disposable PostgreSQL instance')
class PostgresTests(Fixture):
    def test_tenant_and_profile_isolation(self):
        from test_postgres import PostgresTests as TenantFixture
        TenantFixture.setUpClass()
        self.addCleanup(TenantFixture.tearDownClass)
        f=TenantFixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        alice,bob,other=f.a.team.workspace('alice'),f.a.team.workspace('bob'),f.b.team.workspace('alice')
        for app in (alice,bob,other):
            app.post('/api/mode',dict(mode='demo'))
        self.start(alice,'bob')
        self.assertEqual(self.options(alice),['alice'])
        f.a.team.identity.manage({'user':'alice'},'member',dict(member='bob',roles=['analyst'],
                                  profile='operator',revision=0,rev=0))
        j=self.assign()
        self.assertTrue(j['trial'])
        self.assertEqual(other.get('/api/desk')['jobs'],[])
        with other.desk.connect() as db,self.assertRaises(AppError):
            repair_desk.read(other.desk,db,self.scope,self.order)
        with self.assertRaises(AppError):
            self.act(other,j)
        self.assertNotIn(self.order['id'],json.dumps(bob.get('/api/desk')))
        self.assertIsNone(self.act(bob,j)['run_id'])
        self.assertEqual(self.read()['writer'],'bob')
        self.assertEqual(other.get('/api/desk')['events'],[])
