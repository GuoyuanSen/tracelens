"""Opt-in integration tests. Run only against the isolated, disposable CI cluster."""
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.team import Team
from tracelens.tdp import AppError
from tracelens.playbooks import example

ORIGIN='https://trace.example.org'
ENABLED=os.environ.get('TRACELENS_TEST_POSTGRES')=='1'


@unittest.skipUnless(ENABLED,'requires a disposable PostgreSQL instance')
class PostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tracelens.postgres import Database, install, credentials
        install(credentials(True),credentials()['password'])
        cls.db=Database(credentials())

    @classmethod
    def tearDownClass(cls):
        cls.db.pool.close()

    def setUp(self):
        from tracelens.tenants import Enterprise
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.roster=self.root/'roster'
        self.roster.write_text('ops\nalice\nbob\ncarol\n')
        self.origin=ORIGIN
        self.east='east-'+secrets.token_hex(4)
        self.south='south-'+secrets.token_hex(4)
        no_threads=patch('tracelens.watch.Watch.start')
        no_threads.start()
        self.addCleanup(no_threads.stop)
        self.fleet=Enterprise(self.root,ORIGIN,self.db,self.roster,['ops'],{},
                              settings={self.east:{'tdp_url':'https://east.example.org'}})
        self.addCleanup(self.close)
        for slug in (self.east,self.south):
            self.fleet.manage('ops','create',dict(slug=slug,admin='alice',seats=2,agents=1,storage=1,label=slug))
        self.a=self.fleet.spaces[self.east]
        self.b=self.fleet.spaces[self.south]
        self.fleet.invite(self.a,'alice',{'member':'bob'})

    def close(self):
        for space in tuple(self.fleet.spaces.values()):
            space.close()

    def call(self,path,session=('',''),body=None,status=200,**fields):
        raw=json.dumps(body).encode()
        env=dict(PATH_INFO=path,REQUEST_METHOD='POST' if body is not None else 'GET',
                 HTTP_ORIGIN=ORIGIN,HTTP_HOST=ORIGIN[8:],CONTENT_TYPE='application/json',
                 CONTENT_LENGTH=str(len(raw)),HTTP_COOKIE=session[0],HTTP_X_TRACELENS_TOKEN=session[1])
        env['wsgi.input']=io.BytesIO(raw)
        env.update(fields)
        resp=[]
        data=b''.join(self.fleet(env,lambda code,headers:resp.extend((int(code[:3]),dict(headers)))))
        self.assertEqual(resp[0],status,(path,data[:90]))
        return resp[1],json.loads(data) if data else None

    def login(self,user,slug):
        headers,_=self.call('/auth/local',body={},HTTP_TRACELENSUSER=user,HTTP_X_TRACELENS_LOGIN='1',
                            HTTP_X_TRACELENS_TENANT=slug)
        cookie=headers['Set-Cookie'].split(';')[0]
        info=self.call('/api/bootstrap',(cookie,''))[1]
        return cookie,info['token']

    def test_platform_restricted_to_metadata_and_directory(self):
        ops=self.login('ops','')
        self.assertTrue(self.call('/api/bootstrap',ops)[1]['platform'])
        self.call('/api/cases',ops,status=403)
        self.call('/api/identity',ops,status=403)
        self.call('/api/tenants/switch',ops,dict(slug=self.east),403)
        self.call('/api/tenants/create',ops,dict(slug='untrusted',admin='ops',seats=10,storage=1,agents=1,label='test'),400)
        session=self.login('alice',self.east)
        self.call('/api/tenants',session,status=403)
        self.call('/api/tenants/enabled',session,dict(slug=self.south,enabled=False,revision=1),403)
        self.call('/api/tenants/invite',self.login('bob',self.east),dict(member='carol'),403)

    def test_tenant_context_switch_invalidates_old_session_and_ignores_headers(self):
        old=self.login('alice',self.east)
        self.call('/api/mode',old,dict(mode='demo'))
        case=self.call('/api/investigate',old,dict(ip='192.0.2.20',time_from=1,time_to=500))[1]
        forged=self.call('/api/bootstrap',old,HTTP_X_TRACELENS_TENANT=self.south,HTTP_TRACELENSUSER='ops')[1]
        self.assertEqual((forged['account'],forged['tenant']),('alice',self.east))
        self.call('/api/tenants/switch',self.login('bob',self.east),dict(slug=self.south),403)
        headers,_=self.call('/api/tenants/switch',old,dict(slug=self.south))
        self.call('/api/bootstrap',old,status=401)
        session=(headers['Set-Cookie'].split(';')[0],'')
        new=self.call('/api/bootstrap',session)[1]
        self.assertEqual(new['tenant'],self.south)
        self.assertNotEqual(new['token'],old[1])
        self.call('/api/cases',(session[0],old[1]),status=403)
        new_session=(session[0],new['token'])
        self.assertEqual(self.call('/api/cases',new_session)[1],[])
        self.call('/api/cases/'+case['id'],new_session,status=404)
        self.call('/api/cases/'+case['id']+'/export',new_session,status=404)
        self.assertEqual(self.call('/api/identity',new_session)[1]['members'][0]['name'],'alice')

    def test_rls_forced_even_for_unfiltered_queries_and_with_check(self):
        import psycopg
        from tracelens.postgres import TABLES
        for slug,name,value in ((self.east,'alice','one'),(self.east,'bob','two'),(self.south,'alice','three')):
            with self.db.connect(slug,name) as tx:
                tx.execute('INSERT INTO cases VALUES(?,?,?)',('same',value,1))
        with self.db.connect(self.east,'alice') as tx:
            self.assertEqual(tx.db.execute('SELECT document FROM cases').fetchall(),[('one',)])
            self.assertEqual(tx.db.execute('UPDATE cases SET updated_at=2').rowcount,1)
        with self.assertRaises(psycopg.errors.InsufficientPrivilege), self.db.connect(self.east,'alice') as tx:
            tx.db.execute('UPDATE cases SET tenant_id=%s',(self.south,))
        with self.assertRaises(psycopg.errors.InsufficientPrivilege), self.db.connect(self.east,'alice') as tx:
            tx.db.execute("INSERT INTO cases(id,document,updated_at,account_id) VALUES('other','demo',1,'bob')")
        with self.db.raw() as conn:
            for name in TABLES:
                self.assertIsNone(conn.execute('SELECT 1 FROM '+name+' LIMIT 1').fetchone(),name)
            self.assertFalse(conn.execute("SELECT has_table_privilege('cases','TRUNCATE')").fetchone()[0])

    def test_pool_reuse_after_rollback_and_concurrency(self):
        from tracelens.postgres import Database,credentials
        one=Database(credentials(),size=1)
        self.addCleanup(one.pool.close)
        def check(slug):
            with one.connect(slug,'alice') as tx:
                self.assertEqual(tx.db.execute("SELECT current_setting('tl.tenant')").fetchone()[0],slug)
                tx.rollback()
                self.assertEqual(tx.db.execute("SELECT current_setting('tl.tenant')").fetchone()[0],slug)
            with one.raw() as db:
                self.assertIsNone(db.execute("SELECT nullif(current_setting('tl.tenant',true),'')").fetchone()[0])
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(check,[self.east,self.south]*8))

    def test_agent_slots_and_storage_caps_are_transactional(self):
        a,b,c=self.a.team.workspace('alice'),self.a.team.workspace('bob'),self.b.team.workspace('alice')
        a.agent._claim('test')
        c.agent._claim('test')
        with self.assertRaises(AppError):
            b.agent._claim('next')
        a.agent._release('test')
        b.agent._claim('next')
        b.agent._release('next')
        c.agent._release('test')
        with self.assertRaises(AppError), a.storage.connect() as tx:
            tx.execute('INSERT INTO cases VALUES(?,?,?)',('huge','x'*1100000,1))
        with a.storage.connect() as tx:
            self.assertFalse(tx.execute('SELECT 1 FROM cases').fetchone())
        with self.assertRaises(AppError):
            self.fleet.invite(self.a,'alice',dict(member='carol'))
        self.assertNotIn('carol',self.a.members)
        self.fleet.invite(self.b,'alice',dict(member='carol'))
        self.assertIn('carol',self.b.members)

    def test_isolated_private_data_sources_memory_and_audit(self):
        a,b=self.a.team.workspace('alice'),self.b.team.workspace('alice')
        a.post('/api/config',dict(tdp_key='a-key',tdp_secret='a-secret'))
        self.assertFalse(b.storage.config().get('tdp_key'))
        for app in (a,b):
            app.post('/api/mode',dict(mode='demo'))
        case=a.post('/api/investigate',dict(ip='192.0.2.10',time_from=1,time_to=90))
        self.assertEqual(a.post('/api/memory/overview',{})['cases'],1)
        self.assertEqual(b.post('/api/memory/overview',{})['cases'],0)
        self.assertNotIn(case['id'],json.dumps(b.get('/api/workspace/library')))
        self.a.team.identity.log('bob','change',detail='east-private')
        info=self.call('/api/identity',self.login('alice',self.south))[1]
        self.assertNotIn('east-private',json.dumps(info))
        self.assertEqual(self.a.team.identity.capabilities('bob'),[])
        self.assertNotIn('bob',self.b.team.accounts())

    def test_oidc_same_subject_independent_groups_and_switch_reauth(self):
        from tracelens.tenants import Enterprise
        provider=dict(issuer='https://sso.example.org',client_id='portal',secret='test-only')
        config={self.east:{'groups':{'east':{'profile':'read'}}},self.south:{'groups':{'south':{'profile':'operator'}}}}
        multi=Enterprise(self.root,ORIGIN,self.db,self.roster,['ops'],dict(mode='hybrid',oidc=provider),config)
        self.fleet=multi
        a=multi.spaces[self.east].team.identity
        b=multi.spaces[self.south].team.identity
        claims=dict(sub='fixture-'+secrets.token_hex(12),groups=['east'],expires=int(time.time())+180)
        self.assertIsNone(b.enterprise_login(claims,{}))
        # The second eastern seat is released explicitly before auto-provisioning.
        a.manage({'user':'alice'},'enabled',dict(member='bob',enabled=False,rev=0,revision=0))
        value=a.enterprise_login(claims,{})[1].split(';')[0]
        b.enterprise_login(dict(claims,groups=['south']),{})
        boot=self.call('/api/bootstrap',(value,''))[1]
        self.assertEqual(boot['permissions'],[])
        self.assertEqual({item['slug'] for item in boot['tenants']},{self.east,self.south})
        with patch.object(b.provider,'begin',return_value=('https://sso.example.org/login','a'*45)):
            headers,result=self.call('/api/tenants/switch',(value,boot['token']),dict(slug=self.south))
        self.assertEqual(result['url'],'https://sso.example.org/login')
        with patch.object(b.provider,'finish',return_value=dict(claims,groups=['south'])):
            bound=headers['Set-Cookie'].split(';')[0]
            headers,_=self.call('/auth/callback',(bound+'; '+value,''),status=303)
        cookie=headers['Set-Cookie'].split(';')[0]
        newer=self.call('/api/bootstrap',(cookie,''))[1]
        self.assertEqual(newer['tenant'],self.south)
        self.assertIn('investigate',newer['permissions'])
        self.call('/api/bootstrap',(value,''),status=401)

    def test_approval_isolation_and_resume(self):
        a,b=self.a.team.workspace('alice'),self.b.team.workspace('alice')
        scope=a.intel.scope()
        run=a.workflows.start(scope,dict(book=example(),sample='timing',interactive=True),draft=True)
        until=time.monotonic()+15
        while time.monotonic()<until:
            jobs=a.get('/api/desk')['jobs']
            if jobs:break
            time.sleep(.05)
        self.assertTrue(jobs)
        self.assertFalse(b.get('/api/desk')['jobs'])
        for action in ('submit','approve'):
            until=time.monotonic()+10
            while time.monotonic()<until:
                job=next((j for j in a.get('/api/desk')['jobs'] if action in j['actions']),None)
                if job:break
                time.sleep(.04)
            self.assertIsNotNone(job)
            args=dict(scope=scope,id=job['id'],action=action,revision=job['rev'],note='fixture',refs=['D001'])
            with self.assertRaises(AppError):
                b.post('/api/desk/act',args)
            a.post('/api/desk/act',args)
        until=time.monotonic()+10
        while time.monotonic()<until:
            flow=a.workflows.get(scope,run['id'])
            if flow['status']=='finished':break
            time.sleep(.04)
        self.assertEqual(flow['status'],'finished')
        self.assertFalse(b.get('/api/desk')['jobs'])

    def test_disable_restore_mcp_and_background(self):
        ops=self.login('ops','')
        actor=self.login('alice',self.east)
        app=self.a.team.workspace('alice')
        app.mcp.configure(dict(app.mcp.policy(),enabled=True))
        secret=app.mcp.issue(dict(name='SDK',days=1,mode='demo'))['token']
        app.mcp.authenticate(secret)
        def mcp(slug):
            self.call('/t/'+slug+'/mcp',body={},status=401,HTTP_AUTHORIZATION='Bearer '+secret)
        mcp(self.south)
        self.call('/api/tenants/enabled',ops,dict(slug=self.east,enabled=False,revision=1))
        self.call('/api/bootstrap',actor,status=401)
        self.assertFalse(app.watch.scheduler_allowed())
        mcp(self.east)
        self.call('/api/tenants/enabled',ops,dict(slug=self.east,enabled=True,revision=1),409)
        self.call('/api/tenants/enabled',ops,dict(slug=self.east,enabled=True,revision=2))
        mcp(self.east)
        self.call('/api/bootstrap',actor,status=401)
        self.assertFalse(app.watch.scheduler_allowed())
        self.assertTrue(self.login('alice',self.east))

    def test_administrator_handover(self):
        actor=self.login('alice',self.east)
        self.fleet.manage('ops','admin',dict(slug=self.east,admin='bob',revision=1))
        self.assertEqual(self.a.team.review_admins,{'bob'})
        self.call('/api/bootstrap',actor,status=401)
        self.assertFalse(self.call('/api/identity',self.login('alice',self.east))[1]['me']['admin'])
        self.assertTrue(self.call('/api/identity',self.login('bob',self.east))[1]['me']['admin'])

    def test_migration_from_previous_schema_and_atomic_rollback(self):
        from tracelens.migrate import transfer
        from tracelens import migrate
        target='import-'+secrets.token_hex(4)
        source=self.root/'before'
        roster=self.root/'legacy-users'
        roster.write_text('alice\nbob\ncarol\n')
        legacy=Team(source,ORIGIN,roster=roster,review_admins=['alice'])
        self.addCleanup(legacy.stop)
        app=legacy.workspace('alice')
        app.post('/api/mode',dict(mode='demo'))
        app.post('/api/investigate',dict(ip='192.0.2.10',time_from=1,time_to=60))
        args=(source,{'alice','bob','carol'},{'alice'},{'ops'})
        with self.assertRaises(ValueError):
            transfer(source,{'alice','ops'},{'alice'},{'ops'})
        with patch.object(migrate,'DEFAULT',target):
            before=transfer(*args)
            with self.assertRaises(AppError):
                transfer(*args,'import',self.db,seats=1)
            self.assertEqual(transfer(*args,'import',self.db),before)
            self.assertEqual(transfer(*args,'verify',self.db),before)
            with self.assertRaises(ValueError):
                transfer(*args,'import',self.db)
            self.assertFalse((source/target).exists())
            self.assertEqual(transfer(*args),before)
        with self.db.connect(target,'alice') as tx:
            self.assertEqual(tx.execute('SELECT count(*) FROM cases').fetchone()[0],1)
