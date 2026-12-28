"""Exercise independent Web/Worker processes' database contracts on a disposable cluster."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from tracelens.tdp import AppError
from tracelens.playbooks import example


@unittest.skipUnless(os.getenv('TRACELENS_TEST_POSTGRES')=='1','requires a disposable PostgreSQL instance')
class ClusterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tracelens.postgres import Database,credentials,install
        from tracelens.tenants import Enterprise
        install(credentials(True),credentials()['password'])
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.tmp.name)
        roster=cls.root/'roster'
        roster.write_text('ops\nalice\nbob\n')
        cls.prefix='ha-'+secrets.token_hex(5)
        cls.system=[]
        for i,role in enumerate(['web','web','worker','worker']):
            pool=Database(credentials(),size=8)
            f=Enterprise(cls.root,'https://cluster.example.org',pool,roster,['ops'],
                         dict(mode='hybrid',oidc=dict(issuer='https://id.example.org',client_id='sample',
                              secret='fixture-only')),cluster=dict(role=role,name=cls.prefix+'-'+str(i)))
            f.cluster.register()
            cls.system.append(f)

    @classmethod
    def tearDownClass(cls):
        for f in cls.system:
            f.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.a,self.b,left,right=self.system
        self.left,self.right=left.cluster,right.cluster
        self.db=self.a.db
        self.slug=self.prefix+'-'+secrets.token_hex(3)
        self.a.manage('ops','create',dict(slug=self.slug,admin='alice',label='Synthetic',storage=64,seats=5,agents=3))
        self.a.invite(self.a.spaces[self.slug],'alice',{'member':'bob'})
        for fleet in self.system:
            fleet.cluster.refresh()
            fleet.cluster.heartbeat()
        self.team=self.a.spaces[self.slug].team
        self.other=self.b.spaces[self.slug].team
        self.app=self.team.workspace('alice')
        self.app.post('/api/mode',dict(mode='demo'))
        self.scope=self.app.intel.scope()
        self.env={'HTTP_COOKIE':self.team.identity.local_login('alice',{})[1].split(';')[0]}

    def tearDown(self):
        with self.db.raw() as db:
            rev=db.execute('SELECT revision FROM tenants WHERE slug=%s',(self.slug,)).fetchone()[0]
        if self.slug in self.a.spaces:
            self.a.manage('ops','enabled',dict(slug=self.slug,enabled=False,revision=rev))

    def queue(self):
        return self.app.post('/api/playbooks/start',dict(scope=self.scope,id='outbound',sample='timing'))

    def expire(self,job):
        with self.db.raw() as db:
            db.execute('UPDATE cluster_jobs SET expires=0 WHERE id=%s',(job.info['id'],))

    def state(self,job):
        with self.db.raw() as db:
            return db.execute('SELECT state FROM cluster_jobs WHERE id=%s',(job.info['id'],)).fetchone()[0]

    def test_cookie_csrf_logout_and_account_revocation(self):
        a=self.team.identity
        b=self.other.identity
        self.assertEqual(self.b.lookup(self.env).slug,self.slug)
        self.assertEqual(a.current(self.env),b.current(self.env))
        session,token=b.current(self.env)
        self.assertTrue(token)
        b.logout(self.env,session)
        with self.assertRaises(AppError):
            a.current(self.env)
        second={'HTTP_COOKIE':b.local_login('bob',{})[1].split(';')[0]}
        key=a.current(second)[0]['id']
        admin=a.local_login('alice',{})[1].split(';')[0]
        a.manage(a.current({'HTTP_COOKIE':admin})[0],'revoke',dict(id=key))
        with self.assertRaises(AppError):
            b.current(second)

    def test_tenant_disable_and_restore_does_not_restore_sessions(self):
        self.queue()
        job=self.left.claim()
        self.a.manage('ops','enabled',dict(slug=self.slug,enabled=False,revision=2))
        self.b.cluster.refresh()
        self.assertIsNone(self.b.lookup(self.env))
        self.assertEqual(self.state(job),'cancelled')
        self.a.manage('ops','enabled',dict(slug=self.slug,enabled=True,revision=3))
        self.b.cluster.refresh()
        self.assertIsNone(self.b.lookup(self.env))
        self.assertTrue(self.b.spaces[self.slug].team.identity.local_login('alice',{}))

    def test_shared_rate_limit_and_atomic_tickets(self):
        client=secrets.token_hex(12)
        for n in range(25):
            (self.team if n%2 else self.other).identity.rate_limit(client)
        with self.assertRaises(AppError):
            self.other.identity.rate_limit(client)
        other=self.other.workspace('alice')
        payload={'digest':'synthetic'}
        approval=dict(self.app.adviser._issue(payload,'fixture'),consent=True)
        def submit(app):
            try:
                app.adviser._consume(payload,approval,'fixture')
                return True
            except AppError:
                return False
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(submit,[other,self.app])),1)
        self.app.storage.transient.put('test','waiting')
        other.storage.transient.decide('test','skip')
        with self.assertRaises(AppError):
            self.app.storage.transient.decide('test','skip')

    def test_oidc_callback_across_workers_one_use(self):
        a,b=self.team.identity.provider,self.other.identity.provider
        meta=dict(authorization_endpoint=a.issuer+'/auth',token_endpoint=a.issuer+'/token',jwks_uri=a.issuer+'/keys')
        with patch.object(a,'discovery',return_value=meta):
            url,browser=a.begin()
        state=parse_qs(urlsplit(url).query)['state'][0]
        query='state='+state+'&code=test'
        with self.assertRaises(AppError):
            b.finish(query,'different-cookie')
        with patch.object(b,'fetch',side_effect=[dict(id_token='test'),dict(keys=[])]),patch.object(b,'verify',return_value={'sub':'test'}):
            self.assertEqual(b.finish(query,browser),{'sub':'test'})
        with self.assertRaises(AppError):
            a.finish(query,browser)

    def test_atomic_claim_and_stale_writer_rejection(self):
        from tracelens.cluster_state import CURRENT,LostLease
        run=self.queue()
        with ThreadPoolExecutor(2) as pool:
            claims=list(pool.map(lambda n:n.claim(),[self.left,self.right]))
        self.assertEqual(sum(x is not None for x in claims),1)
        stale=next(x for x in claims if x)
        self.expire(stale)
        fresh=(self.right if stale.node is self.left else self.left).claim()
        self.assertEqual(fresh.info['id'],stale.info['id'])
        self.assertGreater(fresh.info['generation'],stale.info['generation'])
        token=CURRENT.set(stale)
        try:
            with self.assertRaises(LostLease),self.app.storage.connect() as db:
                db.execute("UPDATE collaborations SET command='stop' WHERE id=?",(run['id'],))
        finally:
            CURRENT.reset(token)
        fresh.node.execute(fresh)
        self.assertEqual(self.state(fresh),'done')
        self.assertEqual(self.app.workflows.get(self.scope,run['id'])['status'],'finished')

    def test_approval_enqueue_once_and_release_worker(self):
        self.app.post('/api/playbooks/debug',dict(scope=self.scope,book=example(),sample='timing',interactive=True))
        job=self.left.claim()
        self.left.execute(job)
        self.assertEqual(self.state(job),'parked')
        other=self.other.workspace('alice')
        item=next(j for j in other.get('/api/desk')['jobs'] if 'submit' in j['actions'])
        args=dict(scope=self.scope,id=item['id'],action='submit',revision=item['rev'],note='sample',refs=['D001'])
        other.post('/api/desk/act',args)
        with self.assertRaises(AppError):
            self.app.post('/api/desk/act',args)
        other.workflows.pump(self.scope)
        again=self.right.claim()
        self.assertIsNotNone(again)
        self.assertIsNone(self.left.claim())
        self.right.execute(again)
        self.assertEqual(self.state(again),'parked')

    def test_unknown_external_result_never_replayed(self):
        self.queue()
        job=self.left.claim()
        job.effect(True)
        self.expire(job)
        self.assertIsNone(self.right.claim())
        self.assertEqual(self.state(job),'review')
        args=dict(id=job.info['id'],state='review',generation=job.info['generation'],confirmed=True)
        with self.assertRaises(AppError):
            self.a.cluster.manage('alice','/api/cluster/confirm',args)
        self.a.cluster.manage('ops','/api/cluster/confirm',args)
        self.assertEqual(self.state(job),'cancelled')
        self.assertIsNone(self.left.claim())

    def test_drain_prevents_new_work_and_retains_lease(self):
        self.queue()
        job=self.left.claim()
        self.a.cluster.manage('ops','/api/cluster/drain',dict(id=self.left.name,draining=True))
        self.left.heartbeat()
        self.assertTrue(self.left.draining)
        self.assertIsNone(self.left.claim())
        self.left.execute(job)
        self.assertEqual(self.state(job),'done')
        self.a.cluster.manage('ops','/api/cluster/drain',dict(id=self.left.name,draining=False))
        self.left.heartbeat()
        self.assertFalse(self.left.draining)

    def test_autonomous_and_collaboration_queue(self):
        now=int(time.time())
        case=self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=now-86400,time_to=now))
        snap=case['snapshots'][0]['id']
        self.app.post('/api/cases/'+case['id']+'/agent',dict(snapshot_id=snap,budget=2,max_depth=2))
        job=self.left.claim()
        self.left.execute(job)
        self.assertEqual(self.state(job),'done')
        run=self.app.post('/api/collab/start',dict(case_id=case['id'],snapshot_id=snap))
        job=self.right.claim()
        self.right.execute(job)
        self.assertEqual(self.state(job),'done')
        self.assertEqual(self.app.get('/api/collab/'+run['id'])['status'],'finished')

    def test_real_operational_snapshot_omits_identity_and_task_ids(self):
        self.queue()
        controller=self.a.cluster
        controller.telemetry.observe('200 OK',.1)
        text=controller.telemetry.render().decode()
        self.assertIn('tracelens_database_up 1',text)
        self.assertIn('tracelens_cluster_jobs{state="queued"}',text)
        self.assertNotIn(self.slug,text)
        self.assertNotIn('alice',text)
        self.assertNotIn(self.prefix,text)
        summary=controller.dashboard()
        self.assertGreaterEqual(summary['health']['jobs']['queued'],1)
        self.assertTrue(summary['hourly'])
        self.assertGreater(summary['diagnostics']['last'],0)

    def test_redacted_admin_snapshot_and_concurrent_settings(self):
        self.queue()
        admin=self.a.cluster.dashboard()
        for t in admin['tasks']:
            self.assertFalse({'account_id','work_key','doc','checkpoints','token'} & set(t))
        cfg=admin['settings']
        self.a.cluster.manage('ops','/api/cluster/settings',cfg)
        with self.assertRaises(AppError):
            self.b.cluster.manage('ops','/api/cluster/settings',cfg)

    def test_saas_expiration_retires_worker_and_both_web_sessions(self):
        from tracelens.saas import manage,as_date
        code='offer-'+secrets.token_hex(4)
        manage(self.a,'ops','create',dict(code=code,label='Trial',price=0,seats=5,agents=3,
              storage=64,limits=dict(cases=None,playbooks=5,models=0)))
        manage(self.a,'ops','subscribe',dict(slug=self.slug,revision=2,code=code,version=1,
              mode='trial',through=as_date(time.time()).isoformat()))
        self.queue()
        worker=self.left.claim()
        other={'HTTP_COOKIE':self.other.identity.local_login('alice',{})[1].split(';')[0]}
        with self.db.raw() as db:
            db.execute('UPDATE saas_contracts SET until_at=1 WHERE tenant_id=%s',(self.slug,))
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(lambda f:f.expire_due(),[self.a,self.b])),1)
        for system in self.system:
            system.cluster.refresh()
            self.assertNotIn(self.slug,system.spaces)
            self.assertIsNone(system.lookup(self.env))
            self.assertIsNone(system.lookup(other))
        self.assertEqual(self.state(worker),'cancelled')
