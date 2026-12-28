"""Opt-in Web/Worker coordination for the PostgreSQL Team deployment."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import signal
import threading
import time
import uuid

import psycopg
from psycopg_pool import PoolTimeout

from . import __version__, replay
from .agent import Plan
from .observability import Telemetry, snapshot
from .cluster_state import CURRENT, NOW, OFFLINE, LostLease, clear_access, fence
from .models import number
from .postgres import bind
from .tdp import AppError

PERIODIC=('watch','triggers','taxii','notify')
RUNS=('agent','collab','playbook')
PULSE=5


def record(db,actor,action,ref,detail=''):
    db.execute(f'INSERT INTO cluster_history(at,actor,action,ref,detail) VALUES({NOW},%s,%s,%s,%s)',
               (actor,action,ref,detail))


def rows(cur):
    return [dict(zip([c.name for c in cur.description],row)) for row in cur]


def key_for(run):
    return 'run/'+run


def release(db,slug,user,key):
    if key.startswith('run/'):
        bind(db,slug,user)
        db.execute("DELETE FROM investigation_lease WHERE run_id=%s",(key[4:],))


class Claim:
    def __init__(self,controller,job):
        self.node=controller
        self.info=job
        self.guard=(job['id'],job['generation'],controller.boot)
        self.revision=None

    def effect(self,start):
        with self.node.db.connect(self.info['tenant_id'],self.info['account_id']) as tx:
            conn=tx.db
            fence(conn)
            conn.execute('UPDATE cluster_jobs SET external=%s WHERE id=%s',(start,self.info['id']))

    def checkpoint(self,name,value=None,tx=None):
        if tx is None:
            with self.node.db.connect(self.info['tenant_id'],self.info['account_id']) as tx:
                return self.checkpoint(name,value,tx)
        fence(tx.db)
        if value is None:
            result=tx.db.execute('SELECT checkpoints -> %s::text FROM cluster_payload WHERE id=%s',
                                 (name,self.info['id'])).fetchone()
            return result[0] if result else None
        tx.db.execute('UPDATE cluster_payload SET checkpoints=checkpoints || %s::jsonb WHERE id=%s',
                      (json.dumps({name:value}),self.info['id']))

    def complete(self,conn,status='done',message=''):
        fence(conn)
        job=self.info
        periodic=job['kind'] in PERIODIC
        if periodic and status=='done':
            status='sleeping'
        if status=='retry':
            delay=min(60,2**job['attempts'])
        else:
            delay=15 if periodic else 0
        conn.execute(f"""UPDATE cluster_jobs SET state=%s,expires=0,updated={NOW},detail=%s,
            due={NOW}+%s,attempts=CASE WHEN %s THEN 0 ELSE attempts END,external=false WHERE id=%s""",
            (status,message,delay,status=='sleeping',job['id']))
        if not periodic or status!='sleeping':
            record(conn,self.node.name,status,job['id'],message)
        if status in ('failed','review','cancelled'):
            release(conn,job['tenant_id'],job['account_id'],job['work_key'])
        if status in ('done','cancelled','partial','parked') and not periodic:
            conn.execute('DELETE FROM cluster_payload WHERE id=%s',(job['id'],))


class Controller:
    def __init__(self,fleet,role,name,slots=2):
        if role not in ('web','worker') or not re.fullmatch('[a-zA-Z0-9_.-]{1,56}',name):
            raise ValueError('Invalid TEAM_CLUSTER_ROLE or TEAM_NODE')
        self.name,self.role,self.fleet,self.db=name,role,fleet,fleet.db
        self.slots=number(slots,1,8) if role=='worker' else 0
        self.db.clustered=True
        self.boot=uuid.uuid4().hex
        self.stop_event=fleet.stop_event
        self.revisions={}
        self.draining=False
        self.pulse=None
        self.ephemeral=os.getenv('TEAM_EPHEMERAL_NODE')=='1'
        self.telemetry=Telemetry(self,os.getenv('TEAM_DIAGNOSTICS_PORT','0'),os.getenv('TEAM_METRICS_TOKEN_FILE',''))
        self.reserved=set()
        self.lock=threading.Lock()
        with self.db.raw() as conn:
            if conn.execute('SELECT revision FROM cluster_schema').fetchone()!=(1,):
                raise RuntimeError('Run the v1.1.2 schema initializer first')

    def refresh(self):
        self.fleet.expire_due()
        # The revision query also detects suspension in another process.
        with self.fleet.lock:
            with self.db.raw() as conn:
                active=dict(conn.execute("SELECT slug,revision FROM tenants WHERE enabled AND slug<>'platform'"))
            for slug in list(self.fleet.spaces):
                if slug!='platform' and slug not in active:
                    self.fleet.spaces.pop(slug).close()
            for slug,version in active.items():
                if self.revisions.get(slug)!=version or slug not in self.fleet.spaces:
                    space=self.fleet.load(slug)
                    space.team.identity.emergency={u.strip() for u in self.fleet.auth.get('emergency',())}&space.admins
            self.revisions=active

    def register(self):
        with self.db.raw() as conn:
            conn.execute(f"""INSERT INTO cluster_nodes(name,role,boot,version,heartbeat,slots,started)
                VALUES(%s,%s,%s,%s,{NOW},%s,{NOW}) ON CONFLICT(name) DO UPDATE SET
                boot=excluded.boot,role=excluded.role,version=excluded.version,heartbeat=excluded.heartbeat,
                slots=CASE WHEN cluster_nodes.role=excluded.role THEN cluster_nodes.slots ELSE excluded.slots END,started=excluded.started""",(self.name,self.role,self.boot,__version__,self.slots))
            if self.ephemeral:
                conn.execute("UPDATE cluster_nodes SET ephemeral=true,draining=false WHERE boot=%s",(self.boot,))
                conn.execute(f"DELETE FROM cluster_nodes WHERE ephemeral AND heartbeat<{NOW}-3600 AND boot<>%s",(self.boot,))
            record(conn,self.name,'online',self.role,__version__)
        self.heartbeat()

    def heartbeat(self):
        with self.db.raw() as conn:
            row=conn.execute(f"""UPDATE cluster_nodes SET heartbeat={NOW} WHERE name=%s AND boot=%s
                RETURNING draining,slots""",(self.name,self.boot)).fetchone()
            if not row:
                self.draining=True
                self.stop_event.set()
                return
            self.draining,self.slots=row
            if self.ephemeral and self.telemetry.is_terminating() and not self.draining:
                conn.execute('UPDATE cluster_nodes SET draining=true WHERE boot=%s',(self.boot,))
                self.draining=True
            if self.role=='worker':
                with self.lock:
                    live=list(self.reserved)
                if live:
                    conn.execute(f"""UPDATE cluster_jobs j SET expires={NOW}+s.lease FROM cluster_settings s
                        WHERE j.id=ANY(%s) AND j.boot=%s AND j.state='running' AND j.expires>{NOW}
                          AND j.updated+s.timeout>{NOW}""",(live,self.boot))

    def start(self):
        self.register()
        def pulse():
            while not self.stop_event.wait(PULSE):
                try:
                    self.heartbeat()
                except (psycopg.Error,PoolTimeout):
                    self.draining=True
        self.pulse=threading.Thread(target=pulse,daemon=True,name='cluster-pulse')
        self.pulse.start()
        self.telemetry.start()

    def stop(self):
        self.stop_event.set()
        self.telemetry.stop()
        if self.pulse:
            self.pulse.join(timeout=2)
        try:
            with self.db.raw() as conn:
                if self.ephemeral:
                    conn.execute('DELETE FROM cluster_nodes WHERE boot=%s',(self.boot,))
                else:
                    conn.execute('UPDATE cluster_nodes SET heartbeat=0 WHERE boot=%s',(self.boot,))
        except (psycopg.Error,PoolTimeout):
            return  # Missing pulse also makes the node ineligible.

    def request(self,env,start,dispatch):
        if env.get('PATH_INFO') in ('/live','/ready') or not self.telemetry.port:
            return self._serve(env,start,dispatch)
        with self.telemetry.inflight():
            return self._serve(env,start,dispatch)

    def _serve(self,env,start,dispatch):
        started=time.monotonic()
        def emit(status,headers):
            if env.get('PATH_INFO') not in ('/ready','/live'):
                self.telemetry.observe(status,time.monotonic()-started)
            return start(status,headers)
        def respond(status,body):
            data=json.dumps(body,ensure_ascii=False).encode()
            emit(status,[('Cache-Control','no-store'),('Content-Type','application/json; charset=utf-8'),
                          ('Content-Length',str(len(data)))])
            return [data]
        def tagged(status,headers):
            return emit(status,headers+[('X-TraceLens-Node',self.name)])
        try:
            if env.get('PATH_INFO')=='/live':
                return respond('200 OK',{'live':True})
            with self.db.raw() as conn:
                row=conn.execute(f"""SELECT draining FROM cluster_nodes WHERE name=%s AND boot=%s
                         AND heartbeat>{NOW}-%s""",(self.name,self.boot,OFFLINE)).fetchone()
                if not row or row[0] or self.stop_event.is_set():
                    return respond('503 Service Unavailable',{'error':'节点正在维护。'})
            if env.get('PATH_INFO')=='/ready':
                if self.telemetry.is_terminating():
                    return respond('503 Service Unavailable',{'ready':False})
                return respond('200 OK',{'ready':True})
            if env.get('PATH_INFO','').startswith(('/api/','/auth/','/mcp','/t/')) or env.get('PATH_INFO')=='/':
                self.refresh()
            return dispatch(env,tagged)
        except (psycopg.Error,PoolTimeout,AppError):
            return respond('503 Service Unavailable',{'error':'集群状态暂不可用，请稍后重试。'})

    def revoke(self,db,slug):
        clear_access(db,slug)
        db.execute(f"""UPDATE cluster_jobs SET state=CASE WHEN external THEN 'review'
              WHEN work_key LIKE 'poll/%%' THEN 'sleeping' ELSE 'cancelled' END,
              generation=generation+1,updated={NOW},expires=0,detail='租户授权变化'
              WHERE tenant_id=%s AND state IN ('queued','retry','running','sleeping')""",(slug,))
        for user, in db.execute('SELECT account_id FROM workspace_registry').fetchall():
            db.execute("SELECT set_config('tl.account',%s,true)",(user,))
            db.execute('DELETE FROM investigation_lease')
            db.execute('DELETE FROM transient_state')

    def enqueue(self,tx,kind,run,payload,authorize=None,priority=50):
        fence(tx.db)
        if callable(authorize) and hasattr(authorize,'grant'):
            payload['grant']=authorize.grant
        payload['revision']=tx.db.execute('SELECT rev FROM iam_users WHERE name=%s',(tx.account,)).fetchone()[0]
        job=uuid.uuid4().hex
        key=key_for(run) if kind in RUNS else kind+'/'+run
        # A resumed approval is a new execution generation of the same business run.
        previous=tx.db.execute("""SELECT id,state FROM cluster_jobs WHERE tenant_id=%s AND account_id=%s
            AND work_key=%s FOR UPDATE""",(tx.tenant,tx.account,key)).fetchone()
        if previous:
            if previous[1] not in ('done','failed','cancelled','parked','partial'):
                raise AppError('相同任务已经提交。',409)
            tx.db.execute("UPDATE cluster_jobs SET work_key='archive/'||id,state=CASE WHEN state='parked' THEN 'done' ELSE state END WHERE id=%s",(previous[0],))
        tx.db.execute(f"""INSERT INTO cluster_jobs(id,tenant_id,account_id,kind,work_key,priority,created,due,updated,attempt_limit)
             SELECT %s,%s,%s,%s,%s,%s,{NOW},{NOW},{NOW},retries+1 FROM cluster_settings""",
             (job,tx.tenant,tx.account,kind,key,priority))
        tx.db.execute('INSERT INTO cluster_payload(id,doc) VALUES(%s,%s)',(job,json.dumps(payload)))
        record(tx.db,'system','queued',job,kind)
        return job

    def schedule(self):
        # Safe on every worker. The unique workspace key prevents duplicate pollers.
        for space in tuple(self.fleet.spaces.values()):
            if not space.active or space.slug=='platform':
                continue
            with self.db.connect(space.slug) as tx:
                tx.db.execute(f"""INSERT INTO cluster_jobs(id,tenant_id,account_id,kind,work_key,priority,created,due,updated)
                   SELECT gen_random_uuid()::text,tenant_id,account_id,kind,'poll/'||kind,10,{NOW},{NOW},{NOW}
                   FROM workspace_registry CROSS JOIN unnest(%s::text[]) kind
                   ON CONFLICT(tenant_id,account_id,work_key) DO NOTHING""",(list(PERIODIC),))
                tx.db.execute(f'DELETE FROM login_flows WHERE expires<={NOW}')
        with self.db.connect('platform') as tx:
            tx.db.execute(f'DELETE FROM login_flows WHERE expires<={NOW}')
        with self.db.raw() as conn:
            conn.execute(f'DELETE FROM login_limits WHERE reset_at<{NOW}-60')
            conn.execute(f"""DELETE FROM cluster_jobs WHERE updated<{NOW}-604800
                AND state IN ('done','cancelled','partial','parked','failed') AND kind NOT IN ('watch','triggers','taxii','notify')""")
            conn.execute('DELETE FROM cluster_history WHERE seq<=(SELECT max(seq)-10000 FROM cluster_history)')

    def claim(self):
        if self.draining or self.stop_event.is_set() or self.role!='worker' or self.telemetry.is_terminating():
            return None
        with self.db.raw() as conn:
            row=conn.execute(f"""SELECT j.id,j.state,j.owner,j.attempts,j.attempt_limit,j.external,j.tenant_id,
                  j.account_id,j.work_key,s.lease,s.timeout,j.updated
                  FROM cluster_jobs j JOIN tenants t ON t.slug=j.tenant_id CROSS JOIN cluster_settings s
                  WHERE t.enabled AND ((j.state IN ('queued','sleeping','retry') AND j.due<={NOW})
                         OR (j.state='running' AND j.expires<={NOW}))
                  AND EXISTS(SELECT 1 FROM cluster_nodes WHERE boot=%s AND NOT draining AND heartbeat>{NOW}-%s)
                  ORDER BY (j.state='running') DESC, j.priority DESC, j.due,j.id
                  LIMIT 1 FOR UPDATE OF j SKIP LOCKED""",(self.boot,OFFLINE)).fetchone()
            if not row:
                return None
            key,state,owner,attempts,limit,external,slug,account,work,lease,timeout,updated=row
            if external or attempts>=limit:
                status='review' if external else 'failed'
                text='外部结果待核实' if external else '超过重试次数'
                conn.execute(f"""UPDATE cluster_jobs SET state=%s,expires=0,updated={NOW},detail=%s
                    WHERE id=%s""",(status,text,key))
                release(conn,slug,account,work)
                record(conn,self.name,status,key,text)
                return None
            cur=conn.execute(f"""UPDATE cluster_jobs SET state='running',generation=generation+1,
                    owner=%s,boot=%s,attempts=attempts+1,expires={NOW}+%s,updated={NOW},detail=''
                    WHERE id=%s RETURNING *""",(self.name,self.boot,lease,key))
            data=rows(cur)[0]
            if state=='running':
                record(conn,self.name,'takeover',key,owner or '')
            elif data['kind'] not in PERIODIC:
                record(conn,self.name,'claimed',key,data['kind'])
            return Claim(self,data)

    def execute(self,job):
        token=CURRENT.set(job)
        info=job.info
        try:
            try:
                outcome=self.perform(job)
                with self.db.connect(info['tenant_id'],info['account_id']) as tx:
                    if tx.db.execute('SELECT external FROM cluster_jobs WHERE id=%s',(info['id'],)).fetchone()==(True,):
                        job.complete(tx.db,'review','外部请求结果待核实')
                    else:
                        job.complete(tx.db,outcome or 'done')
            except (psycopg.OperationalError,PoolTimeout):
                return  # The lease expires without a successful renewal.
            except Exception as exc:
                with self.db.connect(info['tenant_id'],info['account_id']) as tx:
                    external=tx.db.execute('SELECT external FROM cluster_jobs WHERE id=%s',(info['id'],)).fetchone()[0]
                    status='review' if external else 'cancelled' if isinstance(exc,AppError) and exc.status in (401,403) else (
                        'retry' if info['attempts']<info['attempt_limit'] and not isinstance(exc,AppError) else 'failed')
                    job.complete(tx.db,status,'外部请求待核实' if external else '执行未完成 · '+type(exc).__name__)
        except (LostLease,psycopg.Error,PoolTimeout,AppError):
            return
        finally:
            CURRENT.reset(token)
            with self.lock:
                self.reserved.discard(info['id'])
                if not self.reserved:
                    self.telemetry.mark_busy(False)

    def run(self):
        def stop(*_):
            self.stop_event.set()
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGINT,stop)
        next_scan=0
        with ThreadPoolExecutor(max_workers=8,thread_name_prefix='cluster') as pool:
            while not self.stop_event.wait(.25):
                try:
                    if time.monotonic()>=next_scan:
                        next_scan=time.monotonic()+5
                        self.refresh()
                        if not self.draining and not self.telemetry.is_terminating():
                            self.schedule()
                    while not self.draining and not self.telemetry.is_terminating():
                        with self.lock:
                            if len(self.reserved)>=self.slots:
                                break
                        job=self.claim()
                        if not job:
                            break
                        with self.lock:
                            self.reserved.add(job.info['id'])
                            self.telemetry.mark_busy(True)
                        pool.submit(self.execute,job)
                except (psycopg.Error,AppError,PoolTimeout) as error:
                    print('Worker coordination deferred:',type(error).__name__,getattr(error,'sqlstate',None),flush=True)
                    self.stop_event.wait(2)


    def perform(self,job):
        from .agent import snapshot_for
        info=job.info
        slug,user,kind=info['tenant_id'],info['account_id'],info['kind']
        self.refresh()
        space=self.fleet.spaces.get(slug)
        if not space or slug=='platform':
            raise LostLease()
        ids=space.team.identity
        if user not in ids.accounts():
            if kind in PERIODIC:
                return
            raise AppError('工作区成员已停用。',403)
        app=space.team.workspace(user)
        if kind in PERIODIC:
            if not app.watch.scheduler_allowed():
                return
            if kind=='watch':
                if info['attempts']>1:
                    with app.storage.connect() as tx:
                        tx.execute('UPDATE watch_tasks SET expires=0 WHERE token LIKE ?', (info['id'][:16]+'%',))
                app.watch.tick()
            elif kind=='triggers':
                app.workflows.tick()
            elif kind=='taxii':
                app.exchange.taxii.tick()
            elif kind=='notify':
                app.desk.deliver_one(app.intel.scope())
            return
        with app.storage.connect() as tx:
            fence(tx.db)
            payload=tx.db.execute('SELECT doc FROM cluster_payload WHERE id=%s',(info['id'],)).fetchone()[0]
        grant=payload.get('grant')
        caps=['investigate']
        if kind=='playbook':
            caps.append('automate')
        if (kind=='evaluation' and payload['action']=='execute') or payload.get('approval'):
            caps.append('model')
        def allowed():
            return ids.permits(user,*caps,generation=payload['revision']) and (
                not grant or app.mcp.may_continue(**grant))
        if not allowed():
            raise AppError('任务授权已经变化。',403)
        job.revision=payload['revision']
        if kind=='evaluation':
            scope=payload['scope']
            if scope!=app.intel.scope():
                raise AppError('平台已切换。',403)
            result=job.checkpoint('result')
            if result is None:
                result=app.evaluation.dispatch(payload['action'],payload['body'])
                job.checkpoint('result',result)
            app.storage.transient.put('reply/'+info['id'],result,600)
            return
        key=info['work_key'][4:]
        with app.storage.connect() as tx:
            tx.execute('BEGIN IMMEDIATE')
            fence(tx.db)
            if kind=='agent':
                case=app.storage.read_case(tx,payload['case'])
                snap=snapshot_for(case,payload['snapshot'])
                saved=next(r for r in snap['agent_runs'] if r['id']==key)
            else:
                saved=json.loads(tx.execute('SELECT doc FROM collaborations WHERE id=?',(key,)).fetchone()[0])
            if saved['status']=='waiting_human':
                return 'parked'
            if saved['status'] not in ('running','paused','pausing','stopping'):
                return self.outcome(saved)
            row=tx.execute('SELECT run_id,cancelled FROM investigation_lease').fetchone()
            if row and row[0]!=key:
                raise AppError('工作区已有其他调查。',409)
            if not row or not row[1] and not tx.execute(
                    'SELECT 1 FROM investigation_lease WHERE expires>?',(int(time.time()),)).fetchone():
                app.agent.claim_in(tx,key)
            if row and row[1]:
                return 'cancelled'
        if kind=='agent':
            opts=payload['options']
            plan=Plan(case,snap,opts,app.memory,app.intel,app.telemetry)
            plan.run.update(id=key,started_at=saved['started_at'])
            # Rebuild the evidence frontier from durable child links; no replay of completed queries.
            for step in saved['steps']:
                if not step.get('case_id'):
                    continue
                plan.run['pending']=[step]
                plan.take()
                plan.record(app.storage.get(step['case_id']))
            app.agent.cancel.clear()
            app.agent._execute(plan,allowed)
            return self.outcome(plan.run)
        elif kind=='collab':
            case=app.storage.get(payload['case'])
            snap=snapshot_for(case,payload['snapshot'])
            if case['source']!=payload['scope']:
                raise AppError('调查来源已变化。',403)
            app.collab._work(case,snap,payload['initial'],allowed,payload.get('approval'),payload.get('retry'))
            return self.outcome(payload['initial'])
        elif kind=='playbook':
            with app.storage.connect() as tx:
                cache=replay.unpack(tx.execute('SELECT cache FROM playbook_runs WHERE id=?',(key,)).fetchone()[0])
            if payload['scope']!=app.intel.scope() and not grant:
                raise AppError('剧本来源已变化。',403)
            if saved.pop('refresh_pending',False) and not cache.get('refreshed'):
                saved['used']=max(0,saved['used']-1)
            app.workflows._worker(payload['scope'],saved,cache,allowed)
            return self.outcome(saved)
        else:
            raise AppError('无效的任务类型。',403)

    @staticmethod
    def outcome(run):
        return {'waiting_human':'parked','failed':'failed','stopped':'cancelled','partial':'partial'}.get(run['status'],'done')

    def evaluate(self,app,action,body):
        # Retain the original HTTP response contract. The Web process does not invoke the model.
        key=uuid.uuid4().hex
        with app.storage.connect() as tx:
            item=self.enqueue(tx,'evaluation',key,dict(action=action,body=body,scope=app.intel.scope()))
        until=time.monotonic()+150
        while time.monotonic()<until:
            with app.storage.connect() as tx:
                state=tx.db.execute('SELECT state FROM cluster_jobs WHERE id=%s',(item,)).fetchone()[0]
                if state=='done':
                    return app.storage.transient.get('reply/'+item,consume=True)
                if state in ('cancelled','review','failed'):
                    raise AppError('评测未完成，请核对评测与集群记录。',409)
            time.sleep(.35)
        raise AppError('评测仍在处理，请在评测中心核对结果，避免重复提交。',504)

    def dashboard(self):
        with self.db.raw() as conn:
            nodes=rows(conn.execute(f"""SELECT name,role,version,heartbeat,draining,slots,started,
                heartbeat>{NOW}-%s AS online,(SELECT count(*) FROM cluster_jobs j WHERE j.boot=n.boot
                AND state='running' AND expires>{NOW}) AS busy FROM cluster_nodes n
                WHERE NOT ephemeral OR heartbeat>{NOW}-%s ORDER BY role,name""",(OFFLINE,OFFLINE)))
            tasks=rows(conn.execute("""SELECT id,tenant_id,kind,state,priority,owner,attempts,generation,
                expires,created,updated,detail FROM cluster_jobs WHERE state<>'sleeping'
                ORDER BY (state='review') DESC,(state='running') DESC,updated DESC LIMIT 200"""))
            summary=dict(conn.execute(f"""SELECT state,count(*) FROM cluster_jobs
                WHERE state<>'sleeping' AND (state<>'done' OR updated>{NOW}-86400) GROUP BY state"""))
            events=rows(conn.execute("SELECT at,actor,action,ref,detail FROM cluster_history ORDER BY seq DESC LIMIT 120"))
            settings=rows(conn.execute('SELECT revision,lease,retries,timeout FROM cluster_settings'))[0]
            tenants=rows(conn.execute("""SELECT slug,label,agents,enabled,used_bytes,max_bytes FROM tenants
                                       WHERE slug<>'platform' ORDER BY slug"""))
            recent=conn.execute(f"""SELECT count(*) FILTER(WHERE action='done'),count(*) FILTER(WHERE action='takeover')
                FROM cluster_history WHERE at>{NOW}-3600""").fetchone()
            hourly=rows(conn.execute(f"""SELECT (at/300)*300 AS bucket,
                    count(*) FILTER (WHERE action='queued') AS queued,
                    count(*) FILTER (WHERE action='done') AS done,
                    count(*) FILTER (WHERE action IN ('failed','review')) AS issues
                FROM cluster_history WHERE at>=({NOW}/300-11)*300 GROUP BY 1 ORDER BY 1"""))
            return dict(nodes=nodes,tasks=tasks,summary=summary,events=events,settings=settings,hourly=hourly,
                        health=snapshot(conn,OFFLINE),diagnostics=self.telemetry.summary(),
                        last_hour=dict(completed=recent[0],takeovers=recent[1]),
                        tenants=tenants,current=self.name,at=int(time.time()))

    def manage(self,actor,path,body):
        if actor not in self.fleet.operators:
            raise AppError('需要平台管理员权限。',403)
        key=body.get('id')
        action=path.rsplit('/',1)[1]
        with self.db.raw() as conn:
            if path=='/api/cluster/settings':
                params=(number(body.get('lease'),20,300),number(body.get('retries'),0,8),
                        number(body.get('timeout'),60,86400),number(body.get('revision'),1,2**31-1))
                if params[2]<params[0]*2:
                    raise AppError('执行超时需至少为租约长度的两倍。')
                if not conn.execute('UPDATE cluster_settings SET lease=%s,retries=%s,timeout=%s,revision=revision+1 WHERE revision=%s',params).rowcount:
                    raise AppError('设置已变更，请刷新。',409)
                record(conn,actor,'settings','cluster',str(params[:3]))
                return {'ok':True}
            if not isinstance(key,str) or not 1<=len(key)<=64:
                raise AppError('无效目标。')
            if path=='/api/cluster/capacity':
                limit=number(body.get('slots'),1,8)
                if not conn.execute("UPDATE cluster_nodes SET slots=%s WHERE name=%s AND role='worker'",(limit,key)).rowcount:
                    raise AppError('执行节点不存在。',404)
                record(conn,actor,'capacity',key,str(limit))
                return {'ok':True}
            if path=='/api/cluster/drain' and type(body.get('draining')) is bool:
                conn.execute('SELECT pg_advisory_xact_lock(77621320)')
                row=conn.execute('SELECT role FROM cluster_nodes WHERE name=%s FOR UPDATE',(key,)).fetchone()
                entering=body['draining']
                if not row or (entering and not conn.execute(f"""SELECT 1 FROM cluster_nodes WHERE role=%s
                    AND name<>%s AND NOT draining AND heartbeat>{NOW}-%s""",(row[0],key,OFFLINE)).fetchone()):
                    raise AppError('请保留同类型的其他可用节点。',409)
                conn.execute('UPDATE cluster_nodes SET draining=%s WHERE name=%s',(entering,key))
                record(conn,actor,'drain' if entering else 'resume',key)
                return {'ok':True}
            if path not in ('/api/cluster/cancel','/api/cluster/retry','/api/cluster/confirm','/api/cluster/priority'):
                raise AppError('没有对应操作。',404)
            row=conn.execute("""SELECT tenant_id,account_id,work_key,state,generation,kind,external
                FROM cluster_jobs WHERE id=%s FOR UPDATE""",(key,)).fetchone()
            if not row or row[4]!=body.get('generation') or row[3]!=body.get('state'):
                raise AppError('任务状态已改变，请刷新。',409)
            slug,user,work,state,_,kind,external=row
            bind(conn,slug,user)
            if action=='cancel' and state in ('queued','running','retry') and not external:
                release(conn,slug,user,work)
                conn.execute(f"""UPDATE cluster_jobs SET state='cancelled',generation=generation+1,
                    detail='管理员取消',expires=0,updated={NOW} WHERE id=%s""",(key,))
            elif action=='priority' and state in ('queued','retry'):
                conn.execute('UPDATE cluster_jobs SET priority=%s,generation=generation+1 WHERE id=%s',
                             (number(body.get('priority'),1,100),key))
            elif action=='retry' and state=='retry' and not external:
                conn.execute(f"UPDATE cluster_jobs SET due={NOW},generation=generation+1 WHERE id=%s",(key,))
            elif action=='retry' and state in ('failed','cancelled') and not external and kind in PERIODIC:
                conn.execute(f"""UPDATE cluster_jobs SET state='queued',attempts=0,generation=generation+1,
                    due={NOW},updated={NOW},detail='' WHERE id=%s""",(key,))
            elif action=='confirm' and state=='review' and body.get('confirmed') is True:
                conn.execute(f"""UPDATE cluster_jobs SET state=%s,generation=generation+1,attempts=0,
                   external=false,due={NOW}+15,updated={NOW},detail='已核实，不补发' WHERE id=%s""",
                   ('sleeping' if kind in PERIODIC else 'cancelled',key))
            else:
                raise AppError('此任务不能执行该操作。',409)
            record(conn,actor,action,key,kind)
        return {'ok':True}
