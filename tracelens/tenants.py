"""Single-process Team tenant router. Browser state and Bearer credentials have distinct entry points."""
import hmac
import json
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlsplit

from . import saas, mssp
from .identity import BIND, COOKIE, USER, Identity, cookies, denied
from .models import number, string
from .oidc import sha
from .postgres import Database, PgStorage, Transaction, bind, credentials
from .server import STATIC
from .tdp import AppError, validate_url
from .team import Team, LOGIN_FILES

PLATFORM='platform'
DEFAULT='default'
SLUG=re.compile('[a-z][a-z0-9-]{1,31}')
MIB=1024*1024
NOW='extract(epoch from clock_timestamp())::bigint'


def audit(conn,actor,action,slug,detail=''):
    conn.execute(f'INSERT INTO tenant_events(at,actor,action,target,detail) VALUES ({NOW},%s,%s,%s,%s)',
                 (actor,action,slug,detail))


class Space:
    def __init__(self, fleet, slug, label, members):
        self.db,self.slug,self.active=fleet.db,slug,True
        self.cluster=fleet.cluster
        # A virtual path only. Enterprise workspaces never write to the old SQLite volume.
        self.root=fleet.root/'.tenants'/slug
        self.members=set(members)
        self.admins={k for k,v in members.items() if v}
        self.settings=fleet.settings.get(slug,{})
        opts=fleet.defaults if slug==DEFAULT else {}
        auth=dict(fleet.auth,organization=label)
        auth['emergency']=list(set(x.strip() for x in auth.get('emergency',())) & self.admins)
        if slug!=DEFAULT:
            auth['groups']=self.settings.get('groups',{})
            auth['bindings']=self.settings.get('bindings',{})
        if slug!=PLATFORM and any(u in fleet.operators for u in auth.get('bindings',{}).values()):
            raise ValueError('Platform operators cannot be tenant members')
        if slug==PLATFORM:
            auth['groups']={}
            auth['bindings']={k:v for k,v in auth['bindings'].items() if v in fleet.operators}
        self.team=Team(self.root,fleet.origin,
            self.settings.get('tdp_url',opts.get('tdp_url','')),
            self.settings.get('ai_url',opts.get('ai_url','')),
            hooks=self.settings.get('hooks',opts.get('hooks',{})),
            allowed_tdps=self.settings.get('tdp_urls',opts.get('allowed_tdps',[])),
            cloud_allowed=self.settings.get('cloud_allowed',opts.get('cloud_allowed',False)),
            roster=fleet.roster,review_admins=self.admins,auth=auth,space=self)

    def storage(self,account,managed):
        return PgStorage(self,account,managed)

    def workspaces(self):
        with self.db.connect(self.slug) as tx:
            return {r[0] for r in tx.db.execute('SELECT account_id FROM workspace_registry')}

    def close(self):
        self.active=False
        ids=self.team.identity
        if not self.cluster:
            with ids.lock:
                ids.sessions.clear()
        self.team.stop()


class Enterprise(Team):
    """One immutable Team context per active tenant. No process-global current tenant."""
    def __init__(self,root,origin,db,roster,operators,auth,settings=None,cluster=None,**defaults):
        self.root=Path(root)
        self.origin=validate_url(origin,origin_only=True)
        self.host=urlsplit(self.origin).netloc
        self.roster=Path(roster)
        self.operators={n.strip() for n in operators if n.strip()}
        if not self.operators or any(not USER.fullmatch(k) for k in self.operators):
            raise ValueError('Configure TEAM_PLATFORM_ADMINS with dedicated gateway accounts')
        self.auth=auth
        self.defaults=defaults
        self.settings={} if settings is None else settings
        if not isinstance(self.settings,dict) or any(not isinstance(v,dict) or not SLUG.fullmatch(k) for k,v in self.settings.items()):
            raise ValueError('Invalid tenant configuration')
        self.db=db
        self.lock=threading.RLock()
        self.stop_event=threading.Event()
        self.spaces={}
        self.cluster=None
        if cluster:
            from .cluster import Controller
            self.cluster=Controller(self,**cluster)
        self.pending={}
        with db.raw() as conn:
            conn.execute(f"""INSERT INTO tenants(slug,label,member_limit,max_bytes,agents,created)
                VALUES ('platform','租户管理中心',10000,104857600,1,{NOW}) ON CONFLICT DO NOTHING""")
            if conn.execute('SELECT 1 FROM directory WHERE name=ANY(%s)',(list(self.operators),)).fetchone():
                raise ValueError('Use separate accounts for platform operations')
            if (self.root/'.review.sqlite3').exists() and not conn.execute(
                    "SELECT 1 FROM tenant_events WHERE action='import' AND target='default'").fetchone():
                raise RuntimeError('Existing SQLite data detected. Run the offline Team migration first.')
        self.load(PLATFORM)
        self.expire_due()
        with db.raw() as conn:
            active=conn.execute("SELECT slug FROM tenants WHERE enabled AND slug<>'platform'").fetchall()
        for slug, in active:
            self.load(slug)

    def expire_due(self):
        return saas.due(self)

    def local_accounts(self):
        try:
            return {n for n in self.roster.read_text().splitlines() if USER.fullmatch(n)}
        except OSError:
            return set()

    def load(self,slug):
        with self.lock:
            with self.db.raw() as conn:
                row=conn.execute('SELECT label FROM tenants WHERE slug=%s AND enabled',(slug,)).fetchone()
                if not row:
                    denied()
                members=dict(conn.execute('SELECT name,admin FROM directory WHERE tenant_id=%s',(slug,)))
            if slug==PLATFORM:
                members={o:True for o in self.operators}
            space=self.spaces.get(slug)
            if space:
                space.members=set(members)
                space.admins={k for k,v in members.items() if v}
                space.team.review_admins=space.admins
                space.team.identity.organization=row[0]
            else:
                space=Space(self,slug,row[0],members)
                self.spaces[slug]=space
            return space

    def start(self):
        if self.cluster:
            return self.cluster.start()
        def restore():
            while not self.stop_event.is_set():
                try:
                    self.expire_due()
                except Exception:
                    print('Subscription check deferred',flush=True)
                for space in tuple(self.spaces.values()):
                    if space.active and space.slug!=PLATFORM:
                        try:
                            space.team.restore()
                        except Exception:
                            # Never expose connection details, evidence or tenant secrets to stdout.
                            print('Workspace restoration deferred for',space.slug,flush=True)
                self.stop_event.wait(20)
        threading.Thread(target=restore,daemon=True,name='tenant-restore').start()

    def stop(self):
        self.stop_event.set()
        if self.cluster:
            self.cluster.stop()
        for space in tuple(self.spaces.values()):
            space.close()
        self.db.pool.close()

    def dashboard(self):
        with self.db.raw() as conn:
            listing=conn.execute("""SELECT slug,label,enabled,member_limit,max_bytes,agents,used_bytes,revision,created
                FROM tenants WHERE slug<>'platform' ORDER BY created,slug""").fetchall()
            history=conn.execute("""SELECT at,actor,action,target,detail FROM tenant_events
                ORDER BY seq DESC LIMIT 80""").fetchall()
            contracts=saas.contract_rows(conn)
            result=[]
            for slug,label,active,seats,capacity,agents,used,rev,created in listing:
                admins=[k for k, in conn.execute('SELECT name FROM directory WHERE tenant_id=%s AND admin ORDER BY name',(slug,))]
                count=running=None
                if active:
                    bind(conn,slug)
                    count=conn.execute('SELECT count(*) FROM iam_users WHERE enabled=1').fetchone()[0]
                    running=conn.execute('SELECT count(*) FROM worker_slots WHERE until_at>extract(epoch FROM clock_timestamp())').fetchone()[0]
                result.append(dict(slug=slug,label=label,enabled=active,seats=seats,storage=capacity//MIB,
                    agents=agents,used=used,members=count,running=running,admins=admins,revision=rev,created=created,
                    contract=contracts[slug]))
            return dict(tenants=result,events=history,plans=saas.get_plans(conn))

    def account(self,name):
        if not isinstance(name,str) or name not in self.local_accounts() or name in self.operators:
            raise AppError('请指定有效的普通网关账号。')
        return name

    def manage(self,actor,action,b):
        if actor not in self.operators:
            denied()
        slug=b.get('slug')
        if not isinstance(slug,str) or not SLUG.fullmatch(slug) or slug==PLATFORM:
            raise AppError('租户标识需为 2–32 位小写字母、数字或连字符，并以字母开头。')
        with self.lock:
            with self.db.raw() as conn:
                row=conn.execute('SELECT revision,enabled,used_bytes FROM tenants WHERE slug=%s FOR UPDATE',(slug,)).fetchone()
                if action=='create':
                    if row:
                        raise AppError('该租户标识已存在。',409)
                elif not row or row[0]!=b.get('revision'):
                    raise AppError('租户状态已改变，请刷新。',409)
                if action in ('create','edit'):
                    label=string(b.get('label'),64)
                    if not row and b.get('code'):
                        # The selected revision supplies all capacity values inside this transaction.
                        b=dict(b,seats=1,storage=1,agents=1)
                    seats=number(b.get('seats'),1,100000)
                    storage=number(b.get('storage'),1,10485760)*MIB
                    agents=number(b.get('agents'),1,1024)
                    if not row:
                        admin=self.account(b.get('admin'))
                        conn.execute(f"""INSERT INTO tenants(slug,label,member_limit,max_bytes,agents,created)
                            VALUES(%s,%s,%s,%s,%s,{NOW})""",(slug,label,seats,storage,agents))
                        conn.execute('INSERT INTO directory VALUES(%s,%s,true)',(slug,admin))
                        bind(conn,slug)
                        Identity.ensure(Transaction(conn,slug,'',True),admin)
                        if b.get('code'):
                            saas.assign(conn,actor,slug,b,creating=True)
                            seats,storage,agents=conn.execute(
                                'SELECT member_limit,max_bytes,agents FROM tenants WHERE slug=%s',(slug,)).fetchone()
                    else:
                        existing=conn.execute('''SELECT member_limit,max_bytes,agents FROM tenants t JOIN saas_contracts c
                            ON t.slug=c.tenant_id WHERE t.slug=%s''',(slug,)).fetchone()
                        if existing and existing!=(seats,storage,agents):
                            raise AppError('套餐配额由订阅管理，请在运营中心变更套餐。',409)
                        bind(conn,slug)
                        active=conn.execute('SELECT count(*) FROM iam_users WHERE enabled=1').fetchone()[0]
                        in_use=conn.execute(f'SELECT count(*) FROM worker_slots WHERE until_at>{NOW}').fetchone()[0]
                        if storage<row[2] or seats<active or agents<in_use:
                            raise AppError('配额不能低于当前用量。',409)
                        conn.execute("""UPDATE tenants SET label=%s,member_limit=%s,max_bytes=%s,agents=%s,
                            revision=revision+1 WHERE slug=%s""",(label,seats,storage,agents,slug))
                    audit(conn,actor,action,slug,f'{label} · {seats} 人 · {storage//MIB} MiB · {agents} 并发')
                elif action=='enabled' and type(b.get('enabled')) is bool and b['enabled']!=row[1]:
                    if not row[1] and conn.execute(f'''SELECT 1 FROM saas_contracts WHERE tenant_id=%s
                            AND (expired_at IS NOT NULL OR until_at<={NOW})''',(slug,)).fetchone():
                        raise AppError('该租户已到期，请先续期。',409)
                    if row[1]:
                        bind(conn,slug)
                        conn.execute('UPDATE iam_users SET rev=rev+1,until_at=0')
                        if self.cluster:
                            self.cluster.revoke(conn,slug)
                    conn.execute('UPDATE tenants SET enabled=%s,revision=revision+1 WHERE slug=%s',(b['enabled'],slug))
                    audit(conn,actor,'enable' if b['enabled'] else 'suspend',slug)
                elif action=='admin':
                    name=self.account(b.get('admin'))
                    bind(conn,slug)
                    if not conn.execute('SELECT 1 FROM directory WHERE tenant_id=%s AND name=%s',(slug,name)).fetchone():
                        raise AppError('请先由租户管理员添加成员。')
                    if not conn.execute('SELECT 1 FROM iam_users WHERE name=%s AND enabled=1',(name,)).fetchone():
                        denied()
                    if not conn.execute("SELECT 1 FROM members WHERE name=%s AND roles LIKE '%%auditor%%'",(name,)).fetchone():
                        conn.execute('UPDATE directory SET admin=(name=%s) WHERE tenant_id=%s',(name,slug))
                    else:
                        raise AppError('审计员不能兼任管理员。')
                    conn.execute('UPDATE iam_users SET rev=rev+1')
                    conn.execute('UPDATE tenants SET revision=revision+1 WHERE slug=%s',(slug,))
                    audit(conn,actor,'admin',slug,name)
                else:
                    raise AppError('无效的租户操作。')
                if self.cluster and action=='admin':
                    self.cluster.revoke(conn,slug)
            if action=='enabled' and not b['enabled']:
                space=self.spaces.pop(slug,None)
                if space:
                    space.close()
            else:
                space=self.load(slug)
                if action=='admin':
                    with space.team.identity.lock:
                        space.team.identity.sessions.clear()
                    if space.team.identity.mode=='oidc':
                        space.team.identity.emergency=set(space.admins)&set(self.auth.get('emergency',()))
        return {'ok':True}

    def invite(self,space,actor,body):
        with self.lock,self.db.raw() as conn:
            if not space.active or actor not in space.admins:
                denied()
            name=self.account(body.get('member'))
            bind(conn,space.slug)
            conn.execute('INSERT INTO directory VALUES(%s,%s,false)',(space.slug,name))
            if conn.execute('SELECT 1 FROM iam_users WHERE name=%s',(name,)).fetchone():
                raise AppError('该成员已存在。',409)
            Identity.ensure(Transaction(conn,space.slug,'',True),name)
            conn.execute("UPDATE iam_users SET profile='read' WHERE name=%s",(name,))
            Identity.event(Transaction(conn,space.slug,'',True),actor,'invite',name)
            if self.cluster:
                conn.execute('UPDATE tenants SET revision=revision+1 WHERE slug=%s',(space.slug,))
        self.load(space.slug)
        return {'ok':True}

    def lookup(self,env):
        sid=sha(cookies(env).get(COOKIE,''))
        if self.cluster:
            from .cluster_state import locate
            return self.spaces.get(locate(self.db,sid))
        for space in tuple(self.spaces.values()):
            if space.active and sid in space.team.identity.sessions:
                return space
        return None

    def choices(self,s,source):
        if s['method']=='oidc':
            # Match only an already established issuer + subject. Reauthenticate in the destination.
            with source.team.identity.connect() as db:
                subject=db.execute('SELECT subject FROM iam_users WHERE name=?',(s['user'],)).fetchone()[0]
            result=[]
            for item in tuple(self.spaces.values()):
                if not item.active or item.slug==PLATFORM:
                    continue
                ids=item.team.identity
                with ids.connect() as db:
                    known=db.execute('SELECT name FROM iam_users WHERE subject=? AND enabled=1 AND policy=? AND until_at>?',(subject,ids.policy,int(time.time()))).fetchone()
                if known:
                    result.append(dict(slug=item.slug,label=ids.organization))
            return result
        result=[]
        for item in tuple(self.spaces.values()):
            if item.active and item.slug!=PLATFORM and s['user'] in item.members:
                ids=item.team.identity
                if s['user'] in ids.accounts():
                    with ids.connect() as db:
                        person=ids.member(db,s['user'])
                    if not person['oidc'] and ids.local_allowed(s['user']):
                        result.append(dict(slug=item.slug,label=ids.organization))
        return sorted(result,key=lambda x:x['slug'])

    def select(self,env,path):
        requested=env.get('HTTP_X_TRACELENS_TENANT','').strip()
        if path=='/auth/callback':
            digest=sha(cookies(env).get(BIND,''))
            if self.cluster:
                from .cluster_state import locate
                requested=locate(self.db,digest,login=True)
            else:
                with self.lock:
                    expiry,requested=self.pending.pop(digest,(0,''))
                if expiry<time.time():
                    requested=''
        elif path=='/auth/local':
            name=env.get('HTTP_TRACELENSUSER','')
            if name in self.operators:
                requested=PLATFORM
            elif not requested:
                requested=next((k for k,s in sorted(self.spaces.items()) if name in s.members
                                and name in s.team.accounts() and s.team.identity.local_allowed(name)),'')
        elif not requested:
            requested=DEFAULT
        if not requested or requested not in self.spaces:
            if path=='/auth/local':
                self.spaces[PLATFORM].team.identity.log('local','invalid',detail='membership')
            denied()
        return self.spaces[requested]

    def handle(self,env,headers):
        method,path=self.check(env)
        platform=self.spaces[PLATFORM]
        if path=='/auth/options':
            data,mime,status=platform.team.handle(env,headers)
            data.update(multitenant=True,name=self.auth.get('organization','TraceLens Team'),
                        emergency=bool(any(x.strip() for x in self.auth.get('emergency',()))))
            return data,mime,status
        if path in LOGIN_FILES or path=='/auth/denied':
            return platform.team.handle(env,headers)
        if path in ('/auth/local','/auth/start','/auth/callback'):
            try:
                selected=self.select(env,path)
            except AppError:
                if path=='/auth/callback':
                    headers.append(('Location','/login?error=identity'))
                    return b'','text/plain',303
                raise
            old=self.lookup(env)
            result=selected.team.handle(env,headers)
            for key,value in headers:
                if not self.cluster and key=='Set-Cookie' and value.startswith(BIND+'=') and path=='/auth/start':
                    binding=value.split(';')[0].split('=',1)[1]
                    with self.lock:
                        self.pending={k:v for k,v in self.pending.items() if v[0]>time.time()}
                        self.pending[sha(binding)]=(time.time()+300,selected.slug)
                if key=='Set-Cookie' and value.startswith(COOKIE+'=') and old and old!=selected:
                    with old.team.identity.lock:
                        previous=old.team.identity.sessions.pop(sha(cookies(env).get(COOKIE,'')),None)
                        if previous:
                            old.team.identity.log(previous['user'],'logout',detail='switch')
            return result
        space=self.lookup(env)
        if not space:
            if path=='/':
                headers.append(('Location','/login'))
                return b'','text/plain',303
            raise AppError('请重新登录。',401)
        team=space.team
        ids=team.identity
        if path=='/auth/logout':
            return team.handle(env,headers)
        if space.slug==PLATFORM or path.startswith(('/api/tenants','/api/saas','/api/mssp/')):
            session,csrf=ids.current(env)
            actor=session['user']
            if space.slug==PLATFORM and actor not in self.operators:
                denied()
            if method=='GET' and space.slug==PLATFORM:
                files={'/':('tenants.html','text/html'),'/tenants.js':('tenants.js','text/javascript'),
                       '/tenants.css':('tenants.css','text/css'),'/saas.js':('saas.js','text/javascript')}
                if self.cluster:
                    files['/cluster.js']=('cluster.js','text/javascript')
                if path in files:
                    name,mime=files[path]
                    return (STATIC/name).read_bytes(),mime+'; charset=utf-8',200
                if path=='/api/bootstrap':
                    return dict(account=actor,token=csrf,platform=True,cluster=bool(self.cluster)),None,200
            if not hmac.compare_digest(env.get('HTTP_X_TRACELENS_TOKEN','').encode(),csrf.encode()):
                denied()
            if path.startswith('/api/saas'):
                if space.slug!=PLATFORM:
                    if path!='/api/saas/current' or method!='GET' or actor not in space.admins:
                        denied()
                    with self.db.raw() as conn:
                        return saas.report(conn,env.get('QUERY_STRING',''),space.slug),None,200
                if method=='GET' and path=='/api/saas':
                    with self.db.raw() as conn:
                        return saas.report(conn,env.get('QUERY_STRING','')),None,200
                if method=='POST' and path.count('/')==3:
                    return saas.manage(self,actor,path.rsplit('/',1)[1],self.body(env,path)),None,200
                denied()
            if self.cluster and space.slug==PLATFORM and path.startswith('/api/cluster'):
                if method=='GET' and path=='/api/cluster':
                    return self.cluster.dashboard(),None,200
                if method=='POST':
                    return self.cluster.manage(actor,path,self.body(env,path)),None,200
                denied()
            if method=='GET' and path=='/api/tenants' and space.slug==PLATFORM:
                return self.dashboard(),None,200
            if method!='POST':
                denied()
            b=self.body(env,path)
            if path.startswith('/api/mssp/'):
                if space.slug==PLATFORM or path.count('/')!=3:
                    denied()
                action=path.split('/')[-1]
                result=mssp.service(self,space,session,action,b)
                if action!='open':
                    return result,None,200
                path='/api/tenants/switch'
                b=result
            if space.slug==PLATFORM and path in ('/api/tenants/create','/api/tenants/edit','/api/tenants/admin','/api/tenants/enabled'):
                return self.manage(actor,path.rsplit('/',1)[1],b),None,200
            if path=='/api/tenants/invite' and space.slug!=PLATFORM:
                return self.invite(space,actor,b),None,200
            if path=='/api/tenants/switch' and space.slug!=PLATFORM and session['method'] in ('local','oidc'):
                slug=b.get('slug')
                if slug==space.slug or slug not in [x['slug'] for x in self.choices(session,space)]:
                    denied()
                if session['method']=='oidc':
                    return self.handle(dict(env,PATH_INFO='/auth/start',HTTP_X_TRACELENS_TENANT=slug),headers)
                target=self.spaces[slug].team.identity
                token=target.local_login(actor,env,until=session['end'])
                ids.logout(env,session)
                headers.append(token)
                return {'ok':True},None,200
            denied()
        result,mime,status=team.handle(env,headers)
        if path=='/api/bootstrap':
            s,_=ids.current(env)
            result.update(tenant=space.slug,tenants=self.choices(s,space) if s['method'] in ('local','oidc') else [],
                          login_method=s['method'])
        return result,mime,status

    def __call__(self,env,start_response):
        if self.cluster:
            return self.cluster.request(env,start_response,self.dispatch)
        if env.get('PATH_INFO','').startswith(('/api/','/auth/','/t/','/mcp')):
            try:
                self.expire_due()
            except Exception:
                start_response('503 Service Unavailable',[('Content-Length','0'),('Cache-Control','no-store')])
                return [b'']
        return self.dispatch(env,start_response)

    def dispatch(self,env,start_response):
        path=env.get('PATH_INFO','')
        match=re.fullmatch(r'/t/([a-z][a-z0-9-]{1,31})/mcp',path)
        if path=='/mcp' or match:
            space=self.spaces.get(match[1] if match else DEFAULT)
            if not space or not space.active or space.slug==PLATFORM:
                start_response('401 Unauthorized',[('WWW-Authenticate','Bearer'),('Content-Length','0')])
                return [b'']
            return space.team(dict(env,PATH_INFO='/mcp'),start_response)
        return super().__call__(env,start_response)


def enterprise(root,origin,**defaults):
    config=os.getenv('TEAM_TENANTS_FILE')
    settings=json.loads(Path(config).read_text()) if config else {}
    role=os.getenv('TEAM_CLUSTER_ROLE')
    cluster=dict(role=role,name=os.environ['TEAM_NODE'],slots=int(os.getenv('TEAM_WORKER_SLOTS','2'))) if role else None
    pool_size=number(int(os.getenv('TEAM_DB_POOL_SIZE','24')),4,128)
    return Enterprise(root,origin,Database(credentials(),size=pool_size),defaults.pop('roster'),
        os.getenv('TEAM_PLATFORM_ADMINS','').split(','),defaults.pop('auth'),settings,cluster=cluster,**defaults)
