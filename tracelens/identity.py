"""Team identity, single-organization policy and bounded, opaque browser sessions."""
from contextlib import contextmanager, closing
import hashlib
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import uuid

from .desk import ROLES, denied
from .models import string, number
from .oidc import Provider, sha
from .tdp import AppError

COOKIE='__Host-tl-session'
BIND='__Host-tl-login'
USER=re.compile('[a-z][a-z0-9_-]{0,31}')
LIMIT=5000
CAPS={'investigate':'发起调查与维护个人档案','automate':'剧本、值守与订阅','configure':'配置连接与模型',
      'model':'向模型发出请求','export':'导出报告与数据','mcp':'管理与使用 MCP'}
BUILTINS={
    'standard':('个人工作区',list(CAPS)),
    'operator':('调查与值守',['investigate','automate','export']),
    'read':('只读观察',[])}
ACCESS={'mssp':'客户运营','invite':'加入租户','login':'登录成功','logout':'退出登录','invalid':'身份认证失败','unmapped':'身份未授权',
        'revoke':'强制下线','change':'调整权限','block':'停用成员','enable':'恢复成员',
        'forbidden':'拒绝访问','expire':'会话过期','provider':'检查身份源','profile':'维护自定义角色',
        'export':'导出数据','new':'绑定企业身份','issue':'签发 MCP 令牌','grant':'同步用户组','limit':'登录限流'}


def setting(name,default):
    raw=os.environ.get(name,'').strip()
    return json.loads(raw) if raw else default


def options():
    mode=os.environ.get('TEAM_AUTH_MODE','local').strip()
    if os.environ.get('TEAM_OIDC_REQUIRE_MFA','0') not in ('0','1'):
        raise ValueError('TEAM_OIDC_REQUIRE_MFA must be 0 or 1')
    oidc=None
    if mode in ('hybrid','oidc'):
        secret_path=os.environ.get('TEAM_OIDC_SECRET_FILE')
        secret=Path(secret_path).read_text().strip() if secret_path else os.environ.get('TEAM_OIDC_SECRET','')
        oidc=dict(issuer=os.environ.get('TEAM_OIDC_ISSUER',''),client_id=os.environ.get('TEAM_OIDC_CLIENT_ID',''),
            secret=secret,kind=os.environ.get('TEAM_OIDC_PROVIDER','oidc'),groups_claim=os.environ.get('TEAM_OIDC_GROUP_CLAIM','groups'),
            ca=os.environ.get('TEAM_OIDC_CA_FILE'),require_mfa=os.environ.get('TEAM_OIDC_REQUIRE_MFA')=='1',
            acr=setting('TEAM_OIDC_ACR',[]))
    return dict(mode=mode,oidc=oidc,groups=setting('TEAM_OIDC_GROUPS',{}),bindings=setting('TEAM_OIDC_BINDINGS',{}),
                emergency=os.environ.get('TEAM_EMERGENCY_ADMINS','').split(','),
                organization=os.environ.get('TEAM_ORGANIZATION','安全运营中心'),
                idle=int(os.environ.get('TEAM_IDLE_MINUTES','30')),ttl=int(os.environ.get('TEAM_SESSION_HOURS','8')))


def cookies(env):
    parsed=SimpleCookie()
    try:
        parsed.load(env.get('HTTP_COOKIE',''))
    except Exception:
        return {}
    return {k:x.value for k,x in parsed.items() if k in (COOKIE,BIND) and re.fullmatch('[a-zA-Z0-9_-]{40,80}',x.value)}


def cookie(key,value,ttl):
    return ('Set-Cookie',f'{key}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={ttl}')


def permissions(path,method,body):
    """Map server operations to capabilities. Personal reads remain scoped by Application."""
    if path=='/api/assurance' or path.startswith('/api/assurance/'):
        if (method,path) in (('GET','/api/assurance'),('POST','/api/assurance/detail')):
            return set()
        if method=='POST' and path in ('/api/assurance/preview','/api/assurance/freeze','/api/assurance/review',
                                       '/api/assurance/publish','/api/assurance/rollback'):
            return {'investigate'}
        raise AppError('未知策略审核操作。',404)
    if path=='/api/grading' or path.startswith('/api/grading/'):
        if (method,path) in (('GET','/api/grading'),('POST','/api/grading/detail')):
            return set()
        if method=='POST' and path in ('/api/grading/preview','/api/grading/save','/api/grading/annotate',
                                       '/api/grading/correct','/api/grading/review'):
            return {'investigate'}
        raise AppError('未知研判评测操作。',404)
    if path=='/api/quality' or path.startswith('/api/quality/'):
        if (method,path)==('GET','/api/quality'):
            return set()
        if method=='POST' and path in ('/api/quality/preview','/api/quality/import','/api/quality/retry','/api/quality/discard'):
            return {'investigate'}
        raise AppError('未知同步操作。',404)
    if path=='/api/feeds' or path.startswith('/api/feeds/'):
        if (method,path) in (('GET','/api/feeds'),('POST','/api/feeds/page')):
            return set()
        if method=='POST' and path in ('/api/feeds/preview','/api/feeds/commit'):
            return {'investigate','automate'}
        raise AppError('未知企业接入操作。',404)
    if path=='/api/handover' or path.startswith('/api/handover/'):
        if (method,path)==('GET','/api/handover'):
            return set()
        if method=='POST' and path.count('/')==3:
            from .handover import FIELDS, rights_for
            action=path.rsplit('/',1)[1]
            if action in FIELDS:
                return set(rights_for(action))
        raise AppError('未知交接操作。',404)
    if path=='/api/tickets' or path.startswith('/api/tickets/'):
        if (method,path)==('GET','/api/tickets'):
            return set()
        if method=='POST' and path=='/api/tickets/export':
            return {'investigate','automate','export'}
        if method=='POST' and path in ('/api/tickets/link','/api/tickets/revoke','/api/tickets/remind',
                                       '/api/tickets/escalate','/api/tickets/import','/api/tickets/collect'):
            return {'investigate','automate'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/integrations' or path.startswith('/api/integrations/'):
        if (method,path)==('GET','/api/integrations'):
            return set()
        if method=='POST' and path in ('/api/integrations/bind', '/api/integrations/sync', '/api/integrations/pause', '/api/integrations/resume'):
            return {'investigate','automate'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/changes' or path.startswith('/api/changes/'):
        if (method,path)==('GET','/api/changes'):
            return set()
        if method=='POST' and path in ('/api/changes/preview', '/api/changes/create', '/api/changes/review', '/api/changes/pause', '/api/changes/resume', '/api/changes/cancel', '/api/changes/revert'):
            return {'investigate','automate'}
        if method=='POST' and path in ('/api/changes/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/ownership' or path.startswith('/api/ownership/'):
        if (method,path)==('GET','/api/ownership'):
            return set()
        if method=='POST' and path in ('/api/ownership/columns','/api/ownership/preview','/api/ownership/import',
                                      '/api/ownership/confirm','/api/ownership/revoke'):
            return {'investigate'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/assets' or path.startswith('/api/assets/'):
        if (method,path)==('GET','/api/assets'):
            return set()
        if method=='POST' and path in ('/api/assets/assign', '/api/assets/review'):
            return {'investigate'}
        if method=='POST' and path in ('/api/assets/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/access' or path.startswith('/api/access/'):
        if (method,path)==('GET','/api/access'):
            return set()
        if method=='POST' and path in ('/api/access/assign', '/api/access/review'):
            return {'investigate'}
        if method=='POST' and path in ('/api/access/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/cloud' or path.startswith('/api/cloud/'):
        if (method,path)==('GET','/api/cloud'):
            return set()
        if method=='POST' and path in ('/api/cloud/preview', '/api/cloud/import', '/api/cloud/demo', '/api/cloud/assign', '/api/cloud/review'):
            return {'investigate'}
        if method=='POST' and path in ('/api/cloud/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/curation' or path.startswith('/api/curation/'):
        if (method,path)==('GET','/api/curation'):
            return set()
        if method=='POST' and path in ('/api/curation/draft','/api/curation/submit','/api/curation/approve',
                                       '/api/curation/reject','/api/curation/withdraw','/api/curation/search',
                                       '/api/curation/cite'):
            return {'investigate'}
        raise AppError('未知知识共享操作。',404)
    if path=='/api/runbooks' or path.startswith('/api/runbooks/'):
        if (method,path)==('GET','/api/runbooks'):
            return set()
        if method=='POST' and path in ('/api/runbooks/create', '/api/runbooks/revise', '/api/runbooks/submit', '/api/runbooks/approve', '/api/runbooks/reject', '/api/runbooks/retire', '/api/runbooks/search'):
            return {'investigate'}
        if method=='POST' and path in ('/api/runbooks/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/correlations' or path.startswith('/api/correlations/'):
        if (method,path)==('GET','/api/correlations'):
            return set()
        if method=='POST' and path in ('/api/correlations/confirm', '/api/correlations/dismiss', '/api/correlations/reopen'):
            return {'investigate'}
        if method=='POST' and path in ('/api/correlations/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/orchestration' or path.startswith('/api/orchestration/'):
        if (method,path)==('GET','/api/orchestration'):
            return set()
        if method=='POST' and path in ('/api/orchestration/create', '/api/orchestration/start', '/api/orchestration/next', '/api/orchestration/pause', '/api/orchestration/resume', '/api/orchestration/cancel'):
            return {'investigate','automate'}
        if method=='POST' and path in ('/api/orchestration/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if path=='/api/readiness' or path.startswith('/api/readiness/'):
        if (method,path)==('GET','/api/readiness'):
            return set()
        if method=='POST' and path in ('/api/readiness/export',):
            return {'export'}
        raise AppError('未知工作区操作。',404)
    if (method,path) in (('GET','/api/inbox'),('POST','/api/search')):
        return set()
    if method=='POST' and path in ('/api/supplements/options','/api/supplements/create',
                                   '/api/supplements/detail','/api/supplements/act'):
        return {'investigate'}
    if path.split('/')[:3] in (['','api','inbox'],['','api','search'],['','api','supplements']):
        raise AppError('未知待办操作。',404)
    if path=='/api/portfolio' or path.startswith('/api/portfolio/'):
        if (method,path) in (('GET','/api/portfolio'),('POST','/api/portfolio/report')):
            return set()
        if (method,path)==('POST','/api/portfolio/export'):
            return {'export'}
        if method=='POST' and path in ('/api/portfolio/share','/api/portfolio/revoke'):
            return {'investigate'}
        raise AppError('未知组织治理操作。',404)
    if path=='/api/pilots' or path.startswith('/api/pilots/'):
        if (method,path) in (('GET','/api/pilots'),('POST','/api/pilots/exercise')):
            return set()
        if method=='POST' and path in ('/api/pilots/authorize','/api/pilots/import','/api/pilots/observe',
                                       '/api/pilots/feedback','/api/pilots/revoke'):
            return {'investigate'}
        if (method,path)==('POST','/api/pilots/export'):
            return {'investigate','export'}
        raise AppError('未知试点操作。',404)
    if path=='/api/outcomes' or path.startswith('/api/outcomes/'):
        if (method,path) in (('GET','/api/outcomes'),('POST','/api/outcomes/report')):
            return set()
        if (method,path)==('POST','/api/outcomes/export'):
            return {'export'}
        if (method,path)==('POST','/api/outcomes/attribute'):
            return {'investigate'}
        raise AppError('未知治理成效操作。',404)
    if path=='/api/relations' or path.startswith('/api/relations/'):
        if (method,path)==('GET','/api/relations') or method=='POST' and path in (
                '/api/relations/preview','/api/relations/detail','/api/relations/list','/api/relations/resolve'):
            return set()
        if method=='POST' and path in ('/api/relations/confirm','/api/relations/revoke','/api/relations/share',
                                       '/api/relations/unshare','/api/relations/respond'):
            return {'investigate'}
        raise AppError('未知证据关联操作。',404)
    if path=='/api/journey' or path.startswith('/api/journey/'):
        if (method,path) in (('GET','/api/journey'),('POST','/api/journey/query')):
            return set()
        if (method,path)==('POST','/api/journey/export'):
            return {'export'}
        raise AppError('未知运营验收操作。',404)
    if path=='/api/policies' or path.startswith('/api/policies/'):
        if (method,path) in (('GET','/api/policies'),('POST','/api/policies/query')):
            return set()
        raise AppError('场景验收仅支持只读核对。',404)
    if path=='/api/hub' or path.startswith('/api/hub/'):
        if (method,path)==('GET','/api/hub'):
            return set()
        raise AppError('运营概览仅支持读取。',404)
    if path=='/api/rollouts' or path.startswith('/api/rollouts/'):
        if (method,path)==('GET','/api/rollouts'):
            return set()
        if (method,path)==('POST','/api/rollouts/export'):
            return {'export'}
        if method=='POST' and path in ('/api/rollouts/preview','/api/rollouts/create','/api/rollouts/save_template',
                                      '/api/rollouts/remove_template','/api/rollouts/step','/api/rollouts/reconcile',
                                      '/api/rollouts/pause','/api/rollouts/resume','/api/rollouts/cancel'):
            return {'investigate','automate'}
        raise AppError('未知模拟整改操作。',404)
    if path=='/api/governance' or path.startswith('/api/governance/'):
        if (method,path)==('GET','/api/governance'):
            return set()
        if method=='POST' and path in ('/api/governance/preview_model','/api/governance/ai'):
            return {'investigate','model'}
        if method=='POST' and path in ('/api/governance/apply','/api/governance/renew','/api/governance/revoke',
                                      '/api/governance/decide','/api/governance/demo'):
            return {'investigate'}
        raise AppError('未知风险治理操作。',404)
    if path=='/api/repairs' or path.startswith('/api/repairs/'):
        if (method,path) in (('GET','/api/repairs'),('POST','/api/repairs/detail')):
            return set()
        if method=='POST' and path in ('/api/repairs/create','/api/repairs/move','/api/repairs/cancel',
                                      '/api/repairs/verify','/api/repairs/return','/api/repairs/close'):
            return {'investigate'}
        raise AppError('未知整改工单操作。',404)
    if path=='/api/vulns' or path.startswith('/api/vulns/'):
        if (method,path) in (('GET','/api/vulns'),('POST','/api/vulns/detail')):
            return set()
        if method=='POST':
            if path in ('/api/vulns/preview','/api/vulns/import','/api/vulns/demo','/api/vulns/update','/api/vulns/batch'):
                return {'investigate'}
            if path in ('/api/vulns/intel','/api/vulns/sync'):
                return {'configure','investigate'}
            if path in ('/api/vulns/preview_model','/api/vulns/ai'):
                return {'model','investigate'}
            if path=='/api/vulns/export':
                return {'export'}
        raise AppError('未知漏洞管理操作。',404)
    if path.startswith('/api/autonomy/'):
        return set() if path=='/api/autonomy/query' else {'automate','investigate'}
    if path=='/api/mssp/query':
        return set()
    if path.split('/')[:3]==['','api','context_ai']:
        if method=='POST' and path in ('/api/context_ai/list','/api/context_ai/ask'):
            return {'investigate'}
        if method=='POST' and path in ('/api/context_ai/preview','/api/context_ai/ai'):
            return {'investigate','model'}
        raise AppError('未知调查助手操作。',404)
    if path=='/api/copilot/ask':
        return set()
    if path in ('/api/copilot/preview','/api/copilot/ai'):
        return {'model','investigate'}
    if path=='/api/value/export':
        return {'export'}
    if path in ('/api/value/query','/api/chain/query','/api/remedy/query'):
        return set()
    if path=='/api/remedy/schedule':
        return {'automate','investigate'}
    if path in ('/api/incidents/query','/api/incidents/detail','/api/incidents/evidence'):
        return set()
    if path in ('/api/incidents/preview','/api/incidents/ai'):
        return {'investigate','model'}
    if path.startswith('/api/mcp'):
        return {'mcp'}
    if method=='GET':
        return {'export'} if '/export' in path or '/brief/' in path else set()
    if path in ('/api/mode','/api/workspace/save-view','/api/workspace/delete-view','/api/ops/query',
                '/api/market/inspect','/api/market/benchmark','/api/desk/seen','/api/desk/example','/api/desk/act',
                '/api/playbooks/read','/api/playbooks/run','/api/playbooks/validate','/api/playbooks/compare',
                '/api/memory/overview','/api/memory/entity','/api/memory/compare','/api/memory/entries',
                '/api/evaluation/trends','/api/evaluation/history','/api/evaluation/comparison','/api/evaluation/case',
                '/api/evaluation/review','/api/evaluation/step','/api/telemetry/query','/api/intel/context',
                '/api/graph','/api/graph/record'):
        return set()
    if path.startswith('/api/cases/') and path.endswith('/ai'):
        return {'model','investigate'}
    if path in ('/api/playbooks/report','/api/collab/report','/api/exchange/export'):
        return {'export'}
    if path.startswith(('/api/sources/','/api/management/','/api/config','/api/connection/')):
        return {'configure','model'} if path in ('/api/management/test','/api/management/probe') else {'configure'}
    if path.startswith(('/api/playbooks/','/api/watch','/api/market/','/api/desk/subscribe','/api/exchange/')):
        return {'automate','investigate','model'} if path.endswith('/ai-confirm') else {'automate','investigate'}
    if path.endswith(('/ai','/advise','/execute')) or (path=='/api/collab/start' and body.get('approval')):
        return {'model','investigate'}
    return {'investigate'}


class Identity:
    def __init__(self,team,mode='local',oidc=None,groups=None,bindings=None,emergency=(),
                 organization='安全运营中心',idle=30,ttl=8):
        self.team=team
        if mode not in ('local','hybrid','oidc') or (mode!='local' and not oidc):
            raise ValueError('Invalid TEAM_AUTH_MODE or missing OIDC configuration')
        self.mode=mode
        self.organization=string(organization,64)
        self.provider=Provider(team.origin,oidc) if oidc and mode!='local' else None
        self.emergency={u.strip() for u in emergency if u.strip()}
        if self.emergency-team.review_admins:
            raise ValueError('Emergency accounts must be existing administrators')
        self.groups={} if groups is None else groups
        self.bindings={} if bindings is None else bindings
        if not isinstance(self.bindings,dict) or not isinstance(self.groups,dict):
            raise ValueError('Use JSON objects for identity bindings')
        for group,rule in self.groups.items():
            if (not group or not isinstance(rule,dict) or set(rule)-{'roles','unit','profile'} or
                rule.get('profile','operator') not in BUILTINS):
                raise ValueError('Invalid OIDC group rule')
            self.validate_roles(rule.get('roles',[]))
            string(rule.get('unit',''),32,True)
        if any(not isinstance(v,str) or not USER.fullmatch(v) for v in self.bindings.values()) or len(set(self.bindings.values()))!=len(self.bindings):
            raise ValueError('Bindings must be one-to-one')
        self.reserved=set(self.bindings.values()) if self.provider else set()
        if self.reserved & self.emergency or any(not k for k in self.bindings):
            raise ValueError('Do not bind an emergency administrator or an empty subject')
        self.idle=number(idle,1,1440)*60
        self.ttl=number(ttl,1,168)*3600
        self.sessions={}
        self.attempts={}
        self.lock=threading.RLock()
        if not getattr(team,'space',None):
            team.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.path=team.root/'.review.sqlite3'
        self.policy=sha(json.dumps([self.mode,self.provider.issuer if self.provider else None,
            self.provider.client if self.provider else None,self.groups,self.bindings,
            self.provider.groups_claim if self.provider else None,self.provider.mfa if self.provider else None,
            self.provider.acr if self.provider else None]))
        self.shared=bool(getattr(team.space,'cluster',None))
        if self.shared:
            from .cluster_state import Sessions
            self.sessions=Sessions(team.space,self)
            if self.provider:
                self.provider.shared=self.sessions
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS members(name TEXT PRIMARY KEY,roles TEXT,unit TEXT,rev INTEGER);
                CREATE TABLE IF NOT EXISTS iam_org(id TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS iam_users(name TEXT PRIMARY KEY,uid TEXT UNIQUE,enabled INTEGER,
                  subject TEXT UNIQUE,policy TEXT,until_at INTEGER,profile TEXT,rev INTEGER,bound INTEGER,display TEXT);
                CREATE TABLE IF NOT EXISTS iam_profiles(id TEXT PRIMARY KEY,label TEXT,caps TEXT,rev INTEGER);
                CREATE TABLE IF NOT EXISTS iam_events(id INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,
                    target TEXT,detail TEXT,client TEXT);
            """)
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT id FROM iam_org').fetchone()
            self.org_id=row[0] if row else uuid.uuid4().hex
            if not row:
                db.execute('INSERT INTO iam_org VALUES(?)',(self.org_id,))
            for name in self.team.local_accounts():
                self.ensure(db,name)
        if not self.team.space:
            os.chmod(self.path,0o600)

    @contextmanager
    def connect(self,write=False):
        if self.team.space:
            space=self.team.space
            from .cluster_state import identity_tx
            with space.db.connect(space.slug,named=True) as db,identity_tx(db):
                if write:
                    db.execute('BEGIN IMMEDIATE')
                yield db
            return
        with closing(sqlite3.connect(str(self.path),timeout=10)) as db,db:
            db.row_factory=sqlite3.Row
            if write:
                db.execute('BEGIN IMMEDIATE')
            yield db

    @staticmethod
    def ensure(db,name):
        db.execute("INSERT OR IGNORE INTO iam_users VALUES(?,?,1,NULL,NULL,0,'standard',0,0,'')",(name,uuid.uuid4().hex))

    @staticmethod
    def validate_roles(roles):
        if not isinstance(roles,list) or any(not isinstance(k,str) or k not in ROLES for k in roles) or (
            'auditor' in roles and len(roles)>1):
            raise AppError('无效的协作角色，审计员必须单独分配。')

    @staticmethod
    def event(db,actor,action,target='',detail='',client=''):
        db.execute('INSERT INTO iam_events(at,actor,action,target,detail,client) VALUES(?,?,?,?,?,?)',
                   (int(time.time()),actor,action,target,detail,client))
        db.execute('DELETE FROM iam_events WHERE id<=(SELECT id FROM iam_events ORDER BY id DESC LIMIT 1 OFFSET ?)',(LIMIT,))

    def log(self,*args,**kwargs):
        with self.connect(True) as db:
            self.event(db,*args,**kwargs)

    def local_allowed(self,name):
        return name not in self.reserved and name in self.team.local_accounts() and (self.mode!='oidc' or name in self.emergency)

    def eligible(self,row,local,now):
        if not row['enabled']:
            return False
        if row['subject']:
            if row['bound'] and (row['name'] not in local or row['name'] not in self.reserved):
                return False
            return bool(self.provider and row['policy']==self.policy and row['until_at']>now)
        return row['name'] not in self.reserved and row['name'] in local and (self.mode!='oidc' or row['name'] in self.emergency)

    def accounts(self):
        if self.team.space and not self.team.space.active:
            return set()
        local=self.team.local_accounts()
        now=int(time.time())
        with self.connect() as db:
            rows={r['name']:r for r in db.execute('SELECT * FROM iam_users')}
        result={k for k,r in rows.items() if self.eligible(r,local,now)}
        result.update(k for k in local-rows.keys()-self.reserved if self.mode!='oidc' or k in self.emergency)
        return result

    def profiles(self,db):
        out={k:dict(label=v[0],caps=v[1],rev=0,builtin=True) for k,v in BUILTINS.items()}
        for r in db.execute('SELECT * FROM iam_profiles'):
            out[r['id']]=dict(label=r['label'],caps=json.loads(r['caps']),rev=r['rev'],builtin=False)
        return out

    def member(self,db,name):
        row=db.execute('SELECT * FROM iam_users WHERE name=?',(name,)).fetchone()
        roles=db.execute('SELECT * FROM members WHERE name=?',(name,)).fetchone()
        admin=name in self.team.review_admins
        group=json.loads(roles['roles']) if roles else []
        profile=row['profile'] if row else 'standard'
        if 'auditor' in group:
            profile='read'
        caps=list(CAPS) if admin else self.profiles(db).get(profile,{}).get('caps',[])
        return dict(name=name,uid=row['uid'] if row else None,admin=admin,roles=group,
                    unit=roles['unit'] if roles else '',revision=roles['rev'] if roles else 0,
                    rev=row['rev'] if row else 0,profile=profile,caps=caps,
                    enabled=bool(row['enabled']) if row else True,oidc=bool(row and row['subject']),
                    display=row['display'] if row else '')

    def capabilities(self,name):
        with self.connect() as db:
            return self.member(db,name)['caps']

    def generation(self,name):
        with self.connect() as db:
            return self.member(db,name)['rev']

    def permits(self,name,*caps,generation=None):
        if name not in self.accounts():
            return False
        with self.connect() as db:
            p=self.member(db,name)
        return set(caps)<=set(p['caps']) and (generation is None or generation==p['rev'])

    def expire(self,db,now):
        if self.shared:
            return self.sessions.expire(now)
        for key,s in list(self.sessions.items()):
            if s['end']<=now or s['seen']+self.idle<=now:
                self.event(db,s['user'],'expire',detail=s['method'])
                del self.sessions[key]

    def revoke_in(self,db,name):
        for key,s in list(self.sessions.items()):
            if s['user']==name:
                del self.sessions[key]
        db.execute('UPDATE iam_users SET rev=rev+1 WHERE name=?',(name,))

    def rate_limit(self,client):
        if self.shared:
            return self.sessions.limit(client)
        with self.lock:
            now=time.monotonic()
            if len(self.attempts)>=2048:
                self.attempts={k:v for k,v in self.attempts.items() if v and v[-1]>now-60}
            samples=[t for t in self.attempts.get(client,[]) if t>now-60]
            if len(samples)>=25 or (client not in self.attempts and len(self.attempts)>=2048):
                raise AppError('登录过于频繁，请稍后重试。',429)
            self.attempts[client]=samples+[now]

    def session_in(self,db,name,method,env,expires):
        now=int(time.time())
        self.expire(db,now)
        if len(self.sessions)>=4096 or expires<=now:
            denied()
        sid=secrets.token_urlsafe(40)
        old=cookies(env).get(COOKIE)
        if old:
            self.sessions.pop(sha(old),None)
        client=env.get('HTTP_USER_AGENT','')
        device=next((v for k,v in [('Edg/','Edge'),('Firefox/','Firefox'),('Chrome/','Chrome'),('Safari/','Safari')] if k in client),'其他')
        session=dict(id=uuid.uuid4().hex,user=name,method=method,created=now,seen=now,end=expires,device=device)
        self.sessions[sha(sid)]=session
        self.event(db,name,'login',detail=method,client=device)
        return cookie(COOKIE,sid,expires-now)

    def local_login(self,name,env,until=None):
        if not self.local_allowed(name):
            denied()
        with self.lock,self.connect(True) as db:
            self.ensure(db,name)
            person=self.member(db,name)
            if not person['enabled'] or person['oidc']:
                denied()
            return self.session_in(db,name,'emergency' if self.mode=='oidc' else 'local',env,min(until or float('inf'),int(time.time())+self.ttl))

    def enterprise_login(self,claims,env):
        principal=sha(json.dumps([self.provider.issuer,claims['sub']],separators=(',',':')))
        rules=[self.groups[key] for key in self.groups if key in claims['groups']]
        bound=self.bindings.get(claims['sub'])
        until=min(claims['expires'],int(time.time())+self.ttl)
        if bound and (bound not in self.team.local_accounts() or bound in self.emergency):
            denied()
        with self.lock,self.connect(True) as db:
            old=db.execute('SELECT * FROM iam_users WHERE subject=?',(principal,)).fetchone()
            if not rules and not bound:
                if old:
                    self.revoke_in(db,old['name'])
                    db.execute('UPDATE iam_users SET until_at=0 WHERE name=?',(old['name'],))
                self.event(db,'oidc','unmapped')
                return None
            name=bound or (old['name'] if old else 'sso_'+uuid.uuid4().hex[:24])
            if old and (name!=old['name'] or bool(bound)!=bool(old['bound'])):
                denied()
            if not bound and not old and ((self.team.root/name).exists() or name in self.team.local_accounts() or name in self.team.review_admins):
                denied()
            self.ensure(db,name)
            row=db.execute('SELECT * FROM iam_users WHERE name=?',(name,)).fetchone()
            if not row['enabled'] or row['subject'] not in (None,principal):
                denied()
            if row['subject'] and (row['policy']!=self.policy or row['until_at']<=int(time.time())):
                self.revoke_in(db,name)
            if not row['subject']:
                self.revoke_in(db,name)
                self.event(db,name,'new',detail=self.provider.kind)
            if not bound:
                rule=rules[0]
                roles=rule.get('roles',[])
                profile=rule.get('profile','operator')
                unit=rule.get('unit','')
                person=self.member(db,name)
                if (person['roles'],person['unit'],row['profile'])!=(roles,unit,profile):
                    self.revoke_in(db,name)
                    db.execute('INSERT OR REPLACE INTO members VALUES(?,?,?,?)',
                               (name,json.dumps(roles),unit,person['revision']+1))
                    db.execute('UPDATE iam_users SET profile=? WHERE name=?',(profile,name))
                    self.event(db,name,'grant',detail=profile)
            db.execute('UPDATE iam_users SET subject=?,policy=?,until_at=?,bound=?,display=? WHERE name=?',
                       (principal,self.policy,until,int(bool(bound)),claims.get('display',''),name))
            return self.session_in(db,name,'oidc',env,until)

    def current(self,env):
        raw=cookies(env).get(COOKIE,'')
        key=sha(raw)
        with self.lock:
            s=self.sessions.get(key)
            if not s:
                raise AppError('请登录 Team 工作区。',401)
            now=int(time.time())
            if s['end']<=now or now>=s['seen']+self.idle or s['user'] not in self.accounts():
                del self.sessions[key]
                self.log(s['user'],'expire')
                raise AppError('会话已到期或账号已停用。',401)
            if env.get('HTTP_X_TRACELENS_ACTIVITY')=='1' or env.get('PATH_INFO')=='/api/bootstrap':
                if self.shared:
                    self.sessions.touch(key,now)
                s['seen']=now
            return dict(s),sha('csrf:'+raw)

    def logout(self,env,session):
        with self.lock:
            self.sessions.pop(sha(cookies(env).get(COOKIE,'')),None)
            self.log(session['user'],'logout',detail=session['method'])
        return cookie(COOKIE,'',0)

    def dashboard(self,session):
        actor=session['user']
        with self.lock,self.connect(True) as db:
            now=int(time.time())
            self.expire(db,now)
            me=self.member(db,actor)
            admin=me['admin']
            audit=admin or 'auditor' in me['roles']
            sessions=[dict(s,current=s['id']==session['id']) for s in self.sessions.values()
                      if admin or s['user']==actor]
            provider=self.provider
            result=dict(organization=self.organization,org_id=self.org_id,me=me,profiles=self.profiles(db),
                roles=ROLES,permissions=CAPS,events=[],labels=ACCESS,mode=self.mode,
                sessions=sessions,idle=self.idle,ttl=self.ttl,kind=provider.kind if provider else None,
                members=[],sso=None,audit=audit)
            if audit:
                result['events']=[dict(r) for r in db.execute('SELECT * FROM iam_events ORDER BY id DESC LIMIT 300')]
            if admin:
                local=self.team.local_accounts()
                for name in local:
                    self.ensure(db,name)
                for row in db.execute('SELECT * FROM iam_users ORDER BY name').fetchall():
                    p=self.member(db,row['name'])
                    auto=bool(row['subject'] and not row['bound'])
                    result['members'].append(dict(p,automatic=auto,available=self.eligible(row,local,now),until=row['until_at']))
                if provider:
                    result['sso']=dict(issuer=provider.issuer,callback=provider.callback,mfa=provider.mfa,
                        groups=self.groups,group_claim=provider.groups_claim,bindings=len(self.bindings),acr=provider.acr)
            return result

    def manage(self,session,action,b):
        actor=session['user']
        admin=actor in self.team.review_admins
        if action=='check':
            if not admin or not self.provider:
                denied()
            try:
                result=self.provider.test()
            except Exception:
                self.log(actor,'provider',detail='failed')
                raise AppError('身份源检查失败。请核实签发方、HTTPS 证书、端点及签名密钥。',502) from None
            self.log(actor,'provider',detail='ok')
            return result
        with self.lock,self.connect(True) as db:
            if action=='revoke':
                target=next(((k,s) for k,s in self.sessions.items() if s['id']==b.get('id')),None)
                if not target or (target[1]['user']!=actor and not admin):
                    denied()
                self.sessions.pop(target[0])
                self.event(db,actor,'revoke',target[1]['user'],target[1]['method'])
                return {'current':target[1]['id']==session['id']}
            if not admin:
                denied()
            if action=='profile':
                name=string(b.get('label'),36)
                caps=b.get('caps')
                if not isinstance(caps,list) or not all(isinstance(c,str) and c in CAPS for c in caps):
                    raise AppError('请核对权限范围。')
                if 'automate' in caps and 'investigate' not in caps:
                    raise AppError('剧本和值守需要同时授予调查权限。')
                key=b.get('id')
                profiles=self.profiles(db)
                if key is not None:
                    if (not isinstance(key,str) or key not in profiles or profiles[key]['builtin']
                            or profiles[key]['rev']!=b.get('rev')):
                        raise AppError('角色已更新或属于内置角色。',409)
                    rev=profiles[key]['rev']+1
                else:
                    if len(profiles)>=53:
                        raise AppError('最多创建 50 个自定义权限角色。')
                    key=uuid.uuid4().hex
                    rev=1
                if any(k!=key and item['label']==name for k,item in profiles.items()):
                    raise AppError('角色名称已存在。',409)
                db.execute('INSERT OR REPLACE INTO iam_profiles VALUES(?,?,?,?)',
                           (key,name,json.dumps(sorted(set(caps))),rev))
                for who, in db.execute('SELECT name FROM iam_users WHERE profile=?',(key,)).fetchall():
                    self.revoke_in(db,who)
                self.event(db,actor,'profile',name,','.join(sorted(set(caps))))
                return {'id':key,'rev':rev}
            if action not in ('member','enabled','disconnect'):
                raise AppError('未知身份操作。',404)
            name=b.get('member')
            if not isinstance(name,str) or not USER.fullmatch(name):
                denied()
            before=self.member(db,name)
            if not before['uid'] or name in self.team.review_admins:
                raise AppError('管理员账号由部署端管理，不能在此修改。',403)
            if b.get('rev')!=before['rev'] or b.get('revision')!=before['revision']:
                raise AppError('成员记录已改变，请刷新。',409)
            if action=='member':
                if before['oidc'] and name not in self.bindings.values():
                    raise AppError('自动映射成员的部门与角色由身份源策略管理。',409)
                profile=b.get('profile')
                roles=b.get('roles')
                self.validate_roles(roles)
                unit=string(b.get('unit',''),32,True)
                if not isinstance(profile,str) or profile not in self.profiles(db):
                    raise AppError('请选择有效权限角色。')
                if 'auditor' in roles:
                    profile='read'
                db.execute('INSERT OR REPLACE INTO members VALUES(?,?,?,?)',(name,json.dumps(sorted(set(roles))),
                                                                            unit,before['revision']+1))
                db.execute('UPDATE iam_users SET profile=? WHERE name=?',(profile,name))
                self.event(db,actor,'change',name,unit+' · '+profile+' · '+','.join(roles))
            if action=='enabled':
                enabled=b.get('enabled')
                if type(enabled) is not bool:
                    raise AppError('无效的成员状态。')
                db.execute('UPDATE iam_users SET enabled=?,until_at=0 WHERE name=?',(enabled,name))
                self.event(db,actor,'enable' if enabled else 'block',name)
            if action=='disconnect':
                self.event(db,actor,'revoke',name,'all')
            self.revoke_in(db,name)
            return {'updated':True}
