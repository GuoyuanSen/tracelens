"""Private deployment. Only Caddy can reach the WSGI worker over a private Unix socket."""
import hmac
from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from urllib.parse import urlsplit

from . import __version__
from .identity import BIND, USER, Identity, cookie, cookies, denied, options, permissions
from .notify import checked_url
from .mcp_protocol import http as mcp_http
from .server import Application, FILES, RESPONSE_HEADERS, STATIC
from .storage import Storage
from .tdp import AppError, validate_url


LOGIN_FILES={
    '/login':('login.html','text/html; charset=utf-8'),
    '/login.js':('login.js','text/javascript; charset=utf-8'),
    '/identity.css':('identity.css','text/css; charset=utf-8'),
    '/favicon.svg':FILES['/favicon.svg'],'/scene.svg':FILES['/scene.svg'],
}


class Team:
    def __init__(self, root, origin, tdp_url='', ai_url='', hooks=None, roster=None, allowed_tdps=(), cloud_allowed=False, review_admins=(), auth=None, space=None):
        self.space = space
        self.root = Path(root)
        self.origin = validate_url(origin, origin_only=True)
        self.host = urlsplit(self.origin).netloc
        self.managed = {'tdp_url': validate_url(tdp_url, origin_only=True) if tdp_url else '',
                        'ai_url': validate_url(ai_url) if ai_url else ''}
        if not isinstance(allowed_tdps,(tuple,list)):
            raise ValueError('TEAM_TDP_URLS must be a JSON list')
        self.allowed_tdps = [validate_url(url,origin_only=True) for url in allowed_tdps]
        self.cloud_allowed = cloud_allowed
        self.hooks = hooks or {}
        for channels in self.hooks.values():
            for channel, url in channels.items():
                checked_url(channel, url)
        self.roster = Path(roster) if roster else None
        self.review_admins={name.strip() for name in review_admins if name.strip()}
        self.stop_event = threading.Event()
        self.apps = {}
        self.lock = threading.Lock()
        self.identity = Identity(self,**(auth or {}))

    def accounts(self):
        return self.identity.accounts()

    def local_accounts(self):
        if not self.roster:
            return set()
        try:
            names = self.roster.read_text(encoding='utf-8').splitlines()
        except OSError:
            return set()
        active={name for name in names if USER.fullmatch(name)}
        return active & self.space.members if self.space else active

    def workspace(self, account):
        if not isinstance(account,str) or not USER.fullmatch(account) or (self.root/account).is_symlink():
            denied()
        with self.lock:
            if account not in self.apps:
                storage = self.space.storage(account,self.managed) if self.space else Storage(self.root / account, managed=self.managed)
                app = Application(storage,
                                  hooks=self.hooks.get(account, {}), account=account, origin=self.origin,
                                  allowed_tdps=self.allowed_tdps,cloud_allowed=self.cloud_allowed,team=self)
                if self.roster:
                    app.watch.allowed = lambda: self.identity.permits(account,'investigate')
                    app.watch.scheduler_allowed = lambda: self.identity.permits(account,'investigate','automate')
                    app.mcp.enterprise = self.identity
                    if self.space:
                        app.mcp.origin=self.origin+'/t/'+self.space.slug
                    if not getattr(self.space,'cluster',None):
                        app.watch.start()
                self.apps[account] = app
            return self.apps[account]

    def restore(self):
        saved=self.space.workspaces() if self.space else None
        for account in self.accounts():
            directory = self.root / account
            if (account in saved if self.space else not directory.is_symlink() and (directory / 'cases.sqlite3').is_file()):
                try:
                    self.workspace(account)
                except (OSError, ValueError, RuntimeError, sqlite3.Error):
                    continue

    def start(self):
        def poll_roster():
            while not self.stop_event.is_set():
                self.restore()
                self.stop_event.wait(15)
        threading.Thread(target=poll_roster, daemon=True, name='account-roster').start()

    def stop(self):
        self.stop_event.set()
        for app in list(self.apps.values()):
            app.watch.stop()

    def check(self,env):
        method=env.get('REQUEST_METHOD')
        path=env.get('PATH_INFO','')
        callback=path=='/auth/callback' and method=='GET'
        if (env.get('HTTP_HOST')!=self.host or
                (not callback and env.get('HTTP_ORIGIN',self.origin)!=self.origin) or
                (method=='POST' and env.get('HTTP_ORIGIN')!=self.origin) or
                (env.get('HTTP_SEC_FETCH_SITE') in ('cross-site','same-site') and not callback
                    and path not in ('/','/login'))):
            raise AppError('请求来源与部署地址不符。',403)
        if method not in ('GET','POST'):
            raise AppError('不支持此请求方法。',405)
        return method,path

    @staticmethod
    def body(env,path):
        if env.get('CONTENT_TYPE','').split(';')[0]!='application/json':
            raise AppError('请求必须是 JSON。',415)
        length=int(env.get('CONTENT_LENGTH') or 0)
        if not 0<length<=(1048576 if path in ('/api/intel/import','/api/telemetry/import','/api/exchange/import',
                '/api/quality/preview','/api/quality/import','/api/quality/retry',
                '/api/ownership/columns','/api/ownership/preview','/api/ownership/import',
                '/api/vulns/preview','/api/vulns/import','/api/vulns/intel') else 65536):
            raise AppError('请求大小不合法。',413)
        body=json.loads(env['wsgi.input'].read(length))
        if not isinstance(body,dict):
            raise AppError('请求必须是 JSON 对象。')
        return body

    def handle(self,env,headers):
        method,path=self.check(env)
        ids=self.identity
        def redirect(url):
            headers.append(('Location',url))
            return b'', 'text/plain',303
        if method=='GET' and path in LOGIN_FILES:
            name,mime=LOGIN_FILES[path]
            return (STATIC/name).read_bytes(),mime,200
        if method=='GET' and path=='/auth/options':
            return dict(name=ids.organization,mode=ids.mode,provider=ids.provider.kind if ids.provider else '',
                        emergency=bool(ids.emergency),version=__version__),None,200
        if path.startswith('/auth/') and path!='/auth/logout':
            client=env.get('HTTP_X_FORWARDED_FOR','').split(',')[-1].strip()[:64]
            ids.rate_limit(client)
            if path=='/auth/local' and method=='POST':
                # Only the password endpoint accepts the header set by Caddy after bcrypt verification.
                name=env.get('HTTP_TRACELENSUSER','')
                if env.get('HTTP_X_TRACELENS_LOGIN')!='1' or not USER.fullmatch(name):
                    denied()
                try:
                    headers.append(ids.local_login(name,env))
                except AppError:
                    ids.log(name,'invalid',detail='local')
                    raise
                return {'ok':True},None,200
            if path=='/auth/denied' and method=='POST' and env.get('HTTP_TRACELENSFAIL')=='1':
                ids.log('local','invalid',detail='password')
                raise AppError('账号或密码不正确。',401)
            if path=='/auth/start' and method=='POST' and ids.provider:
                try:
                    url,bind=ids.provider.begin()
                except Exception:
                    ids.log('oidc','invalid',detail='discovery')
                    raise AppError('无法验证企业身份源，请联系管理员检查配置。',502) from None
                headers.append(cookie(BIND,bind,300))
                return {'url':url},None,200
            if path=='/auth/callback' and method=='GET' and ids.provider:
                headers.append(cookie(BIND,'',0))
                try:
                    claims=ids.provider.finish(env.get('QUERY_STRING',''),cookies(env).get(BIND))
                    token=ids.enterprise_login(claims,env)
                except Exception:
                    ids.log('oidc','invalid',detail='callback')
                    return redirect('/login?error=identity')
                if not token:
                    return redirect('/login?error=access')
                headers.append(token)
                return redirect('/')
            raise AppError('登录入口不可用。',404)
        try:
            session,csrf=ids.current(env)
        except AppError:
            if path=='/' and method=='GET':
                return redirect('/login')
            raise
        account=session['user']
        if method=='GET' and path in FILES:
            name,mime=FILES[path]
            return (STATIC/name).read_bytes(),mime,200
        if path.startswith('/api/') and ('//' in path or path.endswith('/') or
                (not path.startswith(('/api/cases/','/api/watch/')) and path.count('/')>3)):
            raise AppError('资源不存在。',404)
        if path=='/api/bootstrap' and method=='GET':
            return dict(self.workspace(account).get(path),account=account,token=csrf,
                        organization=ids.organization,org_id=ids.org_id,session=session['id'],
                        permissions=ids.capabilities(account)),None,200
        if not hmac.compare_digest(env.get('HTTP_X_TRACELENS_TOKEN','').encode(),csrf.encode()):
            raise AppError('会话已变化，请刷新页面。',403)
        if path=='/auth/logout' and method=='POST':
            headers.append(ids.logout(env,session))
            return {'ok':True},None,200
        if path=='/api/identity' and method=='GET':
            return ids.dashboard(session),None,200
        if not path.startswith('/api/'):
            raise AppError('资源不存在。',404)
        body=self.body(env,path) if method=='POST' else {}
        if path.startswith('/api/identity/') and method=='POST':
            return ids.manage(session,path.split('/')[-1],body),None,200
        if path=='/api/desk/configure' and method=='POST':
            # The old form and the enterprise UI enforce the same assignment rules.
            app=self.workspace(account)
            app.intel.check_scope(body)
            if account not in self.review_admins:
                denied()
            member=body.get('member')
            if not isinstance(member,str) or member not in self.accounts():
                denied()
            with ids.connect() as db:
                before=ids.member(db,member)
            return ids.manage(session,'member',dict(body,profile=before['profile'],rev=before['rev'])),None,200
        expected=permissions(path,method,body)
        if not ids.permits(account,*expected):
            ids.log(account,'forbidden',detail=','.join(sorted(expected)))
            denied()
        app=self.workspace(account)
        try:
            if self.space and self.space.cluster and method=='POST' and path in (
                    '/api/evaluation/compare','/api/evaluation/execute'):
                result=self.space.cluster.evaluate(app,path.rsplit('/',1)[1],body)
            else:
                result=app.get(path) if method=='GET' else app.post(path,body)
        except AppError as exc:
            if exc.status==403:
                ids.log(account,'forbidden',detail=path.split('/')[2][:32])
            raise
        if 'export' in expected:
            ids.log(account,'export',detail=path.split('/')[2])
        if path=='/api/mcp/tokens':
            ids.log(account,'issue')
        return result,None,200

    def __call__(self, env, start_response):
        if env.get('PATH_INFO') == '/mcp':
            status, headers, payload = mcp_http(self, env)
            start_response('%d %s' % (status, HTTPStatus(status).phrase),
                           RESPONSE_HEADERS + headers + [('Content-Length', str(len(payload)))])
            return [payload]
        status,mime,extra=200,None,[]
        try:
            data,mime,status=self.handle(env,extra)
        except AppError as exc:
            status,data=exc.status,{'error':str(exc)}
        except (ValueError,UnicodeError):
            status,data=400,{'error':'请求格式不正确。'}
        except Exception as exc:
            if getattr(self,'cluster',None) or getattr(getattr(self,'space',None),'cluster',None):
                from psycopg import OperationalError
                from psycopg_pool import PoolTimeout
                if isinstance(exc,(OperationalError,PoolTimeout)):
                    raise
            status,data=500,{'error':'服务异常，请联系管理员确认配置和存储权限。'}
        payload=data if mime else json.dumps(data,ensure_ascii=False).encode()
        headers=RESPONSE_HEADERS+extra+[('Content-Type',mime or 'application/json; charset=utf-8'),
                                      ('Content-Length',str(len(payload)))]
        start_response('%d %s'%(status,HTTPStatus(status).phrase),headers)
        return [payload]


if __name__ == '__main__':
    from waitress import serve
    os.umask(0o077)
    port = int(os.environ.get('TEAM_PORT', '8443'))
    base = 'https://' + os.environ.get('TEAM_HOST', 'localhost') + ('' if port == 443 else ':' + str(port))
    backend=os.getenv('TEAM_BACKEND','sqlite')
    if backend not in ('sqlite','postgres'):
        raise ValueError('Unknown TEAM_BACKEND')
    if os.getenv('TEAM_CLUSTER_ROLE') and backend!='postgres':
        raise ValueError('Cluster mode requires PostgreSQL')
    if backend=='postgres':
        from .tenants import enterprise as create_team
    else:
        create_team=Team
    team = create_team('/data/accounts', base, tdp_url=os.environ.get('TEAM_TDP_URL', ''), ai_url=os.environ.get('TEAM_AI_URL', ''),
                auth=options(),review_admins=os.environ.get('TEAM_REVIEW_ADMINS','').split(','),
                hooks=json.loads(os.environ.get('TEAM_WATCH_HOOKS') or '{}'), roster='/roster/active',
                allowed_tdps=json.loads(os.environ.get('TEAM_TDP_URLS') or '[]'),
                cloud_allowed=os.environ.get('TEAM_THREATBOOK_ENABLED') == '1')
    team.start()
    try:
        if os.getenv('TEAM_CLUSTER_ROLE')=='worker':
            team.cluster.run()
        else:
            if os.getenv('TEAM_EPHEMERAL_NODE')=='1':
                # Running as PID 1 in a Pod requires an explicit graceful termination handler.
                import signal
                def terminate(*_):
                    raise SystemExit(0)
                signal.signal(signal.SIGTERM,terminate)
            serve(team, unix_socket='/run/tracelens/http.sock', unix_socket_perms='600', threads=8,
              max_request_body_size=1048576, expose_tracebacks=False)
    finally:
        team.stop()
