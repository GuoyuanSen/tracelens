"""Team-only OIDC confidential client. All network destinations are operator configured."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import ssl
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler

from .tdp import AppError, NoRedirect

PROVIDERS = ('oidc','entra','keycloak')


def sha(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def encoded(value):
    return base64.urlsafe_b64encode(value).decode('ascii').rstrip('=')


def tls_url(value):
    if not isinstance(value,str) or not value.isascii() or any(c.isspace() for c in value) or '\\' in value:
        raise ValueError('Invalid OIDC URL')
    u=urlsplit(value)
    if (u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None
            or u.fragment or u.query or u.port==0):
        raise ValueError('Expected a fixed HTTPS OIDC endpoint')
    return u


def denied():
    raise AppError('企业身份验证未通过，请重新登录或联系管理员。',403)


def single(query,name):
    parts=query.get(name,[])
    if len(parts)!=1 or not parts[0]:
        denied()
    return parts[0]


class Provider:
    def __init__(self,origin,settings):
        self.issuer=settings['issuer']
        self.authority=tls_url(self.issuer).netloc
        self.kind=settings.get('kind','oidc')
        if self.kind not in PROVIDERS:
            raise ValueError('Unknown OIDC provider')
        if self.kind=='entra' and not re.fullmatch('/[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}/v2[.]0',tls_url(self.issuer).path):
            raise ValueError('Entra ID needs a tenant-specific issuer')
        self.client=settings['client_id']
        self.secret=settings['secret']
        self.groups_claim=settings.get('groups_claim','groups')
        self.mfa=settings.get('require_mfa',False)
        self.acr=settings.get('acr',[])
        self.ca=settings.get('ca')
        self.callback=origin+'/auth/callback'
        if (not self.client or not self.secret or not self.groups_claim or not isinstance(self.acr,list)
                or not all(isinstance(item,str) and item.strip() for item in self.acr)):
            raise ValueError('Invalid OIDC client settings')
        self.shared=None
        self.pending={}
        self.lock=threading.Lock()

    def fetch(self,url,body=None):
        if tls_url(url).netloc!=self.authority:
            raise ValueError('Untrusted OIDC endpoint')
        req=Request(url,data=body,headers={'Accept':'application/json'})
        ctx=ssl.create_default_context(cafile=self.ca or None)
        with build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx)).open(req,timeout=8) as reply:
            raw=reply.read(524289)
            if len(raw)>524288 or reply.status!=200:
                denied()
            parsed=json.loads(raw)
            if not isinstance(parsed,dict):
                denied()
            return parsed

    def discovery(self):
        meta=self.fetch(self.issuer.rstrip('/')+'/.well-known/openid-configuration')
        if meta.get('issuer')!=self.issuer:
            denied()
        for k in ('authorization_endpoint','token_endpoint','jwks_uri'):
            if tls_url(meta[k]).netloc!=self.authority:
                denied()
        if ('code' not in meta['response_types_supported'] or
            'RS256' not in meta['id_token_signing_alg_values_supported'] or
            'S256' not in meta.get('code_challenge_methods_supported',['S256']) or
            'client_secret_post' not in meta.get('token_endpoint_auth_methods_supported',['client_secret_basic'])):
            denied()
        return meta

    def test(self):
        meta=self.discovery()
        keys=self.fetch(meta['jwks_uri'])['keys']
        if not any(k.get('kty')=='RSA' and k.get('use','sig')=='sig' and k.get('kid') for k in keys):
            denied()
        return {'issuer':self.issuer,'callback':self.callback,'verified':True}

    def begin(self):
        meta=self.discovery()
        nonce,state,browser,verifier=[secrets.token_urlsafe(40) for _ in range(4)]
        if self.shared is not None:
            self.shared.begin(sha(state),(time.time()+300,sha(browser),nonce,verifier,meta))
        else:
            with self.lock:
                now=time.time()
                self.pending={k:v for k,v in self.pending.items() if v[0]>now}
                if len(self.pending)>=512:
                    raise AppError('登录请求过多，请稍后重试。',429)
                self.pending[sha(state)]=(now+300,sha(browser),nonce,verifier,meta)
        args=dict(client_id=self.client,response_type='code',redirect_uri=self.callback,
                  scope='openid profile',nonce=nonce,state=state,code_challenge_method='S256',
                  code_challenge=encoded(hashlib.sha256(verifier.encode()).digest()))
        return meta['authorization_endpoint']+'?'+urlencode(args),browser

    def verify(self,token,nonce,jwks):
        import jwt
        if not isinstance(token,str) or len(token)>65536:
            denied()
        head=jwt.get_unverified_header(token)
        kid=head.get('kid')
        if not kid or not isinstance(kid,str) or head.get('alg')!='RS256' or head.get('crit'):
            denied()
        eligible=[k for k in jwks['keys'] if k.get('kid')==kid and k.get('kty')=='RSA'
                  and k.get('alg','RS256')=='RS256' and k.get('use','sig')=='sig'
                  and 'verify' in k.get('key_ops',['verify'])]
        if len(eligible)!=1:
            denied()
        key=jwt.PyJWK.from_dict(eligible[0],algorithm='RS256').key
        claims=jwt.decode(token,key,algorithms=['RS256'],issuer=self.issuer,audience=self.client,
            options={'require':['iss','sub','aud','iat','exp','nonce']})
        if (not isinstance(claims['sub'],str) or not 1<=len(claims['sub'])<=255
            or not claims['sub'].isprintable() or not claims['sub'].isascii()
            or not isinstance(claims['nonce'],str) or not hmac.compare_digest(nonce,claims['nonce'])
            or (isinstance(claims['aud'],list) and len(claims['aud'])>1 and not claims.get('azp'))
            or claims.get('azp',self.client)!=self.client or claims['iat']<time.time()-600):
            denied()
        amr=claims.get('amr',[])
        if self.mfa and not ((isinstance(amr,list) and 'mfa' in amr) or
                             (isinstance(claims.get('acr'),str) and claims['acr'] in self.acr)):
            denied()
        groups=claims.get(self.groups_claim,[])
        if not isinstance(groups,list) or not all(isinstance(x,str) for x in groups):
            denied()
        display=claims.get('name') or claims.get('preferred_username')
        label=display[:64].strip() if isinstance(display,str) and display.isprintable() else ''
        return dict(sub=claims['sub'],expires=int(claims['exp']),groups=groups,display=label)

    def finish(self,raw,browser):
        if len(raw)>16384 or not browser:
            denied()
        args=parse_qs(raw,keep_blank_values=True,max_num_fields=20)
        if 'error' in args or ('iss' in args and single(args,'iss')!=self.issuer):
            denied()
        k=sha(single(args,'state'))
        if self.shared is not None:
            nonce,verifier,meta=self.shared.consume(k,sha(browser))
        else:
            with self.lock:
                record=self.pending.get(k)
                if not record or record[0]<=time.time() or not hmac.compare_digest(record[1],sha(browser)):
                    denied()
                _,_,nonce,verifier,meta=self.pending.pop(k)
        payload=urlencode(dict(grant_type='authorization_code',code=single(args,'code'),
                  client_id=self.client,client_secret=self.secret,redirect_uri=self.callback,code_verifier=verifier))
        reply=self.fetch(meta['token_endpoint'],payload.encode('ascii'))
        return self.verify(reply['id_token'],nonce,self.fetch(meta['jwks_uri']))
