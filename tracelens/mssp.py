"""Tenant-keyed service views. Only aggregate values may cross the tenant boundary."""
import json
from .demo import DEMO_SOURCE
from .desk import LIVE, denied, scope_key
from .incidents import now
from .tdp import AppError
from .value import report, score

ACTIONS={'query','open','report'}


class Mssp:
    def __init__(self,app):
        self.app=app

    def summary(self,with_tasks=True):
        scope=self.app.intel.scope()
        end=now()
        filters=dict(start=end-30*86400,end=end,asset='',priority=1)
        metrics=score(self.app.value.cohort(scope,filters))
        values=dict(demo=scope==DEMO_SOURCE,metrics=metrics,filters=filters)
        if with_tasks:
            count=late=0
            with self.app.desk.connect() as db:
                people=self.app.desk.directory(db)
                for raw, in db.execute('SELECT doc FROM desk.jobs WHERE scope=?',(scope_key(scope),)):
                    j=json.loads(raw)
                    if (j['status'] in LIVE and self.app.desk.visible(people,j)
                            and self.app.desk.allowed(people,j)):
                        count+=1
                        late+=int(j['due']<=end)
            values.update(tasks=count,late=late)
        if scope!=self.app.intel.scope():
            raise AppError('客户平台已变化，请刷新。',409)
        return values

    def dispatch(self,action,b):
        # Local and single-organization Team never accept a tenant selector.
        if b or action!='query' or getattr(self.app.desk.team,'space',None):
            denied()
        return dict(single=True,items=[dict(self.summary(),label='当前工作区',slug='',current=True,
                                           rights=['tasks','open'])])


def account(source,target,session):
    ids=target.team.identity
    name=session['user']
    if session['method']=='oidc':
        with source.team.identity.connect() as db:
            row=db.execute('SELECT subject FROM iam_users WHERE name=?',(name,)).fetchone()
        if not row or not row[0]:
            return
        with ids.connect() as db:
            found=db.execute('SELECT name FROM iam_users WHERE subject=? AND enabled=1 AND policy=? AND until_at>?',
                             (row[0],ids.policy,now())).fetchone()
        if not found:
            return
        name=found[0]
    elif session['method']!='local' or name not in target.members or not ids.local_allowed(name):
        return
    if not ids.permits(name):
        return
    with ids.connect() as db:
        person=ids.member(db,name)
    if person['oidc']!=(session['method']=='oidc'):
        return
    return name


def grants(fleet,source,session):
    """Intersect authenticated membership, explicit customer configuration and current IAM."""
    for item in fleet.choices(session,source) if session['method'] in ('local','oidc') else []:
        target=fleet.spaces.get(item['slug'])
        if not target or target.slug=='platform' or not target.active:
            continue
        settings=target.settings.get('mssp')
        if not isinstance(settings,dict):
            continue
        name=account(source,target,session)
        grant=settings.get(name) if name else None
        if not isinstance(grant,dict) or type(grant.get('until')) is not int or grant['until']<=now():
            continue
        rights=grant.get('rights')
        if (not isinstance(rights,list) or 'summary' not in rights or
                any(k not in ('summary','tasks','open','report') for k in rights)):
            continue
        if 'report' in rights and not (target.team.identity.permits(name,'export') and
                                       source.team.identity.permits(session['user'],'export')):
            rights=[k for k in rights if k!='report']
        yield target,name,list(rights)


def service(fleet,source,session,action,body):
    actor=session['user']
    audit=source.team.identity.log
    if action not in ACTIONS or set(body)!=({'slug'} if action!='query' else set()):
        audit(actor,'forbidden',detail='mssp')
        denied()
    result=[]
    for target,name,rights in grants(fleet,source,session):
        if action!='query' and (target.slug!=body['slug'] or action not in rights):
            continue
        if action=='open':
            if target is source:
                break
            audit(actor,'mssp',detail='open '+target.slug)
            return {'slug':target.slug}
        if name in target.workspaces():
            data=target.team.workspace(name).mssp.summary('tasks' in rights)
        else:
            data=dict(metrics=score([]),demo=False,empty=True,
                      filters=dict(start=now()-30*86400,end=now(),asset='',priority=1))
        # Aggregation can outlive a short grant. Revalidate before returning any data.
        settings=target.settings.get('mssp')
        current=settings.get(name) if isinstance(settings,dict) else None
        if (not target.active or not isinstance(current,dict)
                or type(current.get('until')) is not int or current['until']<=now()
                or not isinstance(current.get('rights'),list)
                or any(right not in current['rights'] for right in rights)
                or account(source,target,session)!=name
                or (action=='report' and not (target.team.identity.permits(name,'export')
                                              and source.team.identity.permits(actor,'export')))):
            audit(actor,'forbidden',detail='mssp '+action)
            denied()
        target.team.identity.log(name,'mssp',detail=action)
        if action=='report':
            audit(actor,'export',detail='mssp '+target.slug)
            return {'markdown':report(data)}
        result.append(dict(data,slug=target.slug,label=target.team.identity.organization,
                           current=source is target,rights=rights))
    if action!='query':
        audit(actor,'forbidden',detail='mssp '+action)
        denied()
    audit(actor,'mssp',detail='summary '+str(len(result)))
    return dict(items=result,single=False)
