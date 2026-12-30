"""Workspace projections and personal case views. No remote queries or credential fields."""
import hashlib
import json
import re
import time

from .desk import LIVE, denied
from .evidence import enrich_case
from .models import string
from .tdp import AppError

STATES = ('investigating', 'monitoring', 'closed')
COLUMNS = ('source', 'status', 'created', 'updated', 'events', 'coverage', 'method')
REPAIR_COLUMNS = ('priority', 'asset', 'assignee', 'state', 'due', 'created')
FILTERS = {
    'library': dict(status=('',*STATES), method=('', 'solo', 'agent', 'collab', 'book'),
                    coverage=('', 'partial', 'complete'), days=(0,1,7,30,90)),
    'repairs': dict(priority=('', 'P1', 'P2', 'P3', 'P4'),
                    state=('', 'assigned','submitted','inconclusive','failed','verified','closed','cancelled'),
                    sla=('', 'normal','warning','overdue','met','missed','excluded'),
                    metric=('', 'active','awaiting','warning','overdue','rate'))
}


def view_settings(table,raw):
    """Only persist finite choices. Old clients may still submit a case keyword."""
    fields=FILTERS[table]
    legacy={'keyword'} if table=='library' else set()
    if not isinstance(raw,dict) or set(raw)-fields.keys()-legacy-{'sort','desc','columns','size','pin','actions'}:
        raise AppError('请检查视图字段。')
    if 'keyword' in raw:
        string(raw['keyword'],160,True)
    fixed,choices=('object',COLUMNS) if table=='library' else ('goal',REPAIR_COLUMNS)
    columns=raw.get('columns')
    sort=raw.get('sort')
    pin=raw.get('pin','')
    if (not isinstance(columns,list) or not 1<=len(columns)<=len(choices)
            or any(k not in choices for k in columns) or len(set(columns))!=len(columns)
            or pin not in ('',fixed,*columns) or sort not in (fixed,*choices)
            or type(raw.get('desc')) is not bool or type(raw.get('actions',False)) is not bool
            or type(raw.get('size')) is not int or raw['size'] not in (10,20,50)):
        raise AppError('请检查列配置、分页和排序。')
    result=dict(columns=columns,sort=sort,desc=raw['desc'],size=raw['size'],pin=pin,actions=raw.get('actions',False))
    for key,values in fields.items():
        value=raw.get(key,values[0])
        if type(value) is not type(values[0]) or value not in values:
            raise AppError('请检查筛选条件。')
        result[key]=value
    return result


def revision(document):
    # updated_at has only second precision. Detect edits within the same second.
    return hashlib.sha256(document.encode()).hexdigest()


class Workspace:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        with self.store.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS workspace_views(scope TEXT,name TEXT,doc TEXT,at INTEGER,PRIMARY KEY(scope,name));
            CREATE TABLE IF NOT EXISTS workspace_log(seq INTEGER PRIMARY KEY,scope TEXT,at INTEGER,action TEXT,amount INTEGER);
            CREATE INDEX IF NOT EXISTS workspace_activity ON workspace_log(scope,seq);
            """)

            # Legacy case views included free text. Remove it even for inactive sources.
            for scope,name,doc in db.execute(
                    """SELECT scope,name,doc FROM workspace_views WHERE doc LIKE '%"keyword"%'""").fetchall():
                settings=json.loads(doc)
                settings.pop('keyword',None)
                db.execute('UPDATE workspace_views SET doc=? WHERE scope=? AND name=? AND doc=?',
                           (json.dumps(settings),scope,name,doc))

    def identity(self):
        info=self.app.desk.info()
        return dict(actor=info['actor'],admin=info['admin'],team=info['team'],roles=info['roles'],
                    lead=info['lead'],scope=self.app.intel.scope(),role_names=info['role_names'])

    @staticmethod
    def record(db,scope,action,n=1):
        db.execute('INSERT INTO workspace_log(scope,at,action,amount) VALUES(?,?,?,?)',
                   (scope,int(time.time()),action,n))

    def view_key(self,db,scope,table,info):
        if table not in ('library','repairs'):
            raise AppError('未知列表。')
        team=self.app.desk.team
        actor=info['actor']
        identity=[table,scope,actor,info['admin'],sorted(info['roles'])]
        if team:
            profile=db.execute('SELECT uid,profile FROM desk.iam_users WHERE name=?',(actor,)).fetchone()
            identity.extend([team.identity.org_id,getattr(team.space,'slug',''),list(profile or ()),
                             sorted(team.identity.capabilities(actor))])
        elif table=='library' and not info['roles']:
            # Local's original single-user namespace has no role or tenant ambiguity.
            return scope
        return 'view:'+revision(json.dumps(identity))

    def views(self,db,key,table):
        return [dict(name=k,settings=view_settings(table,json.loads(v))) for k,v in db.execute(
            'SELECT name,doc FROM workspace_views WHERE scope=? ORDER BY at DESC,rowid DESC',(key,))]

    def preferences(self,db,scope,table):
        info=self.app.desk.info(db)
        key=self.view_key(db,scope,table,info)
        return dict(view_key=key,views=self.views(db,key,table),actor=info['actor'],roles=info['roles'])

    def library(self):
        scope=self.app.intel.scope()
        with self.app.desk.connect() as db:
            rows=db.execute('SELECT document FROM cases ORDER BY updated_at DESC,rowid DESC')
            runs={}
            for cid,key,book in db.execute("""SELECT c.cid,c.id,p.id FROM collaborations c
                LEFT JOIN playbook_runs p ON c.id=p.id WHERE c.scope=? AND c.cid!='' ORDER BY c.rowid DESC""",(scope,)):
                runs.setdefault(cid,{}).setdefault('book' if book else 'collab',key)
            cases=[]
            for doc, in rows:
                case=json.loads(doc)
                if case['source']!=scope:
                    continue
                snap=case['snapshots'][-1]
                a=snap['analysis']
                key=case['id']
                latest=runs.get(key,{})
                item={k:case[k] for k in ('id','ip','title','created_at','updated_at','source','status')}
                methods=list(latest)
                agent=next((s for s in reversed(case['snapshots']) if s.get('agent_runs')),None)
                if agent:
                    methods.append('agent')
                item.update(revision=revision(doc),methods=methods or ['solo'],snapshot=snap['id'],events=len(a.get('evidence',[])),
                            partial=bool(a.get('coverage',{}).get('partial',True)),collab_run=latest.get('collab'),
                            book_run=latest.get('book'),agent_snapshot=agent['id'] if agent else None)
                cases.append(item)
            result=dict(cases=cases,scope=scope,**self.preferences(db,scope,'library'))
        self.app.intel.check_scope(result)
        return result

    def change(self,action,b):
        scope=self.app.intel.check_scope(b)
        with self.store.lock,self.app.desk.connect(True) as db:
            info=self.app.desk.info(db)
            self.app.intel.check_scope(b)
            table=b.get('table','library')
            key=self.view_key(db,scope,table,info)
            if ('view_key' in b or table=='repairs' or b.get('individual')) and key!=b.get('view_key'):
                raise AppError('工作区或角色已变更，请刷新列表。',409)
            if action in ('save-view','delete-view'):
                name=string(b.get('name'),36)
                if action=='save-view':
                    existing=self.views(db,key,table)
                    if len(existing)>=24 and not any(v['name']==name for v in existing):
                        raise AppError('每张表最多保留 24 个个人视图。')
                    values=view_settings(table,b.get('settings'))
                    db.execute('INSERT OR REPLACE INTO workspace_views VALUES(?,?,?,?)',
                               (key,name,json.dumps(values),int(time.time())))
                else:
                    db.execute('DELETE FROM workspace_views WHERE scope=? AND name=?',(key,name))
                return dict(view_key=key,views=self.views(db,key,table))
            if action!='status' or table!='library':
                raise AppError('未知工作台操作。',404)
            team=self.app.desk.team
            if 'auditor' in info['roles'] or team and not team.identity.permits(info['actor'],'investigate'):
                denied()
            return self._status(db,scope,info['actor'],b)

    def _status(self,db,scope,actor,b):
        items=b.get('items')
        state=b.get('status')
        individual=b.get('individual',False)
        if (b.get('confirm') is not True or state not in STATES or type(individual) is not bool
                or not isinstance(items,list) or not 1<=len(items)<=100):
            raise AppError('请核对目标状态并确认 1–100 份档案。')
        ids=[item.get('id') if isinstance(item,dict) else None for item in items]
        if any(not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key) for key in ids) or len(set(ids))!=len(ids):
            raise AppError('档案编号无效或重复。')
        at=int(time.time())
        results=[]
        count=0
        for item in items:
            key=item['id']
            row=db.execute('SELECT document FROM cases WHERE id=?',(key,)).fetchone()
            case=json.loads(row[0]) if row else None
            if not case or case['source']!=scope or case['id']!=key:
                if not individual:
                    raise AppError('档案不可用或无权访问。',403)
                results.append(dict(id=key,result='failed',reason='档案不可用或无权访问'))
                continue
            if (case['status']!=item.get('status') or case['updated_at']!=item.get('updated_at')
                    or case['snapshots'][-1]['id']!=item.get('snapshot')
                    or (individual or 'revision' in item) and revision(row[0])!=item.get('revision')):
                if not individual:
                    raise AppError('档案已变化，本批未修改。请刷新后重选。',409)
                results.append(dict(id=key,result='review',reason='确认后档案已变化，未修改'))
                continue
            if case['status']==state:
                results.append(dict(id=key,result='skipped',reason='已是目标状态'))
                continue
            case=enrich_case(case)
            case.update(status=state,updated_at=at)
            case['notes'].append(dict(created_at=at,text='批量调整档案状态 · '+actor+' · '+state))
            doc=json.dumps(case,ensure_ascii=False)
            changed=db.execute('UPDATE cases SET document=?,updated_at=? WHERE id=? AND document=?',
                               (doc,at,key,row[0]))
            if changed.rowcount!=1:
                if not individual:
                    raise AppError('档案已变化，本批未修改。请刷新后重选。',409)
                results.append(dict(id=key,result='review',reason='写入时档案已变化，未修改'))
                continue
            results.append(dict(id=key,result='updated',revision=revision(doc)))
            count+=1
        self.app.intel.check_scope(b)
        if count:
            self.record(db,scope,'status-'+state,count)
        return dict(count=count,results=results) if individual else dict(count=count)

    def health(self):
        scope=self.app.intel.scope()
        with self.app.desk.connect() as db:
            db.execute('SELECT 1 FROM desk.jobs LIMIT 1')
            stats={key:db.execute(sql,(scope,)).fetchone()[0] for key,sql in (
                ('waiting','SELECT COUNT(*) FROM human_waits WHERE scope=?'),
                ('triggers','SELECT COUNT(*) FROM playbook_triggers WHERE scope=? AND enabled=1'),
                ('watch',"SELECT COUNT(*) FROM watch_tasks WHERE source=? AND state='active'"))}
            occupied=bool(db.execute('SELECT 1 FROM investigation_lease WHERE expires>?',(int(time.time()),)).fetchone())
            logs=[dict(at=t,action=a,count=n) for t,a,n in db.execute(
                'SELECT at,action,amount FROM workspace_log WHERE scope=? ORDER BY seq DESC LIMIT 40',(scope,))]
        sources=self.app.sources.public()
        selected=next((s for s in sources['items'] if s['selected']),{})
        cfg=self.store.public_config()
        return dict(scope=scope,stats=stats,occupied=occupied,logs=logs,at=int(time.time()),
                    scheduler=bool(self.app.watch.worker and self.app.watch.worker.is_alive()),
                    platform=cfg['instance'],configured=bool(cfg['tdp_url'] and cfg['tdp_key_set'] and cfg['tdp_secret_set']),
                    last=selected.get('last'),mcp=self.app.mcp.policy()['enabled'],
                    model=bool(cfg['ai_model'] and cfg['ai_url']),offline=cfg['offline'],demo=cfg['mode']=='demo')

    def home(self):
        start=self.app.intel.scope()
        dashboard=self.app.desk.dashboard(start)
        rows=self.app.get('/api/cases')
        runs=self.app.workflows.recent(start)
        if start!=self.app.intel.scope():
            raise AppError('数据来源已切换，请刷新。',409)
        return dict(scope=start,desk=dashboard,cases=rows[:40],runs=runs[:20],
                    active=sum(j['status'] in LIVE for j in dashboard['jobs']))
