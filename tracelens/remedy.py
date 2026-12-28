"""Private per-asset verification with shared, minimal desk receipts."""
import json
from .desk import denied, scope_key
from .demo import DEMO_SOURCE, DemoClient
from .incidents import checked_key, uid, now
from .investigation import analyze
from .memory_index import pack
from .models import number, string
from .tdp import AppError
from .triage import fingerprint, project

LABELS={'assigned':'待回执','ready':'待复查','gap':'待补证','persistent':'持续出现',
        'quiet':'暂未再现','verified':'人工验证关闭','recurrent':'疑似复发','cancelled':'已撤销'}
SCHEMA="""
CREATE TABLE IF NOT EXISTS inc_remedy (
    scope TEXT,id TEXT,eid TEXT,asset TEXT,due INTEGER,doc TEXT,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS remedy_due ON inc_remedy(scope,due);
CREATE INDEX IF NOT EXISTS remedy_source ON inc_remedy(scope,eid,asset);
"""


def assets(rows):
    result={}
    for a in rows:
        if not a['reliable']:
            continue
        key=fingerprint([a['machine'],a['asset'],a['node'],a['sensor']])
        item=result.setdefault(key,dict(key=key,ip=a['machine'],stable=a['asset'],node=a['node'],sensor=a['sensor'],
                                       first=a['at'],before=[],patterns=[]))
        item['before'].append(a['id'])
        pair=[a['band'],a['kind']]
        if pair not in item['patterns']:
            item['patterns'].append(pair)
    return result


def compare(t,analysis,known):
    """Use occurrence time, never the ingestion time, to distinguish late arrivals."""
    asset=t['asset']
    start,end=analysis['time_from'],analysis['time_to']
    gaps=[]
    if analysis['coverage']['partial']:
        gaps.append('返回结果截断、丢弃或总量未知')
    if not asset.get('sensor'):
        gaps.append('原任务的采集设备无法唯一确认')
    if not asset['stable']:
        gaps.append('基线缺少稳定资产标识')
    if start>t['performed']:
        gaps.append('完成时间早于可复查的 31 天窗口')
    if end-t['performed']<60:
        gaps.append('观察不足一分钟')
    matches={}
    seen=set()
    def check(r,ref):
        if r['id'] in seen or r['machine']!=asset['ip'] or not t['performed']<r['at']<=end:
            return
        seen.add(r['id'])
        if (not r['reliable'] or r['asset']!=asset['stable'] or r['node']!=asset['node']
                or r.get('sensor')!=asset.get('sensor')):
            gaps.append('同地址的资产标识、角色或采集节点不一致')
        elif asset['stable'] and [r['band'],r['kind']] in asset['patterns']:
            matches[r['id']]=dict(at=r['at'],ref=ref,id=r['id'],name=r['name'])
    for e in analysis['evidence']:
        check(project(e,False),e['ref'])
    for r in known:
        check(r,'')
    cutoff=t.get('verified_until')
    late=bool(cutoff and any(m['at']<=cutoff for m in matches.values()))
    if late:
        gaps.append('验证窗口内存在迟到证据，请重新核对')
    if cutoff and any(m['at']>cutoff for m in matches.values()):
        state='recurrent'
    elif matches:
        state='persistent'
    elif gaps:
        state='gap'
    else:
        state='verified' if cutoff else 'quiet'
    return dict(start=start,end=end,state=state,gaps=list(dict.fromkeys(gaps)),late=late,
                count=len(matches),hits=sorted(matches.values(),key=lambda m:-m['at'])[:20],
                coverage=analysis['coverage'])


class Remedy:
    def __init__(self,app):
        self.app=app
        self.inc=app.incidents
        self.desk=app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def choices(self,db,scope,eid):
        return assets(self.inc.identified(db,scope,r) for r in self.inc.alerts(db,scope,eid))

    def receipt(self,db,scope,t):
        row=db.execute('SELECT doc FROM desk.jobs WHERE scope=? AND owner=? AND id=?',
                       (scope_key(scope),self.desk.actor,t['job'])).fetchone()
        if not row:
            raise AppError('协作回执不可用。',409)
        j=json.loads(row[0])
        if 'sensor' not in t['asset']:
            # Resolve the old node-only identity without moving evidence between sensors.
            previous=set(t['asset']['before'])
            candidates=[a for a in self.choices(db,scope,t['eid']).values() if previous.intersection(a['before'])]
            if len(candidates)==1 and previous<=set(candidates[0]['before']):
                t['asset'].update(sensor=candidates[0]['sensor'],key=candidates[0]['key'])
            else:
                t['asset']['sensor']=''
        t.update(owner=j['assignee'],deadline=j['due'],job_state=j['status'])
        if t['state']=='assigned':
            if j['status']=='submitted':
                t.update(state='ready',performed=j['performed'],receipt=j['opinion'],recorded=j['ended'])
            elif j['status']=='cancelled':
                t.update(state='cancelled',due=0)
        return t

    def save(self,db,scope,t,note):
        t['rev']+=1
        db.execute('INSERT OR REPLACE INTO inc_remedy VALUES(?,?,?,?,?,?)',
                   (scope,t['id'],t['eid'],t['asset']['key'],t['due'],pack(t)))
        self.inc.journal(db,scope,t['eid'],'remedy',t['id'][:8]+' · '+note)

    def load(self,db,scope,b):
        row=db.execute('SELECT doc FROM inc_remedy WHERE scope=? AND id=?',(scope,checked_key(b.get('id')))).fetchone()
        if not row:
            raise AppError('未找到处置任务。',404)
        t=self.receipt(db,scope,json.loads(row[0]))
        if t['rev']!=number(b.get('rev'),1,2**53-1):
            raise AppError('处置任务已更新，请刷新。',409)
        return t

    def assign(self,db,scope,b,prior=None):
        eid=checked_key(b.get('eid')) if not prior else prior['eid']
        if not prior:
            event=self.inc.fetch(db,scope,eid,number(b.get('rev'),1,2**53-1))
            if event[2] in ('closed','benign'):
                raise AppError('请先重新打开事件。',409)
            asset=self.choices(db,scope,eid).get(checked_key(b.get('asset'),64))
            if not asset:
                raise AppError('资产身份不可用。',409)
            for d, in db.execute('SELECT doc FROM inc_remedy WHERE scope=? AND eid=?',(scope,eid)):
                existing=self.receipt(db,scope,json.loads(d))
                if existing['state']!='cancelled' and (existing['asset']['key']==asset['key']
                        or set(existing['asset']['before']).intersection(asset['before'])):
                    raise AppError('该资产已分派，请在原任务继续。',409)
        else:
            asset=prior['asset']
        key=prior['id'] if prior else uid()
        goal=string(b.get('goal'),120)
        minutes=number(b.get('minutes'),1,43200)
        owner=string(b.get('owner'),100)
        node=dict(id=uid(),type='assign',label='处置回执 · '+key[:8]+' · '+goal,
                  config=dict(user=owner,minutes=minutes,priority='high'))
        first=max(asset['first'],prior['performed']+1 if prior else 0)
        job=self.desk.create(db,scope,dict(id=key,book_version=1,dry=scope==DEMO_SOURCE,
            remedy=dict(first=first)),node,dict(refs=[],facts=[]),{})
        t=dict(id=key,eid=eid,rev=0,created=now(),asset=asset,checks=[],rounds=[],interval=0)
        if not prior and scope==DEMO_SOURCE:
            cid,sid=db.execute('SELECT cid,sid FROM inc_refs WHERE scope=? AND aid=? ORDER BY rowid LIMIT 1',
                               (scope,asset['before'][0])).fetchone()
            source=self.app.storage.read_case(db,cid)
            t['anchor']=next(x['analysis'] for x in source['snapshots'] if x['id']==sid).get('demo_anchor') or self.app.demo_anchor
        if prior:
            t=prior
            t['rounds'].append({k:t.pop(k) for k in ('job','owner','goal','receipt','performed','recorded',
                'verified_until','review','state','checks','deadline','closed') if k in t})
        t.update(job=job['id'],goal=goal,owner=owner,deadline=job['due'],state='assigned',checks=[],due=0)
        if t['interval']:
            t['due']=now()+t['interval']
        self.save(db,scope,t,('重新分派' if prior else '分派')+'给 '+owner+' · '+goal)
        return dict(id=key,job=t['job'])

    def known(self,db,scope,t,end):
        for raw, in db.execute('SELECT doc FROM inc_alerts WHERE scope=? AND at>? AND at<=?',
                               (scope,t['performed'],end)):
            row=json.loads(raw)
            if row['machine']==t['asset']['ip']:
                yield self.inc.identified(db,scope,row)

    def verify(self,scope,b,auto=False):
        allowed=self.app.watch.scheduler_allowed if auto else self.app.watch.allowed
        if not allowed() or self.app.intel.scope()!=scope:
            denied()
        with self.desk.connect(True) as db:
            t=self.load(db,scope,b)
            if t.get('lease',0)>now() or (auto and not 0<t['due']<=now()):
                raise AppError('已在复查或尚未到期。',409)
            if t['state'] in ('assigned','cancelled','recurrent','persistent'):
                if auto:
                    t['due']=now()+t['interval'] if t['state']=='assigned' else 0
                    db.execute('UPDATE inc_remedy SET due=?,doc=? WHERE scope=? AND id=?',
                               (t['due'],pack(t),scope,t['id']))
                    return
                raise AppError('请先完成分派和回执，或重新分派。',409)
            t['lease']=now()+180
            t['token']=uid()
            db.execute('UPDATE inc_remedy SET doc=? WHERE scope=? AND id=?',(pack(t),scope,t['id']))
        ip=t['asset']['ip']
        end=now()
        start=max(end-31*86400,min(t['performed'],end-1))
        case=None
        try:
            client=self.app.client()
            if client.base!=scope or self.app.sources.offline() or (auto and not self.app.watch.scheduler_allowed()):
                raise AppError('当前无复查权限或来源已切换。',403)
            if scope==DEMO_SOURCE:
                client=DemoClient(t['anchor'] if 'anchor' in t else self.app.demo_anchor)
            analysis=analyze(ip,start,end,client.logs(ip,start,end))
            analysis['mode']=client.mode
            if scope==DEMO_SOURCE:
                analysis['demo_anchor']=client.anchor
            case=self.app.storage.new_case(ip,scope,analysis)
        except AppError:
            pass
        with self.desk.connect(True) as db:
            current=self.load(db,scope,b)
            if current.get('token')!=t['token']:
                raise AppError('本次复查已失效。',409)
            invalid=(scope!=self.app.intel.scope() or not allowed() or self.app.sources.offline()
                     or 'auditor' in self.desk.info(db)['roles'] or t['lease']<=now())
            if invalid:
                # Release only our own lease. Never publish a result after revocation.
                current.pop('token')
                current.pop('lease')
                db.execute('UPDATE inc_remedy SET doc=? WHERE scope=? AND id=?',(pack(current),scope,t['id']))
                check=None
            elif case:
                check=compare(t,analysis,self.known(db,scope,t,end))
                for hit in check['hits']:
                    if not hit['ref']:
                        source=db.execute('SELECT cid,sid,ref FROM inc_refs WHERE scope=? AND aid=? ORDER BY rowid LIMIT 1',
                                          (scope,hit['id'])).fetchone()
                        if source:
                            hit.update(case=source[0],snapshot=source[1],source_ref=source[2])
                db.execute('INSERT INTO cases VALUES(?,?,?)',(case['id'],pack(case),case['updated_at']))
                check.update(case=case['id'],snapshot=case['snapshots'][0]['id'])
            else:
                check=dict(start=start,end=end,state='gap',gaps=['只读查询失败，请检查授权和来源'],hits=[],count=0)
            if not invalid:
                check['auto']=auto
                t['checks'].append(check)
                t.pop('token')
                t.pop('lease')
                t.update(state=check['state'],due=end+t['interval'] if t['interval'] else 0)
                if t['state'] in ('persistent','recurrent'):
                    t['due']=0
                self.save(db,scope,t,('定时' if auto else '手动')+'复查 · '+LABELS[t['state']])
        if invalid:
            raise AppError('来源、授权或复查租约已变化，请重新复查。',409)
        return check

    def tick(self,scope):
        with self.app.storage.connect() as db:
            items=[json.loads(row[0]) for row in db.execute(
                'SELECT doc FROM inc_remedy WHERE scope=? AND due>0 AND due<=? ORDER BY due LIMIT 5',(scope,now()))]
        for t in items:
            if (not self.app.watch.scheduler_allowed() or scope!=self.app.intel.scope()
                    or 'auditor' in self.desk.info()['roles'] or self.app.sources.offline()):
                break
            try:
                self.verify(scope,t,True)
            except AppError:
                continue

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        if action=='query':
            with self.desk.connect() as db:
                info=self.desk.info(db)
                items=[self.receipt(db,scope,json.loads(d)) for d, in db.execute(
                    'SELECT doc FROM inc_remedy WHERE scope=? ORDER BY rowid DESC',(scope,))]
                options=[]
                if b.get('eid'):
                    eid=checked_key(b['eid'])
                    row=self.inc.fetch(db,scope,eid)
                    options=list(self.choices(db,scope,eid).values())
                    items=[x for x in items if x['eid']==eid]
                for t in items:
                    t.pop('token',None)
                return dict(items=items,labels=LABELS,assets=options,rev=row[1] if options else None,
                            members=[u for u,v in info['members'].items() if u==info['actor'] or 'analyst' in v['roles']],
                            actor=info['actor'],readonly='auditor' in info['roles'])
        if 'auditor' in self.desk.info()['roles']:
            denied()
        if action=='verify':
            return self.verify(scope,b)
        with self.desk.connect(True) as db:
            if action=='assign':
                return self.assign(db,scope,b)
            t=self.load(db,scope,b)
            if t.get('lease',0)>now():
                raise AppError('复查中，请稍后再试。',409)
            if action=='schedule':
                hours=number(b.get('hours'),0,168)
                if t['state'] in ('cancelled','persistent','recurrent') and hours:
                    raise AppError('请先重新分派。')
                t.update(interval=hours*3600,due=now()+hours*3600 if hours else 0)
                note='定时复查间隔 %d 小时'%hours if hours else '暂停定时复查'
            elif action=='close' and t['state']=='quiet':
                if now()-t['checks'][-1]['end']>3600:
                    raise AppError('复查超过一小时，请再次核实。',409)
                last=t['checks'][-1]
                window=dict(time_from=last['start'],time_to=now(),coverage=last['coverage'],evidence=[])
                if compare(t,window,self.known(db,scope,t,window['time_to']))['state']!='quiet':
                    raise AppError('已索引证据发生变化，请重新复查后再关闭。',409)
                note=string(b.get('note'),300)
                t.update(verified_until=t['checks'][-1]['end'],review=note,state='verified',closed=now())
                note='人工验证关闭 · '+note
            elif action=='reopen' and t['state'] in ('persistent','recurrent','gap'):
                return self.assign(db,scope,b,t)
            elif action=='simulate' and scope==DEMO_SOURCE and t['state']=='verified' and t['asset']['ip']=='192.0.2.10':
                if now()<=t['verified_until']:
                    raise AppError('请在验证窗口结束后再次演练。')
                raw=next(r for r in DemoClient(now()).dataset() if r['id']=='synthetic-remote')
                raw.update(id='synthetic-recurrent-'+t['id'],time=now())
                a=analyze(t['asset']['ip'],now()-60,now(),dict(total=1,data=[raw]))
                a.update(mode='demo',demo_anchor=now())
                case=self.app.storage.new_case(t['asset']['ip'],scope,a)
                db.execute('INSERT INTO cases VALUES(?,?,?)',(case['id'],pack(case),case['updated_at']))
                self.inc.append(db,scope,case,case['snapshots'][0])
                note='合成演练 · 新增远控连接记录'
            else:
                raise AppError('当前状态不可执行该操作。',409)
            self.save(db,scope,t,note)
            return dict(id=t['id'])
