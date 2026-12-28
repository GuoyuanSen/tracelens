"""Explicit, bounded approval policies over immutable inputs to read-only playbooks."""
import json
from .agent import snapshot_for
from .demo import DEMO_SOURCE
from .desk import denied, scope_key
from .incidents import checked_key, now, summary, uid
from .memory_index import pack
from .models import number, string
from .playbooks import TEMPLATES
from .tdp import AppError
from .triage import fingerprint

BOOKS={key:TEMPLATES[key]['name'] for key in ('outbound','remediation','lateral','internal','dns')}
RULES={'priority':'未结高优先级事件','gap':'来源覆盖不全','recurrent':'处置后疑似复发'}
STATES={'active':'已启用','paused':'已暂停','tripped':'失败保护','done':'预算已用完',
        'review':'待审批','starting':'已预留预算','running':'调查中','finished':'已完成',
        'failed':'未完成','rejected':'未批准'}
SCHEMA="""CREATE TABLE IF NOT EXISTS inc_policy (
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""


class Autonomy:
    def __init__(self,app):
        self.app=app
        self.desk=app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def save(self,db,scope,p,message):
        p['rev']+=1
        p['history'].append(dict(at=now(),message=message))
        db.execute('INSERT OR REPLACE INTO inc_policy VALUES(?,?,?)',(scope,p['id'],pack(p)))
        if p['jobs']:
            self.app.incidents.journal(db,scope,p['jobs'][-1]['eid'],'policy',p['id'][:8]+' · '+message)

    @staticmethod
    def read(db,scope,key):
        row=db.execute('SELECT doc FROM inc_policy WHERE scope=? AND id=?',(scope,checked_key(key))).fetchone()
        if not row:
            raise AppError('策略不存在。',404)
        return json.loads(row[0])

    def candidate(self,db,scope,p):
        inc=self.app.incidents
        seen={j['match'] for j in p['jobs']}
        muted={k:r['expires'] for k,r in inc.rules(db,scope).items()}
        recurring={}
        if p['rule']=='recurrent':
            for raw, in db.execute('SELECT doc FROM inc_remedy WHERE scope=?',(scope,)):
                t=json.loads(raw)
                if t['state']=='recurrent':
                    recurring[t['eid']]=t
        choices=[]
        for row in db.execute("SELECT id,rev,state,doc FROM inc_events WHERE scope=? AND state!='merged'",(scope,)):
            event=summary(row,muted)
            key=event['id']
            if event['priority']<p['priority'] or event['muted']:
                continue
            if p['rule']=='recurrent':
                if key not in recurring:
                    continue
                match=recurring[key]['job']
            else:
                if event['state'] in ('benign','closed') or (p['rule']=='gap' and not event['partial']):
                    continue
                match=key
            if match not in seen:
                choices.append((-event['priority'],-event['last'],key,event['rev'],match))
        if not choices:
            return
        rank,_,key,rev,match=min(choices)
        if key in recurring:
            check=recurring[key]['checks'][-1]
            cid,sid=check['case'],check['snapshot']
            # A late/local hit can be absent from a fresh query. Use its actual origin.
            hit=next((r for r in check['hits'] if r['at']>recurring[key]['verified_until']),None)
            if hit and not hit['ref']:
                cid,sid=db.execute('SELECT cid,sid FROM inc_refs WHERE scope=? AND aid=? ORDER BY rowid LIMIT 1',
                                   (scope,hit['id'])).fetchone()
        else:
            cid,sid=db.execute("""SELECT r.cid,r.sid FROM inc_alerts a JOIN inc_refs r
                ON r.scope=a.scope AND r.aid=a.id WHERE a.scope=? AND a.event_id=?
                ORDER BY a.at DESC,r.rowid LIMIT 1""",(scope,key)).fetchone()
        case=self.app.storage.read_case(db,cid)
        if case['source']!=scope:
            denied()
        a=snapshot_for(case,sid)['analysis']
        return dict(id=uid(),eid=key,rev=rev,match=match,priority=-rank,case=cid,snapshot=sid,
                    signature=fingerprint(a),count=len(a['evidence']),state='review',at=now())

    def request(self,db,scope,p):
        item=self.candidate(db,scope,p)
        if not item:
            return
        title='只读调查 · %s · P%d · %d 条 · %s'%(BOOKS[p['book']],item['priority'],item['count'],item['signature'][:10])
        node=dict(id='authorize',type='approve',label=title,config=dict(user=p['reviewer'],minutes=60,
                  independent=p['reviewer']!=self.desk.actor))
        run=dict(id=item['id'],book_version=1,dry=scope==DEMO_SOURCE,policy=p['id'])
        approval=self.desk.create(db,scope,run,node,dict(refs=[],facts=[]),{})
        item['approval']=approval['id']
        p['jobs'].append(item)
        self.save(db,scope,p,'匹配事件，申请单次快照调查 · '+item['id'][:8])

    def approval(self,db,scope,p,item):
        row=db.execute('SELECT doc FROM desk.jobs WHERE scope=? AND id=? AND owner=?',
                       (scope_key(scope),item['approval'],self.desk.actor)).fetchone()
        if not row:
            denied()
        j=json.loads(row[0])
        people=self.desk.directory(db)
        if (j['run']!=item['id'] or j.get('policy')!=p['id'] or j['due']<=now() or
                not self.desk.eligible(people,j,p['reviewer'],'reviewer') or
                (j['shared'] and not self.desk.lead(people,self.desk.actor))):
            return 'invalid'
        if j['status']=='approved' and j['votes']==[p['reviewer']]:
            return 'approved'
        return 'waiting' if j['status']=='review' else 'invalid'

    def valid(self,db,scope,p,item):
        inc=self.app.incidents
        row=inc.fetch(db,scope,item['eid'],item['rev'])
        if summary(row,{k:r['expires'] for k,r in inc.rules(db,scope).items()})['muted']:
            return False
        if p['rule']=='recurrent' and not any(
                t['job']==item['match'] and t['state']=='recurrent' for t in
                (json.loads(d) for d, in db.execute('SELECT doc FROM inc_remedy WHERE scope=? AND eid=?',
                                                    (scope,item['eid'])))):
            return False
        case=self.app.storage.read_case(db,item['case'])
        return (case['source']==scope and fingerprint(snapshot_for(case,item['snapshot'])['analysis'])==item['signature']
                and p['book_hash']==fingerprint(TEMPLATES[p['book']]))

    def advance(self,db,scope,p):
        if p['status']!='active':
            return
        item=p['jobs'][-1] if p['jobs'] else None
        if not item or item['state']=='finished':
            if p['used']>=p['limit']:
                return
            return self.request(db,scope,p)
        if item['state']=='starting':
            row=db.execute('SELECT 1 FROM collaborations WHERE scope=? AND id=?',(scope,item['id'])).fetchone()
            if row:
                run=self.app.collab.get(scope,item['id'],db)
                status=run['status']
                if status=='finished':
                    item.update(state='finished',ended=now())
                    if p['used']>=p['limit']:
                        p['status']='done'
                    self.save(db,scope,p,'调查完成 · '+item['id'][:8])
                elif status not in ('running','paused','pausing','stopping'):
                    self.trip(db,scope,p,'调查失败、停止或中断，已停止派发')
            elif now()-item['reserved']>=180:
                self.trip(db,scope,p,'预留超时，已停止派发')
            return
        if item['state']!='review':
            return
        decision=self.approval(db,scope,p,item)
        if decision=='waiting':
            return
        if decision!='approved':
            self.trip(db,scope,p,'审批拒绝、过期或权限失效',rejected=True)
            return
        try:
            if not self.valid(db,scope,p,item):
                raise AppError('已变更')
        except AppError:
            self.trip(db,scope,p,'事件、来源或剧本已变更，请重新审查')
            return
        if p['used']>=p['limit']:
            self.trip(db,scope,p,'超出预算')
            return
        if db.execute('SELECT 1 FROM investigation_lease WHERE expires>?',(now(),)).fetchone():
            return
        p['used']+=1
        item.update(state='starting',reserved=now())
        self.save(db,scope,p,'审批通过，预留 1 次本地调查预算')
        return item

    def trip(self,db,scope,p,note,rejected=False):
        p['status']='tripped'
        p['jobs'][-1]['state']='rejected' if rejected else 'failed'
        self.save(db,scope,p,note)

    def launch(self,scope,p,item):
        # Reserve first and use a deterministic run ID. An ambiguous launch never retries.
        try:
            wf=self.app.workflows
            run,cache=wf.prepare(scope,dict(id=p['book'],version=1,case_id=item['case'],
                                       snapshot_id=item['snapshot']),trigger='policy',limit=0)
            if (scope!=self.app.intel.scope() or not self.app.watch.scheduler_allowed() or
                    fingerprint(run['book'])!=p['book_hash'] or any(
                    n['type'] in ('ai','notify','archive','knowledge') or n['config'].get('refresh')
                    for n in run['book']['nodes'])):
                denied()
            run.update(id=item['id'],policy=p['id'],approved_input=item['signature'])
            wf._launch(scope,'policy',run,cache,None,False)
        except Exception:
            with self.desk.connect(True) as db:
                current=self.read(db,scope,p['id'])
                if not db.execute('SELECT 1 FROM collaborations WHERE scope=? AND id=?',(scope,item['id'])).fetchone():
                    self.trip(db,scope,current,'启动未完成，已冻结策略，禁止自动重试')

    def gate(self,db,scope,run):
        p=self.read(db,scope,run['policy'])
        if not p['jobs'] or p['jobs'][-1]['id']!=run['id'] or p['jobs'][-1]['state']!='starting':
            denied()
        if p['status']=='paused':
            return 'pause'
        if p['status']!='active':
            denied()
        return ''

    def process(self,scope,b,action):
        if not self.app.watch.scheduler_allowed() or self.app.intel.scope()!=scope:
            denied()
        with self.desk.connect(True) as db:
            info=self.desk.info(db)
            if 'auditor' in info['roles']:
                denied()
            if action=='create':
                book=string(b.get('book'),40)
                rule=string(b.get('rule'),40)
                reviewer=string(b.get('reviewer'),64)
                if (book not in BOOKS or rule not in RULES or b.get('consent') is not True
                        or reviewer not in info['members'] or (reviewer!=info['actor']
                        and 'reviewer' not in info['members'][reviewer]['roles'])):
                    denied()
                p=dict(id=uid(),rev=0,book=book,book_hash=fingerprint(TEMPLATES[book]),rule=rule,
                       status='active',limit=number(b.get('limit'),1,20),used=0,reviewer=reviewer,
                       priority=number(b.get('priority'),3 if rule=='priority' else 1,4),jobs=[],history=[])
                self.save(db,scope,p,'已授权自动匹配，仅对审批通过的快照执行本地调查')
            else:
                p=self.read(db,scope,b.get('id'))
                if p['rev']!=number(b.get('rev'),1,2**53-1):
                    raise AppError('策略已更新，请刷新。',409)
            if action in ('create','step'):
                item=self.advance(db,scope,p)
            elif (action,p['status']) in (('pause','active'),('resume','paused')):
                p['status']='paused' if action=='pause' else 'active'
                self.save(db,scope,p,'暂停策略' if action=='pause' else '继续策略')
                self.app.workflows.wake.set()
                item=None
            else:
                raise AppError('当前策略状态不支持此操作。',409)
        if item:
            self.launch(scope,p,item)
        return dict(id=p['id'])

    def tick(self,scope):
        with self.app.storage.connect() as db:
            policies=[json.loads(d) for d, in db.execute('SELECT doc FROM inc_policy WHERE scope=?',(scope,))]
        for p in policies:
            if p['status']=='active':
                try:
                    self.process(scope,p,'step')
                except AppError:
                    continue

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        if action=='query':
            with self.desk.connect() as db:
                info=self.desk.info(db)
                items=[json.loads(d) for d, in db.execute('SELECT doc FROM inc_policy WHERE scope=? ORDER BY rowid DESC',(scope,))]
                for p in items:
                    for j in p['jobs']:
                        row=db.execute('SELECT doc FROM collaborations WHERE scope=? AND id=?',(scope,j['id'])).fetchone()
                        if row:
                            j['run_state']=json.loads(row[0])['status']
                return dict(items=items,books=BOOKS,rules=RULES,states=STATES,actor=info['actor'],
                            reviewers=[u for u,v in info['members'].items() if u==info['actor'] or 'reviewer' in v['roles']])
        return self.process(scope,b,action)
