"""Source-scoped incident materialization over immutable investigation snapshots."""
from collections import Counter
from contextlib import contextmanager
import json
import re
import sqlite3
import time
import uuid

from .agent import snapshot_for
from .ai import evidence_packet, generate
from .demo import DEMO_SOURCE
from .evidence import canonical_target
from .memory_index import pack,features,VERDICTS
from .models import string, number
from .tdp import AppError,time_range
from .triage import CAP, MODEL, WINDOW, assess, fingerprint, groups, project

STATES={'open':'待研判','working':'调查中','confirmed':'已确认','benign':'误报','closed':'已关闭'}
PENDING=('open','working')
ACTIONS={'policy':'自主运营','remedy':'处置验证','create':'自动聚合','append':'新增来源或证据','merge':'人工合并','split':'人工拆分',
         'review':'人工研判','mute':'启用静默','restore':'解除静默','model':'模型复核'}
SCHEMA="""
CREATE TABLE IF NOT EXISTS inc_events (
    scope TEXT, id TEXT, band TEXT, first_at INTEGER, last_at INTEGER, rev INTEGER,
    state TEXT, doc TEXT, PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS inc_match ON inc_events(scope,band,last_at);
CREATE TABLE IF NOT EXISTS inc_alerts (
    scope TEXT,id TEXT,event_id TEXT,at INTEGER,doc TEXT,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS inc_alert_time ON inc_alerts(scope,event_id,at);
CREATE TABLE IF NOT EXISTS inc_refs (
    scope TEXT,aid TEXT,cid TEXT,sid TEXT,ref TEXT,PRIMARY KEY(scope,aid,sid,ref));
CREATE INDEX IF NOT EXISTS inc_snap_refs ON inc_refs(scope,sid);
CREATE TABLE IF NOT EXISTS inc_snap (
    scope TEXT,sid TEXT,duplicates INTEGER,partial INTEGER,PRIMARY KEY(scope,sid));
CREATE TABLE IF NOT EXISTS inc_history (
    scope TEXT,id TEXT,eid TEXT,at INTEGER,actor TEXT,action TEXT,note TEXT,other TEXT,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS inc_log ON inc_history(scope,eid,at);
CREATE TABLE IF NOT EXISTS inc_mute (
    scope TEXT,signal TEXT,expires INTEGER,note TEXT,eid TEXT,PRIMARY KEY(scope,signal));
"""


def checked_key(value,size=32):
    if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{%s}'%size,value):
        raise AppError('事件或记录标识无效。')
    return value


def uid():
    return uuid.uuid4().hex


def now():
    return int(time.time())


def matches_target(word,target):
    if word.rstrip('.').casefold()==target:
        return True
    if ':' in target and ':' in word:
        try:
            return canonical_target(word)[0]==target
        except AppError:
            return False
    return False


def summary(row,rules):
    key,rev,state,raw=row
    doc=json.loads(raw)
    assessment=doc['assessment']
    mute_until=min((rules.get(k,0) for k in assessment['signals']),default=0)
    muted=bool(state=='open' and not assessment['protected'] and mute_until>now())
    return dict(id=key,rev=rev,state=state,muted=muted,until=mute_until if muted else None,
                manual=doc.get('manual',False),model_review=bool(doc.get('model')),
                **{k:assessment[k] for k in ('title','assets','priority','confidence','stages','first','last',
                                             'partial','count','bursts','protected')})


class Incidents:
    def __init__(self,app,account=None):
        self.app=app
        self.store=app.storage
        self.actor=account or 'local'
        with self.store.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def transaction(self,write=False):
        with self.store.lock,self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    def journal(self,db,scope,key,action,note='',other=''):
        actor='system' if action in ('create','append') else self.actor
        db.execute('INSERT INTO inc_history VALUES(?,?,?,?,?,?,?,?)',
                   (scope,uid(),key,now(),actor,action,note,other))

    @staticmethod
    def fetch(db,scope,key,rev=None):
        row=db.execute('SELECT id,rev,state,doc FROM inc_events WHERE scope=? AND id=?',(scope,checked_key(key))).fetchone()
        if not row or row[2]=='merged':
            raise AppError('未找到事件或已合并，请刷新列表。',404)
        if rev is not None and (type(rev) is not int or rev!=row[1]):
            raise AppError('事件已更新，请刷新后重新确认。',409)
        return row

    @staticmethod
    def alerts(db,scope,key):
        return [json.loads(r[0]) for r in db.execute(
            'SELECT doc FROM inc_alerts WHERE scope=? AND event_id=? ORDER BY at,id',(scope,key))]

    def identified(self,db,scope,row):
        # v1.4 stored the node label only. Recover the sensor from a checked source
        # before associating an old record with observations from other events.
        if 'sensor' not in row:
            origin=db.execute('SELECT cid,sid,ref FROM inc_refs WHERE scope=? AND aid=? ORDER BY rowid LIMIT 1',
                              (scope,row['id'])).fetchone()
            if not origin:
                raise AppError('旧告警缺少来源，请核对索引。',409)
            case=self.store.read_case(db,origin[0])
            snap=snapshot_for(case,origin[1])
            original=next((e for e in snap['analysis']['evidence'] if e['ref']==origin[2]),None)
            if case['source']!=scope or not original or fingerprint(original['raw'])!=row['id']:
                raise AppError('旧告警来源不一致，请核对原始证据。',409)
            row['sensor']=project(original,row['partial'])['sensor']
        return row

    def recalculate(self,db,scope,key,manual=False):
        _,rev,state,raw=self.fetch(db,scope,key)
        rows=self.alerts(db,scope,key)
        if not 1<=len(rows)<=CAP:
            raise AppError('每个事件须保留 1–500 条独立告警。',409)
        doc=json.loads(raw)
        doc.pop('model',None)
        doc['assessment']=assess(rows)
        doc['terms']=sorted({v.casefold() for r in rows for v in
            (r['indicator'],r['name'],r['peer'],r['asset'],r['rule'],r['node']) if v})
        if manual:
            doc['manual']=True
            state='open'
        band='' if doc.get('manual') or state not in PENDING else rows[0]['band']
        db.execute('UPDATE inc_events SET band=?,first_at=?,last_at=?,rev=?,state=?,doc=? WHERE scope=? AND id=?',
            (band,rows[0]['at'],rows[-1]['at'],rev+1,state,pack(doc),scope,key))

    def append(self,db,scope,case,snap):
        coverage=snap['analysis']['coverage']
        changed={}
        for event in snap['analysis']['evidence']:
            item=project(event,coverage.get('partial',True))
            aid=item['id']
            old=db.execute('SELECT event_id,doc FROM inc_alerts WHERE scope=? AND id=?',(scope,aid)).fetchone()
            if old:
                key=old[0]
                if item['partial'] and not json.loads(old[1])['partial']:
                    db.execute('UPDATE inc_alerts SET doc=? WHERE scope=? AND id=?',(pack(item),scope,aid))
                changed.setdefault(key,'append')
            else:
                at=item['at']
                prior=db.execute("""SELECT i.id FROM inc_events i WHERE i.scope=? AND i.band=?
                    AND i.first_at>=? AND i.last_at<=? AND i.state IN ('open','working')
                    AND (SELECT count(*) FROM inc_alerts a WHERE a.scope=i.scope AND a.event_id=i.id)<?
                    ORDER BY i.last_at DESC,i.id LIMIT 1""",(scope,item['band'],at-WINDOW,at+WINDOW,CAP)).fetchone()
                if prior:
                    key=prior[0]
                    db.execute("""UPDATE inc_events SET first_at=CASE WHEN first_at>? THEN ? ELSE first_at END,
                      last_at=CASE WHEN last_at<? THEN ? ELSE last_at END WHERE scope=? AND id=?""",
                      (at,at,at,at,scope,key))
                    changed.setdefault(key,'append')
                else:
                    key=uid()
                    db.execute('INSERT INTO inc_events VALUES(?,?,?,?,?,?,?,?)',
                               (scope,key,item['band'],at,at,0,'open','{}'))
                    changed[key]='create'
                db.execute('INSERT INTO inc_alerts VALUES(?,?,?,?,?)',(scope,aid,key,at,pack(item)))
            db.execute('INSERT INTO inc_refs VALUES(?,?,?,?,?)',(scope,aid,case['id'],snap['id'],event['ref']))
        for key,action in changed.items():
            self.recalculate(db,scope,key)
            self.journal(db,scope,key,action,'快照 '+snap['id'][:10])
        db.execute('INSERT INTO inc_snap VALUES(?,?,?,?)',
                   (scope,snap['id'],coverage.get('duplicate_rows') or 0,int(coverage.get('partial',True))))

    def sync(self,scope,limit=12):
        # Complete snapshots atomically. New Web/Worker replicas share the same scoped markers.
        self.app.memory.sync()
        pending=""" FROM mem_snap s LEFT JOIN inc_snap i ON i.scope=s.source AND i.sid=s.sid
                    WHERE s.source=? AND i.sid IS NULL"""
        with self.store.connect() as db:
            targets=db.execute('SELECT s.cid,s.sid'+pending+' ORDER BY s.created,s.rowid LIMIT ?',(scope,limit)).fetchall()
        for cid,sid in targets:
            if self.app.intel.scope()!=scope:
                raise AppError('当前平台已切换。',409)
            with self.transaction(True) as db:
                if db.execute('SELECT 1 FROM inc_snap WHERE scope=? AND sid=?',(scope,sid)).fetchone():
                    continue
                case=self.store.read_case(db,cid)
                if case['source']!=scope:
                    raise AppError('证据来源已变更。',409)
                self.append(db,scope,case,snapshot_for(case,sid))
        with self.store.connect() as db:
            return db.execute('SELECT count(*)'+pending,(scope,)).fetchone()[0]

    @staticmethod
    def rules(db,scope):
        return {k:dict(signal=k,expires=expires,note=note,event=event)
                for k,expires,note,event in db.execute(
                  'SELECT signal,expires,note,eid FROM inc_mute WHERE scope=? AND expires>? ORDER BY expires',(scope,now()))}

    @staticmethod
    def has_target(rows,target):
        return any(matches_target(r[k],target) for r in rows for k in ('machine','peer','indicator'))

    def list(self,params=None,*,exact_target=None):
        b=params or {}
        scope=self.app.intel.check_scope(b) if params is not None else self.app.intel.scope()
        warning=''
        try:
            left=self.sync(scope)
        except AppError as exc:
            if exc.status!=409 or scope!=self.app.intel.scope():
                raise
            left=None
            warning='本次索引未完成，当前展示已索引的事件。'+str(exc)
        page=number(b.get('page',1),1,1000000)
        term=string(b.get('q',''),120,True).casefold()
        view=b.get('view','active')
        if view not in ('active','all','muted','urgent','done',*STATES):
            raise AppError('无效的筛选条件。')
        with self.transaction() as db:
            raw_rules=self.rules(db,scope)
            rules={k:r['expires'] for k,r in raw_rules.items()}
            count=Counter()
            matches=[]
            for row in db.execute("SELECT id,rev,state,doc FROM inc_events WHERE scope=? AND state!='merged'",(scope,)):
                item=summary(row,rules)
                pending=item['state'] in PENDING and not item['muted']
                urgent=pending and item['priority']>=3
                done=item['state'] not in PENDING
                count.update(events=1,active=int(pending),alerts=item['count'],bursts=item['bursts'],
                             urgent=int(urgent),muted=int(item['muted']),done=int(done))
                if not (view=='all' or (view=='active' and pending) or (view=='urgent' and urgent)
                        or (view=='done' and done) or view==item['state'] or (view=='muted' and item['muted'])):
                    continue
                if exact_target and exact_target not in item['assets']:
                    terms=json.loads(row[3]).get('terms',[])
                    # Indexed terms also contain rule and sensor names. Confirm the actual endpoint.
                    if not any(matches_target(word,exact_target) for word in terms):
                        continue
                    if not self.has_target(self.alerts(db,scope,item['id']),exact_target):
                        continue
                if term and term not in ' '.join([item['id'],item['title'],*item['assets'],*item['stages']]).casefold():
                    if not any(term in word for word in json.loads(row[3]).get('terms',[])):
                        continue
                matches.append(item)
            snapshots,duplicates,partial=db.execute(
                'SELECT count(*),coalesce(sum(duplicates),0),coalesce(sum(partial),0) FROM inc_snap WHERE scope=?',(scope,)).fetchone()
            refs=db.execute('SELECT count(*) FROM inc_refs WHERE scope=?',(scope,)).fetchone()[0]
        matches.sort(key=lambda x:(x['muted'],x['state'] not in PENDING,-x['priority'],-x['last'],x['id']))
        stats={k:count[k] for k in ('events','alerts','active','urgent','bursts','muted','done')}
        stats.update(input=refs+duplicates,repeated=refs+duplicates-count['alerts'],snapshots=snapshots,
                     partial=partial,folded=count['alerts']-count['bursts'])
        return dict(scope=scope,stats=stats,model=MODEL,states=STATES,remaining=left,index_warning=warning,
            items=matches[(page-1)*50:page*50],total=len(matches),page=page,rules=list(raw_rules.values()))

    def detail(self,scope,key):
        with self.transaction() as db:
            row=self.fetch(db,scope,key)
            doc=json.loads(row[3])
            alerts=self.alerts(db,scope,key)
            indexed={x['id']:x for x in alerts}
            cases=set()
            for index,item in enumerate(alerts,1):
                item.update(ref='E%03d'%index,origins=[])
            for aid,cid,sid,ref in db.execute("""SELECT r.aid,r.cid,r.sid,r.ref FROM inc_refs r
                  JOIN inc_alerts a ON r.scope=a.scope AND a.id=r.aid
                  WHERE a.scope=? AND a.event_id=? ORDER BY r.rowid""",(scope,key)):
                indexed[aid]['origins'].append(dict(case=cid,snapshot=sid,ref=ref))
                cases.add(cid)
            rules=self.rules(db,scope)
            log=[dict(at=t,actor=user,action=ACTIONS[action],note=note,other=other)
                 for t,user,action,note,other in db.execute("""SELECT at,actor,action,note,other FROM inc_history
                   WHERE scope=? AND eid=? ORDER BY rowid DESC LIMIT 100""",(scope,key))]
            current=summary(row,{k:v['expires'] for k,v in rules.items()})
        # Find related cases using only this event's retained observations, not its neighbours.
        origin=alerts[0]['origins'][0]
        case=self.store.get(origin['case'])
        if case['source']!=scope:
            raise AppError('原始证据已不可用。',409)
        snap=snapshot_for(case,origin['snapshot'])
        refs={r['ref'] for a in alerts for r in a['origins'] if r['snapshot']==snap['id']}
        item=dict(snapshot_id=snap['id'],target=case['ip'],features=features(snap['analysis'],refs))
        with self.store.connect() as db:
            db.row_factory=sqlite3.Row
            similar=self.app.memory.similar(db,scope,item,limit=None)
        related=[dict(case=x['case_id'],snapshot=x['snapshot_id'],target=x['target'],score=x['score'],
                      conflict=x['identity']=='conflict',verdict=VERDICTS.get(x['decision']['verdict'])
                      if x.get('decision') and x['decision']['active'] else '') for x in similar if x['case_id'] not in cases][:5]
        primary=alerts[0]['machine']
        indicators=list(dict.fromkeys(a['indicator'] for a in alerts if a['indicator']))
        cached=self.app.intel.context(scope,dict(ip=primary,evidence=[
            dict(indicator=a['indicator'],src_ip=a['src'],dest_ip=a['dst']) for a in alerts]))
        related_logs=self.app.telemetry.hints(scope,dict(ip=primary,related_targets=[{'target':k} for k in indicators[:20]],
            time_from=max(0,alerts[0]['at']-300),time_to=alerts[-1]['at']+300))
        return dict(scope=scope,**current,assessment=doc['assessment'],model=doc.get('model'),
                    intelligence=cached,observations=related_logs,alerts=alerts,
                    history=log,groups=groups(alerts),similar=related)

    def evidence(self,scope,b):
        key,aid=checked_key(b.get('id')),checked_key(b.get('alert'),64)
        with self.transaction() as db:
            self.fetch(db,scope,key)
            row=db.execute("""SELECT r.cid,r.sid,r.ref FROM inc_refs r JOIN inc_alerts a
                ON r.scope=a.scope AND r.aid=a.id WHERE a.scope=? AND a.event_id=? AND r.aid=?
                AND r.sid=? AND r.ref=?""",(scope,key,aid,checked_key(b.get('snapshot')),string(b.get('ref'),12))).fetchone()
            if not row:
                raise AppError('引用不存在。',404)
            case=self.store.read_case(db,row[0])
            if case['source']!=scope:
                raise AppError('引用来源已变更。',409)
            snapshot=snapshot_for(case,row[1])
            for event in snapshot['analysis']['evidence']:
                if event['ref']==row[2] and fingerprint(event['raw'])==aid:
                    return dict(record=event,coverage=snapshot['analysis']['coverage'])
        raise AppError('原始告警与保存的摘要不一致。',409)

    def change(self,scope,action,b):
        key=checked_key(b.get('id'))
        rev=number(b.get('rev'),1,2**53-1)
        note=string(b.get('note'),320)
        with self.transaction(True) as db:
            row=self.fetch(db,scope,key,rev)
            if action in ('merge','split'):
                for target in [key]+([checked_key(b.get('other'))] if action=='merge' else []):
                    if db.execute('SELECT 1 FROM inc_remedy WHERE scope=? AND eid=?',(scope,target)).fetchone():
                        raise AppError('已关联处置记录，请保留原事件证据分组。',409)
            if action=='review':
                state=b.get('state')
                if not isinstance(state,str) or state not in STATES or state==row[2]:
                    raise AppError('请选择新的事件状态。')
                db.execute("UPDATE inc_events SET state=?,rev=rev+1 WHERE scope=? AND id=?",(state,scope,key))
                self.journal(db,scope,key,action,STATES[row[2]]+' → '+STATES[state]+' · '+note)
            elif action=='merge':
                other=checked_key(b.get('other'))
                if key==other:
                    raise AppError('请选择不同的事件。')
                second=self.fetch(db,scope,other,number(b.get('other_rev'),1,2**53-1))
                if row[2] not in PENDING or second[2] not in PENDING:
                    raise AppError('请先重新打开已研判的事件。',409)
                db.execute('UPDATE inc_alerts SET event_id=? WHERE scope=? AND event_id=?',(key,scope,other))
                db.execute("UPDATE inc_events SET state='merged',band='',rev=rev+1 WHERE scope=? AND id=?",(scope,other))
                self.recalculate(db,scope,key,True)
                db.execute('UPDATE inc_mute SET eid=? WHERE scope=? AND eid=?',(key,scope,other))
                db.execute('UPDATE inc_history SET eid=? WHERE scope=? AND eid=?',(key,scope,other))
                self.journal(db,scope,key,action,note,other)
            elif action=='split':
                selected=b.get('alerts')
                if row[2] not in PENDING or not isinstance(selected,list) or not 0<len(selected)<CAP:
                    raise AppError('请从待研判或调查中的事件选择部分告警。')
                chosen={checked_key(k,64) for k in selected}
                existing={r['id'] for r in self.alerts(db,scope,key)}
                if len(chosen)!=len(selected) or not chosen<existing:
                    raise AppError('须保留至少一条记录，不能选择其他事件的告警。')
                other=uid()
                db.execute("INSERT INTO inc_events VALUES(?,?,'',0,0,0,'open','{}')",(scope,other))
                db.executemany('UPDATE inc_alerts SET event_id=? WHERE scope=? AND id=? AND event_id=?',
                               [(other,scope,x,key) for x in chosen])
                self.recalculate(db,scope,key,True)
                self.recalculate(db,scope,other,True)
                for sig in {r['signal'] for r in self.alerts(db,scope,other)}:
                    db.execute('UPDATE inc_mute SET eid=? WHERE scope=? AND eid=? AND signal=?',(other,scope,key,sig))
                self.journal(db,scope,key,action,note,other)
                self.journal(db,scope,other,action,note,key)
                return {'id':other,'previous':key}
            elif action in ('mute','restore'):
                score=json.loads(row[3])['assessment']
                if action=='mute':
                    if row[2]!='open' or score['protected'] or len(score['signals'])!=1:
                        raise AppError('仅可静默证据完整、单一特征、未连接且结果为失败的低风险告警。',403)
                    days=number(b.get('days'),1,30)
                    db.execute('INSERT OR REPLACE INTO inc_mute VALUES(?,?,?,?,?)',
                        (scope,score['signals'][0],now()+days*86400,note,key))
                    note=str(days)+' 天 · '+note
                else:
                    signal=checked_key(b.get('signal'),64)
                    if signal not in score['signals'] or not db.execute(
                            'DELETE FROM inc_mute WHERE scope=? AND signal=?',(scope,signal)).rowcount:
                        raise AppError('规则已变化，请刷新。',409)
                db.execute('UPDATE inc_events SET rev=rev+1 WHERE scope=? AND id=?',(scope,key))
                self.journal(db,scope,key,action,note)
            else:
                raise AppError('未知操作。',404)
        return {'id':key}

    def collect(self,scope,b):
        # A deliberate user action, limited to the same read-only log API as a manual investigation.
        if b.get('confirm') is not True or self.app.sources.offline():
            raise AppError('先确认当前平台和查询范围。',403)
        start,end=time_range(b.get('time_from'),b.get('time_to'))
        targets=b.get('targets')
        if not isinstance(targets,list) or not 1<=len(targets)<=5:
            raise AppError('一次同步 1–5 个告警主机。')
        hosts=[]
        for raw in targets:
            ip,kind=canonical_target(raw)
            if kind!='ip' or ip in hosts:
                raise AppError('请选择不同的主机 IP。')
            hosts.append(ip)
        result=[]
        for ip in hosts:
            if scope!=self.app.intel.scope():
                raise AppError('平台已切换，已保存的档案仍归原平台。',409)
            try:
                row=self.app.post('/api/investigate',dict(ip=ip,time_from=start,time_to=end,
                       expected_source='demo:' if scope==DEMO_SOURCE else scope))
                result.append(dict(ip=ip,case=row['id'],count=len(row['snapshots'][0]['analysis']['evidence'])))
            except AppError as exc:
                result.append(dict(ip=ip,error=str(exc)[:200]))
                if exc.status in (401,403,409,429):
                    break
        # Capture commits precede indexing. A full index must not cause users to resubmit a saved query.
        return {'results':result}

    def review_model(self,scope,b,send,question=None):
        if scope==DEMO_SOURCE or self.app.sources.offline():
            raise AppError('演练或离线模式只使用本地初判。',403)
        key,rev=checked_key(b.get('id')),number(b.get('rev'),1,2**53-1)
        model,secret=self.app.models.resolve('default')
        config=self.store.config()
        with self.transaction() as db:
            self.fetch(db,scope,key,rev)
            rows=self.alerts(db,scope,key)
        # Never pass raw alert text or identifiers into the model. Only a bounded, categorical packet.
        def category(value,allowed):
            return value if value in allowed else 'unknown'
        assets={}
        records=[]
        for index,r in enumerate(rows,1):
            alias=assets.setdefault(r['machine'],'asset-%d'%(len(assets)+1))
            records.append(dict(ref='E%03d'%index,time=r['at']-rows[0]['at'],name='告警',severity=r['severity'],
                result=category(r['result'],('success','failed')),type=category(r['kind'],
                  ('c2','rat','botnet','trojan','file','exploit','phishing','recon')),
                phase='',direction=category(r['direction'],('out','in','lateral')),
                src_ip=alias if r['network']=='source' else 'peer',dest_ip=alias if r['network']=='destination' else 'peer',
                indicator='',role=dict(network=r['network'],security=r['actor'],connected=r['connected'])))
        analysis=dict(ip='关联事件',time_from=0,time_to=records[-1]['time'],target_kind='incident',
                      evidence=records,coverage={'partial':any(r['partial'] for r in rows)},
                      gaps=['时间为相对秒数；已移除目标、规则原文与身份，缺少终端执行证据。'])
        packet=evidence_packet(analysis)
        history=None
        if question:
            history={'question':question}
            packet['history']=history
        data=self.app.adviser._sign(dict(endpoint=model['url'],model=model['model'],revision=model['rev'],
             event=key,rev=rev,scope_hash=fingerprint(scope),packet=packet))
        if not send:
            return self.app.adviser._issue(data,secret)
        self.app.adviser._consume(data,b.get('approval'),secret)
        if scope!=self.app.intel.scope() or config.get('ai_key','')!=secret:
            raise AppError('模型或平台已变化。',409)
        result=self.app.models.classic(generate,config,analysis,history)
        if secret and secret in result['text']:
            raise AppError('模型返回了敏感内容，结果未保存。',502)
        if question:
            with self.transaction() as db:
                self.fetch(db,scope,key,rev)
            if scope!=self.app.intel.scope():
                raise AppError('来源已切换。',409)
            return {'claims':result['claims']}
        with self.transaction(True) as db:
            row=self.fetch(db,scope,key,rev)
            doc=json.loads(row[3])
            doc['model']=dict(at=now(),name=result['model'],claims=result['claims'],sent=result['sent_evidence'])
            db.execute('UPDATE inc_events SET doc=?,rev=rev+1 WHERE scope=? AND id=?',(pack(doc),scope,key))
            self.journal(db,scope,key,'model','引用已校验，结论待人工复核')
        return {'id':key}

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        if action=='query':
            return self.list(b)
        if action=='detail':
            return self.detail(scope,checked_key(b.get('id')))
        if action=='evidence':
            return self.evidence(scope,b)
        if action=='collect':
            return self.collect(scope,b)
        if action in ('preview','ai'):
            return self.review_model(scope,b,action=='ai')
        return self.change(scope,action,b)
