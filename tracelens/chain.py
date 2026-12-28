"""Observed facts and explicitly tentative links in a single private incident index."""
from collections import Counter, defaultdict
import json
import time

from .incidents import checked_key
from .models import number, string
from .tdp import AppError
from .triage import fingerprint

STAGES={'phishing':'钓鱼访问','file':'文件活动','c2':'远控通信','exploit':'利用尝试',
        'rat':'远控工具','botnet':'僵尸网络','trojan':'木马告警','recon':'探测'}


def identity(row):
    if not row['asset'] or not row['reliable']:
        return row['id']
    return fingerprint([row['machine'],row['asset'],row['node'],row['sensor']])


def profile(key,rows,tasks):
    first=rows[0]
    pending={r['eid'] for r in rows if r['state'] not in ('closed','benign')}
    risk={'峰值严重度':min(40,max(r['severity'] for r in rows)*10),
          '成功或连接':20 if any(r['connected'] or r['result']=='success' for r in rows) else 0,
          '未结事件':min(20,len(pending)*5),
          '持续或疑似复发':20 if any(t['state'] in ('persistent','recurrent') for t in tasks) else 0}
    return dict(key=key,ip=first['machine'],stable=first['asset'],node=first['node'],last=rows[-1]['at'],
                count=len(rows),score=sum(risk.values()),parts=risk,events=len({r['eid'] for r in rows}),
                isolated=key==first['id'],partial=any(r['partial'] for r in rows))


def timeline(rows):
    previous=None
    for r in rows:
        r['stage']='横向通信' if r['direction']=='lateral' else STAGES.get(r['kind'],'其他行为')
        if previous and 0<r['at']-previous['at']<=3600:
            why='同一资产及节点，间隔 %d 秒'%(r['at']-previous['at'])
            if r['indicator'] and r['indicator']==previous['indicator']:
                why+='，指标相同'
            r['inference']=dict(reason=why,previous=previous['id'],stage=previous['stage'])
        previous=r


class Chain:
    def __init__(self,app):
        self.app=app

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        if action!='query':
            raise AppError('未知画像操作。',404)
        eid=checked_key(b['eid']) if b.get('eid') else None
        key=checked_key(b['asset'],64) if b.get('asset') else None
        term=string(b.get('q',''),120,True).casefold()
        page=number(b.get('page',1),1,1000000)
        grouped=defaultdict(list)
        histories=defaultdict(list)
        with self.app.desk.connect() as db:
            if eid:
                self.app.incidents.fetch(db,scope,eid)
            for event,state,doc in db.execute("""SELECT a.event_id,e.state,a.doc FROM inc_alerts a
                 JOIN inc_events e ON e.scope=a.scope AND e.id=a.event_id WHERE a.scope=? ORDER BY a.at,a.id""",(scope,)):
                r=dict(json.loads(doc),eid=event,state=state)
                self.app.incidents.identified(db,scope,r)
                grouped[identity(r)].append(r)
            for doc, in db.execute('SELECT doc FROM inc_remedy WHERE scope=? ORDER BY rowid DESC',(scope,)):
                t=self.app.remedy.receipt(db,scope,json.loads(doc))
                histories[t['asset']['key']].append({k:t.get(k) for k in
                    ('eid','state','goal','owner','created','receipt','review')})
                histories[t['asset']['key']][-1]['cycles']=1+len(t['rounds'])
            items=[profile(k,rows,histories[k]) for k,rows in grouped.items()
                   if (not eid or any(r['eid']==eid for r in rows)) and
                   term in ' '.join(rows[0][v] for v in ('machine','asset','node')).casefold()]
            items.sort(key=lambda r:(-r['score'],-r['last'],r['key']))
            if key and not any(x['key']==key for x in items):
                raise AppError('当前范围内无此资产。',404)
            if not items:
                return dict(items=[],total=0)
            key=key or items[0]['key']
            rows=grouped[key]
            timeline(rows)
            facts=rows[(page-1)*50:page*50]
            for r in facts:
                origin=db.execute('SELECT cid,sid,ref FROM inc_refs WHERE scope=? AND aid=? ORDER BY rowid LIMIT 1',
                                  (scope,r['id'])).fetchone()
                r.update(case=origin[0],snapshot=origin[1],ref=origin[2])
        daily=Counter(time.strftime('%Y-%m-%d',time.gmtime(r['at'])) for r in rows)
        hints=self.app.telemetry.hints(scope,dict(ip=rows[0]['machine'],related_targets=[],
                time_from=max(0,rows[0]['at']-300),time_to=rows[-1]['at']+300)) if rows[0]['reliable'] else {}
        return dict(items=items,total=len(items),asset=key,facts=facts,page=page,
                    trend=list(daily.items())[-14:],tasks=histories[key],observations=hints.get(rows[0]['machine'],[]))
