"""Reproducible management metrics from the current user's indexed event cohort."""
import json
from datetime import datetime, timezone

from .desk import scope_key
from .demo import DEMO_SOURCE
from .incidents import now
from .models import number, string
from .tdp import AppError
from .triage import fingerprint

METRICS={
    'events':('事件量','按最新告警落入筛选期的事件计数'),
    'noise':('信号折叠率','折叠条数 ÷ 独立告警数，同一事件内按 5 分钟锚定窗口折叠'),
    'response':('平均响应秒数','各轮从分派到首次办理的秒数之和 ÷ 有响应的轮数'),
    'verified':('验证关闭率','人工验证关闭过的轮数 ÷ 有回执轮数'),
    'recurrent':('疑似复发率','出现疑似复发的轮数 ÷ 验证关闭过的轮数，含未持续观察样本'),
    'gaps':('覆盖缺口率','来源不全、身份待核或任一轮有复查缺口的事件数 ÷ 事件数')}


def utc(ts):
    return datetime.fromtimestamp(ts,timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def score(rows):
    metrics={}
    for key,(name,method) in METRICS.items():
        a=sum(r[key][0] for r in rows)
        b=sum(r[key][1] for r in rows)
        if key=='events':
            display=str(a)
        elif not b:
            display='—'
        else:
            display=('%.1f'%(a/b)) if key=='response' else ('%.1f%%'%(100*a/b))
        metrics[key]=dict(name=name,method=method,a=a,b=b,display=display)
    return metrics


def report(data):
    f=data['filters']
    lines=['# 安全运营管理报告','',('合成演练' if data['demo'] else '当前工作区')+
           ' · UTC '+utc(f['start'])+' 至 '+utc(f['end']),
           '最低优先级 '+str(f['priority'])+' · '+('指定资产（已隐藏）' if f['asset'] else '全部资产'),
           '按事件最新告警筛选，纳入这些事件全部历史证据和处置轮次。仅统计已索引数据。','',
           '| 指标 | 结果 | 分子 / 分母 | 口径 |','| --- | ---: | ---: | --- |']
    for key,m in data['metrics'].items():
        pair=str(m['a']) if key=='events' else '%s / %s'%(m['a'],m['b'])
        lines.append('| %s | %s | %s | %s |'%(m['name'],m['display'],pair,m['method']))
    lines+=['','无分母显示 —。信号折叠不能直接换算人力节省。未观察到复发不能证明风险已消除。',
            '建议优先复核 %d 个覆盖缺口事件及 %d 轮疑似复发。'%(
                data['metrics']['gaps']['a'],data['metrics']['recurrent']['a'])]
    return '\n'.join(lines)


class Value:
    def __init__(self,app):
        self.app=app

    def cohort(self,scope,f):
        rows={}
        with self.app.desk.connect() as db:
            for eid,at,raw in db.execute("""SELECT id,last_at,doc FROM inc_events
                    WHERE scope=? AND state!='merged' AND last_at>=? AND last_at<=? ORDER BY last_at DESC,id""",
                    (scope,f['start'],f['end'])):
                a=json.loads(raw)['assessment']
                if a['priority']<f['priority'] or (f['asset'] and f['asset'] not in a['assets']):
                    continue
                missing=bool(a['partial'] or any(not r['reliable'] or not r['asset']
                             for r in self.app.incidents.alerts(db,scope,eid)))
                rows[eid]=dict(id=eid,title=a['title'],assets=a['assets'],at=at,priority=a['priority'],
                    events=[1,1],noise=[a['count']-a['bursts'],a['count']],response=[0,0],
                    verified=[0,0],recurrent=[0,0],gaps=[int(missing),1],rounds=0)
            for eid,raw in db.execute('SELECT eid,doc FROM inc_remedy WHERE scope=?',(scope,)):
                if eid not in rows:
                    continue
                row=rows[eid]
                t=self.app.remedy.receipt(db,scope,json.loads(raw))
                for item in [*t['rounds'],t]:
                    if item['state']=='cancelled':
                        continue
                    row['rounds']+=1
                    # The opaque job ID originates from this private task, never from a client request.
                    j=db.execute('SELECT doc FROM desk.jobs WHERE id=? AND owner=? AND scope=?',
                                 (item['job'],self.app.desk.actor,scope_key(scope))).fetchone()
                    if j:
                        job=json.loads(j[0])
                        if job.get('responded'):
                            row['response'][0]+=max(0,job['responded']-job['created'])
                            row['response'][1]+=1
                    closed=int(bool(item.get('verified_until')))
                    row['verified'][0]+=closed
                    row['verified'][1]+=int(bool(item.get('performed')))
                    row['recurrent'][1]+=closed
                    row['recurrent'][0]+=int(item['state']=='recurrent')
                    if any(c['gaps'] for c in item['checks']):
                        row['gaps'][0]=1
        return list(rows.values())

    def dispatch(self,action,b):
        if action not in ('query','export'):
            raise AppError('未知报告操作。',404)
        scope=self.app.intel.check_scope(b)
        end=number(b.get('end',now()),1,now()+86400)
        f=dict(start=number(b.get('start',max(0,end-30*86400)),0,end-1),end=end,
               asset=string(b.get('asset',''),100,True),priority=number(b.get('priority',1),1,4))
        rows=self.cohort(scope,f)
        data=dict(filters=f,metrics=score(rows),demo=scope==DEMO_SOURCE)
        digest=fingerprint([scope,data,rows])
        if action=='export':
            if b.get('digest')!=digest:
                raise AppError('报告数据或筛选已变化，请刷新后导出。',409)
            return dict(markdown=report(data))
        return dict(data,rows=rows,digest=digest)
