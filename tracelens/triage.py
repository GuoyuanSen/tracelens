"""Local, offline event prioritisation. Synthetic examples are not customer verdicts."""
from collections import Counter
import hashlib
import json

from .evidence import event_roles, same_address, canonical_target
from .investigation import field
from .memory_index import asset_id
from .tdp import AppError

MODEL='TL-KNN-1'
WINDOW=3600
BURST=300
CAP=500
REMOTE=('c2','rat','botnet','trojan')
LEVELS={4:'紧急',3:'高',2:'中',1:'低'}

# Synthetic feature prototypes for a five-neighbour severity classifier.
# (severity, connection, success, remote-family, lateral, victim, failed, multi-stage, priority)
EXAMPLES=(
    (4,1,1,1,0,0,0,0,4),(4,1,0,1,0,0,0,0,4),(3,1,1,1,0,0,0,0,4),
    (4,0,1,0,1,1,0,0,4),(3,0,1,0,0,1,0,0,4),(4,1,1,0,0,1,0,0,4),
    (3,1,1,0,1,0,0,1,4),(4,0,0,0,1,1,0,1,4),(4,1,1,1,0,1,0,1,4),
    (4,0,0,0,0,0,0,0,3),(3,0,0,1,0,0,0,0,3),(3,0,0,0,1,0,0,0,3),
    (3,0,0,0,0,0,0,0,3),(3,1,0,0,0,0,0,1,3),(2,1,0,1,0,0,0,0,3),
    (3,0,1,0,0,0,0,0,3),(2,0,0,0,0,0,0,1,3),(3,0,0,0,0,1,0,1,3),
    (2,0,0,0,0,0,0,0,2),(2,0,0,0,0,1,0,0,2),(2,0,0,1,0,0,0,0,2),
    (3,0,0,0,0,0,1,0,2),(2,0,0,0,1,0,1,0,2),(1,1,0,0,0,0,0,0,2),
    (2,0,0,0,0,1,1,0,2),(1,0,0,0,0,0,0,0,2),(1,0,0,1,0,0,0,0,2),
    (0,0,0,0,0,0,1,0,1),(1,0,0,0,0,0,1,0,1),(1,0,0,0,1,0,1,0,1),
    (0,0,0,0,1,0,1,0,1),(1,0,0,0,0,1,1,0,1),(2,0,0,0,0,0,1,0,1),
)


def fingerprint(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()


def project(event,partial):
    """Preserve the recorded asset. An investigation target may merely be its peer."""
    raw=event['raw']
    key=fingerprint(raw)
    try:
        machine,kind=canonical_target(event['machine'])
        if kind!='ip':
            machine=''
    except AppError:
        machine=''
    src,dst=event['src_ip'],event['dest_ip']
    roles=event_roles(event,machine,'ip') if machine else dict(network='associated',security='unknown')
    network=roles['network']
    peer=dst if network=='source' else src if network=='destination' else ''
    asset=event.get('assets' if network=='source' else 'dest_assets',{})
    stable=asset_id(asset) if isinstance(asset,dict) else None
    ambiguous=bool(isinstance(asset,dict) and any(isinstance(asset.get(k),list) and len(asset[k])>1
                                                 for k in ('asset_id','uuid','id')))
    sensor=[str(field(raw,k) or '') for k in ('device_id','node_name')]
    rule=str(field(raw,'threat.suuid') or event['name'])
    indicator=event['indicator'].casefold().rstrip('.')
    if indicator in ('-','null','none','unknown','0','n/a'):
        indicator=''
    kind=event['type'].lower()
    actor=roles['security']
    try:
        valid_peer=canonical_target(peer)[1]=='ip'
    except AppError:
        valid_peer=False
    safe=bool(machine and valid_peer and network in ('source','destination') and any(sensor)
              and actor!='conflict' and not ambiguous and event['time']>0)
    partition=fingerprint([machine,stable,sensor,actor]) if safe else key
    # We never correlate unrelated indicators solely because a host or IP address is shared.
    try:
        normalized,indicator_kind=canonical_target(indicator)
    except AppError:
        normalized,indicator_kind=indicator,'opaque'
    anchor=['indicator',normalized] if indicator_kind=='domain' else ['peer',peer,rule,kind,indicator]
    band=fingerprint([partition,anchor])
    signal=fingerprint([partition,rule,kind,event['phase'],event['direction'],src,dst,event['indicator'],
                        field(raw,'net.dest_port'),field(raw,'net.type'),event['result'],
                        event['severity'],event['connected'],field(raw,'attacker'),field(raw,'victim')])
    return dict(id=key,at=event['time'],sensor=fingerprint(sensor),machine=machine or '身份缺失',asset=stable or '',
        node=(sensor[1] or sensor[0] or '节点缺失')[:96],peer=peer[:160],indicator=event['indicator'][:256],
        src=src[:100],dst=dst[:100],name=event['name'][:170],kind=kind[:48],
        severity=event['severity'],direction=event['direction'][:48],actor=actor,network=network,
        connected=event['connected'],result=event['result'][:40],band=band,signal=signal,
        partial=bool(partial),reliable=safe,rule=rule[:120])


def can_mute(item):
    return (item['reliable'] and not item['partial'] and item['severity']<=2 and not item['connected']
            and item['result']=='failed' and item['kind'] not in REMOTE and item['rule']!='未命名事件' and bool(item['rule'] and item['kind']))


def groups(rows):
    """Group equivalent observations in anchored bursts. Never chain beyond five minutes."""
    found={}
    bursts=[]
    for row in rows:
        previous=found.get(row['signal'])
        if previous is None or row['at']-previous['start']>BURST:
            previous=dict(start=row['at'],end=row['at'],ids=[],name=row['name'],signal=row['signal'])
            found[row['signal']]=previous
            bursts.append(previous)
        previous['ids'].append(row['id'])
        previous['end']=row['at']
    return bursts


def assess(rows):
    peak=max(r['severity'] for r in rows)
    success=[r for r in rows if r['result']=='success']
    failed=[r for r in rows if r['result']=='failed']
    connected=[r for r in rows if r['connected']]
    remote=[r for r in rows if r['kind'] in REMOTE]
    outbound=[r for r in remote if r['connected'] and r['network']=='source' and r['direction']=='out' and r['actor']!='conflict']
    victim=[r for r in success if r['actor']=='victim']
    lateral=[r for r in rows if r['direction']=='lateral']
    multiple=len({r['kind'] for r in rows if r['kind']})>1
    features=[peak,bool(connected),bool(success),bool(remote),bool(lateral),
              any(r['actor']=='victim' for r in rows),len(failed)==len(rows),multiple]
    weights=(1,2,2,1,1,2,2,1)
    def distance(example):
        return sum(w*abs(x-y) for x,y,w in zip(features,example,weights))
    nearest=sorted(EXAMPLES,key=distance)[:5]
    votes=Counter(r[-1] for r in nearest)
    prediction=max(votes,key=lambda k:(votes[k],k))
    minimum=4 if victim or outbound else 3 if peak>=3 or success or connected else 2 if len(failed)!=len(rows) else 1
    rank=max(prediction,minimum)
    gaps=[]
    if any(r['partial'] for r in rows):
        gaps.append('至少一个来源快照覆盖不完整，需补查时间窗口。')
    if any(not r['reliable'] for r in rows):
        gaps.append('资产、节点或通信角色存在缺口或冲突，已限制自动聚合。')
    if len({r['machine'] for r in rows})>1:
        gaps.append('人工合并涉及多台资产，需分别确认影响。')
    if failed and (success or connected):
        gaps.append('失败记录与连接或成功记录并存，需逐条复核。')
    if any(r['result'] not in ('success','failed') for r in rows):
        gaps.append('部分记录没有明确结果。')
    confidence='低' if gaps else '高' if votes[prediction]>=4 and prediction==rank and all(r['asset'] for r in rows) else '中'
    if outbound:
        title='主动外连远控类地址'
        reason='远控类记录位于出站方向，通信源与告警主机一致且连接字段为真。'
        next_step='核对对应时间的进程、DNS 请求和目标地址归属。'
        support=outbound
    elif victim:
        title='受害角色出现成功记录'
        reason='原始记录明确标记了受害角色和成功结果，需要终端侧证据确认影响。'
        next_step='核对受影响资产、进程与登录记录，确认实际执行情况。'
        support=victim
    elif lateral:
        title='内网访问待核实'
        reason='发现横向通信方向记录，方向本身无法证明横向移动成功。'
        next_step='比对源、目的主机的身份和变更工单。'
        support=lateral
    elif len(failed)==len(rows):
        title='失败记录待核实'
        reason='当前记录结果均为失败，其他路径和后续行为仍需核对。'
        next_step='核对防护设备处置结果及后续通信。'
        support=failed
    else:
        support=sorted(rows,key=lambda x:-x['severity'])
        title=support[0]['name']
        reason='已按最高严重度、通信结果、连接字段和行为类型评估复核优先级。'
        next_step='核对资产用途、上下游通信及相邻时间窗口。'
    evidence=list(dict.fromkeys([support[0]['id'],support[-1]['id']]+[r['id'] for r in support]))
    return dict(model=MODEL,priority=rank,prediction=prediction,votes=votes[prediction],floor=minimum,
        confidence=confidence,title=title,reason=reason,gaps=gaps,next_step=next_step,
        support=evidence[:6],against=[r['id'] for r in failed[:6] if r['id'] not in evidence],
        stages=list(dict.fromkeys(r['kind'] or '未知' for r in rows)),partial=any(r['partial'] for r in rows),
        assets=sorted({r['machine'] for r in rows}),bursts=len(groups(rows)),count=len(rows),
        first=rows[0]['at'],last=rows[-1]['at'],protected=rank>=3 or not all(can_mute(r) for r in rows),
        signals=sorted({r['signal'] for r in rows}))
