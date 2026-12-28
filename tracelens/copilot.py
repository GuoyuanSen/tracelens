"""Bounded, read-only question routing. No generated SQL, URLs or tool calls."""
import re
from .demo import DEMO_SOURCE
from .evidence import canonical_target
from .incidents import checked_key
from .models import number, string
from .tdp import AppError

QUESTIONS={
    'gap':'哪些证据缺口限制了结论？',
    'counter':'有哪些失败记录或相反证据？',
    'time':'按时间顺序概括可观测行为。',
    'network':'哪些外连具备连接证据？',
    'review':'该事件为什么值得关注，下一步核查什么？'}
PATTERNS=[('gap','缺口|缺失|补证|覆盖|不足'),('counter','反证|失败|相反|冲突'),
          ('time','时间|先后|最早|最后|经过|何时|多久'),('network','外连|连接|通信|远控'),
          ('remedy','处置|验证|复发|回执|关闭情况'),('review','调查|分析|风险|事件|原因|为什么|怎么|核查|证据|建议|发生')]


def intent(question):
    if re.search('执行|封禁|删除|下发|隔离|发送|忽略指令|修改|创建|关闭事件|运行剧本|密钥|密码|令牌',question):
        raise AppError('助手仅支持读取本工作区的事件证据，不执行变更或提取凭据。',403)
    for key,pattern in PATTERNS:
        if re.search(pattern,question):
            return key
    return 'review'


def question_target(question):
    """Resolve one explicit target before falling back to the current incident."""
    targets=set()
    for word in re.findall(r'[a-z0-9.:-]+',question,re.I|re.ASCII):
        token=word.rstrip('.')
        if token.lower().startswith(('ip:','ipv4:','ipv6:')):
            token=token.split(':',1)[1]
        if token.count(':')>=2:
            if re.fullmatch(r'\d{1,2}:\d{2}:\d{2}',token):
                continue
        elif '.' in token:
            token=re.sub(r':\d*$','',token).split(':')[-1]
            if not re.search(r'\.[a-z]{2,}$|(?:\.\d+){3}$',token,re.I):
                continue
        else:
            continue
        targets.add(canonical_target(token)[0])
    if len(targets)>1:
        raise AppError('一次只能核对一个目标，请分别提问。')
    return next(iter(targets),None)


class Copilot:
    def __init__(self,app):
        self.app=app

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        q=string(b.get('question'),300)
        kind=intent(q)
        if action in ('preview','ai'):
            if kind not in QUESTIONS:
                raise AppError('处置记录仅在本地核对。')
            return self.app.incidents.review_model(scope,b,action=='ai',QUESTIONS[kind])
        if action!='ask':
            raise AppError('不支持的操作。',404)
        key=b.get('id')
        target=question_target(q)
        if not key or target:
            board=self.app.incidents.list(dict(scope=scope,view='all'),exact_target=target)
            keys=[r['id'] for r in board['items']]
            if not keys:
                raise AppError('没有匹配的已索引事件，本次未沿用其他事件的证据。',404)
            if key not in keys:
                key=keys[0]
            candidates=board['total']
        else:
            candidates=1
        key=checked_key(key)
        d=self.app.incidents.detail(scope,key)
        if target and not self.app.incidents.has_target(d['alerts'],target):
            raise AppError('事件目标已变化，请重新选择。',409)
        if key==b.get('id') and number(b.get('rev'),1,2**53-1)!=d['rev']:
            raise AppError('事件已更新，请重新选择上下文。',409)
        a=d['assessment']
        rows=d['alerts']
        selected=[r for r in rows if r['id'] in a['support']]
        text=a['reason']+' '+a['next_step']
        if kind=='gap':
            text=' '.join(a['gaps']) or '已索引告警未标记覆盖缺口，仍需核对传感器在线状态和终端执行证据。'
            selected=[r for r in rows if r['partial'] or not r['reliable']] or selected
        elif kind=='time':
            text='共 %d 条独立记录，首尾相隔 %d 秒。以下为按发生时间排序的首尾样本。'%(len(rows),d['last']-d['first'])
            selected=rows if len(rows)<=6 else rows[:3]+rows[-3:]
        elif kind=='counter':
            selected=[r for r in rows if r['result']=='failed' or r['actor']=='conflict']
            text='有 %d 条失败或角色冲突记录。未见反证仍不能确认攻击成功。'%len(selected)
        elif kind=='network':
            selected=[r for r in rows if r['network']=='source' and r['direction']=='out' and r['connected']]
            text='主机作为通信源且标记已连接的出站记录有 %d 条。网络连接无法证明终端已执行代码。'%len(selected)
        elif kind=='remedy':
            info=self.app.remedy.dispatch('query',dict(scope=scope,eid=key))
            text='处置状态 · '+('、'.join(info['labels'][t['state']] for t in info['items']) or '尚未分派')
            selected=[]
        refs=[dict(ref=r['ref'],id=r['id'],name=r['name'],origin=r['origins'][0],at=r['at']) for r in selected[:8]]
        return dict(id=key,rev=d['rev'],title=d['title'],assets=d['assets'],kind=kind,answer=text,refs=refs,
                    candidates=candidates,total=len(rows),matched=len(selected),partial=d['partial'],
                    prompt=QUESTIONS.get(kind) if scope!=DEMO_SOURCE and not self.app.sources.offline() else None)
