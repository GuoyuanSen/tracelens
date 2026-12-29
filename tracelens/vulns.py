"""Read-only assessment of findings already supplied by a workspace owner."""
import json
import os
import re
import time

from .demo import DEMO_SOURCE
from .desk import denied
from .models import number
from .tdp import AppError
from .triage import fingerprint
from .vuln_advisor import ROLES, VulnAdvisor, local_review, markdown
from .vuln_links import correlate
from .vuln_risk import assess, fetch_intel, parse_intel
from .vuln_store import FIELDS, VulnStore

FEEDS = ('nvd','kev','epss')
BATCH_LIMIT = 50
SYNC_LIMIT = 10
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')
FEED_SCHEMA = """CREATE TABLE IF NOT EXISTS inc_vuln_feed(
    scope TEXT, cve TEXT, kind TEXT, doc TEXT, PRIMARY KEY(scope,cve,kind));"""


def sample(anchor):
    """Fictitious identifiers, addresses and products. No real reports or online lookups."""
    fixtures = [
        (1,10,'财务报表服务','报表组件','2.4.1','critical',9.4,'high','external','周宁','2.4.3'),
        (1,20,'业务服务','报表组件','2.4.1','critical',9.4,'medium','internal','许清','2.4.3'),
        (2,10,'财务报表服务','文档转换库','1.7.0','high',8.1,'high','internal','周宁',''),
        (3,30,'运维工作站','归档客户端','4.1.0','medium',6.2,'medium','internal','林远','4.1.2'),
        (4,40,'待核实终端','同步服务','','high',7.8,'unknown','unknown','',''),
        (5,20,'业务服务','日志面板','3.5.1','low',3.4,'medium','internal','许清','3.5.2'),
    ]
    rows=[]
    ages=(12,8,5,2,1,0)
    for age,(seq,host,name,component,ver,severity,score,criticality,exposure,owner,fixed) in zip(ages,fixtures):
        ip='192.0.2.'+str(host)
        rows.append(dict(cve='CVE-2099-%04d'%seq,title='[合成] '+component+' 安全更新',
                         asset_id='synthetic-'+ip if ver else '',ip=ip,asset_name=name,
                         node='演练节点' if ver else '',component=component,version=ver,
                         severity=severity,cvss=score,criticality=criticality,exposure=exposure,owner=owner,
                         confirmed=bool(ver),fixed_version=fixed,first_seen=anchor-age*86400,last_seen=anchor,
                         mitigation='与业务负责人确认临时控制与复测时限' if not fixed else '',
                         advisory=('https://vendor.example.org/advisories/demo-%d'%seq) if fixed else '',
                         evidence=('演练报告与资产台账已核对；修复版本：'+fixed if fixed else
                                   '演练报告未注明修复版本' if ver else '台账缺少版本和稳定资产编号'),
                         source='合成演练'))
    return dict(kind='report',source='合成演练',content=json.dumps(rows,ensure_ascii=False))


def check_id(key):
    if not isinstance(key,str) or not re.fullmatch('[0-9a-f]{32}',key):
        raise AppError('请重新选择漏洞记录。')
    return key


class Vulnerabilities:
    def __init__(self,app):
        self.app=app
        self.store=VulnStore(app)
        self.advisor=VulnAdvisor(app)
        with app.storage.connect() as db:
            db.executescript(FEED_SCHEMA)

    def check(self,scope,*rights):
        if scope!=self.app.intel.scope():
            raise AppError('数据源已变化，请刷新漏洞工作区。',409)
        desk=self.app.desk
        if desk.team and not desk.team.identity.permits(desk.actor,*rights):
            denied()
        if rights and 'auditor' in desk.info()['roles']:
            denied()

    def sync_enabled(self,scope):
        return (os.environ.get('TRACELENS_VULN_SYNC')=='1' and scope!=DEMO_SOURCE
                and not self.app.sources.offline())

    def intelligence(self,scope):
        with self.app.storage.connect() as db:
            entries=list(db.execute('SELECT cve,kind,doc FROM inc_vuln_feed WHERE scope=?',(scope,)))
        combined={}
        for cve,kind,doc in entries:
            raw=json.loads(doc)
            item=combined.setdefault(cve,dict(cve=cve,links=[],dates={}))
            for key in {'kev':['kev'],'epss':['epss'],'nvd':['cvss']}[kind]:
                if raw.get(key) is not None:
                    item[key]=raw[key]
            updated=raw.get('updated') or 0
            item['dates'][kind]=updated
            item[kind+'_updated']=updated
            item[kind+'_listed']=raw.get(kind+'_listed')
            item[kind+'_origin']=raw.get('origin')
            for link in raw.get('links',[]):
                if link not in item['links']:
                    item['links'].append(link)
        for item in combined.values():
            item['updated']=min(item['dates'].values())
        return combined

    def save_feed(self,scope,kind,records,known,origin):
        # Only keep data for identifiers already in this private workspace.
        selected={cve:v for cve,v in records.items() if cve in known}
        if not selected:
            raise AppError('未匹配当前工作区的漏洞编号。请核对来源和报告。')
        changed=skipped=0
        with self.app.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for cve,record in selected.items():
                old=db.execute('SELECT doc FROM inc_vuln_feed WHERE scope=? AND cve=? AND kind=?',
                               (scope,cve,kind)).fetchone()
                if old and (json.loads(old[0]).get('updated') or 0)>(record.get('updated') or 0):
                    skipped+=1
                    continue
                data=dict(record,origin=origin,received=int(time.time()))
                db.execute('INSERT OR REPLACE INTO inc_vuln_feed VALUES(?,?,?,?)',
                           (scope,cve,kind,json.dumps(data,ensure_ascii=False,allow_nan=False)))
                changed+=1
            self.app.workspace.record(db,scope,'vuln_'+origin,changed)
        return dict(kind=kind,matched=len(selected),updated=changed,skipped=skipped)

    def feed(self,action,scope,b):
        self.check(scope,'investigate','configure')
        kind=b.get('kind')
        if kind not in FEEDS or b.get('confirm') is not True:
            raise AppError('请选择情报来源并确认。')
        if scope==DEMO_SOURCE:
            denied()
        known={row['cve'] for row in self.store.list(scope)}
        if action=='sync':
            if not self.sync_enabled(scope):
                raise AppError('当前工作区未启用漏洞情报同步。',403)
            cves=b.get('cves')
            if (not isinstance(cves,list) or not 1<=len(cves)<=SYNC_LIMIT or
                    not all(isinstance(c,str) and CVE.fullmatch(c) and c in known for c in cves)
                    or len(set(cves))!=len(cves)):
                raise AppError('一次只能同步 1–10 个当前报告中的不同 CVE。')
            records=fetch_intel(kind,cves)
            if not self.sync_enabled(scope):
                denied()
            known=set(cves)
        else:
            content=b.get('content')
            if not isinstance(content,str) or not content.strip():
                raise AppError('请选择要导入的情报文件。')
            records=parse_intel(kind,content)
        self.check(scope,'investigate','configure')
        return self.save_feed(scope,kind,records,known,action)

    def items(self,scope,rows):
        intel=self.intelligence(scope)
        links=correlate(self.app,scope,rows) if rows else {}
        result=[]
        for row in rows:
            linked=links.get(row['id'],dict(events=[],gaps=[],asset=None))
            data=intel.get(row['cve'],{})
            risk=assess(row,data,linked)
            item=dict(row,intel=data,risk=risk,links=linked)
            item['basis']=fingerprint([scope,item])
            result.append(item)
        return result

    def dashboard(self):
        scope=self.app.intel.scope()
        self.check(scope)
        items=self.items(scope,self.store.list(scope))
        profiles=[]
        desk=self.app.desk
        if (scope!=DEMO_SOURCE and not self.app.sources.offline()
                and 'auditor' not in desk.info()['roles']
                and (not desk.team or desk.team.identity.permits(desk.actor,'investigate','model'))):
            profiles=[dict(id=k,name=m['name']) for k,m in self.app.models.public().items()
                      if m['enabled'] and m['permitted']]
        self.check(scope)
        return dict(scope=scope,demo=scope==DEMO_SOURCE,items=items,profiles=profiles,fields=FIELDS,
                    sync_enabled=self.sync_enabled(scope))

    def demo(self,scope,b):
        if scope!=DEMO_SOURCE or b.get('confirm') is not True:
            raise AppError('请先确认切换到合成演练。',409)
        report=sample(self.app.demo_anchor)
        view=self.store.preview(scope,report)
        result=self.store.commit(scope,dict(report,digest=view['digest'],confirm=True))
        now=int(time.time())
        key='CVE-2099-0001'
        for kind,record in [('kev',dict(kev=True)),('epss',dict(epss=0.82))]:
            self.save_feed(scope,kind,{key:dict(record,cve=key,updated=now,links=[])},{key},'demo')
        return result

    def batch(self,action,scope,b):
        ids,revs=b.get('ids'),b.get('revs')
        if (not isinstance(ids,list) or not 1<=len(ids)<=BATCH_LIMIT or not isinstance(revs,dict)
                or len({check_id(k) for k in ids})!=len(ids)):
            raise AppError('请选择 1–50 条不同的漏洞记录。')
        revisions=[(key,number(revs.get(key),1,2**53-1)) for key in ids]
        rows=self.store.read_many(scope,revisions)
        results=[]
        for row,item in zip(rows,self.items(scope,rows)):
            risk=item['risk']
            review=local_review(row,risk,item['intel'],item['links'])
            results.append(markdown(item,risk,review) if action=='export' else dict(id=row['id'],review=review))
        self.check(scope,'export' if action=='export' else 'investigate')
        self.store.log_many(scope,revisions,self.app.desk.actor,action,
                            '导出脱敏建议' if action=='export' else '本地批量研判')
        if action=='export':
            return dict(markdown='\n\n---\n\n'.join(results))
        return dict(items=results)

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        actor=self.app.desk.actor
        if action in ('intel','sync'):
            return self.feed(action,scope,b)
        if action=='detail':
            self.check(scope)
            row=self.store.get(scope,check_id(b.get('id')))
            item=self.items(scope,[row])[0]
            review=local_review(row,item['risk'],item['intel'],item['links'])
            history=self.store.history(scope,row['id'])
            if self.store.active_order:
                with self.app.storage.connect() as db:
                    item['repair_id']=self.store.active_order(db,scope,row['id'])
                    if self.store.active_exception:
                        ex=self.store.active_exception(db,scope,row['id'])
                        item['exception_id']=ex['id'] if ex else None
                        item['exception_kind']=ex['kind'] if ex else None
                        recent=db.execute('''SELECT id FROM inc_recurrences
                            WHERE scope=? AND vid=? ORDER BY stamp DESC,rowid DESC LIMIT 1''',
                            (scope,row['id'])).fetchone()
                        item['recurrence_id']=recent[0] if recent else None
                    if not item['repair_id']:
                        previous=db.execute('''SELECT id FROM inc_repair_orders
                            WHERE scope=? AND vid=? AND active IS NULL ORDER BY rowid DESC LIMIT 1''',
                            (scope,row['id'])).fetchone()
                        if previous:
                            item['last_repair_id']=previous[0]
            self.check(scope)
            return dict(item=item,review=review,history=history)
        if action in ('batch','export'):
            self.check(scope,'export' if action=='export' else 'investigate')
            return self.batch(action,scope,b)
        self.check(scope,'investigate')
        if action=='demo':
            return self.demo(scope,b)
        if action in ('preview','import'):
            if scope==DEMO_SOURCE:
                raise AppError('合成演练不接收外部报告。',403)
            args={k:b[k] for k in ('kind','content','mapping','source','digest','confirm') if k in b}
            if action=='preview':
                return self.store.preview(scope,args)
            if b.get('confirm') is not True:
                raise AppError('请预览后确认导入。')
            return self.store.commit(scope,args)
        if action=='update':
            changes={k:b[k] for k in ('status','owner','favorite','note') if k in b}
            return self.store.update(scope,check_id(b.get('id')),number(b.get('rev'),1,2**53-1),changes,actor)
        if action not in ('preview_model','ai'):
            raise AppError('没有此漏洞操作。',404)
        self.check(scope,'investigate','model')
        if scope==DEMO_SOURCE or self.app.sources.offline():
            denied()
        row=self.store.get(scope,check_id(b.get('id')))
        item=self.items(scope,[row])[0]
        if row['rev']!=number(b.get('rev'),1,2**53-1) or b.get('basis')!=item['basis']:
            raise AppError('研判依据已变化，请重新预览。',409)
        method=self.advisor.preview if action=='preview_model' else self.advisor.review
        response=method(scope,row,item['risk'],item['intel'],item['links'],b)
        self.check(scope,'investigate','model')
        if action=='ai':
            latest=self.store.get(scope,row['id'])
            if self.items(scope,[latest])[0]['basis']!=item['basis']:
                raise AppError('记录或证据已变化，本次结果未采用。',409)
            self.store.log(scope,row['id'],row['rev'],actor,'ai',ROLES[b['role']]+' · 完成单次授权模型复核')
        return response
