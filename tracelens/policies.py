"""Read-only, versioned acceptance rules over private ledgers and their Desk evidence."""
import json
import re
import zlib

from . import exception_approval as approval, exceptions, journey, recurrence, repairs, vuln_store
from .demo import DEMO_SOURCE
from .desk import SIGN, WORK, denied, now
from .hub import _viewer
from .intelligence import OFFLINE
from .journey import _bound, _key, _require, _rev
from .repair_verify import _present, _seconds, _stable
from .stixio import fingerprint
from .tdp import AppError, validate_url


# Rule revisions are independent of application releases. A change of rules invalidates
# prior requests. No client-provided date, verdict or optional-node list is accepted.
VERSION = '1.0'
EFFECTIVE = '部署即生效。历史记录按本次核对时的规则、权限与最新证据复核。'
TITLES = {'case': '调查与原始证据', 'work': '协作核查', 'approval': '调查审批',
          'report': '漏洞报告', 'order': '整改分派', 'receipt': '本轮回执', 'verify': '独立复测',
          'close': '人工关闭', 'follow': '复发追踪', 'materials': '例外申请与控制',
          'votes': '例外审批', 'grant': '生效与到期复核'}
INVESTIGATION = ('case', 'work', 'approval')
REPAIR = ('report', 'order', 'receipt', 'verify', 'close', 'follow')
RULES = {
    'direct': dict(title='直接漏洞整改', applies='从已确认的漏洞报告直接发起，以工单和最新同源观测为准。',
                   fields=['order_id'], required=list(REPAIR)),
    'incident': dict(title='事件处置', applies='从调查快照发起剧本，经人工核查、审批后关联同一资产的整改工单。',
                     fields=['run_id', 'order_id'], required=[*INVESTIGATION, *REPAIR]),
    'exception': dict(title='风险例外', applies='核对风险接受、暂缓、误报或延期申请的材料、审批和生效范围。',
                      fields=['exception_id'], required=['report', 'materials', 'votes', 'grant']),
}
SAMPLES = {'clear': 'direct', 'old': 'direct', 'unobserved': 'direct', 'recurrence': 'incident',
           'accepted': 'exception', 'expired': 'exception'}
_CHANGED = '来源、规则或依据已变化，请刷新后重新核对。'


def _context(app, scope):
    viewer = _viewer(app, scope)
    return dict(actor=viewer.actor, scope=scope, tenant=viewer.tenant, team=bool(app.desk.team),
                demo=scope == DEMO_SOURCE, version=VERSION,
                access=fingerprint(['policies', scope, viewer, VERSION, RULES, TITLES]))


def _recent(db, ctx):
    recent = journey._recent(db, ctx)

    def field(name):
        if hasattr(db, 'tenant'):
            return f"(doc::jsonb ->> '{name}')"
        return f"json_extract(doc,'$.{name}')"

    rows = db.execute(f"""SELECT id,{field('created')} FROM inc_exceptions
        WHERE scope=? AND {field('id')}=id AND {field('owner')}=?
        AND coalesce({field('scope')},?)=? AND coalesce({field('tenant')},?)=?
        ORDER BY rowid DESC LIMIT 20""", (ctx['scope'], ctx['actor'], ctx['scope'], ctx['scope'],
                                         ctx['tenant'], ctx['tenant']))
    return dict(order_id=recent['order_id'], run_id=recent['run_id'],
                exception_id=[dict(id=k, at=int(t)) for k, t in rows if _key(k) and _seconds(int(t))])


def _exception(app, db, ctx, key):
    scope = ctx['scope']
    vid, active, until, raw = journey._one(db, """SELECT vid,active,until_at,doc FROM inc_exceptions
        WHERE scope=? AND id=?""", (scope, key))
    ex = json.loads(raw)
    if ex['owner'] != ctx['actor'] or not _bound(ex, ctx):
        denied()
    _require(_key(vid) and _key(ex['job']) and ex['kind'] in approval.KINDS and
             (key, vid, active, until) == (ex['id'], ex['vid'], exceptions.LIVE.get(ex['state']), ex['until']))
    jobs = journey._tasks(app, db, ctx, key)
    entry = jobs.get(ex['job'])
    data = dict(exception=ex, entry=entry, team=ctx['team'])
    if entry:
        job = entry['job']
        people = app.desk.directory(db, repairs=True)
        names = [ex['owner'], *ex['reviewers']]
        data['eligible'] = (entry['allowed'] and all(name in people for name in names)
                            and job.get('grants') == approval._grants(people, names)
                            and approval._members(app.desk, people, ex['owner'], ex['reviewers']) == ex['reviewers'])
    record = db.execute('SELECT doc FROM inc_vulns WHERE scope=? AND id=?', (scope, vid)).fetchone()
    if not record:
        return data
    doc = json.loads(record[0])
    if not _bound(doc, ctx):
        denied()
    _require(doc['row']['id'] == vid and all(r.get('scope', scope) == scope
             and r.get('tenant', ctx['tenant']) == ctx['tenant'] and vuln_store._key(scope, r, False) == vid
             for r in (doc['row'], doc['input'])))
    # Mirror the source used for approval, without Exceptions.dashboard/_sync (both can write).
    active_ex = ex if ex['state'] == 'active' else None
    item = app.vulns.items(scope, [exceptions._source(doc, active_ex)])[0]
    basis = exceptions._basis(db, scope, doc, item)
    order = exceptions._order(db, scope, vid)
    if order:
        _require(_bound(order, ctx) and order['owner'] == ctx['actor'] and order['vid'] == vid and _key(order['id']))
    data.update(finding=doc, order=order, basis=basis, priority=item['risk']['priority'])
    if ex['kind'] == 'extension' and order:
        data['assignment'] = journey._tasks(app, db, ctx, order['id']).get(order['job'])
    return data


def _prior_reports(db, ctx, order, stamp):
    """Only the selected finding. A different timestamp cannot turn an old report number into a new one."""
    scope, vid, key = ctx['scope'], order['vid'], order['id']
    refs = [recurrence._conclusion(order['baseline'])[1]]
    rows = db.execute("""SELECT id,doc FROM inc_repair_orders WHERE scope=? AND vid=? AND rowid<(
        SELECT rowid FROM inc_repair_orders WHERE scope=? AND id=?) ORDER BY rowid""", (scope, vid, scope, key))
    for oid, raw in rows:
        previous = json.loads(raw)
        _require(_bound(previous, ctx) and previous['owner'] == ctx['actor']
                 and (oid, vid) == (previous['id'], previous['vid']))
        for event in previous['history']:
            if event['action'] == 'verify':
                refs.append(event['verification']['evidence']['reference'])
    observations = []
    for oid, raw in db.execute("""SELECT order_id,doc FROM inc_recurrences WHERE scope=? AND vid=?
            AND ((order_id<>? AND stamp<=?) OR (order_id=? AND stamp<?)) ORDER BY rowid""",
            (scope, vid, key, order['created'], key, stamp)):
        item = json.loads(raw)
        _require(_bound(item, ctx) and item['owner'] == ctx['actor'] and item['vid'] == vid)
        ref = recurrence._conclusion(item)[1]
        # A later, invalid reimport of a retest does not retroactively invalidate the retest itself.
        if oid == key:
            observations.append(ref)
        else:
            refs.append(ref)
    return ([r.strip().casefold() for r in refs if _present(r)],
            [r.strip().casefold() for r in observations if _present(r)])


def _read(app, db, ctx, selection):
    if 'exception_id' in selection:
        data = _exception(app, db, ctx, selection['exception_id'])
        subject = data['exception']
    else:
        data = journey._read(app, db, ctx, selection)
        subject = data['order']
        stamp = data.get('follow', {}).get('observed', 0)
        data['used'], data['observations'] = _prior_reports(db, ctx, subject, stamp)
    # An embedded copy of a finding is insufficient without the source import record.
    before = db.execute("""SELECT id,at FROM inc_vuln_history WHERE scope=? AND vid=? AND actor=?
        AND action='import' AND at<=? ORDER BY rowid DESC LIMIT 1""",
        (ctx['scope'], subject['vid'], ctx['actor'], subject['created'])).fetchone()
    data['import'] = before
    return data


def _check(state, reason, path=''):
    return dict(state=state, reason=reason, path=path)


def _report(data, subject):
    doc = data.get('finding')
    path = 'vulns/detail/' + subject['vid'] if doc else ''
    if not doc or not data['import'] or not _seconds(data['import'][1]):
        return _check('missing', '缺少指定漏洞的原始台账或申请前的导入记录。', path)
    row = doc['row']
    base = subject.get('baseline', row)
    if not all(_present(base.get(k)) for k in ('component', 'version', 'source', 'cve')) or not _stable(base['asset_id']):
        return _check('missing', '缺少稳定资产标识、组件、版本、漏洞编号或报告来源。', path)
    if (doc.get('conflicting') or doc.get('conflict') or doc.get('needs_review')
            or not _rev(row['rev']) or not _rev(base['rev']) or row['id'] != subject['vid']
            or any(row[k] != base[k] for k in ('asset_id', 'component', 'cve', 'source'))):
        return _check('conflict', '资产身份、报告来源或漏洞版本记录冲突，请复查原件。', path)
    if 'baseline' in subject:
        if (base['id'] != subject['vid'] or base['confirmed'] is not True or base['status'] not in ('open','reviewing')
                or repairs._basis(base) != subject['basis'] or not 0 < _seconds(base['last_seen']) <= subject['created']):
            return _check('conflict', '工单基线与原报告的摘要、确认状态或观测时间不一致。', path)
        if subject['stale'] or (subject['state'] not in repairs.ENDED and repairs.Repairs._changed(subject, doc)):
            return _check('expired', '分派所依据的报告已更新，需按新报告复核。', path)
    elif (data['basis'] != subject['basis'] or data['priority'] != subject['priority']
          or any(subject[k] != row[k] for k in ('asset_id','component','cve','source','ip','version'))):
        return _check('expired', '报告、风险等级或关联依据已更新，旧申请不能沿用。', path)
    return _check('ok', '导入记录与稳定资产、漏洞编号、组件及报告基线相符。', path)


def _investigation(data, native):
    checks = {}
    for step, kinds in zip(native['steps'][:3], ((), WORK, SIGN)):
        key = step['key']
        tasks = [e for e in data['jobs'].values() if e['job']['kind'] in kinds]
        path = step['links'][0]['path'] if step['links'] else step['path']
        if any(not e['allowed'] for e in tasks):
            checks[key] = _check('denied', '当前核查人或审批人已无相应资格，不能沿用原意见。', path)
        elif step['state'] == 'ok':
            checks[key] = _check('ok', step['reason'], path)
        elif kinds and (not tasks or any(e['job']['status'] in ('working','review','queued') for e in tasks)):
            checks[key] = _check('missing', '尚无可核实的本轮任务、意见或完整会签。', path)
        elif any(e['job'].get('expired') for e in tasks):
            checks[key] = _check('expired', '任务已过期，需重新核查。', path)
        else:
            checks[key] = _check('conflict', step['reason'], path)
    return checks


def _assignment(data, native, incident, at):
    order = data['order']
    entry = data['repairs'].get(order['job'])
    path = 'repairs/detail/' + order['id']
    if data.get('later'):
        return _check('expired', '同一漏洞已有后续工单，请核对最新一轮。', 'repairs/detail/' + data['later'])
    if not entry or not order['history']:
        return _check('missing', '缺少本轮协作任务或工单历史。', path)
    if not entry['allowed']:
        return _check('denied', '发起人或办理人的当前资格不足。', path)
    job = entry['job']
    if (order['state'] not in ('assigned','closed', *repairs.RECEIVED) or not journey._history(order, job, at)
            or job.get('repair') is not True or job['status'] not in ('working','submitted')
            or job['trial'] != data['demo'] or job['assignee'] != order['assignee'] or job['due'] != order['due']
            or any(e['action'] in ('invalidate','cancel') for e in entry['events'])):
        return _check('conflict', '工单已撤销，或轮次、期限、办理人与协作任务不符。', path)
    if incident and native['state'] != 'ok':
        return _check('conflict', native['reason'], path)
    return _check('ok', native['reason'] if incident else '原工单、本轮协作任务、分派人和截止时间一致。', path)


def _verification(data, valid, path):
    order = data['order']
    proof = order.get('verification')
    if not proof:
        return _check('missing', '缺少本轮独立复测，回执无法代替报告。', path)
    test = proof['evidence']
    if not _present(test['reference']) or not _seconds(test['observed_at']):
        return _check('missing', '缺少可追溯的复测编号或实际观测时间。', path)
    ref = test['reference'].strip().casefold()
    old = [e['verification']['evidence'] for e in order['history']
           if e['action'] == 'verify' and e['round'] != order['round']]
    if (ref in data['used'] or test['observed_at'] <= order['performed']
            or any(r['reference'].strip().casefold() == ref or r['observed_at'] == test['observed_at'] for r in old)):
        return _check('expired', '复测早于本轮处置完成，或沿用了旧工单、旧轮次的报告。', path)
    if not valid:
        return _check('conflict', '复测与回执、报告摘要、修复版本或原件结论不符，请复查本轮证据。', path)
    return _check('ok', '重新比对复测原件、版本和摘要，观测晚于本轮处置，报告编号未复用。', path)


def _observation(data, native, order_path):
    item = data.get('follow')
    order = data['order']
    if data.get('later'):
        return _check('expired', '已有后续工单，原工单的观测只作历史参考。', order_path)
    if not item or not _seconds(item['observed']):
        return _check('missing', '未取得关闭后的可靠观测，不能据此认定风险消除。', order_path)
    path = 'recurrences/detail/' + item['id']
    reference = recurrence._conclusion(item)[1].strip().casefold()
    used = data['used'] + data['observations'] + [e['verification']['evidence']['reference'].strip().casefold()
                          for e in order['history'] if e['action'] == 'verify']
    if (item['observed'] <= order['closed'] or item['state'] in ('historical','stale')
            or reference and reference in used):
        return _check('expired', '观测已过时或沿用既有报告编号，需另取关闭后的新报告。', path)
    if item['state'] == 'suspected':
        return _check('missing', '疑似复发，尚缺人工复核结论。', path)
    if (native['outcome'] == 'unknown' or native['outcome'] == 'clear' and
            recurrence._finding_key(data['finding']['row']) != item['finding_basis']):
        return _check('conflict', '最新报告与关闭基线、观测或人工复核不能相互印证。', path)
    return _check('ok', native['steps'][-1]['reason'], path)


def _repair(data, ctx, mode, scenario, at):
    # Journey checks the same native receipt, verification, human close and observation.
    # Its "blocked" means a local check succeeded but an earlier node failed. Only the
    # current rule decides which upstream nodes apply, never the request payload.
    native = journey._assess(data, ctx, mode, at)
    incident = scenario == 'incident'
    checks = _investigation(data, native) if incident else {}
    order = data['order']
    checks['report'] = _report(data, order)
    assignment, receipt, verify, close, _ = native['steps'][3:]
    checks['order'] = _assignment(data, assignment, incident, at)
    entry = data['repairs'].get(order['job'])
    path = 'repairs/detail/' + order['id']
    if entry and not entry['allowed']:
        checks['receipt'] = _check('denied', '无有效办理资格，不能采信回执。', path)
    elif not entry or not order.get('receipt') or not any(e['action']=='submit' for e in entry['events']):
        checks['receipt'] = _check('missing', receipt['reason'], receipt['path'])
    else:
        checks['receipt'] = _check('conflict' if receipt['state']=='gap' else 'ok', receipt['reason'], receipt['path'])
    checks['verify'] = _verification(data, verify['state'] != 'gap', path)
    checks['close'] = _check('ok' if close['state'] != 'gap' else 'missing' if not order['closed'] else 'conflict',
                             close['reason'], path)
    checks['follow'] = _observation(data, native, path)
    return checks, native['timeline'], native['outcome']


def _votes(data, at, path):
    ex, entry = data['exception'], data['entry']
    if not entry:
        return _check('missing', '未找到该申请的协作审批任务。', path)
    job = entry['job']
    path = 'desk/task/' + job['id']
    if not data['eligible']:
        return _check('denied', '发起人或审批人资格已撤销或授权版本已变，原票不可沿用。', path)
    if job['status'] == 'review' or not any(e['action'] in ('approve','reject') for e in entry['events']):
        return _check('missing', '尚缺本次申请的审批票或审批记录。', path)
    if not data.get('finding'):
        return _check('missing', '缺少审批所依据的原始报告。', path)
    summary = job.get('exception') or {}
    team = data['team']
    votes = [e for e in entry['events'] if e['action'] == 'approve']
    minimum = 2 if team and ex['priority'] == 'P1' else 1
    reviewers = ex['reviewers']
    if (job['status'] != 'approved' or job['kind'] not in SIGN or job['trial'] != data['demo']
            or job['reviewers'] != reviewers or job['priority'] != ex['priority'] or job['round'] != 1
            or job['due'] != ex['until'] or job['independent'] != team or job['shared'] != team
            or not minimum <= job['quorum'] == len(reviewers) == len(set(reviewers))
            or not ex['created'] <= job['created'] <= job['ended'] <= at or job['ended'] >= ex['until']
            or any(summary.get(k) != ex[k] for k in ('kind','reason','controls','reference','review_at','until'))
            or job['binding'] != approval._binding(ex, data['finding'], summary)
            or not journey._votes(entry) or any(v['at'] >= ex['until'] or v['round'] != 1 for v in votes)
            or any(e['action'] in ('cancel','invalidate','expire','reject') for e in entry['events'])):
        return _check('conflict', '审批被驳回、已撤销，或申请摘要、时限、人员和票数不一致。', path)
    if ex['state'] == 'active':
        if not ex['history']:
            return _check('missing', '缺少生效时的审批意见记录。', path)
        last = ex['history'][-1]
        if (last['action'] != 'approve' or last['at'] != ex['decided'] or ex['decided'] != job['ended']
                or (last['actor'], last['note']) != (votes[-1]['actor'], votes[-1]['note'])):
            return _check('conflict', '审批记录与生效所依据的最终意见不一致。', path)
    return _check('ok', '已逐票核对独立审批资格、意见和申请摘要。' if team else 'Local 本人复核意见与申请摘要一致。', path)


def _grant(data, at, path):
    ex = data['exception']
    if ex['state'] in ('expired','superseded') or at >= ex['until']:
        return _check('expired', '期限已过或已被续期申请替代。原审批仅作历史依据。', path)
    if ex['state'] == 'pending':
        return _check('missing', '申请尚未生效。审批任务本身不能替代台账生效记录。', path)
    if ex['state'] != 'active':
        return _check('conflict', '申请已撤销、失效或被驳回，不能视为有效授权。', path)
    if at >= ex['review_at']:
        return _check('expired', '已到约定复核时间，请重新核对控制措施与责任人。未更改例外状态。', path)
    if not data.get('finding'):
        return _check('missing', '缺少生效范围所对应的漏洞记录。', path)
    order = data.get('order')
    if ex['kind'] == 'extension':
        entry = data.get('assignment')
        if not order or not entry:
            return _check('missing', '缺少延期所指的未结工单或本轮协作任务。', path)
        if not entry['allowed']:
            return _check('denied', '延期所指工单的办理资格已变化。', path)
        if (entry['job']['due'] != ex['until'] or entry['job']['assignee'] != order['assignee']
                or order['original_due'] != ex['original_due'] or not ex['prior_due'] < ex['until']
                or not any(e['action']=='extension' and e['exception_id']==ex['id'] and e['due']==ex['until']
                           and e['prior_due']==ex['prior_due'] for e in order['history'])):
            return _check('conflict', '工单、协作任务与延期记录的期限不一致。', path)
    if (not ex['created'] <= ex['decided'] <= ex['activated'] <= at or ex['rev'] != 2
            or not exceptions._valid(ex, data['finding'], order, ex, data['basis'])):
        return _check('conflict', '生效时点、台账状态或适用对象与授权范围不符。', path)
    return _check('ok', approval.KINDS[ex['kind']] + '在约定复核期内，适用范围及台账状态一致。', path)


def _risk(data, at):
    ex = data['exception']
    path = 'exceptions/detail/' + ex['id']
    history = ex['history']
    evidence = 'reference' if ex['kind']=='false_positive' else 'controls'
    if not history or not all(_present(ex.get(k)) for k in ('responsible', 'reason', evidence)):
        materials = _check('missing', '缺少申请记录、责任人、理由、补偿措施或误报依据。', path)
    elif (not _rev(ex['rev']) or len(history) != ex['rev'] or history[0]['actor'] != ex['owner']
          or history[0]['at'] != ex['created'] or history[0]['action'] != ('renew' if ex['renew_of'] else 'apply')
          or not 0 < _seconds(ex['created']) <= at
          or not ex['created'] < _seconds(ex['review_at']) < _seconds(ex['until']) <= ex['created']+exceptions.MAX_TERM):
        materials = _check('conflict', '申请历史、版本或复核期限不一致。', path)
    else:
        materials = _check('ok', '已核对业务责任人、理由、复核期限和' + ('误报依据。' if evidence=='reference' else '补偿措施。'), path)
    checks = dict(report=_report(data, ex), materials=materials, votes=_votes(data, at, path), grant=_grant(data, at, path))
    names = {'apply':'提交申请','renew':'申请续期','approve':'审批同意','reject':'审批驳回','revoked':'撤销',
             'expired':'到期','invalidated':'依据失效','superseded':'续期替代'}
    timeline = [dict(at=e['at'], title=names[e['action']], path=path) for e in history
                if e['action'] in names and 0 < _seconds(e['at']) <= at]
    if 0 < _seconds(ex.get('activated')) <= at:
        timeline.append(dict(at=ex['activated'], title='例外生效', path=path))
    return checks, timeline, 'exception'


def _exercise(name, at):
    # Reuse Journey's offline replay. All synthetic objects are local variables; no ledger is opened.
    data = journey._scenario(at, False)
    order = data['order']
    base = order['baseline']
    start = order['created']
    data.update(used=[], observations=[], demo=True)
    data['import'] = ('demo', start-60)
    if name == 'recurrence':
        return data
    for key in ('run','jobs','case_id','snapshot','target','input_signature'):
        del data[key]
    if name in ('accepted', 'expired'):
        day = 86400
        until = start + (1200 if name=='expired' else 3*day)
        owner = order['owner']
        summary = dict(kind='accept', until=until, review_at=until-600, reason='模拟变更窗口',
                       controls='合成隔离与监测', reference='')
        doc = dict(row=dict(base, status='accepted'), manual={'status':'accepted'}, input=data['finding']['input'],
                   exception_id='grant')
        basis = fingerprint([base, doc['input']])
        ex = dict(summary, id='grant', owner=owner, vid=order['vid'], created=start, decided=start+30, activated=start+40,
                  reviewers=[owner], responsible='演练组', priority='P2', original_status='open', renew_of='',
                  state='active', job='sign', rev=2, basis=basis, history=[
                      dict(action='apply', at=start, actor=owner), dict(action='approve', at=start+30, actor=owner, note='合成同意')])
        ex.update({k: base[k] for k in ('asset_id','component','cve','version','source','ip')})
        job = dict(id='sign', kind='approve', trial=True, status='approved', round=1, votes=[owner], quorum=1,
                   reviewers=[owner], independent=False, shared=False, priority='P2', due=until, created=start,
                   ended=ex['decided'], exception=summary, binding=approval._binding(ex, doc, summary))
        entry = dict(job=job, events=[dict(ex['history'][-1], round=1)])
        return {'exception':ex, 'finding':doc, 'entry':entry, 'eligible':True, 'demo':True, 'basis':basis,
                'priority':ex['priority'], 'team':False, 'import':data['import']}
    if name == 'unobserved':
        del data['follow']
        data['finding']['row'] = dict(base, status='resolved')
        return data
    item = data['follow']
    ref = order['verification']['evidence']['reference'] if name=='old' else 'DEMO-NEW'
    raw = dict(data['finding']['input'], version=base['fixed_version'], confirmed=False,
               evidence=json.dumps(dict(result='clear', reference=ref)))
    row = dict(data['finding']['row'], version=raw['version'], confirmed=False, status='resolved')
    doc = data['finding'] = dict(input=raw, row=row)
    state, reason = recurrence._classify(order, raw, doc, item['observed'], at)
    item.update(state=state, rev=0, history=[], evidence=raw['evidence'], version=raw['version'],
                report_basis=recurrence._report_key(raw), finding_basis=recurrence._finding_key(row))
    recurrence._event(item, item['observed']+60, order['owner'], 'observe', reason)
    return data


def _assess(data, ctx, selection, scenario, at):
    mode = selection.get('sample', 'records')
    if scenario == 'exception':
        checks, timeline, outcome = _risk(data, at)
    else:
        checks, timeline, outcome = _repair(data, ctx, mode, scenario, at)
    if data['import'] and 0 < _seconds(data['import'][1]) <= at:
        timeline.append(dict(at=data['import'][1], title='导入漏洞报告', path=checks['report']['path']))
    required = RULES[scenario]['required']
    _require(set(checks) == set(required))
    steps = []
    for key, title in TITLES.items():
        if key in required:
            step = checks[key]
        else:
            why = ('当前场景无需调查剧本与协作审批。' if key in INVESTIGATION else
                   '风险例外单独核对授权，不能作为整改凭证。' if key in REPAIR else '本场景核对整改过程，无需申请例外。')
            step = _check('na', why)
        steps.append(dict(step, key=key, title=title))
    complete = all(checks[k]['state'] == 'ok' for k in required)
    if mode != 'records':
        for entry in steps + timeline:
            entry['path'] = ''
    result = dict(scenario=scenario, selection=selection, mode=mode, complete=complete,
                  outcome=outcome if complete else 'unknown', steps=steps,
                  timeline=sorted(timeline, key=lambda e: e['at']))
    if scenario == 'exception':
        ex = data['exception']
        result.update(kind=approval.KINDS[ex['kind']], review_at=ex['review_at'], until=ex['until'], revision=ex['rev'])
    else:
        result.update(round=data['order']['round'], revision=data['order']['rev'])
    result['basis'] = fingerprint([ctx['access'], selection, data, result])
    return result


class Policies:
    def __init__(self, app):
        self.app = app

    def dashboard(self):
        return self._request(None)

    def dispatch(self, action, body):
        if action != 'query':
            raise AppError('场景验收仅支持只读核对。', 404)
        fields = {'scope','actor','access','version','scenario','selection'}
        if (not isinstance(body, dict) or set(body) not in (fields, fields | {'basis'})
                or not isinstance(body['scenario'], str) or body['scenario'] not in RULES
                or not isinstance(body['selection'], dict) or 'basis' in body and
                (not isinstance(body['basis'], str) or not re.fullmatch('[a-f0-9]{64}', body['basis']))):
            raise AppError('请按当前规则选择对象，不可更改核对项。')
        selection, scene = body['selection'], body['scenario']
        if set(selection) == {'sample'}:
            if not isinstance(selection['sample'], str) or SAMPLES.get(selection['sample']) != scene:
                raise AppError('请选择对应场景的合成演练。')
        elif set(selection) != set(RULES[scene]['fields']) or not all(_key(v) for v in selection.values()):
            raise AppError('请完整填写本场景所需的 32 位原始编号。')
        return self._request(body)

    def _request(self, body):
        app = self.app
        scope, storage, team = app.intel.scope(), app.storage, app.desk.team
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对工作区来源。', 409)
        ctx = _context(app, scope)
        if body:
            app.intel.check_scope(body)
            if body['version'] != VERSION:
                raise AppError(_CHANGED, 409)
            if body['actor'] != ctx['actor'] or body['access'] != ctx['access']:
                denied()
        at = now()
        selection = body['selection'] if body else {}
        try:
            if 'sample' in selection:
                data = _exercise(selection['sample'], at)
            else:
                with app.desk.connect() as db:
                    if hasattr(db, 'tenant') and (db.account != ctx['actor'] or db.tenant != ctx['tenant']):
                        denied()
                    if not body:
                        result = dict(recent=_recent(db, ctx), rules=RULES, titles=TITLES, effective=EFFECTIVE)
                    else:
                        data = _read(app, db, ctx, selection)
                        # The PostgreSQL adapter uses READ COMMITTED. Validate the full selection twice.
                        if hasattr(db, 'tenant') and data != _read(app, db, ctx, selection):
                            raise AppError(_CHANGED, 409)
                        data['demo'] = ctx['demo']
            if body:
                result = _assess(data, ctx, selection, body['scenario'], at)
                result['comparison'] = ('initial' if 'basis' not in body else
                                        'same' if body['basis'] == result['basis'] else 'changed')
        except AppError:
            raise
        except (KeyError, ValueError, TypeError, AttributeError, IndexError, RecursionError, zlib.error):
            raise AppError('原始记录格式或依据冲突，请核对台账。', 409) from None
        except Exception:
            raise AppError('暂时无法读取核对依据，请重试。', 503) from None
        if storage is not app.storage or team is not app.desk.team or ctx != _context(app, scope):
            denied()
        return dict(ctx, now=at, **result)
