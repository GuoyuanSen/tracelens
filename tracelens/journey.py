"""Read-only operational acceptance. Never reconcile a ledger or execute a workflow here."""
import json
import re
import zlib

from . import recurrence, repair_verify, repairs, vuln_store
from .demo import DEMO_SOURCE, DemoClient
from .desk import HUMAN, SIGN, WORK, denied, now, scope_key
from .hub import _viewer
from .intelligence import OFFLINE
from .investigation import analyze, normalized
from .repair_verify import _present, _seconds
from .stixio import fingerprint
from .tdp import AppError, validate_url
from .triage import project
from .vuln_links import _selector
from .vulns import sample


_KEYS = ('case_id', 'run_id', 'order_id', 'recurrence_id')
_STEPS = {
    'case': '调查与原始证据', 'work': '协作核查', 'approval': '调查审批', 'order': '整改分派',
    'receipt': '本轮回执', 'verify': '独立复测', 'close': '人工关闭', 'follow': '复发追踪',
}
_STATES = {'ok': '已核对', 'gap': '有缺口', 'blocked': '待串联'}
_ID = re.compile('[0-9a-f]{32}')
_CHANGED = '原始记录或权限已变化，请刷新并重新核对。'


def _key(value):
    return isinstance(value, str) and bool(_ID.fullmatch(value))


def _rev(value):
    return type(value) is int and value > 0


def _require(condition):
    if not condition:
        raise AppError('记录缺失或关联不一致，请核对当前工作区中的原始编号。', 409)


def _context(app, scope):
    # Same storage, org, account, role revision and live roster checks as Hub.
    viewer = _viewer(app, scope)
    team = app.desk.team
    export = not team or (team.identity.permits(viewer.actor, 'export')
                          and 'auditor' not in app.desk.info()['roles'])
    return dict(scope=scope, actor=viewer.actor, tenant=viewer.tenant, team=bool(team),
                demo=scope == DEMO_SOURCE, can_export=export, access=fingerprint([scope, viewer, export]))


def _bound(doc, ctx):
    return (doc.get('scope', ctx['scope']) == ctx['scope'] and doc.get('tenant', ctx['tenant']) == ctx['tenant']
            and doc.get('owner', ctx['actor']) == ctx['actor'])


def _recent(db, ctx):
    # Project just the picker fields. No targets, names, task text or evidence payloads.
    def field(column, name):
        if hasattr(db, 'tenant'):
            return f"({column}::jsonb ->> '{name}')"
        return f"json_extract({column},'$.{name}')"

    def bound(column):
        return f"""coalesce({field(column,'tenant')},?)=? AND coalesce({field(column,'scope')},?)=?
                   AND coalesce({field(column,'owner')},?)=?"""

    scope, tenant, actor = ctx['scope'], ctx['tenant'], ctx['actor']
    params = (scope, tenant, tenant, scope, scope, actor, actor)
    cases = db.execute(f"""SELECT id,updated_at FROM cases WHERE {field('document','source')}=?
                           AND {field('document','id')}=id AND {bound('document')}
                           ORDER BY updated_at DESC,rowid DESC LIMIT 20""", params)
    runs = db.execute(f"""SELECT p.id,p.at,c.cid FROM playbook_runs p JOIN collaborations c
                          ON c.scope=p.scope AND c.id=p.id JOIN cases a ON a.id=c.cid
                          WHERE p.scope=? AND {bound('c.doc')} AND {field('c.doc','id')}=p.id
                          AND {field('c.doc','case_id')}=c.cid AND {field('a.document','source')}=c.scope
                          AND {bound('a.document')} ORDER BY p.at DESC,p.rowid DESC LIMIT 20""",
                      (*params, *params[1:]))
    orders = db.execute(f"""SELECT id,{field('doc','created')} FROM inc_repair_orders
                           WHERE scope=? AND {bound('doc')} AND {field('doc','id')}=id
                           AND {field('doc','owner')}=? ORDER BY rowid DESC LIMIT 20""", (*params, actor))
    return dict(case_id=[dict(id=k, at=t) for k, t in cases if _key(k) and _seconds(t)],
                run_id=[dict(id=k, at=t, case_id=c) for k, t, c in runs if _key(k) and _key(c) and _seconds(t)],
                order_id=[dict(id=k, at=int(t)) for k, t in orders if _key(k) and _seconds(int(t))])


def _one(db, query, params):
    row = db.execute(query, params).fetchone()
    if not row:
        raise AppError('当前工作区未找到可读取的记录，请核对来源与编号。', 404)
    return row


def _tasks(app, db, ctx, run_id):
    desk = app.desk
    scope, actor = ctx['scope'], ctx['actor']
    people = desk.directory(db, repairs=True)
    jobs = {}
    records = db.execute("""SELECT id,node,status,due,doc FROM desk.jobs
                            WHERE scope=? AND owner=? AND run=? ORDER BY rowid LIMIT 102""",
                         (scope_key(scope), actor, run_id))
    for key, node, status, due, raw in records:
        j = json.loads(raw)
        _require(len(jobs) <= repairs.MAX_STEPS and _key(key) and _bound(j, ctx)
                 and (j['id'], j['node'], j['status'], j['due'], j['owner'], j['run'])
                 == (key, node, status, due, actor, run_id) and _rev(j['rev']) and desk.visible(people, j))
        events = desk.records(db, scope, key)
        _require(all(e['job'] == key and _bound(e, ctx) for e in events))
        role = 'reviewer' if j['kind'] in SIGN else 'analyst'
        members = j['reviewers'] if role == 'reviewer' else [j['assignee']]
        allowed = (desk.repair_member(people, actor) and (not j['shared'] or desk.lead(people, actor))
                   and all(desk.repair_member(people, u) and desk.eligible(people, j, u, role) for u in members))
        jobs[key] = dict(job=j, events=events, allowed=allowed,
                         grants={u: people.get(u) for u in members})
    return jobs


def _cache(blob):
    # Read only a bounded checkpoint. The stored signature covers the exact input analysis.
    decoder = zlib.decompressobj()
    raw = decoder.decompress(blob, 16 * 1024 * 1024)
    _require(decoder.eof and not decoder.unused_data)
    return json.loads(raw)


def _read(app, db, ctx, ids):
    scope = ctx['scope']
    case_id, run_id, order_id, follow_id = (ids.get(k) for k in _KEYS)
    data = {}
    if run_id:
        cid, sid, raw, book, version, blob = _one(db, """SELECT c.cid,c.sid,c.doc,p.book,p.version,p.cache
            FROM collaborations c JOIN playbook_runs p ON p.id=c.id AND p.scope=c.scope
            WHERE c.scope=? AND c.id=?""", (scope, run_id))
        run = json.loads(raw)
        _require(_key(cid) and _key(sid) and (not case_id or case_id == cid) and _bound(run, ctx)
                 and run['playbook'] is True and run['dry'] is False and _rev(version)
                 and (run['id'], run['case_id'], run['snapshot_id'], run['book_id'], run['book_version'])
                 == (run_id, cid, sid, book, version))
        case_id = cid
        cache = _cache(blob)
        context = cache['context']
        _require((context['scope'], context['cid'], context['sid'], context['dry']) == (scope, cid, sid, False))
        data.update(run=run, input_signature=cache.get('input_signature'), jobs=_tasks(app, db, ctx, run_id))
    if case_id:
        raw, = _one(db, 'SELECT document FROM cases WHERE id=?', (case_id,))
        case = json.loads(raw)
        if case['id'] != case_id or case['source'] != scope or not _bound(case, ctx):
            denied()
        snaps = case['snapshots']
        if run_id:
            snaps = [s for s in snaps if s['id'] == sid]
            _require(len(snaps) == 1)
        _require(snaps and _key(snaps[-1]['id']) and _bound(snaps[-1], ctx))
        data.update(case_id=case_id, snapshot=snaps[-1], target=case['ip'], updated=case['updated_at'])
    if follow_id:
        parent, raw = _one(db, 'SELECT order_id,doc FROM inc_recurrences WHERE scope=? AND id=?', (scope, follow_id))
        item = json.loads(raw)
        _require(_key(parent) and item['owner'] == ctx['actor'] and _bound(item, ctx)
                 and (not order_id or order_id == parent))
        order_id = parent
    if order_id:
        vid, job, active, raw = _one(db, 'SELECT vid,job,active,doc FROM inc_repair_orders WHERE scope=? AND id=?',
                                      (scope, order_id))
        order = json.loads(raw)
        if order['owner'] != ctx['actor'] or not _bound(order, ctx):
            denied()
        _require(_key(vid) and _key(job) and (order['id'], order['vid'], order['job']) == (order_id, vid, job)
                 and active == (None if order['state'] in repairs.ENDED else 1)
                 and (scope == DEMO_SOURCE or not order.get('synthetic_history')))
        data.update(order=order, repairs=_tasks(app, db, ctx, order_id))
        record = db.execute('SELECT doc FROM inc_vulns WHERE scope=? AND id=?', (scope, vid)).fetchone()
        if record:
            doc = json.loads(record[0])
            _require(_bound(doc, ctx) and all(r.get('scope', scope) == scope and r.get('tenant', ctx['tenant'])
                     == ctx['tenant'] and vuln_store._key(scope, r, False) == vid
                     for r in (doc['row'], doc['input'], order['baseline'])))
            data['finding'] = doc
        row = db.execute("""SELECT id,vid,stamp,doc FROM inc_recurrences WHERE scope=? AND order_id=?
                            ORDER BY stamp DESC,rowid DESC LIMIT 1""", (scope, order_id)).fetchone()
        if row:
            key, source, stamp, raw = row
            item = json.loads(raw)
            _require(_key(key) and item['owner'] == ctx['actor'] and _bound(item, ctx) and source == vid
                     and (key, vid, order_id, stamp) == (item['id'], item['vid'], item['order_id'], item['observed']))
            data['follow'] = item
        if follow_id and (not row or row[0] != follow_id):
            raise AppError('该工单已有更新观测，请改用工单编号核对最新报告。', 409)
        # An older closure must not certify a new round of remediation.
        later = db.execute("""SELECT id,doc FROM inc_repair_orders WHERE scope=? AND vid=? AND rowid>(
            SELECT rowid FROM inc_repair_orders WHERE scope=? AND id=?) ORDER BY rowid DESC LIMIT 1""",
                           (scope, vid, scope, order_id)).fetchone()
        if later:
            next_order = json.loads(later[1])
            _require(_key(later[0]) and next_order['owner'] == ctx['actor'] and _bound(next_order, ctx)
                     and next_order['id'] == later[0] and next_order['vid'] == vid)
            data['later'] = later[0]
    return data


def _evidence(data, scope, at):
    snap = data['snapshot']
    a = snap['analysis']
    c = a['coverage']
    events = a['evidence']
    if (a.get('source') != scope or a['ip'] != data['target'] or a.get('target_kind') != 'ip'
            or not 0 < _seconds(snap['created_at']) <= at or a['collected_at'] != snap['created_at']
            or (scope != DEMO_SOURCE and a.get('demo_anchor'))
            or c.get('partial') is not False or c['retained'] != len(events)
            or c['reported_total'] != c['returned'] or c['returned'] != len(events) + c['duplicate_rows']
            or c['discarded'] != 0 or not events):
        return {}
    result = {}
    for index, event in enumerate(events, 1):
        provenance = event.get('provenance') or {}
        raw = event.get('raw')
        ref = 'E%03d' % index
        if (not isinstance(raw, dict) or not raw or event['ref'] != ref
                or provenance.get('source') != scope or provenance.get('sha256') != fingerprint(raw)
                or provenance.get('original_id') != event['id'] or provenance.get('collected_at') != a['collected_at']
                or any(provenance.get(k) != a[k] for k in ('time_from', 'time_to'))
                or not 0 < a['time_from'] <= event['time'] <= a['time_to'] or event['time'] > a['collected_at']
                or (scope != DEMO_SOURCE and raw.get('synthetic'))
                or any(event.get(k) != v for k, v in normalized(raw).items())):
            return {}
        alert = project(event, False)
        if alert['reliable'] and alert['machine'] == a['ip'] and raw.get('device_id') and alert['asset']:
            result[ref] = dict(alert, ref=ref)
    return result


def _decision(run, entry, status, at):
    job = entry['job']
    node = job['node']
    output = run['outputs'].get(node, {})
    detail = output.get('detail', {})
    decision = {k: job[k] for k in ('id','kind','status','round','votes','opinion','writer','refs') if k in job}
    return (entry['allowed'] and job['trial'] is False and job['kind'] in HUMAN
            and not job.get('repair') and not job.get('exception') and 'rollout' not in job
            and all(e['action'] not in ('invalidate','cancel','reject','expire')
                    for e in entry['events'] if e['round'] == job['round'])
            and job['version'] == run['book_version'] and job['status'] == status
            and run['tasks'].get(node, {}).get('type') == job['kind']
            and run['tasks'][node]['status'] == 'finished' and output.get('branch') == 'next'
            and detail.get('decision') == decision and detail.get('history') == entry['events']
            and _rev(job['round']) and run['started_at'] <= job['created'] <= job['ended'] <= at)


def _votes(entry):
    job = entry['job']
    records = [e for e in entry['events'] if e['round'] == job['round'] and e['action'] in ('approve','reject')]
    return (records and all(e['action'] == 'approve' and _present(e['note'])
                            and job['created'] <= e['at'] <= job['ended'] + 1 for e in records)
            and [e['actor'] for e in records] == job['votes'] and _rev(job['quorum'])
            and len(set(job['votes'])) == len(records) == job['quorum']
            and set(job['votes']) <= set(job['reviewers']))


def _submitted(entry, text):
    job = entry['job']
    records = [e for e in entry['events'] if e['action'] == 'submit' and e['round'] == job['round']]
    return (len(records) == 1 and _present(text) and job['opinion'] == records[0]['note'] == text
            and job['writer'] == records[0]['actor'] == job['assignee'] and job['ended'] <= records[0]['at']
            <= job['ended'] + 1 and records[0]['refs'] == job['refs'])


def _approval(data, alerts, at):
    run = data['run']
    snap = data['snapshot']
    a = snap['analysis']
    work = None
    if (not alerts or data['input_signature'] != fingerprint(a) or run['target'] != a['ip']
            or not snap['created_at'] <= run['started_at'] <= at
            or any(run[k] != a[k] for k in ('time_from', 'time_to'))):
        return work, None, []
    linked = {}
    for key, row in run['evidence'].items():
        event = alerts.get(row.get('ref'))
        if (event and row['provider'] == 'tdp' and row['case_id'] == data['case_id']
                and row['snapshot_id'] == snap['id'] and row['time'] == event['at']
                and row['src_ip'] == event['src'] and row['dest_ip'] == event['dst']):
            linked[key] = event
    jobs = list(data['jobs'].values())
    approvals = [e for e in jobs if e['job']['kind'] in SIGN]
    required = {k for k, task in run['tasks'].items() if task['type'] in SIGN and task['status'] != 'skipped'}
    valid = (approvals and {e['job']['node'] for e in approvals} == required
             and run['status'] == 'finished' and run['started_at'] <= run['ended_at'] <= at
             and all(_decision(run, e, 'approved', run['ended_at']) and _votes(e) for e in approvals))
    for entry in jobs:
        j = entry['job']
        if (j['kind'] not in WORK or not _decision(run, entry, 'submitted', at)
                or not _submitted(entry, j['opinion'])):
            continue
        refs = {e['ref'] for e in j['evidence'] if e['source'] == 'tdp' and e['ref'] in linked
                and e.get('time') == linked[e['ref']]['at']}.intersection(j['refs'])
        if not refs:
            continue
        work = j
        decision = run['outputs'][j['node']]['detail']['decision']
        for approval in approvals if valid else []:
            signer = approval['job']
            shared = [linked[e['ref']] for e in signer['evidence'] if e['ref'] in refs
                      and e['source'] == 'tdp' and e.get('time') == linked[e['ref']]['at']]
            if decision in signer['prior'] and shared and j['ended'] <= signer['created']:
                return work, signer, shared
    return work, None, []


def _linked(alerts, base):
    selector, gap = _selector(base)
    if gap:
        return False
    asset, node, ip = selector
    sensors = {(a['sensor'], a['machine']) for a in alerts
               if (a['asset'], a['node']) == (asset, node) and (not ip or ip == a['machine'])}
    return len(sensors) == 1


def _history(order, job, at):
    # A return creates a distinct Desk job. A receipt from another round cannot close this one.
    start = order['created']
    history = order['history']
    if (not _rev(order['round']) or not _rev(order['rev']) or order['rev'] != len(history)
            or not history or history[0]['action'] != 'create' or history[0]['at'] != start
            or history[0]['actor'] != order['owner']):
        return False
    current, task, tasks = 0, '', set()
    for e in history:
        if e['action'] in ('create','return'):
            if (current and e['action'] != 'return') or e['job'] in tasks:
                return False
            current += 1
            tasks.add(e['job'])
            start = e['at']
            task = e['job']
        if (e['round'] != current or e['job'] != task or not 0 < start <= e['at'] <= at
                or e['action'] in ('cancel','stale')):
            return False
    return (current == order['round'] and task == order['job']
            and start <= job['created'] <= at and job['round'] == current)


def _receipt(order, entry, at):
    job = entry['job']
    events = [e for e in order['history'] if e['round'] == order['round'] and e['action'] == 'submit']
    return (entry['allowed'] and job.get('repair') is True and job['status'] == 'submitted'
            and job['round'] == order['round'] and job['due'] == order['due'] and job['assignee'] == order['assignee']
            and _history(order, job, at) and job['created'] <= _seconds(order['performed']) == job['performed'] <= job['ended'] <= at
            and _submitted(entry, order['receipt']) and len(events) == 1 and events[0]['job'] == job['id']
            and events[0]['actor'] == job['writer'] and events[0]['note'] == job['opinion']
            and events[0]['performed'] == job['performed'] and events[0]['at'] == job['ended'])


def _retest(order, at):
    proof = order.get('verification')
    history = order['history']
    checks = [e for e in history if e['action'] == 'verify' and e['round'] == order['round']]
    if not checks or not proof or proof.get('state') != 'verified':
        return False
    event = checks[-1]
    report = proof['evidence']
    submitted = next(e for e in history if e['action'] == 'submit' and e['round'] == order['round'])
    if (history.index(submitted) >= history.index(event) or submitted['at'] > event['at']
            or event['job'] != order['job'] or event['actor'] != order['owner'] or event['verification'] != proof
            or not order['performed'] < event['at'] <= at or any(e['action'] == 'verify'
               and e['round'] != order['round'] and e['verification']['evidence'] == report for e in history)):
        return False
    return proof == repair_verify.verify(order['baseline'], order['performed'], report, event['at'])


def _follow(item, order, doc, at):
    if (not item or not doc or item['order_basis'] != fingerprint(order) or item['closed'] != order['closed']
            or not order['closed'] < _seconds(item['observed']) <= at
            or not _rev(item['rev']) or item['rev'] != len(item['history'])):
        return ''
    source = doc['input']
    row = doc['row']
    if (item['observed'] != source['last_seen'] or recurrence._report_key(source) != item['report_basis']
            or any(item[k] != source[k] for k in ('asset_id','ip','node','cve','component','source','version','evidence'))
            or item['history'][0]['action'] != 'observe' or any(e['actor'] != order['owner']
               or not item['observed'] <= e['at'] <= at for e in item['history'])):
        return ''
    state, _ = recurrence._classify(order, source, doc, item['observed'], at)
    if state == item['state'] == 'clear' and row['status'] == 'resolved' and item['rev'] == 1:
        return 'clear'
    review = item['history'][-1]
    if (state != 'suspected' or item['rev'] != 2 or not _present(review['note'])
            or review['at'] < item['history'][0]['at']):
        return ''
    if (item['state'], review['action'], row['status']) == ('confirmed','confirm','open'):
        row = dict(row, status='resolved')
    elif (item['state'], review['action'], row['status']) != ('dismissed','dismiss','resolved'):
        return ''
    return item['state'] if recurrence._finding_key(row) == item['finding_basis'] else ''


def _scenario(at, missing):
    """In-memory exercise only. Never save simulated votes, receipts or findings to a workspace."""
    end = at - at % 86400
    t = end - 3600
    client = DemoClient(t)
    ip = '192.0.2.10'
    a = analyze(ip, t-86400, t, client.logs(ip, t-86400, t))
    # Use the native projection and proof rules, with a reproducible script of simulated human inputs.
    for event in a['evidence']:
        event['provenance'].update(source=DEMO_SOURCE, collected_at=t)
    a.update(source=DEMO_SOURCE, collected_at=t)
    snap = dict(id='snapshot', analysis=a, created_at=t)
    raw = a['evidence'][0]
    ref = dict(provider='tdp', ref=raw['ref'], case_id='case', snapshot_id=snap['id'],
               time=raw['time'], src_ip=raw['src_ip'], dest_ip=raw['dest_ip'])
    run = dict(id='run', target=ip, time_from=t-86400, time_to=t, started_at=t+60, ended_at=t+300,
               status='finished', book_version=1, evidence={'N001': ref}, outputs={}, tasks={})
    jobs = {}
    for kind, actor, offset in (('assign','分析员',120), ('approve','审批人',240)):
        review = kind == 'approve'
        decision = dict(id=kind, kind=kind, round=1, status='approved' if review else 'submitted',
                        votes=[actor] if review else [])
        if not review:
            decision.update(writer=actor, opinion='合成主机已核对', refs=['N001'])
        event = dict(action='approve' if review else 'submit', actor=actor, at=t+offset, round=1,
                     note=decision.get('opinion','模拟同意'), refs=decision.get('refs', []))
        job = dict(decision, node=kind, trial=False, version=1, created=t+offset-30, ended=t+offset,
                   assignee=actor, reviewers=[actor], quorum=1, prior=[run['outputs']['assign']['detail']['decision']]
                   if review else [], evidence=[dict(ref='N001', source='tdp', time=raw['time'])])
        jobs[kind] = dict(job=job, events=[event], allowed=True)
        run['tasks'][kind] = dict(type=kind, status='finished')
        run['outputs'][kind] = dict(branch='next', detail=dict(history=[event], decision=decision))

    report = json.loads(sample(t)['content'])[0]
    initial = vuln_store._normalize(report, 'report', report['source'])
    vid = vuln_store._key(DEMO_SOURCE, initial, False)
    base = vuln_store._project(dict(input=initial, manual={}), {}, set())
    vuln_store._stamp(vid, base, {}, t)
    owner, writer = '复核人', '办理人'
    order = dict(id='order', vid=vid, baseline=base, basis=repairs._basis(base), owner=owner, assignee=writer,
                 job='task', rev=0, history=[], created=t+420, due=t+3600, round=1, stale=False,
                 performed=t+900, receipt='模拟变更回执', closed=t+2100, state='closed')
    repairs._event(order, order['created'], owner, 'create', '模拟分派')
    repairs._event(order, t+960, writer, 'submit', order['receipt'], performed=order['performed'])
    receipt = dict(job=dict(id='task', repair=True, trial=True, assignee=writer, writer=writer, round=1,
                            status='submitted', created=order['created'], due=order['due'], ended=t+960,
                            opinion=order['receipt'], performed=order['performed'], refs=[]), allowed=True,
                   events=[dict(action='submit', round=1, at=t+960, actor=writer, note=order['receipt'], refs=[])])
    test = dict(asset_id=base['asset_id'], cve=base['cve'], component=base['component'], version=base['fixed_version'],
                observed_at=t+1500, result='clear', source='模拟复测', reference='' if missing else 'DEMO-QA')
    proof = repair_verify.verify(base, order['performed'], test, t+1560)
    order['verification'] = proof
    repairs._event(order, t+1560, owner, 'verify', proof['summary'], verification=proof)
    data = dict(case_id='case', snapshot=snap, target=ip, run=run, jobs=jobs, input_signature=fingerprint(a),
                order=order, repairs={'task': receipt}, finding=dict(row=dict(base, status='reviewing'), input=initial))
    if proof['state'] != 'verified':
        order.update(state=proof['state'], closed=0)
        return data
    repairs._event(order, order['closed'], owner, 'close', '模拟复核通过')
    source = dict(initial, last_seen=t+3000)
    row = dict(base, last_seen=source['last_seen'], status='resolved')
    doc = dict(input=source, row=row)
    state, reason = recurrence._classify(order, source, doc, source['last_seen'], end)
    item = dict(source, id='observation', observed=source['last_seen'], closed=order['closed'], state=state,
                order_basis=fingerprint(order), report_basis=recurrence._report_key(source),
                finding_basis=recurrence._finding_key(row), rev=0, history=[])
    recurrence._event(item, t+3060, owner, 'observe', reason)
    if state == 'suspected':
        recurrence._event(item, t+3300, owner, 'confirm', '模拟确认复发')
        item['state'], row['status'] = 'confirmed', 'open'
    data.update(finding=doc, follow=item)
    return data


def _assess(data, ctx, mode, at):
    simulated = mode != 'records'
    scope = DEMO_SOURCE if simulated else ctx['scope']
    steps, timeline = [], []

    def event(when, title, path):
        if _seconds(when) and when <= at:
            timeline.append(dict(at=when, title=title, path='' if simulated else path))

    def step(key, ok, proof, gap, action, path, links=()):
        state = 'gap' if not ok else 'blocked' if steps and steps[-1]['state'] != 'ok' else 'ok'
        steps.append(dict(key=key, title=_STEPS[key], state=state, reason=proof if ok else gap,
                          next='' if ok else action, path='' if simulated else path,
                          links=[] if simulated else [dict(label=label, path=p) for label, p in links if p]))

    snap, run, order = data.get('snapshot'), data.get('run'), data.get('order')
    doc, item = data.get('finding'), data.get('follow')
    case_path = f"case/{data['case_id']}/timeline/{snap['id']}" if snap else ''
    run_path = 'playbooks/run/' + run['id'] if run else ''
    order_path = 'repairs/detail/' + order['id'] if order else ''
    finding_path = 'vulns/detail/' + order['vid'] if order and doc else ''
    follow_path = 'recurrences/detail/' + item['id'] if item else ''
    alerts = _evidence(data, scope, at) if snap else {}
    if snap:
        event(snap['created_at'], '保存调查快照', case_path)
    if alerts:
        event(min(a['at'] for a in alerts.values()), '最早可核对的主机告警', case_path)
    step('case', alerts, f'原文摘要、采集窗口与来源一致，找到 {len(alerts)} 条有资产和传感器依据的主机告警。',
         '档案缺失，或快照覆盖、主机身份、原文摘要无法核实。', '核对主机调查快照和采集范围',
         case_path or 'cases', [('原始证据', case_path)])
    work, sign, selected = _approval(data, alerts, at) if run else (None, None, [])
    tasks = [entry['job'] for entry in data.get('jobs', {}).values()]

    def task_path(kinds, matched):
        job = matched or next((j for j in tasks if j['kind'] in kinds), None)
        return 'desk/task/' + job['id'] if job else ''

    work_path, sign_path = task_path(WORK, work), task_path(SIGN, sign)
    if run:
        event(run['started_at'], '从调查快照启动剧本', run_path)
    for job in tasks:
        label = {'approved':'审批同意', 'rejected':'审批驳回', 'submitted':'提交协作意见', 'cancelled':'任务撤销'}
        if job['status'] in label:
            event(job.get('ended'), label[job['status']], 'desk/task/' + job['id'])
    references = '、'.join(a['ref'] for a in selected[:5])
    step('work', work, '剧本输入摘要与快照一致，核查意见引用了同一快照的原始记录。',
         '未选取有效剧本执行，或核查人、意见和原始证据引用不匹配。', '核实协作任务及引用的证据',
         work_path or run_path or 'desk', [('核查任务', work_path), ('剧本执行', run_path),
         ('引用 ' + references, case_path if references else '')])
    step('approval', sign, '审批沿用该核查意见及证据，节点结果、会签票数和当前资格一致。',
         '缺少同一剧本的有效审批，或仍在办理、已驳回、已撤销、权限发生变化。', '核对审批记录和会签资格',
         sign_path or run_path or 'desk/review', [('审批任务', sign_path), ('剧本执行', run_path)])

    linked = received = verified = closed = False
    conclusion = receipt_path = ''
    if order:
        base = order['baseline']
        history = order['history']
        job = data['repairs'].get(order['job'])
        receipt_path = 'desk/task/' + order['job'] if job else ''
        if doc and job and history:
            row = doc['row']
            current = job['job']
            linked = (sign and _linked(selected, base) and _linked(list(alerts.values()), base)
                      and run['ended_at'] <= order['created'] <= at and base['id'] == row['id'] == order['vid']
                      and _rev(row['rev']) and _rev(base['rev']) and order['basis'] == repairs._basis(base)
                      and not doc.get('conflicting') and not doc.get('needs_review') and not order['stale']
                      and base['confirmed'] is True and (order['state'] == 'closed'
                      or (order['state'] in ('assigned', *repairs.RECEIVED) and not repairs.Repairs._changed(order, doc)))
                      and _history(order, current, at) and current.get('repair') is True
                      and current['round'] == order['round'] and current['assignee'] == order['assignee']
                      and current['trial'] == (scope == DEMO_SOURCE) and current['due'] == order['due']
                      and current['status'] in ('working','submitted') and job['allowed'])
            received = (order['state'] in (*repairs.RECEIVED, 'closed') and _receipt(order, job, at))
            verified = received and order['state'] in ('verified','closed') and _retest(order, at)
            last = history[-1]
            closed = (verified and order['state'] == 'closed' and last['action'] == 'close'
                      and last['actor'] == order['owner'] and _present(last['note']) and last['job'] == order['job']
                      and last['round'] == order['round'] and order['closed'] == last['at'] <= at
                      and all(e['at'] <= last['at'] for e in history))
            if closed and not data.get('later'):
                conclusion = _follow(item, order, doc, at)
        names = {'create':'发起整改', 'move':'改派办理人', 'return':'退回重办', 'submit':'登记整改回执',
                 'verify':'登记复测', 'close':'人工复核关闭', 'cancel':'工单撤销', 'stale':'报告依据变化',
                 'extension':'获批延期', 'restore_due':'恢复原期限'}
        for e in history:
            if e['action'] in names and _rev(e['round']):
                event(e['at'], f"第 {e['round']} 轮 · " + names[e['action']], order_path)
        if received:
            event(order['performed'], '回执所载完成时间', receipt_path)
        if verified:
            event(order['verification']['evidence']['observed_at'], '复测报告观测', order_path)
    step('order', linked, '人工选取的工单与审批证据指向同一资产及节点，时间、任务及原报告基线一致。',
         '尚未串联审批与工单。需同一稳定资产、节点、传感器和无冲突的报告，且分派不早于剧本结束。',
         '核对原报告、工单基线与当前分派', order_path or 'repairs',
         [('漏洞报告', finding_path), ('整改工单', order_path)])
    receipt_gap = '本轮缺少有效回执，任务与工单不一致或已撤销。'
    if order and order['state'] == 'assigned' and receipt_path:
        receipt_gap = ('协作回执已提交，工单尚未同步。' if job['job']['status'] == 'submitted'
                       else '本轮仍待办理人提交实际完成时间和回执。')
    elif (order and job and _seconds(order.get('performed')) and
          order['performed'] < job['job']['created']):
        receipt_gap = '回执完成时间早于本轮分派，无法证明本轮已办理。请核对实际变更及任务轮次。'
    step('receipt', received, '办理人、完成时间与回执正文已在协作记录和工单本轮历史中交叉核对。',
         receipt_gap, '查看协作回执并返回工单同步',
         receipt_path or order_path or 'desk/mine', [('协作回执', receipt_path), ('工单历史', order_path)])
    verify_gap = '复测仍受影响、缺少报告编号或版本与时间等依据，或本轮回执未通过核对。'
    if received and order['state'] == 'failed':
        verify_gap = '本轮复测仍受影响，请退回重办并重新提交依据。'
    elif received and order['state'] == 'inconclusive':
        verify_gap = '复测依据不足，请补齐来源、报告编号、版本与观测时间。'
    step('verify', verified, '复算通过。资产、组件、漏洞、修复版本及晚于处置的独立报告均匹配。',
         verify_gap, '核对复测原件和本轮证据',
         order_path or 'repairs', [('复测依据', order_path)])
    step('close', closed, '发起人已在本轮复测通过后填写复核意见并关闭工单。',
         '缺少可核实的本轮复测、人工复核意见或关闭时间。', '复查工单关闭记录',
         order_path or 'repairs', [('复核记录', order_path)])
    if item:
        event(item['observed'], '后续报告观测', follow_path)
        if item['state'] in ('confirmed','dismissed'):
            event(item['history'][-1]['at'], '复发人工复核', follow_path)
    outcomes = {'clear':'新报告明确不受影响，版本和报告编号可核对。',
                'confirmed':'已确认复发，漏洞重新打开。需跟进新的整改，风险仍在。',
                'dismissed':'已人工排除本次复发，保留原关闭记录。'}
    gap = ('已有后续工单，请改用最新工单核对。' if data.get('later') else
           '疑似复发，仍需人工决定并核对最新观测。' if item and item['state'] == 'suspected' else
           '没有匹配最新报告与关闭基线的可靠后续结论，不能据此排除复发。')
    step('follow', conclusion, outcomes.get(conclusion, ''), gap, '核对关闭后的最新同源观测',
         'repairs/detail/' + data['later'] if data.get('later') else follow_path or 'recurrences',
         [('复发记录', follow_path), ('最新报告', finding_path)])
    return dict(steps=steps, timeline=sorted(timeline, key=lambda e: e['at']), complete=steps[-1]['state']=='ok',
                outcome=conclusion or 'unknown', follow_up=finding_path if conclusion=='confirmed' and not simulated else '')


def _sheet(result, source, at):
    # Deliberate allowlist. No routes, identifiers, scope strings, people or original free text.
    return dict(title='TraceLens · 运营验收清单', source=source, generated_at=at,
                conclusion=('已确认复发，需跟进新整改' if result['outcome']=='confirmed' else
                            '当前报告未见受影响，继续观察' if result['complete'] and result['outcome']=='clear' else
                            '已人工排除本次复发，继续观察' if result['complete'] and result['outcome']=='dismissed' else
                            '风险待核实，过程证据存在缺口'),
                boundary='仅核对所选记录。完整性不代表风险消除，也不证明报告原件真实。',
                steps=[dict(title=s['title'], status=_STATES[s['state']], reason=s['reason'], next=s['next'])
                       for s in result['steps']],
                timeline=[dict(at=e['at'], title=e['title']) for e in result['timeline']])


class Journey:
    def __init__(self, app):
        self.app = app

    def dashboard(self):
        return self._request('dashboard', {})

    def dispatch(self, action, body):
        if action not in ('query', 'export'):
            raise AppError('未知运营验收操作。', 404)
        fields = {'scope','actor','access','selection'} | ({'basis'} if action == 'export' else set())
        if not isinstance(body, dict) or set(body) != fields or not isinstance(body['selection'], dict):
            raise AppError('请从运营验收页选择记录。')
        ids = body['selection']
        if set(ids) == {'relation_id'}:
            _require(_key(ids['relation_id']))
        elif not (set(ids) == {'sample'} and ids['sample'] in ('recurrence','missing')):
            if not ids or set(ids) - set(_KEYS) or not all(_key(v) for v in ids.values()):
                raise AppError('请填写原始记录的 32 位编号，演练与工作区记录不可混用。')
        return self._request(action, body)

    def _request(self, action, body):
        app = self.app
        scope, storage, team = app.intel.scope(), app.storage, app.desk.team
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对工作区来源。', 409)
        ctx = _context(app, scope)
        if action != 'dashboard':
            app.intel.check_scope(body)
            if body['actor'] != ctx['actor'] or body['access'] != ctx['access']:
                denied()
        if action == 'export' and not ctx['can_export']:
            denied()
        at = now()
        ids = body.get('selection', {})
        mode = ids.get('sample', 'records')
        saved = None
        relation = ids.get('relation_id')
        try:
            if mode != 'records':
                data = _scenario(at, mode == 'missing')
            else:
                with app.desk.connect() as db:
                    if hasattr(db, 'tenant') and (db.account != ctx['actor'] or db.tenant != ctx['tenant']):
                        denied()
                    if action == 'dashboard':
                        result = dict(recent=_recent(db, ctx))
                    else:
                        if relation:
                            from .relations import _Session
                            def resolve():
                                session = _Session(app, db, scope)
                                if session.actor != ctx['actor'] or session.tenant != ctx['tenant']:
                                    denied()
                                return session.resolve(relation)
                            saved = resolve()
                            ids = dict(saved['selection'])
                            _require(ids and set(ids).issubset(_KEYS) and all(_key(v) for v in ids.values()))
                        data = _read(app, db, ctx, ids)
                        # PostgreSQL READ COMMITTED uses separate statement snapshots.
                        if saved and resolve() != saved:
                            raise AppError(_CHANGED, 409)
                        if hasattr(db, 'tenant') and data != _read(app, db, ctx, ids):
                            raise AppError(_CHANGED, 409)
            if action != 'dashboard':
                result = _assess(data, ctx, mode, at)
                if saved:
                    result['linked'] = dict(version=saved['version'], selection=ids)
                basis = fingerprint([ctx['access'], relation, ids, data, result])
                source = ('内存模拟 · 复测缺证' if mode == 'missing' else '内存模拟 · 确认复发'
                          if mode == 'recurrence' else '合成演练台账' if ctx['demo'] else '授权工作区记录')
                if action == 'export':
                    if body['basis'] != basis:
                        raise AppError(_CHANGED, 409)
                    result = dict(checklist=_sheet(result, source, at))
                result.update(basis=basis, source=source, mode=mode)
        except AppError:
            raise
        except (KeyError, TypeError, ValueError, AttributeError, IndexError, zlib.error, RecursionError):
            raise AppError('记录格式或证据异常，无法核实验收，请检查原始台账。', 409) from None
        except Exception:
            raise AppError('无法读取验收依据，请检查工作区台账后重试。', 503) from None
        if (storage is not app.storage or team is not app.desk.team or ctx != _context(app, scope)):
            denied()
        return dict(ctx, now=at, **result)
