"""Local, point-in-time management reports over repair and follow-up ledgers."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import re

from . import hub, repairs, vuln_store
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .intelligence import OFFLINE
from .memory_index import pack
from .repair_verify import _present, _seconds, verify
from .tdp import AppError, validate_url
from .triage import fingerprint


SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_outcomes (
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
"""
DAY = 86400
PERIODS = 6
DAYS = (7, 30, 90)
FOLLOW = 7 * DAY
LIMIT = 10000
CAUSES = {'rollback': '版本回退', 'redeploy': '旧镜像或依赖再次部署', 'partial': '修复范围遗漏',
          'drift': '配置漂移', 'bypass': '控制措施失效', 'other': '其他已查明原因', 'unknown': '未归因'}
OBSERVATIONS = ('confirmed', 'dismissed', 'clear', 'suspected', 'inconclusive', 'stale')
UNRESOLVED = ('suspected', 'inconclusive', 'stale')
KEY = re.compile('[a-f0-9]{32}')
FIELDS = {'report': set(), 'export': {'now', 'revision'},
          'attribute': {'now', 'revision', 'id', 'rev', 'cause', 'reference', 'confirm'}}
NOTES = [
    '仅统计当前来源中本人发起的整改工单及其后续观测，不代表全公司风险。未建单漏洞不在样本内。',
    '连续六期，按 UTC 秒划分，左开右闭。期内在办含期内复核关闭，剔除期内撤销。跨期工单可重复出现，不能累加。',
    '证据覆盖为期末或关闭时本轮复测通过或仍受影响的工单数 ÷ 在办样本。退回重置本轮，过期依据不算覆盖。复测次数按登记时间。',
    '按时率为截止秒前或当秒人工复核关闭数 ÷ 期内复核关闭数。发起优先级 P1、P2 计为高优先级。',
    '复发追踪按首次登记期列示当前结论和最新人工归因，可随复核回补。旧报告剔除。疑似、证据不足及失效均未核实。',
    '7 日跟踪按关闭满 7 日所在期分组。仅计关闭后 7 日内观测、登记并有结论的工单，同单多次只计一次，确认复发优先。',
    '没有样本时无法评价风险。记录数为 0 仅表示没有相应登记，缺少分母的比率以横线表示。',
    '7 日复发占比以有结论工单为分母。未跟踪、未核实与尚未满期均不能视为未复发。样本和报告频率变化会影响比较，不能据此推断因果。',
]
TEAM_NOTE = '团队仅统计本人当前可见的共享整改任务，按创建期和轮次计数。回执不证明已修复，与个人样本可能重叠。'


def _check(ok):
    if not ok:
        raise AppError('台账记录不完整或依据不一致，请核对整改和复发记录。', 409)


def _id(key):
    return isinstance(key, str) and KEY.fullmatch(key)


def _valid_context(doc, scope, viewer):
    return (doc.get('owner') == viewer.actor and doc.get('scope', scope) == scope
            and doc.get('tenant', viewer.tenant) == viewer.tenant
            and (scope == DEMO_SOURCE or not doc.get('synthetic_history')))


def _events(doc, at):
    history = doc['history']
    _check(isinstance(history, list) and history and type(doc['rev']) is int and len(history) == doc['rev'])
    for event in history:
        _check(0 < _seconds(event['at']) <= at)
    return history


def _order(order, scope, at):
    base, created = order['baseline'], _seconds(order['created'])
    history = _events(order, at)
    _check(base.get('scope', scope) == scope and _id(order['job']) and base['confirmed'] is True
           and created and created == history[0]['at'] and history[0]['action'] == 'create'
           and history[0]['actor'] == order['owner'] and order['priority'] in ('P1', 'P2', 'P3', 'P4')
           and order['vid'] == base['id'] == vuln_store._key(scope, base, False)
           and base['asset_id'] and order['basis'] == repairs._basis(base)
           and created < _seconds(order['due']) and type(order['closed']) is int)
    proof, receipt = None, None
    for event in history:
        action = event['action']
        _check(event['at'] >= created and action in ('create', 'move', 'submit', 'verify', 'return', 'close',
                                                     'cancel', 'extension', 'restore_due', 'stale'))
        if action == 'return':
            proof, receipt = None, None
        elif action == 'submit':
            receipt = event
        elif action == 'verify':
            proof = event['verification']
            _check(receipt and receipt['round'] == event['round'] and receipt['job'] == event['job']
                   and receipt['at'] <= event['at'] and event['actor'] == order['owner'])
            checked = verify(base, receipt['performed'], proof['evidence'], event['at'])
            _check(checked['state'] == proof['state'] and checked['digest'] == proof['digest'])
    state = order['state']
    expected = proof['state'] if proof else 'submitted' if receipt else 'assigned'
    _check(order['verification'] == proof and state in (*repairs.ENDED, expected)
           and order['stale'] is any(e['action'] == 'stale' for e in history))
    if receipt:
        _check(order['performed'] == receipt['performed'] and order['receipt'] == receipt['note']
               and receipt['actor'] == order['assignee'] and order['round'] == receipt['round']
               and order['job'] == receipt['job'])
    if state in repairs.ENDED:
        last = history[-1]
        _check(last['at'] == order['closed'] and last['actor'] == order['owner'] and last['note']
               and last['action'] == ('close' if state == 'closed' else 'cancel'))
    else:
        _check(order['closed'] == 0)
    if state == 'closed':
        _check(not order['stale'] and expected == 'verified' and all(e['at'] <= order['closed'] for e in history))


def _attribution(doc, item, viewer, scope, at):
    if doc is None:
        return []
    _check(_valid_context(doc, scope, viewer) and doc['id'] == item['id']
           and doc['basis'] == fingerprint([viewer.tenant, scope, item]) and item['state'] == 'confirmed')
    history = _events(doc, at)
    previous = item['history'][-1]['at']
    for e in history:
        _check(e['actor'] == viewer.actor and e['cause'] in CAUSES and _present(e['reference'])
               and e['at'] >= previous)
        previous = e['at']
    return history


def _observation(item, order, order_basis, at):
    base, state = order['baseline'], item['state']
    history = _events(item, at)
    first, last = history[0], history[-1]
    _check(order['state'] == 'closed' and item['closed'] == order['closed']
           and item['order_basis'] == order_basis and item['baseline_asset_id'] == base['asset_id']
           and state in (*OBSERVATIONS, 'historical') and first['action'] == 'observe'
           and first['at'] >= order['closed'] and first['at'] <= last['at']
           and all(e['actor'] == item['owner'] for e in history))
    _check(type(item['observed']) is int and item['observed'] >= 0)
    if state in ('confirmed', 'dismissed', 'clear', 'suspected'):
        _check(item['asset_id'] == base['asset_id'] and item['source'] == base['source']
               and item['cve'] == base['cve'] and item['component'].casefold() == base['component'].casefold()
               and order['closed'] < _seconds(item['observed']) <= first['at'])
        if state in ('confirmed', 'dismissed'):
            _check(last['action'] == ('confirm' if state == 'confirmed' else 'dismiss') and last['note'])
        else:
            _check(len(history) == 1)
    dated = order['closed'] < _seconds(item['observed']) <= first['at']
    return dict(id=item['id'], order=order['id'], state=state, at=first['at'], observed=item['observed'],
                decision=last['at'], age=item['observed'] - order['closed'] if dated else None)


def _private(db, app, scope, viewer, at):
    # One statement also gives one snapshot on PostgreSQL READ COMMITTED. Project a
    # pending Desk receipt in memory, never invoke a dashboard that writes it back.
    query = """
        SELECT 0 AS kind,o.id,o.vid,o.job,o.active,o.doc,v.doc,j.doc
        FROM inc_repair_orders o
        LEFT JOIN inc_vulns v ON o.active=1 AND v.scope=o.scope AND v.id=o.vid
        LEFT JOIN desk.jobs j ON o.active=1 AND j.scope=? AND j.owner=? AND j.run=o.id AND j.id=o.job
        WHERE o.scope=?
        UNION ALL
        SELECT 1,r.id,r.vid,r.order_id,r.stamp,r.doc,a.doc,NULL
        FROM inc_recurrences r LEFT JOIN inc_outcomes a ON a.scope=r.scope AND a.id=r.id
        WHERE r.scope=? ORDER BY kind,2 LIMIT ?
    """
    orders, bases, observations, versions = {}, {}, {}, []
    rows = db.execute(query, (scope_key(scope), viewer.actor, scope, scope, LIMIT + 1))
    for index, (kind, key, vid, parent, flag, raw, extra, task) in enumerate(rows):
        if index == LIMIT:
            raise AppError('台账超过单次统计上限，无法生成完整报告。', 409)
        doc = json.loads(raw)
        if not _valid_context(doc, scope, viewer):
            continue
        _check(_id(key) and doc['id'] == key and doc['vid'] == vid and _id(vid))
        if not kind:
            _check(parent == doc['job'] and flag == (None if doc['state'] in repairs.ENDED else 1))
            if flag:
                _check(extra and task)
                job, source = json.loads(task), json.loads(extra)
                _check(job['owner'] == viewer.actor and job['run'] == key and job['id'] == parent
                       and job['assignee'] == doc['assignee'] and job['due'] == doc['due']
                       and job.get('tenant', viewer.tenant) == viewer.tenant
                       and job.get('repair') is True and job['round'] == doc['round']
                       and job['trial'] is (scope == DEMO_SOURCE) and source['row']['id'] == vid)
                if doc['state'] in repairs.RECEIVED:
                    _check(job['status'] == 'submitted' and job['writer'] == doc['assignee']
                           and job['opinion'] == doc['receipt'] and job['performed'] == doc['performed'])
                if job['status'] != ('working' if doc['state'] == 'assigned' else 'submitted') or (
                        not doc['stale'] and app.repairs._changed(doc, source)):
                    app.repairs._sync(db, scope, doc, source, at)
            _order(doc, scope, at)
            orders[key] = doc
            if doc['state'] == 'closed':
                bases[key] = fingerprint(doc)
        else:
            order = orders.get(parent)
            _check(order and order['vid'] == vid and parent == doc['order_id'] and flag == doc['observed'])
            observation = _observation(doc, order, bases.get(parent), at)
            saved = json.loads(extra) if extra is not None else None
            _check(extra is None or isinstance(saved, dict))
            history = _attribution(saved, doc, viewer, scope, at)
            observation.update(cause=history[-1]['cause'] if history else 'unknown', history=history,
                               rev=len(history), basis=fingerprint([viewer.tenant, scope, doc]))
            observations[key] = observation
        versions.append(fingerprint([raw, extra, task]))
    return orders, observations, versions


def _shared(db, desk, scope, viewer, at):
    if not desk.team:
        return []
    people = desk.directory(db, repairs=True)
    jobs = []
    rows = db.execute('SELECT id,owner,run,status,doc FROM desk.jobs WHERE scope=? ORDER BY id LIMIT ?',
                      (scope_key(scope), LIMIT + 1))
    for index, (key, owner, run, state, raw) in enumerate(rows):
        if index == LIMIT:
            raise AppError('协作任务超过统计上限，无法生成完整报告。', 409)
        job = json.loads(raw)
        if not job.get('repair') or not job.get('shared') or not desk.visible(people, job):
            continue
        if job.get('tenant', viewer.tenant) != viewer.tenant or job.get('trial') is not (scope == DEMO_SOURCE):
            continue
        _check(_id(key) and job['id'] == key and job['owner'] == owner and job['run'] == run
               and job['status'] == state and state in ('working', 'submitted', 'cancelled')
               and 0 < _seconds(job['created']) <= at and job['shared'] is True and job['repair'] is True)
        if state != 'working':
            _check(job['created'] <= _seconds(job['ended']) <= at)
        if state == 'submitted':
            _check(job['writer'] == job['assignee'] and job['opinion'] and 0 < _seconds(job['performed']) <= job['ended'])
        jobs.append(dict(id=key, created=job['created'], ended=job.get('ended'), state=state, rev=job['rev']))
    return jobs


def _proof(order, end):
    # Preserve append order for multiple checks, returns and receipts within a second.
    status = 'waiting'
    for event in order['history']:
        if event['at'] > end:
            continue
        action = event['action']
        if action == 'stale':
            return 'invalid'
        if action in ('return', 'submit'):
            status = 'waiting' if action == 'return' else 'missing'
        elif action == 'verify':
            status = event['verification']['state']
    return status


def _follow(observations, cutoff):
    entries = [o for o in observations if o['at'] <= cutoff and o['state'] != 'historical']
    decisions = {o['state'] for o in entries if o['decision'] <= cutoff}
    if 'confirmed' in decisions:
        return 'relapsed'
    if decisions & {'clear', 'dismissed'}:
        return 'negative'
    return 'unresolved' if entries else 'unseen'


def _facts(order, observations, start, end):
    created, closed = order['created'], order['closed']
    if created > end:
        return None
    seen = [o for o in observations if start < o['at'] <= end and o['state'] != 'historical']
    follow = None
    if order['state'] == 'closed' and closed <= end:
        if start < closed + FOLLOW <= end:
            follow = _follow(observations, closed + FOLLOW)
        elif closed + FOLLOW > end:
            follow = 'immature'
    phase, proof = None, None
    if not closed or closed > start:
        phase = order['state'] if closed and closed <= end else 'open'
        if phase != 'cancelled':
            proof = _proof(order, end)
    if not (phase or seen or follow):
        return None
    checks = sum(e['action'] == 'verify' and start < e['at'] <= end for e in order['history'])
    return dict(order=order['id'], phase=phase, proof=proof, follow=follow, new=created > start,
                met=phase == 'closed' and closed <= order['due'], checks=checks,
                observations=[o['id'] for o in seen])


def _rate(part, total):
    return round(part * 100 / total, 1) if total else None


def _measure(facts, orders, observations):
    counts = Counter()
    causes = Counter()
    for row in facts:
        phase, proof, follow = row['phase'], row['proof'], row['follow']
        counts['new'] += row['new']
        counts['met'] += row['met']
        counts['checks'] += row['checks']
        if phase:
            counts[phase] += 1
            if phase == 'open' and orders[row['order']]['priority'] in ('P1', 'P2'):
                counts['high'] += 1
        if proof:
            counts['insufficient' if proof == 'inconclusive' else proof] += 1
        if follow:
            counts[follow] += 1
        for key in row['observations']:
            o = observations[key]
            counts[o['state']] += 1
            if o['state'] == 'confirmed':
                causes[o['cause']] += 1
    sample = counts['open'] + counts['closed']
    covered = counts['verified'] + counts['failed']
    decisive = counts['negative'] + counts['relapsed']
    mature = decisive + counts['unseen'] + counts['unresolved']
    keys = ('new', 'open', 'high', 'closed', 'met', 'cancelled', 'checks', 'verified', 'failed',
            'waiting', 'missing', 'invalid', 'insufficient', 'relapsed', 'unresolved', 'unseen', 'immature', *OBSERVATIONS)
    return dict({k: counts[k] for k in keys}, sample=sample, covered=covered, coverage=_rate(covered, sample),
                on_time=_rate(counts['met'], counts['closed']), mature=mature, decisive=decisive,
                follow_rate=_rate(decisive, mature), relapse_rate=_rate(counts['relapsed'], decisive),
                observed=sum(counts[k] for k in OBSERVATIONS), unverified=sum(counts[k] for k in UNRESOLVED),
                causes={k: causes[k] for k in CAUSES})


def _period(start, end, orders, observations, grouped, jobs):
    rows, assets = [], defaultdict(list)
    for key, order in orders.items():
        row = _facts(order, grouped[key], start, end)
        if row:
            rows.append(row)
            assets[order['baseline']['asset_id']].append(row)
    shared = [dict(id=j['id'], state=j['state'] if j['ended'] and j['ended'] <= end else 'working')
              for j in jobs if start < j['created'] <= end]
    return dict(start=start, end=end, rows=rows, stats=_measure(rows, orders, observations),
                assets=[dict(asset=asset, stats=_measure(group, orders, observations))
                        for asset, group in sorted(assets.items())], shared=shared)


def _report(orders, observations, jobs, at, days):
    grouped = defaultdict(list)
    for item in observations.values():
        grouped[item['order']].append(item)
    width = days * DAY
    periods = [_period(at - i * width, at - (i - 1) * width, orders, observations, grouped, jobs)
               for i in range(PERIODS, 0, -1)]
    items = {row['order'] for p in periods for row in p['rows']}
    details = {}
    for key in sorted(items):
        order = orders[key]
        details[key] = dict(asset=order['baseline']['asset_id'], cve=order['baseline']['cve'],
                            vid=order['vid'], created=order['created'], closed=order['closed'],
                            priority=order['priority'])
    obs = {key: {k: v for k, v in observation.items() if k != 'basis'}
           for key, observation in observations.items() if observation['order'] in items
           and observation['state'] != 'historical' and observation['at'] > periods[0]['start'] - FOLLOW}
    historical = sum(o['state'] == 'historical' and o['at'] > periods[0]['start'] for o in observations.values())
    return dict(periods=periods, orders=details, observations=obs, historical=historical,
                now=at, days=days, causes=CAUSES, notes=NOTES + ([TEAM_NOTE] if jobs else []))


def _time(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _fraction(n, d):
    return f'{n}/{d}（{_rate(n, d)}%）' if d else '—（无分母）'


def _comparison(periods):
    prior, latest = (p['stats'] for p in periods[-2:])
    lines = []

    def compare(label, key, denominator, unit):
        if not prior[denominator] or not latest[denominator]:
            lines.append(f'- {label}缺少可比样本。')
            return
        left, right = prior[key], latest[key]
        delta = round(right - left, 1)
        change = '持平' if not delta else ('增加' if delta > 0 else '减少') + f' {abs(delta):g} {unit}'
        suffix = '%' if unit == '个百分点' else ''
        lines.append(f'- {label}从 {left}{suffix} 到 {right}{suffix}，{change}。')

    compare('期末未结', 'open', 'sample', '张')
    compare('复核关闭', 'closed', 'sample', '张')
    compare('证据覆盖', 'coverage', 'sample', '个百分点')
    compare('7 日复发占比', 'relapse_rate', 'decisive', '个百分点')
    if latest['failed']:
        lines.append(f"- 有 {latest['failed']} 张工单复测仍受影响，请核对执行范围并安排重办。")
    if latest['unresolved'] or latest['unseen']:
        lines.append(f"- 满期工单中有 {latest['mature'] - latest['decisive']} 张缺少明确结论，请补充独立观测。")
    if latest['causes']['unknown']:
        lines.append(f"- 已确认复发中有 {latest['causes']['unknown']} 条未归因，请按复盘依据逐条核实。")
    return lines


def _markdown(board):
    # Strict allowlist. No user strings, record IDs, references or source names.
    mode = '合成演练 · 仅用于练习' if board['demo'] else '当前数据来源'
    lines = ['# TraceLens · 风险趋势与治理成效管理报告（脱敏）', '',
             f"> {mode} · 个人台账 · 每期 {board['days']} 天 · 截至 {_time(board['now'])} UTC", '',
             '## 最近两期比较', '', *_comparison(board['periods']), '',
             '## 统计口径与局限', '', *['- ' + s for s in board['notes']],
             f"- 六期内剔除历史观测 {board['historical']} 条。资产代号仅在本报告内对应同一资产。",
             '', '## 整改与风险趋势', '',
             '| 期次 | UTC 起止 | 在办样本 | 新建 | 期末未结（高优先级） | 复核关闭 | 撤销 | 按时率 | 复测次数 | 证据覆盖 |',
             '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    periods = board['periods']
    for i, p in enumerate(periods, 1):
        s = p['stats']
        lines.append(f"| {i} | {_time(p['start'])} 至 {_time(p['end'])} | {s['sample']} | {s['new']} | "
                     f"{s['open']}（{s['high']}） | {s['closed']} | {s['cancelled']} | "
                     f"{_fraction(s['met'], s['closed'])} | {s['checks']} | {_fraction(s['covered'], s['sample'])} |")
    lines += ['', '## 复测结论与证据缺口', '',
              '| 期次 | 已通过 | 仍受影响 | 待回执 | 待复测 | 复测证据不足 | 依据失效 |',
              '|---|---:|---:|---:|---:|---:|---:|']
    for i, p in enumerate(periods, 1):
        s = p['stats']
        lines.append(f"| {i} | {s['verified']} | {s['failed']} | {s['waiting']} | {s['missing']} | "
                     f"{s['insufficient']} | {s['invalid']} |")
    lines += ['', '## 关闭后 7 日跟踪', '',
              '| 期次 | 期末未满期 | 满期 | 无记录 | 未核实 | 有结论覆盖 | 确认复发占比 |',
              '|---|---:|---:|---:|---:|---:|---:|']
    for i, p in enumerate(periods, 1):
        s = p['stats']
        lines.append(f"| {i} | {s['immature']} | {s['mature']} | {s['unseen']} | {s['unresolved']} | "
                     f"{_fraction(s['decisive'], s['mature'])} | {_fraction(s['relapsed'], s['decisive'])} |")
    lines += ['', '## 后续观测与复发成因', '',
              '| 期次 | 观测 | 未核实 | 明确不受影响 | 已排除 | 确认复发 | ' + ' | '.join(CAUSES.values()) + ' |',
              '|---|' + '---:|' * (5 + len(CAUSES))]
    for i, p in enumerate(periods, 1):
        s = p['stats']
        lines.append(f"| {i} | {s['observed']} | {s['unverified']} | {s['clear']} | {s['dismissed']} | "
                     f"{s['confirmed']} | " + ' | '.join(str(s['causes'][k]) for k in CAUSES) + ' |')
    lines += ['', '## 分资产比较', '',
              '| 资产代号 | 期次 | 在办样本 | 未结 | 关闭 | 证据覆盖 | 确认复发 | 未核实 | 未归因 |',
              '|---|---|---:|---:|---:|---:|---:|---:|---:|']
    aliases = {}
    for i, p in enumerate(periods, 1):
        for group in p['assets']:
            index = aliases.setdefault(group['asset'], len(aliases) + 1)
            s = group['stats']
            lines.append(f"| A{index:03d} | {i} | {s['sample']} | {s['open']} | {s['closed']} | "
                         f"{_fraction(s['covered'], s['sample'])} | {s['confirmed']} | {s['unverified']} | "
                         f"{s['causes']['unknown']} |")
    if not aliases:
        lines += ['', '六期内没有个人样本，无法判断风险变化。']
    if board['team']:
        lines += ['', '## 团队共享整改任务', '', TEAM_NOTE, '', '| 期次 | 任务轮次 | 已回执 | 待回执 | 撤销 |',
                  '|---|---:|---:|---:|---:|']
        for i, p in enumerate(periods, 1):
            c = Counter(j['state'] for j in p['shared'])
            lines.append(f"| {i} | {len(p['shared'])} | {c['submitted']} | {c['working']} | {c['cancelled']} |")
    return '\n'.join(lines) + '\n'


def _attribute(db, body, scope, viewer, observations, at):
    key, cause = body['id'], body['cause']
    if not _id(key) or not isinstance(cause, str) or cause not in CAUSES or body['confirm'] is not True:
        raise AppError('请核实原始依据并明确确认归因。')
    reference = vuln_store._text(body['reference'], 80, '复核依据编号')
    if not _present(reference) or not re.fullmatch(r'[\w.\-]+', reference):
        raise AppError('请填写脱敏依据编号，仅限文字、数字、下划线、点和短横线。')
    item = observations.get(key)
    if not item or item['state'] != 'confirmed':
        raise AppError('仅可为本人已确认的复发登记成因。', 409)
    if item['at'] <= body['now'] - PERIODS * body['days'] * DAY:
        raise AppError('复发记录不在本次报告范围内。', 409)
    rev = body['rev']
    if (type(rev) is not int or rev != item['rev'] or rev >= 50
            or (cause == 'unknown' and item['cause'] == 'unknown')):
        raise AppError('归因已变化、未登记或已达修订上限，请刷新后核对。', 409)
    entry = dict(at=at, actor=viewer.actor, cause=cause, reference=reference)
    doc = dict(id=key, scope=scope, tenant=viewer.tenant, owner=viewer.actor, basis=item['basis'],
               rev=rev + 1, history=[*item['history'], entry])
    if rev:
        prior = dict(doc, rev=rev, history=item['history'])
        saved = db.execute('UPDATE inc_outcomes SET doc=? WHERE scope=? AND id=? AND doc=?',
                           (pack(doc), scope, key, pack(prior)))
    else:
        saved = db.execute('INSERT OR IGNORE INTO inc_outcomes VALUES(?,?,?)', (scope, key, pack(doc)))
    if saved.rowcount != 1:
        raise AppError('复发归因已变化，请刷新后核对。', 409)


class Outcomes:
    def __init__(self, app):
        self.app = app
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def dashboard(self):
        return self._run('report', dict(scope=self.app.intel.scope(), days=30))

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in FIELDS:
            raise AppError('未知治理成效操作。', 404)
        if not isinstance(body, dict) or set(body) != FIELDS[action] | {'scope', 'actor', 'workspace', 'days'}:
            raise AppError('请核对治理成效请求参数。')
        return self._run(action, body)

    def _access(self, scope, action):
        app = self.app
        viewer = hub._viewer(app, scope)
        team = app.desk.team
        can_export = not team or (team.identity.permits(viewer.actor, 'export')
                                  and 'auditor' not in app.desk.info()['roles'])
        if (action == 'export' and not can_export) or (action == 'attribute' and not viewer.investigate):
            denied()
        if action != 'report':
            app.vulns.check(scope, 'export' if action == 'export' else 'investigate')
        return viewer, can_export

    def _run(self, action, body):
        app, days = self.app, body['days']
        scope = app.intel.check_scope(body)
        if type(days) is not int or days not in DAYS:
            raise AppError('请选择 7、30 或 90 天。')
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对当前工作区的数据来源。', 409)
        storage, desk, team = app.storage, app.desk, app.desk.team
        viewer, can_export = self._access(scope, action)
        workspace = fingerprint([viewer, scope, can_export])
        if body.get('actor', viewer.actor) != viewer.actor or body.get('workspace', workspace) != workspace:
            denied()
        write = action == 'attribute'
        with desk.connect(write) as db:
            if hasattr(db, 'tenant') and (db.account != viewer.actor or db.tenant != viewer.tenant):
                denied()
            current = now()
            at = body.get('now', current)
            if not _seconds(at) or not current - 3600 <= at <= current:
                raise AppError('报告快照已过期，请刷新后重试。', 409)
            try:
                orders, observations, versions = _private(db, app, scope, viewer, at)
                jobs = _shared(db, desk, scope, viewer, at)
                revision = fingerprint([workspace, days, at, versions, jobs])
                if action != 'report' and body['revision'] != revision:
                    raise AppError('报告依据已变化，请刷新后核对。', 409)
                if write:
                    _attribute(db, body, scope, viewer, observations, current)
                    result = dict(id=body['id'], rev=body['rev'] + 1, workspace=workspace)
                else:
                    board = _report(orders, observations, jobs, at, days)
                    board.update(scope=scope, actor=viewer.actor, team=bool(team), demo=scope == DEMO_SOURCE,
                                 workspace=workspace, revision=revision, can_export=can_export,
                                 can_attribute=viewer.investigate, org_id=team.identity.org_id if team else '',
                                 tenant=viewer.tenant if getattr(storage, 'space', None) else '')
                    result = (dict(markdown=_markdown(board), revision=revision, workspace=workspace)
                              if action == 'export' else board)
            except AppError:
                raise
            except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError):
                raise AppError('部分台账无法核实，请核对原始记录。', 409) from None
            except Exception:
                raise AppError('无法读取或保存治理成效，请检查工作区台账。', 503) from None
            if (self._access(scope, action) != (viewer, can_export) or storage is not app.storage
                    or desk is not app.desk or team is not desk.team):
                denied()
            return result
