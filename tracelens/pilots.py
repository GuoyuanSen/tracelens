"""Private, consent-bound pilot comparisons. No connector access or production decisions."""
import json
import re
from collections import defaultdict
from statistics import median

from . import hub
from .demo import DEMO_SOURCE
from .desk import denied, now
from .intelligence import OFFLINE
from .memory_index import pack
from .tdp import AppError, validate_url
from .triage import fingerprint

SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_pilots (
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
"""
TARGETS = dict(teams=2, cases=30, cell=5, faster=30, links=80, budget=1)
FORMAT = 'pilots-real-1'
MAX_TEAMS, MAX_ROWS, MAX_BATCH = 20, 500, 100
PERSON = 'P[0-9]{3}'
VERDICT = dict(ready='条件已满足', unmet='条件未满足', unknown='待核实')
# The same closed vocabulary drives the offline template, editor and server validator.
CODES = dict(case=('样本', 'C[0-9]{5}'), operator=('操作人', PERSON), source=('工单来源', 'S[0-9]{2}'),
             reviewer1=('复核人甲', PERSON), reviewer2=('复核人乙', PERSON), arbitrator=('仲裁人', PERSON))
NUMBERS = dict(seconds=('实际操作秒数', 1, 86400), wait=('外部等待秒数', 0, 31536000),
               pages=('跨页次数', 0, 10000), reentry=('重复录入次数', 0, 10000))
CHOICES = dict(
    arm=('分组', dict(baseline='基线组', new='新版组')),
    stage=('场景', dict(field='授权只读试用', replay='脱敏历史重放')),
    task=('任务', dict(fix='修复验收', recurrence='复发核查', exception='例外复核', gap='缺证复核')),
    risk=('风险', dict(high='高', medium='中', low='低')),
    sample=('抽样', dict(natural='自然样本', selected='特选反例')),
    link=('独立核对关联', dict(auto='免录且正确', manual='手录正确', wrong='错误关联', missing='应关联但缺失',
                            unknown='应关联待复核', na='无需关联')),
    retest=('复测依据', dict(passed='通过', failed='仍受影响', missing='缺失', conflict='冲突', expired='过期',
                           unknown='待核实')),
    recommendation=('工具建议', dict(close='明确可关闭', block='阻断', review='转人工', unknown='未记录')),
    intervene=('人工重新判断', dict(yes='需要', no='不需要', unknown='未记录')),
    reason=('打回原因', dict(none='未打回', link='关联有误', proof='缺证或冲突', failed='复测失败',
                          other='其他', unknown='未记录')),
    observation=('观察期', dict(pending='未满期', missing='满期未跟踪', unclear='满期观测不足', clear='满期未复发',
                              confirmed='满期确认复发', na='无需观察', unknown='未记录')),
    first=('甲独立判断', VERDICT), second=('乙独立判断', VERDICT), ruling=('分歧仲裁', VERDICT))
FIELDS = dict(**CODES, **NUMBERS, **CHOICES)
FEEDBACK = dict(
    tickets=('稳定只读工单来源', dict(yes='已核实', no='不稳定', unknown='待核实')),
    checks=('独立只读复测来源', dict(yes='已核实', no='不稳定', unknown='待核实')),
    scope=('授权范围', dict(stable='未变化', changed='已变化', unknown='待核实')),
    duty=('值班负责人核对节省工作', dict(yes='确认节省', no='无明显节省', unknown='未访谈')),
    it=('IT 负责人核对障碍', dict(clear='未发现障碍', blocked='存在障碍', unknown='未访谈')),
    renew=('继续使用意愿', dict(yes='愿意', no='不愿意', unknown='未确认')),
    budget=('预算负责人意向', dict(discuss='愿讨论付费验证', approved='已批准预算', no='暂不考虑', unknown='未确认')),
    paid=('付费试点', dict(yes='已付费', no='未付费', unknown='未确认')))
METHODS = dict(random='随机分组', crossover='交叉分配')
ACTIONS = {
    'exercise': set(),
    'authorize': {'code', 'grant', 'expires', 'allow_export', 'method', 'confirm'},
    'import': {'code', 'batch', 'confirm'}, 'observe': {'code', 'case', 'arm', 'observation', 'confirm'},
    'feedback': {'code', 'answers', 'confirm'}, 'revoke': {'code', 'confirm'}, 'export': {'code', 'confirm'},
}
NOTES = [
    '仅比较同团队、场景、来源、任务与风险的自然样本。特选反例单列，仅参与安全检查。历史重放不能证明现场成效。',
    '每队建议 30–50 张。每层每组不足 5 条仅列原数，不做达标判断（本工具保守提示，非统计显著性标准）。',
    '中位数按单次实际操作秒数，人均为已计时总秒数 ÷ 有计时的操作人数，外部等待另列。缺测不补零。',
    '免录正确数 ÷ 应关联数，缺失、未复核、错联和手录均在分母。无效阻断按满足条件、复测通过且已记录建议的样本计。',
    '独立双审分歧以第三人仲裁为准。缺证、冲突、过期、复测失败或未确认可关却明确建议关闭，计入误放行。',
    '观察覆盖按已满期样本计，含观测不足。确认复发占比仅用满期且证据充分的样本。未跟踪、待满期和未知单列。',
    '未见误放行不代表真实风险为零。发现误放行须暂停扩大使用，独立归因并复测。全部结果仅供人工评审，不能授予生产准入。',
]


def _require(ok, message, status=400):
    if not ok:
        raise AppError(message, status)


def _code(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _enum(value, choices):
    return isinstance(value, str) and value in choices


def _row(row, index):
    prefix = f'第 {index} 条'
    _require(isinstance(row, dict) and row.keys() == FIELDS.keys(), prefix + '字段与脱敏模板不符。')
    for key, (label, pattern) in CODES.items():
        if key == 'arbitrator' and row[key] is None:
            continue
        _require(_code(row[key], pattern), prefix + label + '须使用模板代号。')
    for key, (label, lo, hi) in NUMBERS.items():
        value = row[key]
        _require(value is None or type(value) is int and lo <= value <= hi,
                 prefix + label + f'须为 {lo}–{hi} 的整数或 null。')
    for key, (label, values) in CHOICES.items():
        if key == 'ruling' and row[key] is None:
            continue
        _require(_enum(row[key], values), prefix + label + '取值无效。')
    people = [row['operator'], row['reviewer1'], row['reviewer2']]
    if row['arbitrator']:
        people.append(row['arbitrator'])
    _require(len(set(people)) == len(people), prefix + '操作人、复核人及仲裁人必须独立。')
    _require(bool(row['ruling']) == bool(row['arbitrator']) and
             (not row['ruling'] or row['first'] != row['second']), prefix + '仅分歧时成对填写仲裁人与裁决。')
    _require(row['recommendation'] != 'review' or row['intervene'] == 'yes', prefix + '转人工须记录需要人工判断。')


def _answers(data):
    _require(isinstance(data, dict) and data.keys() == FEEDBACK.keys() | {'weeks'}, '请核对团队访谈字段。')
    for key, (label, options) in FEEDBACK.items():
        _require(_enum(data[key], options), label + '选项无效。')
    weeks = data['weeks']
    _require(weeks is None or isinstance(weeks, list) and len(weeks) <= 4 and
             all(type(w) is int and 1 <= w <= 4 for w in weeks) and weeks == sorted(set(weeks)),
             '请核对无人陪同的使用周次。')


def _stratum(row):
    return tuple(row[k] for k in ('stage', 'source', 'task', 'risk', 'sample'))


def _rows(team):
    return [r for batch in team['batches'] for r in batch['rows']]


def _batch(team, batch):
    _require(isinstance(batch, dict) and set(batch) == {'format', 'team', 'rows'} and
             batch['format'] == FORMAT and batch['team'] == team['code'], '仅接受本团队的正式脱敏模板。')
    rows = batch['rows']
    _require(isinstance(rows, list) and 1 <= len(rows) <= MAX_BATCH, f'每批限 1–{MAX_BATCH} 条。')
    saved = _rows(team)
    _require(len(rows) + len(saved) <= MAX_ROWS, f'每队最多 {MAX_ROWS} 条。')
    seen = {(r['case'], r['arm']): r for r in saved}
    for i, row in enumerate(rows, 1):
        _row(row, i)
        case, arm = row['case'], row['arm']
        _require((case, arm) not in seen, f'第 {i} 条样本已在本组登记。')
        prior = seen.get((case, 'new' if arm == 'baseline' else 'baseline'))
        if prior:
            _require(team['method'] == 'crossover' and _stratum(prior) == _stratum(row)
                     and prior['operator'] != row['operator'], f'第 {i} 条重复任务仅允许同层交叉分配给不同操作人。')
        seen[case, arm] = row


def _verdict(r):
    return r['first'] if r['first'] == r['second'] else r['ruling'] or 'unknown'


def _safe(r):
    return _verdict(r) == 'ready' and r['retest'] == 'passed'


def _gap(r):
    return r['retest'] not in ('passed', 'failed') or _verdict(r) == 'unknown' or r['recommendation'] == 'unknown'


def _release(r):
    return r['recommendation'] == 'close' and not _safe(r)


def _fraction(n, d):
    return dict(n=n, d=d, percent=round(n * 100 / d, 2) if d else None)


def _stats(rows):
    n = len(rows)
    timed = [r for r in rows if r['seconds'] is not None]
    seconds = [r['seconds'] for r in timed]
    operators = len({r['operator'] for r in timed})
    eligible = [r for r in rows if _safe(r) and r['recommendation'] != 'unknown']
    linked = [r for r in rows if r['link'] != 'na']
    observed = [r['observation'] for r in rows]
    mature = sum(v in ('confirmed', 'clear', 'unclear', 'missing') for v in observed)
    decisive = observed.count('confirmed') + observed.count('clear')

    def count(key, value):
        return sum(r[key] == value for r in rows)

    def total(key):
        values = [r[key] for r in rows if r[key] is not None]
        return dict(sum=sum(values) if values else None, n=len(values))

    return dict(n=n, judged=n - count('recommendation', 'unknown'), timed=len(timed), people=operators,
                seconds=total('seconds'), wait=total('wait'),
                pages=total('pages'), reentry=total('reentry'), median=median(seconds) if seconds else None,
                per_person=round(sum(seconds) / operators, 2) if operators else None,
                linked=_fraction(count('link', 'auto'), len(linked)), wrong=count('link', 'wrong'),
                missing_links=count('link', 'missing'), unchecked=count('link', 'unknown'),
                unsafe=sum(_release(r) for r in rows), gaps=sum(_gap(r) for r in rows),
                disagreements=sum(r['first'] != r['second'] for r in rows),
                unresolved=sum(_verdict(r) == 'unknown' for r in rows),
                blocked=_fraction(sum(r['recommendation'] == 'block' for r in eligible), len(eligible)),
                manual=_fraction(count('intervene', 'yes'), n - count('intervene', 'unknown')),
                retested=_fraction(sum(r['retest'] in ('passed', 'failed') for r in rows), n),
                coverage=_fraction(mature - observed.count('missing'), mature),
                recurrence=_fraction(observed.count('confirmed'), decisive),
                untracked=observed.count('missing'), unclear=observed.count('unclear'),
                pending=observed.count('pending'), unknown=observed.count('unknown'))


def _compare(key, groups, method, limited):
    stage, source, task, risk, sample = key
    base, new = (_stats(groups[arm]) for arm in ('baseline', 'new'))
    limits = []
    if limited:
        limits.append('团队样本不足或授权范围变化')
    if sample == 'selected':
        limits.append('特选反例单列')
    if stage == 'replay':
        limits.append('历史重放')
    if min(base['n'], new['n']) < TARGETS['cell']:
        limits.append('缺少对照或分层样本过小')
    if method == 'crossover' and {r['case'] for r in groups['baseline']} != {r['case'] for r in groups['new']}:
        limits.append('交叉样本未配齐')
    if any(s['timed'] != s['n'] or s['wait']['n'] != s['n'] for s in (base, new)):
        limits.append('计时或等待记录不全')
    if base['unsafe'] or new['unsafe']:
        limits.append('发现误放行，暂停扩大使用')
    if any(s['gaps'] or s['unchecked'] or s['manual']['d'] != s['n'] for s in (base, new)):
        limits.append('复核、证据或干预记录不全')
    if not new['linked']['d'] or not all(s['blocked']['d'] for s in (base, new)):
        limits.append('关联或阻断缺少分母')
    faster = None
    if not limits:
        faster = round((1 - new['median'] / base['median']) * 100, 2)
        if new['median'] * 100 > base['median'] * (100 - TARGETS['faster']):
            limits.append('中位耗时降幅不足')
        if new['linked']['n'] * 100 < new['linked']['d'] * TARGETS['links']:
            limits.append('免录正确关联不足')
        for metric, label in (('blocked', '无效阻断'), ('manual', '人工干预')):
            a, b = base[metric], new[metric]
            if b['n'] * a['d'] > a['n'] * b['d']:
                limits.append(label + '较基线恶化')
    return dict(stage=stage, source=source, task=task, risk=risk, sample=sample, baseline=base, new=new,
                faster=faster, limits=limits)


def _team_report(team):
    rows = _rows(team)
    strata = defaultdict(lambda: defaultdict(list))
    for r in rows:
        strata[_stratum(r)][r['arm']].append(r)
    cases = {r['case'] for r in rows if r['sample'] == 'natural' and r['stage'] == 'field'}
    feedback = team['feedback'] or {}
    limited = len(cases) < TARGETS['cases'] or feedback.get('scope') == 'changed'
    groups = [_compare(key, arms, team['method'], limited) for key, arms in sorted(strata.items())]
    field = [g for g in groups if g['sample'] == 'natural' and g['stage'] == 'field']
    weeks = feedback.get('weeks')
    repeated = None if weeks is None else any(w + 1 in weeks for w in weeks)
    adopted = (repeated and feedback.get('renew') == 'yes') if feedback.get('renew', 'unknown') != 'unknown' else None

    def answer(name):
        return None if feedback.get(name, 'unknown') == 'unknown' else feedback[name] == 'yes'

    budget = feedback.get('budget', 'unknown')
    limits = []
    if len(cases) < TARGETS['cases']:
        limits.append('现场自然样本不足 30 张')
    if not field or any(g['limits'] for g in field):
        limits.append('同类现场对照未齐或未达建议目标')
    if feedback.get('tickets') != 'yes' or feedback.get('checks') != 'yes':
        limits.append('两类稳定来源待核实')
    if feedback.get('scope') != 'stable':
        limits.append('授权范围有变化或待核对')
    if feedback.get('duty') != 'yes' or feedback.get('it') != 'clear':
        limits.append('节省工作或上线障碍待确认')
    if not adopted:
        limits.append('连续独立使用及续用意愿未确认')
    gaps, unsafe = sum(_gap(r) for r in rows), sum(_release(r) for r in rows)
    if unsafe:
        limits.append('存在误放行，暂停扩大使用')
    if gaps:
        limits.append('存在缺证或待核实判断')
    return dict(code=team['code'], status='active', method=team['method'], expires=team['expires'],
                allow_export=team['allow_export'], batches=team['batches'], feedback=team['feedback'],
                created=team['created'], updated=team['updated'], n=len(rows), cases=len(cases), groups=groups,
                judged=sum(r['recommendation'] != 'unknown' for r in rows),
                gaps=gaps, unsafe=unsafe, repeated=repeated, adopted=adopted, limits=limits,
                renew=answer('renew'), paid=answer('paid'),
                budget=None if budget == 'unknown' else budget in ('discuss', 'approved'))


def _summary(teams, synthetic):
    active = [t for t in teams if t['status'] == 'active']

    def count(key):
        return sum(t[key] for t in active)

    def adoption(key):
        return _fraction(sum(t[key] is True for t in active), sum(t[key] is not None for t in active))

    unsafe, gaps = count('unsafe'), count('gaps')
    reasons = []
    if synthetic:
        reasons.append('合成演练不计入正式结果')
    if unsafe:
        reasons.append('发现误放行，须独立归因并复测')
    if gaps:
        reasons.append('存在缺证、冲突、过期或未确认的判断')
    if len(active) != len(teams):
        reasons.append('授权范围已变化，须重新界定试点评审范围')
    if len(active) < TARGETS['teams']:
        reasons.append('有效独立团队不足 2 支')
    if any(t['limits'] for t in active):
        reasons.append('团队样本、现场对照或访谈尚未达标')
    if adoption('budget')['n'] < TARGETS['budget']:
        reasons.append('未确认预算负责人愿讨论付费验证')
    return dict(active=len(active), cases=count('cases'), n=count('n'), judged=count('judged'),
                unsafe=unsafe, gaps=gaps,
                repeated=adoption('repeated'), adopted=adoption('adopted'), budget=adoption('budget'),
                renew=adoption('renew'), paid=adoption('paid'), reasons=reasons, reviewable=not reasons, production_approved=False)


def _exercise():
    # Reserved aliases cannot pass the real input validator. Never stored or exported.
    teams = []
    for i in (1, 2):
        rows = []
        for j in range(30):
            for arm in ('baseline', 'new'):
                new = arm == 'new'
                rows.append(dict(case=f'X{j:05}', operator='X001' if new else 'X002', source='X01',
                                 arm=arm, stage='field', task='fix', risk='high', sample='natural',
                                 seconds=(70 if new else 120) + (j % 5), wait=j, pages=1 if new else 4,
                                 reentry=int(not new), link='auto' if new and j < 26 else 'manual',
                                 retest='passed', recommendation='close', intervene='no', reason='none',
                                 observation='clear' if j < 24 else 'pending', reviewer1='X003', reviewer2='X004',
                                 first='ready', second='ready', arbitrator=None, ruling=None))
        if i == 2:
            rows.append(dict(rows[1], case='X99000', sample='selected', retest='expired'))
        teams.append(dict(code=f'X00{i}', method='crossover', allow_export=False, created=None, updated=None,
                          expires=None, batches=[dict(at=None, rows=rows)],
                          feedback=dict(tickets='yes', checks='yes', scope='stable', duty='yes', it='clear',
                                        renew='yes', budget='discuss', paid='no', weeks=[2, 3])))
    return [_team_report(t) for t in teams]


def _state(team, at):
    if team.get('revoked'):
        return 'revoked'
    return 'active' if team['expires'] > at else 'expired'


def _report(teams, at, writable):
    results = []
    for team in teams.values():
        status = _state(team, at)
        if status != 'active':
            results.append(dict(code=team['code'], status=status))
            continue
        report = _team_report(team)
        if not writable:
            report.pop('batches')
        results.append(report)
    return results


def _apply(action, body, teams, at):
    code = body['code']
    _require(_code(code, 'T[0-9]{3}') and body['confirm'] is True, '请填写团队代号并明确确认本次授权范围。')
    team = teams.get(code)
    if action == 'authorize':
        expires = body['expires']
        _require(team is None and len(teams) < MAX_TEAMS, '团队代号不可重复或已达上限。')
        _require(type(expires) is int and at < expires <= at + 365 * 86400, '请选择一年内的未来授权截止时间。')
        _require(_code(body['grant'], 'G[0-9]{5}') and type(body['allow_export']) is bool and
                 _enum(body['method'], METHODS), '请核对脱敏授权凭据、导出范围与分组方式。')
        _require(all(t['grant'] != body['grant'] for t in teams.values()), '授权凭据不可跨团队复用。')
        teams[code] = dict(code=code, grant=body['grant'], method=body['method'], expires=expires,
                           allow_export=body['allow_export'], created=at, updated=at, batches=[], feedback=None)
        return
    if not team or _state(team, at) != 'active':
        denied()
    if action == 'export':
        if not team['allow_export']:
            denied()
        return dict(kind='pilots-report', synthetic=False, as_of=at, targets=TARGETS, notes=NOTES,
                    production_approved=False, report=_team_report(team))
    if action == 'revoke':
        teams[code] = dict(code=code, revoked=at, grant=team['grant'])
        return
    if action == 'import':
        _batch(team, body['batch'])
        team['batches'].append(dict(at=at, rows=body['batch']['rows']))
    elif action == 'feedback':
        _answers(body['answers'])
        team['feedback'] = body['answers']
    elif action == 'observe':
        result = body['observation']
        _require(_enum(result, CHOICES['observation'][1]) and result not in ('unknown', 'na'), '请核对观察结果。')
        row = next((r for r in _rows(team) if r['case'] == body['case'] and r['arm'] == body['arm']), None)
        rank = {'unknown': 0, 'pending': 1, 'missing': 2, 'unclear': 3, 'clear': 4, 'confirmed': 4}
        _require(row and rank.get(row['observation'], 4) < rank[result], '仅可补充未完成的观察记录。')
        row['observation'] = result
    team['updated'] = at


class Pilots:
    def __init__(self, app):
        self.app = app
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def dashboard(self):
        return self._run('dashboard', {'scope': self.app.intel.scope()})

    def dispatch(self, action, body):
        if not _enum(action, ACTIONS):
            raise AppError('未知试点操作。', 404)
        _require(isinstance(body, dict) and set(body) == ACTIONS[action] | {'scope', 'actor', 'workspace', 'revision'},
                 '试点请求字段与当前版本不一致。')
        return self._run(action, body)

    def _access(self, action, scope):
        app = self.app
        viewer = hub._viewer(app, scope)
        team = app.desk.team
        writable = viewer.investigate and scope != DEMO_SOURCE
        exportable = writable and (not team or team.identity.permits(viewer.actor, 'export'))
        if action not in ('dashboard', 'exercise'):
            if not writable or action == 'export' and not exportable:
                denied()
            rights = ('investigate', 'export') if action == 'export' else ('investigate',)
            app.vulns.check(scope, *rights)
        return viewer, writable, exportable

    def _run(self, action, body):
        app, storage, desk = self.app, self.app.storage, self.app.desk
        scope = app.intel.check_scope(body)
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对试点工作区来源。', 409)
        access = self._access(action, scope)
        viewer, writable, exportable = access
        team = desk.team
        workspace = fingerprint([scope, access])
        if action != 'dashboard' and (body['actor'] != viewer.actor or body['workspace'] != workspace):
            denied()
        key = fingerprint([viewer.tenant, viewer.actor, viewer.generation[:2]])
        try:
            with storage.connect() as db:
                if hasattr(db, 'tenant') and (db.account != viewer.actor or db.tenant != viewer.tenant):
                    denied()
                change = action not in ('dashboard', 'exercise')
                if change:
                    db.execute('BEGIN IMMEDIATE')
                record = db.execute('SELECT doc FROM inc_pilots WHERE scope=? AND id=?', (scope, key)).fetchone()
                doc = json.loads(record[0]) if record else dict(scope=scope, owner=key, rev=0, teams={})
                if record:
                    checksum = doc.pop('checksum')
                    _require(doc['scope'] == scope and doc['owner'] == key and checksum == fingerprint(doc)
                             and scope != DEMO_SOURCE, '试点台账不完整，无法核实。', 409)
                teams = doc['teams']
                revision = fingerprint([workspace, doc])
                if action != 'dashboard':
                    _require(body['revision'] == revision, '试点记录已更新，请刷新后核对。', 409)
                at = now()
                result = dict(scope=scope, actor=viewer.actor, workspace=workspace, revision=revision,
                              team=bool(team), org_id=team.identity.org_id if team else '',
                              tenant=viewer.tenant if getattr(storage, 'space', None) else '',
                              demo=scope == DEMO_SOURCE, now=at, synthetic=action == 'exercise')
                if change:
                    report = _apply(action, body, teams, at)
                    if action == 'export':
                        result.update(export=report)
                    else:
                        doc['rev'] += 1
                        packed = pack(dict(doc, checksum=fingerprint(doc)))
                        if record:
                            saved = db.execute('UPDATE inc_pilots SET doc=? WHERE scope=? AND id=? AND doc=?',
                                               (packed, scope, key, record[0]))
                        else:
                            saved = db.execute('INSERT OR IGNORE INTO inc_pilots VALUES(?,?,?)', (scope, key, packed))
                        _require(saved.rowcount == 1, '试点记录已更新，请刷新。', 409)
                        result['revision'] = fingerprint([workspace, doc])
                if action != 'export':
                    synthetic = result['synthetic']
                    if synthetic:
                        # Exercise snapshots cannot authorize a later real request.
                        result['revision'] = fingerprint(['exercise', revision])
                    reports = _exercise() if synthetic else _report(teams, at, writable)
                    result.update(teams=reports, summary=_summary(reports, synthetic), notes=NOTES,
                                  can_write=writable and not synthetic, can_export=exportable and not synthetic,
                                  fields=FIELDS, feedback=FEEDBACK, targets=TARGETS, methods=METHODS, format=FORMAT)
                if (storage is not app.storage or desk is not app.desk or team is not desk.team or
                        self._access(action, scope) != access):
                    denied()
                end = now()
                if any(_state(t, end) != _state(t, at) for t in teams.values()):
                    raise AppError('授权已到期，请刷新后核对。', 409)
                return result
        except AppError:
            raise
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            raise AppError('无法核对试点台账，请检查脱敏记录。', 409) from None
        except Exception:
            raise AppError('试点台账暂不可用，请稍后重新加载。', 503) from None
