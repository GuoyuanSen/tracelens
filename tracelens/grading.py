"""Local paired replay and human adjudication of frozen, private investigation outputs."""
from itertools import combinations
import json
import re
import time
import zlib

from .analysts import STATES
from .benchmarks import BUILTINS, TAKE, validate
from .comparison import KINDS, local
from .demo import DEMO_SOURCE
from .desk import denied
from .hub import _viewer
from .intelligence import OFFLINE
from .profiles import defaults
from .quality import FACTS, ALIASES, identity
from .replay import pack, unpack, select
from .stixio import canonical, fingerprint
from .tdp import AppError, validate_url


_SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_grading (
    scope TEXT,id TEXT,at INTEGER,rev INTEGER,summary TEXT,doc BLOB,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS grading_recent ON inc_grading(scope,at);
"""
_RULE = 'citation-1'
_ID = re.compile('[a-f0-9]{32}')
_REF = re.compile('[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}')
_SIDES = ('support', 'against')
_CHANGED = '工作区、来源或评测版本已变化，请刷新后重新核对。'
_BROKEN = '无法核实评测记录，请检查当前工作区及数据完整性。'
_BAD = (TypeError, ValueError, KeyError, IndexError, AttributeError, RecursionError, OverflowError, zlib.error)
_EDIT = {'id', 'rev', 'sample', 'reason'}
_ACTIONS = {
    'preview': {'source', 'data', 'authorized'}, 'save': {'source', 'data', 'authorized', 'digest', 'confirm'},
    'detail': {'id'}, 'annotate': _EDIT | {'expected', 'forbidden', 'codes'},
    'correct': _EDIT | {'arm', 'verdict', 'text', 'support', 'against'},
    'review': _EDIT | {'arm', 'decision'}
}


def _text(value, limit):
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]', value)):
        raise AppError(f'请填写有效文本，最多 {limit} 字。')
    return value.strip()


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError()
    return obj


def _labels(evidence, expected, forbidden):
    checked = validate(evidence, expected, forbidden)
    if len(set(forbidden)) != len(forbidden) or len({fingerprint([
            f['code'], f['status'], sorted(f['support']), sorted(f['against'])]) for f in checked}) != len(checked):
        raise AppError('标注项不能重复。')
    return checked


def _import(data):
    if not isinstance(data, str):
        raise AppError('请提供授权的 JSON 样本。')
    try:
        if len(data.encode()) > 49152:
            raise AppError('一次最多导入 48 KiB。', 413)
        batch = json.loads(data.lstrip('\ufeff'), object_pairs_hook=_unique)
        canonical(batch).encode()
    except (ValueError, RecursionError, OverflowError):
        raise AppError('请检查 JSON 编码、格式及重复字段。') from None
    if not isinstance(batch, dict) or batch.keys() != {'title', 'models', 'samples'}:
        raise AppError('批次仅包含 title、models、samples。')
    batch['title'] = _text(batch['title'], 80)
    if not isinstance(batch['models'], list) or len(batch['models']) != 2:
        raise AppError('请提供两份输出的名称和版本。')
    batch['models'] = [_text(v, 80) for v in batch['models']]
    if batch['models'][0] == batch['models'][1]:
        raise AppError('请用版本或运行编号区分两份输出。')
    if not isinstance(batch['samples'], list) or not 1 <= len(batch['samples']) <= 36:
        raise AppError('每批需要 1–36 个样本。')
    keys = set()
    for s in batch['samples']:
        if not isinstance(s, dict) or s.keys() != {'id', 'title', 'evidence', 'expected', 'forbidden', 'outputs'}:
            raise AppError('请核对样本字段。')
        if not isinstance(s['id'], str) or not _REF.fullmatch(s['id']) or s['id'] in keys:
            raise AppError('样本编号无效或重复。')
        keys.add(s['id'])
        s['title'] = _text(s['title'], 100)
        rows = s['evidence']
        if not isinstance(rows, dict) or not 1 <= len(rows) <= 100 or not all(_REF.fullmatch(k) for k in rows):
            raise AppError('每个样本需要 1–100 条带编号的证据摘要。')
        for v in rows.values():
            _text(v, 500)
        _labels(rows, s['expected'], s['forbidden'])
        if not isinstance(s['outputs'], list) or len(s['outputs']) != 2 or s['outputs'] == [None, None]:
            raise AppError('每个样本需按 A、B 顺序提供输出，缺失一侧填 null。')
        for output in s['outputs']:
            if output is None:
                continue
            if not isinstance(output, list) or len(output) > 16:
                raise AppError('每份输出最多 16 条判断。')
            for f in output:
                if (not isinstance(f, dict) or f.keys() != {'text', 'code', 'status', *_SIDES}
                        or f['code'] not in tuple(FACTS) or f['status'] not in tuple(STATES)):
                    raise AppError('请检查结论字段、事实代码和状态。')
                _text(f['text'], 1200)
                # Unknown, repeated and contradictory citations are grading inputs.
                for side in _SIDES:
                    refs = f[side]
                    if (not isinstance(refs, list) or len(refs) > 8
                            or any(not isinstance(k, str) or not _REF.fullmatch(k) for k in refs)):
                        raise AppError('每侧最多 8 个引用编号。')
    if not any(None not in s['outputs'] for s in batch['samples']):
        raise AppError('至少需要一个同时包含 A、B 的样本。')
    return batch


def _findings(rows):
    if rows is None:
        return None
    return [dict(select(f, 'status', *_SIDES), text=f.get('text') or f['conclusion'],
                 code=f.get('code')) for f in rows]


def _evidence(rows):
    # Never include raw event payloads, model profiles, prompts, or connection information.
    return {k: select(v, *TAKE, 'name', 'kind', 'at', 'network', 'actor', 'src', 'dst') for k, v in rows.items()}


def _sample(key, title, rows, outputs, labels=None, **meta):
    return dict(id=key, title=title, evidence=_evidence(rows), outputs=[_findings(o) for o in outputs],
                expected=labels['expected'] if labels else None, forbidden=labels['forbidden'] if labels else [],
                label_id=labels.get('id') if labels else None, label_version=labels.get('version') if labels else None,
                **meta)


def _exercise():
    catalog = defaults()
    configs = []
    for key in ('standard', 'triage'):
        team = catalog['teams'][key]
        roles = ['commander', 'reviewer'] + [r for group in team['groups'] for r in group]
        configs.append(dict(team=team, roles={r: catalog['roles'][r] for r in roles}))
    samples = []
    for key in ('timing', 'dispute', 'business', 'shared'):
        case = BUILTINS[key]
        outputs = [local(cfg, case) for cfg in configs]
        samples.append(_sample(key, case['title'], case['evidence'], outputs, case))
    return dict(title='合成演练 · 四个标注案例', models=[c['team']['name'] + ' · 内置规则' for c in configs],
                samples=samples)


def _variant(arm):
    name = arm['name'] + ' · v' + str(arm['rev'])
    if 'model' in arm and arm.get('model') != arm.get('id'):
        name += ' / '+arm['model']+' · v'+str(arm['model_rev'])
    return name


def _comparison(c, pair):
    trials = {(t['case'], t['round'], t['arm']): t for t in c['trials']}
    if len(trials) != len(c['trials']):
        raise AppError(_BROKEN, 409)
    samples = []
    for case in c['cases']:
        for n in range(1, c['repeat'] + 1):
            arms = [trials[case['id'], n, k] for k in pair]
            outputs = [t['findings'] if t['state'] == 'ok' else None for t in arms]
            samples.append(_sample(case['id']+'-'+str(n), case['title']+' · 第 %d 轮' % n,
                                   case['evidence'], outputs, case, states=[t['state'] for t in arms],
                                   trials=[t['id'] for t in arms]))
    return dict(title=KINDS[c['kind']]+'对比 · '+c['id'][:8]+' · '+pair, samples=samples,
                models=[_variant(c['arms'][k]) for k in pair], origin_at=c['at'], cohort=c['cohort'])


def _run(db, scope, run, role):
    row = db.execute("""SELECT id,doc FROM eval_cases WHERE scope=? AND run=? AND signature=?
                        ORDER BY at DESC,rowid DESC LIMIT 1""", (scope, run['id'], identity(run))).fetchone()
    labels = unpack(row[1]) if row else None
    if labels and (labels['run'] != run['id'] or labels['id'] != row[0] or labels['source'] != 'reviewed'
                   or not labels['evidence'].keys() <= run['evidence'].keys()):
        raise AppError(_BROKEN, 409)
    advice = run.get('advice', {}).get(role)
    team = run.get('configuration', {}).get('team')
    rule = (_variant(team) if team else '协同调查')+' · 本地规则'
    models = [rule, _variant(dict(name=advice['model'], rev=advice['model_rev'])) if advice else None]
    sample = _sample(run['id'], run['target'], run['evidence'],
                     [run['findings'], advice['claims'] if advice else None], labels)
    return dict(title='协同调查 · '+run['target']+(' · '+role if role else ''), models=models, samples=[sample],
                origin_at=run['started_at'], signature=identity(run))


def _incident(app, db, scope, key, rev, doc):
    a, m = doc['assessment'], doc.get('model')
    rows = app.incidents.alerts(db, scope, key)
    refs = {r['id']: 'E%03d' % i for i, r in enumerate(rows, 1)}
    if len(refs) != a['count'] or len(refs) != len(rows):
        raise AppError(_BROKEN, 409)
    rule = dict(text=a['title']+' · '+a['reason'], status='priority',
                support=[refs[k] for k in a['support']], against=[refs[k] for k in a['against']])
    sample = _sample(key, a['title'], {refs[r['id']]: r for r in rows}, [[rule], m['claims'] if m else None])
    sample['outputs'][0][0]['priority'] = a['priority']
    return dict(title='事件研判 · '+a['title'], models=[a['model'], m['name'] if m else None], samples=[sample],
                origin_rev=rev, origin_at=m['at'] if m else a['last'])


def _snapshot(case, snap):
    ai = snap['ai']
    rows = {e['ref']: e for e in snap['analysis']['evidence'][:100]}
    sample = _sample(snap['id'], case['title'], rows, [ai['claims'], None])
    return dict(title='档案研判 · '+case['title'], models=[ai['model'], None], samples=[sample],
                origin_at=ai.get('created_at') or snap['created_at'])


def _sources(app, db, scope, wanted=None):
    """Bound the discovery scan. Resolve POST selections from the same scoped rows."""
    demo = scope == DEMO_SOURCE
    if demo and wanted in (None, 'demo'):
        yield 'demo', '内置演练 · 4 个标注案例', _exercise() if wanted else None
    if not wanted or wanted.startswith('comparison/'):
        for key, raw in db.execute("""SELECT id,doc FROM eval_comparisons WHERE scope=?
                                     ORDER BY at DESC,rowid DESC LIMIT 20""", (scope,)):
            c = unpack(raw)
            if (not c['revealed'] or c['id'] != key or not _ID.fullmatch(key)
                    or any(t['state'] not in ('ok', 'failed', 'skipped') for t in c['trials'])
                    or any(s['source'] != 'reviewed' and not (demo and s['source'] == 'synthetic') for s in c['cases'])):
                continue
            for a, b in combinations(sorted(c['arms']), 2):
                source = 'comparison/'+key+'/'+a+b
                if not wanted or source == wanted:
                    title = KINDS[c['kind']]+'对比 · '+_variant(c['arms'][a])+' / '+_variant(c['arms'][b])+' · '+key[:8]
                    yield source, title, _comparison(c, a+b) if wanted else None
    if not wanted or wanted.startswith('run/'):
        for key, raw in db.execute('SELECT id,doc FROM collaborations WHERE scope=? ORDER BY rowid DESC LIMIT 20',
                                   (scope,)):
            run = json.loads(raw)
            if (run['status'] not in ('finished', 'partial') or run.get('dry') or run['id'] != key
                    or not _ID.fullmatch(key) or run.get('playbook')):
                continue
            # Commander uses the original snapshot's E refs, not the run's N/D/H namespace.
            for role in [r for r in run.get('advice', {}) if r != 'commander'] or ['']:
                source = 'run/'+key+('/'+role if role else '')
                if not wanted or source == wanted:
                    title = '协同调查 · '+run['target']+' · '+key[:8]+(' / '+role if role else '')
                    yield source, title, _run(db, scope, run, role) if wanted else None
    if not wanted or wanted.startswith('incident/'):
        for key, rev, raw in db.execute("""SELECT id,rev,doc FROM inc_events WHERE scope=? AND state!='merged'
                                          ORDER BY last_at DESC,rowid DESC LIMIT 20""", (scope,)):
            source = 'incident/'+key
            if _ID.fullmatch(key) and (not wanted or source == wanted):
                doc = json.loads(raw)
                title = '事件研判 · '+doc['assessment']['title']+' · '+key[:8]+(' / 模型复核' if doc.get('model') else '')
                yield source, title, _incident(app, db, scope, key, rev, doc) if wanted else None
    if not wanted or wanted.startswith('case/'):
        for key, raw in db.execute('SELECT id,document FROM cases ORDER BY updated_at DESC,rowid DESC LIMIT 20'):
            case = json.loads(raw)
            if case['source'] != scope or case['id'] != key or not _ID.fullmatch(key):
                continue
            for snap in reversed(case['snapshots'][-10:]):
                source = 'case/'+key+'/'+snap['id']
                if ((snap.get('ai') or {}).get('claims') and _ID.fullmatch(snap['id'])
                        and (not wanted or source == wanted)):
                    title = '档案研判 · '+case['title']+' · '+snap['id'][:8]
                    yield source, title, _snapshot(case, snap) if wanted else None


def _candidate(app, db, info, body):
    source = body.get('source')
    if not isinstance(source, str) or not source or len(source) > 160:
        raise AppError('请选择一项来源。')
    if source == 'import':
        if info['demo']:
            raise AppError('演练空间仅支持合成记录。', 403)
        if body.get('authorized') is not True:
            raise AppError('请确认已获样本使用授权并剔除演练数据。')
        batch = _import(body.get('data'))
    else:
        if 'data' in body or 'authorized' in body:
            raise AppError('已有记录只允许从服务端读取。')
        match = next(_sources(app, db, info['scope'], source), None)
        if not match:
            raise AppError('记录已变化、不可见或尚未揭晓，请重新选择。', 409)
        batch = match[2]
    batch.update(source=source, rule=_RULE)
    if len(canonical(batch).encode()) > 2*1024*1024:
        raise AppError('来源超过 2 MiB，请拆分为较小的授权样本。', 413)
    digest = fingerprint([info['tenant'], info['actor'], info['scope'], batch])
    return dict(batch, digest=digest, id=digest[:32], rev=0, at=None, history=[])


def _grade(sample, index, annotation):
    output = sample['outputs'][index]
    if output is None:
        return None
    labels = annotation or sample
    expected = labels['expected']
    codes = annotation['codes'][index] if annotation else [f['code'] for f in output]
    comparable = bool(expected) and all(codes)
    totals = dict(correct=0, wrong=0, invalid=0, unchecked=0, citations=0, unsupported=0,
                  errors=0 if comparable else None, missed=None, expected=None)
    checks, hits = [], set()
    for f, raw_code in zip(output, codes):
        code = ALIASES.get(raw_code, raw_code)
        status = 'insufficient' if f['status'] == 'uncertain' else f['status']
        same = [(i, g) for i, g in enumerate(expected or []) if g['code'] == code]
        matches = [(i, g) for i, g in same if g['status'] == status]
        forbidden = code in labels['forbidden']
        error = '禁止结论' if forbidden else '状态不符' if same and not matches else None
        missing = (not f['support'] and status != 'insufficient') or (status == 'conflicted' and not f['against'])
        if missing:
            totals['unsupported'] += 1
        if error and comparable:
            totals['errors'] += 1
        conflict = set(f['support']) & set(f['against'])
        citations = []
        for side in _SIDES:
            seen = set()
            for ref in f[side]:
                if ref not in sample['evidence'] or ref in conflict or ref in seen:
                    result = 'invalid'
                    reason = '编号不存在' if ref not in sample['evidence'] else '正反重叠' if ref in conflict else '重复引用'
                elif not expected or not code or not (same or forbidden):
                    result, reason = 'unchecked', '缺少对应标注'
                elif any(ref in g[side] for _, g in matches):
                    result, reason = 'correct', '与标注一致'
                else:
                    result, reason = 'wrong', error or '证据或方向不符'
                seen.add(ref)
                totals['citations'] += 1
                totals[result] += 1
                citations.append(dict(ref=ref, side=side, result=result, reason=reason))
        attained = []
        if not missing and all(r['result'] == 'correct' for r in citations):
            attained = [i for i, g in matches if all(set(g[k]) <= set(f[k]) for k in _SIDES)]
            hits.update(attained)
        checks.append(dict(code=code, error=error, unsupported=missing, hits=attained, citations=citations))
    missed = None
    if comparable:
        missed = [i for i in range(len(expected)) if i not in hits]
        totals.update(missed=len(missed), expected=len(expected))
    # Existence checks still apply when semantic alignment is unavailable.
    totals['scored'] = sum(totals[k] for k in ('correct', 'wrong', 'invalid')) if comparable else 0
    if not comparable:
        totals['scored'] = sum(1 for c in checks for r in c['citations']
                               if expected and c['code'] and r['result'] != 'unchecked')
    return dict(totals=totals, missed=missed, checks=checks)


def _stats(rows):
    valid = [r for r in rows if r is not None]
    judged = [r for r in valid if r['expected'] is not None]
    out = dict(n=len(rows), available=len(valid), missing=len(rows)-len(valid), labelled=len(judged))
    for key in ('correct', 'wrong', 'invalid', 'unchecked', 'citations', 'unsupported', 'scored',
                'errors', 'missed', 'expected'):
        values = [r[key] for r in valid if r[key] is not None]
        out[key] = sum(values) if values else None
    out['accuracy'] = round(100*out['correct']/out['scored'], 1) if out['scored'] else None
    return out


def _report(batch):
    annotations, latest = {}, {}
    for entry in batch['history']:
        if entry['action'] == 'annotate':
            annotations[entry['sample']] = entry
        else:
            latest[entry['sample'], entry['arm']] = entry
    samples = []
    for s in batch['samples']:
        note = annotations.get(s['id'])
        grades = [_grade(s, i, note) for i in range(2)]
        samples.append(dict(s, grades=grades, annotation=note, reviews=[latest.get((s['id'], i)) for i in range(2)]))
    arms = []
    for i, model in enumerate(batch['models']):
        rows = [s['grades'][i] and s['grades'][i]['totals'] for s in samples]
        paired = [r for s, r in zip(samples, rows) if all(s['grades'])]
        arms.append(dict(_stats(rows), model=model, paired=_stats(paired)))
    summary = dict(select(batch, 'id', 'title', 'at', 'rev', 'source', 'models', 'rule'), arms=arms,
                   n=len(samples), pairs=arms[0]['paired']['n'],
                   pending=sum(e['action'] == 'correct' for e in latest.values()),
                   approved=sum(e.get('decision') == 'approve' for e in latest.values()))
    return dict(batch, samples=samples, summary=summary)


def _edit(batch, action, body, actor):
    if type(body.get('rev')) is not int or batch['rev'] != body['rev']:
        raise AppError(_CHANGED, 409)
    sample = next((s for s in batch['samples'] if s['id'] == body.get('sample')), None)
    if not sample:
        raise AppError('请选择本批次的样本。', 404)
    if len(batch['history']) >= 500:
        raise AppError('本批次已达到 500 条审核记录上限。', 409)
    prior = [e for e in batch['history'] if e['sample'] == sample['id']]
    event = dict(action=action, sample=sample['id'], reason=_text(body.get('reason'), 500), actor=actor,
                 rev=batch['rev']+1, at=int(time.time()))
    if action == 'annotate':
        if prior or (sample['expected'] and all(f['code'] for rows in sample['outputs'] if rows for f in rows)):
            raise AppError('该样本标注已锁定，无法覆盖原标注或审核依据。', 409)
        labels = _labels(sample['evidence'], body.get('expected'), body.get('forbidden'))
        if sample['expected'] and (labels != sample['expected'] or body['forbidden'] != sample['forbidden']):
            raise AppError('请保留原评测案例标注。', 409)
        codes = body.get('codes')
        if not isinstance(codes, list) or len(codes) != 2:
            raise AppError('请逐项核对事实代码。')
        for values, rows in zip(codes, sample['outputs']):
            if not isinstance(values, list) or len(values) != len(rows or []):
                raise AppError('映射数量与原始判断不符。')
            for code, f in zip(values, rows or []):
                if ((f['code'] and code != f['code']) or (not f['code'] and code not in (None, *FACTS))
                        or (f['status'] == 'priority' and code is not None)):
                    raise AppError('只能为缺少事实代码的模型判断补充映射。')
        event.update(codes=codes, expected=labels, forbidden=body['forbidden'])
    else:
        arm = body.get('arm')
        if type(arm) is not int or arm not in (0, 1) or sample['outputs'][arm] is None:
            raise AppError('请选择实际存在的输出。')
        last = next((e for e in reversed(prior) if e.get('arm') == arm), None)
        pending = last and last['action'] == 'correct'
        event['arm'] = arm
        if action == 'correct':
            if pending:
                raise AppError('请先审核上一条纠正。', 409)
            if body.get('verdict') not in ('error', 'omission', 'citation', 'other'):
                raise AppError('请选择纠正类别。')
            for k in _SIDES:
                refs = body.get(k)
                if (not isinstance(refs, list) or len(refs) > 8
                        or any(not isinstance(v, str) or v not in sample['evidence'] for v in refs)
                        or len(set(refs)) != len(refs)):
                    raise AppError('纠正只能引用样本中的有效编号，每侧最多 8 条。')
            if set(body['support']) & set(body['against']):
                raise AppError('正反引用不能重叠。')
            if sample['evidence'] and not (body['support'] or body['against']):
                raise AppError('请至少列出一条纠正依据。')
            event.update(select(body, 'verdict', *_SIDES), text=_text(body.get('text'), 1200))
        else:
            if not pending:
                raise AppError('没有待审核的纠正。', 409)
            if body.get('decision') not in ('approve', 'reject'):
                raise AppError('请选择通过或退回。')
            event.update(decision=body['decision'], correction=last['rev'])
    batch['history'].append(event)
    batch['rev'] = event['rev']


def _seal(info, payload):
    return fingerprint([info['tenant'], info['actor'], info['scope'], payload])


def _store(db, info, batch, report):
    summary = report['summary']
    record = canonical(dict(summary, binding=_seal(info, summary)))
    doc = pack(dict(batch, binding=_seal(info, batch)))
    if batch['rev'] == 1:
        result = db.execute('INSERT OR IGNORE INTO inc_grading VALUES(?,?,?,?,?,?)',
                            (info['scope'], batch['id'], batch['at'], 1, record, doc))
    else:
        result = db.execute('UPDATE inc_grading SET rev=?,summary=?,doc=? WHERE scope=? AND id=? AND rev=?',
                            (batch['rev'], record, doc, info['scope'], batch['id'], batch['rev']-1))
    if result.rowcount != 1:
        raise AppError('该批次已保存或版本冲突，请刷新后查看。', 409)


def _open(info, row, detail=False):
    key, at, rev, raw = row
    value = unpack(raw) if detail else json.loads(raw)
    binding = value.pop('binding')
    if (value['id'] != key or value['rev'] != rev or value['at'] != at or value['rule'] != _RULE
            or _seal(info, value) != binding):
        raise AppError(_BROKEN, 409)
    return value


class Grading:
    def __init__(self, app):
        self.app, self.store, self.team = app, app.storage, app.desk.team
        with self.store.connect() as db:
            db.executescript(_SCHEMA)

    def _access(self, scope, write=False):
        app = self.app
        if (app.storage is not self.store or app.desk.team is not self.team or app.collab.store is not self.store
                or app.evaluation.store is not self.store):
            denied()
        viewer = _viewer(app, scope)
        if write:
            if not viewer.investigate:
                denied()
            app.vulns.check(scope, 'investigate')
        demo = scope == DEMO_SOURCE
        source = None
        if not demo:
            p = app.sources.selected()
            if (p['url'] or OFFLINE) != scope or (scope != OFFLINE and validate_url(scope, origin_only=True) != scope):
                raise AppError(_CHANGED, 409)
            source = [p['id'], p['enabled'], p['ready']]
        offline = app.sources.offline()
        return dict(scope=scope, tenant=viewer.tenant, actor=viewer.actor, demo=demo, offline=offline,
                    team=bool(self.team), can_manage=viewer.investigate,
                    context=fingerprint([scope, viewer, source, offline, _RULE]))

    @staticmethod
    def _check_db(db, info):
        if hasattr(db, 'tenant') and (db.tenant != info['tenant'] or db.account != info['actor']):
            denied()

    def dashboard(self):
        scope = self.app.intel.scope()
        info = self._access(scope)
        with self.store.connect() as db:
            self._check_db(db, info)
            try:
                history = [_open(info, row) for row in db.execute("""SELECT id,at,rev,summary FROM inc_grading
                           WHERE scope=? ORDER BY at DESC,rowid DESC LIMIT 51""", (scope,))]
            except _BAD:
                raise AppError(_BROKEN, 409) from None
            sources, gap = [], False
            try:
                for key, name, _ in _sources(self.app, db, scope):
                    sources.append(dict(key=key, name=name))
            except _BAD:
                gap = True
        if self._access(scope) != info:
            raise AppError(_CHANGED, 409)
        return dict(info, history=history[:50], limited=len(history) > 50, sources=sources, gap=gap,
                    facts=FACTS, statuses=STATES, rule=_RULE)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in _ACTIONS:
            raise AppError('未知研判评测操作。', 404)
        if not isinstance(body, dict) or body.keys() - _ACTIONS[action] - {'scope', 'context'}:
            raise AppError('评测参数无效。')
        scope = self.app.intel.check_scope(body)
        write = action not in ('detail', 'preview')
        info = self._access(scope, write)
        if body.get('context') != info['context']:
            raise AppError(_CHANGED, 409)
        if action == 'preview':
            self.app.vulns.check(scope, 'investigate')
            if not info['can_manage']:
                denied()
        with self.store.lock, self.app.desk.connect(write) as db:
            self._check_db(db, info)
            if self._access(scope, write) != info:
                raise AppError(_CHANGED, 409)
            try:
                if action in ('preview', 'save'):
                    batch = _candidate(self.app, db, info, body)
                    if write:
                        if body.get('confirm') is not True:
                            raise AppError('请确认来源授权并核对当前预览。')
                        if body.get('digest') != batch['digest']:
                            raise AppError(_CHANGED, 409)
                        batch.update(rev=1, at=int(time.time()), actor=info['actor'])
                else:
                    key = body.get('id')
                    if not isinstance(key, str) or not _ID.fullmatch(key):
                        raise AppError('请指定有效批次。')
                    row = db.execute('SELECT id,at,rev,doc FROM inc_grading WHERE scope=? AND id=?',
                                     (scope, key)).fetchone()
                    if not row:
                        raise AppError('评测批次不存在。', 404)
                    batch = _open(info, row, True)
                    if write:
                        _edit(batch, action, body, info['actor'])
                report = _report(batch)
                if write:
                    _store(db, info, batch, report)
            except _BAD:
                raise AppError(_BROKEN, 409) from None
            if self._access(scope, write) != info:
                raise AppError(_CHANGED, 409)
            return dict(info, batch=report)
