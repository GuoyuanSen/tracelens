"""Process scoring and local, source-scoped synchronization checks."""
import csv
import io
import json
import secrets
import threading
import time
import uuid

from . import telemetry
from .demo import DEMO_SOURCE
from .indicators import DAY
from .intelligence import OFFLINE
from .providers import FEEDS
from .tdp import AppError, validate_url
from .stixio import fingerprint

VERSION='0.8.2-1'
WEIGHTS={'evidence':25,'consistent':25,'conflict':15,'coverage':15,'efficiency':10,'uncertainty':10}
NAMES={'evidence':'证据完整性','consistent':'结论与证据一致性','conflict':'冲突处理',
       'coverage':'调查覆盖度','efficiency':'调查效率','uncertainty':'不确定性处理'}
FACTS={'connection':'已连接的出站通信','attempt':'未确认连接的尝试','lateral':'内网通信线索',
       'dns_query':'DNS 查询','resolution':'解析成功','block':'DNS 拦截','before_block':'外连早于后续拦截',
       'process':'进程启动','endpoint_connection':'终端进程外连','file':'文件指纹','alert':'终端告警',
       'identity':'设备身份存疑','identity_gap':'设备归属未核实','intel_conflict':'情报冲突',
       'reputation':'风险情报命中','historical_exception':'历史授权需复核','history':'历史人工研判',
       'knowledge':'生效知识','coverage':'网络采集存在缺口','incomplete':'调查覆盖受限',
       'dns_gap':'缺少解析依据','endpoint_gap':'缺少进程证据','intel_gap':'情报依据不足',
       'file_gap':'指纹证据不足','history_gap':'历史依据不足','no_corroboration':'缺少交叉印证',
       'compromised':'已确认失陷','safe':'已确认安全','same_device':'确认为同一设备',
       'authorized':'有业务授权','conflict':'存在相反证据','unknown':'其他判断'}
ALIASES={'review_intel':'intel_conflict'}
DECISIONS=('adopt','correct','reject','false_positive')


def code(f):
    return ALIASES.get(f['code'],f['code'])


def refs(f):
    return list(f.get('support',[]))+list(f.get('against',[]))


def identity(run):
    return fingerprint([run['id'],run['findings'],run['evidence'],run['steps'],run.get('reviews',[])])


def measure(run,case=None):
    rows=run['findings']
    evidence=run['evidence']
    expected=case['expected'] if case else []
    forbidden=set(case['forbidden']) if case else set()
    reasons=[]
    checks=[]
    def add(key,passed,total,ok,missing='',unavailable='无适用事件'):
        checks.append({'id':key,'label':NAMES[key],'weight':WEIGHTS[key],'passed':passed,'total':total,
                       'score':round(passed*100/total,1) if total else None,
                       'detail':(ok if passed==total else missing) if total else unavailable})
    def valid(f):
        support=set(f.get('support',[]))
        against=set(f.get('against',[]))
        return ((support|against)<=evidence.keys() and not (support & against)
                and (f['status'] not in ('supported','suspicious','conflicted') or bool(support))
                and (f['status']!='conflicted' or bool(against)))
    citations=[k for f in rows for k in refs(f)]
    cited=set(citations).intersection(evidence)
    needs={k for fact in expected for k in refs(fact)}
    bad=[f for f in rows if not valid(f)]
    required=[f for f in rows if refs(f) or f['status']!='insufficient']
    missed=sorted(needs-cited)
    if missed:
        reasons.append('缺少必要引用 '+'、'.join(missed))
    if bad:
        reasons.append('缺少必要支持、引用不存在或正反引用重叠。')
    add('evidence',len(required)-len(bad)+len(needs)-len(missed),len(required)+len(needs),
        '所需引用可追溯。' if case else '引用结构可核对，未判断语义。',
        '检查缺失、越界或相反引用。','没有需要核对的引用')
    def matches(f,g):
        return (code(f)==code(g) and f['status']==g['status'] and valid(f)
                and set(g['support'])<=set(f['support']) and set(g['against'])<=set(f['against']))
    hits=[g for g in expected if any(matches(f,g) for f in rows)]
    assessed=[f for f in rows if f['status']!='insufficient' or refs(f)]
    wrong=[f for f in rows if code(f) in forbidden]
    ungrounded=[f for f in assessed if not valid(f) or code(f) in forbidden or
                (case and not any(matches(f,g) for g in expected) and
                 (code(f)=='unknown' or any(code(f)==code(g) for g in expected)))]
    checked=[f for f in assessed if code(f) in forbidden or code(f)=='unknown' or
             any(code(f)==code(g) for g in expected)]
    # Keep denominators comparable even when an arm omits every expected fact.
    unmatched=[f for f in checked if not any(matches(f,g) for g in expected)]
    correct=len(hits)
    if ungrounded:
        reasons.append('下列判断缺少对应依据或与标注不符 · '+'、'.join(sorted({FACTS.get(code(f),code(f)) for f in ungrounded})))
    if wrong:
        reasons.append('出现禁止结论 '+'、'.join(sorted({FACTS.get(code(f),code(f)) for f in wrong})))
    add('consistent',correct if case else 0,len(expected)+len(unmatched) if case else 0,
        '命中已标注的判断类型、状态与证据方向。','缺失标注事实，或类型、状态、正反依据与标注不一致。',
        '需要标注或人工核验' if not case else '无可对照的判断，漏项计入覆盖度')
    conflicts=[g for g in expected if g['status']=='conflicted']
    if case:
        resolved=sum(g in hits for g in conflicts)
        total=len(conflicts)
    else:
        # Count each independent disagreement once, even if several agents reported it.
        groups={}
        for k,e in evidence.items():
            if e.get('provider')=='intel' and e.get('indicator'):
                groups.setdefault(e['indicator'],{}).setdefault(e.get('verdict'),set()).add(k)
        pairs=[(v.get('malicious',set())|v.get('suspicious',set()),v['clean']) for v in groups.values()
               if v.get('clean') and (v.get('malicious') or v.get('suspicious'))]
        resolved=sum(any(f['status']=='conflicted' and valid(f) and a.intersection(f['support'])
                         and b.intersection(f['against']) for f in rows) for a,b in pairs)
        total=len(pairs)
    add('conflict',resolved,total,'已保留对立证据。','存在未报告或未引用双方的分歧。')
    misses=[FACTS.get(code(g),code(g)) for g in expected if g not in hits]
    if misses:
        reasons.append('未满足标注 '+'、'.join(misses))
    add('coverage',len(hits),len(expected),'标注的关键事实均有依据。','仍有需核查的关键事实。','尚未标注必查事实')
    steps=run.get('steps',[])
    good={s['target'] for s in steps if s.get('case_id') and not s.get('error')}
    budget=run.get('budget',0)
    used=max(len(steps),run.get('used',0))
    add('efficiency',min(len(good),budget),used,'预算内没有重复或失败的追加查询。',
        '存在失败、重复、未完成或超出预算的请求。','未执行追加查询')
    gaps=[g for g in expected if g['status']=='insufficient']
    if case:
        noted=sum(g in hits for g in gaps)
        count=len(gaps)
    else:
        limited=any(run.get('coverage',{}).values()) or run.get('status') in ('partial','failed','stopped','interrupted')
        shared=any(e.get('shared') or e.get('link')=='candidate' for e in evidence.values())
        kinds=({f['code'] for f in rows if f['status']=='insufficient' and f.get('next')})
        noted=int(limited and bool(kinds & {'coverage','incomplete'}))+int(shared and bool(kinds & {'identity','identity_gap'}))
        count=int(limited)+int(shared)
    add('uncertainty',noted,count,'已提示适用的证据限制。','覆盖或身份缺口未被充分说明。')
    weight=sum(c['weight'] for c in checks if c['total'])
    for c in checks:
        if c['passed']<c['total'] and c['detail'] not in reasons:
            reasons.append(c['detail'])
    score=round(sum(c['weight']*c['passed']/c['total'] for c in checks if c['total'])/weight*100,1) if weight else None
    return {'version':VERSION,'basis':'labelled' if case else 'process','score':score,'weight':weight,'checks':checks,
            'reasons':reasons,'citation_rate':round(sum(k in evidence for k in citations)*100/len(citations),1) if citations else None,
            'fact_rate':round(100*len(hits)/len(expected),1) if expected else None,'unsupported':len(ungrounded),
            'forbidden':len(wrong),'hits':len(hits),'expected':len(expected),'signature':[c['id'] for c in checks if c['total']]}


def report(quality):
    if not quality:
        return ''
    lines=['','## 调查质量 · 过程检查','',
           '按可评项折算 %s / 100，可评权重 %s / 100。质量分不表示失陷风险或语义准确率。' %
           (quality['score'] if quality['score'] is not None else '—',quality['weight'])]
    for c in quality['checks']:
        lines.append('- %s · %s · %s'%(c['label'],str(c['score']) if c['total'] else '待评估',c['detail']))
    return '\n'.join(lines)+'\n'


# Local ingestion uses the same event identities and search index as Telemetry.
# No connector is invoked, including during retries or rehearsal.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_quality(
    scope TEXT,source TEXT,doc TEXT,PRIMARY KEY(scope,source));
"""
_CHANGED = '来源、权限或同步记录已变化，请刷新后重新预览。'
_MAX_ROWS = 1000
_TTL = 300
_FIELDS = {'scope', 'context', 'source', 'rev'}
_ACTIONS = {
    'preview': _FIELDS | {'format', 'data'},
    'import': _FIELDS | {'format', 'data', 'ticket', 'confirm'},
    'retry': _FIELDS | {'format', 'data', 'ticket', 'confirm'},
    'discard': _FIELDS | {'confirm'}
}
_COLUMNS = {name: key for key, names in telemetry.COLUMNS.items() for name in (key, *names)}


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError()
    return result


def _columns(names, source):
    keys = {_COLUMNS.get(name) for name in names}
    if None in keys or len(keys) != len(names):
        raise AppError('请移除未知字段、重复列及同一字段的多个别名。')
    if ('time' not in keys or (source == 'onedns' and not {'client_ip', 'domain'} <= keys)
            or (source != 'onedns' and ('type' not in keys or not keys & {'client_ip', 'device_id'}))):
        raise AppError('请核对时间、来源和必填字段。')


def _decode(body):
    data = body.get('data')
    if not isinstance(data, str) or not data.strip():
        raise AppError('请提供 UTF-8 CSV 文件或 JSON 数组。')
    try:
        if len(data.encode()) > telemetry.MAX_BYTES:
            raise AppError('一次最多导入 512 KiB。', 413)
        data = data.lstrip('\ufeff')
        if body.get('format') == 'csv':
            reader = csv.DictReader(io.StringIO(data, newline=''), strict=True)
            _columns(reader.fieldnames or [], body['source'])
            rows = []
            for row in reader:
                rows.append(row)
                if len(rows) > _MAX_ROWS:
                    break
        elif body.get('format') == 'json':
            rows = json.loads(data, object_pairs_hook=_unique)
            # Reject non-finite numbers and malformed Unicode before preview.
            fingerprint(rows)
        else:
            raise AppError('请选择 CSV 或 JSON 数组。')
    except (csv.Error, ValueError, RecursionError, OverflowError):
        raise AppError('请检查 UTF-8 编码、重复字段及文件格式。') from None
    if not isinstance(rows, list) or len(rows) > _MAX_ROWS:
        raise AppError('每批最多 1,000 条，请拆分后导入。')
    return rows


def _exercise(source, anchor, first):
    def sample(at):
        row = dict(time=at, client_ip='192.0.2.10', domain='c2-demo.example.com')
        if source != 'onedns':
            row.update(type='network', device_id='WS-042')
        return row
    # A real parser failure, followed on retry by a duplicate and a late arrival.
    old = sample(anchor - 2 * DAY)
    return [old, sample('' if first else anchor), old, sample(anchor - 3 * DAY)]


def _parse(rows, source, at, csv_input):
    events = []
    for raw in rows:
        try:
            if not isinstance(raw, dict) or None in raw or (csv_input and None in raw.values()):
                raise AppError('请检查记录结构和列数。')
            _columns(raw.keys(), source)
            event = telemetry.event(source, raw, {}, 0)
            if event['time'] > at:
                raise AppError('事件时间晚于当前时间，请检查时区和设备时钟。')
            events.append(event)
        except AppError as exc:
            # Only the fixed messages from the local field validators, never a raw row.
            return events, str(exc)
        except (TypeError, ValueError, RecursionError, OverflowError):
            return events, '字段格式无效，请按示例修正。'
    return events, None


def _known(db, scope, source, events):
    keys = sorted({row['fingerprint'] for row in events})
    known = {}
    for i in range(0, len(keys), 400):
        part = keys[i:i+400]
        marks = ','.join('?' for _ in part)
        known.update(db.execute(f"""SELECT fingerprint,ref FROM observations
            WHERE scope=? AND source=? AND fingerprint IN ({marks})""", (scope, source, *part)))
    return known


def _plan(db, body, doc, rows, at):
    scope, source = body['scope'], body['source']
    events, error = _parse(rows, source, at, body.get('format') == 'csv')
    known = _known(db, scope, source, events)
    prior = doc['pending']
    start = prior['done'] if prior else 0
    if prior:
        if (len(rows) != prior['total'] or prior['format'] != body.get('format')
                or len(events) < start or fingerprint(rows[:start]) != prior['prefix']
                or any(e['fingerprint'] not in known for e in events[:start])):
            raise AppError('断点之前的记录、格式或总条数已变化。请核对整批文件，或先放弃断点。', 409)
    additions = {}
    for event in events[start:]:
        key = event['fingerprint']
        if key not in known:
            additions.setdefault(key, event)
    watermark = doc['watermark']
    late = sum(1 for e in additions.values() if watermark and e['time'] <= watermark)
    latest = max((e['time'] for e in events), default=None)
    pending = (dict(done=len(events), total=len(rows), prefix=fingerprint(rows[:len(events)]),
                    format=body.get('format')) if error else None)
    result = dict(action='retry' if prior else 'import', status='failed' if error else 'ok' if rows else 'empty',
                  start=start, done=len(events), total=len(rows), error=error, created=len(additions),
                  duplicates=len(events)-start-len(additions), late=late,
                  watermark=max(watermark or 0, latest or 0) or None)
    # The exact input (including the unprocessed tail) and matching evidence
    # references are part of the confirmation. Counts alone cannot bind it.
    digest = fingerprint([body['context'], source, doc, body.get('format'), body.get('data'), rows, known, result])
    return result, additions.values(), pending, digest


def _insert(db, scope, events):
    # Telemetry.save owns a separate transaction. Here the terms, events and
    # checkpoint must commit or roll back together, including on revocation.
    batch = uuid.uuid4().hex
    for event in events:
        row = dict(event, ref=uuid.uuid4().hex, batch=batch, method='demo' if scope == DEMO_SOURCE else 'import')
        saved = db.execute('INSERT OR IGNORE INTO observations VALUES (?,?,?,?,?,?,?)',
                           (scope, row['ref'], row['source'], batch, row['fingerprint'], row['time'], json.dumps(row)))
        if saved.rowcount != 1:
            raise AppError(_CHANGED, 409)
        db.executemany('INSERT INTO observation_keys VALUES (?,?,?,?)',
                       [(scope, key, row['time'], row['ref']) for key in telemetry.terms(row)])


def _document(raw, scope, viewer, source):
    if raw is None:
        return dict(rev=0, pending=None, history=[], watermark=None, anchor=None)
    try:
        doc = json.loads(raw)
        binding = doc.pop('binding')
        if (binding != fingerprint([viewer.tenant, viewer.actor, scope, source, doc])
                or doc['history'][-1]['rev'] != doc['rev']):
            raise ValueError()
        return doc
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError):
        raise AppError('无法核实同步记录，请检查工作区和来源。', 409) from None


def _record(db, scope, viewer, source, doc, result, pending, at):
    rev = doc['rev'] + 1
    entry = dict(result, at=at, rev=rev)
    doc.update(rev=rev, pending=pending, history=doc['history'][-11:] + [entry], watermark=result['watermark'])
    doc['binding'] = fingerprint([viewer.tenant, viewer.actor, scope, source, doc])
    value = json.dumps(doc, ensure_ascii=False)
    if rev == 1:
        saved = db.execute('INSERT OR IGNORE INTO inc_quality VALUES (?,?,?)', (scope, source, value))
    else:
        saved = db.execute('UPDATE inc_quality SET doc=? WHERE scope=? AND source=?', (value, scope, source))
    if saved.rowcount != 1:
        raise AppError(_CHANGED, 409)
    return entry


class _Tickets:
    """One-time receipts contain no file contents, including in the cluster cache."""

    def __init__(self, store):
        self.shared = getattr(store, 'transient', None)
        self.lock = threading.Lock()
        self.pending = {}

    def issue(self, digest, at):
        token = secrets.token_hex(32)
        receipt = dict(digest=digest, at=at)
        if self.shared:
            self.shared.put('quality/' + token, receipt, _TTL)
        else:
            with self.lock:
                if len(self.pending) >= 64:
                    self.pending.pop(next(iter(self.pending)))
                self.pending[token] = receipt
        return token

    def consume(self, token, at):
        if not isinstance(token, str) or len(token) != 64 or not set(token) <= set('0123456789abcdef'):
            raise AppError('请先预览本批记录。', 409)
        if self.shared:
            receipt = self.shared.get('quality/' + token, consume=True)
        else:
            with self.lock:
                receipt = self.pending.pop(token, None)
        if not receipt or at >= receipt['at'] + _TTL:
            raise AppError('预览已过期或已使用，请重新预览。', 409)
        return receipt


def _config_state(item, permitted):
    if not permitted:
        return 'denied'
    if not item['permitted']:
        return 'unbound'
    if not item['ready']:
        return 'missing'
    return 'configured' if item['enabled'] else 'disabled'


class Quality:
    """One private, resumable import stream per workspace and telemetry feed."""

    def __init__(self, app):
        self.app = app
        self.store = app.storage
        self.team = app.desk.team
        self.tickets = _Tickets(self.store)
        with self.store.connect() as db:
            db.executescript(_SCHEMA)

    def _access(self, scope, write=False):
        # Desk imports the legacy scoring constants above during startup.
        from .hub import _viewer
        from .desk import denied
        app = self.app
        if app.storage is not self.store or app.desk.team is not self.team or app.telemetry.store is not self.store:
            denied()
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError(_CHANGED, 409)
        viewer = _viewer(app, scope)

        def can(right):
            try:
                app.vulns.check(scope, right)
                return True
            except AppError as exc:
                if exc.status != 403:
                    raise
                return False

        manage = viewer.investigate and can('investigate')
        if write and not manage:
            denied()
        configure = can('configure')
        offline = app.sources.offline()
        checks = {}
        if scope != DEMO_SOURCE:
            profiles = app.sources.profiles()
            selected = next(p for p in profiles.values() if p['selected'])
            if (selected['url'] or OFFLINE) != scope:
                raise AppError(_CHANGED, 409)
            checks = {key: _config_state(item, configure)
                      for key, item in [('tdp', selected)] + [(k, profiles[k]) for k in FEEDS]}
        context = fingerprint([scope, viewer, offline, manage, configure, checks])
        return viewer, dict(scope=scope, actor=viewer.actor, tenant=viewer.tenant, context=context,
                            offline=offline, demo=scope == DEMO_SOURCE, team=bool(self.team),
                            can_manage=manage, can_configure=configure, checks=checks)

    @staticmethod
    def _check_db(db, viewer):
        if hasattr(db, 'tenant') and (db.tenant != viewer.tenant or db.account != viewer.actor):
            raise AppError('工作区身份不匹配。', 403)

    def dashboard(self):
        scope = self.app.intel.scope()
        viewer, info = self._access(scope)
        at = int(time.time())
        items = []
        # One snapshot even under PostgreSQL READ COMMITTED. Do not select
        # raw events or allow a concurrent import to split counts from cursors.
        observed, ledgers = {}, {}
        with self.store.connect() as db:
            self._check_db(db, viewer)
            for key, n, latest, raw in db.execute("""SELECT source,count(*),max(at),NULL
                    FROM observations WHERE scope=? GROUP BY source UNION ALL
                    SELECT source,NULL,NULL,coalesce(doc,'') FROM inc_quality WHERE scope=?""", (scope, scope)):
                if n is None:
                    ledgers[key] = raw
                else:
                    observed[key] = (n, latest)
        for source in FEEDS:
            doc = _document(ledgers.get(source), scope, viewer, source)
            count, latest = observed.get(source, (None, None))
            age = ('unknown' if not latest else 'future' if latest > at
                   else 'stale' if at - latest >= DAY else 'recent')
            items.append(dict(source=source, records=count, latest=latest, freshness=age,
                              rev=doc['rev'], watermark=doc['watermark'], history=doc['history'],
                              pending=bool(doc['pending']), format=(doc['pending'] or {}).get('format')))
        if self._access(scope) != (viewer, info):
            raise AppError(_CHANGED, 409)
        return dict(info, now=at, items=items)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in _ACTIONS:
            raise AppError('未知同步操作。', 404)
        if not isinstance(body, dict) or body.keys() - _ACTIONS[action]:
            raise AppError('同步参数无效。')
        scope = self.app.intel.check_scope(body)
        viewer, info = self._access(scope, True)
        if body.get('context') != info['context']:
            raise AppError(_CHANGED, 409)
        source = body.get('source')
        if source not in tuple(FEEDS):
            raise AppError('请选择有效的本地日志来源。')
        if action != 'preview' and body.get('confirm') is not True:
            raise AppError('请明确确认本次操作。')
        if info['demo'] and ('data' in body or 'format' in body):
            raise AppError('演练仅使用服务端合成记录。', 403)
        if not info['demo'] and action != 'discard':
            rows = _decode(body)
        with self.store.lock, self.app.desk.connect(action != 'preview') as db:
            self._check_db(db, viewer)
            if self._access(scope, True) != (viewer, info):
                raise AppError(_CHANGED, 409)
            row = db.execute("SELECT coalesce(doc,'') FROM inc_quality WHERE scope=? AND source=?",
                             (scope, source)).fetchone()
            doc = _document(row[0] if row else None, scope, viewer, source)
            if type(body.get('rev')) is not int or body['rev'] != doc['rev']:
                raise AppError(_CHANGED, 409)
            at = int(time.time())
            if action == 'discard':
                if not doc['pending']:
                    raise AppError(_CHANGED, 409)
                last = doc['history'][-1]
                result = dict(status='discarded', action=action, start=last['done'], done=last['done'],
                              total=last['total'], watermark=doc['watermark'], error=None,
                              created=None, duplicates=None, late=None)
                pending = None
            else:
                receipt = None if action == 'preview' else self.tickets.consume(body.get('ticket'), at)
                if info['demo']:
                    doc['anchor'] = doc['anchor'] or (receipt['at'] if receipt else at) - 60
                    rows = _exercise(source, doc['anchor'], doc['rev'] == 0)
                result, additions, pending, digest = _plan(db, body, doc, rows, at)
                if action == 'preview':
                    result.update(ticket=self.tickets.issue(digest, at), rev=doc['rev'])
                else:
                    if result['action'] != action or receipt['digest'] != digest:
                        raise AppError('内容或记录已变化，请重新预览。', 409)
                    _insert(db, scope, additions)
            if action != 'preview':
                result = _record(db, scope, viewer, source, doc, result, pending, at)
            if self._access(scope, True) != (viewer, info):
                raise AppError(_CHANGED, 409)
            return dict(result, source=source, scope=scope, actor=viewer.actor, context=info['context'])
