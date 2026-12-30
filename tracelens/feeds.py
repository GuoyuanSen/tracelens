"""Offline enterprise deltas. One confirmed batch and its local projections commit together."""
from collections import defaultdict
import json
import re

from . import asset_inventory, integration_registry, integration_tickets, ownership, repair_sla, repairs, tickets
from .cloud_import import _CREDENTIAL
from .demo import DEMO_SOURCE
from .desk import denied, now
from .fix_planner import _known
from .memory_index import pack
from .tdp import AppError
from .triage import fingerprint
from .vuln_links import canonical_asset_id

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_feeds(
    scope TEXT,id TEXT,rev INTEGER,doc TEXT NOT NULL,PRIMARY KEY(scope,id,rev));"""
KINDS = ('cmdb', 'ticket', 'retest')
FORMAT = 'tracelens.feeds/1'
MAX_BYTES = 256 * 1024
MAX_ROWS = 100
PAGE_SIZE = 12
COMMON = {'scope', 'workspace', 'actor', 'rev'}
FIELDS = {'grant': {'reference'}, 'revoke': {'reference'}, 'ingest': {'content'}, 'retry': {'content', 'issue'}}
REQUIRED = {
    'cmdb': ownership.REQUIRED,
    'ticket': {'order_id', 'round', 'state'},
    'retest': {'order_id', 'round', 'component', 'cve', 'result', 'version'},
}
OPTIONAL = {'cmdb': {'ip', 'node'}, 'ticket': {'version'}, 'retest': {'ip', 'node'}}
CHANGED = '来源、授权、批次或业务依据已变化，请刷新后重新预览。'


def _identifier(value, size=64):
    return (isinstance(value, str) and len(value) <= size and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]*', value)
            and _known(value) and not _CREDENTIAL.search(value))


def _file(body, demo):
    content = body['content']
    if not isinstance(content, str) or len(content) > MAX_BYTES:
        raise AppError('请提供 256 KiB 以内的 UTF-8 JSON 文件。')
    try:
        raw = content.removeprefix('\ufeff').encode()
        if len(raw) > MAX_BYTES:
            raise AppError('文件不得超过 256 KiB。', 413)
        data = integration_registry._json(raw)
        # Reject escaped invalid Unicode and overflowing numbers before hashing.
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, RecursionError, OverflowError):
        raise AppError('文件应为 UTF-8 JSON 对象，不允许重复字段或无效数值。') from None
    if (set(data) != {'format', 'demo', 'kind', 'source', 'records'} or data['format'] != FORMAT
            or data['demo'] is not demo or data['kind'] != body['kind'] or data['source'] != body['source']):
        raise AppError('文件格式、演练标记、接入类型或来源与当前授权不符。')
    rows = data['records']
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROWS:
        raise AppError(f'每批须有 1 至 {MAX_ROWS} 条记录。')
    return rows


def _fields(kind, raw):
    required = {'key', 'observed', 'asset_id'} | REQUIRED[kind]
    if not required <= raw.keys() <= required | OPTIONAL[kind]:
        raise AppError('请按契约补齐必填字段，移除多余字段和敏感内容。')
    for name, value in raw.items():
        if name in ('observed', 'round'):
            continue
        if ownership._safe(value, 256, '字段') != value or (name in required - {'state', 'result'} and not _known(value)):
            raise AppError('必填值不可为空、使用占位符或含首尾空格。')
    if kind != 'cmdb' and (not re.fullmatch('[0-9a-f]{32}', raw['order_id'])
                           or type(raw['round']) is not int or raw['round'] < 1):
        raise AppError('请核对整改工单 ID 和轮次。')


def _stream(event):
    return event['kind'], event['source']


class Journal:
    """Rebuild per-source watermarks, pending failures and exact version identities from the audit."""
    def __init__(self, db, scope, owner, actor):
        self.history, self.rows = [], []
        self.grants, self.water, self.issues, self.latest, self.versions = {}, {}, {}, {}, {}
        self.rev = 0
        query = 'SELECT rev,doc FROM inc_feeds WHERE scope=? AND id=? ORDER BY rev'
        for rev, value in db.execute(query, (scope, owner)):
            event = json.loads(value)
            if event['actor'] != actor or rev != self.rev + 1 or event['rev'] != rev:
                raise AppError('接入记录不完整，请检查工作区审计。', 409)
            self.rev = rev
            kind, source = stream = _stream(event)
            rows = event.pop('rows')
            self.history.append(event)
            if event['op'] in ('grant', 'revoke'):
                self.grants[kind] = event
            self.water[stream] = event['watermark']
            for item in rows:
                row = dict(item, kind=kind, source=source, rev=rev, at=event['at'])
                self.rows.append(row)
                self.index(stream, row)

    def index(self, stream, row):
        key = (*stream, row['key'])
        if row.get('retry'):
            self.issues.pop(row['retry'], None)
        if row['status'] == 'isolated':
            self.issues[row['issue']] = row
        else:
            self.issues.pop(row['issue'], None)
            if row['status'] == 'applied':
                self.latest[key] = row
            if row['status'] in ('applied', 'historical'):
                self.versions[key + (row['observed'],)] = row

    def page(self, view, page, kind):
        if view == 'audit':
            records = self.history
        elif view == 'issues':
            records = list(self.issues.values())
        elif view == 'records':
            records = self.rows
        else:
            raise AppError('未知接入视图。')
        if kind:
            records = [row for row in records if row['kind'] == kind]
        begin = (page - 1) * PAGE_SIZE
        return dict(view=view, page=page, filter=kind, total=len(records), size=PAGE_SIZE,
                    items=records[::-1][begin:begin+PAGE_SIZE])

    def channels(self, workspace):
        for kind in KINDS:
            grant = self.grants.get(kind)
            source = grant['source'] if grant else ''
            state = 'new'
            if grant:
                state = 'revoked' if grant['op'] == 'revoke' else (
                    'active' if grant['workspace'] == workspace else 'expired')
            yield dict(kind=kind, source=source, state=state, watermark=self.water.get((kind, source)),
                       reference=grant['reference'] if grant else '',
                       applied=sum(r['kind'] == kind and r['status'] == 'applied' for r in self.rows),
                       pending=sum(r['kind'] == kind for r in self.issues.values()))


class Directory:
    """Merge only feed-owned candidates. Manual rows and human decisions remain under Ownership."""
    def __init__(self, app, db, scope, assets):
        self.service = app.ownership
        self.context = self.service._workspace(scope)
        self.old, self.doc = self.service._load(db, self.context)
        self.assets = assets
        self.entries = {fingerprint(row): row for row in self.doc['rows']}
        self.size = len(pack(self.doc['rows']).encode())
        self.change = None

    def apply(self, raw, asset, prior):
        candidate = ownership._record(raw, {k: k for k in ownership.FIELDS})
        if len(candidate['asset_id']) > 256:
            raise AppError('规范化后的资产标识超过 256 字。')
        candidate['trace_id'] = asset['id']
        status, key = ownership._match(candidate, {asset['id']: asset}, {})
        if status != 'matched' or key != asset['id']:
            raise AppError('资产、IP 或节点与当前台账不符，请核对资产治理。')
        previous = prior and prior['candidate']
        if previous and previous not in self.entries:
            raise AppError('原候选已被目录快照移除或改动，请先核对责任映射。')
        token = fingerprint(candidate)
        if token != previous and token in self.entries:
            raise AppError('同一候选已存在，请核对原外部键及责任映射。')
        if not previous and len(self.entries) >= ownership.MAX_ROWS:
            raise AppError('责任目录已达行数上限。')
        for identity, other in self.entries.items():
            if identity == previous:
                continue
            if candidate['org_id'] == other['org_id'] and candidate['org_name'] != other['org_name']:
                raise AppError('同一组织编号对应不同名称。')
            if candidate['person_id'] == other['person_id'] and any(
                    candidate[k] != other[k] for k in ('org_id', 'person_name')):
                raise AppError('同一工号对应不同姓名或组织。')
        size = self.size + len(pack(candidate).encode()) + int(bool(self.entries) and not previous)
        if previous:
            size -= len(pack(self.entries[previous]).encode())
        if size > ownership.MAX_BYTES:
            raise AppError('合并后超过责任目录大小上限。')
        self.entries.pop(previous, None)
        self.entries[token] = candidate
        self.size = size
        return dict(candidate=token, note=' · '.join(candidate[k] for k in
                                                      ('org_name', 'org_id', 'person_name', 'person_id')))

    def preview(self):
        body = dict(content=pack(list(self.entries.values())), mapping={k: k for k in ownership.FIELDS},
                    version=self.doc['version'] + 1, rev=self.doc['rev'])
        preview, _ = ownership._import('preview', body, self.context['workspace'], self.doc, self.assets)
        self.change = dict(body, digest=preview['digest'], confirm=True)
        return dict(digest=preview['digest'], stats=preview['stats'], rev=self.doc['rev'])

    def save(self, db):
        _, event = ownership._import('import', self.change, self.context['workspace'], self.doc, self.assets)
        if event:
            self.service._save(db, self.context, self.old, self.doc, 'import', event)


class Batch:
    """Stage validated changes in memory. Only save after rechecking the complete preview."""
    def __init__(self, app, db, context, people, stream):
        self.app, self.db, self.people = app, db, people
        self.scope, self.actor = context['scope'], context['actor']
        self.kind, self.source = stream
        self.at = now()
        self.assets = defaultdict(list)
        assets = asset_inventory.collect(app, asset_inventory.Query(self.scope, db))
        for asset in assets:
            self.assets[canonical_asset_id(asset['asset_id'])].append(asset)
        self.directory = Directory(app, db, self.scope, assets) if self.kind == 'cmdb' else None
        self.changes = {}
        self.basis = {}

    def project(self, raw, prior, historic):
        _fields(self.kind, raw)
        hits = self.assets.get(canonical_asset_id(raw['asset_id']), [])
        if len(hits) != 1 or not hits[0]['stable'] or hits[0]['conflict']:
            raise AppError('未匹配唯一稳定资产，请先核对资产 ID 和台账冲突。')
        asset = hits[0]
        self.basis[asset['id']] = asset['basis']
        if prior and (prior['asset'] != asset['id'] or prior.get('order') != raw.get('order_id')):
            raise AppError('外部键已指向其他资产或工单，禁止改绑。')
        links = dict(asset=asset['id'], asset_id=asset['asset_id'])
        if self.directory:
            if historic:
                candidate = ownership._record(raw, {k: k for k in ownership.FIELDS})
                if any(candidate[k] and candidate[k] != asset[k] for k in ('ip', 'node')):
                    raise AppError('历史记录的 IP 或节点与资产不符。')
                return dict(links, note='保留历史目录观测，未覆盖新候选。')
            return dict(links, **self.directory.apply(raw, asset, prior))

        key = raw['order_id']
        found = next(tickets._orders(self.db, self.scope, self.actor, key), None)
        if not found:
            raise AppError('未找到本人发起的整改工单。')
        order, record, original, job, reason = found
        if reason:
            raise AppError(reason)
        if not self.app.tickets._valid_handler(self.people, order):
            raise AppError('办理权限已变化，请核对工单。')
        if (order['round'] != raw['round'] or order['baseline']['asset_id'] != raw['asset_id']
                or not any(f['id'] == order['vid'] for f in asset['findings'])):
            raise AppError('工单轮次、资产标识或原报告不匹配。')
        self.basis[key] = fingerprint([order, record, job, self.people[order['assignee']]])
        links.update(order=key, round=order['round'], order_rev=order['rev'])
        if self.kind == 'ticket':
            return dict(links, **self.ticket(raw, order, record, original, historic))
        return dict(links, **self.retest(raw, order, historic))

    def ticket(self, raw, order, record, original, historic):
        key = order['id']
        if not record['linked'] or record['ref'] != raw['key'] or record['binding'] is not None:
            raise AppError('请在企业工单协同核对同编号的人工关联，集成绑定须由集成中心回收。')
        if record['delivery'] and record['delivery']['expires'] > self.at:
            raise AppError('有在途交付包，请从工单协同回收原回执。')
        payload = {k: raw[k] for k in ('state', 'observed', 'version') if k in raw}
        payload['ref'] = raw['key']
        result = integration_tickets.fetch({'kind': 'webhook'}, raw['key'], payload, self.at)
        if historic:
            tickets._fresh(order, [], result, self.at)
            return dict(note=result['summary'] + ' 仅留历史。', version=result['version'])
        if key in self.changes:
            record = self.changes[key][1]
        if len(record['history']) >= tickets.MAX_HISTORY:
            raise AppError('工单协同记录已达上限。')
        extra = tickets._receive(record, order, result, 'import', self.at)
        record['rev'] += 1
        record['history'].append(dict(action='import', at=self.at, actor=self.actor, ref=raw['key'],
                                      stage=repair_sla.describe(order, self.at)['state'], binding=None,
                                      rev=record['rev'], task=record['task'], order_rev=order['rev'],
                                      round=order['round'], assignee=order['assignee'], source=self.source, **extra))
        self.changes[key] = order, record, original
        return dict(note=result['summary'], version=result['version'], ticket_rev=record['rev'])

    def retest(self, raw, order, historic):
        if raw['result'] not in ('clear', 'affected', 'unknown') or self.source.casefold() == order['baseline']['source'].casefold():
            raise AppError('请核对独立复测来源与结论。')
        if historic:
            raise AppError('复测编号已使用，请提供新的独立报告。')
        observed = raw['observed']
        for event in order['history']:
            if event['action'] != 'verify':
                continue
            proof = event['verification']['evidence']
            if (proof['source'] == self.source and proof['reference'] == raw['key']
                    or proof['observed_at'] >= observed):
                raise AppError('复测编号已使用或观测不晚于已有报告，请核对原件。')
        evidence = {k: raw[k] for k in ('asset_id', 'component', 'cve', 'version', 'result', 'ip', 'node') if k in raw}
        evidence.update(source=self.source, reference=raw['key'], observed_at=observed)
        doc = self.app.vulns.store._fetch(self.db, self.scope, order['vid'])
        rev = order['rev']
        self.app.repairs._sync(self.db, self.scope, order, doc, self.at)
        if rev != order['rev']:
            raise AppError('请先同步本轮办理回执。')
        choices = self.app.repairs._access(self.db, self.scope, True)
        self.app.repairs._transition(self.db, self.scope, order, doc, 'verify', {'evidence': evidence}, self.at, choices)
        proof = order['verification']
        for check in proof['checks']:
            if not check['ok'] and check['label'] not in ('版本比对', '复测结论', '修复依据'):
                raise AppError(check['reason'])
        self.changes[order['id']] = order, rev
        return dict(note=proof['summary'], verdict=proof['state'], proof=proof['digest'], gaps=proof['gaps'],
                    version=raw['version'], cve=raw['cve'], component=raw['component'])

    def save(self):
        if self.directory:
            if self.directory.change:
                self.directory.save(self.db)
        elif self.kind == 'ticket':
            for key, (_, record, original) in self.changes.items():
                tickets._save(self.db, self.scope, key, record, original)
        elif self.changes:
            for order, _ in self.changes.values():
                self.app.supplements.changed(self.db, self.scope, order)
            repairs._save(self.db, self.scope, list(self.changes.values()))


def _identity(raw, at):
    key = raw.get('key') if isinstance(raw, dict) else None
    observed = raw.get('observed') if isinstance(raw, dict) else None
    return (key if _identifier(key) else None,
            observed if type(observed) is int and 0 < observed <= at else None)


def _stage(batch, journal, stream, rows, retry):
    """Version by observation, never by arrival. A watermark is not a lower bound on ingestion."""
    water = journal.water.get(stream)
    stamps, reports = defaultdict(set), defaultdict(set)
    staged = []
    for line, raw in enumerate(rows, 1):
        key, observed = _identity(raw, batch.at)
        digest = fingerprint(raw)
        stamps[key, observed].add(digest)
        if (batch.kind == 'retest' and key and observed and isinstance(raw.get('order_id'), str)
                and (*stream, key, observed) not in journal.versions):
            reports[raw['order_id']].add(digest)
        issue = fingerprint([stream, key, observed, None if key and observed else digest])
        staged.append((dict(line=line, key=key, observed=observed, digest=digest, issue=issue,
                            late=bool(water and observed and observed < water)), raw))
    if retry:
        target = journal.issues.get(retry)
        if not target or _stream(target) != stream or len(staged) != 1:
            raise AppError('请为当前来源的一条待修复记录提供单行文件。', 409)
        row = staged[0][0]
        if target['key'] and row['key'] != target['key']:
            raise AppError('修复时请保留原外部键。')
        row['retry'] = retry

    result, changed = [], False
    # Apply deltas chronologically. A retest verdict must never depend on file order.
    staged.sort(key=lambda pair: pair[0]['observed'] or 0)
    for row, raw in staged:
        key, observed = row['key'], row['observed']
        prior = journal.latest.get((*stream, key))
        version = journal.versions.get((*stream, key, observed))
        try:
            if not key or not observed:
                raise AppError('请提供稳定外部键和不晚于当前时间的正整数 Unix 秒。')
            if len(stamps[key, observed]) > 1 or (version and version['digest'] != row['digest']):
                raise AppError('同一外部键和观测秒存在冲突，请核实来源版本。')
            if (batch.kind == 'retest' and not version and isinstance(raw.get('order_id'), str)
                    and len(reports[raw['order_id']]) > 1):
                raise AppError('同一工单每批仅核对一份新报告，请核对冲突后单独续传。')
            if version:
                if row['issue'] in journal.issues:
                    changed = True
                row.update({k: version[k] for k in ('asset', 'asset_id', 'order', 'round') if k in version})
                row.update(status='duplicate', note='该版本已接入，不重复写入。')
            else:
                historic = bool(prior and observed < prior['observed'])
                row.update(batch.project(raw, prior, historic))
                row['status'] = 'historical' if historic else 'applied'
                water = max(water or observed, observed)
                changed = True
        except AppError as error:
            if error.status in (401, 403) or error.status >= 500:
                raise
            row.update(status='isolated', note=str(error))
            previous = journal.issues.get(row['issue'])
            if not previous or previous['digest'] != row['digest'] or previous['note'] != row['note']:
                changed = True
        result.append(row)
        journal.index(stream, row)
    return result, water, changed or bool(retry)


def _sample(db, context, kind, source, at):
    """Only use synthetic demonstration records and existing demo order IDs."""
    if not context['demo']:
        return None
    row = None
    if kind == 'cmdb':
        row = dict(key='CI-10', asset_id='synthetic-192.0.2.10', org_id='D01', org_name='演练财务组',
                   person_id='E01', person_name='周宁', observed=at)
    else:
        for order, ticket, _, _, reason in tickets._orders(db, context['scope'], context['actor']):
            if reason:
                continue
            base = order['baseline']
            if kind == 'ticket' and ticket['linked'] and not ticket['binding']:
                row = dict(key=ticket['ref'], state='running')
            if (kind == 'retest' and order['state'] in repairs.ACTIONS['verify']
                    and base['fixed_version'] and order['performed'] < at):
                row = dict(key='QA-' + order['id'][:12] + '-' + str(order['round']), result='clear',
                           version=base['fixed_version'], cve=base['cve'], component=base['component'])
            if row:
                row.update(observed=at, order_id=order['id'], round=order['round'], asset_id=base['asset_id'])
                break
    return dict(format=FORMAT, source=source, kind=kind, demo=True, records=[row]) if row else None


class Feeds:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _access(self, db, scope, actor, manage=False):
        rights = tickets.CONTROL if manage else ()
        workspace, people = self.app.tickets._access(db, scope, actor, rights)
        allowed = self.app.tickets._can(people, *tickets.CONTROL)
        if manage and not allowed:
            denied()
        tenant, user, _ = asset_inventory._workspace(self.app, scope)
        context = dict(self.app.tickets._context(), scope=scope, actor=user, workspace=workspace,
                       demo=scope == DEMO_SOURCE, can_manage=allowed)
        if (tenant or None) != context['tenant'] or actor != user:
            denied()
        return context, people

    def _recheck(self, db, context, batch=None, manage=False):
        current, roster = self._access(db, context['scope'], context['actor'], manage)
        if context != current:
            denied()
        if batch:
            for order, *_ in batch.changes.values():
                who = order['assignee']
                if roster.get(who) != batch.people.get(who) or not self.app.tickets._valid_handler(roster, order):
                    denied()

    @staticmethod
    def _journal(db, context):
        owner = fingerprint([context[k] for k in ('tenant', 'org_id', 'scope', 'actor')])
        return owner, Journal(db, context['scope'], owner, context['actor'])

    def dashboard(self):
        scope, actor = self.app.intel.scope(), self.desk.actor
        with self.desk.connect() as db:
            context, _ = self._access(db, scope, actor)
            _, journal = self._journal(db, context)
            channels = list(journal.channels(context['workspace']))
            at = now()
            if context['demo'] and context['can_manage']:
                for channel in channels:
                    if channel['state'] == 'active':
                        channel['sample'] = _sample(db, context, channel['kind'], channel['source'], at)
            self._recheck(db, context)
            return dict(context, now=at, rev=journal.rev, channels=channels, listing=journal.page('records', 1, ''))

    @staticmethod
    def _validate(action, body):
        if action not in ('page', 'preview', 'commit'):
            raise AppError('未知企业接入操作。', 404)
        if not isinstance(body, dict) or type(body.get('rev')) is not int:
            raise AppError('请提供工作区修订。')
        if action == 'page':
            if (set(body) != COMMON | {'view', 'kind', 'page'} or body['kind'] not in ('', *KINDS)
                    or type(body['page']) is not int or not 1 <= body['page'] <= 10**9):
                raise AppError('请核对接入分页参数。')
            return
        op = body.get('op')
        extra = {'confirm', 'digest'} if action == 'commit' else set()
        if (not isinstance(op, str) or op not in FIELDS
                or set(body) != COMMON | {'op', 'kind', 'source'} | FIELDS[op] | extra
                or body['kind'] not in KINDS or not _identifier(body['source'], 32)):
            raise AppError('请核对操作、类型及来源代号。')
        if op in ('grant', 'revoke') and not _identifier(body['reference']):
            raise AppError('请提供脱敏授权或撤销凭单号。')
        if op == 'retry' and (not isinstance(body['issue'], str) or not re.fullmatch('[0-9a-f]{64}', body['issue'])):
            raise AppError('请从隔离列表选择失败行。')
        if action == 'commit' and body['confirm'] is not True:
            raise AppError('请先预览并明确确认操作。')

    def _plan(self, db, context, people, journal, body):
        kind, source = stream = _stream(body)
        op, workspace = body['op'], context['workspace']
        grant = journal.grants.get(kind)
        active = grant and grant['op'] == 'grant'
        authorized = active and grant['source'] == source and grant['workspace'] == workspace
        before = journal.water.get(stream)
        batch, rows, water, changed, directory = None, [], before, True, None
        if op == 'grant':
            if kind in ('ticket', 'retest') and any(
                    e['source'].casefold() == source.casefold() and e['kind'] in ('ticket', 'retest')
                    and e['kind'] != kind for e in journal.history):
                raise AppError('请为独立复测和工单状态使用不同的来源代号。')
            if active and (authorized or grant['source'] != source):
                raise AppError('请先撤销已有来源授权。', 409)
        elif op == 'revoke':
            if not active or grant['source'] != source:
                raise AppError(CHANGED, 409)
        else:
            if not authorized:
                raise AppError('来源尚未授权、授权已撤销或工作区权限已变化。', 403)
            raw = _file(body, context['demo'])
            batch = Batch(self.app, db, context, people, stream)
            rows, water, changed = _stage(batch, journal, stream, raw, body.get('issue'))
            if batch.directory and any(r['status'] == 'applied' for r in rows):
                directory = batch.directory.preview()
        stats = {s: sum(row['status'] == s for row in rows)
                 for s in ('applied', 'isolated', 'historical', 'duplicate')}
        stats['late'] = sum(r['late'] for r in rows)
        plan = dict(op=op, kind=kind, source=source, reference=body.get('reference') or grant['reference'],
                    rows=rows, stats=stats, before=before, watermark=water, changed=changed, directory=directory)
        return plan, batch

    def dispatch(self, action, body):
        self._validate(action, body)
        scope, actor = self.app.intel.check_scope(body), body['actor']
        write = action == 'commit'
        with self.desk.connect(write) as db:
            context, people = self._access(db, scope, actor, action != 'page')
            if body['workspace'] != context['workspace']:
                denied()
            owner, journal = self._journal(db, context)
            try:
                request = fingerprint({k: v for k, v in body.items() if k not in ('confirm', 'digest')})
            except (ValueError, RecursionError, OverflowError):
                raise AppError('接入参数须为有效的 UTF-8 JSON。') from None
            if body['rev'] != journal.rev:
                # Exactly one lost acknowledgement may be replayed without another projection.
                last = journal.history[-1] if journal.history else None
                if (write and last and last['request'] == request and last['digest'] == body['digest']):
                    self._recheck(db, context, manage=True)
                    return dict(context, rev=journal.rev, **{k: last[k] for k in ('digest', 'stats', 'changed')})
                raise AppError(CHANGED, 409)
            if action == 'page':
                listing = journal.page(body['view'], body['page'], body['kind'])
                self._recheck(db, context)
                return dict(context, rev=journal.rev, listing=listing)
            plan, batch = self._plan(db, context, people, journal, body)
            digest = fingerprint([request, plan, batch.basis if batch else None])
            if not write:
                self._recheck(db, context, batch, True)
                return dict(context, rev=journal.rev, digest=digest, **plan)
            if digest != body['digest']:
                raise AppError(CHANGED, 409)
            rev = journal.rev
            if plan['changed']:
                if batch:
                    batch.save()
                rev += 1
                event = dict(plan, actor=actor, workspace=context['workspace'], rev=rev, at=now(),
                             request=request, digest=digest)
                saved = db.execute('INSERT OR IGNORE INTO inc_feeds VALUES(?,?,?,?)', (scope, owner, rev, pack(event)))
                if saved.rowcount != 1:
                    raise AppError(CHANGED, 409)
            self._recheck(db, context, batch, True)
            return dict(context, rev=rev, digest=digest, changed=plan['changed'], stats=plan['stats'])
