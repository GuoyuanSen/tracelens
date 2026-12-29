"""Workspace-private ledger of reported findings. No discovery, network or version inference."""
from collections import Counter
from contextlib import nullcontext
import csv
from hashlib import sha256
from io import StringIO
import ipaddress
import json
import math
import re
import time
from urllib.parse import urlsplit
import uuid

from .memory_index import pack
from .tdp import AppError

# The PostgreSQL initializer upgrades private inc_* tables from pgschema.json.
SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_vulns (
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS inc_vuln_assets (
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS inc_vuln_history (
    scope TEXT,id TEXT,vid TEXT,at INTEGER,actor TEXT,action TEXT,note TEXT,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS inc_vuln_log ON inc_vuln_history(scope,vid,at);
"""
MAX_BYTES = 1024 * 1024
MAX_ROWS = 2000
MAX_ASSETS = 5000
MAX_HISTORY = 50000
MAX_COLUMNS = 100
STATUSES = {'pending': '待核实', 'open': '待修复', 'reviewing': '研判中', 'resolved': '已修复',
            'accepted': '已接受', 'false_positive': '误报'}
KINDS = {'inventory': '资产台账', 'report': '漏洞报告', 'cyclonedx': 'CycloneDX'}
FIELDS = {
    'cve': '漏洞编号', 'title': '漏洞名称', 'component': '组件', 'version': '当前版本',
    'asset_id': '资产ID', 'ip': 'IP地址', 'asset_name': '资产名称', 'node': '节点',
    'owner': '负责人', 'criticality': '资产重要性', 'exposure': '暴露面',
    'severity': '严重程度', 'cvss': 'CVSS评分', 'confirmed': '确认受影响', 'source': '来源',
    'fixed_version': '修复版本', 'advisory': '公告链接', 'mitigation': '缓解措施',
    'evidence': '证据', 'first_seen': '首次发现时间', 'last_seen': '最近发现时间',
}
ASSET_FIELDS = ('asset_id', 'ip', 'asset_name', 'node', 'owner', 'criticality', 'exposure')
ALIASES = {
    'cve': 'CVE编号 CVE-ID vuln_id vulnerability_id finding_id 漏洞ID 漏洞标识 报告编号 编号',
    'title': '漏洞标题 标题 名称 name vulnerability_name vulnerability',
    'component': '组件名称 组件名 受影响组件 软件 软件名称 产品 包名 package package_name software product component_name',
    'version': '版本 组件版本 软件版本 影响版本 受影响版本 已安装版本 当前组件版本 installed_version current_version component_version',
    'asset_id': '资产编号 资产标识 设备ID 主机ID host_id device_id stable stable_id',
    'ip': 'IP地址 资产IP 主机IP 地址 ip_address asset_ip host_ip',
    'asset_name': '资产名 主机名 资产 设备名称 主机名称 hostname host asset device_name',
    'node': '节点名称 节点名 采集节点 探针 node_name sensor',
    'owner': '责任人 资产负责人 责任部门 处置人 assignee asset_owner',
    'criticality': '资产等级 资产重要程度 资产重要级别 重要性 关键性 重要程度 业务重要性 asset_criticality importance',
    'exposure': '暴露性 对外暴露 是否公网 公网暴露 网络暴露 network_exposure public external',
    'severity': '风险等级 漏洞等级 严重性 严重等级 漏洞严重性 危险等级 威胁等级 等级 risk risk_level level',
    'cvss': 'CVSS分数 CVSS基础评分 评分 cvss_score cvss_base_score base_score',
    'confirmed': '是否受影响 受影响 已确认 确认影响 是否确认受影响 已确认受影响 affected is_affected',
    'source': '数据来源 报告来源 来源描述 source_name scanner',
    'fixed_version': '建议版本 安全版本 修补版本 修复后版本 fix_version patched_version',
    'advisory': '公告 公告地址 参考链接 参考地址 url advisory_url reference',
    'mitigation': '缓解建议 修复建议 临时措施 解决方案 remediation recommendation solution',
    'evidence': '依据 检测依据 版本依据 影响依据 漏洞描述 描述 description proof',
    'first_seen': '首次发现 首次发现日期 first_detected',
    'last_seen': '最后发现 最近发现 最后发现时间 发现时间 last_detected',
}
LIMITS = {'cve': 128, 'title': 512, 'source': 160, 'owner': 128, 'advisory': 1024,
          'evidence': 2000, 'mitigation': 2000}
VALUES = {
    'severity': {'critical': '严重 致命 紧急 超危 极危', 'high': '高 高危 高风险', 'medium': '中 中危 中风险 moderate',
                 'low': '低 低危 低风险 轻微 info informational 提示'},
    'criticality': {'high': '高 核心 重要 关键 critical 高价值', 'medium': '中 一般 普通', 'low': '低 非核心'},
    'exposure': {'external': '公网 外网 互联网 对外 外部 暴露 public internet true yes 1 是',
                 'internal': '内网 内部 private intranet false no 0 否'},
    'confirmed': {'true': '1 yes y 是 确认 已确认 受影响 确认受影响 已确认受影响 affected confirmed',
                  'false': '0 no n 否 不受影响 未确认 待核实 疑似 not_affected unconfirmed'},
}


def _text(value, limit, label, multiline=False):
    if (not isinstance(value, str) or len(value) > limit or
            any(not c.isprintable() and not (multiline and c in '\r\n\t') for c in value)):
        raise AppError(f'{label}格式错误或超过 {limit} 字。')
    return value.strip()


def _cell(value, key):
    if value is None:
        return ''
    if type(value) is bool and key not in ('confirmed', 'exposure'):
        raise AppError(f'{FIELDS[key]}格式错误。')
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise AppError(f'{FIELDS[key]}数值无效。')
        value = str(value)
    return _text(value, LIMITS.get(key, 256), FIELDS[key], key in ('evidence', 'mitigation'))


def _enum(key, value):
    value = value.casefold()
    if value in ('', '-', 'unknown', 'n/a', '未知', '不详', '未核实', '未评估'):
        return 'unknown'
    for name, aliases in VALUES[key].items():
        if value == name or value in aliases.split():
            return name
    raise AppError(f'{FIELDS[key]}取值无效。')


def _advisory(url):
    if url:
        try:
            parsed = urlsplit(url)
            if (parsed.scheme != 'https' or not parsed.hostname or parsed.port == 0
                    or re.search(r'[\s\\]', url) or '@' in parsed.netloc):
                raise ValueError()
        except ValueError:
            raise AppError('公告链接须为不含凭据的 HTTPS 地址。') from None
    return url


def _normalize(raw, kind, source):
    inventory = kind == 'inventory'
    item = {k: _cell(raw.get(k), k) for k in FIELDS}
    for key in ('asset_id', 'asset_name', 'ip', 'node'):
        if item[key].casefold() in ('-', 'unknown', 'n/a', '未知', '未提供'):
            item[key] = ''
    if item['ip']:
        try:
            if '%' in item['ip']:
                raise ValueError()
            item['ip'] = str(ipaddress.ip_address(item['ip']))
        except ValueError:
            raise AppError('IP 地址无效。') from None
    if not any(item[k] for k in ('asset_id', 'ip', 'asset_name')):
        raise AppError('请提供资产 ID、IP 或资产名称。')
    if not inventory:
        code = item['cve'].upper()
        if (code in ('UNKNOWN', 'N/A') or not re.fullmatch(r'[A-Z0-9][A-Z0-9._:/+-]{0,127}', code)
                or (code.startswith('CVE-') and not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', code))):
            raise AppError('请提供有效的 CVE 或报告漏洞编号。')
        item['cve'] = code
    for key in VALUES:
        item[key] = _enum(key, item[key])
    item['confirmed'] = item['confirmed'] == 'true'
    try:
        score = float(item['cvss']) if item['cvss'] else None
        if score is not None and not 0 <= score <= 10:
            raise ValueError()
    except ValueError:
        raise AppError('CVSS 评分须在 0 到 10 之间。') from None
    item['cvss'] = score
    _advisory(item['advisory'])
    item['source'] = ' / '.join(dict.fromkeys(filter(None, (source, item['source'])))) or KINDS[kind]
    for key in ('first_seen', 'last_seen'):
        if item[key] and not re.fullmatch('[0-9]{1,10}', item[key]):
            raise AppError('发现时间须为 Unix 秒整数。')
        item[key] = int(item[key] or 0)
    if item['last_seen'] and item['first_seen'] > item['last_seen']:
        raise AppError('最近发现时间早于首次发现时间。')
    return item


def _name(label):
    return re.sub(r'[\s_\-./()（）]', '', label).casefold()


def _mapping(columns, given, inventory):
    if not isinstance(given, dict) or set(given) - FIELDS.keys():
        raise AppError('字段映射无效。')
    fields = (*ASSET_FIELDS, 'source', 'evidence') if inventory else FIELDS
    mapping = {}
    for key in fields:
        if key in given:
            column = given[key]
            if column == '':
                continue
            if column not in columns:
                raise AppError(f'{FIELDS[key]}映射的列不存在。')
        else:
            choices = {_name(x) for x in [key, FIELDS[key], *ALIASES[key].split()]}
            if inventory and key == 'asset_name':
                choices.update(('name', '名称'))
            candidates = [col for col in columns if _name(col) in choices and col not in given.values()]
            if not candidates and key == ('asset_id' if inventory else 'cve'):
                candidates = [col for col in columns if col.lower() == 'id' and col not in given.values()]
            if not candidates:
                continue
            column = candidates[0]
            if len(candidates) > 1:
                raise AppError(f'多列匹配{FIELDS[key]}，请手动指定。')
        if column in mapping.values():
            raise AppError('同一列不能映射到多个字段。')
        mapping[key] = column
    return mapping


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise AppError('JSON 中存在重复字段。')
    return obj


def _table(content):
    if content.startswith(('[', '{')):
        data = json.loads(content, object_pairs_hook=_unique)
        if isinstance(data, dict):
            if 'bomFormat' in data:
                raise AppError('请使用 CycloneDX 导入。')
            data = next((data[k] for k in ('items', 'data', 'results', 'assets', 'findings', 'vulnerabilities')
                         if isinstance(data.get(k), list)), [data])
        if not isinstance(data, list) or not data or not all(isinstance(x, dict) for x in data):
            raise AppError('JSON 须包含记录对象数组。')
        columns = list(dict.fromkeys(col for row in data for col in row))
        rows = data
    else:
        reader = csv.reader(StringIO(content, newline=''), strict=True)
        columns = [x.strip() for x in next(reader, [])]
        if len(columns) > MAX_COLUMNS or len(set(columns)) != len(columns):
            raise AppError('CSV 表头重复或列数过多。')
        rows = []
        for values in reader:
            if not values or not any(v.strip() for v in values):
                continue
            if len(values) != len(columns):
                raise AppError(f'CSV 第 {reader.line_num} 行与表头列数不同。')
            rows.append(dict(zip(columns, values)))
            if len(rows) > MAX_ROWS:
                raise AppError(f'单次导入不能超过 {MAX_ROWS} 条。')
    if not 1 <= len(columns) <= MAX_COLUMNS or any(not _text(k, 128, '列名') for k in columns):
        raise AppError(f'请提供 1 至 {MAX_COLUMNS} 个非空列名。')
    if not 1 <= len(rows) <= MAX_ROWS:
        raise AppError(f'单次导入须有 1 至 {MAX_ROWS} 条记录。')
    return columns, rows


def _objects(data, key):
    items = data.get(key, [])
    if not isinstance(items, list) or not all(isinstance(v, dict) for v in items):
        raise AppError('CycloneDX 对象列表格式无效。')
    return items


def _cyclonedx(content):
    """Resolve only declared affects references. A component ref is not a host identifier."""
    bom = json.loads(content, object_pairs_hook=_unique)
    if not isinstance(bom, dict) or bom.get('bomFormat') != 'CycloneDX':
        raise AppError('请提供 CycloneDX JSON 文件。')
    root = bom.get('metadata', {}).get('component', {})
    components = {}
    stack = [root, *_objects(bom, 'components')]
    while stack:
        component = stack.pop()
        ref = _cell(component.get('bom-ref'), 'component')
        if ref:
            if ref in components:
                raise AppError('CycloneDX 组件引用重复。')
            components[ref] = component
        stack.extend(_objects(component, 'components'))
    names = Counter(_cell(c.get('name'), 'component').casefold() for c in components.values())
    asset = {key: root.get(key) for key in ASSET_FIELDS}
    for prop in _objects(root, 'properties'):
        if prop.get('name') in ASSET_FIELDS:
            asset[prop['name']] = prop.get('value')
    asset['asset_name'] = asset['asset_name'] or root.get('name') or bom.get('serialNumber')
    rows = []
    for v in _objects(bom, 'vulnerabilities'):
        rating = next(iter(_objects(v, 'ratings')), {})
        link = next(iter(_objects(v, 'advisories')), {})
        state = _cell(v.get('analysis', {}).get('state'), 'evidence')
        affects = _objects(v, 'affects')
        if not affects:
            raise AppError('CycloneDX 漏洞缺少 affects 引用。')
        for target in affects:
            ref = _cell(target.get('ref'), 'component')
            if ref not in components:
                raise AppError('CycloneDX affects 引用缺失或找不到对应组件。')
            component = components[ref]
            name = _cell(component.get('name'), 'component')
            # Distinct affected refs can share a display name in one BOM.
            if name and names[name.casefold()] > 1:
                name = f'{name} [{ref}]'
            raw = dict(asset)
            raw.update(cve=v.get('id'), title=v.get('name') or v.get('id'),
                       asset_name=asset['asset_name'] or ref,
                       component=name or ref, version=component.get('version'),
                       severity=rating.get('severity'), cvss=rating.get('score'),
                       source=v.get('source', {}).get('name'), advisory=link.get('url'),
                       mitigation=v.get('recommendation'), confirmed=state == 'exploitable',
                       evidence='CycloneDX affects.ref=' + ref + ('，分析状态 ' + state if state else ''))
            rows.append(raw)
            if len(rows) > MAX_ROWS:
                raise AppError(f'CycloneDX 展开后不能超过 {MAX_ROWS} 条。')
    if not rows:
        raise AppError('CycloneDX 中没有明确列出受影响组件的漏洞。')
    return rows


def _parse(body, preview):
    if not isinstance(body, dict) or not isinstance(body.get('kind'), str) or body['kind'] not in KINDS:
        raise AppError('请选择导入类型。')
    kind = body['kind']
    source = _text(body.get('source', ''), LIMITS['source'], '导入来源')
    content = body.get('content')
    if not isinstance(content, str) or not content.strip():
        raise AppError('导入文件不能为空。')
    if len(content) > MAX_BYTES or len(content.encode()) > MAX_BYTES:
        raise AppError('文件不能超过 1 MiB。')
    data = content.lstrip('\ufeff \r\n\t')
    if kind == 'cyclonedx':
        rows = _cyclonedx(data)
        if body.get('mapping', {}) != {}:
            raise AppError('CycloneDX 不支持自定义列映射。')
    else:
        columns, rows = _table(data)
        preview['columns'] = columns
        preview['mapping'] = _mapping(columns, body.get('mapping', {}), kind == 'inventory')
    preview['total'] = len(rows)
    valid = []
    for i, row in enumerate(rows, 1):
        if kind != 'cyclonedx':
            row = {k: row.get(col) for k, col in preview['mapping'].items()}
        try:
            valid.append(_normalize(row, kind, source))
        except AppError as exc:
            preview['errors'].append(f'第 {i} 条记录：{exc}')
            if len(preview['errors']) >= 20:
                break
    return valid


def _key(scope, item, inventory):
    # Versions and file names change over time. They are evidence, not finding keys.
    identity = ['id', item['asset_id']] if item['asset_id'] else [
        'hint', item['ip'], item['node'], item['asset_name'].casefold()]
    parts = ['asset'] if inventory else ['finding', item['cve'], item['component'].casefold()]
    return sha256(pack([scope, identity, *parts]).encode()).hexdigest()[:32]


def _contradicts(left, right):
    return any(left[k] and right[k] and left[k] != right[k] for k in ('ip', 'node'))


def _conflicts(records):
    """Check the whole source, including earlier imports, without joining weak hints."""
    identities = {}
    addresses = {}
    bad = set()
    for entry in records:
        item = entry['input']
        stable = item['asset_id']
        if not stable:
            continue
        if entry.get('conflict'):
            bad.add(stable)
        for field in ('ip', 'node'):
            value = item[field]
            if value and identities.setdefault((stable, field), value) != value:
                bad.add(stable)
        if item['ip']:
            prior = addresses.setdefault(item['ip'], stable)
            if prior != stable:
                bad.update((prior, stable))
    return bad


def _project(doc, assets, conflicts):
    item = dict(doc['input'])
    stable = item['asset_id']
    conflict = stable in conflicts
    reasons = ['来源 ' + item['source'], '报告版本 ' + (item['version'] or '未提供')]
    if item['evidence']:
        reasons.append(item['evidence'])
    doc['asset_source'] = ''
    if conflict:
        reasons.append('资产身份冲突，需核实资产 ID、IP 和节点，未关联台账')
        item['confirmed'] = False
    elif stable in assets:
        asset = assets[stable]
        for key in ASSET_FIELDS:
            if item[key] in ('', 'unknown'):
                item[key] = asset[key]
        doc['asset_source'] = asset['source']
        reasons.append('资产台账 ' + asset['source'])
    elif not stable:
        reasons.append('缺少稳定资产 ID，未关联台账')
    item['evidence'] = '；'.join(reasons)
    item['status'] = 'open' if stable and item['confirmed'] else 'pending'
    item.update(doc['manual'])
    # A new contradiction requires a fresh human decision. Once reviewed, repeating the
    # same conflicting evidence must not undo that review.
    if conflict and not doc.get('conflicting'):
        doc['needs_review'] = True
    doc['conflicting'] = conflict
    if doc.get('needs_review'):
        item['status'] = 'pending'
    return item


def _stamp(key, item, previous, now):
    first = item['first_seen'] or item['last_seen'] or now
    last = item['last_seen'] or max(now, first)
    if previous:
        first = min(first, previous['first_seen'])
        last = max(last, previous['last_seen'])
    item.update(id=key, rev=previous.get('rev', 0) + 1, first_seen=first, last_seen=last)
    item.setdefault('favorite', False)


def _batch(scope, rows, inventory, existing):
    """Fold duplicates before comparing with human decisions, even for contradictory files."""
    groups = {}
    for item in rows:
        groups.setdefault(_key(scope, item, inventory), []).append(item)
    pending = {}
    for key, group in groups.items():
        # Prefer the latest explicit observation. For ties the final row wins.
        item = dict(max(reversed(group), key=lambda x: x['last_seen']))
        if len(group) > 1:
            seen = [r['first_seen'] or r['last_seen'] for r in group]
            item['first_seen'] = min(filter(None, seen), default=0)
        doc = dict(existing.get(key, {'manual': {}}))
        # Older reports still reach the observation log. Replaying one must not
        # displace a newer explicit observation or invalidate a pending review.
        previous_stamp = doc.get('input', {}).get('last_seen') or 0
        if not inventory and 0 < item['last_seen'] < previous_stamp <= int(time.time()):
            pending[key] = doc
            continue
        if any(len({r[field] for r in group if r[field]}) > 1 for field in ('ip', 'node')):
            doc['conflict'] = True
        if 'input' in doc and _contradicts(doc['input'], item):
            doc['conflict'] = True
            if not inventory:
                doc['needs_review'] = True
        doc['input'] = item
        pending[key] = doc
    return pending


def _plan(scope, kind, rows, assets, findings, preview):
    """Plan both tables together so late inventory/conflicts also refresh prior findings."""
    inventory = kind == 'inventory'
    primary = assets if inventory else findings
    pending = _batch(scope, rows, inventory, primary)
    now = int(time.time())
    updated_assets = {}
    updated_findings = {}
    prior = dict(primary)
    primary.update(pending)
    conflicts = _conflicts([*assets.values(), *findings.values()])
    if inventory:
        for key, doc in pending.items():
            if doc != prior.get(key):
                item = dict(doc['input'], status='pending')
                reasons = ['来源 ' + item['source'], item['evidence']]
                if not item['asset_id']:
                    reasons.append('缺少稳定资产 ID，暂不关联报告')
                elif item['asset_id'] in conflicts:
                    reasons.append('资产身份冲突')
                item['evidence'] = '；'.join(filter(None, reasons))
                _stamp(key, item, doc.get('row', {}), now)
                doc['row'] = item
                updated_assets[key] = doc
    indexed = {d['input']['asset_id']: d['input'] for d in assets.values() if d['input']['asset_id']}
    for key, doc in findings.items():
        item = _project(doc, indexed, conflicts)
        previous = doc.get('row', {})
        if previous:
            # A repeated file is a no-op, even under a later wall clock.
            same = all(previous[k] == v for k, v in item.items() if k not in ('first_seen', 'last_seen'))
            if same and (inventory or key not in pending or doc == prior.get(key)):
                continue
            if inventory or key not in pending:
                item['first_seen'], item['last_seen'] = previous['first_seen'], previous['last_seen']
        _stamp(key, item, previous, now)
        doc['row'] = item
        updated_findings[key] = doc

    changed = updated_assets if inventory else updated_findings
    preview['items'] = [d['row'] for d in list(pending.values())[:10]]
    preview['created'] = sum(k not in prior for k in pending)
    preview['updated'] = sum(k in prior and k in changed for k in pending)
    return updated_assets, updated_findings


def _quota(db, assets=0, findings=0, audits=1):
    # Workspace totals span source scopes. PostgreSQL RLS additionally scopes by tenant/account
    # and its meter trigger enforces the tenant byte budget in this same transaction.
    if assets and db.execute('SELECT count(*) FROM inc_vuln_assets').fetchone()[0] + assets > MAX_ASSETS:
        raise AppError(f'工作区资产台账不能超过 {MAX_ASSETS} 条。', 409)
    if findings and db.execute('SELECT count(*) FROM inc_vulns').fetchone()[0] + findings > MAX_ROWS:
        raise AppError(f'工作区漏洞记录不能超过 {MAX_ROWS} 条。', 409)
    if audits and db.execute('SELECT count(*) FROM inc_vuln_history').fetchone()[0] + audits > MAX_HISTORY:
        raise AppError('工作区漏洞审计记录已达上限。', 409)


def _audit(scope, key, actor, action, note):
    actor = _text(actor, 128, '操作人')
    action = _text(action, 80, '操作')
    if not actor or not action:
        raise AppError('请提供操作人和操作。')
    return scope, uuid.uuid4().hex, key, int(time.time()), actor, action, _text(note, 2000, '记录', True)


def _load(records, digest):
    result = {}
    for key, raw in records:
        digest.update(raw.encode())
        result[key] = json.loads(raw)
    return result


class VulnStore:
    def __init__(self, app):
        self.storage = app.storage
        self.active_order = None
        self.active_exception = None
        self.observe = None
        self.actor = getattr(getattr(app, 'desk', None), 'actor', None) or getattr(self.storage, 'account', 'local')
        with self.storage.connect() as db:
            db.executescript(SCHEMA)

    @staticmethod
    def _fetch(db, scope, key):
        if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{32}', key):
            raise AppError('漏洞记录标识无效。')
        record = db.execute('SELECT doc FROM inc_vulns WHERE scope=? AND id=?', (scope, key)).fetchone()
        if not record:
            raise AppError('未找到漏洞记录。', 404)
        return json.loads(record[0])

    def list(self, scope):
        with self.storage.connect() as db:
            rows = [json.loads(raw)['row'] for raw, in db.execute(
                'SELECT doc FROM inc_vulns WHERE scope=? ORDER BY id', (scope,))]
        return sorted(rows, key=lambda item: -item['last_seen'])

    def get(self, scope, key):
        with self.storage.connect() as db:
            return self._fetch(db, scope, key)['row']

    def history(self, scope, key):
        with self.storage.connect() as db:
            self._fetch(db, scope, key)
            records = db.execute("""SELECT at,actor,action,note FROM inc_vuln_history
                WHERE scope=? AND vid=? ORDER BY at DESC,rowid DESC LIMIT 200""", (scope, key))
            return [dict(at=at, actor=actor, action=action, note=note) for at, actor, action, note in records]

    def preview(self, scope, b):
        return self._import(scope, b, False)

    def commit(self, scope, b):
        if not isinstance(b, dict) or b.get('confirm') is not True:
            raise AppError('请先预览并确认导入。')
        return self._import(scope, b, True)

    def _import(self, scope, b, write, *, transaction=None):
        preview = dict(items=[], total=0, errors=[], digest='', columns=[], mapping={}, created=0, updated=0)
        try:
            rows = _parse(b, preview)
        except AppError as exc:
            preview['errors'].append(str(exc))
        except (csv.Error, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
            preview['errors'].append('导入格式无效，请检查 CSV 或 JSON 结构和编码。')
        if preview['errors']:
            if write:
                raise AppError(preview['errors'][0])
            return preview

        kind = b['kind']
        checksum = sha256(b['content'].encode()).hexdigest()
        digest = sha256(pack([scope, kind, b.get('source', ''), checksum, preview['mapping']]).encode())
        with (self.storage.connect() if transaction is None else nullcontext(transaction)) as db:
            if transaction is None:
                db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            assets = _load(db.execute('SELECT id,doc FROM inc_vuln_assets WHERE scope=? ORDER BY id', (scope,)), digest)
            findings = _load(db.execute('SELECT id,doc FROM inc_vulns WHERE scope=? ORDER BY id', (scope,)), digest)
            if write and b.get('digest') != digest.hexdigest():
                raise AppError('导入内容或台账已变更，请重新预览。', 409)
            asset_changes, changes = _plan(scope, kind, rows, assets, findings, preview)
            new = preview['created']
            try:
                _quota(db, new if kind == 'inventory' else 0, new if kind != 'inventory' else 0,
                       len(asset_changes) + len(changes))
            except AppError as exc:
                if write:
                    raise
                preview['errors'].append(str(exc))
                return preview
            if not write:
                preview['digest'] = digest.hexdigest()
                return preview

            audits = []
            for key, doc in [*asset_changes.items(), *changes.items()]:
                item = doc['row']
                action = 'inventory' if kind == 'inventory' else 'import'
                detail = f"{KINDS[kind]} · {item['source']} · 版本 {item['version'] or '未提供'}"
                if doc.get('asset_source'):
                    detail += ' · 台账 ' + doc['asset_source']
                elif kind == 'inventory' and key in changes:
                    detail += ' · 台账 ' + (b.get('source') or KINDS[kind])
                if doc.get('conflicting') or doc.get('conflict'):
                    detail += ' · 资产身份冲突，待核实'
                note = f"{detail} · 修订 {item['rev']} · SHA256 {checksum}"
                audits.append(_audit(scope, key, self.actor, action, note))
            if asset_changes:
                db.executemany('INSERT OR REPLACE INTO inc_vuln_assets VALUES(?,?,?)',
                               [(scope, k, pack(doc)) for k, doc in asset_changes.items()])
            if changes:
                db.executemany('INSERT OR REPLACE INTO inc_vulns VALUES(?,?,?)',
                               [(scope, k, pack(doc)) for k, doc in changes.items()])
            if audits:
                db.executemany('INSERT INTO inc_vuln_history VALUES(?,?,?,?,?,?,?)', audits)
            if self.observe and kind != 'inventory':
                self.observe(db, scope, kind, rows, findings, changes, self.actor)
            updated = preview['updated']
            return dict(created=new, updated=updated, unchanged=len(rows) - new - updated)

    def _checked(self, db, scope, key, rev):
        doc = self._fetch(db, scope, key)
        if type(rev) is not int or doc['row']['rev'] != rev:
            raise AppError('漏洞记录已更新，请刷新后重新确认。', 409)
        return doc

    def read_many(self, scope, revisions):
        with self.storage.connect() as db:
            db.execute('BEGIN')
            return [self._checked(db, scope, key, rev)['row'] for key, rev in revisions]

    def log(self, scope, key, rev, actor, action, note):
        self.log_many(scope, [(key, rev)], actor, action, note)

    def log_many(self, scope, revisions, actor, action, note):
        # A concurrent change or audit quota must cancel the entire batch.
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for key, rev in revisions:
                self._checked(db, scope, key, rev)
            _quota(db, audits=len(revisions))
            db.executemany('INSERT INTO inc_vuln_history VALUES(?,?,?,?,?,?,?)',
                           [_audit(scope, key, actor, action, note) for key, _ in revisions])

    def update(self, scope, key, rev, changes, actor):
        if not isinstance(changes, dict) or changes.keys() - {'status', 'owner', 'favorite', 'note'}:
            raise AppError('不支持该漏洞记录变更。')
        note = _text(changes.get('note', ''), 1000, '备注', True)
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            doc = self._checked(db, scope, key, rev)
            row = doc['row']
            summary = []
            status = changes.get('status', row['status'])
            if not isinstance(status, str) or status not in STATUSES:
                raise AppError('漏洞状态无效。')
            if status != row['status']:
                if not note:
                    raise AppError('变更状态请填写原因。')
                summary.append(f"状态 {STATUSES[row['status']]} → {STATUSES[status]}")
                doc['manual']['status'] = status
                doc['needs_review'] = False
            owner = _text(changes.get('owner', row['owner']), LIMITS['owner'], '负责人')
            if ((status != row['status'] or owner != row['owner']) and self.active_order
                    and self.active_order(db, scope, key)):
                raise AppError('这条记录有进行中的整改工单，请在工单中办理或改派。', 409)
            if self.active_exception and (status != row['status'] or owner != row['owner']):
                if status != row['status'] and status in ('accepted','false_positive'):
                    raise AppError('请提交风险例外申请，审批生效后再更新治理状态。', 409)
                if self.active_exception(db, scope, key):
                    raise AppError('已有待审批或生效中的例外，请先在例外台账处理。', 409)
            if owner != row['owner']:
                summary.append(f"负责人 {row['owner'] or '未分配'} → {owner or '未分配'}")
                doc['manual']['owner'] = owner
            favorite = changes.get('favorite', row['favorite'])
            if type(favorite) is not bool:
                raise AppError('收藏标记无效。')
            if favorite != row['favorite']:
                summary.append('收藏' if favorite else '取消收藏')
                doc['manual']['favorite'] = favorite
            if not summary and not note:
                return row
            _quota(db)
            row.update(status=status, owner=owner, favorite=favorite)
            row['rev'] += 1
            detail = '；'.join(filter(None, [*summary, note]))
            db.execute('UPDATE inc_vulns SET doc=? WHERE scope=? AND id=?', (pack(doc), scope, key))
            db.execute('INSERT INTO inc_vuln_history VALUES(?,?,?,?,?,?,?)',
                       _audit(scope, key, actor, 'update', detail))
            return row
