"""Private, versioned CMDB snapshots and human decisions over existing assets."""
from collections import defaultdict
import csv
from io import StringIO
from ipaddress import ip_address
import json
from unicodedata import normalize
from urllib.parse import unquote

from . import asset_inventory
from .cloud_import import _CREDENTIAL, _csv_lines, _invalid_number, _unique
from .demo import DEMO_SOURCE
from .desk import denied, now
from .fix_planner import _known
from .incidents import checked_key
from .memory_index import pack
from .repair_verify import _stable
from .tdp import AppError
from .triage import fingerprint
from .vuln_links import canonical_asset_id
from .vuln_store import _text

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_ownership(
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));"""
CHANGED = '责任映射、资产依据或版本已变化，请刷新后重新核对。'
MAX_BYTES = 768 * 1024
MAX_ROWS = 2000
FIELDS = {
    'org_id': ('组织编号', '部门编号', '组织ID', '部门ID', 'department_id'),
    'org_name': ('组织名称', '部门名称', '组织', '部门', 'department'),
    'person_id': ('人员编号', '工号', '人员ID', '负责人ID', 'employee_id', 'owner_id'),
    'person_name': ('人员姓名', '姓名', '负责人', '负责人姓名', 'employee_name', 'owner'),
    'asset_id': ('资产ID', '资产编号', '设备编号', '设备ID', 'ci_id'),
    'trace_id': ('TraceLens记录ID', 'TraceLens资产ID', 'tracelens_id'),
    'node': ('采集节点', '节点'),
    'ip': ('IP地址', '地址', 'ip_address'),
}
REQUIRED = {'org_id', 'org_name', 'person_id', 'person_name'}
SNAPSHOT = {'content', 'mapping', 'version'}
DECISION = {'id', 'basis', 'note'}
ACTIONS = {'columns': {'content'}, 'preview': SNAPSHOT, 'import': SNAPSHOT | {'digest', 'confirm'},
           'confirm': DECISION | {'person_id'}, 'revoke': DECISION}


def _safe(value, limit, label):
    text = _text(value, limit, label)
    if '\ufffd' in text or _CREDENTIAL.search(normalize('NFKC', unquote(text))):
        raise AppError('请移除凭据、连接地址或乱码。')
    return text


def _read(content):
    if not isinstance(content, str) or not content.strip():
        raise AppError('请选择 UTF-8 CSV 或 JSON 数组文件。')
    try:
        if len(content.encode()) > MAX_BYTES:
            raise AppError('文件不能超过 768 KiB。', 413)
        text = content.removeprefix('\ufeff').strip()
        if text.startswith(('[', '{')):
            records = json.loads(text, object_pairs_hook=_unique, parse_int=str,
                                 parse_float=_invalid_number, parse_constant=_invalid_number)
            if not isinstance(records, list) or not records or not all(isinstance(row, dict) for row in records):
                raise AppError('JSON 须为非空对象数组。')
            columns = list(dict.fromkeys(key for row in records for key in row))
        else:
            reader = csv.reader(_csv_lines(text), strict=True)
            columns = next(reader, [])
            records = []
            for cells in reader:
                if len(cells) != len(columns):
                    raise AppError(f'CSV 第 {reader.line_num} 行列数与表头不一致。')
                records.append(dict(zip(columns, cells)))
                if len(records) > MAX_ROWS:
                    break
    except (ValueError, RecursionError, csv.Error):
        raise AppError('无法解析文件，请核对 UTF-8 编码、CSV 引号或 JSON 格式。') from None
    if not 1 <= len(records) <= MAX_ROWS:
        raise AppError(f'请提供 1–{MAX_ROWS} 行数据。')
    if not 1 <= len(columns) <= 64 or len(set(columns)) != len(columns):
        raise AppError('请检查表头是否重复，最多支持 64 列。')
    for key in columns:
        if not _safe(key, 96, '列名') or key != key.strip():
            raise AppError('列名不能为空或含有首尾空格。')
    return columns, records


def _suggest(columns):
    def token(key):
        return normalize('NFKC', key).casefold().replace(' ', '').replace('_', '')

    result = {}
    for key, labels in FIELDS.items():
        aliases = {token(k) for k in (key, *labels)}
        matches = [col for col in columns if token(col) in aliases]
        if len(matches) == 1:
            result[key] = matches[0]
    return result


def _record(raw, mapping):
    row = {}
    for key, names in FIELDS.items():
        value = raw.get(mapping.get(key))
        row[key] = _safe('' if value is None else value, 256 if key == 'asset_id' else 128, names[0])
    for key in REQUIRED:
        if not _known(row[key]):
            raise AppError('请提供有效的' + FIELDS[key][0] + '。')
    if row['trace_id']:
        checked_key(row['trace_id'])
    if row['ip']:
        try:
            if '%' in row['ip']:
                raise ValueError()
            row['ip'] = str(ip_address(row['ip']))
        except ValueError:
            raise AppError('IP 地址格式无效。') from None
    if row['asset_id']:
        row['asset_id'] = canonical_asset_id(row['asset_id'])
    return row


def _snapshot(body):
    columns, records = _read(body['content'])
    mapping = body['mapping']
    if (not isinstance(mapping, dict) or not REQUIRED <= mapping.keys() <= FIELDS.keys()
            or any(col not in columns for col in mapping.values()) or len(set(mapping.values())) != len(mapping)):
        raise AppError('请映射组织和人员的编号、名称，每个来源列只能使用一次。')
    people, orgs, rows = {}, {}, {}
    for number, raw in enumerate(records, 1):
        try:
            row = _record(raw, mapping)
            org, person = row['org_id'], row['person_id']
            if orgs.setdefault(org, row['org_name']) != row['org_name']:
                raise AppError('同一组织编号对应不同名称。')
            profile = (row['person_name'], org)
            if people.setdefault(person, profile) != profile:
                raise AppError('同一人员编号对应不同姓名或组织。')
        except AppError as exc:
            raise AppError(f'第 {number} 条数据有误，{exc}') from None
        rows[tuple(row.values())] = row
    return [rows[k] for k in sorted(rows)], len(records) - len(rows)


def _match(row, by_key, by_id):
    key, identity = row['trace_id'], row['asset_id']
    if not key and not identity:
        return ('weak' if row['ip'] or row['node'] else 'directory'), None
    if identity and (not _stable(identity) or not _known(identity.partition('=')[2])):
        return 'weak', None
    if key:
        hits = [by_key[key]] if key in by_key else []
    else:
        hits = by_id.get(identity, [])
    if not hits:
        return 'missing', None
    asset = hits[0]
    if len(hits) != 1 or asset['conflict'] or not asset['stable']:
        return 'conflict', None
    if (identity and identity != canonical_asset_id(asset['asset_id'])
            or any(row[k] and row[k] != asset[k] for k in ('ip', 'node'))):
        return 'mismatch', None
    return 'matched', asset['id']


def _project(assets, rows, decisions):
    # Resolve against the same scoped grouping as #assets. IP and node can
    # contradict a match but can never be used as a lookup key.
    by_key = {a['id']: a for a in assets}
    by_id, candidates = defaultdict(list), defaultdict(dict)
    for asset in assets:
        by_id[canonical_asset_id(asset['asset_id'])].append(asset)
    directory = []
    for row in rows:
        status, key = _match(row, by_key, by_id)
        directory.append(dict(row, match=status, id=key))
        if key:
            candidates[key][row['person_id']] = {k: row[k] for k in REQUIRED}
    items = []
    for asset in assets:
        key = asset['id']
        choices = list(candidates[key].values())
        basis = fingerprint([asset['basis'], choices])
        decision = decisions.get(key)
        if decision:
            state = 'stale' if decision.get('invalid') or decision['basis'] != basis else 'confirmed'
        elif asset['conflict'] or not asset['stable']:
            state = 'blocked'
        elif choices:
            state = 'ambiguous' if len(choices) > 1 else 'pending'
        else:
            state = 'unmatched'
        fields = ('id', 'name', 'asset_id', 'node', 'ip', 'owner', 'stable', 'conflict')
        items.append(dict({k: asset[k] for k in fields}, basis=basis, state=state,
                          candidates=choices, decision=decision, missing=False))
    # A disappeared record must still be revocable. Never point a user at a
    # replacement asset or carry a decision across a regrouping.
    for key, decision in decisions.items():
        if key not in by_key:
            items.append(dict(id=key, name=decision['name'], asset_id=decision['asset_id'], node='', ip='',
                              owner='', stable=False, conflict=False, missing=True, candidates=[],
                              decision=decision, state='stale', basis=fingerprint(['missing', key, decision['basis']])))
    return directory, items


def _preview(body, workspace, doc, assets):
    version = body['version']
    if type(version) is not int or not 1 <= version <= 2**53 - 1:
        raise AppError('快照版本须为正整数。')
    rows, duplicates = _snapshot(body)
    same = rows == doc['rows']
    if version < doc['version'] or (version == doc['version'] and not same):
        raise AppError('快照版本冲突。请核对当前版本和文件内容。', 409)
    directory, items = _project(assets, rows, doc['decisions'])
    old = {tuple(sorted(r.items())) for r in doc['rows']}
    new = {tuple(sorted(r.items())) for r in rows}
    stats = dict(added=len(new-old), removed=len(old-new), duplicates=duplicates,
                 matched=sum(r['match'] == 'matched' for r in directory),
                 ambiguous=sum(i['state'] == 'ambiguous' for i in items),
                 stale=sum(i['state'] == 'stale' for i in items))
    digest = fingerprint([workspace, body['rev'], version, body['content'], body['mapping'],
                          sorted((i['id'], i['basis']) for i in items)])
    return dict(digest=digest, rows=directory, stats=stats, unchanged=same, version=version), rows, items


def _import(action, body, workspace, doc, assets):
    preview, rows, items = _preview(body, workspace, doc, assets)
    if action == 'preview':
        return preview, None
    if body['confirm'] is not True or body['digest'] != preview['digest']:
        raise AppError('请重新预览并确认当前文件、字段和资产依据。', 409)
    if preview['unchanged']:
        return dict(unchanged=True, version=doc['version']), None

    doc['version'] = body['version']
    doc['rows'] = rows
    for item in items:
        # Restoring an old directory later must not resurrect this decision.
        if item['state'] == 'stale':
            item['decision']['invalid'] = True
    event = dict(digest=preview['digest'], stats=preview['stats'])
    return dict(unchanged=False, version=doc['version']), event


def _decide(action, body, doc, assets):
    key = checked_key(body['id'])
    _, items = _project(assets, doc['rows'], doc['decisions'])
    item = next((i for i in items if i['id'] == key), None)
    if not item:
        raise AppError('当前来源未找到该资产。', 404)
    if item['basis'] != body['basis']:
        raise AppError(CHANGED, 409)
    note = _safe(body['note'], 500, '核对说明')
    if not note:
        raise AppError('请填写核对依据或撤销原因。')
    if action == 'confirm':
        if item['decision']:
            raise AppError('请先撤销已有确认，再重新选择负责人。', 409)
        person = next((p for p in item['candidates'] if p['person_id'] == body['person_id']), None)
        if not person:
            raise AppError('请选择当前资产的有效候选负责人。')
        decision = dict(id=key, name=item['name'], asset_id=item['asset_id'], person=person,
                        basis=item['basis'], confirmed_version=doc['version'])
        doc['decisions'][key] = decision
    else:
        decision = doc['decisions'].pop(key, None)
        if not decision:
            raise AppError('没有可撤销的责任确认。', 409)
    return dict(decision, note=note)


class Ownership:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _workspace(self, scope):
        tenant, actor, _ = asset_inventory._workspace(self.app, scope)
        return dict(scope=scope, actor=actor, tenant=tenant, team=bool(self.desk.team),
                    demo=scope == DEMO_SOURCE, workspace=fingerprint([tenant, actor, scope]))

    def _check(self, context, *rights):
        self.app.vulns.check(context['scope'], *rights)
        if self._workspace(context['scope']) != context:
            denied()

    @staticmethod
    def _load(db, context):
        row = db.execute('SELECT doc FROM inc_ownership WHERE scope=? AND id=?',
                         (context['scope'], context['workspace'])).fetchone()
        if not row:
            return None, dict(rev=0, version=0, rows=[], decisions={}, history=[])
        doc = json.loads(row[0])
        if doc['workspace'] != context['workspace']:
            denied()
        return row[0], doc

    def dashboard(self):
        context = self._workspace(self.app.intel.scope())
        self._check(context)
        with self.desk.connect() as db:
            _, doc = self._load(db, context)
            assets = asset_inventory.collect(self.app, asset_inventory.Query(context['scope'], db))
            rows, items = _project(assets, doc['rows'], doc['decisions'])
            team = self.desk.team
            manage = ('auditor' not in self.desk.info(db)['roles'] and
                      (not team or team.identity.permits(context['actor'], 'investigate')))
            self._check(context)
        return dict(context, can_manage=manage, rev=doc['rev'], version=doc['version'],
                    rows=rows, items=items, history=doc['history'])

    def _save(self, db, context, old, doc, action, event):
        scope, workspace = context['scope'], context['workspace']
        doc['rev'] += 1
        doc['workspace'] = workspace
        doc['history'].append(dict(event, action=action, actor=context['actor'], at=now(),
                                   rev=doc['rev'], version=doc['version']))
        self._check(context, 'investigate')
        if old is None:
            saved = db.execute('INSERT OR IGNORE INTO inc_ownership VALUES(?,?,?)',
                               (scope, workspace, pack(doc)))
        else:
            saved = db.execute('UPDATE inc_ownership SET doc=? WHERE scope=? AND id=? AND doc=?',
                               (pack(doc), scope, workspace, old))
        if saved.rowcount != 1:
            raise AppError(CHANGED, 409)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知责任映射操作。', 404)
        if not isinstance(body, dict) or set(body) != ACTIONS[action] | {'scope', 'workspace', 'rev'}:
            raise AppError('责任映射参数无效。')
        context = self._workspace(self.app.intel.check_scope(body))
        self._check(context, 'investigate')
        scope, workspace = context['scope'], context['workspace']
        if body['workspace'] != workspace or type(body['rev']) is not int:
            raise AppError(CHANGED, 409)
        with self.desk.connect(action in ('import', 'confirm', 'revoke')) as db:
            old, doc = self._load(db, context)
            # A retry after a lost response must still pass the full digest
            # and permission checks. No intervening write may be skipped.
            if doc['rev'] != body['rev']:
                if not (action == 'import' and doc['history'] and doc['rev'] == body['rev'] + 1
                        and doc['history'][-1]['action'] == 'import'
                        and body['digest'] == doc['history'][-1]['digest']):
                    raise AppError(CHANGED, 409)
            event = None
            if action == 'columns':
                columns, records = _read(body['content'])
                result = dict(columns=columns, mapping=_suggest(columns), total=len(records))
            else:
                assets = asset_inventory.collect(self.app, asset_inventory.Query(scope, db))
                if action in ('preview', 'import'):
                    result, event = _import(action, body, workspace, doc, assets)
                else:
                    event = _decide(action, body, doc, assets)
                    result = dict(id=event['id'], version=doc['version'])
            if event is not None:
                self._save(db, context, old, doc, action, event)
            self._check(context, 'investigate')
            return dict(context, rev=doc['rev'], **result)
