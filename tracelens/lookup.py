"""Bounded, read-only search over the current workspace and visible Desk tasks."""
from bisect import insort
from collections import Counter, defaultdict
import json
import re
from unicodedata import normalize

from . import asset_inventory, cloud_import, exception_approval, hub, integrations, vuln_store
from .demo import DEMO_SOURCE
from .desk import LIVE, RESULTS, denied, now, scope_key
from .intelligence import OFFLINE
from .tdp import AppError, validate_url
from .triage import fingerprint
from .vuln_links import canonical_asset_id


_LIMIT = 50
_SCAN = 10000
_ID = re.compile('[0-9a-f]{32}')
_ROUTES = {
    'case': ('调查档案', 'case/{}/overview/{}'),
    'desk': ('协作任务', 'desk/task/{}'),
    'vuln': ('漏洞报告', 'vulns/detail/{}'),
    'asset': ('资产治理', 'assets/detail/{}'),
    'repair': ('整改工单', 'repairs/detail/{}'),
    'integration': ('集成中心', 'integrations/detail/{}'),
    'incident': ('安全事件', 'incidents/{}'),
    'exception': ('风险例外', 'exceptions/detail/{}'),
    'cloud': ('云与容器', 'cloud/detail/{}'),
    'runbook': ('运营知识库', 'runbooks/detail/{}'),
}


def _fold(text):
    return ' '.join(normalize('NFKC', text).casefold().split())


def _query(body):
    if not isinstance(body, dict) or set(body) != {'scope', 'q'} or not isinstance(body['scope'], str):
        raise AppError('请提供当前数据来源和搜索词。')
    text = body['q']
    if isinstance(text, str) and 1 <= len(text) <= 160:
        value = normalize('NFKC', text)
        if value.isprintable() and value.strip() and len(value) <= 160:
            return _fold(value)
    raise AppError('请输入 1 至 160 字的单行搜索词。')


def _id(key):
    return isinstance(key, str) and _ID.fullmatch(key)


def _plain(value):
    if not isinstance(value, str) or not value or len(value) > 512:
        return ''
    check = normalize('NFKC', value)
    if (not check.isprintable() or cloud_import._CREDENTIAL.search(check)
            or re.search(r'\b(?:javascript|vbscript|data)\s*:', check, re.I)):
        return ''
    # The client renders these as text. Never return markup or a supplied link.
    return value.strip().replace('<', '＜').replace('>', '＞')


def _clip(value, size):
    return value if len(value) <= size else value[:size - 1] + '…'


class _Results:
    def __init__(self, q):
        self.q = q
        self.words = tuple(dict.fromkeys(q.split()))
        self.best = []
        self.keys = set()
        self.gaps = []
        self.truncated = False

    def gap(self, message):
        if message not in self.gaps:
            self.gaps.append(message)

    def add(self, kind, key, title, details=(), *, codes=(), tags=(), snapshot=''):
        if not _id(key) or (kind == 'case' and not _id(snapshot)) or (kind, key) in self.keys:
            return
        name, route = _ROUTES[kind]
        prefix, length = {'desk': ('TL-', 7), 'incident': ('INC-', 10)}.get(kind, ('#', 8))
        short = prefix + key[:length].upper()
        title = _plain(title) or name
        details = list(dict.fromkeys(filter(None, map(_plain, details))))
        tags = list(filter(None, map(_plain, tags)))
        numbers = {key, short.casefold(), prefix.casefold() + key, key[:length]}
        numbers.update(_fold(c) for c in map(_plain, codes) if c)
        terms = {_fold(v) for v in (title, *tags)}
        terms.update('#' + _fold(t) for t in tags)
        fields = numbers | terms | {name, kind, *map(_fold, details)}
        if not all(any(word in value for value in fields) for word in self.words):
            return
        rank = 0 if self.q in numbers else 1 if self.q in terms else 2
        subtitle = ' · '.join([short, *(v for v in details if v != title)])
        item = dict(id=key, kind=kind, title=_clip(title, 96), subtitle=_clip(subtitle, 120),
                    path=route.format(key, snapshot), exact=rank < 2)
        # Keep the best matches across all ledgers, including late exact hits.
        self.keys.add((kind, key))
        insort(self.best, (rank, tuple(_ROUTES).index(kind), _fold(title), key, item))
        if len(self.best) > _LIMIT:
            self.truncated = True
            dropped = self.best.pop()[-1]
            self.keys.remove((dropped['kind'], dropped['id']))


# Fixed JSON paths only. The database never sends case documents, alert bodies,
# approval opinions, evidence, credentials or historical versions to the matcher.
_ASSET = ' '.join(f'{part}.{field}' for part in ('row', 'input')
                  for field in ('scope', *vuln_store.ASSET_FIELDS))
_ASSET += ' row.id row.rev row.last_seen conflict conflicting needs_review'
_SOURCES = {
    'case': ('cases', 'id source title ip snapshots.-1.id'),
    'vuln': ('inc_vulns', _ASSET + ' row.cve row.component row.title input.cve input.component'),
    'inventory': ('inc_vuln_assets', _ASSET),
    'label': ('inc_asset_reviews', ''),
    'repair': ('inc_repair_orders', 'id rev goal baseline.cve baseline.component'),
    'integration': ('inc_integrations', 'id rev kind ref order_id profile'),
    'incident': ('inc_events', 'assessment.title assessment.assets assessment.stages'),
    'exception': ('inc_exceptions', 'id rev kind cve component'),
    'cloud': ('inc_cloud_resources', 'binding row.id row.name row.resource_id row.basis history.-1.basis'),
    'review': ('inc_cloud_reviews', 'binding'),
    'runbook': ('inc_runbooks', 'id rev binding title category tags state published expires version'),
    'desk': ('desk.jobs', 'id label status shared assignee reviewers authors independent unit repair '
                          'exception.kind rollout.simulation'),
}
_FIELDS = {kind: ('scope tenant owner ' + paths).split() for kind, (_, paths) in _SOURCES.items()}


def _projection(kind, postgres, task_count=0):
    table = _SOURCES[kind][0]
    paths = _FIELDS[kind]
    column = 'document' if kind == 'case' else 'doc'
    if postgres:
        data = f'CASE WHEN {column} IS JSON OBJECT THEN {column}::jsonb END'
        args = ','.join("data #> '{" + p.replace('.', ',') + "}'" for p in paths)
        values = f'json_build_array({args})::text'
    else:
        data = f'CASE WHEN json_valid({column}) THEN {column} END'
        args = ','.join("'$." + p.replace('.-1', '[#-1]') + "'" for p in paths)
        values = f'json_extract(data,{args})'
    where, order, extra, columns = 'scope=?', 'rowid DESC', 'NULL', ''
    if kind == 'case':
        where = ("CASE WHEN document IS JSON OBJECT THEN document::json->>'source' END=?" if postgres
                 else "CASE WHEN json_valid(document) THEN json_extract(document,'$.source') END=?")
        order = 'updated_at DESC,rowid DESC'
    elif kind == 'incident':
        where += " AND state!='merged'"
    elif kind == 'desk':
        order = "(status IN ('queued','working','review','returned','overdue')) DESC,rowid DESC"
        columns, extra = ',owner', 'owner'
        if task_count:
            where += ' AND id IN (' + ','.join('?' for _ in range(task_count)) + ')'
    elif kind == 'label':
        # A subsequent review must not hide or resurrect an assignment label.
        extra = ("""(SELECT e->>'label' FROM jsonb_array_elements(data->'history')
                      WITH ORDINALITY AS events(e,n) WHERE e->>'action'='assign' ORDER BY n DESC LIMIT 1)"""
                 if postgres else
                 """(SELECT json_extract(value,'$.label') FROM json_each(data,'$.history')
                      WHERE json_extract(value,'$.action')='assign' ORDER BY key DESC LIMIT 1)""")
    return f"""SELECT '{kind}',id,{values},{extra} FROM (
        SELECT id,{data} AS data{columns} FROM {table} WHERE {where} ORDER BY {order} LIMIT ?
    ) AS ledger"""


def _private(db, scope, viewer, workspace, results):
    # Read linked tables in one statement, including on PostgreSQL READ COMMITTED.
    postgres = hasattr(db, 'tenant')
    kinds = [k for k in _SOURCES if k != 'desk' and (k != 'runbook' or viewer.investigate)]
    sql = ' UNION ALL '.join(_projection(k, postgres) for k in kinds)
    counts, records, incomplete = Counter(), defaultdict(dict), set()
    for kind, key, raw, label in db.execute(sql, (scope, _SCAN + 1) * len(kinds)):
        counts[kind] += 1
        if counts[kind] > _SCAN:
            results.truncated = True
            incomplete.add(kind)
            continue
        if not _id(key) or not raw:
            incomplete.add(kind)
            continue
        row = dict(zip(_FIELDS[kind], json.loads(raw)))
        if (row['scope'] not in (None, scope) or row['tenant'] not in (None, viewer.tenant)
                or row['owner'] not in (None, viewer.actor)
                or (kind in ('repair', 'integration', 'exception', 'runbook', 'label')
                    and row['owner'] != viewer.actor)):
            if kind == 'review':
                # A mismatched review is not an absent review.
                records[kind][key] = dict(binding=None)
            continue
        if row.get('id', key) != key:
            incomplete.add(kind)
            continue
        if 'rev' in row and (type(row['rev']) is not int or row['rev'] < 1):
            if kind != 'integration':  # An in-flight first binding has no published reference yet.
                incomplete.add(kind)
            continue
        if kind == 'label':
            records[kind][key] = label
        elif kind in ('vuln', 'inventory'):
            doc = _asset_doc(kind, key, row, scope)
            if doc:
                records[kind][key] = doc
            else:
                incomplete.add(kind)
        elif kind in ('cloud', 'review'):
            records[kind][key] = row
        elif kind == 'case':
            if row['source'] == scope and _id(row['snapshots.-1.id']):
                results.add(kind, key, row['title'], [row['ip']], codes=[row['ip'], row['snapshots.-1.id']],
                            snapshot=row['snapshots.-1.id'])
        elif kind == 'repair':
            results.add(kind, key, row['goal'], [row['baseline.cve'], row['baseline.component']])
        elif kind == 'exception':
            title = exception_approval.KINDS.get(row['kind']) if isinstance(row['kind'], str) else None
            if title:
                results.add(kind, key, title, [row['cve'], row['component']])
        elif kind == 'integration':
            ref, order = row['ref'], row['order_id']
            if (_id(order) and row['kind'] in (*integrations.PULL, *integrations.IMPORT)
                    and isinstance(ref, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}', ref)
                    and key == fingerprint([scope, viewer.actor, order, row['profile'], ref])[:32]):
                results.add(kind, key, ref, [row['kind'], '整改工单 #' + order[:8]], codes=[ref, order])
        elif kind == 'incident':
            assets, stages = row['assessment.assets'], row['assessment.stages']
            if isinstance(assets, list) and isinstance(stages, list):
                results.add(kind, key, row['assessment.title'], assets + stages)
        elif kind == 'runbook':
            if (row['binding'] == fingerprint([scope, viewer.actor, viewer.tenant, key])
                    and row['state'] == 'published' and type(row['version']) is int and row['version'] > 0
                    and type(row['published']) is int and type(row['expires']) is int
                    and 0 < row['published'] <= now() < row['expires'] and isinstance(row['tags'], list)):
                results.add(kind, key, row['title'], [row['category'], *row['tags']], tags=row['tags'])

    if incomplete:
        results.gap('部分台账记录不完整或超过检索上限，请到原页面核对。')
    if 'review' not in incomplete:
        for key, row in records['cloud'].items():
            binding = fingerprint([scope, viewer.actor, viewer.tenant, key])
            review = records['review'].get(key)
            if (row['binding'] == binding and (not review or review['binding'] == binding)
                    and row['row.id'] == key and row['row.basis'] and row['row.basis'] == row['history.-1.basis']):
                resource = row['row.resource_id']
                results.add('cloud', key, row['row.name'] or resource, [resource], codes=[resource])
    _assets(results, workspace, records, incomplete)


def _asset_doc(kind, key, values, scope):
    def part(prefix):
        return {k.split('.')[1]: v for k, v in values.items() if k.startswith(prefix + '.')}

    row, source = part('row'), part('input')
    if (any(p['scope'] not in (None, scope) or not all(isinstance(p[k], str) for k in vuln_store.ASSET_FIELDS)
            for p in (row, source)) or row['id'] != key or type(row['rev']) is not int or row['rev'] < 1
            or type(row['last_seen']) is not int or row['asset_id'] != source['asset_id']
            or (kind == 'vuln' and (not isinstance(source['component'], str)
                                    or row['cve'] != source['cve'] or row['component'] != source['component']))
            or vuln_store._key(scope, source, kind == 'inventory') != key):
        return None
    # Manual edits can change ownership/status, never the device identity.
    return dict(row=row, input=source, manual={}, conflict=values['conflict'],
                conflicting=values['conflicting'], needs_review=values['needs_review'])


def _assets(results, workspace, records, incomplete):
    findings = {k: doc['row'] for k, doc in records['vuln'].items()}
    for key, row in findings.items():
        results.add('vuln', key, row['title'] or row['cve'],
                    [row['cve'], row['component'], row['asset_name'], row['asset_id']], codes=[row['cve']])
    # Conflicts anywhere in either ledger can change a group ID. Never link
    # a group derived from only a partial inventory or a weak address match.
    if incomplete & {'vuln', 'inventory'}:
        return
    groups = asset_inventory._groups(workspace, records['inventory'], records['vuln'])
    for group in groups:
        item = asset_inventory._profile(group, findings)
        key, stable = item['id'], item['asset_id']
        label = records['label'].get(key)
        results.add('asset', key, item['name'] or stable or item['ip'], [stable, item['ip'], label, item['node']],
                    codes=[stable, canonical_asset_id(stable), item['ip']], tags=[label])


def _check_database(db, viewer):
    if hasattr(db, 'tenant') and (db.tenant != viewer.tenant or db.account != viewer.actor):
        denied()


def _tasks(desk, db, scope, viewer, results=None, *, keys=()):
    people = desk.directory(db, repairs=True)
    visible = 0
    sql = _projection('desk', hasattr(db, 'tenant'), len(keys))
    for index, (_, key, raw, owner) in enumerate(db.execute(sql, (scope_key(scope), *keys, _SCAN + 1))):
        if not keys and index >= _SCAN:
            results.truncated = True
            results.gap('协作任务超过检索上限，请到协作中心核对。')
            break
        if not raw or not _id(key):
            continue
        task = dict(zip(_FIELDS['desk'], json.loads(raw)))
        if (task['id'] != key or task['owner'] != owner or task['tenant'] not in (None, viewer.tenant)
                or task['scope'] not in (None, scope) or task['status'] not in (*LIVE, *RESULTS)
                or type(task['shared']) is not bool or type(task['independent']) is not bool
                or not isinstance(task['reviewers'], list) or not isinstance(task['authors'], list)):
            continue
        if task['exception.kind']:
            task['exception'] = True
        if task['rollout.simulation']:
            task['rollout'] = True
        if not desk.visible(people, task):
            continue
        # Follow Desk.dashboard's accessible history window; a task outside it
        # cannot be opened by the client even with a correct identifier.
        if not keys and task['status'] not in LIVE and visible >= 500:
            results.truncated = True
            results.gap('协作历史仅检索当前任务看板可打开的记录。')
            break
        visible += 1
        yield task


def _verify_tasks(desk, scope, viewer, result):
    # A handoff can revoke visibility without changing the viewer's IAM
    # revision. Re-read all returned jobs together in a fresh transaction.
    keys = {item['id'] for item in result['items'] if item['kind'] == 'desk'}
    if keys:
        with desk.connect() as db:
            _check_database(db, viewer)
            if keys != {j['id'] for j in _tasks(desk, db, scope, viewer, keys=keys)}:
                denied()


def _search(app, scope, viewer, q):
    results = _Results(q)
    workspace = asset_inventory._workspace(app, scope)
    with app.desk.connect() as db:
        _check_database(db, viewer)
        _private(db, scope, viewer, workspace, results)
        for task in _tasks(app.desk, db, scope, viewer, results):
            results.add('desk', task['id'], task['label'])
    return dict(scope=scope, actor=viewer.actor, items=[entry[-1] for entry in results.best],
                truncated=results.truncated, gaps=results.gaps)


class Lookup:
    def __init__(self, app):
        self.app = app

    def query(self, body):
        q = _query(body)
        app = self.app
        storage, desk, team = app.storage, app.desk, app.desk.team
        try:
            scope = app.intel.check_scope(body)
            if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
                raise AppError('请核对当前工作区的数据来源。', 409)
            viewer = hub._viewer(app, scope)
            result = _search(app, scope, viewer, q)
            if app.storage is not storage or app.desk is not desk or desk.team is not team:
                denied()
            if team:
                _verify_tasks(desk, scope, viewer, result)
            if hub._viewer(app, scope) != viewer:
                denied()
            return result
        except AppError:
            raise
        except Exception:
            raise AppError('无法检索当前工作区，请稍后重试。', 503) from None
