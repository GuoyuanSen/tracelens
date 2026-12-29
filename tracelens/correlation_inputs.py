"""Bounded, read-only projections of the private incident and observation indexes."""
import json
import re

from .demo import DEMO_SOURCE, DemoClient
from .desk import denied
from .fix_planner import _known
from .incidents import STATES
from .indicators import TYPES, normalize
from .providers import FEEDS
from .repair_verify import _seconds, _stable
from .tdp import AppError
from .telemetry import digest
from .triage import fingerprint
from .vuln_links import canonical_asset_id


# A busy DNS feed must not consume the allowance for every other platform.
PER_PLATFORM = 250
_DOC_LIMIT = 16384
_KEY = re.compile('[0-9a-f]{32}')
_HASH = re.compile('[0-9a-f]{64}')
_TITLES = {'incident': '网络告警', 'dns': '域名请求', 'network': '终端外连',
           'alert': '终端告警', 'process': '进程记录', 'file': '文件记录'}
_METADATA = {'time', 'offset', 'fingerprint', 'sha256', 'batch', 'ref', 'method'}


def _workspace(app, scope):
    desk, store = app.desk, app.storage
    actor, team = desk.actor, desk.team
    space = getattr(store, 'space', None)
    if (desk.store is not store or app.incidents.store is not store or app.telemetry.store is not store
            or actor != app.incidents.actor or actor != app.vulns.store.actor
            or actor != getattr(store, 'account', actor)
            or space is not getattr(team, 'space', None)
            or space and (not space.active or space.team is not team or space.slug == 'platform')):
        denied()
    tenant = space.slug if space else team.identity.org_id if team else ''
    return tenant, actor, scope


def _unique(pairs):
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError()
    return doc


def _invalid(value):
    raise ValueError()


def _document(raw, scope):
    # The stored projections use integer seconds and contain no floats.
    if not isinstance(raw, str) or len(raw) > _DOC_LIMIT or len(raw.encode()) > _DOC_LIMIT:
        raise ValueError()
    doc = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid, parse_float=_invalid,
                     parse_int=lambda n: int(n) if len(n) <= 20 else _invalid(n))
    if not isinstance(doc, dict) or doc.get('scope', scope) != scope:
        raise ValueError()
    return doc


def _asset(value):
    # Keep uuid= and id= distinct. Never promote a client IP, node or hostname.
    if not isinstance(value, str) or not _stable(value):
        return ''
    stable = canonical_asset_id(value)
    token = stable.partition('=')[2]
    # memory_index.asset_id truncates the value at 150 characters.
    if (not re.fullmatch(r'[\w.:-]{1,149}', token) or not _known(token) or not token.strip('0._:-')
            or token.casefold() in ('na', 'undefined', '未指定')
            or token.lower().startswith(('ip:', 'ipv4:', 'ipv6:', 'hostname:'))):
        return ''
    return stable


def _indicator(value, kinds):
    if not isinstance(value, str) or not value.isprintable() or value.endswith('..'):
        return ''
    try:
        normalized, kind = normalize(value)
    except AppError:
        return ''
    return normalized if kind in kinds and normalized.strip('0') else ''


def _fact(workspace, platform, key, source_id, asset_id, ip, indicator, kind, at, evidence):
    label = 'TDP' if platform == 'tdp' else FEEDS[platform]
    title = label + ' · ' + _TITLES[kind]
    if source_id.startswith('demo-'):
        title = '[合成演练] ' + title
    uid = fingerprint(['correlation', workspace, platform, key])[:32]
    fact = dict(id=uid, platform=platform, source_id=source_id, asset_id=asset_id, ip=ip,
                indicator=indicator, kind=kind, observed=at, title=title)
    fact['basis'] = fingerprint([fact, evidence])
    return fact


def _incidents(db, workspace):
    # Read each alert in its actual event. Assessment terms and manually merged
    # event summaries do not preserve the pairing of an asset with its IOC.
    # Require an exact comparison with the bounded slice: SQLite substr stops
    # at embedded NULs, which would otherwise hide trailing data from JSON.
    query = """SELECT e.id,e.rev,e.state,e.first_at,e.last_at,a.id,a.at,
                      CASE WHEN a.doc=substr(a.doc,1,?) THEN a.doc END
               FROM inc_alerts a JOIN inc_events e ON e.scope=a.scope AND e.id=a.event_id
               WHERE a.scope=? AND e.state!='merged'
               ORDER BY a.at DESC,a.id LIMIT ?"""
    scope = workspace[2]
    for eid, rev, state, first, last, aid, at, raw in db.execute(query, (_DOC_LIMIT, scope, PER_PLATFORM)):
        doc = _document(raw, scope)
        if (not _KEY.fullmatch(eid) or not _HASH.fullmatch(aid) or doc['id'] != aid
                or type(rev) is not int or not 0 < rev < 2**53 or state not in STATES
                or not _seconds(first) or not _seconds(last) or not _seconds(at) or not first <= at <= last
                or _seconds(doc['at']) != at or doc.get('event_id', eid) != eid
                or doc.get('source', 'tdp') != 'tdp' or type(doc['reliable']) is not bool):
            raise ValueError()
        if (not doc['reliable'] or doc['network'] not in ('source', 'destination')
                or doc['actor'] not in ('attacker', 'victim', 'unknown')
                or not _HASH.fullmatch(doc.get('sensor', '')) or not _known(doc['node'])
                or len(doc['node']) >= 96
                or doc['sensor'] == fingerprint(['', doc['node']])):
            continue
        asset = _asset(doc['asset'])
        ip = _indicator(doc['machine'], ('ip',))
        indicator = _indicator(doc['indicator'], ('domain', *TYPES.values()))
        if asset and asset == doc['asset'] and ip and indicator:
            yield _fact(workspace, 'tdp', aid, eid, asset, ip, indicator, 'incident', at,
                        [rev, state, doc])


def _observations(db, workspace, platform):
    scope = workspace[2]
    query = """SELECT ref,batch,fingerprint,at,CASE WHEN doc=substr(doc,1,?) THEN doc END FROM observations
               WHERE scope=? AND source=? ORDER BY at DESC,ref LIMIT ?"""
    for ref, batch, fp, at, raw in db.execute(query, (_DOC_LIMIT, scope, platform, PER_PLATFORM)):
        row = _document(raw, scope)
        if (not _KEY.fullmatch(ref) or not _KEY.fullmatch(batch) or not _HASH.fullmatch(fp)
                or not _HASH.fullmatch(row['sha256']) or row['ref'] != ref or row['batch'] != batch
                or row['source'] != platform or row['fingerprint'] != fp
                or row['method'] not in ('import', 'gateway', 'demo')
                or (row['method'] == 'demo' and scope != DEMO_SOURCE)
                or not _seconds(at) or _seconds(row['time']) != at or not _seconds(row['original_time'])
                or type(row['offset']) is not int or abs(row['offset']) > 86400
                or row['original_time'] + row['offset'] != at
                or digest({k: v for k, v in row.items() if k not in _METADATA}) != fp):
            raise ValueError()
        kind = row['type']
        if (platform == 'onedns') != (kind == 'dns'):
            raise ValueError()
        if kind not in ('dns', 'network', 'alert', 'process', 'file'):
            continue
        asset = _asset(row['device_id'])
        ip = _indicator(row['client_ip'], ('ip',))
        if not asset or (row['client_ip'] and not ip) or (kind == 'dns' and not ip):
            continue
        # An endpoint record may independently identify a domain and a file.
        # Neither the raw record checksum nor an answer IP is a file indicator.
        for field, kinds in (('domain', ('domain',)), ('hash', TYPES.values())):
            if kind == 'dns' and field != 'domain':
                continue
            indicator = _indicator(row.get(field), kinds)
            if indicator:
                yield _fact(workspace, platform, [ref, field], ref, asset, ip, indicator, kind, at, row)


def _training_only(db):
    # A user can import observations even while demo mode is active. Never
    # decide by counting projected facts: genuine data might lack an asset ID.
    query = 'SELECT source,CASE WHEN doc=substr(doc,1,?) THEN doc END FROM observations WHERE scope=? LIMIT ?'
    for i, (source, raw) in enumerate(db.execute(query, (_DOC_LIMIT, DEMO_SOURCE, PER_PLATFORM + 1))):
        if i == PER_PLATFORM or source not in FEEDS or _document(raw, DEMO_SOURCE).get('method') != 'demo':
            return False

    # Compare the original alert fingerprints with the bundled fixture at
    # the saved time. The process anchor changes on restart. No logs request.
    examples = DemoClient(0).dataset()
    query = """SELECT a.id,a.at FROM inc_events e
               LEFT JOIN inc_alerts a ON a.scope=e.scope AND a.event_id=e.id
               WHERE e.scope=? AND e.state!='merged' LIMIT ?"""
    for i, (key, at) in enumerate(db.execute(query, (DEMO_SOURCE, PER_PLATFORM + 1))):
        if i == PER_PLATFORM or not _seconds(at) or not any(
                fingerprint(dict(row, time=at)) == key for row in examples):
            return False
    return True


def _demo(workspace):
    # Fixed Unix seconds keep reviews valid across process restarts. These are
    # exercise references, never IDs of local incidents or imported records.
    rows = (
        ('onedns', 'dns', 'A', 10, 'updates.example.org', 0),
        ('tdp', 'incident', 'A', 10, 'updates.example.org', 12),
        ('onesec', 'network', 'A', 10, 'updates.example.org', 27),
        ('onesec', 'file', 'B', 20, 'ab12' * 16, 120),
        ('edr', 'process', 'B', 20, 'ab12' * 16, 141),
        ('onedns', 'dns', 'C', 30, 'shared.example.org', 240),
        ('edr', 'network', 'D', 30, 'shared.example.org', 255),
        ('tdp', 'incident', 'C', 31, 'shared.example.org', 265),
        ('onedns', 'dns', 'E', 40, 'first.example.org', 360),
        ('onesec', 'network', 'E', 40, 'other.example.org', 361),
        ('onesec', 'alert', 'E', 40, 'other.example.org', 362),
    )
    for index, (platform, kind, device, host, indicator, delta) in enumerate(rows, 1):
        key = 'demo-%02d' % index
        yield _fact(workspace, platform, key, key, 'asset_id=lab-' + device, '192.0.2.%d' % host,
                    indicator, kind, 1767225600 + delta, 'demo-v1')


def collect(app, scope):
    """Use the service-validated scope. Never reopen connector credentials or sync an index."""
    if not isinstance(scope, str) or not scope.strip() or not scope.isprintable() or len(scope) > 2048:
        raise AppError('请核对当前工作区的数据来源。', 409)
    workspace = _workspace(app, scope)
    with app.storage.connect() as db:
        db.execute('BEGIN')
        try:
            facts = list(_incidents(db, workspace))
            for platform in ('onedns', 'onesec', 'edr'):
                facts.extend(_observations(db, workspace, platform))
            if scope == DEMO_SOURCE and _training_only(db):
                facts.extend(_demo(workspace))
        except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
            raise AppError('关联证据格式或来源不一致，请核对本地记录。', 409) from None
    if _workspace(app, scope) != workspace:
        denied()
    return sorted(facts, key=lambda f: (f['observed'], f['id']))
