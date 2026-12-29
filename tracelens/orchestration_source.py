"""Read-only, private evidence for local orchestration. Only the catalogue is public."""
import json
import re

from .adviser import sample
from .analysts import Evidence
from .benchmarks import FLAGS, TAKE
from .demo import DEMO_SOURCE
from .desk import denied, now
from .evidence import canonical_target, target_matches
from .incidents import checked_key
from .indicators import normalize
from .investigation import normalized
from .providers import FEEDS
from .tdp import AppError, time_range
from .triage import fingerprint


_MAX_SOURCES = 50
_MAX_DOCUMENT = 32 * 1024 * 1024
_ID = re.compile('[0-9a-f]{32}')
_NETWORK_FIELDS = ('time', 'src_ip', 'dest_ip', 'direction', 'result', 'type', 'severity', 'connected', 'indicator')


def _workspace(app, scope):
    if not isinstance(scope, str) or not 0 < len(scope) <= 2048 or not scope.isprintable():
        raise AppError('请核对当前工作区的数据来源。', 409)
    store, desk = app.storage, app.desk
    actor, team = desk.actor, desk.team
    space = getattr(store, 'space', None)
    if (desk.store is not store or app.telemetry.store is not store or app.intel.store is not store
            or app.sources.storage is not store or app.watch.storage is not store or actor != app.vulns.store.actor
            or actor != getattr(store, 'account', actor) or space is not getattr(team, 'space', None)
            or space and (not space.active or space.team is not team or space.slug == 'platform')):
        denied()
    app.intel.check_scope({'scope': scope})
    tenant = space.slug if space else team.identity.org_id if team else ''
    return tenant, actor, scope


def _source(key, name, observed, rows, flags, evidence, detail):
    basis = fingerprint([key, observed, evidence, rows, flags])
    if not detail:
        return dict(id=key, name=name, observed=observed, count=len(rows), basis=basis)
    # Replace storage references with short citations local to this evidence set.
    records = []
    for ref, row in rows.items():
        record = {k: row[k] for k in (*TAKE, 'expires_at') if k in row}
        if row['provider'] == 'tdp':
            # The TDP fallback field "data" can be arbitrary log text or an entire URL.
            try:
                record['indicator'] = normalize(row['indicator'])[0]
            except AppError:
                record['indicator'] = ''
        records.append(dict(record, ref=ref))
    return dict(id=key, name=name, basis=basis, records=records, flags=flags)


def _exercise(workspace, detail):
    # sample() builds fresh, fixed observations without calling an exercise importer.
    example = sample()
    rows = {k: example[k] for k in ('D001', 'H002', 'H001', 'D002', 'I001', 'I002')}
    rows['N001'] = example['E001']
    at = rows['D002']['time']
    for ref in ('I001', 'I002'):
        rows[ref]['time'] = at
    key = fingerprint(['orchestration', workspace, 'training-v1'])[:32]
    return _source(key, '【合成演练】外连与 DNS 拦截时序', at, rows, dict(FLAGS), 'training-v1', detail)


def _available(doc, workspace, at):
    tenant, actor, scope = workspace
    return (doc.get('scope', scope) == scope and doc.get('source', scope) in (scope, '')
            and doc.get('owner', actor) == actor and doc.get('tenant', tenant) == tenant
            and not doc.get('failed') and not doc.get('error') and not doc.get('expired')
            and doc.get('success', True) is True
            and all(type(doc[k]) is int and doc[k] > at for k in ('expires', 'expires_at') if k in doc))


def _valid(case, snap, workspace):
    analysis = snap['analysis']
    at = now()
    mode = 'demo' if workspace[2] == DEMO_SOURCE else 'live'
    if (not all(_available(d, workspace, at) for d in (case, snap, analysis))
            or case['status'] not in ('investigating', 'monitoring', 'closed')
            or any(d.get('status', 'success') not in ('success', 'ok', 'completed') for d in (snap, analysis))
            or type(snap['created_at']) is not int or not 0 < snap['created_at'] <= at
            or analysis.get('mode', mode) != mode or analysis['ip'] != case['ip']):
        return False
    try:
        start, end = time_range(analysis['time_from'], analysis['time_to'])
        target, kind = canonical_target(case['ip'])
    except AppError:
        return False
    if (target, kind) != (analysis['ip'], analysis['target_kind']):
        return False
    events, coverage = analysis['evidence'], analysis['coverage']
    if (not isinstance(events, list) or not 1 <= len(events) <= 500 or type(coverage['retained']) is not int
            or type(coverage['partial']) is not bool or coverage['retained'] != len(events)):
        return False
    for index, event in enumerate(events, 1):
        origin = event['provenance']
        if (event['ref'] != 'E%03d' % index or type(event['connected']) is not bool
                or type(event['time']) is not int or not start <= event['time'] <= end
                or origin['source'] != analysis['source'] or (origin['time_from'], origin['time_to']) != (start, end)
                or not isinstance(event['raw'], dict) or fingerprint(event['raw']) != origin['sha256']):
            return False
        original = normalized(event['raw'])
        if not target_matches(original, target, kind) or any(event[k] != original[k] for k in _NETWORK_FIELDS):
            return False
    return True


def _local_intel(app, db, scope, board):
    # Evidence.enrich() would synchronize the memory index. Look up only existing
    # local intelligence, with no history expansion, query, refresh or writes.
    terms = sorted(board.terms)
    if not terms:
        return
    marks = ','.join('?' for _ in terms)
    matches = db.execute(f'SELECT DISTINCT indicator FROM intel_records WHERE scope=? AND indicator IN ({marks})',
                         (scope, *terms))
    hits = sorted(value for value, in matches)
    if not hits:
        return
    profiles = app.sources.profiles(db)
    for value in hits:
        info = app.intel.lookup(scope, value, details=False, profiles=profiles)
        if any(r['indicator'] != value or r.get('scope', scope) != scope for r in info['active']):
            raise ValueError()
        board.intel[value] = info
        board.limited |= len(info['active']) > 8


def _project(app, db, workspace, case, snap, key, detail):
    scope = workspace[2]
    analysis = snap['analysis']
    board = Evidence(app, scope, analysis)
    board.collect(case, snap)
    for row in board.events.values():
        if (row['source'] not in FEEDS or row.get('scope', scope) != scope
                or (row['method'] == 'demo' and scope != DEMO_SOURCE)
                or not analysis['time_from'] <= row['time'] <= analysis['time_to']):
            raise ValueError()
    _local_intel(app, db, scope, board)
    # Stabilize D/H citations for simultaneous events regardless of database order.
    board.events = dict(sorted(board.events.items(), key=lambda pair: (pair[1]['time'], pair[0])))
    rows = {}
    sequence = 0
    for ref, row in board.snapshot().items():
        if row['provider'] == 'intel':
            sequence += 1
            ref = 'I%03d' % sequence
        rows[ref] = row
    flags = dict(partial=board.partial, missing=board.missing, limited=board.limited, failed=False)
    name = ('域名调查' if analysis['target_kind'] == 'domain' else '主机调查') + ' · 快照 ' + snap['id'][:8]
    if scope == DEMO_SOURCE:
        name = '【合成演练】' + name
    return _source(key, name, snap['created_at'], rows, flags, fingerprint(analysis), detail)


def _cases(db):
    # cases has no separate source column. Read bounded pages in the private
    # account, including new snapshots whose memory index is still dirty.
    last = 2**63 - 1
    while True:
        page = db.execute("""SELECT rowid AS position,id,CASE WHEN document=substr(document,1,?) THEN document END
                             FROM cases WHERE rowid<? ORDER BY rowid DESC LIMIT 8""", (_MAX_DOCUMENT, last)).fetchall()
        if not page:
            break
        for last, cid, document in page:
            if isinstance(document, str) and len(document.encode()) <= _MAX_DOCUMENT:
                yield cid, document


def _select(app, scope, requested=None):
    workspace = _workspace(app, scope)
    detail = requested is not None
    result = []
    if scope == DEMO_SOURCE:
        exercise = _exercise(workspace, detail)
        if not detail or requested == exercise['id']:
            result.append(exercise)
    if not detail or not result:
        with app.storage.connect() as db:
            db.execute('BEGIN')
            for cid, document in _cases(db):
                try:
                    case = json.loads(document)
                    if case['source'] != scope or case['id'] != cid or not _ID.fullmatch(cid):
                        continue
                    # Superseded snapshots never become a fallback for a failed recheck.
                    snap = case['snapshots'][-1]
                    if not _ID.fullmatch(snap['id']):
                        continue
                    key = fingerprint(['orchestration', workspace, cid, snap['id']])[:32]
                    if (detail and requested != key) or not _valid(case, snap, workspace):
                        continue
                    result.append(_project(app, db, workspace, case, snap, key, detail))
                except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
                    # A broken document cannot substitute another snapshot or disclose its contents.
                    continue
                if detail or len(result) >= _MAX_SOURCES:
                    break
    if _workspace(app, scope) != workspace:
        denied()
    return result


def list_sources(app, scope):
    """Return opaque selectors only. No target, title, log or analysis fields."""
    return _select(app, scope)


def read_source(app, scope, id):
    """Resolve a current selector again. Records are internal inputs to the analysts."""
    sources = _select(app, scope, checked_key(id))
    if not sources:
        raise AppError('调查快照已失效或不存在，请刷新后重新选择。', 404)
    return sources[0]
