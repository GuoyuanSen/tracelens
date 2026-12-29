"""Read-only asset evidence from the current account's existing private ledgers."""
from collections import defaultdict
from contextlib import nullcontext
import json
import time
from typing import Any, NamedTuple, Optional

from . import exception_approval, exceptions, repair_sla, vuln_risk, vuln_store
from .fix_planner import _known
from .repair_verify import _present, _stable
from .repairs import ENDED
from .tdp import AppError
from .triage import fingerprint
from .vuln_advisor import _has_record
from .vuln_links import canonical_asset_id, correlate


class Query(NamedTuple):
    """Read the caller's Desk transaction, optionally projecting a single group."""
    scope: str
    db: Any
    key: Optional[str] = None


def _workspace(app, scope):
    app.intel.check_scope({'scope': scope})
    actor = app.desk.actor
    if actor != app.vulns.store.actor or actor != getattr(app.storage, 'account', actor):
        raise AppError('当前账号与资产工作区不一致，请刷新。', 409)
    return getattr(getattr(app.storage, 'space', None), 'slug', ''), actor, scope


def _ledger(db, scope, table):
    docs = {}
    for key, raw in db.execute(f'SELECT id,doc FROM {table} WHERE scope=? ORDER BY id', (scope,)):
        try:
            doc = json.loads(raw)
            row, source = doc['row'], doc['input']
            valid = (_has_record(row) and row['id'] == key and row['asset_id'] == source['asset_id']
                     and key == vuln_store._key(scope, source, table == 'inc_vuln_assets')
                     and all(part.get('scope', scope) == scope for part in (doc, row, source)))
        except (ValueError, AttributeError, KeyError, TypeError, RecursionError):
            valid = False
        if not valid:
            raise AppError('资产台账或漏洞记录与当前来源不一致，请核对原记录。', 409)
        docs[key] = doc
    return docs


def _active(db, scope, actor, table, findings, selected):
    # Repairs.dashboard and Exceptions.dashboard may reconcile receipts and write.
    query = f'SELECT id,vid,doc FROM {table} WHERE scope=? AND active=1'
    args = (scope,)
    # A large group can span the entire ledger. Keep the original scoped scan
    # in that case instead of building an unbounded placeholder list.
    if selected and len(findings) <= 300:
        query += ' AND vid IN (' + ','.join('?' for _ in findings) + ')'
        args += tuple(findings)
    for key, vid, raw in db.execute(query + ' ORDER BY id', args):
        if vid not in findings:
            continue
        item = json.loads(raw)
        if (item['owner'] == actor and item['id'] == key and item['vid'] == vid
                and item.get('scope', scope) == scope):
            yield item


def _granted(app, db, scope, ex, doc, item, order, now):
    if ex['state'] != 'active' or not ex['activated'] <= now < ex['until']:
        return False
    # Recheck the original priority, before an acceptance or false positive
    # moved the finding to P4. Never apply, expire or revoke a grant here.
    row = exceptions._source(doc, ex)
    risk = vuln_risk.assess(row, item['intel'], item['links'])
    basis = exceptions._basis(db, scope, doc, dict(item, risk=risk))
    return (exceptions._valid(ex, doc, order, ex, basis)
            and exception_approval.decision(app.desk, db, scope, ex)['state'] == 'approved')


def _evidence(app, db, scope, actor, findings, items, now, selected):
    if not findings:
        return {}, {}, {}
    orders = {o['vid']: o for o in _active(db, scope, actor, 'inc_repair_orders', findings, selected)
              if o['state'] not in ENDED}
    grants = {}
    for ex in _active(db, scope, actor, 'inc_exceptions', findings, selected):
        vid = ex['vid']
        if _granted(app, db, scope, ex, findings[vid], items[vid], orders.get(vid), now):
            grants[vid] = ex
    # This dashboard only reads, and checks whether a suspicion has gone stale.
    recurrences = defaultdict(list)
    for event in app.recurrences.dashboard(scope):
        vid = event['vid']
        if (vid in findings and event['owner'] == actor and event.get('scope', scope) == scope
                and event['state'] in ('suspected', 'confirmed')
                and event['asset_id'] == findings[vid]['row']['asset_id']):
            recurrences[vid].append(event)
    return orders, grants, recurrences


def _identity(row):
    value = row['asset_id']
    stable = canonical_asset_id(value)
    return stable if _stable(value) and _known(stable.partition('=')[2]) else ''


def _groups(workspace, assets, findings):
    # Include inventory-only conflicts and contradictions from earlier imports.
    records = []
    for kind, docs in (('inventory', assets), ('finding', findings)):
        for doc in docs.values():
            row = doc['row']
            flagged = any(doc.get(k) for k in ('conflict', 'conflicting', 'needs_review'))
            identity = _identity(row)
            if not identity and kind == 'finding':
                # A non-empty placeholder (even an IP in the ID column) may
                # have inherited fields in the ledger. Don't attribute them here.
                row = dict(row, **{k: doc['manual'].get(k, doc['input'][k]) for k in vuln_store.ASSET_FIELDS})
            records.append((kind, row, identity, flagged))
    conflicts = vuln_store._conflicts(dict(input=dict(row, asset_id=identity), conflict=flagged)
                                      for _, row, identity, flagged in records)
    groups = {}
    for kind, row, identity, flagged in records:
        conflict = flagged or identity in conflicts
        key = ('asset', identity) if identity and not conflict else (kind, row['id'])
        if key not in groups:
            groups[key] = dict(id=fingerprint([workspace, key])[:32], stable=bool(identity),
                               conflict=conflict, inventory=[], finding=[])
        groups[key][kind].append(row)
    return groups.values()


def _profile(group, items):
    # Prefer the inventory for descriptive fields, and retain the strongest
    # reported impact when different components supply different context.
    rows = [row for source in ('inventory', 'finding')
            for row in sorted(group[source], key=lambda r: (-r['last_seen'], r['id']))]

    def first(field):
        return next((r[field] for r in rows if _present(r[field])), '')

    def strongest(field, levels):
        values = {r[field] for r in rows}
        return next((v for v in levels if v in values), 'unknown')

    return dict(id=group['id'], stable=group['stable'], conflict=group['conflict'],
                asset_id=rows[0]['asset_id'], name=first('asset_name'), ip=first('ip'), node=first('node'),
                owner=first('owner'), criticality=strongest('criticality', ('high', 'medium', 'low')),
                exposure=strongest('exposure', ('external', 'internal')),
                findings=[items[r['id']] for r in group['finding']],
                # An inventory import must not refresh an old observation.
                last_seen=max((r['last_seen'] for r in group['finding']), default=0))


def _links(app, scope, profiles):
    links, missing = {}, []
    for asset in profiles:
        if not asset['stable'] or asset['conflict'] or not asset['node']:
            continue
        for item in asset['findings']:
            if item['node'] == asset['node'] and item['ip'] == asset['ip']:
                # correlate resolves a selector once, even with many findings.
                links[asset['id']] = item['links']
                break
        else:
            missing.append(asset)
    if missing:
        # Pure inventory and more specific inventory selectors need no fake finding.
        links.update(correlate(app, scope, missing))
    return links


def _summarize(asset, inventory, links, orders, grants, recurrences, now):
    events = {e['id']: e for e in links.get('events', [])}
    vids = [f['id'] for f in asset['findings']]
    active = [orders[v] for v in vids if v in orders]
    approved = [grants[v] for v in vids if v in grants]
    signals = [event for vid in vids for event in recurrences.get(vid, [])]
    overdue = sum(repair_sla.describe(o, now)['state'] == 'overdue' for o in active)
    asset.update(events=len(events), open_orders=len(active), overdue=overdue,
                 exceptions=len(approved), recurrences=len(signals))
    # A replacement or a changed decision matters even if all counts are equal.
    # Clock ticks alone must not invalidate a review.
    asset['basis'] = fingerprint([
        dict(asset, findings=[f['basis'] for f in asset['findings']]), inventory,
        links.get('asset'), events,
        [(o['id'], o['rev'], o['state'], o['due']) for o in active],
        [(ex['id'], ex['rev'], ex['kind'], ex['until']) for ex in approved],
        sorted((r['id'], r['rev'], r['state'], r['observed']) for r in signals)])


def collect(app, scope):
    """Accept a scope or an in-transaction Query. Never synchronize a queue."""
    transaction = key = None
    if isinstance(scope, Query):
        scope, transaction, key = scope
    workspace = _workspace(app, scope)
    now = int(time.time())
    with (app.desk.connect() if transaction is None else nullcontext(transaction)) as db:
        assets = _ledger(db, scope, 'inc_vuln_assets')
        findings = _ledger(db, scope, 'inc_vulns')
        # A different asset can invalidate this one through a shared address or
        # conflicting alias. Validate and group the full ledger before narrowing.
        groups = _groups(workspace, assets, findings)
        if key is not None:
            groups = [group for group in groups if group['id'] == key]
            findings = {r['id']: findings[r['id']] for group in groups for r in group['finding']}
        rows = [doc['row'] for doc in findings.values()]
        items = {v['id']: v for v in app.vulns.items(scope, rows)} if rows else {}
        evidence = _evidence(app, db, scope, workspace[1], findings, items, now, key is not None)
    profiles = [_profile(group, items) for group in groups]
    links = _links(app, scope, profiles)
    for group, asset in zip(groups, profiles):
        _summarize(asset, group['inventory'], links.get(asset['id'], {}), *evidence, now)
    if workspace != _workspace(app, scope):
        raise AppError('当前资产工作区已切换，请刷新。', 409)
    return profiles
