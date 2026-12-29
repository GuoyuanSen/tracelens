"""Read-only links from imported findings to the current private incident index."""
from collections import defaultdict
from ipaddress import ip_address
import json
import re

from .chain import identity
from .triage import fingerprint


_MISSING = {'', '-', '0', 'unknown', 'none', 'null', 'n/a', '未知', '节点缺失'}


def canonical_asset_id(value):
    # The event index prefixes IDs. Keep id and uuid in their own namespaces.
    stable = value.strip() if isinstance(value, str) else ''
    if not stable or stable.startswith(('asset_id=', 'uuid=', 'id=')):
        return stable
    return 'asset_id=' + stable


def _selector(row):
    stable = canonical_asset_id(row.get('asset_id'))
    value = stable.partition('=')[2]
    node = row.get('node', '').strip()
    ip = row.get('ip', '').strip()
    if value.strip().casefold() in _MISSING:
        return None, '缺少稳定资产标识，无法仅凭 IP 或名称关联。'
    try:
        ip_address(value)
    except ValueError:
        pass
    else:
        return None, '资产标识是 IP 地址，请补充独立的设备标识。'
    if node.casefold() in _MISSING:
        return None, '缺少采集节点，请核对报告和资产台账。'
    # memory_index.asset_id and triage.project truncate at these boundaries.
    if len(value) >= 150 or len(node) >= 96:
        return None, '资产标识或节点名可能被截断，请核对原始记录。'
    if ip:
        try:
            ip = str(ip_address(ip))
        except ValueError:
            return None, '资产 IP 格式无效，请核对地址。'
    return (stable, node, ip), None


def _index(db, scope, wanted):
    # One statement keeps alert membership and incident state in the same
    # snapshot even during a split/merge. Transfer a large event doc only once.
    query = """SELECT event_id, NULL, doc FROM inc_alerts WHERE scope=?
               UNION ALL
               SELECT id, state, doc FROM inc_events WHERE scope=? AND state!='merged'"""
    events = {}
    matches = defaultdict(dict)
    for eid, state, raw in db.execute(query, (scope, scope)):
        if state is not None:
            score = json.loads(raw)['assessment']
            events[eid] = dict(id=eid, title=score['title'], priority=score['priority'],
                               last=score['last'], state=state)
            continue
        alert = json.loads(raw)
        if not alert['reliable'] or not alert['asset']:
            continue
        stable, node, ip = alert['asset'], alert['node'], alert['machine']
        for selector in ((stable, node, ip), (stable, node, '')):
            if selector not in wanted:
                continue
            # A node label alone cannot disambiguate two different sensors.
            # Keep unresolved legacy records as blockers, never as a wildcard.
            sensor = alert.get('sensor') or ''
            partition = (ip, sensor)
            matches[selector].setdefault(partition, set()).add(eid)
    return matches, events


def _resolve(selector, partitions, events):
    # Visit only the matching IDs, regardless of the total number of events.
    candidates = {}
    for partition, ids in partitions.items():
        linked = [events[eid] for eid in ids if eid in events]
        if linked:
            candidates[partition] = linked
    if not candidates:
        return None, [], '当前来源的事件索引中没有身份一致的可靠告警。'
    if len(candidates) != 1:
        return None, [], '同一资产标识和节点匹配多个地址或传感器，请核对设备身份。'
    (ip, sensor), linked = next(iter(candidates.items()))
    stable, node, _ = selector
    # triage.project also hashes ["", node_name] when device_id is absent.
    # Such a label cannot establish that the same sensor made both observations.
    if not re.fullmatch('[0-9a-f]{64}', sensor) or sensor == fingerprint(['', node]):
        return None, [], '告警缺少可核实的传感器标识。'
    key = identity(dict(machine=ip, asset=stable, node=node, sensor=sensor, reliable=True))
    linked.sort(key=lambda e: (-e['last'], -e['priority'], e['id']))
    return dict(key=key, ip=ip, stable=stable, node=node), linked, None


def correlate(app, scope, rows):
    """Resolve each requested identity once. The report's source is a label, not a scope."""
    app.intel.check_scope({'scope': scope})
    result = {}
    wanted = defaultdict(list)
    for row in rows:
        selector, gap = _selector(row)
        if row.get('scope', scope) != scope:
            gap = '记录与当前数据来源不一致。'
        if gap:
            result[row['id']] = dict(asset=None, events=[], gaps=[gap])
        else:
            wanted[selector].append(row['id'])
    if wanted:
        with app.storage.connect() as db:
            matches, events = _index(db, scope, wanted)
        for selector, keys in wanted.items():
            asset, linked, gap = _resolve(selector, matches[selector], events)
            for key in keys:
                result[key] = dict(asset=asset, events=linked, gaps=[gap] if gap else [])
    app.intel.check_scope({'scope': scope})
    return result
