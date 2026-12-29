"""Read-only change preflight and receipt checks on a caller-scoped snapshot."""
from collections import defaultdict

from .fix_planner import _deployed, _known
from .integrations import IMPORT, PULL
from .repair_sla import DEFAULTS
from .repair_verify import _seconds, _stable
from .repairs import RECEIVED
from .stixio import fingerprint
from .tdp import AppError
from .vuln_advisor import _has_record, _reported_fix
from .vuln_links import canonical_asset_id
from .vuln_store import _conflicts


def _order_id(order):
    if not isinstance(order, dict) or not _has_record(order) or not isinstance(order.get('baseline'), dict):
        raise AppError('请重新核对整改工单标识、修订和原报告。', 409)
    row = order['baseline']
    if (any(not isinstance(row.get(k, ''), str) for k in ('ip', 'node', 'criticality', 'component', 'asset_id', 'cve'))
            or any(not isinstance(order.get(k, ''), str) for k in ('owner', 'priority'))):
        raise AppError('工单或原报告字段格式无效，请重新核对。', 409)
    return order['id']


def _bindings(links, orders):
    """Take only the selected orders' integration records, never rehearsal results."""
    if not isinstance(links, list):
        raise AppError('请提供集成中心的绑定记录列表。')
    grouped = defaultdict(list)
    seen = set()
    for link in links:
        if not isinstance(link, dict):
            raise AppError('集成绑定记录格式无效。')
        key = link.get('order_id')
        if not isinstance(key, str) or key not in orders:
            continue
        if (link.get('kind') not in (*PULL, *IMPORT) or link.get('simulated', False) is not False
                or 'scenario' in link):
            continue
        order = orders[key]
        if any(k in link and link[k] != order.get(k) for k in ('owner', 'scope')):
            continue
        if not _has_record(link) or link['id'] in seen:
            raise AppError('绑定记录重复或修订无效，请刷新集成中心。', 409)
        seen.add(link['id'])
        grouped[key].append(link)
    return grouped


def _inspect(order):
    row = order['baseline']
    target = _reported_fix(row)
    blockers = []
    if order.get('state') not in ('assigned', *RECEIVED) or order.get('closed'):
        blockers.append('仅未结整改工单可以进入变更观察。')
    if (not _has_record(row) or order.get('vid') != row.get('id') or order.get('stale')
            or row.get('confirmed') is not True or row.get('status') not in ('open', 'reviewing')):
        blockers.append('工单依据已变化或原报告尚未确认，请核对受影响记录。')
    asset = row.get('asset_id')
    if not _stable(asset) or not _known(canonical_asset_id(asset).partition('=')[2]):
        blockers.append('请提供独立的稳定资产标识，不能仅凭 IP 安排变更。')
    if not _known(row.get('cve')) or not _known(row.get('component')) or not _deployed(row.get('version')):
        blockers.append('请核实漏洞编号、组件和实际部署版本。')
    if not _known(row.get('source')) or not target:
        blockers.append('请核对报告来源和明确标注的修复版本，目标须与原报告证据一致。')
    if not order.get('owner', '').strip() or order.get('priority') not in DEFAULTS:
        blockers.append('请核实工单发起人和整改优先级。')
    return target, blockers


def _draft(order, links, target, blockers):
    row = order['baseline']
    if not links:
        blockers.append('请先在集成中心为此工单绑定已有外部记录。')
    # Freeze binding identities, not polling revisions or results. A subsequent
    # observation on the same binding is expected during review.
    bindings = sorted((link['id'], link['kind'], link.get('profile'), link.get('ref')) for link in links)
    fields = ('id', 'rev', 'vid', 'basis', 'state', 'round', 'owner', 'assignee', 'priority')
    basis = fingerprint([{key: order.get(key) for key in fields}, row, bindings])
    return dict(order_id=order['id'], cve=row.get('cve', ''), component=row.get('component', ''),
                asset_id=row.get('asset_id', ''), target=target, owner=order.get('owner', ''),
                priority=order.get('priority', ''), ref_count=len(links), blockers=blockers, basis=basis)


def plan(orders, links):
    """Pick one low-impact pilot, then order by P1–P4 and immutable order ID."""
    if not isinstance(orders, list) or len(orders) > 50:
        raise AppError('一次最多预检 50 条整改工单。')
    records = {_order_id(order): order for order in orders}
    if len(records) != len(orders):
        raise AppError('不能重复选择同一条整改工单。', 409)
    grouped = _bindings(links, records)
    items = []
    identities = []
    versions = defaultdict(set)
    for key, order in records.items():
        target, blockers = _inspect(order)
        row = order['baseline']
        if not blockers:
            asset = canonical_asset_id(row['asset_id'])
            identities.append(dict(input=dict(asset_id=asset, ip=row.get('ip', ''), node=row.get('node', ''))))
            versions[asset, row['component'].casefold()].add((row['version'], target))
        items.append(_draft(order, grouped[key], target, blockers))

    # Apply the ledger's ID/IP/node consistency rules before resolving duplicates.
    conflicts = _conflicts(identities)
    items.sort(key=lambda i: (i['priority'], i['order_id']))
    chosen = set()
    for item in items:
        asset = canonical_asset_id(item['asset_id'])
        blockers = item['blockers']
        if not blockers:
            if asset in conflicts:
                blockers.append('资产标识、IP 或采集节点存在冲突，请先核对资产身份。')
            elif len(versions[asset, item['component'].casefold()]) > 1:
                blockers.append('同一资产上该组件的部署版本或修复版本存在冲突。')
            elif asset in chosen:
                blockers.append('同一资产已选入另一条工单，请分开安排变更。')
            else:
                chosen.add(asset)
        item['eligible'] = not blockers
        if blockers:
            item['target'] = ''

    # Stable sort preserves priority/ID ties. Unknown business impact is last.
    impact = {'low': 0, 'medium': 1, 'high': 2}
    pilot = min((i['order_id'] for i in items if i['eligible']), default=None,
                key=lambda key: impact.get(records[key]['baseline'].get('criticality'), 3))
    items.sort(key=lambda i: (not i['eligible'], i['order_id'] != pilot))
    result = dict(items=items, eligible=[i['order_id'] for i in items if i['eligible']])
    result['digest'] = fingerprint(result)
    return result


# In descending decision priority. A success cannot mask a failure or a gap
# in another binding, even when the success is more recent.
_RESULTS = {
    'failed': ('stop', '本批外部回执明确报告失败，请停止推进并核对回退条件。'),
    'cancelled': ('stop', '本批外部操作已取消，请停止推进并核实实际变更。'),
    'mismatch': ('stop', '成功回执的版本与原报告修复版本不一致，请核对回退条件。'),
    'paused': ('wait', '关联记录已暂停同步，请核实授权并恢复后重新核对。'),
    'sync': ('wait', '最近一次同步失败，保留的历史回执不能证明本批成功。'),
    'time': ('wait', '缺少有效观测时间或观测时间在未来，请核实原始回执。'),
    'expired': ('wait', '回执已过期，请等待本批开始后的新观测。'),
    'pending': ('wait', '外部记录仍待处理或进行中，请等待明确结果。'),
    'unknown': ('wait', '外部状态未知，请补充明确的回执。'),
    'success': ('pass', '本批关联记录均显示成功，仍须独立复测和人工验收。'),
}


def _receipt(link, target, started, at):
    state = link.get('state')
    # A cached failure remains evidence of failure even if the next read fails.
    if started < at:
        if state in ('failed', 'cancelled'):
            return state
        if state == 'succeeded' and link.get('version', '') not in ('', target):
            return 'mismatch'
    if link.get('paused') is not False:
        return 'paused'
    if link.get('failed') is not False:
        return 'sync'
    if not at:
        return 'time'
    # Timestamps have one-second resolution. A binding recorded in the same
    # second as the wave start might already have existed before that wave.
    if at <= started or state == 'expired':
        return 'expired'
    if state in ('pending', 'running'):
        return 'pending'
    return 'success' if state == 'succeeded' else 'unknown'


def assess(order, links, started, now):
    """Review only this order's external observations, without certifying a repair."""
    if not _seconds(started) or not _seconds(now) or started > now:
        raise AppError('请核实观察批次的开始时间和当前时间。')
    key = _order_id(order)
    target, blockers = _inspect(order)
    if blockers:
        return dict(order_id=key, state='stop', reason=blockers[0], observed=0, refs=[])
    bound = _bindings(links, {key: order})[key]
    if not bound:
        return dict(order_id=key, state='wait', reason='缺少本工单的外部回执，请核对集成绑定。', observed=0, refs=[])
    times = defaultdict(int)
    for link in bound:
        at = _seconds(link.get('observed'))
        if at > now:
            at = 0
        code = _receipt(link, target, started, at)
        times[code] = max(times[code], at)
    outcome = next(code for code in _RESULTS if code in times)
    state, reason = _RESULTS[outcome]
    return dict(order_id=key, state=state, reason=reason, observed=times[outcome],
                refs=sorted({link['kind'] for link in bound}))
