"""Offline, bounded correlation of observations from a single private workspace."""
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
import re

from .fix_planner import _known
from .indicators import normalize
from .repair_verify import _stable
from .tdp import AppError
from .triage import fingerprint
from .vuln_links import canonical_asset_id


WINDOW = 300
MAX_FACTS = 10000
# Only platform codes supplied by the collector can establish corroboration.
_PLATFORMS = {'tdp', 'onedns', 'onesec', 'edr'}
_LIMITS = dict(id=32, platform=32, asset_id=256, ip=64, indicator=256,
               kind=128, title=512, source_id=512, basis=256)


def _rows(values):
    if isinstance(values, (dict, str, bytes)) or not isinstance(values, Iterable):
        raise AppError('请提供跨平台关联记录列表。')
    for number, row in enumerate(values, 1):
        if number > MAX_FACTS:
            raise AppError('一次最多核对 %d 条关联记录。' % MAX_FACTS)
        if not isinstance(row, dict):
            raise AppError('跨平台关联记录格式无效。')
        yield row


def _asset(value):
    stable = canonical_asset_id(value)
    token = stable.partition('=')[2]
    # The incident index may have truncated a longer ID at 150 characters.
    if (not _stable(stable) or not _known(token) or not re.fullmatch(r'[\w.:-]{1,149}', token)
            or not token.strip('0._:-') or token.casefold() in ('na', 'undefined', '未指定')
            or token.lower().startswith(('ip:', 'ipv4:', 'ipv6:', 'hostname:'))):
        return ''
    return stable


def _fact(raw):
    # Never carry arbitrary report fields into a timeline or snapshot.
    row = {}
    for key, limit in _LIMITS.items():
        value = raw.get(key, '')
        if not isinstance(value, str) or len(value) > limit or not value.isprintable():
            raise AppError('跨平台观测字段格式或长度无效。')
        row[key] = value.strip()
    observed = raw.get('observed')
    if type(observed) is not int or not 0 < observed < 10**10:
        raise AppError('请提供有效的观测时间（Unix 秒）。')
    if not re.fullmatch('[0-9a-f]{32}', raw.get('id', '')):
        raise AppError('跨平台观测标识无效。')
    row['observed'] = observed
    row['platform'] = row['platform'].lower()
    row['asset_id'] = _asset(row['asset_id'])
    if (row['platform'] not in _PLATFORMS or not row['source_id'] or not row['basis']
            or not row['asset_id'] or row['indicator'].endswith('..')):
        return None
    try:
        indicator, kind = normalize(row['indicator'])
        if kind == 'ip' or not indicator.strip('0'):
            return None
        if row['ip']:
            address, kind = normalize(row['ip'])
            if kind != 'ip':
                return None
            row['ip'] = address
    except AppError:
        return None
    row['indicator'] = indicator
    return row


def _observations(facts):
    unique = {}
    for raw in _rows(facts):
        row = _fact(raw)
        if row is None:
            continue
        if unique.setdefault(row['id'], row) != row:
            raise AppError('同一观测标识的记录不一致，请核对来源。', 409)
    seen = {}
    for row in sorted(unique.values(), key=lambda r: (r['observed'], r['id'])):
        # A repeated reference to the same source observation adds no evidence.
        key = (row['source_id'], row['basis'], row['asset_id'], row['ip'], row['indicator'], row['observed'])
        if key in seen:
            if seen[key] != row['platform']:
                raise AppError('同一来源观测标注了不同平台，请核对来源。', 409)
            continue
        seen[key] = row['platform']
        yield row


def _windows(rows, shared=False):
    """Slide past unmatched prefixes. Once eligible, freeze the first observation."""
    pending, platforms, assets = deque(), Counter(), Counter()
    ready = False
    for row in rows:
        while pending and row['observed'] - pending[0]['observed'] > WINDOW:
            if ready:
                yield list(pending)
                pending.clear()
                platforms.clear()
                assets.clear()
                ready = False
            else:
                old = pending.popleft()
                for counts, key in ((platforms, old['platform']), (assets, old['asset_id'])):
                    counts[key] -= 1
                    if not counts[key]:
                        del counts[key]
        pending.append(row)
        platforms[row['platform']] += 1
        assets[row['asset_id']] += 1
        ready = len(platforms) >= 2 and (not shared or len(assets) >= 2)
    if ready:
        yield list(pending)


def _shared_addresses(rows, conflicts):
    # For each run of one identity the nearest different identity in each
    # direction suffices. Never expand a shared address into all pairs.
    for ordered in (rows, reversed(rows)):
        previous = other = None
        for row in ordered:
            if previous and previous['asset_id'] != row['asset_id']:
                other = previous
            if other and abs(row['observed'] - other['observed']) <= WINDOW:
                conflicts[row['id']] = other
            previous = row


def _group(timeline, witnesses, shared=False):
    first = timeline[0]
    start, end = first['observed'], timeline[-1]['observed']
    platforms = sorted({row['platform'] for row in timeline})
    addresses = {row['ip'] for row in timeline}
    address_conflict = len(addresses - {''}) > 1
    conflict = shared or bool(witnesses) or address_conflict
    asset = '' if shared else first['asset_id']
    reasons = ['%d 个平台记录了相同指标，首尾相隔 %d 秒（上限 %d 秒）。' % (len(platforms), end - start, WINDOW)]
    gaps = []
    if not shared:
        reasons.append('记录中的稳定资产标识一致。')
    if shared:
        gaps.append('同一 IP 在 %d 秒内记录了相同指标，但资产标识不同，存在身份冲突。' % WINDOW)
    elif witnesses:
        sources = '、'.join(sorted({row['platform'] for row in witnesses}))
        gaps.append('同一 IP 和指标在前后 %d 秒内还出现在 %s 的其他资产记录中，存在身份冲突。' % (WINDOW, sources))
    if address_conflict:
        gaps.append('同一资产标识对应多个 IP，请核对观测时的设备归属，排查地址冲突。')
    if '' in addresses:
        gaps.append('有记录缺少资产 IP，请回到来源核对。')
    gaps.append('仅供复核，时间接近和指标相同不能证明属于同一事件或存在因果关系。')
    # An appended observation invalidates the review without moving its history.
    key = fingerprint(['correlation', asset, first['indicator'], first['id']])[:32]
    basis = fingerprint([key, timeline, witnesses, conflict])
    return dict(id=key, basis=basis, platforms=platforms, asset_id=asset, indicator=first['indicator'],
                start=start, end=end, timeline=timeline, reasons=reasons, gaps=gaps, conflict=conflict)


def correlate(facts):
    """Keep identities separate. An address collision can only block confirmation."""
    identities, addresses = defaultdict(list), defaultdict(list)
    for row in _observations(facts):
        identities[row['asset_id'], row['indicator']].append(row)
        if row['ip']:
            addresses[row['ip'], row['indicator']].append(row)

    collisions = {}
    for rows in addresses.values():
        _shared_addresses(rows, collisions)
    groups, used = [], set()
    for rows in identities.values():
        for timeline in _windows(rows):
            witnesses = [collisions[r['id']] for r in timeline if r['id'] in collisions]
            groups.append(_group(timeline, witnesses))
            used.update(r['id'] for r in timeline)

    # Unmatched observations with incompatible identities may explain a conflict
    # but must never create a reviewable match or duplicate another timeline.
    for rows in addresses.values():
        remaining = (r for r in rows if r['id'] not in used)
        for timeline in _windows(remaining, shared=True):
            groups.append(_group(timeline, [], shared=True))
    return sorted(groups, key=lambda g: (-g['end'], g['id']))


def metrics(items, now):
    """Stale decisions need another review. Conflict counts overlap review states."""
    if type(now) is not int or not 0 <= now < 10**10:
        raise AppError('请提供有效的关联统计时间（Unix 秒）。')
    result = dict(total=0, pending=0, confirmed=0, dismissed=0, conflicts=0)
    for item in _rows(items):
        state = item.get('state', 'pending')
        if state not in ('pending', 'stale', 'confirmed', 'dismissed') or type(item.get('conflict')) is not bool:
            raise AppError('跨平台关联复核状态无效。')
        result['total'] += 1
        result['pending' if state == 'stale' else state] += 1
        result['conflicts'] += item['conflict']
    return result


def markdown(items, now):
    """Only fixed labels and aggregate counts may leave the workspace."""
    counts = metrics(items, now)
    return ('# TraceLens · 跨平台关联摘要（脱敏）\n\n'
            '共 {total} 组，存在证据冲突 {conflicts} 组。\n\n'
            '| 复核状态 | 组数 |\n| --- | ---: |\n'
            '| 待复核（含原结论已失效） | {pending} |\n'
            '| 已确认 | {confirmed} |\n'
            '| 已排除 | {dismissed} |\n\n'
            '> 冲突数与复核状态分别统计。关联线索不能证明事件相同或存在因果关系。\n').format(**counts)
