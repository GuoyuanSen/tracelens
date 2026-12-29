"""Local review priorities for a single, already scoped inventory snapshot."""
from collections import Counter
from collections.abc import Iterable

from .repair_verify import _present, _seconds, _stable
from .tdp import AppError


_PRIORITY = {'P1': 60, 'P2': 45, 'P3': 25, 'P4': 10}
_LEVEL = {'urgent': '紧急', 'high': '高风险', 'medium': '中风险', 'low': '低风险', 'pending': '待核实'}
_FRESH = 30 * 86400


def _clock(now):
    if type(now) is not int or not 0 <= now < 10**10:
        raise AppError('请提供有效的评估时间（Unix 秒）。')


def _count(row, field):
    value = row.get(field, 0)
    if type(value) is not int or not 0 <= value < 2**53:
        raise AppError('资产关联记录数量无效。')
    return value


def _findings(rows):
    """Use the local remediation queue. Pending reports count as open but carry no points."""
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise AppError('资产关联的漏洞报告格式无效。')
    counts = Counter()
    for row in rows:
        status = row.get('status')
        if status in ('resolved', 'accepted', 'false_positive'):
            continue
        risk = row.get('risk')
        priority = risk.get('priority') if isinstance(risk, dict) else None
        if (status in ('open', 'reviewing') and ('confirmed' not in row or row['confirmed'] is True)
                and isinstance(priority, str) and priority in _PRIORITY):
            counts[priority] += 1
        else:
            counts['pending'] += 1
    return counts


def _recent(rows, seen, now):
    # An inventory update can advance the asset timestamp without refreshing its reports.
    start = max(1, now - _FRESH)
    return start <= seen <= now and all(
        start <= _seconds(row.get('last_seen', seen)) <= now
        for row in rows if row.get('status') in ('open', 'reviewing'))


def _follow_up(raw, factors, actions):
    orders, overdue = _count(raw, 'open_orders'), _count(raw, 'overdue')
    events, recurrences = _count(raw, 'events'), _count(raw, 'recurrences')
    exceptions = _count(raw, 'exceptions')
    if overdue:
        factors.append(('逾期整改工单 %d 张' % overdue, 10))
        actions.append('先核对 %d 张逾期工单的原期限、阻塞原因和复测安排。' % overdue)
    elif orders:
        factors.append(('未结整改工单 %d 张' % orders, 0))
        actions.append('跟进 %d 张未结工单的回执和复测依据，避免重复派单。' % orders)
    if recurrences:
        factors.append(('复发记录 %d 条' % recurrences, 10))
        actions.append('逐条核对 %d 条复发记录的状态，对比原关闭依据与后续观测。' % recurrences)
    if events:
        factors.append(('关联事件 %d 起，不能据此认定漏洞已被利用' % events, 5))
        actions.append('核对 %d 起关联事件的状态和时间线，单独核实事件原因。' % events)
    if exceptions:
        factors.append(('有效例外 %d 项，不能证明已修复' % exceptions, 0))
        actions.append('核对 %d 项例外的适用范围、到期时间和复审条件。' % exceptions)


def assess(raw, now):
    """Rank review work without changing the reported findings or their local priorities."""
    _clock(now)
    if not isinstance(raw, dict):
        raise AppError('资产记录格式无效。')
    rows = raw.get('findings', [])
    counts = _findings(rows)
    opened = sum(counts.values())
    priority = counts['P1'] + counts['P2']
    graded = opened - counts['pending']
    gaps, actions, factors = [], [], []
    result = dict(level='pending', score=None, reasons=[], gaps=gaps, actions=actions,
                  open_count=opened, priority_count=priority)

    if raw.get('conflict', False) is not False:
        gaps.append('资产身份存在冲突，暂不归并证据。')
    if raw.get('stable') is not True or not _stable(raw.get('asset_id')):
        gaps.append('缺少稳定资产标识，不能仅凭 IP 或名称确认身份。')
    if gaps:
        result['reasons'].append('本组有 %d 条报告，身份核实前不计分。' % len(rows))
        actions.append('先对照台账和原报告核实设备标识与采集节点，分开核对同地址的设备。')
        return result

    seen = _seconds(raw.get('last_seen'))
    if not rows:
        factors.append(('目前没有关联漏洞报告', 0))
        gaps.append('缺少受影响情况的观测依据。')
        actions.append('核对已有报告的覆盖范围、资产标识与观测日期。')
    else:
        factors.append(('漏洞报告 %d 条，未结 %d 条，其中 P1/P2 共 %d 条' % (len(rows), opened, priority), 0))
        if not seen or seen > now:
            gaps.append('最近记录时间缺失或晚于当前时间。')
            actions.append('请对照原报告核实最近记录时间。')
        elif opened and not _recent(rows, seen, now):
            gaps.append('最近 30 天的记录不足以核实全部未结报告的当前影响。')
            actions.append('对照最近 30 天的已有记录，核实原报告是否仍适用。')
        if not opened:
            gaps.append('目前没有未结报告，状态登记不能证明当前风险已消除。')
            actions.append('复核结案或例外依据，核对是否有后续观测。')
        if counts['pending']:
            gaps.append('%d 条未结报告的影响或优先级待核实，未参与计分。' % counts['pending'])
            actions.append('核对待核实报告中的组件、实际版本、影响确认和定级依据。')
        if graded:
            top = next(p for p in _PRIORITY if counts[p])
            factors.append(('未结报告最高优先级 %s' % top, _PRIORITY[top]))
            if graded > 1:
                factors.append(('另有 %d 条已定级的未结报告' % (graded - 1), min(10, 5 * (graded - 1))))
            focus = '%d 条 P1/P2 报告' % priority if priority else '%d 条已定级报告' % graded
            actions.append('优先复核 %s的受影响版本，与责任人确认整改次序和复测依据。' % focus)

    exposure, importance = raw.get('exposure'), raw.get('criticality')
    if exposure == 'external':
        factors.append(('资产对外暴露', 15))
        actions.append('对照现有访问策略，核实对外开放范围和限制措施。')
    elif exposure == 'internal':
        factors.append(('资产为内部暴露', 0))
    else:
        gaps.append('资产暴露面未知。')
        actions.append('对照台账和已有访问策略确认暴露面。')
    if importance == 'high':
        factors.append(('业务重要性高', 10))
        actions.append('与业务方核对关键依赖和可接受的中断时间。')
    elif importance in ('medium', 'low'):
        factors.append(('业务重要性中等', 5) if importance == 'medium' else ('业务重要性低', 0))
    else:
        gaps.append('业务重要性未知。')
        actions.append('请业务方核实服务依赖和业务重要性。')
    _follow_up(raw, factors, actions)

    # Incomplete context must neither imply low risk nor erase known higher priorities.
    total = sum(points for _, points in factors)
    if graded and 0 < seen <= now and (not gaps or total >= 20):
        score = min(100, total)
        level = 'urgent' if score >= 75 else 'high' if score >= 45 else 'medium' if score >= 20 else 'low'
        result.update(level=level, score=score)
    for text, points in factors:
        suffix = '（+%d）' % points if points and result['score'] is not None else ''
        result['reasons'].append(text + suffix + '。')
    if result['score'] is not None and total > 100:
        result['reasons'].append('合计 %d 分，按上限计 100 分。' % total)
    return result


def _summary(items, now):
    """Count overdue asset reviews separately from overdue repair orders."""
    _clock(now)
    if isinstance(items, (dict, str, bytes)) or not isinstance(items, Iterable):
        raise AppError('请提供资产治理记录列表。')
    levels = Counter()
    reviewed = stale = unassigned = overdue = late_repairs = 0
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get('rating'), dict):
            raise AppError('缺少资产评估记录。')
        level = item['rating'].get('level')
        levels[level if isinstance(level, str) and level in _LEVEL else 'pending'] += 1
        state = item.get('review_state')
        due = item.get('due', 0)
        if type(due) is not int or not 0 <= due < 10**10:
            raise AppError('资产复核期限无效。')
        unassigned += not _present(item.get('responsible'))
        reviewed += state == 'reviewed'
        stale += state == 'stale'
        overdue += state != 'reviewed' and 0 < due <= now
        late_repairs += _count(item, 'overdue') > 0
    total = sum(levels.values())
    result = dict(total=total, urgent=levels['urgent'], unknown=levels['pending'], unassigned=unassigned,
                  overdue=overdue, reviewed=reviewed, coverage=round(100 * reviewed / total, 1) if total else None)
    return result, levels, stale, late_repairs


def metrics(items, now):
    """Measure current human review coverage across all asset records, including pending ones."""
    return _summary(items, now)[0]


def markdown(items, now):
    """Render only fixed labels and derived totals. Never interpolate any source or review text."""
    summary, levels, stale, late_repairs = _summary(items, now)
    coverage = '—' if summary['coverage'] is None else '%.1f%%' % summary['coverage']
    lines = ['# TraceLens · 资产治理摘要（脱敏）', '',
             f"共 {summary['total']} 条资产记录，已复核 {summary['reviewed']} 条，复核覆盖率 {coverage}。", '',
             '| 风险等级 | 资产记录数 |', '| --- | ---: |']
    lines.extend('| %s | %d |' % (label, levels[level]) for level, label in _LEVEL.items())
    lines.extend(['', '## 治理跟进', '',
                  f"- 尚未指定治理负责人 {summary['unassigned']} 条，旧复核已失效 {stale} 条。",
                  f"- 复核逾期 {summary['overdue']} 条。另按工单期限统计，有逾期整改工单的资产记录共 {late_repairs} 条。",
                  '', '> 仅汇总已有记录。待核实不能视为低风险，事件关联不能证明漏洞已被利用。'
                  '复核覆盖率按当前有效复核数除以全部资产记录数计算，不能证明已修复。'])
    return '\n'.join(lines) + '\n'
