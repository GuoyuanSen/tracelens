"""Local review priorities for an already scoped cloud and container inventory."""
from collections import Counter
from collections.abc import Iterable

from .repair_verify import _present
from .tdp import AppError


_LEVELS = {'high': '高风险', 'medium': '中风险', 'low': '低风险', 'pending': '待核实'}
_FRESH = 30 * 86400


def _seconds(value):
    if type(value) is not int or not 0 <= value < 10**10:
        raise AppError('请提供有效的云与容器治理时间（Unix 秒）。')
    return value


def _kind(row):
    if not isinstance(row, dict) or row.get('kind') not in ('cloud', 'container'):
        raise AppError('请提供云资源或容器记录。')
    return row['kind']


def assess(row, now):
    """Explain only the supplied observations. Review decisions cannot change the evidence."""
    _seconds(now)
    kind = _kind(row)
    policy = row.get('policy')
    public, encrypted, privileged = row.get('public'), row.get('encrypted'), row.get('privileged')
    if policy not in ('pass', 'fail', 'unknown', None):
        raise AppError('策略结论无效。')
    if any(v is not None and type(v) is not bool for v in (public, encrypted, privileged)):
        raise AppError('访问范围、加密状态或特权标记无效。')

    reasons, gaps, actions = [], [], []
    observed = row.get('observed')
    stale = True
    if observed is None or not _seconds(observed) or observed > now:
        gaps.append('观测时间缺失或晚于评估时间。')
        actions.append('对照原始快照核实观测时间和时区。')
    elif now - observed > _FRESH:
        gaps.append('观测距今已超过 30 天，当前状态待核实。')
        actions.append('对照最近 30 天的已有快照核实当前状态。')
    else:
        stale = False

    if policy == 'fail':
        reasons.append('快照中的策略检查未通过。')
        actions.append('核对未通过的策略条目、适用范围和例外审批记录。')
    elif policy == 'pass':
        reasons.append('快照中的策略检查通过。')
    else:
        gaps.append('策略结论未知。')
        actions.append('核对原策略报告的覆盖范围和检查结论。')

    if public is None:
        gaps.append('公开访问范围未知。')
        actions.append('对照已有访问策略确认是否允许公开访问。')
    elif public:
        reasons.append('快照显示允许公开访问。')
        actions.append('核对公开访问的业务需要、授权对象和期限。')
    else:
        reasons.append('访问范围标记为非公开。')

    if encrypted is None:
        gaps.append('加密状态未知。')
        actions.append('核对原记录中的加密状态和覆盖范围。')
    elif not encrypted:
        reasons.append('公开访问与未加密标记同时存在，需优先复核。' if public else '快照标记为未加密。')
        actions.append('核对数据分类、加密要求和已批准的例外。')
    else:
        reasons.append('快照标记为已加密。')

    if privileged is None:
        gaps.append('特权标记未知。')
        actions.append('对照原始清单核实特权标记。')
    elif privileged:
        reasons.append('快照中有特权标记。')
        actions.append('核对容器特权运行的必要性和审批依据。' if kind == 'container' else
                       '核对云资源的特权授权范围、用途和有效期。')
    else:
        reasons.append('快照标记为非特权。')

    if not reasons:
        reasons.append('快照未提供明确的策略结论或状态标记。')

    # Keep known concerns visible even when other evidence is missing or old.
    if policy == 'fail' or privileged or (public and encrypted is False):
        level = 'high'
    elif public or encrypted is False:
        level = 'medium'
    elif gaps:
        level = 'pending'
    else:
        level = 'low'
        actions.append('核对资源归属和快照覆盖范围，约定下次复核时间。')
    return dict(level=level, reasons=reasons, gaps=gaps, actions=actions, stale=stale)


def _summary(items, now):
    _seconds(now)
    if isinstance(items, (dict, str, bytes)) or not isinstance(items, Iterable):
        raise AppError('请提供云与容器治理记录列表。')
    kinds, levels, details = Counter(), Counter(), Counter()
    reviewed = overdue = 0
    for item in items:
        kinds[_kind(item)] += 1
        rating = item.get('rating')
        if not isinstance(rating, dict) or type(rating.get('stale')) is not bool:
            raise AppError('云与容器评估记录无效。')
        level = rating.get('level')
        levels[level if isinstance(level, str) and level in _LEVELS else 'pending'] += 1
        details['stale_observations'] += rating['stale']
        details['unowned'] += not _present(item.get('owner'))
        details['unassigned'] += not _present(item.get('responsible'))
        due = _seconds(item.get('due', 0))
        state = item.get('review_state')
        reviewed += state == 'reviewed'
        details['stale_reviews'] += state == 'stale'
        overdue += state != 'reviewed' and 0 < due <= now
    result = dict(total=sum(kinds.values()), cloud=kinds['cloud'], containers=kinds['container'],
                  high=levels['high'], unknown=levels['pending'], overdue=overdue, reviewed=reviewed)
    return result, levels, details


def metrics(items, now):
    """Count each resource once per metric, independent of its review history."""
    return _summary(items, now)[0]


def markdown(items, now):
    """Export fixed labels and counts only, never source fields or review text."""
    result, levels, details = _summary(items, now)
    lines = ['# TraceLens · 云与容器治理摘要（脱敏）', '',
             f"共 {result['total']} 条记录，其中云资源 {result['cloud']} 条，容器 {result['containers']} 条。", '',
             '| 风险等级 | 记录数 |', '| --- | ---: |']
    lines.extend('| %s | %d |' % (label, levels[key]) for key, label in _LEVELS.items())
    lines.extend(['', '## 责任归属与复核', '',
                  f"- 快照归属人不明 {details['unowned']} 条，未指定治理责任人 {details['unassigned']} 条。",
                  f"- 已复核 {result['reviewed']} 条，复核逾期 {result['overdue']} 条，"
                  f"原复核已失效 {details['stale_reviews']} 条。",
                  f"- 观测超过 30 天或时间存疑 {details['stale_observations']} 条。", '',
                  '> 仅汇总已有离线快照。待核实不能视为通过，完成复核不能证明风险已消除。'])
    return '\n'.join(lines) + '\n'
