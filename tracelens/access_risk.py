"""Explain review priorities for one already scoped directory snapshot."""
from collections import Counter
from collections.abc import Iterable

from .tdp import AppError


_LEVELS = {'high': '高风险', 'medium': '中风险', 'low': '低风险', 'pending': '待核实'}
_ROLES = {
    'lead': '值班负责人可分派和改派协作任务。',
    'analyst': '安全分析员可参与分派的核查任务。',
    'reviewer': '审批人须由具体任务指定，并满足该任务的独立审批要求。',
    'auditor': '审计员按只读职责查看协作记录。',
}
_CAPS = {
    'investigate': '调查权限涵盖发起调查和维护个人档案。',
    'automate': '自动化权限涉及剧本、值守和订阅。',
    'configure': '配置权限涉及数据连接和模型设置。',
    'model': '模型请求可能涉及向模型提供调查数据。',
    'export': '导出权限允许将报告和数据带出工作区。',
    'mcp': 'MCP 权限涉及令牌管理和已授权工具的使用。',
}


def _seconds(value):
    if type(value) is not int or not 0 <= value < 10**10:
        raise AppError('请提供有效的权限复核时间（Unix 秒）。')
    return value


def _grants(values, labels, title, gaps):
    if values is None:
        gaps.append('缺少%s清单。' % title)
        return set()
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise AppError('%s清单格式无效。' % title)
    codes = set(values)
    if codes - labels.keys():
        gaps.append('存在未知%s，授权范围待核实。' % title)
    return codes & labels.keys()


def assess(account, now):
    """Use explicit grants only. Profile names and review decisions never grant rights."""
    _seconds(now)
    if not isinstance(account, dict):
        raise AppError('成员权限记录格式无效。')
    enabled, admin = account.get('enabled'), account.get('admin')
    if any(v is not None and type(v) is not bool for v in (enabled, admin)):
        raise AppError('成员启用状态或管理员标记无效。')

    reasons, gaps, actions = [], [], []
    roles = _grants(account.get('roles'), _ROLES, '协作角色', gaps)
    caps = _grants(account.get('capabilities'), _CAPS, '权限', gaps)
    if enabled is not True:
        reasons.append('账号已停用或暂不满足访问条件。' if enabled is False else '账号启用状态未知。')
        gaps.append('无法据此确认当前可用权限。')
        actions.append('核实账号状态和保留的授权，重新启用前复核岗位需要。')
        return dict(level='pending', reasons=reasons, gaps=gaps, actions=actions, privileged=False, conflict=False)

    if admin is None:
        gaps.append('管理员身份待核实。')
    if gaps:
        actions.append('对照成员目录核实协作角色和授权范围，补齐权限依据。')
    if admin:
        reasons.append('管理员可维护成员与权限。')
        gaps.append('管理员授权依据和有效期需单独核实。')
        actions.append('请其他管理员核对管理范围、授权依据和下次复核时间。')

    conflict = False
    if 'reviewer' in roles and 'automate' in caps:
        conflict = True
        reasons.append('自动化与审批职责集中在同一账号。')
        actions.append('核对剧本发起人与审批人是否分离，安排独立审批。')
    if 'reviewer' in roles and 'configure' in caps:
        conflict = True
        reasons.append('配置与审批职责集中在同一账号。')
        actions.append('由独立审批人复核连接和模型配置的变更范围。')
    if 'auditor' in roles and (admin or roles - {'auditor'} or caps):
        conflict = True
        reasons.append('只读审计职责与其他授权并存。')
        actions.append('核对审计员的只读要求，确认审计与业务办理职责分离。')

    reasons.extend(text for key, text in _ROLES.items() if key in roles)
    reasons.extend(text for key, text in _CAPS.items() if key in caps)
    if not reasons:
        reasons.append('当前清单中未识别到协作角色或个人功能权限。')

    privileged = bool(admin or roles & {'lead', 'reviewer'} or caps - {'investigate'})
    if admin or conflict:
        level = 'high'
    elif gaps:
        level = 'pending'
    else:
        level = 'medium' if privileged else 'low'

    if 'reviewer' in roles and not conflict:
        actions.append('核对审批范围及具体任务的独立审批要求。')
    if 'lead' in roles and not admin:
        actions.append('核对值班分工和可分派任务的范围。')
    if 'automate' in caps and 'investigate' not in caps:
        actions.append('剧本和值守还需要调查权限，请核实自动化授权是否仍有必要。')
    elif 'automate' in caps and 'reviewer' not in roles:
        actions.append('核对岗位需要的剧本、值守范围和订阅对象。')
    if 'configure' in caps and 'reviewer' not in roles:
        actions.append('确认岗位是否需要维护数据连接和模型配置。')
    if caps & {'export', 'model', 'mcp'}:
        actions.append('核实数据使用范围、允许的接收方和授权期限。')
    if not actions:
        actions.append('对照岗位职责核实最小权限范围，约定下次复核时间。')
    return dict(level=level, reasons=reasons, gaps=gaps, actions=actions, privileged=privileged, conflict=conflict)


def _summary(items, now):
    _seconds(now)
    if isinstance(items, (dict, str, bytes)) or not isinstance(items, Iterable):
        raise AppError('请提供权限治理记录列表。')
    levels, decisions = Counter(), Counter()
    privileged = conflicts = reviewed = overdue = stale = 0
    for item in items:
        rating = item.get('rating') if isinstance(item, dict) else None
        if not isinstance(rating, dict) or any(type(rating.get(k)) is not bool for k in ('privileged', 'conflict')):
            raise AppError('权限评估记录无效。')
        level = rating.get('level')
        levels[level if isinstance(level, str) and level in _LEVELS else 'pending'] += 1
        privileged += rating['privileged']
        conflicts += rating['conflict']
        due = _seconds(item.get('due', 0))
        state = item.get('review_state')
        if state == 'reviewed':
            reviewed += 1
            decision = item.get('decision')
            if decision in ('reduce', 'revoke'):
                decisions[decision] += 1
        else:
            stale += state == 'stale'
            overdue += 0 < due <= now
    total = sum(levels.values())
    result = dict(total=total, privileged=privileged, conflicts=conflicts, overdue=overdue, reviewed=reviewed,
                  coverage=round(100 * reviewed / total, 1) if total else None)
    return result, levels, decisions, stale


def metrics(items, now):
    """Count each visible account once per metric, including expired reviews in the denominator."""
    return _summary(items, now)[0]


def markdown(items, now):
    """Only fixed labels and aggregate numbers may leave the workspace."""
    summary, levels, decisions, stale = _summary(items, now)
    coverage = '—' if summary['coverage'] is None else '%.1f%%' % summary['coverage']
    lines = ['# TraceLens · 身份风险与权限治理摘要（脱敏）', '',
             f"共 {summary['total']} 个账号，其中特权账号 {summary['privileged']} 个，存在职责冲突 {summary['conflicts']} 个。", '',
             '| 风险等级 | 账号数 |', '| --- | ---: |']
    lines.extend('| %s | %d |' % (label, levels[key]) for key, label in _LEVELS.items())
    lines.extend(['', '## 权限复核', '',
                  f"- 已复核 {summary['reviewed']} 个，复核覆盖率 {coverage}。",
                  f"- 复核逾期 {summary['overdue']} 个，原复核已失效 {stale} 个。",
                  f"- 当前有效复核中，建议缩减权限 {decisions['reduce']} 个，建议撤销权限 {decisions['revoke']} 个。",
                  '', '> 仅汇总当前可见的权限和复核记录。持有权限或存在职责冲突不能证明发生过滥用。'
                  '复核建议不会修改 IAM 权限。'])
    return '\n'.join(lines) + '\n'
