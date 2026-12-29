"""Offline rollout of an approved plan. The caller owns authorization and persistence."""
from copy import deepcopy

from .incidents import checked_key, uid
from .repairs import _required
from .tdp import AppError


LIVE = ('pending', 'ready', 'running', 'paused')
ENDED = ('completed', 'failed', 'cancelled', 'rejected', 'invalidated', 'expired')
ACTIONS = {'step': ('ready', 'running'), 'pause': ('ready', 'running'),
           'resume': ('paused',), 'reconcile': ('paused',), 'cancel': LIVE}
UNRESOLVED = ('unknown', 'missing')
SCENARIOS = {
    'pass': ('passed', '模拟核对通过'),
    'health_failed': ('failed', '模拟业务健康检查失败，已停止后续批次，请复核回退预案'),
    'affected': ('failed', '模拟复测仍受影响，已停止后续批次，请复核回退预案'),
    'timeout': ('unknown', '模拟回执超时，结果未知，已暂停，请在原批次补证'),
    'missing': ('missing', '模拟证据缺失，已暂停，请在原批次补证'),
}


def _seconds(value):
    return type(value) is int and 0 < value < 10**10


def _account(value):
    return isinstance(value, str) and bool(value) and value.isprintable() and value == value.strip()


def _groups(plan):
    items, ids, template = plan.get('items'), plan.get('eligible'), plan.get('template')
    if not isinstance(items, list) or not 1 <= len(items) <= 50 or not isinstance(ids, list) or not ids:
        raise AppError('请选择最多 50 条报告，且至少有一条符合模拟条件。')
    size = template.get('batch_size') if isinstance(template, dict) else None
    if type(size) is not int or not 1 <= size <= 10:
        raise AppError('每批模拟数量须为 1 至 10 的整数。')
    allowed, seen = set(), set()
    for item in items:
        if not isinstance(item, dict):
            raise AppError('模拟计划条目格式错误。')
        vid = checked_key(item.get('vid'))
        if vid in seen:
            raise AppError('模拟计划中存在重复记录。')
        seen.add(vid)
        if item.get('eligible') is True and not item.get('blockers'):
            allowed.add(vid)
    if len(ids) != len(allowed) or {checked_key(vid) for vid in ids} != allowed:
        raise AppError('模拟范围与预检结果不一致，请重新生成计划。', 409)
    # The planner's order determines the single pilot and all subsequent waves.
    return [ids[:1]] + [ids[i:i + size] for i in range(1, len(ids), size)]


def _record(run, state, at, actor, action, note):
    run.update(state=state, rev=run['rev'] + 1, updated=at)
    if state in ENDED:
        run['ended'] = at
    run['history'].append(dict(at=at, actor=actor, action=action, note=note))
    return run


def new_run(plan, owner, now, body):
    """Freeze the preview and its order before submitting a separate approval."""
    if not isinstance(body, dict) or not isinstance(plan, dict) or not _account(owner):
        raise AppError('请提供模拟计划和发起人。')
    name = _required(body.get('name'), 80, '模拟计划名称')
    starts, ends = body.get('starts'), body.get('ends')
    if (not all(_seconds(t) for t in (now, starts, ends)) or ends <= starts
            or not now < ends <= now + 30 * 86400):
        raise AppError('模拟窗口结束时间须晚于开始时间和当前时间，且在未来 30 天内。')
    reviewers = body.get('reviewers')
    if (not isinstance(reviewers, list) or not reviewers or not all(_account(r) for r in reviewers)
            or len(reviewers) != len(set(reviewers))):
        raise AppError('请明确选择审批人，审批人不能重复。')
    checked_key(plan.get('digest'), 64)
    if plan.get('priority') not in ('P1', 'P2', 'P3', 'P4'):
        raise AppError('请先核实模拟计划的优先级。')
    waves = [dict(number=n, vids=ids, state='waiting', started=0, finished=0, scenario='', checks=[])
             for n, ids in enumerate(_groups(plan), 1)]
    run = dict(id=uid(), rev=0, owner=owner, name=name, plan=deepcopy(plan), priority=plan['priority'],
               starts=starts, ends=ends, created=now, started=0, ended=0, reviewers=list(reviewers),
               job='', history=[], waves=waves)
    return _record(run, 'pending', now, owner, 'create', '已申请离线模拟，仅用于演练，不改变真实系统、漏洞状态或工单。')


def sync(run, decision, now, *, stale=False):
    """Observe approval without advancing a wave or reopening a terminal run."""
    run = deepcopy(run)
    state = run['state']
    if state in ENDED:
        return run
    if state not in LIVE or not _seconds(now) or now < run['updated']:
        raise AppError('模拟计划状态或时间无效。', 409)
    # Expiry takes precedence over an approval first observed after the deadline.
    if now >= run['ends']:
        return _record(run, 'expired', now, 'system', 'expire', '模拟窗口已结束，不能继续推进。')
    if stale:
        return _record(run, 'invalidated', now, 'system', 'invalidate', '模拟计划依据已变化，请重新预检和申请。')
    result = decision.get('state') if isinstance(decision, dict) else None
    if state == 'pending' and result == 'pending':
        return run
    if result in ('approved', 'rejected'):
        at, actor, note = decision.get('at'), decision.get('actor'), decision.get('note', '')
        if _seconds(at) and run['created'] <= at <= now and actor in run['reviewers'] and isinstance(note, str):
            if state == 'pending':
                if result == 'rejected':
                    return _record(run, 'rejected', at, actor, 'reject', note)
                return _record(run, 'ready', at, actor, 'approve', note)
            if result == 'approved':
                return run
    return _record(run, 'invalidated', now, 'system', 'invalidate', '模拟审批已失效或授权已撤回，请重新申请。')


def _simulate(run, wave, scenario, now):
    from .fix_outcomes import simulate

    items = {item['vid']: item for item in run['plan']['items']}
    results = [simulate(items[vid], scenario, now) for vid in wave['vids']]
    expected = 'passed' if scenario == 'pass' else scenario
    for vid, result in zip(wave['vids'], results):
        if (not isinstance(result, dict) or result.get('vid') != vid or result.get('scenario') != scenario
                or result.get('at') != now or result.get('state') != expected):
            raise AppError('模拟核对结果与批次不一致，不能继续推进。', 409)
    # Reconciliation appends evidence to the original wave. It never starts it again.
    if wave['state'] == 'waiting':
        wave['started'] = now
        run['started'] = run['started'] or now
    wave['checks'].extend(results)
    wave['scenario'] = scenario
    wave['state'], message = SCENARIOS[scenario]
    if wave['state'] in UNRESOLVED:
        state = 'paused'
    else:
        wave['finished'] = now
        if wave['state'] == 'failed':
            state = 'failed'
        elif wave['number'] == len(run['waves']):
            state = 'completed'
            message += '，离线演练完成，实际结果仍需独立复测'
        else:
            state = 'running'
            message += '，请手动推进下一批'
    return state, f"第 {wave['number']} 批 · {message}。"


def advance(run, action, body, actor, now):
    """Perform one manual action against the caller's synchronized revision."""
    if not isinstance(body, dict) or not _account(actor) or not _seconds(now):
        raise AppError('请提供有效的模拟操作参数。')
    if not isinstance(action, str) or action not in ACTIONS:
        raise AppError('没有此模拟操作。')
    if run['state'] not in ACTIONS[action]:
        raise AppError('当前计划状态不支持此模拟操作，请刷新。', 409)
    if not run['updated'] <= now < run['ends']:
        raise AppError('模拟窗口已结束或操作时间无效，请刷新。', 409)
    note = '' if action == 'step' else _required(body.get('note'), 500, '操作说明', True)
    run = deepcopy(run)
    if action == 'cancel':
        return _record(run, 'cancelled', now, actor, action, note)
    wave = next((w for w in run['waves'] if w['state'] != 'passed'), None)
    if action == 'reconcile':
        if not wave or wave['state'] not in UNRESOLVED:
            raise AppError('仅结果未知或缺证的模拟批次可补证。', 409)
    elif not wave or wave['state'] != 'waiting':
        raise AppError('上批模拟结果尚未核实，请在原批次补证或取消计划。', 409)
    if action == 'pause':
        return _record(run, 'paused', now, actor, action, note)
    if action == 'resume':
        return _record(run, 'running' if run['started'] else 'ready', now, actor, action, note)

    if now < run['starts']:
        raise AppError('模拟窗口尚未开始。', 409)
    scenario = body.get('scenario')
    if (not isinstance(scenario, str) or scenario not in SCENARIOS
            or (action == 'reconcile' and SCENARIOS[scenario][0] in UNRESOLVED)):
        raise AppError('请选择有效的预设模拟场景，补证须给出明确结果。')
    target, summary = _simulate(run, wave, scenario, now)
    return _record(run, target, now, actor, action, note or summary)
