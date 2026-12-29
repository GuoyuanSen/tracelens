"""Record observations of existing change orders. Authorization and storage belong to Changes."""
from copy import deepcopy

from .incidents import checked_key, uid
from .repair_verify import _present
from .repairs import _required
from .tdp import AppError


ACTIONS = {'review': ('watching',), 'pause': ('watching',), 'resume': ('paused',),
           'cancel': ('watching', 'paused'), 'revert': ('rollback',)}
ACTIVE_WAVE = {'watching': 'watching', 'paused': 'held', 'rollback': 'failed'}


def _seconds(value):
    return type(value) is int and 0 < value < 10**10


def _inputs(actor, body, now):
    if (not isinstance(body, dict) or not isinstance(actor, str) or not actor or not actor.isprintable()
            or actor != actor.strip() or not _seconds(now)):
        raise AppError('请提供有效的操作人、操作参数和变更观察时间。')


def _groups(plan, size):
    if type(size) is not int or not 1 <= size <= 10:
        raise AppError('每批观察数量须为 1 至 10 的整数。')
    if not isinstance(plan, dict) or not isinstance(plan.get('digest'), str) or not plan['digest'].strip():
        raise AppError('请先预检变更范围。')
    items, ids = plan.get('items'), plan.get('eligible')
    if not isinstance(items, list) or not 1 <= len(items) <= 50 or not isinstance(ids, list) or not ids:
        raise AppError('请选择最多 50 条工单，且至少有一条通过预检。')
    seen, allowed = set(), set()
    for item in items:
        if (not isinstance(item, dict) or type(item.get('eligible')) is not bool
                or not isinstance(item.get('blockers'), list)):
            raise AppError('变更预检条目格式错误。')
        key = checked_key(item.get('order_id'))
        if key in seen:
            raise AppError('变更范围中存在重复工单。')
        seen.add(key)
        if item['eligible']:
            if item['blockers']:
                raise AppError('预检工单仍有阻断项，请重新预检。', 409)
            allowed.add(key)
    if len(ids) != len(allowed) or {checked_key(key) for key in ids} != allowed:
        raise AppError('批次范围与预检结果不符，请重新预检。', 409)
    return [ids[:1]] + [ids[i:i + size] for i in range(1, len(ids), size)]


def _record(run, wave, state, now, actor, action, note, **details):
    run.update(state=state, rev=run['rev'] + 1, updated=now)
    run['history'].append(dict(at=now, actor=actor, action=action, note=note,
                               wave=wave['number'], state=state, **details))
    return run


def new_run(plan, actor, body, now):
    """Freeze the gate's selection and start only its first, single-order pilot."""
    _inputs(actor, body, now)
    size = body.get('batch_size')
    groups = _groups(plan, size)
    name = _required(body.get('name'), 80, '变更观察名称')
    rollback = _required(body.get('rollback'), 500, '回退条件', True)
    acceptance = _required(body.get('acceptance'), 500, '业务验收要求', True)
    waves = [dict(number=n, orders=orders, state='waiting', started=0, finished=0, results=[])
             for n, orders in enumerate(groups, 1)]
    waves[0].update(state='watching', started=now)
    run = dict(id=uid(), rev=0, owner=actor, plan=deepcopy(plan), name=name, batch_size=size,
               rollback=rollback, acceptance=acceptance, created=now, waves=waves, history=[])
    return _record(run, waves[0], 'watching', now, actor, 'create', '开始观察单项试点，仅记录核对结果。')


def _passed(wave):
    """The previous wave must have passed in one complete, confirmed review."""
    orders, end = wave['orders'], wave['finished']
    last = wave['results'][-len(orders):]
    if wave.get('health') != 'ok' or len(last) != len(orders):
        return False
    for key, check in zip(orders, last):
        if (not isinstance(check, dict) or check.get('order_id') != key
                or check.get('at') != end or check.get('health') != 'ok'):
            return False
        if _observation(key, check, wave['started'], 'ok', end)['state'] != 'pass':
            return False
    return True


def _current(run, now):
    """Require one active wave, preceded only by passed waves and followed only by waiting ones."""
    checked_key(run.get('id'))
    updated, rev, history = run.get('updated'), run.get('rev'), run.get('history')
    if (not _seconds(updated) or not _seconds(run.get('created')) or not run['created'] <= updated <= now
            or type(rev) is not int or rev < 1 or not isinstance(history, list) or rev != len(history)
            or not isinstance(history[-1], dict) or history[-1].get('at') != updated
            or history[-1].get('state') != run['state']):
        raise AppError('观察记录版本或时间不一致，请刷新。', 409)
    groups = _groups(run.get('plan'), run.get('batch_size'))
    waves = run.get('waves')
    if not isinstance(waves, list) or len(waves) != len(groups):
        raise AppError('批次与预检范围不一致，请刷新。', 409)
    current = None
    start = run['created']
    for number, (wave, orders) in enumerate(zip(waves, groups), 1):
        if (not isinstance(wave, dict) or type(wave.get('number')) is not int or wave['number'] != number
                or wave.get('orders') != orders or type(wave.get('started')) is not int
                or type(wave.get('finished')) is not int or not isinstance(wave.get('results'), list)
                or len(wave['results']) % len(orders)):
            raise AppError('批次与预检范围不一致，请刷新。', 409)
        state, end = wave.get('state'), wave.get('finished')
        if current is not None:
            if state != 'waiting' or wave.get('started') != 0 or end != 0 or wave['results']:
                raise AppError('后续批次尚不能开始观察。', 409)
            continue
        if wave.get('started') != start:
            raise AppError('批次开始时间与观察记录不符。', 409)
        if state == 'passed' and start < end <= updated and _passed(wave):
            start = end
        elif state == ACTIVE_WAVE[run['state']] and end == (updated if state == 'failed' else 0):
            current = wave
        else:
            raise AppError('当前批次与观察状态不符，请刷新。', 409)
    if current is None:
        raise AppError('没有可核对的批次。', 409)
    return current


def _observation(key, result, started, health, now):
    # Only the gate supplies evidence. Never persist a raw integration record or a form override.
    if result is None:
        result = dict(state='wait', reason='缺少本批次回执。')
    if (not isinstance(result, dict) or result.get('order_id', key) != key or 'scenario' in result
            or result.get('state') not in ('wait', 'pass', 'stop') or result.get('simulated', False) is not False):
        raise AppError('回执核对结果无效或与当前工单不符。', 409)
    state = result['state']
    reason = _required(result.get('reason'), 500, '回执核对说明')
    observed, refs = result.get('observed', 0), result.get('refs', [])
    if (type(observed) is not int or not 0 <= observed <= now or not isinstance(refs, list)
            or not all(isinstance(ref, str) and ref.strip() and ref.isprintable() for ref in refs)):
        raise AppError('回执观测时间或来源类型无效。', 409)
    # The gate excludes the start second because a receipt may predate the observation.
    if state == 'pass' and (observed <= started or not refs):
        state, reason = 'wait', '缺少本批次开始后的有效回执。'
    return dict(order_id=key, at=now, health=health, state=state, reason=reason,
                observed=observed, refs=list(refs))


def _review(run, wave, health, results, now):
    if health not in ('ok', 'bad', 'unknown'):
        raise AppError('请确认业务健康状况。')
    if not isinstance(results, dict) or results.keys() - set(wave['orders']):
        raise AppError('回执核对范围与当前批次不符。', 409)
    checks = [_observation(key, results.get(key), wave['started'], health, now) for key in wave['orders']]
    # Append a whole round in order. Only this round can qualify the batch for progression.
    wave['results'].extend(checks)
    wave['health'] = health
    if health == 'bad' or any(check['state'] == 'stop' for check in checks):
        wave.update(state='failed', finished=now)
        return 'rollback'
    if health != 'ok' or any(check['state'] != 'pass' for check in checks):
        wave['state'] = 'held'
        return 'paused'
    wave.update(state='passed', finished=now)
    if wave['number'] == len(run['waves']):
        return 'completed'
    run['waves'][wave['number']].update(state='watching', started=now)
    return 'watching'


def advance(run, actor, action, body, results, now):
    """Apply a single manual decision without mutating the snapshot or executing any change."""
    _inputs(actor, body, now)
    if not isinstance(action, str) or action not in ACTIONS:
        raise AppError('未知的变更观察操作。')
    if not isinstance(run, dict) or run.get('state') not in ACTIONS[action]:
        raise AppError('当前观察状态不支持此操作，请刷新。', 409)
    run = deepcopy(run)
    wave = _current(run, now)
    note = _required(body.get('note'), 500, '操作说明', True)
    details = {}
    if action == 'review':
        details['health'] = body.get('health')
        state = _review(run, wave, details['health'], results, now)
    elif action == 'pause':
        wave['state'], state = 'held', 'paused'
    elif action == 'resume':
        wave['state'], state = 'watching', 'watching'
    elif action == 'cancel':
        wave.update(state='held', finished=now)
        state = 'cancelled'
    else:
        reference = _required(body.get('reference'), 256, '回退核对记录编号')
        if not _present(reference) or body.get('confirm') is not True:
            raise AppError('请提供有效的回退核对记录编号并明确确认已完成人工核对。')
        details.update(reference=reference, confirm=True)
        wave.update(state='reverted', finished=now)
        state = 'reverted'
    return _record(run, wave, state, now, actor, action, note, **details)
