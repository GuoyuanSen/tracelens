"""Aggregate stored change observations and export a report without private fields."""
from collections import Counter
from collections.abc import Iterable

from .incidents import checked_key
from .tdp import AppError


_RUN = {'watching': '观察中', 'paused': '已暂停', 'rollback': '待回退核对',
        'reverted': '已记录人工回退核对', 'completed': '观察已完成', 'cancelled': '已取消'}
_WAVE = {'waiting': '未开始', 'watching': '观察中', 'held': '待补证或确认',
         'failed': '未通过，已停批', 'passed': '已通过', 'reverted': '未通过，已记录回退核对'}
_HEALTH = {'ok': '正常', 'bad': '异常', 'unknown': '未确认'}
_FAILURE = {'stop': '工单或回执核对未通过', 'health': '业务健康异常'}
_LAST = {'watching': 'watching', 'paused': 'held', 'rollback': 'failed', 'reverted': 'reverted',
         'completed': 'passed', 'cancelled': 'held'}
_MAX_TIME = 10**10 - 1


def _time(value, low=1, high=_MAX_TIME):
    if type(value) is not int or not low <= value <= high:
        raise AppError('变更观察时间无效，请核对记录顺序和 Unix 秒数。')
    return value


def _identity(run):
    if not isinstance(run, dict) or type(run.get('rev')) is not int or run['rev'] < 1:
        raise AppError('变更观察记录或修订号无效。')
    return checked_key(run.get('id'))


def _latest(runs):
    if isinstance(runs, (str, bytes, dict)) or not isinstance(runs, Iterable):
        raise AppError('请提供变更观察记录列表。')
    latest, conflicts = {}, set()
    for run in runs:
        key = _identity(run)
        old = latest.get(key)
        if old is None or run['rev'] > old['rev']:
            latest[key] = run
            conflicts.discard(key)
        elif run['rev'] == old['rev'] and run != old:
            conflicts.add(key)
    if conflicts:
        raise AppError('同一修订的变更观察记录存在冲突。', 409)
    return latest.values()


def _review(wave, updated):
    """Verify whole rounds in append order, including reviews made in the same second."""
    orders, results = wave['orders'], wave.get('results')
    size, state = len(orders), wave['state']
    if not isinstance(results, list) or len(results) % size:
        raise AppError('批次复核记录不完整。')
    if not results:
        if state not in ('waiting', 'watching', 'held'):
            raise AppError('缺少批次复核记录。')
        return []
    if state == 'waiting':
        raise AppError('未开始的批次不能有复核结果。')

    at = wave['started']
    for offset in range(0, len(results), size):
        checks = results[offset:offset + size]
        if not all(isinstance(c, dict) for c in checks) or [c.get('order_id') for c in checks] != orders:
            raise AppError('复核记录与批次工单不一致。')
        at = _time(checks[0].get('at'), at, wave['finished'] or updated)
        health = checks[0].get('health')
        if not isinstance(health, str) or health not in _HEALTH:
            raise AppError('缺少有效的业务健康核对结果。')
        for check in checks:
            _time(check.get('at'), at, at)
            if (check.get('state') not in ('pass', 'wait', 'stop') or check.get('health') != health
                    or check.get('simulated', False) is not False or 'scenario' in check):
                raise AppError('批次核对结果无效，请核实回执和业务健康记录。')
            observed = _time(check.get('observed'), 0, at)
            refs = check.get('refs')
            if check['state'] == 'pass' and (observed <= wave['started'] or not isinstance(refs, list)
                                             or not refs or not all(isinstance(r, str) and r.strip() for r in refs)):
                raise AppError('通过记录缺少本批次有效回执。')

        failed = health == 'bad' or any(c['state'] == 'stop' for c in checks)
        passed = health == 'ok' and all(c['state'] == 'pass' for c in checks)
        final = offset + size == len(results)
        if failed != (final and state in ('failed', 'reverted')) or passed != (final and state == 'passed'):
            raise AppError('批次结论与工单或业务复核结果不一致。')
    if wave.get('health') != health or (state in ('passed', 'failed') and wave['finished'] != at):
        raise AppError('批次与最后一次复核不一致。')
    return checks


def _history(run, created, updated):
    history = run.get('history')
    if not isinstance(history, list) or len(history) != run['rev']:
        raise AppError('变更观察历史与修订号不一致。')
    previous = created
    for event in history:
        if not isinstance(event, dict):
            raise AppError('变更观察历史无效。')
        previous = _time(event.get('at'), previous, updated)
    if previous != updated or history[-1].get('state') != run['state']:
        raise AppError('变更观察历史与最新状态不一致。')
    if run['state'] == 'reverted':
        last = history[-1]
        if (last.get('action') != 'revert' or last.get('confirm') is not True
                or not all(isinstance(last.get(k), str) and last[k].strip() for k in ('reference', 'note'))):
            raise AppError('缺少人工回退核对记录。')


def _snapshot(run, now):
    """Check the reported scope and chronology before counting or formatting it."""
    state = run.get('state')
    if not isinstance(state, str) or state not in _RUN:
        raise AppError('变更观察状态无效。')
    created = _time(run.get('created'), high=now)
    updated = _time(run.get('updated'), created, now)
    _history(run, created, updated)
    plan, waves, size = run.get('plan'), run.get('waves'), run.get('batch_size')
    eligible = plan.get('eligible') if isinstance(plan, dict) else None
    if (not isinstance(eligible, list) or not 1 <= len(eligible) <= 50 or type(size) is not int
            or not 1 <= size <= 10 or not isinstance(waves, list)):
        raise AppError('变更观察计划范围无效。')
    groups = [eligible[:1]] + [eligible[i:i + size] for i in range(1, len(eligible), size)]
    if len(waves) != len(groups) or len({checked_key(k) for k in eligible}) != len(eligible):
        raise AppError('变更批次与预检工单范围不一致。')

    reviews, start, last = [], created, None
    for number, (wave, orders) in enumerate(zip(waves, groups), 1):
        if (not isinstance(wave, dict) or type(wave.get('number')) is not int or wave['number'] != number
                or not isinstance(wave.get('state'), str) or wave['state'] not in _WAVE or wave.get('orders') != orders):
            raise AppError('变更批次序号、状态或范围无效。')
        phase = wave['state']
        _time(wave.get('started'), start, start)
        if not start:
            if phase != 'waiting':
                raise AppError('前一批次尚未通过，无法统计后续批次。')
            _time(wave.get('finished'), 0, 0)
        elif phase == 'passed':
            start = _time(wave.get('finished'), start, updated)
            last = phase
        else:
            end = updated if state in ('rollback', 'reverted', 'cancelled') else 0
            _time(wave.get('finished'), end, end)
            last, start = phase, 0
        reviews.append(_review(wave, updated))
    if last != _LAST[state] or (state == 'completed' and start != updated):
        raise AppError('变更观察状态与批次结果不一致。')
    # A missing whole round still has the right row count modulo the batch size.
    rounds = [(w['number'], c['at'], c['health']) for w in waves for c in w['results'][::len(w['orders'])]]
    recorded = [(e.get('wave'), e['at'], e.get('health')) for e in run['history'] if e.get('action') == 'review']
    if rounds != recorded:
        raise AppError('批次复核轮次与历史记录不一致。')
    return reviews


def _outcome(wave, check):
    if wave['state'] == 'passed':
        return 'passed'
    if check['state'] == 'stop':
        return 'stop'
    if check['health'] == 'bad':
        return 'health'
    return 'unresolved'


def metrics(runs, now):
    """Count plans by revision, then count each reviewed order once across plans."""
    _time(now)
    latest = _latest(runs)
    plans, orders, durations = Counter(), {}, []
    # Across distinct plans prefer a stop or a gap over a pass at the same review time.
    priority = ('passed', 'unresolved', 'health', 'stop')
    for run in latest:
        reviews = _snapshot(run, now)
        plans[run['state']] += 1
        if run['state'] == 'completed':
            durations.append(run['updated'] - run['created'])
        for wave, checks in zip(run['waves'], reviews):
            for check in checks:
                key = check['order_id']
                stamp = (check['at'], priority.index(_outcome(wave, check)))
                if key not in orders or stamp > orders[key]:
                    orders[key] = stamp

    counts = Counter(priority[rank] for _, rank in orders.values())
    failures = [dict(label=label, count=counts[key]) for key, label in _FAILURE.items() if counts[key]]
    reviewed, passed = len(orders), counts['passed']
    return dict(total=len(latest), completed=plans['completed'], reverted=plans['reverted'],
                held=plans['paused'] + plans['rollback'], rollback=plans['rollback'], cancelled=plans['cancelled'],
                reviewed=reviewed, passed=passed, failed=counts['stop'] + counts['health'],
                unresolved=counts['unresolved'],
                pass_rate=round(100 * passed / reviewed, 1) if reviewed else None,
                mean_minutes=round(sum(durations) / len(durations) / 60, 2) if durations else None,
                failures=failures)


def markdown(run):
    """Only local labels and derived counts may appear in the exported report."""
    _identity(run)
    reviews = _snapshot(run, _MAX_TIME)
    state = run['state']
    reviewed = sum(len(checks) for checks in reviews)
    passed = sum(len(wave['orders']) for wave in run['waves'] if wave['state'] == 'passed')
    lines = ['# TraceLens · 变更观察报告（脱敏）', '',
             '> 仅汇总已有回执和人工复核记录。系统不执行变更或回退，不修改工单。批次通过不能替代独立复测。', '',
             '## 分批结果', '',
             '- %s。共 %d 批，纳入 %d 张工单。' % (_RUN[state], len(reviews), len(run['plan']['eligible'])),
             '- 已复核 %d 张，其中 %d 张所在批次已通过。另有 %d 张尚未复核。' % (
                 reviewed, passed, len(run['plan']['eligible']) - reviewed),
             '- 每批仅列最后一轮核对结果。外部回执通过后仍需业务确认。', '',
             '| 批次 | 工单数 | 批次状态 | 业务健康 | 回执通过 | 待核实 | 核对失败 |',
             '| --- | ---: | --- | --- | ---: | ---: | ---: |']
    for wave, checks in zip(run['waves'], reviews):
        stage = '试点（第 1 批）' if wave['number'] == 1 else '第 %d 批' % wave['number']
        counts = Counter(c['state'] for c in checks)
        health = _HEALTH[checks[0]['health']] if checks else '未复核'
        label = _WAVE[wave['state']]
        if wave['state'] == 'held':
            label = '已停止' if state == 'cancelled' else '已暂停' if not checks else label
        lines.append('| %s | %d | %s | %s | %d | %d | %d |' % (
            stage, len(wave['orders']), label, health, counts['pass'], counts['wait'], counts['stop']))

    lines.extend(['', '## 停批与回退', ''])
    manual = sum(e.get('action') == 'pause' for e in run['history'])
    held = sum(e.get('action') == 'review' and e.get('state') == 'paused' for e in run['history'])
    if manual or held:
        lines.append('- 人工暂停 %d 次，因回执待核实或业务健康未确认暂停 %d 次。' % (manual, held))
    if state in ('rollback', 'reverted'):
        failed = next(i for i, w in enumerate(run['waves']) if w['state'] in ('failed', 'reverted'))
        causes = []
        if any(c['state'] == 'stop' for c in reviews[failed]):
            causes.append(_FAILURE['stop'])
        if reviews[failed][0]['health'] == 'bad':
            causes.append(_FAILURE['health'])
        lines.append('- 第 %d 批因%s停批，后续批次未放行。' % (failed + 1, '、'.join(causes)))
        if state == 'rollback':
            lines.append('- 待人工核对回退结果，尚无回退确认记录。')
        else:
            lines.append('- 已记录人工回退核对，实际恢复效果需另行验证。')
    elif state == 'cancelled':
        lines.append('- 观察已取消，未放行的批次停止推进。取消观察不能证明已回退。')
    elif state == 'paused':
        lines.append('- 当前已停批，待人工复核。尚未进入回退核对。')
    else:
        lines.append('- 当前无待处理的停批或回退核对。')

    advice = {'watching': '核对本批开始后的新回执，并由业务方确认健康状况。缺证或结果未知时保留原批次。',
              'paused': '核实暂停原因、回执时效和业务验收依据，确认条件满足后再继续观察。',
              'rollback': '对照回退条件核实影响范围，取得独立的人工回退核对依据后再记录结果。',
              'reverted': '对照业务基线核实服务恢复情况，复查停批原因和剩余风险。',
              'completed': '对照验收要求复查业务指标，回到整改工单核对独立复测和人工验收记录。',
              'cancelled': '核实已观察批次的实际影响和遗留风险，再决定是否重新发起观察。'}
    lines.extend(['', '## 复盘建议', '', '- ' + advice[state]])
    return '\n'.join(lines) + '\n'
