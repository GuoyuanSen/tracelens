"""Preset offline outcomes and redacted reporting for simulated rollouts."""
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone
import re
from typing import NamedTuple

from .repair_verify import _present, _stable
from .tdp import AppError


class _Outcome(NamedTuple):
    state: str
    wave: str
    label: str
    review: str


_SCENARIOS = {
    'pass': _Outcome('passed', 'passed', '模拟通过',
                     '核对回退预案和独立验收依据，不能凭演练结果关闭工单。'),
    'health_failed': _Outcome('health_failed', 'failed', '业务健康检查失败',
                              '停止后续批次，复核业务基线、依赖影响及回退条件。'),
    'affected': _Outcome('affected', 'failed', '模拟复测仍受影响',
                         '停止后续批次，复核目标版本的适用范围和回退风险，版本匹配不能代替复测。'),
    'timeout': _Outcome('timeout', 'unknown', '模拟回执超时',
                        '结果未知，保留原批次并人工核对回执，补证前不要重派或推断已回退。'),
    'missing': _Outcome('missing', 'missing', '缺少模拟复测证据',
                        '保留原批次，补齐可追溯的复测证据并复核回退条件，不能将缺证视为通过。'),
}
_RUN = {'pending': '待审批', 'ready': '待试点', 'running': '模拟中', 'paused': '已暂停',
        'completed': '模拟已完成', 'failed': '模拟失败并停批', 'cancelled': '已取消',
        'rejected': '审批已驳回', 'invalidated': '已失效', 'expired': '窗口已结束'}
_MAX_TIME = 10**10 - 1


def _time(value, low=1, high=_MAX_TIME):
    if type(value) is not int or not low <= value <= high:
        raise AppError('模拟时间无效，请核对窗口和记录的 Unix 秒数。')
    return value


def _identifier(value):
    return isinstance(value, str) and bool(re.fullmatch('[a-f0-9]{32}', value))


def _outcome(scenario):
    if not isinstance(scenario, str) or scenario not in _SCENARIOS:
        raise AppError('请选择有效的预设模拟场景。')
    return _SCENARIOS[scenario]


def simulate(item, scenario, now):
    """Only the approved plan supplies identity and versions. No receipt is produced."""
    _time(now)
    outcome = _outcome(scenario)
    if not isinstance(item, dict) or not _identifier(item.get('vid')):
        raise AppError('模拟项目标识无效。')
    if item.get('eligible') is not True or item.get('blockers'):
        raise AppError('项目未通过预检，请重新核对模拟计划。', 409)
    if not _stable(item.get('asset_id')) or not all(_present(item.get(k)) for k in ('component', 'cve')):
        raise AppError('请核对稳定资产标识、组件和漏洞编号。', 409)
    version, target = item.get('version'), item.get('target')
    if (not _present(version) or not isinstance(target, str)
            or not re.fullmatch(r'v?[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}', target)
            or version.lstrip('v') == target.lstrip('v')):
        raise AppError('请核对原报告的当前版本和目标版本。', 409)

    return dict(vid=item['vid'], scenario=scenario, state=outcome.state, at=now, simulated=True,
                summary=outcome.label + '。仅模拟，未执行真实变更或复测。',
                checks=_checks(scenario), rollback=outcome.review)


def _checks(scenario):
    timeout = scenario == 'timeout'
    return [
        dict(label='资产身份', ok=True, detail='模拟范围按计划中的稳定资产标识和组件核对。'),
        dict(label='模拟回执', ok=None if timeout else True,
             detail='模拟等待超时，结果未知。' if timeout else '预设场景假定有回执，未接收真实回执。'),
        dict(label='版本核对', ok=None if timeout else True,
             detail='超时，无法核对版本。' if timeout else '模拟部署版本与计划中的目标版本一致。'),
        dict(label='业务健康', ok=None if timeout else scenario != 'health_failed',
             detail={'timeout': '超时，业务健康状况未知。',
                     'health_failed': '模拟业务指标偏离基线，停止后续批次。'}.get(scenario, '模拟业务指标符合基线。')),
        dict(label='模拟复测', ok={'pass': True, 'affected': False}.get(scenario),
             detail={'pass': '预设场景中模拟复测通过。',
                     'affected': '模拟复测仍受影响，不能只看版本号。',
                     'health_failed': '健康检查失败，未继续模拟复测。',
                     'timeout': '超时，无法判断复测结果。',
                     'missing': '缺少模拟复测证据，需人工补证。'}[scenario]),
    ]


def _results(records, vids, at):
    """A step or reconciliation covers the whole wave with one preset."""
    seen = set()
    outcome = None
    for record in records:
        if not isinstance(record, dict) or not _identifier(record.get('vid')):
            raise AppError('模拟核对记录无效。')
        _time(record.get('at'), at, at)
        current = _outcome(record.get('scenario'))
        if (record.get('state') != current.state or (outcome and current != outcome)
                or record.get('simulated', True) is not True):
            raise AppError('模拟结论与预设场景不一致。')
        expected = _checks(record['scenario'])
        checks = record.get('checks')
        if (not isinstance(checks, list) or len(checks) != len(expected)
                or any(not isinstance(c, dict) or 'ok' not in c or c['ok'] is not ref['ok']
                       for c, ref in zip(checks, expected))):
            raise AppError('模拟检查项缺失或与预设结论不一致。')
        outcome = current
        seen.add(record['vid'])
    if seen != set(vids):
        raise AppError('模拟核对记录与批次范围不一致。')
    return outcome


def _wave(wave, earliest, latest):
    size, records = len(wave['vids']), wave.get('checks')
    if not isinstance(records, list):
        raise AppError('模拟批次核对记录无效。')
    if wave.get('state') == 'waiting':
        _time(wave.get('started'), 0, 0)
        _time(wave.get('finished'), 0, 0)
        if records or wave.get('scenario') != '':
            raise AppError('未开始的批次不能有模拟结果。')
        return None, None

    current = _outcome(wave.get('scenario'))
    if wave.get('state') != current.wave or len(records) not in (size, 2 * size):
        raise AppError('模拟批次状态与核对记录不一致。')
    started = _time(wave.get('started'), earliest, latest)
    if current.wave in ('unknown', 'missing'):
        finished = _time(wave.get('finished'), 0, 0)
    else:
        finished = _time(wave.get('finished'), started, latest)

    # The two rounds can share a second. Use append order, never a timestamp tie-break.
    prior = None
    if len(records) > size:
        prior = _results(records[:size], wave['vids'], started)
        if prior.wave not in ('unknown', 'missing') or not finished:
            raise AppError('仅可对结果未知或缺证的批次补充明确的模拟结论。')
    if _results(records[-size:], wave['vids'], finished or started) != current:
        raise AppError('模拟批次与最后一轮核对结论不一致。')
    return current, prior


def _timeline(run, now):
    created = _time(run.get('created'), high=now)
    starts = _time(run.get('starts'))
    ends = _time(run.get('ends'), max(starts, created) + 1, min(_MAX_TIME, created + 30 * 86400))
    updated = _time(run.get('updated', now), created, now)
    history = run.get('history', [])
    if not isinstance(history, list):
        raise AppError('模拟计划历史记录无效。')
    previous = created
    for event in history:
        if not isinstance(event, dict):
            raise AppError('模拟计划历史记录无效。')
        previous = _time(event.get('at'), previous, updated)
    if 'ended' in run:
        if run['state'] in ('pending', 'ready', 'running', 'paused'):
            _time(run['ended'], 0, 0)
        else:
            updated = _time(run['ended'], updated if 'updated' in run else previous, updated)
    if run['state'] == 'expired' and updated < ends:
        raise AppError('模拟计划尚未到期。')
    return max(starts, created), min(updated, ends - 1)


def _review(run, now):
    """Validate one stored snapshot and project only counts and local stage labels."""
    if not isinstance(run, dict) or not isinstance(run.get('state'), str) or run['state'] not in _RUN:
        raise AppError('模拟计划状态无效。')
    plan, waves = run.get('plan'), run.get('waves')
    eligible = plan.get('eligible') if isinstance(plan, dict) else None
    if not isinstance(eligible, list) or not 1 <= len(eligible) <= 50 or not isinstance(waves, list) or not waves:
        raise AppError('模拟计划范围无效。')
    counts, phases, scope = Counter(), [], []
    earliest, latest = _timeline(run, now)
    last = None
    for number, wave in enumerate(waves, 1):
        if (not isinstance(wave, dict) or type(wave.get('number')) is not int
                or wave['number'] != number or not isinstance(wave.get('vids'), list)
                or not 1 <= len(wave['vids']) <= (1 if number == 1 else 10)
                or not all(_identifier(vid) for vid in wave['vids'])):
            raise AppError('模拟批次序号或范围无效。')
        scope.extend(wave['vids'])
        current, prior = _wave(wave, earliest, latest)
        label = '待模拟'
        if current:
            if number > 1 and waves[number - 2]['state'] != 'passed':
                raise AppError('前一批次未通过，不能统计后续批次。')
            earliest = wave['finished'] or wave['started']
            counts[current.state] += len(wave['vids'])
            last = current.wave
            label = (prior.label + '，补证后' if prior else '') + current.label
        phases.append((len(wave['vids']), label))
    if scope != eligible or len(scope) != len(set(scope)):
        raise AppError('模拟批次与预检范围不一致。')
    if 'started' in run:
        _time(run['started'], waves[0]['started'], waves[0]['started'])

    state = run['state']
    if last == 'failed':
        allowed = ('failed',)
    elif waves[-1]['state'] == 'passed':
        allowed = ('completed',)
    else:
        allowed = ('paused', 'cancelled', 'invalidated', 'expired')
        if last is None:
            allowed += ('pending', 'ready', 'rejected')
        elif last == 'passed':
            allowed += ('running',)
    if state not in allowed:
        raise AppError('模拟计划状态与批次结论不一致。')
    if state in ('completed', 'failed'):
        _time(run.get('ended', earliest), earliest, earliest)
    return counts, phases


def _totals(counts):
    return dict(attempted=sum(counts.values()), passed=counts['passed'],
                failed=counts['health_failed'] + counts['affected'],
                unresolved=counts['timeout'] + counts['missing'])


def metrics(runs, now):
    """Count each item once per plan, including unresolved attempts in the rate.

    Only completed plans contribute minutes, from creation to the final passing
    round including approval waits, pauses and any reconciliation.
    """
    _time(now)
    if isinstance(runs, (str, bytes, dict)) or not isinstance(runs, Iterable):
        raise AppError('请提供模拟计划列表。')
    latest = {}
    for run in runs:
        if (not isinstance(run, dict) or not _identifier(run.get('id'))
                or type(run.get('rev')) is not int or run['rev'] < 1):
            raise AppError('模拟计划标识或修订号无效。')
        old = latest.get(run['id'])
        if not old or run['rev'] > old['rev']:
            latest[run['id']] = run
        elif run['rev'] == old['rev'] and run != old:
            raise AppError('同一修订的模拟计划记录存在冲突。', 409)

    counts, durations = Counter(), []
    for run in latest.values():
        current, _ = _review(run, now)
        counts.update(current)
        if run['state'] == 'completed':
            durations.append(run['waves'][-1]['finished'] - run['created'])
    totals = _totals(counts)
    attempted = totals['attempted']
    failures = [dict(label=case.label, count=counts[case.state]) for case in _SCENARIOS.values()
                if case.wave == 'failed' and counts[case.state]]
    return dict(total=len(latest), completed=len(durations), **totals,
                pass_rate=round(100 * counts['passed'] / attempted, 1) if attempted else None,
                mean_minutes=round(sum(durations) / len(durations) / 60, 2) if durations else None,
                failures=failures)


def _utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def markdown(run):
    """Rebuild the report without interpolating any stored narrative or identifier."""
    counts, phases = _review(run, _MAX_TIME)
    totals = _totals(counts)
    size = sum(n for n, _ in phases)
    items = run['plan'].get('items')
    if not isinstance(items, list) or not size <= len(items) <= 50:
        raise AppError('预检项目数量与模拟范围不一致。')
    lines = ['# TraceLens · 整改模拟报告（脱敏）', '',
             '> 仅模拟。未执行真实变更或复测，未生成真实回执，未修改漏洞台账或工单。', '',
             '## 模拟范围', '',
             '- 预检 %d 项，排除 %d 项，纳入模拟 %d 项。' % (len(items), len(items) - size, size),
             '- 共 %d 批，首批为单项试点。' % len(phases),
             '- 模拟窗口（UTC）%s 至 %s。' % (_utc(run['starts']), _utc(run['ends'])), '',
             '## 阶段进展', '', '| 阶段 | 项目数 | 模拟结果 |', '| --- | ---: | --- |']
    for number, (count, label) in enumerate(phases, 1):
        stage = '试点（第 1 批）' if number == 1 else '第 %d 批' % number
        lines.append('| %s | %d | %s |' % (stage, count, label))
    lines.extend(['', '## 模拟结论', '',
                  '- %s。尚未尝试 %d 项。' % (_RUN[run['state']], size - totals['attempted']),
                  '- 已尝试 {attempted} 项，通过 {passed} 项，失败 {failed} 项，待核实 {unresolved} 项。'.format(**totals),
                  '', '## 复核重点', '',
                  '- 核对稳定资产标识、组件和目标版本，分别审查回执、业务健康指标与独立复测依据。'])
    for case in _SCENARIOS.values():
        if counts[case.state]:
            lines.append('- %s %d 项。%s' % (case.label, counts[case.state], case.review))
    return '\n'.join(lines) + '\n'
