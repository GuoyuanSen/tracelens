"""Fixed, offline analysis steps over an already authorized evidence snapshot."""
from collections import Counter
from collections.abc import Iterable
import re

from . import analysts
from .tdp import AppError


_PROVIDERS = {'network': ('tdp',), 'dns': ('onedns',), 'endpoint': ('edr', 'onesec'),
              'intel': ('intel', 'memory', 'knowledge')}
_PREFIX = {'tdp': 'NE', 'onedns': 'D', 'edr': 'H', 'onesec': 'H', 'intel': 'I', 'memory': 'M', 'knowledge': 'K'}
_FLAGS = ('partial', 'missing', 'limited', 'failed')
_MAX_RECORDS = 2000
_STATES = {'draft': '草稿', 'running': '运行中', 'paused': '已暂停', 'completed': '已完成',
           'cancelled': '已取消', 'stale': '来源已失效'}
_NAMES = {role: analysts.ROLES[role][0] for role in _PROVIDERS}
_NAMES['review'] = analysts.ROLES['reviewer'][0]
# The legacy intelligence findings interpolate the indicator into their text.
_CONFLICT = '同一指标同时存在风险和正常标记，需要人工复核。'
_TEXT = {'reputation': '有指标命中有效风险情报。', 'intel_conflict': _CONFLICT, 'review_intel': _CONFLICT}
_GAPS = {'attempt': '出站尝试缺少连接成功的依据。', 'identity': '缺少能够确定设备归属的依据。'}


def catalog():
    """The last role is mandatory and cannot be selected as a specialist."""
    return [dict(id=role, name=name, description=analysts.ROLES[role][1] if role != 'review'
                 else '在最后一步核对证据时序、身份歧义、历史例外和情报冲突')
            for role, name in _NAMES.items()]


def _snapshot(source):
    if not isinstance(source, dict) or set(source) - {'id', 'name', 'basis', 'records', 'flags', 'observed', 'count'}:
        raise AppError('请选择已有的编排证据快照。')
    raw, flags = source.get('records'), source.get('flags')
    if isinstance(flags, list) and all(k in _FLAGS for k in flags):
        flags = dict.fromkeys(flags, True)
    if (not isinstance(flags, dict) or set(flags) - set(_FLAGS) or
            any(type(value) is not bool for value in flags.values())):
        raise AppError('证据覆盖标记无效。')
    if not isinstance(raw, (dict, list)) or len(raw) > _MAX_RECORDS:
        raise AppError('证据快照格式或记录数无效。')

    records = {}
    items = raw.items() if isinstance(raw, dict) else enumerate(raw)
    for position, (key, row) in enumerate(items, 1):
        if not isinstance(row, dict) or row.get('provider') not in tuple(_PREFIX):
            raise AppError('证据来源无效。')
        provider = row['provider']
        # Never use a device name, vendor reference or arbitrary mapping key as a public citation.
        ref = key if isinstance(raw, dict) else row.get('ref')
        prefixes = _PREFIX[provider]
        if not isinstance(ref, str) or not re.fullmatch('[' + prefixes + '][0-9]{1,9}', ref):
            ref = '%s%03d' % (prefixes[0], position)
        if ref in records:
            raise AppError('证据引用重复。')
        if provider == 'tdp' and (type(row.get('connected')) is not bool
                                  or not isinstance(row.get('result'), str)):
            raise AppError('网络连接标记无效。')
        if provider in ('edr', 'onesec', 'onedns') and row.get('link') not in ('exact', 'candidate', 'device'):
            raise AppError('证据关联类型无效。')
        if provider in ('edr', 'onesec') and (
                type(row.get('shared')) is not bool
                or any(not isinstance(row.get(k, ''), str) for k in ('device_id', 'process', 'hash'))):
            raise AppError('终端身份标记无效。')
        if provider == 'onedns' and (
                any(not isinstance(row.get(k), str) or not row[k].strip() for k in ('domain', 'client_ip'))
                or not isinstance(row.get('answers'), list)
                or any(not isinstance(v, str) or not v.strip() for v in row['answers'])
                or type(row.get('blocked')) not in (bool, type(None))):
            raise AppError('DNS 解析记录无效。')
        if provider == 'intel' and (not isinstance(row.get('indicator'), str) or not row['indicator'].strip()):
            raise AppError('情报记录缺少有效指标。')
        records[ref] = row
    return records, {k: flags.get(k, False) for k in _FLAGS}


def _roles(steps):
    if not isinstance(steps, list) or len(steps) > len(_NAMES):
        raise AppError('编排步骤无效。')
    roles = []
    for step in steps:
        if (not isinstance(step, dict) or step.get('role') not in tuple(_NAMES) or step['role'] in roles
                or not isinstance(step.get('findings'), list) or not isinstance(step.get('gaps'), list)):
            raise AppError('编排步骤结果无效。')
        roles.append(step['role'])
    return roles


def _handoff(previous, records):
    """Rebuild only the facts read by analysts.review, without trusting saved prose."""
    facts = []
    for step in previous:
        role = step['role']
        for item in step['findings']:
            refs = item.get('refs') if isinstance(item, dict) else None
            if (not isinstance(refs, list) or not 1 <= len(refs) <= 16
                    or any(not isinstance(k, str) or k not in records
                           or records[k]['provider'] not in _PROVIDERS[role] for k in refs)
                    or len(set(refs)) != len(refs) or item.get('status') not in tuple(analysts.STATES)):
                raise AppError('前序判断与当前证据引用不一致。', 409)
            if item['status'] == 'conflicted':
                risk = [k for k in refs if records[k].get('verdict') in ('malicious', 'suspicious')]
                clean = [k for k in refs if records[k].get('verdict') == 'clean']
                if (not risk or not clean or len(risk) + len(clean) != len(refs)
                        or any(records[k]['provider'] != 'intel' for k in refs)
                        or len({records[k]['indicator'] for k in refs}) != 1):
                    raise AppError('情报冲突缺少同一指标的正反引用。', 409)
                facts.append(analysts.finding('intel_conflict', 'conflicted', _CONFLICT, risk, clean))
            if role == 'endpoint' and item.get('code') == 'identity':
                if item['status'] != 'insufficient' or any(
                        r['link'] != 'candidate' and not r['shared'] and r.get('device_id')
                        for r in (records[k] for k in refs)):
                    raise AppError('终端身份判断与引用不一致。', 409)
                facts.append(analysts.finding('identity', 'insufficient', _GAPS['identity'], refs))
    return facts


def _result(role, rows, facts):
    findings, gaps = [], []
    for fact in facts:
        code, status = fact['code'], fact['status']
        refs = fact['support'] + fact['against']
        if (status not in analysts.STATES or not set(refs) <= rows.keys()
                or (status != 'insufficient' and not fact['support'])
                or (status == 'conflicted' and not fact['against'])):
            raise AppError('分析判断缺少对应证据。')
        text = _TEXT.get(code, fact['text'])
        if code == 'before_block':
            text += fact['next']
        if status == 'insufficient':
            gaps.append(_GAPS.get(code, text))
        if refs:
            findings.append(dict(code=code, status=status, text=text, refs=refs))
    counts = Counter(f['status'] for f in findings)
    totals = ['%s %d 项' % (analysts.STATES[k], counts[k])
              for k in ('supported', 'suspicious', 'conflicted') if counts[k]]
    if gaps:
        totals.append('证据缺口 %d 项' % len(gaps))
    summary = '核对 %d 条记录，%s。' % (len(rows), '，'.join(totals))
    return dict(role=role, summary=summary, findings=findings, gaps=gaps)


def execute(role, source, previous):
    """Run exactly one built-in step. The reviewer sees only the selected specialists' inputs."""
    prior = _roles(previous)
    if (role not in tuple(_NAMES) or role in prior or 'review' in prior or (role == 'review' and not prior)):
        raise AppError('请选择未执行的内置角色，并在最后进行交叉复核。')
    records, flags = _snapshot(source)
    selected = prior if role == 'review' else [role]
    providers = {provider for key in selected for provider in _PROVIDERS[key]}
    rows = {k: row for k, row in records.items() if row['provider'] in providers}
    try:
        if role == 'review':
            findings = _handoff(previous, rows)
            # Missing times and shared client addresses cannot establish an event sequence.
            for key, row in list(rows.items()):
                if row['provider'] in ('tdp', 'onedns', 'edr', 'onesec') and (
                        type(row.get('time')) is not int or not 0 < row['time'] < 10**10
                        or (row['provider'] == 'onedns' and row.get('shared'))):
                    flags['partial'] = True
                    del rows[key]
            facts = analysts.review(rows, findings, flags)
        else:
            facts = analysts.ANALYSTS[role](rows, flags)
        return _result(role, rows, facts)
    except (KeyError, TypeError, ValueError):
        raise AppError('证据字段不完整或格式无效。') from None


def _time(now):
    if type(now) is not int or not 0 <= now < 10**10:
        raise AppError('请提供有效的统计时间（Unix 秒）。')


def _progress(run):
    if not isinstance(run, dict) or run.get('state') not in tuple(_STATES):
        raise AppError('编排状态无效。')
    roles, results = run.get('roles'), run.get('results')
    done = _roles(results)
    if (not isinstance(roles, list) or not 2 <= len(roles) <= len(_NAMES) or roles[-1] != 'review'
            or any(role not in tuple(_PROVIDERS) for role in roles[:-1]) or len(set(roles)) != len(roles)
            or done != roles[:len(done)] or (run['state'] == 'draft' and done)
            or (run['state'] == 'completed') != (len(done) == len(roles))):
        raise AppError('编排角色、进度与状态不一致。')
    return results


def metrics(runs, now):
    """Count each stored run once, including runs with more than one incomplete step."""
    _time(now)
    if isinstance(runs, (dict, str, bytes)) or not isinstance(runs, Iterable):
        raise AppError('请提供编排记录列表。')
    counts = dict(total=0, running=0, completed=0, paused=0, with_gaps=0)
    for run in runs:
        results = _progress(run)
        counts['total'] += 1
        if run['state'] in ('running', 'completed', 'paused'):
            counts[run['state']] += 1
        counts['with_gaps'] += any(step['gaps'] for step in results)
    return counts


def markdown(run, now):
    """Publish only local labels and counts, never the saved narratives or citations."""
    _time(now)
    results = _progress(run)
    lines = ['# TraceLens · Agent 编排报告（脱敏）', '',
             '当前状态为「%s」，已执行 %d / %d 步。' % (_STATES[run['state']], len(results), len(run['roles'])), '',
             '| 步骤 | 角色 | 执行情况 | 证据支持 | 可疑迹象 | 证据冲突 | 证据缺口 |',
             '| ---: | --- | --- | ---: | ---: | ---: | ---: |']
    for index, role in enumerate(run['roles']):
        prefix = '| %d | %s | ' % (index + 1, _NAMES[role])
        if index >= len(results):
            lines.append(prefix + '未执行 | — | — | — | — |')
            continue
        step = results[index]
        counts = Counter()
        for item in step['findings']:
            if not isinstance(item, dict) or item.get('status') not in tuple(analysts.STATES):
                raise AppError('编排判断状态无效。')
            counts[item['status']] += 1
        lines.append(prefix + '已执行 | %d | %d | %d | %d |' % (
            counts['supported'], counts['suspicious'], counts['conflicted'], len(step['gaps'])))
    lines.extend(['', '> 各步分别计数，交叉复核可能再次引用前序证据。仅分析已有快照，'
                  '缺少证据不能排除风险，完成编排也不能证明终端失陷。'])
    return '\n'.join(lines) + '\n'
