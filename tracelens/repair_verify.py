"""Offline comparison of one reported finding and one supplied retest."""
from ipaddress import ip_address

from .stixio import fingerprint
from .tdp import AppError
from .vuln_advisor import _reported_fix
from .vuln_links import canonical_asset_id
from .vuln_store import FIELDS, LIMITS, _text


_MISSING = {'', '-', '--', '0', 'unknown', 'none', 'null', 'n/a', 'unreliable', 'no record', 'no records',
            'not found', 'no data', '未知', '无', '不详', '未提供', '未核实', '不可靠', '无记录', '未记录',
            '无数据', '未复测', '未检测', '无报告', '未发现', '节点缺失'}
_BASIS = ('id', 'asset_id', 'ip', 'node', 'cve', 'component', 'version', 'confirmed',
          'source', 'evidence', 'fixed_version', 'advisory', 'first_seen', 'last_seen', 'status')


def _present(value):
    return isinstance(value, str) and value.strip().casefold() not in _MISSING and any(c.isalnum() for c in value)


def _stable(value):
    # Strip index prefixes only to detect weak IDs. The report ledger keys on
    # the entire ID and can contain separate records for "A" and "asset_id=A".
    identifier = canonical_asset_id(value).partition('=')[2].strip()
    if not _present(identifier):
        return False
    try:
        ip_address(identifier)
    except ValueError:
        return True
    return False


def _seconds(value):
    return value if type(value) is int and 0 < value < 10**10 else 0


def _retest(raw):
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise AppError('请提供单条复测报告对象。')
    item = {}
    for key in ('asset_id', 'cve', 'component', 'version', 'source', 'reference', 'result', 'ip', 'node'):
        value = raw.get(key)
        label = FIELDS.get(key, '报告编号' if key == 'reference' else '结论')
        text = _text('' if value is None else value, LIMITS.get(key, 256), '复测' + label)
        if text or key not in ('ip', 'node'):
            item[key] = text
    item['cve'] = item['cve'].upper()
    if item['result'] not in ('clear', 'affected'):
        item['result'] = 'unknown'
    item['observed_at'] = _seconds(raw.get('observed_at'))
    if 'ip' in item:
        try:
            if '%' in item['ip']:
                raise ValueError()
            item['ip'] = str(ip_address(item['ip']))
        except ValueError:
            raise AppError('复测 IP 地址无效。') from None
    return item


def verify(baseline, performed, evidence, now):
    """Require a traceable observation before interpreting either positive or negative evidence."""
    if not isinstance(baseline, dict):
        raise AppError('请提供原漏洞报告记录。')
    report = _retest(evidence)
    checks = []

    def check(label, ok, success, gap):
        checks.append(dict(label=label, ok=ok, reason=success if ok else gap))

    check('原报告', baseline.get('confirmed') is True and _present(baseline.get('version'))
          and baseline.get('status', 'open') in ('open', 'reviewing'),
          '原报告已确认受影响并记录部署版本。', '请核对原报告的影响确认、未结状态和部署版本。')
    check('资产标识', _stable(report['asset_id']) and report['asset_id'] == baseline.get('asset_id'),
          '稳定资产标识一致。', '请提供同一资产的稳定标识，不能仅凭 IP 确认。')
    for key, label in (('ip', 'IP 地址'), ('node', '采集节点')):
        if key in report:
            check(label, _present(report[key]) and (not baseline.get(key) or baseline[key] == report[key]),
                  '与原报告无冲突。', label + '无效或与原报告冲突，请核实资产身份。')
    check('漏洞编号', _present(report['cve']) and report['cve'] == baseline.get('cve'),
          '漏洞编号一致。', '请提供与原报告一致的 CVE 或漏洞编号。')
    check('组件', _present(report['component']) and report['component'] == baseline.get('component'),
          '组件名称一致。', '请核实复测覆盖的是原报告中的同一组件。')
    check('报告来源', _present(baseline.get('source')) and _present(report['source'])
          and _present(report['reference']),
          '原报告与复测均有来源，复测报告有编号。', '请补齐原报告来源、复测来源和可追溯的复测报告编号。')
    performed = _seconds(performed)
    # The ledger may use import time for an undated finding, to the nearest second.
    seen = [baseline[key] for key in ('first_seen', 'last_seen') if key in baseline]
    if seen:
        check('原报告时间', all(type(t) is int and 0 <= t <= report['observed_at'] for t in seen),
              '原报告的发现时间不晚于复测。', '请核对原报告的发现时间，并提供此后完成的复测。')
    check('复测时间', 0 < performed < report['observed_at'] <= _seconds(now),
          '复测晚于处置完成且不晚于当前时间。', '请核实处置和复测的 Unix 秒数，复测须晚于处置且不能在未来。')
    fixed = _reported_fix(baseline)
    check('修复依据', bool(fixed), '原报告的修复版本与所附依据一致。',
          '原报告缺少明确且可核对的修复版本，不能推断适用范围。')
    check('部署版本', _present(report['version']), '复测记录了实际部署版本。', '请补充复测时的实际部署版本。')

    # A negative verdict also requires an attributable report. An unlisted version
    # alone is not evidence that the issue persists, even if it looks older.
    attributable = all(item['ok'] for item in checks)
    matches = bool(fixed) and report['version'] == fixed
    check('版本比对', matches, '实际部署版本与报告修复版本完全一致。',
          '实际部署版本与原报告修复版本无法精确匹配，不能凭版本高低通过。')
    result = report['result']
    check('复测结论', result == 'clear', '复测明确记录不再受影响。',
          '复测仍报告受影响。' if result == 'affected' else '缺少明确的复测结论，未见记录不能证明已修复。')
    gaps = [item['reason'] for item in checks if not item['ok']]
    if attributable and result == 'affected':
        state, summary = 'failed', '复测仍报告该资产的同一组件受影响，请复核处置结果。'
    elif gaps:
        state, summary = 'inconclusive', '证据不足或存在冲突，请核对缺口后重新验证。'
    else:
        state, summary = 'verified', '复测证据比对通过，须由工单发起人完成人工复核后关闭。'
    basis = {key: baseline.get(key) for key in _BASIS}
    digest = fingerprint([basis, performed, report, state])
    return dict(state=state, summary=summary, checks=checks, gaps=gaps, evidence=report, digest=digest)
