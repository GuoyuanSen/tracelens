"""Read-only review of a reported finding. Only categorical facts may leave the workspace."""
from http.client import HTTPException
from ipaddress import ip_address
import json
import re
import time

from .demo import DEMO_SOURCE
from .stixio import fingerprint
from .vuln_links import canonical_asset_id
from .tdp import AppError, request_json, validate_url


ROLES = {'analyst': '漏洞分析师', 'risk': '风险评估师', 'remediation': '整改工程师', 'reviewer': '独立审查员'}
STATUS = {'pending': '待核实', 'open': '待修复', 'reviewing': '研判中',
          'resolved': '已修复', 'accepted': '已接受', 'false_positive': '误报'}
SEVERITY = {'critical': '严重', 'high': '高', 'medium': '中', 'low': '低', 'unknown': '未知'}
LEVEL = {'high': '高', 'medium': '中', 'low': '低', 'unknown': '未知'}
EXPOSURE = {'external': '外部暴露', 'internal': '内部暴露', 'unknown': '暴露面未知'}
PRIORITY = {'P1': 'P1', 'P2': 'P2', 'P3': 'P3', 'P4': 'P4', 'pending': '待核实'}
FIELDS = {'goal': '目标', 'action': '整改路径', 'mitigation': '临时缓解', 'impact': '业务影响',
          'preparation': '变更准备', 'rollback': '回退条件', 'verification': '验收依据'}
SOURCES = {'report': '原报告 · 影响确认与组件记录', 'asset': '资产记录 · 标识、暴露面与业务等级',
           'risk': '本地评估 · 优先级与置信度', 'intel': '同编号情报快照', 'links': '本地事件关联',
           'fix': '原报告 · 整改字段', 'status': '治理记录 · 当前状态'}
CLOSED = {
    'resolved': ('复核已修复记录。', '核对变更单、实际部署清单与原报告覆盖范围，避免重复变更。',
                 '核对变更前后证据和业务验收记录，如有差异提请重新研判。'),
    'accepted': ('复核风险接受范围与有效期。', '核对批准人、接受期限、剩余风险和补偿措施。',
                 '记录复审日期，范围改变、措施失效或到期时重新评估。'),
    'false_positive': ('复核误报依据。', '核对原始报告、资产归属和不适用证据，避免扩大豁免范围。',
                       '由独立人员复核反证，并记录需要重新研判的条件。')
}
# Context notices are also the only review strings eligible for a redacted export.
NOTICES = {
    'kev': '同编号 KEV 快照记录了已知利用，不能据此认定本资产遭到利用。',
    'absent': '当前 KEV 快照未收录该编号，不能据此排除风险。',
    'events': '关联事件仅供核对时间线，不能证明该问题已被利用。',
    'identity': '本地事件关联存在缺口，需核对稳定资产标识和采集节点，不能仅凭 IP 归因。',
    'conflict': '事件关联与报告的资产标识或节点冲突，请先核实身份，暂缓变更。',
    'model': '模型只选择了复核重点，结论和整改建议仍需人工审查。'
}


def _category(value, labels, default='unknown'):
    return value if isinstance(value, str) and value in labels else default


def _present(row, key):
    value = row.get(key)
    return isinstance(value, str) and value.strip().lower() not in ('', '-', 'unknown', '未知', 'n/a', 'null', 'none')


def _has_asset_id(row):
    if not _present(row, 'asset_id'):
        return False
    try:
        ip_address(row['asset_id'].strip())
    except ValueError:
        return True
    return False


def _has_record(row):
    return (isinstance(row.get('id'), str) and bool(re.fullmatch('[a-f0-9]{32}', row['id']))
            and type(row.get('rev')) is int and row['rev'] > 0)


def _cve(row):
    value = row.get('cve')
    return value if isinstance(value, str) and re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,12}', value) else ''


def _has_advisory(row):
    try:
        validate_url(row.get('advisory'))
        return True
    except (AppError, ValueError):
        return False


def _reported_fix(row):
    """Quote only an explicit, matching field in the source evidence. Never infer a version."""
    version = row.get('fixed_version')
    if not (_present(row, 'source') and _present(row, 'evidence') and isinstance(version, str)
            and re.fullmatch(r'v?[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}', version)
            and version.lstrip('v') != str(row.get('version')).lstrip('v')):
        return ''
    values = re.findall(r'(?:^|[;\n；])\s*(?:修复版本|fixed_version|fixed version)\s*[=:：]\s*'
                        r'([^;\n；]+)', row['evidence'], re.I)
    return version if {v.strip() for v in values} == {version} else ''


def _facts(row, risk, intel, links):
    """Allowlist each value, including categories from imported records. No raw strings or IDs."""
    report = dict(confirmed=row.get('confirmed') is True, component=_present(row, 'component'),
                  version=_present(row, 'version'), source=_present(row, 'source'), evidence=_present(row, 'evidence'))
    facts = dict(
        report=report,
        status=dict(state=_category(row.get('status'), STATUS, 'pending')),
        asset=dict(identified=_has_asset_id(row), exposure=_category(row.get('exposure'), EXPOSURE),
                   criticality=_category(row.get('criticality'), LEVEL)),
        risk=dict(priority=_category(risk.get('priority'), PRIORITY, 'pending'),
                  severity=_category(risk.get('severity', row.get('severity')), SEVERITY),
                  confidence=_category(risk.get('confidence'), LEVEL), gaps=bool(risk.get('gaps'))),
        fix=dict(advisory=_has_advisory(row), mitigation=_present(row, 'mitigation'),
                 listed=_present(row, 'fixed_version'), corroborated=bool(_reported_fix(row)))
    )
    if _cve(row) and intel.get('cve') == row['cve']:
        kev, epss = intel.get('kev'), intel.get('epss')
        facts['intel'] = dict(kev=kev if type(kev) is bool else None,
                              epss=epss if type(epss) in (int, float) and 0 <= epss <= 1 else None)
    asset = links.get('asset') or {}
    same_id = canonical_asset_id(row.get('asset_id')) == canonical_asset_id(asset.get('stable'))
    conflict = (_present(row, 'asset_id') and _present(asset, 'stable') and not same_id) or any(
        _present(row, k) and _present(asset, k) and row[k] != asset[k] for k in ('node', 'ip'))
    if conflict or links.get('gaps') or links.get('events'):
        matched = facts['asset']['identified'] and same_id
        facts['links'] = dict(events=bool(matched and not conflict and links.get('events') and not links.get('gaps')),
                              conflict=conflict, gaps=bool(links.get('gaps') or not matched))
    return facts


def _missing(facts):
    report = facts['report']
    needs = [name for key, name in [('confirmed', '受影响确认'), ('component', '组件名称'),
                                    ('version', '部署版本'), ('source', '报告来源')] if not report[key]]
    if not facts['asset']['identified']:
        needs.append('稳定资产标识')
    if facts.get('links', {}).get('conflict'):
        needs.append('关联资产身份冲突')
    if not needs and (facts['status']['state'] == 'pending' or facts['risk']['priority'] == 'pending'):
        needs.append('当前待核实项')
    return needs


def _plan(facts, missing, version):
    state, asset, fix = facts['status']['state'], facts['asset'], facts['fix']
    refs = [SOURCES['report'], SOURCES['status'], SOURCES['risk']]
    if facts['report']['source']:
        refs.append('原报告 · 来源（source）')
    if facts['report']['evidence']:
        refs.append('原报告 · 版本依据（evidence）')
    if fix['advisory']:
        refs.append('原报告 · 公告地址（advisory，未访问）')
    if fix['mitigation']:
        refs.append('原报告 · 缓解说明（mitigation，待复核）')
    if fix['listed']:
        refs.append('原报告 · 修复版本栏（fixed_version）')
    if state in CLOSED:
        goal, action, verification = CLOSED[state]
        return dict(goal=goal, action=action, verification=verification, references=refs,
                    mitigation='复核现有控制措施的有效性和到期条件。',
                    impact='关注处置范围或业务依赖变化带来的剩余风险。',
                    preparation='收集原始报告、处置依据与审批记录。',
                    rollback='本次仅复核。如需撤销处置决定，保留原记录并重新审批。')
    if missing:
        goal = '先核实本条报告的适用范围，暂缓变更。'
        action = '请责任人补齐或核对' + '、'.join(missing) + '，再与原始报告和供应方公告逐项比对。'
        verification = '由资产责任人确认资产归属、组件和部署版本，保存适用或不适用的依据。'
    else:
        goal = '在获批窗口内降低已报告问题的风险，保留可复核的变更记录。'
        if fix['corroborated']:
            target = '报告列出的修复版本为 ' + version if version else '报告修复版本与所附依据一致'
            action = target + '。先核对供应方公告的适用分支和依赖要求，通过兼容性验证和审批后再分批变更。'
        else:
            action = '尚无可交叉核对的修复版本。请向供应方确认适用的修复说明和支持分支，再提交变更评审。'
        verification = '比对变更前后部署清单与供应方说明，核对业务回归结果，保留复测报告后由独立人员验收。'
    mitigation = ('先评审原报告缓解说明的适用范围和失效条件。' if fix['mitigation'] else
                  '原报告未列明缓解措施，请向供应方核实。')
    mitigation += ('评估限制非必要外部访问的业务影响。' if asset['exposure'] == 'external' else
                   '复核现有访问边界和监测覆盖。')
    impact = ('关键业务须与责任人确认可用性要求和中断容限。' if asset['criticality'] == 'high' else
              '与责任人核对服务依赖、兼容性和可能的中断范围。')
    return dict(goal=goal, action=action, mitigation=mitigation, impact=impact, references=refs + [SOURCES['asset']],
                preparation='变更前确认审批和维护窗口，留存配置与数据备份，验证恢复能力并记录业务基线。',
                rollback='关键指标偏离约定阈值或回归失败时暂停变更，由责任人按获批预案恢复并复核数据一致性。',
                verification=verification)


def _render(facts, version=''):
    state, report, asset, risk = (facts[k] for k in ('status', 'report', 'asset', 'risk'))
    pending = _missing(facts)
    plan = _plan(facts, pending, version)
    status = state['state']
    warnings = []
    analyst = '来源明确记录受影响。' if report['confirmed'] else '来源尚未确认受影响，不能从组件名称或版本推断。'
    if pending:
        analyst += '需复核' + '、'.join(pending) + '。'
    else:
        analyst += '请核对原报告的适用范围与当前部署清单是否一致。'
    analyst_refs = ['report', 'asset']
    if 'links' in facts:
        analyst_refs.append('links')
        if facts['links']['conflict']:
            warnings.append(NOTICES['conflict'])
        elif facts['links']['events']:
            analyst += '可对照已关联的本地事件。'
            warnings.append(NOTICES['events'])
        else:
            warnings.append(NOTICES['identity'])

    priority = PRIORITY[risk['priority']]
    assessment = ('本地优先级 %s，严重性%s，置信度%s。%s，业务重要性%s。' %
                  (priority, SEVERITY[risk['severity']], LEVEL[risk['confidence']],
                   EXPOSURE[asset['exposure']], LEVEL[asset['criticality']]))
    risk_refs = ['risk', 'asset']
    if 'intel' in facts:
        risk_refs.append('intel')
        kev, epss = facts['intel']['kev'], facts['intel']['epss']
        if kev is not None:
            warnings.append(NOTICES['kev' if kev else 'absent'])
        else:
            assessment += 'KEV 收录情况未知。'
        if epss is not None:
            assessment += '快照中的 EPSS 为 %.2f%%。' % (epss * 100)
        assessment += '使用前核对情报日期与适用范围。'
    if risk['gaps'] or risk['confidence'] in ('low', 'unknown'):
        warnings.append('本地评估存在信息缺口或置信度不足，请复核优先级依据。')

    if status in CLOSED:
        remedy, audit = plan['action'], plan['verification']
    elif pending:
        remedy = '暂不指定修复版本，先核实适用性和现有控制措施。'
        audit = '在补齐影响依据前保留待核实项，不据单一线索批准变更或关闭记录。'
    else:
        remedy = ('报告中的修复版本与所附依据一致，变更前仍需核对适用分支。' if facts['fix']['corroborated']
                  else '请补充可核验的修复说明，并评估临时缓解措施。')
        audit = '核对变更审批、回退预案及独立验收记录，不能仅凭版本号或未见告警认定已修复。'
        if not facts['fix']['corroborated']:
            warnings.append('修复版本缺少一致的来源依据，未指定升级目标。')
    warnings.append('仅提供只读建议，未执行变更或修改治理状态。')

    def agent(role, conclusion, refs):
        return dict(role=role, conclusion=conclusion, refs=[SOURCES[key] for key in refs])

    agents = [agent('analyst', analyst, analyst_refs), agent('risk', assessment, risk_refs),
              agent('remediation', remedy, ['report', 'fix', 'status']),
              agent('reviewer', audit, ['status', 'report', 'risk'])]
    summary = STATUS[status] if priority == '待核实' else STATUS[status] + ' · ' + priority
    return dict(summary=summary + '。' + plan['goal'], agents=agents, plan=plan, warnings=warnings)


def local_review(row, risk, intel, links):
    result = _render(_facts(row, risk, intel, links), _reported_fix(row))
    # This local locator is never copied to the outbound packet or Markdown.
    if _has_record(row):
        result['plan']['references'].insert(0, '报告记录 %s · 修订 %d' % (row['id'], row['rev']))
    return result


def markdown(row, risk, review):
    """Rebuild from typed fields. Even a substituted review must not introduce free text."""
    facts = _facts(row, risk, row.get('intel', {}), row.get('links', {}))
    # A flat row lacks the separate context used in local_review. Recover only fixed notices.
    notices = review.get('warnings', [])
    if isinstance(notices, list):
        if 'links' not in facts and NOTICES['conflict'] in notices:
            facts['links'] = dict(conflict=True, events=False)
        if 'links' not in facts and (NOTICES['events'] in notices or NOTICES['identity'] in notices):
            facts['links'] = dict(conflict=False, events=NOTICES['identity'] not in notices)
        if 'intel' not in facts and _cve(row) and (NOTICES['kev'] in notices) != (NOTICES['absent'] in notices):
            facts['intel'] = dict(kev=NOTICES['kev'] in notices, epss=None)
    safe = _render(facts)
    # Preserve an optional model choice only by matching a locally defined, applicable option.
    agents = review.get('agents')
    if isinstance(notices, list) and NOTICES['model'] in notices and isinstance(agents, list):
        for candidate in agents:
            if not isinstance(candidate, dict) or not isinstance(candidate.get('conclusion'), str):
                continue
            role = candidate.get('role')
            if not isinstance(role, str) or role not in ROLES:
                continue
            for option in _options(role, facts):
                if candidate['conclusion'].endswith(_focus(option)):
                    _supplement(safe, role, option)
                    break
            if NOTICES['model'] in safe['warnings']:
                break
    lines = ['## 漏洞研判与整改建议 · ' + (_cve(row) or '报告编号已隐藏'), '', safe['summary'], '',
             '### 四角色研判', '']
    for agent in safe['agents']:
        lines.append('- **%s**　%s' % (ROLES[agent['role']], agent['conclusion']))
    lines.extend(['', '### 整改与验收', ''])
    for field, label in FIELDS.items():
        lines.append('- **%s**　%s' % (label, safe['plan'][field]))
    lines.extend(['', '### 依据与限制', ''])
    lines.extend('- ' + item for item in safe['plan']['references'] + safe['warnings'])
    return '\n'.join(lines) + '\n'


def _options(role, facts):
    """The model may select one locally applicable review question, with its exact citations."""
    options = []

    def add(code, text, *refs):
        options.append(dict(code=code, text=text, refs=list(refs)))

    if role == 'analyst':
        add('identity', '交叉核对报告中的资产归属与稳定标识。', 'report', 'asset')
        add('scope', '核对当前组件与原报告所列的影响范围，标注尚缺的依据。', 'report')
        if 'links' in facts:
            add('correlation', '复核事件关联依据和时间顺序，分开记录相关性与因果判断。', 'links', 'asset')
    elif role == 'risk':
        add('exposure', '确认暴露边界是否变化及其对排期的影响。', 'asset', 'risk')
        add('confidence', '复核优先级依赖的信息缺口与置信度。', 'risk')
        if 'intel' in facts:
            add('freshness', '核对情报更新日期，区分公开信号与本地证据。', 'intel', 'risk')
    elif role == 'remediation':
        if facts['status']['state'] in CLOSED:
            add('decision', '复核当前处置决定的适用范围与重新评估条件。', 'status', 'report')
        elif _missing(facts):
            add('prerequisite', '向资产责任人索取适用性依据，再评估变更。', 'report', 'asset', 'risk')
        else:
            add('rollback', '与业务方确认回退阈值、数据恢复能力和验收责任人。', 'asset', 'status')
        add('guidance', '向供应方复核修复说明与临时缓解措施的适用条件。', 'fix', 'report')
    else:
        add('evidence', '安排独立人员核对原始依据与当前处置状态是否一致。', 'report', 'status')
        add('residual', '明确剩余风险的责任人和下次复核条件。', 'risk', 'status')
    return options


def _focus(option):
    return '模型建议优先' + option['text']


def _supplement(result, role, option):
    agent = next(a for a in result['agents'] if a['role'] == role)
    agent['conclusion'] += _focus(option)
    agent['refs'] = list(dict.fromkeys(agent['refs'] + [SOURCES[key] for key in option['refs']]))
    result['warnings'].append(NOTICES['model'])


def _packet(role, facts):
    options = _options(role, facts)
    refs = {key for item in options for key in item['refs']}
    evidence = [dict(ref=key, **values) for key, values in facts.items() if key in refs]
    for item in evidence:
        if item['ref'] == 'intel':
            item['has_epss'] = item.pop('epss') is not None
    return dict(role=role, evidence=evidence, options=options)


def _select(reply, packet):
    choices = reply['choices']
    if not isinstance(choices, list) or len(choices) != 1 or choices[0]['finish_reason'] != 'stop':
        raise ValueError()
    message = choices[0]['message']
    text = message['content']
    if not isinstance(text, str) or len(text) > 1024 or message.get('tool_calls') or message.get('function_call'):
        raise ValueError()

    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError()
        return values

    answer = json.loads(text, object_pairs_hook=unique)
    for option in packet['options']:
        if answer == {'focus': option['code'], 'refs': option['refs']}:
            return option
    raise ValueError()


class VulnAdvisor:
    def __init__(self, app):
        self.app = app

    def _guard(self, scope):
        self.app.adviser._guard()
        if scope == DEMO_SOURCE:
            raise AppError('演练记录仅支持本地研判。', 403)
        if scope != self.app.intel.scope():
            raise AppError('数据源已切换，请刷新后重试。', 409)

    def _prepare(self, scope, row, risk, intel, links, b):
        self._guard(scope)
        role, profile = b.get('role'), b.get('profile', 'default')
        if not isinstance(role, str) or role not in ROLES or not isinstance(profile, str) or not profile:
            raise AppError('请选择有效的研判角色和模型配置。')
        if (not _has_record(row) or type(row.get('confirmed')) is not bool
                or not _category(row.get('status'), STATUS, '') or b.get('scope', scope) != scope
                or any(b.get(key, row[key]) != row[key] for key in ('id', 'rev'))):
            raise AppError('报告记录缺失或已变化，请重新选择。', 409)
        model, secret = self.app.models.resolve(profile)
        params = {model['token_field']: min(model['max_tokens'] or 256, 256)}
        if model['temperature'] is not None:
            params['temperature'] = model['temperature']
        prompt = ('你是' + ROLES[role] + '。仅对这一条已报告问题，根据 evidence 选择最需优先复核的一项。'
                  '只返回 JSON 对象 {"focus":"选项代码","refs":["引用编号"]}。'
                  'focus 必须是 options 中的一个 code，refs 必须逐项照录该选项的 refs。'
                  '不得生成额外说明、版本、补丁、链接、命令或新问题。')
        # Bind even non-disclosed changes to consent. Only the prompt and packet enter messages.
        binding = fingerprint([self.app.desk.actor, scope, row, risk, intel, links, b.get('basis')])
        data = self.app.adviser._sign(dict(
            role=role, packet=_packet(role, _facts(row, risk, intel, links)), instructions=prompt,
            endpoint=model['url'], model=model['model'], model_id=model['id'], model_rev=model['rev'],
            parameters=params, timeout=model['timeout'], retries=0, masked=True, binding=binding))
        return data, model, secret

    def preview(self, scope, row, risk, intel, links, b):
        data, _, secret = self._prepare(scope, row, risk, intel, links, b)
        return self.app.adviser._issue(data, secret)

    def review(self, scope, row, risk, intel, links, b):
        data, model, secret = self._prepare(scope, row, risk, intel, links, b)
        self.app.adviser._consume(data, b.get('approval'), secret)
        body = dict(model=data['model'], stream=False, **data['parameters'], messages=[
            dict(role='system', content=data['instructions']),
            dict(role='user', content=json.dumps(data['packet'], ensure_ascii=False))])
        headers = {'Authorization': 'Bearer ' + secret} if secret else {}
        self._guard(scope)
        seq = self.app.models.reserve(model, 'vuln-' + data['role'])
        started = time.monotonic()
        reply, ok = None, False
        try:
            reply = request_json(data['endpoint'] + '/chat/completions', body, headers, timeout=data['timeout'])
            selected = _select(reply, data['packet'])
            ok = True
        except (AppError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OSError, HTTPException):
            raise AppError('模型请求失败或未按预览选项引用依据，请保留本地研判。', 502) from None
        finally:
            self.app.models.finish(seq, ok, int((time.monotonic() - started) * 1000), reply)
        self._guard(scope)
        result = local_review(row, risk, intel, links)
        _supplement(result, data['role'], selected)
        return result
