"""Read-only review of private exceptions and per-workspace governance metrics."""
from http.client import HTTPException
import json
import time

from .demo import DEMO_SOURCE
from .repair_verify import _present, _seconds, _stable
from .stixio import fingerprint
from .tdp import AppError, request_json
from .vuln_advisor import PRIORITY, SEVERITY, STATUS, _category, _has_record, _select
from .vuln_risk import _CVE, _public


DAY = 86400
WINDOW_DAYS = 30
KINDS = ('accept', 'pause', 'false_positive', 'extension')
RELIABLE = ('suspected', 'confirmed', 'dismissed', 'clear')


def _clock(now):
    if type(now) is not int or not 0 <= now < 10**10:
        raise AppError('请提供有效的当前时间（Unix 秒）。')


def _material(value):
    return _present(value) and value.strip().casefold() not in (
        '暂无', '待定', '待补充', '不适用', '无措施', '无补偿措施', 'tbd', 'todo')


def _history(row, request, previous):
    vid = row.get('id') or request.get('vid')
    prior = [ex for ex in previous if ex.get('vid', vid) == vid
             and (not request.get('id') or ex.get('id') != request['id'])
             and (not request.get('owner') or ex.get('owner', request['owner']) == request['owner'])]
    renewal = bool(request.get('renew_of'))
    return dict(previous=bool(prior), repeated=len(prior) > 1, renewal=renewal,
                repeated_renewal=renewal and any(ex.get('id') == request['renew_of'] and ex.get('renew_of')
                                                 for ex in prior),
                prior_denial=any(ex.get('state') == 'rejected' for ex in prior))


def _intel(row, now):
    """Apply the same identity, freshness and score checks as local prioritization."""
    intel = row.get('intel') or {}
    cve = row.get('cve')
    if not isinstance(intel, dict) or not isinstance(cve, str) or not _CVE.fullmatch(cve) or intel.get('cve') != cve:
        return dict(matched=False)
    current = _public(row, intel, now, [], [])
    return dict(matched=True, kev=current.get('kev'), past_kev=intel.get('kev') is True,
                epss_high=current['epss'] >= 0.1 if 'epss' in current else None,
                high_cvss=current.get('nvd', 0) >= 7,
                outdated=any(intel.get(field) is not None and source not in current
                             for field, source in (('kev', 'kev'), ('epss', 'epss'), ('cvss', 'nvd'))))


def _facts(row, ex, history, now):
    """All fields here may be previewed. Do not copy any free text, identifier, date or score."""
    _clock(now)
    risk = row.get('risk') if isinstance(row.get('risk'), dict) else {}
    start = _seconds(ex.get('created')) or now
    until, review = _seconds(ex.get('until')), _seconds(ex.get('review_at'))
    original = _category(ex.get('priority'), PRIORITY, 'pending')
    priority = _category(risk.get('priority', original), PRIORITY, 'pending')
    score = row.get('cvss')
    return dict(
        report=dict(identified=_stable(row.get('asset_id')), confirmed=row.get('confirmed') is True,
                    complete=all(_present(row.get(key)) for key in ('component', 'version', 'source', 'evidence'))),
        risk=dict(priority=priority, original=original,
                  severity=_category(risk.get('severity', row.get('severity')), SEVERITY),
                  high_cvss=type(score) in (float, int) and 7 <= score <= 10,
                  external=row.get('exposure') == 'external', critical=row.get('criticality') == 'high',
                  uncertain=bool(risk.get('gaps')) or risk.get('confidence') == 'low'),
        intel=_intel(row, now),
        request=dict(kind=_category(ex.get('kind'), KINDS, 'unknown'),
                     **{key: _material(ex.get(key)) for key in ('responsible', 'reason', 'controls', 'reference')}),
        term=dict(valid=now < until <= start + 365 * DAY and start <= now,
                  long=until - start > 30 * DAY, scheduled=start < review < until,
                  due=0 < review <= now < until, expired=0 < until <= now),
        history=history)


def _render(facts):
    report, risk, intel = (facts[key] for key in ('report', 'risk', 'intel'))
    req, term, history = (facts[key] for key in ('request', 'term', 'history'))
    gaps, reasons, actions = [], [], []
    for key, label in (('responsible', '业务责任人'), ('reason', '例外理由'), ('reference', '可追溯的依据编号')):
        if not req[key]:
            gaps.append('缺少' + label + '。')
    if not report['identified'] or not report['complete']:
        gaps.append('请核实稳定资产标识、组件、部署版本、报告来源和证据。')
    if not report['confirmed']:
        gaps.append('来源尚未明确确认受影响，需核实适用范围。')
    if req['kind'] == 'false_positive':
        actions.append('请独立比对误报反证与原报告的资产、组件及版本，明确重新研判的条件。')
    else:
        if not req['controls']:
            gaps.append('缺少具体补偿措施。')
        else:
            reasons.append('申请已列出补偿措施，实际覆盖和效果仍待验证。')
        actions.append('核对补偿措施的覆盖范围、执行记录、责任人及失效后的处置计划。')
    if req['kind'] == 'extension':
        actions.append('核对原工单期限、延期里程碑与复测时间，保留原有 SLA 记录。')
    elif req['kind'] == 'pause':
        actions.append('与责任人约定恢复整改的日期及提前恢复条件。')
    elif req['kind'] == 'accept':
        actions.append('与业务责任人确认可承受的剩余风险及提前撤销条件。')
    elif req['kind'] == 'unknown':
        gaps.append('缺少有效的例外类型。')

    if not term['valid']:
        gaps.append('例外期限已届满。' if term['expired'] else '请核实有效期限，须在未来且自申请起不超过 365 天。')
    if not term['scheduled']:
        gaps.append('缺少有效的复核时间，应晚于申请且早于到期。')
    elif term['due']:
        actions.append('已到复核时间，请立即核对例外依据和剩余风险。')
    if term['long']:
        reasons.append('申请期限超过 30 天，期间风险和控制条件可能变化。')
        actions.append('评估缩短期限，按阶段复核风险变化。')

    priority = risk['priority']
    reasons.append('本地优先级为 %s。' % PRIORITY[priority])
    if risk['original'] not in ('pending', priority):
        reasons.append('申请时优先级为%s，请核对定级变化。' % risk['original'])
    if priority == 'pending' or risk['uncertain']:
        gaps.append('本地定级依据不完整，请核实优先级和证据缺口。')
    if risk['external']:
        reasons.append('资产对外暴露，请核实现有访问限制。')
    if risk['critical']:
        reasons.append('业务重要性高，请核实中断影响与应急安排。')
    if risk['severity'] in ('high', 'critical'):
        reasons.append('本地严重性评估为%s。' % SEVERITY[risk['severity']])
    if risk['high_cvss']:
        reasons.append('报告 CVSS 不低于 7 分。')
    if not intel['matched']:
        gaps.append('缺少同编号的本地威胁情报，不能据此排除风险。')
    else:
        if intel['kev'] is True:
            reasons.append('同编号 KEV 快照记录了已知利用，不能据此确认本地遭到利用。')
        elif intel['kev'] is False:
            reasons.append('当前 KEV 快照未收录该编号，仍需核实实际风险。')
        elif intel['past_kev']:
            reasons.append('同编号历史快照曾记录 KEV 收录，需复核时效与适用范围。')
        if intel['epss_high'] is not None:
            reasons.append('EPSS 预测概率%s本地 10%% 加权阈值。' % ('达到' if intel['epss_high'] else '低于'))
        if intel['high_cvss']:
            reasons.append('有效 NVD 快照的 CVSS 达到 7 分，请与本地严重性核对。')
        if intel['outdated']:
            gaps.append('部分情报已过时、日期不明或数据异常，未作当前风险依据。')
    high = (priority in ('P1', 'P2') or risk['original'] in ('P1', 'P2') or risk['high_cvss']
            or risk['severity'] in ('high', 'critical') or intel.get('high_cvss') or intel.get('kev') is True)
    if high:
        actions.append('优先评估能否按期整改，缩短风险暴露时间并提高复核频率。')
    if history['previous']:
        reasons.append('同一漏洞已有例外记录，请核对上次处理结果。')
    if history['prior_denial']:
        actions.append('核对历史驳回意见及本次补充的依据。')
    if history['renewal']:
        reasons.append('已多次申请续期，请重点核查累计时长。' if history['repeated_renewal'] else
                       '本次申请续期，原审批仅在原有范围及有效期内适用。')
        actions.append('核查累计时长、整改进展和上次承诺，重新核验续期依据。')
    elif history['repeated']:
        actions.append('请说明重复申请的原因和历次整改进展。')
    lead = '建议优先人工复核高风险项。' if high else '请人工复核例外必要性。'
    return dict(advice=lead + ('请先补齐或核实材料。' if gaps else '') + '仅供参考，不能代替审批或证明已修复。',
                gaps=gaps, reasons=reasons, recommendations=actions, history=history)


def summarize(row, request, previous, now):
    """Summarize only the caller's existing finding and its exception history."""
    if not isinstance(row, dict) or not isinstance(request, dict):
        raise AppError('请提供有效的漏洞和例外记录。')
    return _render(_facts(row, request, _history(row, request, previous), now))


def due_notices(ex, now):
    """Return the current unsent phase. Delivery and persistence belong to the caller."""
    _clock(now)
    if not isinstance(ex, dict):
        raise AppError('例外记录无效。')
    notified = ex.get('notified', [])
    if not isinstance(notified, list):
        raise AppError('例外提醒记录无效。')
    state = ex.get('state')
    until, review = _seconds(ex.get('until')), _seconds(ex.get('review_at'))
    if not until or 'expired' in notified:
        return []
    if now >= until:
        return ['expired'] if state in ('active', 'expired') else []
    if state == 'active' and 0 < review <= now and 'review' not in notified:
        return ['review']
    return []


def _rate(numerator, denominator):
    return round(100 * numerator / denominator, 1) if denominator else None


def _first_pass(order):
    # A failed or inconclusive check may be repeated without a new assignment round.
    return order['round'] == 1 and all(
        event.get('action') != 'return' and
        (event.get('action') != 'verify' or (event.get('verification') or {}).get('state') == 'verified')
        for event in order.get('history', []))


def metrics(orders, recurrences, exceptions, now):
    """Use full, already scoped order documents. Windows start at human closure.

    Observed, still awaiting observation and missed windows partition verified closures.
    Only the earliest confirmed observation per order contributes to elapsed time.
    First pass uses known rounds of verified closures. Expiring means active and due
    for review. Count all granted extensions, including ended ones. Decision latency
    includes approvals and rejections. Control coverage uses current grants except
    false positives.
    """
    _clock(now)
    closed = {order['id']: order for order in orders
              if order.get('id') and order.get('state') == 'closed' and not order.get('stale')
              and (order.get('verification') or {}).get('state') == 'verified'
              and 0 < _seconds(order.get('closed')) <= now}
    observed, confirmed = set(), {}
    window = WINDOW_DAYS * DAY
    for event in recurrences:
        key = event.get('order_id')
        order = closed.get(key)
        if not order or event.get('state') not in RELIABLE:
            continue
        if any(event[k] != order[k] for k in ('vid', 'closed', 'owner') if k in event and k in order):
            continue
        stamp = _seconds(event.get('observed'))
        if not order['closed'] < stamp <= min(now, order['closed'] + window):
            continue
        observed.add(key)
        if event['state'] == 'confirmed':
            elapsed = stamp - order['closed']
            confirmed[key] = min(elapsed, confirmed.get(key, elapsed))
    observing = sum(now < closed[k]['closed'] + window for k in closed.keys() - observed)
    rounds = [order for order in closed.values() if type(order.get('round')) is int and order['round'] > 0]
    first_pass = sum(_first_pass(order) for order in rounds)

    accepted = expiring = extended = extensions = covered = applicable = active = 0
    durations = []
    for ex in exceptions:
        state, kind = ex.get('state'), ex.get('kind')
        created, decided = _seconds(ex.get('created')), _seconds(ex.get('decided'))
        if state != 'pending' and 0 < created <= decided <= now:
            durations.append(decided - created)
        if kind == 'extension' and (state in ('active', 'superseded') or
                                    (state in ('expired', 'invalidated', 'revoked') and 0 < created <= decided <= now)):
            extensions += 1
        if state != 'active' or not created <= now < _seconds(ex.get('until')):
            continue
        active += 1
        accepted += kind == 'accept'
        extended += kind == 'extension'
        expiring += 0 < _seconds(ex.get('review_at')) <= now
        # A false-positive decision needs counterevidence, not a compensating control.
        if kind != 'false_positive':
            applicable += 1
            covered += _material(ex.get('controls'))
    return dict(window_days=WINDOW_DAYS, verified_closed=len(closed), observed=len(observed),
                observing=observing, unobserved=len(closed) - len(observed) - observing,
                confirmed=len(confirmed), recurrence_rate=_rate(len(confirmed), len(observed)),
                mean_recurrence_days=round(sum(confirmed.values()) / len(confirmed) / DAY, 2) if confirmed else None,
                first_pass=first_pass, first_pass_total=len(rounds), first_pass_rate=_rate(first_pass, len(rounds)),
                active=active, accepted=accepted, expiring=expiring, extensions=extensions, active_extensions=extended,
                decisions=len(durations),
                approval_hours=round(sum(durations) / len(durations) / 3600, 2) if durations else None,
                controlled=covered, control_total=applicable, control_rate=_rate(covered, applicable))


def _packet(facts):
    options = []

    def add(code, text, *refs):
        options.append(dict(code=code, text=text, refs=list(refs)))

    add('scope', '请责任人逐项核对例外范围，记录排除项及重新评估条件。', 'request', 'report')
    add('duration', '核对复核日期是否早于下一次业务变更，明确到期后的负责人。', 'term', 'request')
    if facts['request']['kind'] != 'false_positive':
        add('controls', '核对最近一次控制效果记录及监测遗漏时的升级流程。', 'request', 'risk')
    if facts['intel']['matched']:
        add('intel', '核对各条情报的更新日期与报告适用范围，记录结论差异。', 'intel', 'report')
    if facts['history']['previous']:
        add('history', '逐项比对上次承诺与本次材料，标记尚未履行的事项。', 'history', 'request')
    return dict(role='exception-review', evidence=[dict(ref=key, **values) for key, values in facts.items()],
                options=options)


class ExceptionReviewer:
    """Only a user-approved selection from locally authored review questions may be returned."""
    def __init__(self, app):
        self.app = app

    def _guard(self, scope, ex):
        self.app.adviser._guard()
        if scope == DEMO_SOURCE:
            raise AppError('演练记录仅支持本地复核。', 403)
        if scope != self.app.intel.scope():
            raise AppError('数据源已变化，请刷新后重试。', 409)
        if not ex.get('owner') or ex['owner'] != self.app.desk.actor:
            raise AppError('未找到例外记录。', 404)
        if getattr(self.app.desk, 'team', None):
            self.app.vulns.check(scope, 'investigate', 'model')

    def _prepare(self, scope, row, ex, b):
        if not all(isinstance(v, dict) for v in (row, ex, b)):
            raise AppError('请提供有效的复核记录。')
        self._guard(scope, ex)
        profile = b.get('profile', 'default')
        if not isinstance(profile, str) or not profile:
            raise AppError('请选择有效的模型配置。')
        if (not _has_record(row) or not _has_record(ex) or ex.get('vid') != row['id']
                or type(row.get('confirmed')) is not bool or not _category(row.get('status'), STATUS, '')
                or ex.get('kind') not in KINDS or b.get('scope', scope) != scope
                or b.get('id', ex['id']) != ex['id'] or type(b.get('rev', ex['rev'])) is not int
                or b.get('rev', ex['rev']) != ex['rev']):
            raise AppError('例外或关联报告已变化，请刷新后重新预览。', 409)

        # Carry forward only categorical history flags from the stored local review.
        stored = ex.get('review')
        prior = stored.get('history') if isinstance(stored, dict) else None
        if not isinstance(prior, dict):
            prior = {}
        history = _history(row, ex, [])
        for key in ('previous', 'repeated', 'repeated_renewal', 'prior_denial'):
            history[key] = prior.get(key) is True
        facts = _facts(row, ex, history, int(time.time()))
        model, secret = self.app.models.resolve(profile)
        params = {model['token_field']: min(model['max_tokens'] or 256, 256)}
        if model['temperature'] is not None:
            params['temperature'] = model['temperature']
        prompt = ('仅根据 evidence 选择最需优先核对的一条例外复核建议。不得作出审批决定或生成其他内容。'
                  '只返回 JSON 对象 {"focus":"选项代码","refs":["引用编号"]}。'
                  'focus 必须是 options 中的一个 code，refs 必须按顺序完整照录该项 refs。')
        binding = fingerprint([self.app.desk.actor, scope, row, ex])
        data = self.app.adviser._sign(dict(
            role='exception-review', packet=_packet(facts), instructions=prompt, masked=True, binding=binding,
            endpoint=model['url'], model=model['model'], model_id=model['id'], model_rev=model['rev'],
            parameters=params, timeout=model['timeout'], retries=0))
        return data, model, secret, facts

    def preview(self, scope, row, ex, b):
        data, _, secret, _ = self._prepare(scope, row, ex, b)
        return self.app.adviser._issue(data, secret)

    def review(self, scope, row, ex, b):
        data, model, secret, facts = self._prepare(scope, row, ex, b)
        self.app.adviser._consume(data, b.get('approval'), secret)
        body = dict(model=data['model'], stream=False, **data['parameters'], messages=[
            dict(role='system', content=data['instructions']),
            dict(role='user', content=json.dumps(data['packet'], ensure_ascii=False))])
        headers = {'Authorization': 'Bearer ' + secret} if secret else {}
        self._guard(scope, ex)
        seq = self.app.models.reserve(model, data['role'])
        started = time.monotonic()
        reply, ok = None, False
        try:
            reply = request_json(data['endpoint'] + '/chat/completions', body, headers, timeout=data['timeout'])
            selected = _select(reply, data['packet'])
            ok = True
        except (AppError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OSError, HTTPException):
            raise AppError('模型请求失败或未按预览选项引用依据，请保留本地复核建议。', 502) from None
        finally:
            self.app.models.finish(seq, ok, int((time.monotonic() - started) * 1000), reply)
        self._guard(scope, ex)
        result = _render(facts)
        result['recommendations'].insert(0, '模型建议优先复核这一项。' + selected['text'])
        return result
