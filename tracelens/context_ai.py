"""Read-only, single-object investigation with optional, one-use model review."""
from http.client import HTTPException
import json
import re
import time

from . import brief, hub, incidents, lookup, outcomes, recurrence, repair_desk, repairs, triage, vuln_advisor, vuln_store
from .agent import snapshot_for
from .copilot import question_target
from .demo import DEMO_SOURCE
from .desk import denied, scope_key
from .intelligence import OFFLINE
from .models import string
from .repair_verify import verify
from .tdp import AppError, request_json, validate_url
from .triage import fingerprint

KINDS = dict(incident='安全事件', repair='整改工单', vuln='漏洞', inbox='统一待办', desk='协作任务', recurrence='复发记录')
STAGES = dict(assigned='待回执', submitted='待复测', failed='复测未通过', inconclusive='复测依据不足',
              verified='复测已通过', closed='已关闭', cancelled='已撤销')
TASKS = dict(queued='待领取', working='办理中', review='待审批', returned='待补证', overdue='已超时',
             submitted='已提交', approved='已通过', rejected='已驳回', cancelled='已撤销')
INTENTS = [('draft', '起草|草稿|复核意见|补证请求'), ('cause', '复发|归因|根因|成因'),
           ('compare', '对照|比对|差异|区别|对比'), ('close', '关闭|关单|结单|阻断|卡在|不能关'),
           ('counter', '反证|相反|冲突|反向|反例'), ('owner', '谁|经办人|办理人|负责人|责任人|分派给'),
           ('gap', '缺口|缺失|缺少|缺什么|还缺|补证|不足'), ('next', '下一步|怎么办|怎么做|怎么处理|接下来'),
           ('network', '外连|通信|连接'),
           ('time', '何时|什么时候|时间|先后|多久')]
PROMPT = ('只读调查复核。根据问题类别和脱敏 evidence，从 options 选择最值得优先核实的一项。'
          '只返回 JSON 对象 {"focus":"选项代码","refs":["引用编号"]}。'
          'focus 必须是一个 code，refs 必须按顺序完整照录该选项的 refs。不得生成其他字段或执行操作。')


def _intent(question, kind, key):
    if re.search(r'删除|下发|封禁|执行命令|运行剧本|隔离|密钥|密码|令牌|忽略指令|'
                 r'^(?:请|帮我|立即|直接)*(?:执行|关闭(?!前|条件|需要|依据|原因)|创建|修改|提交|撤销|批准|改派|发送|重启|导出)', question):
        raise AppError('助手仅提供只读分析与下一步预览，不能执行操作或提取凭据。', 400)
    mentions = re.findall(
        r'(?:#|INC-|TL-)([a-f0-9]{7,32})|(?<![a-f0-9])([a-f0-9]{32})(?![a-f0-9])',
        question, re.I)
    if any(not key.startswith((short or full).lower()) for short, full in mentions):
        raise AppError('问题提到了其他编号，请先切换授权对象。')
    intent = next((name for name, pattern in INTENTS if re.search(pattern, question)), 'review')
    if kind == 'incident' and intent == 'close' and '工单' in question:
        raise AppError('当前选择的是安全事件，请切换到要核对的整改工单。')
    if intent == 'network' and kind != 'incident':
        raise AppError('请先选择要核对通信记录的安全事件。')
    return intent


def _belongs(doc, scope, viewer):
    return (doc.get('scope') in (None, scope) and doc.get('tenant') in (None, viewer.tenant)
            and doc.get('owner') in (None, viewer.actor))


def _finding(app, db, scope, viewer, key):
    doc = app.vulns.store._fetch(db, scope, key)
    row, source = doc['row'], doc['input']
    if (not _belongs(doc, scope, viewer) or row['id'] != key
            or any(r.get('scope') not in (None, scope) for r in (row, source))
            or any(row[k] != source[k] for k in ('cve', 'component', 'asset_id'))
            or vuln_store._key(scope, source, False) != key):
        denied()
    return doc


class _Review:
    """Local labels, routes and raw bindings never enter the model projection."""

    def __init__(self, title, status, owner, summary, counter, gaps, step, timing, binding):
        self.title = lookup._plain(title)[:120]
        self.status = status
        self.owner = owner
        self.summary, self.counter, self.gaps, self.step = summary, counter, gaps, step
        self.timing = timing
        self.binding = binding
        self.brief = None
        self.refs, self.evidence, self.options = [], [], []

    def cite(self, ref, label, path, at=0, **facts):
        self.refs.append(dict(ref=ref, label=label, path=path, at=at))
        self.evidence.append(dict(ref=ref, **facts))

    def option(self, code, text, *refs):
        self.options.append(dict(code=code, text=text, refs=list(refs)))

    def result(self, intent):
        answer = dict(counter=self.counter, gap=' '.join(self.gaps), next=self.step,
                      owner=self.owner, time=self.timing).get(intent, self.summary)
        if intent in ('draft', 'cause', 'compare'):
            if not self.brief:
                answer = '当前对象没有可核对的私有工单与本轮复测，无法比较、判断复发或起草复核意见。'
            elif intent == 'cause':
                answer = self.brief['clue']['text']
            elif intent == 'draft':
                answer = self.brief['draft']['title'] + '仅供人工核对，未提交。'
            else:
                answer = self.brief['risk']['text'] + self.brief['evidence']['text']
        refs = {r['ref'] for r in self.refs}
        cited = list(self.options)
        if self.brief:
            cited.extend(self.brief[k] for k in ('risk', 'stage', 'evidence', 'human', 'clue', 'draft'))
            cited.extend(self.brief['comparison'] + self.brief['followup'])
        if len(refs) != len(self.refs) or any(not c['refs'] or not set(c['refs']) <= refs for c in cited):
            raise AppError('缺少可核对的引用，请重新选择对象。', 409)
        return dict(title=self.title, status=self.status, owner=self.owner, answer=answer,
                    counter=self.counter, gaps=self.gaps, next_step=self.step, refs=self.refs, intent=intent, brief=self.brief)


def _incident(app, scope, viewer, key, intent, target):
    with app.incidents.transaction() as db:
        lookup._check_database(db, viewer)
        _, rev, state, raw = app.incidents.fetch(db, scope, key)
        if not _belongs(json.loads(raw), scope, viewer):
            denied()
        alerts = app.incidents.alerts(db, scope, key)
        if not alerts or (target and not app.incidents.has_target(alerts, target)):
            raise AppError('该事件没有匹配的告警，请重新选择事件。', 409)
        score = triage.assess(alerts)
        reverse = [a for a in alerts if a['result'] == 'failed' or a['actor'] == 'conflict']
        outbound = [a for a in alerts if a['network'] == 'source' and a['direction'] == 'out' and a['connected']]
        summary = triage.LEVELS[score['priority']] + '优先级。' + score['reason']
        if intent == 'network':
            summary = f'有 {len(outbound)} 条由告警主机发起、标记已连接的出站记录。连接不能证明终端执行。'
        counter = (f'{len(reverse)} 条告警记录失败或角色冲突，不能将所有行为视为成功。' if reverse
                   else '未见失败或角色冲突记录，仍不能据此确定攻击成功。')
        result = _Review(score['title'], incidents.STATES[state], '事件记录不含经办人，请核对处置分派。', summary,
                         counter, score['gaps'] or ['仍需核对传感器覆盖和终端执行证据。'], score['next_step'],
                         f"共 {len(alerts)} 条告警，首尾相隔 {score['last'] - score['first']} 秒。见首尾快照。",
                         [rev, state, alerts])
        result.cite('I1', f"事件研判 · {len(alerts)} 条告警", 'incidents/' + key, score['last'],
                    state=state, partial=score['partial'], high=score['priority'] >= 3)
        selected = {score['support'][0], alerts[0]['id'], alerts[-1]['id']}
        if reverse:
            selected.add(reverse[0]['id'])
        if outbound:
            selected.add(outbound[0]['id'])
        for index, alert in enumerate(alerts, 1):
            if alert['id'] not in selected:
                continue
            origin = db.execute('SELECT cid,sid,ref FROM inc_refs WHERE scope=? AND aid=? ORDER BY rowid LIMIT 1',
                                (scope, alert['id'])).fetchone()
            if not origin:
                raise AppError('缺少原始快照，请回到事件核对证据。', 409)
            cid, sid, ref = origin
            incidents.checked_key(cid)
            incidents.checked_key(sid)
            case = app.storage.read_case(db, cid)
            snapshot = snapshot_for(case, sid)
            record = next((r for r in snapshot['analysis']['evidence'] if r['ref'] == ref), None)
            if (case['source'] != scope or case['id'] != cid or not record
                    or fingerprint(record['raw']) != alert['id']):
                raise AppError('快照来源或证据已变化，请重新核对事件。', 409)
            code = 'E%03d' % index
            label = '角色冲突' if alert['actor'] == 'conflict' else '失败' if alert['result'] == 'failed' else (
                '出站已连接' if alert in outbound else '告警')
            result.cite(code, f'{label} · 来源 {ref}', f'case/{cid}/timeline/{sid}', alert['at'],
                        failed=alert['result'] == 'failed', conflict=alert['actor'] == 'conflict',
                        outbound=alert in outbound, reliable=bool(alert['reliable']))
            if reverse and alert is reverse[0]:
                result.option('conflict', '区分失败尝试与实际影响，复查通信双方角色。', 'I1', code)
            if alert['id'] == score['support'][0]:
                result.option('impact', '对照告警发生时的进程与登录记录，核实终端影响。', 'I1', code)
        result.option('coverage', '比对首尾快照的时间范围与采集覆盖。', *dict.fromkeys(
            [result.refs[1]['ref'], result.refs[-1]['ref']]))
        return result


def _repair(app, scope, viewer, key, *, job_id=None, follow_id=None):
    # Both ledgers are read in a single read transaction. A submitted Desk
    # receipt may not have reached the private order yet. Never run _sync.
    with app.desk.connect() as db:
        lookup._check_database(db, viewer)
        row = db.execute('SELECT doc,vid,job,active FROM inc_repair_orders WHERE scope=? AND id=?',
                         (scope, key)).fetchone()
        if not row:
            raise AppError('当前来源没有这张可查看的工单。', 404)
        order = json.loads(row[0])
        if (not _belongs(order, scope, viewer) or order['owner'] != viewer.actor or order['id'] != key
                or order['vid'] != row[1] or order['job'] != row[2] or order['baseline']['id'] != row[1]):
            denied()
        if job_id and job_id != order['job']:
            return None  # An older Desk round must never inherit the current order's answers.
        doc = _finding(app, db, scope, viewer, order['vid'])
        eligible = order['assignee'] in app.repairs._access(db, scope)
        state = order['state']
        if state not in STAGES:
            raise AppError('工单状态不可核实，请查看原始工单。', 409)
        revision = order['rev']
        active = state not in repairs.ENDED
        now = int(time.time())
        if not outcomes._valid_context(order, scope, viewer) or row[3] != (1 if active else None):
            denied()
        outcomes._order(order, scope, now)
        # The built-in historical exercise has a private receipt event, not a shared Desk task.
        archived = order.get('synthetic_history') is True
        if archived:
            if scope != DEMO_SOURCE or state != 'closed' or order['job'] != key or job_id:
                denied()
            job = None
        else:
            job = repair_desk.read(app.desk, db, scope, order)
            status = db.execute('SELECT status FROM desk.jobs WHERE id=? AND scope=? AND owner=? AND run=?',
                                (order['job'], scope_key(scope), viewer.actor, key)).fetchone()
            if (not status or job['id'] != order['job'] or job['owner'] != viewer.actor or job['run'] != key
                    or not _belongs(job, scope, viewer) or job['status'] != status[0] or job['due'] != order['due']
                    or job['assignee'] != order['assignee'] or job['trial'] is not (scope == DEMO_SOURCE)):
                raise AppError('工单与本轮协作任务不一致，请核对分派记录。', 409)
        stale = order['stale'] or (active and app.repairs._changed(order, doc))
        proof = order['verification']
        performed = order['performed']
        if job and job['status'] == 'cancelled' and state != 'closed':
            state = 'cancelled'
        elif job and job['status'] == 'submitted':
            if (job['writer'] != order['assignee'] or not job['opinion'].strip()
                    or not 0 < job['performed'] <= job['ended'] <= now
                    or (state != 'assigned' and (job['opinion'], job['performed']) !=
                        (order['receipt'], order['performed']))):
                raise AppError('本轮回执与工单不一致，请核对办理人和完成时间。', 409)
            performed = job['performed']
            if state == 'assigned':
                state = 'submitted'
                revision += 1
        elif job and (state != 'assigned' or job['status'] != 'working'):
            raise AppError('本轮任务已变化，请核对工单。', 409)
        created = job['created'] if job else order['created']
        conflict = bool(performed and performed < created)
        if proof:
            latest = next(e for e in reversed(order['history']) if e['action'] == 'verify')
            actual = verify(order['baseline'], performed, proof['evidence'], latest['at'])
            if (latest['round'] != order['round'] or latest['job'] != order['job']
                    or latest['verification'] != proof or proof != actual):
                raise AppError('复测记录与本轮依据不一致，请在工单中重新核实。', 409)
        if follow_id and state != 'closed':
            raise AppError('缺少对应的人工关闭记录。', 409)
        follow = brief.observation(db, scope, viewer, order, doc, follow_id, now) if state == 'closed' else None

    owner = f"第 {order['round']} 轮经办人是 {order['assignee']}，发起人是 {order['owner']}。"
    counter = '已分派任务，但分派记录不能证明完成整改。'
    gaps = ['回执中的处置完成时间早于本轮任务创建时间，请核对原始记录。'] if conflict else []
    if state in repairs.ENDED:
        reason = '工单' + STAGES[state] + '，无需再次关闭。'
        step = '核对历史记录和关联漏洞的当前状态。'
        counter = '历史工单的结束状态不能证明当前风险已经消除。'
        if conflict:
            reason += gaps[0]
    else:
        if stale:
            gaps.append('原报告依据已变化，旧复测不能用于关闭。')
        if not eligible:
            gaps.append('经办人当前不具备有效办理资格。')
        if state == 'assigned':
            gaps.append('尚未收到本轮办理回执，无法进行复测。')
        elif state == 'submitted':
            gaps.append('已收到本轮办理回执，尚无通过的独立复测报告。')
            counter = '回执只说明已申报处置，不能替代独立复测。'
        elif state in ('failed', 'inconclusive'):
            gaps.extend(proof['gaps'])
            counter = ('复测仍报告受影响，与修复完成的判断相反。' if state == 'failed' else
                       '已收到回执，但复测存在缺项或冲突，尚不能认定修复。')
        elif state == 'verified':
            counter = '本轮复测通过，仍需发起人核对适用范围和关闭说明。'
        if revision >= repairs.MAX_STEPS and state != 'verified':
            gaps.append('操作记录已达上限，无法继续复测。')
        reason = ('暂不能关闭。' + ' '.join(gaps) if gaps else
                  '本轮复测已通过，未发现阻断项。发起人可人工复核并填写关闭说明。')
        if stale or revision >= repairs.MAX_STEPS and state != 'verified':
            step = '由发起人核对最新报告，评估撤销后重新发起。'
        elif conflict:
            step = '请先核对本轮任务创建、实际处置与复测的时间顺序，再由发起人复核。'
        elif not eligible:
            step = '由发起人复核成员资格及本轮分派，必要时重新分派。'
        else:
            step = dict(assigned='由经办人提交本轮回执和实际完成时间，再安排独立复测。',
                        submitted='由发起人核对同一资产、组件与版本，补充晚于处置时间的独立复测报告。',
                        failed='核对仍受影响的复测结果，评估退回重办。', inconclusive='补齐上述复测缺口后重新验证。',
                        verified='由发起人复核本轮证据并填写关闭说明。')[state]
    if conflict:
        counter = '处置时间早于任务创建，复测结果不能单独证明本轮整改有效。'
    title = lookup._plain(order['goal']) or '整改工单'
    status_label = STAGES[state]
    if state not in repairs.ENDED and (stale or not eligible):
        status_label = '依据已变化' if stale else '分派待核对'
    if conflict and active:
        status_label = '时间待核对'
    result = _Review(title, status_label, owner, reason + owner, counter,
                     gaps or ['未发现本轮硬性证据缺口，请人工核实。'], step,
                     f"第 {order['round']} 轮，工单活动与任务时间见引用。", [order, job, doc, eligible, follow])
    path = 'repairs/detail/' + key
    result.cite('R1', f"工单与分派快照 · 第 {order['round']} 轮 · {STAGES[state]}", path, order['history'][-1]['at'],
                state=state, eligible=eligible, repeat=order['round'] > 1)
    result.cite('R2', '演练历史回执' if archived else '本轮回执 · ' + TASKS[job['status']],
                path if archived else 'desk/task/' + order['job'], performed or created,
                received=bool(performed), time_conflict=conflict)
    result.cite('R3', '当前漏洞报告' + (' · 依据已变化' if stale else ''), 'vulns/detail/' + order['vid'],
                doc['row']['last_seen'], stale=bool(stale))
    result.option('assignment', '交叉核对本轮分派、办理资格与回执提交人。', 'R1', 'R2')
    result.option('baseline', '对照分派时和当前报告的资产、组件及版本依据。', 'R1', 'R3')
    if proof:
        result.cite('R4', '复测 · ' + STAGES[proof['state']], path, proof['evidence']['observed_at'],
                    verified=proof['state'] == 'verified', affected=proof['state'] == 'failed',
                    checks={c['label']: c['ok'] for c in actual['checks']})
        result.option('retest', '复核复测的时间顺序、报告可追溯性与实际部署版本。', 'R2', 'R3', 'R4')
    result.brief = brief.build(result, order, state, STAGES[state], stale, eligible, created, performed, follow)
    if follow:
        data = result.brief
        result.step = data['next_step']
        result.summary += data['risk']['text']
        result.gaps = gaps + ([data['clue']['text']] if data['abstained'] else ['复发成因需独立依据，不能仅凭版本判断。'])
    return result


def _recurrence(app, scope, viewer, key):
    with app.storage.connect() as db:
        lookup._check_database(db, viewer)
        row = db.execute('SELECT order_id,doc FROM inc_recurrences WHERE scope=? AND id=?', (scope, key)).fetchone()
        if not row or not outcomes._valid_context(json.loads(row[1]), scope, viewer) or not lookup._id(row[0]):
            raise AppError('当前来源没有这条可查看的复发记录。', 404)
    result = _repair(app, scope, viewer, row[0], follow_id=key)
    result.title = '复发复核 · ' + result.title
    result.status = brief.OBSERVATIONS[result.brief['observation']]
    result.summary = result.brief['risk']['text'] + result.brief['clue']['text']
    return result


def _vuln(app, scope, viewer, key, intent):
    with app.storage.connect() as db:
        lookup._check_database(db, viewer)
        doc = _finding(app, db, scope, viewer, key)
        order_id = repairs.active_order(db, scope, key)
        if not order_id:
            closed, _ = recurrence._orders(db, scope, viewer.actor, key)
            order_id = closed[key]['id'] if key in closed else None
    item = app.vulns.items(scope, [doc['row']])[0]
    risk = item['risk']
    facts = vuln_advisor._facts(item, risk, item['intel'], item['links'])
    status = vuln_store.STATUSES[item['status']]
    owner = '漏洞责任人 · ' + (lookup._plain(item['owner']) or '未指定')
    summary = status + '。' + ' '.join(risk['reasons'][:3])
    step = vuln_advisor.local_review(item, risk, item['intel'], item['links'])['plan']['action']
    counter = '报告尚未确认本资产受影响。' if not item['confirmed'] else (
        '资产身份存在冲突，关联结果不可作为影响依据。' if facts.get('links', {}).get('conflict')
        else '没有独立复测结论时，报告中的修复版本或关联告警均不能证明实际整改结果。')
    gaps = risk['gaps'] or ['仍需独立核对报告适用范围。']
    result = _Review(item['title'] or item['cve'], status, owner, summary, counter, gaps, step,
                     '报告最近观测时间见 V1，历史记录可在漏洞详情核对。', [item, order_id])
    path = 'vulns/detail/' + key
    result.cite('V1', '原报告 · ' + (lookup._plain(item['cve']) or '无编号'), path, item['last_seen'],
                **facts['report'], **facts['status'])
    result.cite('V2', '本地风险评估 · ' + risk['priority'], path, **facts['asset'], **facts['risk'])
    result.cite('V3', '修复版本' + ('有一致依据' if facts['fix']['corroborated'] else '待核实'), path, **facts['fix'])
    result.option('identity', '对照资产稳定标识、组件和报告影响范围。', 'V1', 'V2')
    result.option('fix', '核对修复版本依据与独立验收记录。', 'V1', 'V3')
    if order_id:
        order = _repair(app, scope, viewer, order_id)
        if order.binding[2] != doc or order.binding[0]['vid'] != key:
            raise AppError('关联工单或报告依据已变化，请重新核对。', 409)
        result.binding.append(order.binding)
        result.brief = order.brief
        result.refs.extend(order.refs)
        result.evidence.extend(order.evidence)
        result.options.extend(order.options)
        result.cite('V4', '关联整改工单 · ' + order.status, 'repairs/detail/' + order_id,
                    active=order.binding[0]['state'] not in repairs.ENDED)
        result.option('order', '对照原始报告和工单本轮验收依据。', 'V1', 'V4')
        result.step = order.step
        result.owner += '。' + order.owner
        if intent in ('close', 'compare', 'cause', 'draft'):
            result.summary, result.gaps, result.counter = order.summary, order.gaps, order.counter
    elif intent == 'close':
        result.summary = '当前漏洞没有关联的未结工单。' + summary
    return result


def _inbox(app, scope, viewer, key):
    board = app.tasks()
    if board['actor'] != viewer.actor or board['scope'] != scope:
        denied()
    item = next((i for i in board['items'] if i['id'] == key), None)
    if not item:
        raise AppError('此待办已结束、不可见或已移出当前队列，请刷新统一待办。', 404)
    if item['kind'] in ('repair', 'recurrence'):
        handler = _repair if item['kind'] == 'repair' else _recurrence
        order = handler(app, scope, viewer, item['source_id'])
        order.title = item['title']
        order.binding.append(item)
        order.cite('T1', '统一待办 · ' + item['status'], 'inbox/item/' + key, item['updated'],
                   overdue='overdue' in item['filters'])
        return order
    owner = f"经办人 · {item['assignee'] or '待确认'}，负责人 · {item['owner']}。"
    flags = item['filters']
    counter = '待办状态仅说明办理进度，不能证明风险已经解除。'
    gaps = [item['reason']]
    if not item['assignee']:
        gaps.append('未明确单一经办人，请核对分派或会签名单。')
    result = _Review(item['title'], item['status'], owner, item['summary'] + '。' + item['reason'] + owner,
                     counter, gaps, item['action'], '最近更新与截止时间见待办引用。', item)
    result.cite('T1', '待办 · ' + item['status'], 'inbox/item/' + key, item['updated'],
                review='review' in flags, evidence='evidence' in flags, assigned=bool(item['assignee']))
    result.cite('T2', '办理期限' if item['due'] else '未指定截止时间', item['path'], item['due'],
                overdue='overdue' in flags, mine='mine' in flags)
    result.option('routing', '核对当前分派和办理要求。', 'T1')
    result.option('deadline', '复核待办时限和未满足的办理条件。', 'T1', 'T2')
    return result


def _desk(app, scope, viewer, key):
    board = app.desk.dashboard(scope)
    job = next((j for j in board['jobs'] if j['id'] == key), None)
    if not job:
        raise AppError('当前任务已不可见，请刷新协作中心。', 404)
    lookup._verify_tasks(app.desk, scope, viewer, dict(items=[dict(id=key, kind='desk')]))
    if job.get('repair') and job['owner'] == viewer.actor:
        order = _repair(app, scope, viewer, job['run'], job_id=key)
        if order:
            return order
    state = job['status']
    path = 'desk/task/' + key
    handler = job['assignee']
    if state == 'review':
        handler = '、'.join(name for name in job['reviewers'] if name not in job['votes'])
    owner = f"经办人 · {handler or '待确认'}，发起人 · {job['owner']}。"
    summary = f"第 {job['round']} 轮，{TASKS[state]}。{owner}"
    if job.get('repair'):
        summary += '当前仅可核对这轮回执，无法从协作任务判断原工单是否可关闭。'
    step = dict(working='核对本轮任务要求和回执依据。', queued='核对领取范围与任务时限。',
                review='核对审批依据和剩余票数。', returned='核对退回原因及需要补充的证据。',
                overdue='请发起人复核截止时间和分派。').get(state, '核对任务历史和最终处理记录。')
    result = _Review(job['label'], TASKS[state], owner, summary, '任务状态无法代替独立验收。',
                     ['仅限当前可见的任务摘要，原业务结论需由发起人核实。'], step,
                     '最近更新与截止时间见任务引用。', job)
    result.cite('D1', '本轮办理记录', path, job['updated'], state=state, assigned=bool(handler))
    result.cite('D2', '任务截止时间', path, job['due'], overdue=job['due'] <= time.time())
    result.option('receipt', '核对本轮分派、办理进度和提交依据。', 'D1')
    result.option('time', '确认办理时限与本轮任务状态是否一致。', 'D1', 'D2')
    return result


def _choices(app, scope, viewer, kind, q):
    if kind == 'inbox':
        board = app.tasks()
        if board['actor'] != viewer.actor or board['scope'] != scope:
            denied()
        matches = [dict(id=i['id'], kind=kind, title=i['title'], subtitle=i['summary']) for i in board['items']
                   if q in lookup._fold(' '.join(i[k] for k in ('id', 'title', 'summary', 'source_id', 'assignee')))]
        return dict(items=matches[:50], truncated=board['truncated'] or len(matches) > 50, gaps=board['gaps'])
    # Use the same bounded metadata projections and Desk visibility rules as global search.
    results = lookup._Results(q)
    with app.desk.connect() as db:
        lookup._check_database(db, viewer)
        if kind == 'recurrence':
            return brief.choices(db, scope, viewer, q)
        if kind == 'desk':
            for job in lookup._tasks(app.desk, db, scope, viewer, results):
                results.add(kind, job['id'], job['label'])
        else:
            query = lookup._projection(kind, hasattr(db, 'tenant'))
            for index, (_, key, raw, _) in enumerate(db.execute(query, (scope, lookup._SCAN + 1))):
                if index >= lookup._SCAN:
                    results.truncated = True
                    break
                if not lookup._id(key) or not raw:
                    continue
                row = dict(zip(lookup._FIELDS[kind], json.loads(raw)))
                if not _belongs(row, scope, viewer):
                    continue
                if kind == 'repair' and row['id'] == key and row['owner'] == viewer.actor:
                    results.add(kind, key, row['goal'], [row['baseline.cve'], row['baseline.component']])
                elif kind == 'incident':
                    results.add(kind, key, row['assessment.title'], row['assessment.assets'])
                elif kind == 'vuln' and lookup._asset_doc(kind, key, row, scope):
                    results.add(kind, key, row['row.title'], [row['row.cve'], row['row.component'], row['row.asset_name']])
    result = dict(items=[r[-1] for r in results.best], truncated=results.truncated, gaps=results.gaps)
    if kind == 'desk':
        lookup._verify_tasks(app.desk, scope, viewer, result)
    return result


class ContextAI:
    def __init__(self, app):
        self.app = app

    def _viewer(self, scope, model=False):
        app = self.app
        viewer = hub._viewer(app, scope)
        if (not viewer.investigate or app.repairs.desk is not app.desk
                or app.models.store is not app.storage or app.adviser.app is not app):
            denied()
        if model:
            app.vulns.check(scope, 'investigate', 'model')
            if scope in (DEMO_SOURCE, OFFLINE):
                raise AppError('演练或未连接平台仅支持本地核查。', 403)
            app.adviser._guard()
        return viewer

    def _profiles(self, scope, viewer):
        app = self.app
        if scope == DEMO_SOURCE:
            return [], '合成演练仅运行本地规则。'
        if scope == OFFLINE or app.sources.offline():
            return [], '离线或未连接平台，仅运行本地规则。'
        if not app.watch.allowed() or (app.desk.team and not app.desk.team.identity.permits(viewer.actor, 'model')):
            return [], '当前账号没有模型调用权限。'
        profiles = [dict(id=k, name=m['name'], model=m['model']) for k, m in app.models.public().items()
                    if m['enabled'] and m['permitted']]
        return profiles, '' if profiles else '暂无获准模型，可在模型设置中检查连接与授权。'

    def _review(self, scope, viewer, body):
        kind, key = body['kind'], incidents.checked_key(body.get('id'))
        question = string(body.get('question'), 300)
        intent = _intent(question, kind, key)
        target = question_target(question)
        if target and kind != 'incident':
            raise AppError('请通过授权对象选择器切换记录，不能从问题中的地址推断对象。')
        if kind == 'incident':
            review = _incident(self.app, scope, viewer, key, intent, target)
        elif kind == 'vuln':
            review = _vuln(self.app, scope, viewer, key, intent)
        else:
            handler = dict(repair=_repair, desk=_desk, inbox=_inbox, recurrence=_recurrence)[kind]
            review = handler(self.app, scope, viewer, key)
        basis = fingerprint([viewer, scope, kind, key, review.binding, review.refs, review.evidence,
                             review.brief, review.options])
        if body.get('basis', basis) != basis:
            raise AppError('授权对象或依据已变化，请重新选择并核对。', 409)
        return review, intent, basis

    def _prepare(self, scope, viewer, body, review, intent, basis):
        if body.get('basis') != basis:
            raise AppError('请先获取当前对象的本地核查结果。', 409)
        model, secret = self.app.models.resolve(string(body.get('profile'), 32))
        params = {model['token_field']: min(model['max_tokens'] or 256, 256)}
        if model['temperature'] is not None:
            params['temperature'] = model['temperature']
        packet = dict(kind=body['kind'], intent=intent, evidence=review.evidence, options=review.options)
        binding = fingerprint([scope, viewer, basis, body['question']])
        data = self.app.adviser._sign(dict(
            binding=binding, role='context-ai', masked=True, endpoint=model['url'], model=model['model'],
            model_id=model['id'], model_rev=model['rev'], timeout=model['timeout'], retries=0,
            instructions=PROMPT, packet=packet, parameters=params))
        return data, model, secret

    def _send(self, scope, viewer, body, data, model, secret):
        app = self.app
        app.adviser._consume(data, body.get('approval'), secret)
        payload = dict(model=data['model'], stream=False, **data['parameters'], messages=[
            dict(role='system', content=data['instructions']),
            dict(role='user', content=json.dumps(data['packet'], ensure_ascii=False))])
        headers = {'Authorization': 'Bearer ' + secret} if secret else {}
        seq = app.models.reserve(model, data['role'])
        started = time.monotonic()
        reply, ok = None, False
        try:
            # Consent was checked against the freshly built packet. Check again
            # after the separate quota transaction, immediately before sending.
            self._review(scope, viewer, body)
            if self._viewer(scope, True) != viewer or app.models.resolve(model['id']) != (model, secret):
                raise AppError('账号或模型设置已变化，请重新预览。', 409)
            try:
                reply = request_json(data['endpoint'] + '/chat/completions', payload, headers, timeout=data['timeout'])
                selected = vuln_advisor._select(reply, data['packet'])
            except (AppError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OSError, HTTPException):
                # Even a terminated request must not leave obsolete local advice on screen.
                self._review(scope, viewer, body)
                if self._viewer(scope, True) != viewer:
                    denied()
                raise AppError('模型连接失败或返回的选项与引用不符，已保留本地核查。', 502) from None
            # A reassignment or evidence update during the request invalidates even a well-formed reply.
            self._review(scope, viewer, body)
            if self._viewer(scope, True) != viewer or app.models.resolve(model['id']) != (model, secret):
                raise AppError('账号或模型设置已变化，本次结果未采用。', 409)
            ok = True
            return dict(suggestion=selected, model=model['model'], references_valid=True)
        finally:
            app.models.finish(seq, ok, int(1000 * (time.monotonic() - started)), reply)

    def dispatch(self, action, body):
        if action not in ('list', 'ask', 'preview', 'ai'):
            raise AppError('未知调查助手操作。', 404)
        model = action in ('preview', 'ai')
        fields = {'scope', 'kind', 'q'} if action == 'list' else {'scope', 'kind', 'id', 'question', 'basis'}
        if model:
            fields.add('profile')
        if action == 'ai':
            fields.add('approval')
        if (not isinstance(body, dict) or set(body) - fields or not isinstance(body.get('kind'), str)
                or body['kind'] not in KINDS):
            raise AppError('请选择一种授权对象，仅提交当前操作需要的字段。')
        app = self.app
        scope = app.intel.check_scope(body)
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对当前工作区的数据来源。', 409)
        storage, desk, team = app.storage, app.desk, app.desk.team
        viewer = self._viewer(scope, model)
        try:
            if action == 'list':
                q = lookup._fold(string(body.get('q', ''), 120, empty=True))
                result = _choices(app, scope, viewer, body['kind'], q)
            else:
                review, intent, basis = self._review(scope, viewer, body)
                if action == 'ask':
                    profiles, notice = self._profiles(scope, viewer)
                    can_copy = not team or team.identity.permits(viewer.actor, 'export')
                    result = dict(review.result(intent), can_copy=can_copy, id=body['id'], kind=body['kind'], basis=basis,
                                  profiles=profiles, notice=notice)
                else:
                    data, profile, secret = self._prepare(scope, viewer, body, review, intent, basis)
                    if action == 'preview':
                        result = app.adviser._issue(data, secret)
                    else:
                        result = self._send(scope, viewer, body, data, profile, secret)
            if (storage is not app.storage or desk is not app.desk or team is not desk.team
                    or self._viewer(scope, model) != viewer):
                denied()
            return result if model else dict(result, scope=scope, actor=viewer.actor)
        except AppError:
            raise
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
            raise AppError('当前对象的依据不完整，请回到原记录核对。', 409) from None
