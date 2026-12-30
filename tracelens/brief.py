"""Cited, local comparisons for ContextAI. Only fixed categories enter model options."""
import json

from . import inbox, journey, lookup, outcomes, recurrence, repair_verify, repairs
from .tdp import AppError
from .triage import fingerprint

OBSERVATIONS = dict(suspected='疑似复发', confirmed='已确认复发', dismissed='已排除本次复发',
                    clear='观测明确不受影响', historical='历史观测', inconclusive='观测依据不足', stale='依据已变化')
_FIELDS = (('asset_id', '稳定资产标识'), ('ip', 'IP 地址'), ('node', '采集节点'),
           ('cve', '漏洞编号'), ('component', '组件'), ('version', '部署版本'), ('source', '报告来源'))
_RESULT = dict(clear='明确不受影响', affected='仍受影响', unknown='无明确结论')


def choices(db, scope, viewer, q):
    fields = 'id scope tenant owner cve component state'
    projection = inbox._project('r', fields, hasattr(db, 'tenant'))
    sql = f'SELECT r.id,{projection} FROM inc_recurrences r WHERE r.scope=? ORDER BY stamp DESC,rowid DESC LIMIT ?'
    items = []
    for index, (key, raw) in enumerate(db.execute(sql, (scope, lookup._SCAN + 1))):
        if index == lookup._SCAN or len(items) == 50:
            return dict(items=items, truncated=True, gaps=['请按复发编号或组件细化搜索。'])
        if not lookup._id(key) or not raw:
            continue
        row = dict(zip(fields.split(), json.loads(raw)))
        if (row['id'] != key or row['scope'] not in (None, scope) or row['tenant'] not in (None, viewer.tenant)
                or row['owner'] != viewer.actor or row['state'] not in OBSERVATIONS):
            continue
        title = ' · '.join(filter(None, (lookup._plain(row['cve']), lookup._plain(row['component']))))
        subtitle = '#' + key[:8] + ' · ' + OBSERVATIONS[row['state']]
        if q in lookup._fold(' '.join((title, subtitle, key))):
            items.append(dict(kind='recurrence', id=key, title=title or '复发观测', subtitle=subtitle))
    return dict(items=items, truncated=False, gaps=[])


def observation(db, scope, viewer, order, doc, key, now):
    """Bind one observation to this exact closure. Never silently replace a selected older observation."""
    sql = '''SELECT r.id,r.vid,r.stamp,r.doc,a.doc FROM inc_recurrences r
             LEFT JOIN inc_outcomes a ON a.scope=r.scope AND a.id=r.id
             WHERE r.scope=? AND r.order_id=?'''
    args = (scope, order['id'])
    latest = db.execute(sql + ' ORDER BY r.stamp DESC,r.rowid DESC LIMIT 1', args).fetchone()
    row = db.execute(sql + ' AND r.id=?', (*args, key)).fetchone() if key else latest
    if not row:
        if key:
            raise AppError('原复发记录已变化，请重新选择。', 409)
        return None
    rid, vid, stamp, raw, attribution = row
    item = json.loads(raw)
    if (not lookup._id(rid) or not outcomes._valid_context(item, scope, viewer)
            or (item['id'], item['vid'], item['order_id'], item['observed']) != (rid, vid, order['id'], stamp)
            or order['vid'] != vid or item['baseline_version'] != order['baseline']['version']
            or item['fixed_version'] != order['baseline']['fixed_version']):
        raise AppError('复发记录与关闭工单不一致，请核对来源。', 409)
    outcomes._observation(item, order, fingerprint(order), now)
    history = outcomes._attribution(json.loads(attribution) if attribution else None, item, viewer, scope, now)
    later = db.execute('''SELECT id FROM inc_repair_orders WHERE scope=? AND vid=? AND rowid>(
        SELECT rowid FROM inc_repair_orders WHERE scope=? AND id=?) ORDER BY rowid DESC LIMIT 1''',
                       (scope, vid, scope, order['id'])).fetchone()
    current = latest and rid == latest[0] and not later
    state = item['state']
    if state in ('suspected', 'confirmed', 'dismissed', 'clear'):
        if state == 'suspected':
            source = doc['input']
            current = (current and not recurrence._stale(item, order, doc, set(), now)
                       and item['observed'] == source['last_seen']
                       and all(item[k] == source[k] for k, _ in _FIELDS) and item['evidence'] == source['evidence'])
        else:
            current = current and journey._follow(item, order, doc, now) == state
        if not current:
            state = 'stale'
    return dict(item=item, state=state, attribution=history, latest=latest[0] if latest else None,
                later=later[0] if later else None)


def _claim(text, *refs):
    return dict(text=text, refs=list(refs))


def _row(field, label, before, after, status, refs):
    return dict(field=field, label=label, before=before, after=after, status=status, refs=refs)


def _value(value):
    return lookup._plain(value) or ('见原记录' if value else '未提供')


def _compare(left, right, refs):
    rows = []
    for key, label in _FIELDS:
        a, b = left.get(key), right.get(key)
        if not repair_verify._present(a) or not repair_verify._present(b):
            status = '未核对' if key in ('ip', 'node') and not b else '缺项'
        elif a == b:
            status = '一致'
        else:
            status = '不同' if key in ('version', 'source') else '冲突'
        rows.append(_row(key, label, _value(a), _value(b), status, refs))
    return rows


def _comparison(base, proof, created, performed):
    report = proof['evidence'] if proof else {}
    refs = ['R1', 'R4'] if proof else ['R1', 'R2']
    rows = _compare(base, report, refs)
    checks = {c['label']: c['ok'] for c in proof['checks']} if proof else {}
    fixed = '待核对'
    if proof:
        fixed = ('依据不足' if not checks['修复依据'] else '匹配' if checks['版本比对'] else '未匹配')
    rows.insert(6, _row('fixed_version', '修复目标 / 实际', _value(base['fixed_version']),
                        _value(report.get('version')), fixed, refs))
    numbered = repair_verify._present(report.get('reference'))
    rows.append(_row('reference', '报告编号', '分派快照', '已登记' if numbered else '未提供',
                     '可查' if numbered else '缺项', refs))
    rows.append(_row('observed_at', '最近记录 / 复测', base['last_seen'], report.get('observed_at', 0),
                     '顺序有效' if checks.get('原报告时间') else '待核对', refs))
    rows.append(_row('created', '任务创建 / 处置', created, performed,
                     '待核对' if not performed else '顺序有效' if created <= performed else '冲突', ['R1', 'R2']))
    rows.append(_row('performed', '处置完成 / 复测', performed, report.get('observed_at', 0),
                     '顺序有效' if checks.get('复测时间') else '待核对', list(dict.fromkeys(['R2', *refs]))))
    rows.append(_row('result', '报告结论', '确认受影响', _RESULT[report['result']] if proof else '未复测',
                     '待核对' if not proof or proof['state'] == 'inconclusive' else
                     '仍受影响' if proof['state'] == 'failed' else '有变化', refs))
    return rows


def _follow(review, data, follow, order):
    item, state = follow['item'], follow['state']
    path = 'recurrences/detail/' + item['id']
    decided = item['state'] in ('confirmed', 'dismissed')
    current = state in ('suspected', 'confirmed', 'dismissed', 'clear')
    report = order['verification']['evidence']
    refs = ['R1', 'R4', 'F1']
    rows = _compare(report, item, refs)
    rows.append(_row('observed_at', '关闭 / 观测', item['closed'], item['observed'],
                     '关闭后' if current else '待核对', refs))
    observed = ('明确不受影响' if state == 'clear' else '报告受影响') if current else '无法核实'
    rows.append(_row('result', '报告结论', _RESULT[report['result']], observed,
                     '待核对' if not current else '一致' if state == 'clear' else '有变化', refs))
    data['followup'] = rows
    data['observation'] = state
    review.cite('F1', '后续观测 · ' + OBSERVATIONS[state], path, item['observed'],
                classification=state, version_changed=report['version'] != item['version'],
                original_version=item['version'] == order['baseline']['version'])
    human = '历史工单已人工关闭。'
    human_refs = ['R1']
    if decided:
        review.cite('F2', '人工复核 · ' + OBSERVATIONS[item['state']], path, item['history'][-1]['at'],
                    confirmed=item['state'] == 'confirmed')
        human += '该次观测' + OBSERVATIONS[item['state']] + '。'
        human_refs.append('F2')
        refs = [*refs, 'F2']
    elif state == 'suspected':
        human += '本次疑似复发等待人工确认或排除。'
        human_refs.append('F1')
    if follow['attribution']:
        entry = follow['attribution'][-1]
        review.cite('F3', '治理成效 · 人工归因 · ' + outcomes.CAUSES[entry['cause']], 'outcomes', entry['at'],
                    attributed=entry['cause'] != 'unknown')
        human += '人工归因登记为「' + outcomes.CAUSES[entry['cause']] + '」。'
        human_refs.append('F3')
    data['human'] = _claim(human, *human_refs)
    data['abstained'] = not current
    if not current:
        risk = '无法判断是否复发，不能沿用历史结论。'
        clue = dict(stale='依据或后续工单已变化，请核对最新观测。',
                    historical='观测不晚于关闭时间，请补充关闭后的报告。',
                    inconclusive='观测身份、来源、时间或结论不足，请核对报告原件。')[state]
        step = '请补充同一资产、组件、漏洞的同源报告，注明关闭后的观测时间、版本与明确结论。'
    elif state in ('dismissed', 'clear'):
        risk = '本次已人工排除复发，仍需跟踪后续风险。' if state == 'dismissed' else '仅本次观测明确不受影响，仍需跟踪。'
        clue = '没有足够依据归因于版本回退或部署变化。'
        step = '请复查观测覆盖范围，保留追踪记录。'
    else:
        risk = '本次已人工确认复发，需跟踪整改。' if state == 'confirmed' else '关闭后再次报告受影响，疑似复发。'
        if item['version'] == order['baseline']['version']:
            clue = '观测版本与原报告相同，与关闭复测版本不同。请查版本回退或旧镜像再次部署的记录。'
        elif item['version'] == report['version']:
            clue = '观测版本与关闭复测版本相同，结论不同。请查实例覆盖、配置差异和检测条件。'
        else:
            clue = '观测版本与原报告、关闭复测均不同。请核对期间发布记录与新版本适用范围。'
        clue += '仅凭版本对照无法确定根因。'
        step = '请核对部署清单、变更记录和复测覆盖，' + ('补充或复核归因依据。' if decided else '由负责人判断是否复发。')
    data['risk'] = _claim(risk, *refs)
    data['evidence'] = _claim('关闭复测可追溯。' + ('后续观测可核对。' if current else OBSERVATIONS[state] + '。'), *refs)
    data['clue'] = _claim(clue, *refs)
    data['draft'] = _claim(risk + clue + step, *refs)
    data['next_step'] = step
    review.option('follow', '对照人工关闭时间、复测版本与后续观测，核对部署范围和变更记录。', *refs)


def build(review, order, state, stage, stale, eligible, created, performed, follow):
    """Keep procedural progress, risk, proof quality and recorded human decisions independent."""
    proof = order['verification']
    refs = ['R1', 'R2', 'R3'] + (['R4'] if proof else [])
    risk = dict(assigned='整改结果尚未核实。', submitted='已收到回执，风险尚未排除。',
                inconclusive='无法判断整改效果，风险尚未排除。', failed='复测仍显示受影响。',
                verified='本轮复测报告明确不受影响，仍待人工复核。',
                cancelled='撤销不能证明风险消除。', closed='仅有历史关闭记录，当前风险待核实。')[state]
    evidence = dict(assigned='缺本轮回执', submitted='缺独立复测', inconclusive='复测缺项或冲突',
                    failed='复测可追溯，结论未通过', verified='复测比对通过', closed='关闭时复测通过',
                    cancelled='工单已撤销，依据不再适用')[state]
    human = '尚未登记人工关闭。'
    if state == 'closed':
        human = '已登记人工关闭，仅适用于该轮。'
    elif state == 'cancelled':
        human = '工单已撤销。'
    elif stale:
        risk, evidence = '原报告已变化，无法沿用本轮结论。', '原报告依据已变化'
    if not eligible and state not in repairs.ENDED:
        human += '经办资格需重新核对。'
    conflict = bool(performed and performed < created)
    if conflict:
        risk = '处置完成时间早于本轮任务创建时间，无法判断本轮整改效果。'
        evidence = '回执时间冲突，请核对原始记录'
    blocked = conflict or stale or state in ('assigned', 'submitted', 'inconclusive', 'cancelled') or (
        state not in repairs.ENDED and not eligible)
    clue = '缺少与本单关闭复测对应的后续观测，无法判断是否复发或确定原因。'
    if conflict or stale or not eligible and state not in repairs.ENDED:
        text = ' '.join(review.gaps) + review.step
    elif state == 'inconclusive':
        text = risk + '请按以下缺口补证。' + ' '.join(proof['gaps']) + '补齐后请提供新复测报告。'
    elif state in ('failed', 'verified'):
        text = '本轮复测与分派快照的资产标识、漏洞编号和组件一致，复测晚于处置完成。'
        if state == 'verified':
            text += '部署版本与有依据的修复版本一致。'
        text += risk + review.step
    elif state == 'submitted':
        text = risk + '请补充同一资产、组件和漏洞的独立复测，注明报告来源和编号、实际部署版本、晚于处置的观测时间及明确结论。'
    else:
        text = risk + review.step
    data = dict(stage=_claim(f"第 {order['round']} 轮 · " + stage, 'R1', 'R2'),
                risk=_claim(risk, *refs), evidence=_claim(evidence, *refs), human=_claim(human, 'R1'),
                clue=_claim(clue, 'R1'), draft=_claim(text, *refs), abstained=blocked,
                comparison=_comparison(order['baseline'], proof, created, performed), followup=[], next_step=review.step)
    if follow:
        _follow(review, data, follow, order)
        if conflict:
            data['abstained'] = True
            data['evidence'] = _claim(evidence, 'R1', 'R2')
            data['risk'] = _claim(risk, *refs)
            data['next_step'] = '请复核任务创建时间、处置记录与复测原件。'
            data['draft'] = _claim(risk + data['next_step'], *refs)
    data['draft']['title'] = '补证请求草稿' if data['abstained'] and state != 'cancelled' else '复核意见草稿'
    if not follow and blocked:
        review.option('supplement', '核对当前阻断项，先补齐适用依据和本轮凭证，暂不作通过判断。', *refs)
    return data
