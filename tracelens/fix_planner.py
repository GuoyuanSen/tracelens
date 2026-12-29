"""Read-only planning for an offline rehearsal of existing, scoped findings."""
from collections import defaultdict
import re

from .repair_verify import _present, _stable
from .stixio import fingerprint
from .tdp import AppError
from .vuln_advisor import CLOSED, _facts, _has_record, _reported_fix, local_review
from .vuln_links import canonical_asset_id
from .vuln_store import _text


def validate_template(template):
    # Keep free text separate from the generated instructions and decision rules.
    size = template.get('batch_size') if isinstance(template, dict) else None
    if type(size) is not int or not 1 <= size <= 10:
        raise AppError('模拟批次大小须为 1–10 之间的整数。')
    result = dict(batch_size=size)
    for key, label in (('name', '模板名称'), ('precheck', '预检要求'), ('rollback', '回退要求'),
                       ('acceptance', '验收要求')):
        value = _text(template.get(key), 80 if key == 'name' else 500, label, key != 'name')
        if not value:
            raise AppError('请填写' + label + '。')
        result[key] = value
    return result


def _known(value):
    return _present(value) and value.strip() not in ('待核实', '待确认', '未确认', '暂无', '不明')


def _deployed(version):
    # A reported range or moving label does not identify a deployed build.
    # Preserve vendor-specific build strings without inferring a version order.
    return (_known(version) and version.casefold() not in ('latest', '最新版')
            and not re.search(r'^[~^]|[<>≤≥*=|,，?]|(?:^|\.)[xX](?:\.|$)|\s+-\s+|及以[上下]', version))


def _draft(row, blocked):
    context = [row.get(key) or {} for key in ('risk', 'intel', 'links')]
    facts = _facts(row, *context)
    review = local_review(row, *context)
    priority = facts['risk']['priority']
    target = _reported_fix(row)
    blockers = []
    if row['id'] in blocked:
        reason = blocked[row['id']]
        blockers.append(reason if isinstance(reason, str) and reason.strip() else '存在未解除的治理限制。')
    if not facts['report']['confirmed']:
        blockers.append('原报告尚未明确确认该资产受影响。')
    asset = row.get('asset_id')
    if not _stable(asset) or not _known(canonical_asset_id(asset).partition('=')[2]):
        blockers.append('请提供独立的稳定资产标识，不能仅凭 IP 安排模拟。')
    if facts.get('links', {}).get('conflict'):
        blockers.append('报告与关联资产身份冲突，请核对资产标识、节点和 IP。')
    if facts['status']['state'] not in ('open', 'reviewing'):
        blockers.append('仅待修复或研判中的记录可纳入模拟。')
    if priority == 'pending':
        blockers.append('请先核实本地整改优先级。')
    if not _present(row.get('cve')):
        blockers.append('请补齐原报告中的漏洞编号。')
    if not _known(row.get('component')) or not _deployed(row.get('version')):
        blockers.append('请核实组件名称和当前部署的具体版本。')
    if not _known(row.get('source')) or not target:
        blockers.append('请核实报告来源，修复版本须与证据中的明确标注一致，且与当前版本不同。')
    fields = {key: row.get(key) or '' for key in ('asset_id', 'ip', 'cve', 'component', 'version')}
    return dict(vid=row['id'], rev=row['rev'], basis=row['basis'], **fields, priority=priority,
                target=target, blockers=blockers, plan=review['plan'], warnings=review['warnings'])


def _coordinate(candidates):
    """At most one finding per asset. Never settle contradictory reports by priority."""
    if len(candidates) < 2:
        return
    if any(len({row[key] for row, _ in candidates if row.get(key)}) > 1 for key in ('ip', 'node')):
        for _, item in candidates:
            item['blockers'].append('同一资产标识对应不同的 IP 或采集节点，请先核实身份。')
        return
    versions = defaultdict(set)
    for _, item in candidates:
        versions[item['component'].casefold()].add((item['version'], item['target']))
    selected = False
    for _, item in sorted(candidates, key=lambda pair: (pair[1]['priority'], pair[1]['vid'])):
        if len(versions[item['component'].casefold()]) > 1:
            item['blockers'].append('同一资产上该组件的当前版本或修复版本存在冲突，请先核对原报告。')
        elif selected:
            item['blockers'].append('同一资产已选入另一条记录，请核实变更顺序后另行安排模拟。')
        else:
            selected = True
            item['warnings'].append('本次模拟只覆盖所选记录，同一资产的其他报告仍须逐条核实。')


def _advise(row, item, size):
    plan = item['plan']
    item['eligible'] = not item['blockers']
    item['warnings'].append('离线模拟不能代替真实变更、复测或验收，不会更新漏洞或工单状态。')
    item['dependencies'] = ['待核实供应方对适用分支、运行环境和依赖版本的要求。',
                            '待核实上下游服务的兼容性、业务回归范围和恢复顺序。']
    if row.get('criticality') == 'high':
        item['dependencies'].append('待核实关键业务的可用性要求、可接受中断时长和恢复负责人。')
    if not item['eligible']:
        item['target'] = ''
        item['window_hint'] = '暂不安排模拟窗口，请先核实阻断原因并重新预览。'
        if row.get('status') not in CLOSED:
            plan.update(goal='先核实报告和治理限制，暂缓模拟。', action='逐项核对阻断原因，保留原始依据后重新评估。',
                        preparation='收集原报告、资产台账和已有处置记录。', rollback='本条未进入模拟，无需回退。',
                        verification='由责任人核对身份、组件版本、修复依据和治理状态。')
        return

    timing = '优先协调最近的可用窗口' if item['priority'] == 'P1' else '与业务方协商低峰窗口'
    item['window_hint'] = f'{timing}，先模拟 1 台，试点通过后每批最多 {size} 台，预留观察和回退时间。'
    plan.update(goal='在获批窗口内模拟核对报告中的修复方案和业务影响。',
                action=f"报告列出的修复版本为 {item['target']}。核对适用分支和兼容性后，先模拟试点，再逐批人工确认。",
                preparation='按模板预检，核对稳定资产标识、部署清单、业务基线、备份和恢复能力，确认审批与窗口有效。',
                rollback='模拟健康检查失败或复测仍受影响时停止后续批次，按模板复核回退条件、恢复顺序和数据一致性。',
                verification='按模板核对模拟回执、身份、目标版本、业务健康和复测结论。超时或缺证时暂停并人工补证，避免重复派发。')
    plan['references'].append('演练模板 · 预检、回退与验收补充要求')


def build_plan(rows, blocked, template):
    """Return a deterministic preview bound to the supplied report revisions and template."""
    template = validate_template(template)
    records = {}
    by_asset = defaultdict(list)
    items = []
    for row in rows:
        if (not isinstance(row, dict) or not _has_record(row) or not _present(row.get('basis'))
                or row['id'] in records):
            raise AppError('漏洞记录重复或缺少有效修订及研判依据，请刷新后重新选择。', 409)
        records[row['id']] = row
        item = _draft(row, blocked)
        items.append(item)
        if not item['blockers']:
            by_asset[canonical_asset_id(item['asset_id'])].append((row, item))
    for candidates in by_asset.values():
        _coordinate(candidates)
    for item in items:
        _advise(records[item['vid']], item, template['batch_size'])
    items.sort(key=lambda item: (not item['eligible'], item['priority'], item['vid']))
    eligible = [item['vid'] for item in items if item['eligible']]
    plan = dict(items=items, eligible=eligible, priority=items[0]['priority'] if eligible else 'pending',
                template=template)
    plan['digest'] = fingerprint(plan)
    return plan
