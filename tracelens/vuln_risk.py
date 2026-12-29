"""Defensive metadata for reported findings. No discovery or automatic network access."""
import csv
from datetime import datetime, timezone
from decimal import Decimal
from http.client import HTTPException, HTTPSConnection
import io
import json
import re
import ssl
import time

from .tdp import AppError

_CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}', re.ASCII)
_LIMIT = 4 * 1024 * 1024
_ROWS = 10000
_DAY = 86400
# Only these hosts and paths are reachable. KEV is matched locally, without a query.
_SOURCES = {
    'kev': ('www.cisa.gov', '/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
    'epss': ('api.first.org', '/data/v1/epss?cve='),
    'nvd': ('services.nvd.nist.gov', '/rest/json/cves/2.0?cveIds='),
}
_LABELS = {'kev': 'CISA KEV', 'epss': 'FIRST EPSS', 'nvd': 'NVD'}
_REFERENCES = {
    'kev': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search=',
    'epss': 'https://api.first.org/data/v1/epss?cve=',
    'nvd': 'https://nvd.nist.gov/vuln/detail/',
}


def _check_kind(kind):
    if not isinstance(kind, str) or kind not in _SOURCES:
        raise AppError('请选择 KEV、EPSS 或 NVD。')


def _identifier(value):
    if not isinstance(value, str) or not value.isascii() or not _CVE.fullmatch(value.upper()):
        raise AppError('请检查 CVE 编号。')
    return value.upper()


def _score(value, maximum):
    if isinstance(value, str) and re.fullmatch(r'(?:[0-9]{1,2}(?:\.[0-9]+)?|\.[0-9]+)', value.strip()):
        value = float(value)
    if type(value) not in (int, float) or not 0 <= value <= maximum:
        raise AppError('请检查 EPSS（0–1）或 CVSS（0–10）分值。')
    return float(value)


def _timestamp(value, now):
    """Keep undated offline evidence undated. Source dates without a zone are UTC."""
    if value in (None, ''):
        return 0
    if isinstance(value, str):
        if re.fullmatch(r'[0-9]{1,10}', value):
            value = int(value)
        else:
            # Python 3.9 accepts only 3 or 6 fractional digits. We store whole seconds.
            value = re.sub(r'(?<=:[0-9]{2})\.[0-9]{1,9}(?=Z|[+-]|$)', '', value)
            # EPSS CSV uses +0000. Python 3.9 expects +00:00 or a naive date.
            value = re.sub(r'([+-][0-9]{2})([0-9]{2})$', r'\1:\2', value)
            moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            value = int(moment.timestamp())
    if type(value) is not int or not 0 <= value <= now + 300:
        raise AppError('情报时间无效或晚于当前时间。')
    return value


def _integer(text):
    # Bound decimal conversion on Python versions predating the interpreter limit.
    if len(text) > 20:
        raise AppError('情报中的整数超出范围。')
    return int(text)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AppError('情报字段重复。')
        result[key] = value
    return result


def _csv(kind, content):
    date = None
    if kind == 'epss' and content.startswith('#'):
        comment, _, content = content.partition('\n')
        stamp = re.search(r'(?:^|,)\s*score_date:\s*([^,\r\n]+)', comment.lstrip('#'))
        if stamp:
            date = stamp.group(1).strip()
    reader = csv.reader(io.StringIO(content, newline=''), strict=True)
    header = [key.strip().lower() for key in next(reader, [])]
    if not header or '' in header or len(set(header)) != len(header) or len(header) > 100:
        raise AppError('请检查 CSV 表头是否为空、过长或重复。')
    rows = []
    for fields in reader:
        if not fields:
            continue
        if len(fields) != len(header) or len(rows) >= _ROWS:
            raise AppError('CSV 列数不一致或超过 10000 条。')
        rows.append(dict(zip(header, fields)))
    return rows, date


def _records(kind, content, remote):
    """Only a complete official response can establish that an ID was absent."""
    if not content.startswith(('{', '[')):
        if remote:
            raise AppError('需要 JSON 响应。')
        return _csv(kind, content)
    doc = json.loads(content, object_pairs_hook=_unique, parse_int=_integer)
    root = 'data' if kind == 'epss' else 'vulnerabilities'
    if not isinstance(doc, dict) or root not in doc:
        if remote:
            raise AppError('情报响应缺少记录集合。')
        return (doc if isinstance(doc, list) else [doc]), None
    rows = doc[root]
    if not isinstance(rows, list):
        raise AppError('情报记录集合格式错误。')
    if kind == 'epss' and (doc.get('status', 'OK') != 'OK' or doc.get('status-code', 200) != 200):
        raise AppError('EPSS 数据不可用。')
    if remote:
        count = doc.get({'kev': 'count', 'epss': 'total', 'nvd': 'totalResults'}[kind])
        if type(count) is not int or count != len(rows) or (kind == 'kev' and not rows):
            raise AppError('情报响应不完整。')
    return rows, doc.get({'kev': 'dateReleased', 'epss': 'date', 'nvd': 'timestamp'}[kind])


def _cvss(row):
    """Prefer the newest available CVSS generation, then a primary assessment."""
    if str(row.get('vulnstatus', '')).lower() == 'rejected':
        return None
    metrics = row.get('metrics')
    if metrics is None:
        value = row.get('cvss', row.get('basescore'))
        return None if value in (None, '') else _score(value, 10)
    if not isinstance(metrics, dict):
        raise AppError('NVD 评分格式错误。')
    for field in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        entries = metrics.get(field, [])
        if not isinstance(entries, list):
            raise AppError('NVD 评分列表格式错误。')
        scores = []
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get('cvssData'), dict):
                raise AppError('NVD 评分项无效。')
            scores.append((entry.get('type') == 'Primary', _score(entry['cvssData'].get('baseScore'), 10)))
        if scores:
            return max(scores)[1]
    return None


def _metadata(kind, cve, updated, listed=True):
    # Per-source dates survive a cache merge where the aggregate "updated" is newer.
    return {'cve': cve, 'kev': None, 'epss': None, 'cvss': None, 'updated': updated,
            kind + '_updated': updated, kind + '_listed': listed,
            'links': [{'label': _LABELS[kind], 'url': _REFERENCES[kind] + cve}]}


def _item(kind, raw, snapshot, now, remote):
    if kind == 'nvd' and isinstance(raw, dict) and isinstance(raw.get('cve'), dict):
        raw = raw['cve']
    if not isinstance(raw, dict):
        raise AppError('需要单条情报对象。')
    row = _unique((k.lower(), v) for k, v in raw.items())
    ids = [_identifier(row[k]) for k in ('cve', 'cveid', 'id') if k in row]
    if len(set(ids)) != 1:
        raise AppError('缺少 CVE 编号或编号冲突。')
    if kind == 'kev':
        if remote and ('cveid' not in row or 'kev' in row):
            raise AppError('KEV 目录格式错误。')
        value = row.get('kev', True if 'cveid' in row else None)
        if isinstance(value, str):
            value = {'true': True, 'false': False, '1': True, '0': False}.get(value.lower())
        if type(value) is not bool:
            raise AppError('请提供 KEV 目录的 cveID 或明确的 kev 布尔值。')
        date = snapshot or row.get('updated') or row.get('dateadded')
    elif kind == 'epss':
        value = _score(row.get('epss'), 1)
        date = row.get('date') or row.get('updated') or snapshot
    else:
        if not any(k in row for k in ('id', 'metrics', 'cvss', 'basescore', 'vulnstatus')):
            raise AppError('缺少 NVD 记录或 CVSS 字段。')
        value = _cvss(row)
        date = snapshot or row.get('updated') or row.get('lastmodified')
    updated = _timestamp(date, now) if date else (now if remote else 0)
    item = _metadata(kind, ids[0], updated, value if kind == 'kev' else True)
    item['cvss' if kind == 'nvd' else kind] = value
    return item


def _parse(kind, content, selected=None):
    remote = selected is not None
    now = int(time.time())
    if not isinstance(content, str) or len(content) > _LIMIT or len(content.encode()) > _LIMIT:
        raise AppError('请提供不超过 4 MiB 的 UTF-8 情报文本。')
    rows, date = _records(kind, content.lstrip('\ufeff').strip(), remote)
    if len(rows) > _ROWS or (not rows and not remote):
        raise AppError('每批应包含 1–10000 条情报。')
    snapshot = _timestamp(date, now)
    if remote and kind == 'kev' and not snapshot:
        raise AppError('KEV 目录缺少发布日期。')
    result = {}
    for index, row in enumerate(rows, 1):
        try:
            item = _item(kind, row, snapshot, now, remote)
            key = item['cve']
            if key in result:
                raise AppError('同批 CVE 编号重复。')
            result[key] = item
        except AppError as exc:
            raise AppError('第 %d 条情报 · %s' % (index, exc)) from None
    if remote:
        if kind != 'kev' and result.keys() - set(selected):
            raise AppError('返回了未选择的编号。')
        for key in selected:
            if key not in result:
                item = _metadata(kind, key, snapshot or now, listed=False)
                if kind == 'kev':
                    item['kev'] = False
                result[key] = item
        return {key: result[key] for key in selected}
    return result


def parse_intel(kind, content):
    """Normalize a CSV/JSON extract. Unmentioned IDs stay unknown, even for KEV."""
    _check_kind(kind)
    try:
        return _parse(kind, content)
    except (ValueError, OverflowError, RecursionError, OSError, csv.Error):
        raise AppError('请检查情报文件的 UTF-8 编码、CSV / JSON 格式和日期。') from None


def _download(kind, selected):
    host, path = _SOURCES[kind]
    if kind != 'kev':
        path += ','.join(selected)
    # http.client follows no redirects and adds no ambient proxies, cookies or credentials.
    connection = HTTPSConnection(host, timeout=8, context=ssl.create_default_context())
    try:
        deadline = time.monotonic() + 12
        connection.request('GET', path, headers={'Accept': 'application/json', 'User-Agent': 'TraceLens'})
        with connection.getresponse() as reply:
            length = reply.getheader('Content-Length')
            if (reply.status != 200 or reply.headers.get_content_type() != 'application/json'
                    or reply.getheader('Content-Encoding', 'identity').lower() != 'identity'
                    or (length is not None and (not re.fullmatch(r'[0-9]{1,10}', length)
                                                or int(length) > _LIMIT))):
                raise AppError('情报响应不符合要求。')
            data = bytearray()
            while len(data) <= _LIMIT:
                block = reply.read1(min(65536, _LIMIT + 1 - len(data)))
                if time.monotonic() > deadline:
                    raise TimeoutError()
                if not block:
                    break
                data.extend(block)
            if len(data) > _LIMIT or (length is not None and len(data) != int(length)):
                raise AppError('情报响应大小异常。')
            return data.decode('utf-8')
    finally:
        connection.close()


def fetch_intel(kind, cves):
    """One read for an approved selection. The caller checks scope, membership and consent."""
    _check_kind(kind)
    if not isinstance(cves, (tuple, list)) or not 1 <= len(cves) <= 10:
        raise AppError('每次请选择 1–10 个已导入的 CVE 编号。')
    selected = tuple(cves)
    if (any(not isinstance(key, str) or not _CVE.fullmatch(key) for key in selected)
            or len(set(selected)) != len(selected)):
        raise AppError('请检查 CVE 编号格式，不可重复。')
    try:
        return _parse(kind, _download(kind, selected), selected)
    except (AppError, HTTPException, OSError, ValueError, OverflowError, RecursionError):
        raise AppError('公开情报同步失败，请检查网络、证书或数据源后重试。', 502) from None


# Local triage policy. These windows and the EPSS threshold are not provider ratings.
_VALID_DAYS = {'kev': 30, 'epss': 7, 'nvd': 30}
_LEVELS = ('unknown', 'low', 'medium', 'high', 'critical')
_NAMES = ('未知', '低危', '中危', '高危', '严重')


def _public(row, intel, now, reasons, gaps):
    """Use only matching, dated, fresh facts. A missing score must never mean zero."""
    cve = row.get('cve') or ''
    if not _CVE.fullmatch(cve):
        gaps.append('缺少标准 CVE 编号，仅按本地报告研判。')
        return {}
    if intel and intel.get('cve') != cve:
        gaps.append('情报编号与报告不符，已忽略该情报。')
        return {}
    current = {}
    for kind, days in _VALID_DAYS.items():
        label = _LABELS[kind]
        value = intel.get('cvss' if kind == 'nvd' else kind)
        listed = intel.get(kind + '_listed')
        if value is None and listed is None:
            gaps.append(label + ' 信息未知。')
            continue
        updated = intel.get(kind + '_updated', intel.get('updated'))
        if kind == 'kev' and value is True:
            label += ' 曾收录（已知被利用），'
        if type(updated) is not int or not 0 < updated <= now + 300:
            gaps.append(label + ' 更新时间未知或异常，未参与定级。')
            continue
        if now - updated > days * _DAY:
            gaps.append('%s 情报已过时（超过 %d 天），未参与定级。' % (label, days))
            continue
        if kind == 'kev':
            if type(value) is not bool or (listed is not None and listed is not value):
                gaps.append(label + ' 数据异常，未参与定级。')
                continue
            if value:
                reasons.append('KEV 已收录，公开记录显示已知被利用，不能据此确认本地受影响。')
            else:
                reasons.append('本次 KEV 目录未收录，仍需核实实际风险。')
        elif listed is False or value is None:
            gaps.append(label + (' 本次查询未收录，分值未知。' if listed is False else ' 暂无可用评分。'))
            continue
        elif type(value) not in (float, int) or not 0 <= value <= (1 if kind == 'epss' else 10):
            gaps.append(label + ' 数据异常，未参与定级。')
            continue
        elif kind == 'epss':
            percent = format(Decimal(str(value)).normalize(), '%')
            reasons.append('EPSS 预测概率 %s，%s本地加权阈值 10%%。' %
                           (percent, '达到' if value >= 0.1 else '低于'))
        current[kind] = value
    return current


def _severity(row, current, reasons, gaps):
    level = row.get('severity')
    grades = []
    if level in _LEVELS[1:]:
        grades.append(_LEVELS.index(level))
        reasons.append('报告严重性为%s。' % _NAMES[grades[0]])
    for source, score in (('报告', row.get('cvss')), ('NVD', current.get('nvd'))):
        if type(score) in (int, float) and 0 <= score <= 10:
            grade = 4 if score >= 9 else 3 if score >= 7 else 2 if score >= 4 else 1
            grades.append(grade)
            reasons.append('%s CVSS %g。' % (source, score))
    if not grades:
        gaps.append('缺少报告严重性和可用的 CVSS 评分。')
    elif len(set(grades)) > 1:
        gaps.append('严重性分级不一致，暂取较高等级，请复核评分依据。')
    return max(grades, default=0)


def _local(row, links, now, reasons, gaps):
    asset = links.get('asset') or {}
    stable = asset.get('stable')
    reported = row.get('asset_id')
    identity = bool(reported or stable)
    if not identity:
        gaps.append('缺少稳定资产标识，不能只按 IP 确认身份。')
    elif ((stable and reported and stable != reported and stable not in
           ('asset_id=' + reported, 'id=' + reported, 'uuid=' + reported))
          or (row.get('node') and asset.get('node') and row['node'] != asset['node'])):
        gaps.append('报告与本地资产身份冲突，请核实资产标识及节点。')
        identity = False
    if links.get('gaps'):
        gaps.append('本地关联存在缺口，请复核资产及事件匹配依据。')
    events = links.get('events') or []
    recent = False
    if events and stable and identity:
        recent = any(event.get('state') in ('open', 'working', 'confirmed')
                     and event.get('priority') in (3, 4) and type(event.get('last')) is int
                     and now - 30 * _DAY <= event['last'] <= now for event in events)
        reasons.append(('近 30 天同资产有待研判、调查中或已确认的高优先级事件。' if recent else
                        '同资产事件的时间、优先级或状态不满足加权条件。') + '事件关联不能证明本漏洞已在本地被利用。')
    elif events:
        gaps.append('关联事件缺少可靠的资产匹配，未参与定级。')
    else:
        gaps.append('暂无同资产关联事件，无法据此排除风险。')
    return identity, recent


def assess(row, intel, links):
    """Explain a remediation queue position, independent of the technical severity."""
    reasons, gaps = [], []
    now = int(time.time())
    current = _public(row, intel, now, reasons, gaps)
    grade = _severity(row, current, reasons, gaps)
    identity, recent = _local(row, links, now, reasons, gaps)
    external = row.get('exposure') == 'external'
    important = row.get('criticality') == 'high'
    if external:
        reasons.append('资产对外暴露。')
    elif row.get('exposure') != 'internal':
        gaps.append('资产暴露面未知。')
    if important:
        reasons.append('资产业务重要性高。')
    elif row.get('criticality') not in ('low', 'medium'):
        gaps.append('资产重要性未知。')
    if not row.get('component') or not row.get('version'):
        gaps.append('需补充组件名称或实际版本。')
    if not row.get('evidence'):
        gaps.append('需补充来源或受影响版本依据。')
    if not row.get('owner'):
        gaps.append('未指定修复责任人。')

    status = row.get('status')
    confirmed = row.get('confirmed') is True
    if not confirmed:
        gaps.append('来源尚未明确确认该资产受影响。')
    if status == 'pending':
        gaps.append('报告仍待核实，请先排除身份或版本冲突。')
    inactive = {'resolved': '已修复', 'accepted': '已接受风险', 'false_positive': '已标记误报'}
    kev = current.get('kev') is True
    if status in inactive:
        priority = 'P4'
        rule = inactive[status] + '，移至修复队列末级，保留技术严重性。'
    elif status not in ('open', 'reviewing') or not confirmed or not identity or not (grade or kev):
        priority = 'pending'
        rule = '定级依据不足，先核实影响范围、资产身份和严重性。'
    elif kev:
        priority = 'P1'
        rule = '报告已确认受影响且命中有效 KEV，优先修复。'
    else:
        signals = sum((external, important, recent, current.get('epss', 0) >= 0.1))
        base = (0, 4, 3, 2, 2)[grade]
        # One factor promotes low/medium once. High needs two to reach P1, critical one.
        threshold = 2 if grade == 3 else 1
        promote = signals >= threshold
        priority = 'P%d' % (base - int(promote))
        rule = '%s起始 P%d，命中 %d 项加权因素，满 %d 项上调一级。' % (
            _NAMES[grade], base, signals, threshold)
    reasons.insert(0, priority + ' · ' + rule if priority != 'pending' else rule)
    confidence = 'low' if priority == 'pending' or not identity or not confirmed else 'medium' if gaps else 'high'
    return {'priority': priority, 'reasons': reasons, 'gaps': gaps, 'severity': _LEVELS[grade],
            'confidence': confidence}
