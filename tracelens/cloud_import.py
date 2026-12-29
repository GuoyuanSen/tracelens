"""Validate supplied, offline cloud and container snapshots without resolving resources."""
import csv
from io import StringIO
from ipaddress import ip_address
import json
import re
import time
from unicodedata import normalize
from urllib.parse import unquote

from .tdp import AppError
from .triage import fingerprint


MAX_BYTES = 1024 * 1024
MAX_ROWS = 2000
_IDENTITY = ('provider', 'account', 'region', 'resource_id')
_CONTAINER = ('cluster', 'namespace')
_FLAGS = ('public', 'encrypted', 'privileged')
_LIMITS = {'provider': 64, 'account': 128, 'region': 64, 'cluster': 128, 'namespace': 128,
           'resource_id': 512, 'name': 256, 'owner': 128}
_FIELDS = {*_LIMITS, *_FLAGS, 'kind', 'policy', 'observed'}
_MISSING = {'0', 'unknown', 'null', 'none', 'n/a', 'undefined', 'not found', 'no data',
            '未知', '无', '不详', '未提供', '未记录', '待确认', '待核实', '暂无'}
# csv.reader(strict=True) still accepts a bare quote inside an unquoted field.
_CSV_FIELD = r'(?:[^",\r\n]*|"(?:[^"\r\n]|"")*")'
_CSV_LINE = re.compile(rf'{_CSV_FIELD}(?:,{_CSV_FIELD})*')
# Reject recognizable secrets even when embedded in an otherwise permitted field.
_CREDENTIAL = re.compile(
    r'://|:[^\s/@:]+@|\b(?:bearer|basic)\s+\S|-----BEGIN [^-]*PRIVATE KEY|'
    r'(?:password|passwd|passphrase|pwd|secret|token|authorization|cookie|credential|signature|\bsig|'
    r'(?:api|access|account|private|secret|session)[ _-]?key(?:[ _-]?id)?|密码|口令|密钥|令牌)'
    r"""\s*["']?\s*[:=]|"""
    r'(?:AKIA|ASIA)[A-Z0-9]{16}|(?:LTAI|AKID|AIza)[A-Z0-9_-]{16,}|'
    r'eyJ[\w-]+\.[\w-]+\.[\w-]+|\b(?:gh[pousr]_|github_pat_|glpat-|sk-)[\w-]{16,}', re.I)


def _decode(content):
    if not isinstance(content, (str, bytes)):
        raise AppError('请提供 UTF-8 JSON 数组或 CSV 文本。')
    if len(content) > MAX_BYTES or (isinstance(content, str) and len(content.encode()) > MAX_BYTES):
        raise AppError('清单不能超过 1 MiB。', 413)
    text = content.decode('utf-8') if isinstance(content, bytes) else content
    return text.removeprefix('\ufeff')


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise AppError('JSON 中存在重复字段。')
    return row


def _integer(value):
    if len(value) > 10:
        raise AppError('观测时间须为正整数 Unix 秒。')
    return int(value)


def _invalid_number(value):
    raise AppError('清单不接受浮点数或非有限数。')


def _csv_lines(text):
    for number, line in enumerate(StringIO(text, newline=''), 1):
        # Even a full row of escaped double quotes fits comfortably in 4096 characters.
        if len(line) > 4096 or not _CSV_LINE.fullmatch(line.rstrip('\r\n')):
            raise AppError(f'CSV 第 {number} 行过长或引号错误。')
        yield line


def _csv_rows(text):
    reader = csv.reader(_csv_lines(text), strict=True)
    columns = next(reader, [])
    if not columns or len(columns) != len(set(columns)) or set(columns) - _FIELDS:
        raise AppError('CSV 表头缺失、重复或含有未允许的字段。')
    for values in reader:
        if len(values) != len(columns):
            raise AppError(f'CSV 第 {reader.line_num} 行与表头列数不同。')
        row = dict(zip(columns, values))
        # Only CSV needs type conversion. JSON strings cannot substitute for typed evidence.
        for key in _FLAGS:
            value = row.get(key, '')
            if value not in ('true', 'false', ''):
                raise AppError(f'CSV 第 {reader.line_num} 行的 {key} 须填 true、false 或留空。')
            row[key] = None if not value else value == 'true'
        if row.get('policy') == '':
            row['policy'] = 'unknown'
        if re.fullmatch('[1-9][0-9]{0,9}', row.get('observed', '')):
            row['observed'] = int(row['observed'])
        yield row


def _text(key, value):
    limit = _LIMITS[key]
    if not isinstance(value, str) or len(value) > limit or not value.isprintable() or '\ufffd' in value:
        raise AppError(f'{key} 须为不超过 {limit} 字的单行文本。')
    if _CREDENTIAL.search(normalize('NFKC', unquote(value))):
        raise AppError('请移除清单中的凭据或连接地址。')
    return value.strip()


def _identifier(key, value):
    checked = normalize('NFKC', value)
    if (checked.casefold() in _MISSING or not any(c.isalnum() for c in checked)
            or not re.fullmatch(r'[\w .:/@+-]+', checked)):
        raise AppError(f'请提供明确的 {key} 标识。')
    try:
        ip_address(checked)
    except ValueError:
        return
    raise AppError(f'{key} 不能用 IP 地址代替稳定标识。')


def _row(raw):
    if not isinstance(raw, dict) or set(raw) - _FIELDS:
        raise AppError('每条记录必须是仅含清单字段的对象。')
    kind = raw.get('kind')
    if kind not in ('cloud', 'container'):
        raise AppError('kind 须为 cloud 或 container。')
    row = {key: _text(key, raw.get(key, '')) for key in _LIMITS}
    keys = _IDENTITY
    if kind == 'container':
        keys += _CONTAINER
    elif row['cluster'] or row['namespace']:
        raise AppError('云资源的 cluster 和 namespace 须留空。')
    for key in keys:
        _identifier(key, row[key])
    for key in _FLAGS:
        flag = raw.get(key)
        if flag is not None and type(flag) is not bool:
            raise AppError(f'{key} 须为布尔值或 null。')
        row[key] = flag
    policy = raw.get('policy', 'unknown')
    if policy not in ('pass', 'fail', 'unknown'):
        raise AppError('policy 须为 pass、fail 或 unknown。')
    observed = raw.get('observed')
    if type(observed) is not int or not 0 < observed < 10**10:
        raise AppError('请提供正整数 Unix 秒的观测时间 observed。')
    row.update(kind=kind, policy=policy, observed=observed)
    row['id'] = fingerprint([kind, *(row[key] for key in keys)])[:32]
    row['basis'] = fingerprint(row)
    return row


def _snapshot(records, now):
    rows = {}
    for number, raw in enumerate(records, 1):
        if number > MAX_ROWS:
            raise AppError(f'单次导入不能超过 {MAX_ROWS} 条记录。')
        try:
            row = _row(raw)
        except AppError as exc:
            raise AppError(f'第 {number} 条记录无效，{exc}') from None
        # A future observation would block subsequent legitimate updates as out of order.
        if row['observed'] > now:
            raise AppError(f'第 {number} 条记录的观测时间晚于当前时间，请核对时区和单位。')
        if row['id'] in rows:
            raise AppError(f'第 {number} 条记录的资源标识重复。')
        rows[row['id']] = row
    if not rows:
        raise AppError('请提供至少一条资源记录。')
    return list(rows.values())


def parse(content):
    """Return canonical rows in input order, or reject the whole snapshot."""
    try:
        text = _decode(content)
        if text.lstrip(' \r\n\t').startswith(('[', '{')):
            records = json.loads(text, object_pairs_hook=_unique, parse_int=_integer,
                                 parse_constant=_invalid_number, parse_float=_invalid_number)
            if not isinstance(records, list):
                raise AppError('JSON 须为记录对象数组。')
        else:
            records = _csv_rows(text)
        return _snapshot(records, int(time.time()))
    except (ValueError, RecursionError, csv.Error):
        raise AppError('清单格式无效，请检查 UTF-8 编码、JSON 数组或 CSV 引号。') from None


def demo(now):
    """Five labeled, synthetic observations using the same evidence and identity rules."""
    if type(now) is not int or not 0 < now < 10**10:
        raise AppError('演练时间须为正整数 Unix 秒。')
    base = dict(provider='demo-cloud', account='demo-account', region='demo-east', observed=now)
    cloud = dict(base, kind='cloud')
    container = dict(base, kind='container', cluster='demo-cluster', namespace='demo-app')
    return _snapshot([
        dict(cloud, resource_id='demo-bucket', name='演练 · 共享存储', owner='演练数据组',
             public=True, encrypted=False, privileged=False, policy='fail'),
        dict(container, resource_id='demo-worker', name='演练 · 后台任务', owner='演练应用组',
             public=False, encrypted=True, privileged=True, policy='pass'),
        dict(cloud, resource_id='demo-db', name='演练 · 业务数据库', owner='演练数据组',
             public=False, encrypted=True, privileged=False, policy='pass'),
        dict(container, resource_id='demo-api', name='演练 · 接口服务', owner='演练应用组',
             public=True, encrypted=True, privileged=False, policy='pass', observed=max(1, now - 45 * 86400)),
        dict(cloud, resource_id='demo-archive', name='演练 · 归档存储', policy='unknown'),
    ], now)
