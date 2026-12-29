"""Read one existing ticket or normalize one application-authenticated receipt."""
from datetime import datetime, timezone
import re

from .tdp import AppError


_SUMMARY = {
    'pending': '外部记录待处理。',
    'running': '外部记录处理中。',
    'succeeded': '外部记录显示已完成，仍需复测和人工复核。',
    'failed': '外部记录显示处理失败，请核对原因。',
    'cancelled': '外部记录已取消。',
    'unknown': '外部状态未知，请人工核对。',
}
_CATEGORY = {'new': 'pending', 'indeterminate': 'running', 'done': 'succeeded'}
_STATUS = {'open': 'pending', 'to do': 'pending', 'in progress': 'running',
           'resolved': 'succeeded', 'closed': 'succeeded', 'done': 'succeeded'}
_RESOLVED = ('done', 'fixed', 'resolved', '已完成', '已修复', '已解决')
_INCIDENT = {'1': 'pending', '2': 'running', '3': 'pending', '6': 'succeeded',
             '7': 'succeeded', '8': 'cancelled'}
_CHANGE = {'-5': 'pending', '-4': 'pending', '-3': 'pending', '-2': 'pending',
           '-1': 'running', '0': 'running', '4': 'cancelled'}


def _read(profile, path):
    from .integration_registry import get_json

    try:
        response = get_json(profile, path)
    except AppError as exc:
        raise AppError('无法读取工单，请核对集成授权和工单编号。', exc.status, exc.retryable) from None
    except (OSError, ValueError):
        raise AppError('工单服务未返回有效响应。', 502) from None
    if not isinstance(response, dict):
        raise AppError('工单服务响应格式错误。', 502)
    return response


def _updated(value, now, jira=False):
    # The Table API returns raw UTC values. Jira Cloud includes a zone offset.
    if not isinstance(value, str) or len(value) > 40:
        raise AppError('工单更新时间格式错误。', 502)
    try:
        if jira:
            fmt = '%Y-%m-%dT%H:%M:%S.%f%z' if '.' in value else '%Y-%m-%dT%H:%M:%S%z'
            stamp = datetime.strptime(value, fmt)
        else:
            stamp = datetime.strptime(value, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
        seconds = int(stamp.timestamp())
    except (ValueError, OverflowError, OSError):
        raise AppError('工单更新时间格式错误。', 502) from None
    if not 0 < seconds <= now:
        raise AppError('工单更新时间无效或晚于当前时间。', 502)
    return seconds


def _jira_state(fields):
    status = fields.get('status')
    resolution = fields.get('resolution')
    if not isinstance(status, dict) or (resolution is not None and not isinstance(resolution, dict)):
        raise AppError('无法读取工单状态。', 502)
    category = status.get('statusCategory', {})
    name = status.get('name', '')
    reason = (resolution or {}).get('name', '')
    if (not isinstance(category, dict) or not isinstance(category.get('key', ''), str)
            or not isinstance(name, str) or not isinstance(reason, str)
            or not (name or category.get('key'))):
        raise AppError('工单状态格式错误。', 502)
    name, reason = name.strip().casefold(), reason.strip().casefold()
    # Cancelled and unsuccessful issues can share the Done category.
    for label in (name, reason):
        if label in ('cancelled', 'canceled', 'declined', 'rejected', "won't do", "won't fix",
                     'duplicate', '已取消', '已拒绝', '已撤销', '不予修复'):
            return 'cancelled'
        if label in ('failed', 'failure', 'unsuccessful', '失败', '已失败'):
            return 'failed'
    state = _CATEGORY.get(category.get('key'), _STATUS.get(name, 'unknown'))
    if state == 'succeeded' and resolution is not None and reason not in _RESOLVED:
        return 'unknown'
    return state


def _jira(profile, ref, now):
    demo = profile.get('demo')
    project = profile.get('project', 'OPS' if demo else None)
    match = re.fullmatch(r'([A-Z][A-Z0-9_]{1,19})-[1-9][0-9]{0,17}', ref)
    if not match or match[1] != project:
        raise AppError('请填写配置项目内的 Jira 工单键，如 OPS-42。')
    if demo:
        issue = {'key': ref, 'fields': {'status': {'statusCategory': {'key': 'indeterminate'}}}}
    else:
        issue = _read(profile, '/rest/api/3/issue/' + ref + '?fields=status,resolution,updated')
    # Get issue may return a moved issue under its new key without redirecting.
    fields = issue.get('fields')
    if issue.get('key') != ref or not isinstance(fields, dict):
        raise AppError('Jira 未返回指定工单，请核对编号和项目。', 502)
    if 'project' in fields:
        returned = fields['project']
        if not isinstance(returned, dict) or returned.get('key') != project:
            raise AppError('Jira 返回的工单项目不匹配。', 502)
    observed = _updated(fields['updated'], now, jira=True) if 'updated' in fields else now
    return _jira_state(fields), observed


def _servicenow(profile, ref, now):
    demo = profile.get('demo')
    table = profile.get('project', 'change_request' if demo else None)
    if table not in ('change_request', 'incident') or not re.fullmatch(r'[0-9a-f]{32}', ref):
        raise AppError('请选择已配置的 ServiceNow 表并填写 32 位小写十六进制 sys_id。')
    if demo:
        row = {'sys_id': ref, 'state': '-2' if table == 'change_request' else '1'}
    else:
        fields = 'sys_id,sys_class_name,state,sys_updated_on'
        if table == 'change_request':
            fields += ',close_code'
        path = '/api/now/table/' + table + '/' + ref + '?sysparm_fields=' + fields
        row = _read(profile, path).get('result')
    if not isinstance(row, dict) or row.get('sys_id') != ref or row.get('sys_class_name', table) != table:
        raise AppError('ServiceNow 未返回指定工单，请核对编号和表。', 502)
    code = row.get('state')
    if type(code) is int and -999 <= code <= 999:
        code = str(code)
    if not isinstance(code, str) or not code:
        raise AppError('ServiceNow 工单状态格式错误。', 502)
    observed = _updated(row['sys_updated_on'], now) if 'sys_updated_on' in row else now
    if table == 'incident':
        return _INCIDENT.get(code, 'unknown'), observed
    if code == '3':
        # Closed alone says nothing about whether the change succeeded.
        outcome = row.get('close_code')
        if outcome == 'successful':
            return 'succeeded', observed
        if outcome == 'unsuccessful':
            return 'failed', observed
    return _CHANGE.get(code, 'unknown'), observed


def _receipt(profile, ref, payload, now):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', ref):
        raise AppError('请填写有效的通用回执编号，如 EV-42。')
    if profile.get('demo') and payload is None:
        payload = dict(ref=ref, state='succeeded', observed=now, version='2.4.3')
    if (not isinstance(payload, dict) or payload.keys() - {'ref', 'state', 'observed', 'version'}
            or payload.get('ref') != ref):
        raise AppError('请提供与绑定编号一致的单条回执，仅保留编号、状态、时间和可选版本。')
    state, observed, version = payload.get('state'), payload.get('observed'), payload.get('version', '')
    if not isinstance(state, str) or state not in _SUMMARY:
        raise AppError('回执状态无效。')
    if type(observed) is not int or not 0 < observed <= now:
        raise AppError('回执时间须为不晚于当前时间的正整数 Unix 秒。')
    if not isinstance(version, str) or (version and not re.fullmatch(r'v?[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}', version)):
        raise AppError('请填写数字分段的版本号或省略版本。')
    if version.count('.') == 3 and not version.startswith('v') and all(int(part) < 256 for part in version.split('.')):
        raise AppError('版本号与网络地址无法区分，请省略版本。')
    return state, observed, version


def fetch(profile, ref, payload, now):
    """Use only a registry-resolved profile and a single canonical identifier."""
    if (not isinstance(profile, dict) or profile.get('enabled', True) is not True
            or type(profile.get('demo', False)) is not bool
            or profile.get('kind') not in ('jira', 'servicenow', 'webhook')):
        raise AppError('请选择可用的工单集成。')
    if not isinstance(ref, str) or type(now) is not int or not 0 < now < 10**10:
        raise AppError('请核对工单编号和观测时间。')
    kind = profile['kind']
    if kind == 'webhook':
        state, observed, version = _receipt(profile, ref, payload, now)
    else:
        if payload is not None:
            raise AppError('仅通用回执允许导入数据。')
        adapter = _jira if kind == 'jira' else _servicenow
        state, observed = adapter(profile, ref, now)
        version = ''
    return dict(ref=ref, state=state, observed=observed, summary=_SUMMARY[state], version=version)
