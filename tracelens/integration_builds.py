"""Read a single existing CI run or import one authenticated patch receipt."""
from datetime import datetime
import re

from .tdp import AppError


_NUMBER = re.compile(r'[1-9][0-9]{0,18}')
_SUMMARY = {
    'pending': '外部执行待处理。',
    'running': '外部任务正在执行。',
    'succeeded': '外部记录显示执行成功，仍需独立复测和人工复核。',
    'failed': '外部执行未通过，请核对结果。',
    'cancelled': '外部执行已取消。',
    'unknown': '执行结果不明，请人工核对。',
}
_GITLAB = {
    'created': 'pending', 'waiting_for_resource': 'pending', 'preparing': 'pending',
    'waiting_for_callback': 'pending', 'pending': 'pending', 'manual': 'pending',
    'scheduled': 'pending', 'running': 'running', 'canceling': 'running',
    'success': 'succeeded', 'failed': 'failed', 'canceled': 'cancelled',
}
_JENKINS = {'SUCCESS': 'succeeded', 'FAILURE': 'failed', 'UNSTABLE': 'failed', 'ABORTED': 'cancelled'}


def _read(profile, path):
    from .integration_registry import get_json

    try:
        data = get_json(profile, path)
    except AppError as exc:
        raise AppError('无法读取执行记录，请核对集成授权和编号。', exc.status, exc.retryable) from None
    except (OSError, ValueError):
        raise AppError('构建服务未返回有效响应。', 502) from None
    if not isinstance(data, dict):
        raise AppError('构建服务响应格式错误。', 502)
    return data


def _updated(value, now):
    if not isinstance(value, str) or len(value) > 40:
        raise AppError('流水线更新时间格式错误。', 502)
    try:
        fmt = '%Y-%m-%dT%H:%M:%S.%f%z' if '.' in value else '%Y-%m-%dT%H:%M:%S%z'
        observed = int(datetime.strptime(value, fmt).timestamp())
    except (ValueError, OverflowError, OSError):
        raise AppError('流水线更新时间格式错误。', 502) from None
    if not 0 < observed <= now:
        raise AppError('流水线更新时间无效或晚于当前时间。', 502)
    return observed


def _gitlab(profile, ref, now):
    demo = profile.get('demo')
    project = profile.get('project', '7' if demo else None)
    if type(project) is int and 0 < project < 10**19:
        project = str(project)
    if not isinstance(project, str) or not _NUMBER.fullmatch(project):
        raise AppError('请配置 GitLab 数字项目 ID。')
    if demo:
        data = dict(id=int(ref), project_id=int(project), status='success')
    else:
        data = _read(profile, f'/api/v4/projects/{project}/pipelines/{ref}')
    # iid is project-local and ref is a branch/tag. Neither identifies this run.
    if (type(data.get('id')) is not int or data['id'] != int(ref)
            or type(data.get('project_id')) is not int or data['project_id'] != int(project)):
        raise AppError('GitLab 返回的项目或流水线编号不匹配。', 502)
    status = data.get('status')
    if not isinstance(status, str) or not status:
        raise AppError('GitLab 流水线状态格式错误。', 502)
    observed = _updated(data['updated_at'], now) if 'updated_at' in data else now
    return _GITLAB.get(status, 'unknown'), observed


def _jenkins(profile, ref, now):
    demo = profile.get('demo')
    job = profile.get('project', 'demo-build' if demo else None)
    if not isinstance(job, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', job):
        raise AppError('请配置单个 Jenkins Job 名称。')
    base = 'https://jenkins.invalid' if demo else profile.get('base_url')
    if not isinstance(base, str) or not base.startswith('https://'):
        raise AppError('请核对 Jenkins 集成配置。')
    path = f'/job/{job}/{ref}'
    expected = base.rstrip('/') + path
    if demo:
        data = dict(number=int(ref), url=expected + '/', building=False, result='SUCCESS')
    else:
        data = _read(profile, path + '/api/json')
    # A build number is only unique within a job. Never follow the returned URL.
    if (type(data.get('number')) is not int or data['number'] != int(ref)
            or data.get('url') not in (expected, expected + '/')):
        raise AppError('Jenkins 返回的 Job 或构建编号不匹配，请核对配置。', 502)
    building, result = data.get('building'), data.get('result')
    if type(building) is not bool or (result is not None and not isinstance(result, str)):
        raise AppError('Jenkins 构建状态格式错误。', 502)
    # result may be provisional and timestamp records scheduling, not the last change.
    return ('running' if building else _JENKINS.get(result, 'unknown')), now


def _patch(profile, ref, payload, now):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', ref):
        raise AppError('请填写有效的补丁回执编号，如 PATCH-42。')
    if profile.get('demo') and payload is None:
        payload = dict(ref=ref, state='succeeded', observed=now, version='2.4.3')
    if (not isinstance(payload, dict) or payload.keys() - {'ref', 'state', 'observed', 'version'}
            or payload.get('ref') != ref):
        raise AppError('请提供编号一致的单条补丁回执，仅保留编号、状态、时间和可选版本。')
    state, observed, version = payload.get('state'), payload.get('observed'), payload.get('version', '')
    if not isinstance(state, str) or state not in _SUMMARY:
        raise AppError('补丁回执状态无效。')
    if type(observed) is not int or not 0 < observed <= now:
        raise AppError('补丁回执时间须为不晚于当前时间的正整数 Unix 秒。')
    # Match the repair verifier's version grammar. Preserve the exact spelling for review.
    if not isinstance(version, str) or (version and not re.fullmatch(r'v?[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}', version)):
        raise AppError('请提供两至四段数字组成的补丁版本号，或省略版本。')
    return state, observed, version


def fetch(profile, ref, payload, now):
    """Normalize one existing record using a registry-resolved private profile."""
    if (not isinstance(profile, dict) or profile.get('enabled', True) is not True
            or type(profile.get('demo', False)) is not bool
            or profile.get('kind') not in ('gitlab', 'jenkins', 'patch')):
        raise AppError('请选择可用的构建或补丁集成。')
    if not isinstance(ref, str) or type(now) is not int or not 0 < now < 10**10:
        raise AppError('请核对记录编号和观测时间。')
    if profile['kind'] == 'patch':
        state, observed, version = _patch(profile, ref, payload, now)
    else:
        if payload is not None:
            raise AppError('流水线和构建只允许按编号读取，不接受回执内容。')
        if not _NUMBER.fullmatch(ref):
            raise AppError('请填写正整数流水线 ID 或构建编号，如 42。')
        adapter = _gitlab if profile['kind'] == 'gitlab' else _jenkins
        state, observed = adapter(profile, ref, now)
        version = ''
    return dict(ref=ref, state=state, observed=observed, summary=_SUMMARY[state], version=version)
