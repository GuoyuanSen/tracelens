"""Private, workspace-bound integration profiles and single-record HTTPS reads."""
from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
import os
import re
import ssl
import stat
import time
from urllib.parse import urlsplit

from .demo import DEMO_SOURCE
from .tdp import AppError


_DEMO = {
    'jira': ('Jira 工单', 'OPS'),
    'servicenow': ('ServiceNow 变更', 'change_request'),
    'webhook': ('通用回执', ''),
    'gitlab': ('GitLab 流水线', '7'),
    'jenkins': ('Jenkins 构建', 'demo-build'),
    'patch': ('补丁回执', ''),
}
_IMPORTS = ('webhook', 'patch')
_PUBLIC = ('id', 'name', 'kind', 'enabled')
_BINDING = ('tenant', 'account', 'scope')
_REMOTE = ('base_url', 'headers', 'project')
_CONFIG_LIMIT = 256 * 1024
_RESPONSE_LIMIT = 1024 * 1024
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}')
_NUMBER = r'[1-9][0-9]{0,18}'


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _reject(value):
    raise ValueError()


def _json(raw):
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_reject,
                     parse_int=lambda n: int(n) if len(n) <= 20 else _reject(n))
    if not isinstance(obj, dict):
        raise ValueError()
    return obj


def _endpoint(url, origin=False):
    if (not isinstance(url, str) or len(url) > 2048 or not url.startswith('https://')
            or not url.isascii() or not url.isprintable() or re.search(r'[\s@?#%\\]', url)):
        raise ValueError()
    parts = urlsplit(url)
    host = parts.hostname
    if not host or len(host) > 253 or parts.port == 0:
        raise ValueError()
    if ':' in host:
        ipaddress.IPv6Address(host)
        host = '[' + host + ']'
    elif any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
             for label in host.split('.')):
        raise ValueError()
    authority = host + (':' + str(parts.port) if parts.port else '')
    if (authority != parts.netloc.lower() or (origin and parts.path)
            or not re.fullmatch(r'(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*/?', parts.path)):
        raise ValueError()
    return url.rstrip('/')


def _validate(item):
    if not isinstance(item, dict) or not isinstance(item.get('kind'), str) or item['kind'] not in _DEMO:
        raise ValueError()
    kind = item['kind']
    fields = _PUBLIC + _BINDING + (() if kind in _IMPORTS else _REMOTE)
    if set(item) != set(fields) or type(item['enabled']) is not bool:
        raise ValueError()
    if (not all(isinstance(item[k], str) for k in ('name', 'id', 'tenant', 'account'))
            or not _ID.fullmatch(item['id']) or item['id'].lower().startswith('demo-')
            or item['name'].strip() != item['name']
            or not re.fullmatch(r'[A-Za-z0-9\u4e00-\u9fff _·()（）-]{1,48}', item['name'])
            or not re.fullmatch(r'[a-z][a-z0-9-]{1,31}', item['tenant'])
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', item['account'])):
        raise ValueError()
    _endpoint(item['scope'], origin=True)
    if kind in _IMPORTS:
        return dict(item, demo=False, base_url='', project='', headers={})

    project = item['project']
    if kind == 'gitlab' and type(project) is int:
        project = str(project)
    patterns = {'jira': r'[A-Z][A-Z0-9_]{1,19}', 'servicenow': r'change_request|incident',
                'gitlab': _NUMBER, 'jenkins': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'}
    if not isinstance(project, str) or not re.fullmatch(patterns[kind], project):
        raise ValueError()
    headers = item['headers']
    if not isinstance(headers, dict) or len(headers) != 1:
        raise ValueError()
    key, value = next(iter(headers.items()))
    if key == 'Authorization':
        pattern = r'(?:Basic|Bearer) [A-Za-z0-9._~+/-]{1,4096}={0,2}'
    elif kind == 'gitlab' and key == 'PRIVATE-TOKEN':
        pattern = r'[A-Za-z0-9._~-]{1,4096}'
    else:
        raise ValueError()
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError()
    token = value.split()[-1]
    if token in item['id'] or token in item['name']:
        raise ValueError()
    return dict(item, demo=False, project=project, base_url=_endpoint(item['base_url']))


def _private_file(path, flags):
    return os.open(path, flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))


def _load():
    path = os.environ.get('TRACELENS_INTEGRATIONS_FILE')
    if not path:
        return []
    try:
        if not os.path.isabs(path):
            raise ValueError()
        with open(path, 'rb', opener=_private_file) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or (os.name == 'posix' and info.st_mode & 0o077):
                raise ValueError()
            raw = stream.read(_CONFIG_LIMIT + 1)
        if len(raw) > _CONFIG_LIMIT:
            raise ValueError()
        config = _json(raw)
        if (set(config) != {'profiles'} or not isinstance(config['profiles'], list)
                or len(config['profiles']) > 256):
            raise ValueError()
        profiles = [_validate(item) for item in config['profiles']]
        keys = {tuple(p[k] for k in _BINDING + ('id',)) for p in profiles}
        if len(keys) != len(profiles):
            raise ValueError()
        return profiles
    except (OSError, ValueError, RecursionError, OverflowError):
        raise AppError('集成配置不可用，请管理员检查私有文件、权限和字段。', 503) from None


def _profiles(app, scope):
    if not isinstance(scope, str) or scope != app.intel.scope():
        raise AppError('数据源已切换，请刷新集成中心。', 409)
    if scope == DEMO_SOURCE:
        return [dict(id='demo-' + kind, name='演练 · ' + name, kind=kind, enabled=True,
                     demo=True, project=project, base_url='', headers={})
                for kind, (name, project) in _DEMO.items()]
    if not scope.startswith('https://'):
        return []
    desk = app.desk
    space = getattr(desk.team, 'space', None)
    tenant = space.slug if space is not None else ('team' if desk.team is not None else 'local')
    profiles = [p for p in _load() if (p['tenant'], p['account'], p['scope']) == (tenant, desk.actor, scope)]
    if profiles:
        source = app.sources.selected()
        if (app.sources.offline() or not source['enabled'] or source['url'] != scope
                or not getattr(space, 'active', True)):
            for p in profiles:
                p['enabled'] = False
    return profiles


def list_profiles(app, scope):
    """Only these four fields may leave the server."""
    return [{key: p[key] for key in _PUBLIC} for p in _profiles(app, scope)]


class _Resolved(dict):
    # Keep the application off the wire and out of configuration fingerprints.
    __slots__ = ('app',)

    def __repr__(self):
        return '<private integration profile>'


def resolve(app, scope, profile_id):
    """Resolve for immediate adapter use. Never persist or return this private mapping."""
    if not isinstance(profile_id, str) or not _ID.fullmatch(profile_id):
        raise AppError('请选择有效的集成配置。')
    for p in _profiles(app, scope):
        if p['id'] == profile_id and p['enabled']:
            profile = _Resolved(p)
            profile.app = app
            return profile
    raise AppError('当前工作区未授权此集成，或配置、来源已停用。', 403)


def _target(profile, path):
    # Only the record identifier varies. Never join a caller URL or forward arbitrary query fields.
    kind, project = profile['kind'], profile['project']
    key = re.escape(project)
    query = ''
    if kind == 'jira':
        pattern = '/rest/api/3/issue/' + key + '-[1-9][0-9]{0,17}'
        query = '?fields=status,resolution,updated'
    elif kind == 'servicenow':
        pattern = '/api/now/table/' + key + '/[0-9a-f]{32}'
        query = '?sysparm_fields=sys_id,sys_class_name,state,sys_updated_on'
        if project == 'change_request':
            query += ',close_code'
    elif kind == 'gitlab':
        pattern = '/api/v4/projects/' + key + '/pipelines/' + _NUMBER
    elif kind == 'jenkins':
        pattern = '/job/' + key + '/' + _NUMBER + '/api/json'
        query = '?tree=number,url,building,result'
    else:
        raise AppError('此配置仅支持导入已有回执。', 403)
    if not isinstance(path, str) or len(path) > 512:
        raise AppError('集成请求路径无效。')
    route, sep, fields = path.partition('?')
    if not re.fullmatch(pattern, route) or (sep and sep + fields != query):
        raise AppError('此集成不允许该查询。', 403)
    return route + query


def _response(reply, deadline):
    length = reply.getheader('Content-Length')
    if (reply.status != 200 or reply.headers.get_content_type() != 'application/json'
            or reply.getheader('Content-Encoding', 'identity').lower() != 'identity'
            or (length is not None and (not re.fullmatch(r'[0-9]{1,10}', length)
                                        or int(length) > _RESPONSE_LIMIT))):
        raise ValueError()
    raw = bytearray()
    while len(raw) <= _RESPONSE_LIMIT:
        if time.monotonic() > deadline:
            raise TimeoutError()
        block = reply.read1(min(65536, _RESPONSE_LIMIT + 1 - len(raw)))
        if not block:
            break
        raw.extend(block)
    if len(raw) > _RESPONSE_LIMIT or (length is not None and len(raw) != int(length)):
        raise ValueError()
    return _json(raw)


def _request(profile, path):
    # Direct HTTPSConnection follows no redirects and uses no proxy, cookies or ambient auth.
    base = urlsplit(profile['base_url'])
    deadline = time.monotonic() + 12
    context = ssl.create_default_context(cafile=os.environ.get('TRACELENS_CA_FILE') or None)
    conn = HTTPSConnection(base.hostname, base.port or 443, timeout=8, context=context)
    try:
        headers = {'Accept': 'application/json', 'User-Agent': 'TraceLens', **profile['headers']}
        conn.request('GET', base.path + path, headers=headers)
        with conn.getresponse() as reply:
            return _response(reply, deadline)
    finally:
        conn.close()


def get_json(profile, path):
    """Check the current grant again immediately before a single, bounded GET."""
    if not isinstance(profile, _Resolved) or profile.get('demo') is not False:
        raise AppError('请选择已授权的只读集成。', 403)
    current = resolve(profile.app, profile.get('scope'), profile.get('id'))
    if current != profile:
        raise AppError('集成配置已变化，请重新绑定。', 409)
    target = _target(current, path)
    try:
        return _request(current, target)
    except (HTTPException, OSError, ValueError, RecursionError, OverflowError):
        raise AppError('无法读取集成记录，请检查权限、证书和响应格式。', 502) from None
