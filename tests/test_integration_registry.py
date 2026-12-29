"""Only temporary private files, synthetic workspaces and in-memory HTTPS replies."""
from email.message import Message
from http.client import HTTPException
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens import integration_registry as registry
from tracelens.demo import DEMO_SOURCE
from tracelens.tdp import AppError
from tracelens.triage import fingerprint


FILE = 'TRACELENS_INTEGRATIONS_FILE'
SCOPE = 'https://source.example.invalid'
OTHER = 'https://branch.example.invalid'
BASE = 'https://service.example.invalid:8443/gateway/v1'
AUTH = {'Authorization': 'Bearer synthetic-secret'}
ISSUE = '/rest/api/3/issue/OPS-42'
PROJECTS = {'jira': 'OPS', 'servicenow': 'change_request', 'gitlab': 7, 'jenkins': 'release.1'}


def entry(kind='jira', **changes):
    item = dict(id=kind, kind=kind, name='测试 ' + kind, enabled=True,
                tenant='local', account='local', scope=SCOPE)
    if kind in PROJECTS:
        item.update(base_url=BASE + '/', headers=AUTH, project=PROJECTS[kind])
    return dict(item, **changes)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'private.json'
        self.env = {FILE: str(self.path)}
        self.mock_attr(os, 'environ', self.env)
        self.mock_attr(socket, 'create_connection').side_effect = AssertionError('unexpected network')
        self.https = self.mock_attr(registry, 'HTTPSConnection')
        self.tls = self.mock_attr(ssl, 'create_default_context')
        self.tls.return_value = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.scope = SCOPE
        self.source = dict(url=SCOPE, enabled=True)
        self.offline = False
        self.app = SimpleNamespace(
            desk=SimpleNamespace(team=None, actor='local'),
            intel=SimpleNamespace(scope=lambda: self.scope),
            sources=SimpleNamespace(selected=lambda: self.source, offline=lambda: self.offline))
        self.write(entry())

    def mock_attr(self, target, *args):
        mock = patch.object(target, *args)
        self.addCleanup(mock.stop)
        return mock.start()

    def write(self, *profiles):
        self.path.write_text(json.dumps(dict(profiles=profiles)), encoding='utf-8')
        self.path.chmod(0o600)

    def profiles(self):
        return registry.list_profiles(self.app, self.scope)

    def resolve(self, key='jira'):
        return registry.resolve(self.app, self.scope, key)

    def check_error(self, status, fn, *args):
        with self.assertRaises(AppError) as error:
            fn(*args)
        self.assertEqual(error.exception.status, status)
        for secret in ('synthetic-secret', '.invalid', 'https:', 'private.json', 'private-body'):
            self.assertNotIn(secret, str(error.exception))

    def test_demo_uses_no_private_configuration_or_network(self):
        self.scope = DEMO_SOURCE
        self.offline = True
        with patch.object(registry, '_load', side_effect=AssertionError) as load:
            kinds = ['jira', 'servicenow', 'webhook', 'gitlab', 'jenkins', 'patch']
            profiles = self.profiles()
            self.assertEqual([p['kind'] for p in profiles], kinds)
            for public in profiles:
                self.assertEqual(set(public), {'id', 'name', 'kind', 'enabled'})
                self.assertEqual(public['id'], 'demo-' + public['kind'])
                profile = self.resolve(public['id'])
                self.assertTrue(profile['demo'] and profile['enabled'])
                self.assertFalse(profile['headers'] or profile['base_url'])
                self.check_error(403, registry.get_json, profile, ISSUE)
            self.check_error(403, self.resolve)
            self.check_error(409, registry.resolve, self.app, SCOPE, 'jira')
            load.assert_not_called()
        self.https.assert_not_called()

    def test_current_application_source_and_offline_switch(self):
        from tracelens.server import Application
        from tracelens.storage import Storage

        app = Application(Storage(self.path.parent / 'workspace'))
        self.assertEqual(registry.list_profiles(app, app.intel.scope()), [])
        app.storage.save_config(dict(tdp_url=SCOPE + '/', tdp_key='fake', tdp_secret='fake'))
        profile = registry.resolve(app, SCOPE, 'jira')
        app.sources.mode(True)
        self.assertFalse(registry.list_profiles(app, SCOPE)[0]['enabled'])
        self.check_error(403, registry.get_json, profile, ISSUE)
        app.storage.save_config(dict(mode='demo'))
        self.check_error(409, registry.get_json, profile, ISSUE)
        self.assertTrue(registry.resolve(app, DEMO_SOURCE, 'demo-patch')['demo'])
        self.https.assert_not_called()

    def test_manual_example_is_valid_and_all_connections_start_disabled(self):
        manual = Path(__file__).resolve().parents[1] / 'docs' / 'integration-config.md'
        sample = manual.read_text(encoding='utf-8').split('```json', 1)[1].split('```', 1)[0]
        self.path.write_text(sample, encoding='utf-8')
        profiles = self.profiles()
        self.assertEqual({p['kind'] for p in profiles}, {*PROJECTS, 'patch', 'webhook'})
        self.assertFalse(any(p['enabled'] for p in profiles))
        self.https.assert_not_called()

    def test_tenant_account_source_and_public_projection(self):
        self.write(entry(), entry(name='单租户', tenant='team', account='alice'),
                   entry(name='分支', tenant='east', account='alice', scope=OTHER),
                   entry(name='其他用户', tenant='east', account='bob'),
                   entry(name='其他租户', tenant='west', account='alice'),
                   entry(name='当前用户', tenant='east', account='alice'),
                   entry('patch', tenant='east', account='alice', enabled=False))
        self.assertEqual(self.profiles(), [dict(id='jira', name='测试 jira', kind='jira', enabled=True)])
        self.app.desk = SimpleNamespace(team=SimpleNamespace(space=None), actor='alice')
        self.assertEqual(self.resolve()['name'], '单租户')
        self.app.desk.team.space = SimpleNamespace(slug='east', active=True)
        self.assertEqual(self.profiles(), [dict(id='jira', name='当前用户', kind='jira', enabled=True),
                                           dict(id='patch', name='测试 patch', kind='patch', enabled=False)])
        self.check_error(403, self.resolve, 'patch')
        self.check_error(409, registry.list_profiles, self.app, OTHER)
        profile = self.resolve()
        self.assertNotIn('synthetic-secret', repr(profile))
        self.app.desk.actor = 'bob'
        self.check_error(409, registry.get_json, profile, ISSUE)
        self.app.desk.actor = 'nobody'
        self.assertEqual(self.profiles(), [])
        self.check_error(403, self.resolve)
        self.app.desk.actor = 'alice'
        self.app.desk.team.space.active = False
        self.check_error(403, self.resolve)
        self.https.assert_not_called()

    def test_resolve_and_request_recheck_availability_and_file(self):
        profile = self.resolve()
        self.check_error(403, self.resolve, 'demo-jira')
        for invalid in (None, [], '', '../jira', 'j' * 33, SCOPE):
            self.check_error(400, self.resolve, invalid)
        self.source['enabled'] = False
        self.check_error(403, self.resolve)
        self.source.update(enabled=True, url=OTHER)
        self.check_error(403, registry.get_json, profile, ISSUE)
        self.source.update(url=SCOPE)
        self.write(entry(headers={'Authorization': 'Bearer rotated'}))
        self.assertNotEqual(fingerprint(profile), fingerprint(self.resolve()))
        self.check_error(409, registry.get_json, profile, ISSUE)
        self.write(entry(enabled=False))
        self.check_error(403, registry.get_json, profile, ISSUE)
        self.env.clear()
        self.assertEqual(self.profiles(), [])
        self.check_error(403, self.resolve)
        self.https.assert_not_called()

    def test_reject_unreadable_or_invalid_file_without_partial_results(self):
        for data in (b'\xff', b'[]', b'{"profiles":[],"profiles":[]}', b'{"profiles":null}',
                     b'{"profiles":[NaN]}', b'{"profiles":[],"other":1}', b'[' * 1500,
                     b'{"profiles":[]}' + b' ' * (256 * 1024)):
            self.path.write_bytes(data)
            self.check_error(503, self.profiles)
        self.write(entry(), entry(name='重复标识'))
        self.check_error(503, self.profiles)
        self.write(*(entry(id='p' + str(i)) for i in range(257)))
        self.check_error(503, self.profiles)
        self.write(entry())
        if os.name == 'posix':
            self.path.chmod(0o644)
            self.check_error(503, self.profiles)
            self.path.chmod(0o600)
            link = self.path.with_suffix('.link')
            link.symlink_to(self.path)
            self.env[FILE] = str(link)
            self.check_error(503, self.profiles)
        for path in ('private.json', str(self.path.parent), str(self.path.with_suffix('.missing'))):
            self.env[FILE] = path
            self.check_error(503, self.profiles)

    def test_reject_bad_bindings_credentials_and_projects(self):
        self.env['HOST_SECRET'] = 'synthetic-secret'
        missing = entry()
        del missing['account']
        invalid = [missing, None, entry('unsupported'), dict(entry(), kind=[]), entry(id='demo-jira'),
                   entry(id='a/b'), entry(name=BASE), entry(name='危险\n名称'), entry(enabled=1),
                   entry(scope=SCOPE + '/'), entry(tenant='*'), entry(account='*'),
                   entry(name='synthetic-secret'), entry(id='synthetic-secret'), entry(project='A'),
                   entry(project='ops'), entry('gitlab', project=True), entry('gitlab', project='07'),
                   entry('gitlab', project='team/project'), entry('jenkins', project='folder/job'),
                   entry('servicenow', project='task'), entry('patch', base_url=BASE),
                   entry('webhook', headers=AUTH), entry(token_env='HOST_SECRET')]
        for headers in ({}, [], {'Host': 'other'}, {'Cookie': 'private'}, {'PRIVATE-TOKEN': 'token'},
                        {'Authorization': 'Bearer $HOST_SECRET'}, {'Authorization': 'Bearer a\r\nHost: b'},
                        {'Authorization': ['token']}, dict(AUTH, Cookie='private')):
            invalid.append(entry(headers=headers))
        for item in invalid:
            with self.subTest(item=item):
                self.write(entry('patch', id='ok'), item)
                self.check_error(503, self.profiles)
        self.https.assert_not_called()

    def test_only_explicit_https_authority_and_clean_path_prefix(self):
        for url in (None, OTHER + '?', 'http://host', '//host', 'https://', 'https://host:0',
                    'https://host:70000', 'https://host:', 'https://user:pass@host', 'https://@host',
                    'https://[::1]other', 'https://host\\other', 'https://host%2fother',
                    'https://host/path?x', 'https://host#', 'https://host//',
                    'https://host/a/../b', 'https://host/%2e', 'https://host/\nx', 'https://a..b'):
            with self.subTest(url=url):
                self.write(entry(base_url=url))
                self.check_error(503, self.profiles)
        self.https.assert_not_called()

    def reply(self, body=b'{"id":42}', status=200, media='application/json', **headers):
        reply = BytesIO(body)
        reply.status = status
        reply.headers = Message()
        reply.headers['Content-Type'] = media
        for key, value in headers.items():
            reply.headers[key] = value
        reply.getheader = reply.headers.get
        self.https.return_value.getresponse.return_value = reply
        return reply

    def test_fixed_get_per_adapter_including_project_and_fields(self):
        fields = '?sysparm_fields=sys_id,sys_class_name,state,sys_updated_on'
        cases = [
            (entry(), ISSUE + '?fields=status,resolution,updated'),
            (entry('servicenow'), '/api/now/table/change_request/' + 'a' * 32 + fields + ',close_code'),
            (entry('servicenow', project='incident'), '/api/now/table/incident/' + 'b' * 32 + fields),
            (entry('gitlab', headers={'PRIVATE-TOKEN': 'fake-token'}), '/api/v4/projects/7/pipelines/42'),
            (entry('jenkins', headers={'Authorization': 'Basic ZmFrZQ=='}),
             '/job/release.1/42/api/json?tree=number,url,building,result')]
        for item, path in cases:
            with self.subTest(kind=item['kind'], project=item['project']):
                self.https.reset_mock()
                self.write(item)
                profile = self.resolve(item['id'])
                self.assertEqual(profile['base_url'], BASE)
                self.assertEqual(profile['project'], str(item['project']))
                reply = self.reply(media='application/json; charset=utf-8', **{'Content-Length': '9'})
                self.assertEqual(registry.get_json(profile, path), {'id': 42})
                self.https.assert_called_once_with('service.example.invalid', 8443, timeout=8,
                                                   context=self.tls.return_value)
                conn = self.https.return_value
                conn.request.assert_called_once_with('GET', '/gateway/v1' + path, headers={
                    'Accept': 'application/json', 'User-Agent': 'TraceLens', **item['headers']})
                conn.close.assert_called_once()
                self.assertTrue(reply.closed)

    def test_ipv6_default_port_and_minimal_build_fields(self):
        self.write(entry('jenkins', base_url='https://[2001:db8::1]'))
        self.reply()
        registry.get_json(self.resolve('jenkins'), '/job/release.1/42/api/json')
        self.assertEqual(self.https.call_args.args, ('2001:db8::1', 443))
        self.assertEqual(self.https.return_value.request.call_args.args,
                         ('GET', '/job/release.1/42/api/json?tree=number,url,building,result'))

    def test_user_supplied_destinations_and_non_record_paths_never_connect(self):
        profile = self.resolve()
        self.check_error(403, registry.get_json, dict(profile), ISSUE)
        profile['base_url'] = OTHER
        self.check_error(409, registry.get_json, profile, ISSUE)
        self.write(*(entry(k) for k in (*PROJECTS, 'patch', 'webhook')))
        for kind, paths in {
            'jira': [BASE + ISSUE, '//host' + ISSUE, '/rest/api/3/issue/OTHER-42',
                     ISSUE + '/comments', ISSUE + '#', ISSUE + '?fields=description',
                     ISSUE + '%2f', ISSUE + '\n', ISSUE + '?fields=status,resolution,updated&x=1',
                     '/rest/api/3/issue/../OPS-42', '/rest/api/3/issue/OPS-0', '/rest/api/3/search'],
            'servicenow': ['/api/now/table/incident/' + 'a' * 32, '/api/now/table/change_request/',
                           '/api/now/table/change_request/' + 'b' * 32 + '?sysparm_fields=description'],
            'gitlab': ['/api/v4/projects/8/pipelines/42', '/api/v4/projects/7/pipelines/42/jobs',
                       '/api/v4/projects/7/pipelines/42?x', '/api/v4/projects/7/pipelines/042'],
            'jenkins': ['/job/release.1/42/consoleText', '/job/releaseX1/42/api/json',
                        '/job/release.1/42/api/json?tree=artifacts', '/job/release.1/build'],
            'webhook': [ISSUE], 'patch': [ISSUE],
        }.items():
            for path in paths:
                with self.subTest(kind=kind, path=path):
                    self.check_error(403, registry.get_json, self.resolve(kind), path)
        self.https.assert_not_called()

    def test_redirects_oversize_malformed_and_ambiguous_responses_are_rejected(self):
        profile = self.resolve()
        for opts in (dict(status=302, Location=OTHER), dict(status=307, Location=BASE),
                     dict(status=401, body=b'private-body'), dict(media='text/html'),
                     {'Content-Length': '1048577'}, {'Content-Length': '10'},
                     {'Content-Encoding': 'gzip'}, dict(body=b' ' * 1048576 + b'{}'),
                     dict(body=b'[]'), dict(body=b'{"id":1,"id":42}'), dict(body=b'{"v":NaN}'),
                     dict(body=b'{"id":' + b'1' * 1000 + b'}'), dict(body=b'{"v":"\xff"}'),
                     dict(body=b'[' * 1500), dict(body=b'private-body')):
            with self.subTest(params=list(opts)):
                self.https.reset_mock()
                reply = self.reply(**opts)
                self.check_error(502, registry.get_json, profile, ISSUE)
                self.https.assert_called_once()
                self.https.return_value.request.assert_called_once()
                self.https.return_value.close.assert_called_once()
                self.assertTrue(reply.closed)

    def test_network_errors_and_elapsed_time_are_bounded_and_redacted(self):
        profile = self.resolve()
        conn = self.https.return_value
        for error in (TimeoutError, HTTPException, ssl.SSLError):
            self.https.reset_mock()
            conn.request.side_effect = error(BASE + ' synthetic-secret')
            self.check_error(502, registry.get_json, profile, ISSUE)
            conn.close.assert_called_once()
        conn.request.side_effect = None
        self.reply()
        with patch.object(registry.time, 'monotonic', side_effect=[0, 1, 13]):
            self.check_error(502, registry.get_json, profile, ISSUE)
