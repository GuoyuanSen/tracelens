"""Team ingress, access control, identity migration and signed OIDC fixtures."""
from importlib.util import find_spec
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from tracelens.identity import COOKIE, BIND
from tracelens.oidc import Provider
from tracelens.tdp import AppError
from tracelens.team import Team

ORIGIN = 'https://work.example.org'
OIDC = dict(issuer='https://issuer.example.org/realms/example', client_id='portal', secret='test-only-value')
GROUPS = {'a': dict(profile='operator', roles=['analyst'], unit='SOC'), 'b': dict(profile='read')}


class IdentityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.roster = self.root / 'active'
        self.roster.write_text('alice\nbob\neve\n')
        blocker = patch('tracelens.watch.Watch.start')
        blocker.start()
        self.addCleanup(blocker.stop)
        self.create()

    def create(self, **auth):
        self.team = Team(self.root, ORIGIN, roster=self.roster, review_admins=['alice'], auth=auth)
        self.addCleanup(self.team.stop)
        self.ids = self.team.identity

    def request(self, path, cookie='', token='', body=None, status=200, **kwargs):
        data = json.dumps(body).encode()
        env = dict(HTTP_HOST=urlsplit(ORIGIN).netloc, HTTP_ORIGIN=ORIGIN,
                   PATH_INFO=path, HTTP_COOKIE=cookie, HTTP_X_TRACELENS_TOKEN=token,
                   REQUEST_METHOD='GET' if body is None else 'POST',
                   CONTENT_TYPE='application/json', CONTENT_LENGTH=str(len(data)),
                   **{'wsgi.input': io.BytesIO(data)})
        env.update(kwargs)
        response = []
        raw = b''.join(self.team(env, lambda code, headers: response.extend([code, dict(headers)])))
        self.assertEqual(int(response[0][:3]), status, (path, raw[:100]))
        self.assertEqual(response[1]['Cache-Control'], 'no-store')
        return response[1], json.loads(raw) if raw else None

    def login(self, name):
        headers, _ = self.request('/auth/local', body={}, HTTP_TRACELENSUSER=name, HTTP_X_TRACELENS_LOGIN='1')
        cookie = headers['Set-Cookie']
        for word in (COOKIE, 'Path=/', 'Secure', 'HttpOnly', 'SameSite=Lax'):
            self.assertIn(word, cookie)
        value = cookie.split(';')[0]
        boot = self.request('/api/bootstrap', value)[1]
        self.assertEqual(boot['account'], name)
        return value, boot['token']

    def test_ingress_logout_and_csrf(self):
        self.request('/api/bootstrap', HTTP_TRACELENSUSER='alice', status=401)
        self.request('/auth/local', body={}, HTTP_TRACELENSUSER='alice', status=403)
        self.request('/auth/local', body={}, HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_LOGIN='1',
                     HTTP_ORIGIN='https://other.example.org', status=403)
        first, second = self.login('bob'), self.login('bob')
        self.assertNotEqual(first, second)
        self.request('/auth/logout', first[0], second[1], {}, 403)
        headers, _ = self.request('/auth/logout', *first, {})
        self.assertIn('Max-Age=0', headers['Set-Cookie'])
        self.request('/api/bootstrap', first[0], status=401)
        self.request('/api/identity', *second)
        self.assertEqual(self.request('/api/bootstrap', second[0], HTTP_TRACELENSUSER='alice')[1]['account'], 'bob')

    def test_timeout_background_poll_and_roster(self):
        self.create(idle=1, ttl=1)
        session = self.login('bob')
        start = int(time.time())
        with patch('tracelens.identity.time.time', return_value=start + 40):
            self.request('/api/identity', *session)
        with patch('tracelens.identity.time.time', return_value=start + 61):
            self.request('/api/identity', *session, status=401)
        session = self.login('bob')
        with patch('tracelens.identity.time.time', return_value=start + 40):
            self.request('/api/identity', *session, HTTP_X_TRACELENS_ACTIVITY='1')
        with patch('tracelens.identity.time.time', return_value=start + 64):
            self.request('/api/identity', *session)
        self.roster.write_text('alice\n')
        self.request('/api/identity', *session, status=401)
        self.assertFalse(self.team.workspace('bob').watch.scheduler_allowed())

    def test_privacy_and_revoke(self):
        admin, user = self.login('alice'), self.login('bob')
        panel = self.request('/api/identity', *user)[1]
        self.assertFalse(panel['events'] or panel['members'] or panel['sso'])
        self.assertEqual([s['user'] for s in panel['sessions']], ['bob'])
        all_sessions = self.request('/api/identity', *admin)[1]['sessions']
        self.assertNotIn(user[0].split('=')[1], json.dumps(all_sessions))
        self.request('/api/identity/revoke', *user, {'id': all_sessions[0]['id']}, 403)
        self.request('/api/identity/revoke', *admin, {'id': panel['sessions'][0]['id']})
        self.request('/api/bootstrap', user[0], status=401)
        events = self.request('/api/identity', *admin)[1]['events']
        self.assertEqual(events[0]['action'], 'revoke')

    def test_roles_custom_profiles_and_stale_grants(self):
        admin, user = self.login('alice'), self.login('bob')
        args = dict(member='bob', unit='SOC', roles=['analyst'], rev=0, revision=0)
        self.request('/api/identity/member', *user, args, 403)
        self.request('/api/identity/member', *admin, dict(args, member='alice'), 403)
        self.request('/api/desk/other/configure', *user, args, 404)
        profile = self.request('/api/identity/profile', *admin, dict(label='调查', caps=['investigate']))[1]
        self.request('/api/identity/member', *admin, dict(args, profile=profile['id']))
        self.request('/api/identity/member', *admin, dict(args, profile='standard'), 409)
        self.request('/api/identity', *user, status=401)
        user = self.login('bob')
        self.assertTrue(self.team.workspace('bob').watch.allowed())
        self.assertFalse(self.team.workspace('bob').watch.scheduler_allowed())
        for path in ('config','cases/abc/ai','management/test','playbooks/start','collab/report',
                     'evaluation/execute','mcp/policy','exchange/export'):
            self.request('/api/'+path, *user, {}, 403)
        self.request('/api/cases/abc/export', *user, status=403)
        self.request('/api/identity/profile', *admin, dict(profile, label='调查', caps=[]))
        self.request('/api/identity', *user, status=401)
        self.assertFalse(self.team.workspace('bob').watch.allowed())

    def test_auditor_cannot_mutate(self):
        admin = self.login('alice')
        args = dict(member='bob', profile='standard', roles=['auditor'], rev=0, revision=0)
        self.request('/api/identity/member', *admin, dict(args, roles=['auditor','reviewer']), 400)
        self.request('/api/identity/member', *admin, args)
        user = self.login('bob')
        self.assertTrue(self.request('/api/identity', *user)[1]['events'])
        self.request('/api/investigate', *user, {}, 403)
        self.request('/api/identity/profile', *user, {}, 403)

    def test_mcp_legacy_token_block_and_restore(self):
        admin, user = self.login('alice'), self.login('bob')
        gateway = self.team.workspace('bob').mcp
        gateway.configure(dict(gateway.policy(), enabled=True))
        key = gateway.issue(dict(name='SDK', mode='demo', days=1))['token']
        with gateway.storage.connect() as db:
            db.execute('DELETE FROM mcp_identity_epoch')
        gateway.authenticate(key)
        for revision, enabled in enumerate((False, True)):
            self.request('/api/identity/enabled', *admin, dict(member='bob', enabled=enabled, rev=revision, revision=0))
            self.request('/api/identity', *user, status=401)
            with self.assertRaises(AppError):
                gateway.authenticate(key)
        self.login('bob')
        self.assertFalse(gateway.status()['tokens'][0]['active'])
        gateway.authenticate(gateway.issue(dict(name='New', mode='demo', days=1))['token'])

    def claims(self, sub='stable', groups=('b','a')):
        return dict(sub=sub, groups=list(groups), expires=int(time.time())+300, display='bob')

    def test_groups_do_not_link_by_name_and_loss_of_access_revokes(self):
        self.create(mode='hybrid', oidc=OIDC, groups=GROUPS)
        logged = self.ids.enterprise_login(self.claims(), {})[1].split(';')[0]
        self.assertEqual(len(self.team.accounts()), 4)
        s = self.request('/api/bootstrap', logged)[1]
        name = s['account']
        self.assertTrue(name.startswith('sso_'))
        self.assertIn('automate', s['permissions'])
        self.assertNotIn('configure', s['permissions'])
        data = self.request('/api/identity', *self.login('alice'))[1]
        self.assertNotIn(OIDC['secret'], json.dumps(data))
        self.assertNotIn('stable', json.dumps(data))
        self.assertIsNone(self.ids.enterprise_login(self.claims(groups=[]), {}))
        self.request('/api/bootstrap', logged, status=401)
        self.assertNotIn(name, self.team.accounts())
        self.ids.enterprise_login(self.claims(groups=['b']), {})
        self.assertIn(name, self.team.accounts())
        self.assertEqual(self.ids.capabilities(name), [])

    def test_legacy_binding_cannot_fall_back_or_change_subject(self):
        old = self.login('bob')
        self.request('/api/mode', *old, {'mode':'demo'})
        folder = self.team.workspace('bob').storage
        org = self.ids.org_id
        self.create(mode='hybrid', oidc=OIDC, groups=GROUPS, bindings={'stable':'bob'})
        self.assertEqual(org, self.ids.org_id)
        self.assertNotIn('bob', self.team.accounts())
        with self.assertRaises(AppError):
            self.ids.local_login('bob', {})
        logged = self.ids.enterprise_login(self.claims(groups=[]), {})[1].split(';')[0]
        boot = self.request('/api/bootstrap', logged)[1]
        self.assertEqual(boot['account'], 'bob')
        self.assertEqual(boot['config']['mode'], folder.config()['mode'])
        self.roster.write_text('alice\n')
        self.request('/api/bootstrap', logged, status=401)
        self.roster.write_text('alice\nbob\n')
        self.create(mode='hybrid', oidc=OIDC, groups=GROUPS, bindings={'other':'bob'})
        with self.assertRaises(AppError):
            self.ids.enterprise_login(self.claims(sub='other'), {})
        with self.assertRaises(AppError):
            self.ids.enterprise_login(self.claims(), {})

    def test_oidc_only_and_break_glass(self):
        self.create(mode='oidc', oidc=OIDC, emergency=['alice'])
        self.assertEqual(self.team.accounts(), {'alice'})
        with self.assertRaises(AppError):
            self.ids.local_login('bob', {})
        self.assertEqual(self.request('/api/identity', *self.login('alice'))[1]['sessions'][0]['method'], 'emergency')
        with self.assertRaises(ValueError):
            self.create(mode='oidc', oidc=OIDC, emergency=['bob'])
        with self.assertRaises(ValueError):
            self.create(mode='oidc', oidc=OIDC, emergency=['alice'], bindings={'stable':'alice'})

    def test_browser_bound_callback_and_fail_closed(self):
        self.create(mode='hybrid', oidc=OIDC, groups=GROUPS)
        provider = self.ids.provider
        with patch.object(provider, 'begin', return_value=('https://issuer.example.org/start','a'*42)):
            headers, _ = self.request('/auth/start', body={})
        bind = headers['Set-Cookie'].split(';')[0]
        self.assertTrue(bind.startswith(BIND+'='))
        with patch.object(provider, 'finish', return_value=self.claims()) as finish:
            headers, _ = self.request('/auth/callback', bind, status=303, QUERY_STRING='code=example')
            finish.assert_called_once_with('code=example','a'*42)
            self.assertEqual(headers['Location'], '/')
        with patch.object(provider, 'finish', side_effect=ValueError(OIDC['secret'])):
            headers, _ = self.request('/auth/callback', bind, status=303)
            self.assertEqual(headers['Location'], '/login?error=identity')
        self.assertNotIn(OIDC['secret'], json.dumps(self.request('/api/identity', *self.login('alice'))[1]))


class OidcTests(unittest.TestCase):
    def setUp(self):
        self.provider = Provider(ORIGIN, OIDC)
        self.meta = dict(issuer=OIDC['issuer'], authorization_endpoint=OIDC['issuer']+'/auth',
                         token_endpoint=OIDC['issuer']+'/token', jwks_uri=OIDC['issuer']+'/keys',
                         response_types_supported=['code'], id_token_signing_alg_values_supported=['RS256'],
                         token_endpoint_auth_methods_supported=['client_secret_post'])

    def test_discovery_and_tenant_validation(self):
        for invalid in (dict(issuer='https://wrong.example.org'),
                        dict(token_endpoint='https://other.example.org/token'),
                        dict(jwks_uri='http://issuer.example.org/keys'),
                        dict(code_challenge_methods_supported=['plain'])):
            with patch.object(self.provider, 'fetch', return_value=dict(self.meta, **invalid)):
                with self.assertRaises((ValueError, AppError)):
                    self.provider.discovery()
        for issuer in ('http://issuer.example.org', 'https://issuer.example.org/common/v2.0'):
            with self.assertRaises(ValueError):
                Provider(ORIGIN, dict(OIDC, kind='entra', issuer=issuer))
        issuer = 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0'
        self.assertEqual(Provider(ORIGIN, dict(OIDC, kind='entra', issuer=issuer)).issuer, issuer)

    def test_pkce_state_nonce_and_single_use(self):
        p = self.provider
        with patch.object(p, 'discovery', return_value=self.meta):
            url, browser = p.begin()
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query['code_challenge_method'], ['S256'])
        self.assertEqual(query['redirect_uri'], [ORIGIN+'/auth/callback'])
        self.assertNotIn(OIDC['secret'], url)
        callback = 'code=abc&state='+query['state'][0]
        for raw, cookie in ((callback, 'wrong'), (callback+'&state=more', browser),
                            (callback+'&iss=https://other.example.org', browser)):
            with self.assertRaises(AppError):
                p.finish(raw, cookie)
        with patch.object(p, 'fetch', side_effect=[{'id_token':'token'},{'keys':[]}]) as fetch, \
             patch.object(p, 'verify') as verify:
            p.finish(callback, browser)
            verify.assert_called_once_with('token', query['nonce'][0], {'keys':[]})
            posted = parse_qs(fetch.call_args_list[0].args[1].decode())
            self.assertNotIn(posted['code_verifier'][0], url)
            self.assertEqual(posted['redirect_uri'], query['redirect_uri'])
            with self.assertRaises(AppError):
                p.finish(callback, browser)

    def test_pending_expires(self):
        with patch.object(self.provider, 'discovery', return_value=self.meta):
            url, browser = self.provider.begin()
        state = parse_qs(urlsplit(url).query)['state'][0]
        with patch('tracelens.oidc.time.time', return_value=time.time()+310):
            with self.assertRaises(AppError):
                self.provider.finish('state='+state+'&code=demo', browser)

    @unittest.skipUnless(find_spec('jwt') and find_spec('cryptography'), 'Team OIDC dependencies only')
    def test_signed_claims_mfa_and_audience(self):
        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
        jwks = {'keys':[dict(key, kid='test', use='sig')]}
        p = Provider(ORIGIN, dict(OIDC, require_mfa=True, acr=['high']))
        now = int(time.time())
        claims = dict(sub='opaque', iss=p.issuer, aud=p.client, exp=now+300, iat=now, nonce='login',
                      amr=['mfa'], groups=['a'])

        def signed(**extra):
            return jwt.encode(dict(claims, **extra), private, algorithm='RS256', headers={'kid':'test'})

        self.assertEqual(p.verify(signed(), 'login', jwks)['groups'], ['a'])
        self.assertEqual(p.verify(signed(amr=[], acr='high'), 'login', jwks)['sub'], 'opaque')
        for diff in (dict(amr=[]), dict(amr=['pwd'], acr='low'), dict(nonce='different'),
                     dict(exp=now-5), dict(iat=now-610), dict(iss='wrong'), dict(groups='a'),
                     dict(aud='wrong'), dict(azp='wrong'), dict(aud=[p.client,'other'])):
            with self.subTest(diff=diff), self.assertRaises((AppError, jwt.InvalidTokenError)):
                p.verify(signed(**diff), 'login', jwks)
        with self.assertRaises(AppError):
            p.verify(signed(), 'login', {'keys':[]})
