"""Synthetic CMDB regressions. The service is usable before the shell is wired."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens import asset_inventory, ownership
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError

FINANCE = 'synthetic-192.0.2.10'
CSV = ('\ufeff部门编号,部门,工号,姓名,资产ID,IP地址,采集节点,忽略\r\n'
       'D1,财务组,E01,周宁,synthetic-192.0.2.10,192.0.2.10,演练节点,不应落盘\r\n'
       'D2,平台组,E02,周宁,synthetic-192.0.2.10,,,不应落盘\r\n'
       'D1,财务组,E01,周宁,asset_id=synthetic-192.0.2.10,192.0.2.10,演练节点,重复\r\n'
       'D2,平台组,E03,许清,synthetic-192.0.2.20,,,\r\n'
       'D3,运维组,E04,林远,,192.0.2.30,,\r\n')
MAPPING = dict(org_id='部门编号', org_name='部门', person_id='工号', person_name='姓名',
               asset_id='资产ID', ip='IP地址', node='采集节点')


def setup_demo(app):
    app.post('/api/mode', {'mode': 'demo'})
    app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
    return ownership.Ownership(app)


def base(board):
    return {k: board[k] for k in ('scope', 'workspace', 'rev')}


def finance(board):
    asset, = [i for i in board['items'] if i['asset_id'] == FINANCE]
    return asset


def decision(board, person='E01'):
    item = finance(board)
    body = dict(base(board), id=item['id'], basis=item['basis'], note='核对合成资产与工号')
    if person is not None:
        body['person_id'] = person
    return body


def preview(service, content=CSV, version=1, mapping=MAPPING):
    args = dict(base(service.dashboard()), content=content, mapping=mapping, version=version)
    result = service.dispatch('preview', args)
    return result, dict(args, digest=result['digest'], confirm=True)


def apply_snapshot(service, **values):
    return service.dispatch('import', preview(service, **values)[1])


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.root = folder.name
        self.addCleanup(folder.cleanup)
        env = patch.dict(os.environ, clear=True)
        env.start()
        self.addCleanup(env.stop)
        guard = patch('socket.create_connection', side_effect=AssertionError('unexpected network call'))
        calls = guard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(calls.assert_not_called)
        self.app = Application(Storage(self.root))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.service = setup_demo(self.app)
        self.start = self.service.dashboard()

    def reject(self, status, action, args):
        with self.assertRaises(AppError) as error:
            self.service.dispatch(action, args)
        self.assertEqual(error.exception.status, status)

    def test_csv_preview_import_disambiguation_revoke_and_restart(self):
        initial = self.app.get('/api/assets')
        account = self.app.desk.info()
        header = self.service.dispatch('columns', dict(base(self.start), content=CSV))
        self.assertEqual((header['total'], header['mapping']), (5, MAPPING))
        self.assertNotIn('不应落盘', str(header))
        p, args = preview(self.service)
        self.assertEqual(p['stats'], dict(added=4, removed=0, matched=3, ambiguous=1, stale=0, duplicates=1))
        self.assertEqual(self.service.dashboard(), self.start)
        self.assertEqual(self.service.dispatch('import', args)['rev'], 1)
        board = self.service.dashboard()
        self.assertEqual(finance(initial)['id'], finance(board)['id'])
        self.assertEqual(finance(board)['state'], 'ambiguous')
        self.assertEqual([p['person_id'] for p in finance(board)['candidates']], ['E01', 'E02'])
        self.assertEqual({i['state'] for i in board['items']}, {'ambiguous', 'pending', 'blocked', 'unmatched'})
        self.reject(400, 'confirm', decision(board, '周宁'))
        self.reject(400, 'confirm', decision(board, 'E03'))
        self.reject(409, 'revoke', decision(board, None))
        self.service.dispatch('confirm', decision(board, 'E02'))
        restarted = ownership.Ownership(Application(Storage(self.root)))
        done = restarted.dashboard()
        self.assertEqual(finance(done)['decision']['person']['org_name'], '平台组')
        self.assertEqual(finance(done)['state'], 'confirmed')
        self.reject(409, 'confirm', decision(board))
        self.reject(409, 'confirm', decision(done))
        restarted.dispatch('revoke', decision(done, None))
        final = self.service.dashboard()
        self.assertIsNone(finance(final)['decision'])
        self.assertEqual(finance(final)['state'], 'ambiguous')
        self.assertEqual([(e['rev'], e['action'], e['actor']) for e in final['history']],
                         [(1, 'import', 'local'), (2, 'confirm', 'local'), (3, 'revoke', 'local')])
        self.assertEqual(final['history'][-1]['person'], final['history'][-2]['person'])
        self.assertEqual(self.app.get('/api/assets')['items'], initial['items'])
        self.assertEqual(self.app.desk.info(), account)
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_ownership').fetchone()
        self.assertNotIn('不应落盘', raw)
        self.assertNotIn('content', raw)

    def test_json_custom_columns_aliases_and_weak_or_conflicting_identity(self):
        key = finance(self.start)['id']
        weak = next(i for i in self.start['items'] if not i['stable'])
        rows = [dict(division=9, title='测试组', uid=i+1, member='相同姓名', **values)
                for i, values in enumerate([
                    dict(trace=key), dict(code=FINANCE), dict(code='asset_id='+FINANCE),
                    dict(code='id='+FINANCE), dict(code='192.0.2.10'), dict(ip='192.0.2.10'),
                    dict(code='uuid=192.0.2.10'), dict(trace=weak['id']), dict(trace=key, code='other'),
                    dict(code=FINANCE, ip='192.0.2.99'), dict(code=FINANCE, node='其他节点'), {},
                    dict(trace='a'*32), dict(code='unknown')])]
        mapping = dict(org_id='division', org_name='title', person_id='uid', person_name='member',
                       trace_id='trace', asset_id='code', node='node', ip='ip')
        p, args = preview(self.service, json.dumps(rows), mapping=mapping)
        self.assertEqual({r['person_id']: r['match'] for r in p['rows']},
                         dict(zip(map(str, range(1, 15)), ['matched']*3+['missing', 'weak', 'weak', 'weak',
                             'conflict', 'mismatch', 'mismatch', 'mismatch', 'directory', 'missing', 'weak'])))
        self.assertTrue(all(r['id'] is None for r in p['rows'] if r['match'] != 'matched'))
        self.service.dispatch('import', args)
        board = self.service.dashboard()
        self.assertEqual({r['person_id'] for r in finance(board)['candidates']}, {'1', '2', '3'})
        self.assertTrue(all(not r['candidates'] for r in board['items'] if r['id'] != key))
        raw = asset_inventory.collect(self.app, DEMO_SOURCE)
        for asset in raw:
            asset['conflict'] = True
        with patch.object(asset_inventory, 'collect', return_value=raw):
            self.assertFalse(finance(self.service.dashboard())['candidates'])
            self.reject(409, 'confirm', decision(board))

    def test_offline_inventory_shared_ip_never_creates_candidates(self):
        self.app.post('/api/mode', {'mode': 'live'})
        records = [dict(asset_id=key, node='edge', ip='192.0.2.90') for key in ('lab-a', 'lab-b')]
        records.append(dict(asset_id='lab-c', node='edge', ip='192.0.2.91'))
        request = dict(scope=OFFLINE, kind='inventory', source='合成台账', content=json.dumps(records))
        result = self.app.post('/api/vulns/preview', request)
        self.app.post('/api/vulns/import', dict(request, digest=result['digest'], confirm=True))
        data = [dict(org_id='D1', org_name='业务组', person_id='E1', person_name='成员甲', **r)
                for r in records+[{'ip': '192.0.2.91'}]]
        apply_snapshot(self.service, content=json.dumps(data), mapping={k: k for k in data[0]})
        b = self.service.dashboard()
        self.assertEqual(b['scope'], OFFLINE)
        self.assertFalse(b['demo'])
        self.assertCountEqual([r['match'] for r in b['rows']], ['matched', 'weak', 'conflict', 'conflict'])
        linked, = [r for r in b['items'] if r['candidates']]
        self.assertEqual(linked['asset_id'], 'lab-c')
        original = next(i for i in self.app.get('/api/assets')['items'] if i['asset_id'] == 'lab-c')
        self.assertEqual(linked['id'], original['id'])
        self.app.post('/api/mode', {'mode': 'demo'})
        self.assertEqual(self.service.dashboard(), self.start)

    def test_reimport_idempotent_and_versions_never_overwrite_newer_snapshots(self):
        args = preview(self.service)[1]
        self.service.dispatch('import', args)
        retry = self.service.dispatch('import', args)
        self.assertTrue(retry['unchanged'])
        self.assertEqual(retry['rev'], 1)
        self.reject(409, 'import', dict(args, content=CSV.replace('E01', 'E11')))
        self.service.dispatch('confirm', decision(self.service.dashboard()))
        self.reject(409, 'import', args)
        before = self.service.dashboard()
        # Same snapshot, with different encoding, order and ignored columns.
        cleaned = [{k: r[k] for k in ownership.FIELDS} for r in reversed(before['rows'])]
        same = apply_snapshot(self.service, content=json.dumps(cleaned), mapping={k: k for k in cleaned[0]}, version=2)
        self.assertTrue(same['unchanged'])
        self.assertEqual(self.service.dashboard(), before)
        changed = CSV.replace('E01', 'E11')
        body = dict(base(before), mapping=MAPPING, content=changed, version=1)
        self.reject(409, 'preview', body)
        p, args = preview(self.service, changed, 2)
        self.assertEqual((p['stats']['stale'], p['stats']['removed']), (1, 1))
        self.reject(409, 'import', dict(args, content=CSV))
        self.reject(409, 'import', dict(args, confirm=1))
        self.reject(409, 'import', dict(args, version=3))
        self.reject(409, 'import', dict(args, mapping={k: v for k, v in MAPPING.items() if k != 'node'}))
        self.assertEqual(self.service.dashboard(), before)
        self.service.dispatch('import', args)
        self.assertEqual(finance(self.service.dashboard())['state'], 'stale')
        self.reject(409, 'preview', dict(body, rev=3))
        self.reject(409, 'revoke', decision(before, None))
        apply_snapshot(self.service, version=3)
        stale = self.service.dashboard()
        self.assertEqual(finance(stale)['state'], 'stale')
        self.service.dispatch('revoke', decision(stale, None))
        self.assertEqual(finance(self.service.dashboard())['state'], 'ambiguous')

    def test_ledger_edits_invalidate_preview_confirmation_and_decision(self):
        def edit():
            vid = finance(self.app.get('/api/assets'))['findings'][0]['id']
            r = self.app.vulns.store.get(DEMO_SOURCE, vid)
            self.app.post('/api/vulns/update', dict(scope=DEMO_SOURCE, id=vid, rev=r['rev'],
                          status='reviewing', note='更新核对依据 '+str(r['rev'])))

        _, args = preview(self.service)
        edit()
        self.reject(409, 'import', args)
        apply_snapshot(self.service)
        old = self.service.dashboard()
        edit()
        self.reject(409, 'confirm', decision(old))
        self.service.dispatch('confirm', decision(self.service.dashboard()))
        done = self.service.dashboard()
        edit()
        self.assertEqual(finance(self.service.dashboard())['state'], 'stale')
        self.reject(409, 'revoke', decision(done, None))
        with patch.object(asset_inventory, 'collect', return_value=[]):
            board = self.service.dashboard()
            self.assertTrue(finance(board)['missing'])
            self.service.dispatch('revoke', decision(board, None))
            self.assertEqual(self.service.dashboard()['items'], [])

    def test_invalid_files_and_parameters_fail_closed(self):
        args = dict(base(self.start), mapping=MAPPING, content=CSV, version=1)
        self.reject(404, 'grant', args)
        self.reject(400, 'preview', None)
        self.reject(400, 'preview', dict(args, actor='admin'))
        self.reject(400, 'preview', dict(args, roles=['lead']))
        self.reject(409, 'preview', dict(args, workspace='0'*64))
        self.reject(409, 'preview', dict(args, rev=False))
        for version in (0, -1, 1.5, True, '1', 2**53):
            self.reject(400, 'preview', dict(args, version=version))
        for mapping in (None, [], {}, dict(MAPPING, org_id='部门'), dict(MAPPING, role='忽略'),
                        dict(MAPPING, org_id='abc'), dict(MAPPING, org_id=[])):
            self.reject(400, 'preview', dict(args, mapping=mapping))
        for text in ('', '[]', '[{}]', '{}', '[{"a":1,"a":2}]', '[NaN]', 'a,a\n1,1', 'a,b\n1',
                     'a,b\n"bad,2', 'x\n'+'1\n'*2001, '\ud800', CSV.replace('E02', 'E01'),
                     CSV.replace('E01', '未知'), CSV.replace('周宁', '无\x00效'), CSV.replace('D2', 'D1'),
                     CSV.replace('192.0.2.30', 'bad'), CSV.replace('许清', 'https://example.org')):
            with self.subTest(text=text[:16]):
                self.reject(400, 'preview', dict(args, content=text))
        self.reject(413, 'preview', dict(args, content='x'*(ownership.MAX_BYTES+1)))
        self.assertEqual(self.service.dashboard(), self.start)
        apply_snapshot(self.service)
        request = decision(self.service.dashboard())
        for field, value in [('id', []), ('person_id', []), ('note', ' '), ('note', 'x'*501), ('note', '\x00'),
                             ('actor', 'another'), ('responsible', 'other'), ('role', 'lead')]:
            self.reject(400, 'confirm', dict(request, **{field: value}))
        self.reject(404, 'confirm', dict(request, id='f'*32))
        self.reject(409, 'confirm', dict(request, basis='bad'))
        self.assertEqual(self.service.dashboard()['rev'], 1)

    def test_demo_source_actor_and_tenant_bound_to_workspace(self):
        _, args = preview(self.service)
        apply_snapshot(self.service)
        demo = self.service.dashboard()
        self.app.post('/api/mode', dict(mode='live'))
        live = self.service.dashboard()
        self.assertEqual((live['scope'], live['rows'], live['history']), (OFFLINE, [], []))
        self.reject(409, 'confirm', decision(demo))
        self.reject(409, 'import', dict(args, scope=OFFLINE))
        self.app.post('/api/mode', dict(mode='demo'))
        with patch.object(self.app.storage, 'space', SimpleNamespace(slug='separate'), create=True):
            other = self.service.dashboard()
            self.assertFalse(other['rows'])
            self.assertNotEqual(other['workspace'], demo['workspace'])
            self.reject(409, 'import', args)
            self.reject(409, 'import', dict(args, workspace=other['workspace']))
        with patch.object(self.app.desk, 'actor', 'bob'):
            with self.assertRaises(AppError):
                self.service.dashboard()
        self.assertEqual(self.service.dashboard(), demo)

    def test_readonly_auditor_revocation_and_source_change_before_commit(self):
        allowed = {'investigate'}
        identity = SimpleNamespace(permits=lambda actor, *rights: set(rights) <= allowed)
        team = SimpleNamespace(identity=identity, roster=None, review_admins=set())
        args = preview(self.service)[1]
        with patch.object(self.app.desk, 'team', team):
            allowed.clear()
            self.assertFalse(self.service.dashboard()['can_manage'])
            for name, fields in ownership.ACTIONS.items():
                self.reject(403, name, dict(base(self.start), **{k: None for k in fields}))
            allowed.add('investigate')
            with patch.object(self.app.desk, 'info', return_value=dict(roles=['auditor'])):
                self.assertFalse(self.service.dashboard()['can_manage'])
                self.reject(403, 'import', args)
            self.service.dispatch('import', args)
            board = self.service.dashboard()
            pack = ownership.pack

            def revoke(doc):
                allowed.clear()
                return pack(doc)

            with patch.object(ownership, 'pack', side_effect=revoke):
                self.reject(403, 'confirm', decision(board))
            allowed.add('investigate')
            self.assertEqual(self.service.dashboard(), board)
            with patch.object(self.app.intel, 'scope', return_value=DEMO_SOURCE) as active:
                def switch(doc):
                    active.return_value = OFFLINE
                    return pack(doc)

                with patch.object(ownership, 'pack', side_effect=switch):
                    self.reject(409, 'confirm', decision(board))
            self.assertEqual(self.service.dashboard(), board)
            self.service.dispatch('confirm', decision(board))
            done = self.service.dashboard()
            allowed.clear()
            self.reject(403, 'revoke', decision(done, None))
            self.assertEqual(finance(self.service.dashboard()), finance(done))

    def test_competing_writers_and_private_schema(self):
        schema = json.loads(Path(ownership.__file__).with_name('pgschema.json').read_text())['inc_ownership']
        self.assertFalse(schema['shared'])
        with self.app.storage.connect() as db:
            fields = list(db.execute('PRAGMA table_info(inc_ownership)'))
        self.assertEqual([r[1] for r in fields], schema['columns'])
        self.assertEqual([r[1] for r in fields if r[5]], schema['pk'])
        apply_snapshot(self.service)
        board = self.service.dashboard()

        def confirm(person):
            try:
                return self.service.dispatch('confirm', decision(board, person))['rev']
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(confirm, ['E01', 'E02']), [2, 409])
        self.assertEqual(len(self.service.dashboard()['history']), 2)

    def test_route_permissions_when_mounted(self):
        if not hasattr(self.app, 'ownership'):
            self.skipTest('apply ownership wiring patch to check HTTP routing')
        self.assertEqual(permissions('/api/ownership', 'GET', {}), set())
        for action in ownership.ACTIONS:
            self.assertEqual(permissions('/api/ownership/'+action, 'POST', {}), {'investigate'})
        with self.assertRaises(AppError):
            permissions('/api/ownership/grant', 'POST', {})
        self.assertEqual(self.app.get('/api/ownership'), self.start)
        self.assertEqual(self.app.post('/api/ownership/import', preview(self.service)[1])['rev'], 1)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires isolated PostgreSQL')
class PostgresOwnership(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_private_rows_across_tenants_accounts_and_revoked_sessions(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        alice = f.login('alice', f.east)
        bob = f.login('bob', f.east)
        south = f.login('alice', f.south)
        a = setup_demo(f.a.team.workspace('alice'))
        apply_snapshot(a)
        a.dispatch('confirm', decision(a.dashboard()))
        done = a.dashboard()
        for space, actor, session in [(f.b, 'alice', south), (f.a, 'bob', bob)]:
            app = space.team.workspace(actor)
            f.call('/api/mode', session, {'mode': 'demo'})
            with app.storage.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM inc_ownership').fetchone()[0], 0)
            peer = ownership.Ownership(app)
            self.assertFalse(peer.dashboard()['history'])
            self.assertNotEqual(peer.dashboard()['workspace'], done['workspace'])
            with self.assertRaises(AppError):
                peer.dispatch('revoke', decision(done, None))
        self.assertEqual(finance(a.dashboard())['state'], 'confirmed')
        if hasattr(f.a.team.workspace('alice'), 'ownership'):
            member = next(m for m in f.call('/api/identity', alice)[1]['members'] if m['name'] == 'bob')
            f.call('/api/identity/member', alice, dict(member='bob', roles=['auditor'], unit='SOC',
                   profile='operator', rev=member['rev'], revision=member['revision']))
            f.call('/api/ownership', bob, status=401)
            viewer = f.login('bob', f.east)
            self.assertFalse(f.call('/api/ownership', viewer)[1]['can_manage'])
            f.call('/api/ownership/revoke', viewer, decision(done, None), status=403)
            f.call('/api/ownership/revoke', alice, decision(done, None))
            self.assertIsNone(finance(a.dashboard())['decision'])
