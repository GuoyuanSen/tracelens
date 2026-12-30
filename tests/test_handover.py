"""Temporary workspaces only. No external platform calls."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from test_tickets import create, envelope, manual
from tracelens import handover
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def request(board, **kwargs):
    row, = board['items']
    body = {k: board[k] for k in ('scope', 'actor', 'workspace')}
    body.update({k: row[k] for k in ('id', 'rev', 'version')}, confirm=True)
    return dict(body, **kwargs)


def ids(item):
    return {k: item[k] for k in ('key', 'digest')}


class HandoverTests(unittest.TestCase):
    def start(self, context):
        result = context.start()
        self.addCleanup(context.stop)
        return result

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.start(patch.dict(os.environ, {}, clear=True))
        self.start(patch('tracelens.watch.Watch.start'))
        network = self.start(patch('socket.create_connection', side_effect=AssertionError('unexpected network')))
        self.addCleanup(network.assert_not_called)
        self.at = int(time.time())
        self.start(patch('tracelens.handover.now', side_effect=lambda: self.at))
        self.app = Application(Storage(self.root / 'local'))
        self.order = create(self.app)
        self.owner = handover.Handover(self.app)

    def team(self):
        self.roster = self.root / 'roster'
        self.roster.write_text('alice\nbob\ncarol\ndave\n')
        self.org = Team(self.root / 'team', 'https://synthetic.invalid', roster=self.roster)
        self.addCleanup(self.org.stop)
        with self.org.identity.connect(True) as db:
            for name, role, unit in [('alice','lead','运营'), ('bob','analyst','研发'), ('carol','lead','运维'),
                                     ('dave','analyst','研发')]:
                db.execute('INSERT INTO members VALUES(?,?,?,1)', (name, json.dumps([role]), unit))
        self.app = self.org.workspace('alice')
        self.order = create(self.app, 'bob')
        self.owner = handover.Handover(self.app)
        self.others = {}
        for name in ('bob','carol','dave'):
            target = self.org.workspace(name)
            target.post('/api/mode', {'mode':'demo'})
            self.others[name] = handover.Handover(target)
        self.link()
        return self.others['bob']

    def ticket(self, name, **params):
        body = envelope(self.app.tickets.dashboard(), self.order)
        return self.app.tickets.dispatch(name, dict(body, **params))

    def link(self):
        self.ticket('link', **manual())

    def row(self):
        row, = self.owner.dashboard()['items']
        return row

    def do(self, name, service=None, **params):
        service = service or self.owner
        return service.dispatch(name, request(service.dashboard(), **params))

    def offer(self, recipient='bob'):
        token = self.row()['candidates'][recipient]['candidate']
        return self.do('offer', recipient=recipient, candidate=token)

    def error(self, code, fn, *args, **params):
        with self.assertRaises(AppError) as err:
            fn(*args, **params)
        self.assertEqual(err.exception.status, code, str(err.exception))

    def queue(self, message='progress'):
        self.do('authorize', kind=handover.MESSAGES[message]['kind'])
        preview = self.do('preview', message=message)
        self.do('confirm', **ids(preview))
        return ids(preview)

    def raw(self):
        with self.app.desk.connect() as db:
            return [list(db.execute('SELECT * FROM '+t)) for t in
                    ('inc_repair_orders','inc_tickets','inc_vulns','desk.jobs','inc_integrations','desk.inbox')]

    def test_approval_is_separate_per_kind_and_one_shot(self):
        self.assertEqual(self.owner.dashboard()['items'], [])
        self.link()
        before = self.raw()
        self.assertIsNone(self.row()['grant'])
        self.error(409, self.do, 'preview', message='progress')
        self.error(400, self.do, 'authorize', kind='close')
        self.do('authorize', kind='evidence')
        self.error(409, self.do, 'preview', message='progress')
        self.error(400, self.do, 'preview', message='https://example.invalid')
        self.error(400, self.do, 'preview', message='report', text='private')
        preview = self.do('preview', message='report')
        key = ids(preview)
        self.error(409, self.do, 'claim', **key)
        self.error(409, self.do, 'confirm', **dict(key, digest='x'*64))
        body = request(self.owner.dashboard(), **key)
        self.owner.dispatch('confirm', body)
        self.assertTrue(self.owner.dispatch('confirm', body)['duplicate'])
        self.error(409, self.do, 'preview', message='report')
        packet = self.do('claim', **key)['packet']
        self.assertEqual(packet['kind'], 'evidence')
        self.assertNotIn(packet['delivery'], str(self.row()))
        self.assertEqual(self.do('validate', packet=json.dumps(packet))['expires'], packet['expires'])
        self.error(409, self.do, 'validate', packet=json.dumps(dict(packet, delivery='a'*32)))
        self.assertEqual(packet['text'], handover.MESSAGES['report']['text'])
        self.assertEqual(packet['ref'], 'OPS-42')
        self.assertTrue(packet['demo'])
        for private in ('local', DEMO_SOURCE, self.order['id'], self.order['job'], self.order['vid'],
                        self.order['goal'], self.order['baseline']['asset_id'], self.order['baseline']['cve']):
            self.assertNotIn(private, json.dumps(packet, ensure_ascii=False))
        self.error(409, self.do, 'claim', **key)
        self.assertEqual(self.row()['outbox'][0]['state'], 'unknown')
        receipt = self.do('simulate', packet=json.dumps(packet), outcome='applied')['receipt']
        self.assertEqual(self.do('simulate', packet=json.dumps(packet), outcome='rejected')['receipt'], receipt)
        with self.app.storage.connect() as db:
            rows = list(db.execute('SELECT doc FROM inc_handover_demo WHERE scope=?', (DEMO_SOURCE,)))
        self.assertEqual([json.loads(raw) for raw, in rows], [dict(packet=packet, result=receipt)])
        body = request(self.owner.dashboard(), **key, receipt=json.dumps(receipt))
        self.owner.dispatch('import', body)
        self.owner = handover.Handover(self.app)
        self.assertTrue(self.owner.dispatch('import', body)['duplicate'])
        self.error(409, self.do, 'preview', message='report')
        self.assertEqual(self.row()['outbox'][0]['state'], 'applied')
        self.assertEqual([x['action'] for x in self.row()['history']],
                         ['authorize','preview','confirm','claim','validate','simulate','simulate','import'])
        self.assertEqual(before, self.raw())

    def test_unknown_lookup_expiry_and_rejection(self):
        self.link()
        key = self.queue()
        packet = self.do('claim', **key)['packet']
        reply = self.do('simulate', packet=json.dumps(packet), outcome='lost')['receipt']
        self.assertEqual(reply['state'], 'unknown')
        self.at += 10
        self.do('import', **key, receipt=json.dumps(reply))
        self.error(409, self.do, 'preview', message='progress')
        self.at += handover.GRANT_TTL
        self.error(409, self.do, 'lookup', **key)
        self.do('authorize', kind='comment')
        query = self.do('lookup', **key)['packet']
        self.assertEqual(query['mode'], 'lookup')
        self.assertNotIn('text', query)
        receipt = self.do('simulate', packet=json.dumps(query), outcome='lookup')['receipt']
        self.assertEqual(receipt['state'], 'applied')
        self.do('import', **key, receipt=json.dumps(receipt))
        second = ids(self.do('preview', message='review'))
        self.do('confirm', **second)
        packet = self.do('claim', **second)['packet']
        failed = self.do('simulate', packet=json.dumps(packet), outcome='rejected')['receipt']
        self.do('import', **second, receipt=json.dumps(failed))
        self.assertEqual(self.row()['outbox'][1]['state'], 'rejected')
        self.assertNotEqual(self.do('preview', message='review')['key'], second['key'])

    def test_invalid_or_conflicting_results_and_no_implicit_success(self):
        self.link()
        key = self.queue()
        self.error(409, self.do, 'import', **key, receipt='{}')
        packet = self.do('claim', **key)['packet']
        self.error(409, self.do, 'simulate', packet=json.dumps(dict(packet, text='private')), outcome='applied')
        reply = self.do('simulate', packet=json.dumps(packet), outcome='applied')['receipt']
        for change in [dict(ref='OPS-43'), dict(key='a'*32), dict(receipt='b'*32), dict(delivery='c'*32), dict(state='rejected'),
                       dict(observed=self.at+1), dict(observed=self.at-1), dict(digest='d'*64), dict(format='other')]:
            self.error(409, self.do, 'import', **key, receipt=json.dumps(dict(reply, **change)))
        for bad in [None, 'x'*4097, '[]', '{"key":"x",'+json.dumps(reply)[1:],
                    json.dumps(dict(reply, observed=True)), json.dumps(dict(reply, state='closed')),
                    json.dumps(dict(reply, url='https://example.invalid'))]:
            self.error(400, self.do, 'import', **key, receipt=bad)
        self.do('import', **key, receipt=json.dumps(reply))
        self.error(409, self.do, 'import', **key, receipt=json.dumps(dict(reply, state='unknown', receipt=None)))

    def test_revoke_expiry_binding_and_ledger_versions(self):
        link = self.app.integrations.dispatch('bind', dict(scope=DEMO_SOURCE, order_id=self.order['id'],
                                              profile='demo-jira', ref='OPS-42', confirm=True))
        self.ticket('link', binding=link['id'], binding_rev=link['rev'], task='review', ref=link['ref'])
        self.do('authorize', kind='comment')
        first = ids(self.do('preview', message='progress'))
        self.at += handover.PREVIEW_TTL
        self.error(409, self.do, 'confirm', **first)
        self.do('revoke')
        key = self.queue()
        self.do('revoke')
        self.do('authorize', kind='comment')
        self.error(409, self.do, 'claim', **key)
        second = ids(self.do('preview', message='progress'))
        self.do('confirm', **second)
        with patch('tracelens.integration_registry.resolve', side_effect=AppError('private profile', 403)):
            self.assertNotIn('private profile', str(self.owner.dashboard()))
            self.error(409, self.do, 'claim', **second)
        self.app.integrations.dispatch('pause', dict(scope=DEMO_SOURCE, id=link['id'], rev=link['rev'], confirm=True))
        self.assertTrue(self.row()['blocked'])
        self.error(409, self.do, 'claim', **second)
        self.ticket('revoke')
        self.link()
        self.error(409, self.do, 'claim', **second)
        self.app.repairs.dispatch('cancel', dict(scope=DEMO_SOURCE, id=self.order['id'], rev=self.order['rev'], note='撤回'))
        self.error(409, self.do, 'authorize', kind='comment')

    def test_receive_only_visible_task_and_minimal_round_trip(self):
        bob = self.team()
        self.assertEqual(set(self.row()['candidates']), {'bob','carol'})
        self.error(403, self.do, 'offer', recipient='dave', candidate='x')
        self.offer()
        self.assertEqual(self.others['carol'].dashboard()['items'], [])
        self.assertEqual(self.others['dave'].dashboard()['items'], [])
        row, = bob.dashboard()['items']
        self.assertEqual(row['handoff']['stage'], 'offered')
        for private in ('OPS-42', self.order['id'], self.order['vid'], self.order['goal'], 'outbox', 'history',
                        self.order['baseline']['asset_id']):
            self.assertNotIn(private, json.dumps(row, ensure_ascii=False))
        self.error(404, self.do, 'authorize', bob, kind='comment')
        self.error(409, self.do, 'propose', bob, message='progress')
        before = self.raw()
        self.do('accept', bob)
        self.error(409, self.do, 'accept', bob)
        self.do('propose', bob, message='report')
        self.assertEqual(self.row()['handoff']['message'], 'report')
        self.assertEqual(self.row()['history'][-1]['actor'], 'bob')
        key = self.queue('report')
        old = request(bob.dashboard())
        self.offer('carol')
        self.assertFalse(bob.dashboard()['items'])
        self.error(403, bob.dispatch, 'return', old)
        self.error(409, self.do, 'claim', **key)
        self.do('accept', self.others['carol'])
        self.do('return', self.others['carol'])
        self.assertIsNone(self.row()['handoff'])
        self.assertEqual(before, self.raw())

    def test_stale_assignment_revoke_and_restored_roles_do_not_resurrect_transfer(self):
        bob = self.team()
        self.offer()
        stale = request(bob.dashboard())
        with self.org.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='bob'")
        self.assertFalse(bob.dashboard()['items'])
        self.error(403, bob.dispatch, 'accept', stale)
        with self.org.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='standard',rev=rev+1 WHERE name='bob'")
        self.assertFalse(bob.dashboard()['items'])
        self.do('recall')
        self.offer()
        self.ticket('revoke')
        self.assertFalse(bob.dashboard()['items'])
        self.link()
        self.assertFalse(bob.dashboard()['items'])
        self.do('recall')
        self.offer()
        self.app.repairs.dispatch('move', dict(scope=DEMO_SOURCE, id=self.order['id'], rev=self.order['rev'],
                                               note='变更责任', assignee='dave'))
        self.assertFalse(bob.dashboard()['items'])
        self.assertTrue(self.row()['blocked'])
        self.error(409, self.do, 'authorize', kind='comment')

    def test_read_only_missing_configure_and_lost_authority(self):
        self.team()
        key = self.queue()
        old = request(self.owner.dashboard(), **key)
        with self.org.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='operator',rev=rev+1 WHERE name='alice'")
        self.assertTrue(self.owner.dashboard()['can_manage'])
        self.assertFalse(self.owner.dashboard()['can_write'])
        self.error(403, self.do, 'claim', **key)
        self.do('revoke')
        with self.org.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='alice'")
        self.assertFalse(self.owner.dashboard()['can_manage'])
        self.assertEqual(self.row()['ref'], 'OPS-42')
        self.error(403, self.do, 'offer', recipient='bob', candidate='x')
        self.error(403, self.owner.dispatch, 'claim', old)
        self.roster.write_text('bob\n')
        self.error(403, self.owner.dashboard)

    def test_invalid_envelope_concurrency_and_final_check(self):
        self.link()
        key = self.queue()
        body = request(self.owner.dashboard(), **key)
        for code, change in [(400, dict(confirm=1)), (400, dict(rev=True)), (400, dict(url='other')),
                             (409, dict(scope='other')), (409, dict(version='other')), (403, dict(actor='other')),
                             (403, dict(workspace='other')), (404, dict(id='a'*32))]:
            self.error(code, self.owner.dispatch, 'claim', dict(body, **change))
        self.error(404, self.owner.dispatch, 'close', {})
        original = handover._save

        def revoked(*args):
            original(*args)
            self.app.post('/api/mode', dict(mode='live'))
        with patch.object(handover, '_save', side_effect=revoked):
            self.error(409, self.owner.dispatch, 'claim', body)
        self.assertFalse(self.owner.dashboard()['items'])
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.row()['outbox'][0]['state'], 'queued')

        def claim(_):
            try:
                return self.owner.dispatch('claim', body)['packet']['key']
            except AppError as exc:
                return exc.status
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(claim, range(2)), [409, key['key']])

    def test_offline_adapter_contract_receipt_collision_and_late_revocation(self):
        # A synthetic report in an unconfigured offline workspace exercises the
        # non-demo protocol without creating any provider or making any request.
        from test_repairs import REPORT
        self.app.post('/api/mode', dict(mode='live'))
        scope = self.app.intel.scope()
        body = dict(kind='report', content=json.dumps([REPORT]))
        store = self.app.vulns.store
        preview = store.preview(scope, body)
        store.commit(scope, dict(body, digest=preview['digest'], confirm=True))
        row = preview['items'][0]
        self.order = self.app.repairs.dispatch('create', dict(scope=scope, vid=row['id'], rev=row['rev'],
                                                  goal='核对演练', assignee='local'))
        self.link()
        key = self.queue()
        packet = self.do('claim', **key)['packet']
        self.assertFalse(packet['demo'])
        self.error(403, self.do, 'simulate', packet=json.dumps(packet), outcome='applied')
        self.do('validate', packet=json.dumps(packet))
        self.error(409, self.do, 'validate', packet=json.dumps(dict(packet, target='a'*64)))
        data = dict(key, format=handover.RESULT, ref=packet['ref'], delivery=packet['delivery'],
                    state='applied', observed=self.at, receipt='b'*32)
        self.error(409, self.do, 'import', **key, receipt=json.dumps(dict(data, delivery='c'*32)))
        self.do('import', **key, receipt=json.dumps(data))
        self.error(409, self.do, 'validate', packet=json.dumps(packet))
        second = ids(self.do('preview', message='review'))
        self.do('confirm', **second)
        packet = self.do('claim', **second)['packet']
        collision = dict(data, delivery=packet['delivery'], **second)
        self.error(409, self.do, 'import', **second, receipt=json.dumps(collision))
        self.do('revoke')
        self.do('authorize', kind='comment')
        self.error(409, self.do, 'validate', packet=json.dumps(packet))
        self.ticket('revoke')
        self.error(409, self.do, 'import', **second, receipt=json.dumps(dict(collision, receipt='d'*32)))

    def test_independent_export_and_unsynced_desk_receipt(self):
        self.team()
        with self.org.identity.connect(True) as db:
            db.execute("INSERT INTO iam_profiles VALUES('noexport','配置',?,1)", (json.dumps(list(handover.WRITE)),))
            db.execute("UPDATE iam_users SET profile='noexport',rev=rev+1 WHERE name='alice'")
        key = self.queue()
        self.assertFalse(self.owner.dashboard()['can_export'])
        self.error(403, self.do, 'claim', **key)
        self.offer()
        bob = self.others['bob']
        stale = request(bob.dashboard())
        job = bob.desk.dashboard(DEMO_SOURCE)['jobs'][0]
        bob.desk.dispatch('act', dict(scope=DEMO_SOURCE, id=job['id'], revision=job['rev'],
                                     action='submit', performed=int(time.time()), note='已提交合成回执'))
        self.assertFalse(bob.dashboard()['items'])
        self.error(409, bob.dispatch, 'accept', stale)
        self.assertTrue(self.row()['blocked'])
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_repair_orders WHERE id=?',(self.order['id'],)).fetchone()
        self.assertEqual(json.loads(raw)['state'], 'assigned')

    def test_schema_and_wiring(self):
        specs = json.loads(Path(handover.__file__).with_name('pgschema.json').read_text())
        with self.app.desk.connect() as db:
            for name, spec in specs.items():
                if not name.startswith('inc_handover'):
                    continue
                self.assertEqual(spec['shared'], name.endswith('_routes'))
                prefix = 'desk.' if spec['shared'] else ''
                columns = db.execute(f'PRAGMA {prefix}table_info({name})').fetchall()
                self.assertEqual([c[1] for c in columns], spec['columns'])
                self.assertEqual([c[1] for c in columns if c[5]], spec['pk'])
        if hasattr(self.app, 'handover'):
            self.assertEqual(permissions('/api/handover','GET',{}), set())
            for action in handover.FIELDS:
                rights = handover.rights_for(action)
                self.assertEqual(permissions('/api/handover/'+action, 'POST', {}), set(rights))
            self.error(404, permissions, '/api/handover/close', 'POST', {})
            self.link()
            body = request(self.app.get('/api/handover'), kind='comment')
            self.assertEqual(self.app.post('/api/handover/authorize', body)['rev'], 1)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresHandover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_tenant_actor_and_recipient_isolation(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        alice, other = f.login('alice', f.east), f.login('alice', f.south)
        member = next(m for m in f.call('/api/identity', alice)[1]['members'] if m['name'] == 'bob')
        f.call('/api/identity/member', alice, dict(member='bob', roles=['analyst'], unit='研发',
               profile='operator', rev=member['rev'], revision=member['revision']))
        bob = f.login('bob', f.east)
        for session in (alice, bob, other):
            f.call('/api/mode', session, dict(mode='demo'))
        app = f.a.team.workspace('alice')
        order = create(app, 'bob')
        app.tickets.dispatch('link', dict(envelope(app.tickets.dashboard(), order), **manual()))

        def board(session):
            return f.call('/api/handover', session)[1]

        def act(session, action, **kwargs):
            return f.call('/api/handover/'+action, session, request(board(session), **kwargs))[1]

        token = board(alice)['items'][0]['candidates']['bob']['candidate']
        act(alice, 'offer', recipient='bob', candidate=token)
        self.assertNotIn('OPS-42', str(board(bob)))
        act(bob, 'accept')
        act(bob, 'propose', message='report')
        act(alice, 'authorize', kind='evidence')
        key = ids(act(alice, 'preview', message='report'))
        act(alice, 'confirm', **key)
        body = request(board(alice), **key)
        for session in (bob, other):
            f.call('/api/handover/claim', session, body, status=403)
        packet = act(alice, 'claim', **key)['packet']
        receipt = act(alice, 'simulate', packet=json.dumps(packet), outcome='applied')['receipt']
        act(alice, 'import', **key, receipt=json.dumps(receipt))
        self.assertEqual(board(alice)['items'][0]['outbox'][0]['state'], 'applied')
        self.assertFalse(board(other)['items'])
        for tenant, actor in ((f.east,'bob'), (f.south,'alice')):
            with f.db.connect(tenant, actor) as db:
                for name in ('inc_handover','inc_handover_receipts','inc_handover_demo'):
                    self.assertEqual(list(db.execute('SELECT * FROM '+name)), [])
                if tenant == f.south:
                    self.assertFalse(list(db.execute('SELECT * FROM inc_handover_routes')))
