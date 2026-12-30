"""Enterprise ticket drill in isolated workspaces. No service or provider connections."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens import tickets
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def create(app, assignee=None, **changes):
    app.post('/api/mode', {'mode': 'demo'})
    if not app.vulns.store.list(DEMO_SOURCE):
        app.vulns.demo(DEMO_SOURCE, dict(confirm=True))
    rows = app.vulns.dashboard()['items']
    row = next(i for i in rows if i['fixed_version'] and i['confirmed'] and i['status'] == 'open')
    body = dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'], goal='仅限内部的演练整改目标',
                minutes=60, assignee=assignee or app.desk.actor)
    return app.repairs.dispatch('create', dict(body, **changes))


def envelope(board, order):
    item = next(i for i in board['items'] if i['id'] == order['id'])
    return dict(scope=board['scope'], actor=board['actor'], workspace=board['workspace'], confirm=True,
                id=item['id'], order_rev=item['order_rev'], rev=item['rev'])


def manual(ref='OPS-42'):
    return dict(binding=None, binding_rev=None, ref=ref, task='upgrade')


class EnterpriseTickets(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.start(patch.dict(os.environ, {}, clear=True))
        self.start(patch('tracelens.watch.Watch.start'))
        network = self.start(patch('socket.create_connection', side_effect=AssertionError('unexpected connection')))
        self.addCleanup(network.assert_not_called)
        self.app = Application(Storage(self.root / 'local'))
        self.order = create(self.app)
        self.at = int(time.time())
        self.start(patch.object(tickets, 'now', side_effect=lambda: self.at))
        self.start(patch('tracelens.integrations.now', side_effect=lambda: self.at))
        self.service = tickets.Tickets(self.app)

    def start(self, context):
        value = context.start()
        self.addCleanup(context.stop)
        return value

    def team(self):
        self.roster = self.root / 'roster'
        self.roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'org', 'https://synthetic.invalid', roster=self.roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        with team.identity.connect(True) as db:
            db.execute("INSERT INTO members VALUES('bob','[\"analyst\"]','',1)")
            db.execute("INSERT INTO members VALUES('carol','[\"lead\"]','',1)")
        self.app = team.workspace('alice')
        self.order = create(self.app, 'bob')
        self.service = tickets.Tickets(self.app)
        return team

    def board(self):
        return self.service.dashboard()

    def row(self):
        return next(i for i in self.board()['items'] if i['id'] == self.order['id'])

    def submit(self, action, **changes):
        return self.service.dispatch(action, dict(envelope(self.board(), self.order), **changes))

    def error(self, status, fn, *args, **kwargs):
        with self.assertRaises(AppError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.status, status, str(caught.exception))

    def bind(self, kind='jira', ref='OPS-42', **changes):
        body = dict(scope=DEMO_SOURCE, profile='demo-'+kind, order_id=self.order['id'],
                    ref=ref, confirm=True)
        return self.app.integrations.dispatch('bind', dict(body, **changes))

    def link(self, binding):
        return self.submit('link', binding=binding['id'], ref=binding['ref'], binding_rev=binding['rev'], task='review')

    def packet(self):
        return self.submit('export')['packet']

    def receive(self, data):
        return self.submit('import', receipt=json.dumps(data))

    def raw(self):
        with self.app.desk.connect() as db:
            return [db.execute('SELECT * FROM '+table).fetchall() for table in (
                'inc_repair_orders', 'inc_vulns', 'desk.jobs', 'inc_integrations')]

    def test_manual_round_trip_minimal_audit_and_no_implicit_verification(self):
        before = self.raw()
        self.submit('link', **manual())
        packet = self.packet()
        self.assertEqual(set(packet), {'format', 'demo', 'ref', 'issued', 'expires', 'round',
                                       'task', 'priority', 'due', 'receipt', 'instructions'})
        self.assertTrue(packet['demo'])
        self.assertEqual((packet['due'], packet['ref']), (self.order['due'], 'OPS-42'))
        for private in ('local', DEMO_SOURCE, self.order['goal'], self.order['id'], self.order['job'],
                        self.order['vid'], self.order['baseline']['asset_id'], self.order['baseline']['cve']):
            self.assertNotIn(private, json.dumps(packet, ensure_ascii=False))
        result = dict(packet['receipt'], state='succeeded', observed=self.at, version='2.4.5')
        self.receive(result)
        self.service = tickets.Tickets(self.app)
        row = self.row()
        self.assertNotIn('delivery', row)
        self.assertEqual(row['receipt'], dict(state='succeeded', observed=self.at, version='2.4.5', via='import'))
        self.assertEqual([e['action'] for e in row['history']], ['link', 'export', 'import'])
        self.assertEqual([e['rev'] for e in row['history']], [1, 2, 3])
        self.assertEqual(row['state'], 'assigned')
        self.error(409, self.receive, result)
        self.error(409, self.app.repairs.dispatch, 'close', dict(scope=DEMO_SOURCE, id=row['id'],
                   rev=row['order_rev'], note='不可跳过复测'))
        self.assertEqual(before, self.raw())

    def test_single_use_expiry_strict_input_and_replacement(self):
        self.submit('link', **manual())
        first = dict(self.packet()['receipt'], state='running', observed=self.at)
        result = dict(self.packet()['receipt'], state='running', observed=self.at)
        self.error(409, self.receive, first)
        for wrong in (dict(ref='OPS-43'), dict(format='other'), dict(delivery='abc')):
            self.error(409, self.receive, dict(result, **wrong))
        for wrong in (dict(state=True), dict(observed=self.at+1), dict(observed=True), dict(state='verified'),
                      dict(version='192.0.2.1'), dict(version='secret'), dict(url='https://synthetic.invalid')):
            self.error(400, self.receive, dict(result, **wrong))
        for bad in (None, result, ' ' * 4097, '[]', '{"state":"failed",'+json.dumps(result)[1:]):
            self.error(400, self.submit, 'import', receipt=bad)
        self.error(409, self.receive, dict(result, observed=self.at-1))
        self.assertEqual(self.row()['rev'], 3)
        self.receive(result)
        newer = dict(self.packet()['receipt'], state='succeeded', observed=self.at)
        self.error(409, self.receive, newer)
        self.error(409, self.receive, dict(newer, state='running'))
        self.at += tickets.TTL
        self.error(409, self.receive, dict(newer, observed=self.at))
        self.assertFalse(self.row()['delivery']['valid'])
        self.assertEqual(self.row()['receipt']['state'], 'running')
        self.submit('revoke')
        self.submit('link', **manual())
        self.packet()
        self.error(409, self.receive, dict(newer, observed=self.at))
        self.assertIsNone(self.row()['receipt'])

    def test_deadline_boundaries_internal_only_and_no_repeat_across_relink(self):
        self.submit('link', **manual())
        self.error(409, self.submit, 'remind', stage='warning')
        self.at = self.row()['sla']['warning_at']
        self.error(409, self.submit, 'escalate', recipient='local')
        self.submit('remind', stage='warning')
        self.error(409, self.submit, 'remind', stage='warning')
        self.at = self.order['due']
        self.error(409, self.submit, 'remind', stage='warning')
        self.submit('remind', stage='overdue')
        self.error(403, self.submit, 'escalate', recipient='unknown')
        self.submit('escalate', recipient='local')
        self.submit('revoke')
        self.submit('link', **manual())
        self.error(409, self.submit, 'remind', stage='overdue')
        self.error(409, self.submit, 'escalate', recipient='local')
        desk = self.app.desk.dashboard(DEMO_SOURCE)
        self.assertEqual([n['action'] for n in desk['notices'][:3]], ['expire', 'repair_overdue', 'repair_warning'])
        self.assertTrue(all(n['delivery'] == 'internal' for n in desk['notices']))
        self.assertNotIn('OPS-42', str(desk))

    def test_only_ticket_bindings_and_matching_order(self):
        jira = self.bind()
        other = create(self.app)
        wrong = self.bind(order_id=other['id'], ref='OPS-43')
        build = self.bind('gitlab', '42')
        self.error(404, self.link, wrong)
        self.error(409, self.link, build)
        self.error(404, self.link, dict(jira, ref='OPS-44'))
        self.error(409, self.link, dict(jira, rev=True))
        self.assertEqual([b['id'] for b in self.row()['bindings']], [jira['id']])
        self.link(jira)
        before = self.raw()
        self.submit('collect', binding_rev=jira['rev'])
        self.assertEqual(self.row()['receipt']['state'], 'running')
        self.error(409, self.submit, 'collect', binding_rev=jira['rev'])
        self.assertFalse(self.row()['collectable'])
        self.assertEqual(before, self.raw())
        self.order = other
        self.error(409, self.submit, 'link', **manual())

    def test_integration_sync_revocation_late_and_failed_observations(self):
        link = self.bind('webhook', 'EV-42', payload=dict(ref='EV-42', state='pending', observed=self.at))
        self.link(link)
        self.packet()
        self.at += 1

        def update(old, action='sync', **values):
            return self.app.integrations.dispatch(action, dict(scope=DEMO_SOURCE, id=old['id'],
                                                   rev=old['rev'], confirm=True, **values))
        new = update(link, payload=dict(ref='EV-42', state='succeeded', observed=self.at))
        self.assertFalse(self.row()['delivery']['valid'])
        self.error(409, self.submit, 'collect', binding_rev=link['rev'])
        self.submit('collect', binding_rev=new['rev'])
        self.error(409, update, new, payload=dict(ref='EV-42', state='failed', observed=self.at))
        self.error(409, self.submit, 'collect', binding_rev=new['rev']+1)
        self.assertEqual(self.row()['receipt']['state'], 'succeeded')
        update(dict(new, rev=new['rev']+1), 'pause')
        self.assertTrue(self.row()['blocked'])
        self.error(409, self.packet)
        self.submit('revoke')
        self.submit('link', **manual())
        self.assertFalse(self.row()['blocked'])

    def test_expired_observation_and_disabled_profile_allow_manual_recovery(self):
        link = self.bind('servicenow', 'a'*32)
        self.link(link)
        self.at += tickets.TTL
        self.error(409, self.submit, 'collect', binding_rev=link['rev'])
        with patch('tracelens.integration_registry.resolve', side_effect=AppError('private profile', 403)):
            self.assertNotIn('private profile', str(self.board()))
            self.error(409, self.submit, 'collect', binding_rev=link['rev'])
            self.submit('revoke')
            self.submit('link', **manual())
            self.packet()

    def test_scope_actor_request_and_concurrent_revision_fences(self):
        envelope1 = dict(envelope(self.board(), self.order), **manual())
        for code, bad in [(409, dict(rev=False)), (409, dict(order_rev=True)), (409, dict(scope='other')),
                          (403, dict(workspace='other')), (403, dict(actor='other')), (400, dict(confirm=1)),
                          (400, dict(ref='x@example.invalid')), (400, dict(task=['upgrade'])),
                          (400, dict(url='https://fixture.invalid')), (404, dict(id='a'*32)),
                          (400, dict(ref=self.order['id'])), (400, dict(ref=self.order['job']))]:
            self.error(code, self.service.dispatch, 'link', dict(envelope1, **bad))
        self.error(404, self.service.dispatch, 'close', {})
        self.error(400, self.service.dispatch, 'link', [])

        def run(_):
            try:
                return self.service.dispatch('link', envelope1)['rev']
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(run, range(2))), [1, 409])
        self.app.post('/api/mode', dict(mode='live'))
        self.assertFalse(self.board()['items'])
        self.error(409, self.service.dispatch, 'link', envelope1)
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(self.row()['rev'], 1)

    def test_desk_receipt_round_and_cancellation_cannot_be_bypassed(self):
        self.submit('link', **manual())
        result = dict(self.packet()['receipt'], state='succeeded', observed=self.at)
        job = self.app.desk.dashboard(DEMO_SOURCE)['jobs'][0]
        self.app.desk.dispatch('act', dict(scope=DEMO_SOURCE, id=job['id'], revision=job['rev'],
                              action='submit', performed=int(time.time()), note='演练已办理'))
        before = self.raw()
        self.assertTrue(self.row()['blocked'])
        self.error(409, self.receive, result)
        self.assertEqual(before, self.raw())
        order = self.app.repairs.dashboard()['items'][0]
        self.assertEqual(order['state'], 'submitted')
        self.error(409, self.receive, result)
        body = dict(scope=DEMO_SOURCE, id=order['id'], rev=order['rev'], note='补证', assignee='local')
        next_round = self.app.repairs.dispatch('return', body)
        self.assertTrue(self.row()['blocked'])
        self.error(409, self.packet)
        self.submit('revoke')
        self.submit('link', **manual())
        self.app.repairs.dispatch('cancel', dict(body, rev=next_round['rev']))
        self.error(409, self.packet)
        self.assertTrue(self.row()['blocked'])

    def test_team_authorized_recipients_and_no_cross_actor_or_organization_reads(self):
        team = self.team()
        self.submit('link', **manual())
        self.at = self.order['due']
        self.assertEqual(self.row()['escalate'], ['carol'])
        self.submit('remind', stage='overdue')
        self.submit('escalate', recipient='carol')
        for name, action in (('bob', 'repair_overdue'), ('carol', 'expire')):
            app = team.workspace(name)
            app.post('/api/mode', dict(mode='demo'))
            board = tickets.Tickets(app).dashboard()
            self.assertFalse(board['items'])
            desk = app.desk.dashboard(DEMO_SOURCE)
            self.assertEqual(desk['notices'][0]['action'], action)
            self.assertNotIn('OPS-42', str(desk))
            self.error(403, tickets.Tickets(app).dispatch, 'revoke', envelope(self.board(), self.order))
        second = Team(self.root / 'second', 'https://org.invalid', roster=self.roster)
        self.addCleanup(second.stop)
        app = second.workspace('alice')
        app.post('/api/mode', dict(mode='demo'))
        other = tickets.Tickets(app)
        self.assertFalse(other.dashboard()['items'])
        self.error(403, other.dispatch, 'revoke', envelope(self.board(), self.order))
        self.roster.write_text('alice\ncarol\n')
        self.error(403, self.packet)
        self.assertTrue(self.row()['blocked'])
        self.submit('revoke')
        self.roster.write_text('carol\n')
        self.error(403, self.board)

    def test_read_only_export_capability_and_old_grant(self):
        self.roster = self.root / 'roster'
        self.roster.write_text('alice\n')
        team = Team(self.root / 'org', 'https://synthetic.invalid', roster=self.roster)
        self.addCleanup(team.stop)
        self.app = team.workspace('alice')
        self.order = create(self.app)
        self.service = tickets.Tickets(self.app)
        self.submit('link', **manual())
        packet = self.packet()
        old = envelope(self.board(), self.order)
        with team.identity.connect(True) as db:
            team.identity.ensure(db, 'alice')
            db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='alice'")
        self.assertFalse(self.board()['can_manage'])
        self.assertEqual(self.row()['ref'], 'OPS-42')
        for action in ('export', 'revoke'):
            self.error(403, self.submit, action)
        with team.identity.connect(True) as db:
            db.execute("INSERT INTO iam_profiles VALUES('nox','操作',?,1)", (json.dumps(list(tickets.CONTROL)),))
            db.execute("UPDATE iam_users SET profile='nox',rev=rev+1 WHERE name='alice'")
        self.assertTrue(self.board()['can_manage'])
        self.assertFalse(self.board()['can_export'])
        self.assertFalse(self.row()['delivery']['valid'])
        self.error(409, self.receive, dict(packet['receipt'], observed=self.at, state='succeeded'))
        self.error(403, self.packet)
        self.error(403, self.service.dispatch, 'revoke', old)
        with team.identity.connect(True) as db:
            db.execute("INSERT INTO members VALUES('alice','[\"auditor\"]','',1)")
        self.assertFalse(self.board()['can_manage'])
        self.error(403, self.submit, 'revoke')

    def test_lost_authority_rolls_back_private_audit_and_internal_notice(self):
        self.submit('link', **manual())
        self.at = self.order['due']
        request = dict(envelope(self.board(), self.order), stage='overdue')
        original = self.app.vulns.check
        before = self.app.desk.dashboard(DEMO_SOURCE)['notices']
        checks = []

        def revoke(*args):
            checks.append(args)
            if len(checks) == 2:
                raise AppError('权限已撤销', 403)
            original(*args)

        with patch.object(self.app.vulns, 'check', side_effect=revoke):
            self.error(403, self.service.dispatch, 'remind', request)
        self.assertEqual(self.row()['rev'], 1)
        self.assertEqual(before, self.app.desk.dashboard(DEMO_SOURCE)['notices'])

    def test_offline_non_demo_return_and_no_cross_source_delivery(self):
        from tracelens.vulns import sample

        self.submit('link', **manual())
        old = self.packet()
        self.app.post('/api/mode', dict(mode='live'))
        self.app.sources.mode(True)
        scope = self.app.intel.scope()
        self.assertFalse(self.board()['items'])
        self.assertFalse(self.board()['demo'])
        store = self.app.vulns.store
        report = sample(self.app.demo_anchor)
        preview = store.preview(scope, report)
        store.commit(scope, dict(report, digest=preview['digest'], confirm=True))
        row = next(i for i in store.list(scope) if i['fixed_version'] and i['confirmed'])
        self.order = self.app.repairs.dispatch('create', dict(scope=scope, vid=row['id'], rev=row['rev'],
                                               goal='演练线下交换', assignee='local'))
        self.at = self.order['created']
        self.submit('link', **manual())
        packet = self.packet()
        self.assertFalse(packet['demo'])
        self.assertNotIn('sample_key', self.row()['delivery'])
        self.error(409, self.receive, dict(old['receipt'], observed=self.at, state='succeeded'))
        self.receive(dict(packet['receipt'], observed=self.at, state='failed'))
        self.assertEqual(self.row()['receipt']['state'], 'failed')
        self.assertEqual(self.row()['state'], 'assigned')

    def test_profile_rotation_during_collection_does_not_commit_a_receipt(self):
        link = self.bind()
        self.link(link)
        body = dict(envelope(self.board(), self.order), binding_rev=link['rev'])
        resolve = self.app.integrations._resolve
        calls = []

        def rotated(*args):
            calls.append(args)
            if len(calls) > 1:
                raise AppError('configuration changed', 409)
            return resolve(*args)

        with patch.object(self.app.integrations, '_resolve', side_effect=rotated):
            self.error(409, self.service.dispatch, 'collect', body)
        self.assertIsNone(self.row()['receipt'])
        self.assertEqual(self.row()['rev'], 1)

    def test_schema_matches_private_storage_and_http_wiring_when_installed(self):
        spec = json.loads(Path(tickets.__file__).with_name('pgschema.json').read_text())['inc_tickets']
        self.assertFalse(spec['shared'])
        with self.app.storage.connect() as db:
            columns = db.execute('PRAGMA table_info(inc_tickets)').fetchall()
        self.assertEqual([r[1] for r in columns], spec['columns'])
        self.assertEqual([r[1] for r in columns if r[5]], spec['pk'])
        if hasattr(self.app, 'tickets'):
            self.assertEqual(permissions('/api/tickets', 'GET', {}), set())
            for name in tickets.FIELDS:
                rights = set(tickets.CONTROL)
                if name == 'export':
                    rights.add('export')
                self.assertEqual(permissions('/api/tickets/'+name, 'POST', {}), rights)
            self.error(404, permissions, '/api/tickets/close', 'POST', {})
            body = envelope(self.app.get('/api/tickets'), self.order)
            self.assertEqual(self.app.post('/api/tickets/link', dict(body, **manual()))['rev'], 1)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresTickets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_private_delivery_with_same_actor_in_distinct_tenants(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        east, south = f.login('alice', f.east), f.login('alice', f.south)
        for session in (east, south):
            f.call('/api/mode', session, dict(mode='demo'))
        f.call('/api/vulns/demo', east, dict(scope=DEMO_SOURCE, confirm=True))
        row = next(r for r in f.call('/api/vulns', east)[1]['items'] if r['confirmed'] and r['fixed_version'])
        order = f.call('/api/repairs/create', east, dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                       assignee='alice', goal='核对变更结果'))[1]

        def request():
            return envelope(f.call('/api/tickets', east)[1], order)

        f.call('/api/tickets/link', east, dict(request(), **manual()))
        export = request()
        packet = f.call('/api/tickets/export', east, export)[1]['packet']
        f.call('/api/tickets/export', east, export, status=409)
        receipt = dict(packet['receipt'], state='succeeded', observed=packet['issued'])
        body = dict(request(), receipt=json.dumps(receipt))
        f.call('/api/tickets/import', south, body, status=403)
        self.assertFalse(f.call('/api/tickets', south)[1]['items'])
        f.call('/api/tickets/import', east, body)
        item, = f.call('/api/tickets', east)[1]['items']
        self.assertEqual((item['state'], item['receipt']['state']), ('assigned', 'succeeded'))
        self.assertFalse(f.call('/api/tickets', south)[1]['items'])
