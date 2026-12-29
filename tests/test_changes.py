"""Change ledger with temporary SQLite workspaces and synthetic, offline receipts."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens import change_tracking
from tracelens.changes import Changes
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team
from tracelens.vulns import sample


class ChangeLedger(unittest.TestCase):
    def mock(self, context):
        value = context.start()
        self.addCleanup(context.stop)
        return value

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mock(patch.object(os, 'environ', {}))
        self.mock(patch('tracelens.watch.Watch.start'))
        self.network = self.mock(patch('socket.create_connection', side_effect=AssertionError('network')))
        self.remote = self.mock(patch('tracelens.integration_registry.get_json', side_effect=AssertionError('read')))
        self.mock(patch('tracelens.changes.now', side_effect=lambda: self.at))
        self.mock(patch('tracelens.integrations.now', side_effect=lambda: self.at))
        self.use(Application(Storage(self.root / 'local')))

    def tearDown(self):
        self.network.assert_not_called()
        self.remote.assert_not_called()

    def use(self, app):
        self.app = app
        self.at = app.demo_anchor + 10
        self.service = Changes(app)
        app.post('/api/mode', dict(mode='demo'))
        app.vulns.demo(DEMO_SOURCE, dict(confirm=True))
        self.orders, self.bindings = {}, {}

    def order(self, host=10, finding=1, bind=True):
        row = next(r for r in self.app.vulns.store.list(DEMO_SOURCE)
                   if r['ip'] == f'192.0.2.{host}' and r['cve'] == f'CVE-2099-{finding:04d}')
        order = self.app.repairs.dispatch('create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                                          goal='核对演练工单', assignee=self.app.desk.actor))
        key = order['id']
        self.orders[key] = order
        if bind:
            self.bind(key)
        return key

    def bind(self, key, prefix='PATCH'):
        ref = prefix + '-' + key
        payload = dict(ref=ref, observed=self.at, state='succeeded', version=self.orders[key]['baseline']['fixed_version'])
        self.bindings[key] = self.app.integrations.dispatch('bind', dict(scope=DEMO_SOURCE, order_id=key,
                            profile='demo-patch', ref=ref, payload=payload, confirm=True))

    def sync(self, key, state='succeeded'):
        self.at += 1
        item = self.bindings[key]
        payload = dict(ref=item['ref'], observed=self.at, state=state, version=item['version'])
        self.bindings[key] = self.app.integrations.dispatch('sync', dict(scope=DEMO_SOURCE, id=item['id'],
                             rev=item['rev'], payload=payload, confirm=True))

    def post(self, action, **data):
        return self.service.dispatch(action, {'scope': DEMO_SOURCE, **data})

    def request(self, ids):
        plan = self.post('preview', ids=ids)
        return dict(ids=ids, digest=plan['digest'], name='合成变更', batch_size=2, rollback='业务异常时回退',
                    acceptance='核对可用性', confirm=True)

    def create(self, ids):
        return self.post('create', **self.request(ids))

    def act(self, run, action='review', **values):
        data = dict(id=run['id'], rev=run['rev'])
        if action != 'export':
            data.update(note='演练核对说明', confirm=True)
        if action == 'review':
            data['health'] = 'ok'
        return self.post(action, **{**data, **values})

    def rejects(self, status, fn, *args, **values):
        with self.assertRaises(AppError) as caught:
            fn(*args, **values)
        self.assertEqual(caught.exception.status, status, str(caught.exception))

    def originals(self):
        tables = ('inc_repair_orders', 'inc_vulns', 'inc_vuln_history', 'desk.jobs', 'desk.events',
                  'inc_rollout_runs')
        with self.app.desk.connect() as db:
            return [list(db.execute(f'SELECT * FROM {table} ORDER BY rowid')) for table in tables]

    def test_only_new_receipts_and_complete_business_review_release_each_wave(self):
        ids = [self.order(), self.order(20), self.order(30, 3)]
        before = self.originals()
        self.mock(patch.object(self.app.repairs, 'dashboard', side_effect=AssertionError('nested sync')))
        initial = self.service.dashboard()
        self.assertEqual((initial['scope'], initial['actor'], initial['team']), (DEMO_SOURCE, 'local', False))
        self.assertTrue(initial['demo'] and initial['can_manage'] and initial['can_export'])
        self.assertFalse(initial['runs'])
        run = self.create(ids)
        self.assertEqual([len(w['orders']) for w in run['waves']], [1, 2])
        pilot, first, second = run['plan']['eligible']
        stale = self.act(run)
        self.assertEqual(stale['state'], 'paused')
        self.assertEqual(stale['waves'][0]['results'][0]['state'], 'wait')
        self.assertEqual(stale['waves'][1]['started'], 0)
        self.sync(pilot, 'unknown')
        pending = self.act(self.act(stale, 'resume'))
        self.assertEqual(pending['state'], 'paused')
        self.sync(pilot)
        unconfirmed = self.act(self.act(pending, 'resume'), health='unknown')
        self.assertEqual(unconfirmed['state'], 'paused')
        self.sync(first)
        next_wave = self.act(self.act(unconfirmed, 'resume'))
        self.assertEqual([w['state'] for w in next_wave['waves']], ['passed', 'watching'])
        self.sync(second)
        held = self.act(next_wave)
        self.assertEqual(held['state'], 'paused')
        self.assertEqual([r['state'] for r in held['waves'][1]['results']], ['wait', 'pass'])
        self.sync(first)
        latest = self.app.integrations.dashboard()
        done = self.act(self.act(held, 'resume'))
        self.assertEqual(done['state'], 'completed')
        board = Changes(self.app).dashboard()
        self.assertEqual(board['runs'], [done])
        self.assertEqual((board['metrics']['completed'], board['metrics']['passed']), (1, 3))
        report = self.act(done, 'export')['markdown']
        self.assertIn('复测', report)
        for key in ids:
            order = self.orders[key]
            self.assertNotIn(self.bindings[key]['ref'], json.dumps(done))
            for value in (key, order['baseline']['asset_id'], done['name'], done['acceptance'], '演练核对说明'):
                self.assertNotIn(value, report)
        self.assertEqual(self.app.integrations.dashboard(), latest)
        self.assertEqual(self.originals(), before)

    def test_stop_and_manual_reversion_never_write_back(self):
        key = self.order()
        before = self.originals()
        run = self.create([key])
        self.sync(key, 'failed')
        stopped = self.act(run)
        self.assertEqual(stopped['state'], 'rollback')
        self.assertFalse(self.post('preview', ids=[key])['eligible'])
        for action in ('review', 'cancel', 'resume'):
            self.rejects(409, self.act, stopped, action)
        self.rejects(400, self.act, stopped, 'revert', reference=' ')
        self.rejects(400, self.act, stopped, 'revert', reference='RB-9', confirm=1)
        with patch.object(self.app.integrations, 'dashboard', side_effect=AssertionError('unexpected read')):
            reverted = self.act(stopped, 'revert', reference='RB-9')
            self.assertEqual(reverted['state'], 'reverted')
            self.assertEqual(reverted['history'][-1]['reference'], 'RB-9')
            self.assertNotIn('RB-9', self.act(reverted, 'export')['markdown'])
            self.assertEqual(self.service.dashboard()['metrics']['reverted'], 1)
        self.assertEqual(self.originals(), before)
        run = self.create([key])
        self.sync(key)
        self.assertEqual(self.act(run, health='bad')['state'], 'rollback')

    def test_reject_untrusted_state_stale_versions_and_scope(self):
        key = self.order()
        self.rejects(404, self.service.dispatch, 'deploy', {})
        self.rejects(400, self.service.dispatch, 'preview', [])
        for ids in ([], 'bad', ['A' * 32], [None], [key, key], [f'{i:032x}' for i in range(51)]):
            self.rejects(400, self.post, 'preview', ids=ids)
        self.rejects(404, self.post, 'preview', ids=['f' * 32])
        self.rejects(409, self.post, 'preview', ids=[key], scope='elsewhere')
        request = self.request([key])
        for extra in (dict(confirm=False), dict(confirm=1), dict(plan={}), dict(owner='other'), dict(batch_size=True)):
            self.rejects(400, self.post, 'create', **dict(request, **extra))
        self.rejects(409, self.post, 'create', **dict(request, digest='stale'))
        run = self.post('create', **request)
        for extra in (dict(confirm=1), dict(note=' '), dict(id='bad'), dict(health='pass'), dict(observed=self.at),
                      dict(results={key: dict(state='pass')}), dict(scenario='pass'), dict(waves=[])):
            self.rejects(400, self.act, run, **extra)
        for rev in (True, 0, 1.0, '1', 2):
            self.rejects(409, self.act, run, rev=rev)
            self.rejects(409, self.act, run, 'export', rev=rev)
        with patch.object(self.app.intel, 'scope', return_value='another-synthetic-source'):
            self.assertFalse(self.service.dashboard()['runs'])
            self.rejects(409, self.act, run)
            self.rejects(404, self.act, run, 'export', scope=self.app.intel.scope())
        self.assertEqual(self.service.dashboard()['runs'], [run])

    def test_changed_source_and_foreign_integration_view_discard_late_results(self):
        key = self.order()
        run = self.create([key])
        self.sync(key)
        board = self.app.integrations.dashboard()
        for change in (dict(actor='other'), dict(scope='different'), dict(demo=False)):
            with patch.object(self.app.integrations, 'dashboard', return_value=dict(board, **change)):
                self.rejects(409, self.act, run)
        advance = change_tracking.advance
        with patch.object(self.app.intel, 'scope', return_value=DEMO_SOURCE) as source:
            def switch(*args):
                result = advance(*args)
                source.return_value = 'different'
                return result

            with patch.object(change_tracking, 'advance', side_effect=switch):
                self.rejects(409, self.act, run)
        self.assertEqual(self.service.dashboard()['runs'], [run])

    def test_preview_recomputed_on_create_and_only_live_assets_are_reserved(self):
        key, other = self.order(20), self.order(20, 5)
        unbound = self.order(bind=False)
        request = self.request([key, unbound])
        self.bind(unbound)
        self.rejects(409, self.post, 'create', **request)
        request = self.request([key])
        run = self.post('create', **request)
        self.rejects(409, self.post, 'create', **request)
        paused = self.act(run, 'pause')
        self.assertFalse(self.post('preview', ids=[key])['eligible'])
        preview = self.post('preview', ids=[other, unbound])
        self.assertEqual(preview['eligible'], [unbound])
        self.assertTrue(preview['items'][-1]['blockers'])
        self.act(paused, 'cancel')
        self.rejects(409, self.post, 'create', **request)
        self.assertEqual(self.post('preview', ids=[other])['eligible'], [other])
        self.assertEqual(self.create([key])['state'], 'watching')

    def test_simultaneous_create_and_compare_and_swap_release_only_one_wave(self):
        request = self.request([self.order(), self.order(30, 3)])
        peer = Changes(self.app)

        def race(action, data):
            def issue(service):
                try:
                    return service.dispatch(action, dict(data, scope=DEMO_SOURCE))
                except AppError as exc:
                    return exc.status
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(issue, (self.service, peer)))
            self.assertIn(409, outcomes)
            run, = [r for r in outcomes if isinstance(r, dict)]
            self.assertEqual(peer.dashboard()['runs'], [run])
            return run

        run = race('create', request)
        self.sync(run['plan']['eligible'][0])
        current = race('review', dict(id=run['id'], rev=1, note='试点通过', health='ok', confirm=True))
        self.assertEqual(current['rev'], 2)
        self.assertEqual([w['state'] for w in current['waves']], ['passed', 'watching'])
        self.assertFalse(current['waves'][1]['results'])
        self.rejects(409, self.act, run, 'export')

    def test_recheck_pending_order_and_never_ingest_shared_task(self):
        run = self.create([self.order(), self.order(30, 3)])
        pilot, queued = run['plan']['eligible']
        self.sync(pilot)
        order = self.orders[queued]
        job = next(j for j in self.app.desk.dashboard(DEMO_SOURCE)['jobs'] if j['id'] == order['job'])
        self.app.desk.dispatch('act', dict(scope=DEMO_SOURCE, id=job['id'], action='submit',
                               revision=job['rev'], performed=self.app.demo_anchor - 60, note='合成回执'))
        before = self.originals()
        self.rejects(409, self.act, run)
        self.assertEqual(self.service.dashboard()['runs'], [run])
        self.assertEqual(self.originals(), before)
        # Even after Repairs explicitly ingests the receipt, the revision has changed.
        self.app.repairs.dashboard()
        self.rejects(409, self.act, run)
        self.assertEqual(self.act(run, 'cancel')['state'], 'cancelled')

    def test_new_binding_cannot_replace_the_preview(self):
        key = self.order()
        run = self.create([key])
        self.sync(key)
        self.bind(key, prefix='MORE')
        self.rejects(409, self.act, run)
        held = self.act(run, 'pause')
        self.rejects(409, self.act, held, 'resume')
        self.assertEqual(self.service.dashboard()['runs'], [held])

    def test_reimported_report_blocks_release_before_order_refresh(self):
        run = self.create([self.order(), self.order(30, 3)])
        pilot, queued = run['plan']['eligible']
        self.sync(pilot)
        body = sample(self.app.demo_anchor)
        row = next(r for r in json.loads(body['content'])
                   if r['asset_id'] == self.orders[queued]['baseline']['asset_id'] and r['fixed_version'])
        body['content'] = json.dumps([dict(row, version='1.0.0')])
        store = self.app.vulns.store
        preview = store.preview(DEMO_SOURCE, body)
        store.commit(DEMO_SOURCE, dict(body, digest=preview['digest'], confirm=True))
        before = self.originals()
        self.rejects(409, self.act, run)
        self.assertEqual(self.originals(), before)
        self.assertEqual(self.service.dashboard()['runs'], [run])

    def test_prior_failure_blocks_completion_and_revoked_profile_cannot_supply_success(self):
        run = self.create([self.order(), self.order(30, 3)])
        pilot, queued = run['plan']['eligible']
        self.sync(pilot)
        with patch('tracelens.integration_registry.list_profiles', return_value=[]):
            held = self.act(run)
        self.assertEqual(held['state'], 'paused')
        released = self.act(self.act(held, 'resume'))
        self.sync(pilot, 'failed')
        self.sync(queued)
        self.rejects(409, self.act, released)
        self.assertEqual(self.service.dashboard()['runs'], [released])

    def test_team_personal_ledger_lead_export_and_revocation_during_review(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://example.invalid', roster=roster)
        self.addCleanup(team.stop)
        self.use(team.workspace('alice'))

        def grant(role, caps):
            with team.identity.connect(True) as db:
                db.execute("INSERT OR REPLACE INTO members VALUES('alice',?,'',1)", (json.dumps([role]),))
                db.execute("INSERT OR REPLACE INTO iam_profiles VALUES('test','合成权限',?,1)", (json.dumps(caps),))
                db.execute("UPDATE iam_users SET profile='test' WHERE name='alice'")

        all_caps = ['investigate', 'automate', 'export']
        grant('lead', all_caps)
        key = self.order()
        run = self.create([key])
        self.sync(key)
        self.assertTrue(self.service.dashboard()['team'])
        with team.identity.connect(True) as db:
            db.execute("""INSERT INTO members VALUES('bob','["lead"]','',1)""")
        with patch.object(self.app.desk, 'actor', 'bob'):
            self.assertFalse(self.service.dashboard()['runs'])
            self.rejects(404, self.act, run, 'export')
            self.rejects(404, self.act, run, 'pause')
            self.rejects(404, self.post, 'preview', ids=[key])
        for role, caps in (('lead', ['automate']), ('lead', ['investigate']), ('auditor', all_caps),
                           ('analyst', all_caps), ('lead', ['investigate', 'automate'])):
            grant(role, caps)
            board = self.service.dashboard()
            self.assertEqual(board['runs'], [run])
            self.assertEqual(board['can_export'], role != 'auditor' and 'export' in caps)
            self.assertEqual(board['can_manage'], role == 'lead' and {'investigate', 'automate'} <= set(caps))
            if not board['can_manage']:
                self.rejects(403, self.post, 'preview', ids=[key])
                self.rejects(403, self.act, run)
            if board['can_export']:
                self.assertIn('markdown', self.act(run, 'export'))
            else:
                self.rejects(403, self.act, run, 'export')

        grant('lead', all_caps)
        advance = change_tracking.advance

        def revoke(*args):
            changed = advance(*args)
            roster.write_text('bob\n')
            return changed

        with patch.object(change_tracking, 'advance', side_effect=revoke):
            self.rejects(403, self.act, run)
        self.rejects(403, self.service.dashboard)
        roster.write_text('alice\nbob\n')
        self.assertEqual(self.service.dashboard()['runs'], [run])
