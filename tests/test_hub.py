"""Exercise the overview with disposable private stores and synthetic records only."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens import hub
from tracelens.demo import DEMO_SOURCE
from tracelens.hub import Hub
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


AT = 1_800_000_000
SECRET = 'only-in-fixture'
ROUTES = {'incidents', 'vulns', 'recurrences', 'orchestration', 'repairs', 'exceptions',
          'assets', 'access', 'cloud', 'integrations', 'changes', 'runbooks', 'rollouts'}


@contextmanager
def read_only():
    statements = []
    original = sqlite3.connect

    def connect(*args, **kwargs):
        db = original(*args, **kwargs)
        db.execute('PRAGMA query_only=ON')
        db.set_trace_callback(statements.append)
        return db

    with patch('sqlite3.connect', side_effect=connect):
        yield statements


def section(data, name):
    return next(row for row in data['sections'] if row['id'] == name)


def action(data, name):
    return next(row for row in data['actions'] if row['route'] == name)


class HubTests(unittest.TestCase):
    def setUp(self):
        self.mock(patch.object(os, 'environ', {}))
        self.clock = self.mock(patch('time.time', return_value=AT))
        self.mock(patch('tracelens.watch.Watch.start'))
        for target in ('socket.getaddrinfo', 'socket.socket.connect', 'tracelens.integration_registry.get_json'):
            call = self.mock(patch(target, side_effect=AssertionError('unexpected external call')))
            self.addCleanup(call.assert_not_called)
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.app = Application(Storage(self.root / 'private'))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.app.post('/api/mode', dict(mode='demo'))

    def mock(self, guard):
        result = guard.start()
        self.addCleanup(guard.stop)
        return result

    def board(self, app=None):
        data = Hub(app or self.app).dashboard()
        self.assertEqual(set(data), {'scope', 'actor', 'team', 'demo', 'now', 'sections', 'actions', 'gaps'})
        self.assertEqual(data['now'], self.clock.return_value)
        self.assertEqual(data['demo'], data['scope'] == DEMO_SOURCE)
        self.assertCountEqual([s['id'] for s in data['sections']], ROUTES)
        self.assertTrue(all(isinstance(g, str) and g for g in data['gaps']))
        for s in data['sections']:
            self.assertEqual(set(s), {'id', 'title', 'route', 'value', 'unit', 'description', 'state', 'group'})
            self.assertEqual(s['id'], s['route'])
            self.assertIn(s['group'], ('investigate', 'govern', 'operate'))
            self.assertIn(s['state'], ('attention', 'normal', 'unknown'))
            self.assertEqual(s['state'] == 'unknown', s['value'] is None)
            if s['value'] is not None:
                self.assertIs(type(s['value']), int)
                self.assertGreaterEqual(s['value'], 0)
        priorities = []
        for item in data['actions']:
            self.assertEqual(set(item), {'title', 'route', 'reason', 'count', 'priority'})
            metric = section(data, item['route'])
            self.assertEqual(metric['state'], 'attention')
            self.assertIs(type(item['count']), int)
            self.assertTrue(0 < item['count'] <= metric['value'])
            priorities.append(('high', 'medium', 'normal').index(item['priority']))
        self.assertEqual(sorted(priorities), priorities)
        self.assertEqual(len(priorities), len({a['route'] for a in data['actions']}))
        for marker in (SECRET, str(self.root), self.app.token, '周宁', '财务报表服务', '192.0.2.',
                       'vendor.example.org', 'CVE-2099', '合成核实组', 'PATCH-42'):
            self.assertNotIn(marker, str(data))
        self.assertNotRegex(str(data), '[a-f0-9]{32}')
        return data

    def reject(self, status, app=None):
        with self.assertRaises(AppError) as caught:
            Hub(app or self.app).dashboard()
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn(SECRET, str(caught.exception))

    def post(self, path, **fields):
        return self.app.post('/api/' + path, dict(scope=DEMO_SOURCE, **fields))

    def findings(self):
        self.post('vulns/demo', confirm=True)
        return self.app.vulns.store.list(DEMO_SOURCE)

    def order(self, row, minutes=1):
        return self.post('repairs/create', vid=row['id'], rev=row['rev'], minutes=minutes,
                         goal='合成核实组', assignee='local')

    def approve(self, entity):
        job = next(j for j in self.app.get('/api/desk')['jobs'] if j['id'] == entity['job'])
        self.post('desk/act', id=job['id'], revision=job['rev'], action='approve', note='核对合成记录')

    def test_empty_scope_switch_and_indexed_incidents_only(self):
        empty = self.board()
        self.assertEqual((empty['scope'], empty['actor'], empty['team']), (DEMO_SOURCE, 'local', False))
        self.assertEqual(empty['actions'], [])
        self.assertTrue(empty['gaps'])
        self.assertTrue(all(s['value'] is None for s in empty['sections']))
        self.app.post('/api/investigate', dict(ip='192.0.2.10', time_from=AT - 86400, time_to=AT))
        with patch.object(self.app.incidents, 'sync', side_effect=AssertionError) as sync, read_only():
            self.assertEqual(self.board(), empty)
            sync.assert_not_called()
        indexed = self.app.get('/api/incidents')
        self.findings()
        self.post('governance/demo', confirm=True)
        data = self.board()
        self.assertGreater(indexed['stats']['urgent'], 0)
        self.assertEqual(section(data, 'incidents')['value'], indexed['stats']['urgent'])
        self.assertEqual(action(data, 'incidents')['priority'], 'high')
        self.assertEqual(section(data, 'vulns')['value'], 6)
        self.assertEqual(section(data, 'recurrences')['value'], 1)
        self.assertEqual(section(data, 'repairs')['value'], 0)
        self.assertEqual(section(data, 'repairs')['state'], 'normal')
        self.app.post('/api/mode', dict(mode='live'))
        live = self.board()
        self.assertEqual(live['scope'], OFFLINE)
        self.assertEqual(live['sections'], empty['sections'])
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(data, self.board())

    def test_due_and_expired_without_reconciling_or_writing(self):
        rows = self.findings()
        row = next(r for r in rows if r['cve'] == 'CVE-2099-0002')
        ex = self.post('governance/apply', vid=row['id'], rev=row['rev'], kind='accept',
                       until=AT + 120, review_at=AT + 60, reviewers=['local'], reason='等待合成复核',
                       controls='核对日志', responsible='合成核实组')
        self.approve(ex)
        self.assertEqual(self.app.governance.dashboard()['exceptions'][0]['state'], 'active')
        self.order(next(r for r in rows if r['cve'] == 'CVE-2099-0003'))
        self.order(next(r for r in rows if r['cve'] == 'CVE-2099-0001'), minutes=20)
        files = (self.app.storage.db_path, self.app.desk.path)
        before = [f.read_bytes() for f in files]
        with read_only() as statements:
            first = self.board()
            self.assertEqual(section(first, 'exceptions')['value'], 0)
            self.assertEqual(action(first, 'repairs')['count'], 2)
            self.clock.return_value = AT + 60
            due = self.board()
            self.assertEqual(section(due, 'repairs')['value'], 2)
            self.assertEqual(action(due, 'repairs')['count'], 1)
            self.assertEqual(action(due, 'repairs')['priority'], 'high')
            self.assertEqual(action(due, 'exceptions')['priority'], 'medium')
            self.clock.return_value = AT + 120
            expired = self.board()
            self.assertEqual(action(expired, 'exceptions')['priority'], 'high')
            self.assertEqual(section(expired, 'exceptions')['value'], 1)
        self.assertEqual(before, [f.read_bytes() for f in files])
        self.assertFalse(any(q.upper().startswith(('INSERT', 'UPDATE', 'DELETE', 'CREATE', 'BEGIN IMMEDIATE'))
                             for q in statements))
        self.assertEqual(self.app.governance.dashboard()['exceptions'][0]['state'], 'expired')
        self.assertEqual(section(self.board(), 'exceptions')['value'], 0)

    def test_assignments_and_latest_cloud_review(self):
        self.findings()
        self.post('cloud/demo', confirm=True)
        self.assertEqual(section(self.board(), 'cloud')['value'], 5)
        targets = {}
        for name in ('assets', 'access', 'cloud'):
            item = self.app.get('/api/' + name)['items'][0]
            targets[name] = self.post(name + '/assign', id=item['id'], rev=item['rev'], basis=item['basis'],
                                      responsible='合成核实组', due=AT + 60)
        self.clock.return_value = AT + 60
        due = self.board()
        for name, item in targets.items():
            self.assertEqual(action(due, name)['priority'], 'high')
            self.assertEqual(action(due, name)['count'], 1)
            extra = dict(decision='retain') if name == 'access' else {}
            self.post(name + '/review', id=item['id'], rev=item['rev'], basis=item['basis'],
                      note='合成核实组', **extra)
        done = self.board()
        self.assertEqual([section(done, n)['value'] for n in targets], [0, 0, 4])
        self.assertEqual(action(done, 'cloud')['priority'], 'normal')

    def test_private_knowledge_expires_at_the_boundary_and_no_steps_run(self):
        card = self.post('runbooks/create', title='合成核实组', category='交接', tags=[], situation='交接时复核',
                         steps=['核实交接记录'], references=['OPS-42'], expires=AT + 60)
        for operation in ('submit', 'approve'):
            card = self.post('runbooks/' + operation, id=card['id'], rev=card['rev'], confirm=True, note='核对依据')
        source = self.app.orchestration.dashboard()['sources'][0]
        run = self.post('orchestration/create', source_id=source['id'], basis=source['basis'],
                        name='合成核实组', roles=['network'], confirm=True)
        with read_only(), patch('tracelens.orchestration_steps.execute') as execute:
            first = self.board()
            self.assertEqual(section(first, 'runbooks')['value'], 0)
            self.assertEqual(section(first, 'orchestration')['value'], 1)
            self.clock.return_value += 60
            self.assertEqual(action(self.board(), 'runbooks')['count'], 1)
            execute.assert_not_called()
        self.post('orchestration/cancel', id=run['id'], rev=run['rev'], confirm=True)
        self.assertEqual(section(self.board(), 'orchestration')['value'], 0)

    def test_cloud_changes_expire_old_reviews_and_two_live_sources_do_not_mix(self):
        self.app.post('/api/mode', dict(mode='live'))
        scope = 'https://synthetic-one.invalid'
        self.app.storage.save_config(dict(tdp_url=scope))
        resource = dict(kind='cloud', provider='demo', account='lab', region='zone-1',
                        resource_id='fixture-1', name=SECRET, observed=AT - 10, policy='pass')

        def ingest():
            request = dict(scope=scope, content=json.dumps([resource]))
            preview = self.app.cloud.dispatch('preview', request)
            self.app.cloud.dispatch('import', dict(request, digest=preview['digest'], confirm=True))

        ingest()
        item = self.app.cloud.dashboard()['items'][0]
        self.app.cloud.dispatch('review', dict(scope=scope, id=item['id'], rev=item['rev'],
                                               basis=item['basis'], note='核实合成快照'))
        self.assertEqual(section(self.board(), 'cloud')['value'], 0)
        resource.update(observed=AT, policy='fail')
        ingest()
        self.assertEqual(section(self.board(), 'cloud')['value'], 1)
        self.app.storage.save_config(dict(tdp_url='https://synthetic-two.invalid'))
        self.assertIsNone(section(self.board(), 'cloud')['value'])
        self.app.storage.save_config(dict(tdp_url=scope))
        self.assertEqual(action(self.board(), 'cloud')['count'], 1)
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_cloud_reviews SET doc=?', (json.dumps(dict(binding='f' * 64)),))
        self.assertIsNone(section(self.board(), 'cloud')['value'])

    def test_completed_simulation_is_not_a_production_change_or_repair(self):
        rows = self.findings()
        plan = dict(vids=[r['id'] for r in rows], template=dict(name='合成核实组', batch_size=2,
                    precheck='确认合成记录', rollback='检查回退预案', acceptance='核对复测依据'))
        digest = self.post('rollouts/preview', **plan)['digest']
        run = self.post('rollouts/create', **plan, name='合成核实组', starts=AT - 60, ends=AT + 3600,
                        reviewers=['local'], digest=digest, confirm=True)
        self.approve(run)
        run = self.app.rollouts.dashboard()['runs'][0]
        self.assertEqual(section(self.board(), 'rollouts')['value'], 0)
        for _ in run['waves']:
            run = self.post('rollouts/step', id=run['id'], rev=run['rev'], scenario='pass')
        self.assertEqual(run['state'], 'completed')
        board = self.board()
        self.assertEqual(section(board, 'rollouts')['value'], 1)
        self.assertIn('模拟', section(board, 'rollouts')['title'])
        self.assertEqual(section(board, 'vulns')['value'], 6)
        self.assertIsNone(section(board, 'changes')['value'])
        self.assertIsNone(section(board, 'repairs')['value'])
        self.assertEqual([item['route'] for item in board['actions']], ['vulns'])

    def test_change_rollback_is_separate_from_receipt_read_failure(self):
        order = self.order(next(r for r in self.findings() if r['cve'] == 'CVE-2099-0001'), minutes=60)
        link = self.post('integrations/bind', profile='demo-patch', ref='PATCH-42', order_id=order['id'],
                         automatic=False, confirm=True)
        self.clock.return_value += 60
        plan = self.post('changes/preview', ids=[order['id']])
        run = self.post('changes/create', ids=[order['id']], digest=plan['digest'], confirm=True,
                        name='合成核实组', batch_size=2, rollback='确认回退条件', acceptance='业务验收')
        self.clock.return_value += 60
        self.post('integrations/sync', id=link['id'], rev=link['rev'], confirm=True,
                  payload=dict(ref=link['ref'], state='failed', observed=self.clock.return_value, version='2.4.3'))
        self.clock.return_value += 60
        self.post('changes/review', id=run['id'], rev=run['rev'], health='ok', note='核对回执', confirm=True)
        with read_only(), patch('tracelens.integrations._fetch') as fetch:
            board = self.board()
            self.assertEqual(action(board, 'changes')['priority'], 'high')
            self.assertEqual(section(board, 'integrations')['value'], 0)
            self.assertEqual(section(board, 'repairs')['value'], 1)
            fetch.assert_not_called()

    def team(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://org.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        self.app = team.workspace('alice')
        peer = team.workspace('bob')
        for app in (self.app, peer):
            app.post('/api/mode', dict(mode='demo'))
        return team, peer

    def test_team_lead_cannot_see_admin_reviews_or_another_personal_ledger(self):
        team, peer = self.team()
        with team.identity.connect(True) as db:
            db.execute("INSERT INTO members VALUES('bob','[\"lead\"]','',1)")
        before = self.board(peer)
        self.assertEqual((before['actor'], before['team']), ('bob', True))
        self.assertIn('管理员', section(before, 'access')['description'])
        self.findings()
        self.post('cloud/demo', confirm=True)
        target = self.app.access.dashboard()['items'][0]
        self.post('access/assign', id=target['id'], rev=target['rev'], basis=target['basis'],
                  responsible='合成核实组', due=AT + 60)
        owner = self.board()
        self.assertEqual(section(owner, 'access')['value'], 1)
        self.assertEqual(section(owner, 'vulns')['value'], 6)
        # A leftover private review must not bypass the current role or bind to a new owner.
        with self.app.storage.connect() as db:
            rows = db.execute('SELECT scope,id,doc FROM inc_cloud_resources').fetchall()
        with peer.storage.connect() as db:
            db.executemany('INSERT INTO inc_cloud_resources VALUES(?,?,?)', rows)
            key = 'e' * 32
            doc = dict(owner='bob', tenant=team.identity.org_id, id=key,
                       history=[dict(actor='bob', at=AT, action='assign', due=AT + 60)])
            db.execute('INSERT INTO inc_access_reviews VALUES(?,?,?)', (DEMO_SOURCE, key, json.dumps(doc)))
        with read_only() as statements:
            self.assertEqual(self.board(peer), before)
        self.assertFalse(any('inc_access_reviews' in query for query in statements))
        self.assertNotIn('alice', str(before))
        self.assertNotIn('bob', str(owner))
        with patch.object(self.app, 'storage', peer.storage):
            self.reject(403)
        with patch.object(peer.desk, 'team', None):
            self.reject(403, peer)

    def test_team_read_only_auditor_capability_change_and_revocation(self):
        team, peer = self.team()
        self.app = peer
        self.findings()
        source = peer.orchestration.dashboard()['sources'][0]
        self.post('orchestration/create', source_id=source['id'], basis=source['basis'],
                  name='合成核实组', roles=['network'], confirm=True)
        self.assertEqual({a['route'] for a in self.board()['actions']}, {'vulns', 'orchestration'})
        with team.identity.connect(True) as db:
            db.execute("INSERT INTO iam_profiles VALUES('custom','仅调查','[\"investigate\"]',1)")
            db.execute("UPDATE iam_users SET profile='custom' WHERE name='bob'")
        self.assertEqual([a['route'] for a in self.board()['actions']], ['vulns'])
        for profile, roles in (('read', []), ('standard', ['auditor'])):
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET profile=? WHERE name='bob'", (profile,))
                db.execute("INSERT OR REPLACE INTO members VALUES('bob',?,'',1)", (json.dumps(roles),))
            data = self.board()
            self.assertEqual(section(data, 'vulns')['value'], 6)
            self.assertEqual(data['actions'], [])
        original = hub._snapshot

        def revoke_during_read(*args):
            result = original(*args)
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET rev=rev+1 WHERE name='bob'")
            return result

        with patch.object(hub, '_snapshot', side_effect=revoke_during_read):
            self.reject(403)
        team.roster.write_text('alice\n')
        with patch.object(hub, '_snapshot') as snapshot:
            self.reject(403)
            snapshot.assert_not_called()

    def test_scope_change_and_fail_closed_storage_errors(self):
        with patch.object(self.app.intel, 'scope', side_effect=[DEMO_SOURCE, DEMO_SOURCE, OFFLINE]):
            self.reject(409)
        with patch.object(self.app.desk, 'actor', 'other'):
            self.reject(403)
        with patch.object(hub, '_snapshot', side_effect=sqlite3.OperationalError(SECRET)):
            self.reject(503)
        with patch.object(hub, '_snapshot', side_effect=AppError('拒绝访问', 403)):
            self.reject(403)

    def integration(self, num, scope=DEMO_SOURCE, **changes):
        key = '%032x' % num
        item = dict(id=key, owner='local', rev=1, state='succeeded', checked=AT, failed=True,
                    token=SECRET, ref=SECRET, history=[dict(note=SECRET)], route='https://private.invalid')
        item.update(changes)
        with self.app.storage.connect() as db:
            db.execute('INSERT OR REPLACE INTO inc_integrations VALUES(?,?,?)', (scope, key, json.dumps(item)))

    def test_no_other_scope_or_owner_leases_raw_evidence_or_per_record_queries(self):
        self.integration(1, owner='bob')
        self.integration(2, scope=OFFLINE)
        self.integration(3, rev=None, expires=AT + 60)
        self.assertIsNone(section(self.board(), 'integrations')['value'])
        self.integration(4)
        with read_only() as small:
            self.assertEqual(action(self.board(), 'integrations')['count'], 1)
        self.findings()
        for n in range(5, 30):
            self.integration(n, failed=False)
        original = hub._snapshot

        def inspect(*args):
            result = original(*args)
            for marker in (SECRET, '192.0.2.', '财务报表服务', 'CVE-2099', 'https://private.invalid'):
                self.assertNotIn(marker, str(result))
            return result

        with patch.object(hub, '_snapshot', side_effect=inspect), read_only() as scaled:
            self.assertEqual(action(self.board(), 'integrations')['count'], 1)
        self.assertEqual(len(small), len(scaled))
        self.assertEqual(len([s for s in scaled if 'inc_vulns' in s]), 1)
        self.assertFalse(any('inc_alerts' in s or 'inc_history' in s or 'inc_vuln_history' in s for s in scaled))

    def test_invalid_metadata_or_truncation_never_presents_a_partial_count(self):
        self.integration(1)
        self.integration(2)
        with patch.object(hub, '_LIMIT', 1):
            truncated = self.board()
            self.assertIsNone(section(truncated, 'integrations')['value'])
            self.assertEqual(truncated['actions'], [])
        self.findings()
        for bad in (dict(rev=True), dict(rev=0), dict(failed=1), dict(id='x' * 32), dict(checked=AT + 1)):
            self.integration(2, **bad)
            board = self.board()
            self.assertIsNone(section(board, 'integrations')['value'])
            self.assertEqual(section(board, 'vulns')['value'], 6)
        self.integration(2)
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_vulns SET doc=?', (SECRET,))
        board = self.board()
        self.assertEqual(section(board, 'vulns')['state'], 'unknown')
        self.assertEqual(action(board, 'integrations')['count'], 2)
