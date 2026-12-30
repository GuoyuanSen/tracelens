"""Synthetic Inbox projections against disposable SQLite workspaces. No network or workers."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import uuid

from tracelens import inbox
from tracelens.demo import DEMO_SOURCE
from tracelens.inbox import Inbox
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


AT = 1_800_000_000
SECRET = 'synthetic-private-marker'
TAGS = ('all', 'mine', 'review', 'overdue', 'soon', 'team', 'repairs', 'evidence')


@contextmanager
def read_only():
    original = sqlite3.connect
    statements = []

    def connect(*args, **kwargs):
        db = original(*args, **kwargs)
        db.execute('PRAGMA query_only=ON')
        db.set_trace_callback(statements.append)
        return db

    with patch('sqlite3.connect', side_effect=connect):
        yield statements


def post(app, route, **values):
    return app.post('/api/' + route, dict(scope=DEMO_SOURCE, **values))


def act(app, task, action, **values):
    row = next(j for j in app.desk.dashboard(DEMO_SOURCE)['jobs'] if j['id'] == task)
    return post(app, 'desk/act', id=task, action=action, revision=row['rev'], note=SECRET, **values)


def single(board):
    item, = board['items']
    return item


class InboxTests(unittest.TestCase):
    def setUp(self):
        self.mock(patch.object(os, 'environ', {}))
        self.clock = self.mock(patch('time.time', return_value=AT))
        self.mock(patch('tracelens.watch.Watch.start'))
        for target in ('socket.getaddrinfo', 'socket.socket.connect', 'tracelens.integration_registry.get_json'):
            call = self.mock(patch(target, side_effect=AssertionError('network')))
            self.addCleanup(call.assert_not_called)
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.app = Application(Storage(self.root / 'private'))
        self.app.post('/api/sources/offline', dict(offline=True))
        self.app.post('/api/mode', dict(mode='demo'))

    def mock(self, guard):
        result = guard.start()
        self.addCleanup(guard.stop)
        return result

    def board(self, app=None):
        app = app or self.app
        data = Inbox(app).dashboard()
        self.assertEqual(set(data), {'actor', 'scope', 'team', 'demo', 'now', 'roles', 'default_role',
                                     'items', 'counts', 'truncated', 'gaps'})
        self.assertEqual(data['actor'], app.desk.actor)
        self.assertEqual(data['now'], self.clock.return_value)
        self.assertEqual(data['demo'], data['scope'] == DEMO_SOURCE)
        self.assertIn(data['default_role'], data['roles'])
        items = data['items']
        self.assertEqual(len(items), len({i['id'] for i in items}))
        self.assertEqual(data['counts'], {f: sum(f in i['filters'] for i in items) for f in TAGS})
        for i in items:
            self.assertRegex(i['id'], '^[a-f0-9]{32}$')
            self.assertRegex(i['source_id'], '^[a-f0-9]{32}$')
            self.assertRegex(i['path'], r'^(desk/task|incidents|(repairs|exceptions|recurrences|assets|access|'
                                        r'cloud|changes|integrations)/detail)/[a-f0-9]{32}$')
            self.assertIn(i['priority'], ('P1', 'P2', 'P3', 'P4', 'pending'))
            self.assertIn('all', i['filters'])
            self.assertTrue(set(i['filters']) <= set(TAGS))
            self.assertTrue(i['reason'] and i['action'] and i['title'] and i['summary'] and i['status'])
            for key in ('due', 'updated'):
                self.assertIs(type(i[key]), int)
            self.assertIs(type(i['supplement']), bool)
            if i['supplement']:
                self.assertEqual((i['owner'], i['kind']), (data['actor'], 'repair'))
                self.assertIn('evidence', i['filters'])
        for text in (SECRET, app.token, '192.0.2.', 'CVE-2099', '财务报表服务', '<script>', str(self.root)):
            self.assertNotIn(text, str(data))
        return data

    def reject(self, status, app=None):
        with self.assertRaises(AppError) as caught:
            Inbox(app or self.app).dashboard()
        self.assertEqual(status, caught.exception.status)
        self.assertNotIn(SECRET, str(caught.exception))

    def team(self):
        roster = self.root / 'roster'
        roster.write_text('admin\nlead\nhandler\nsigner\npeer\nother\n')
        self.org = Team(self.root / 'org', 'https://synthetic.invalid', roster=roster, review_admins=['admin'])
        self.addCleanup(self.org.stop)
        self.app, self.lead, self.handler, self.signer, self.peer, self.other = [
            self.org.workspace(name) for name in roster.read_text().splitlines()]
        for app in self.org.apps.values():
            app.post('/api/mode', dict(mode='demo'))
        self.grant('lead', ['lead'])
        self.grant('handler', ['analyst'])
        self.grant('signer', ['reviewer'])
        self.grant('peer', ['reviewer'])

    def grant(self, name, roles, profile='standard'):
        ids = self.org.identity
        with ids.connect() as db:
            current = ids.member(db, name)
        ids.manage({'user': 'admin'}, 'member', dict(member=name, roles=roles, profile=profile, unit='test',
                   revision=current['revision'], rev=current['rev']))

    def findings(self):
        post(self.app, 'vulns/demo', confirm=True)
        return {r['cve']: r for r in self.app.vulns.store.list(DEMO_SOURCE)}

    def order(self, assignee='local'):
        row = self.findings()['CVE-2099-0001']
        return post(self.app, 'repairs/create', vid=row['id'], rev=row['rev'],
                    goal=SECRET, minutes=1, assignee=assignee)

    def exception(self, reviewers):
        row = self.findings()['CVE-2099-0001']
        return post(self.app, 'governance/apply', vid=row['id'], rev=row['rev'], kind='accept',
                    until=AT + 120, review_at=AT + 60, reviewers=reviewers,
                    reason=SECRET, controls='合成核对', responsible='合成负责人')

    def job(self, kind='assign', scope=DEMO_SOURCE, **config):
        run = dict(id=uuid.uuid4().hex, book_version=1, dry=True)
        node = dict(id=uuid.uuid4().hex, label='<script>' + SECRET, type=kind, config=config)
        with self.app.desk.connect(True) as db:
            return self.app.desk.create(db, scope, run, node, dict(refs=[], facts=[], human=[dict(opinion=SECRET)]), {})

    def test_local_grant_sort_scope_exact_due_and_terminal(self):
        self.assertEqual(self.board()['roles'], ['analyst', 'lead', 'operator', 'reviewer', 'executive'])
        expired = self.job(minutes=1)
        urgent = self.job(priority='P1', minutes=3000)
        soon = self.job(minutes=1441)
        vote = self.job('approve', minutes=3000)
        regular = self.job(minutes=3000)
        done = self.job()
        offline = self.job(scope=OFFLINE)
        with patch.object(self.app.workflows, 'pump'):
            act(self.app, done['id'], 'submit')
        self.clock.return_value += 60
        with read_only():
            data = self.board()
            self.assertEqual(data, self.board())
        self.assertEqual([i['source_id'] for i in data['items']],
                         [j['id'] for j in (expired, urgent, soon, vote, regular)])
        self.assertEqual(data['default_role'], 'reviewer')
        self.assertEqual(data['counts'], dict(all=5, mine=5, review=1, overdue=1, soon=1, team=0, repairs=0, evidence=0))
        self.assertNotIn('review', data['items'][0]['filters'])
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual(single(self.board())['source_id'], offline['id'])
        self.app.post('/api/mode', dict(mode='demo'))
        self.assertEqual(data, self.board())

    def test_late_unsynced_receipt_no_write_evidence_and_closure(self):
        order = self.order()
        first = single(self.board())
        self.assertEqual(first['path'], 'desk/task/' + order['job'])
        self.assertFalse(first['supplement'])
        self.clock.return_value += 60
        act(self.app, order['job'], 'submit', performed=AT + 10)
        files = (self.app.storage.db_path, self.app.desk.path)
        before = [f.read_bytes() for f in files]
        with read_only() as queries, patch.object(self.app.repairs, '_sync', side_effect=AssertionError):
            pending = single(self.board())
        self.assertEqual(before, [f.read_bytes() for f in files])
        self.assertFalse(any(q.startswith(('INSERT', 'DELETE', 'UPDATE', 'BEGIN IMMEDIATE')) for q in queries))
        self.assertEqual(pending['id'], first['id'])
        self.assertEqual(pending['path'], 'repairs/detail/' + order['id'])
        self.assertTrue(pending['supplement'])
        self.assertIn('overdue', pending['filters'])
        synced = post(self.app, 'repairs/detail', id=order['id'])
        self.assertEqual(single(self.board()), pending)
        inconclusive = post(self.app, 'repairs/verify', id=order['id'], rev=synced['rev'], evidence={})
        self.assertTrue(single(self.board())['supplement'])
        base = order['baseline']
        evidence = dict(asset_id=base['asset_id'], cve=base['cve'], component=base['component'],
                        reference=SECRET, result='affected', observed_at=AT + 20,
                        source='合成复测', version=base['fixed_version'])
        failed = post(self.app, 'repairs/verify', id=order['id'], rev=inconclusive['rev'], evidence=evidence)
        self.assertEqual(failed['state'], 'failed')
        self.assertFalse(single(self.board())['supplement'])
        verified = post(self.app, 'repairs/verify', id=order['id'], rev=failed['rev'],
                        evidence=dict(evidence, result='clear'))
        self.assertEqual(verified['state'], 'verified')
        self.assertFalse(single(self.board())['supplement'])
        post(self.app, 'repairs/close', id=order['id'], rev=verified['rev'], note=SECRET)
        self.assertFalse(self.board()['items'])

    def test_repair_shared_task_is_not_a_private_order(self):
        self.team()
        order = self.order('handler')
        issuer = single(self.board())
        self.assertNotIn('mine', issuer['filters'])
        self.assertIn('team', issuer['filters'])
        self.assertEqual(issuer['source_id'], order['id'])
        person = single(self.board(self.handler))
        self.assertEqual(person['source_id'], order['job'])
        self.assertIn('mine', person['filters'])
        self.assertIn('repairs', person['filters'])
        self.assertNotIn('team', person['filters'])
        self.assertEqual(self.board(self.handler)['default_role'], 'operator')
        lead = self.board(self.lead)
        self.assertEqual(single(lead)['filters'], ['all', 'soon', 'team', 'repairs'])
        for data in (lead, self.board(self.handler)):
            self.assertNotIn(order['id'], str(data))
            self.assertNotIn(order['vid'], str(data))
        self.assertFalse(self.board(self.other)['items'])
        act(self.handler, order['job'], 'submit', performed=AT - 1)
        self.assertFalse(self.board(self.handler)['items'])
        self.assertFalse(self.board(self.lead)['items'])
        self.assertTrue(single(self.board())['supplement'])
        self.grant('handler', ['analyst'], 'read')
        self.assertFalse(single(self.board())['supplement'])

    def test_applied_exception_distinguishes_review_expiry_and_terminal(self):
        ex = self.exception(['local'])
        self.assertIn('review', single(self.board())['filters'])
        act(self.app, ex['job'], 'approve')
        self.assertEqual(self.app.governance.dashboard()['exceptions'][0]['state'], 'active')
        self.assertEqual(self.board()['items'], [])
        self.clock.return_value += 60
        with read_only():
            review = single(self.board())
            self.assertEqual(review['due'], AT + 120)
            self.assertNotIn('overdue', review['filters'])
            self.assertEqual(review['facts'][0]['label'], '复核时间')
            self.clock.return_value += 60
            late = single(self.board())
            self.assertEqual(late['id'], review['id'])
            self.assertIn('overdue', late['filters'])
        self.assertEqual(self.app.governance.dashboard()['exceptions'][0]['state'], 'expired')
        self.assertFalse(self.board()['items'])

    def test_unapproved_expired_exception_not_an_actionable_signature(self):
        self.team()
        ex = self.exception(['peer', 'signer'])
        self.clock.return_value += 120
        self.assertFalse(self.board(self.signer)['items'])
        expired = single(self.board())
        self.assertEqual(expired['source_id'], ex['id'])
        self.assertIn('overdue', expired['filters'])
        self.assertNotIn('review', expired['filters'])

    def test_independent_cosign_revoke_and_restore_does_not_revive_grant(self):
        self.team()
        ex = self.exception(['peer', 'signer'])
        issuer = self.board()
        self.assertIn('admin', issuer['roles'])
        self.assertNotIn('review', single(issuer)['filters'])
        self.assertEqual(single(issuer)['source_id'], ex['job'])
        approval = self.board(self.signer)
        self.assertIn('review', single(approval)['filters'])
        self.assertNotIn(ex['id'], str(approval))
        act(self.peer, ex['job'], 'approve')
        self.assertFalse(self.board(self.peer)['items'])
        self.assertEqual(self.board(self.signer)['counts']['review'], 1)
        self.grant('peer', ['reviewer'], 'read')
        self.assertFalse(self.board(self.signer)['items'])
        self.grant('peer', ['reviewer'])
        self.assertFalse(self.board(self.signer)['items'])
        self.assertFalse(self.board(self.lead)['items'])

    def test_desk_roles_group_return_and_readonly_get_nothing(self):
        self.team()
        task = self.job('approve', reviewers=['signer'], independent=True)
        group = self.job(unit='test')
        self.job(user='admin')
        self.assertEqual(self.board(self.lead)['counts']['team'], 2)
        self.assertEqual(single(self.board(self.handler))['source_id'], group['id'])
        act(self.signer, task['id'], 'return')
        self.assertFalse(self.board(self.signer)['items'])
        self.assertEqual(self.board()['counts']['evidence'], 1)
        post(self.handler, 'cloud/demo', confirm=True)
        for roles, profile in ((['analyst'], 'read'), (['auditor'], 'standard')):
            self.grant('handler', roles, profile)
            with patch.object(self.handler.desk, 'dashboard', side_effect=AssertionError), read_only() as sql:
                data = self.board(self.handler)
            self.assertFalse(any('inc_' in q for q in sql))
            self.assertFalse(data['items'])
            self.assertEqual(data['roles'], ['auditor'])
            self.assertEqual(data['counts'], dict.fromkeys(TAGS, 0))

    def test_private_assignments_and_recurrence(self):
        self.findings()
        post(self.app, 'governance/demo', confirm=True)
        post(self.app, 'cloud/demo', confirm=True)
        assigned = {}
        for page in ('assets', 'access', 'cloud'):
            row = self.app.get('/api/' + page)['items'][0]
            assigned[page] = post(self.app, page + '/assign', id=row['id'], rev=row['rev'], basis=row['basis'],
                                  responsible=SECRET, due=AT + 60)
        self.clock.return_value += 60
        data = self.board()
        self.assertEqual(data['counts']['overdue'], 3)
        self.assertEqual({i['source_id'] for i in data['items'] if 'overdue' in i['filters']},
                         {row['id'] for row in assigned.values()})
        recurrence = next(i for i in data['items'] if i['kind'] == 'recurrence')
        post(self.app, 'governance/decide', id=recurrence['source_id'], rev=1, decision='dismiss', note=SECRET)
        for page, item in assigned.items():
            extra = dict(decision='retain') if page == 'access' else {}
            post(self.app, page + '/review', id=item['id'], rev=item['rev'], basis=item['basis'], note=SECRET, **extra)
        left = self.board()
        self.assertEqual([i['kind'] for i in left['items']], ['cloud'] * 4)
        self.assertEqual(left['counts']['overdue'], 0)

    def test_indexed_high_open_incidents_and_changes_only(self):
        self.app.post('/api/investigate', dict(ip='192.0.2.10', time_from=AT - 86400, time_to=AT))
        self.assertFalse(self.board()['items'])
        indexed = self.app.get('/api/incidents')
        with self.app.storage.connect() as db:
            for state in ('watching', 'paused', 'rollback', 'completed', 'cancelled', 'reverted'):
                key = uuid.uuid4().hex
                doc = dict(id=key, owner='local', rev=1, state=state, updated=AT, history=[dict(note=SECRET)])
                db.execute('INSERT INTO inc_changes VALUES(?,?,?)', (DEMO_SOURCE, key, json.dumps(doc)))
        with patch.object(self.app.incidents, 'sync', side_effect=AssertionError), read_only() as queries:
            items = self.board()['items']
        self.assertFalse(any('inc_alerts' in q or 'inc_history' in q or 'cases ' in q for q in queries))
        self.assertEqual(sum(i['kind'] == 'incident' for i in items), indexed['stats']['urgent'])
        self.assertGreater(indexed['stats']['urgent'], 0)
        self.assertEqual([i['priority'] for i in items if i['kind'] == 'change'], ['P1', 'P2'])
        with self.app.storage.connect() as db:
            db.execute("UPDATE inc_events SET state='confirmed'")
        self.assertFalse(any(i['kind'] == 'incident' for i in self.board()['items']))

    def test_cross_source_cloud_binding_and_stale_review(self):
        self.app.post('/api/mode', dict(mode='live'))
        scope = 'https://synthetic-a.invalid'
        self.app.storage.save_config(dict(tdp_url=scope))
        resource = dict(kind='cloud', provider='lab', account='training', region='lab',
                        resource_id='fixture-1', name=SECRET, observed=AT - 10, policy='pass')

        def ingest():
            request = dict(scope=scope, content=json.dumps([resource]))
            preview = self.app.cloud.dispatch('preview', request)
            self.app.cloud.dispatch('import', dict(request, digest=preview['digest'], confirm=True))

        ingest()
        item = self.app.cloud.dashboard()['items'][0]
        self.app.cloud.dispatch('review', dict(scope=scope, id=item['id'], rev=item['rev'],
                                               basis=item['basis'], note=SECRET))
        self.assertFalse(self.board()['items'])
        resource.update(observed=AT, policy='fail')
        ingest()
        self.assertIn('旧快照', single(self.board())['reason'])
        self.app.storage.save_config(dict(tdp_url='https://synthetic-b.invalid'))
        self.assertFalse(self.board()['items'])
        self.app.storage.save_config(dict(tdp_url=scope))
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_cloud_reviews SET doc=?', (json.dumps(dict(binding='f' * 64)),))
        self.assertFalse(self.board()['items'])

    def integration(self, num, app=None, source=DEMO_SOURCE, **changes):
        app = app or self.app
        key = '%032x' % num
        doc = dict(id=key, rev=1, owner=app.desk.actor, checked=AT, failed=True, state='succeeded',
                   receipt=SECRET, ref=SECRET, path='https://synthetic.invalid', token=SECRET)
        doc.update(changes)
        with app.storage.connect() as db:
            db.execute('INSERT INTO inc_integrations VALUES(?,?,?)', (source, key, json.dumps(doc)))

    def test_separate_object_keys_bounded_reads_and_safe_truncation(self):
        self.integration(1)
        with read_only() as small:
            item = single(self.board())
        self.assertEqual(item['kind'], 'integration')
        self.assertEqual(item['due'], 0)
        self.integration(2, owner='other')
        self.integration(3, tenant='other')
        self.integration(4, source=OFFLINE)
        self.integration(5, scope=OFFLINE)
        self.integration(6, rev=None, expires=AT + 60)
        self.integration(7, failed=False, state='failed')
        self.assertEqual(single(self.board()), item)
        with self.app.storage.connect() as db:
            same = dict(id=item['source_id'], owner='local', rev=1, state='rollback', updated=AT)
            db.execute('INSERT INTO inc_changes VALUES(?,?,?)', (DEMO_SOURCE, same['id'], json.dumps(same)))
        for num in range(8, 38):
            self.integration(num)
        with read_only() as large:
            data = self.board()
        self.assertEqual(len(large), len(small))
        self.assertEqual(data['counts']['all'], 32)
        self.assertEqual(sum(i['source_id'] == same['id'] for i in data['items']), 2)
        with patch.object(inbox, '_LIMIT', 4):
            limited = self.board()
        self.assertTrue(limited['truncated'] and limited['gaps'])
        self.assertEqual(limited['items'], data['items'][:4])
        with patch.object(inbox, '_SCAN', 3):
            capped = self.board()
        self.assertTrue(capped['truncated'] and capped['gaps'])
        self.assertEqual(capped['counts']['all'], 4)
        for num, fields in enumerate((dict(id='../x'), dict(failed=1), dict(rev=True), dict(checked=AT+1)), 50):
            self.integration(num, **fields)
        broken = self.board()
        self.assertTrue(broken['gaps'])
        self.assertEqual(broken['items'], data['items'])

    def test_independent_capabilities_skip_forbidden_tables_and_foreign_tenant(self):
        self.team()
        self.integration(1, self.lead)
        ids = self.org.identity
        profile = ids.manage({'user': 'admin'}, 'profile', dict(label='调查', caps=['investigate']))
        with self.lead.storage.connect() as db:
            key = 'a' * 32
            record = dict(id=key, owner='lead', tenant=ids.org_id, history=[dict(at=AT, action='assign',
                          actor='lead', due=AT + 60)])
            db.execute('INSERT INTO inc_access_reviews VALUES(?,?,?)', (DEMO_SOURCE, key, json.dumps(record)))
        with read_only() as queries:
            self.assertEqual(single(self.board(self.lead))['kind'], 'integration')
        self.assertFalse(any('inc_access_reviews' in q for q in queries))
        self.grant('lead', ['lead'], profile['id'])
        with read_only() as queries:
            self.assertFalse(self.board(self.lead)['items'])
        self.assertFalse(any('inc_integrations' in q or 'inc_changes' in q for q in queries))
        with self.app.storage.connect() as db:
            record.update(owner='admin', tenant='other')
            record['history'][0].update(actor='admin')
            db.execute('INSERT INTO inc_access_reviews VALUES(?,?,?)', (DEMO_SOURCE, key, json.dumps(record)))
        self.assertFalse(self.board()['items'])

    def test_source_generation_and_roster_rechecked(self):
        self.team()
        self.job(user='handler')
        original = self.handler.desk.dashboard

        def revoke(scope):
            result = original(scope)
            self.grant('handler', ['analyst'], 'read')
            return result

        with patch.object(self.handler.desk, 'dashboard', side_effect=revoke):
            self.reject(403, self.handler)
        with patch.object(self.app.intel, 'scope', side_effect=[DEMO_SOURCE, DEMO_SOURCE, OFFLINE]):
            self.reject(409)
        with patch.object(self.app, 'storage', self.handler.storage):
            self.reject(403)
        with patch.object(inbox, '_ledger', side_effect=sqlite3.OperationalError(SECRET)):
            self.reject(503)
        self.org.roster.write_text('admin\n')
        with patch.object(self.signer.desk, 'dashboard') as dashboard:
            self.reject(403, self.signer)
            dashboard.assert_not_called()

    def test_stale_finding_blocks_supplement_and_rejects_foreign_report(self):
        order = self.order()
        act(self.app, order['job'], 'submit', performed=AT - 1)
        self.assertTrue(single(self.board())['supplement'])
        key = order['vid']
        with self.app.storage.connect() as db:
            saved = db.execute('SELECT doc FROM inc_vulns WHERE id=?', (key,)).fetchone()[0]
            report = json.loads(saved)
            report['row']['evidence'] = SECRET
            db.execute('UPDATE inc_vulns SET doc=? WHERE id=?', (json.dumps(report), key))
        with read_only():
            stale = single(self.board())
            self.assertFalse(stale['supplement'])
            self.assertIn('依据', stale['reason'])
        with self.app.storage.connect() as db:
            report = json.loads(saved)
            report['input']['scope'] = OFFLINE
            db.execute('UPDATE inc_vulns SET doc=? WHERE id=?', (json.dumps(report), key))
        board = self.board()
        self.assertFalse(board['items'])
        self.assertTrue(board['gaps'])

    def test_scan_limit_and_late_urgent_record_survives_pruning(self):
        count = inbox._SCAN + 1
        with self.app.storage.connect() as db:
            rows = []
            for n in range(count):
                key = '%032x' % n
                doc = dict(owner='local', id=key, rev=1, state='rollback' if n == 1 else 'paused', updated=AT)
                rows.append((DEMO_SOURCE, key, json.dumps(doc)))
            db.executemany('INSERT INTO inc_changes VALUES(?,?,?)', rows)
        result = self.board()
        self.assertTrue(result['truncated'])
        self.assertEqual(result['counts']['all'], inbox._LIMIT)
        self.assertEqual(result['items'][0]['source_id'], '%032x' % 1)
        self.assertNotIn('0' * 32, str(result))
        self.assertGreaterEqual(len(result['gaps']), 2)

    def test_postgres_projection_bindings_without_a_database(self):
        class Capture:
            tenant = 'synthetic'

            def execute(self, sql, params):
                self.query, self.params = sql, params
                return ()

        db = Capture()
        for kind in inbox._LEDGERS:
            inbox._ledger(db, kind, DEMO_SOURCE, 'alice')
            self.assertEqual(db.params[-2:], (DEMO_SOURCE, inbox._SCAN + 1))
            self.assertEqual(db.query.count('?'), len(db.params))
            self.assertNotIn(DEMO_SOURCE, db.query)
            self.assertNotIn('alice', db.query)
            self.assertNotIn('json_extract', db.query)
            self.assertIn('IS JSON OBJECT', db.query)
            self.assertIn('r.scope=?', db.query)
            if kind == 'repair':
                self.assertIn('j.scope=? AND j.owner=?', db.query)
            if kind == 'cloud':
                self.assertIn("'{history,-1,basis}'", db.query)
        inbox._grants(db, DEMO_SOURCE, [{'id': 'a' * 32, 'rollout': {}}])
        self.assertEqual(db.params[-1], 'a' * 32)
        self.assertIn("'{grants}'", db.query)

    def test_copied_foreign_cloud_rows_are_invisible_even_in_gaps(self):
        self.team()
        before = self.board(self.lead)
        post(self.app, 'cloud/demo', confirm=True)
        with self.app.storage.connect() as db:
            rows = db.execute('SELECT scope,id,doc FROM inc_cloud_resources').fetchall()
        self.assertTrue(rows)
        with self.lead.storage.connect() as db:
            db.executemany('INSERT INTO inc_cloud_resources VALUES(?,?,?)', rows)
        self.assertEqual(before, self.board(self.lead))
