"""Synthetic identity evidence in disposable Team and Local workspaces."""
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens.access_inventory import collect
from tracelens.demo import DEMO_SOURCE
from tracelens.identity import CAPS
from tracelens.intelligence import OFFLINE
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


FIELDS = {'id', 'name', 'roles', 'unit', 'profile', 'capabilities', 'enabled', 'admin', 'rev', 'basis', 'synthetic'}
NOW = 1_800_000_000


class InventoryTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for guard in (patch.dict('os.environ', clear=True), patch('tracelens.watch.Watch.start'),
                      patch('socket.socket.connect', side_effect=AssertionError),
                      patch('socket.getaddrinfo', side_effect=AssertionError),
                      patch('tracelens.oidc.Provider.fetch', side_effect=AssertionError)):
            guard.start()
            self.addCleanup(guard.stop)
        self.roster = self.root / 'active'
        self.roster.write_text('alice\nbob\ncarol\n')
        self.team = self.organization('east')
        self.ids = self.team.identity
        self.admin = self.team.workspace('alice')

    def organization(self, slug, **auth):
        team = Team(self.root / slug, 'https://example.org', roster=self.roster, review_admins=['alice'], auth=auth)
        self.addCleanup(team.stop)
        return team

    def member(self, name, action='member', **changes):
        with self.ids.connect() as db:
            before = self.ids.member(db, name)
        args = dict(member=name, rev=before['rev'], revision=before['revision'], **changes)
        self.ids.manage({'user': 'alice'}, action, args)

    def rows(self, app=None, scope=OFFLINE):
        items = collect(app or self.admin, scope)
        self.assertEqual(len({r['id'] for r in items}), len(items))
        for item in items:
            self.assertEqual(set(item), FIELDS)
            self.assertRegex(item['id'], r'^[0-9a-f]{32}$')
            self.assertRegex(item['basis'], r'^[0-9a-f]{64}$')
            self.assertIs(type(item['rev']), int)
            self.assertGreater(item['rev'], 0)
            self.assertIs(item['synthetic'], scope == DEMO_SOURCE)
            self.assertIs(type(item['enabled']), bool)
            self.assertIs(type(item['admin']), bool)
        return {r['name']: r for r in items}

    def denied(self, app):
        with self.assertRaises(AppError) as error:
            collect(app, OFFLINE)
        self.assertEqual(error.exception.status, 403)

    def test_local_reads_only_own_desk_roles_and_is_stable_per_source(self):
        app = Application(Storage(self.root / 'local'))
        with app.desk.connect(True) as db:
            db.execute('INSERT INTO desk.members VALUES(?,?,?,?)', ('unknown', 'invalid', 'other', 5))
            db.execute('INSERT INTO desk.members VALUES(?,?,?,?)', ('local', '["analyst"]', '值守', 2))
        with patch.object(app.storage, 'config', side_effect=AssertionError):
            me = self.rows(app)['local']
            self.assertEqual(self.rows(app), {'local': me})
            self.assertEqual((me['roles'], me['unit'], me['profile']), (['analyst'], '值守', 'standard'))
            self.assertCountEqual(me['capabilities'], CAPS)
            self.assertTrue(me['enabled'] and not me['admin'])
            other = self.rows(app, 'local://second')['local']
            self.assertNotEqual(other['id'], me['id'])
            self.assertNotEqual(other['basis'], me['basis'])
        with app.desk.connect(True) as db:
            db.execute('UPDATE desk.members SET rev=rev+1 WHERE name=?', ('local',))
        changed = self.rows(app)['local']
        self.assertEqual(changed['id'], me['id'])
        self.assertNotEqual(changed['basis'], me['basis'])

    def test_demo_never_opens_real_directories_or_configuration(self):
        peer = self.team.workspace('bob')
        with patch.object(self.ids, 'connect', side_effect=AssertionError), \
                patch.object(self.admin.storage, 'connect', side_effect=AssertionError), \
                patch.object(self.admin.storage, 'config', side_effect=AssertionError), \
                patch.object(self.team, 'local_accounts', side_effect=AssertionError):
            data = self.rows(scope=DEMO_SOURCE)
            self.assertEqual(len(data), 5)
            self.assertFalse({'alice', 'bob', 'carol'} & data.keys())
            self.assertEqual(data, self.rows(scope=DEMO_SOURCE))
            other = self.rows(peer, DEMO_SOURCE)
            self.assertEqual(data.keys(), other.keys())
            self.assertTrue(all(r['id'] != other[n]['id'] for n, r in data.items()))
            for cap in ('automate', 'configure'):
                self.assertTrue(any(cap in r['capabilities'] and 'reviewer' in r['roles'] for r in data.values()))
            self.assertTrue(any(not r['capabilities'] and not r['admin'] for r in data.values()))
            for r in data.values():
                r['roles'].append('changed')
            self.assertNotIn('changed', str(self.rows(scope=DEMO_SOURCE)))

    def test_private_data_is_neither_read_nor_returned(self):
        self.member('bob', roles=['lead', 'reviewer'], unit='值守组', profile='operator')
        self.member('carol', roles=['auditor'], unit='审计组', profile='standard')
        peer = self.team.workspace('bob')
        audit = self.team.workspace('carol')
        with self.ids.connect(True) as db:
            db.execute("UPDATE iam_users SET display='private-name'")
            self.ids.event(db, 'alice', 'export', detail='private-log')
        connect, statements = self.ids.connect, []

        @contextmanager
        def guarded():
            with connect() as db:
                db.execute('PRAGMA query_only=ON')
                db.set_trace_callback(statements.append)
                yield db

        with patch.object(self.ids, 'connect', guarded), \
                patch.object(self.ids, 'dashboard', side_effect=AssertionError), \
                patch.object(self.admin.storage, 'connect', side_effect=AssertionError), \
                patch.object(self.admin.storage, 'config', side_effect=AssertionError):
            rows = self.rows()
            self.assertEqual(set(rows), {'alice', 'bob', 'carol'})
            self.assertNotIn('private-', str(rows))
            self.assertTrue(rows['alice']['admin'])
            self.assertCountEqual(rows['alice']['capabilities'], CAPS)
            bob = rows['bob']
            self.assertEqual((bob['unit'], bob['roles'], bob['profile']), ('值守组', ['lead', 'reviewer'], 'operator'))
            self.assertCountEqual(bob['capabilities'], ['investigate', 'automate', 'export'])
            self.assertEqual((rows['carol']['profile'], rows['carol']['capabilities']), ('read', []))
            self.assertTrue(all(s.strip().startswith('SELECT') for s in statements))
            for field in ('*', 'iam_events', 'jobs', 'display', 'cases', 'credential', 'sessions'):
                self.assertNotIn(field, ' '.join(statements))
            for app, name in ((peer, 'bob'), (audit, 'carol')):
                statements.clear()
                self.assertEqual(set(self.rows(app)), {name})
                self.assertTrue(all(f"WHERE u.name='{name}'" in s for s in statements))
            self.assertNotEqual(bob['id'], self.rows(peer)['bob']['id'])

    def test_revoke_restore_and_profile_generations_invalidate_only_target(self):
        admin = dict(user='alice')
        spec = dict(label='合成角色', caps=['investigate', 'configure'])
        profile = self.ids.manage(admin, 'profile', spec)
        args = dict(profile=profile['id'], unit='分析组', roles=['reviewer'])
        self.member('bob', **args)
        initial = self.rows()
        bob = initial['bob']
        self.assertEqual(bob['profile'], profile['id'])
        self.assertCountEqual(bob['capabilities'], spec['caps'])
        snapshots = [bob]
        self.member('bob', **dict(args, roles=[]))
        self.member('bob', **args)
        snapshots.append(self.rows()['bob'])
        self.member('bob', 'disconnect')
        snapshots.append(self.rows()['bob'])
        self.member('bob', 'enabled', enabled=False)
        self.assertFalse(self.rows()['bob']['enabled'])
        self.denied(self.team.workspace('bob'))
        self.member('bob', 'enabled', enabled=True)
        snapshots.append(self.rows()['bob'])
        profile = self.ids.manage(admin, 'profile', dict(profile, **dict(spec, caps=['investigate'])))
        self.assertEqual(self.rows()['bob']['capabilities'], ['investigate'])
        self.ids.manage(admin, 'profile', dict(profile, **spec))
        snapshots.append(self.rows()['bob'])
        with self.ids.connect(True) as db:
            db.execute('UPDATE iam_profiles SET rev=rev+1 WHERE id=?', (profile['id'],))
        snapshots.append(self.rows()['bob'])
        self.assertEqual(len({s['basis'] for s in snapshots}), len(snapshots))
        for snap in snapshots:
            for field in FIELDS - {'rev', 'basis'}:
                self.assertEqual(snap[field], bob[field])
        self.assertEqual(self.rows()['carol'], initial['carol'])
        with self.ids.connect(True) as db:
            db.execute('UPDATE iam_users SET uid=? WHERE name=?', ('a' * 32, 'bob'))
        self.assertNotEqual(self.rows()['bob']['id'], bob['id'])

    def test_new_roster_entry_does_not_provision_an_identity(self):
        self.roster.write_text('alice\nbob\ncarol\ndave\n')
        with self.ids.connect(True) as db:
            db.execute('INSERT INTO members VALUES(?,?,?,?)', ('dave', '["analyst"]', '分析组', 1))
        person = self.rows()['dave']
        self.assertEqual((person['roles'], person['unit'], person['profile']), (['analyst'], '分析组', 'standard'))
        self.assertTrue(person['enabled'])
        with self.ids.connect() as db:
            self.assertIsNone(db.execute('SELECT name FROM iam_users WHERE name=?', ('dave',)).fetchone())

    def test_roster_removal_and_admin_loss_during_read_fail_closed(self):
        self.roster.write_text('alice\nbob\n')
        self.assertEqual(set(self.rows()), {'alice', 'bob'})
        self.denied(self.team.workspace('carol'))
        eligible = self.ids.eligible

        def demote(row, local, at):
            if row['name'] == 'bob':
                self.team.review_admins.clear()
            return eligible(row, local, at)

        with patch.object(self.ids, 'eligible', side_effect=demote):
            self.denied(self.admin)
        self.assertEqual(set(self.rows()), {'alice'})
        self.roster.write_text('bob\n')
        self.denied(self.admin)

    def test_tenant_membership_and_closed_or_mismatched_workspace(self):
        other = self.organization('south').workspace('alice')
        for scope in (OFFLINE, DEMO_SOURCE):
            east, south = self.rows(self.admin, scope), self.rows(other, scope)
            self.assertTrue(all(east[k]['id'] != south[k]['id'] for k in east))

        @contextmanager
        def connect(slug, named):
            self.assertEqual((slug, named), ('east', True))
            with closing(sqlite3.connect(self.ids.path)) as db:
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA query_only=ON')
                yield db

        space = SimpleNamespace(team=self.team, db=SimpleNamespace(connect=connect), active=True, slug='east',
                                members={'alice', 'bob'}, admins={'alice'})
        self.admin.storage.space = self.team.space = space
        self.assertEqual(set(self.rows()), {'alice', 'bob'})
        space.admins.clear()
        self.assertEqual(set(self.rows()), {'alice'})
        space.active = False
        self.denied(self.admin)
        space.active = True
        self.admin.storage.space = None
        self.denied(self.admin)
        other.desk.actor = 'bob'
        self.denied(other)

    def test_automatic_enterprise_member_expiry_without_subject_or_display(self):
        oidc = dict(issuer='https://issuer.example.org', client_id='test', secret='synthetic-only')
        team = self.organization('hybrid', mode='hybrid', oidc=oidc, groups={
            'ops': dict(unit='运营组', roles=['analyst'], profile='operator')})
        app = team.workspace('alice')
        with patch('time.time', return_value=NOW) as clock:
            claims = dict(sub='synthetic-principal', groups=['ops'], expires=NOW + 60, display='private-name')
            team.identity.enterprise_login(claims, {})
            rows = self.rows(app)
            name, = [n for n in rows if n.startswith('sso_')]
            person = rows[name]
            self.assertTrue(person['enabled'])
            self.assertEqual((person['roles'], person['unit']), (['analyst'], '运营组'))
            for value in (claims['sub'], claims['display'], oidc['secret']):
                self.assertNotIn(value, json.dumps(rows))
            clock.return_value = NOW + 60
            expired = self.rows(app)[name]
            self.assertFalse(expired['enabled'])
            self.assertNotEqual(expired['basis'], person['basis'])
            self.denied(team.workspace(name))

    def test_corrupt_collaboration_record_is_not_disclosed_to_peer(self):
        with self.ids.connect(True) as db:
            db.execute('INSERT INTO members VALUES(?,?,?,?)', ('carol', 'private-invalid', 'other', 3))
        self.assertEqual(set(self.rows(self.team.workspace('bob'))), {'bob'})
        with self.assertRaises(AppError) as error:
            self.rows()
        self.assertEqual(error.exception.status, 409)
        self.assertNotIn('private-invalid', str(error.exception))
