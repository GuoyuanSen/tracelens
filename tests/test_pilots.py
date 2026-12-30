"""Disposable ledgers with synthetic input only. Block all outbound activity."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from tracelens import pilots
from tracelens.identity import permissions
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def request(d, code='T001', **extra):
    return dict({k: d[k] for k in ('scope', 'actor', 'workspace', 'revision')}, code=code, confirm=True, **extra)


def grant(d, code='T001', **extra):
    return {**request(d, code, grant='G00' + code[1:], method='random', expires=d['now'] + 7200,
                      allow_export=True), **extra}


def row(i=1, arm='baseline', **extra):
    return dict(dict(case=f'C{i:05}', arm=arm, operator='P001' if arm == 'baseline' else 'P002',
                     source='S01', stage='field', task='fix', sample='natural', risk='high',
                     seconds=100 if arm == 'baseline' else 70, wait=42, pages=2, reentry=0, link='auto',
                     retest='passed', recommendation='close', intervene='no', reason='none', observation='pending',
                     reviewer1='P003', reviewer2='P004', arbitrator=None, first='ready', second='ready', ruling=None),
                **extra)


def batch(d, rows, code='T001'):
    return request(d, code, batch=dict(format=pilots.FORMAT, team=code, rows=rows))


def feedback(d, code='T001', **extra):
    return request(d, code, answers=dict(dict(tickets='yes', checks='yes', scope='stable', duty='yes', it='clear',
                                              renew='yes', paid='unknown', budget='discuss', weeks=[2, 3]), **extra))


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.mock(patch.dict(os.environ, {}, clear=True))
        self.mock(patch('tracelens.watch.Watch.start'))
        for name in ('socket.getaddrinfo', 'socket.socket.connect'):
            block = self.mock(patch(name, side_effect=AssertionError('Unexpected external access')))
            self.addCleanup(block.assert_not_called)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.use(Application(Storage(self.root / 'private')))

    def use(self, app):
        self.app = app
        self.service = pilots.Pilots(app)
        self.post = self.service.dispatch
        self.board = self.service.dashboard

    def mock(self, obj):
        self.addCleanup(obj.stop)
        return obj.start()

    def reject(self, status, fn, *args):
        with self.assertRaises(AppError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn('PRIVATE', str(caught.exception))

    def test_routing_and_method_caps(self):
        if not hasattr(self.app, 'pilots'):
            self.skipTest('requires application wiring')
        d = self.app.get('/api/pilots')
        self.assertEqual(permissions('/api/pilots', 'GET', {}), set())
        for action in pilots.ACTIONS:
            path = '/api/pilots/' + action
            expected = set() if action == 'exercise' else {'investigate'}
            if action == 'export':
                expected.add('export')
            self.assertEqual(permissions(path, 'POST', {}), expected)
            self.reject(404, permissions, path, 'GET', {})
        self.reject(404, permissions, '/api/pilots/import/extra', 'POST', {})
        self.assertTrue(self.app.post('/api/pilots/authorize', grant(d))['teams'])

    def test_empty_and_reserved_fixture_never_mixes_with_real(self):
        d = self.board()
        self.assertFalse(d['summary']['reviewable'] or d['teams'])
        self.assertIsNone(d['summary']['adopted']['percent'])
        exercise = self.post('exercise', {k: d[k] for k in ('scope', 'actor', 'workspace', 'revision')})
        self.assertTrue(exercise['synthetic'])
        self.assertEqual(exercise['summary']['cases'], 60)
        self.assertEqual(exercise['summary']['unsafe'], 1)
        self.assertFalse(exercise['summary']['production_approved'] or exercise['summary']['reviewable'])
        self.assertFalse(exercise['can_write'] or exercise['can_export'])
        self.reject(409, self.post, 'authorize', grant(exercise))
        self.assertEqual(self.board()['teams'], [])
        d = self.post('authorize', grant(d))
        self.reject(400, self.post, 'import', batch(d, exercise['teams'][0]['batches'][0]['rows']))
        self.assertEqual(self.board()['summary']['n'], 0)
        self.app.post('/api/mode', dict(mode='demo'))
        demo = self.board()
        self.assertFalse(demo['teams'] or demo['can_write'])
        self.reject(403, self.post, 'authorize', grant(demo))
        self.reject(403, self.post, 'export', request(demo))
        self.reject(409, self.post, 'export', request(d))

    def test_strict_grant_input_and_request_boundary(self):
        d = self.board()
        for change in (dict(grant='PRIVATE'), dict(code='Example'), dict(method=None), dict(confirm=1),
                       dict(allow_export=0), dict(expires=d['now']), dict(expires=True), dict(expires=10**12)):
            self.reject(400, self.post, 'authorize', {**grant(d), **change})
        self.reject(400, self.post, 'authorize', dict(grant(d), tenant='PRIVATE'))
        self.reject(403, self.post, 'authorize', dict(grant(d), workspace='0'*64))
        self.reject(403, self.post, 'authorize', dict(grant(d), actor='other'))
        self.reject(404, self.post, 'delete', {})
        self.reject(409, self.post, 'authorize', dict(grant(d), scope='https://other.invalid'))
        current = self.post('authorize', grant(d))
        self.reject(409, self.post, 'authorize', grant(d, 'T002'))
        self.reject(400, self.post, 'authorize', grant(current))
        self.reject(400, self.post, 'authorize', grant(current, 'T002', grant='G00001'))
        self.reject(400, self.post, 'feedback', feedback(current, weeks=[True]))
        self.reject(400, self.post, 'feedback', feedback(current, weeks=[2, 2]))
        self.reject(400, self.post, 'feedback', feedback(current, paid='PRIVATE'))
        self.reject(400, self.post, 'export', dict(request(current), confirm=False))

    def test_atomic_batch_validation_and_crossovers(self):
        d = self.post('authorize', grant(self.board(), method='crossover'))
        for r in (row(2, source='PRIVATE'), row(2, seconds=True), row(2, seconds=0), row(2, wait=-1),
                  row(2, operator='P003'), row(2, reviewer2='P003'), row(2, link=[]), row(2, synthetic=True),
                  row(2, arbitrator='P005'), row(2, ruling='ready', arbitrator='P005'), row(2, reason='PRIVATE'),
                  row(2, case='C00002\n'), row(2, recommendation='review'), row(2, pages=1.5),
                  row(2, reentry='2'), row(2, risk='critical'), {}, None):
            self.reject(400, self.post, 'import', batch(d, [row(), r]))
        for rows in ([], [row()]*101, [row(), row()], [row(), row(1, 'new', operator='P001')],
                     [row(), row(1, 'new', risk='low')]):
            self.reject(400, self.post, 'import', batch(d, rows))
        for change in (dict(format='demo'), dict(team='T002'), dict(unsafe=0)):
            body = batch(d, [row()])
            body['batch'].update(change)
            self.reject(400, self.post, 'import', body)
        self.assertEqual(self.board()['revision'], d['revision'])
        d = self.post('import', batch(d, [row()]))
        self.reject(400, self.post, 'import', batch(d, [row()]))
        self.reject(400, self.post, 'import', batch(d, [row(1, 'new', task='gap')]))
        d = self.post('import', batch(d, [row(1, 'new')]))
        self.assertEqual((d['summary']['n'], d['summary']['cases']), (2, 1))
        self.assertIsNone(d['teams'][0]['groups'][0]['faster'])

    def test_unrecorded_decision_is_not_a_negative(self):
        d = self.post('authorize', grant(self.board()))
        d = self.post('import', batch(d, [row(recommendation='unknown')]))
        self.assertEqual((d['summary']['judged'], d['summary']['gaps']), (0, 1))
        group = d['teams'][0]['groups'][0]
        self.assertIsNone(group['baseline']['blocked']['percent'])
        self.assertFalse(d['summary']['reviewable'])

    def test_time_and_denominators_followup_and_independent_adjudication(self):
        d = self.post('authorize', grant(self.board()))
        rows = [row(1, seconds=None, wait=None, link='missing', retest='missing', observation='missing'),
                row(2, seconds=40, link='wrong', observation='clear', recommendation='block', intervene='yes'),
                row(3, seconds=10, link='na', observation='unclear', operator='P006', first='unmet'),
                row(4, seconds=60, link='manual', observation='confirmed', intervene='unknown',
                    second='unmet', arbitrator='P008', ruling='ready'), row(5, seconds=200)]
        d = self.post('import', batch(d, rows))
        group, = d['teams'][0]['groups']
        a, b = group['baseline'], group['new']
        self.assertIsNone(b['median'])
        self.assertIsNone(b['manual']['percent'])
        self.assertIsNone(b['wait']['sum'])
        self.assertEqual((a['timed'], a['median'], a['per_person'], a['people']), (4, 50, 155, 2))
        self.assertEqual(a['wait'], dict(sum=168, n=4))
        self.assertEqual((a['wrong'], a['missing_links'], a['linked']), (1, 1, dict(n=1, d=4, percent=25)))
        self.assertEqual((a['unsafe'], a['gaps'], a['disagreements'], a['unresolved']), (2, 2, 2, 1))
        self.assertEqual(a['retested'], dict(n=4, d=5, percent=80))
        self.assertEqual(a['blocked'], dict(n=1, d=3, percent=33.33))
        self.assertEqual(a['manual'], dict(n=1, d=4, percent=25))
        self.assertEqual(a['coverage'], dict(n=3, d=4, percent=75))
        self.assertEqual(a['recurrence'], dict(n=1, d=2, percent=50))
        self.assertEqual((a['untracked'], a['pending'], a['unclear']), (1, 1, 1))
        updates = dict(case='C00001', arm='baseline', observation='confirmed')
        d = self.post('observe', request(d, **updates))
        self.assertEqual(d['teams'][0]['groups'][0]['baseline']['recurrence']['d'], 3)
        self.reject(400, self.post, 'observe', request(d, **dict(updates, observation='clear')))

    def test_same_kind_only_and_safety_even_for_selected_or_historical_rows(self):
        d = self.post('authorize', grant(self.board()))
        rows = [row(), row(2, 'new', source='S02'), row(3, 'new', risk='low'), row(4, task='exception'),
                row(5, stage='replay', retest='expired'), row(6, sample='selected', retest='conflict'),
                row(7, retest='failed'), row(8, retest='missing', recommendation='block')]
        d = self.post('import', batch(d, rows))
        t, = d['teams']
        self.assertEqual((len(t['groups']), t['cases'], t['unsafe'], t['gaps']), (6, 6, 3, 3))
        self.assertTrue(all(g['faster'] is None for g in t['groups']))
        self.assertFalse(d['summary']['reviewable'])
        self.reject(400, self.post, 'import', batch(d, [row(1, 'new')]))

    def comparable(self, **last):
        d = self.board()
        for code in ('T001', 'T002'):
            d = self.post('authorize', grant(d, code))
            rows = [row(i) for i in range(15)] + [row(i, 'new', link='manual' if i < 18 else 'auto')
                                                  for i in range(15, 30)]
            if code == 'T002':
                rows[-1].update(last)
            d = self.post('import', batch(d, rows, code))
            d = self.post('feedback', feedback(d, code, budget='discuss' if code == 'T001' else 'no'))
        return d

    def test_boundary_review_only_and_team_adoption(self):
        d = self.comparable()
        s = d['summary']
        self.assertTrue(s['reviewable'])
        self.assertFalse(s['production_approved'])
        self.assertEqual(s['budget'], dict(n=1, d=2, percent=50))
        self.assertIsNone(s['paid']['percent'])
        self.assertEqual(d['teams'][0]['groups'][0]['faster'], 30)
        d = self.post('feedback', feedback(d, weeks=[1, 3], budget='unknown'))
        self.assertEqual(d['summary']['adopted']['n'], 1)
        self.assertFalse(d['summary']['reviewable'])
        d = self.post('feedback', feedback(d, scope='changed'))
        self.assertIsNone(d['teams'][0]['groups'][0]['faster'])
        d = self.post('feedback', feedback(d, checks='no'))
        self.assertFalse(d['summary']['reviewable'])
        d = self.post('feedback', feedback(d))
        d = self.post('import', batch(d, [row(31, 'new', sample='selected', retest='missing', recommendation='block')]))
        self.assertFalse(d['summary']['reviewable'])
        self.assertEqual((d['summary']['unsafe'], d['summary']['gaps']), (0, 1))

    def test_no_averaging_away_regressions_or_incomplete_denominators(self):
        d = self.comparable(link='wrong', recommendation='block', intervene='yes')
        g = d['teams'][1]['groups'][0]
        self.assertEqual(len(g['limits']), 3)
        self.assertFalse(d['summary']['reviewable'])
        d = self.post('import', batch(d, [row(40, 'new', seconds=None)]))
        self.assertIsNone(d['teams'][0]['groups'][0]['faster'])

    def test_per_team_export_expiry_revoke_and_corruption(self):
        d = self.post('authorize', grant(self.board()))
        d = self.post('import', batch(d, [row()]))
        d = self.post('authorize', grant(d, 'T002', allow_export=False))
        d = self.post('import', batch(d, [row(99)], 'T002'))
        report = self.post('export', request(d))['export']
        self.assertEqual(report['report']['batches'][0]['rows'], [row()])
        for text in ('C00099', 'G00001', 'T002', 'local://', d['workspace']):
            self.assertNotIn(text, json.dumps(report))
        self.reject(403, self.post, 'export', request(d, 'T002'))
        expires = d['teams'][0]['expires']
        with patch.object(pilots, 'now', return_value=expires):
            self.reject(403, self.post, 'export', request(d))
            self.reject(403, self.post, 'import', batch(d, [row(2)]))
            self.assertNotIn('C00001', json.dumps(self.board()))
        with patch.object(pilots, 'now', side_effect=[expires - 1, expires]):
            self.reject(409, self.post, 'export', request(d))
        d = self.post('revoke', request(d))
        self.assertEqual(d['summary']['n'], 1)
        self.assertNotIn('C00001', json.dumps(d))
        self.reject(403, self.post, 'export', request(d))
        self.reject(400, self.post, 'authorize', grant(d))
        with self.app.storage.connect() as db:
            raw = db.execute('SELECT doc FROM inc_pilots').fetchone()[0]
            self.assertNotIn('C00001', raw)
            db.execute('UPDATE inc_pilots SET doc=?', (raw.replace('C00099', 'PRIVATE'),))
        self.reject(409, self.board)

    def test_concurrent_batches_do_not_overwrite(self):
        d = self.post('authorize', grant(self.board()))

        def save(i):
            try:
                self.post('import', batch(d, [row(i)]))
                return 200
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(save, [1, 2])), [200, 409])
        self.assertEqual(self.board()['summary']['n'], 1)

    def test_private_workspaces_access_changes_auditor_and_final_recheck(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://synthetic.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        self.use(team.workspace('bob'))
        alice = team.workspace('alice')
        d = self.post('authorize', grant(self.board()))
        d = self.post('import', batch(d, [row()]))
        peer = pilots.Pilots(alice)
        self.assertFalse(peer.dashboard()['teams'])
        self.reject(403, peer.dispatch, 'export', request(d))
        with patch.object(self.app, 'storage', alice.storage):
            self.reject(403, self.board)
        report = pilots._team_report
        with patch.object(team.identity, 'permits', wraps=team.identity.permits) as permits:
            def change(t):
                data = report(t)
                permits.side_effect = lambda actor, *caps: 'export' not in caps
                return data
            with patch.object(pilots, '_team_report', side_effect=change):
                self.reject(403, self.post, 'export', request(d))
        with team.identity.connect(True) as db:
            db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='bob'")
        for roles in ('[]', '["auditor"]'):
            with team.identity.connect(True) as db:
                db.execute("INSERT OR REPLACE INTO members VALUES('bob',?,'',2)", (roles,))
            reader = self.board()
            self.assertFalse(reader['can_write'] or reader['can_export'])
            self.assertNotIn('batches', reader['teams'][0])
            self.reject(403, self.post, 'revoke', request(reader))
            self.reject(403, self.post, 'export', request(d))
        roster.write_text('alice\n')
        self.reject(403, self.board)


@unittest.skipUnless(os.environ.get('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresPilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_postgres
        cls.fixture = test_postgres.PostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_rls_sessions_same_actor_other_tenant_and_peer(self):
        f = self.fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner = f.login('alice', f.east)
        d = f.call('/api/pilots', owner)[1]
        d = f.call('/api/pilots/authorize', owner, grant(d))[1]
        body = batch(d, [row()])
        d = f.call('/api/pilots/import', owner, body)[1]
        f.call('/api/pilots/import', owner, body, status=409)
        self.assertEqual(f.call('/api/pilots/export', owner, request(d))[1]['export']['report']['n'], 1)
        for actor, tenant in [('alice', f.south), ('bob', f.east)]:
            other = f.login(actor, tenant)
            b = f.call('/api/pilots', other, HTTP_TRACELENSUSER='alice', HTTP_X_TRACELENS_TENANT=f.east)[1]
            self.assertEqual((b['actor'], b['tenant'], b['teams']), (actor, tenant, []))
            f.call('/api/pilots/export', other, dict(request(d), scope=b['scope']), status=403)
            with f.db.connect(tenant, actor) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM inc_pilots').fetchone()[0], 0)
        revoked = f.call('/api/pilots/revoke', owner, request(d))[1]
        f.call('/api/pilots/export', owner, request(revoked), status=403)
