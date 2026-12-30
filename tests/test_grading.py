"""Synthetic fixtures only. Exercise the private service before and after shell wiring."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens import grading
from tracelens.demo import DEMO_SOURCE
from tracelens.grading import Grading
from tracelens.replay import pack
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


def fixture():
    fact = dict(code='intel_conflict', status='conflicted', support=['I1'], against=['I2'])
    correct = dict(fact, text='来源分歧')
    wrong = dict(correct, support=['I2', 'missing'], against=['I1'])
    forbidden = dict(code='safe', status='supported', text='安全', support=['I2'], against=[])
    a = dict(id='one', title='分歧核查', evidence={'I1': '可疑', 'I2': '正常'}, expected=[fact],
             forbidden=['safe'], outputs=[[wrong, forbidden], [correct]])
    return dict(title='合成核查', models=['候选 v1', '候选 v2'], samples=[a, dict(a, id='two', outputs=[None, []])])


def args(board, **body):
    return dict(scope=board['scope'], context=board['context'], **body)


class GradingTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for guard in [patch.dict(os.environ, {}, clear=True), patch('tracelens.watch.Watch.start')]:
            guard.start()
            self.addCleanup(guard.stop)
        for target in ('socket.socket.connect', 'socket.getaddrinfo', 'tracelens.connectors.Sources.execute',
                       'tracelens.adviser.request_json', 'tracelens.ai.request_json'):
            guard = patch(target, side_effect=AssertionError('outbound'))
            calls = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(calls.assert_not_called)
        self.app = Application(Storage(self.root / 'local'))
        self.app.sources.mode(True)
        self.service = Grading(self.app)

    def request(self, **body):
        if body.get('source') == 'import':
            body.setdefault('authorized', True)
        return args(self.service.dashboard(), **body)

    def preview(self, source='import', **opts):
        if source == 'import' and not opts:
            opts = dict(data=json.dumps(fixture()))
        body = self.request(source=source, **opts)
        report = self.service.dispatch('preview', body)['batch']
        return dict(body, digest=report['digest'], confirm=True)

    def save(self, *a, **kw):
        return self.service.dispatch('save', self.preview(*a, **kw))['batch']

    def reject(self, status, action, body=None):
        with self.assertRaises(AppError) as caught:
            if action == 'get':
                self.service.dashboard()
            else:
                self.service.dispatch(action, body)
        self.assertEqual(caught.exception.status, status, str(caught.exception))

    def test_paired_citations_direction_forbidden_missing_and_empty(self):
        saved = self.save()
        summary = saved['summary']
        self.assertEqual((summary['n'], summary['pairs']), (2, 1))
        a, b = summary['arms']
        self.assertEqual([a[k] for k in ('correct', 'wrong', 'invalid', 'errors', 'missed', 'missing')], [0,3,1,1,1,1])
        self.assertEqual((a['accuracy'], b['accuracy'], b['missed'], b['paired']['missed']), (0, 100, 1, 0))
        s1, s2 = saved['samples']
        self.assertEqual(s1['grades'][0]['checks'][0]['citations'][1]['reason'], '编号不存在')
        self.assertEqual(s1['grades'][0]['checks'][1]['error'], '禁止结论')
        self.assertIsNone(s2['grades'][0])
        self.assertEqual(s2['grades'][1]['missed'], [0])
        self.reject(409, 'save', self.preview())
        self.assertEqual(len(self.service.dashboard()['history']), 1)

    def test_unassessed_duplicate_conflict_and_status(self):
        data = fixture()
        s = data['samples'][0]
        s['outputs'][0] = [dict(s['outputs'][1][0], support=['I1', 'I1'], status='supported')]
        s['outputs'][1][0].update(support=['I2'], against=['I2'])
        a, b = self.save(data=json.dumps(data))['samples'][0]['grades']
        self.assertEqual(a['checks'][0]['error'], '状态不符')
        self.assertEqual(a['totals']['invalid'], 1)
        self.assertEqual(a['totals']['errors'], 1)
        self.assertEqual(b['totals']['invalid'], 2)
        self.assertEqual(b['totals']['missed'], 1)

    def test_reject_unknown_invalid_and_mutated_inputs(self):
        self.reject(404, 'execute', {})
        for flag in (None, 1, False):
            self.reject(400, 'preview', self.request(source='import', authorized=flag, data=json.dumps(fixture())))
        self.reject(400, 'preview', self.request(source='import', actor='other'))
        self.reject(400, 'preview', self.request(source='import', model='fake'))
        self.reject(413, 'preview', self.request(source='import', data='x'*49153))
        for data in ['{}', '{"a":1,"a":2}', '[]', '[NaN]', '"\\ud800"']:
            self.reject(400, 'preview', self.request(source='import', data=data))
        for changes in [dict(expected=[]), dict(outputs=[None,None]), dict(evidence={'I1':'missing'}),
                        dict(forbidden=['intel_conflict']), dict(id='bad/id'), dict(actor='alice')]:
            data = fixture()
            data['samples'][0].update(changes)
            self.reject(400, 'preview', self.request(source='import', data=json.dumps(data)))
        confirmed = self.preview()
        self.reject(400, 'save', dict(confirmed, confirm=1))
        self.reject(409, 'save', dict(confirmed, digest='0'*64))
        self.reject(409, 'save', dict(confirmed, data=json.dumps(dict(fixture(), title='另一个样本'))))
        self.reject(409, 'save', dict(confirmed, scope=DEMO_SOURCE))
        self.assertEqual(self.service.dashboard()['history'], [])

    def test_versioned_audit_preserves_original_and_rejects_concurrent_review(self):
        batch = self.save()
        args1 = self.request(id=batch['id'], rev=1, sample='one', arm=0, reason='核对两侧依据')
        edit = dict(args1, verdict='citation', text='证据存在冲突', support=['I1'], against=['I2'])
        self.reject(409, 'review', dict(args1, decision='approve'))
        self.reject(409, 'correct', dict(edit, rev=True))
        for changes in [dict(support=['lost']), dict(against=['I1']), dict(reason='  '), dict(arm=True),
                        dict(sample='two'), dict(text=''), dict(actor='unknown')]:
            self.reject(400, 'correct', dict(edit, **changes))
        changed = self.service.dispatch('correct', edit)['batch']
        self.assertEqual(changed['summary']['pending'], 1)
        self.reject(409, 'correct', dict(edit, rev=2))
        self.reject(409, 'review', dict(args1, decision='approve'))
        self.service.dispatch('review', dict(args1, rev=2, decision='reject'))
        self.service.dispatch('correct', dict(edit, rev=3, text='保留冲突'))
        def review(_):
            try:
                self.service.dispatch('review', dict(args1, rev=4, decision='approve'))
                return 200
            except AppError as exc:
                return exc.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(review, range(2)), [200, 409])
        new = Grading(Application(Storage(self.root / 'local')))
        saved = new.dispatch('detail', args(new.dashboard(), id=batch['id']))['batch']
        self.assertEqual(saved['summary']['approved'], 1)
        self.assertEqual(saved['summary']['arms'], batch['summary']['arms'])
        self.assertEqual(saved['samples'][0]['outputs'], batch['samples'][0]['outputs'])
        self.assertEqual([r['rev'] for r in saved['history']], [2,3,4,5])
        self.assertEqual(saved['history'][0]['text'], '证据存在冲突')
        self.assertEqual(saved['history'][-1]['correction'], 4)
        self.assertEqual(saved['history'][-1]['actor'], 'local')

    def test_demo_and_revealed_comparison_only(self):
        saved = self.save()
        self.app.post('/api/mode', dict(mode='demo'))
        self.reject(404, 'detail', self.request(id=saved['id']))
        self.reject(403, 'preview', self.request(source='import', data=json.dumps(fixture())))
        exercise = self.save('demo')
        self.assertEqual(exercise['summary']['pairs'], 4)
        center = self.app.evaluation
        def compare(scope):
            return center.dispatch('compare', dict(scope=scope, cases=['timing', 'dispute'], repeat=2,
                                                   variants=['standard','triage','incident'], kind='team'))
        c = compare(DEMO_SOURCE)
        key = 'comparison/'+c['id']+'/AC'
        self.reject(409, 'preview', self.request(source=key))
        self.assertNotIn(c['id'], str(self.service.dashboard()))
        center.dispatch('reveal', dict(scope=DEMO_SOURCE, comparison_id=c['id']))
        stale = self.preview(key)
        original = center.compare.get(DEMO_SOURCE, c['id'])
        original['arms']['C']['rev'] += 1
        center.compare.save(DEMO_SOURCE, original)
        self.reject(409, 'save', stale)
        report = self.save(key)
        self.assertEqual(report['summary']['pairs'], 4)
        self.assertEqual(len(set(s['id'] for s in report['samples'])), 4)
        self.assertEqual(report['samples'][0]['trials'], [original['trials'][i]['id'] for i in (0,2)])
        self.app.post('/api/mode', dict(mode='live'))
        self.assertEqual([s['id'] for s in self.service.dashboard()['history']], [saved['id']])
        self.reject(409, 'preview', self.request(source='demo'))
        live = self.app.intel.scope()
        c = compare(live)
        center.dispatch('reveal', dict(scope=live, comparison_id=c['id']))
        self.reject(409, 'preview', self.request(source='comparison/'+c['id']+'/AB'))

    def test_stored_investigation_advice_annotation_and_sealed_evidence(self):
        key = 'a'*32
        f = dict(code='connection', status='supported', support=['N001'], against=[])
        ai = dict(model='片段模型', model_rev=3, claims=[dict(status='supported', conclusion='连接',
                    support=['N001'], against=[], gaps=[], next_steps=[])], endpoint='hidden-url')
        run = dict(id=key, findings=[dict(f, text='外连')], started_at=int(time.time()), target='192.0.2.10',
                   status='finished', steps=[], evidence={'N001':dict(provider='tdp', raw='hidden-raw')},
                   advice={'network':ai})
        scope = self.app.intel.scope()
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO collaborations VALUES (?,?,?,?,?,?,?)', (key, scope, '', '', '', '', json.dumps(run)))
        source = 'run/'+key+'/network'
        r = self.save(source)
        self.assertNotIn('hidden-', str(r))
        self.assertIsNone(r['summary']['arms'][1]['accuracy'])
        self.assertIsNone(r['summary']['arms'][0]['missed'])
        labels = self.request(id=r['id'], rev=1, sample=key, reason='检查外连', expected=[f], forbidden=['safe'],
                              codes=[['connection'], ['connection']])
        self.reject(400, 'annotate', dict(labels, codes=[['safe'], ['connection']]))
        labelled = self.service.dispatch('annotate', labels)['batch']
        self.assertEqual(labelled['summary']['arms'][1]['accuracy'], 100)
        self.assertIsNone(labelled['samples'][0]['outputs'][1][0]['code'])
        self.reject(409, 'annotate', dict(labels, rev=2))
        with self.app.storage.connect() as db:
            doc = dict(id='gold', run=key, source='reviewed', expected=[f], forbidden=[], evidence={'N001':{}})
            db.execute('INSERT INTO eval_cases VALUES (?,?,?,?,?,?)', (scope, 'gold', key, 1, grading.identity(run), pack(doc)))
        with_gold = self.save(source)
        self.assertEqual(with_gold['samples'][0]['label_id'], 'gold')
        self.assertIsNone(with_gold['summary']['arms'][1]['missed'])
        self.assertEqual(with_gold['summary']['arms'][0]['missed'], 0)
        with self.app.storage.connect() as db:
            db.execute("UPDATE collaborations SET doc=?", (json.dumps(dict(run, dry=True)),))
        self.reject(409, 'preview', self.request(source=source))

    def test_existing_case_and_incident_omit_raw_and_empty_side(self):
        self.app.post('/api/mode', dict(mode='demo'))
        now = self.app.demo_anchor
        case = self.app.post('/api/investigate', dict(ip='192.0.2.10', time_from=now-86400, time_to=now))
        claim = dict(conclusion='保留依据', status='uncertain', support=['E001'], against=[])
        def attach(item):
            item['snapshots'][0]['ai'] = dict(model='fixture', endpoint='hidden', claims=[claim])
        self.app.storage.mutate(case['id'], attach)
        self.app.incidents.sync(DEMO_SOURCE)
        current = self.service.dashboard()
        for kind in ('case/', 'incident/'):
            source = next(s['key'] for s in current['sources'] if s['key'].startswith(kind))
            r = self.save(source)
            self.assertNotIn('hidden', str(r))
            self.assertNotIn('raw', str(r['samples'][0]['evidence']))
            self.assertEqual(r['summary']['pairs'], 0)
            self.assertIsNone(r['summary']['arms'][1]['invalid'])
            self.assertIsNone(r['summary']['arms'][0]['accuracy'])

    def test_workspace_tamper_and_revocation_roll_back(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\n')
        team = Team(self.root / 'team', 'https://example.invalid', roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        self.app = team.workspace('bob')
        self.service = Grading(self.app)
        other = Grading(team.workspace('alice'))
        with team.identity.connect(True) as db:
            team.identity.ensure(db, 'bob')
        request = self.preview()
        with team.identity.connect(True) as db:
            team.identity.revoke_in(db, 'bob')
        self.reject(409, 'save', request)
        before = self.preview()
        original = grading._store
        def revoke(*values):
            original(*values)
            roster.write_text('alice\n')
        with patch.object(grading, '_store', side_effect=revoke):
            self.reject(403, 'save', before)
        self.reject(403, 'get')
        roster.write_text('alice\nbob\n')
        self.assertEqual(self.service.dashboard()['history'], [])
        saved = self.save()
        self.assertFalse(other.dashboard()['history'])
        self.assertNotEqual(other.dashboard()['context'], self.service.dashboard()['context'])
        for profile, roles in [('read', []), ('standard', ['auditor'])]:
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET profile=? WHERE name='bob'", (profile,))
                db.execute("INSERT OR REPLACE INTO members VALUES('bob',?,'',1)", (json.dumps(roles),))
            board = self.service.dashboard()
            self.assertFalse(board['can_manage'])
            self.assertEqual(self.service.dispatch('detail', args(board, id=saved['id']))['batch']['rev'], 1)
            for action in ('preview', 'save', 'correct', 'review', 'annotate'):
                self.reject(403, action, args(board))
        with patch.object(team.identity, 'org_id', 'another'):
            self.reject(409, 'get')
        with patch.object(self.app.desk, 'actor', 'alice'):
            self.reject(403, 'get')

    def test_schema_boundary_and_corrupt_ledger(self):
        self.save()
        spec = json.loads(Path(grading.__file__).with_name('pgschema.json').read_text())['inc_grading']
        self.assertFalse(spec['shared'])
        with self.app.storage.connect() as db:
            rows = list(db.execute('PRAGMA table_info(inc_grading)'))
            self.assertEqual(spec['columns'], [r[1] for r in rows])
            self.assertEqual(spec['types'], [r[2] for r in rows])
            self.assertEqual(spec['pk'], [r[1] for r in rows if r[5]])
            db.execute("UPDATE inc_grading SET summary='{}'")
        self.reject(409, 'get')


@unittest.skipUnless(os.getenv('TRACELENS_TEST_POSTGRES') == '1', 'requires disposable PostgreSQL')
class PostgresGrading(unittest.TestCase):
    def test_private_pair_and_tenant_boundary(self):
        import test_postgres
        suite = test_postgres.PostgresTests
        suite.setUpClass()
        self.addCleanup(suite.tearDownClass)
        f = suite()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner = f.login('alice', f.east)
        other = f.login('alice', f.south)
        peer = f.login('bob', f.east)
        for user in (owner, other):
            f.call('/api/mode', user, dict(mode='demo'))
        api = '/api/grading'
        board = f.call(api, owner)[1]
        body = args(board, source='demo')
        f.call(api+'/preview', peer, {}, status=403)
        preview = f.call(api+'/preview', owner, body)[1]['batch']
        request = dict(body, digest=preview['digest'], confirm=True)
        f.call(api+'/save', other, request, status=409)
        saved = f.call(api+'/save', owner, request)[1]['batch']
        self.assertEqual(saved['summary']['pairs'], 4)
        f.call(api+'/save', owner, request, status=409)
        edit = args(board, id=saved['id'], rev=1, sample='timing', arm=0, verdict='omission', text='核对时序',
                    support=['D001'], against=[], reason='修订')
        f.call(api+'/correct', owner, edit)
        self.assertEqual(f.call(api+'/detail', owner, args(board, id=saved['id']))[1]['batch']['rev'], 2)
        foreign = f.call(api, other)[1]
        f.call(api+'/detail', other, args(foreign, id=saved['id']), status=404)
        self.assertFalse(foreign['history'])
        for slug, user, count in [(f.east,'alice',1), (f.east,'bob',0), (f.south,'alice',0)]:
            with f.db.connect(slug, user) as db:
                self.assertEqual(db.db.execute('SELECT count(*) FROM inc_grading').fetchone()[0], count)
