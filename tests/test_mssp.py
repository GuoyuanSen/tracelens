from types import SimpleNamespace
from pathlib import Path
from unittest.mock import MagicMock, patch
from tracelens.team import Team
from tracelens.mssp import service
from tracelens.tdp import AppError
from test_remedy import Finance


class Customers(Finance):
    def setUp(self):
        super().setUp()
        self.session=dict(user='alice',method='local')
        self.source=self.space('east')
        self.target=self.space('west')
        self.fleet=SimpleNamespace(spaces={'east':self.source,'west':self.target},
            choices=lambda *_:[dict(slug='east'),dict(slug='west')])

    def space(self,slug):
        identity=MagicMock(organization=slug)
        identity.member.return_value={'oidc':False}
        team=SimpleNamespace(identity=identity,workspace=lambda name:self.app)
        return SimpleNamespace(slug=slug,active=True,members={'alice'},team=team,workspaces=lambda:{'alice'},
            settings={'mssp':{'alice':dict(until=self.now+600,rights=['summary','tasks','open','report'])}})

    def call(self,action,**body):
        return service(self.fleet,self.source,self.session,action,body)

    def test_intersection_redaction_and_revoke(self):
        self.submit_receipt()
        data=self.call('query')
        self.assertEqual(len(data['items']),2)
        self.assertNotIn(self.eid,str(data))
        self.assertNotIn('192.0.2.',str(data))
        self.assertEqual(self.call('open',slug='west')['slug'],'west')
        self.assertIn('管理报告',self.call('report',slug='west')['markdown'])
        self.target.settings['mssp']['alice']['until']=1
        self.assertEqual(len(self.call('query')['items']),1)
        with self.assertRaises(AppError):
            self.call('report',slug='west')
        self.source.team.identity.log.assert_called_with('alice','forbidden',detail='mssp report')

    def test_separate_workspaces_with_real_identity_and_audit(self):
        with patch('tracelens.watch.Watch.start'):
            for target in (self.source,self.target):
                root=Path(self.app.storage.directory)/target.slug
                root.mkdir()
                roster=root/'roster'
                roster.write_text('alice\nbob\n')
                target.team=Team(root,'https://team.example.org',roster=roster)
                self.addCleanup(target.team.stop)
                for user in ('alice','bob'):
                    app=target.team.workspace(user)
                    app.post('/api/mode',dict(mode='demo'))
                    if user=='bob' or target is self.target:
                        app.post('/api/investigate',dict(ip='192.0.2.10',time_from=self.now-86400,time_to=self.now))
                        app.get('/api/incidents')
            data=self.call('query')
            self.assertEqual([r['metrics']['events']['a'] for r in data['items']],[0,4])
            with self.target.team.identity.connect() as db:
                self.assertIsNotNone(db.execute("SELECT 1 FROM iam_events WHERE actor='alice' AND action='mssp'").fetchone())
            self.session['user']='bob'
            self.assertFalse(self.call('query')['items'])

    def test_revoke_during_report(self):
        def revoke(*args):
            self.target.settings['mssp'].clear()
            return {}
        with patch.object(self.app.mssp,'summary',side_effect=revoke):
            with self.assertRaises(AppError) as error:
                self.call('report',slug='west')
            self.assertEqual(error.exception.status,403)

    def test_denied_and_no_task_fields(self):
        self.target.team.identity.permits.side_effect=lambda name,*caps:'export' not in caps
        self.target.settings['mssp']['alice']['rights']=['summary','report']
        self.assertNotIn('tasks',self.call('query')['items'][1])
        for k in ['open','report','query','detail']:
            with self.assertRaises(AppError):
                self.call(k,slug='west')
        self.target.active=False
        self.assertEqual(len(self.call('query')['items']),1)
        with self.assertRaises(AppError):
            self.app.post('/api/mssp/query',dict(slug='west'))
        self.assertTrue(self.app.post('/api/mssp/query',{})['single'])
