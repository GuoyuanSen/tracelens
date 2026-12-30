"""TraceLens 1.0: migration-safe account projections and offline recovery."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid
import zipfile

from scripts.workspace_backup import backup, restore
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, FILES, STATIC
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.team import Team

VIEW=dict(keyword='财务',columns=['method','updated'],sort='updated',desc=True,size=10,
          status='investigating',method='',coverage='partial',days=7)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.src=self.root/'live'
        self.app=Application(Storage(self.src))
        self.app.post('/api/mode',dict(mode='demo'))

    def create(self,app=None,ip='192.0.2.10'):
        app=app or self.app
        end=app.demo_anchor
        return app.post('/api/investigate',dict(ip=ip,time_from=end-86400,time_to=end))

    def batch(self,items,app=None,**options):
        args=dict(scope=DEMO_SOURCE,confirm=True,status='closed',items=items)
        return (app or self.app).post('/api/workspace/status',dict(args,**options))

    def listing(self,app=None):
        return (app or self.app).get('/api/workspace/library')

    def save(self,app=None,**kw):
        args=dict(scope=DEMO_SOURCE,name='我的视图',settings=VIEW)
        return (app or self.app).post('/api/workspace/save-view',dict(args,**kw))

    def test_bootstrap_and_shell_routes(self):
        b=self.app.get('/api/bootstrap')
        self.assertEqual(b['identity']['actor'],'local')
        self.assertFalse(b['identity']['admin'])
        for route in ('/shell.js','/workspace.js','/library.js','/product.css','/scene.svg'):
            self.assertTrue((STATIC/FILES[route][0]).is_file())
        self.assertIn('威胁透镜',(STATIC/'index.html').read_text(encoding='utf8'))

    def test_dashboard_does_not_call_remote_services_or_include_secrets(self):
        case=self.create()
        self.app.storage.save_config(dict(tdp_key='test-private-tdp',tdp_secret='test-private-secret',
                                          ai_key='test-private-ai',mode='demo'))
        with patch.object(TDPClient,'logs') as logs,patch('tracelens.adviser.request_json') as model:
            home=self.app.get('/api/workspace')
            self.assertEqual(home['cases'][0]['id'],case['id'])
            for path in ('/api/workspace','/api/workspace/health','/api/workspace/library','/api/bootstrap'):
                self.assertNotIn('test-private-',json.dumps(self.app.get(path)))
            logs.assert_not_called()
            model.assert_not_called()

    def test_list_contains_no_evidence_payload(self):
        self.create()
        entry=self.listing()['cases'][0]
        self.assertGreater(entry['events'],0)
        for k in ('notes','analysis','raw','configuration','evidence','snapshots'):
            self.assertNotIn(k,entry)

    def test_view_survives_restart(self):
        self.save()
        app=Application(Storage(self.src))
        expected=dict(VIEW,pin='',actions=False)
        del expected['keyword']
        self.assertEqual(self.listing(app)['views'][0]['settings'],expected)
        with app.storage.connect() as db:
            self.assertNotIn('keyword',json.loads(db.execute('SELECT doc FROM workspace_views').fetchone()[0]))
        app.post('/api/workspace/delete-view',dict(scope=DEMO_SOURCE,name='我的视图'))
        self.assertFalse(self.listing()['views'])

    def test_legacy_filter_text_removed_without_losing_layout(self):
        with self.app.storage.connect() as db:
            db.execute('INSERT INTO workspace_views VALUES(?,?,?,?)',(DEMO_SOURCE,'旧视图',json.dumps(VIEW),1))
        app=Application(Storage(self.src))
        saved=self.listing(app)['views'][0]
        self.assertEqual(saved['settings']['columns'],VIEW['columns'])
        with app.storage.connect() as db:
            self.assertNotIn('keyword',json.loads(db.execute('SELECT doc FROM workspace_views').fetchone()[0]))

    def test_repair_preferences_are_separate_and_exclude_free_text(self):
        board=self.app.get('/api/repairs')
        args=dict(table='repairs',view_key=board['view_key'])
        settings=dict(sort='priority',desc=True,size=50,columns=['priority','state'],pin='state',
                      actions=True,sla='warning',state='assigned',metric='active',priority='P1')
        self.save(settings=settings,**args)
        self.assertEqual(self.app.get('/api/repairs')['views'][0]['settings'],settings)
        self.assertFalse(self.listing()['views'])
        for extra in [dict(q='free text'),dict(assignee='name'),dict(pin='due'),dict(columns=['state','state']),
                      dict(actions=1),dict(priority='P6'),dict(metric='user'),dict(size=10.0)]:
            with self.assertRaises(AppError):
                self.save(settings=dict(settings,**extra),**args)
        with self.assertRaises(AppError):
            self.save(view_key=board['view_key'])
        self.save()
        self.app.post('/api/workspace/delete-view',dict(scope=DEMO_SOURCE,name='我的视图',**args))
        self.assertFalse(self.app.get('/api/repairs')['views'])
        self.assertEqual(len(self.listing()['views']),1)

    def test_platform_separation(self):
        self.save()
        self.create()
        rows=self.listing()['cases']
        self.app.post('/api/mode',dict(mode='live'))
        self.assertFalse(self.listing()['views'])
        self.assertFalse(self.listing()['cases'])
        with self.assertRaises(AppError):
            self.batch(rows)
        with self.assertRaises(AppError):
            self.batch(rows,scope=self.app.intel.scope())

    def test_view_validates_keys_columns_and_limits(self):
        for changes in [dict(columns=[]),dict(columns=['unlisted']),dict(secret='key'),
                        dict(size=1000),dict(keyword='x'*161),dict(sort='invalid'),dict(desc=0)]:
            with self.assertRaises(AppError):
                self.save(settings=dict(VIEW,**changes))
        self.assertFalse(self.listing()['views'])

    def test_batch_atomic_on_missing_or_stale(self):
        self.create()
        self.create(ip='192.0.2.20')
        rows=self.listing()['cases']
        for invalid in (dict(rows[1],status='closed'),dict(rows[1],snapshot='changed'),
                        dict(rows[1],id='absent'),dict(rows[1],updated_at=0),rows[0]):
            with self.assertRaises(AppError):
                self.batch([rows[0],invalid])
            self.assertTrue(all(r['status']=='investigating' for r in self.listing()['cases']))
        self.assertFalse(self.app.get('/api/workspace/health')['logs'])

    def test_batch_requires_confirmation_and_preserves_original_data(self):
        case=self.create()
        rows=self.listing()['cases']
        for change in (dict(confirm=1),dict(confirm=False),dict(status='action')):
            with self.assertRaises(AppError):
                self.batch(rows,**change)
        self.assertEqual(self.batch(rows)['count'],1)
        after=self.app.storage.get(case['id'])
        self.assertEqual(after['status'],'closed')
        self.assertEqual(after['snapshots'],case['snapshots'])
        self.assertEqual(self.app.get('/api/workspace/health')['logs'][0]['count'],1)
        with self.assertRaises(AppError):
            self.batch(rows)

    def test_individual_results_guard_same_second_edits_replay_and_scope(self):
        for ip in ('192.0.2.10','192.0.2.20','192.0.2.30','192.0.2.40'):
            self.create(ip=ip)
        self.batch([self.listing()['cases'][0]])
        listing=self.listing()
        skip,edit,other,ok=listing['cases']
        with patch('tracelens.storage.time.time',return_value=edit['updated_at']):
            self.app.storage.mutate(edit['id'],lambda c:c['notes'].append(dict(text='新说明',created_at=edit['updated_at'])))
        self.app.storage.mutate(other['id'],lambda c:c.update(source='local://offline'))
        args=dict(individual=True,view_key=listing['view_key'])
        for items in ([ok,ok],[],[ok]*101):
            with self.assertRaises(AppError):
                self.batch(items,**args)
        rows=[skip,edit,other,ok,dict(ok,id='0'*32)]
        result=self.batch(rows,**args)
        self.assertEqual(result['count'],1)
        self.assertEqual([x['result'] for x in result['results']],['skipped','review','failed','updated','failed'])
        self.assertEqual(result['results'][3]['revision'],next(r for r in self.listing()['cases'] if r['id']==ok['id'])['revision'])
        self.assertEqual(self.batch(rows,**args)['count'],0)
        for row in (other,edit):
            self.assertEqual(self.app.storage.get(row['id'])['status'],'investigating')
        self.assertEqual(len(self.app.storage.get(ok['id'])['notes']),1)
        self.assertEqual(len(self.app.get('/api/workspace/health')['logs']),2)

    def test_role_tenant_and_account_boundaries(self):
        roster=self.root/'users'
        roster.write_text('alice\nbob\n',encoding='utf8')
        team=Team(self.root/'first','https://example.org',roster=roster,review_admins=['alice'])
        second=Team(self.root/'second','https://example.org',roster=roster,review_admins=['alice'])
        self.addCleanup(team.stop)
        self.addCleanup(second.stop)
        with patch('tracelens.watch.Watch.start'):
            alice,bob,other=team.workspace('alice'),team.workspace('bob'),second.workspace('bob')
        for app in (alice,bob,other):
            app.post('/api/mode',dict(mode='demo'))
        self.create(bob)
        original=self.listing(bob)
        self.save(bob,view_key=original['view_key'])
        for app in (alice,other):
            self.assertFalse(self.listing(app)['views'])
            with self.assertRaises(AppError):
                self.save(app,view_key=original['view_key'])
        alice.post('/api/desk/configure',dict(scope=DEMO_SOURCE,member='bob',unit='',revision=0,roles=['analyst']))
        self.assertFalse(self.listing(bob)['views'])
        with self.assertRaises(AppError):
            self.batch(original['cases'],bob,individual=True,view_key=original['view_key'])
        self.save(bob)
        with team.identity.connect() as db:
            db.execute("UPDATE iam_users SET profile='read' WHERE name='bob'")
        self.assertFalse(self.listing(bob)['views'])
        with self.assertRaises(AppError) as error:
            self.batch(self.listing(bob)['cases'],bob)
        self.assertEqual(error.exception.status,403)

    def test_seen_is_recipient_and_source_scoped_and_atomic(self):
        with self.app.desk.connect(True) as db:
            def event(scope,recipient):
                return self.app.desk.event(db,scope,None,'notify',recipients=[recipient])
            mine=event(DEMO_SOURCE,'local')
            other=event(DEMO_SOURCE,'another')
            different=event('local://offline','local')
            extra=event(DEMO_SOURCE,'local')
        def seen(**fields):
            return self.app.post('/api/desk/seen',dict(scope=DEMO_SOURCE,**fields))
        def flags():
            return {n['seq']:n['seen'] for n in self.app.get('/api/desk')['notices']}
        for ids in ([mine,other],[mine,different],[mine,mine],[],[mine,True],[mine,'2'],[2**63]):
            with self.assertRaises(AppError):
                seen(seqs=ids,seen=True)
        for fields in (dict(seqs=[mine]),dict(seqs=[mine],seen=1),dict(seq=mine),dict(seen=False)):
            with self.assertRaises(AppError):
                seen(**fields)
        self.assertEqual(flags(),{mine:False,extra:False})
        self.assertEqual(seen(seqs=[mine],seen=True)['count'],1)
        self.assertEqual(flags(),{mine:True,extra:False})
        seen(seqs=[mine],seen=False)
        self.assertFalse(flags()[mine])
        seen()
        self.assertTrue(all(flags().values()))
        with self.app.desk.connect() as db:
            self.assertEqual(db.execute('SELECT sum(seen) FROM desk.inbox').fetchone()[0],2)

    def test_current_snapshot_export_and_compatibility(self):
        c=self.create()
        sid=c['snapshots'][0]['id']
        second=copy.deepcopy(c['snapshots'][0])
        second['id']=uuid.uuid4().hex
        second['analysis']['assessment']='later-only'
        self.app.storage.mutate(c['id'],lambda v:v['snapshots'].append(second))
        url='/api/cases/'+c['id']+'/export'
        old=self.app.get(url+'/'+sid)['markdown']
        self.assertIn(sid,old)
        self.assertNotIn('later-only',old)
        self.assertIn('later-only',self.app.get(url)['markdown'])
        with self.assertRaises(AppError):
            self.app.get(url+'/unknown')

    def test_team_members_and_auditor(self):
        roster=self.root/'roster'
        roster.write_text('alice\nbob\n',encoding='utf8')
        team=Team(self.root/'accounts','https://example.org',roster=roster,review_admins=['alice'])
        self.addCleanup(team.stop)
        with patch('tracelens.watch.Watch.start'):
            a,b=team.workspace('alice'),team.workspace('bob')
        for app in (a,b):
            app.post('/api/mode',dict(mode='demo'))
        self.save(a)
        self.create(a)
        self.assertFalse(self.listing(b)['views'])
        self.assertFalse(self.listing(b)['cases'])
        self.assertTrue(a.get('/api/bootstrap')['identity']['admin'])
        with self.assertRaises(AppError):
            self.batch(self.listing(a)['cases'],b)
        c=self.create(b)
        a.post('/api/desk/configure',dict(scope=DEMO_SOURCE,member='bob',unit='',revision=0,roles=['auditor']))
        with self.assertRaises(AppError):
            self.batch(self.listing(b)['cases'],b)
        with self.assertRaises(AppError):
            b.post('/api/cases/'+c['id']+'/status',dict(status='closed'))
        with self.assertRaises(AppError):
            b.post('/api/desk/configure',dict(scope=DEMO_SOURCE,member='bob',unit='',revision=1,roles=['lead']))
        archive=self.root/'team.zip'
        backup(team.root,archive)
        restore(archive,self.root/'newteam')
        self.assertTrue((self.root/'newteam'/'.review.sqlite3').is_file())
        self.assertTrue((self.root/'newteam'/'alice'/'cases.sqlite3').is_file())

    def test_cold_backup_and_recovery(self):
        self.create()
        self.save()
        zip_path=self.root/'data.zip'
        out=self.root/'restored'
        self.assertEqual(backup(self.src,zip_path),3)
        self.assertEqual(restore(zip_path),3)
        restore(zip_path,out)
        for path in self.src.iterdir():
            self.assertEqual(path.read_bytes(),(out/path.name).read_bytes())
        self.assertEqual(self.listing(Application(Storage(out))),self.listing())
        with self.assertRaises(ValueError):
            restore(zip_path,out)
        with self.assertRaises(FileExistsError):
            backup(self.src,zip_path)

    def test_invalid_archives_do_not_create_destination(self):
        self.create()
        archive=self.root/'bad.zip'
        destination=self.root/'unused'
        backup(self.src,archive)
        with zipfile.ZipFile(archive,'a') as z:
            z.writestr('../user-files','x')
        with self.assertRaises(ValueError):
            restore(archive,destination)
        self.assertFalse(destination.exists())
        self.assertFalse((self.root/'user-files').exists())

    def test_backup_rejects_unclean_workspace(self):
        (self.src/'cases.sqlite3-wal').write_bytes(b'pending')
        with self.assertRaises(ValueError):
            backup(self.src,self.root/'data.zip')
