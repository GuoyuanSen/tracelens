"""Disposable, network-denied workspaces. No provider or platform is contacted."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens.context_ai import ContextAI
from tracelens.demo import DEMO_SOURCE, DemoClient
from tracelens.investigation import analyze
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team

LIVE = 'https://platform.invalid'
PRIVATE = 'synthetic-private-42'
WHY = '这张工单为什么不能关闭？'


@contextmanager
def readonly():
    original = sqlite3.connect

    def connect(*args, **kwargs):
        db = original(*args, **kwargs)
        db.execute('PRAGMA query_only=ON')
        return db
    with patch('sqlite3.connect', side_effect=connect):
        yield


def reply(option):
    return dict(choices=[dict(finish_reason='stop', message=dict(content=json.dumps(
        dict(focus=option['code'], refs=option['refs']))))])


class AssistantFixture(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.guard(patch.dict(os.environ, {}, clear=True))
        self.guard(patch('tracelens.watch.Watch.start'))
        for name in ('socket.getaddrinfo', 'socket.socket.connect'):
            self.addCleanup(self.guard(patch(name, side_effect=AssertionError('external request'))).assert_not_called)
        self.send = self.guard(patch('tracelens.context_ai.request_json'))
        self.app = Application(Storage(self.root / 'local'))
        self.now = int(time.time())
        self.scope = DEMO_SOURCE
        self.app.post('/api/mode', dict(mode='demo'))

    def guard(self, mock):
        result = mock.start()
        self.addCleanup(mock.stop)
        return result

    def seed(self, version='1.1'):
        row = dict(cve='CVE-2099-1234', asset_id='synthetic-box', ip='192.0.2.11', node='demo-edge',
                   asset_name='演练主机', component='演练组件', version=version, fixed_version='1.2',
                   evidence=PRIVATE + '；修复版本：1.2', confirmed=True, source='合成报告',
                   owner='演练组', exposure='external', severity='critical',
                   first_seen=self.now - 4200, last_seen=self.now - 3600)
        body = dict(kind='report', content=json.dumps([row]))
        store = self.app.vulns.store
        view = store.preview(self.scope, body)
        store.commit(self.scope, dict(body, digest=view['digest'], confirm=True))
        return store.list(self.scope)[0]

    def create(self, assignee='local'):
        self.row = self.seed()
        with patch('time.time', return_value=self.now - 120):
            order = self.app.repairs.dispatch('create', dict(scope=self.scope, vid=self.row['id'], rev=self.row['rev'],
                                                             assignee=assignee, goal='核查合成变更'))
        self.order = order
        return dict(scope=self.scope, kind='repair', id=order['id'], question=WHY)

    def submit(self, app=None):
        (app or self.app).desk.dispatch('act', dict(scope=self.scope, id=self.order['job'], revision=1,
                                                   action='submit', performed=self.now - 60, note=PRIVATE))

    def verify(self, **changes):
        order = self.app.repairs.dispatch('detail', dict(scope=self.scope, id=self.order['id']))
        evidence = dict(asset_id=self.row['asset_id'], component=self.row['component'], cve=self.row['cve'],
                        version='1.2', source='演练复测', reference=PRIVATE, result='clear', observed_at=self.now - 10)
        return self.app.repairs.dispatch('verify', dict(scope=self.scope, id=order['id'], rev=order['rev'],
                                                        evidence={**evidence, **changes}))

    def ask(self, body, action='ask', app=None):
        return ContextAI(app or self.app).dispatch(action, body)

    def reject(self, body, action, status, app=None):
        with self.assertRaises(AppError) as exc:
            self.ask(body, action, app)
        self.assertEqual(exc.exception.status, status, str(exc.exception))
        self.assertNotIn(PRIVATE, str(exc.exception))

    def event(self):
        ip, now = '192.0.2.10', self.now
        analysis = analyze(ip, now - 86400, now, DemoClient(now).logs(ip, now - 86400, now))
        self.app.storage.create(ip, self.scope, analysis)
        return self.app.get('/api/incidents')['items'][0]

    def profile(self):
        self.scope = LIVE
        self.app.post('/api/mode', dict(mode='live'))
        self.app.post('/api/config', dict(tdp_url=LIVE, ai_url='https://model.invalid/v1', ai_model='mock-default'))
        enabled = self.app.models.save(dict(url='https://second.invalid/v1', name='复核模型', model='fixture',
                                            retries=1, max_tokens=900, temperature=0))
        self.app.models.save(dict(url='https://second.invalid/v1', name='禁用', model='disabled', enabled=False))
        body = self.create()
        result = self.ask(body)
        self.assertEqual({p['id'] for p in result['profiles']}, {'default', enabled['id']})
        return dict(body, profile=enabled['id'], question=PRIVATE + WHY, basis=result['basis'])

    @staticmethod
    def approve(body, preview):
        return dict(body, approval=dict(consent=True, ticket=preview['ticket'], digest=preview['digest']))

    @staticmethod
    def create_question(body):
        return {k: body[k] for k in ('id', 'kind', 'scope', 'question')}


class Assistant(AssistantFixture):
    def test_local_questions_references_and_no_writes(self):
        body = self.create()
        event = self.event()
        with readonly():
            for kind in ('repair', 'vuln', 'incident', 'inbox', 'desk'):
                items = self.ask(dict(scope=self.scope, kind=kind), 'list')['items']
                self.assertTrue(items)
                first = self.ask(dict(body, kind=kind, id=items[0]['id'], question='当前状态'))
                self.assertEqual(first['profiles'], [])
                self.assertIn('演练', first['notice'])
                self.assertNotIn(PRIVATE, str(first))
                self.assertTrue(first['refs'] and first['counter'] and first['gaps'] and first['next_step'])
                for q, intent in [('还有反证吗', 'counter'), ('还缺什么', 'gap'), ('谁来办理', 'owner'),
                                  ('下一步怎么做', 'next'), ('何时', 'time')]:
                    turn = self.ask(dict(body, kind=kind, id=first['id'], basis=first['basis'], question=q))
                    self.assertEqual(turn['intent'], intent)
                    self.assertEqual(turn['basis'], first['basis'])
            event_body = dict(body, kind='incident', id=event['id'], question='有哪些外连？')
            record = self.ask(event_body)
            self.assertIn('出站', record['answer'])
            self.assertTrue(any(r['path'].startswith('case/') for r in record['refs']))
            self.reject(dict(event_body, question='192.0.2.99 的事件'), 'ask', 409)
            self.reject(dict(body, question='立即关闭工单'), 'ask', 400)
            self.reject(dict(body, question='换成 #' + '0' * 32), 'ask', 400)
            self.reject(dict(body, actor='other'), 'ask', 400)
            self.reject(dict(body, scope=LIVE), 'ask', 409)
            self.reject(dict(body, kind='bogus'), 'ask', 400)
            self.reject(dict(body, id=['bad']), 'ask', 400)
            self.reject(body, 'close', 404)
            self.reject(body, 'preview', 403)
        self.send.assert_not_called()

    def test_current_receipt_before_sync_and_real_retest_blockers(self):
        body = self.create()
        first = self.ask(body)
        self.assertIn('经办人是 local', first['answer'])
        self.assertIn('尚未收到', first['answer'])
        self.submit()
        with readonly():
            self.reject(dict(body, basis=first['basis']), 'ask', 409)
            current = self.ask(body)
            self.assertIn('尚无通过的独立复测', current['answer'])
            self.assertEqual(current['status'], '待复测')
            self.assertNotIn(PRIVATE, str(current))
            with self.app.storage.connect() as db:
                raw, = db.execute('SELECT doc FROM inc_repair_orders').fetchone()
                self.assertEqual(json.loads(raw)['state'], 'assigned')
        self.verify(result='affected')
        failed = self.ask(body)
        self.assertIn('仍报告受影响', failed['answer'])
        self.assertIn('退回重办', failed['next_step'])
        self.verify(version='1.3', reference='')
        result = self.ask(body)
        self.assertIn('版本无法精确匹配', result['answer'])
        self.assertIn('报告编号', result['answer'])
        self.assertEqual(result['refs'][-1]['ref'], 'R4')
        self.assertNotIn(PRIVATE, str(result))
        order = self.verify()
        self.assertIn('未发现阻断项', self.ask(body)['answer'])
        self.app.repairs.dispatch('close', dict(scope=self.scope, id=order['id'], rev=order['rev'], note='人工确认'))
        self.assertIn('已关闭', self.ask(body)['answer'])

    def test_returned_round_and_inbox_are_independently_resolved(self):
        body = self.create()
        job = dict(body, kind='desk', id=self.order['job'])
        inbox = self.ask(dict(scope=self.scope, kind='inbox'), 'list')['items'][0]
        todo = dict(body, kind='inbox', id=inbox['id'])
        self.assertIn('尚未收到', self.ask(todo)['answer'])
        self.submit()
        failed = self.verify(result='affected')
        self.assertIn('仍报告受影响', self.ask(todo)['answer'])
        old = self.ask(job)
        current = self.app.repairs.dispatch('return', dict(scope=self.scope, id=failed['id'], rev=failed['rev'],
                                           note='需要重办', assignee='local'))
        self.reject(dict(job, basis=old['basis']), 'ask', 409)
        historical = self.ask(job)
        self.assertIn('第 1 轮', historical['answer'])
        self.assertNotIn(current['job'], str(historical))
        self.assertNotIn('第 2 轮', historical['answer'])
        fresh = self.ask(todo)
        self.assertIn('第 2 轮', fresh['answer'])
        self.assertIn('尚未收到', fresh['answer'])
        self.assertNotIn('仍报告受影响', str(fresh))

    def test_stale_baseline_overrides_pass_and_cancel_is_terminal(self):
        body = self.create()
        self.submit()
        self.verify()
        self.seed('1.0')
        with readonly():
            result = self.ask(body)
            self.assertIn('原报告依据已变化', result['answer'])
            self.assertIn('撤销', result['next_step'])
            vuln = self.ask(dict(body, kind='vuln', id=self.row['id']))
            self.assertIn('原报告依据已变化', vuln['answer'])
            self.assertIn('repairs/detail/' + body['id'], str(vuln['refs']))
        order = self.app.repairs.dispatch('detail', dict(scope=self.scope, id=body['id']))
        self.app.repairs.dispatch('cancel', dict(scope=self.scope, id=body['id'], rev=order['rev'], note='撤回'))
        self.assertIn('已撤销', self.ask(body)['answer'])

    def test_team_owner_assignee_revocation_and_no_private_pivot(self):
        roster = self.root / 'roster'
        roster.write_text('alice\nbob\ncarol\n')
        team = Team(self.root / 'team', LIVE, roster=roster, review_admins=['alice'])
        self.addCleanup(team.stop)
        self.app, bob, carol = [team.workspace(name) for name in ('alice', 'bob', 'carol')]
        for app in (self.app, bob, carol):
            app.post('/api/mode', dict(mode='demo'))

        def grant(who, roles, profile='standard'):
            with team.identity.connect() as db:
                old = team.identity.member(db, who)
            team.identity.manage({'user': 'alice'}, 'member', dict(member=who, roles=roles, profile=profile,
                                 unit='test', revision=old['revision'], rev=old['rev']))

        grant('bob', ['analyst'])
        grant('carol', ['analyst'])
        body = self.create('bob')
        self.reject(body, 'ask', 404, bob)
        task = dict(body, kind='desk', id=self.order['job'])
        shared = self.ask(task, app=bob)
        self.assertIn('无法从协作任务判断', shared['answer'])
        self.assertNotIn(body['id'], str(shared))
        self.assertNotIn(self.row['id'], str(shared))
        self.reject(task, 'ask', 404, carol)
        self.assertIn('经办人是 bob', self.ask(body)['answer'])
        self.submit(bob)
        self.verify()
        before = self.ask(body)
        grant('bob', ['auditor'], 'read')
        self.reject(task, 'ask', 403, bob)
        self.reject(dict(body, basis=before['basis']), 'ask', 409)
        self.assertIn('不具备有效办理资格', self.ask(body)['answer'])
        self.assertIn('bob', self.ask(body)['owner'])
        self.send.assert_not_called()

    def test_exact_preview_selected_model_consent_and_replay(self):
        body = self.profile()
        preview = self.ask(body, 'preview')
        self.send.assert_not_called()
        for token in (PRIVATE, LIVE, body['id'], self.row['cve'], self.row['asset_id'], self.row['component'],
                      self.order['goal'], self.order['job'], self.order['assignee'], '192.0.2.'):
            self.assertNotIn(token, json.dumps(preview, ensure_ascii=False))
        self.assertEqual(preview['parameters'], dict(temperature=0, max_tokens=256))
        allowed = self.approve(body, preview)
        self.reject(dict(allowed, approval=dict(allowed['approval'], consent=1)), 'ai', 409)
        self.reject(dict(allowed, question=WHY), 'ai', 409)
        self.reject(dict(allowed, profile='default'), 'ai', 409)
        self.reject(dict(allowed, packet={}), 'ai', 400)
        choice = preview['packet']['options'][1]
        self.send.return_value = reply(choice)
        result = self.ask(allowed, 'ai')
        self.assertEqual(result['suggestion'], choice)
        self.assertTrue(result['references_valid'])
        self.reject(allowed, 'ai', 409)
        self.send.assert_called_once()
        url, payload, headers = self.send.call_args.args
        self.assertEqual(url, 'https://second.invalid/v1/chat/completions')
        self.assertEqual(headers, {})
        self.assertEqual(payload['model'], 'fixture')
        self.assertEqual(json.loads(payload['messages'][1]['content']), preview['packet'])
        self.assertEqual(payload['messages'][0]['content'], preview['instructions'])
        self.assertEqual(self.app.models.usage()[body['profile']]['ok'], 1)

    def test_every_kind_has_a_redacted_model_projection(self):
        body = self.profile()
        self.event()
        for kind in ('incident', 'repair', 'inbox', 'desk', 'vuln'):
            items = self.ask(dict(scope=self.scope, kind=kind), 'list')['items']
            request = dict(scope=self.scope, kind=kind, id=items[0]['id'], question=PRIVATE + '有哪些反证？')
            review = self.ask(request)
            request.update(profile='default', basis=review['basis'])
            preview = self.ask(request, 'preview')
            projection = json.dumps(preview['packet'], ensure_ascii=False)
            for token in [self.row['id'], self.order['id'], items[0]['id'], self.row['component'], self.row['cve'],
                          PRIVATE, '192.0.2.', LIVE, 'local', 'CHG-', 'http', '演练主机', '演练组件']:
                self.assertNotIn(token, projection)
            refs = {r['ref'] for r in review['refs']}
            self.assertEqual(refs, {r['ref'] for r in preview['packet']['evidence']})
            for option in preview['packet']['options']:
                self.assertTrue(option['refs'] and set(option['refs']) <= refs)
        self.send.assert_not_called()

    def test_revocation_before_send_and_model_revision_change(self):
        body = self.profile()
        preview = self.ask(body, 'preview')
        consent = self.approve(body, preview)
        self.app.models.save(dict(id=body['profile'], rev=preview['model_rev'], url=preview['endpoint'],
                                  model='fixture', name='新配置'))
        self.reject(consent, 'ai', 409)
        consent = self.approve(body, self.ask(body, 'preview'))
        reserve = self.app.models.reserve

        def race(*args):
            seq = reserve(*args)
            self.submit()
            return seq

        with patch.object(self.app.models, 'reserve', side_effect=race):
            self.reject(consent, 'ai', 409)
        self.send.assert_not_called()

    def test_forged_output_tools_and_connection_failures(self):
        body = self.profile()
        choice = self.ask(body, 'preview')['packet']['options'][0]
        tool = reply(choice)
        tool['choices'][0]['message']['tool_calls'] = [dict(name='close')]
        invalid = [tool, reply(dict(choice, refs=['R1'])), reply(dict(choice, refs=['R3', 'R2'])),
                   reply(dict(choice, refs=['fake'])), reply(dict(choice, code='guessed')), {},
                   AppError(PRIVATE, 502, retryable=True)]
        self.send.side_effect = invalid
        for _ in invalid:
            allowed = self.approve(body, self.ask(body, 'preview'))
            self.reject(allowed, 'ai', 502)
            self.reject(allowed, 'ai', 409)
        self.assertEqual(self.send.call_count, len(invalid))
        self.assertEqual(self.app.models.usage()[body['profile']]['failed'], len(invalid))

    def test_offline_stale_preview_and_revoked_during_send(self):
        body = self.profile()
        preview = self.ask(body, 'preview')
        allowed = self.approve(body, preview)
        self.app.post('/api/sources/offline', dict(offline=True))
        result = self.ask(self.create_question(body))
        self.assertIn('离线', result['notice'])
        self.assertFalse(result['profiles'])
        self.reject(allowed, 'ai', 403)
        self.app.post('/api/sources/offline', dict(offline=False))
        self.submit()
        self.reject(allowed, 'ai', 409)
        self.send.assert_not_called()
        body['basis'] = self.ask(self.create_question(body))['basis']
        preview = self.ask(body, 'preview')

        def change(*args, **kwargs):
            self.seed('1.0')
            return reply(preview['packet']['options'][0])

        self.send.side_effect = change
        self.reject(self.approve(body, preview), 'ai', 409)
        self.send.assert_called_once()
