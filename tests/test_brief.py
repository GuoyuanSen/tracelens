"""Read-only evidence, attribution and consent using disposable synthetic workspaces."""
import json
from unittest.mock import patch

from test_context_ai import AssistantFixture, PRIVATE, readonly, reply
from test_outcomes import attribute


class Brief(AssistantFixture):
    def setUp(self):
        super().setUp()
        self.clock = self.guard(patch('time.time', return_value=self.now))

    def observe(self, **changes):
        self.clock.return_value += 30
        source = dict(asset_id=self.row['asset_id'], component=self.row['component'], cve=self.row['cve'],
                      ip=self.row['ip'], node=self.row['node'], version='1.1', confirmed=True, severity='high',
                      source=self.row['source'], evidence=PRIVATE, last_seen=self.clock.return_value - 1)
        store = self.app.vulns.store
        report = dict(kind='report', content=json.dumps([{**source, **changes}]))
        plan = store.preview(self.scope, report)
        self.assertFalse(plan['errors'])
        store.commit(self.scope, dict(report, digest=plan['digest'], confirm=True))
        return self.app.recurrences.dashboard(self.scope)[0]

    def close_order(self):
        self.submit()
        order = self.verify()
        self.assertEqual(order['state'], 'verified')
        self.app.repairs.dispatch('close', dict(scope=self.scope, id=order['id'], rev=order['rev'], note=PRIVATE))

    def cited(self, review):
        refs = {r['ref'] for r in review['refs']}
        self.assertEqual(len(refs), len(review['refs']))
        self.assertNotIn(PRIVATE, str(review))
        data = review['brief']
        for claim in [data[k] for k in ('stage', 'risk', 'evidence', 'human', 'clue', 'draft')] + (
                data['comparison'] + data['followup']):
            self.assertTrue(claim['refs'] and set(claim['refs']) <= refs)
        return data

    def test_local_missing_conflicting_affected_and_pass_with_distinct_axes(self):
        body = dict(self.create(), question='逐字段对照复测差异')
        with readonly():
            missing = self.cited(self.ask(body))
            self.assertTrue(missing['abstained'])
            self.assertIn('补证', missing['draft']['title'])
            self.assertIn('回执', missing['draft']['text'])
        self.submit()
        with readonly():
            pending = self.cited(self.ask(body))
            self.assertIn('独立复测', pending['draft']['text'])
            self.assertIn('待复测', pending['stage']['text'])
        self.verify(asset_id='wrong-asset', reference='', observed_at=self.now - 70)
        with readonly():
            review = self.ask(body)
            self.assertEqual(review['intent'], 'compare')
            data = self.cited(review)
            self.assertTrue(data['abstained'])
            checks = {r['field']: r for r in data['comparison']}
            self.assertEqual(checks['asset_id']['status'], '冲突')
            self.assertEqual(checks['reference']['status'], '缺项')
            self.assertIn('复测须晚于处置', data['draft']['text'])
            self.assertIn('报告编号', data['draft']['text'])
            self.assertIn('无法判断', data['risk']['text'])
        self.verify(result='affected', version='1.1')
        failed = self.cited(self.ask(body))
        self.assertIn('仍显示受影响', failed['risk']['text'])
        self.assertIn('可追溯', failed['evidence']['text'])
        self.assertNotIn('风险已消除', str(failed))
        self.verify(ip=self.row['ip'], node=self.row['node'])
        with readonly():
            for kind, key in [('repair', body['id']), ('desk', self.order['job']), ('vuln', self.row['id']),
                              ('inbox', self.ask(dict(scope=self.scope, kind='inbox'), 'list')['items'][0]['id'])]:
                answer = self.ask(dict(body, kind=kind, id=key, question='起草复核意见'))
                self.assertEqual(answer['intent'], 'draft')
                data = self.cited(answer)
                self.assertFalse(data['abstained'])
                self.assertIn('人工复核', data['risk']['text'])
                self.assertIn('尚未登记', data['human']['text'])
                checks = {r['field']: r for r in data['comparison']}
                self.assertEqual((checks['version']['before'], checks['version']['after']), ('1.1', '1.2'))
                self.assertEqual(checks['fixed_version']['status'], '匹配')
            self.assertIn('无法判断是否复发', self.ask(dict(body, question='复发原因？'))['answer'])
        self.send.assert_not_called()

    def test_retroactive_receipt_before_current_task_blocks_even_a_passing_retest(self):
        body = self.create()
        self.app.desk.dispatch('act', dict(scope=self.scope, id=self.order['job'], revision=1, action='submit',
                                          performed=self.order['created'] - 1, note=PRIVATE))
        self.assertEqual(self.verify()['state'], 'verified')
        with readonly():
            answer = self.ask(body)
            data = self.cited(answer)
            self.assertTrue(data['abstained'])
            for text in (answer['answer'], data['draft']['text']):
                self.assertIn('早于本轮任务创建', text)
                self.assertNotIn('未发现阻断项', text)
                self.assertNotIn('填写关闭说明', text)
            self.assertIn('时间顺序', answer['next_step'])
            self.assertIn('时间冲突', data['evidence']['text'])
            self.assertEqual(next(r for r in data['comparison'] if r['field'] == 'created')['status'], '冲突')
            self.assertIn('复测已通过', data['stage']['text'])

    def test_latest_observation_is_not_a_human_decision_or_root_cause(self):
        body = self.create()
        self.close_order()
        before = self.ask(body)
        item = self.observe()
        request = dict(body, kind='recurrence', id=item['id'], question='复发原因线索')
        with readonly():
            self.reject(dict(body, basis=before['basis']), 'ask', 409)
            selected = self.ask(dict(kind='recurrence', scope=self.scope, q=self.row['component']), 'list')
            self.assertEqual(selected['items'][0]['id'], item['id'])
            todo = next(i for i in self.app.tasks()['items'] if i['kind'] == 'recurrence')
            for kind, key in [('repair', body['id']), ('vuln', self.row['id']), ('recurrence', item['id']),
                              ('inbox', todo['id'])]:
                answer = self.ask(dict(request, kind=kind, id=key))
                self.assertEqual(answer['intent'], 'cause')
                data = self.cited(answer)
                self.assertIn('疑似复发', data['risk']['text'])
                self.assertIn('等待人工', data['human']['text'])
                self.assertIn('旧镜像', data['clue']['text'])
                self.assertIn('无法确定根因', data['draft']['text'])
                self.assertEqual(data['observation'], 'suspected')
                self.assertIn('F1', data['draft']['refs'])
                self.assertEqual(next(r for r in data['followup'] if r['field'] == 'version')['before'], '1.2')
        pending = self.ask(request)
        self.app.recurrences.decide(self.scope, dict(id=item['id'], rev=item['rev'], decision='confirm', note=PRIVATE))
        self.reject(dict(request, basis=pending['basis']), 'ask', 409)
        confirmed = self.ask(request)
        self.assertIn('已确认复发', self.cited(confirmed)['human']['text'])
        self.assertNotIn('人工归因登记', str(confirmed))
        board = self.app.outcomes.dashboard()
        self.app.outcomes.dispatch('attribute', attribute(board, item['id'], reference=PRIVATE))
        self.reject(dict(request, basis=confirmed['basis']), 'ask', 409)
        with readonly():
            result = self.cited(self.ask(request))
            self.assertIn('人工归因登记为「版本回退」', result['human']['text'])
            self.assertIn('F3', result['human']['refs'])
            self.assertNotIn('人工归因登记', result['clue']['text'])
        self.send.assert_not_called()

    def test_historical_conflict_clear_and_superseded_records_abstain_when_needed(self):
        body = self.create()
        self.close_order()

        def review(item):
            return self.cited(self.ask(dict(body, kind='recurrence', id=item['id'], question='复发原因')))

        old = self.observe(last_seen=self.now - 1)
        self.assertEqual(review(old)['observation'], 'historical')
        self.assertTrue(review(old)['abstained'])
        conflict = self.observe(source='异源')
        self.assertTrue(review(conflict)['abstained'])
        self.assertNotIn('回退', review(conflict)['clue']['text'])
        prior = self.observe(version='1.2')
        self.assertIn('实例覆盖', review(prior)['clue']['text'])
        new = self.observe(version='1.3')
        self.assertIn('发布记录', review(new)['clue']['text'])
        self.assertEqual(review(prior)['observation'], 'stale')
        self.app.recurrences.decide(self.scope, dict(id=new['id'], rev=new['rev'], decision='dismiss', note=PRIVATE))
        self.assertEqual(review(new)['observation'], 'dismissed')
        clear = self.observe(version='1.2', confirmed=False, evidence=json.dumps(dict(result='clear', reference='S-2')))
        self.assertEqual(review(clear)['observation'], 'clear')
        self.assertIn('仅本次', review(clear)['risk']['text'])

    def test_demo_archive_has_no_fabricated_shared_task(self):
        fixture = self.app.governance.dispatch('demo', dict(scope=self.scope, confirm=True))
        with readonly():
            result = self.ask(dict(scope=self.scope, kind='repair', id=fixture['id'], question='复发'))
            self.assertEqual(self.cited(result)['observation'], 'suspected')
            self.assertFalse(any(r['path'].startswith('desk/') for r in result['refs']))
            self.assertFalse(result['profiles'])

    def test_tampered_closure_and_wrong_owner_fail_closed(self):
        body = self.create()
        self.close_order()
        item = self.observe()
        request = dict(body, kind='recurrence', id=item['id'])
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_recurrences SET doc=?', (json.dumps(dict(item, owner='other')),))
        self.reject(request, 'ask', 404)
        self.reject(body, 'ask', 409)
        self.assertFalse(self.ask(dict(scope=self.scope, kind='recurrence'), 'list')['items'])
        with self.app.storage.connect() as db:
            db.execute('UPDATE inc_recurrences SET doc=?', (json.dumps(item),))
            order = json.loads(db.execute('SELECT doc FROM inc_repair_orders').fetchone()[0])
            order['verification']['evidence']['version'] = '0.9'
            db.execute('UPDATE inc_repair_orders SET doc=?', (json.dumps(order),))
        self.reject(request, 'ask', 409)
        self.reject(body, 'ask', 409)
        self.reject(dict(request, evidence={}), 'ask', 400)
        self.reject(dict(request, draft='confirmed'), 'ask', 400)

    def test_model_abort_truncation_changing_observation_and_citation_contract(self):
        original = self.profile()
        self.close_order()
        item = self.observe()
        local = dict(self.create_question(original), kind='recurrence', id=item['id'], question=PRIVATE+'复发线索')
        result = self.ask(local)
        body = dict(local, basis=result['basis'], profile=original['profile'])
        preview = self.ask(body, 'preview')
        for value in [PRIVATE, self.order['id'], self.row['component'], self.row['cve'], self.row['asset_id'],
                      self.row['source'], self.row['ip'], self.row['node'], item['id'], '1.1', '1.2', 'local']:
            self.assertNotIn(value, json.dumps(preview['packet'], ensure_ascii=False))
        self.send.assert_not_called()
        focus = next(o for o in preview['packet']['options'] if o['code'] == 'follow')
        self.assertIn('F1', focus['refs'])
        self.reject(body, 'ai', 409)
        self.send.assert_not_called()
        truncated = reply(focus)
        truncated['choices'][0]['finish_reason'] = 'length'
        for fake in (ConnectionAbortedError(PRIVATE), truncated, reply(dict(focus, refs=[]))):
            self.send.side_effect = [fake]
            approved = self.approve(body, self.ask(body, 'preview'))
            self.reject(approved, 'ai', 502)
            self.reject(approved, 'ai', 409)
            self.assertEqual(self.ask(local)['brief'], result['brief'])
        self.send.side_effect = [reply(focus)]
        selected = self.ask(self.approve(body, preview), 'ai')
        self.assertEqual(selected['suggestion'], focus)

        def changed(*args, **kwargs):
            self.observe(version='1.3')
            return reply(focus)

        self.send.side_effect = changed
        self.reject(self.approve(body, self.ask(body, 'preview')), 'ai', 409)
        self.reject(body, 'preview', 409)
        self.assertEqual(self.send.call_count, 5)

    def test_changed_report_even_when_model_terminates_drops_the_local_basis(self):
        original = self.profile()
        self.submit()
        self.verify()
        question = dict(self.create_question(original), question='起草复核意见')
        checked = self.ask(question)
        request = dict(question, basis=checked['basis'], profile=original['profile'])
        approved = self.approve(request, self.ask(request, 'preview'))

        def interrupted(*args, **kwargs):
            self.seed('1.0')
            raise ConnectionAbortedError(PRIVATE)

        self.send.side_effect = interrupted
        self.reject(approved, 'ai', 409)
        self.send.assert_called_once()
        self.reject(dict(question, basis=checked['basis']), 'ask', 409)
        fresh = self.cited(self.ask(question))
        self.assertTrue(fresh['abstained'])
        self.assertIn('原报告依据已变化', fresh['draft']['text'])
        self.assertNotIn('填写关闭说明', fresh['draft']['text'])

    def test_no_private_context_no_draft_and_no_made_up_comparison(self):
        event = self.event()
        finding = self.seed()
        with readonly():
            for kind, key in [('incident', event['id']), ('vuln', finding['id'])]:
                for question in ('对照复测差异', '起草补证请求', '复发原因是什么'):
                    result = self.ask(dict(scope=self.scope, kind=kind, id=key, question=question))
                    self.assertIsNone(result['brief'])
                    self.assertIn('无法比较', result['answer'])
            self.reject(dict(scope=self.scope, kind='recurrence', id=finding['id'], question='复发'), 'ask', 404)
        self.send.assert_not_called()
