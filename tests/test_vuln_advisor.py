"""Synthetic reports and mocked Chat Completions. No platform connections."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tracelens.adviser import Adviser
from tracelens.demo import DEMO_SOURCE
from tracelens.models import Models
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.vuln_advisor import VulnAdvisor, local_review, markdown


SCOPE = 'https://reports.example.invalid'
URL = 'https://models.example.invalid/v1'
SECRET = 'synthetic-token-only'
CVE = 'CVE-2099-12345'
PRIVATE = 'private-fixture'
ROLES = ['analyst', 'risk', 'remediation', 'reviewer']


def sample():
    row = dict(id='b' * 32, rev=7, status='open', confirmed=True, cve=CVE, title=PRIVATE,
               component='library-' + PRIVATE, version='1.2.0', asset_id='asset-' + PRIVATE,
               ip='192.0.2.10', asset_name='device-' + PRIVATE, node='node-' + PRIVATE, owner=PRIVATE,
               criticality='high', exposure='external', severity='high', source='file-' + PRIVATE,
               advisory='https://advisories.example.invalid/' + PRIVATE, mitigation=PRIVATE,
               evidence=PRIVATE + '；修复版本：1.2.3', fixed_version='1.2.3')
    risk = dict(priority='P1', reasons=[PRIVATE], gaps=[], severity='high', confidence='medium')
    intel = dict(cve=CVE, kev=True, epss=0.3, links=[dict(label=PRIVATE, url=row['advisory'])])
    links = dict(asset=dict(stable=row['asset_id'], ip=row['ip'], key='k-' + PRIVATE, node=row['node']),
                 events=[dict(id='e-' + PRIVATE, title=PRIVATE, priority=1)], gaps=[])
    return row, risk, intel, links


class LocalReviewTests(unittest.TestCase):
    def test_local_contract_and_provenance(self):
        inputs = sample()
        before = deepcopy(inputs)
        with patch('tracelens.vuln_advisor.request_json') as remote:
            result = local_review(*inputs)
            remote.assert_not_called()
        self.assertEqual(inputs, before)
        self.assertEqual(set(result), {'summary', 'agents', 'plan', 'warnings'})
        self.assertEqual([a['role'] for a in result['agents']], ROLES)
        for agent in result['agents']:
            self.assertEqual(set(agent), {'role', 'conclusion', 'refs'})
            self.assertTrue(agent['conclusion'] and agent['refs'])
        plan = result['plan']
        self.assertEqual(set(plan), {'goal', 'action', 'mitigation', 'impact', 'preparation',
                                     'rollback', 'verification', 'references'})
        self.assertIn('1.2.3', plan['action'])
        self.assertIn('关键业务', plan['impact'])
        self.assertIn('外部', plan['mitigation'])
        refs = ' '.join(plan['references'])
        self.assertIn(inputs[0]['id'], refs)
        self.assertIn('修订 7', refs)
        for field in ('source', 'evidence', 'fixed_version', 'advisory', 'mitigation'):
            self.assertIn(field, refs)
        self.assertNotIn(PRIVATE, str(result))
        self.assertIn('P1', result['summary'])
        self.assertIn('EPSS', result['agents'][1]['conclusion'])
        self.assertIn('不能据此认定', str(result['warnings']))
        self.assertIn('不能证明', str(result['warnings']))

    def test_never_infer_a_fix_or_follow_imported_text(self):
        row, risk, intel, links = sample()
        for change in [dict(confirmed=False), dict(source=''), dict(version=''), dict(component=''),
                       dict(asset_id=''), dict(asset_id=row['ip']), dict(status='pending'),
                       dict(evidence=''), dict(evidence='1.2.3'),
                       dict(evidence='修复版本：1.2.30'), dict(evidence='fixed_version=1.2.3\nfixed_version=2.3.4'),
                       dict(fixed_version=''), dict(version='1.2.3'), dict(fixed_version='1.2.3 | ' + PRIVATE),
                       dict(fixed_version=PRIVATE, evidence='修复版本：' + PRIVATE)]:
            with self.subTest(change=change):
                result = local_review(dict(row, **change), risk, intel, links)
                self.assertNotIn('1.2.3', str(result))
                self.assertNotIn(PRIVATE, str(result))
        result = local_review(row, dict(risk, priority='pending'), intel, links)
        self.assertIn('暂缓', result['plan']['goal'])
        self.assertNotIn('1.2.3', str(result))
        self.assertNotIn('advisory', str(local_review(dict(row, advisory='http://example.invalid'), risk, {}, {})))

    def test_minimum_record_and_closed_decisions(self):
        row, risk, intel, links = sample()
        minimal = dict(id=row['id'], rev=1, confirmed=False, status='pending')
        result = local_review(minimal, {}, {}, {})
        self.assertIn('受影响确认', result['plan']['action'])
        self.assertIn('稳定资产标识', result['plan']['action'])
        self.assertNotIn('KEV', str(result))
        for state, term in [('resolved', '验收'), ('accepted', '复审'), ('false_positive', '反证')]:
            with self.subTest(state=state):
                result = local_review(dict(row, status=state), risk, intel, links)
                self.assertIn(term, result['plan']['verification'])
                self.assertNotIn('1.2.3', str(result))
                self.assertNotIn('分批变更', str(result))

    def test_intelligence_requires_same_public_id_and_events_need_identity(self):
        row, risk, intel, links = sample()
        for cve in ('', 'CVE-2099-9999', PRIVATE):
            self.assertNotIn('KEV', str(local_review(row, risk, dict(intel, cve=cve), {})))
        for kev, term in [(False, '未收录'), (None, '收录情况未知')]:
            result = local_review(row, risk, dict(intel, kev=kev), {})
            self.assertIn(term, str(result))
            self.assertNotIn('记录了已知利用', str(result))
        for change in [dict(asset=None), dict(asset={'ip': row['ip']}), dict(gaps=[PRIVATE])]:
            result = local_review(row, risk, {}, dict(links, **change))
            self.assertIn('不能仅凭 IP', str(result))
            self.assertNotIn('已关联的本地事件', str(result))

    def test_conflicting_asset_keeps_both_local_and_flat_export_pending(self):
        row, risk, intel, links = sample()
        for change in [dict(stable='other'), dict(node='other')]:
            asset = dict(links['asset'], **change)
            result = local_review(row, risk, intel, dict(links, asset=asset))
            self.assertNotIn(row['fixed_version'], str(result))
            for output in [str(result), markdown(row, risk, result)]:
                self.assertIn('暂缓变更', output)
                self.assertIn('冲突', output)
                self.assertNotIn('分批变更', output)

    def test_markdown_uses_typed_fields_only(self):
        row, risk, intel, links = sample()
        review = local_review(row, risk, intel, links)
        report = markdown(row, risk, review)
        self.assertIn(CVE, report)
        self.assertIn('P1', report)
        self.assertIn('KEV', report)
        self.assertIn('回退', report)
        self.assertIn('独立审查', report)
        for key in ('summary', 'agents', 'plan'):
            review[key] = PRIVATE
        review['warnings'].append(PRIVATE)
        forged = dict(row, cve=CVE + '\n' + PRIVATE, status=PRIVATE, criticality=PRIVATE, exposure=PRIVATE,
                      intel=intel, links=links)
        unsafe = dict(risk, priority=PRIVATE, confidence=PRIVATE, severity=PRIVATE, gaps=[PRIVATE])
        alternate = markdown(forged, unsafe, review)
        self.assertNotIn(CVE, alternate)
        self.assertNotIn('KEV', alternate)
        forged_model = local_review(row, risk, intel, links)
        forged_model['agents'][1]['conclusion'] += '模型建议优先' + PRIVATE
        forged_model['warnings'].append('模型只选择了复核重点，结论和整改建议仍需人工审查。')
        self.assertNotIn(PRIVATE, markdown(row, risk, forged_model))
        for value in (PRIVATE, row['ip'], row['version'], row['fixed_version'], row['id'], 'https://'):
            self.assertNotIn(value, report + alternate)


def approval(data):
    return dict(ticket=data['ticket'], digest=data['digest'], consent=True)


def reply(text, finish='stop'):
    return dict(choices=[dict(finish_reason=finish, message=dict(content=text))],
                usage=dict(prompt_tokens=4, completion_tokens=7))


def answer(preview):
    pick = preview['packet']['options'][-1]
    return json.dumps(dict(focus=pick['code'], refs=pick['refs']))


class ModelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = Storage(tmp.name, managed=dict(tdp_url=SCOPE, ai_url=URL, ai_model='fixture', ai_key=SECRET))
        store.setting = lambda key, default: default
        self.app = SimpleNamespace(storage=store, watch=SimpleNamespace(allowed=Mock(return_value=True)),
                                   sources=SimpleNamespace(offline=Mock(return_value=False)),
                                   desk=SimpleNamespace(actor='account-' + PRIVATE),
                                   intel=SimpleNamespace(scope=Mock(return_value=SCOPE)))
        self.app.models = Models(self.app)
        self.app.adviser = Adviser(self.app)
        self.advisor = VulnAdvisor(self.app)
        self.inputs = sample()
        self.b = dict(role='analyst', basis='digest-' + PRIVATE)
        mock = patch('tracelens.vuln_advisor.request_json')
        self.send = mock.start()
        self.addCleanup(mock.stop)

    def preview(self):
        return self.advisor.preview(SCOPE, *self.inputs, self.b)

    def review(self, data, **changes):
        return self.advisor.review(SCOPE, *self.inputs, dict(self.b, approval=approval(data), **changes))

    def test_each_role_sends_exact_preview_once_and_only_adds_the_selected_focus(self):
        before = deepcopy(self.inputs)
        local = local_review(*self.inputs)
        for index, role in enumerate(ROLES):
            self.b['role'] = role
            data = self.preview()
            self.assertEqual(self.send.call_count, index)
            self.assertEqual(data['role'], role)
            self.assertEqual(data['model_id'], 'default')
            refs = {e['ref'] for e in data['packet']['evidence']}
            for option in data['packet']['options']:
                self.assertTrue(option['refs'] and set(option['refs']) <= refs)
            for value in (PRIVATE, CVE, SECRET, SCOPE, self.inputs[0]['id'], '192.0.2.10', '1.2.0', '1.2.3'):
                self.assertNotIn(value, json.dumps(data, ensure_ascii=False))
            self.send.return_value = reply(answer(data))
            review = self.review(data)
            self.assertEqual(set(review), set(local))
            self.assertEqual(review['plan'], local['plan'])
            self.assertEqual(review['summary'], local['summary'])
            exported = markdown(self.inputs[0], self.inputs[1], review)
            self.assertIn(data['packet']['options'][-1]['text'], exported)
            self.assertNotIn(PRIVATE, exported)
            self.assertNotIn(self.inputs[0]['id'], exported)
            for actual, expected in zip(review['agents'], local['agents']):
                if actual['role'] == role:
                    self.assertIn(data['packet']['options'][-1]['text'], actual['conclusion'])
                else:
                    self.assertEqual(actual, expected)
            url, body, headers = self.send.call_args.args
            self.assertEqual(url, data['endpoint'] + '/chat/completions')
            self.assertEqual(headers, {'Authorization': 'Bearer ' + SECRET})
            self.assertEqual(body['model'], data['model'])
            self.assertEqual(body['messages'][0]['content'], data['instructions'])
            self.assertEqual(json.loads(body['messages'][1]['content']), data['packet'])
            self.assertNotIn(PRIVATE, str(body))
            self.assertRaises(AppError, self.review, data)
            self.assertEqual(self.send.call_count, index + 1)
        self.assertEqual(before, self.inputs)
        usage = self.app.models.usage()['default']
        self.assertEqual((usage['calls'], usage['ok'], usage['tokens']), (4, 4, 44))

    def test_consent_binds_scope_actor_all_inputs_and_config(self):
        preview = self.preview()
        allow = approval(preview)
        for value in [None, {}, dict(allow, consent=1), dict(allow, consent=False), dict(allow, digest='invalid'),
                      dict(allow, ticket='invalid')]:
            with self.assertRaises(AppError):
                self.advisor.review(SCOPE, *self.inputs, dict(self.b, approval=value))
        self.assertRaises(AppError, self.review, preview, role='reviewer')
        self.assertRaises(AppError, self.review, preview, basis='updated')
        for index, field, replacement in [(0, 'rev', 8), (0, 'id', 'f' * 32), (0, 'evidence', 'changed'),
                                          (1, 'priority', 'P2'), (2, 'kev', False), (3, 'events', [])]:
            with patch.dict(self.inputs[index], {field: replacement}):
                self.assertRaises(AppError, self.review, preview)
        with patch.object(self.app.desk, 'actor', 'other'):
            self.assertRaises(AppError, self.review, preview)
        other = 'https://other.example.invalid'
        self.app.intel.scope.return_value = other
        self.assertRaises(AppError, self.review, preview)
        self.assertRaises(AppError, self.advisor.review, other, *self.inputs, dict(self.b, approval=allow))
        self.app.intel.scope.return_value = SCOPE
        self.app.storage.managed['ai_key'] = 'rotated-fixture'
        self.assertRaises(AppError, self.review, preview)
        self.send.assert_not_called()
        self.assertEqual(self.app.models.usage()['default']['calls'], 0)

    def test_expired_and_concurrent_approvals(self):
        with patch('tracelens.adviser.time.monotonic', return_value=1000):
            expired = self.preview()
        with patch('tracelens.adviser.time.monotonic', return_value=1301):
            self.assertRaises(AppError, self.review, expired)
        self.send.assert_not_called()
        data = self.preview()
        self.send.return_value = reply(answer(data))

        def run(_):
            try:
                self.review(data)
                return 200
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sorted(pool.map(run, range(4))), [200, 409, 409, 409])
        self.assertEqual(self.send.call_count, 1)

    def test_missing_record_or_stale_request_cannot_authorize(self):
        row, risk, intel, links = self.inputs
        for invalid in [{}, dict(row, rev=0), dict(row, id=PRIVATE), dict(row, status=PRIVATE),
                        dict(row, confirmed=1)]:
            self.assertRaises(AppError, self.advisor.preview, SCOPE, invalid, risk, intel, links, self.b)
        data = self.preview()
        for change in [dict(id='f' * 32), dict(rev=8), dict(scope=DEMO_SOURCE)]:
            self.assertRaises(AppError, self.review, data, **change)
        self.send.assert_not_called()

    def test_demo_offline_disabled_and_invalid_selections(self):
        preview = self.preview()
        for bad in [dict(role=[]), dict(role='other'), dict(profile={}), dict(profile='local'),
                    dict(profile='unknown'), dict(profile='')]:
            self.assertRaises(AppError, self.advisor.preview, SCOPE, *self.inputs, dict(self.b, **bad))
        self.assertRaises(AppError, self.advisor.preview, DEMO_SOURCE, *self.inputs, self.b)
        self.app.sources.offline.return_value = True
        self.assertRaises(AppError, self.preview)
        self.assertRaises(AppError, self.review, preview)
        self.app.sources.offline.return_value = False
        self.app.watch.allowed.return_value = False
        self.assertRaises(AppError, self.review, preview)
        self.app.watch.allowed.return_value = True
        self.app.storage.managed['mode'] = 'demo'
        self.assertRaises(AppError, self.review, preview)
        self.send.assert_not_called()

    def test_model_selection_revision_and_budget(self):
        settings = dict(url=URL, model='specialist', name='synthetic', quota=1, retries=1, temperature=.1,
                        max_tokens=120, token_field='max_completion_tokens', timeout=10)
        profile = self.app.models.save(settings)
        self.assertRaises(AppError, self.review, self.preview(), profile=profile['id'])
        self.b.update(profile=profile['id'], endpoint='https://ignored.invalid', packet={'input': PRIVATE})
        stale = self.preview()
        self.app.models.save(dict(settings, **profile))
        self.assertRaises(AppError, self.review, stale)
        data = self.preview()
        self.assertEqual(data['retries'], 0)
        self.send.return_value = reply(answer(data))
        self.review(data)
        url, body, headers = self.send.call_args.args
        self.assertEqual(url, URL + '/chat/completions')
        self.assertEqual(headers, {})
        self.assertEqual(body['model'], 'specialist')
        self.assertEqual(body['max_completion_tokens'], 120)
        self.assertAlmostEqual(body['temperature'], .1)
        self.assertNotIn(PRIVATE, str(body))
        self.assertEqual(self.send.call_args.kwargs['timeout'], 10)
        with self.assertRaises(AppError) as limit:
            self.review(self.preview())
        self.assertEqual(limit.exception.status, 429)
        self.assertEqual(self.send.call_count, 1)
        self.assertEqual(self.app.models.usage()['default']['calls'], 0)

    def test_invalid_output_cannot_add_facts_or_escape_its_role(self):
        valid = answer(self.preview())
        selected = json.loads(valid)
        forged = json.dumps(dict(selected, instructions=PRIVATE, version='9.9.9', url=URL))
        tool = reply(valid)
        tool['choices'][0]['message']['tool_calls'] = [dict(name=PRIVATE)]
        responses = [None, {}, tool, reply('not-json'), reply('[]'), reply(' ' * 1025), reply(valid, 'length'),
                     reply(forged), reply(json.dumps(dict(selected, refs=['made-up']))),
                     reply(json.dumps(dict(selected, focus='rollback'))),
                     reply('{"focus":"ignored",' + valid[1:]),
                     reply(json.dumps(dict(selected, refs=[])))]
        for response in responses:
            data = self.preview()
            self.send.return_value = response
            with self.assertRaises(AppError) as error:
                self.review(data)
            self.assertEqual(error.exception.status, 502)
            self.assertNotIn(PRIVATE, str(error.exception))
            self.assertRaises(AppError, self.review, data)
        usage = self.app.models.usage()['default']
        self.assertEqual(usage['failed'], len(responses))
        self.assertEqual(usage['calls'], len(responses))
        self.assertEqual(self.send.call_count, len(responses))

    def test_transport_error_is_masked_counted_and_never_retried(self):
        profile = self.app.models.save(dict(url=URL, model='mock', name='mock', retries=1, max_tokens=5000))
        self.b['profile'] = profile['id']
        data = self.preview()
        self.assertEqual(data['parameters']['max_tokens'], 256)
        self.send.side_effect = AppError(SECRET, 502, retryable=True)
        with self.assertRaises(AppError) as error:
            self.review(data)
        self.assertNotIn(SECRET, str(error.exception))
        self.assertRaises(AppError, self.review, data)
        self.assertEqual(self.send.call_count, 1)
        self.assertEqual(self.app.models.usage()[profile['id']]['failed'], 1)
