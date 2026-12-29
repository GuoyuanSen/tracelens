"""Private synthetic ledgers only. All model requests are mocked."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tracelens.adviser import Adviser
from tracelens.demo import DEMO_SOURCE
from tracelens.exception_review import ExceptionReviewer, due_notices, metrics, summarize
from tracelens.models import Models
from tracelens.storage import Storage
from tracelens.tdp import AppError


NOW = 1800000000
DAY = 86400
SCOPE = 'https://reports.example.invalid'
URL = 'https://model.example.invalid/v1'
SECRET = 'mock-token'
PRIVATE = 'private-synthetic'
CVE = 'CVE-2099-1234'
VID = 'a' * 32


def finding(**fields):
    row = dict(id=VID, rev=1, confirmed=True, status='open', asset_id='asset-' + PRIVATE,
               cve=CVE, ip='192.0.2.10', component='library-' + PRIVATE, version='3.2.1',
               source=PRIVATE, evidence=PRIVATE, exposure='external', criticality='high',
               risk=dict(priority='P1', severity='critical', confidence='high', gaps=[], reasons=[PRIVATE]),
               intel=dict(cve=CVE, kev=True, epss=0.12, cvss=8.5, updated=NOW, links=[PRIVATE]))
    return dict(row, **fields)


def exception(**fields):
    ex = dict(id='b' * 32, vid=VID, rev=3, owner='user-' + PRIVATE, kind='accept',
              state='active', responsible=PRIVATE, reason=PRIVATE, controls=PRIVATE, reference=PRIVATE,
              priority='P1', created=NOW - 7200, decided=NOW - 3600, until=NOW + DAY,
              review_at=NOW + 3600, reviewers=[PRIVATE], history=[dict(note=PRIVATE)], notified=[])
    return dict(ex, **fields)


class AdviceTests(unittest.TestCase):
    def test_local_explanation_contains_no_user_text_or_decision(self):
        args = finding(), exception(until=NOW + 60 * DAY, renew_of='c' * 32), [exception(id='c' * 32)]
        original = deepcopy(args)
        with patch('tracelens.exception_review.request_json') as send:
            result = summarize(*args, NOW)
            send.assert_not_called()
        self.assertEqual(original, args)
        self.assertIn('不能代替审批', result['advice'])
        self.assertFalse(result['gaps'])
        text = str(result)
        for term in ('P1', '高风险', 'KEV', 'EPSS', '不能据此确认', '补偿措施', '30 天', '续期'):
            self.assertIn(term, text)
        for value in (PRIVATE, CVE, VID, '3.2.1', '192.0.2.10', 'approved', 'rejected'):
            self.assertNotIn(value, text)
        self.assertFalse({'decision', 'state', 'approval'} & result.keys())

    def test_materials_and_types(self):
        result = summarize({}, dict(kind='pause', controls='待补充', reason=' ', reference='-'), [], NOW)
        for term in ('责任人', '期限', '复核时间', '补偿措施', '理由', '依据', '优先级', '资产'):
            self.assertIn(term, str(result['gaps']))
        self.assertIn('恢复整改', str(result['recommendations']))
        for kind, term in [('extension', '原工单'), ('accept', '剩余风险'), ('false_positive', '误报反证')]:
            review = summarize(finding(), exception(kind=kind, controls='', reference=''), [], NOW)
            self.assertIn(term, str(review['recommendations']))
            self.assertEqual('补偿措施' in str(review['gaps']), kind != 'false_positive')
            self.assertIn('依据', str(review['gaps']))

    def test_deadlines_and_history_are_scoped_to_this_finding(self):
        ex = exception(created=NOW, until=NOW + 365 * DAY)
        previous = [ex, exception(id='c' * 32, vid='d' * 32), exception(id='e' * 32, owner='another')]
        result = summarize(finding(), ex, previous, NOW)
        self.assertFalse(result['gaps'])
        self.assertNotIn('已有例外', str(result))
        previous += [exception(id='d' * 32, state='expired'), exception(id='f' * 32, state='rejected')]
        result = summarize(finding(), ex, previous, NOW)
        self.assertIn('已有例外', str(result))
        self.assertIn('重复申请', str(result))
        self.assertIn('驳回', str(result))
        self.assertNotIn('多次', str(result))
        parent = exception(id='d' * 32, renew_of='c' * 32)
        next_ex = dict(ex, renew_of=parent['id'])
        renewed = summarize(finding(), next_ex, [parent, exception(id='c' * 32, state='superseded')], NOW)
        self.assertIn('多次申请续期', str(renewed))
        self.assertNotIn('驳回', str(renewed))
        for fields in (dict(until=NOW), dict(until=ex['until'] + 1), dict(review_at=NOW),
                       dict(review_at=True), dict(review_at=ex['until']), dict(until='9999999999')):
            with self.subTest(fields=fields):
                self.assertTrue(summarize(finding(), dict(ex, **fields), [], NOW)['gaps'])

    def test_only_matching_fresh_intelligence_and_original_priority(self):
        ex = exception(priority='P4')
        row = finding(risk=dict(priority='P4', severity='low'), status='accepted',
                      intel=dict(cve=CVE, kev=True, kev_updated=NOW - 31 * DAY,
                                 epss=0.8, epss_updated=NOW - 8 * DAY, updated=NOW))
        result = summarize(row, ex, [], NOW)
        self.assertNotIn('高风险', result['advice'])
        self.assertIn('过时', str(result['gaps']))
        self.assertIn('历史快照', str(result['reasons']))
        self.assertNotIn('EPSS', str(result))
        row.update(intel=dict(cve='CVE-2099-9999', kev=True, epss=1, updated=NOW))
        self.assertNotIn('KEV', str(summarize(row, ex, [], NOW)))
        self.assertIn('高风险', summarize(row, exception(), [], NOW)['advice'])
        row.update(intel=dict(cve=CVE, kev=False, updated=NOW))
        self.assertIn('未收录', str(summarize(row, ex, [], NOW)))


class NoticesTests(unittest.TestCase):
    def test_only_current_phase_and_never_backfill(self):
        ex = exception()
        before = deepcopy(ex)
        self.assertEqual(due_notices(ex, NOW), [])
        self.assertEqual(due_notices(ex, ex['review_at']), ['review'])
        self.assertEqual(due_notices(ex, ex['until']), ['expired'])
        self.assertEqual(ex, before)
        ex['notified'].append('review')
        self.assertEqual(due_notices(ex, ex['until'] - 1), [])
        ex['state'] = 'expired'
        self.assertEqual(due_notices(ex, ex['until']), ['expired'])
        ex['notified'].append('expired')
        self.assertEqual(due_notices(ex, ex['until'] + DAY), [])
        self.assertEqual(due_notices(exception(notified=['expired']), ex['review_at']), [])

    def test_no_review_of_pending_or_ended_exceptions(self):
        for state in ('pending', 'rejected', 'revoked', 'invalidated', 'superseded'):
            self.assertEqual(due_notices(exception(state=state, review_at=NOW), NOW), [])
            self.assertEqual(due_notices(exception(state=state, until=NOW), NOW), [])
        self.assertRaises(AppError, due_notices, exception(notified='review'), NOW)
        self.assertRaises(AppError, due_notices, exception(), True)


def closed(n, days=40, **values):
    order = dict(id='%032x' % n, vid=VID, state='closed', round=1, closed=NOW - days * DAY,
                 verification=dict(state='verified'), owner=PRIVATE, history=[])
    return dict(order, **values)


def event(order, state='confirmed', days=1, **values):
    row = dict(order_id=order['id'], vid=order['vid'], owner=order['owner'], closed=order['closed'],
               observed=order['closed'] + days * DAY, state=state)
    return dict(row, **values)


class MetricTests(unittest.TestCase):
    def test_empty_denominators(self):
        result = metrics([], [], [], NOW)
        for key in ('recurrence_rate', 'mean_recurrence_days', 'first_pass_rate', 'approval_hours', 'control_rate'):
            self.assertIsNone(result[key])
        for key in ('observing', 'unobserved', 'observed', 'accepted', 'expiring', 'extensions'):
            self.assertEqual(result[key], 0)

    def test_distinct_verified_orders_earliest_confirmation_and_reliable_observations(self):
        a, b, c, d, e = [closed(i) for i in range(5)]
        orders = [a, b, c, d, e, a, closed(6, days=1), closed(7)]
        events = [event(a, days=8), event(a, days=2), event(a, days=2), event(a, 'clear'),
                  event(b, days=30), event(c, 'dismissed'), event(d, 'suspected'), event(e, 'clear')]
        before = deepcopy((orders, events))
        result = metrics(iter(orders), reversed(events), [], NOW)
        self.assertEqual((orders, events), before)
        self.assertEqual(result['verified_closed'], 7)
        self.assertEqual((result['observed'], result['observing'], result['unobserved']), (5, 1, 1))
        self.assertEqual(result['confirmed'], 2)
        self.assertEqual(result['recurrence_rate'], 40)
        self.assertEqual(result['mean_recurrence_days'], 16)

    def test_exclude_missing_unreliable_late_future_or_mismatched_observations(self):
        recent, missed = closed(1, days=2), closed(2, days=30)
        orders = [recent, missed, closed(3, days=31), closed(4, state='assigned'),
                  closed(5, verification=None), closed(6, verification=dict(state='failed')),
                  closed(7, stale=True), closed(8, state='cancelled'), closed(9, days=-2)]
        events = [event(recent, state) for state in ('stale', 'inconclusive', 'historical')]
        events += [event(recent, **kwargs) for kwargs in [
            dict(vid='c' * 32), dict(owner='other'), dict(closed=NOW), dict(observed=0), dict(days=0),
            dict(days=-1), dict(observed=NOW + 1), dict(observed=True), dict(order_id='f' * 32)]]
        events += [event(orders[2], observed=NOW - DAY + 1)] + [event(o) for o in orders[3:]]
        result = metrics(orders, events, [], NOW)
        self.assertEqual((result['observed'], result['observing'], result['unobserved']), (0, 1, 2))
        self.assertIsNone(result['recurrence_rate'])
        self.assertIsNone(result['mean_recurrence_days'])
        result = metrics(orders, events + [event(missed, 'clear', days=30)], [], NOW)
        self.assertEqual(result['recurrence_rate'], 0)
        self.assertIsNone(result['mean_recurrence_days'])

    def test_first_pass_uses_verified_closures_and_first_attempt_in_round_one(self):
        attempts = [dict(action='verify', verification=dict(state=s)) for s in ('inconclusive', 'verified')]
        orders = [closed(1), closed(2, round=2), closed(3, history=attempts), closed(4, state='verified')]
        result = metrics(orders, [], [], NOW)
        self.assertEqual(result['first_pass_total'], 3)
        self.assertEqual(result['first_pass_rate'], 33.3)
        self.assertIsNone(result['recurrence_rate'])

    def test_control_coverage_granted_extensions_and_decision_hours(self):
        rows = [exception(review_at=NOW, notified=['review']), exception(kind='pause', controls='暂无'),
                exception(kind='false_positive', controls=''), exception(kind='extension'),
                exception(kind='extension', state='superseded', decided=NOW),
                exception(kind='extension', state='rejected', decided=NOW),
                exception(kind='extension', state='revoked', decided=0),
                exception(state='pending', decided=0), exception(state='expired', decided=0),
                exception(until=NOW, decided=NOW + 1), exception(state='rejected', decided=NOW - 9000)]
        result = metrics([], [], rows, NOW)
        self.assertEqual((result['accepted'], result['expiring'], result['active']), (1, 1, 4))
        self.assertEqual((result['extensions'], result['active_extensions']), (2, 1))
        self.assertEqual((result['controlled'], result['control_total'], result['control_rate']), (2, 3, 66.7))
        self.assertEqual((result['decisions'], result['approval_hours']), (6, 1.33))


def approval(data):
    return dict(ticket=data['ticket'], digest=data['digest'], consent=True)


def answer(data):
    option = data['packet']['options'][-1]
    return json.dumps(dict(focus=option['code'], refs=option['refs']))


def reply(content, **extra):
    return dict(choices=[dict(finish_reason='stop', message=dict(content=content, **extra))],
                usage=dict(prompt_tokens=3, completion_tokens=7))


class ModelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        storage = Storage(tmp.name, managed=dict(tdp_url=SCOPE, ai_url=URL, ai_model='fixture', ai_key=SECRET))
        storage.setting = lambda key, default: default
        self.row, self.ex = finding(), exception()
        self.ex['review'] = summarize(self.row, self.ex, [exception(id='c' * 32)], NOW)
        self.app = SimpleNamespace(storage=storage, watch=SimpleNamespace(allowed=Mock(return_value=True)),
                                   sources=SimpleNamespace(offline=Mock(return_value=False)),
                                   desk=SimpleNamespace(actor=self.ex['owner']),
                                   intel=SimpleNamespace(scope=Mock(return_value=SCOPE)))
        self.app.models = Models(self.app)
        self.app.adviser = Adviser(self.app)
        self.reviewer = ExceptionReviewer(self.app)
        self.b = dict(scope=SCOPE, id=self.ex['id'], rev=self.ex['rev'])
        clock = patch('tracelens.exception_review.time.time', return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        send = patch('tracelens.exception_review.request_json')
        self.send = send.start()
        self.addCleanup(send.stop)

    def preview(self):
        return self.reviewer.preview(SCOPE, self.row, self.ex, self.b)

    def review(self, data, **fields):
        body = dict(self.b, approval=approval(data))
        return self.reviewer.review(SCOPE, self.row, self.ex, dict(body, **fields))

    def test_exact_redacted_preview_and_local_selection_only(self):
        before = deepcopy((self.row, self.ex))
        data = self.preview()
        self.send.assert_not_called()
        self.assertTrue(data['masked'])
        self.assertEqual((data['model_id'], data['retries']), ('default', 0))
        refs = {e['ref'] for e in data['packet']['evidence']}
        for option in data['packet']['options']:
            self.assertTrue(option['refs'] and set(option['refs']) <= refs)
        for value in (SCOPE, SECRET, CVE, VID, self.ex['id'], PRIVATE, '192.0.2.10', '3.2.1', str(NOW)):
            self.assertNotIn(value, json.dumps(data, ensure_ascii=False))
        self.send.return_value = reply(answer(data))
        result = self.review(data)
        self.assertEqual(before, (self.row, self.ex))
        self.assertIn(data['packet']['options'][-1]['text'], result['recommendations'].pop(0))
        self.assertEqual(result, self.ex['review'])
        url, body, headers = self.send.call_args.args
        self.assertEqual((url, headers), (URL + '/chat/completions', {'Authorization': 'Bearer ' + SECRET}))
        self.assertEqual(body['messages'][0]['content'], data['instructions'])
        self.assertEqual(json.loads(body['messages'][1]['content']), data['packet'])
        self.assertNotIn(PRIVATE, str(body))
        self.assertRaises(AppError, self.review, data)
        self.assertEqual(self.send.call_count, 1)
        usage = self.app.models.usage()['default']
        self.assertEqual((usage['calls'], usage['ok'], usage['tokens']), (1, 1, 10))

    def test_consent_binds_private_changes_identity_scope_and_key(self):
        data = self.preview()
        for change in (dict(id='d' * 32), dict(rev=4), dict(scope=DEMO_SOURCE), dict(approval=None),
                       dict(approval=dict(approval(data), consent=1)), dict(profile='unknown')):
            self.assertRaises(AppError, self.review, data, **change)
        for record, change in [(self.row, dict(evidence='changed')), (self.row, dict(rev=2)),
                               (self.ex, dict(reason='changed')), (self.ex, dict(vid='c' * 32)),
                               (self.ex, dict(reviewers=['another'])), (self.ex, dict(owner='other'))]:
            with patch.dict(record, change):
                self.assertRaises(AppError, self.review, data)
        with patch.object(self.app.desk, 'actor', 'other'):
            self.assertRaises(AppError, self.review, data)
        self.app.intel.scope.return_value = 'https://other.example.invalid'
        self.assertRaises(AppError, self.review, data)
        self.app.intel.scope.return_value = SCOPE
        self.app.storage.managed['ai_key'] = 'rotated'
        self.assertRaises(AppError, self.review, data)
        self.send.assert_not_called()

    def test_disabled_demo_offline_invalid_and_expired_preview(self):
        self.assertRaises(AppError, self.reviewer.preview, DEMO_SOURCE, self.row, self.ex, self.b)
        for change in (dict(profile=[]), dict(profile='local'), dict(profile=''), dict(rev=3.0)):
            self.assertRaises(AppError, self.reviewer.preview, SCOPE, self.row, self.ex, dict(self.b, **change))
        with patch('tracelens.adviser.time.monotonic', return_value=100):
            data = self.preview()
        with patch('tracelens.adviser.time.monotonic', return_value=401):
            self.assertRaises(AppError, self.review, data)
        data = self.preview()
        self.app.sources.offline.return_value = True
        self.assertRaises(AppError, self.preview)
        self.assertRaises(AppError, self.review, data)
        self.app.sources.offline.return_value = False
        self.app.watch.allowed.return_value = False
        self.assertRaises(AppError, self.review, data)
        self.send.assert_not_called()

    def test_permission_revocation_stale_record_and_untrusted_cached_review(self):
        for fields in (dict(id=PRIVATE), dict(status='invalid'), dict(confirmed=1)):
            with patch.dict(self.row, fields):
                self.assertRaises(AppError, self.preview)
        self.ex['review'] = dict(advice=PRIVATE, history=dict(previous=PRIVATE, renewal=PRIVATE))
        self.row['risk'].update(priority=PRIVATE, severity=PRIVATE)
        self.app.desk.team = True
        self.app.vulns = Mock()
        data = self.preview()
        self.assertNotIn(PRIVATE, str(data))
        self.app.vulns.check.assert_called_with(SCOPE, 'investigate', 'model')
        self.app.vulns.check.side_effect = AppError('revoked', 403)
        self.assertRaises(AppError, self.review, data)
        self.send.assert_not_called()

    def test_concurrent_single_use_and_quota(self):
        profile = self.app.models.save(dict(url=URL, model='mock', name='mock', quota=1, max_tokens=5000,
                                            temperature=0.2, retries=1, token_field='max_completion_tokens'))
        self.b.update(profile=profile['id'], packet=dict(note=PRIVATE), endpoint='https://ignored.example.invalid')
        data = self.preview()
        self.assertEqual(data['parameters']['max_completion_tokens'], 256)
        self.assertEqual(data['parameters']['temperature'], 0.2)
        self.send.return_value = reply(answer(data))

        def run(_):
            try:
                self.review(data)
                return 200
            except AppError as error:
                return error.status

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sorted(pool.map(run, range(4))), [200, 409, 409, 409])
        with self.assertRaises(AppError) as limit:
            self.review(self.preview())
        self.assertEqual(limit.exception.status, 429)
        self.assertEqual(self.send.call_count, 1)
        self.assertEqual(self.send.call_args.args[0], URL + '/chat/completions')
        self.assertNotIn(PRIVATE, str(self.send.call_args))

    def test_no_model_decisions_free_text_tools_or_retries(self):
        valid = answer(self.preview())
        for response in (None, reply('approved'), reply('{"focus":"approve","refs":["request"]}'),
                         reply(valid, tool_calls=[dict(name=PRIVATE)]), reply('{"focus":"ignored",' + valid[1:]),
                         reply(json.dumps(dict(json.loads(valid), decision='approved'))),
                         reply(json.dumps(dict(json.loads(valid), refs=[PRIVATE]))),
                         AppError(SECRET, 502, retryable=True)):
            data = self.preview()
            self.send.side_effect = [response]
            with self.assertRaises(AppError) as failure:
                self.review(data)
            self.assertEqual(failure.exception.status, 502)
            self.assertNotIn(SECRET, str(failure.exception))
            self.assertRaises(AppError, self.review, data)
        self.assertEqual(self.send.call_count, 8)
        self.assertEqual(self.app.models.usage()['default']['failed'], 8)
