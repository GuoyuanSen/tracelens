"""Only in-memory synthetic inventory and the two documented examples."""
import json
from pathlib import Path
import re
import unittest
from unittest.mock import patch

from tracelens import cloud_import
from tracelens.cloud_import import demo, parse
from tracelens.tdp import AppError


NOW = 1_700_000_000
CLOUD = dict(kind='cloud', provider='example', account='0012', region='east-1',
             resource_id='asset-1', observed=NOW)
CONTAINER = dict(CLOUD, kind='container', cluster='lab', namespace='api')
HEADER = 'kind,provider,account,region,resource_id,observed'
LINE = 'cloud,example,0012,east-1,asset-1,1700000000'


def rows(*records):
    return parse(json.dumps(records))


class CloudImportTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.getaddrinfo', 'socket.socket'):
            guard = patch(target, side_effect=AssertionError('unexpected network access'))
            guard.start()
            self.addCleanup(guard.stop)

    def test_documented_examples_are_equivalent(self):
        doc = Path(__file__).resolve().parents[1] / 'docs' / 'cloud-import.md'
        examples = dict(re.findall(r'```(csv|json)\n(.*?)\n```', doc.read_text(encoding='utf-8'), re.S))
        cloud, job = result = parse(examples['json'])
        self.assertEqual(parse(examples['csv']), result)
        self.assertEqual([r['kind'] for r in result], ['cloud', 'container'])
        self.assertEqual((cloud['account'], cloud['name']), ('0012', '合成存储, 甲'))
        self.assertIs(cloud['public'], True)
        self.assertIs(cloud['encrypted'], False)
        self.assertIs(job['encrypted'], None)
        self.assertEqual((job['cluster'], job['namespace'], job['owner']), ('lab-01', 'orders', ''))

    def test_minimal_snapshot_and_bom(self):
        record, = rows(CLOUD)
        self.assertRegex(record['id'], r'^[a-f0-9]{32}$')
        self.assertRegex(record['basis'], r'^[a-f0-9]{64}$')
        self.assertEqual(record, dict(CLOUD, cluster='', namespace='', name='', owner='', public=None,
                                     encrypted=None, privileged=None, policy='unknown',
                                     id=record['id'], basis=record['basis']))
        for text in (HEADER + '\r\n' + LINE + '\r\n', ' \n' + json.dumps([CLOUD])):
            for value in (text, text.encode(), '\ufeff' + text, text.encode('utf-8-sig')):
                self.assertEqual(parse(value), [record])

    def test_csv_quotes_missing_evidence_and_reordered_columns(self):
        text = 'name,observed,account,region,resource_id,provider,kind,policy,public,privileged\r\n' \
               '"合成, ""甲""",1700000000,0012,east-1,asset-1,example,cloud,,false,\r\n'
        self.assertEqual(parse(text), rows(dict(CLOUD, public=False, name='合成, "甲"')))

    def test_every_identity_component_is_significant(self):
        identities = [CLOUD, CONTAINER]
        for field in ('provider', 'account', 'region', 'cluster', 'namespace', 'resource_id'):
            identities.append(dict(CONTAINER, **{field: CONTAINER[field].upper() + '-2'}))
        identities.extend([dict(CLOUD, resource_id='ASSET-1'),
                           dict(CLOUD, resource_id='disk-0123456789abcdef'),
                           dict(CLOUD, resource_id='/subscriptions/01/groups/A B/store'),
                           dict(CLOUD, resource_id='arn:example:store:east-1:0012:bucket/a')])
        result = rows(*identities)
        for field in ('id', 'basis'):
            self.assertEqual(len({r[field] for r in result}), len(identities))
        self.assertEqual(rows(*reversed(identities)), result[::-1])

    def test_evidence_changes_basis_only(self):
        original, = rows(CONTAINER)
        for key, value in dict(name='任务', owner='甲', policy='fail', observed=NOW+1,
                               privileged=False, encrypted=True, public=False).items():
            with self.subTest(key=key):
                changed, = rows(dict(CONTAINER, **{key: value}))
                self.assertEqual(changed['id'], original['id'])
                self.assertNotEqual(changed['basis'], original['basis'])

    def test_repeated_id_aborts_whole_snapshot(self):
        for change in ({}, dict(resource_id='  asset-1 '), dict(observed=NOW+1, name='新名称')):
            with self.assertRaisesRegex(AppError, '重复'):
                rows(CLOUD, CONTAINER, dict(CLOUD, **change))
        with self.assertRaisesRegex(AppError, '重复'):
            parse('\n'.join((HEADER, LINE, LINE)))

    def test_required_stable_identifiers(self):
        for key in ('provider', 'account', 'region', 'resource_id', 'cluster', 'namespace'):
            missing = CONTAINER.copy()
            del missing[key]
            with self.assertRaises(AppError):
                rows(missing)
            for value in ('', '  ', 'UnKnoWn', 'N/A', '未提供', '-', '***', '0', '192.0.2.1',
                          '2001:db8::5', None, True, 12, {}, []):
                with self.subTest(key=key, value=value), self.assertRaises(AppError):
                    rows(dict(CONTAINER, **{key: value}))
        for change in (dict(kind='vm'), dict(kind=None), dict(cluster='lab'), dict(namespace='api')):
            with self.assertRaises(AppError):
                rows(dict(CLOUD, **change))

    def test_strict_observation_time(self):
        with self.assertRaises(AppError):
            rows({k: v for k, v in CLOUD.items() if k != 'observed'})
        for value in (None, True, -1, 0, 10**10, NOW*1000, float(NOW), '1700000000', [], {}):
            with self.subTest(value=value), self.assertRaises(AppError):
                rows(dict(CLOUD, observed=value))
        for value in ('', '-1', '0', '01', '+1', ' 2', '1.0', '1e9', '１１', '1700000000000'):
            with self.subTest(value=value), self.assertRaises(AppError):
                parse(HEADER + '\n' + LINE.replace(str(NOW), value))

    @patch('time.time', return_value=NOW)
    def test_future_observations_cannot_block_later_updates(self, clock):
        self.assertEqual(rows(CLOUD)[0]['observed'], NOW)
        clock.assert_called_once()
        with self.assertRaisesRegex(AppError, '晚于当前时间'):
            rows(CLOUD, dict(CONTAINER, observed=NOW+1))
        with self.assertRaisesRegex(AppError, '晚于当前时间'):
            parse(HEADER + '\n' + LINE.replace(str(NOW), str(NOW+1)))

    def test_flags_and_policy_do_not_coerce_json_or_csv(self):
        for field in ('public', 'encrypted', 'privileged', 'policy'):
            wrong = [0, 1, [], {}, 'yes', 'False', 'true', ''] if field != 'policy' else [False, None, 'ok', '', {}]
            for value in wrong:
                with self.subTest(field=field, value=value), self.assertRaises(AppError):
                    rows(dict(CLOUD, **{field: value}))
            for value in ('1', '0', 'null', 'PASS', '否', 'true '):
                with self.assertRaises(AppError):
                    parse(f'{HEADER},{field}\n{LINE},{value}')

    def test_text_limits_and_unsafe_characters(self):
        for key, limit in dict(provider=64, account=128, region=64, resource_id=512,
                               cluster=128, namespace=128, name=256, owner=128).items():
            rows(dict(CONTAINER, **{key: '甲' * limit}))
            for value in ('甲' * (limit + 1), '\u202eabc', 'a\t', 'a\nb', '\x00a', '\ufffd', '\udfff'):
                with self.subTest(key=key, value=value), self.assertRaises(AppError):
                    rows(dict(CONTAINER, **{key: value}))

    def test_reject_extra_and_duplicate_fields(self):
        for key in ('secret', 'token', 'password', 'access_key', 'notes', 'id', 'basis', 'rev',
                    'scope', 'rating', 'review_state', 'history', 'synthetic', 'Owner', 'owner '):
            with self.subTest(key=key), self.assertRaises(AppError):
                rows(CLOUD, dict(CONTAINER, **{key: 'extra'}))
            with self.assertRaises(AppError):
                parse(f'{HEADER},{key}\n{LINE},')
        duplicate = json.dumps([CLOUD]).replace('"kind":', '"k\\u0069nd":"container","kind":')
        with self.assertRaisesRegex(AppError, '重复'):
            parse(duplicate)
        with self.assertRaisesRegex(AppError, '重复'):
            parse(f'{HEADER},"account"\n{LINE},0012')

    def test_credentials_and_connection_strings_are_not_echoed(self):
        for value in ('Bearer fixture', 'Basic Zml4dHVyZQ==', 'password=fixture', 'Cookie: fixture',
                      'https://fixture@example.invalid', 'test:fixture@example.invalid', 'Token%3Dfixture',
                      '密钥：fixture', '{"api_key":"fixture"}', 'AWS_SECRET_ACCESS_KEY=fixture', 'AccountKey=fixture',
                      '-----BEGIN RSA PRIVATE KEY-----', 'AKIA' + 'Z'*16, 'eyJfixture.part.signature'):
            for field in ('name', 'owner', 'account', 'resource_id'):
                with self.subTest(field=field, value=value), self.assertRaises(AppError) as error:
                    rows(dict(CLOUD, **{field: value}))
                self.assertNotIn(value, str(error.exception))
        with self.assertRaises(AppError) as error:
            parse(f'{HEADER},name\n{LINE},access_token=fixture')
        self.assertNotIn('fixture', str(error.exception))

    def test_reject_invalid_utf8_json_and_csv(self):
        for content in (None, [], {}, 12, '', ' ', '[]', '[1]', '[[]]', '[null]', json.dumps(CLOUD),
                        '[NaN]', '[Infinity]', '[-Infinity]', '[' + '9'*5000 + ']', '['*2000 + ']'*2000,
                        json.dumps([CLOUD]) + ' trailing', '\ud800', b'\xff', json.dumps([CLOUD]).encode('utf-16'),
                        '\ufeff\ufeff' + HEADER + '\n' + LINE, HEADER, HEADER + '\n' + LINE + ',extra',
                        HEADER + '\ncloud,example', HEADER + '\n' + LINE + '\n\n'):
            with self.subTest(content=str(content)[:50]), self.assertRaises(AppError):
                parse(content)
        for bad in ('"open', 'bare"quote', '"ok"tail', '"new\nline"', '"'*5000):
            with self.assertRaises(AppError):
                parse(f'{HEADER},name\n{LINE},{bad}')

    def test_batch_limits_measured_in_rows_and_utf8_bytes(self):
        content = json.dumps([CLOUD])
        self.assertEqual(len(parse(content.ljust(cloud_import.MAX_BYTES))), 1)
        for value in (b' ' * (cloud_import.MAX_BYTES + 1), '甲' * (cloud_import.MAX_BYTES // 3 + 1)):
            with self.assertRaises(AppError) as error:
                parse(value)
            self.assertEqual(error.exception.status, 413)
        items = [dict(CLOUD, resource_id=f'fixture-{i}') for i in range(cloud_import.MAX_ROWS)]
        self.assertEqual(len(rows(*items)), cloud_import.MAX_ROWS)
        with self.assertRaises(AppError):
            rows(*items, CONTAINER)

    def test_demo_is_labeled_reproducible_and_offline(self):
        with patch('builtins.open', side_effect=AssertionError('unexpected file access')):
            data = demo(NOW)
            self.assertEqual(data, demo(NOW))
            self.assertEqual(data, rows(*[{k: v for k, v in r.items() if k not in ('id', 'basis')} for r in data]))
            for source in ('/path/to/snapshot.csv', 'https://example.invalid/inventory'):
                with self.assertRaises(AppError):
                    parse(source)
        self.assertEqual(len(data), 5)
        self.assertEqual(len({r['id'] for r in data}), 5)
        self.assertEqual({r['kind'] for r in data}, {'cloud', 'container'})
        self.assertEqual({r['policy'] for r in data}, {'pass', 'fail', 'unknown'})
        self.assertTrue(all('演练' in r['name'] and 0 < r['observed'] <= NOW for r in data))
        self.assertTrue(any(r['observed'] < NOW - 30 * 86400 for r in data))
        self.assertEqual([r['id'] for r in data], [r['id'] for r in demo(NOW+1)])
        for invalid in (None, 0, -1, True, 1.5, NOW*1000):
            with self.assertRaises(AppError):
                demo(invalid)
