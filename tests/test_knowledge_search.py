"""Synthetic, in-memory personal knowledge. No application, platform or wall clock."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens.knowledge_search import markdown, metrics, search
from tracelens.tdp import AppError


NOW = 1_800_000_000
PRIVATE = 'private-metadata'


def card(key=1, **changes):
    row = dict(id='%032x' % key, rev=6, version=2, state='published', published=NOW - 60, expires=NOW + 60,
               title='交接班记录复核', category='调查方法', tags=['交接', 'Handover'],
               situation='交接记录中的班次不一致', steps=['对照两班的记录时间', '记录差异和处理结论'],
               references=['OPS-261', 'CASE_42'], owner=PRIVATE, scope=PRIVATE, tenant=PRIVATE,
               history=[dict(actor=PRIVATE, action='approve', note='旧意见', at=NOW - 60)],
               versions=[dict(title='已被替换的标题', version=1, references=['OPS-260'])])
    return dict(row, **changes)


class SearchTests(unittest.TestCase):
    def test_field_word_and_substring_order_explained(self):
        cards = [card(1, title='DNS'), card(2, tags=['dns']), card(3, situation='DNS'),
                 card(4, title='复核DNS记录'), card(5, title='DNSSEC 记录'), card(6, tags=['mDNS'])]
        hits = search(reversed(cards), 'ＤｎＳ', NOW)
        self.assertEqual(hits, search(cards, 'dns DNS', NOW))
        self.assertEqual([item['id'] for item in hits], [r['id'] for r in cards])
        self.assertEqual([item['score'] for item in hits], [18, 17, 15, 12, 6, 5])
        self.assertEqual([item['matched'] for item in hits], [
            ['标题精确匹配 +18'], ['标签精确匹配 +17'], ['适用场景精确匹配 +15'],
            ['标题整词匹配 +12'], ['标题部分匹配 +6'], ['标签部分匹配 +5']])
        self.assertEqual(search(cards, '＃dns', NOW), [hits[1], hits[5]])
        self.assertEqual(search(cards, '#mDn', NOW), [hits[5]])

    def test_chinese_category_steps_source_and_multi_term_queries(self):
        row = card(tags=['交接', 'Straße'], steps=['记录班次和差异', '按约定记录班次和差异'])
        for q, reason in [('调查方法', '分类精确匹配 +16'), ('接班', '标题部分匹配 +6'),
                          ('班次和', '步骤部分匹配 +2'), ('ops-261', '来源编号精确匹配 +13'),
                          ('#交接', '标签精确匹配 +17'), ('#接', '标签部分匹配 +5')]:
            with self.subTest(q=q):
                self.assertEqual(search([row], q, NOW)[0]['matched'], [reason])
        hit, = search([row], '  ＃STRASSE　接班  接班 ', NOW)
        self.assertEqual(hit['matched'], ['第 1 词 · 标签精确匹配 +17', '第 2 词 · 标题部分匹配 +6'])
        self.assertEqual(hit['score'], 23)
        for q in ('班次 不存在', '#调查', '意外', '交接Straße', '.*', '[ab]', '交接|调查'):
            self.assertEqual(search([row], q, NOW), [])
        phrase = [card(2, title='Review Shift'), card(3, title='Shift Review')]
        self.assertEqual([h['score'] for h in search(phrase, 'shift review', NOW)], [36, 24])

    def test_empty_query_projection_and_order_are_independent_of_input(self):
        rows = [card(2, title='A'), card(3, title='B'), card(1, title='ａ', situation='交接' * 100)]
        hits = search(rows, '　 ', NOW)
        self.assertEqual(hits, search(reversed(rows), '', NOW))
        self.assertEqual([h['id'] for h in hits], [rows[i]['id'] for i in (2, 0, 1)])
        self.assertEqual(hits[0], dict(id=rows[2]['id'], version=2, title='ａ', category='调查方法',
                                       matched=[], score=0, summary=rows[2]['situation'][:119] + '…'))
        self.assertEqual(search([], '', NOW), [])
        tied = search(rows, '交接', NOW)
        self.assertEqual(tied, search(reversed(rows), '交接', NOW))
        self.assertEqual([r['id'] for r in tied], [r['id'] for r in hits])

    def test_only_allowlisted_fields_are_searchable(self):
        row = card()
        for q in (PRIVATE, row['id'], '旧意见', '已被替换', 'OPS-260', 'approve'):
            self.assertEqual(search([row], q, NOW), [])
        hit, = search([row], '对照', NOW)
        result = json.dumps(hit, ensure_ascii=False)
        for hidden in (PRIVATE, 'OPS-260', 'OPS-261', row['steps'][0], '旧意见', '已被替换'):
            self.assertNotIn(hidden, result)

    def test_long_dotted_initials_and_repeated_steps_do_not_inflate_rank(self):
        steps = ['X.' * 245 + '复核编号' + str(index) for index in range(20)]
        row = card(situation='X.' * 500, steps=steps)
        hit, = search([row], '复核编号', NOW)
        self.assertEqual(hit['matched'], ['步骤部分匹配 +2'])
        self.assertEqual(hit['summary'], row['situation'][:119] + '…')
        self.assertIn(steps[-1], markdown(row, NOW))

    def test_reject_bad_query_without_echoing_it(self):
        for q in (None, 1, True, [], {}, b'abc', 'a' * 257, '#', PRIVATE + '\n', '\u202e', '\ud800'):
            with self.subTest(q=q), self.assertRaises(AppError) as error:
                search([], q, NOW)
            self.assertNotIn(PRIVATE, str(error.exception))
        self.assertEqual(search([card()], 'a' * 256, NOW), [])


class AvailabilityTests(unittest.TestCase):
    def test_state_counts_and_same_second_expiry_are_read_only(self):
        rows = [card(1, expires=NOW + 1), card(2, expires=NOW), card(3, expires=NOW - 1)]
        rows.extend(card(k, state=state, expires=NOW) for k, state in
                    enumerate(('draft', 'pending', 'rejected', 'retired'), 4))
        before = deepcopy(rows)
        self.assertEqual(metrics([], NOW), dict(total=0, draft=0, pending=0, published=0, expired=0, retired=0))
        self.assertEqual(metrics(iter(rows), NOW), dict(total=7, draft=1, pending=1, published=1, expired=2, retired=1))
        self.assertEqual(metrics(rows, NOW + 1)['expired'], 3)
        self.assertEqual(search(rows, '', NOW), search([rows[0]], '', NOW))
        self.assertEqual(search(rows, '交接', NOW + 1), [])
        self.assertIn('到期即失效', markdown(rows[0], NOW))
        self.assertRaises(AppError, markdown, rows[0], NOW + 1)
        for row in rows[1:]:
            with self.subTest(state=row['state']), self.assertRaises(AppError) as error:
                markdown(row, NOW)
            self.assertEqual(error.exception.status, 409)
        self.assertEqual(rows, before)

    def test_latest_revision_wins_before_visibility_and_duplicate_conflicts_fail_closed(self):
        old = card()
        conflict = dict(old, title=PRIVATE)
        draft = card(state='draft', rev=7, published=0, versions=[old])
        for rows in ([old, draft], [draft, old, conflict], [conflict, old, draft, deepcopy(draft)]):
            self.assertEqual(search(rows, '', NOW), [])
            self.assertEqual(metrics(rows, NOW), dict(total=1, draft=1, pending=0, published=0, expired=0, retired=0))
        for function, args in ((search, ('', NOW)), (metrics, (NOW,))):
            with self.assertRaises(AppError) as error:
                function([old, conflict], *args)
            self.assertEqual(error.exception.status, 409)
            self.assertNotIn(PRIVATE, str(error.exception))

    def test_invalid_metadata_never_yields_a_publication(self):
        for invalid in (None, True, 'text', {}, 3.0):
            self.assertRaises(AppError, metrics, invalid, NOW)
            self.assertRaises(AppError, search, invalid, '', NOW)
            self.assertRaises(AppError, markdown, invalid, NOW)
        for invalid in (0, -1, NOW * 1000, True, 1.5, None, str(NOW)):
            self.assertRaises(AppError, metrics, [], invalid)
            self.assertRaises(AppError, search, [], '', invalid)
            self.assertRaises(AppError, markdown, card(), invalid)
        for change in (dict(id='A' * 32), dict(id=None), dict(rev=True), dict(rev=0), dict(state=[]),
                       dict(state='expired'), dict(expires=True), dict(expires=NOW * 1000), dict(version=True),
                       dict(version=0), dict(version=2**53), dict(published=NOW + 1)):
            with self.subTest(change=change):
                row = card(**change)
                self.assertRaises(AppError, metrics, [row], NOW)
                self.assertRaises(AppError, search, [row], '', NOW)
                self.assertRaises(AppError, markdown, row, NOW)


class ExportTests(unittest.TestCase):
    def test_traceable_current_personal_copy_only(self):
        row = card(references=['OPS-261', 'CASE_42', 'c' * 32])
        report = markdown(row, NOW)
        for expected in (row['title'], row['category'], *row['tags'], row['situation'], *row['references'],
                         '发布版本　v2', '本人复核', '导出时间', '发布时间', '有效期至', 'UTC',
                         str(row['published']), str(row['expires']), str(NOW)):
            self.assertIn(expected, report)
        self.assertIn('1. 对照两班的记录时间\n2. 记录差异和处理结论\n', report)
        for hidden in (row['id'], '旧意见', 'OPS-260', PRIVATE, '已被替换'):
            self.assertNotIn(hidden, report)
        self.assertIn('标签　无', markdown(card(tags=[]), NOW))

    def test_bare_links_and_identifiers_are_masked_and_markdown_is_literal(self):
        for private in ('https://example.invalid/synthetic', '//example.invalid/', 'person@example.invalid',
                        'mail.sub.example.invalid', 'mailto:person@example.invalid',
                        '192.0.2.1', '2001:db8::1', 'ff:ee:dd:cc:bb:aa', 'a' * 32, '１３８００００００００'):
            with self.subTest(private=private):
                row = card(situation='核对 ' + private + ' 的记录')
                report = markdown(row, NOW)
                self.assertIn('核对 【已脱敏】 的记录', report)
                self.assertNotIn(private, report)
                self.assertNotIn(private, search([row], '', NOW)[0]['summary'])
        report = markdown(card(title='[交接] *复核* & **确认**', steps=['a_b | #判断'], situation='1. 交接'), NOW)
        self.assertIn(r'\[交接\] \*复核\* &amp; \*\*确认\*\*', report)
        self.assertIn(r'a\_b \| \#判断', report)
        self.assertIn(r'1\. 交接', report)

    def test_reject_injection_in_each_published_field(self):
        for value in ('\n# 假标题', '\r<script>', '\u202e', '\x00', '<img src=x>', '＜script＞',
                      '![x](relative)', '[x][ref]', 'javascript:link', '%0A', '&#10;', '```',
                      'token=hidden', 'ＡＰＩ＿ＫＥＹ：hidden', '密钥为hidden', 'Bearer hidden'):
            for key in ('title', 'category', 'situation', 'tags', 'steps', 'references'):
                with self.subTest(key=key, value=value):
                    payload = value + PRIVATE
                    row = card(**{key: [payload] if key in ('tags', 'steps', 'references') else payload})
                    with self.assertRaises(AppError) as error:
                        markdown(row, NOW)
                    self.assertNotIn(PRIVATE, str(error.exception))
                    self.assertRaises(AppError, search, [row], '', NOW)

    def test_malformed_fields_cannot_bypass_export_checks(self):
        for change in (dict(title=None), dict(title='x' * 121), dict(category=' '), dict(situation='a' * 1001),
                       dict(tags='text'), dict(tags=[{}]), dict(tags=['x'] * 13), dict(steps=[]),
                       dict(steps=['x' * 501]), dict(references=[]), dict(references=['https://example.invalid']),
                       dict(references=['token-123']), dict(references=['192.0.2.1']),
                       dict(references=['CASE 1']), dict(references=[False])):
            with self.subTest(change=change):
                self.assertRaises(AppError, markdown, card(**change), NOW)
                self.assertRaises(AppError, search, [card(**change)], '', NOW)

    def test_offline_and_deterministic(self):
        row = card()
        before = deepcopy(row)
        with patch('socket.socket', side_effect=AssertionError('network')), \
                patch('subprocess.Popen', side_effect=AssertionError('process')), \
                patch('sqlite3.connect', side_effect=AssertionError('database')), \
                patch('time.time', side_effect=AssertionError('clock')):
            self.assertEqual(markdown(row, NOW), markdown(row, NOW))
            self.assertEqual(search([row], '交接', NOW), search([row], '交接', NOW))
            self.assertEqual(metrics([row], NOW), metrics([row], NOW))
        self.assertEqual(before, row)
