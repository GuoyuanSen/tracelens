"""Synthetic in-memory checks for personal knowledge and review evidence."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from tracelens.knowledge_cards import advance, create
from tracelens.tdp import AppError


NOW = 1_800_000_000
END = NOW + 60
OWNER = 'alice'
DECISION = dict(note='已核对内部依据', confirm=True)


def fields(**changes):
    return dict(dict(title='值班交接记录核对', category='记录核对', tags=['交接', 'Shift'],
                     situation='交接摘要和原始记录的结论不一致时，核对已有的脱敏记录。',
                     steps=['对照两份记录的时间范围和来源编号。', '标记差异，记录需要补充的依据。'],
                     references=['CASE-042', 'OPS_103'], expires=END), **changes)


def draft(**changes):
    return create(fields(**changes), OWNER, NOW)


def decide(card, action, at=NOW, **changes):
    return advance(card, action, dict(DECISION, **changes), OWNER, at)


def revise(card, at=NOW, **changes):
    return advance(card, 'revise', fields(note='调整核对要点', **changes), OWNER, at)


def publish(card, at=NOW):
    return decide(decide(card, 'submit', at), 'approve', at)


class KnowledgeCardsTests(unittest.TestCase):
    def test_new_draft_is_private_and_detached(self):
        body = fields(title='  记录核对  ', tags=['  MFA  ', '轮班'], steps=['  核对已有结论  '],
                      references=['f' * 32], scope='demo://synthetic')
        before = deepcopy(body)
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError), \
                patch('sqlite3.connect', side_effect=AssertionError), patch('builtins.open', side_effect=AssertionError):
            card = create(body, 'local', NOW)
            other = create(body, 'local', NOW)
            pending = advance(card, 'submit', DECISION, 'local', NOW)
            published = advance(pending, 'approve', DECISION, 'local', NOW)
            advance(published, 'retire', DECISION, 'local', NOW)
        self.assertEqual(body, before)
        self.assertRegex(card['id'], '^[0-9a-f]{32}$')
        self.assertNotEqual(card['id'], other['id'])
        self.assertNotIn('scope', card)
        self.assertEqual((card['owner'], card['state'], card['rev'], card['version']), ('local', 'draft', 1, 0))
        self.assertEqual((card['created'], card['updated'], card['published']), (NOW, NOW, 0))
        self.assertEqual((card['title'], card['tags'], card['steps']), ('记录核对', ['MFA', '轮班'], ['核对已有结论']))
        self.assertEqual(card['versions'], [])
        self.assertEqual(card['history'][0]['action'], 'create')
        for key in ('tags', 'steps', 'references'):
            body[key].clear()
            self.assertTrue(card[key])
            self.assertIsNot(card[key], pending[key])
        self.assertEqual(card['references'], ['f' * 32])
        self.assertEqual(json.loads(json.dumps(published)), published)

    def test_transition_matrix_and_audit(self):
        first = draft()
        pending = decide(first, 'submit')
        active = decide(pending, 'approve')
        cases = [(first, {'revise': 'draft', 'submit': 'pending'}),
                 (pending, {'reject': 'rejected', 'approve': 'published'}),
                 (decide(pending, 'reject'), {'revise': 'draft'}),
                 (active, {'revise': 'draft', 'retire': 'retired'}),
                 (decide(active, 'retire'), {})]
        for card, allowed in cases:
            before = deepcopy(card)
            for action in ('revise', 'submit', 'approve', 'reject', 'retire'):
                with self.subTest(state=card['state'], action=action):
                    body = fields(note='核实依据') if action == 'revise' else DECISION
                    if action not in allowed:
                        with self.assertRaises(AppError) as error:
                            advance(card, action, body, OWNER, NOW + 1)
                        self.assertEqual(error.exception.status, 409)
                    else:
                        result = advance(card, action, body, OWNER, NOW + 1)
                        event = dict(at=NOW + 1, actor=OWNER, action=action, note=body['note'])
                        self.assertEqual(result['history'], card['history'] + [event])
                        self.assertEqual(result['rev'], card['rev'] + 1)
                        self.assertEqual(result['state'], allowed[action])
                        self.assertEqual(result['updated'], NOW + 1)
                        self.assertEqual(result['version'], card['version'] + (action == 'approve'))
                        for key in ('id', 'owner', 'created'):
                            self.assertEqual(result[key], card[key])
                    self.assertEqual(card, before)

    def test_expiry_is_not_a_transition_and_cannot_be_extended_in_place(self):
        first = draft()
        pending = decide(first, 'submit')
        current = decide(pending, 'approve', END - 1)
        for card, action in ((first, 'submit'), (pending, 'approve'), (current, 'approve')):
            before = deepcopy(card)
            for at in (END, END + 1):
                with self.assertRaises(AppError) as error:
                    decide(card, action, at)
                self.assertEqual(error.exception.status, 409)
                self.assertEqual(card, before)
        self.assertRaises(AppError, decide, pending, 'approve', END - 1, expires=END + 60)
        rejected = decide(pending, 'reject', END)
        self.assertEqual(rejected['state'], 'rejected')
        self.assertEqual(decide(current, 'retire', END)['state'], 'retired')
        for card in (first, rejected, current):
            self.assertRaises(AppError, revise, card, END)
            renewed = revise(card, END, expires=END + 60)
            self.assertEqual((renewed['state'], renewed['published']), ('draft', 0))
            self.assertRaises(AppError, decide, renewed, 'approve', END)
            published = publish(renewed, END)
            self.assertEqual((published['version'], published['published']), (card['version'] + 1, END))

    def test_only_superseded_publications_become_flat_snapshots(self):
        first = publish(draft())
        values = fields(title='修订交接方法', tags=['轮班'], references=['CASE-2'], steps=['检查交接依据'], note='修订')
        second = advance(first, 'revise', values, OWNER, NOW + 1)
        values['steps'].clear()
        self.assertEqual(second['steps'], ['检查交接依据'])
        rejected = decide(decide(second, 'submit', NOW + 1), 'reject', NOW + 1)
        editing = revise(rejected, NOW + 2, title='再次核对')
        current = publish(revise(editing, NOW + 2, title='新版交接要点'), NOW + 3)
        latest = revise(current, NOW + 4, title='三版草稿')
        self.assertEqual([r['version'] for r in latest['versions']], [1, 2])
        for snapshot, source in zip(latest['versions'], (first, current)):
            self.assertEqual(snapshot, {key: source[key] for key in (*fields(), 'version', 'rev', 'published')})
        self.assertEqual([e['action'] for e in latest['history']],
                         'create submit approve revise submit reject revise revise submit approve revise'.split())
        latest['versions'][0]['references'].clear()
        latest['versions'][1]['steps'].clear()
        latest['history'][0]['note'] = ''
        self.assertTrue(first['references'] and current['versions'][0]['references'] and current['steps'])
        self.assertTrue(current['history'][0]['note'])

    def test_bounded_history_preserves_the_first_event_and_final_decisions(self):
        card = draft()
        for _ in range(252):
            card = revise(card)
        self.assertRaises(AppError, revise, card)
        retired = decide(publish(card), 'retire')
        self.assertEqual(len(retired['history']), 256)
        self.assertEqual(retired['history'][0]['action'], 'create')
        self.assertEqual([e['action'] for e in retired['history'][-3:]], ['submit', 'approve', 'retire'])

    def test_actor_and_clock_are_explicit(self):
        for owner in (None, 7, [], '', ' alice', 'alice\n', 'a' * 33, 'a@invalid'):
            self.assertRaises(AppError, create, fields(), owner, NOW)
        card = draft()
        for actor in ('local', 'bob'):
            with self.assertRaises(AppError) as error:
                advance(card, 'submit', DECISION, actor, NOW)
            self.assertEqual(error.exception.status, 403)
        for t in (None, True, 0, -1, NOW * 1000, float(NOW), str(NOW)):
            self.assertRaises(AppError, create, fields(), OWNER, t)
            self.assertRaises(AppError, decide, card, 'submit', t)
            self.assertRaises(AppError, draft, expires=t)
        self.assertRaises(AppError, draft, expires=NOW)
        self.assertRaises(AppError, decide, card, 'submit', NOW - 1)
        self.assertRaises(AppError, decide, decide(card, 'submit', NOW + 1), 'approve', NOW)

    def test_strict_call_shapes_and_required_decisions(self):
        card = draft()
        for bad in (None, 'invalid', 1, [], {}):
            self.assertRaises(AppError, create, bad, OWNER, NOW)
            self.assertRaises(AppError, advance, card, 'submit', bad, OWNER, NOW)
            self.assertRaises(AppError, advance, card, bad, DECISION, OWNER, NOW)
        for extra in ('id', 'rev', 'owner', 'actor', 'state', 'version', 'versions', 'history', 'created',
                      'updated', 'published', 'note', 'confirm', 'command', 'script', 'token', 'raw'):
            self.assertRaises(AppError, draft, **{extra: 'forged'})
        for key in fields():
            missing = fields()
            del missing[key]
            self.assertRaises(AppError, create, missing, OWNER, NOW)
            self.assertRaises(AppError, advance, card, 'revise', dict(missing, note='缺项'), OWNER, NOW)
        for change in (dict(title='篡改'), dict(version=3), dict(owner='bob'), dict(command='任意内容')):
            self.assertRaises(AppError, decide, card, 'submit', **change)
        self.assertRaises(AppError, revise, card, confirm=True)
        for bad in (None, False, 'true', 1, {}):
            self.assertRaises(AppError, decide, card, 'submit', confirm=bad)
        for note in (None, False, '   ', '字' * 501, '说明\n第二行'):
            self.assertRaises(AppError, decide, card, 'submit', note=note)
            self.assertRaises(AppError, advance, card, 'revise', fields(note=note), OWNER, NOW)

    def test_bounded_plain_text_and_lists(self):
        self.assertEqual(draft(tags=[])['tags'], [])
        body = fields(title='核对密码是否已轮换', tags=['SSH', 'MFA', 'Straße'],
                      steps=['核对 DNS（合成）记录；确认时间范围。'])
        self.assertEqual(create(body, OWNER, NOW)['steps'], body['steps'])
        for key, limit in (('title', 120), ('category', 40), ('situation', 1000)):
            self.assertEqual(draft(**{key: '字' * limit})[key], '字' * limit)
            for invalid in (None, 5, {}, [], '', ' ', '字' * (limit + 1), '—', '制表\t符', '零\u200b宽'):
                self.assertRaises(AppError, draft, **{key: invalid})
        for key, count, limit in (('tags', 12, 32), ('steps', 20, 500), ('references', 20, 64)):
            values = [('K' * (limit - 2)) + str(i).zfill(2) for i in range(count)]
            self.assertEqual(draft(**{key: values})[key], values)
            invalid = [None, True, 'X', ('X',), {}, [{}], [1], [''], ['A', 'a'], ['K' * (limit + 1)], values + ['X']]
            if key != 'tags':
                invalid.append([])
            for value in invalid:
                self.assertRaises(AppError, draft, **{key: value})
        self.assertRaises(AppError, draft, tags=['MFA', 'ｍｆａ'])
        self.assertRaises(AppError, draft, steps=['人工核对', ' 人工核对 '])

    def test_private_fields_and_executable_text_are_never_copied(self):
        card = draft()
        before = deepcopy(card)
        samples = ('192.0.2.4', '２００１：ｄｂ８：：１', 'aa-bb-cc-dd-ee-ff', 'host.example', 'me@example.invalid',
                   'https://example.invalid', 'javascript:alert(1)', 'Bearer sample', 'basic abc', 'token: sample',
                   'API_KEY=synthetic', '密钥：样例', 'Authorization: sample', '用户名为样例', '主机名：主机一',
                   '手机号：13000000000', '1' * 18, 'a' * 32, 'ghp_synthetic123', '-----BEGIN PRIVATE KEY-----',
                   '隐藏\u202e文本', 'a\x00b', '<b>标签</b>', '[标题](链接)', '$(example)', '命令 | 管道', '一;二',
                   '执行 whoami', 'cUrL example', 'ｐｏｗｅｒｓｈｅｌｌ', 'rm -rf', 'ssh user', 'git status',
                   'shutdown now', 'ps aux', 'Get-ChildItem', 'echo test', 'python3 -c', 'print(1)', 'import os',
                   'SELECT data FROM samples',
                   'console.log(1)', '\x60\x60\x60code\x60\x60\x60', 'x = 1', '脚本：/tmp/example')
        for text in samples:
            for key in ('title', 'category', 'tags', 'steps', 'situation'):
                value = [text] if key in ('tags', 'steps') else text
                with self.subTest(text=text, key=key):
                    with self.assertRaises(AppError) as error:
                        draft(**{key: value})
                    self.assertNotIn(text, str(error.exception))
            self.assertRaises(AppError, revise, card, title=text)
            self.assertRaises(AppError, decide, card, 'submit', note=text)
        self.assertEqual(card, before)

    def test_references_are_internal_identifiers_only(self):
        for ref in (' OPS-1', 'OPS-1 ', '工单一', 'A B', 'a.b', '/x', 'A:1', '#1', '-X', 'X\n', 'https://a',
                    'token-123', 'glpat-synthetic123', 'a' * 40, '13000000000', 'whoami'):
            with self.subTest(ref=ref), self.assertRaises(AppError):
                draft(references=[ref])
        refs = ['CASE-042', 'OPS_103', '12345', 'f' * 32]
        self.assertEqual(draft(references=refs)['references'], refs)

    def test_corrupt_current_record_cannot_be_published(self):
        pending = decide(draft(), 'submit')
        self.assertRaises(AppError, decide, dict(draft(), state='pending'), 'approve')
        for change in (dict(id='F' * 32), dict(history=None), dict(rev=True), dict(version=1),
                       dict(versions={}), dict(expires=False), dict(updated=0), dict(steps=['whoami']),
                       dict(command='forged'), dict(published=True)):
            self.assertRaises(AppError, decide, dict(pending, **change), 'approve')
