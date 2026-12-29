"""Private, human-reviewed knowledge cards. The caller owns scope, CAS and storage."""
from copy import deepcopy
import re
import unicodedata
import uuid

from .tdp import AppError


_FIELDS = ('title', 'category', 'tags', 'situation', 'steps', 'references', 'expires')
_CARD = {*_FIELDS, 'id', 'owner', 'rev', 'created', 'updated', 'state', 'published', 'version', 'history', 'versions'}
_MAX_HISTORY = 256
_TRANSITIONS = {
    'revise': (('draft', 'rejected', 'published'), 'draft'),
    'submit': (('draft',), 'pending'),
    'reject': (('pending',), 'rejected'),
    'approve': (('pending',), 'published'),
    'retire': (('published',), 'retired'),
}
_STATE_AFTER = {'create': 'draft', **{act: target for act, (_, target) in _TRANSITIONS.items()}}
_ACCOUNT = re.compile(r'[a-z][a-z0-9_-]{0,31}')
_ID = re.compile(r'[a-f0-9]{32}')
_REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
# Use a small prose alphabet. Check a compatibility-normalized copy, retaining
# the author's punctuation for display. Never interpret a step or follow a ref.
_PROSE = re.compile(r'[a-zA-Z0-9À-ÖØ-öø-ÿ\u3400-\u9fff _,.。、“”‘’「」《》()!?:·-]+')
_PRIVATE = re.compile(
    r'(?:\d{1,3}[.。]){3}\d{1,3}|::|(?:[0-9a-f]{1,4}:){3}|(?:[a-f0-9]{2}-){5}[a-f0-9]{2}'
    r'|[a-z0-9_-][.。][a-z]{2}|(?:https?|ftp|file|data|javascript|vbscript|mailto)\s*:'
    r'|1[3-9]\d{9}|\d{17}[\dx]|[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
    r'|(?:bearer|basic)\s+\S'
    r'|(?:user(?:name)?|host(?:name)?|account|asset[ _-]?id|email|phone|登录名|用户名|账号|邮箱|'
    r'手机号?|身份证|主机名|资产编号)\s*(?::|为|是(?!否))'
    r'|(?:passw(?:or)?d|pwd|secret|token|api[ _-]?key|access[ _-]?key(?:[ _-]?id)?|authorization|cookie|'
    r'private[ _-]?key|session[ _-]?id|密码|口令|令牌|密钥|凭据|私钥)'
    r'(?:\s*(?:[:_-]|为|是(?!否))|\s+[a-z0-9])'
    r'|begin (?:[a-z]+ )?private key|(?:gh[pousr]_|github_pat_|sk-|glpat-|xox[baprs]-|AKIA)[a-z0-9_-]{8,}',
    re.I)
_COMMAND = re.compile(
    r'^[_.:!?-]|--|\s-[a-z]|[a-z0-9_]\s*\((?![\u3400-\u9fff])|__\w+__'
    r'|\b(?:sh|bash|zsh|cmd|powershell|pwsh|sudo|curl|wget|whoami|echo|chmod|chown|shutdown|reboot|'
    r'rm|cat|ls|touch|mkdir|mv|cp|kill|uname|ping|nslookup|netstat|ipconfig|ifconfig|nmap|systemctl|'
    r'kubectl|perl|npm|pip|eval|exec|import|require|function|get-childitem|get-process|start-process|'
    r'invoke-[a-z-]+|tasklist|taskkill|traceroute|tracert|printenv|scp|telnet|chgrp|passwd|crontab)\b'
    r'|^(?:id|env|date|hostname|pwd|ps|dir|cd)$'
    r'|\b(?:ssh|git|docker|python[23]?|node|java|print|return|export|select|cd|dir|pwd|ps|net|nc|del|su|'
    r'grep|sed|awk)(?: +[a-z0-9_.-]|\s*\()'
    r'|\b(?:insert into|delete from|drop (?:table|database)|update\b.+\bset|from \w+ import)\b',
    re.I | re.ASCII)


def _seconds(value):
    return type(value) is int and 0 < value < 10**10


def _request(body, actor, now, allowed):
    if (not isinstance(actor, str) or not _ACCOUNT.fullmatch(actor) or not _seconds(now)
            or not isinstance(body, dict) or body.keys() - {'scope', *allowed}
            or ('scope' in body and (not isinstance(body['scope'], str) or not 1 <= len(body['scope']) <= 2048))
            or ('id' in body and (not isinstance(body['id'], str) or not _ID.fullmatch(body['id'])))
            or ('rev' in body and (type(body['rev']) is not int or body['rev'] < 1))):
        raise AppError('知识条目操作参数无效。')


def _text(value, limit, label):
    if (not isinstance(value, str) or len(value) > limit or not value.isprintable()
            or not value.strip()):
        raise AppError(f'{label}须为 1 至 {limit} 字的单行文本。')
    value = value.strip()
    check = unicodedata.normalize('NFKC', value.replace('；', '，'))
    if (not _PROSE.fullmatch(check) or not any(c.isalnum() for c in check)
            or _PRIVATE.search(check) or _COMMAND.search(check)):
        raise AppError(f'{label}只接受脱敏文字，请移除地址、凭据、命令、代码或特殊符号。')
    return value


def _reference(value):
    if (not isinstance(value, str) or not _REFERENCE.fullmatch(value)
            or _COMMAND.search(value)
            or (not _ID.fullmatch(value) and _PRIVATE.search(value))):
        raise AppError('请填写脱敏的内部依据编号，只用英文字母、数字、短横线和下划线，最多 64 字。')
    return value


def _items(values, low, high, label, limit=None):
    if not isinstance(values, list) or not low <= len(values) <= high:
        raise AppError(f'请提供 {low} 至 {high} 个{label}。')
    result = [_text(v, limit, label) if limit else _reference(v) for v in values]
    if len({unicodedata.normalize('NFKC', v).casefold() for v in result}) != len(result):
        raise AppError(f'{label}不能重复。')
    return result


def _content(body, now):
    expires = body.get('expires')
    if not _seconds(expires) or expires <= now:
        raise AppError('请填写晚于当前时间的到期时间。')
    return dict(title=_text(body.get('title'), 120, '标题'),
                category=_text(body.get('category'), 40, '分类'),
                tags=_items(body.get('tags'), 0, 12, '标签', 32),
                situation=_text(body.get('situation'), 1000, '适用场景'),
                steps=_items(body.get('steps'), 1, 20, '步骤', 500),
                references=_items(body.get('references'), 1, 20, '依据编号'),
                expires=expires)


def _record(card, state, action, note, actor, now):
    card.update(state=state, rev=card['rev'] + 1, updated=now)
    card['history'].append(dict(at=now, actor=actor, action=action, note=note))
    return card


def create(body, actor, now):
    """Start a fresh private draft, detached from all request containers."""
    _request(body, actor, now, _FIELDS)
    card = _content(body, now)
    card.update(id=uuid.uuid4().hex, rev=0, owner=actor, created=now, published=0,
                version=0, history=[], versions=[])
    return _record(card, 'draft', 'create', '新建个人知识条目。', actor, now)


def _check(card, action, actor, now):
    if not isinstance(card, dict) or card.get('owner') != actor:
        raise AppError('只能复核本人的知识条目。', 403)
    allowed, target = _TRANSITIONS[action]
    if (card.keys() != _CARD or card['state'] not in allowed or not isinstance(card['id'], str)
            or not _ID.fullmatch(card['id']) or not all(_seconds(card[k]) for k in ('created', 'updated', 'expires'))
            or not card['created'] <= card['updated'] <= now):
        raise AppError('知识条目状态或操作时间无效，请刷新后重试。', 409)
    published = card['state'] == 'published'
    if (not isinstance(card['history'], list) or type(card['rev']) is not int
            or not 1 <= card['rev'] == len(card['history']) < _MAX_HISTORY
            or not isinstance(card['versions'], list) or type(card['version']) is not int
            or card['version'] != len(card['versions']) + int(published)
            or type(card['published']) is not int or card['published'] != (card['updated'] if published else 0)):
        raise AppError('知识条目修订记录无效，请重新核对。', 409)
    last = card['history'][-1]
    if (not isinstance(last, dict) or last.get('actor') != actor or last.get('at') != card['updated']
            or not isinstance(last.get('action'), str) or _STATE_AFTER.get(last['action']) != card['state']):
        raise AppError('知识条目状态与操作记录不一致，请重新核对。', 409)
    # Reserve room for the final submit, review and retirement. Never drop evidence.
    if action == 'revise' and card['rev'] + 4 > _MAX_HISTORY:
        raise AppError('已达修订上限，请保留现有记录并新建条目。', 409)
    if action in ('submit', 'approve') and now >= card['expires']:
        raise AppError('知识条目已到期，请修订有效期后重新提交复核。', 409)
    _content(card, card['created'])
    return target


def advance(card, action, body, actor, now):
    """Apply exactly one explicit decision to the caller's current card."""
    if not isinstance(action, str) or action not in _TRANSITIONS:
        raise AppError('未知知识条目操作。')
    fields = _FIELDS if action == 'revise' else ('confirm',)
    _request(body, actor, now, ('id', 'rev', 'note', *fields))
    target = _check(card, action, actor, now)
    if action != 'revise' and body.get('confirm') is not True:
        raise AppError('请明确确认本次知识条目操作。')
    note = _text(body.get('note'), 500, '操作说明')
    result = deepcopy(card)
    if action == 'revise':
        content = _content(body, now)
        if card['state'] == 'published':
            # Preserve the superseded publication once, without recursively
            # embedding its history or any previous publications.
            result['versions'].append({k: result[k] for k in (*_FIELDS, 'rev', 'version', 'published')})
        result.update(content, published=0)
    elif action == 'approve':
        result.update(version=card['version'] + 1, published=now)
    return _record(result, target, action, note, actor, now)
