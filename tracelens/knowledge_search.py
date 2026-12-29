"""Read one already scoped personal library. Never fall back to a previous publication."""
from collections.abc import Iterable
from datetime import datetime, timezone
from html import escape
import re
from unicodedata import normalize

from .tdp import AppError


_STATES = ('draft', 'pending', 'published', 'rejected', 'retired')
_FIELDS = (('title', '标题', 6), ('tags', '标签', 5), ('category', '分类', 4),
           ('situation', '适用场景', 3), ('steps', '步骤', 2), ('references', '来源编号', 1))
_WORD = re.compile(r'[a-z0-9\u00c0-\u024f\u1e00-\u1eff]+')
_UNSAFE = re.compile(
    r'<[a-z!/?]|\]\s*[(\[:]|!\[|~~~|`|\$\(|\$\{|%[\da-f]{2}|&(?:#\w+|[a-z]+);'
    r'|(?:javascript|vbscript|data|file)\s*:|begin (?:[a-z]+ )?private key|bearer\s+\S|basic\s+[a-z0-9+/]{8,}'
    r'|(?:password|passwd|pwd|secret|token|authorization|cookie|(?:api|access|private)[ _-]?key(?:[ _-]?id)?|'
    r'session[ _-]?id|密码|口令|密钥|令牌|凭据|私钥)(?:\s+[a-z0-9]|\s*(?:["\x27]\s*)?(?:[:=_-]|为|是(?!否)))'
    r'|(?:user(?:name)?|host(?:name)?|account|asset[ _-]?id|email|phone|登录名|用户名|账号|邮箱|手机号?|'
    r'身份证|主机名|资产编号)\s*(?:[:=]|为|是(?!否))'
    r'|(?:gh[pousr]_|github_pat_|sk-|glpat-|xox[baprs]-|AKIA)[a-z0-9_-]{8,}', re.I)
_PRIVATE = re.compile(
    r'(?:[a-z][a-z0-9+.-]{0,20}:)?//[^\s，。；、]+|(?:mailto:)?[a-z0-9._%+-]{0,64}@[\w.-]+'
    # Start at the first label only, even for long, repeated sequences of dotted initials.
    r'|(?<![a-z0-9_-])(?<![a-z0-9_-][.。])(?:[a-z0-9_-]{1,63}[.。])+[a-z]{2,63}'
    r'|(?:\d{1,3}[.。]){3}\d{1,3}'
    r'|[a-f0-9:]{0,39}::[a-f0-9:]*|(?:[a-f0-9]{1,4}:){3,}[a-f0-9:]+|(?:[a-f0-9]{2}-){5}[a-f0-9]{2}'
    r'|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{32,}|\d{17}[\dx]|1[3-9]\d{9}', re.I)


def _seconds(value):
    if type(value) is not int or not 0 < value < 10**10:
        raise AppError('请提供有效的知识条目时间（Unix 秒）。')
    return value


def _identity(card):
    if (not isinstance(card, dict) or not isinstance(card.get('id'), str)
            or not re.fullmatch('[0-9a-f]{32}', card['id'])
            or type(card.get('rev')) is not int or card['rev'] < 1):
        raise AppError('知识条目标识或修订号无效。')
    return card['id']


def _state(card, now):
    state = card.get('state')
    if state not in _STATES:
        raise AppError('知识条目状态无效。')
    expires = _seconds(card.get('expires'))
    if state == 'published':
        if type(card.get('version')) is not int or not 1 <= card['version'] <= 2**53 - 1:
            raise AppError('知识条目发布版本无效。')
        if 'published' in card and _seconds(card['published']) > now:
            raise AppError('知识条目发布时间晚于当前时间。')
        if expires <= now:
            return 'expired'
    return state


def _current(items, now):
    """Select revisions *before* eligibility so a newer draft suppresses the old release."""
    _seconds(now)
    if isinstance(items, (dict, str, bytes)) or not isinstance(items, Iterable):
        raise AppError('请提供知识条目列表。')
    latest, conflicts = {}, set()
    for card in items:
        key = _identity(card)
        old = latest.get(key)
        if old is None or card['rev'] > old['rev']:
            latest[key] = card
            conflicts.discard(key)
        elif card['rev'] == old['rev'] and card != old:
            conflicts.add(key)
    if conflicts:
        raise AppError('同一修订的知识条目存在冲突。', 409)
    for card in latest.values():
        yield card, _state(card, now)


def metrics(items, now):
    """Count available publications separately from those due for renewed review."""
    counts = dict(total=0, draft=0, pending=0, published=0, expired=0, retired=0)
    for _, state in _current(items, now):
        counts['total'] += 1
        if state != 'rejected':  # Rejected cards are distinct from drafts and count only in total.
            counts[state] += 1
    return counts


def _text(value, limit):
    if not isinstance(value, str) or len(value) > limit or not value.isprintable() or not value.strip():
        raise AppError('知识条目须为长度合规的单行文字。')
    value = value.strip()
    check = normalize('NFKC', value)
    if _UNSAFE.search(check):
        raise AppError('知识条目含不安全的标记或凭据，请修订后重新复核。')
    if _PRIVATE.search(check):
        return _PRIVATE.sub('【已脱敏】', check)
    return value


def _reference(value):
    # Only this explicit source field may contain an internal case number.
    if not isinstance(value, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}', value):
        raise AppError('请使用内部来源编号。')
    if not re.fullmatch('[0-9a-f]{32}', value) and _text(value, 64) != value:
        raise AppError('请使用脱敏的内部来源编号。')
    return value


def _content(card):
    """Project only the current, user-facing fields. Never interpolate record metadata."""
    result = {key: [_text(card.get(key), limit)] for key, limit in
              (('title', 120), ('category', 40), ('situation', 1000))}
    for key, low, high, limit in (('tags', 0, 12, 32), ('steps', 1, 20, 500), ('references', 1, 20, 64)):
        values = card.get(key)
        if not isinstance(values, list) or not low <= len(values) <= high:
            raise AppError('知识条目标签、步骤或来源编号无效。')
        result[key] = [_reference(value) if key == 'references' else _text(value, limit) for value in values]
    return result


def _fold(text):
    return ' '.join(normalize('NFKC', text).casefold().split())


def _query(q):
    if not isinstance(q, str) or len(q) > 256 or not normalize('NFKC', q).isprintable():
        raise AppError('请提供不超过 256 个字符的单行检索词。')
    terms = list(dict.fromkeys(_fold(q).split()))
    if '#' in terms:
        raise AppError('请在 # 后填写标签。')
    return terms


def _rank(content, terms):
    """For each distinct term keep its single strongest field, regardless of repetition."""
    if not terms:
        return 0, []
    fields = []
    for key, label, weight in _FIELDS:
        values = [_fold(value) for value in content[key]]
        words = {word for value in values for word in _WORD.findall(value)}
        fields.append((key, label, weight, values, words))

    score, matched = 0, []
    phrase = ' '.join(terms)
    for number, term in enumerate(terms, 1):
        tag = term.startswith('#')
        word = term.removeprefix('#')
        best = 0
        for key, label, weight, values, words in fields:
            if tag and key != 'tags':
                continue
            if word in values or phrase in values:
                points, kind = weight + 12, '精确'
            elif word in words:
                points, kind = weight + 6, '整词'
            elif any(word in value for value in values):
                points, kind = weight, '部分'
            else:
                continue
            if points > best:
                best = points
                reason = f'{label}{kind}匹配 +{points}'
        if not best:
            return None
        score += best
        matched.append((f'第 {number} 词 · ' if len(terms) > 1 else '') + reason)
    return score, matched


def search(cards, q, now):
    """Return bounded plain-text projections. An empty query lists every valid card."""
    terms = _query(q)
    hits = []
    for card, state in _current(cards, now):
        if state != 'published':
            continue
        content = _content(card)
        rank = _rank(content, terms)
        if rank is None:
            continue
        score, matched = rank
        summary = content['situation'][0]
        hits.append(dict(id=card['id'], version=card['version'], title=content['title'][0],
                         category=content['category'][0], matched=matched, score=score,
                         summary=summary if len(summary) <= 120 else summary[:119] + '…'))
    return sorted(hits, key=lambda hit: (-hit['score'], _fold(hit['title']), hit['id']))


def _md(value):
    literal = re.sub(r'([\\*_\[\](){}!#|~$])', r'\\\1', escape(value, quote=False))
    return re.sub(r'^([0-9]{0,9})([.+=-])', r'\1\\\2', literal)


def _date(stamp):
    date = datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    return f'{date}（Unix 秒 {stamp}）'


def markdown(card, now):
    """Export a single current publication, never a draft, expired card or history."""
    _seconds(now)
    _identity(card)
    if _state(card, now) != 'published':
        raise AppError('只能导出已发布且未过期的知识条目。', 409)
    content = _content(card)
    lines = ['# TraceLens · 运营知识库', '', '## ' + _md(content['title'][0]), '',
             '- 分类　' + _md(content['category'][0]),
             '- 标签　' + ('、'.join(map(_md, content['tags'])) or '无'),
             f"- 发布版本　v{card['version']}",
             '- 来源编号　' + '、'.join('`' + ref + '`' for ref in content['references'])]
    if 'published' in card:
        lines.append('- 发布时间　' + _date(card['published']))
    lines.extend(['- 导出时间　' + _date(now), '- 有效期至　' + _date(card['expires']), '',
                  '> 本条目由本人复核，仅供个人参考。到期即失效，使用前请回到个人工作区核对最新版本。', '',
                  '## 适用场景', '', _md(content['situation'][0]), '', '## 核对步骤', ''])
    lines.extend(f'{i}. {_md(step)}' for i, step in enumerate(content['steps'], 1))
    return '\n'.join(lines) + '\n'
