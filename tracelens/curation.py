"""Team knowledge review. Only a separately authored, versioned projection is shared."""
from contextlib import closing, contextmanager
import json
import re
import sqlite3
import uuid

from . import hub, knowledge_cards, knowledge_search, runbooks
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .identity import USER
from .incidents import checked_key
from .memory_index import pack
from .tdp import AppError
from .triage import fingerprint


SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_curation_drafts(
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS desk.inc_curation(
    scope TEXT,id TEXT,version INTEGER,doc TEXT NOT NULL,PRIMARY KEY(scope,id,version));
"""
CHANGED = '版本或授权已变化，请刷新后重新核对。'
INVALID = '无法核对共享记录，请联系管理员检查数据。'
UNAVAILABLE = '个人来源已变更、过期或不可用，请重新选择。'
CONTEXT = {'scope', 'actor', 'workspace'}
KEY = {'id', 'rev', 'version'}
DECISION = {*KEY, 'confirm', 'note'}
ACTIONS = {'draft': {'source', 'content'}, 'submit': {*KEY, 'confirm', 'reviewer'},
           'approve': DECISION, 'reject': DECISION, 'withdraw': DECISION,
           'search': {'q'}, 'cite': KEY}
STATES = {'submit': 'pending', 'approve': 'published', 'reject': 'rejected', 'withdraw': 'withdrawn'}
PROSE = (('title', 80, '共享标题'), ('situation', 240, '适用范围'), ('steps', 600, '核对方法'))
KINDS = {'runbook': '运营知识', 'evidence': '调查证据卡'}
MAX_EVIDENCE = 200
MAX_CASES = 20
DEFAULT_TENANT = 'default'  # Reserved for the one-time SQLite import.


def _require(value, message=INVALID):
    if not value:
        raise AppError(message, 409)


def _content(value):
    if (not isinstance(value, dict) or value.keys() != {'title', 'situation', 'steps', 'audience', 'expires'}
            or value['audience'] not in ('team', 'leads') or not knowledge_cards._seconds(value['expires'])):
        raise AppError('请填写脱敏版本、适用范围、可见成员和有效期。')
    result = {k: knowledge_cards._text(value[k], size, label) for k, size, label in PROSE}
    return dict(result, expires=value['expires'], audience=value['audience'])


def _source_key(ws, kind, key, data, **extra):
    ref = dict(kind=kind, id=key, **extra)
    return dict(ref, stamp=fingerprint([ws, ref, data]))


def _evidence(ws, key, sid, event):
    provenance = event.get('provenance') or {}
    _require(re.fullmatch('E[0-9]{3}', event['ref']) and isinstance(event['raw'], dict)
             and provenance.get('source') == ws.scope and provenance.get('sha256') == fingerprint(event['raw']),
             UNAVAILABLE)
    return _source_key(ws, 'evidence', key, event, snapshot=sid, ref=event['ref'])


def _book_space(db, ws):
    # Personal Runbooks use the PostgreSQL slug, not the stable IAM org id.
    # Never broaden their own read policy after an offline import.
    return ws._replace(tenant=getattr(db, 'tenant', ws.tenant))


def _sources(db, ws, at):
    choices = []
    for card in runbooks._items(db, _book_space(db, ws)):
        if knowledge_search._state(card, at) == 'published':
            key = knowledge_search._identity(card)
            choices.append(dict(source=_source_key(ws, 'runbook', key, card), label=card['title'],
                                version=card['version'], expires=card['expires']))
    # These labels and selectors go only to the author. Do not sync a source,
    # index cases, or copy a raw event to either curation table.
    field = "document::jsonb->>'source'" if hasattr(db, 'tenant') else "json_extract(document,'$.source')"
    cases = db.execute(f"""SELECT id,document FROM cases WHERE {field}=?
                           ORDER BY updated_at DESC,rowid DESC LIMIT ?""", (ws.scope, MAX_CASES + 1))
    count, incomplete = 0, False
    for number, (key, raw) in enumerate(cases):
        if number == MAX_CASES:
            return choices, True, incomplete
        case = json.loads(raw)
        _require(case['id'] == checked_key(key) and case['source'] == ws.scope)
        for snap in reversed(case['snapshots']):
            sid = checked_key(snap['id'])
            for event in snap['analysis']['evidence']:
                if count == MAX_EVIDENCE:
                    return choices, True, incomplete
                try:
                    source = _evidence(ws, key, sid, event)
                except AppError:
                    # A legacy or modified snapshot must not prevent the owner
                    # from withdrawing an existing release.
                    incomplete = True
                    continue
                choices.append(dict(source=source, label=event['name'][:80], at=event['time']))
                count += 1
    return choices, False, incomplete


def _verify_source(db, ws, ref, content):
    """Check the exact private release or evidence, even after the picker window moves."""
    if not isinstance(ref, dict) or ref.get('kind') not in tuple(KINDS):
        raise AppError('请选择本人的知识条目或证据卡。')
    key = checked_key(ref.get('id'))
    if ref['kind'] == 'runbook':
        row = db.execute('SELECT doc FROM inc_runbooks WHERE scope=? AND id=?', (ws.scope, key)).fetchone()
        card = runbooks._decode(_book_space(db, ws), key, row[0]) if row else None
        _require(card and knowledge_search._state(card, now()) == 'published'
                 and ref == _source_key(ws, 'runbook', key, card), UNAVAILABLE)
        if content['expires'] > card['expires']:
            raise AppError('共享期限不能超过个人知识的有效期。')
        private = [card['title'], card['situation'], *card['steps'], *card['references']]
    else:
        sid = checked_key(ref.get('snapshot'))
        row = db.execute('SELECT document FROM cases WHERE id=?', (key,)).fetchone()
        case = json.loads(row[0]) if row else None
        _require(case and case['source'] == ws.scope and case['id'] == key, UNAVAILABLE)
        events = [e for s in case['snapshots'] if s['id'] == sid for e in s['analysis']['evidence']
                  if e['ref'] == ref.get('ref')]
        _require(len(events) == 1 and ref == _evidence(ws, key, sid, events[0]), UNAVAILABLE)
        private = [case['title'], events[0]['ref'], events[0]['name'], events[0].get('indicator')]
    # Prevent pasting a private paragraph or reference into the separate release.
    for k, _, _ in PROSE:
        value = knowledge_search._fold(content[k])
        if any(x and (text := knowledge_search._fold(x)) and
               (value == text or len(text) >= 4 and text in value) for x in private):
            raise AppError('请改写个人原文，移除来源编号和原始证据。')


def _encode(scope, doc):
    return pack(dict(doc, binding=fingerprint([scope, doc])))


def _decode(scope, key, raw):
    doc = json.loads(raw)
    binding = doc.pop('binding')
    _require(doc['id'] == key and binding == fingerprint([scope, doc]) and _content(doc['content']) == doc['content'])
    return doc


def _draft(db, ws, key):
    row = db.execute('SELECT doc FROM inc_curation_drafts WHERE scope=? AND id=?', (ws.scope, key)).fetchone()
    return (_decode(ws, key, row[0]), row[0]) if row else (None, None)


def _save(db, ws, draft, prior):
    data, key = _encode(ws, draft), draft['id']
    if prior is None:
        result = db.execute('INSERT OR IGNORE INTO inc_curation_drafts VALUES(?,?,?)', (ws.scope, key, data))
    else:
        result = db.execute('UPDATE inc_curation_drafts SET doc=? WHERE scope=? AND id=? AND doc=?',
                            (data, ws.scope, key, prior))
    _require(result.rowcount == 1, CHANGED)


def _release(scope, key, version, raw):
    doc = _decode(scope, key, raw)
    history = doc['history']
    actions = [e['action'] for e in history]
    _require(doc['version'] == version and doc['owner'] != doc['reviewer'] and
             actions in (['submit'], ['submit', 'reject'], ['submit', 'approve'],
                         ['submit', 'withdraw'], ['submit', 'approve', 'withdraw']) and
             doc['state'] == STATES[actions[-1]] and all(
                 e['actor'] == doc['owner' if e['action'] in ('submit', 'withdraw') else 'reviewer']
                 and e['rev'] == doc['rev'] - len(history) + i + 1 for i, e in enumerate(history)))
    return doc


def _transition(db, scope, doc, action, actor, note='', prior=None):
    doc.update(rev=doc['rev'] + 1, state=STATES[action])
    doc['history'].append(dict(actor=actor, action=action, at=now(), rev=doc['rev'], note=note))
    data = _encode(scope, doc)
    args = (scope, doc['id'], doc['version'])
    if prior is None:
        result = db.execute('INSERT OR IGNORE INTO desk.inc_curation VALUES(?,?,?,?)', (*args, data))
    else:
        result = db.execute('UPDATE desk.inc_curation SET doc=? WHERE scope=? AND id=? AND version=? AND doc=?',
                            (data, *args, prior))
    _require(result.rowcount == 1, CHANGED)


def _member(person, role):
    if not person or person.get('readonly') or 'auditor' in person['roles']:
        return False
    if role == 'review':
        return 'reviewer' in person['roles']
    lead = person['admin'] or 'lead' in person['roles']
    author = lead or 'analyst' in person['roles']
    return {'leads': lead, 'author': author, 'team': author or 'reviewer' in person['roles']}[role]


def _check_key(doc, body):
    if not doc or doc['id'] != body['id']:
        raise AppError('未找到当前版本。', 404)
    _require(all(type(body[k]) is int and body[k] == doc[k] for k in ('rev', 'version')), CHANGED)


@contextmanager
def _author_db(app, db, author):
    # Only called for a stored, currently authorized author. Never construct a
    # workspace, start its workers or take an account/path from the requester.
    team = app.desk.team
    if author == app.desk.actor:
        yield db
    elif team.space:
        with team.space.db.connect(team.space.slug, author) as private:
            yield private
    else:
        directory = team.root / author
        path = directory / 'cases.sqlite3'
        _require(USER.fullmatch(author) and not directory.is_symlink() and not path.is_symlink() and path.is_file(),
                 UNAVAILABLE)
        with closing(sqlite3.connect(path.absolute().as_uri() + '?mode=ro', uri=True)) as private:
            private.execute('PRAGMA trusted_schema=OFF')
            private.execute('BEGIN')
            yield private


class _Session:
    def __init__(self, app, db, scope):
        self.app, self.db = app, db
        desk, team = app.desk, app.desk.team
        viewer = hub._viewer(app, scope)
        actor = self.actor = viewer.actor
        self.team = bool(team)
        org = team.identity.org_id if team else None
        tenant = team.space.slug if team and team.space else None
        if hasattr(db, 'tenant') and (db.tenant != tenant or db.account != actor):
            denied()
        # The offline importer keeps the original IAM org and moves it into
        # the reserved default tenant. Preserve its draft and evidence bindings.
        self.ws = runbooks._Workspace(scope, actor, org if tenant == DEFAULT_TENANT else viewer.tenant)
        self.scope = scope_key(pack([org, None if tenant == DEFAULT_TENANT else tenant, scope]))
        people = self.people = desk.directory(db, repairs=True)
        if team:
            uids = dict(db.execute('SELECT name,uid FROM desk.iam_users WHERE enabled=1'))
            for name, p in people.items():
                if not uids.get(name) or 'generation' not in p:
                    p['readonly'] = True
                p['uid'] = uids.get(name)
        self.me = people[actor]
        permitted = self.team and viewer.investigate and team.identity.permits(actor, 'investigate')
        self.author = not team or permitted and _member(self.me, 'author')
        self.review = permitted and _member(self.me, 'review')
        self.read = permitted and _member(self.me, 'team')
        self.audit = self.team and (viewer.admin or 'auditor' in self.me['roles'])
        self.context = dict(scope=scope, actor=actor, tenant=tenant, org_id=org, team=self.team,
                            workspace=fingerprint([self.ws, viewer.generation, self.me, org, tenant]))
        self.grants = {name: fingerprint(p) for name, p in people.items()}

    def _valid(self, doc):
        owner, reviewer = doc['owner'], doc['reviewer']
        if doc['content']['expires'] <= now():
            return 'expired'
        if (not _member(self.people.get(owner), 'author') or not _member(self.people.get(reviewer), 'review')
                or doc['grants'] != [self.grants[owner], self.grants[reviewer]]):
            return 'revoked'
        ws = self.ws._replace(actor=owner)
        try:
            with _author_db(self.app, self.db, owner) as db:
                draft, _ = _draft(db, ws, doc['id'])
                _require(draft and fingerprint(draft) == doc['basis'] and draft['content'] == doc['content'])
                _verify_source(db, ws, draft['source'], draft['content'])
        except AppError as exc:
            if exc.status not in (400, 404, 409):
                raise
            return 'stale'
        return 'active'

    def _rows(self):
        for key, version, raw in self.db.execute(
                'SELECT id,version,doc FROM desk.inc_curation WHERE scope=? ORDER BY rowid DESC', (self.scope,)):
            yield _release(self.scope, key, version, raw)

    def dashboard(self):
        result = dict(can_draft=self.author, can_review=self.review, can_search=self.read, can_audit=self.audit,
                      sources=[], truncated=False, incomplete=False, reviewers=[], mine=[], pending=[], audit=[])
        drafts = {}
        if self.author:
            result['sources'], result['truncated'], result['incomplete'] = _sources(self.db, self.ws, now())
            drafts = {key: _decode(self.ws, key, raw) for key, raw in self.db.execute(
                'SELECT id,doc FROM inc_curation_drafts WHERE scope=? ORDER BY rowid DESC', (self.ws.scope,))}
            if self.team:
                result['reviewers'] = [n for n, p in self.people.items() if n != self.actor and _member(p, 'review')]
        if self.team and (self.audit or self.author or self.review):
            for doc in self._rows():
                key = doc['id']
                own = self.author and doc['owner'] == self.actor
                assigned = self.review and doc['reviewer'] == self.actor
                if self.audit or own or assigned:
                    for e in doc['history']:
                        result['audit'].append(dict(id=key, version=doc['version'], kind=doc['kind'],
                                                    **{k: e[k] for k in ('action', 'rev', 'actor', 'at')}))
                if own and key in drafts and drafts[key]['version'] == doc['version']:
                    draft = drafts[key]
                    draft.update({k: doc[k] for k in ('rev', 'state', 'reviewer', 'history')})
                    if doc['state'] in ('pending', 'published'):
                        draft['availability'] = self._valid(doc)
                elif assigned and doc['state'] == 'pending' and self._valid(doc) == 'active':
                    result['pending'].append({k: doc[k] for k in (*KEY, 'owner', 'kind', 'content')})
        for draft in drafts.values():
            if draft['state'] == 'draft':
                try:
                    _verify_source(self.db, self.ws, draft['source'], draft['content'])
                    draft['availability'] = 'active' if draft['content']['expires'] > now() else 'expired'
                except AppError:
                    draft['availability'] = 'stale'
        result['mine'] = list(drafts.values())
        result['audit'].sort(key=lambda e: (e['at'], e['rev']), reverse=True)
        return result

    def _latest(self, key):
        row = self.db.execute('''SELECT version,doc FROM desk.inc_curation
            WHERE scope=? AND id=? ORDER BY version DESC LIMIT 1''', (self.scope, key)).fetchone()
        return (_release(self.scope, key, *row), row[1]) if row else (None, None)

    def draft(self, body):
        if not self.author:
            denied()
        prior, version, rev = None, 1, 1
        key = body.get('id', uuid.uuid4().hex)
        if 'id' in body:
            current, prior = _draft(self.db, self.ws, key)
            if current is None:
                raise AppError('未找到个人草稿。', 404)
            last, _ = self._latest(key)
            if last and last['version'] == current['version']:
                _check_key(last, body)
                _require(last['owner'] == self.actor and last['state'] in ('rejected', 'withdrawn'),
                         '请先撤回当前版本。')
                version, rev = last['version'] + 1, last['rev'] + 1
            else:
                _check_key(current, body)
                version, rev = current['version'], current['rev'] + 1
        content = _content(body['content'])
        if content['expires'] <= now():
            raise AppError('请选择将来的到期时间。')
        _verify_source(self.db, self.ws, body['source'], content)
        draft = dict(id=key, rev=rev, version=version, source=body['source'], content=content,
                     state='draft', kind=body['source']['kind'])
        _save(self.db, self.ws, draft, prior)
        return draft

    def submit(self, body):
        if not self.author:
            denied()
        reviewer = body['reviewer']
        if (not isinstance(reviewer, str) or reviewer == self.actor
                or not _member(self.people.get(reviewer), 'review')):
            denied()
        draft, _ = _draft(self.db, self.ws, body['id'])
        _check_key(draft, body)
        last, _ = self._latest(body['id'])
        _require(draft['version'] == (last['version'] + 1 if last else 1) and
                 (not last or last['state'] in ('rejected', 'withdrawn')), CHANGED)
        _verify_source(self.db, self.ws, draft['source'], draft['content'])
        doc = dict({k: draft[k] for k in (*KEY, 'kind', 'content')}, basis=fingerprint(draft),
                   owner=self.actor, reviewer=reviewer, grants=[self.grants[self.actor], self.grants[reviewer]],
                   history=[])
        _transition(self.db, self.scope, doc, 'submit', self.actor)
        return doc

    def decide(self, action, body):
        withdraw = action == 'withdraw'
        if not (self.author if withdraw else self.review):
            denied()
        doc, prior = self._latest(body['id'])
        if doc and self.actor != doc['owner' if withdraw else 'reviewer']:
            denied()
        _check_key(doc, body)
        _require(doc['state'] == 'pending' or withdraw and doc['state'] == 'published', CHANGED)
        if not withdraw:
            _require(self._valid(doc) == 'active', CHANGED)
        note = knowledge_cards._text(body['note'], 180, '操作说明')
        _transition(self.db, self.scope, doc, action, self.actor, note, prior)
        return doc

    def _visible(self, doc):
        return (doc['state'] == 'published' and _member(self.me, doc['content']['audience'])
                and self._valid(doc) == 'active')

    def search(self, query):
        if not self.read:
            denied()
        terms = knowledge_search._query(query)
        items = []
        for doc in self._rows():
            content = doc['content']
            if doc['state'] != 'published' or not _member(self.me, content['audience']):
                continue
            fields = dict(title=[content['title']], category=[KINDS[doc['kind']]], situation=[content['situation']],
                          steps=[content['steps']], references=[], tags=[])
            rank = knowledge_search._rank(fields, terms)
            if rank and self._visible(doc):
                score, matched = rank
                items.append(dict({k: doc[k] for k in (*KEY, 'kind')}, score=score, matched=matched,
                                  **{k: content[k] for k in ('title', 'situation', 'audience', 'expires')}))
        items.sort(key=lambda r: (-r['score'], r['title'], r['id']))
        return dict(items=items[:100], truncated=len(items) > 100)

    def cite(self, body):
        if not self.read:
            denied()
        doc, _ = self._latest(body['id'])
        if not doc or not self._visible(doc):
            raise AppError('该版本当前不可引用，请重新查找。', 404)
        _check_key(doc, body)
        return {k: doc[k] for k in (*KEY, 'kind', 'content')}


class Curation:
    def __init__(self, app):
        self.app = app
        with app.desk.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _session(self, scope, request=None):
        app = self.app
        try:
            # Desk serializes review and withdrawal with source edits and IAM
            # changes. Resolve grants again before exposing a result or committing.
            with app.desk.connect(request is not None) as db:
                session = _Session(app, db, scope)
                if request is not None:
                    if request.get('actor') != session.actor:
                        denied()
                    app.vulns.check(scope, 'investigate')
                    _require(request.get('workspace') == session.context['workspace'], CHANGED)
                yield session
                current = _Session(app, db, scope)
                if (session.context != current.context or session.grants != current.grants
                        or (session.author, session.read, session.review) != (current.author, current.read, current.review)):
                    denied()
                if request is not None:
                    app.vulns.check(scope, 'investigate')
        except (KeyError, AttributeError, TypeError, ValueError, sqlite3.DatabaseError) as exc:
            raise AppError(INVALID, 409) from exc

    def dashboard(self):
        with self._session(self.app.intel.scope()) as session:
            data = session.dashboard()
            return dict(session.context, **data, now=now(), demo=session.ws.scope == DEMO_SOURCE)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知知识共享操作。', 404)
        if not isinstance(body, dict):
            raise AppError('请核对知识共享参数。')
        scope = self.app.intel.check_scope(body)
        with self._session(scope, body) as session:
            if not session.team and action != 'draft':
                denied()
            fields = CONTEXT | ACTIONS[action]
            if action == 'draft' and 'id' in body:
                fields |= KEY
            if body.keys() != fields or 'confirm' in fields and body['confirm'] is not True:
                raise AppError('请核对操作参数并明确确认。')
            if 'id' in fields:
                checked_key(body['id'])
            if action == 'search':
                result = session.search(body['q'])
                _require(all(i['expires'] > now() for i in result['items']), CHANGED)
            else:
                if action == 'draft':
                    doc = session.draft(body)
                elif action == 'submit':
                    doc = session.submit(body)
                elif action == 'cite':
                    doc = session.cite(body)
                else:
                    doc = session.decide(action, body)
                if action != 'withdraw':
                    _require(doc['content']['expires'] > now(), '共享期限已过，请重新核对。')
                result = doc if action == 'cite' else {k: doc[k] for k in (*KEY, 'state')}
            return dict(session.context, now=now(), **result)
