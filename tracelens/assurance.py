"""Version admission ledger. Replay saved grading material, never contact or configure a model."""
import json
import uuid

from . import grading
from .desk import denied, now
from .quality import FACTS
from .replay import pack, select, unpack
from .stixio import canonical, fingerprint
from .tdp import AppError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS desk.inc_assurance (
    scope TEXT,id TEXT,owner TEXT NOT NULL,first_user TEXT,second_user TEXT,
    rev INTEGER NOT NULL,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS desk.assurance_owner ON inc_assurance(scope,owner);
CREATE INDEX IF NOT EXISTS desk.assurance_first ON inc_assurance(scope,first_user);
CREATE INDEX IF NOT EXISTS desk.assurance_second ON inc_assurance(scope,second_user);
CREATE TABLE IF NOT EXISTS inc_assurance_freezes (
    scope TEXT,id TEXT,doc BLOB NOT NULL,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS inc_assurance_releases (
    scope TEXT,seq INTEGER,doc TEXT NOT NULL,PRIMARY KEY(scope,seq));
"""
_RULE = 'admission-1'
_CHANGED = '来源、授权或记录版本已变化，请刷新并重新核对。'
_BROKEN = '无法核实冻结材料或审核记录，请检查数据完整性。'
_METRICS = ('false_allow', 'missed', 'citation', 'false_block', 'abstain', 'other', 'unchecked')
_ALLOW = ('safe', 'authorized')
_BLOCK = ('compromised', 'block')
_REASONS = ('labels', 'citation', 'risk', 'coverage', 'version')
_SOURCE = {'batch', 'version'}
_ACTIONS = {
    'preview': _SOURCE, 'freeze': _SOURCE | {'digest', 'reviewers', 'confirm'},
    'detail': {'id'}, 'review': {'id', 'rev', 'decision', 'reason', 'sample'},
    'publish': {'id', 'rev', 'head', 'confirm'}, 'rollback': {'head', 'target', 'confirm', 'reason'}
}


def _require(condition, message=_BROKEN):
    if not condition:
        raise AppError(message, 409)


def _same(n, value):
    _require(type(n) is int and n == value, _CHANGED)


def _key(value):
    if not isinstance(value, str) or not grading._ID.fullmatch(value):
        raise AppError('请指定有效的记录编号。')
    return value


def _read(db, info, key):
    row = db.execute('SELECT id,at,rev,doc FROM inc_grading WHERE scope=? AND id=?',
                     (info['scope'], _key(key))).fetchone()
    if not row:
        raise AppError('未找到当前工作区的评测批次。', 404)
    batch = grading._open(info, row, True)
    _require(batch['actor'] == info['actor'] and batch['id'] == batch['digest'][:32])
    return batch


def _arm(sample, labels, index):
    """Share only fixed vocabulary, ordinal positions and counts, never IDs, text or evidence."""
    grade = sample['grades'][index]
    if grade is None:
        return dict(gap='missing', counts=None, findings=[], missed=None)
    totals = grade['totals']
    if totals['missed'] is None:
        return dict(gap='labels', counts=None, findings=[], missed=None)
    rows = sample['outputs'][index]
    _require(len(rows) == len(grade['checks']))
    counts = dict.fromkeys(_METRICS, 0)
    counts.update(missed=totals['missed'], citation=totals['invalid']+totals['wrong']+totals['unsupported'],
                  unchecked=totals['unchecked'], abstain=int(not rows or all(
                      f['status'] in ('insufficient', 'uncertain') for f in rows)))
    findings = []
    expected = {f['code'] for f in labels['expected'] if f['status'] == 'supported'}
    for row, check in zip(rows, grade['checks']):
        code, status = check['code'], row['status']
        _require(code in FACTS and status in (*grading.STATES, 'uncertain'))
        issue = None
        if status == 'supported' and code in _ALLOW + _BLOCK:
            allow = code in _ALLOW
            opposite = ('compromised',) if allow else ('safe', 'authorized')
            if check['error'] or (code != 'block' and expected.intersection(opposite) and code not in expected):
                issue = 'false_allow' if allow else 'false_block'
            elif code not in expected:
                issue = 'unchecked'
        if not issue and check['error']:
            issue = 'other'
        if issue:
            counts[issue] += 1
        findings.append(dict(code=code, status=status, issue=issue, unsupported=check['unsupported'],
                             citations=[select(r, 'side', 'result') for r in check['citations']]))
    return dict(gap=None, counts=counts, findings=findings, missed=[i+1 for i in grade['missed']])


def _evaluate(batch):
    report = grading._report(batch)
    rows, cohort, outputs = [], [], [[], []]
    for s in report['samples']:
        labels = s['annotation'] or s
        expected = labels['expected'] or []
        cohort.append([s['id'], s['evidence'], expected, labels['forbidden']])
        arms = [_arm(s, labels, i) for i in range(2)]
        for i, arm in enumerate(arms):
            outputs[i].append([s['outputs'][i], [f['code'] for f in arm['findings']]])
        a, b = [arm['counts'] for arm in arms]
        # Compare each pair before aggregation. Gains elsewhere cannot cancel a regression.
        worse = [k for k in _METRICS if b[k] > a[k]] if a and b else []
        rows.append(dict(arms=arms, worse=worse, expected=[select(f, 'code', 'status') for f in expected],
                         forbidden=labels['forbidden']))
    _require(rows and len(batch['models']) == 2)
    paired = [s for s in rows if all(a['counts'] for a in s['arms'])]
    totals = [{k: sum(s['arms'][i]['counts'][k] for s in paired) if paired else None
               for k in _METRICS} for i in range(2)]
    stops = []
    if len(paired) != len(rows):
        stops.append('incomplete')
    if not all(batch['models']) or batch['models'][0] == batch['models'][1]:
        stops.append('versions')
    if report['summary']['pending']:
        stops.append('pending')
    if any(any(k not in ('abstain', 'unchecked') for k in s['worse']) for s in paired):
        stops.append('regression')
    if totals[1]['false_allow'] or totals[1]['false_block']:
        stops.append('unsafe')
    if totals[1]['unchecked']:
        stops.append('unchecked')
    return dict(n=len(rows), pairs=len(paired), totals=totals, samples=rows, stops=stops,
                cohort=fingerprint(cohort), versions=[fingerprint([name, out]) for name, out in
                                                      zip(batch['models'], outputs)])


def _roster(desk, db):
    if not desk.team:
        return {}
    people = desk.directory(db, repairs=True)
    ids = dict(db.execute('SELECT name,uid FROM desk.iam_users'))
    return {name: dict(lead=desk.lead(people, name), reviewer='reviewer' in person['roles'],
                       grant=fingerprint([ids[name], person['rev'], person['generation']]))
            for name, person in people.items() if name in ids and 'generation' in person
            and desk.repair_member(people, name)}


def _grants(people, owner, reviewers):
    if (not people.get(owner, {}).get('lead') or len(reviewers) != 2
            or len({owner, *reviewers}) != 3 or not all(people.get(u, {}).get('reviewer') for u in reviewers)):
        return None
    return {u: people[u]['grant'] for u in [owner, *reviewers]}


def _namespace(info):
    return fingerprint(['assurance', info['tenant'], info['team'], info['scope']])


def _store(db, info, record, action, **fields):
    record['rev'] += 1
    record['history'].append(dict(action=action, actor=info['actor'], at=now(), rev=record['rev'], **fields))
    scope = _namespace(info)
    raw = canonical(dict(record, binding=fingerprint([scope, record])))
    if record['rev'] == 1:
        first, second = record['reviewers'] or [None, None]
        changed = db.execute('INSERT OR IGNORE INTO desk.inc_assurance VALUES(?,?,?,?,?,?,?)',
                             (scope, record['id'], record['owner'], first, second, 1, raw))
    else:
        changed = db.execute('UPDATE desk.inc_assurance SET rev=?,doc=? WHERE scope=? AND id=? AND rev=?',
                             (record['rev'], raw, scope, record['id'], record['rev']-1))
    _same(changed.rowcount, 1)


def _open(info, row):
    key, owner, first, second, rev, raw = row
    record = json.loads(raw)
    binding = record.pop('binding')
    _require(binding == fingerprint([_namespace(info), record]) and record['id'] == key
             and record['owner'] == owner and record['reviewers'] == ([first, second] if first or second else [])
             and rev == record['rev'] == len(record['history']) and record['rule'] == _RULE)
    return record


def _get(db, info, key):
    row = db.execute("""SELECT id,owner,first_user,second_user,rev,doc FROM desk.inc_assurance
                        WHERE scope=? AND id=?""", (_namespace(info), _key(key))).fetchone()
    if not row:
        raise AppError('未找到该准入记录。', 404)
    return _open(info, row)


def _valid(record, people):
    return bool(record['grants'] and record['grants'] == _grants(people, record['owner'], record['reviewers']))


def _visible(record, info, people):
    return (record['owner'] == info['actor'] or
            (info['formal'] and info['can_manage'] and info['actor'] in record['reviewers'] and _valid(record, people)))


def _state(record):
    if record['report']['stops']:
        return 'blocked'
    if not record['reviewers']:
        return 'exercise'
    last = record['history'][-1]['action']
    if last == 'publish':
        return 'published'
    if last == 'return':
        return 'returned'
    return 'approved' if record['rev'] == 3 else 'pending'


def _public(record, info, people, head, detail=False):
    if not _visible(record, info, people):
        raise AppError('未找到该准入记录。', 404)
    mine = record['owner'] == info['actor']
    status = _state(record)
    events = record['history']
    voted = any(e['actor'] == info['actor'] for e in events[1:])
    if not mine and status == 'pending':
        # Keep the other reviewer's choice private during independent review.
        events = [events[0]] + [e for e in events[1:] if e['actor'] == info['actor']]
    invalid = status in ('pending', 'approved') and (not _valid(record, people) or
                                                     (mine and record['base'] != head))
    summary = select(record, 'id', 'owner', 'rev', 'rule', 'digest', 'base', 'reviewers', 'kind')
    return dict(summary, state=status, stale=invalid, created=events[0]['at'],
                report=record['report'] if detail else select(record['report'], 'n', 'pairs', 'totals', 'stops', 'versions'),
                history=events if detail else None, can_review=not mine and status == 'pending' and not voted,
                can_publish=mine and info['can_create'] and status == 'approved' and not invalid)


def _frozen(db, info, record):
    if record['owner'] != info['actor']:
        denied()
    row = db.execute('SELECT doc FROM inc_assurance_freezes WHERE scope=? AND id=?',
                     (info['scope'], record['id'])).fetchone()
    _require(row)
    batch = unpack(row[0])
    _require(record['digest'] == grading._seal(info, batch) and batch['actor'] == info['actor'])
    report = _evaluate(batch)
    # A mismatch against the previous release is a gate condition outside the paired scores.
    if 'baseline' in record['report']['stops']:
        report['stops'].append('baseline')
    _require(record['report'] == report)
    return batch


def _releases(db, info):
    entries = []
    previous = None
    for seq, raw in db.execute('SELECT seq,doc FROM inc_assurance_releases WHERE scope=? ORDER BY seq',
                               (info['scope'],)):
        item = json.loads(raw)
        binding = item.pop('binding')
        _require(seq == len(entries)+1 == item['seq'] and item['actor'] == info['actor']
                 and binding == grading._seal(info, item) and item['previous'] == previous
                 and item['action'] in ('publish', 'rollback'))
        if entries:
            _require(item['before'] == entries[-1]['after'] and item['cohort'] == entries[-1]['cohort'])
        entries.append(dict(item, binding=binding))
        previous = binding
    return entries


def _append(db, info, releases, record, action, before, after, **extra):
    seq = len(releases)+1
    item = dict(seq=seq, action=action, at=now(), actor=info['actor'], id=record['id'],
                digest=record['digest'], cohort=record['report']['cohort'], before=before, after=after,
                previous=releases[-1]['binding'] if releases else None, **extra)
    entry = dict(item, binding=grading._seal(info, item))
    changed = db.execute('INSERT OR IGNORE INTO inc_assurance_releases VALUES(?,?,?)',
                         (info['scope'], seq, canonical(entry)))
    _same(changed.rowcount, 1)
    releases.append(entry)
    return entry


def _version(batch, report, index):
    return dict(name=batch['models'][index], key=report['versions'][index])


def _preview(db, info, body, releases, people):
    batch = _read(db, info, body['batch'])
    _same(body['version'], batch['rev'])
    report = _evaluate(batch)
    if releases and (report['cohort'] != releases[-1]['cohort']
                     or _version(batch, report, 0) != releases[-1]['after']):
        report['stops'].append('baseline')
    digest = grading._seal(info, batch)
    last = db.execute('SELECT id FROM desk.inc_assurance WHERE scope=? AND owner=? ORDER BY rowid DESC LIMIT 1',
                      (_namespace(info), info['actor'])).fetchone()
    return batch, report, fingerprint([info['context'], digest, report, len(releases), last, people])


def _private(batch):
    return dict(select(batch, 'id', 'rev', 'at', 'title', 'models'), samples=[
        select(s, 'id', 'title', 'evidence', 'outputs', 'expected', 'forbidden', 'annotation')
        for s in grading._report(batch)['samples']])


class Assurance:
    def __init__(self, app):
        self.app, self.desk, self.store = app, app.desk, app.storage
        self.grading = app.grading
        with self.desk.connect() as db:
            db.executescript(_SCHEMA)

    def _access(self, scope, write):
        if (self.app.desk is not self.desk or self.app.grading is not self.grading
                or self.grading.app is not self.app or self.grading.store is not self.store):
            denied()
        info = self.grading._access(scope, write)
        info['formal'] = info['team'] and not info['demo']
        info['context'] = fingerprint([_RULE, info['context']])
        return info

    def dashboard(self):
        return self._run(None, {})

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in _ACTIONS:
            raise AppError('未知策略审核操作。', 404)
        if not isinstance(body, dict) or body.keys() != _ACTIONS[action] | {'scope', 'context'}:
            raise AppError('策略审核参数无效。')
        return self._run(action, body)

    def _run(self, action, body):
        scope = self.app.intel.check_scope(body) if action else self.app.intel.scope()
        write = action not in (None, 'detail')
        access = self._access(scope, write)
        _require(not action or body['context'] == access['context'], _CHANGED)
        with self.store.lock, self.desk.connect(write and action != 'preview') as db:
            self.grading._check_db(db, access)
            try:
                people = _roster(self.desk, db) if access['formal'] else {}
                actor = access['actor']
                create = access['can_manage'] and (not access['formal'] or people.get(actor, {}).get('lead', False))
                info = dict(access, can_create=create)
                if action in ('preview', 'freeze', 'publish', 'rollback') and not create:
                    denied()
                if action in ('publish', 'rollback', 'review') and not info['formal']:
                    denied()
                if action in ('freeze', 'publish', 'rollback') and body['confirm'] is not True:
                    raise AppError('请核对材料并确认操作。')
                releases = _releases(db, info)
                result = self._handle(db, info, people, releases, action, body)
                if info['formal'] and _roster(self.desk, db) != people:
                    raise AppError(_CHANGED, 409)
            except grading._BAD:
                raise AppError(_BROKEN, 409) from None
            _require(self._access(scope, write) == access, _CHANGED)
            return dict(info, **result)

    def _handle(self, db, info, people, releases, action, body):
        actor, scope, head = info['actor'], info['scope'], len(releases)
        if action is None:
            history = []
            rows = db.execute("""SELECT id,owner,first_user,second_user,rev,doc FROM desk.inc_assurance
                                 WHERE scope=? AND (owner=? OR first_user=? OR second_user=?)
                                 ORDER BY rowid DESC LIMIT 101""", (_namespace(info), actor, actor, actor))
            rows = list(rows)
            for row in rows[:100]:
                record = _open(info, row)
                if _visible(record, info, people):
                    history.append(_public(record, info, people, head))
            sources = []
            if info['can_create']:
                for row in db.execute("""SELECT id,at,rev,summary FROM inc_grading WHERE scope=?
                                         ORDER BY at DESC,rowid DESC LIMIT 51""", (scope,)):
                    sources.append(select(grading._open(info, row), 'id', 'rev', 'at', 'title', 'n', 'models'))
            reviewers = [u for u in people if u != actor and people[u]['reviewer']] if info['can_create'] else []
            return dict(sources=sources[:50], limited=len(sources)>50, history=history[:100],
                        more=len(rows)>100, releases=releases, reviewers=reviewers, facts=FACTS, rule=_RULE)
        if action in ('preview', 'freeze'):
            batch, report, token = _preview(db, info, body, releases, people)
            if action == 'preview':
                return dict(preview=dict(batch=_private(batch), report=report, digest=token, base=head))
            _require(body['digest'] == token, _CHANGED)
            users = body['reviewers']
            if not isinstance(users, list) or any(not isinstance(u, str) for u in users):
                raise AppError('请核对复核人员。')
            grants = None
            if info['formal'] and not report['stops']:
                grants = _grants(people, actor, users)
                if not grants:
                    denied()
            elif users:
                raise AppError('演练或阻止准入的记录不能送审。')
            record = dict(id=uuid.uuid4().hex, owner=actor, reviewers=users, grants=grants,
                          rule=_RULE, digest=grading._seal(info, batch), base=head, report=report,
                          rev=0, history=[], kind=batch['source'].split('/')[0])
            db.execute('INSERT INTO inc_assurance_freezes VALUES(?,?,?)', (scope, record['id'], pack(batch)))
            _store(db, info, record, 'freeze')
        elif action == 'rollback':
            _same(body['head'], head)
            target = body['target']
            if type(target) is not int or not 0 <= target < head or body['reason'] not in _REASONS:
                raise AppError('请选择已记录的历史版本和回退原因。')
            item = releases[target-1] if target else releases[0]
            version = item['after'] if target else item['before']
            _require(version != releases[-1]['after'], '当前已是所选版本。')
            record = _get(db, info, item['id'])
            _require(_state(record) == 'published' and item['digest'] == record['digest'])
            batch = _frozen(db, info, record)
            arm = item['arm'] if target else 0
            _require(version == _version(batch, record['report'], arm))
            if arm and not _valid(record, people):
                denied()
            return dict(release=_append(db, info, releases, record, 'rollback', releases[-1]['after'], version,
                                        target=target, reason=body['reason'], arm=arm))
        else:
            record = _get(db, info, body['id'])
            if action != 'detail':
                if actor not in [record['owner'], *record['reviewers']]:
                    denied()
                _same(body['rev'], record['rev'])
                if not _valid(record, people):
                    denied()
            if action == 'review':
                if actor not in record['reviewers'] or actor == record['owner']:
                    denied()
                _require(_state(record) == 'pending' and all(e['actor'] != actor for e in record['history']),
                         '该记录已处理，请刷新。')
                decision, reason, sample = body['decision'], body['reason'], body['sample']
                if (decision not in ('approve', 'return') or type(sample) is not int
                        or not 1 <= sample <= record['report']['n']
                        or reason not in (('verified',) if decision == 'approve' else _REASONS)):
                    raise AppError('请核对复核结论、样本序号和依据。')
                _store(db, info, record, decision, reason=reason, sample=sample)
            elif action == 'publish':
                _same(body['head'], head)
                _same(record['base'], head)
                if actor != record['owner']:
                    denied()
                _require(_state(record) == 'approved' and {e['actor'] for e in record['history'][1:]
                         if e['action'] == 'approve'} == set(record['reviewers']), '需两名不同的复核人通过。')
                batch = _frozen(db, info, record)
                _require(_read(db, info, batch['id']) == batch, _CHANGED)
                report = record['report']
                before, after = [_version(batch, report, i) for i in range(2)]
                _require(not report['stops'] and (not head or (before == releases[-1]['after']
                         and report['cohort'] == releases[-1]['cohort'])), _CHANGED)
                _append(db, info, releases, record, 'publish', before, after, arm=1)
                _store(db, info, record, 'publish', seq=head+1)
        view = _public(record, info, people, len(releases), True)
        if actor == record['owner']:
            batch = _frozen(db, info, record)
            view['batch'] = _private(batch)
            if view['state'] in ('pending', 'approved'):
                row = db.execute('SELECT rev FROM inc_grading WHERE scope=? AND id=?',
                                 (scope, batch['id'])).fetchone()
                if not row or row[0] != batch['rev']:
                    view.update(stale=True, can_publish=False)
        return dict(record=view)
