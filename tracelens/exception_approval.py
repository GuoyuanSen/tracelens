"""Exception approvals in the caller's Desk transaction. No private ledger rows enter the queue."""
import json
import re

from . import desk as queue
from .demo import DEMO_SOURCE
from .incidents import checked_key, uid
from .models import number
from .tdp import AppError
from .triage import fingerprint
from .vuln_links import canonical_asset_id
from .vuln_store import FIELDS, _text

KINDS = {'accept': '有期风险接受', 'pause': '暂缓整改', 'false_positive': '误报', 'extension': '延期整改'}
PRIORITIES = ('P1', 'P2', 'P3', 'P4', 'pending')
STAGES = ('review', 'expired', 'invalidated')
SENSITIVE = re.compile(r'://|@|(?:\d{1,3}\.){3}\d{1,3}|::|(?:[\da-f]{1,4}:){3}|'
                       r'(?:password|secret|token|api[_-]?key|密码|密钥)\s*[:=]|bearer\s+\S+', re.I)


def _members(desk, people, owner, candidates):
    if not desk.repair_member(people, owner):
        return []
    if not desk.team:
        return [owner]
    if not desk.lead(people, owner):
        return []
    return [name for name in candidates if name != owner and desk.repair_member(people, name, 'reviewer')]


def members(desk, db):
    people = desk.directory(db, repairs=True)
    return _members(desk, people, desk.actor, people)


def _grants(people, names):
    # A revoked and then restored permission must not resurrect an earlier vote.
    return {name: [people[name]['rev'], people[name].get('generation', 0)] for name in names}


def valid(desk, people, job):
    owner, users, votes = job['owner'], job['reviewers'], job['votes']
    minimum = 2 if desk.team and job['priority'] == 'P1' else 1
    return (job['status'] in ('review', 'approved', 'rejected') and job['due'] > queue.now()
            and job['priority'] in PRIORITIES and job['due'] == job['exception']['until']
            and job['independent'] == bool(desk.team) and job['shared'] == bool(desk.team)
            and len(users) == len(set(users)) == job['quorum'] >= minimum
            and len(votes) == len(set(votes)) and set(votes) <= set(users)
            and _members(desk, people, owner, users) == users
            and job['grants'] == _grants(people, [owner, *users]))


def _owner(desk, ex):
    if ex.get('owner') != desk.actor:
        queue.denied()
    return checked_key(ex.get('id'))


def _source(db, scope, ex):
    row = db.execute('SELECT doc FROM inc_vulns WHERE scope=? AND id=?',
                     (scope, checked_key(ex.get('vid')))).fetchone()
    return json.loads(row[0]) if row else {}


def _binding(ex, doc, summary):
    # Only the owner can recheck the private source, including changes between the last
    # vote and activation. Unrelated revisions (bookmarks, notes, model advice) are fine.
    fields = ('id', 'vid', 'owner', 'kind', 'responsible', 'priority', 'reason', 'controls', 'reference',
              'created', 'until', 'review_at', 'reviewers', 'asset_id', 'ip', 'component', 'cve',
              'version', 'order_id', 'prior_due', 'original_due', 'renew_of', 'source', 'basis')
    source = [{k: doc.get(part, {}).get(k) for k in FIELDS if k != 'owner'} for part in ('input', 'row')]
    return fingerprint([{k: ex.get(k) for k in fields}, summary, source,
                        doc.get('conflicting'), doc.get('needs_review', False)])


def _summary(ex, doc):
    kind = ex.get('kind')
    if not isinstance(kind, str) or kind not in KINDS:
        raise AppError('请选择有效的例外类型。')
    until = number(ex.get('until'), queue.now() + 1, 2**53 - 1)
    summary = dict(kind=kind, until=until, review_at=number(ex.get('review_at'), 0, until))
    # Allowlist shared text. Check the private report as well as common addresses
    # and credentials before copying any applicant-supplied text into the shared DB.
    private = set()
    for data in (ex, doc.get('input', {}), doc.get('row', {})):
        for key in ('id', 'vid', 'asset_id', 'ip', 'asset_name', 'node', 'advisory', 'evidence', 'cve', 'title'):
            value = data.get(key)
            if isinstance(value, str) and value:
                private.add(value.casefold())
        stable = canonical_asset_id(data.get('asset_id')).partition('=')[2]
        if stable:
            private.add(stable.casefold())

    def sensitive(text):
        folded = text.casefold()
        return SENSITIVE.search(text) or any(
            re.search(r'(?<![a-z0-9])' + re.escape(v) + r'(?![a-z0-9])', folded)
            if v.isascii() and len(v) < 4 else v in folded for v in private)

    for key, label in (('reason', '申请理由'), ('controls', '补偿措施'), ('reference', '依据编号')):
        value = _text(ex.get(key, ''), 2000, label, multiline=True)
        if sensitive(value):
            raise AppError(f'{label}会共享给审批人，请移除资产标识、地址、凭据和报告原文。')
        summary[key] = value
    if not summary['reason'] or not summary['reference' if kind == 'false_positive' else 'controls']:
        raise AppError('请填写脱敏申请理由和补偿措施或误报依据。')
    review = ex.get('review') or {}
    advice = review.get('advice') if isinstance(review, dict) else None
    if isinstance(advice, str) and len(advice) <= 500 and advice.isprintable() and not sensitive(advice):
        summary['advice'] = advice
    return summary


def submit(desk, db, scope, ex):
    key = _owner(desk, ex)
    users, priority = ex.get('reviewers'), ex.get('priority')
    if priority not in PRIORITIES:
        raise AppError('例外优先级无效。')
    if (not isinstance(users, list) or not users or any(not isinstance(u, str) for u in users)
            or len(set(users)) != len(users)):
        raise AppError('请选择审批人，账号不可重复。')
    if desk.team and priority == 'P1' and len(users) < 2:
        raise AppError('Team 的 P1 例外须由至少两名独立审批人会签。')
    people = desk.directory(db, repairs=True)
    if _members(desk, people, desk.actor, users) != users:
        queue.denied()
    if db.execute('SELECT 1 FROM desk.jobs WHERE scope=? AND owner=? AND run=?',
                  (queue.scope_key(scope), desk.actor, key)).fetchone():
        raise AppError('该申请已有审批任务，请刷新。', 409)
    doc = _source(db, scope, ex)
    if not doc:
        raise AppError('当前账号和数据源下未找到申请所依据的漏洞记录。', 409)
    summary = _summary(ex, doc)
    run = dict(id=key, book_version=1, dry=scope == DEMO_SOURCE, exception=summary,
               binding=_binding(ex, doc, summary), grants=_grants(people, [desk.actor, *users]))
    label = KINDS[summary['kind']] + (' · 独立审批' if desk.team else ' · Local 本人复核')
    node = dict(id=uid(), type='cosign' if len(users) > 1 else 'approve', label=label,
                config=dict(reviewers=list(users), independent=bool(desk.team), priority=priority,
                            minutes=max(1, (summary['until'] - queue.now() + 59) // 60)))
    return desk.create(db, scope, run, node, dict(refs=[], facts=[]), {})


def _job(desk, db, scope, ex):
    row = db.execute('SELECT doc FROM desk.jobs WHERE scope=? AND owner=? AND run=? AND id=?',
                     (queue.scope_key(scope), desk.actor, _owner(desk, ex), checked_key(ex.get('job')))).fetchone()
    job = json.loads(row[0]) if row else None
    if job and job.get('exception') and job['owner'] == desk.actor and job['run'] == ex['id']:
        return job
    return None


def decision(desk, db, scope, ex):
    job = _job(desk, db, scope, ex)
    invalid = dict(state='invalidated', at=queue.now(), actor='system', note='审批依据、权限或期限已变化。')
    if (not job or job['reviewers'] != ex.get('reviewers') or job['priority'] != ex.get('priority')
            or job['binding'] != _binding(ex, _source(db, scope, ex), job['exception'])
            or not valid(desk, desk.directory(db, repairs=True), job)):
        return invalid
    if job['status'] == 'review':
        return dict(state='pending', at=0, actor='', note='')
    votes = [e for e in desk.records(db, scope, job['id']) if e['action'] in ('approve', 'reject')]
    if (not votes or [e['actor'] for e in votes if e['action'] == 'approve'] != job['votes']
            or any(e['actor'] not in job['reviewers'] or e['at'] >= job['due'] for e in votes)
            or len({e['actor'] for e in votes}) != len(votes)):
        return invalid
    final = votes[-1]
    if job['status'] == 'approved':
        if len(job['votes']) != job['quorum']:
            return invalid
    elif final['action'] != 'reject' or len(job['votes']) + 1 != len(votes):
        return invalid
    return dict(state=job['status'], at=job['ended'], actor=final['actor'], note=final['note'])


def cancel_pending(desk, db, scope, job):
    if job and job['status'] == 'review':
        at = queue.now()
        job.update(status='cancelled', votes=[], ended=at, expired=at >= job['due'])
        desk.write(db, scope, job)
        desk.event(db, scope, job, 'cancel', actor='system', recipients=[job['owner']])


def invalidate(desk, db, scope, ex, note):
    # The detailed reason may contain private evidence. Keep it in the owner's ledger.
    cancel_pending(desk, db, scope, _job(desk, db, scope, ex))


def notify(desk, db, scope, ex, stage):
    if stage not in STAGES:
        raise AppError('例外提醒阶段无效。')
    job = _job(desk, db, scope, ex)
    action = 'exception_' + stage
    if job and not any(e['action'] == action for e in desk.records(db, scope, job['id'])):
        desk.event(db, scope, job, action, recipients=[desk.actor], actor='system')
