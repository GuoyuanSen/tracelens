"""Independent, simulation-only signoff in the caller's Desk transaction."""
import json

from . import desk as queue
from .exception_approval import cancel_pending
from .incidents import checked_key
from .models import number
from .tdp import AppError
from .triage import fingerprint


PRIORITIES = ('P1', 'P2', 'P3', 'P4', 'pending')
VOTE_NOTES = {'approve': '仅同意本次离线模拟。', 'reject': '驳回本次离线模拟。'}


def _members(desk, people, owner, candidates):
    if not desk.repair_member(people, owner):
        return []
    if not desk.team:
        return [owner]
    if not desk.lead(people, owner) or not people[owner].get('automate'):
        return []
    return [u for u in candidates if u != owner and desk.repair_member(people, u, 'reviewer')]


def members(desk, db):
    people = desk.directory(db, repairs=True)
    return _members(desk, people, desk.actor, people)


def _grants(people, owner, users):
    # Desk roles and IAM profiles can be revoked and restored independently.
    return {u: [people[u]['rev'], people[u].get('generation', 0)] for u in [owner, *users]}


def valid(desk, people, job):
    """Recheck the full roster at voting time, including people who already signed."""
    owner, users, votes = job['owner'], job['reviewers'], job['votes']
    minimum = 2 if desk.team and job['priority'] == 'P1' else 1
    return (job['status'] in ('review', 'approved', 'rejected') and job['trial'] is True
            and job['rollout'].get('simulation') is True and job['due'] == job['rollout'].get('ends')
            and job['priority'] in PRIORITIES and job['round'] == 1
            and job['independent'] == bool(desk.team) and job['shared'] == bool(desk.team)
            and len(users) == len(set(users)) == job['quorum'] >= minimum
            and len(votes) == len(set(votes)) and set(votes) <= set(users)
            and (len(votes) == len(users)) == (job['status'] == 'approved')
            and _members(desk, people, owner, users) == users
            and job.get('grants') == _grants(people, owner, users))


def _owner(desk, run):
    if run.get('owner') != desk.actor:
        queue.denied()
    return checked_key(run.get('id'))


def _binding(run, summary, grants):
    # Bind the private plan (including its full digest) and wave membership, never
    # the changing simulation results, history, or revision.
    fields = ('id', 'owner', 'name', 'created', 'reviewers', 'starts', 'ends', 'priority', 'plan')
    waves = [[w.get('number'), w.get('vids')] for w in run['waves']]
    return fingerprint([{k: run.get(k) for k in fields}, waves, summary, grants])


def _summary(run):
    plan = run.get('plan')
    if not isinstance(plan, dict) or run.get('priority') not in PRIORITIES or plan.get('priority') != run['priority']:
        raise AppError('请核对模拟计划和优先级。')
    digest = checked_key(plan.get('digest'), 64)
    eligible, waves, items = plan.get('eligible'), run.get('waves'), plan.get('items')
    if (not isinstance(eligible, list) or not 1 <= len(eligible) <= 50
            or not isinstance(items, list) or any(not isinstance(i, dict) for i in items)
            or not isinstance(waves, list) or not waves
            or any(not isinstance(w, dict) or not isinstance(w.get('vids'), list) or not w['vids'] for w in waves)
            or len(waves[0]['vids']) != 1 or [vid for w in waves for vid in w['vids']] != eligible
            or len({checked_key(vid) for vid in eligible}) != len(eligible)):
        raise AppError('请核对模拟范围和批次。')
    if run['priority'] != 'P1' and any(i.get('priority') == 'P1' and i.get('vid') in eligible for i in items):
        raise AppError('包含 P1 的模拟计划须按 P1 审批。')
    starts = number(run.get('starts'), 1, 2**53 - 1)
    ends = number(run.get('ends'), max(starts, queue.now()) + 1, 2**53 - 1)
    return dict(simulation=True, count=len(eligible), batches=[len(w['vids']) for w in waves],
                starts=starts, ends=ends, digest=digest[:12])


def submit(desk, db, scope, run):
    key = _owner(desk, run)
    users = run.get('reviewers')
    if (not isinstance(users, list) or not users or any(not isinstance(u, str) for u in users)
            or len(set(users)) != len(users)):
        raise AppError('请选择审批人，账号不可重复。')
    summary = _summary(run)
    if desk.team and run['priority'] == 'P1' and len(users) < 2:
        raise AppError('Team 的 P1 模拟计划须由至少两名独立审批人会签。')
    people = desk.directory(db, repairs=True)
    if _members(desk, people, desk.actor, users) != users:
        queue.denied()
    if db.execute('SELECT 1 FROM desk.jobs WHERE scope=? AND owner=? AND run=?',
                  (queue.scope_key(scope), desk.actor, key)).fetchone():
        raise AppError('该模拟计划已有审批任务，请刷新。', 409)
    grants = _grants(people, desk.actor, users)
    ticket = dict(id=key, book_version=1, dry=True, rollout=summary, grants=grants,
                  binding=_binding(run, summary, grants))
    label = '整改模拟 · ' + ('独立审批' if desk.team else 'Local 本人审批')
    node = dict(id='rollout', type='cosign' if len(users) > 1 else 'approve', label=label,
                config=dict(reviewers=list(users), independent=bool(desk.team), priority=run['priority'],
                            minutes=max(1, (summary['ends'] - queue.now() + 59) // 60)))
    return desk.create(db, scope, ticket, node, dict(refs=[], facts=[]), {})


def _job(desk, db, scope, run):
    key = _owner(desk, run)
    row = db.execute('SELECT doc FROM desk.jobs WHERE scope=? AND owner=? AND run=? AND id=? AND node=?',
                     (queue.scope_key(scope), desk.actor, key, checked_key(run.get('job')), 'rollout')).fetchone()
    job = json.loads(row[0]) if row else None
    if (job and job.get('rollout') and job['owner'] == desk.actor and job['run'] == key
            and job['id'] == run['job']):
        return job
    return None


def decision(desk, db, scope, run):
    """Only the owner can match the private plan. The run controls window expiry."""
    job = _job(desk, db, scope, run)
    invalid = dict(state='invalidated', at=queue.now(), actor='system', note='模拟计划、审批记录或权限已变化。')
    if (not job or job['reviewers'] != run.get('reviewers') or job['priority'] != run.get('priority')
            or not valid(desk, desk.directory(db, repairs=True), job)
            or job.get('binding') != _binding(run, job['rollout'], job['grants'])):
        return invalid
    events = desk.records(db, scope, job['id'])
    if not events or events[0]['action'] != 'review' or events[0]['actor'] != desk.actor:
        return invalid
    votes = events[1:]
    actors = [e['actor'] for e in votes]
    expected = ['approve'] * len(job['votes']) + (['reject'] if job['status'] == 'rejected' else [])
    if ([e['action'] for e in votes] != expected or actors[:len(job['votes'])] != job['votes']
            or len(set(actors)) != len(actors) or not set(actors) <= set(job['reviewers'])
            or any(e['round'] != 1 or not job['created'] <= e['at'] < job['due'] for e in votes)):
        return invalid
    if job['status'] == 'review':
        return dict(state='pending', at=0, actor='', note='')
    final = votes[-1]
    if type(job.get('ended')) is not int or not job['created'] <= job['ended'] <= final['at']:
        return invalid
    return dict(state=job['status'], at=job['ended'], actor=final['actor'], note=VOTE_NOTES[final['action']])


def invalidate(desk, db, scope, run, note):
    # The cancellation reason may include owner-only report details.
    cancel_pending(desk, db, scope, _job(desk, db, scope, run))
