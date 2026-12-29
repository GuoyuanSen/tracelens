"""Project a private repair order into a minimal task in the caller's Desk transaction."""
import json

from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .incidents import checked_key, uid
from .models import number, string
from .tdp import AppError


def members(desk,db):
    people=desk.directory(db,repairs=True)
    me=desk.actor
    if not desk.repair_member(people,me):
        return []
    if not desk.team or not desk.lead(people,me):
        return [me]
    return [me]+[name for name in people if name!=me and desk.repair_member(people,name,'analyst')]


def _owner(desk,order):
    if order.get('owner',desk.actor)!=desk.actor:
        denied()
    return checked_key(order.get('id'))


def assign(desk,db,scope,order):
    key=_owner(desk,order)
    who=order.get('assignee')
    if who not in members(desk,db):
        denied()
    priority=order.get('priority')
    if priority not in ('P1','P2','P3','P4'):
        raise AppError('整改优先级无效。')
    # Never pass the order itself, private history, report fields or evidence to Desk.
    run=dict(id=key,book_version=1,dry=scope==DEMO_SOURCE,repair=True,
             created=number(order.get('created'),1,2**53-1),
             due=number(order.get('due'),1,2**53-1),round=number(order.get('round'),1,2**53-1))
    node=dict(id=uid(),type='assign',label=string(order.get('goal'),120),
              config=dict(user=who,minutes=number(order.get('minutes'),1,43200),priority=priority))
    return desk.create(db,scope,run,node,dict(refs=[],facts=[]),{})


def read(desk,db,scope,order):
    key=_owner(desk,order)
    row=db.execute('SELECT doc FROM desk.jobs WHERE scope=? AND owner=? AND run=? AND id=?',
                   (scope_key(scope),desk.actor,key,checked_key(order.get('job')))).fetchone()
    job=json.loads(row[0]) if row else None
    if not job or not job.get('repair') or job['round']!=order.get('round'):
        raise AppError('本轮整改任务不可用，请刷新工单。',409)
    return job


def move(desk,db,scope,order,assignee,note):
    job=read(desk,db,scope,order)
    if job['status']!='working':
        raise AppError('仅待回执的工单可以改派。',409)
    if assignee not in members(desk,db):
        denied()
    if assignee==job['assignee']:
        raise AppError('请选择新的办理人。')
    # Only the change of recipient is shared. The reason stays in private order history.
    job.update(assignee=assignee,shared=assignee!=desk.actor)
    desk.write(db,scope,job)
    desk.event(db,scope,job,'move',note=assignee,recipients=[assignee])
    return job


def cancel(desk,db,scope,order,note):
    job=read(desk,db,scope,order)
    eligible=members(desk,db)
    if desk.actor not in eligible:
        denied()
    if job['status']=='cancelled':
        return job
    job.update(status='cancelled',ended=now())
    desk.write(db,scope,job)
    recipients=[job['assignee']] if job['assignee'] in eligible else []
    desk.event(db,scope,job,'cancel',recipients=recipients)
    return job


def notify(desk,db,scope,order,stage):
    if stage not in ('warning','overdue'):
        raise AppError('整改提醒阶段无效。')
    job=read(desk,db,scope,order)
    if job['status']=='cancelled' or order.get('state') in ('closed','cancelled'):
        return
    eligible=members(desk,db)
    recipients=[name for name in (desk.actor,job['assignee']) if name in eligible]
    if recipients:
        desk.event(db,scope,job,'repair_'+stage,recipients=recipients,actor='system')
