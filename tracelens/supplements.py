"""Evidence handoffs. Only a fixed reason and an opaque receipt code cross accounts."""
import json
import re
import uuid

from .desk import denied, now, scope_key
from .hub import _viewer
from .incidents import checked_key
from .memory_index import pack
from .inbox import _LIMIT, _sort, ticket_number
from .repair_desk import members
from .tdp import AppError
from .triage import fingerprint

SCHEMA = """
CREATE TABLE IF NOT EXISTS desk.inc_supplements (
    scope TEXT, id TEXT, owner TEXT NOT NULL, assignee TEXT NOT NULL,
    link TEXT NOT NULL, active INTEGER, doc TEXT NOT NULL, PRIMARY KEY(scope,id));
CREATE UNIQUE INDEX IF NOT EXISTS desk.supplement_active ON inc_supplements(scope,owner,link,active);
CREATE INDEX IF NOT EXISTS desk.supplement_recipient ON inc_supplements(scope,assignee,active);
"""
REASONS = {'report': '缺少独立复测报告', 'time': '复测时间需重新核对',
           'identity': '资产或组件标识不匹配', 'version': '实际版本与复测依据不一致'}
LABEL = {'open': '待接单', 'accepted': '待提交依据', 'submitted': '待核收',
         'received': '已核收编号', 'cancelled': '已撤回', 'ended': '原工单已更新'}
ACTIONS = {'accept': '接单', 'respond': '提交补证编号', 'verify': '核收补证编号',
           'cancel': '撤回请求'}
LIVE = ('open', 'accepted', 'submitted')
MAX_DAYS = 30


def _binding(scope, owner, order_id):
    return fingerprint(['supplement', scope, owner, order_id])


def _record(db, scope, task, state, actor):
    task.update(state=state, rev=task['rev'] + 1, updated=now())
    task['history'].append(dict(at=task['updated'], actor=actor, state=state))
    active = 1 if state in LIVE else None
    values = (scope_key(scope), task['id'], task['owner'], task['assignee'],
              task['link'], active, pack(task))
    if task['rev'] == 1:
        db.execute('INSERT INTO desk.inc_supplements VALUES(?,?,?,?,?,?,?)', values)
    else:
        db.execute('UPDATE desk.inc_supplements SET active=?,doc=? WHERE scope=? AND id=?',
                   (active, values[-1], values[0], task['id']))


def _grants(desk, people, owner, recipient):
    if (not desk.repair_member(people, owner) or
            (owner != recipient and (not desk.lead(people, owner)
                                     or not desk.repair_member(people, recipient, 'analyst')))):
        return None
    return {u: [people[u]['rev'], people[u].get('generation', 0)] for u in (owner, recipient)}


def _actions(desk, people, task):
    actor, owner, recipient = desk.actor, task['owner'], task['assignee']
    if task['state'] not in LIVE:
        return []
    allowed = []
    if task['grants'] == _grants(desk, people, owner, recipient):
        if actor == recipient:
            if task['state'] == 'open':
                allowed.append('accept')
            if task['state'] == 'accepted':
                allowed.append('respond')
        if actor == owner and task['state'] == 'submitted':
            allowed.append('verify')
    if actor == owner:
        allowed.append('cancel')
    return allowed


def _public(task, actions):
    result = {k: task[k] for k in ('id','rev','state','owner','assignee','created','due','reason','reference','history')}
    return dict(result, actions=actions, status=LABEL[task['state']], reason_text=REASONS[task['reason']],
                ticket=task['ticket'])


def _require_revision(doc, value):
    if type(value) is not int or value != doc['rev']:
        raise AppError('记录有更新，请刷新后再办理。', 409)


class Supplements:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with self.desk.connect() as db:
            db.executescript(SCHEMA)

    def _order(self, db, scope, key):
        row = db.execute('SELECT doc FROM inc_repair_orders WHERE scope=? AND id=?',
                         (scope, checked_key(key))).fetchone()
        if not row or (order := json.loads(row[0]))['owner'] != self.desk.actor:
            raise AppError('未找到整改工单。', 404)
        # Include an already submitted Desk receipt even if the private order
        # has not been opened since submission. Do not persist during preview.
        if order['state'] == 'assigned':
            doc = self.app.vulns.store._fetch(db, scope, order['vid'])
            self.app.repairs._sync(db, scope, order, doc, now())
        return order

    def _eligible(self, db, scope, order):
        doc = self.app.vulns.store._fetch(db, scope, order['vid'])
        if (order['state'] not in ('submitted', 'inconclusive') or order.get('synthetic_history')
                or order['stale'] or self.app.repairs._changed(order, doc)):
            raise AppError('请在有回执且仍需复测或补证的有效工单上发起。', 409)

    def _previous(self, db, scope, oid):
        actor = self.desk.actor
        link = _binding(scope, actor, oid)
        rows = db.execute("""SELECT doc FROM desk.inc_supplements WHERE scope=? AND owner=? AND link=?
                           ORDER BY active IS NULL, rowid DESC LIMIT 20""", (scope_key(scope), actor, link))
        return [json.loads(raw) for raw, in rows]

    def for_order(self, db, scope, key):
        # Include only references actually acknowledged by this order's owner.
        return [dict(state=t['state'], at=t['updated'], recipient=t['assignee'],
                     reference=t['reference'] if t['state']=='received' else '')
                for t in self._previous(db, scope, key)]

    def changed(self, db, scope, order):
        # A new verification, rework or closure ends any outstanding request in the
        # same transaction. It cannot be reused for a later round.
        for task in self._previous(db, scope, order['id']):
            if task['state'] in LIVE:
                _record(db, scope, task, 'ended', self.desk.actor)

    def _create(self, db, scope, body, people):
        order = self._order(db, scope, body.get('order_id'))
        _require_revision(order, body.get('rev'))
        self._eligible(db, scope, order)
        if order['assignee'] not in members(self.desk, db):
            raise AppError('请先核对原工单办理人权限。', 409)
        owner, recipient = self.desk.actor, body.get('assignee')
        if not isinstance(recipient, str) or recipient not in members(self.desk, db):
            denied()
        grants = _grants(self.desk, people, owner, recipient)
        if not grants:
            denied()
        reason, due = body.get('reason'), body.get('due')
        at = now()
        if not isinstance(reason, str) or reason not in REASONS:
            raise AppError('请选择需要补充的依据。')
        if type(due) is not int or not at < due <= at + MAX_DAYS * 86400:
            raise AppError('请选择未来 30 天内的补证期限。')
        previous = self._previous(db, scope, order['id'])
        if any(t['state'] in LIVE for t in previous):
            raise AppError('本工单已有办理中的补证请求。', 409)
        if len(previous) >= 20:
            raise AppError('该工单的补证记录已达上限。', 409)
        task = dict(id=uuid.uuid4().hex, rev=0, owner=owner, assignee=recipient,
                    link=_binding(scope, owner, order['id']), grants=grants, priority=order['priority'],
                    reason=reason, created=at, due=due, ticket=ticket_number(order['goal']), reference='', history=[])
        _record(db, scope, task, 'open', owner)
        return task

    def _load(self, db, scope, key):
        row = db.execute("""SELECT doc FROM desk.inc_supplements
                            WHERE scope=? AND id=? AND (owner=? OR assignee=?)""",
                         (scope_key(scope), checked_key(key), self.desk.actor, self.desk.actor)).fetchone()
        if not row:
            raise AppError('未找到补证请求。', 404)
        return json.loads(row[0])

    def dispatch(self, action, body):
        allowed = {'options': {'order_id'}, 'detail': {'id'},
                   'create': {'order_id','rev','assignee','reason','due','confirm'},
                   'act': {'id','rev','action','reference','confirm'}}
        if action not in allowed:
            raise AppError('未知补证操作。', 404)
        if not isinstance(body, dict) or body.keys() - allowed[action] - {'scope'}:
            raise AppError('请核对补证参数。')
        scope = self.app.intel.check_scope(body)
        viewer = _viewer(self.app, scope)
        write = action in ('create','act')
        if not viewer.investigate:
            denied()
        if write and body.get('confirm') is not True:
            raise AppError('请确认本次补证操作。')
        with self.desk.connect(write) as db:
            people = self.desk.directory(db, repairs=True)
            if action == 'options':
                order = self._order(db, scope, body.get('order_id'))
                self._eligible(db, scope, order)
                records = self._previous(db, scope, order['id'])
                result = dict(order_id=order['id'], round=order['round'], assignee=order['assignee'],
                              rev=order['rev'], due=order['due'], ticket=ticket_number(order['goal']),
                              now=now(), members=members(self.desk, db),
                              reasons=REASONS, records=[_public(t, _actions(self.desk,people,t)) for t in records])
            else:
                if action == 'create':
                    task = self._create(db, scope, body, people)
                else:
                    task = self._load(db, scope, body.get('id'))
                    actions = _actions(self.desk, people, task)
                    if viewer.actor != task['owner'] and not actions:
                        denied()
                    if action == 'act':
                        _require_revision(task, body.get('rev'))
                        op = body.get('action')
                        if op not in actions:
                            denied()
                        if op == 'respond':
                            ref = body.get('reference')
                            if not isinstance(ref, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{1,47}', ref):
                                raise AppError('仅填写 2–48 位脱敏报告编号，允许字母、数字、短横线与下划线。')
                            task['reference'] = ref
                        _record(db, scope, task, {'accept':'accepted','respond':'submitted',
                                                'verify':'received','cancel':'cancelled'}[op], viewer.actor)
                result = _public(task, _actions(self.desk,people,task))
            if _viewer(self.app, scope) != viewer:
                denied()
        return dict(result, scope=scope, actor=viewer.actor)

    def attach(self, board):
        scope, actor = board['scope'], board['actor']
        viewer = _viewer(self.app, scope)
        if actor != viewer.actor:
            denied()
        if not viewer.investigate:
            return board
        additions = []
        with self.desk.connect() as db:
            rows = db.execute("""SELECT doc FROM desk.inc_supplements
                               WHERE scope=? AND (owner=? OR assignee=?) AND active=1
                               ORDER BY rowid DESC LIMIT 501""", (scope_key(scope), actor, actor))
            tasks = [json.loads(row[0]) for row in rows]
            if not tasks:
                if _viewer(self.app, scope) != viewer:
                    denied()
                return board
            people = self.desk.directory(db, repairs=True)
            own = {_binding(scope, actor, i['source_id']): i for i in board['items'] if i['kind']=='repair'}
            for t in tasks[:500]:
                actions = _actions(self.desk, people, t)
                if not actions:
                    continue
                original = own.get(t['link'])
                facts = []
                if original:
                    # Only the issuer's own projection includes the source round.
                    facts = [f for f in original['facts'] if f['label'] == '当前轮次']
                    original.update(supplement=False, status='补证跟进中', action='查看原工单',
                                    summary='我发起 · 补证跟进中', reason='已另行发起补证，原工单期限不变。')
                    original['filters'] = [x for x in original['filters'] if x not in ('evidence','mine')]
                operation = actions[0]
                subject = t['ticket'] or ('#' + t['id'][:8])
                filters = ['all', 'evidence']
                if operation != 'cancel':
                    filters.append('mine')
                if t['due'] <= board['now']:
                    filters.append('overdue')
                elif t['due'] <= board['now'] + 86400:
                    filters.append('soon')
                additions.append(dict(id=t['id'], source_id=t['id'], kind='supplement',
                    title=subject + ' · ' + REASONS[t['reason']], summary='补证单 ' + t['id'][:8],
                    priority=t['priority'], status=LABEL[t['state']], owner=t['owner'], assignee=t['assignee'],
                    due=t['due'], updated=t['updated'], reason='请核收编号后独立核对复测报告。' if t['reference']
                    else '共享脱敏编号，原工单仍按原期限计时。', action=ACTIONS[operation],
                    path='inbox/item/'+t['id'], filters=filters, response_action=operation,
                    supplement=False, order_path=original['path'] if original else '', rev=t['rev'],
                    facts=facts + [dict(label='报告编号',value=t['reference'] or '尚未提交')]))
        if _viewer(self.app, scope) != viewer:
            denied()
        if len(tasks)>500:
            board['truncated'] = True
            board['gaps'].append('仅显示最近 500 项未结束的补证请求。')
        combined = sorted(additions + board['items'], key=_sort)
        if len(combined) > _LIMIT:
            board['truncated'] = True
            board['gaps'].append(f'含补证请求在内仅展示优先级最高的 {_LIMIT} 项。')
        board['items'] = combined[:_LIMIT]
        board['counts'] = {key: sum(key in i['filters'] for i in board['items']) for key in board['counts']}
        return board
