"""Controlled ticket correspondence. No provider calls or repair transitions."""
import json
import uuid

from . import integration_registry, tickets
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .hub import _viewer
from .incidents import checked_key
from .memory_index import pack
from .tdp import AppError
from .triage import fingerprint


SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_handover(
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS inc_handover_receipts(
    scope TEXT,receipt TEXT,id TEXT NOT NULL,PRIMARY KEY(scope,receipt));
CREATE TABLE IF NOT EXISTS inc_handover_demo(
    scope TEXT,id TEXT,doc TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS desk.inc_handover_routes(
    scope TEXT,id TEXT,owner TEXT NOT NULL,recipient TEXT NOT NULL,job TEXT NOT NULL,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS desk.handover_recipient ON inc_handover_routes(scope,recipient);
"""
MESSAGES = {
    'progress': dict(kind='comment', text='正在核对本轮办理进度，请保留相关变更记录。'),
    'review': dict(kind='comment', text='请安排独立复测，复测结论待人工复核。'),
    'report': dict(kind='evidence', text='请通过已批准的内部渠道补充独立复测报告编号与观测时间。'),
    'version': dict(kind='evidence', text='请核对实际部署版本，并通过内部渠道补充脱敏的版本依据。'),
}
INCOMING = ('accept', 'return', 'propose')
TRANSFER = ('offer', 'recall', *INCOMING)
CONTROL = ('investigate', 'automate')
WRITE = (*CONTROL, 'configure')
EXPORT = (*WRITE, 'export')
FIELDS = {
    'offer': {'recipient', 'candidate'}, 'accept': set(), 'return': set(), 'recall': set(),
    'propose': {'message'}, 'authorize': {'kind'}, 'revoke': set(), 'preview': {'message'},
    'confirm': {'key', 'digest'}, 'claim': {'key', 'digest'}, 'lookup': {'key', 'digest'},
    'validate': {'packet'}, 'simulate': {'packet', 'outcome'}, 'import': {'key', 'digest', 'receipt'},
}
COMMON = {'scope', 'actor', 'workspace', 'id', 'rev', 'version', 'confirm'}
PACKET = 'tracelens.correspondence/1'
RESULT = 'tracelens.correspondence-result/1'
CHANGED = '责任、授权或工单版本已变化，请刷新后重新核对。'
INVALID = '回执与领取记录不符、时间无效或结果冲突。'
GRANT_TTL = 3600
PREVIEW_TTL = 300
LIMIT = 240


def rights_for(action):
    if action in (*TRANSFER, 'revoke'):
        return CONTROL
    return EXPORT if action in ('claim', 'lookup', 'simulate', 'validate') else WRITE


def _key():
    return uuid.uuid4().hex


def _require(test, message=CHANGED):
    if not test:
        raise AppError(message, 409)


def _json(text):
    try:
        if not isinstance(text, str) or len(text.encode()) > 4096:
            raise ValueError()
        data = integration_registry._json(text.encode())
        pack(data).encode()  # Reject escaped unpaired surrogates.
        return data
    except (ValueError, RecursionError, OverflowError):
        raise AppError('请提供单条 UTF-8 JSON 对象，限 4 KiB，字段不能重复。') from None


def _workspace(app, scope):
    if (app.tickets.app is not app or app.tickets.desk is not app.desk or app.integrations.app is not app
            or app.integrations.desk is not app.desk):
        denied()
    viewer = _viewer(app, scope)
    return dict(app.tickets._context(), actor=viewer.actor, scope=scope, demo=scope == DEMO_SOURCE,
                workspace=fingerprint([scope, viewer]))


def _record(raw, owner):
    if raw is None:
        return dict(owner=owner, rev=0, handoff=None, epoch=None, grant=None, outbox=[], history=[])
    doc = json.loads(raw)
    if doc['owner'] != owner or doc['rev'] != len(doc['history']):
        denied()
    return doc


def _save(db, scope, ctx, action, actor, at, extra):
    order, record, doc = ctx['order'], ctx['ticket'], ctx['doc']
    doc['rev'] += 1
    doc['history'].append(dict(action=action, actor=actor, at=at, rev=doc['rev'], ref=record.get('ref'),
                               round=order['round'], order_rev=order['rev'], ticket_rev=record['rev'],
                               binding_rev=ctx['binding_rev'], **extra))
    db.execute('INSERT OR REPLACE INTO inc_handover VALUES(?,?,?)', (scope, order['id'], pack(doc)))


def _candidates(app, people, job):
    desk = app.desk
    # Same visibility as Desk.visible for a shared repair, excluding observers.
    if not job or not job['shared'] or not desk.lead(people, desk.actor):
        return {}
    return {name: dict(unit=p['unit'], candidate=fingerprint([name, p]))
            for name, p in people.items() if name != desk.actor and desk.repair_member(people, name)
            and p.get('automate', True) and (desk.lead(people, name)
            or (name == job['assignee'] and desk.repair_member(people, name, 'analyst')))}


def _context(app, db, scope, people, workspace, found, doc):
    order, ticket, _, job, reason = found
    actor = app.desk.actor
    link = None
    if not ticket['linked']:
        reason = reason or '企业工单已解除关联'
    elif not reason and ticket['binding']:
        try:
            link = app.tickets._load(db, scope, actor, order, ticket['binding'], ticket['ref'])
            if link['failed'] or link.get('token'):
                reason = tickets.UNAVAILABLE
        except AppError:
            reason = tickets.UNAVAILABLE
    if not app.tickets._valid_handler(people, order) or order.get('synthetic_history'):
        reason = reason or '当前办理人或工单不可用'
    candidates = _candidates(app, people, job) if not reason else {}
    source = fingerprint([workspace, order['id'], order['rev'], order['round'], order['job'], job and job['rev'],
                          order['assignee'], people.get(order['assignee']), ticket['rev'], ticket.get('ref'),
                          ticket.get('binding'), link and link['rev'], link and link['stamp']])
    handoff = doc['handoff']
    if handoff and (handoff['source'] != source or handoff['candidate'] != candidates.get(
            handoff['recipient'], {}).get('candidate')):
        reason = reason or '交接已失效，请先收回责任'
    version = fingerprint([source, doc['epoch']])
    # The adapter can pin this opaque destination to a locally approved mapping.
    # Never put URLs, profile names, usernames or credentials in a packet.
    channel = link['kind'] if link else 'manual' if not ticket.get('binding') else 'unavailable'
    target = fingerprint([app.tickets._context(), scope, actor, channel, link and link['profile']])
    return dict(order=order, ticket=ticket, job=job, doc=doc, source=source, candidates=candidates,
                version=version, blocked=reason, binding_rev=link and link['rev'],
                channel=channel, target=target, profile=link and link['profile'])


def _active(ctx, at):
    grant = ctx['doc']['grant']
    return bool(not ctx['blocked'] and grant and grant['version'] == ctx['version'] and at < grant['expires'])


def _usable(ctx, entry, at):
    grant = ctx['doc']['grant']
    if not _active(ctx, at) or entry['version'] != ctx['version'] or grant['kind'] != entry['kind']:
        return False
    # A new grant may reconcile a lost reply, never reactivate a write.
    return entry['state'] == 'unknown' or (entry['state'] in ('preview', 'queued')
            and entry['grant'] == grant['id'] and at < entry['expires'])


def _owner_row(ctx, at, manage, write):
    order, doc, ticket = ctx['order'], ctx['doc'], ctx['ticket']
    handoff = doc['handoff']
    grant = doc['grant']
    entries = []
    for entry in doc['outbox']:
        row = {k: entry[k] for k in ('key', 'message', 'text', 'kind', 'ref', 'channel', 'target', 'digest', 'expires', 'state',
                                     'created', 'version', 'round', 'receipt')}
        entries.append(dict(row, usable=write and _usable(ctx, entry, at)))
    return dict(id=order['id'], owner=order['owner'], incoming=False, rev=doc['rev'], version=ctx['version'],
                round=order['round'], due=order['due'], priority=order['priority'], assignee=order['assignee'],
                ref=ticket.get('ref'), linked=ticket['linked'], channel=ctx['channel'], profile=ctx['profile'], target=ctx['target'], job=order['job'],
                ticket_rev=ticket['rev'], order_rev=order['rev'], binding_rev=ctx['binding_rev'],
                blocked=ctx['blocked'], history=doc['history'], outbox=entries,
                candidates=ctx['candidates'] if manage and not ctx['blocked'] else {},
                grant=grant and dict(kind=grant['kind'], expires=grant['expires'], active=write and _active(ctx, at)),
                handoff=handoff and {k: handoff[k] for k in ('recipient', 'unit', 'stage', 'message')})


def _recipient_row(ctx):
    # No owner order id, reference, private history, binding, evidence or authorization.
    handoff = ctx['doc']['handoff']
    job = ctx['job']
    return dict(id=handoff['id'], incoming=True, owner=job['owner'], job=job['id'], due=job['due'],
                priority=job['priority'], round=job['round'], rev=ctx['doc']['rev'], version=ctx['version'],
                handoff={k: handoff[k] for k in ('recipient', 'unit', 'stage', 'message')})


def _transfer(db, scope, ctx, action, body):
    doc, actor = ctx['doc'], body['actor']
    handoff = doc['handoff']
    if action == 'offer':
        name = body['recipient']
        if not isinstance(name, str) or name not in ctx['candidates']:
            denied()
        candidate = ctx['candidates'][name]
        _require(body['candidate'] == candidate['candidate'])
        _require(not handoff or handoff['recipient'] != name)
        updated = dict(id=_key(), recipient=name, source=ctx['source'], stage='offered', message=None, **candidate)
    else:
        _require(handoff)
        updated = None
        if action == 'accept':
            _require(handoff['stage'] == 'offered')
            updated = dict(handoff, stage='accepted')
        if action == 'propose':
            _require(handoff['stage'] == 'accepted')
            updated = dict(handoff, stage='proposed', message=body['message'])
    if handoff and action in ('recall', 'return', 'offer'):
        db.execute('DELETE FROM desk.inc_handover_routes WHERE scope=? AND id=? AND owner=?',
                   (scope_key(scope), handoff['id'], doc['owner']))
    if action == 'offer':
        db.execute('INSERT INTO desk.inc_handover_routes VALUES(?,?,?,?,?)',
                   (scope_key(scope), updated['id'], actor, updated['recipient'], ctx['job']['id']))
    doc.update(handoff=updated, epoch=_key(), grant=None)
    event = updated or handoff
    return dict(recipient=event['recipient'], unit=event['unit'], message=event['message'])


def _packet(entry, demo, lookup=False):
    out = {k: entry[k] for k in ('key', 'ref', 'channel', 'target', 'version')}
    out.update(format=PACKET, demo=demo, mode='lookup' if lookup else 'deliver')
    if not lookup:
        out.update(kind=entry['kind'], text=entry['text'], expires=entry['expires'])
    return dict(out, digest=entry['digest'] if lookup else fingerprint(out))


def _preview(ctx, message, at, demo):
    doc, order = ctx['doc'], ctx['order']
    ref = ctx['ticket']['ref']
    for old in doc['outbox']:
        if (old['ref'], old['round'], old['message']) == (ref, order['round'], message):
            _require(old['state'] == 'rejected' or (old['state'] in ('preview', 'queued')
                     and not _usable(ctx, old, at)), '本轮该内容已有记录，请核对原幂等键，禁止重复投递。')
    grant = doc['grant']
    _require(MESSAGES[message]['kind'] == grant['kind'], '内容不在本次授权范围内。')
    entry = dict(key=_key(), grant=grant['id'], version=ctx['version'], state='preview', message=message,
                 ref=ref, round=order['round'], channel=ctx['channel'], target=ctx['target'],
                 kind=grant['kind'], text=MESSAGES[message]['text'], created=at,
                 expires=min(at + PREVIEW_TTL, grant['expires']), receipt=None)
    entry['digest'] = _packet(entry, demo)['digest']
    doc['outbox'].append(entry)
    return entry


def _demo_receipt(db, scope, key):
    row = db.execute('SELECT doc FROM inc_handover_demo WHERE scope=? AND id=?', (scope, key)).fetchone()
    return json.loads(row[0])['result'] if row else None


def _validate_packet(entry, grant, packet, demo, at):
    _require(entry['state'] == 'unknown' and entry['grant'] == grant['id'] and at < entry['expires'])
    delivery = checked_key(packet.get('delivery'))
    expected = dict(_packet(entry, demo), delivery=delivery)
    _require(fingerprint(delivery) == entry['delivery_hash'] and fingerprint(packet) == fingerprint(expected),
             '写入包与领取记录不匹配。')
    return delivery


def _simulate(db, scope, entry, grant, packet, outcome, at):
    """Synthetic offline adapter. Atomically store one result per idempotency key."""
    if scope != DEMO_SOURCE:
        denied()
    lookup = packet.get('mode') == 'lookup'
    if lookup:
        _require(outcome == 'lookup' and packet == _packet(entry, True, lookup=True) and packet['demo'] is True)
    else:
        _require(outcome in ('applied', 'rejected', 'lost'))
        delivery = _validate_packet(entry, grant, packet, True, at)
    prior = _demo_receipt(db, scope, entry['key'])
    result = dict(format=RESULT, key=entry['key'], ref=entry['ref'], digest=entry['digest'],
                  state='unknown', observed=at, receipt=None, delivery=None)
    if not lookup and not prior:
        prior = dict(result, state='rejected' if outcome == 'rejected' else 'applied', receipt=_key(), delivery=delivery)
        db.execute('INSERT INTO inc_handover_demo VALUES(?,?,?)',
                   (scope, entry['key'], pack(dict(packet=packet, result=prior))))
    return result if outcome == 'lost' else prior or result


def _receive(db, scope, entry, text, at):
    data = _json(text)
    if (set(data) != {'format', 'key', 'ref', 'digest', 'state', 'observed', 'receipt', 'delivery'}
            or data['state'] not in ('applied', 'rejected', 'unknown') or type(data['observed']) is not int):
        raise AppError('回执字段、结果或观测时间无效。')
    _require(data['format'] == RESULT and all(data[k] == entry[k] for k in ('key', 'ref', 'digest'))
             and entry['claimed'] <= data['observed'] <= at, INVALID)
    if data['state'] == 'unknown':
        _require(data['receipt'] is None and data['delivery'] is None, INVALID)
    else:
        checked_key(data['receipt'])
        _require(isinstance(data['delivery'], str) and fingerprint(data['delivery']) == entry['delivery_hash'], INVALID)
        if scope == DEMO_SOURCE:
            _require(data == _demo_receipt(db, scope, entry['key']), INVALID)
    del data['delivery']  # Only the adapter retains the original delivery identifier.
    if data == entry['receipt']:
        return True
    _require(entry['state'] == 'unknown', INVALID)
    if data['state'] != 'unknown':
        saved = db.execute('INSERT OR IGNORE INTO inc_handover_receipts VALUES(?,?,?)',
                           (scope, data['receipt'], entry['key']))
        _require(saved.rowcount == 1, INVALID)
    elif entry['receipt']:
        _require(data['observed'] > entry['receipt']['observed'], INVALID)
    entry.update(state=data['state'], receipt=data)
    return False


def _writeback(db, scope, ctx, action, body, at):
    doc, demo = ctx['doc'], scope == DEMO_SOURCE
    grant = doc['grant']
    if action == 'revoke':
        _require(grant)
        doc['grant'] = None
        return dict(kind=grant['kind']), {}
    if action == 'authorize':
        if body['kind'] not in ('comment', 'evidence'):
            raise AppError('只能授权脱敏评论或补证请求。')
        _require(not _active(ctx, at), '请先撤销已有授权。')
        doc['grant'] = dict(id=_key(), version=ctx['version'], kind=body['kind'], expires=at + GRANT_TTL)
        return dict(kind=body['kind'], expires=at + GRANT_TTL), {}
    _require(_active(ctx, at), '本单回写未授权或授权已失效。')
    result = {}
    if action == 'preview':
        entry = _preview(ctx, body['message'], at, demo)
    else:
        packet = _json(body['packet']) if action in ('simulate', 'validate') else body
        entry = next((e for e in doc['outbox'] if e['key'] == packet.get('key')), None)
        _require(entry and entry['digest'] == packet.get('digest') and entry['version'] == ctx['version']
                 and entry['kind'] == grant['kind'] and entry['digest'] == _packet(entry, demo)['digest'])
        if action == 'confirm' and entry.get('confirmed_rev') == body['rev']:
            _require(entry['grant'] == grant['id'])
            result['duplicate'] = True
        elif action == 'confirm':
            _require(entry['state'] == 'preview' and _usable(ctx, entry, at))
            entry.update(state='queued', confirmed_rev=doc['rev'])
        elif action == 'claim':
            _require(entry['state'] == 'queued' and _usable(ctx, entry, at), '不可重复领取，请按原键核验。')
            # Commit uncertainty before handing out bytes. Lost responses cannot create a second delivery.
            delivery = _key()
            entry.update(state='unknown', claimed=at, delivery_hash=fingerprint(delivery))
            result['packet'] = dict(_packet(entry, demo), delivery=delivery)
        elif action == 'validate':
            _validate_packet(entry, grant, packet, demo, at)
            result['expires'] = entry['expires']
        elif action == 'lookup':
            _require(entry['state'] == 'unknown')
            result['packet'] = _packet(entry, demo, lookup=True)
        elif action == 'simulate':
            _require(entry['state'] == 'unknown')
            result['receipt'] = _simulate(db, scope, entry, grant,
                                          packet, body['outcome'], at)
        elif action == 'import':
            _require('claimed' in entry)
            result['duplicate'] = _receive(db, scope, entry, body['receipt'], at)
    result.update(key=entry['key'], digest=entry['digest'], state=entry['state'])
    event = dict(key=entry['key'], digest=entry['digest'], message=entry['message'], state=entry['state'])
    if action == 'import':
        event.update(observed=entry['receipt']['observed'], receipt=entry['receipt']['receipt'])
    return event, result


class Handover:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with self.desk.connect() as db:
            db.executescript(SCHEMA)

    def _routes(self, db, scope, people, key=None):
        """Resolve only an invitation addressed to this actor and an already visible Desk task."""
        if not self.desk.team:
            return {}
        sql = """SELECT r.id,r.owner,j.doc FROM desk.inc_handover_routes r JOIN desk.jobs j
                 ON j.id=r.job AND j.scope=r.scope AND j.owner=r.owner WHERE r.scope=? AND r.recipient=?"""
        args = (scope_key(scope), self.desk.actor)
        if key:
            sql += ' AND r.id=?'
            args += (key,)
        routes = {}
        for rid, owner, raw in db.execute(sql, args):
            job = json.loads(raw)
            if (owner != self.desk.actor and job.get('repair') and job['shared'] and job['owner'] == owner
                    and self.desk.visible(people, job) and self.desk.lead(people, owner)
                    and self.desk.repair_member(people, owner)):
                routes.setdefault(owner, {})[rid] = job['run']
        return routes

    def _origin(self, owner):
        # The caller cannot choose a workspace. Resolve a server-side route before
        # entering the original owner's transaction. Never start a polling worker.
        team = self.desk.team
        app = team.apps.get(owner)
        if not app and getattr(team.space, 'cluster', None):
            app = team.workspace(owner)
        if not app:
            raise AppError('暂时无法核对发起人工作区，请稍后刷新。', 503)
        if app.desk.team is not team or app.desk.actor != owner:
            denied()
        return app

    @staticmethod
    def _find(app, db, scope, oid, people, workspace, route=None):
        owner = app.desk.actor
        row = db.execute('SELECT doc FROM inc_handover WHERE scope=? AND id=?', (scope, oid)).fetchone()
        doc = _record(row[0] if row else None, owner)
        if route and (not doc['handoff'] or (doc['handoff']['id'], doc['handoff']['recipient']) != route):
            return None
        found = next(tickets._orders(db, scope, owner, oid), None)
        if not found or (not found[1]['linked'] and not doc['rev']):
            return None
        return _context(app, db, scope, people, workspace, found, doc)

    def _incoming(self, scope, routes):
        for owner, invitations in routes.items():
            app = self._origin(owner)
            if app.intel.scope() != scope:
                continue
            with app.desk.connect() as db:
                people = self.desk.directory(db, repairs=True)
                if not app.tickets._can(people, *CONTROL) or not self.app.tickets._can(people, *CONTROL):
                    continue
                context = _workspace(app, scope)
                for key, oid in invitations.items():
                    ctx = self._find(app, db, scope, oid, people, context['workspace'], (key, self.desk.actor))
                    if ctx and not ctx['blocked']:
                        yield _recipient_row(ctx)
                if context != _workspace(app, scope):
                    denied()

    def dashboard(self):
        scope, at = self.app.intel.scope(), now()
        context = _workspace(self.app, scope)
        items = []
        with self.desk.connect() as db:
            people = self.desk.directory(db, repairs=True)
            manage = self.app.tickets._can(people, *CONTROL)
            write = manage and self.app.tickets._can(people, *WRITE)
            export = write and self.app.tickets._can(people, *EXPORT)
            routes = self._routes(db, scope, people) if manage else {}
            saved = dict(db.execute('SELECT id,doc FROM inc_handover WHERE scope=?', (scope,)))
            for found in tickets._orders(db, scope, self.desk.actor):
                order, ticket = found[:2]
                doc = saved.get(order['id'])
                if not ticket['linked'] and not doc:
                    continue
                ctx = _context(self.app, db, scope, people, context['workspace'], found, _record(doc, self.desk.actor))
                items.append(_owner_row(ctx, at, manage, write))
        items.extend(self._incoming(scope, routes))
        if context != _workspace(self.app, scope):
            denied()
        return dict(context, now=at, can_manage=manage, can_write=write, can_export=export,
                    items=items, messages=MESSAGES)

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in FIELDS:
            raise AppError('未知交接操作。', 404)
        if (not isinstance(body, dict) or set(body) != COMMON | FIELDS[action] or body['confirm'] is not True
                or type(body['rev']) is not int or body['rev'] < 0):
            raise AppError('请逐项核对参数并明确确认。')
        if 'message' in body and (not isinstance(body['message'], str) or body['message'] not in MESSAGES):
            raise AppError('请使用指定的脱敏内容。')
        scope = self.app.intel.check_scope(body)
        context = _workspace(self.app, scope)
        actor, key = context['actor'], checked_key(body['id'])
        rights = rights_for(action)
        if actor != body['actor'] or body['workspace'] != context['workspace']:
            denied()
        self.app.vulns.check(scope, *rights)
        app, oid, route = self.app, key, None
        if action in INCOMING:
            with self.desk.connect() as db:
                routes = self._routes(db, scope, self.desk.directory(db, repairs=True), key)
            if not routes:
                denied()
            owner, invitations = next(iter(routes.items()))
            app, oid, route = self._origin(owner), invitations[key], (key, actor)
        with app.desk.connect(True) as db:
            people = self.desk.directory(db, repairs=True)
            origin = _workspace(app, scope)
            if not self.app.tickets._can(people, *rights) or not app.tickets._can(people, *CONTROL):
                denied()
            ctx = self._find(app, db, scope, oid, people, origin['workspace'], route)
            if not ctx:
                raise AppError('未找到可办理的交接记录。', 404)
            doc, at = ctx['doc'], now()
            _require(body['version'] == ctx['version'])
            if action not in ('recall', 'revoke'):
                _require(not ctx['blocked'], CHANGED if route else ctx['blocked'])
            matches = body['rev'] == doc['rev']
            _require(matches or (action in ('confirm', 'import') and body['rev'] < doc['rev']))
            if action in TRANSFER:
                extra = _transfer(db, scope, ctx, action, body)
                result = {}
            else:
                extra, result = _writeback(db, scope, ctx, action, body, at)
            if not result.get('duplicate'):
                _require(matches)
                if action not in ('return', 'recall', 'revoke') and not (
                        action == 'import' and result['state'] in ('applied', 'rejected')):
                    _require(doc['rev'] < LIMIT, '已达本单交接记录上限，请先核对历史。')
                _save(db, scope, ctx, action, actor, at, extra)
            # Check the live profile, identities, role generations and active source again before commit.
            current = self.desk.directory(db, repairs=True)
            if (_workspace(self.app, scope) != context or _workspace(app, scope) != origin
                    or not self.app.tickets._can(current, *rights) or not app.tickets._can(current, *CONTROL)):
                denied()
            if action not in ('recall', 'revoke'):
                fresh = self._find(app, db, scope, oid, current, origin['workspace'])
                _require(fresh and not fresh['blocked'] and fresh['source'] == ctx['source'])
                if action not in TRANSFER:
                    end = now()
                    _require(_active(fresh, end))
                    if action in ('preview', 'confirm', 'claim', 'validate') and not result.get('duplicate'):
                        entry = next(e for e in doc['outbox'] if e['key'] == result['key'])
                        _require(end < entry['expires'], '领取期限已过，请刷新核对。')
            return dict(context, id=key, action=action, rev=doc['rev'], version=body['version'], **result)
