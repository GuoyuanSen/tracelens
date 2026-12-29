"""Private, read-only evidence links. Only the repair workflow can change an order."""
from contextlib import nullcontext
import json
import re
import uuid

from .demo import DEMO_SOURCE
from .desk import denied, now
from .memory_index import pack
from .tdp import AppError
from .triage import fingerprint

SCHEMA = """CREATE TABLE IF NOT EXISTS inc_integrations(
    scope TEXT,id TEXT,doc TEXT,PRIMARY KEY(scope,id));"""
CONTROL = ('investigate', 'automate')
PULL = ('jira', 'servicenow', 'gitlab', 'jenkins')
IMPORT = ('webhook', 'patch')
INTERVAL = 15 * 60
LEASE = 120
HISTORY = 100
STATES = {'pending': '待处理', 'running': '进行中', 'succeeded': '成功', 'failed': '失败',
          'cancelled': '已取消', 'unknown': '未知'}
PUBLIC = ('id', 'rev', 'profile', 'kind', 'order_id', 'ref', 'state', 'observed', 'summary',
          'version', 'automatic', 'paused', 'checked', 'next_at', 'failed', 'history')
RECEIPT = ('id', 'rev', 'profile', 'kind', 'order_id', 'ref', 'state', 'observed', 'version', 'paused', 'failed')
CHANGED = '绑定或同步任务已更新，请刷新后重试。'
CONFIG = '集成配置授权不可用，请检查当前来源、账号和配置。'


def _id(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{32}', value):
        raise AppError('请选择有效的工单或绑定记录。')
    return value


def _public(item, receipt=False):
    return {key: item[key] for key in (RECEIPT if receipt else PUBLIC)}


def _log(item, at, action, note):
    item['history'].append(dict(at=at, action=action, note=note))
    if len(item['history']) > HISTORY:
        del item['history'][1]  # Retain the original binding alongside recent events.


def _rows(db, scope, actor):
    for raw, in db.execute('SELECT doc FROM inc_integrations WHERE scope=? ORDER BY rowid DESC', (scope,)):
        item = json.loads(raw)
        if item['owner'] == actor and item.get('rev'):
            yield item


def _load(db, scope, key, actor):
    row = db.execute('SELECT doc FROM inc_integrations WHERE scope=? AND id=?', (scope, key)).fetchone()
    if not row:
        return None
    item = json.loads(row[0])
    if item['owner'] != actor:
        raise AppError('未找到绑定记录。', 404)
    return item


def _store(db, scope, item):
    db.execute('INSERT OR REPLACE INTO inc_integrations VALUES(?,?,?)', (scope, item['id'], pack(item)))


def _order(db, scope, key, actor):
    # The repairs dashboard can ingest receipts. Inspect only the original private row.
    row = db.execute('SELECT doc FROM inc_repair_orders WHERE scope=? AND id=?', (scope, key)).fetchone()
    if not row or json.loads(row[0]).get('owner') != actor:
        raise AppError('未找到本人发起的整改工单。', 404)


def _payload(item, payload, demo):
    if item['kind'] in PULL:
        if payload is not None:
            raise AppError('只读连接只接受已有记录编号。')
    elif item['automatic']:
        raise AppError('导入回执不支持定时同步。')
    elif payload is None:
        if not demo:
            raise AppError('请提供已有回执。')
    elif (not isinstance(payload, dict) or set(payload) - {'ref', 'state', 'observed', 'version'}
          or any(type(v) is not int and not (isinstance(v, str) and v.isascii()) for v in payload.values())):
        raise AppError('回执格式无效。')


def _fetch(profile, item, payload, at):
    if profile['kind'] in ('jira', 'servicenow', 'webhook'):
        from .integration_tickets import fetch
    else:
        from .integration_builds import fetch
    try:
        result = fetch(profile, item['ref'], payload, at)
    except Exception as exc:
        status = exc.status if isinstance(exc, AppError) else 502
        raise AppError('未能读取记录，请核对编号、回执内容和连接授权。', status) from None

    # Never copy the provider's text, even into the local audit log.
    if not isinstance(result, dict) or result.get('ref') != item['ref']:
        raise AppError('返回的记录编号与绑定不符。', 409)
    state, observed, version = result.get('state'), result.get('observed'), result.get('version', '')
    if (not isinstance(state, str) or state not in STATES or type(observed) is not int
            or not 0 < observed <= at or not isinstance(version, str)
            or (version and not re.fullmatch(r'v?[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}', version))):
        raise AppError('回执状态、观测时间或版本无效。')
    if item['rev'] and (observed < item['observed'] or (observed == item['observed'] and
            (state, version) != (item['state'], item['version']))):
        raise AppError('观测时间早于已有记录，或同一时刻的内容冲突。', 409)
    summary = '外部记录显示成功，仍需独立复测和人工复核。' if state == 'succeeded' else '外部状态为' + STATES[state] + '。'
    return dict(state=state, observed=observed, version=version, summary=summary)


def _record(item, at, result, scheduled):
    if not item['rev']:
        _log(item, at, 'bind', '已绑定，外部状态为' + STATES[result['state']] + '。')
    else:
        source = '定时同步' if scheduled else '导入回执' if item['kind'] in IMPORT else '手动同步'
        if item['state'] != result['state']:
            _log(item, at, 'sync', f"{source}，外部状态由{STATES[item['state']]}变为{STATES[result['state']]}。")
        elif item['version'] != result['version']:
            _log(item, at, 'sync', source + '，回执版本已更新。')
        elif item['failed']:
            _log(item, at, 'sync', source + '，同步已恢复。')
    item.update(result)


def _due(item, at):
    return (item['automatic'] and not item['paused'] and item['kind'] in PULL
            and 0 < item['next_at'] <= at and item.get('expires', 0) <= at)


class Integrations:
    def __init__(self, app):
        self.app = app
        self.desk = app.desk
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def _check(self, scope, actor, *, scheduled=False, write=True):
        self.app.intel.check_scope({'scope': scope})
        self.app.vulns.check(scope, *(CONTROL if write else ()))
        if actor != self.desk.actor or (scheduled and not self.app.watch.scheduler_allowed()):
            denied()

    def _resolve(self, scope, key, expected=None):
        from . import integration_registry
        try:
            profile = integration_registry.resolve(self.app, scope, key)
            if (profile['id'] != key or profile['kind'] not in (*PULL, *IMPORT)
                    or profile.get('enabled', True) is not True
                    or profile.get('demo', False) is not (scope == DEMO_SOURCE)):
                denied()
            stamp = fingerprint(profile)
        except Exception as exc:
            raise AppError(CONFIG, exc.status if isinstance(exc, AppError) else 403) from None
        if expected is not None and stamp != expected:
            raise AppError('配置已变化，请使用新的配置标识重新绑定。', 409)
        return profile, stamp

    def dashboard(self, *, transaction=None, order_ids=None):
        from . import integration_registry
        actor, scope = self.desk.actor, self.app.intel.scope()
        self._check(scope, actor, write=False)
        profiles = [{k: p[k] for k in ('id', 'name', 'kind', 'enabled')}
                    for p in integration_registry.list_profiles(self.app, scope)]
        # Change checks need only selected receipts in their own transaction.
        # Stream past unrelated histories, keeping the normal dashboard intact.
        with (self.app.storage.connect() if transaction is None else nullcontext(transaction)) as db:
            items = [_public(item, receipt=order_ids is not None) for item in _rows(db, scope, actor)
                     if order_ids is None or item['order_id'] in order_ids]
        try:
            self._check(scope, actor)
            can_manage = True
        except AppError as exc:
            if exc.status != 403:
                raise
            self._check(scope, actor, write=False)
            can_manage = False
        return dict(scope=scope, actor=actor, team=bool(self.desk.team), demo=scope == DEMO_SOURCE,
                    can_manage=can_manage, now=now(), profiles=profiles, items=items)

    def dispatch(self, action, body):
        if not isinstance(body, dict):
            raise AppError('请提供集成操作参数。')
        if action not in ('bind', 'sync', 'pause', 'resume'):
            raise AppError('未知集成操作。', 404)
        scope = self.app.intel.check_scope(body)
        actor = self.desk.actor
        self._check(scope, actor)
        fields = {'profile', 'order_id', 'ref', 'automatic', 'payload'} if action == 'bind' else {'id', 'rev'}
        if action == 'sync':
            fields.add('payload')
        if body.get('confirm') is not True or set(body) - fields - {'scope', 'confirm'}:
            raise AppError('请核对参数并明确确认本次操作。')
        if action == 'bind':
            return self._bind(scope, actor, body)
        return self._update(scope, actor, action, body)

    def _bind(self, scope, actor, body):
        order = _id(body.get('order_id'))
        profile, ref, automatic = body.get('profile'), body.get('ref'), body.get('automatic', False)
        payload = body.get('payload')
        if (not isinstance(profile, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,31}', profile)
                or not isinstance(ref, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}', ref)
                or type(automatic) is not bool):
            raise AppError('请选择配置并核对记录编号和定时同步选项。')
        key = fingerprint([scope, actor, order, profile, ref])[:32]
        with self.desk.connect(True) as db:
            self._check(scope, actor)
            _order(db, scope, order, actor)
            prior = _load(db, scope, key, actor)
            config, stamp = self._resolve(scope, profile, prior and prior.get('stamp'))
            item = dict(id=key, rev=0, owner=actor, order_id=order, profile=profile, kind=config['kind'],
                        ref=ref, automatic=automatic, paused=False, stamp=stamp, history=[])
            _payload(item, payload, scope == DEMO_SOURCE)
            item['initial'] = fingerprint(payload)
            if prior and prior.get('rev'):
                if prior['automatic'] != automatic or prior['initial'] != item['initial']:
                    raise AppError('已有绑定，请从详情同步或再次导入。', 409)
                return _public(prior)
            at = now()
            if prior and prior['expires'] > at:
                raise AppError('正在确认绑定，请稍后刷新。', 409)
            # Do not persist an unverified reference or expose a partial binding.
            token = uuid.uuid4().hex
            _store(db, scope, dict(id=key, owner=actor, token=token, expires=at + LEASE))
        return self._sync(scope, item, token, payload, False)

    def _update(self, scope, actor, action, body, scheduled=False):
        key = _id(body.get('id'))
        rev, payload = body.get('rev'), body.get('payload')
        with self.desk.connect(True) as db:
            self._check(scope, actor, scheduled=scheduled)
            item = _load(db, scope, key, actor)
            if not item or not item.get('rev'):
                raise AppError('未找到绑定记录。', 404)
            if type(rev) is not int or rev != item['rev']:
                raise AppError(CHANGED, 409)
            at = now()
            if action in ('pause', 'resume'):
                pause = action == 'pause'
                if item['paused'] == pause:
                    raise AppError(CHANGED, 409)
                if not pause:
                    _order(db, scope, item['order_id'], actor)
                    self._resolve(scope, item['profile'], item['stamp'])
                # An owner can always stop a read, even after configuration removal.
                item.pop('token', None)
                item.pop('expires', None)
                item.update(paused=pause, rev=rev + 1, next_at=at + INTERVAL if item['automatic'] and not pause else 0)
                _log(item, at, action, '已暂停同步。' if pause else '已恢复同步。')
                _store(db, scope, item)
                return _public(item)
            if item['paused'] or item.get('expires', 0) > at or (scheduled and not _due(item, at)):
                raise AppError('同步已暂停、尚未到期或正在进行。', 409)
            _order(db, scope, item['order_id'], actor)
            _payload(item, payload, scope == DEMO_SOURCE)
            token = uuid.uuid4().hex
            item.update(token=token, expires=at + LEASE, next_at=at + INTERVAL if item['automatic'] else 0)
            _store(db, scope, item)
        return self._sync(scope, item, token, payload, scheduled)

    def _sync(self, scope, item, token, payload, scheduled):
        actor = item['owner']
        error = None
        try:
            profile, _ = self._resolve(scope, item['profile'], item['stamp'])
            self._check(scope, actor, scheduled=scheduled)
            result = _fetch(profile, item, payload, now())
        except AppError as exc:
            error = exc

        # Fetch runs without any open DB transaction. Only the still-current claim can commit.
        with self.desk.connect(True) as db:
            self._check(scope, actor, scheduled=scheduled)
            current = _load(db, scope, item['id'], actor)
            at = now()
            if (not current or current.get('token') != token or current['expires'] <= at
                    or current.get('rev', 0) != item['rev']):
                raise AppError(CHANGED, 409)
            if not error:
                try:
                    _order(db, scope, item['order_id'], actor)
                    self._resolve(scope, item['profile'], item['stamp'])
                except AppError as exc:
                    error = exc
            if error and not item['rev']:
                db.execute('DELETE FROM inc_integrations WHERE scope=? AND id=?', (scope, item['id']))
            else:
                if error:
                    _log(item, at, 'failed', str(error))
                else:
                    _record(item, at, result, scheduled)
                item.pop('token', None)
                item.pop('expires', None)
                item.update(rev=item['rev'] + 1, checked=at, failed=bool(error),
                            next_at=at + INTERVAL if item['automatic'] else 0)
                _store(db, scope, item)
        if error:
            raise error
        return _public(item)

    def tick(self, scope):
        actor, at = self.desk.actor, now()
        try:
            if scope != self.app.intel.scope() or not self.app.watch.scheduler_allowed():
                return
            with self.app.storage.connect() as db:
                item = min((i for i in _rows(db, scope, actor) if _due(i, at)),
                           key=lambda i: (i['next_at'], i['id']), default=None)
            if item:
                self._update(scope, actor, 'sync', item, scheduled=True)
        except AppError:
            # A lost claim or failed read must not interrupt other scheduled work.
            return
