"""Read-only operations overview over one visitor's materialized private ledgers."""
from collections import defaultdict
import json
import re
from typing import NamedTuple

from . import changes, exceptions, incidents, repairs, rollout, vuln_store
from .demo import DEMO_SOURCE
from .desk import denied, now
from .intelligence import OFFLINE
from .repair_verify import _seconds
from .tdp import AppError, validate_url
from .triage import fingerprint


# The keys are also the complete set of permitted drill-down routes. No links,
# labels, free text or record identifiers are taken from a stored document.
_SECTIONS = {
    'incidents': ('investigate', '高优先级事件', '起', '已索引且仍待研判或调查中的高优先级及紧急事件。'),
    'vulns': ('investigate', '待跟进漏洞', '条', '报告中待核实、待修复和研判中的记录。'),
    'recurrences': ('investigate', '疑似复发记录', '条', '台账标记为疑似复发，需核对最新依据。'),
    'orchestration': ('investigate', '未完成编排', '个', '本人的草稿、运行中和已暂停的分析编排。'),
    'repairs': ('govern', '未结整改工单', '张', '本人发起且尚未关闭或撤销的工单。'),
    'exceptions': ('govern', '例外到期复核', '项', '已到复核时间的生效例外，以及过期后仍待审的申请。'),
    'assets': ('govern', '资产复核待办', '项', '最近一次分派后尚未记录复核意见的资产。'),
    'access': ('govern', '权限复核待办', '项', '本人分派后尚未记录权限复核意见的账号。'),
    'cloud': ('govern', '云与容器待复核', '项', '缺少当前快照复核意见或重新分派的资源。'),
    'integrations': ('operate', '最近同步失败', '项', '仅统计最近一次读取回执失败的绑定。'),
    'changes': ('operate', '未结束变更观察', '项', '观察中、暂停或待核对回退的变更记录。'),
    'runbooks': ('operate', '已过期知识', '篇', '已发布且有效期已结束的个人知识条目。'),
    'rollouts': ('operate', '已完成离线模拟', '次', '只计模拟计划，不能据此认定生产变更或修复成功。'),
}
_ACTIONS = {
    'incidents': ('high', '研判高优先级事件', '核对关键告警与调查证据，确认影响范围。'),
    'vulns': ('medium', '核对漏洞报告', '检查受影响的资产、组件版本及处置状态。'),
    'recurrences': ('medium', '复查疑似复发', '对照关闭时的复测和后续观测，检查依据是否仍然有效。'),
    'orchestration': ('normal', '查看未完成编排', '检查证据快照和上次停留的分析步骤。'),
    'repairs': ('normal', '跟进未结工单', '核对办理回执、复测安排和剩余时限。'),
    'exceptions': ('medium', '复核风险例外', '已到复核时间，请检查补偿措施和有效期。'),
    'assets': ('normal', '跟进资产复核', '检查最近分派的责任人与复核期限。'),
    'access': ('normal', '跟进权限复核', '核对授权范围和独立复核安排。'),
    'cloud': ('normal', '核对云与容器快照', '检查资源归属、观测时间和复核依据。'),
    'integrations': ('medium', '核对同步失败原因', '查看最近一次读取记录和授权状态。'),
    'changes': ('normal', '跟进变更观察', '查看当前批次的回执与验收记录。'),
    'runbooks': ('medium', '复查过期知识', '核对依据和适用范围，评估修订或退役。'),
}
# When an urgent subset exists, recommend it once instead of duplicating the queue.
_URGENT = {
    'repairs': ('跟进逾期工单', '工单已到期限，仍未关闭或撤销。'),
    'exceptions': ('核对过期例外', '有效期已结束，台账仍标记为生效或待审。'),
    'assets': ('核对逾期资产复核', '已到分派期限，尚未记录复核意见。'),
    'access': ('核对逾期权限复核', '已到分派期限，尚未记录复核意见。'),
    'cloud': ('核对逾期资源复核', '云与容器复核分派已到期限。'),
    'changes': ('核对回退记录', '观察记录处于待回退状态，请核实已有回执。'),
}
_PRIORITY = ('high', 'medium', 'normal')
_ID = re.compile('[0-9a-f]{32}')
_LIMIT = 10000

# Fixed JSON paths and indexed columns. Never select the document itself:
# it can include raw alerts, report evidence, access notes or credentials.
_LAST = 'history.-1.actor history.-1.action history.-1.at history.-1.due'
_SOURCES = {
    'incidents': ('inc_events', 'assessment.priority assessment.protected', 'rev state'),
    'vulns': ('inc_vulns', 'row.id row.rev row.status row.scope input.scope', ''),
    'recurrences': ('inc_recurrences', 'id rev state', ''),
    'orchestration': ('inc_orchestrations', 'id rev state', ''),
    'repairs': ('inc_repair_orders', 'id rev state created due', 'active'),
    'exceptions': ('inc_exceptions', 'id rev state created review_at until', 'active until_at'),
    'assets': ('inc_asset_reviews', _LAST, ''),
    'access': ('inc_access_reviews', 'id ' + _LAST, ''),
    'cloud': ('inc_cloud_resources', 'binding row.id row.basis history.-1.basis history.-1.rev', ''),
    'reviews': ('inc_cloud_reviews', 'binding history.-1.basis history.-1.rev ' + _LAST, ''),
    'integrations': ('inc_integrations', 'id rev checked failed expires', ''),
    'changes': ('inc_changes', 'id rev state', ''),
    'runbooks': ('inc_runbooks', 'id rev state binding expires published version', ''),
    'rollouts': ('inc_rollout_runs', 'id rev state', 'live'),
}


class _Viewer(NamedTuple):
    actor: str
    tenant: str
    admin: bool
    lead: bool
    investigate: bool
    automate: bool
    generation: tuple

    def can_follow(self, route):
        if route in ('changes', 'exceptions') and not self.lead:
            return False
        if route in ('changes', 'integrations', 'orchestration') and not self.automate:
            return False
        return self.investigate


def _viewer(app, scope):
    app.vulns.check(scope)
    store, desk = app.storage, app.desk
    actor, team = desk.actor, desk.team
    space = getattr(store, 'space', None)
    if (desk.store is not store or app.vulns.store.storage is not store or app.incidents.store is not store
            or app.intel.store is not store or app.watch.storage is not store or app.sources.storage is not store
            or actor != app.vulns.store.actor or actor != app.incidents.actor
            or actor != getattr(store, 'account', actor) or space is not getattr(team, 'space', None)
            or (space and (not space.active or space.team is not team or space.slug == 'platform'))):
        denied()
    if not team:
        if desk.path != store.directory / '.review.sqlite3':
            denied()
        return _Viewer(actor, '', True, True, True, True, ())
    identity = team.identity
    if (identity.team is not team or desk.path != identity.path
            or (not space and store.directory != (team.root / actor).resolve())):
        denied()
    with identity.connect() as db:
        me = identity.member(db, actor)
    admin = me['admin'] and (not space or actor in space.admins)
    rights = () if 'auditor' in me['roles'] else me['caps']
    return _Viewer(actor, space.slug if space else identity.org_id, admin, admin or 'lead' in me['roles'],
                   'investigate' in rights, 'automate' in rights,
                   (identity.org_id, me['uid'], me['rev'], me['revision']))


def _projection(name, postgres):
    table, fields, columns = _SOURCES[name]
    paths = ['scope', 'tenant', 'owner', *fields.split()]
    extra = ','.join(columns.split())
    if postgres:
        # PostgreSQL 17: preserve JSON booleans and integer types as in SQLite's
        # multi-path json_extract. A corrupt document invalidates only its section.
        args = ','.join("data #> '{" + p.replace('.', ',') + "}'" for p in paths)
        data = 'CASE WHEN doc IS JSON OBJECT THEN doc::jsonb END'
        values = f'json_build_array({args})::text'
        flags = f'json_build_array({extra})::text'
    else:
        args = ','.join("'$." + p.replace('.-1', '[#-1]') + "'" for p in paths)
        data = 'CASE WHEN json_valid(doc) THEN doc END'
        values = f'json_extract(data,{args})'
        flags = f'json_array({extra})'
    cols = ',' + extra if extra else ''
    return f"""SELECT '{name}',id,{values},{flags} FROM (
        SELECT id,{data} AS data{cols} FROM {table} WHERE scope=? LIMIT ?
    ) AS ledger"""


def _snapshot(storage, scope, viewer):
    # A single statement has one snapshot even on PostgreSQL READ COMMITTED.
    # Apply a bound per ledger before the driver buffers the projected rows.
    rows = defaultdict(list)
    with storage.connect() as db:
        postgres = hasattr(db, 'tenant')
        if postgres and (db.account != viewer.actor or db.tenant != viewer.tenant):
            denied()
        queries = [_projection(name, postgres) for name in _SOURCES if name != 'access' or viewer.admin]
        for name, key, data, flags in db.execute(' UNION ALL '.join(queries), (scope, _LIMIT + 1) * len(queries)):
            rows[name].append((key, data, flags))
    return rows


def _require(ok):
    if not ok:
        raise ValueError('invalid ledger metadata')


def _revision(value):
    return type(value) is int and value > 0


class _Counts:
    def __init__(self, rows, scope, viewer, at):
        self.rows, self.scope, self.viewer, self.at = rows, scope, viewer, at

    def records(self, name):
        rows = self.rows[name]
        _require(len(rows) <= _LIMIT)
        _, fields, columns = _SOURCES[name]
        for key, data, flags in rows:
            scope, tenant, owner, *values = json.loads(data)
            if scope not in (None, self.scope) or tenant not in (None, self.viewer.tenant):
                continue
            if owner is not None and owner != self.viewer.actor:
                continue
            if name not in ('incidents', 'vulns', 'cloud', 'reviews'):
                _require(owner == self.viewer.actor)
            row = dict(zip(fields.split(), values))
            row.update(zip(columns.split(), json.loads(flags)))
            if name == 'access' and tenant != self.viewer.tenant:
                continue
            if name in ('runbooks', 'cloud', 'reviews'):
                if row['binding'] != fingerprint([self.scope, self.viewer.actor, self.viewer.tenant, key]):
                    continue
            if name == 'vulns':
                if any(row[k] not in (None, self.scope) for k in ('row.scope', 'input.scope')):
                    continue
                row.update(id=row['row.id'], rev=row['row.rev'])
            _require(_ID.fullmatch(key) and row.get('id', key) == key)
            if name == 'integrations' and row['rev'] is None and _seconds(row['expires']):
                continue  # First binding is still a lease, without a published result.
            if 'rev' in row:
                _require(_revision(row['rev']))
            yield key, row

    def assignment(self, row):
        action = row['history.-1.action']
        when = _seconds(row['history.-1.at'])
        _require(row['history.-1.actor'] == self.viewer.actor and 0 < when <= self.at
                 and action in ('assign', 'review'))
        if action == 'review':
            return False, False
        due = _seconds(row['history.-1.due'])
        _require(due > when)
        return True, due <= self.at

    def classify(self, name, row):
        """Return (included in section, included in its urgent subset)."""
        state = row.get('state')
        if name == 'incidents':
            if state == 'merged':
                return None
            rank = row['assessment.priority']
            _require(state in incidents.STATES and type(rank) is int and 1 <= rank <= 4)
            # High and urgent events are always protected from muting.
            _require(rank < 3 or row['assessment.protected'] is True)
            return state in incidents.PENDING and rank >= 3, False
        if name == 'vulns':
            _require(row['row.status'] in vuln_store.STATUSES)
            return row['row.status'] in ('pending', 'open', 'reviewing'), False
        if name == 'recurrences':
            _require(state in ('suspected', 'confirmed', 'dismissed', 'clear', 'inconclusive', 'stale'))
            return state == 'suspected', False
        if name == 'orchestration':
            _require(state in ('draft', 'running', 'paused', 'completed', 'cancelled', 'stale'))
            return state in ('draft', 'running', 'paused'), False
        if name == 'repairs':
            _require(state in ('assigned', *repairs.RECEIVED, *repairs.ENDED))
            active = state not in repairs.ENDED
            _require(row['active'] == (1 if active else None))
            _require(0 < _seconds(row['created']) <= self.at and row['created'] < _seconds(row['due']))
            return active, active and row['due'] <= self.at
        if name == 'exceptions':
            _require(state in (*exceptions.LIVE, 'expired', 'rejected', 'revoked', 'superseded', 'invalidated'))
            _require(row['active'] == exceptions.LIVE.get(state) and row['until_at'] == row['until'])
            _require(0 < _seconds(row['created']) <= self.at
                     and row['created'] < _seconds(row['review_at']) < _seconds(row['until']))
            expired = state in exceptions.LIVE and row['until'] <= self.at
            return expired or (state == 'active' and row['review_at'] <= self.at), expired
        if name in ('assets', 'access'):
            return self.assignment(row)
        if name == 'integrations':
            _require(type(row['failed']) is bool and 0 < _seconds(row['checked']) <= self.at)
            return row['failed'], False
        if name == 'changes':
            _require(state in (*changes.LIVE, 'completed', 'cancelled', 'reverted'))
            return state in changes.LIVE, state == 'rollback'
        if name == 'runbooks':
            _require(state in ('draft', 'pending', 'published', 'rejected', 'retired') and _seconds(row['expires']))
            if state == 'published':
                _require(_revision(row['version']) and 0 < _seconds(row['published']) <= self.at
                         and row['published'] < row['expires'])
            return state == 'published' and row['expires'] <= self.at, False
        if name == 'rollouts':
            _require(state in (*rollout.LIVE, *rollout.ENDED) and row['live'] == int(state in rollout.LIVE))
            return state == 'completed', False
        raise ValueError('unknown ledger')

    def cloud(self):
        reviews = dict(self.records('reviews'))
        # Mirror Cloud's binding check. A foreign review must not be treated
        # as an absent review and generate a new assignment for this viewer.
        bound_keys = {key for key, _, _ in self.rows['reviews']}
        for key, row in self.records('cloud'):
            basis = row['row.basis']
            _require(row['row.id'] == key and re.fullmatch('[0-9a-f]{64}', basis)
                     and row['history.-1.basis'] == basis and _revision(row['history.-1.rev']))
            edit = reviews.get(key)
            if not edit:
                if key not in bound_keys:
                    yield True, False
                continue
            _require(_revision(edit['history.-1.rev']) and re.fullmatch('[0-9a-f]{64}', edit['history.-1.basis']))
            pending, late = self.assignment(edit)
            yield pending or edit['history.-1.basis'] != basis, late

    def measure(self, name):
        flags = self.cloud() if name == 'cloud' else (self.classify(name, r) for _, r in self.records(name))
        total = value = urgent = 0
        for flag in flags:
            if flag is not None:
                total += 1
                value += flag[0]
                urgent += flag[1]
        return (value if total else None), urgent


def _board(counts):
    viewer = counts.viewer
    sections, actions, gaps = [], [], []
    if not viewer.investigate:
        gaps.append('当前账号仅查看本人统计，不列出办理建议。')
    missing = set()
    for route, (group, title, unit, description) in _SECTIONS.items():
        value, urgent = None, 0
        if route == 'access' and not viewer.admin:
            description = '仅 Team 管理员可查看权限复核分派统计。'
            gaps.append(description)
        else:
            try:
                value, urgent = counts.measure(route)
                if value is None:
                    missing.add(route)
            except (ValueError, KeyError, TypeError, RecursionError):
                description = '记录不完整或超出统计上限，无法核实。'
                gaps.append(title + '无法完整统计，请核对原台账。')
        attention = bool(value and route in _ACTIONS)
        state = 'unknown' if value is None else 'attention' if attention else 'normal'
        sections.append(dict(id=route, title=title, route=route, value=value, unit=unit,
                             description=description, state=state, group=group))
        if attention and viewer.can_follow(route):
            priority, action, reason = _ACTIONS[route]
            if urgent:
                priority = 'high'
                action, reason = _URGENT[route]
            actions.append(dict(title=action, route=route, reason=reason, count=urgent or value, priority=priority))
    if missing:
        gaps.append(f'当前来源有 {len(missing)} 项指标暂无可统计的记录，显示为未知。')
    if 'incidents' in missing:
        gaps.append('调查快照需在事件中心完成索引后才计入事件。')
    actions.sort(key=lambda item: _PRIORITY.index(item['priority']))
    return sections, actions, gaps


class Hub:
    def __init__(self, app):
        self.app = app

    def dashboard(self):
        app = self.app
        scope = app.intel.scope()
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对当前工作区的数据来源。', 409)
        storage, team = app.storage, app.desk.team
        viewer = _viewer(app, scope)
        at = now()
        try:
            rows = _snapshot(storage, scope, viewer)
        except AppError:
            raise
        except Exception:
            raise AppError('无法读取运营概览，请检查工作区台账。', 503) from None
        sections, actions, gaps = _board(_Counts(rows, scope, viewer, at))
        if _viewer(app, scope) != viewer or storage is not app.storage or team is not app.desk.team:
            denied()
        return dict(scope=scope, actor=viewer.actor, team=bool(team), demo=scope == DEMO_SOURCE,
                    now=at, sections=sections, actions=actions, gaps=gaps)
