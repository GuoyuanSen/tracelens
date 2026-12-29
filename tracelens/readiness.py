"""Read-only operational checks over one private workspace's stored records."""
import json
import re

from . import __version__, repairs, vuln_store
from .demo import DEMO_SOURCE
from .desk import denied, now
from .repair_verify import _present, _seconds, _stable
from .tdp import AppError
from .vuln_advisor import _has_record


# Fixed projections only. These are the private governance and watch tables,
# not an inventory of the host, other schemas or credentials.
_COLUMNS = {name: 'scope id doc' for name in (
    'inc_orchestrations', 'inc_correlation_reviews', 'inc_runbooks', 'inc_cloud_resources',
    'inc_cloud_reviews', 'inc_access_reviews', 'inc_asset_reviews', 'inc_changes',
    'inc_integrations', 'inc_vulns', 'inc_vuln_assets')}
_COLUMNS.update(
    inc_exceptions='scope id vid active until_at doc',
    inc_repair_orders='scope id vid active job notice_at doc',
    inc_vuln_history='scope id vid at actor action note',
    watch_tasks='id source target state due token expires doc',
    watch_runs='id task source day finished doc')
_STATES = {'ok': '正常', 'attention': '需关注', 'unknown': '未知'}
_LIMIT = vuln_store.MAX_ROWS
_ID = re.compile('[a-f0-9]{32}')


def _require(condition):
    if not condition:
        raise ValueError('invalid diagnostic record')


class _TooManyRows(Exception):
    """Partial counts cannot establish the status of a whole check."""


def _result(total, flagged, detail, empty):
    if not total:
        return 'unknown', empty
    return ('attention' if flagged else 'ok'), detail


class _Checks:
    def __init__(self, db, scope, actor, at):
        self.db, self.scope, self.actor, self.at = db, scope, actor, at
        self.missing = set()

    def schema(self):
        names = tuple(_COLUMNS)
        marks = ','.join('?' for _ in names)
        if hasattr(self.db, 'tenant'):
            sql = f"""SELECT table_name,column_name FROM information_schema.columns
                      WHERE table_schema='tl' AND table_name IN ({marks})"""
        else:
            sql = f"""SELECT m.name,p.name FROM sqlite_master m JOIN pragma_table_info(m.name) p
                      WHERE m.type='table' AND m.name IN ({marks})"""
        columns = set(self.db.execute(sql, names))
        if not columns:
            return 'unknown', '未能读取必要字段的结构信息。'
        self.missing = {t for t, fields in _COLUMNS.items()
                        if any((t, f) not in columns for f in fields.split())}
        if self.missing:
            return 'attention', f'有 {len(self.missing)} 张表缺失或必要字段不可见。'
        return 'ok', f'已核对 {len(names)} 张治理和值守表的必要字段。'

    def _rows(self, sql):
        # Never report a clean sample as a complete check. LIMIT also bounds
        # the number of documents buffered by a PostgreSQL client cursor.
        for index, (key, raw, *extra) in enumerate(self.db.execute(sql + ' LIMIT ?', (self.scope, _LIMIT + 1))):
            if index >= _LIMIT:
                raise _TooManyRows
            _require(isinstance(key, str) and _ID.fullmatch(key))
            doc = json.loads(raw)
            _require(isinstance(doc, dict) and doc.get('scope', self.scope) == self.scope)
            yield key, doc, extra

    def _owned(self, sql):
        for key, doc, extra in self._rows(sql):
            if doc['owner'] != self.actor:
                continue
            _require(_has_record(doc) and doc['id'] == key)
            yield doc, extra

    def watch(self):
        total = due = failed = waiting = 0
        runs = {}
        sql = "SELECT id,doc,due,expires FROM watch_tasks WHERE source=? AND state='active'"
        for key, task, (deadline, expires) in self._rows(sql):
            _require(task['id'] == key and task['source'] == self.scope and _seconds(deadline)
                     and type(expires) is int and 0 <= expires < 10**10
                     and type(task['failures']) is int and task['failures'] >= 0)
            last = task['last']
            if last is not None:
                _require(isinstance(last, str) and _ID.fullmatch(last) and last not in runs)
                runs[last] = key
            total += 1
            due += deadline <= self.at and expires <= self.at
            failed += task['failures'] > 0
            waiting += last is None
        # Check the references in batches without materializing run evidence.
        ids = list(runs)
        for start in range(0, len(ids), 400):
            batch = ids[start:start + 400]
            marks = ','.join('?' for _ in batch)
            sql = f'SELECT id,task,finished FROM watch_runs WHERE source=? AND id IN ({marks})'
            for key, task, finished in self.db.execute(sql, (self.scope, *batch)):
                _require(runs.pop(key) == task and 0 < _seconds(finished) <= self.at)
        _require(not runs)
        detail = f'启用 {total} 项，到期待执行 {due} 项，最近复查失败 {failed} 项，尚无结果 {waiting} 项。'
        if waiting and not (due or failed):
            return 'unknown', detail
        return _result(total, due or failed, detail, '当前来源没有启用的值守任务。')

    def reviews(self):
        total = overdue = 0
        for _, doc, _ in self._rows('SELECT id,doc FROM inc_asset_reviews WHERE scope=?'):
            if doc['owner'] != self.actor:
                continue
            event = doc['history'][-1]
            _require(event['actor'] == self.actor and event['action'] in ('assign', 'review')
                     and 0 < _seconds(event['at']) <= self.at)
            if event['action'] == 'assign':
                _require(_seconds(event['due']) > event['at'])
                total += 1
                overdue += event['due'] <= self.at
        return _result(total, overdue, f'最近分派后尚无复核意见 {total} 项，其中已到期 {overdue} 项。',
                       '没有等待复核意见的资产分派记录。')

    def exceptions(self):
        total = due = expired = 0
        sql = 'SELECT id,doc,until_at FROM inc_exceptions WHERE scope=? AND active=1'
        for item, (until,) in self._owned(sql):
            review = _seconds(item['review_at'])
            _require(item['state'] == 'active' and _seconds(item['until']) == until
                     and 0 < _seconds(item['created']) < review < until
                     and item['created'] <= _seconds(item['activated']) <= self.at)
            total += 1
            expired += until <= self.at
            due += review <= self.at < until
        return _result(total, due or expired, f'标记生效 {total} 项，已到复核时间 {due} 项，已过期 {expired} 项。',
                       '没有标记为生效的例外记录。')

    def repairs(self):
        total = overdue = 0
        sql = 'SELECT id,doc FROM inc_repair_orders WHERE scope=? AND active=1'
        for order, _ in self._owned(sql):
            _require(order['state'] in ('assigned', *repairs.RECEIVED)
                     and 0 < _seconds(order['created']) <= self.at and order['created'] < _seconds(order['due']))
            total += 1
            overdue += order['due'] <= self.at
        return _result(total, overdue, f'未结工单 {total} 张，其中已逾期 {overdue} 张。', '没有未结整改工单。')

    def sync(self):
        total = failed = 0
        for key, item, _ in self._rows('SELECT id,doc FROM inc_integrations WHERE scope=?'):
            if item['owner'] != self.actor:
                continue
            if 'rev' not in item and 'token' in item:
                continue  # A first binding in flight has no published result.
            _require(_has_record(item) and item['id'] == key and type(item['failed']) is bool
                     and 0 < _seconds(item['checked']) <= self.at)
            total += 1
            failed += item['failed']
        return _result(total, failed, f'已绑定 {total} 项，其中最近同步失败 {failed} 项。',
                       '当前来源没有已完成绑定的同步记录。')

    def evidence(self):
        total = pending = 0
        for key, doc, _ in self._rows('SELECT id,doc FROM inc_vulns WHERE scope=?'):
            row, source = doc['row'], doc['input']
            _require(_has_record(row) and row['id'] == key == vuln_store._key(self.scope, source, False)
                     and all(part.get('scope', self.scope) == self.scope for part in (row, source))
                     and row['asset_id'] == source['asset_id']
                     and row['status'] in vuln_store.STATUSES and type(row['confirmed']) is bool)
            total += 1
            if (row['status'] == 'pending' or doc.get('needs_review')
                    or (row['status'] in ('open', 'reviewing') and
                        (not row['confirmed'] or not _stable(row['asset_id'])
                         or not _present(row['component']) or not _present(row['version'])
                         or not _present(source['evidence'])))):
                pending += 1
        return _result(total, pending, f'报告记录 {total} 条，其中证据待核实 {pending} 条。', '当前来源暂无报告记录。')

    def volume(self):
        findings, assets, history = self.db.execute("""SELECT
            (SELECT count(*) FROM inc_vulns WHERE scope=?),
            (SELECT count(*) FROM inc_vuln_assets WHERE scope=?),
            (SELECT count(*) FROM inc_vuln_history WHERE scope=?)""", (self.scope,) * 3).fetchone()
        full = (findings >= vuln_store.MAX_ROWS or assets >= vuln_store.MAX_ASSETS
                or history >= vuln_store.MAX_HISTORY)
        detail = f'当前来源有报告 {findings} 条、资产台账 {assets} 条、审计记录 {history} 条。'
        if full:
            detail += '至少一类记录已达到工作区上限。'
        return _result(findings + assets + history, full, detail,
                       '当前来源暂无报告、资产台账或相关审计记录。')


# Each check has a fixed title, destination, hint and table dependency list.
_CHECKS = (
    ('schema', '数据表结构', 'system', '升级后请管理员核对应用版本和数据库迁移记录。', ()),
    ('watch', '持续值守', 'watch', '核对最近复查记录、执行时间和离线设置。', ('watch_tasks', 'watch_runs')),
    ('reviews', '资产复核期限', 'assets', '核对最近一次分派的期限和复核意见。', ('inc_asset_reviews',)),
    ('exceptions', '例外复核期限', 'exceptions', '核对有效期、补偿措施和复核安排。', ('inc_exceptions',)),
    ('repairs', '整改工单期限', 'repairs', '核对工单期限、复测回执和未结原因。', ('inc_repair_orders',)),
    ('sync', '外部同步', 'integrations', '核对同步历史和授权。同步成功仅表示已读取回执。', ('inc_integrations',)),
    ('evidence', '报告证据', 'vulns', '对照原报告核实资产标识、版本、影响范围和证据。', ('inc_vulns',)),
    ('volume', '台账数据量', 'vulns', '各来源共用工作区限额，此处仅统计当前来源。',
     ('inc_vulns', 'inc_vuln_assets', 'inc_vuln_history')),
)


def _items(storage, scope, actor, at):
    items = []
    with storage.connect() as db:
        checks = _Checks(db, scope, actor, at)
        for key, title, route, hint, tables in _CHECKS:
            if checks.missing.intersection(tables):
                state, detail = 'unknown', '缺少必要的数据表或字段，无法核实。'
            else:
                try:
                    state, detail = getattr(checks, key)()
                except AppError:
                    raise
                except _TooManyRows:
                    state, detail = 'unknown', f'记录超过 {_LIMIT} 条，本次未完成全量核对。'
                except Exception:
                    # Never expose raw records, driver messages or paths.
                    state, detail = 'unknown', '无法完整读取或核实记录，请检查数据完整性。'
            items.append(dict(id=key, title=title, route=route, state=state, detail=detail, hint=hint))
    return items


def _markdown(items):
    lines = ['# TraceLens 运行诊断', '', '仅汇总当前来源的已有记录。未联网探测，未知项仍需核实。', '']
    for item in items:
        lines.append(f"- **{item['title']}** · {_STATES[item['state']]}。{item['detail']}{item['hint']}")
    return '\n'.join(lines) + '\n'


class Readiness:
    def __init__(self, app):
        self.app = app

    def _check(self, scope, *rights):
        app = self.app
        app.vulns.check(scope, *rights)
        actor, team = app.desk.actor, app.desk.team
        space = getattr(app.storage, 'space', None)
        if (actor != app.vulns.store.actor or app.desk.store is not app.storage
                or app.vulns.store.storage is not app.storage
                or actor != getattr(app.storage, 'account', actor) or space is not getattr(team, 'space', None)
                or (space and (not space.active or space.team is not team or space.slug == 'platform'))):
            denied()
        return actor, team, space.slug if space else '', app.storage

    def dashboard(self):
        scope = self.app.intel.scope()
        workspace = self._check(scope)
        actor, team, _, storage = workspace
        at = now()
        items = _items(storage, scope, actor, at)
        try:
            self.app.vulns.check(scope, 'export')
            can_export = True
        except AppError as exc:
            if exc.status != 403:
                raise
            can_export = False
        if self._check(scope) != workspace:
            denied()
        metrics = dict(total=len(items), ok=0, attention=0, unknown=0)
        for item in items:
            metrics[item['state']] += 1
        return dict(scope=scope, actor=actor, team=bool(team), demo=scope == DEMO_SOURCE, now=at,
                    version=__version__, can_export=can_export, items=items, metrics=metrics)

    def dispatch(self, action, body):
        if action != 'export':
            raise AppError('未知运行诊断操作。', 404)
        if not isinstance(body, dict) or set(body) - {'scope'}:
            raise AppError('运行诊断参数无效。')
        scope = self.app.intel.check_scope(body)
        workspace = self._check(scope, 'export')
        actor, _, _, storage = workspace
        report = _markdown(_items(storage, scope, actor, now()))
        if self._check(scope, 'export') != workspace:
            denied()
        return dict(markdown=report)
