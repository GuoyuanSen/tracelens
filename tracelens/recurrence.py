"""Offline follow-up of privately reported findings after a verified, reviewed closure."""
from collections import defaultdict
import json
import re
import time
import uuid

from . import vuln_store
from .memory_index import pack
from .repair_verify import _present, _seconds, _stable
from .repairs import _required
from .tdp import AppError
from .triage import fingerprint


SCHEMA = """
CREATE TABLE IF NOT EXISTS inc_recurrences (
    scope TEXT,id TEXT,vid TEXT,order_id TEXT,stamp INTEGER,doc TEXT,PRIMARY KEY(scope,id));
CREATE INDEX IF NOT EXISTS recurrence_finding ON inc_recurrences(scope,vid);
CREATE UNIQUE INDEX IF NOT EXISTS recurrence_observation ON inc_recurrences(scope,order_id,stamp);
"""
CONFLICT = '同一观测时间的身份、来源或报告依据冲突，请核对原件并补充新的复测。'


def _orders(db, scope, actor, vid=None):
    """Newest verified closure per finding, with insertion order breaking same-second ties."""
    query = 'SELECT id,vid,active,doc FROM inc_repair_orders WHERE scope=?'
    params = (scope,)
    if vid is not None:
        query += ' AND vid=?'
        params += (vid,)
    closed, active = {}, set()
    for key, finding, live, raw in db.execute(query + ' ORDER BY rowid DESC', params):
        if live:
            active.add(finding)
            continue
        order = json.loads(raw)
        if (order['owner'] != actor or order['state'] != 'closed' or order.get('stale')
                or not _seconds(order['closed']) or order['id'] != key or order['vid'] != finding
                or (order.get('verification') or {}).get('state') != 'verified'):
            continue
        base = order['baseline']
        review = order['history'][-1] if order.get('history') else {}
        if (review.get('action') != 'close' or review.get('actor') != actor or not review.get('note')
                or review.get('at') != order['closed'] or base.get('id') != finding
                or vuln_store._key(scope, base, False) != finding):
            continue
        if finding not in closed or closed[finding]['closed'] < order['closed']:
            closed[finding] = order
    return closed, active


def _report_key(row):
    # first_seen may have been folded across rows. Only last_seen dates this observation.
    return fingerprint({k: row.get(k) for k in (
        'asset_id', 'ip', 'node', 'component', 'cve', 'source', 'last_seen',
        'version', 'confirmed', 'fixed_version', 'advisory', 'evidence')})


def _finding_key(row):
    # Bookmarks, ownership and notes may change independently of the evidence.
    return fingerprint({k: v for k, v in row.items()
                        if k not in ('rev', 'favorite', 'owner', 'first_seen', 'last_seen')})


def _conclusion(row):
    # _normalize maps "unconfirmed", missing, and "not_affected" to the same False.
    # Require a complete structured conclusion in the existing evidence column.
    try:
        evidence = json.loads(row.get('evidence', ''), object_pairs_hook=vuln_store._unique)
    except (ValueError, TypeError, RecursionError, AppError):
        return '', ''
    if not isinstance(evidence, dict) or 'result' not in evidence:
        return '', ''
    reference = evidence.get('reference')
    if (set(evidence) == {'result', 'reference'} and _present(reference)
            and reference.isprintable() and len(reference) <= 256):
        return evidence['result'], reference.strip()
    return evidence['result'], ''


def _classify(order, row, doc, stamp, now):
    base = order['baseline']
    retest = order['verification'].get('evidence', {})
    if not _stable(row['asset_id']) or row['asset_id'] != base['asset_id']:
        return 'inconclusive', '仅 IP 相同，稳定资产标识缺失或冲突，不能认定为同一资产。'
    if not stamp:
        return 'inconclusive', '缺少明确的最近观测时间 last_seen，不能使用导入时间。'
    if stamp > now:
        return 'inconclusive', '报告观测时间在未来，请核实时间。'
    if stamp <= order['closed']:
        return 'historical', '本次观测不晚于工单关闭时间，只作为历史依据。'
    if (not doc or doc.get('conflicting') or doc.get('conflict') or doc.get('needs_review')
            or any(len({x[k] for x in (base, retest, row, doc['row']) if x.get(k)}) > 1
                   for k in ('ip', 'node'))):
        return 'inconclusive', '资产身份、地址或节点存在冲突，请先复核。'
    if (not _present(row['source']) or row['source'] in vuln_store.KINDS.values()
            or row['source'] != base['source']):
        return 'inconclusive', '报告来源缺失或与原报告冲突，请核对来源。'
    if not _present(row['version']):
        return 'inconclusive', '报告缺少实际部署版本，请补充版本依据。'
    result, reference = _conclusion(row)
    if row['confirmed'] is True:
        if result not in ('', 'affected'):
            return 'inconclusive', '受影响标记与复测结论冲突，请核对报告。'
        return 'suspected', '关闭后同一来源再次确认该资产的同一组件受影响，请人工复核。'
    if (result == 'clear' and reference and reference != retest.get('reference')
            and row['version'] == base['fixed_version'] == retest.get('version')
            and row['fixed_version'] in ('', row['version'])):
        return 'clear', '新复测报告明确不受影响，部署版本与关闭时验证的修复版本一致。'
    return 'inconclusive', '未确认影响或缺少可核实的不受影响结论、复测编号与对应修复版本。'


def _stale(item, order, doc, active, now):
    if not order or order['id'] != item['order_id'] or fingerprint(order) != item['order_basis']:
        return '最近一次人工验证关闭的工单或复测依据已变化。'
    if item['vid'] in active:
        return '当前漏洞已有未结整改工单。'
    if not doc or doc['row']['status'] != 'resolved':
        return '当前漏洞不再处于已修复状态。'
    row = doc['row']
    if (row['id'] != item['vid'] or row['confirmed'] is not True or doc.get('exception_id')
            or _finding_key(row) != item['finding_basis'] or _report_key(doc['input']) != item['report_basis']
            or _classify(order, doc['input'], doc, item['observed'], now)[0] != 'suspected'):
        return '当前漏洞或报告依据已更新，请核对最新观测。'
    return ''


def _event(item, now, actor, action, note):
    item['rev'] += 1
    item['history'].append(dict(at=now, actor=actor, action=action, note=note))


def _save(db, scope, item):
    db.execute('UPDATE inc_recurrences SET doc=? WHERE scope=? AND id=?',
               (pack(item), scope, item['id']))


def _groups(scope, orders, rows):
    # IP is a hint for an explicit warning only. Never use it to select a finding to reopen.
    hints = {}
    for vid, order in orders.items():
        base = order['baseline']
        if base['ip']:
            hint = base['ip'], base['component'].casefold(), base['cve']
            hints[hint] = vid if hint not in hints else None
    groups = defaultdict(dict)
    for row in rows:
        vid = vuln_store._key(scope, row, False)
        if vid not in orders:
            vid = hints.get((row['ip'], row['component'].casefold(), row['cve']))
        if vid:
            groups[vid].setdefault(_seconds(row['last_seen']), []).append(row)
    return groups


def _previous(db, scope, groups, orders):
    # Bound both parameter counts and round trips on multi-finding imports.
    keys = [orders[vid]['id'] for vid in groups]
    previous = defaultdict(dict)
    for start in range(0, len(keys), 400):
        batch = keys[start:start+400]
        marks = ','.join('?' for _ in batch)
        records = db.execute(f"""SELECT order_id,stamp,doc FROM inc_recurrences
                                 WHERE scope=? AND order_id IN ({marks})""", (scope, *batch))
        for order_id, stamp, raw in records:
            previous[order_id][stamp] = json.loads(raw)
    return previous


class Recurrences:
    def __init__(self, app):
        self.app = app
        with app.storage.connect() as db:
            db.executescript(SCHEMA)

    def observe(self, db, scope, kind, rows, findings, changes, actor):
        """Called only inside the importer's write transaction, after writing the plan."""
        if actor != self.app.desk.actor:
            raise AppError('报告操作人与当前账号不符。', 403)
        if kind not in ('report', 'cyclonedx'):
            return
        orders, active = _orders(db, scope, actor)
        now = int(time.time())
        groups = _groups(scope, orders, rows)
        existing = _previous(db, scope, groups, orders)
        inserts = []
        for vid, samples in groups.items():
            order = orders[vid]
            base = order['baseline']
            doc = findings.get(vid)
            previous = existing[order['id']]
            order_basis = fingerprint(order)
            finding_basis = _finding_key(doc['row']) if doc else ''
            latest = max((stamp for stamp, item in previous.items()
                          if item['asset_id'] == base['asset_id'] and stamp <= item['history'][0]['at']), default=0)
            for stamp in sorted(samples, reverse=True):
                group = samples[stamp]
                row = group[0]
                if stamp <= now and any(r['asset_id'] == base['asset_id'] for r in group):
                    latest = max(stamp, latest)
                prior = previous.get(stamp)
                basis = _report_key(row)
                conflict = any(_report_key(r) != basis for r in group[1:])
                if prior:
                    # Never flip a decision or restore a superseded observation by replay.
                    if (prior['state'] in ('suspected', 'clear')
                            and (conflict or prior['report_basis'] != basis)):
                        prior.update(state='inconclusive', reason=CONFLICT)
                        _event(prior, now, actor, 'inconclusive', CONFLICT)
                        _save(db, scope, prior)
                    continue
                state, reason = _classify(order, row, doc, stamp, now)
                if conflict:
                    state, reason = 'inconclusive', CONFLICT
                item = dict(id=uuid.uuid4().hex, vid=vid, owner=actor, rev=0, order_id=order['id'],
                            cve=row['cve'], component=row['component'], asset_id=row['asset_id'],
                            ip=row['ip'], node=row['node'], version=row['version'], source=row['source'],
                            baseline_version=base['version'], baseline_asset_id=base['asset_id'],
                            baseline_ip=base['ip'], baseline_source=base['source'],
                            fixed_version=base['fixed_version'], closed=order['closed'], observed=stamp,
                            evidence=row['evidence'], state=state, reason=reason, history=[],
                            order_basis=order_basis, report_basis=basis, finding_basis=finding_basis)
                if state == 'suspected':
                    stale = ('已有更新的观测，不能使用旧报告重新打开漏洞。' if stamp < latest
                             else _stale(item, order, doc, active, now))
                    if stale:
                        item.update(state='stale', reason=stale)
                _event(item, now, actor, 'observe', item['reason'])
                inserts.append((scope, item['id'], vid, order['id'], stamp, pack(item)))
            if vid in changes:
                for item in previous.values():
                    if item['state'] == 'suspected':
                        stale = _stale(item, order, doc, active, now)
                        if stale:
                            item.update(state='stale', reason=stale)
                            _event(item, now, actor, 'stale', stale)
                            _save(db, scope, item)

        if inserts:
            db.executemany('INSERT INTO inc_recurrences VALUES(?,?,?,?,?,?)', inserts)

    def dashboard(self, scope):
        self.app.intel.check_scope({'scope': scope})
        actor = self.app.desk.actor
        with self.app.storage.connect() as db:
            db.execute('BEGIN')
            records = db.execute('SELECT doc FROM inc_recurrences WHERE scope=? ORDER BY stamp DESC,rowid DESC',
                                 (scope,))
            items = [item for raw, in records if (item := json.loads(raw))['owner'] == actor]
            pending = [item for item in items if item['state'] == 'suspected']
            if pending:
                orders, active = _orders(db, scope, actor)
                vids = {item['vid'] for item in pending}
                docs = {vid: json.loads(raw) for vid, raw in db.execute(
                    'SELECT id,doc FROM inc_vulns WHERE scope=?', (scope,)) if vid in vids}
                now = int(time.time())
                for item in pending:
                    vid = item['vid']
                    stale = _stale(item, orders.get(vid), docs.get(vid), active, now)
                    if stale:
                        item.update(state='stale', reason=stale)
        self.app.intel.check_scope({'scope': scope})
        return items

    def decide(self, scope, b):
        if not isinstance(b, dict) or b.get('scope', scope) != scope:
            raise AppError('请核对数据来源和复发复核参数。')
        key, decision = b.get('id'), b.get('decision')
        if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{32}', key):
            raise AppError('复发记录标识无效。')
        if decision not in ('confirm', 'dismiss'):
            raise AppError('请选择确认或排除复发。')
        note = _required(b.get('note'), 500, '复核意见', True)
        actor = self.app.desk.actor
        with self.app.desk.connect(True) as db:
            self.app.intel.check_scope({'scope': scope})
            record = db.execute('SELECT doc FROM inc_recurrences WHERE scope=? AND id=?', (scope, key)).fetchone()
            if not record or (item := json.loads(record[0]))['owner'] != actor:
                raise AppError('未找到复发记录。', 404)
            if type(b.get('rev')) is not int or b['rev'] != item['rev'] or item['state'] != 'suspected':
                raise AppError('复发记录已更新或不支持复核，请刷新。', 409)
            vid = item['vid']
            self.app.vulns.check(scope, 'investigate')
            if self.app.vulns.store.active_exception(db, scope, vid):
                raise AppError('请先复核关联的风险例外。', 409)
            orders, active = _orders(db, scope, actor, vid)
            doc = self.app.vulns.store._fetch(db, scope, vid)
            now = int(time.time())
            stale = _stale(item, orders.get(vid), doc, active, now)
            if stale:
                raise AppError(stale, 409)
            vuln_store._quota(db)
            if decision == 'confirm':
                doc['manual']['status'] = doc['row']['status'] = 'open'
                doc['row']['rev'] += 1
                db.execute('UPDATE inc_vulns SET doc=? WHERE scope=? AND id=?', (pack(doc), scope, vid))
                item.update(state='confirmed', reason='人工确认复发，原漏洞已恢复待修复，可另行发起整改。')
            else:
                item.update(state='dismissed', reason='人工排除本次复发，保留原漏洞状态。')
            _event(item, now, actor, decision, note)
            _save(db, scope, item)
            detail = f"工单 {item['order_id']} · 复发记录 {key} · {item['reason']} · {note}"
            db.execute('INSERT INTO inc_vuln_history VALUES(?,?,?,?,?,?,?)',
                       vuln_store._audit(scope, vid, actor, 'recurrence_' + decision, detail))
            self.app.intel.check_scope({'scope': scope})
            return item
