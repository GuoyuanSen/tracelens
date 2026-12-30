"""One customer, one source, one latest round per original repair. No remote reads."""
from collections import Counter, defaultdict
import json

from . import hub, outcomes
from .demo import DEMO_SOURCE
from .desk import denied, now, scope_key
from .intelligence import OFFLINE
from .memory_index import pack
from .outcomes import DAY, _fraction, _id, _time
from .repair_verify import _seconds
from .tdp import AppError, validate_url
from .triage import fingerprint


SCHEMA = """CREATE TABLE IF NOT EXISTS desk.inc_portfolio(
    scope TEXT,owner TEXT,run TEXT,rev INTEGER NOT NULL,doc TEXT,PRIMARY KEY(scope,owner,run));"""
TTL = 7 * DAY
CHANGED = '工作区、授权或统计依据已变化，请刷新后核对。'
INVALID = '无法核实工单、轮次或证据，请核对原始台账。'
CONTEXT = {'scope', 'actor', 'workspace', 'days', 'view'}
SNAPSHOT = {'now', 'revision'}
ACTIONS = {'report': set(), 'export': SNAPSHOT | {'group'},
           'share': SNAPSHOT | {'id', 'confirm'}, 'revoke': SNAPSHOT | {'id', 'confirm'}}
VIEWS = {'team': '团队共享', 'mine': '本人发起', 'exercise': '独立合成演练'}
PROOFS = ('verified', 'failed', 'missing', 'invalid', 'inconclusive')
FOLLOW = ('confirmed', 'negative', 'suspected', 'unresolved', 'unseen')
NOTES = [
    '仅限当前客户工作区、当前来源和所选视图。以发起人和原工单归并，只取最新轮次，撤销剔除。不同视图存在重叠，不能相加。',
    '窗口左开右闭。保留全部未结和结案情况未知的工单，已关闭仅计期内关闭或期内有后续登记的工单。',
    '逾期按已知未结且到达期限计算。缺报指到期仍缺本轮回执，按当前办理人所在责任组归集。无到期任务的组不评价缺报。',
    '复测覆盖分母为可核实的本轮已回执工单，分子为通过或仍受影响。缺证含未复测、证据不足和依据失效。无授权单列。',
    '关闭后跟踪按原工单去重，剔除历史观测。确认复发优先，其余取最近观测。明确结论仅含确认复发、已排除或明确不受影响。',
    '无分母显示为横线。回执不能证明修复，缺少授权、缺证或未跟踪均不能推断安全。'
]
TEAM_NOTE = ('团队仅使用当前可见的共享整改任务和发起人逐单授权的七日快照。'
             '有快照的工单按发布时判断是否逾期，其余待回执工单按报告截止时间判断。未授权的已回执工单不推断结案、逾期或复测结论。')


def _check(ok, message=INVALID):
    if not ok:
        raise AppError(message, 409)


def _positive(value):
    return type(value) is int and value > 0


def _latest(db, scope, owner, handler):
    # Rank before applying visibility. A new private, reassigned or cancelled
    # round must suppress the older shared receipt even for a former handler.
    # Only a shared winner can bring a task document into this process.
    if hasattr(db, 'tenant'):
        assignee = "doc::jsonb->>'assignee'"
        repair = "doc::jsonb->>'repair'='true'"
        shared = "doc::jsonb->>'shared'='true'"
        number = "(doc::jsonb->>'round')::bigint"
    else:
        assignee = "json_extract(doc,'$.assignee')"
        repair = "json_extract(doc,'$.repair')=1"
        shared = "json_extract(doc,'$.shared')=1"
        number = "json_extract(doc,'$.round')"
    where = ' AND owner=?' if owner else ''
    assigned = ' AND j.handler=?' if handler else ''
    params = (scope_key(scope),) + ((owner,) if owner else ()) + ((handler,) if handler else ())
    return db.execute(f"""
        WITH ranked AS (
            SELECT scope,id,owner,run,status,due,doc,{shared} AS is_shared,{assignee} AS handler,
                count(*) OVER (PARTITION BY owner,run,{number}) AS copies,
                rank() OVER (PARTITION BY owner,run ORDER BY {number} DESC) AS position
            FROM desk.jobs WHERE scope=?{where} AND {repair}
        )
        SELECT j.id,j.owner,j.run,j.status,j.due,j.doc,p.rev,p.doc,j.copies
        FROM ranked j LEFT JOIN desk.inc_portfolio p
        ON p.scope=j.scope AND p.owner=j.owner AND p.run=j.run
        WHERE j.position=1 AND j.is_shared{assigned}
        ORDER BY j.owner,j.run LIMIT ?
    """, (*params, outcomes.LIMIT + 1))


def _jobs(db, desk, scope, viewer, people, at, mine):
    if not desk.team:
        return {}
    jobs = {}
    actor = viewer.actor
    handler = None if mine or viewer.lead or 'auditor' in people[actor]['roles'] else actor
    for index, row in enumerate(_latest(db, scope, actor if mine else None, handler)):
        _check(index < outcomes.LIMIT, '共享任务超过统计上限，无法完整核对。')
        key, owner, run, status, due, raw, revision, release, copies = row
        job = json.loads(raw)
        if (job.get('tenant', viewer.tenant) != viewer.tenant or job.get('scope', scope) != scope
                or job.get('trial') is not (scope == DEMO_SOURCE)):
            continue
        _check(copies == 1 and job['id'] == key and _id(key) and job['owner'] == owner and job['run'] == run and _id(run)
               and job['repair'] is True and job['shared'] is True and job['status'] == status
               and job['kind'] == 'assign' and not job.get('exception') and 'rollout' not in job
               and status in ('working', 'submitted', 'cancelled') and _positive(job['rev'])
               and _positive(job['round']) and _seconds(due) and job['due'] == due)
        who = job['assignee']
        if (status == 'cancelled' or owner == who or not desk.lead(people, owner)
                or not desk.repair_member(people, owner) or not desk.repair_member(people, who, 'analyst')
                or not desk.visible(people, job)):
            continue
        _check(0 < _seconds(job['created']) <= at and job['created'] <= _seconds(job['updated']) <= at
               and (job['round'] > 1 or job['created'] < due))
        if status == 'submitted':
            _check(job['writer'] == who and job['opinion'] and job['created'] <= _seconds(job['ended']) <= at
                   and 0 < _seconds(job['performed']) <= job['ended'])
        # Neither the roster nor the private order number is a public identifier.
        binding = fingerprint([viewer.tenant, scope_key(scope), owner, run, job, people[owner], people[who]])
        _check(revision is None or _positive(revision))
        jobs[owner, run] = dict(job=job, binding=binding, rev=revision or 0, raw=release)
    return jobs


def _facts(order, observations, at):
    history = order['history']
    number = 1
    job = history[0]['job']
    for event in history:
        if event['action'] == 'return':
            number += 1
            _check(event['job'] != job)
            job = event['job']
        _check(event['round'] == number and event['job'] == job)
    _check(_positive(order['round']) and order['round'] == number and order['job'] == job)
    proof = outcomes._proof(order, at) if order['state'] != 'assigned' else 'waiting'
    if order['state'] != 'closed':
        return dict(proof=proof, closed=0, follow='na', registered=0), ''
    entries = [o for o in observations if o['state'] != 'historical']
    if not entries:
        return dict(proof=proof, closed=order['closed'], follow='unseen', registered=0), ''
    latest = max(entries, key=lambda o: (o['state'] == 'confirmed', o['observed'], o['at'], o['id']))
    state = latest['state']
    follow = ('negative' if state in ('clear', 'dismissed') else
              state if state in ('confirmed', 'suspected') else 'unresolved')
    return dict(proof=proof, closed=order['closed'], follow=follow,
                registered=max(o['decision'] for o in entries)), latest['id']


def _released(entry, at, current):
    raw = entry['raw']
    if raw is None:
        return None
    doc = json.loads(raw)
    seal = doc.pop('seal')
    _check(set(doc) == {'at', 'binding', 'facts'} and seal == fingerprint([entry['rev'], doc]))
    if doc['binding'] != entry['binding'] or doc['at'] + TTL <= current:
        return None
    job = entry['job']
    facts = doc['facts']
    closed, follow = facts['closed'], facts['follow']
    _check(job['status'] == 'submitted' and job['ended'] <= _seconds(doc['at']) <= at
           and set(facts) == {'proof', 'closed', 'follow', 'registered'} and facts['proof'] in PROOFS
           and type(closed) is int and type(facts['registered']) is int
           and ((not closed and follow == 'na' and not facts['registered']) or
                (job['ended'] <= closed <= doc['at'] and facts['proof'] == 'verified' and follow in FOLLOW
                 and (facts['registered'] == 0 if follow == 'unseen' else closed <= facts['registered'] <= doc['at']))))
    return doc


def _publish(db, scope, actor, key, entry, facts, current):
    # Tombstones preserve the generation, so replaying an old confirmation after
    # revocation cannot republish even an otherwise identical snapshot.
    rev = entry['rev'] + 1
    raw = None
    if facts is not None:
        doc = dict(binding=entry['binding'], at=current, facts=facts)
        raw = pack(dict(doc, seal=fingerprint([rev, doc])))
    args = (scope_key(scope), actor, key)
    if rev == 1:
        cursor = db.execute('INSERT OR IGNORE INTO desk.inc_portfolio VALUES(?,?,?,?,?)', (*args, rev, raw))
    else:
        cursor = db.execute('UPDATE desk.inc_portfolio SET rev=?,doc=? WHERE scope=? AND owner=? AND run=? AND rev=?',
                            (rev, raw, *args, rev - 1))
    _check(cursor.rowcount == 1, CHANGED)


def _personal(app, db, scope, viewer, people, jobs, at, current):
    orders, observations, _ = outcomes._private(db, app, scope, viewer, at)
    grouped = defaultdict(list)
    for observation in observations.values():
        grouped[observation['order']].append(observation)
    for key, order in orders.items():
        if order['state'] == 'cancelled':
            continue
        facts, link = _facts(order, grouped[key], at)
        entry = jobs.get((viewer.actor, key))
        issued = 0
        eligible = False
        if entry:
            job = entry['job']
            _check(job['id'] == order['job'] and job['round'] == order['round']
                   and job['assignee'] == order['assignee'] and job['due'] == order['due']
                   and (job['status'] == 'working') == (order['state'] == 'assigned'))
            if job['status'] == 'submitted':
                _check(job['performed'] == order['performed'] and job['opinion'] == order['receipt'])
                eligible = viewer.investigate
                issued = (_released(entry, at, current) or {}).get('at', 0)
                entry['facts'] = facts
        unit = people.get(order['assignee'], {}).get('unit', '') if app.desk.team else '本人'
        yield dict(id=key, round=order['round'], due=order['due'], unit=unit, observation=link,
                   issued=issued, eligible=eligible, **facts), fingerprint([
                       order, grouped[key], entry and entry['rev'], entry and entry['binding']])


def _team(jobs, people, at, current):
    for entry in jobs.values():
        job = entry['job']
        release = _released(entry, at, current)
        if release:
            facts = release['facts']
        else:
            facts = dict(proof='waiting' if job['status'] == 'working' else 'hidden',
                         closed=0, registered=0, follow='na')
        yield dict(id=job['id'], round=job['round'], due=job['due'], unit=people[job['assignee']]['unit'],
                   observation='', issued=release['at'] if release else 0, eligible=False, **facts), (
                       entry['binding'], entry['rev'] if release else None)


def _exercise(at):
    # Independent in-memory fixtures exercise the same cohort and metric functions.
    for i, (unit, number, days, proof, follow) in enumerate([
            ('边界防护组', 3, -2, 'waiting', 'na'), ('边界防护组', 1, 1, 'failed', 'na'),
            ('终端组', 2, -4, 'verified', 'confirmed'), ('终端组', 1, -2, 'verified', 'suspected'),
            ('应用组', 1, 2, 'inconclusive', 'na'), ('应用组', 1, -1, 'hidden', 'na'),
            ('基础设施组', 2, -10, 'verified', 'unseen'), ('基础设施组', 1, 3, 'missing', 'na'),
            ('终端组', 1, -1, 'verified', 'negative'), ('边界防护组', 1, 2, 'waiting', 'na')], 1):
        closed = at + days * DAY - 3600 if follow != 'na' else 0
        yield dict(id=f'{i:032x}', unit=unit, round=number, due=at + days * DAY, proof=proof, follow=follow,
                   registered=closed + 3600 if closed and follow != 'unseen' else 0, closed=closed,
                   issued=0, eligible=False, observation=''), i


def _measure(rows):
    proof = Counter(r['proof'] for r in rows)
    follow = Counter(r['follow'] for r in rows)
    known = len(rows) - proof['hidden']
    closed = sum(follow[k] for k in FOLLOW)
    return dict(sample=len(rows), known=known, open=known-closed, closed=closed,
                due=sum(r['due_now'] for r in rows), missing_receipt=sum(r['unreported'] for r in rows),
                overdue=sum(r['overdue'] for r in rows), assessable=known-proof['waiting'],
                covered=proof['verified'] + proof['failed'], gaps=proof['missing'] + proof['invalid'] + proof['inconclusive'],
                decisive=follow['confirmed'] + follow['negative'],
                **{k: proof[k] for k in (*PROOFS, 'waiting', 'hidden')}, **{k: follow[k] for k in FOLLOW})


def _report(records, roster, view, at, days, workspace):
    start = at - days * DAY
    buckets = {name: [] for name in roster}
    versions = []
    for row, version in records:
        if row['closed'] and max(row['closed'], row['registered']) <= start:
            continue
        unit = row.pop('unit')
        _check(isinstance(unit, str) and len(unit) <= 32)
        asof = row['issued'] if view == 'team' and row['issued'] else at
        due = row['due'] <= at
        row.update(due_now=due, unreported=due and row['proof'] == 'waiting',
                   overdue=not row['closed'] and row['proof'] != 'hidden' and row['due'] <= asof)
        buckets.setdefault(unit, []).append(row)
        versions.append((row['id'], version))
    rows, groups = [], []
    for i, unit in enumerate(sorted(buckets), 1):
        code = f'G{i:02d}'
        items = buckets[unit]
        for row in items:
            row['group'] = code
        rows.extend(items)
        groups.append(dict(code=code, label=unit or '未分组', stats=_measure(items)))
    stats = _measure(rows)
    stats.update(groups_due=sum(g['stats']['due'] > 0 for g in groups),
                 groups_missing=sum(g['stats']['missing_receipt'] > 0 for g in groups))
    rows.sort(key=lambda r: (not r['unreported'], not r['overdue'], r['due'], r['id']))
    source_note = {
        'team': TEAM_NOTE,
        'mine': '仅使用本人整改工单、当前轮协作回执及复发台账。个人台账与团队任务不合计。',
        'exercise': '仅使用独立合成样本，所有结论均用于练习，不反映真实业务状态。'
    }
    notes = [source_note[view], *NOTES]
    revision = fingerprint([workspace, view, at, days, groups, rows, sorted(versions)])
    return dict(view=view, now=at, start=start, days=days, stats=stats, groups=groups, rows=rows,
                notes=notes, workspace=workspace, revision=revision)


def _markdown(board, selected):
    # Only server constants, dates, ordinal group aliases and numeric values.
    # Never interpolate roster labels, source addresses, tenant ids or receipt text.
    groups = [g for g in board['groups'] if not selected or g['code'] == selected]
    _check(not selected or len(groups) == 1, CHANGED)
    s = groups[0]['stats'] if selected else board['stats']
    mode = '合成演练 · 仅用于练习' if board['demo'] else '当前客户工作区 · 单一来源'
    due_groups = sum(g['stats']['due'] > 0 for g in groups)
    missing_groups = sum(g['stats']['missing_receipt'] > 0 for g in groups)
    lines = ['# TraceLens · 组织治理与客户报告（脱敏）', '',
             f"> {mode} · {VIEWS[board['view']]} · {selected or '全部责任组'}", '',
             f"统计窗口为 {_time(board['start'])} 至 {_time(board['now'])} UTC。", '',
             f"原工单 {s['sample']} 张，结案状态可核实 {_fraction(s['known'], s['sample'])}，"
             f"已回执但无有效授权 {s['hidden']} 张。",
             f"已知未结中逾期 {_fraction(s['overdue'], s['open'])}，到期缺报 {_fraction(s['missing_receipt'], s['due'])}，"
             f"缺报责任组 {_fraction(missing_groups, due_groups)}。",
             '', '## 复测与复发跟踪', '',
             f"复测证据覆盖 {_fraction(s['covered'], s['assessable'])}。通过 {s['verified']} 张，仍受影响 {s['failed']} 张。"
             f"缺证 {s['gaps']} 张，其中待复测 {s['missing']} 张、证据不足 {s['inconclusive']} 张、失效 {s['invalid']} 张。",
             f"关闭后有结论 {_fraction(s['decisive'], s['closed'])}。确认复发占明确结论 {_fraction(s['confirmed'], s['decisive'])}。"
             f"疑似 {s['suspected']} 张，未核实 {s['unresolved']} 张，无观测 {s['unseen']} 张。",
             '', '## 责任组核对', '',
             '| 组别 | 原工单 | 逾期 / 未结 | 缺报 / 到期 | 有证 / 应核 | 缺证 | 无授权 | 有结论 / 关闭 | 确认复发 / 有结论 |',
             '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for g in groups:
        m = g['stats']
        lines.append(f"| {g['code']} | {m['sample']} | {_fraction(m['overdue'], m['open'])} | "
                     f"{_fraction(m['missing_receipt'], m['due'])} | {_fraction(m['covered'], m['assessable'])} | "
                     f"{m['gaps']} | {m['hidden']} | {_fraction(m['decisive'], m['closed'])} | "
                     f"{_fraction(m['confirmed'], m['decisive'])} |")
    if not s['sample']:
        lines += ['', '没有可见样本，无法评价风险。']
    published = [r['issued'] for r in board['rows'] if (not selected or r['group'] == selected) and r['issued']]
    if board['view'] == 'team':
        lines += ['', f"有效快照 / 已回执工单为 {_fraction(s['assessable'], s['sample'] - s['waiting'])}。"]
        if published:
            lines.append(f'纳入的授权快照发布于 {_time(min(published))} 至 {_time(max(published))} UTC。')
    lines += ['', '## 来源与口径', '', *['- ' + note for note in board['notes']]]
    return '\n'.join(lines) + '\n'


class Portfolio:
    def __init__(self, app):
        self.app = app
        with app.desk.connect() as db:
            db.execute(SCHEMA)

    def dashboard(self):
        return self._run('report', dict(scope=self.app.intel.scope(), days=30,
                                        view='team' if self.app.desk.team else 'mine'))

    def dispatch(self, action, body):
        if not isinstance(action, str) or action not in ACTIONS:
            raise AppError('未知组织治理操作。', 404)
        if not isinstance(body, dict) or set(body) != CONTEXT | ACTIONS[action]:
            raise AppError('请核对治理报告参数。')
        if action == 'export' and not isinstance(body['group'], str):
            raise AppError('请核对责任组。')
        if action in ('share', 'revoke') and (body['confirm'] is not True or not _id(body['id'])):
            raise AppError('请确认本轮工单摘要授权。')
        return self._run(action, body)

    def _access(self, scope, action):
        app = self.app
        viewer = hub._viewer(app, scope)
        if app.repairs.app is not app or app.repairs.desk is not app.desk:
            denied()
        team = app.desk.team
        export = not team or (team.identity.permits(viewer.actor, 'export')
                              and 'auditor' not in app.desk.info()['roles'])
        if action == 'export':
            if not export:
                denied()
            app.vulns.check(scope, 'export')
        if action in ('share', 'revoke'):
            if not team or not viewer.investigate:
                denied()
            app.vulns.check(scope, 'investigate')
        return viewer, export

    def _read(self, db, scope, view, viewer, at, current, days, workspace):
        desk = self.app.desk
        if hasattr(db, 'tenant') and (db.account != viewer.actor or db.tenant != viewer.tenant):
            denied()
        roster, jobs = set(), {}
        if view == 'exercise':
            records = _exercise(at)
        else:
            people = desk.directory(db, repairs=True)
            jobs = _jobs(db, desk, scope, viewer, people, at, view == 'mine')
            if view == 'mine':
                records = _personal(self.app, db, scope, viewer, people, jobs, at, current)
            else:
                if viewer.lead:
                    roster = {p['unit'] for name, p in people.items()
                              if p['unit'] and desk.repair_member(people, name, 'analyst')}
                records = _team(jobs, people, at, current)
        board = _report(records, roster, view, at, days, workspace)
        board.update(scope=scope, actor=viewer.actor, demo=scope == DEMO_SOURCE or view == 'exercise',
                     team=bool(desk.team), org_id=desk.team.identity.org_id if desk.team else '',
                     tenant=viewer.tenant if getattr(desk.team, 'space', None) else '')
        return board, jobs

    def _run(self, action, body):
        app, days, view = self.app, body['days'], body['view']
        scope = app.intel.check_scope(body)
        if scope not in (DEMO_SOURCE, OFFLINE) and validate_url(scope, origin_only=True) != scope:
            raise AppError('请核对当前工作区的数据来源。', 409)
        if not isinstance(view, str) or view not in VIEWS or type(days) is not int or days not in outcomes.DAYS:
            raise AppError('请选择治理视图与统计窗口。')
        write = action in ('share', 'revoke')
        storage, desk, team = app.storage, app.desk, app.desk.team
        if (view == 'team' and not team) or (write and view != 'mine'):
            denied()
        viewer, can_export = self._access(scope, action)
        workspace = fingerprint([viewer, scope, can_export])
        if body.get('actor', viewer.actor) != viewer.actor or body.get('workspace', workspace) != workspace:
            denied()

        def check():
            if (self._access(scope, action) != (viewer, can_export) or app.storage is not storage
                    or desk is not app.desk or team is not desk.team):
                denied()

        try:
            with desk.connect(write) as db:
                current = now()
                at = body.get('now', current)
                _check(_seconds(at) and current - 3600 <= at <= current, '报告已过期，请刷新后重试。')
                board, jobs = self._read(db, scope, view, viewer, at, current, days, workspace)
                if action != 'report':
                    _check(board['revision'] == body['revision'], CHANGED)
                if write:
                    key = body['id']
                    entry = jobs.get((viewer.actor, key))
                    row = next((r for r in board['rows'] if r['id'] == key), None)
                    if not entry or not row or not row['eligible'] or 'facts' not in entry:
                        denied()
                    _check(action == 'share' or row['issued'], CHANGED)
                    _publish(db, scope, viewer.actor, key, entry, entry['facts'] if action == 'share' else None, current)
                    check()
                    return dict(id=key, workspace=workspace, action=action)
            if action == 'export':
                markdown = _markdown(board, body['group'])
                # Reopen outside the previous read transaction so a simultaneous
                # withdrawal or team change cannot leave a usable stale download.
                with desk.connect() as db:
                    fresh, _ = self._read(db, scope, view, viewer, at, now(), days, workspace)
                    _check(fresh['revision'] == board['revision'], CHANGED)
                check()
                return dict(markdown=markdown, workspace=workspace, revision=board['revision'], group=body['group'])
            check()
            return dict(board, can_export=can_export, can_share=bool(team and viewer.investigate))
        except AppError:
            raise
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, IndexError, OverflowError):
            raise AppError(INVALID, 409) from None
        except Exception:
            raise AppError('无法读取组织治理台账，请稍后重新核对。', 503) from None
