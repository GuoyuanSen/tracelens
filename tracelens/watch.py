"""Persistent, scoped monitoring of existing investigations, including offline exercises."""
from datetime import datetime, timedelta, timezone
import json
import logging
import re
import threading
import time
import uuid

from .agent import snapshot_for
from .demo import DEMO_SOURCE, DemoClient
from .evidence import group_key, remediation_comparison
from .intelligence import OFFLINE
from .investigation import analyze, markdown_text
from .notify import Notifications
from .tdp import AppError

ZONE = timezone(timedelta(hours=8))
DAY = 86400
POLL = 15
LEASE = 300
MAX_PERIOD = 7 * 24 * 60
LOG = logging.getLogger(__name__)


class _Interrupted(AppError):
    """The claim no longer authorizes publishing or rescheduling this window."""

    def __init__(self):
        super().__init__('值守已停止、授权变化或任务已被接手。', 409)


def day_key(timestamp):
    return datetime.fromtimestamp(timestamp, ZONE).date().isoformat()


def next_run(schedule, now):
    if schedule['kind'] == 'daily':
        hour, minute = map(int, schedule['at'].split(':'))
        at = datetime.fromtimestamp(now, ZONE).replace(hour=hour, minute=minute, second=0, microsecond=0)
        return int(at.timestamp()) + (DAY if at.timestamp() <= now else 0)
    return now + schedule['minutes'] * 60


def options(body):
    if not isinstance(body, dict):
        raise AppError('值守设置格式错误。')
    kind = body.get('kind', 'hourly')
    if kind == 'daily':
        at = body.get('at')
        if not isinstance(at, str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', at):
            raise AppError('请填写每天复查的时间。')
        schedule = {'kind': kind, 'at': at}
    elif kind in ('hourly', 'interval'):
        minutes = 60 if kind == 'hourly' else body.get('minutes')
        if type(minutes) is not int or not 5 <= minutes <= MAX_PERIOD:
            raise AppError('自定义周期为 5 到 10080 整分钟。')
        schedule = {'kind': kind, 'minutes': minutes}
    else:
        raise AppError('不支持的复查周期。')
    for key in ('notify', 'follow'):
        if type(body.get(key, False)) is not bool:
            raise AppError('自动关联和通知选项须为布尔值。')
        schedule[key] = body.get(key, False)
    return schedule


def delta(analysis, previous):
    """Classify each new record against earlier snapshots, never against its own batch."""
    known, routes = set(), set()
    for event in previous:
        known.add(group_key(event, False))
        routes.add(group_key(event))
    refs = {'new': [], 'repeat': [], 'changed': []}
    for event in analysis['evidence']:
        if group_key(event) in routes:
            key = 'repeat'
        elif group_key(event, False) in known:
            key = 'changed'
        else:
            key = 'new'
        refs[key].append(event['ref'])
    return refs


def dumps(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def daily(rows, day):
    summary = {'day': day, 'runs': 0, 'targets': [], 'attention': 0, 'failed': 0, 'new': 0,
               'repeat': 0, 'changed': 0, 'partial': 0, 'after_action': 0, 'high': 0}
    targets = {}
    for run in rows:
        item = targets.setdefault(run['target'], {'target': run['target'], 'runs': 0, 'attention': 0,
            'failed': 0, 'new': 0, 'repeat': 0, 'changed': 0, 'partial': 0, 'after_action': 0, 'high': 0})
        for group in (summary, item):
            group['runs'] += run.get('runs', 1)
            for key in ('new', 'repeat', 'changed', 'attention', 'partial', 'failed', 'after_action', 'high'):
                group[key] += int(run[key])
        if run.get('case_id'):
            item['case_id'] = run['case_id']
    summary['targets'] = sorted(targets.values(), key=lambda t: (-t['attention'], -t['high'], t['target']))
    return summary


def brief_text(brief, source):
    lines = ['# TraceLens · 威胁透镜 | 每日安全简报 · ' + brief['day'], '',
             '合成演练数据' if source.startswith('demo:') else '平台 ' + markdown_text(source),
             '按复查完成日统计（UTC+8），同一事件可能出现在不同监控对象中。', '',
             '复查 %d 次，待跟进 %d 次，失败 %d 次，有覆盖缺口 %d 次。' %
             (brief['runs'], brief['attention'], brief['failed'], brief['partial']),
             '新增行为 %d 条，同类再现 %d 条，对端或指标变化 %d 条，高危记录 %d 条。' %
             (brief['new'], brief['repeat'], brief['changed'], brief['high']),
             '处置后仍有同类记录 %d 次。' % brief['after_action'], '', '## 对象与待办', '']
    for item in brief['targets']:
        lines.append('- %s · 复查 %d 次 · 待跟进 %d 次 · 新增 %d 条 · 再现 %d 条 · 变化 %d 条 · 处置后同类行为 %d 次' %
                     (markdown_text(item['target']), item['runs'], item['attention'], item['new'], item['repeat'],
                      item['changed'], item['after_action']))
        if item['failed'] or item['partial']:
            lines.append('  - 核实查询权限和采集覆盖，再补查缺口。')
        if item['after_action'] or item['high']:
            lines.append('  - 查看高危或处置后的关联记录，结合终端证据核实。')
        if item.get('case_id'):
            lines.append('  - 最近证据档案 ' + item['case_id'])
    if not brief['runs']:
        lines.append('当日尚无值守记录。')
    lines += ['', '未返回记录不能证明风险消除。通信关联不能证明主机失陷。']
    return '\n'.join(lines) + '\n'


class Watch:
    def __init__(self, app, hooks=None, clock=time.time):
        self.app = app
        self.storage = app.storage
        self.clock = clock
        self.channels = Notifications(self.storage, {} if hooks is None and self.storage.managed is not None else hooks)
        self.shutdown = threading.Event()
        self.worker = None
        self._lock = threading.Lock()
        self._poll_reader = threading.local()
        self._errors = {}
        self._after = None
        self.last_index_error = None
        self.allowed = lambda: True
        self.scheduler_allowed = lambda: self.allowed()
        with self.storage.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS watch_tasks (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL, state TEXT NOT NULL,
                    due INTEGER NOT NULL, token TEXT, expires INTEGER NOT NULL DEFAULT 0, doc TEXT NOT NULL);
                CREATE UNIQUE INDEX IF NOT EXISTS watch_scope ON watch_tasks(source,target) WHERE state!='ended';
                CREATE TABLE IF NOT EXISTS watch_runs (
                    id TEXT PRIMARY KEY, task TEXT NOT NULL, source TEXT NOT NULL, day TEXT NOT NULL,
                    finished INTEGER NOT NULL, doc TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS watch_history ON watch_runs(task, finished);
                CREATE INDEX IF NOT EXISTS watch_date ON watch_runs(source, day);
                CREATE TABLE IF NOT EXISTS watch_daily (source TEXT NOT NULL, day TEXT NOT NULL,
                    target TEXT NOT NULL, doc TEXT NOT NULL, PRIMARY KEY(source, day, target));
                CREATE TABLE IF NOT EXISTS watch_channel (id INTEGER PRIMARY KEY, settings TEXT NOT NULL);
            """)

    def _selected(self):
        # Read the URL and enabled flag from the same profile. Demo needs no connector lookup.
        if self.storage.base_config().get('mode') == 'demo':
            return DEMO_SOURCE, True
        db = getattr(self._poll_reader, 'db', None)
        if db is None:
            selected = self.app.sources.selected()
        else:
            selected = next(p for p in self.app.sources.profiles(db).values() if p['selected'])
        return (selected['url'] or '').rstrip('/'), selected['enabled']

    def source(self):
        return self._selected()[0]

    def record_error(self, scope, stage):
        # One timestamp per fixed stage per workspace, never exception text or job identifiers.
        at = int(self.clock())
        with self._lock:
            self._errors[stage] = (scope, at)
            if stage == 'incidents':
                self.last_index_error = at
        LOG.warning('TraceLens 调度步骤未完成 [%s]', stage)

    def can_schedule(self, scope, *, online=False):
        space = getattr(self.storage, 'space', None)
        if self.shutdown.is_set() or not getattr(space, 'active', True) or not self.scheduler_allowed():
            return False
        if getattr(self.storage, 'cluster', None):
            from .cluster_state import CURRENT
            job = CURRENT.get()
            if job and (job.info['tenant_id'] != space.slug or job.info['account_id'] != self.storage.account):
                return False
        source, enabled = self._selected()
        if (source or OFFLINE) != scope:
            return False
        if online and scope != DEMO_SOURCE and (not source or not enabled or self.app.sources.offline()):
            return False
        return not self.shutdown.is_set()

    def stage(self, scope, name, action, *, online=False):
        """Run an independent step once. Cluster fencing and process exits must propagate."""
        try:
            if self.can_schedule(scope, online=online):
                action()
        except Exception:
            self.record_error(scope, name)

    def tasks(self, db):
        result = []
        for state, due, expires, doc in db.execute(
                'SELECT state,due,expires,doc FROM watch_tasks ORDER BY rowid DESC'):
            task = json.loads(doc)
            task.update(state=state, due=due, running=expires > self.clock())
            result.append(task)
        return result

    def exercise(self):
        # Replay a known synthetic window, never an invented event in an existing case.
        now = int(self.clock())
        host = '192.0.2.10'
        with self.storage.connect() as db:
            if any(t['source'] == DEMO_SOURCE and t['target'] == host and t['state'] != 'ended'
                   for t in self.tasks(db)):
                raise AppError('财务终端已有值守任务，可先查看执行记录。', 409)
        client = DemoClient(now)
        start, end = now - DAY, now - 5601
        data = analyze(host, start, end, client.logs(host, start, end))
        data.update(mode='demo', demo_anchor=now)
        case = self.storage.create(host, DEMO_SOURCE, data)
        item = self.app.post('/api/cases/' + case['id'] + '/remediation',
                             {'performed_at': end + 1, 'action': '演练：核实异常连接', 'scope': host,
                              'verification': '合成场景，无真实处置'})
        task = self.create({'case_id': case['id'], 'snapshot_id': case['snapshots'][0]['id'],
                            'remediation_id': item['remediations'][0]['id']})
        self.run(task['id'], manual=True)
        return task

    def create(self, body):
        now = int(self.clock())
        schedule = options(body)
        if not isinstance(body.get('case_id'), str) or not isinstance(body.get('snapshot_id'), str):
            raise AppError('请选择基准档案和快照。')
        case = self.storage.get(body['case_id'])
        snap = snapshot_for(case, body.get('snapshot_id'))
        analysis = snap['analysis']
        if case['source'] != self.source():
            raise AppError('请切回这份档案对应的数据源。', 409)
        self.app.case_client(case, analysis)
        if schedule['notify'] and (case['source'].startswith('demo:') or not self.channels.public()['configured']):
            raise AppError('仅在真实环境配置通知渠道后可开启通知。')
        cursor = analysis['time_to']
        action = None
        if body.get('remediation_id'):
            action = next((r for r in case['remediations'] if r['id'] == body['remediation_id']), None)
            if not action:
                raise AppError('处置记录不属于此档案。')
            cursor = action['performed_at'] - 1
        if cursor > now:
            raise AppError('基准窗口尚未结束。')
        task = {'id': uuid.uuid4().hex, 'target': case['ip'], 'source': case['source'], 'schedule': schedule,
                'case_id': case['id'], 'snapshot_id': snap['id'], 'created': now, 'cursor': cursor,
                'remediation_id': action['id'] if action else None, 'performed_at': action['performed_at'] if action else None,
                'last': None, 'previous': None, 'failures': 0,
                'intel_state': self.app.intel.context(case['source'],analysis)['matches']}
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM watch_tasks WHERE source=? AND target=? AND state!='ended'",
                          (case['source'], case['ip'])).fetchone():
                raise AppError('该对象已在值守中心，请调整已有任务。', 409)
            db.execute('INSERT INTO watch_tasks (id,source,target,state,due,doc) VALUES (?,?,?,?,?,?)',
                       (task['id'], case['source'], case['ip'], 'active', next_run(schedule, now), dumps(task)))
        return {'id': task['id']}

    def control(self, task_id, command, body):
        now = int(self.clock())
        source = self.source()
        configured = self.channels.public()['configured'] if command=='edit' else False
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state, due, expires, doc = self._task(db, task_id)
            if state == 'ended' or expires > now:
                raise AppError('任务已结束或正在复查。', 409)
            task = json.loads(doc)
            if task['source']!=source:
                raise AppError('请先切回该任务的来源平台。',409)
            if command == 'edit':
                schedule = options(body)
                if schedule['notify'] and (task['source'].startswith('demo:') or not configured):
                    raise AppError('请先配置真实环境通知渠道。')
                task['schedule'] = schedule
                due = next_run(schedule, now)
            elif command == 'pause':
                state = 'paused'
            elif command == 'resume':
                state = 'active'
                due = now
            elif command == 'end':
                state = 'ended'
            else:
                raise AppError('未知值守操作。', 404)
            db.execute('UPDATE watch_tasks SET state=?,due=?,doc=?,token=NULL,expires=0 WHERE id=?',
                       (state, due, dumps(task), task_id))
        return {'state': state}

    @staticmethod
    def _task(db, task_id):
        row = db.execute('SELECT state,due,expires,doc FROM watch_tasks WHERE id=?', (task_id,)).fetchone()
        if not row:
            raise AppError('值守任务不存在。', 404)
        return row

    def _claim(self, task_id, manual):
        now = int(self.clock())
        # Resolve settings before reserving the SQLite writer, not from a nested connection.
        source = self.source()
        if not source or not self.can_schedule(source, online=True):
            raise _Interrupted()
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state, due, expires, doc = self._task(db, task_id)
            task = json.loads(doc)
            if state != 'active' or expires > now or (not manual and due > now):
                raise AppError('任务未启用、正在执行或尚未到期。', 409)
            if task['id'] != task_id or task['source'] != source or self.shutdown.is_set():
                raise AppError('当前账号或数据源不可用。', 409)
            if now <= task['cursor'] + 1:
                raise AppError('还没有新的可查时间段，请稍后再试。', 409)
            token = uuid.uuid4().hex
            if getattr(self.storage,'cluster',None) and not manual:
                from .cluster_state import CURRENT
                job=CURRENT.get()
                if job:
                    token=job.info['id'][:16]+token[16:]
            if not db.execute('UPDATE watch_tasks SET token=?,expires=? WHERE id=? AND source=? AND target=?',
                              (token, now + LEASE, task_id, source, task['target'])).rowcount:
                raise _Interrupted()
        return task, token, due, now

    def run(self, task_id, manual=False):
        task, token, due, now = self._claim(task_id, manual)
        try:
            run, child = self._review(task, token, due, now, manual)
        except Exception as exc:
            # Rollback has finished. Release only our token; a successor may already own the task.
            interrupted = isinstance(exc, _Interrupted)
            try:
                with self.storage.connect() as db:
                    db.execute("""UPDATE watch_tasks SET token=NULL,expires=0,due=?
                                  WHERE id=? AND source=? AND token=? AND state='active'""",
                               (due if interrupted else max(due, int(self.clock()) + 300),
                                task_id, task['source'], token))
            except Exception:
                self.record_error(task['source'], 'watch_release')
            if interrupted:
                raise
            self.record_error(task['source'], 'watch_save')
            raise AppError('复查未能保存，请稍后核对执行记录。', 503) from None
        if run['attention'] and (task['schedule']['follow'] or task['schedule']['notify']):
            self.stage(task['source'], 'watch_follow', lambda: self._follow(task, run, child), online=True)
        return run

    def _review(self, task, token, due, now, manual):
        task_id = task['id']
        start = task['cursor'] + 1
        end = min(start + 31 * DAY, now)
        run = {'id': token, 'task_id': task_id, 'target': task['target'], 'start': start, 'end': end,
               'manual': manual, 'failed': False, 'partial': False, 'attention': False, 'after_action': False,
               'new': 0, 'changed': 0, 'repeat': 0, 'high': 0, 'notice': 'off', 'follow': 'off'}
        try:
            analysis, comparison = self._query(task, run)
        except _Interrupted:
            raise
        except Exception:
            # Preserve the last successful cursor, and never store request or credential details.
            analysis, comparison = None, None
            run.update(failed=True, attention=True, error='复查失败，请检查连接、权限与来源平台。')
            task['failures'] += 1
        else:
            task.update(cursor=end, failures=0)
        finished = int(self.clock())
        run['finished'] = finished
        next_due = due if manual and due > finished else next_run(task['schedule'], finished)
        if not run['failed'] and end < now:
            next_due = finished + 60
        if run['failed']:
            next_due = min(next_due, finished + min(3600, 300 * 2 ** min(task['failures'] - 1, 4)))
        # Snapshot, run record and cursor are committed together. A stale worker cannot publish twice.
        child = None
        if not self.can_schedule(task['source'], online=True):
            raise _Interrupted()
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if self.shutdown.is_set() or not self.scheduler_allowed() or not db.execute(
                    """SELECT 1 FROM watch_tasks WHERE id=? AND source=? AND token=?
                       AND state='active' AND expires>?""",
                    (task_id, task['source'], token, int(self.clock()))).fetchone():
                raise _Interrupted()
            if analysis and analysis['evidence']:
                child = self.storage.new_case(task['target'], task['source'], analysis)
                child['title'] = task['target'] + ' 值守复查'
                snap = child['snapshots'][0]
                snap['watch'] = {'task_id': task_id, 'case_id': task['case_id'], 'snapshot_id': task['snapshot_id'],
                                 'refs': run['refs'], 'previous': task['previous'], 'history_hits':run['history_hits']}
                if comparison:
                    snap['remediation_comparison'] = comparison
                db.execute('INSERT INTO cases VALUES (?,?,?)', (child['id'], dumps(child), child['updated_at']))
                run.update(case_id=child['id'], snapshot_id=snap['id'])
                task['previous'] = child['id']
            task['last'] = token
            if not db.execute('UPDATE watch_tasks SET token=NULL,expires=0,due=?,doc=? WHERE id=? AND token=?',
                              (next_due, dumps(task), task_id, token)).rowcount:
                raise _Interrupted()
            self.app.workflows.enqueue(db,task['source'],run)
            db.execute('INSERT INTO watch_runs VALUES (?,?,?,?,?,?)',
                       (token, task_id, task['source'], day_key(finished), finished, dumps(run)))
            key = (task['source'], day_key(finished), task['target'])
            prior = db.execute('SELECT doc FROM watch_daily WHERE source=? AND day=? AND target=?', key).fetchone()
            totals = daily(([json.loads(prior[0])] if prior else []) + [run], key[1])['targets'][0]
            db.execute('INSERT OR REPLACE INTO watch_daily VALUES (?,?,?,?)', (*key, dumps(totals)))
            if self.shutdown.is_set() or int(self.clock()) >= now + LEASE:
                raise _Interrupted()
        return run, child

    def _query(self, task, run):
        case = self.storage.get(task['case_id'])
        if case['source'] != task['source'] or case['ip'] != task['target']:
            raise AppError('值守基准档案已变化。', 409)
        before = snapshot_for(case, task['snapshot_id'])['analysis']
        client = self.app.case_client(case, before)
        start, end = run['start'], run['end']
        if not self.can_schedule(task['source'], online=True):
            raise _Interrupted()
        logs = client.logs(task['target'], start, end)
        if not self.can_schedule(task['source'], online=True):
            raise _Interrupted()
        analysis = analyze(task['target'], start, end, logs)
        analysis['mode'] = client.mode
        if client.mode == 'demo':
            analysis['demo_anchor'] = client.anchor
        earlier = before['evidence']
        comparison = None
        if task['remediation_id']:
            action = next(r for r in case['remediations'] if r['id'] == task['remediation_id'])
            earlier = [e for e in earlier if e['time'] < action['performed_at']]
            comparison = remediation_comparison(before, analysis, action)
            run['after_action'] = bool(comparison['repeated_evidence'] or comparison['changed_peer_evidence'])
            run['missing_baseline'] = comparison['baseline_missing']
        partial = before['coverage']['partial'] or analysis['coverage']['partial']
        if task['previous']:
            prior = self.storage.get(task['previous'])
            if prior['source'] != task['source'] or prior['ip'] != task['target']:
                raise AppError('上次复查档案已变化。', 409)
            previous = prior['snapshots'][0]['analysis']
            earlier = earlier + previous['evidence']
            partial = partial or previous['coverage']['partial']
        refs = delta(analysis, earlier)
        run.update({key: len(values) for key, values in refs.items()})
        run.update(refs=refs, partial=partial, coverage=analysis['coverage'],
                   high=sum(e['severity'] >= 3 for e in analysis['evidence']))
        memory = self.app.memory.recall(task['source'],analysis)
        run['history_hits'] = [s for s in memory['signals'] if s['possible_repeat']]
        run['history_warnings'] = memory['warnings']
        # Compare the same monitored indicators even when this window has no new logs.
        rows=self.app.intel.context(task['source'],before)['matches']
        prior={r['indicator']:r for r in task.get('intel_state',rows)}
        current={r['indicator']:r for r in rows}
        run['intel_changes']=[{'indicator':k,'before':prior.get(k,{}).get('verdict','unknown'),
                               'after':current.get(k,{}).get('verdict','unknown')} for k in sorted(set(prior)|set(current))
                              if prior.get(k)!=current.get(k)]
        task['intel_state']=rows
        run['attention'] = bool(run['intel_changes'] or run['history_hits'] or run['high'] or run['changed'] or run['repeat'] or run['after_action']
                                or run['partial'] or run.get('missing_baseline') or analysis['summary']['remote']
                                or analysis['summary']['success'])
        return analysis, comparison

    def _opted_in(self, task_id, scope, option):
        if not self.can_schedule(scope, online=True):
            return False
        with self.storage.connect() as db:
            row = db.execute("SELECT doc FROM watch_tasks WHERE id=? AND source=? AND state='active'",
                             (task_id, scope)).fetchone()
        return bool(row and json.loads(row[0])['schedule'][option] is True)

    def _follow(self, task, run, child):
        key, scope = task['id'], task['source']

        def authorized():
            return self._opted_in(key, scope, 'follow')

        if task['schedule']['follow'] and child and authorized():
            try:
                result = self.app.agent.start(child, {'snapshot_id': run['snapshot_id'], 'budget': 2, 'max_depth': 1},
                                              authorize=authorized)
                run['follow'] = 'started' if result['status'] == 'running' else 'empty'
            except Exception:
                run['follow'] = 'skipped'
        if task['schedule']['notify'] and not scope.startswith('demo:') and self._opted_in(key, scope, 'notify'):
            if task['failures'] > 1:
                run['notice'] = 'muted'
            else:
                try:
                    if getattr(self.storage,'cluster',None):
                        from .cluster_state import external
                        external()
                    run['notice'] = self.channels.send(run)
                    if getattr(self.storage,'cluster',None) and run['notice']!='failed':
                        external(False)
                except Exception:
                    run['notice'] = 'failed'
        if run['follow'] != 'off' or run['notice'] != 'off':
            with self.storage.connect() as db:
                db.execute('UPDATE watch_runs SET doc=? WHERE id=? AND source=?', (dumps(run), run['id'], scope))

    def tick(self):
        if self.shutdown.is_set() or not self.scheduler_allowed():
            return
        source = self.source()
        if not source:
            return
        if hasattr(self.app, 'incidents'):
            def index():
                self.app.incidents.sync(source, limit=3)
                self.last_index_error = None
            self.stage(source, 'incidents', index)
        for name in ('remedy', 'autonomy'):
            service = getattr(self.app, name, None)
            if service is not None:
                self.stage(source, name, lambda: service.tick(source), online=True)
        self.stage(source, 'watch_tasks', lambda: self._due(source), online=True)

    def _due(self, source):
        now = int(self.clock())
        # An unclaimable head of queue must not occupy all ten slots on every poll.
        after = self._after
        query = """SELECT due,id FROM watch_tasks WHERE state='active' AND source=?
                   AND due<=? AND expires<=?"""
        order = ' ORDER BY due,id LIMIT 10'
        with self.storage.connect() as db:
            rows = []
            if after and after[0] == source:
                rows = db.execute(query + ' AND (due,id)>(?,?)' + order,
                                  (source, now, now, *after[1:])).fetchall()
            if not rows:
                rows = db.execute(query + order, (source, now, now)).fetchall()
        self._after = (source, *rows[-1]) if len(rows) == 10 else None
        for _, task_id in rows:
            if not self.can_schedule(source, online=True):
                return
            try:
                self.run(task_id)
            except AppError as exc:
                if exc.status != 409:
                    self.record_error(source, 'watch_task')
            except Exception:
                self.record_error(source, 'watch_task')

    def _cycle(self):
        if self.shutdown.is_set() or not self.scheduler_allowed():
            return
        scope = self.app.intel.scope()
        if scope == DEMO_SOURCE or getattr(self.storage, 'space', None):
            return self._poll(scope)
        # Reuse only a SQLite handle on this thread. SELECTs close their cursors
        # before dispatch; no transaction, profile or authorization spans steps.
        with self.storage.connect() as db:
            self._poll_reader.db = db
            try:
                self._poll(scope)
            finally:
                del self._poll_reader.db

    def _poll(self, scope):
        self.stage(scope, 'watch', self.tick)
        self.stage(scope, 'workflows', self.app.workflows.tick)
        if scope not in (DEMO_SOURCE, OFFLINE):
            self.stage(scope, 'taxii', self.app.exchange.taxii.tick, online=True)
            self.stage(scope, 'notifications', lambda: self.app.desk.deliver_one(scope), online=True)

    def start(self):
        def loop():
            while not self.shutdown.is_set():
                try:
                    self._cycle()
                except Exception:
                    # No authorized scope could be established for this poll.
                    LOG.warning('TraceLens 调度检查未完成')
                self.shutdown.wait(POLL)
        with self._lock:
            if self.worker is not None or self.shutdown.is_set():
                return
            worker = threading.Thread(target=loop, name='watch-scheduler', daemon=True)
            try:
                worker.start()
            except RuntimeError:
                raise AppError('未能启动值守调度，请检查工作区。', 503) from None
            self.worker = worker

    def stop(self):
        self.shutdown.set()
        # This workspace instance is terminal. In-flight services also consult this hook.
        self.scheduler_allowed = lambda: False
        self.app.workflows.wake.set()
        with self._lock:
            worker = self.worker
        if worker and worker is not threading.current_thread():
            worker.join(timeout=1)

    def history(self, task_id, source=None):
        with self.storage.connect() as db:
            task=self._task(db, task_id)
            if source is not None and json.loads(task[3])['source']!=source:
                raise AppError('请先切回该任务的来源平台。',409)
            rows = db.execute('SELECT doc FROM watch_runs WHERE task=? ORDER BY finished DESC,rowid DESC LIMIT 100',
                              (task_id,)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def brief(self, day, source=None):
        if not isinstance(day, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', day):
            raise AppError('日期格式错误。')
        source = self.source() if source is None else source
        with self.storage.connect() as db:
            rows = db.execute('SELECT doc FROM watch_daily WHERE source=? AND day=? ORDER BY target',
                              (source, day))
            return daily((json.loads(doc) for doc, in rows), day)

    def dashboard(self):
        now = int(self.clock())
        source = self.source()
        with self.storage.connect() as db:
            all_tasks = self.tasks(db)
            tasks = [t for t in all_tasks if t['source']==source]
            waiting = sum(1 for t in all_tasks if t['source']!=source and t['state']=='active')
            for task in tasks:
                if task['last']:
                    row = db.execute('SELECT doc FROM watch_runs WHERE id=?', (task['last'],)).fetchone()
                    task['last'] = json.loads(row[0])
                    task['last'].pop('refs', None)
        trend = [self.brief(day_key(now - i * DAY), source) for i in reversed(range(7))]
        with self._lock:
            errors = [{'stage': name, 'at': at} for name, (scope, at) in self._errors.items()
                      if scope == (source or OFFLINE)]
        return {'now':now, 'source':source, 'tasks':tasks, 'waiting':waiting, 'trend':trend,
                'scheduler_errors': errors,
                'offline':source!=DEMO_SOURCE and self.app.sources.offline(), 'channel':self.channels.public()}
