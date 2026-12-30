"""Reproducible, disposable Local exercises. No workspace, URL or credential inputs."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
from http.client import HTTPConnection, HTTPException
import json
import math
import os
from pathlib import Path
import random
from socketserver import TCPServer
import sqlite3
import sys
import tempfile
from threading import Barrier, Thread
import time
from urllib.parse import urlsplit
from urllib.request import url2pathname

if __name__ == '__main__':
    for key in list(os.environ):
        if key.startswith(('TRACELENS_', 'TEAM_')):
            del os.environ[key]
    scripts = Path(__file__).resolve().parent
    sys.path[:0] = [str(scripts), str(scripts.parent)]
    import workspace_backup
else:
    from scripts import workspace_backup
from tracelens import __version__
from tracelens.demo import DEMO_SOURCE, DemoClient
from tracelens.investigation import analyze
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

LOOPBACK = '127.0.0.1'
MIX = ('note', 'detail', 'overview', 'detail', 'list')


class CheckFailed(Exception):
    """Only fixed, non-sensitive check names are suitable for reports."""


def require(condition, check):
    if not condition:
        raise CheckFailed(check)


class Isolation:
    """Install in disposable processes only, never on import."""
    address = None
    blocked = False

    def __init__(self, root):
        self.root = root

    def __call__(self, event, args):
        if event == 'sqlite3.connect':
            db = os.fsdecode(args[0])
            if db.startswith('file:'):
                db = url2pathname(urlsplit(db).path)
            if Path(db).resolve().is_relative_to(self.root):
                return
        elif event == 'socket.bind':
            if args[1] == (LOOPBACK, 0):
                return
        elif event == 'socket.connect':
            if self.address and args[1] == self.address:
                return
        elif event == 'socket.getaddrinfo':
            if self.address and args[:2] == self.address:
                return
        elif event not in ('socket.gethostbyname', 'socket.gethostbyaddr', 'socket.sendto', 'socket.getnameinfo'):
            return
        self.blocked = True
        raise PermissionError('Outside drill boundary')


def elapsed(start):
    return round((time.perf_counter() - start) * 1000, 3)


def seed(directory, count, legacy=False):
    """Insert one real demo event per case before the application builds its indexes."""
    store = Storage(directory)
    store.save_config({'mode': 'demo'})
    now = int(time.time())
    event = next(row for row in DemoClient(now).dataset() if row['id'] == 'synthetic-remote')
    target = event['machine']
    with store.connect() as db:
        for index in range(count):
            row = dict(event, id='synthetic-event-%d' % index)
            analysis = analyze(target, now - 86400, now, dict(data=[row], total=1))
            analysis.update(mode='demo', demo_anchor=now)
            case = store.new_case(target, DEMO_SOURCE, analysis)
            case['id'] = '%032x' % (index + 1)
            case['snapshots'][0]['id'] = '%032x' % (index + 1 + count)
            if legacy:
                analysis.pop('analysis_version')
            db.execute('INSERT INTO cases VALUES (?,?,?)', (case['id'], json.dumps(case, ensure_ascii=False), now))
    return store


def check_app(app, count):
    info = app.get('/api/bootstrap')
    require(info['config']['mode'] == 'demo' and info['identity']['actor'] == 'local', 'demo_identity')
    stats = app.post('/api/memory/overview', {})
    require(stats['source'] == DEMO_SOURCE and stats['cases'] == stats['snapshots'] == count, 'index_count')
    items = app.get('/api/readiness')['items']
    require(any(item['id'] == 'schema' and item['state'] == 'ok' for item in items), 'schema')


def fingerprint(directory):
    result = {}
    for path in directory.iterdir():
        with path.open('rb') as stream:
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(block)
            result[path.name] = digest.digest()
    return result


def snapshot(directory, archive):
    original = fingerprint(directory)
    started = time.perf_counter()
    count = workspace_backup.backup(directory, archive)
    backup_ms = elapsed(started)
    started = time.perf_counter()
    require(count == len(original) == workspace_backup.restore(archive), 'archive_inventory')
    return original, dict(files=count, archive_bytes=archive.stat().st_size, backup_ms=backup_ms,
                          verify_ms=elapsed(started))


def recover(archive, destination, original):
    started = time.perf_counter()
    workspace_backup.restore(archive, destination)
    require(fingerprint(destination) == original, 'byte_comparison')
    return elapsed(started)


def recovery(root):
    """Exercise cross-file references and loss of post-snapshot writes."""
    directory, archive = root / 'source', root / 'cold.zip'
    app = Application(Storage(directory))
    app.post('/api/mode', dict(mode='demo'))
    now = app.demo_anchor
    case = app.post('/api/investigate', dict(ip='192.0.2.10', time_from=now-86400, time_to=now))
    route = '/api/cases/' + case['id']
    app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
    row = next(i for i in app.get('/api/vulns')['items'] if i['fixed_version'] and i['ip'] == case['ip'])
    order = app.post('/api/repairs/create', dict(scope=DEMO_SOURCE, vid=row['id'], rev=row['rev'],
                                             assignee='local', goal='合成恢复演练', minutes=60))
    check_app(app, 1)
    original, report = snapshot(directory, archive)
    require(set(original) == {'config.json', 'cases.sqlite3', '.review.sqlite3'}, 'full_snapshot')
    app.post(route + '/note', dict(text='备份后的合成记录'))
    cancelled = app.post('/api/repairs/cancel', dict(scope=DEMO_SOURCE, id=order['id'], rev=order['rev'],
                                                   note='备份后的演练撤销'))
    require(cancelled['state'] == 'cancelled' and len(app.get(route)['notes']) == 1, 'post_snapshot_write')
    changed = fingerprint(directory)
    destination = root / 'recovered'
    report['restore_ms'] = recover(archive, destination, original)
    restored = Application(Storage(destination))
    check_app(restored, 1)
    recovered = restored.get(route)
    require(recovered['snapshots'] == case['snapshots'] and not recovered['notes'], 'snapshot_and_notes')
    detail = restored.post('/api/repairs/detail', dict(scope=DEMO_SOURCE, id=order['id']))
    jobs = restored.get('/api/desk')['jobs']
    require(detail['state'] == 'assigned' and detail['rev'] == order['rev'] and detail['job'] == order['job']
            and [job['id'] for job in jobs] == [order['job']], 'shared_job_link')
    require(changed == fingerprint(directory), 'source_unchanged')
    report.update(byte_identical=True, snapshot_preserved=True, post_snapshot_writes_excluded=True,
                  shared_job_link=True, source_unchanged=True)
    return report, restored, case, order


def case_digest(store):
    digest = hashlib.sha256()
    with store.connect() as db:
        for row in db.execute('SELECT id,document,updated_at FROM cases ORDER BY id'):
            digest.update(json.dumps(row).encode())
    return digest.digest()


def upgrade(root, count):
    """Real startup migration from a minimal pre-index schema with legacy view settings."""
    directory, archive = root / 'legacy', root / 'before.zip'
    store = seed(directory, count, legacy=True)
    settings = dict(columns=['updated'], size=20, desc=True, sort='updated', keyword='合成旧筛选')
    with store.connect() as db:
        db.execute('CREATE TABLE workspace_views(scope TEXT,name TEXT,doc TEXT,at INTEGER,PRIMARY KEY(scope,name))')
        db.execute('INSERT INTO workspace_views VALUES(?,?,?,?)',
                   (DEMO_SOURCE, '合成视图', json.dumps(settings), int(time.time())))
    before = case_digest(store)
    original, report = snapshot(directory, archive)
    destination = root / 'candidate'
    report['restore_ms'] = recover(archive, destination, original)
    settings.pop('keyword')
    for step in ('upgrade_ms', 'restart_ms'):
        started = time.perf_counter()
        app = Application(Storage(destination))
        check_app(app, count)
        with app.storage.connect() as db:
            views = db.execute('SELECT doc FROM workspace_views WHERE scope=?', (DEMO_SOURCE,)).fetchall()
        require(len(views) == 1 and json.loads(views[0][0]) == settings, 'legacy_view_migration')
        require(case_digest(app.storage) == before, 'case_preservation')
        report[step] = elapsed(started)
    route = '/api/cases/%032x' % 1
    require(app.get(route)['snapshots'][0]['analysis'].get('analysis_version'), 'legacy_read')
    app.post(route + '/note', dict(text='升级后的合成写入'))
    require(len(app.get(route)['notes']) == 1 and case_digest(app.storage) != before, 'candidate_write')
    rollback = root / 'rollback'
    report['rollback_ms'] = recover(archive, rollback, original)
    with closing(sqlite3.connect((rollback / 'cases.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
        require(not db.execute("SELECT 1 FROM sqlite_master WHERE name='mem_snap'").fetchone(), 'old_schema')
        old = json.loads(db.execute('SELECT doc FROM workspace_views').fetchone()[0])
        require(old.pop('keyword') == '合成旧筛选' and old == settings, 'old_view')
        require(not json.loads(db.execute('SELECT document FROM cases WHERE id=?', ('%032x' % 1,)).fetchone()[0])['notes'],
                'rollback_notes')
    require(fingerprint(directory) == original, 'legacy_source_unchanged')
    return dict(report, cases=count, fixture='pre-index+legacy-view', preserved=True, idempotent=True,
                rollback_byte_identical=True, post_upgrade_write_excluded=True)


class DrillServer(ThreadingHTTPServer):
    daemon_threads = False
    request_queue_size = 32

    def server_bind(self):
        # HTTPServer's getfqdn is unnecessary here, and may perform DNS.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


class DrillHandler(Handler):
    timeout = 15

    def check_origin(self):
        super().check_origin()
        # Unlike a normal UI session, never expose a bootstrap token to unrelated local clients.
        self.check_token()


@contextmanager
def listening(app, guard):
    with DrillServer((LOOPBACK, 0), DrillHandler) as server:
        server.app = app
        guard.address = server.server_address
        thread = Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()
            guard.address = None


def operation(address, token, kind, index, target, count):
    route = '/api/cases/' + target
    body = None
    if kind == 'note':
        route += '/note'
        body = dict(text='synthetic-%d' % index)
    elif kind == 'overview':
        route, body = '/api/memory/overview', {}
    elif kind == 'list':
        route = '/api/cases'
    headers = {'Origin': 'http://%s:%d' % address, 'X-TraceLens-Token': token, 'Content-Type': 'application/json'}
    conn = HTTPConnection(*address, timeout=15)
    try:
        if body is None:
            conn.request('GET', route, headers=headers)
        else:
            conn.request('POST', route, json.dumps(body), headers)
        response = conn.getresponse()
        if response.status != 200:
            return 'http_%d' % response.status
        value = json.load(response)
        if kind == 'list':
            correct = len(value) == min(200, count) and all(c['source'] == DEMO_SOURCE for c in value)
        elif kind == 'overview':
            correct = value['source'] == DEMO_SOURCE and value['cases'] == value['snapshots'] == count
        else:
            correct = value['id'] == target and value['source'] == DEMO_SOURCE and len(value['snapshots']) == 1
            if kind == 'note':
                correct = correct and value['notes'][-1]['text'] == body['text']
        return None if correct else 'response_mismatch'
    except (OSError, HTTPException, ValueError, KeyError, IndexError, TypeError) as exc:
        return type(exc).__name__
    finally:
        conn.close()


def metrics(samples):
    times = sorted(ms for _, ms, _ in samples)
    errors = Counter(error for _, _, error in samples if error)
    result = dict(requests=len(times), failed=sum(errors.values()), errors=dict(errors))
    for percent in (50, 95, 99, 100):
        key = 'max_ms' if percent == 100 else 'p%d_ms' % percent
        result[key] = round(times[math.ceil(len(times) * percent / 100) - 1], 3)
    return result


def load(root, guard, args):
    started = time.perf_counter()
    store = seed(root / 'work', args.cases)
    seed_ms = elapsed(started)
    started = time.perf_counter()
    app = Application(store)
    check_app(app, args.cases)
    index_ms = elapsed(started)
    rng = random.Random(args.seed)
    plan = [(MIX[i % len(MIX)], '%032x' % rng.randint(1, args.cases)) for i in range(args.requests)]
    # Shuffle deterministically so a multiple of five workers does not serialize all writes.
    rng.shuffle(plan)
    shared = '%032x' % 1
    start = Barrier(args.workers + 1, timeout=30)

    def worker(slot):
        samples = []
        start.wait()
        for i in range(slot, len(plan), args.workers):
            kind, target = plan[i]
            tick = time.perf_counter()
            error = operation(address, app.token, kind, i, shared if kind == 'note' else target, args.cases)
            samples.append((kind, (time.perf_counter() - tick) * 1000, error))
        return samples

    with listening(app, guard) as address, ThreadPoolExecutor(args.workers) as pool:
        tasks = [pool.submit(worker, slot) for slot in range(args.workers)]
        started = time.perf_counter()
        start.wait()
        samples = [sample for task in tasks for sample in task.result()]
        seconds = time.perf_counter() - started
    report = metrics(samples)
    report['routes'] = {kind: metrics([s for s in samples if s[0] == kind]) for kind in dict.fromkeys(MIX)}
    expected = sorted('synthetic-%d' % i for i, (kind, _) in enumerate(plan) if kind == 'note')
    reopened = Application(Storage(store.directory))
    check_app(reopened, args.cases)
    notes = reopened.get('/api/cases/' + shared)['notes']
    matched = sorted(item['text'] for item in notes) == expected
    workspace_backup.validate_file(store.db_path)
    report.update(cases=args.cases, workers=args.workers, seed=args.seed, seed_ms=seed_ms, index_ms=index_ms,
                  duration_ms=round(seconds * 1000, 3), successful_rps=round((len(samples)-report['failed'])/seconds, 3),
                  database_bytes=store.db_path.stat().st_size, writes=len(notes), writes_match=matched,
                  max_p95_ms=args.max_p95_ms)
    failures = []
    if len(samples) != args.requests or report['failed']:
        failures.append('requests')
    if not matched:
        failures.append('persisted_writes')
    if args.max_p95_ms is not None and report['p95_ms'] > args.max_p95_ms:
        failures.append('p95_limit')
    report.update(ok=not failures, failed_checks=failures)
    return report


def bounded(low, high):
    def parse(value):
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError('expected %d..%d' % (low, high))
        return number
    return parse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    stress = commands.add_parser('load', help='Concurrent loopback HTTP reads and writes')
    stress.add_argument('--workers', type=bounded(1, 32), default=4, help='Concurrent clients, 1..32 (default 4)')
    stress.add_argument('--requests', type=bounded(len(MIX), 5000), default=100, help='Total, 5..5000 (default 100)')
    stress.add_argument('--seed', type=bounded(0, 2**32-1), default=42, help='Unsigned 32-bit plan seed (default 42)')
    stress.add_argument('--max-p95-ms', type=bounded(1, 60000), help='Fail above this overall p95')
    migrate = commands.add_parser('upgrade', help='Migrate and roll back a legacy fixture')
    for command in (stress, migrate):
        command.add_argument('--cases', type=bounded(1, 10000), default=100, help='Cases, 1..10000 (default 100)')
    commands.add_parser('recovery', help='Cold backup, verify, restore and check cross-file links')
    args = parser.parse_args()
    if args.action == 'load' and args.requests < args.workers:
        parser.error('--requests must be at least --workers')
    os.umask(0o077)
    report = dict(schema='tracelens.reliability/1', action=args.action, version=__version__,
                  python=sys.version.split()[0], sqlite=sqlite3.sqlite_version, synthetic=True, ok=False)
    try:
        with tempfile.TemporaryDirectory(prefix='tracelens-drill-') as scratch:
            root = Path(scratch).resolve()
            tempfile.tempdir = str(root)
            guard = Isolation(root)
            sys.addaudithook(guard)
            if args.action == 'load':
                result = load(root, guard, args)
            elif args.action == 'upgrade':
                result = upgrade(root, args.cases)
            else:
                result = recovery(root)[0]
            require(not guard.blocked, 'isolation')
            report.update(result)
            report['ok'] = result.get('ok', True)
    except Exception as error:
        reason = str(error) if isinstance(error, CheckFailed) else type(error).__name__
        report.update(ok=False, error=reason)
    print(json.dumps(report, sort_keys=True))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
