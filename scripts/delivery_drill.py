"""One disposable delivery worker. Invoke through delivery.py drill."""
from contextlib import closing
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))
    for key in list(os.environ):
        if key.startswith(('TRACELENS_', 'TEAM_')):
            del os.environ[key]

from scripts import reliability as drill, workspace_backup as backup
from scripts.reliability import require
from tracelens import __version__
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, FILES, STATIC
from tracelens.storage import Storage
from tracelens.watch import Watch


class TeamSession:
    """In-process WSGI client. Simulate Caddy's trusted account assertion, never a password."""
    def __init__(self, team, actor):
        self.team = team
        self.env = dict(HTTP_HOST=team.host, HTTP_ORIGIN=team.origin)
        self('/api/bootstrap', status=401)
        self('/auth/local', {}, HTTP_TRACELENSUSER=actor, HTTP_X_TRACELENS_LOGIN='1')
        self.env['HTTP_X_TRACELENS_TOKEN'] = self('/api/bootstrap')['token']

    def __call__(self, path, body=None, status=200, **headers):
        payload = json.dumps(body).encode()
        env = dict(self.env, PATH_INFO=path, REQUEST_METHOD='GET' if body is None else 'POST',
                   CONTENT_TYPE='application/json', CONTENT_LENGTH=str(len(payload)), **headers)
        env['wsgi.input'] = BytesIO(payload)

        def response(code, fields):
            require(int(code[:3]) == status, 'team_http_status')
            cookie = dict(fields).get('Set-Cookie')
            if cookie:
                self.env['HTTP_COOKIE'] = cookie.split(';')[0]

        return json.loads(b''.join(self.team(env, response)))


def session(directory, team, actor='analyst'):
    if team:
        from tracelens.team import Team
        roster = directory.parent / 'roster'
        if not roster.exists():
            roster.write_text('analyst\nobserver\n', encoding='ascii')
        service = Team(directory, 'https://delivery.invalid', roster=roster, review_admins=['analyst'])
        return TeamSession(service, actor)
    app = Application(Storage(directory))
    return lambda path, body=None: app.get(path) if body is None else app.post(path, body)


def diagnostics(api, team):
    boot = api('/api/bootstrap')
    config = boot['config']
    require(boot['version'] == __version__ and boot['identity']['actor'] == ('analyst' if team else 'local')
            and config['mode'] == 'demo' and not config['ai_ready']
            and not any(config[name + '_set'] for name in ('tdp_key', 'tdp_secret', 'ai_key')), 'demo_config')
    for path in ('/api/workspace', '/api/inbox', '/api/hub'):
        require(isinstance(api(path), dict), 'workspace')
    board = api('/api/readiness')
    require(board['team'] == team and board['actor'] == boot['identity']['actor']
            and board['scope'] == DEMO_SOURCE and board['can_export'], 'readiness_context')
    require(any(row['id'] == 'schema' and row['state'] == 'ok' for row in board['items']), 'schema')
    report = api('/api/readiness/export', dict(scope=DEMO_SOURCE))['markdown']
    require('数据表结构' in report and boot['token'] not in report, 'readiness_export')
    return board['metrics']


def check_separation(api, route, restored=False):
    peer = TeamSession(api.team, 'observer')
    if not restored:
        peer('/api/mode', dict(mode='demo'))
        member = peer('/api/identity')['me']
        api('/api/identity/member', dict(member='observer', profile='read', roles=[], rev=member['rev'],
                                         revision=member['revision']))
        peer('/api/bootstrap', status=401)
        peer = TeamSession(api.team, 'observer')
    peer('/api/cases', status=403, HTTP_X_TRACELENS_TOKEN=api.env['HTTP_X_TRACELENS_TOKEN'])
    require(peer('/api/cases') == [] and peer('/api/identity')['me']['profile'] == 'read', 'private_cases')
    peer(route, status=404)
    peer('/api/readiness/export', dict(scope=DEMO_SOURCE), status=403)
    peer('/auth/logout', {})
    peer('/api/bootstrap', status=401)


def fingerprint(directory):
    return {name: hashlib.sha256((directory / name).read_bytes()).digest()
            for name in backup.inventory(directory)}


def snapshot(directory, archive):
    original = fingerprint(directory)
    started = time.perf_counter()
    count = backup.backup(directory, archive)
    elapsed = drill.elapsed(started)
    require(count == len(original) == backup.restore(archive), 'verify_snapshot')
    if os.name != 'nt':
        require(not archive.stat().st_mode & 0o077 and all(
            not (directory / name).stat().st_mode & 0o077 for name in original), 'private_permissions')
    return original, dict(files=count, workspace_bytes=sum((directory / name).stat().st_size for name in original),
                          archive_bytes=archive.stat().st_size, backup_ms=elapsed)


def recover(archive, destination, original):
    started = time.perf_counter()
    backup.restore(archive, destination)
    require(fingerprint(destination) == original, 'restore_bytes')
    return drill.elapsed(started)


def faults(root, archive, existing):
    damaged = root / 'damaged.zip'
    with zipfile.ZipFile(archive) as source, zipfile.ZipFile(damaged, 'x') as target:
        for name in source.namelist():
            data = source.read(name)
            if name.endswith('cases.sqlite3'):
                data += b'corrupt'
            target.writestr(name, data)
    unused = root / 'unpublished'
    before = fingerprint(existing)
    for path, destination, reason in ((damaged, unused, 'File checksum mismatch'),
                                      (archive, existing, 'Restore only to a new, unused directory')):
        try:
            backup.restore(path, destination)
        except ValueError as exc:
            require(str(exc) == reason, 'unexpected_restore_error')
        else:
            raise drill.CheckFailed('unsafe_restore')
    require(not unused.exists() and fingerprint(existing) == before, 'fault_side_effects')
    return ['checksum_mismatch', 'destination_exists']


def install(root, team):
    directory, archive = root / 'installed', root / 'cold.zip'
    started = time.perf_counter()
    api = session(directory, team)
    require(api('/api/cases') == [], 'fresh_install')
    api('/api/mode', dict(mode='demo'))
    now = int(time.time())
    case = api('/api/investigate', dict(ip='192.0.2.10', time_from=now-86400, time_to=now))
    route = '/api/cases/' + case['id']
    require(case['source'] == DEMO_SOURCE and len(case['snapshots']) == 1, 'investigation')
    api(route + '/note', dict(text='合成验收记录'))
    saved = api(route)
    require(saved['notes'][-1]['text'] == '合成验收记录', 'case_note')
    metrics = diagnostics(api, team)
    if team:
        check_separation(api, route)
    elapsed = drill.elapsed(started)
    original, report = snapshot(directory, archive)
    require('.review.sqlite3' in original and len(original) == (5 if team else 3), 'snapshot_files')
    require(len(api(route + '/note', dict(text='快照之后'))['notes']) == 2, 'post_snapshot_write')
    changed = fingerprint(directory)
    report['snapshot_sha256'] = hashlib.sha256(b''.join(original[k] for k in sorted(original))).hexdigest()
    report['rejected'] = faults(root, archive, directory)
    restored = root / 'recovered'
    report['restore_ms'] = recover(archive, restored, original)
    recovered = session(restored, team)
    require(recovered(route) == saved and fingerprint(directory) == changed, 'point_in_time')
    if team:
        require(api.team.identity.org_id == recovered.team.identity.org_id, 'organization')
        check_separation(recovered, route, restored=True)
    require(diagnostics(recovered, team) == metrics, 'restored_diagnostics')
    return dict(report, install_ms=elapsed, readiness=metrics, investigation=True, note_preserved=True,
                post_snapshot_write_excluded=True, **({'account_isolation': True, 'revocation': True} if team else {}))


def upgrade(root, count, team):
    directory, archive = root / 'legacy', root / 'before.zip'
    # Initialize the shared IAM/desk and one peer without ever opening the pre-index account.
    if team:
        peer = session(directory, True, 'observer')
        peer('/api/mode', dict(mode='demo'))
    relative = 'analyst' if team else '.'
    legacy = drill.seed(directory / relative, count, legacy=True)
    before = drill.case_digest(legacy)
    original, report = snapshot(directory, archive)
    candidate = root / 'candidate'
    report['restore_ms'] = recover(archive, candidate, original)
    for stage in ('upgrade_ms', 'restart_ms'):
        started = time.perf_counter()
        api = session(candidate, team)
        diagnostics(api, team)
        stats = api('/api/memory/overview', {})
        require(stats['source'] == DEMO_SOURCE and stats['cases'] == stats['snapshots'] == count, 'index_count')
        require(drill.case_digest(Storage(candidate / relative)) == before, 'legacy_preservation')
        report[stage] = drill.elapsed(started)
    route = '/api/cases/%032x' % 1
    require(api(route)['snapshots'][0]['analysis'].get('analysis_version'), 'legacy_read')
    api(route + '/note', dict(text='升级之后'))
    require([note['text'] for note in api(route)['notes']] == ['升级之后'], 'candidate_write')
    rollback = root / 'rollback'
    report['rollback_ms'] = recover(archive, rollback, original)
    db_path = rollback / relative / 'cases.sqlite3'
    with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        require(not db.execute("SELECT 1 FROM sqlite_master WHERE name='mem_snap'").fetchone(), 'old_schema')
        row = db.execute('SELECT document FROM cases WHERE id=?', ('%032x' % 1,)).fetchone()
        require(not json.loads(row[0])['notes'], 'rollback_notes')
    require(fingerprint(directory) == original, 'legacy_unchanged')
    return dict(report, cases=count, fixture='pre-index', accounts=2 if team else 1, idempotent=True,
                rollback_byte_identical=True, post_upgrade_write_excluded=True, historical_binary=False)


def run(edition, count):
    require(edition in ('Local', 'Team') and 1 <= count <= 1000, 'parameters')
    team = edition == 'Team'
    assets = set(FILES.values())
    if team:
        from tracelens.team import LOGIN_FILES
        assets.update(LOGIN_FILES.values())
    require(STATIC.resolve() == ROOT / 'tracelens/static' and all(
        (STATIC / name).is_file() for name, _ in assets), 'static_files')
    with tempfile.TemporaryDirectory(prefix='synthetic-') as temp:
        root = Path(temp).resolve()
        tempfile.tempdir = str(root)
        guard = drill.Isolation(root)
        sys.addaudithook(guard)
        with patch.object(Watch, 'start', return_value=None):
            clean = install(root, team)
            migration = upgrade(root, count, team)
        require(not guard.blocked, 'isolation')
        return dict(ok=True, edition=edition, version=__version__, assets=len(assets), install=clean,
                    upgrade=migration, posix_permissions='checked' if os.name == 'posix' else 'not_verified')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        result = run(sys.argv[1], int(sys.argv[2]))
    except Exception as error:
        result = dict(ok=False, error=str(error) if isinstance(error, drill.CheckFailed) else type(error).__name__)
    print(json.dumps(result))
    sys.exit(0 if result['ok'] else 1)
