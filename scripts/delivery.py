"""Inspect a pristine TraceLens distribution or rehearse it on disposable SQLite copies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'DELIVERY.json'
TOOLS = ('scripts/delivery.py', 'scripts/delivery_drill.py', 'docs/delivery.md')
COMMON = (*TOOLS, 'scripts/workspace_backup.py', 'scripts/reliability.py', 'docs/backup.md',
          'docs/readiness.md', 'docs/signing-guide.md', 'docs/cytoscape-LICENSE.txt',
          'tracelens/__init__.py', 'tracelens/server.py', 'tracelens/storage.py', 'tracelens/readiness.py',
          'tracelens/static/index.html', 'tracelens/static/app.js', 'tracelens/static/cytoscape.min.js')
REQUIRED = {
    'Local': ('run.py', 'start.bat', 'start.command', '.env.example', 'pyproject.toml'),
    'Team': ('Dockerfile', '.dockerignore', 'compose.yaml', 'compose.cluster.yaml', 'compose.postgres.yaml',
             'compose.monitoring.yaml', 'deploy/team.env.example', 'deploy/gateway.sh', 'deploy/Caddyfile',
             'deploy/add-user.sh', 'tracelens/team.py', 'tracelens/static/login.html', 'tracelens/static/login.js',
             'tracelens/static/tenants.html', 'tracelens/static/tenants.js', 'tracelens/pgschema.json',
             'tracelens/postgres.py', 'tracelens/migrate.py', 'tracelens/tenants.py', 'tracelens/cluster.py',
             'deploy/helm/tracelens/Chart.yaml', 'deploy/helm/tracelens/values.yaml'),
}
# No local file, switch or successful synthetic test can attest to these external controls.
REVIEW = {
    'release_origin': '核对可信发布渠道的最终制品摘要与来源',
    'configuration': '复核实际生效配置、身份权限、网络隔离和允许的目的地',
    'credential_protection': '确认凭据托管、加密存储、最小权限与轮换演练',
    'backup_protection': '核验备份加密、访问审计、保留期和异地恢复',
    'rollback': '在目标环境以匹配的旧程序和完整快照复核回退',
    'capacity': '按目标数据规模和并发核验延迟、容量、RPO 和 RTO',
    'support': '明确支持主体、服务时间、升级路径与响应约定',
    'license': '由权利人和法务确认本产品授权范围及再分发条件',
    'third_party': '核对最终镜像及传递依赖清单、来源、许可与声明',
    'windows_certificate': '确认组织批准的 Windows 发行身份',
    'windows_signature': '核验 Windows 主程序、MCP 和安装包的签名与时间戳',
    'mac_certificate': '确认 Developer ID Application 发行身份',
    'mac_signature': '逐架构核验应用签名、团队与系统分发策略',
    'mac_notarization': '逐架构核对最终制品对应的 Apple 公证结果和票据',
}


class CheckError(Exception):
    """Only fixed identifiers are returned to operators."""


def check(condition, label):
    if not condition:
        raise CheckError(label)


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), 'duplicate_key')
    return result


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(doc):
    return (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def allowed(name):
    # Reject untrusted manifest paths before even stat'ing a member.
    return bool(re.fullmatch(
        r'(?:run\.py|start\.bat|start\.command|\.env\.example|pyproject\.toml|README\.md|CHANGELOG\.md|'
        r'START-HERE\.md|Dockerfile|\.dockerignore|compose(?:\.[a-z]+)?\.yaml|'
        r'(?:tracelens|scripts)/[A-Za-z0-9_]+\.py|tracelens/pgschema\.json|'
        r'tracelens/static/[\w.-]+\.(?:js|css|html|png|svg)|docs/(?:brand/)?[\w.-]+\.(?:md|png|svg|txt|csv|json)|'
        r'deploy/(?:Caddyfile(?:\.cluster)?|team\.env\.example|[\w-]+\.sh)|'
        r'(?:deploy/helm|monitoring)/(?:[\w-]+/)*[\w.-]+\.(?:tpl|yaml|json)|deploy/helm/tracelens/files/Caddyfile)',
        name, re.ASCII))


def metadata(edition, version, files):
    check(edition in REQUIRED and isinstance(version, str) and re.fullmatch(r'\d+\.\d+\.\d+', version), 'release')
    check(all(allowed(name) for name in files), 'unexpected_member')
    check(set(COMMON + REQUIRED[edition]) <= files.keys(), 'required_files')
    check(not set(REQUIRED['Team' if edition == 'Local' else 'Local']).intersection(files), 'mixed_edition')
    check(("__version__ = '%s'" % version).encode() in files['tracelens/__init__.py'].splitlines(), 'version')
    check_defaults(edition, files)
    js = files['tracelens/static/cytoscape.min.js']
    graph = re.search(rb'\.version="(\d+\.\d+\.\d+)"', js)
    check(graph and b'The Cytoscape Consortium' in files['docs/cytoscape-LICENSE.txt'], 'cytoscape_notice')
    dependencies = dict(python='>=3.9', database='SQLite', ui='Cytoscape.js ' + graph[1].decode(),
                        notice='docs/cytoscape-LICENSE.txt', browser='ES modules')
    if edition == 'Team':
        docker = files['Dockerfile'].decode()
        install = next(line for line in docker.splitlines() if line.startswith('RUN pip install '))
        wheels = [item for item in shlex.split(install.rstrip('\\'))[3:] if not item.startswith('--')]
        check(len(wheels) == 4 and all(re.fullmatch(r'[\w-]+(?:\[\w+\])?==\d+(?:\.\d+)+', w) for w in wheels)
              and {s.split('==')[0] for s in wheels} ==
              {'waitress', 'PyJWT[crypto]', 'psycopg[binary]', 'psycopg-pool'}, 'team_packages')
        images = {name: re.findall(r'^\s+image: (\S+)', raw.decode(), re.M)
                  for name, raw in files.items() if name.startswith('compose')}
        base = docker.splitlines()[0].split()[1]
        check(all(images.values()) and re.fullmatch(r'python:[\w.-]+', base) and
              all(re.fullmatch(r'[\w./-]+:[\w.-]+', tag) for group in images.values() for tag in group), 'team_images')
        dependencies.update(compose='v2', base=base, direct=wheels, images=images)
    else:
        check(b'dependencies = []' in files['pyproject.toml'] and
              ('version = "%s"' % version).encode() in files['pyproject.toml'].splitlines() and
              all(b'run.py' in files[path] for path in ('start.bat', 'start.command')), 'local_entry')
        dependencies.update(direct=[])
    start = ['run.py', 'start.bat', 'start.command'] if edition == 'Local' else ['compose.yaml', 'tracelens/team.py']
    return dict(schema='tracelens.distribution/1', edition=edition, version=version, dependencies=dependencies,
                entrypoints=dict(start=start, acceptance='scripts/delivery.py', recovery='scripts/workspace_backup.py',
                                 load='scripts/reliability.py'),
                files={name: dict(sha256=digest(data), bytes=len(data)) for name, data in files.items()})


def archive_manifest(archive, prefix, edition, version):
    names = archive.namelist()
    check(len(names) == len(set(names)) and all(n.startswith(prefix + '/') for n in names), 'archive_names')
    check(edition != 'Team' or prefix + '/START-HERE.md' in names, 'team_instructions')
    files = {n[len(prefix) + 1:]: archive.read(n) for n in names}
    return encode(metadata(edition, version, files))


def read(root, name, limit):
    path = root / name
    for parent in reversed(path.relative_to(root).parents):
        check(not (root / parent).is_symlink(), 'linked_directory')
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit, 'file_type_or_size')
    return path.read_bytes()


def distribution(root):
    raw = read(root, MANIFEST, 1024 * 1024)
    doc = json.loads(raw, object_pairs_hook=unique)
    names = doc['files']
    check(isinstance(names, dict) and len(names) <= 2048 and all(allowed(n) for n in names), 'manifest_files')
    expected = set(names) | {MANIFEST}
    if doc['edition'] == 'Team':
        check('START-HERE.md' in names, 'team_instructions')
    # Require a fresh extraction. Never open unlisted files such as .env or deploy/users.
    folders = {folder for name in names for folder in Path(name).parents}
    for folder in sorted(folders, key=lambda f: len(f.parts)):
        check(not (root / folder).is_symlink(), 'linked_directory')
    for folder in folders:
        for path in (root / folder).iterdir():
            rel = path.relative_to(root)
            check(rel in folders or rel.as_posix() in expected, 'unexpected_file')
    files = load_files(root, names)
    actual = metadata(doc['edition'], doc['version'], files)
    check(raw == encode(actual), 'manifest_mismatch')
    return actual, files


def load_files(root, names):
    files = {}
    total = 0
    for name in names:
        check(allowed(name), 'unexpected_member')
        raw = read(root, name, 32 * 1024 * 1024)
        total += len(raw)
        check(total <= 256 * 1024 * 1024, 'size_limit')
        files[name] = raw
    return files


def preview(root, edition):
    # Only the checkout's explicit packaging allowlist, never a recursive source copy.
    check((root / 'scripts/package.py').is_file() and not (root / MANIFEST).exists(), 'source_only')
    from scripts import package
    names = dict.fromkeys(package.COMMON + package.EDITIONS[edition] + list(TOOLS))
    files = load_files(root, names)
    return metadata(edition, package.VERSION, files), files


def check_defaults(edition, files):
    team = edition == 'Team'
    template = 'deploy/team.env.example' if team else '.env.example'
    values = {}
    for line in files[template].decode().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            name, sep, value = line.partition('=')
            check(sep and name not in values, 'configuration_template')
            values[name] = value.strip("'")
    if team:
        allowed_values = dict(TEAM_BIND='127.0.0.1', TEAM_PORT='8443', TEAM_HOST='localhost',
                              TEAM_AUTH_MODE='local', TEAM_IDLE_MINUTES='30', TEAM_SESSION_HOURS='8',
                              TEAM_ORGANIZATION='安全运营中心', TEAM_PROMETHEUS_PORT='9090',
                              TEAM_OIDC_PROVIDER='oidc', TEAM_OIDC_GROUP_CLAIM='groups')
        check(all(values.get(k) == v for k, v in allowed_values.items()), 'team_defaults')
        check(b'${TEAM_BIND:-127.0.0.1}' in files['compose.yaml'] and
              b'tls internal' in files['deploy/Caddyfile'], 'team_gateway')
        for key in allowed_values:
            del values[key]
    else:
        check({'TRACELENS_TDP_KEY', 'TRACELENS_TDP_SECRET', 'TRACELENS_AI_KEY'} <= values.keys(), 'local_defaults')
    for key, value in values.items():
        if key in ('TEAM_AI_URLS', 'TEAM_AI_INTERNAL_URLS', 'TEAM_TDP_URLS', 'TRACELENS_TAXII_ROOTS', 'TEAM_OIDC_ACR'):
            expected = '[]'
        elif key in ('TEAM_OIDC_GROUPS', 'TEAM_OIDC_BINDINGS'):
            expected = '{}'
        elif key.endswith('_ENABLED') or key in ('TEAM_OIDC_REQUIRE_MFA', 'TRACELENS_VULN_SYNC'):
            expected = '0'
        else:
            expected = ''
        check(value == expected, 'outbound_or_credential_defaults')


def admission(edition):
    controls = dict(REVIEW)
    if edition == 'Team':
        controls['team_infrastructure'] = '核验目标镜像锁定、网关、登录、持久卷及实际数据库恢复'
    checks = [dict(id=k, status='not_verified', evidence=v) for k, v in controls.items()]
    blockers = [item['id'] for item in checks if item['status'] != 'verified']
    return dict(allowed=not blockers, blockers=blockers, checks=checks)


def copy_drill(files, edition, cases):
    with tempfile.TemporaryDirectory(prefix='tracelens-delivery-') as tmp:
        root = Path(tmp).resolve()
        install = root / 'install'
        for name, raw in files.items():
            dest = install / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        env = {k: os.environ[k] for k in ('SystemRoot', 'LANG', 'PATH') if k in os.environ}
        env.update({k: str(root) for k in ('HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP')})
        result = subprocess.run([sys.executable, '-ISB', str(install / 'scripts/delivery_drill.py'), edition, str(cases)],
                                env=env, cwd=root, capture_output=True, stdin=subprocess.DEVNULL, timeout=180)
        check(result.stdout, 'worker_start')
        report = json.loads(result.stdout)
        check(result.returncode == 0 and report.get('ok') is True, report.get('error', 'worker_failed'))
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=['inspect', 'drill', 'gate'],
                        help='verify manifest, run synthetic drills, or require enterprise clearance')
    parser.add_argument('--edition', choices=REQUIRED, help='source preview only. Omit for extracted ZIPs')
    parser.add_argument('--copies', type=int, default=2, help='independent installations, 2..5')
    parser.add_argument('--cases', type=int, default=32, help='legacy cases per installation, 1..1000')
    args = parser.parse_args()
    if not 2 <= args.copies <= 5 or not 1 <= args.cases <= 1000:
        parser.error('Expected 2..5 copies and 1..1000 cases')
    os.umask(0o077)
    sys.path.insert(0, str(ROOT))
    report = dict(schema='tracelens.delivery/1', action=args.action, ok=False, checked_at=int(time.time()),
                  source='checkout_preview' if args.edition else 'distribution', python=platform.python_version(),
                  sqlite=sqlite3.sqlite_version, system=platform.system(), machine=platform.machine(),
                  os_release=platform.release(), cpu_count=os.cpu_count(), admission=admission(args.edition), runs=[])
    try:
        report['stage'] = 'inventory'
        doc, files = preview(ROOT, args.edition) if args.edition else distribution(ROOT)
        edition = doc['edition']
        report.update(edition=edition, version=doc['version'], manifest_sha256=digest(encode(doc)),
                      bytes=sum(map(len, files.values())), files=len(files), dependencies=doc['dependencies'],
                      entrypoints=doc['entrypoints'],
                      admission=admission(edition))
        report['template_checked'] = True
        if args.action != 'inspect':
            report.update(stage='drill', synthetic=True, cases=args.cases, copies=args.copies)
            for index in range(1, args.copies + 1):
                report['attempt'] = index
                result = copy_drill(files, edition, args.cases)
                check(result['version'] == doc['version'] and result['edition'] == edition, 'worker_edition')
                check(all(r['install']['snapshot_sha256'] != result['install']['snapshot_sha256']
                          for r in report['runs']), 'reused_workspace')
                report['runs'].append(dict(result, copy=index))
            del report['attempt']
        if args.action == 'gate':
            report['stage'] = 'admission'
            check(report['admission']['allowed'], 'external_review_required')
        report.update(ok=True, stage='complete')
    except Exception as exc:
        report['error'] = str(exc) if isinstance(exc, CheckError) else type(exc).__name__
    print(json.dumps(report, sort_keys=True))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
