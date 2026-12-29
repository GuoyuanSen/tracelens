"""Prepare (never publish) a five-asset draft from an existing, tested release tag."""
import hashlib
import io
import json
import mimetypes
from http.client import HTTPSConnection, HTTPException
import os
from pathlib import Path
import re
import subprocess
import time
import zipfile


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def gh(*args):
    return subprocess.check_output(['gh', *map(str, args)])


def api(path):
    return json.loads(gh('api', 'repos/{owner}/{repo}/' + path))


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def release_names(tag):
    require(re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', tag), 'Invalid tag')
    return {
        'Windows-x64': f'TraceLens-Windows-x64-{tag}-Setup.exe',
        'macOS-arm64': f'TraceLens-macOS-arm64-{tag}.dmg',
        'macOS-x64': f'TraceLens-macOS-x64-{tag}.dmg',
        'Local': f'TraceLens-Local-{tag}.zip',
        'Team': f'TraceLens-Team-{tag}.zip',
    }


def installer(entry, blob, name, sha):
    require(entry['workflow_run']['head_sha'] == sha and not entry['expired'], 'Unexpected artifact origin')
    require(entry['digest'] == digest(blob) and len(blob) == entry['size_in_bytes'], 'Wrong artifact digest')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        require(z.namelist() == [name] and 1000000 < z.getinfo(name).file_size < 500000000,
                'Unexpected archive contents')
        data = z.read(name)
    require(data.startswith(b'MZ') if name.endswith('.exe') else data[-512:-508] == b'koly',
            'Installer format mismatch')
    return data


def revision(sha, tag):
    for ref in ('main', tag):
        require(api('commits/' + ref)['sha'] == sha, 'Release reference changed')


def checks(sha):
    runs = api('actions/runs?head_sha=' + sha + '&per_page=50')['workflow_runs']
    chosen = {}
    for name, path in [('Tests', 'test.yml'), ('Desktop installers', 'desktop.yml')]:
        run = next(r for r in runs if r['name'] == name and r['head_branch'] == 'main'
                   and r['head_sha'] == sha and r['path'] == '.github/workflows/' + path and r['event'] == 'push')
        require(run['conclusion'] == 'success', 'Build or tests incomplete')
        chosen[name] = run['id']
    return chosen


def verify_assets(assets, packages, complete):
    expected = {p.name: (p.stat().st_size, digest(p.read_bytes())) for p in packages}
    seen = set()
    for asset in assets:
        name = asset['name']
        require(name not in seen and name in expected and asset['state'] == 'uploaded'
                and expected[name] == (asset['size'], asset['digest']), 'Unexpected draft asset')
        seen.add(name)
    if complete:
        require(seen == set(expected), 'Draft incomplete')
    return seen


def upload(draft, package):
    """Use the exact draft ID, never a tag lookup or a redirected upload."""
    repository = os.environ['GITHUB_REPOSITORY']
    endpoint = f"/repos/{repository}/releases/{int(draft['id'])}/assets"
    require(draft['upload_url'].split('{')[0] == 'https://uploads.github.com' + endpoint, 'Wrong destination')
    payload = package.read_bytes()
    conn = HTTPSConnection('uploads.github.com', timeout=120)
    try:
        conn.request('POST', endpoint+'?name='+package.name, body=payload, headers={
            'Authorization': 'Bearer ' + os.environ['GH_TOKEN'], 'User-Agent': 'TraceLens-release',
            'Content-Type': mimetypes.guess_type(package.name)[0] or 'application/octet-stream'})
        response = conn.getresponse()
        if response.status != 201:
            raise OSError('GitHub asset response ' + str(response.status))
        verify_assets([json.loads(response.read())], [package], True)
    finally:
        conn.close()


def prepare():
    sha, tag = os.environ['GITHUB_SHA'], os.environ['RELEASE_TAG']
    names = release_names(tag)
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD']).decode().strip() == sha, 'Checkout changed')
    require(Path('tracelens/__init__.py').read_text().strip().endswith(repr(tag[1:])), 'Version mismatch')
    revision(sha, tag)
    builds = checks(sha)
    records = api(f"actions/runs/{builds['Desktop installers']}/artifacts")['artifacts']
    readme = Path('README.md').read_text()
    packages = []
    for platform, name in names.items():
        package = Path('dist') / name
        require(f'/releases/download/{tag}/{name}' in readme, 'Missing download link')
        if platform in ('Local', 'Team'):
            with zipfile.ZipFile(package) as z:
                require(z.testzip() is None, 'Invalid source ZIP')
                root = package.stem + '/'
                for src in ['tracelens/__init__.py', 'README.md', 'docs/release-notes.md']:
                    require(z.read(root + src) == Path(src).read_bytes(), 'Wrong package inputs')
                require((root+'compose.yaml' in z.namelist()) == (platform == 'Team'), 'Wrong edition')
        else:
            entry, = [v for v in records if v['name'] == 'TraceLens-' + platform and not v['expired']]
            data = gh('api', 'repos/{owner}/{repo}/actions/artifacts/' + str(int(entry['id'])) + '/zip')
            package.write_bytes(installer(entry, data, name, sha))
        packages.append(package)

    title, text = Path('docs/release-notes.md').read_text().strip().split('\n', 1)
    require(title.startswith('# TraceLens ' + tag + ' '), 'Wrong notes')
    hashes = ['- `' + p.name + '`  \n  `' + digest(p.read_bytes())[7:] + '`' for p in packages]
    notes = text.strip() + '\n\n## SHA-256\n\n' + '\n'.join(hashes)
    revision(sha, tag)
    existing = next((r for r in api('releases?per_page=50') if r['tag_name'] == tag), None)
    if existing is None:
        # The releases list can lag creation. Work from the ID returned by the
        # create call, never choose the newest draft by position.
        request = dict(tag_name=tag, target_commitish=sha, name=title[2:], body=notes,
                       draft=True, prerelease=False)
        existing = json.loads(subprocess.check_output(
            ['gh', 'api', '--method', 'POST', 'repos/{owner}/{repo}/releases', '--input', '-'],
            input=json.dumps(request).encode()))
    path = 'releases/' + str(int(existing['id']))
    for attempt in range(5):
        draft = api(path)
        require(draft['draft'] and (draft['tag_name'] == tag or draft['tag_name'].startswith('untagged-'))
                and draft['target_commitish'] == sha
                and draft['body'].strip() == notes.strip() and draft['name'] == title[2:], 'Draft does not match')
        uploaded = verify_assets(draft['assets'], packages, False)
        if len(uploaded) == len(packages):
            break
        try:
            for package in packages:
                if package.name not in uploaded:
                    upload(draft, package)
        except (OSError, HTTPException):
            if attempt == 4:
                raise
        time.sleep(2 ** attempt)
    verify_assets(api(path)['assets'], packages, True)
    print('Validated all five assets in draft', tag, sha)


if __name__ == '__main__':
    prepare()
