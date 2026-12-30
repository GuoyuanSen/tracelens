// Exercise the actual two ZIPs. Chrome requests stay in the pipe to the disposable Python process.
const assert = require('node:assert/strict');
const {execFileSync, spawn} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {createInterface} = require('node:readline');
const cliOnly = process.argv[2] === '--cli-only';
assert.equal(process.argv.length, cliOnly ? 3 : 2, 'Usage: node scripts/verify_delivery.cjs [--cli-only]');

const checkout = path.resolve(__dirname, '..');
const origin = 'https://delivery.invalid';
const build = String.raw`
from contextlib import redirect_stdout
from pathlib import Path
from zipfile import ZipFile
import hashlib, io, json, sys

sys.path.insert(0, str(Path.cwd()))
from scripts import delivery, package
root = Path(sys.argv[1])
source = root / 'checkout'
for name in set(package.COMMON + sum(package.EDITIONS.values(), []) + ['scripts/check_edition.py']):
    assert delivery.allowed(name)
    dest = source / name
    dest.parent.mkdir(exist_ok=True, parents=True)
    dest.write_bytes(delivery.read(package.ROOT, name, 32*1024*1024))
    dest.chmod((package.ROOT / name).stat().st_mode & 0o777)
package.ROOT = source
results = []
for edition, extra in package.EDITIONS.items():
    with redirect_stdout(io.StringIO()):
        package.package(edition, extra)
    name = 'TraceLens-' + edition + '-v' + package.VERSION
    archive = source / 'dist' / (name + '.zip')
    with ZipFile(archive) as release:
        expected = set(package.COMMON + extra) | {delivery.MANIFEST}
        if edition == 'Team':
            expected.add('START-HERE.md')
        assert set(delivery.TOOLS) <= expected
        assert sorted(release.namelist()) == sorted(name + '/' + s for s in expected)
        release.extractall(root)
    results.append(dict(edition=edition, name=name, sha256=hashlib.sha256(archive.read_bytes()).hexdigest()))
print(json.dumps(results))
`;

const serve = String.raw`
import json, sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path.cwd()))
from scripts.delivery_drill import FILES, STATIC, Watch, drill, install, session
with tempfile.TemporaryDirectory() as tmp, patch.object(Watch, 'start'):
    root = Path(tmp).resolve()
    tempfile.tempdir = str(root)
    guard = drill.Isolation(root)
    sys.addaudithook(guard)
    team = sys.argv[1] == 'Team'
    install(root, team)
    api = session(root / 'recovered', team)
    token = api('/api/bootstrap')['token']
    assert STATIC.resolve().is_relative_to(Path.cwd())
    print(json.dumps(FILES))
    for line in sys.stdin:
        request = json.loads(line)
        path = request['path']
        assert path == '/api/bootstrap' or request['token'] == token
        print(json.dumps(api(path, request.get('body'))))
    assert not guard.blocked
`;

async function browserCheck(browser, cwd, edition, env) {
  const backend = spawn('python3', ['-ISBu', '-c', serve, edition], {cwd, env, stdio: ['pipe', 'pipe', 'inherit']});
  const stopped = once(backend, 'exit');
  const lines = createInterface({input: backend.stdout})[Symbol.asyncIterator]();
  const read = async () => JSON.parse((await lines.next()).value);
  const context = await browser.newContext({serviceWorkers: 'block', acceptDownloads: true});
  const errors = [];
  try {
    const files = await read();
    await context.route('**/*', async route => {
      const req = route.request(), url = new URL(req.url()), name = url.pathname;
      if (url.origin === origin) {
        if (req.method() === 'GET' && Object.hasOwn(files, name)) {
          const [file, contentType] = files[name];
          return route.fulfill({path: path.join(cwd, 'tracelens/static', file), contentType});
        }
        const post = req.method() === 'POST' && name === '/api/readiness/export';
        if ((req.method() === 'GET' && name.startsWith('/api/')) || post) {
          backend.stdin.write(JSON.stringify({path: name, token: req.headers()['x-tracelens-token'],
            body: post ? req.postDataJSON() : undefined}) + '\n');
          return route.fulfill({json: await read()});
        }
      }
      errors.push('Blocked request');
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(12000);
    page.on('pageerror', error => errors.push(error.name));
    const [response] = await Promise.all([
      page.waitForResponse(origin + '/api/readiness'), page.goto(origin + '/#readiness')
    ]);
    const board = await response.json();
    assert.equal(board.team, edition === 'Team');
    assert.equal(board.demo, true);
    assert.ok(board.metrics.unknown > 0);
    await page.locator('#rdy-details tbody tr').first().waitFor();
    await page.locator('#rdy-filter label[data-state=unknown]').click();
    assert.equal(await page.locator('#rdy-details tbody tr').count(), board.metrics.unknown);
    await Promise.all([page.waitForResponse(origin + '/api/readiness'), page.locator('[data-action=rdy-refresh]').click()]);
    const [download] = await Promise.all([page.waitForEvent('download'), page.locator('[data-action=rdy-export]').click()]);
    assert.equal(download.suggestedFilename(), 'TraceLens-readiness.md');
    const report = await fs.readFile(await download.path(), 'utf8');
    assert.match(report, /数据表结构/);
    assert.match(report, /未知/);
    assert.ok(!report.includes('合成验收记录') && !report.includes('192.0.2.10'));
    assert.deepEqual(errors, []);
  } finally {
    await context.close();
    backend.stdin.end();
    assert.equal((await stopped)[0], 0);
  }
}

(async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'tracelens-accept-'));
  const env = {PATH: process.env.PATH, HOME: tmp, USERPROFILE: tmp, TMPDIR: tmp, TMP: tmp, TEMP: tmp,
    ...(process.env.SystemRoot && {SystemRoot: process.env.SystemRoot})};
  const python = (cwd, ...args) => JSON.parse(execFileSync('python3', ['-ISB', ...args],
    {cwd, env, encoding: 'utf8', timeout: 180000}));
  let browser;
  try {
    const releases = python(checkout, '-c', build, tmp);
    assert.deepEqual(releases.map(item => item.edition).sort(), ['Local', 'Team']);
    if (!cliOnly) browser = await require('playwright-core').chromium.launch({channel: 'chrome', headless: true, env, args: [
      '--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND'
    ]});
    for (const {edition, name, sha256} of releases) {
      const cwd = path.join(tmp, name);
      const inspect = python(cwd, 'scripts/delivery.py', 'inspect');
      const result = python(cwd, 'scripts/delivery.py', 'drill');
      assert.ok(inspect.ok && result.ok && !result.admission.allowed);
      assert.equal(inspect.edition, edition);
      assert.equal(inspect.source, 'distribution');
      assert.equal(inspect.manifest_sha256, result.manifest_sha256);
      assert.deepEqual(result.runs.map(item => item.copy), [1, 2]);
      for (const run of result.runs) {
        assert.ok(run.upgrade.rollback_byte_identical && run.install.note_preserved);
        if (edition === 'Team') assert.ok(run.install.account_isolation && run.install.revocation);
      }
      if (browser) await browserCheck(browser, cwd, edition, env);
      const {system, machine, os_release, cpu_count, python: interpreter, sqlite} = inspect;
      console.log(JSON.stringify({edition, sha256, files: inspect.files, cases: result.cases,
        system, machine, os_release, cpu_count, python: interpreter, sqlite, runs: result.runs,
        chrome: browser ? 'readiness_export' : 'not_verified', admission: result.admission.allowed}));
    }
  } finally {
    if (browser) await browser.close();
    await fs.rm(tmp, {recursive: true, force: true});
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
