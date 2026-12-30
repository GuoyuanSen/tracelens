// Exercise deep links in Chrome against a restored synthetic Local workspace.
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const path = require('node:path');
const {chromium} = require('playwright-core');

const env = {PATH: process.env.PATH, TMPDIR: process.env.TMPDIR, PYTHONUTF8: '1'};
const backend = spawn('python3', ['-Bsu', '-c', `
import json, sys, tempfile
from pathlib import Path
from threading import Thread
from scripts.reliability import DrillServer, Handler, Isolation, recovery

with tempfile.TemporaryDirectory() as scratch:
    root = Path(scratch).resolve()
    tempfile.tempdir = str(root)
    guard = Isolation(root)
    sys.addaudithook(guard)
    report, app, case, order = recovery(root)
    with DrillServer(('127.0.0.1', 0), Handler) as server:
        server.app = app
        thread = Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            print(json.dumps(dict(port=server.server_port, case=case['id'], snapshot=case['snapshots'][0]['id'],
                                  order=order['id'], job=order['job'])))
            sys.stdin.readline()
        finally:
            server.shutdown()
            thread.join()
    if guard.blocked:
        raise RuntimeError('Unexpected service access')
`], {cwd: path.resolve(__dirname, '..'), env, stdio: ['pipe', 'pipe', 'inherit']});

(async () => {
  const stopped = once(backend, 'exit');
  let browser;
  try {
    const ids = JSON.parse(await Promise.race([
      once(backend.stdout, 'data').then(([chunk]) => chunk.toString()),
      stopped.then(() => { throw Error('Recovery server failed to start') })
    ]));
    assert.ok(Number.isInteger(ids.port) && ids.port > 0);
    const base = 'http://127.0.0.1:' + ids.port;
    browser = await chromium.launch({channel: 'chrome', headless: true, env, args: [
      '--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'
    ]});
    const context = await browser.newContext({serviceWorkers: 'block', viewport: {width: 1280, height: 720}});
    const errors = [];
    await context.route('**/*', route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== base || (request.method() !== 'GET' && url.pathname !== '/api/repairs/detail')) {
        errors.push(url.origin === base ? url.pathname : 'external request');
        return route.abort();
      }
      return route.continue();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', error => errors.push(error.name));
    page.on('response', response => {
      if (response.status() >= 400) errors.push([response.status(), new URL(response.url()).pathname]);
    });
    const visit = hash => page.goto(base + '/#' + hash);
    const [response] = await Promise.all([
      page.waitForResponse(base + '/api/cases/' + ids.case),
      visit('case/' + ids.case + '/timeline/' + ids.snapshot)
    ]);
    const record = await response.json();
    assert.equal(record.snapshots[0].id, ids.snapshot);
    assert.deepEqual(record.notes, []);
    await page.locator('.case-heading').getByText('192.0.2.10', {exact: false}).first().waitFor();
    await visit('repairs/detail/' + ids.order);
    const link = page.locator('.rp-receipt');
    await link.waitFor();
    assert.equal(await link.getAttribute('href'), '#desk/task/' + ids.job);
    await page.locator('#rp-board').getByText('合成恢复演练', {exact: false}).first().waitFor();
    await link.click();
    await page.waitForURL(base + '/#desk/task/' + ids.job);
    await page.locator('.dk-detail [data-action=dk-submit]').waitFor();
    await page.reload();
    await page.locator('.dk-detail [data-action=dk-submit]').waitFor();
    assert.deepEqual(errors, []);
  } finally {
    try {
      if (browser) await browser.close();
    } finally {
      backend.stdin.end();
      const [status] = await stopped;
      assert.equal(status, 0);
    }
  }
  console.log('Recovered snapshot, repair and shared task verified in Chrome.');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
