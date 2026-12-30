// Optional Chrome regression against a fresh, loopback-only Application.
const {chromium} = require('playwright-core');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');

const app = spawn('python3', ['-Bu', '-c', `
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, \\
        patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call')) as outbound:
    server.app = Application(Storage(root))
    Thread(target=server.serve_forever, daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
    outbound.assert_not_called()
`], {
  cwd: path.resolve(__dirname, '..'),
  env: {PATH: process.env.PATH, TMPDIR: process.env.TMPDIR, PYTHONUTF8: '1'},
  stdio: ['pipe', 'pipe', 'inherit']
});

(async () => {
  let browser, page;
  const stopped = once(app, 'exit');
  try {
    const port = Number(await Promise.race([
      once(app.stdout, 'data').then(([chunk]) => chunk.toString().trim()),
      stopped.then(() => { throw Error('Temporary server failed to start') })
    ]));
    assert.ok(Number.isInteger(port) && port > 0);
    const base = 'http://127.0.0.1:' + port;
    browser = await chromium.launch({channel: 'chrome', headless: true,
      args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context = await browser.newContext({viewport: {width: 1440, height: 900}, serviceWorkers: 'block',
      timezoneId: 'UTC', acceptDownloads: true});
    const errors = [];
    await context.route('**/*', route => {
      if (new URL(route.request().url()).origin === base) return route.continue();
      errors.push('Unexpected external request');
      return route.abort();
    });
    page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', error => errors.push(error.message));
    page.on('response', res => {
      if (res.status() >= 400) errors.push([res.status(), res.url()]);
    });
    page.once('dialog', dialog => dialog.accept());
    const el = selector => page.locator(selector).first();
    const click = selector => el(selector).click();
    const show = selector => el(selector).waitFor({state: 'visible'});
    const response = async (endpoint, trigger) => {
      const [res] = await Promise.all([page.waitForResponse(base + '/api/' + endpoint), trigger()]);
      const body = await res.json();
      assert.ok(res.ok(), body.error);
      return body;
    };

    await page.goto(base + '/#home');
    await click('[data-action="ic-demo"]');
    await show('#ic-detail');
    await page.goto(base + '/#vulns');
    await click('[data-action="vl-demo"]');
    const loaded = await response('vulns/demo', () => click('#vl-demo button[type=submit]'));
    assert.equal(loaded.created, 6);
    await show('input[data-vl-row]');

    const board = await response('assets', () => click('[data-nav="assets"]'));
    await page.waitForURL(base + '/#assets');
    assert.ok(board.demo);
    assert.equal(board.metrics.total, 4);
    const asset = board.items.find(item => item.asset_id === 'synthetic-192.0.2.10');
    assert.ok(asset && asset.events > 0);
    assert.equal(asset.findings.length, 2);
    const detail = '#assets/detail/' + asset.id;
    await click('#main a[href="' + detail + '"]');
    await page.waitForURL(base + '/' + detail);
    await show('.agv-profile');
    assert.ok((await el('.agv-profile').innerText()).includes(asset.name));
    assert.equal(await page.locator('#main a[href^="#vulns/detail/"]').count(), 2);
    await show('.agv-actions li');

    const fields = {responsible: '周宁', label: '财务报表', note: '与业务方核对组件版本和影响范围',
      due: new Date((board.now + 86400) * 1000).toISOString().slice(0, 16)};
    for (const [key, value] of Object.entries(fields)) {
      await el('#agv-assign [name=' + key + ']').fill(value);
    }
    const assigned = await response('assets/assign', () => click('#agv-assign button[type=submit]'));
    assert.equal(assigned.id, asset.id);
    assert.equal(assigned.responsible, fields.responsible);
    await page.locator('.agv-log').getByText(fields.note).waitFor();
    const opinion = '已核对两条报告，报表组件仍需复测';
    await el('#agv-review [name=note]').fill(opinion);
    const reviewed = await response('assets/review', () => click('#agv-review button[type=submit]'));
    assert.equal(reviewed.rev, assigned.rev + 1);
    assert.equal(reviewed.review_state, 'reviewed');
    await page.locator('.agv-log').getByText(opinion).waitFor();

    if (process.env.TL_SHOTS) {
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await page.locator('#toast').waitFor({state: 'hidden'});
      await page.evaluate(async () => { await document.fonts.ready; window.scrollTo(0, 0) });
      await page.screenshot({path: path.join(process.env.TL_SHOTS, 'asset-governance.png'), animations: 'disabled'});
    }

    const [download] = await Promise.all([page.waitForEvent('download'), click('[data-action="agv-export"]')]);
    const report = await fs.readFile(await download.path(), 'utf8');
    assert.match(report, /资产/);
    for (const value of [asset.id, asset.asset_id, asset.ip, fields.responsible, fields.label, opinion]) {
      assert.ok(!report.includes(value));
    }

    const finding = asset.findings.find(row => row.cve === 'CVE-2099-0001');
    const link = '#vulns/detail/' + finding.id;
    const original = await response('vulns/detail', () => click('#main a[href="' + link + '"]'));
    await page.waitForURL(base + '/' + link);
    await show('#vl-panel');
    assert.equal(original.item.id, finding.id);
    assert.equal(original.item.asset_id, asset.asset_id);
    assert.equal(original.item.status, finding.status);
    assert.ok((await el('#vl-drawer').innerText()).includes(finding.cve));

    await click('#vl-drawer [data-action="vl-close"]');
    await click('[data-action="live-mode"]');
    await page.waitForURL(base + '/#home');
    await el('.tl-demos').first().waitFor({state:'attached'});
    const help=el('.wb-help:not([open]) > summary');
    if(await help.count())await help.click();
    await show('[data-action="ic-demo"]');
    const empty = await response('assets', () => page.goto(base + '/' + detail));
    assert.equal(empty.scope, 'local://offline');
    assert.deepEqual(empty.items, []);
    await show('#agv-board .agv-empty');
    assert.equal(await page.locator('#agv-assign, #agv-review').count(), 0);
    assert.ok(!(await el('#agv-board').innerText()).includes(asset.name));
    assert.deepEqual(errors, []);
    console.log('Synthetic events, asset review, redacted export, finding navigation and source isolation OK');
  } catch (error) {
    if (page) console.error(page.url(), (await page.locator('body').innerText().catch(() => '')).slice(-650));
    console.error(error);
    process.exitCode = 1;
  } finally {
    app.stdin.end();
    await browser?.close();
    const [status] = await stopped;
    if (status !== 0) process.exitCode = 1;
  }
})();
