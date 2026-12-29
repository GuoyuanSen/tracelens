// End-to-end Chrome regression, using temporary local storage and synthetic records only.
const {chromium} = require('playwright-core');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');

const app = spawn('python3', ['-Bu', '-c', `
import json
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DemoClient
from tracelens.intelligence import OFFLINE
from tracelens.investigation import analyze
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, \\
        patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call')) as outbound:
    app = server.app = Application(Storage(root))
    app.post('/api/sources/offline', dict(offline=True))
    # A separate, indexed offline incident gives the back-link a real local destination.
    ip, end = '192.0.2.10', app.demo_anchor
    logs = DemoClient(end).logs(ip, end-86400, end)
    app.storage.create(ip, OFFLINE, analyze(ip, end-86400, end, logs))
    app.get('/api/incidents')
    dns = dict(client_ip=ip, device_id='synthetic-' + ip, domain='login-demo.example.com', time=end-7205)
    app.post('/api/telemetry/import', dict(scope=OFFLINE, source='onedns', format='json',
                                          data=json.dumps([dns]), confirm=True))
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
      stopped.then(() => { throw Error('Temporary server stopped before startup') })
    ]));
    assert.ok(Number.isInteger(port) && port > 0);
    const base = 'http://127.0.0.1:' + port;
    browser = await chromium.launch({channel: 'chrome', headless: true,
      args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context = await browser.newContext({viewport: {width: 1440, height: 960},
      serviceWorkers: 'block', acceptDownloads: true});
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
    const el = selector => page.locator(selector).first();
    const click = selector => el(selector).click();
    const show = selector => el(selector).waitFor({state: 'visible'});
    const action = name => click('[data-action="crv-' + name + '"]');
    const response = async (name, trigger) => {
      const [res] = await Promise.all([page.waitForResponse(base + '/api/' + name), trigger()]);
      const body = await res.json();
      assert.ok(res.ok(), body.error);
      return body;
    };
    const detail = item => '#correlations/detail/' + item.id;
    const open = async item => {
      await click('#crv-rows a[href="' + detail(item) + '"]');
      await page.waitForURL(base + '/' + detail(item));
      await show('#crv-events li');
      assert.ok((await el('.crv-summary').innerText()).includes(item.indicator));
    };
    const review = async (item, name, state, note) => {
      await action(name);
      const form = page.locator('#crv-' + name);
      await form.locator('[name=note]').fill(note);
      await form.locator('[name=confirm]').check();
      const saved = await response('correlations/' + name, () => form.locator('[type=submit]').click());
      assert.equal(saved.id, item.id);
      assert.equal(saved.rev, item.rev + 1);
      assert.equal(saved.state, state);
      await page.locator('.crv-log').getByText(note, {exact: true}).waitFor();
      return saved;
    };

    await page.goto(base + '/#settings');
    await click('[data-action="demo-mode"]');
    await page.waitForURL(base + '/#home');
    await click('[data-group="monitor"]');
    const board = await response('correlations', () => click('[data-nav="correlations"]'));
    assert.ok(board.demo && board.can_manage && board.can_export);
    const conflict = board.items.find(item => item.conflict);
    const item = board.items.find(row => !row.conflict && row.platforms.length >= 3);
    assert.ok(conflict && item);
    await click('[data-action="crv-metric"][data-key="conflicts"]');
    assert.equal(await page.locator('#crv-rows tbody tr').count(), board.metrics.conflicts);
    await open(conflict);
    await show('.crv-warning');
    assert.equal(await page.locator('[data-action="crv-confirm"]').count(), 0);
    await click('#crv-board a[href="#correlations"]');
    await el('#crv-filter [name=q]').fill(item.indicator);
    await open(item);
    const events = page.locator('#crv-events li');
    assert.deepEqual(await events.locator('time').evaluateAll(nodes => nodes.map(t => Date.parse(t.dateTime)/1000)),
      item.timeline.map(f => f.observed));
    await action('platform');
    assert.equal(await events.count(), item.timeline.filter(f => f.platform === item.platforms[0]).length);
    await action('all');
    assert.equal(await events.count(), item.timeline.length);

    const confirmed = await review(item, 'confirm', 'confirmed', '已逐项核对设备标识和三方观测时间');
    if (process.env.TL_SHOTS) {
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await page.locator('#toast').waitFor({state: 'hidden'});
      await page.evaluate(async () => { await document.fonts.ready; window.scrollTo(0, 0) });
      await page.screenshot({path: path.join(process.env.TL_SHOTS, 'correlations.png'), animations: 'disabled'});
    }

    await click('#tl-theme');
    await show('html[data-theme=light] .crv-summary');
    const pending = await review(confirmed, 'reopen', 'pending', '重新核对设备归属');
    const dismissed = await review(pending, 'dismiss', 'dismissed', '人工复核后排除关联');
    const current = await response('correlations', () => page.reload());
    assert.equal(current.metrics.dismissed, 1);
    await show('.crv-log li');
    assert.equal(await page.locator('.crv-log li').count(), 3);
    const [download, summary] = await Promise.all([
      page.waitForEvent('download'), response('correlations/export', () => action('export'))
    ]);
    const markdown = await fs.readFile(await download.path(), 'utf8');
    assert.equal(markdown, summary.markdown);
    assert.match(markdown, /跨平台关联/);
    for (const value of [item.asset_id, item.indicator, item.id, item.basis, ...dismissed.history.map(h => h.note)]) {
      assert.ok(!markdown.includes(value));
    }

    await click('[data-action="live-mode"]');
    await page.waitForURL(base + '/#home');
    const offline = await response('correlations', () => page.goto(base + '/' + detail(item)));
    assert.equal(offline.scope, 'local://offline');
    await show('#crv-board .crv-empty');
    assert.equal(await page.locator('.crv-log, #crv-events').count(), 0);
    assert.ok(!(await el('#crv-board').innerText()).includes(item.indicator));
    await click('#crv-board a[href="#correlations"]');
    const local = offline.items.find(row => row.indicator === 'login-demo.example.com');
    await open(local);
    const source = local.timeline.find(f => f.platform === 'tdp').source_id;
    const link = '#incidents/' + source;
    const original = await response('incidents/detail', () => click('#crv-events a[href="' + link + '"]'));
    await page.waitForURL(base + '/' + link);
    await show('#ic-detail');
    assert.equal(original.id, source);
    assert.deepEqual(errors, []);
    console.log('Correlation timeline, conflict, review, export, workspace switch and incident link OK');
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
