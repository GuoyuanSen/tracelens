// Optional Chrome regression against the real application and a fresh local workspace.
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
    server.app.post('/api/sources/offline', dict(offline=True))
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
    const context = await browser.newContext({viewport: {width: 1440, height: 900}, timezoneId: 'UTC',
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
    const el = selector => page.locator(selector);
    const click = selector => el(selector).click();
    const response = async (endpoint, trigger) => {
      const [res] = await Promise.all([page.waitForResponse(base + '/api/' + endpoint), trigger()]);
      const body = await res.json();
      assert.ok(res.ok(), body.error);
      return body;
    };
    const submit = action => response('access/' + action, () => click('#iav-' + action + ' button[type=submit]'));

    await page.goto(base + '/#settings');
    await click('[data-action="demo-mode"]');
    await page.waitForURL(base + '/#home');
    await click('[data-group="monitor"]');
    const board = await response('access', () => click('[data-nav="access"]'));
    await page.waitForURL(base + '/#access');
    assert.ok(board.demo && board.can_manage && board.can_export);
    assert.equal(board.metrics.total, 5);
    assert.ok(board.items.every(r => r.synthetic));
    const target = board.items.find(r => r.rating.conflict && r.capabilities.includes('automate'));
    assert.ok(target);
    const detail = '#access/detail/' + target.id;
    const link = '#iav-rows .iav-name[href="' + detail + '"]';
    await el(link).waitFor();
    assert.equal(await el('#iav-rows tbody tr').count(), board.metrics.total);
    await click('[data-action="iav-metric"][data-key="conflicts"]');
    assert.equal(await el('#iav-rows tbody tr').count(), board.metrics.conflicts);
    await click(link);
    await page.waitForURL(base + '/' + detail);
    await el('#iav-board').getByRole('heading', {name: target.name}).waitFor();
    await el('#iav-board').getByText(target.rating.reasons[0], {exact: true}).waitFor();

    const responsible = '演练复核组', note = '核对值守审批职责与授权时间';
    const due = Math.floor(board.now / 60) * 60 + 7 * 86400;
    await click('[data-action="iav-assign"]');
    await el('#iav-assign [name=responsible]').fill(responsible);
    await el('#iav-assign [name=due]').fill(new Date(due * 1000).toISOString().slice(0, 16));
    await el('#iav-assign [name=note]').fill(note);
    const assigned = await submit('assign');
    assert.deepEqual([assigned.id, assigned.rev, assigned.due, assigned.responsible], [target.id, 1, due, responsible]);
    await el('.iav-log').getByText(note).waitFor();

    const opinion = '已核对授权单 <A-240>，建议分离自动化与审批职责';
    await click('[data-action="iav-review"]');
    await el('#iav-review [name=decision]').selectOption('reduce');
    await el('#iav-review [name=note]').fill(opinion);
    const reviewed = await submit('review');
    assert.deepEqual([reviewed.id, reviewed.rev, reviewed.review_state, reviewed.decision],
      [target.id, assigned.rev + 1, 'reviewed', 'reduce']);
    assert.deepEqual(reviewed.capabilities, target.capabilities);
    assert.equal(reviewed.basis, target.basis);
    await el('.iav-log').getByText(opinion, {exact: true}).waitFor();
    const saved = await response('access', () => click('#iav-board a[href="#access"]'));
    assert.deepEqual(saved.items.find(r => r.id === target.id), reviewed);
    assert.equal(saved.metrics.coverage, 20);
    await el('#iav-rows tr').filter({has: el('[data-state="reviewed"]')}).getByText(responsible).waitFor();
    assert.equal(await el('[data-key="coverage"] strong').innerText(), '20%');
    if (process.env.TL_SHOTS) {
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await el('#toast').waitFor({state: 'hidden'});
      await page.evaluate(async () => { await document.fonts.ready; window.scrollTo(0, 0) });
      await page.screenshot({path: path.join(process.env.TL_SHOTS, 'access.png'), animations: 'disabled'});
    }

    const [download, exported] = await Promise.all([page.waitForEvent('download'),
      response('access/export', () => click('[data-action="iav-export"]'))]);
    const report = await fs.readFile(await download.path(), 'utf8');
    assert.equal(report, exported.markdown);
    assert.match(report, /权限/);
    for (const value of [target.name, target.id, target.basis, responsible, note, opinion]) {
      assert.ok(!report.includes(value));
    }

    await click('[data-action="live-mode"]');
    await page.waitForURL(base + '/#home');
    const local = await response('access', () => page.goto(base + '/' + detail));
    assert.equal(local.scope, 'local://offline');
    assert.deepEqual(local.items.map(item => item.name), [local.actor]);
    await el('#iav-board .iav-empty').waitFor();
    assert.equal(await el('#iav-board [data-action="iav-review"], #iav-board [data-action="iav-assign"]').count(), 0);
    const text = await el('#iav-board').innerText();
    for (const value of [target.name, responsible, opinion]) assert.ok(!text.includes(value));
    await click('#iav-board a[href="#access"]');
    await click('#iav-rows .iav-name');
    await click('[data-action="iav-review"]');
    await el('#iav-review [name=decision]').selectOption('retain');
    await el('#iav-review [name=note]').fill('本机离线核对');
    const checked = await submit('review');
    assert.equal(checked.id, local.items[0].id);
    assert.match(checked.history[0].note, /单人自查/);
    await el('.iav-log').getByText(checked.history[0].note, {exact: true}).waitFor();
    assert.deepEqual(errors, []);
    console.log('Synthetic directory, conflict filter, review, redacted download, source isolation and self-check OK');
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
