// Optional Chrome regression. Use a fresh, offline Application listening only on loopback.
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
        patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call')) as outbound:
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
      stopped.then(() => { throw Error('Temporary application stopped before startup') })
    ]));
    assert.ok(Number.isInteger(port) && port > 0);
    const base = 'http://127.0.0.1:' + port;
    const api = base + '/api/orchestration';
    browser = await chromium.launch({channel: 'chrome', headless: true, env: {PATH: process.env.PATH},
      args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context = await browser.newContext({viewport: {width: 1440, height: 900}, timezoneId: 'UTC',
      serviceWorkers: 'block', acceptDownloads: true});
    const errors = [], writes = [];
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
    page.on('request', req => {
      if (req.method() === 'POST' && req.url().startsWith(api + '/')) {
        writes.push({action: req.url().slice(api.length + 1), body: req.postDataJSON()});
      }
    });
    const el = selector => page.locator(selector);
    const action = name => el('[data-action="orc-' + name + '"]').click();
    const submit = name => el('#orc-' + name + ' button[type="submit"]').click();
    const response = async (name, trigger) => {
      const [res] = await Promise.all([page.waitForResponse(name ? api + '/' + name : api), trigger()]);
      const body = await res.json();
      assert.ok(res.ok(), body.error);
      return body;
    };
    const back = () => response('', () => el('#orc-board a[href="#orchestration"]').click());
    const confirm = el('#orc-create [name="confirm"]');

    await page.goto(base + '/#settings');
    await el('[data-action="demo-mode"]').click();
    await page.waitForURL(base + '/#home');
    await el('[data-group="playbooks"]').click();
    const initial = await response('', () => el('[data-nav="orchestration"]').click());
    assert.ok(initial.demo && initial.can_manage && initial.can_export);
    assert.deepEqual(initial.runs, []);
    const source = initial.sources[0];
    const name = '外连与解析时序复核';
    const roles = ['dns', 'network', 'endpoint', 'intel', 'review'];
    await el('[data-action="orc-preset"][data-index="0"]').click();
    await el('#orc-create [name="name"]').fill(name);
    await el('#orc-create [name="source_id"]').selectOption(source.id);
    await confirm.check();
    await el('[data-action="orc-up"][data-role="dns"]').click();
    assert.equal(await confirm.isChecked(), false);
    const labels = roles.map(id => initial.roles.find(item => item.id === id).name);
    assert.deepEqual(await el('#orc-order li b').allTextContents(), labels);
    await confirm.check();
    assert.deepEqual(writes, []);
    const draft = await response('create', () => submit('create'));
    assert.deepEqual([draft.name, draft.source_id, draft.basis, draft.roles, draft.state, draft.results],
      [name, source.id, source.basis, roles, 'draft', []]);
    const detail = '#orchestration/detail/' + draft.id;
    await page.waitForURL(base + '/' + detail);
    const active = await response('start', () => action('start'));
    assert.equal(active.state, 'running');
    assert.deepEqual(active.results, []);
    const first = await response('next', () => action('next'));
    assert.deepEqual(first.results.map(r => r.role), ['dns']);
    const dns = first.results[0];
    await el('#orc-result').getByText(dns.summary, {exact: true}).waitFor();
    const refs = dns.findings.flatMap(f => f.refs);
    assert.ok(refs.length);
    assert.deepEqual(await el('#orc-result .orc-refs code').allTextContents(), refs);

    const note = '已核对解析记录，等待交接';
    await action('pause');
    await el('#orc-pause [name="note"]').fill(note);
    const paused = await response('pause', () => submit('pause'));
    assert.equal(paused.state, 'paused');
    const reopened = await response('', () => page.reload());
    assert.deepEqual(reopened.runs, [paused]);
    await el('.orc-history').getByText(note, {exact: true}).waitFor();
    assert.equal(await el('[data-action="orc-next"]').count(), 0);
    const resumed = await response('resume', () => action('resume'));
    assert.equal(resumed.state, 'running');
    assert.deepEqual(resumed.results, first.results);
    await action('continuous');
    assert.deepEqual(writes.map(w => w.action), ['create', 'start', 'next', 'pause', 'resume']);
    await submit('continuous');
    await el('.orc-summary').getByText('已完成', {exact: true}).waitFor();
    const board = await back();
    const [done] = board.runs;
    assert.equal(done.id, draft.id);
    assert.deepEqual([board.metrics.total, board.metrics.completed, done.state], [1, 1, 'completed']);
    assert.deepEqual(done.results.map(r => r.role), roles);
    assert.deepEqual(writes.map(w => w.action), ['create', 'start', 'next', 'pause', 'resume', 'next', 'next', 'next', 'next']);
    writes.slice(1).forEach(({body}, i) => {
      assert.deepEqual([body.scope, body.id, body.rev, body.confirm], [initial.scope, draft.id, draft.rev + i, true]);
    });

    await el('[data-action="orc-metric"][data-key="completed"]').click();
    await el('#orc-rows .orc-name[href="' + detail + '"]').click();
    await el('.orc-history [data-action="orc-step"][data-index="0"]').click();
    await el('#orc-result').getByText(dns.summary, {exact: true}).waitFor();
    await el('.orc-steps [data-action="orc-step"][data-index="4"]').click();
    const review = done.results.at(-1);
    await el('#orc-result').getByText(review.summary, {exact: true}).waitFor();
    assert.ok(review.findings.some(f => f.status === 'conflicted'));
    assert.deepEqual(await el('#orc-result .orc-refs code').allTextContents(), review.findings.flatMap(f => f.refs));
    if (process.env.TL_SHOTS) {
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await el('#toast').waitFor({state: 'hidden'});
      await page.evaluate(async () => { await document.fonts.ready; window.scrollTo(0, 0) });
      await page.screenshot({path: path.join(process.env.TL_SHOTS, 'orchestration.png'), animations: 'disabled'});
    }

    const [download, exported] = await Promise.all([page.waitForEvent('download'),
      response('export', () => action('export'))]);
    const report = await fs.readFile(await download.path(), 'utf8');
    assert.equal(report, exported.markdown);
    assert.ok(report.trim() && labels.every(label => report.includes(label)));
    for (const value of [name, note, draft.id, source.id, source.basis, '192.0.2.10', 'demo.example.com']) {
      assert.ok(!report.includes(value));
    }
    await el('[data-action="live-mode"]').click();
    await page.waitForURL(base + '/#home');
    const local = await response('', () => page.goto(base + '/#orchestration'));
    assert.deepEqual([local.scope, local.sources, local.runs], ['local://offline', [], []]);
    await el('#orc-rows .orc-empty').waitFor();
    assert.equal(await el('[data-action="orc-new"]').count(), 0);
    assert.ok(!(await el('#orc-board').innerText()).includes(name));
    assert.deepEqual(errors, []);
    console.log('Orchestration ordering, pause/resume, continuous review, replay, download and scope switch OK');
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
