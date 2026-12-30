// Real offline Application, disposable browser profile, no platform credentials.
const {chromium} = require('playwright-core');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');

const entries = [
  ['integrations', '集成中心'],
  ['changes', '变更观察'],
  ['assets', '资产治理'],
  ['access', '身份风险与权限治理'],
  ['cloud', '云与容器治理'],
  ['runbooks', '运营知识库', '知识条目库'],
  ['correlations', '跨平台关联'],
  ['orchestration', 'Agent 编排'],
  ['readiness', '运行诊断']
];
const env = {PATH: process.env.PATH, TMPDIR: process.env.TMPDIR, PYTHONUTF8: '1'};
const app = spawn('python3', ['-Bu', '-c', `
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, \\
        patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS lookup')) as dns, \\
        patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call')) as outbound:
    server.app = Application(Storage(root))
    post = server.app.post
    post('/api/sources/offline', dict(offline=True))
    post('/api/mode', dict(mode='demo'))
    for endpoint in ('/api/vulns/demo', '/api/cloud/demo'):
        post(endpoint, dict(scope=DEMO_SOURCE, confirm=True))
    post('/api/mode', dict(mode='live'))
    Thread(target=server.serve_forever, daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
    dns.assert_not_called()
    outbound.assert_not_called()
`], {cwd: path.resolve(__dirname, '..'), env, stdio: ['pipe', 'pipe', 'inherit']});

(async () => {
  let browser, page;
  const stopped = once(app, 'exit');
  try {
    const port = Number(await Promise.race([
      once(app.stdout, 'data').then(([chunk]) => chunk.toString().trim()),
      stopped.then(() => { throw Error('Disposable server failed to start') })
    ]));
    assert.ok(Number.isInteger(port) && port > 0);
    const base = 'http://127.0.0.1:' + port;
    browser = await chromium.launch({channel: 'chrome', headless: true, env,
      args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context = await browser.newContext({viewport: {width: 1280, height: 720}, timezoneId: 'UTC',
      serviceWorkers: 'block', acceptDownloads: true});
    const errors = [], posts = [];
    await context.route('**/*', route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== base) {
        errors.push('Unexpected external request');
        return route.abort();
      }
      if (request.method() === 'POST') posts.push([url.pathname, request.postDataJSON()]);
      return route.continue();
    });
    page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', error => errors.push(error.message));
    page.on('response', res => {
      if (res.status() >= 400) errors.push([res.status(), new URL(res.url()).pathname]);
    });
    const el = selector => page.locator(selector);
    const go = key => page.goto(base + '/#' + key);
    const press = key => page.keyboard.press(key);
    const click = selector => el(selector).click();
    async function response(endpoint, trigger) {
      const [res] = await Promise.all([page.waitForResponse(base + '/api/' + endpoint), trigger()]);
      assert.ok(res.ok(), endpoint + ' ' + res.status());
      return res.json();
    }

    async function checkPage(key, label, title = label) {
      await page.waitForURL(base + '/#' + key);
      await el('#main').getByRole('heading', {level: 1, name: title, exact: true}).waitFor();
      assert.equal(await el('#main .callout.error, dialog[open]').count(), 0);
      const active = el('#primary [aria-current=page]');
      await active.waitFor();
      assert.equal(await active.getAttribute('href'), '#' + key);
      assert.equal((await active.innerText()).trim(), label);
      const geometry = await active.evaluate(async link => {
        await document.fonts.ready;
        await new Promise(requestAnimationFrame);
        const nav = document.querySelector('#primary'), main = document.querySelector('#main');
        const box = nav.getBoundingClientRect(), item = link.getBoundingClientRect();
        const rail = document.querySelector('.tl-rail').getBoundingClientRect();
        const body = main.getBoundingClientRect();
        return {
          overflow: [document.documentElement, main, nav].map(node => node.scrollWidth - node.clientWidth),
          visible: item.top >= box.top - 1 && item.bottom <= box.bottom + 1 &&
            item.left >= box.left - 1 && item.right <= box.right + 1,
          separate: rail.width > 0 && body.left >= rail.right && body.right <= innerWidth
        };
      });
      assert.deepEqual(geometry, {overflow: [0, 0, 0], visible: true, separate: true}, key + ' ' + JSON.stringify(geometry));
    }

    async function checkReadiness(board) {
      assert.equal(board.can_export, true);
      assert.ok(board.items.length > 0);
      const counts = {total: board.items.length, ok: 0, attention: 0, unknown: 0};
      const text = await el('#main').innerText();
      for (const item of board.items) {
        assert.ok(['ok', 'attention', 'unknown'].includes(item.state));
        counts[item.state]++;
        assert.ok(text.includes(item.title), item.title);
        assert.ok(text.includes(item.detail), item.id);
      }
      assert.deepEqual(board.metrics, counts);
      const states = Object.fromEntries(board.items.map(item => [item.id, item.state]));
      assert.equal(states.schema, 'ok');
      assert.equal(states.evidence, board.demo ? 'attention' : 'unknown');
      assert.equal(states.volume, board.demo ? 'ok' : 'unknown');
      // Attention rows may move to the top independently of the API's order.
      const rows = await el('#rdy-details tbody tr').evaluateAll(items => items.map(row => [
        row.querySelector('th').innerText, [row.querySelector('[data-state]').dataset.state,
          row.cells[2].innerText, row.cells[3].innerText, row.querySelector('a').hash]
      ]));
      assert.equal(rows.length, board.items.length);
      assert.deepEqual(new Map(rows), new Map(board.items.map(item =>
        [item.title, [item.state, item.detail, item.hint, '#' + item.route]])));
      for (const [key, count] of Object.entries(counts)) {
        assert.equal(await el('#rdy-filter [data-state=' + key + '] strong').innerText(), String(count));
      }
      assert.doesNotMatch(text, /192\.0\.2\.|财务报表服务|周宁|CVE-2099|vendor\.example\.org/);
    }

    // Check the system page entry, keyboard access and persistent navigation.
    await go('system');
    await el('#main a[href="#readiness"]').first().focus();
    const offline = await response('readiness', () => press('Enter'));
    await checkPage('readiness', '运行诊断');
    await checkReadiness(offline);
    assert.equal(offline.scope, 'local://offline');
    assert.ok(!offline.demo && offline.metrics.unknown > 0);
    await click('#tl-pin');
    await el('#tl-group-favorites a[href="#readiness"]').waitFor();
    await page.reload();
    await el('#tl-pin[aria-pressed=true]').waitFor();
    await el('#tl-group-recent a[href="#readiness"]').waitFor({state: 'attached'});
    await click('#tl-pin');
    await click('#tl-collapse');
    await el('#tl-collapse[aria-expanded=false]').waitFor();
    await click('#tl-collapse');
    await el('#tl-collapse[aria-expanded=true]').waitFor();
    await el('#quick-find').focus();
    await press('Enter');
    await el('#tl-query:focus').waitFor();
    await press('Escape');
    await el('#quick-find:focus').waitFor();
    await go('settings');
    await click('[data-action=demo-mode]');
    await page.waitForURL(base + '/#home');
    await el('[data-action=live-mode]').waitFor();

    // Enter a nested group, return to its heading, then open the adjacent legacy route.
    await el('#primary [data-group=monitor]').focus();
    await press('ArrowRight');
    await el('#primary [data-branch=repair]').focus();
    await press('ArrowRight');
    await press('ArrowRight');
    await el('#tl-branch-repair a:focus').waitFor();
    await press('ArrowLeft');
    await el('[data-branch=repair]:focus').waitFor();
    await el('#primary [data-nav=integrations]').focus();
    await press('ArrowDown');
    await el('#primary [data-nav=changes]:focus').waitFor();
    await response('changes', () => press('Enter'));
    await checkPage('changes', '变更观察');

    let demo;
    for (const [width, height] of [[1280, 720], [1440, 900], [1920, 1080]]) {
      await page.setViewportSize({width, height});
      const backgrounds = new Set();
      for (const theme of ['dark', 'light']) {
        if (await el('html').getAttribute('data-theme') !== theme) await click('#tl-theme');
        await el('html[data-theme=' + theme + ']').waitFor();
        for (const [key, label, title] of entries) {
          const board = await response(key, () => go(key));
          await checkPage(key, label, title);
          assert.ok(board.demo && board.scope.startsWith('demo:'), key);
          if (['assets', 'access', 'cloud', 'correlations'].includes(key)) assert.ok(board.items.length, key);
          if (key === 'readiness') {
            demo = board;
            await checkReadiness(board);
            backgrounds.add(await el('#rdy-details').evaluate(panel => getComputedStyle(panel).backgroundColor));
            assert.notDeepEqual(board.items, offline.items);
            if (process.env.TL_SHOTS && width === 1440 && theme === 'dark') {
              await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
              await page.evaluate(() => window.scrollTo(0, 0));
              const shot = path.join(process.env.TL_SHOTS, 'readiness.png');
              await page.screenshot({path: shot, animations: 'disabled'});
              console.log('Screenshot saved to', shot);
            }
          }
        }
        console.log(width + ' × ' + height, theme, entries.length + ' desktop routes OK');
      }
      assert.equal(backgrounds.size, 2, 'Readiness panel did not switch colors');
    }

    // A report must include all checks even when the user filters the on-screen table.
    await el('#rdy-filter input[value=total]').focus();
    await press('ArrowRight');
    await el('#rdy-filter input[value=attention]:checked').waitFor();
    assert.equal(await el('#rdy-details tbody tr').count(), demo.metrics.attention);
    assert.equal(await el('#rdy-details tbody [data-state=attention]').count(), demo.metrics.attention);
    const [file, result] = await Promise.all([page.waitForEvent('download'),
      response('readiness/export', () => click('[data-action=rdy-export]'))]);
    const report = await fs.readFile(await file.path(), 'utf8');
    assert.equal(report.trim(), result.markdown.trim());
    assert.ok(report.trim() && !report.includes(demo.scope));
    for (const item of demo.items) assert.ok(report.includes(item.detail), item.id);
    assert.doesNotMatch(report, /192\.0\.2\.|财务报表服务|周宁|CVE-2099|vendor\.example\.org/);

    await go('system');
    await el('#main a[href="#readiness"]').first().waitFor();
    await press('Control+k');
    await el('#tl-query:focus').fill('运行诊断');
    await el('#tl-results [href="#readiness"][aria-selected=true]').waitFor();
    await response('readiness', () => press('Enter'));
    await checkPage('readiness', '运行诊断');
    const fresh = await response('readiness', () => click('[data-action=rdy-refresh]'));
    await checkPage('readiness', '运行诊断');
    await checkReadiness(fresh);

    // Delay a genuine demo response until a new, offline dashboard has rendered.
    await go('system');
    await el('#main a[href="#readiness"]').first().waitFor();
    let hold;
    const pending = new Promise(resolve => { hold = resolve });
    const endpoint = base + '/api/readiness';
    await page.route(endpoint, hold, {times: 1});
    await Promise.all([page.waitForRequest(endpoint), go('readiness')]);
    const route = await pending;
    const late = await route.fetch({maxRedirects: 0});
    assert.equal((await late.json()).demo, true);
    await click('[data-action=live-mode]');
    await page.waitForURL(base + '/#home');
    await el('.tl-demos').first().waitFor({state:'attached'});
    const help=el('.wb-help:not([open]) > summary');
    if(await help.count())await help.click();
    await el('[data-action=ic-demo]').first().waitFor();
    const restored = await response('readiness', () => go('readiness'));
    await checkPage('readiness', '运行诊断');
    await response('readiness', () => route.fulfill({response: late}));
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await checkReadiness(restored);
    assert.equal(restored.scope, offline.scope);
    assert.deepEqual(restored.items, offline.items);
    assert.deepEqual(posts, [['/api/mode', {mode: 'demo'}],
      ['/api/readiness/export', {scope: demo.scope}], ['/api/mode', {mode: 'live'}]]);
    assert.deepEqual(errors, []);
    console.log('System entry, keyboard, favorites, recent routes, redacted export and offline isolation OK');
  } catch (error) {
    console.error(page?.url(), error);
    process.exitCode = 1;
  } finally {
    app.stdin.end();
    await browser?.close();
    const [status] = await stopped;
    if (status !== 0) process.exitCode = 1;
  }
})();
