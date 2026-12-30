// Chrome + playwright-core. Always use a new local Application and synthetic records.
const {chromium} = require('playwright-core');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');

const env = {PATH: process.env.PATH, TMPDIR: process.env.TMPDIR, PYTHONUTF8: '1'};
const app = spawn('python3', ['-Bsu', '-c', `
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, \\
        patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS lookup')) as dns, \\
        patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call')) as outbound:
    server.app = Application(Storage(root))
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
      stopped.then(() => { throw Error('Temporary server failed to start') })
    ]));
    assert.ok(Number.isInteger(port) && port > 0);
    const base = 'http://127.0.0.1:' + port;
    browser = await chromium.launch({channel: 'chrome', headless: true, env,
      args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context = await browser.newContext({viewport: {width: 1440, height: 900}, deviceScaleFactor: 1,
      timezoneId: 'UTC', locale: 'zh-CN', serviceWorkers: 'block', acceptDownloads: false});
    const errors = [];
    const demoPosts = new Set(['/api/incidents/collect', '/api/vulns/demo', '/api/cloud/demo',
      '/api/assets/review', '/api/runbooks/create', '/api/desk/example', '/api/playbooks/debug', '/api/playbooks/run']);
    let modeChange;
    function allowed(request, url) {
      if (url.origin !== base) return false;
      if (request.method() === 'GET') return true;
      if (request.method() !== 'POST') return false;
      const body = request.postDataJSON();
      if (url.pathname === '/api/mode') return modeChange && body.mode === modeChange;
      if (!body.scope?.startsWith('demo:')) return false;
      if (url.pathname === '/api/incidents/detail') return new URL(page.url()).hash.startsWith('#incidents');
      return modeChange === 'demo' && demoPosts.has(url.pathname);
    }
    await context.route('**/*', route => {
      const request = route.request(), url = new URL(request.url());
      if (allowed(request, url)) return route.continue();
      errors.push('Blocked unexpected request: ' + request.method() + ' ' + url.pathname);
      return route.abort();
    });
    page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', e => errors.push(e.message));
    page.on('response', res => {
      if (res.status() >= 400) errors.push([res.status(), new URL(res.url()).pathname]);
    });
    const el = selector => page.locator(selector);
    const click = selector => el(selector).click();
    const go = key => page.goto(base + '/#' + key);
    const press = key => page.keyboard.press(key);
    const homeLink = '#primary [data-nav=home]';
    const hubLink = '#main a[href="#hub"]';
    const metric = (board, key) => board.sections.find(s => s.route === key);
    async function response(endpoint, trigger) {
      const [res] = await Promise.all([page.waitForResponse(base + '/api/' + endpoint, {timeout: 30000}), trigger()]);
      assert.ok(res.ok(), endpoint + ' ' + res.status());
      return res.json();
    }

    async function layout(key) {
      await page.waitForURL(base + '/#' + key);
      await el('#main h1').first().waitFor();
      await el('#primary [aria-current=page][href="#' + key + '"]').waitFor();
      assert.equal(await el('#main .callout.error, dialog[open]').count(), 0);
      const geometry = await page.evaluate(async () => {
        await document.fonts.ready;
        await new Promise(requestAnimationFrame);
        const nav = document.querySelector('#primary'), main = document.querySelector('#main');
        const rail = document.querySelector('.tl-rail').getBoundingClientRect();
        const box = nav.getBoundingClientRect(), body = main.getBoundingClientRect();
        const active = nav.querySelector('[aria-current=page]').getBoundingClientRect();
        return {
          overflow: [document.documentElement, main, nav].map(node => node.scrollWidth - node.clientWidth),
          separate: rail.width > 0 && body.left >= rail.right && body.right <= innerWidth,
          visible: active.top >= box.top - 1 && active.bottom <= box.bottom + 1
        };
      });
      assert.deepEqual(geometry, {overflow: [0, 0, 0], separate: true, visible: true}, key + ' ' + JSON.stringify(geometry));
    }

    async function shot(key) {
      if (!process.env.TL_SHOTS) return;
      await page.mouse.move(0, 0);
      await page.evaluate(async () => {
        document.activeElement.blur();
        window.scrollTo(0, 0);
        document.querySelector('#primary').scrollTop = 0;
        await document.fonts.ready;
        await new Promise(requestAnimationFrame);
      });
      for (const selector of ['#toast', '#tl-nav-tip', 'dialog[open]', '#main .loading']) {
        await el(selector).first().waitFor({state: 'hidden'});
      }
      assert.match(await el('#connection-badge').innerText(), /合成/);
      const png = await page.screenshot({animations: 'disabled', caret: 'hide'});
      assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [1440, 900]);
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await fs.writeFile(path.join(process.env.TL_SHOTS, key + '.png'), png);
    }

    async function hub(trigger, sample) {
      const demo = Boolean(sample);
      const board = await response('hub', trigger);
      assert.equal(board.team, false);
      assert.equal(board.actor, 'local');
      assert.equal(board.demo, demo);
      if (demo) assert.match(board.scope, /^demo:/);
      else assert.equal(board.scope, 'local://offline');
      assert.ok(Number.isSafeInteger(board.now) && board.now > 0);
      await layout('hub');
      assert.match(await el('#main h1').innerText(), /运营概览/);
      const text = await el('#main').innerText();
      assert.doesNotMatch(text + JSON.stringify(board), /192\.0\.2\.|CVE-2099-|财务报表服务|周宁|仅演练复核|CASE-042|vendor\.example\.org|[0-9a-f]{32}/);
      assert.ok(board.sections.length > 0);
      assert.equal(new Set(board.sections.map(s => s.id)).size, board.sections.length);
      const metrics = await el('.hub-metric').evaluateAll(rows => rows.map(row => [
        row.querySelector('strong').textContent, row.querySelector('[data-state]').dataset.state,
        row.querySelector('.hub-value').textContent.trim(), row.getAttribute('href')
      ]));
      const href = item => '#' + item.route.replace(/^#/, '');
      const byTitle = (a, b) => a[0].localeCompare(b[0]);
      const expected = board.sections.map(s => {
        assert.ok(['investigate', 'govern', 'operate'].includes(s.group), s.id);
        assert.ok(['attention', 'normal', 'unknown'].includes(s.state), s.id);
        assert.ok(s.value === null ? s.state === 'unknown' : Number.isSafeInteger(s.value) && s.value >= 0, s.id);
        assert.match(href(s), /^#[a-z][a-z0-9/-]*$/);
        return [s.title, s.state, s.value === null ? '—' : s.value + s.unit, href(s)];
      });
      assert.deepEqual(metrics.sort(byTitle), expected.sort(byTitle));
      assert.deepEqual(await el('.hub-gaps li').allTextContents(), board.gaps);
      const totals = await el('.hub-chart dl [data-state]').evaluateAll(rows =>
        Object.fromEntries(rows.map(row => [row.dataset.state, Number(row.querySelector('dd').textContent)])));
      for (const state of ['attention', 'normal', 'unknown']) {
        assert.equal(totals[state], board.sections.filter(s => s.state === state).length);
      }
      const actions = await el('.hub-action').evaluateAll(rows => rows.map(row => [
        row.querySelector('strong').textContent, row.querySelector('.hub-copy small').textContent,
        row.querySelector('.hub-value').textContent, row.getAttribute('href')
      ]));
      const priority = ['high', 'medium', 'normal'];
      const ranked = [...board.actions].sort((a, b) => priority.indexOf(a.priority) - priority.indexOf(b.priority));
      assert.deepEqual(actions, ranked.map(a => {
        assert.ok(priority.includes(a.priority) && Number.isSafeInteger(a.count) && a.count > 0);
        assert.match(href(a), /^#[a-z][a-z0-9/-]*$/);
        return [a.title, a.reason, String(a.count), href(a)];
      }));
      if (demo) {
        assert.equal(metric(board, 'vulns').value, sample.vulns);
        assert.equal(metric(board, 'cloud').value, sample.cloud);
        assert.ok(metric(board, 'incidents').value > 0);
        for (const key of ['assets', 'runbooks']) {
          const item = metric(board, key);
          assert.deepEqual([item.value, item.state], [0, 'normal']);
        }
        assert.deepEqual(ranked.map(a => a.route), ['incidents', 'vulns', 'cloud']);
        for (const action of ranked) assert.equal(action.count, metric(board, action.route).value);
      } else {
        assert.ok(board.sections.every(s => s.value === null && s.state === 'unknown'));
        assert.deepEqual(actions, []);
      }
      return board;
    }

    // The first visit must exercise an unconfigured installation before any demo writes.
    const fresh = await response('workspace', () => go('home'));
    assert.equal(fresh.scope, 'local://offline');
    assert.deepEqual([fresh.active, fresh.cases, fresh.runs], [0, [], []]);
    await layout('home');
    await el(hubLink).focus();
    const empty = await hub(() => press('Enter'));
    const bookmarked = await hub(() => page.reload());
    assert.deepEqual(bookmarked.sections, empty.sections);
    await go('overview');
    await layout('overview');
    assert.equal(await el('#main h1').innerText(), '告警总览');
    await el(homeLink).focus();
    await press('ArrowDown');
    await el('#primary [data-nav=hub]:focus').waitFor();
    const reopened = await hub(() => press('Enter'));
    assert.deepEqual(reopened.sections, empty.sections);
    await click('#main a[href="#home"]');
    await layout('home');

    // Use the product's own demo controls, including a pending human review for the workbench.
    modeChange = 'demo';
    page.once('dialog', dialog => {
      if (dialog.type() === 'confirm' && dialog.message().includes('合成')) return dialog.accept();
      return dialog.dismiss();
    });
    const collected = await response('incidents/collect', () => click('.tl-demos [data-action=ic-demo]'));
    assert.equal(collected.results.length, 4);
    assert.ok(collected.results.every(row => row.case && !row.error));
    await el('#ic-detail').waitFor();
    await go('vulns');
    await click('.vl-head [data-action=vl-demo]');
    const findings = await response('vulns/demo', () => click('#vl-demo button[type=submit]'));
    assert.equal(findings.created, 6);
    await el('input[data-vl-row]').first().waitFor();
    await go('assets');
    await el('#agv-rows a.agv-title').first().click();
    await el('#agv-review [name=note]').fill('仅演练复核，已核对合成报告');
    const review = await response('assets/review', () => click('#agv-review button[type=submit]'));
    assert.equal(review.review_state, 'reviewed');
    await el('.agv-log').getByText(/仅演练复核/).waitFor();
    await go('runbooks');
    await click('[data-action=kbv-create]');
    await click('[data-action=kbv-demo]');
    const draft = await response('runbooks/create', () => click('#kbv-create button[type=submit]'));
    assert.equal(draft.state, 'draft');
    await el('article.kbv-card').waitFor();
    await go('cloud');
    await click('[data-action=cgv-demo]');
    const cloud = await response('cloud/demo', () => click('#cgv-demo button[type=submit]'));
    assert.equal(cloud.created, 5);
    await el('#cgv-rows tbody tr').first().waitFor();
    await click(homeLink);
    await layout('home');
    // The initial workspace read can finish before the asynchronous human
    // step is created. Wait for this run in the workbench's own refresh stream.
    const runId = page.waitForResponse(base + '/api/playbooks/debug').then(async res => {
      assert.ok(res.ok());
      return (await res.json()).id;
    });
    const ready = page.waitForResponse(async res => {
      if (res.url() !== base + '/api/workspace' || !res.ok()) return false;
      const data = await res.json();
      if (!(data.active > 0)) return false;
      const id = await runId;
      return data.desk.jobs.some(job => job.run === id);
    }, {timeout: 20000});
    await click('.tl-demos [data-action=tl-demo]');
    const workspace = await (await ready).json();
    assert.ok(workspace.active > 0 && workspace.cases.length >= 4);
    await el('#tl-detail .tl-insight').waitFor();
    modeChange = undefined;

    const sample = {vulns: findings.created, cloud: cloud.created};
    for (const [width, height] of [[1280, 720], [1440, 900], [1920, 1080]]) {
      await page.setViewportSize({width, height});
      const colors = new Set();
      for (const theme of ['dark', 'light']) {
        if (await el('html').getAttribute('data-theme') !== theme) await click('#tl-theme');
        await el('html[data-theme=' + theme + ']').waitFor();
        const capture = width === 1440 && theme === 'dark';
        await layout('home');
        await el('#tl-list .tl-job').first().waitFor();
        await el('#tl-detail .tl-insight').waitFor();
        if (capture) await shot('home');
        await el(hubLink).focus();
        const board = await hub(() => press('Enter'), sample);
        assert.equal(board.scope, workspace.scope);
        colors.add(await el('#hub-actions').evaluate(panel => getComputedStyle(panel).backgroundColor));
        if (capture) await shot('hub');

        await el('#hub-filter [value=all]').focus();
        await press('ArrowRight');
        await el('#hub-filter [value=attention]:checked').waitFor();
        const attention = board.sections.filter(s => s.state === 'attention');
        assert.ok(attention.length > 0);
        assert.equal(await el('.hub-metric:visible').count(), attention.length);
        assert.equal(await el('.hub-metric:visible [data-state=attention]').count(), attention.length);
        await press('ArrowLeft');
        await el('#hub-filter [value=all]:checked').waitFor();

        const key = theme === 'dark' ? 'incidents' : 'vulns';
        const selector = key === 'incidents' ? '.hub-action' : '.hub-metric';
        const drill = el(selector + '[href="#' + key + '"]');
        await drill.focus();
        const detail = await response(key, () => press('Enter'));
        assert.equal(detail.scope, workspace.scope);
        await layout(key);
        if (key === 'incidents') {
          await el('#ic-detail').waitFor();
          assert.equal(detail.stats.snapshots, collected.results.length);
          assert.equal(metric(board, key).value, detail.stats.urgent);
          assert.equal(await el('.ic-ticket').count(), detail.total);
        } else {
          assert.equal(detail.items.length, findings.created);
          const open = detail.items.filter(row => ['pending', 'open', 'reviewing'].includes(row.status));
          assert.equal(metric(board, key).value, open.length);
          assert.equal(await el('input[data-vl-row]').count(), findings.created);
        }
        const back = await hub(() => page.goBack(), sample);
        assert.deepEqual(back.sections, board.sections);
        assert.deepEqual(back.actions, board.actions);
        await click('#main a[href="#home"]');
        await layout('home');
        console.log(width + ' × ' + height, theme, 'home → hub → ' + key + ' → hub → home OK');
      }
      assert.equal(colors.size, 2, 'Hub panel colors did not change with the theme');
    }

    // Hold a real demo GET until after exiting the exercise and rendering the empty hub again.
    const endpoint = base + '/api/hub';
    let hold;
    const pending = new Promise(resolve => { hold = resolve });
    await page.route(endpoint, hold, {times: 1});
    await Promise.all([page.waitForRequest(endpoint), click(hubLink)]);
    const route = await pending;
    assert.equal(route.request().method(), 'GET');
    const delayed = await route.fetch({maxRedirects: 0});
    assert.equal((await delayed.json()).demo, true);
    modeChange = 'live';
    await response('mode', () => click('[data-action=live-mode]'));
    modeChange = undefined;
    await layout('home');
    const restored = await hub(() => click(hubLink));
    assert.deepEqual(restored.sections, empty.sections);
    assert.deepEqual(restored.actions, empty.actions);
    const before = await el('#hub-board').innerText();
    await response('hub', () => route.fulfill({response: delayed}));
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await el('#hub-board').innerText(), before);
    assert.deepEqual(errors, []);
    console.log('Fresh install, synthetic workload, keyboard, drill-down and source isolation OK');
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
