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
      stopped.then(() => { throw Error('Temporary server failed to start') })
    ]));
    assert.ok(Number.isInteger(port) && port > 0);
    const base = 'http://127.0.0.1:' + port;
    browser = await chromium.launch({channel: 'chrome', headless: true, env: {PATH: process.env.PATH},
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
    const action = name => click('[data-action="kbv-' + name + '"]');
    const submit = name => response('runbooks/' + name, () => click('#kbv-' + name + ' button[type=submit]'));
    const review = async (name, note, state) => {
      await action(name);
      const form = el('#kbv-' + name);
      await form.locator('[name=note]').fill(note);
      assert.equal(await form.locator('[name=confirm]').isChecked(), false);
      await form.locator('[name=confirm]').check();
      const card = await submit(name);
      assert.equal(card.state, state);
      await el('.kbv-log').getByText(note, {exact: true}).waitFor();
      return card;
    };
    const back = () => response('runbooks', () => click('#kbv-board a[href="#runbooks"]'));
    const search = async query => {
      await el('#kbv-search [name=q]').fill(query);
      const result = await submit('search');
      await el('#kbv-states [data-action=kbv-reset]').waitFor();
      return result.items;
    };

    await page.goto(base + '/#settings');
    await click('[data-action="demo-mode"]');
    await page.waitForURL(base + '/#home');
    await click('[data-group="alert"]');
    await click('[data-branch="knowledge"]');
    const initial = await response('runbooks', () => click('[data-nav="runbooks"]'));
    assert.ok(initial.demo && initial.can_manage && initial.can_export);
    assert.deepEqual(initial.items, []);
    await page.waitForURL(base + '/#runbooks');

    // Filling the example must not persist a draft or submit it for review.
    const writes = [];
    const recordWrite = req => {
      if (req.method() === 'POST' && req.url().startsWith(base + '/api/runbooks/')) writes.push(req.url());
    };
    page.on('request', recordWrite);
    await action('create');
    await action('demo');
    const title = await el('#kbv-create [name=title]').inputValue();
    assert.ok(title.trim());
    assert.deepEqual(writes, []);
    const draft = await submit('create');
    assert.deepEqual([draft.owner, draft.state, draft.title], [initial.actor, 'draft', title]);
    assert.ok(draft.steps.length && draft.references.length);
    const detail = '#runbooks/detail/' + draft.id;
    const link = '#kbv-rows .kbv-title[href="' + detail + '"]';
    await page.waitForURL(base + '/' + detail);
    await el('article.kbv-card').getByText(draft.references[0], {exact: true}).waitFor();
    page.off('request', recordWrite);
    assert.deepEqual(writes, [base + '/api/runbooks/create']);
    assert.equal(await el('[data-action=kbv-export]').count(), 0);
    await review('submit', '核对交接记录的适用范围', 'pending');
    const first = await review('approve', '确认演练记录可供本人参考', 'published');
    assert.equal(first.version, 1);

    // Verify the previous publication is traceable but unavailable while editing.
    const updated = '轮班交接差异复核';
    await action('revise');
    assert.equal(await el('#kbv-revise [name=title]').inputValue(), title);
    await el('#kbv-revise [name=title]').fill(updated);
    await el('#kbv-revise [name=references]').fill('OPS-260，CASE-026');
    await el('#kbv-revise [name=note]').fill('补充适用的交接单编号');
    const revised = await submit('revise');
    assert.equal(revised.state, 'draft');
    assert.deepEqual(revised.references, ['OPS-260', 'CASE-026']);
    assert.equal(revised.versions[0].title, title);
    await click('.kbv-versions summary');
    await el('.kbv-versions').getByText(draft.references[0], {exact: true}).waitFor();
    assert.equal(await el('[data-action=kbv-export]').count(), 0);
    const editing = await back();
    assert.equal(editing.metrics.draft, 1);
    assert.deepEqual(await search(''), []);
    await el('#kbv-rows .kbv-empty').waitFor();
    await click('#kbv-states [data-action=kbv-reset]');
    await click(link);
    await review('submit', '提交修订后的交接依据', 'pending');
    const published = await review('approve', '已核对班次和来源编号', 'published');
    assert.deepEqual([published.id, published.version], [draft.id, 2]);
    const saved = await back();
    assert.deepEqual(saved.items, [published]);
    assert.equal(saved.metrics.published, 1);
    await el('#kbv-category').selectOption(published.category);
    const hits = await search('交接差异');
    assert.equal(hits.length, 1);
    assert.deepEqual([hits[0].id, hits[0].version], [draft.id, published.version]);
    assert.ok(hits[0].matched.length && hits[0].score > 0);
    const match = await el('#kbv-rows .kbv-match').innerText();
    assert.ok(match.includes(hits[0].matched[0]) && match.includes(String(hits[0].score)));
    await click(link);
    await page.waitForURL(base + '/' + detail);
    await el('article.kbv-card').getByText(updated, {exact: true}).waitFor();
    if (process.env.TL_SHOTS) {
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await el('#toast').waitFor({state: 'hidden'});
      await page.evaluate(async () => { await document.fonts.ready; window.scrollTo(0, 0) });
      await page.screenshot({path: path.join(process.env.TL_SHOTS, 'runbooks.png'), animations: 'disabled'});
    }
    const [download, exported] = await Promise.all([page.waitForEvent('download'),
      response('runbooks/export', () => action('export'))]);
    const report = await fs.readFile(await download.path(), 'utf8');
    assert.equal(report, exported.markdown);
    for (const value of [updated, ...published.references, 'v2']) assert.ok(report.includes(value));
    assert.ok(!report.includes(title) && !report.includes(draft.references[0]));

    await review('retire', '合成记录已停止使用', 'retired');
    assert.equal((await back()).metrics.retired, 1);
    assert.deepEqual(await search('交接差异'), []);
    await el('#kbv-rows .kbv-empty').waitFor();
    await click('#kbv-board a[href="#memory"]');
    await page.waitForURL(base + '/#memory');
    const history = await response('memory/history', () => click('.mem-tabs a[href="#memory/history"]'));
    assert.equal(history.total, 0);
    await el('#mem-search').waitFor();

    await click('[data-action="live-mode"]');
    await page.waitForURL(base + '/#home');
    const local = await response('runbooks', () => page.goto(base + '/#runbooks'));
    assert.equal(local.scope, 'local://offline');
    assert.deepEqual(local.items, []);
    await el('#kbv-rows .kbv-empty').waitFor();
    assert.ok(!(await el('#kbv-board').innerText()).includes(updated));
    assert.deepEqual(errors, []);
    console.log('Manual example, self-review, revision history, search, download, retirement and isolation OK');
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
