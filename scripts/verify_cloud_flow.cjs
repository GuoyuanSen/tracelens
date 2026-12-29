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
    const submit = action => response('cloud/' + action, () => click('#cgv-' + action + ' button[type=submit]'));
    const refreshAfter = action => response('cloud', () => submit(action));
    const detailLink = id => '#cgv-rows .cgv-title[href="#cloud/detail/' + id + '"]';
    const rows = el('#cgv-rows tbody tr');

    await page.goto(base + '/#settings');
    await click('[data-group="monitor"]');
    const initial = await response('cloud', () => click('[data-nav="cloud"]'));
    await page.waitForURL(base + '/#cloud');
    assert.equal(initial.scope, 'local://offline');
    assert.ok(!initial.demo && initial.can_manage && initial.can_export);
    assert.deepEqual(initial.items, []);
    const observed = initial.now - 3600;
    const ledger = [
      'kind,provider,account,region,cluster,namespace,resource_id,name,owner,public,encrypted,privileged,policy,observed',
      'cloud,示例云,lab-east,华东一区,,,bucket-01,演练 · 共享存储,数据组,true,false,false,fail,' + observed,
      'cloud,示例云,lab-east,华东一区,,,db-02,演练 · 订单数据库,交易组,false,true,false,pass,' + observed,
      'container,示例云,lab-east,华东一区,lab-cluster,reports,job-03,演练 · 报表任务,应用组,false,true,true,fail,' + observed,
      'container,示例云,lab-east,华东一区,lab-cluster,orders,api-04,演练 · 订单接口,交易组,false,true,false,pass,' + observed,
      'cloud,示例云,lab-west,西南一区,,,archive-05,演练 · 历史归档,,,,,unknown,' + observed
    ].join('\n');
    await click('[data-action="cgv-import"]');
    await el('#cgv-preview [name=file]').setInputFiles({name: 'fixture.csv', mimeType: 'text/csv', buffer: Buffer.from(ledger)});
    const preview = await submit('preview');
    assert.deepEqual([preview.created, preview.updated, preview.unchanged], [5, 0, 0]);
    await el('#cgv-import .cgv-preview').waitFor();
    assert.equal(await el('#cgv-import tbody tr').count(), 5);
    assert.equal(await rows.count(), 0);
    const board = await refreshAfter('import');
    const target = board.items.find(r => r.resource_id === 'job-03');
    assert.equal(target.rating.level, 'high');
    await el(detailLink(target.id)).waitFor();
    assert.equal(await rows.count(), 5);
    await click('[data-action="cgv-kind"][data-key="container"]');
    assert.equal(await rows.count(), 2);
    await el('#cgv-filter [name=level]').selectOption('high');
    assert.equal(await rows.count(), 1);
    await click(detailLink(target.id));
    const detail = base + '/#cloud/detail/' + target.id;
    await page.waitForURL(detail);
    await el('.cgv-profile').getByRole('heading', {name: target.name}).waitFor();
    await el('.cgv-profile').getByText(target.namespace, {exact: true}).waitFor();
    await el('#cgv-board').getByText(target.rating.reasons[0], {exact: true}).waitFor();

    const responsible = '报表复核组', note = '对照合成工单 C-250 核对运行权限';
    const due = Math.floor(board.now / 60) * 60 + 7 * 86400;
    await el('#cgv-assign [name=responsible]').fill(responsible);
    await el('#cgv-assign [name=due]').fill(new Date(due * 1000).toISOString().slice(0, 16));
    await el('#cgv-assign [name=note]').fill(note);
    const assigned = await submit('assign');
    assert.deepEqual([assigned.id, assigned.rev, assigned.due, assigned.responsible],
      [target.id, target.rev + 1, due, responsible]);
    await el('.cgv-log').getByText(note, {exact: true}).waitFor();
    const opinion = '已核对合成报告 <C-251>，保留原策略结果';
    await el('#cgv-review [name=note]').fill(opinion);
    const reviewed = await submit('review');
    assert.deepEqual([reviewed.id, reviewed.rev, reviewed.review_state], [target.id, assigned.rev + 1, 'reviewed']);
    assert.equal(reviewed.basis, target.basis);
    assert.deepEqual(reviewed.rating, target.rating);
    await el('.cgv-log').getByText(opinion, {exact: true}).waitFor();
    const saved = await response('cloud', () => click('#cgv-board a[href="#cloud"]'));
    assert.deepEqual(saved.items.find(r => r.id === target.id), reviewed);
    assert.equal(saved.metrics.reviewed, 1);
    const reviewedRow = rows.filter({hasText: responsible});
    await reviewedRow.getByText('已复核', {exact: true}).waitFor();
    assert.equal(await el('[data-action="cgv-metric"][data-key="reviewed"] strong').innerText(), '1');
    if (process.env.TL_SHOTS) {
      await fs.mkdir(process.env.TL_SHOTS, {recursive: true});
      await el('#toast').waitFor({state: 'hidden'});
      await page.evaluate(async () => { await document.fonts.ready; window.scrollTo(0, 0) });
      await page.screenshot({path: path.join(process.env.TL_SHOTS, 'cloud.png'), animations: 'disabled'});
    }

    const [download, exported] = await Promise.all([page.waitForEvent('download'),
      response('cloud/export', () => click('[data-action="cgv-export"]'))]);
    const report = await fs.readFile(await download.path(), 'utf8');
    assert.equal(report, exported.markdown);
    assert.match(report, /云与容器/);
    for (const value of [target.id, target.basis, target.name, target.account, target.cluster, target.namespace,
      target.resource_id, target.owner, responsible, note, opinion]) {
      assert.ok(!report.includes(value));
    }

    // A later JSON observation of the same workload invalidates the saved review.
    const update = {kind: 'container', provider: '示例云', account: 'lab-east', region: '华东一区',
      cluster: 'lab-cluster', namespace: 'reports', resource_id: 'job-03', name: target.name, owner: target.owner,
      public: false, encrypted: true, privileged: false, policy: 'pass', observed: observed + 1800};
    await click('[data-action="cgv-import"]');
    await el('#cgv-preview [name=content]').fill(JSON.stringify([update]));
    const next = await submit('preview');
    assert.deepEqual([next.created, next.updated, next.unchanged], [0, 1, 0]);
    const updated = await refreshAfter('import');
    assert.equal(updated.metrics.reviewed, 0);
    assert.equal(updated.items.find(r => r.id === target.id).review_state, 'stale');
    await reviewedRow.getByText('需重新复核', {exact: true}).waitFor();

    await page.goto(base + '/#settings');
    await click('[data-action="demo-mode"]');
    await page.waitForURL(base + '/#home');
    const demo = await response('cloud', () => page.goto(detail));
    assert.ok(demo.demo);
    assert.deepEqual(demo.items, []);
    await el('#cgv-board .cgv-empty').waitFor();
    assert.equal(await el('#cgv-review, #cgv-assign').count(), 0);
    const text = await el('#cgv-board').innerText();
    for (const value of [target.name, responsible, opinion]) assert.ok(!text.includes(value));
    await click('#cgv-board a[href="#cloud"]');
    await click('[data-action="cgv-demo"]');
    const seeded = await refreshAfter('demo');
    assert.equal(seeded.metrics.total, 5);
    await el('#cgv-rows').waitFor();
    assert.equal(await rows.count(), 5);
    assert.deepEqual(errors, []);
    console.log('Offline CSV and JSON, filters, review, redacted download, changed evidence and demo isolation OK');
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
