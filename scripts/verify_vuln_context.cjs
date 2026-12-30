// Chrome, a temporary SQLite workspace and synthetic reports only.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');

const app=spawn('python3',['-Bu','-c',`
import json, time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, \\
        patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call')) as outbound:
    server.app = Application(Storage(root))
    now = int(time.time())
    rows = [dict(cve='LAB-%04d' % (i // 2), title='合成组件风险 %02d' % i, source='上下文演练',
                 asset_id='lab-%d' % i, asset_name='演练资产 %d' % i, ip='192.0.2.%d' % i,
                 node='测试节点', component='合成服务', version='1.1', fixed_version='1.2',
                 evidence='合成证据 <i>仅文本</i>；修复版本：1.2', confirmed=True,
                 severity='high' if i <= 46 else 'low', owner='演练组',
                 first_seen=now-i*120, last_seen=now-i) for i in range(1, 51)]
    body = dict(scope=server.app.intel.scope(), kind='report', content=json.dumps(rows), mapping={})
    ledger = server.app.vulns
    preview = ledger.dispatch('preview', body)
    assert not preview['errors'], preview['errors']
    assert ledger.dispatch('import', dict(body, digest=preview['digest'], confirm=True))['created'] == len(rows)
    Thread(target=server.serve_forever, daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
    outbound.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'},
  stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  const stopped=once(app,'exit'),errors=[];
  try{
    const port=Number(await Promise.race([once(app.stdout,'data').then(([chunk])=>chunk.toString().trim()),
      stopped.then(()=>{throw Error('Temporary server failed to start')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:'block'});
    await context.route('**/*',route=>{
      if(new URL(route.request().url()).origin===base)return route.continue();
      errors.push('Unexpected external request');
      return route.abort();
    });
    page=await context.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
    const el=s=>page.locator(s).first(),click=s=>el(s).click(),see=s=>el(s).waitFor();
    const escape=()=>page.keyboard.press('Escape');
    const absent=async s=>assert.equal(await page.locator(s).count(),0,s);
    const focused=s=>page.waitForFunction(selector=>document.activeElement.matches(selector),s);
    const go=hash=>page.goto(base+'/#'+hash);
    const capture=()=>page.evaluate(()=>({
      y:window.scrollY,left:document.querySelector('.table-wrap').scrollLeft,
      filters:Object.fromEntries(new FormData(document.getElementById('vl-filter'))),
      sort:document.getElementById('vl-sort').value,size:document.getElementById('vl-size').value,
      selected:document.querySelector('#vl-actions small').innerText,pager:document.querySelector('.vl-pager').innerText,
      rows:[...document.querySelectorAll('[data-vl-row]')].map(box=>[box.dataset.vlRow,box.checked])
    }));
    await go('vulns');
    await el('#vl-filter input').fill('合成服务');
    await el('#vl-filter [name=severity]').selectOption('high');
    await el('#vl-size').selectOption('20');
    await el('#vl-sort').selectOption('first');
    await click('[data-vl-row]');
    await click('[data-action=vl-page][data-key="2"]');
    const row=page.locator('.vl-table tbody tr').nth(9);
    await row.locator('[data-vl-row]').check();
    const id=await row.locator('[data-vl-row]').getAttribute('data-vl-row');
    const title='.vl-title[data-key="'+id+'"]',detail='#vulns/detail/'+id,full=detail+'/full';
    await el(title).evaluate(node=>node.scrollIntoView({block:'center'}));
    const before=await capture();
    assert.ok(before.y>0);
    assert.match(before.selected,/已选 2 /);
    assert.equal(await el(title).innerText(),'合成组件风险 17');
    const returned=async()=>{
      await page.waitForURL(base+'/#vulns');
      await focused(title);
      assert.deepEqual(await capture(),before);
    };
    await click(title);
    await focused('#vl-tab-overview');
    await see('#vl-drawer[open] .tl-peek .tl-record-head .tl-record-meta');
    await see('#vl-drawer .tl-record-actions a[href="'+full+'"]');
    await click('#vl-tab-assets');
    await click('[data-action=vl-related]');
    await see('#vl-update');
    assert.equal(await page.locator('dialog[open]').count(),1);
    assert.notEqual(await el('#vl-caption').innerText(),await el(title).innerText());
    await escape();await returned();
    await click(title);await click('#vl-tab-plan');await click('.vl-expand');
    await page.waitForURL(base+'/'+full);
    await focused('#vl-page #vl-tab-plan');
    await absent('dialog[open],#vl-drawer');
    assert.equal(await page.locator('#vl-page [role=tab]').count(),6);
    assert.match(await el('#vl-panel').innerText(),/1\.2/);
    await page.goBack();await returned();
    console.log('Single drawer, related finding, active tab, browser Back, selection, filters, sort, page and scroll OK');

    await click(title);
    await el('#vl-update [name=note]').fill('仅在临时库复核');
    await click('.vl-expand');
    await see('#vl-page #vl-update');
    assert.match(await el('.vl-evidence').innerText(),/<i>仅文本<\/i>/);
    await absent('.vl-evidence i');
    assert.equal(await el('#vl-update [name=note]').inputValue(),'仅在临时库复核');
    await click('#vl-update [type=submit]');
    await page.locator('#vl-panel').getByText('仅在临时库复核',{exact:true}).waitFor();
    await click('[data-action=vl-export-one]');
    await see('#vl-markdown');await escape();
    await focused('#vl-page [data-action=vl-export-one]');
    await click('#vl-tab-history');
    await page.locator('#vl-panel').getByText('导出报告',{exact:true}).waitFor();
    assert.match(await el('#vl-panel').innerText(),/仅在临时库复核/);
    await escape();await returned();
    await click(title);await click('.vl-expand');await click('#vl-page .vl-return');await returned();
    console.log('Full-page write, escaped evidence, audit refresh, modal Escape, focus and explicit return OK');

    let release,arrive;
    const pending=new Promise(resolve=>{arrive=resolve}),hold=new Promise(resolve=>{release=resolve});
    await page.route(base+'/api/vulns/detail',async route=>{
      const response=await route.fetch();
      arrive();await hold;
      await route.fulfill({response});
    },{times:1});
    await click(title);await pending;
    await escape();await returned();
    const other=before.rows[0][0];
    await click('.vl-title[data-key="'+other+'"]');
    await see('#vl-panel');
    const late=page.waitForResponse(r=>r.url()===base+'/api/vulns/detail'&&r.request().postDataJSON().id===id);
    release();await (await late).finished();
    await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    assert.equal(await el('.vl-expand').getAttribute('href'),'#vulns/detail/'+other+'/full');
    await escape();

    await go('vulns/plans');await see('.vl-queue');
    await click('[data-action=vl-queue][data-key=version]');
    await click('.vl-title');await click('.vl-expand');await focused('#vl-page #vl-tab-plan');
    await click('.vl-return');await focused('.vl-title');
    await see('[data-action=vl-queue][data-key=version][aria-pressed=true]');
    await page.setViewportSize({width:390,height:844});
    const right='.vl-table [data-action=vl-detail].vl-text';
    await see('#secondary a[href="#vulns/plans"][aria-current=page]');
    await el(right).evaluate(node=>node.scrollIntoView({block:'center',inline:'end'}));
    const narrow=await capture();
    assert.ok(narrow.left>0);
    await click(right);await click('.vl-expand');await focused('#vl-page #vl-tab-plan');
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.keyboard.press('End');await focused('#vl-tab-history');
    await escape();await focused(right);
    assert.deepEqual(await capture(),narrow);
    await page.setViewportSize({width:1280,height:720});
    console.log('Late responses, plan queue, mobile tab keys and horizontal scroll OK');

    await go(full.slice(1));
    await click('#vl-page a[href="#repairs/new/'+id+'"]');
    await el('#rp-create [name=goal]').fill('演练服务更新复核');
    await click('#rp-create [type=submit]');
    await see('.rp-receipt');
    const ticket=new URL(page.url()).hash;
    assert.match(ticket,/^#repairs\/detail\//);
    await click('#main a[href="'+detail+'"]');
    await see('#vl-drawer[open] a[href="'+ticket+'"]');
    await click('.vl-expand');await see('#vl-page a[href="'+ticket+'"]');
    await absent('#vl-update');
    await click('#vl-tab-history');await see('#vl-panel a[href="'+ticket+'"]');
    await click('.vl-return');await see('.vl-table');
    assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage,history.state])),
      /合成服务|仅在临时库复核|上下文演练/);
    console.log('Real repair order, existing deep link and work-order-owned state OK');

    await click('[data-vl-row]');await el('#vl-sort').selectOption('recent');
    await click('.vl-title');await click('.vl-expand');await see('#vl-page #vl-panel');
    page.once('dialog',d=>d.type()==='confirm'&&d.message().includes('进入演练')?d.accept():d.dismiss());
    await go('incidents');await click('[data-action=ic-demo]');await see('#ic-detail');
    await click('[data-action=live-mode]');await page.waitForURL(base+'/#home');
    await go('vulns');await see('.vl-table');
    assert.equal((await capture()).sort,'risk');
    await absent('[data-vl-row]:checked');
    await page.route(base+'/api/bootstrap',async route=>{
      const response=await route.fetch(),boot=await response.json();
      boot.identity.roles=['auditor'];
      await route.fulfill({response,json:boot});
    });
    await page.reload();await see('.vl-table');
    await click('.vl-title');await click('.vl-expand');await see('#vl-page #vl-panel');
    await absent('#vl-update,[data-action=vl-export-one],a[href^="#repairs/new/"],a[href^="#exceptions/new/"]');
    await click('#vl-tab-ai');await absent('#vl-model');
    assert.deepEqual(errors,[]);
    console.log('Source change, read-only access and loopback isolation OK');
  }catch(error){
    console.error(error,errors,page?.url(),await page?.locator('body').innerText().then(t=>t.slice(-650)).catch(()=>''));
    process.exitCode=1;
  }finally{
    await browser?.close();
    app.stdin.end();
    const [code]=await stopped;
    if(code!==0)process.exitCode=1;
  }
})();
