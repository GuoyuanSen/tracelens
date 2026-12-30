// Real Chrome and a disposable, loopback-only ledger. Only synthetic reports and receipts.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const backend=spawn('python3',['-Bsu','-c',`
import time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server, patch('socket.socket.connect',side_effect=AssertionError('external request')) as outgoing:
    now=int(time.time())
    app=server.app=Application(Storage(root))
    def post(name,**args):
        return app.post('/api/'+name,dict(scope=DEMO_SOURCE,**args))
    app.post('/api/mode',dict(mode='demo'))
    post('vulns/demo',confirm=True)
    vid=next(r['id'] for r in app.get('/api/vulns')['items'] if r['fixed_version'] and r['ip']=='192.0.2.10')
    for i in range(33):
        with patch('time.time',return_value=now-3600+i*60):
            row=post('vulns/detail',id=vid)['item']
            order=post('repairs/create',vid=vid,rev=row['rev'],assignee='local',goal=f'核对演练变更 CHG-{i:03}',minutes=120)
            if i<32:
                post('repairs/cancel',id=order['id'],rev=order['rev'],note='撤回合成工单')
    job=next(j for j in app.get('/api/desk')['jobs'] if j['id']==order['job'])
    post('desk/act',id=job['id'],revision=job['rev'],action='submit',performed=now-120,note='核对回执 <b>DEMO</b>')
    received=post('repairs/detail',id=order['id'])
    proof=post('repairs/verify',id=order['id'],rev=received['rev'],evidence=dict(asset_id=row['asset_id'],
        cve=row['cve'],component=row['component'],version=row['version'],observed_at=now-30,result='unknown',
        source='演练报告',reference='RETEST-PEEK'))
    assert proof['state']=='inconclusive'
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
    outgoing.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  const stopped=once(backend,'exit');
  try{
    const port=Number(await Promise.race([once(backend.stdout,'data').then(([b])=>String(b)),
      stopped.then(()=>{throw Error('Temporary server stopped')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    page=await browser.newPage({viewport:{width:1024,height:720},locale:'zh-CN',serviceWorkers:'block'});
    page.setDefaultTimeout(8000);
    const errors=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
    page.on('request',r=>{
      if(r.url().startsWith(base+'/api/repairs/')&&!r.url().endsWith('/detail'))errors.push(r.url());
    });
    await page.route('**/*',route=>{
      if(new URL(route.request().url()).origin===base)return route.continue();
      errors.push('Unexpected external request');
      return route.abort();
    });
    const el=s=>page.locator(s);
    const tap=name=>el('[data-action=rp-'+name+']').first().click();
    const see=s=>el(s).first().waitFor({state:'visible'});
    const settle=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    const position=()=>page.evaluate(()=>({top:scrollY,left:document.querySelector('.rp-list .table-wrap').scrollLeft,
      filters:Object.fromEntries(new FormData(document.querySelector('#rp-filter'))),size:document.querySelector('#rp-size').value,
      rows:Array.from(document.querySelectorAll('.rp-table tr[data-id]'),row=>row.dataset.id)}));
    const drawer=el('#rp-drawer'),peek=el('[data-action=rp-peek]');
    const detail=base+'/api/repairs/detail';
    async function holdDetail(){
      let release;
      const ready=page.waitForRequest(detail),hold=new Promise(r=>release=r);
      await page.route(detail,async route=>{
        const response=await route.fetch();
        await hold;
        await route.fulfill({response});
      },{times:1});
      return {ready,finish:async()=>{
        const done=page.waitForResponse(detail);
        release();await done;await settle();
      }};
    }
    await page.goto(base+'/#repairs');
    await see('.rp-table');
    await el('#rp-filter [name=q]').fill('核对演练');
    await el('#rp-filter [name=state]').selectOption('cancelled');
    await el('#rp-sort').selectOption('recent');
    await el('#rp-size').selectOption('20');
    await tap('next');
    const opener=peek.nth(7);
    await opener.evaluate(b=>b.scrollIntoView({block:'center',inline:'end'}));
    const before=await position();
    assert.ok(before.top>0&&before.left>0);
    assert.equal(before.rows.length,12);
    assert.equal(before.filters.sort,'recent');
    assert.equal(before.filters.q,'核对演练');
    assert.match(await el('.rp-goal').nth(7).innerText(),/CHG-004/);

    const late=await holdDetail();
    await opener.click();await late.ready;
    await drawer.getByText('下一单').click();
    await drawer.getByText(/CHG-003/).waitFor();
    await late.finish();
    assert.doesNotMatch(await drawer.innerText(),/CHG-004/);
    assert.equal(await el('dialog[open]').count(),1);
    assert.equal(await drawer.locator('form,[data-action],[data-rp-jump]').count(),0);
    await page.keyboard.press('ArrowLeft');await drawer.getByText(/CHG-004/).waitFor();
    await page.keyboard.press('Escape');
    assert.equal(await drawer.count(),0);
    assert.ok(await opener.evaluate(b=>b===document.activeElement));
    assert.deepEqual(await position(),before);
    const closed=await holdDetail();
    await opener.click();await closed.ready;
    await drawer.getByLabel('关闭快捷查看').click();await closed.finish();
    assert.equal(await drawer.count(),0);
    console.log('Single drawer, switching, stale reads, Escape, focus and scroll OK');

    const full=el('.rp-row-tools a').nth(7);
    await full.scrollIntoViewIfNeeded();
    const atDetail=await position();
    await full.click();await see('.rp-log');
    // Apply this route's initial positioning before setting the origin of the return trip.
    await settle();
    const related=el('#rp-board a[href^="#vulns/detail/"]');
    await related.evaluate(a=>a.scrollIntoView({block:'start'}));
    const y=await page.evaluate(()=>scrollY);
    assert.ok(y>0);
    await related.click();await see('#vl-panel');
    await page.goBack();await see('.rp-log');await settle();
    assert.equal(await page.evaluate(()=>scrollY),y);
    await el('.rp-head a[href="#repairs"]').click();await see('.rp-table');await settle();
    assert.deepEqual(await position(),atDetail);
    assert.ok(await full.evaluate(a=>a===document.activeElement));
    await peek.first().scrollIntoViewIfNeeded();
    const boundary=await position();
    await peek.first().click();await drawer.getByText(/CHG-011/).waitFor();
    await drawer.getByText('上一单').click();await drawer.getByText(/CHG-012/).waitFor();
    await drawer.locator('.rp-peek-foot a').click();await see('.rp-log');
    assert.match(await el('.rp-card h2').first().innerText(),/CHG-012/);
    await page.goBack();await see('.rp-table');await settle();
    assert.deepEqual(await position(),boundary);
    console.log('Filtered and sorted page two → detail → vulnerability → detail → queue OK');

    await tap('reset');
    await page.route(detail,async route=>{
      const response=await route.fetch();
      await route.fulfill({json:{...await response.json(),owner:'other-account'}});
    },{times:1});
    await tap('peek');await see('#rp-drawer .rp-error');
    assert.doesNotMatch(await drawer.innerText(),/RETEST-PEEK/);
    await drawer.getByText('重新读取').click();
    await drawer.getByText('RETEST-PEEK').waitFor();
    assert.match(await drawer.innerText(),/核对回执 <b>DEMO<\/b>/);
    assert.equal(await drawer.locator('.rp-note b,form,[data-action]').count(),0);
    for(const [width,height] of [[1440,900],[390,720],[1024,720]]){
      await page.setViewportSize({width,height});
      for(const theme of ['dark','light']){
        const fits=await drawer.evaluate((d,theme)=>{
          document.documentElement.dataset.theme=theme;
          return d.getBoundingClientRect().right===innerWidth&&d.offsetHeight===innerHeight&&
            [d,...d.querySelectorAll('.rp-peek,.rp-peek-body,.rp-card,.rp-peek-foot')].every(e=>e.scrollWidth<=e.clientWidth+1);
        },theme);
        assert.ok(fits,theme+' '+width);
      }
    }
    const link=drawer.locator('[data-rp-jump=verify]');
    assert.equal(await link.getAttribute('href'),await el('.rp-goal').first().getAttribute('href'));
    await link.click();await see('#rp-verify');
    await see('.rp-card:focus #rp-verify');
    assert.equal(await drawer.count(),0);
    assert.equal(await el('#rp-verify [name=version]').inputValue(),'');
    await tap('proof');await see('.rp-card:focus .rp-compare');
    assert.match(await el('.rp-compare').innerText(),/RETEST-PEEK/);
    await tap('retest');await see('.rp-card:focus #rp-verify');
    await page.goBack();await see('.rp-table');await settle();
    console.log('Scoped identity, retry, escaping, themes, narrow drawer and manual retest entry OK');

    await el('#rp-filter [name=q]').fill('CHG-032');await el('#rp-filter button[type=submit]').click();
    await page.route(base+'/api/repairs',async route=>{
      const response=await route.fetch();
      await route.fulfill({json:{...await response.json(),members:[]}});
    });
    await tap('refresh');await see('.rp-head .badge.outline');
    assert.equal(await el('#rp-filter [name=q]').inputValue(),'');
    await tap('peek');await see('#rp-drawer .rp-peek-body');
    assert.equal(await drawer.locator('[data-rp-jump=verify]').count(),0);
    await drawer.locator('[data-rp-jump=proof]').click();await see('.rp-card:focus .rp-compare');
    assert.equal(await el('#rp-verify,[data-action=rp-retest],[data-action=rp-close]').count(),0);
    await page.goBack();await see('.rp-table');
    const pending=await holdDetail();
    await tap('peek');await pending.ready;
    await page.goto(base+'/#home');await see('#wb-role');
    await pending.finish();assert.equal(await drawer.count(),0);
    await el('[data-action=live-mode]').click();
    await page.waitForFunction(()=>document.querySelector('.exit-demo').hidden);
    await page.goto(base+'/#repairs');await see('.rp-empty');
    assert.doesNotMatch(await el('#rp-board').innerText(),/RETEST-PEEK|核对演练/);
    assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),/RETEST-PEEK|核对演练|CHG-032/);
    assert.deepEqual(errors,[]);
    console.log('Permission change, read-only detail, route invalidation and source isolation OK');
  }catch(e){
    console.error(e,await page?.locator('body').innerText().then(t=>t.slice(-550)).catch(()=>''));
    process.exitCode=1;
  }finally{
    backend.stdin.end();await browser?.close();
    const [code]=await stopped;
    if(code!==0)process.exitCode=1;
  }
})();
