// From the repository root with playwright-core on NODE_PATH and local Chrome.
// A temporary SQLite workspace, synthetic cases and loopback HTTP only.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs/promises');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const backend=spawn('python3',['-Bsu','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server, patch('socket.socket.connect',side_effect=AssertionError('external request')) as outgoing:
    app=server.app=Application(Storage(root))
    app.post('/api/mode',dict(mode='demo'))
    def post(name,**values):
        return app.post('/api/'+name,dict(scope=DEMO_SOURCE,**values))
    now=app.demo_anchor
    for i in range(12):
        case=post('investigate',ip='192.0.2.'+str(10*(1+i%4)),time_from=now-86400,time_to=now)
        if i==0:
            post('cases/'+case['id']+'/status',status='closed')
    post('vulns/demo',confirm=True)
    vid=next(r['id'] for r in app.get('/api/vulns')['items'] if r['fixed_version'] and r['ip']=='192.0.2.10')
    for i in range(3):
        row=post('vulns/detail',id=vid)['item']
        order=post('repairs/create',vid=vid,rev=row['rev'],assignee='local',goal=f'合成变更 CHG-{i}',minutes=120)
        if i<2:
            post('repairs/cancel',id=order['id'],rev=order['rev'],note='撤回合成记录')
    with app.desk.connect(True) as db:
        app.desk.event(db,DEMO_SOURCE,None,'notify',recipients=['local'])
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
  const stopped=once(backend,'exit');
  let browser,page;
  const errors=[],writes=[];
  try{
    const port=Number(await Promise.race([once(backend.stdout,'data').then(([b])=>String(b)),
      stopped.then(()=>{throw Error('Temporary service stopped')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    page=await browser.newPage({viewport:{width:1024,height:768},locale:'zh-CN',serviceWorkers:'block'});
    page.setDefaultTimeout(8000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
    page.on('dialog',dialog=>dialog.accept());
    await page.route('**/*',route=>{
      const r=route.request(),url=new URL(r.url());
      if(url.origin!==base){errors.push('Unexpected external request');return route.abort()}
      if(r.method()==='POST')writes.push({path:url.pathname,body:r.postDataJSON()});
      return route.continue();
    });
    const shot=async name=>{
      if(!process.env.TL_SHOTS)return;
      await fs.mkdir(process.env.TL_SHOTS,{recursive:true});
      await page.screenshot({path:path.join(process.env.TL_SHOTS,name+'.png'),animations:'disabled'});
    };
    const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
    const tap=k=>click('[data-action="'+k+'"]');
    const submit=k=>click('#'+k+' button[type="submit"]');
    const go=async(hash,ready)=>{await page.goto(base+'/#'+hash);await see(ready)};
    const count=async(s,n)=>assert.equal(await el(s).count(),n,s);
    const value=async(s,v)=>assert.equal(await el(s).inputValue(),v,s);
    const close=()=>click('#dialog [data-action=close]');
    const marker='SENSITIVE-SYNTHETIC-403';
    const name='已关注 <b>合成</b>';
    const saved=async prefix=>{
      await tap(prefix+'-save');
      await el('#'+prefix+'-save [name=name]').fill(name);
      await submit(prefix+'-save');
      await see('[data-action='+prefix+'-remove]');
      await value('#'+prefix+'-view',name);
      const body=writes.filter(r=>r.path==='/api/workspace/save-view').at(-1).body;
      assert.ok(!['keyword','q','assignee','view'].some(k=>Object.hasOwn(body.settings,k)));
      assert.ok(!JSON.stringify(body).includes(marker));
      await page.reload();await see('#'+prefix+'-view');
      await el('#'+prefix+'-view').selectOption(name);
    };
    const layout=async root=>{
      for(const width of [1440,1024,390]){
        await page.setViewportSize({width,height:810});
        for(const theme of ['light','dark']){
          const dimensions=await el(root).evaluate((container,theme)=>{
            document.documentElement.dataset.theme=theme;
            const wrap=container.querySelector('.table-wrap');
            if(!wrap)return {overflow:document.documentElement.scrollWidth-innerWidth};
            const pin=wrap.querySelector('th.sv-left');
            wrap.scrollLeft=wrap.scrollWidth;
            return {overflow:document.documentElement.scrollWidth-innerWidth,scroll:wrap.scrollLeft,
              left:pin.getBoundingClientRect().left-wrap.getBoundingClientRect().left,
              sticky:getComputedStyle(pin).position};
          },theme);
          if(width!==1024&&theme==='dark')await shot(root.slice(1)+'-'+width);
          assert.ok(dimensions.overflow<=1,JSON.stringify({root,theme,width,dimensions}));
          if(dimensions.sticky){
            assert.equal(dimensions.sticky,'sticky');
            if(width===390)assert.ok(dimensions.scroll>0&&Math.abs(dimensions.left)<2,JSON.stringify(dimensions));
          }
        }
      }
      await page.setViewportSize({width:1280,height:800});
    };
    await go('cases','#lib-grid tbody');
    await el('#lib-size').selectOption('10');
    await el('#lib-days').selectOption('7');
    await tap('lib-columns');
    await el('#lib-columns [name=pin]').selectOption('status');
    await el('#lib-columns [name=actions]').check();
    await el('#lib-columns input[value=events]').uncheck();
    await el('#lib-columns input[value=created]').check();
    await click('#lib-columns [aria-label="上移创建时间"]');
    await click('#lib-columns [aria-label="上移创建时间"]');
    await click('#lib-columns [aria-label="上移覆盖"]');
    await submit('lib-columns');
    await click('#lib-grid [data-key=object]');
    await see('#lib-grid [data-col=object][aria-sort=ascending]');
    await el('#case-filter').fill(marker);
    await saved('lib');
    await value('#case-filter','');await value('#lib-days','7');await value('#lib-size','10');
    await count('#lib-grid th[data-col=events]',0);
    assert.deepEqual(await el('#lib-grid th[data-col]').evaluateAll(rows=>rows.map(r=>r.dataset.col)),
      ['status','object','method','coverage','created','updated','actions']);
    await see('#lib-grid th[data-col=created]');await see('#lib-grid th[data-col=status].sv-left');
    await see('#lib-grid th[data-col=actions].sv-right');await see('#lib-grid [aria-sort=ascending]');
    await layout('.tl-library');
    await el('#lib-view').selectOption('');
    await value('#lib-size','20');await count('#lib-grid th.sv-right',0);
    await el('#lib-view').selectOption(name);
    await tap('lib-remove');await see('#lib-view:has(option:only-child)');
    assert.ok(!writes.some(w=>w.path==='/api/workspace/status'));
    console.log('Case column order, sticky columns, named view round trip and privacy OK');

    await tap('lib-reset');
    const bootstrap=await (await page.request.get(base+'/api/bootstrap')).json();
    const headers={'X-TraceLens-Token':bootstrap.token};
    const listing=async()=> (await page.request.get(base+'/api/workspace/library',{headers})).json();
    const data=await listing();
    const items=data.cases.filter(c=>c.status==='investigating');
    const closed=data.cases.find(c=>c.status==='closed');
    const pick=c=>el('[data-pick="'+c.id+'"]').check();
    for(const c of [closed,...items.slice(0,3)])await pick(c);
    await tap('lib-batch');
    const target=el('#lib-batch [name=status]');
    await target.selectOption('closed');
    await count('#lib-preview [data-result=ready]',3);
    await shot('preview');
    await count('#lib-preview [data-result=skipped]',1);
    const confirm=el('#lib-batch [name=confirm]');
    await confirm.check();await target.selectOption('monitoring');
    assert.ok(!await confirm.isChecked());
    await target.selectOption('closed');await confirm.check();
    // Concurrent legitimate edit after preview. It must not be overwritten by this batch.
    const change=await page.request.post(base+'/api/cases/'+items[0].id+'/status',{headers,data:{status:'monitoring'}});
    assert.equal(change.status(),200);
    await el('#lib-batch').evaluate(form=>{form.requestSubmit();form.requestSubmit()});
    await see('#dialog [data-result=updated]');
    await count('#dialog [data-result=updated]',2);await count('#dialog [data-result=review]',1);
    await count('#dialog [data-result=skipped]',1);
    const batches=writes.filter(w=>w.path==='/api/workspace/status');
    assert.equal(batches.length,1);assert.equal(batches[0].body.items.length,3);
    assert.ok(!batches[0].body.items.some(c=>c.id===closed.id));
    const current=(await listing()).cases;
    assert.equal(current.find(c=>c.id===items[0].id).status,'monitoring');
    assert.equal(current.filter(c=>c.status==='closed').length,3);
    await close();await count('[data-pick]:checked',0);await tap('lib-report');await close();
    await pick(items[3]);await tap('lib-batch');await target.selectOption('monitoring');await confirm.check();
    // Lose the reply after the temporary service commits, never invent a success or retry.
    let dropped=0;
    await page.route(base+'/api/workspace/status',async r=>{
      const response=await r.fetch();assert.equal(response.status(),200);dropped++;await r.abort();
    },{times:1});
    await submit('lib-batch');await see('#dialog [data-result=review]');
    assert.equal(dropped,1);await count('#dialog [data-result=updated]',0);
    assert.equal((await listing()).cases.find(c=>c.id===items[3].id).status,'monitoring');
    await close();
    console.log('Skipped targets, explicit confirmation, double submit, conflict, readback and lost reply OK');

    await go('repairs','.rp-table');
    await count('#rp-view option',1);
    await el('#rp-sort').selectOption('recent');
    await el('#rp-filter [name=state]').selectOption('cancelled');
    await el('#rp-filter [name=assignee]').selectOption('local');
    await el('#rp-size').selectOption('20');
    await tap('rp-columns');await el('#rp-columns [name=pin]').selectOption('priority');
    await el('#rp-columns input[value=asset]').uncheck();await el('#rp-columns input[value=created]').check();
    await submit('rp-columns');await click('.rp-table [data-key=goal]');await click('.rp-table [data-key=goal]');
    await el('#rp-filter [name=q]').fill(marker);await submit('rp-filter');
    await saved('rp');
    await value('#rp-filter [name=q]','');await value('#rp-filter [name=assignee]','');
    await value('#rp-filter [name=state]','cancelled');await value('#rp-size','20');
    await count('.rp-table tbody tr',2);await count('.rp-table th[data-col=asset]',0);
    await see('.rp-table th[data-col=priority].sv-left');await see('.rp-table th[aria-sort=descending]');
    assert.match(await el('.rp-goal').first().innerText(),/CHG-1/);
    await layout('.rp-list');
    await tap('rp-peek');await see('#rp-drawer .rp-peek-intro');await page.keyboard.press('Escape');
    await click('.rp-goal');await see('.rp-log');await click('.rp-head a[href="#repairs"]');
    await see('.rp-table');await value('#rp-view',name);
    await tap('rp-remove');await see('#rp-view:has(option:only-child)');
    console.log('Repair filters, view, numeric sort, preview, navigation and mobile layout OK');

    await go('home','.wb');
    const notices=el('.wb a[href="#desk/notices"]').first();
    assert.match(await notices.innerText(),/通知中心.*未读/);
    await notices.click();await see('.dk-notice');await shot('notices');
    const total=await el('.dk-notice').count();
    await el('#dk-kind').selectOption('notify');await count('.dk-notice',1);await count('.dk-notice a',0);
    await tap('dk-reset-notices');await el('#dk-search').fill('CHG-2');
    await el('#dk-seen').selectOption('unread');await see('.dk-notice a');
    await layout('.dk-notices');
    await click('.dk-notice a');await see('.dk-detail');
    await click('.dk-detail a[href="#desk/notices"]');await see('.dk-notice a');
    await value('#dk-search','CHG-2');await value('#dk-seen','unread');
    await tap('dk-toggle-seen');await see('#dk-notice-list .empty');
    await el('#dk-seen').selectOption('read');await see('.dk-notice[data-seen=true]');
    await tap('dk-toggle-seen');await see('#dk-notice-list .empty');
    await tap('dk-reset-notices');await el('#dk-kind').selectOption('assigned');
    const filtered=await el('.dk-notice').count();
    assert.ok(filtered>1&&filtered<total);
    await tap('dk-read');await see('.dk-notice[data-seen=true]');
    await count('.dk-notice[data-seen=true]',filtered);
    await page.reload();await see('.dk-notice');
    await count('.dk-notice[data-seen=true]',filtered);await count('.dk-notice[data-seen=false]',total-filtered);
    await el('#dk-search').fill(marker);
    assert.ok(!await page.evaluate(t=>JSON.stringify([localStorage,sessionStorage,location.href]).includes(t),marker));
    assert.ok(!JSON.stringify(writes).includes(marker));
    assert.ok(writes.every(w=>['/api/workspace/save-view','/api/workspace/delete-view','/api/workspace/status',
      '/api/desk/seen','/api/repairs/detail'].includes(w.path)));
    assert.deepEqual(errors,[]);
    console.log('Notification filters, authorized task links, return and scoped read/unread persisted OK');
  }catch(error){
    console.error(error,errors,page&&await page.locator('#main,#dialog[open]').allInnerTexts().then(a=>a.join(' ').slice(-700)));
    process.exitCode=1;
  }finally{
    await browser?.close();backend.stdin.end();
    assert.equal((await stopped)[0],0);
  }
})();
