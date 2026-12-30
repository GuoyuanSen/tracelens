// Real Chrome and an isolated loopback server. Use the application wiring from the integration branch.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env=Object.fromEntries(Object.entries(process.env).filter(([name])=>!name.startsWith('TRACELENS_')&&!name.startsWith('TEAM_')));
const app=spawn('python3',['-u','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch
import json, time
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server, patch('tracelens.watch.Watch.start'), patch('socket.create_connection',side_effect=AssertionError('unexpected network')):
    server.app=app=Application(Storage(root))
    app.post('/api/mode',dict(mode='demo'))
    app.vulns.demo(DEMO_SOURCE,dict(confirm=True))
    rows=[r for r in app.vulns.dashboard()['items'] if r['confirmed'] and r['fixed_version']]
    orders=[]
    for row,age,goal in zip(rows,[5400,3060,0,10],['核验升级结果','变更窗口检查','应用维护','定期核对']):
        with patch('tracelens.repairs.time',SimpleNamespace(time=lambda:time.time()-age)):
            o=app.repairs.dispatch('create',dict(scope=DEMO_SOURCE,vid=row['id'],rev=row['rev'],assignee='local',minutes=60,goal=goal))
            orders.append(o['id'])
    binding=app.integrations.dispatch('bind',dict(scope=DEMO_SOURCE,order_id=orders[1],confirm=True,ref='OPS-51',profile='demo-jira'))
    app.get('/api/tickets')
    Thread(target=server.serve_forever,daemon=True).start()
    print(json.dumps(dict(port=server.server_port,orders=orders,binding=binding['id'])))
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  try{
    const {port,orders,binding}=await Promise.race([
      once(app.stdout,'data').then(([buf])=>JSON.parse(buf.toString())),
      once(app,'exit').then(()=>{throw Error('Temporary server stopped')})
    ]);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    page=await browser.newPage({viewport:{width:1440,height:900},acceptDownloads:true});
    page.setDefaultTimeout(7000);
    const errors=[],downloads=[],posts=[];
    let mode='',release,arrive;
    page.on('pageerror',e=>errors.push(e.message));
    page.on('download',d=>downloads.push(d));
    await page.route('**/*',async route=>{
      const req=route.request(),url=req.url();
      if(!url.startsWith(base+'/')&&!url.startsWith('blob:')){
        errors.push('unexpected external request');
        return route.abort();
      }
      if(req.method()==='POST'){
        posts.push(url.slice(base.length));
        if(!url.startsWith(base+'/api/tickets/'))errors.push('Unexpected write');
      }
      if(mode==='revoke-access'&&url===base+'/api/tickets/export'){
        mode='readonly';
        return route.fulfill({status:403,json:{error:'工单权限已撤销。'}});
      }
      if(mode==='delayed-export'&&url===base+'/api/tickets/export'){
        const response=await route.fetch();
        mode='';
        await new Promise(resolve=>{release=resolve;arrive()});
        return route.fulfill({response});
      }
      if(mode&&url===base+'/api/tickets'){
        const response=await route.fetch(),data=await response.json();
        if(mode==='readonly')Object.assign(data,{can_manage:false,can_export:false});
        if(mode==='missing')delete data.items;
        if(mode==='other')data.actor='different';
        if(mode==='tenant')data.tenant='other';
        if(mode==='late'){
          mode='';
          await new Promise(resolve=>{release=resolve;arrive()});
        }
        return route.fulfill({response,json:data});
      }
      return route.continue();
    });
    const el=s=>page.locator(s).first();
    const click=s=>el(s).click();
    const show=s=>el(s).waitFor({state:'visible'});
    const act=name=>click('[data-action=tkv-'+name+']');
    const go=hash=>page.goto(base+'/#'+hash);
    const form=name=>'#tkv-'+name;
    async function save(name,status=200){
      const f=form(name);
      await el(f+' [name=confirm]').check();
      const [response]=await Promise.all([page.waitForResponse(r=>r.url()===base+'/api/tickets/'+name),click(f+' button[type=submit]')]);
      const result=await response.json();
      assert.equal(response.status(),status,result.error);
      if(status===200){
        await el(f).waitFor({state:'detached'});
        await page.waitForFunction(rev=>document.querySelectorAll('.tkv-log li').length===rev,result.rev);
      }
      return result;
    }
    async function inspect(surface){
      for(const width of [1024,1280,1440,1920]){
        await page.setViewportSize({width,height:width<=1280?720:900});
        for(const theme of ['light','dark']){
          if(await page.evaluate(()=>document.documentElement.dataset.theme)!==theme)await click('#tl-theme');
          const layout=await page.evaluate(()=>{
            const root=document.getElementById('tkv-board');
            return {theme:document.documentElement.dataset.theme,body:document.documentElement.scrollWidth,
              overflow:[root,...root.querySelectorAll('.tkv-metrics,.tkv-card,.table-wrap,.tkv-line,.tkv-columns')]
                .filter(e=>e.scrollWidth>e.clientWidth+2).map(e=>[e.className,e.clientWidth,e.scrollWidth])};
          });
          assert.equal(layout.theme,theme);
          assert.ok(layout.body<=width+1,JSON.stringify({surface,width,layout}));
          assert.deepEqual(layout.overflow,[],JSON.stringify({surface,width,layout}));
          if(process.env.TL_SHOTS&&width===1280){
            await fs.mkdir(process.env.TL_SHOTS,{recursive:true});
            await page.screenshot({path:path.join(process.env.TL_SHOTS,'tickets-'+surface+'-'+theme+'.png'),fullPage:true,animations:'disabled'});
          }
        }
      }
    }
    await go('tickets');
    await show('.tkv-table');
    assert.equal(await page.locator('.tkv-table tbody tr').count(),orders.length);
    await click('[data-key=overdue]');
    assert.equal(await page.locator('.tkv-table tbody tr').count(),1);
    await act('reset');
    await el('#tkv-search [name=query]').fill('OPS-51');
    assert.equal(await page.locator('.tkv-table tbody tr').count(),1);
    await act('reset');
    await click('.tkv-title[href="#tickets/detail/'+orders[0]+'"]');
    await act('link');
    await el('#tkv-link [name=ref]').fill('INC00042');
    await save('link');
    for(const name of ['remind','escalate']){
      await act(name);
      await save(name);
      assert.equal(await page.locator('[data-action=tkv-'+name+']').count(),0);
    }
    await act('export');
    const [download,exported]=await Promise.all([page.waitForEvent('download'),save('export')]);
    const packet=JSON.parse(await fs.readFile(await download.path(),'utf8'));
    assert.deepEqual(packet,exported.packet);
    assert.equal(packet.ref,'INC00042');
    assert.ok(!JSON.stringify(packet).includes(orders[0]));
    assert.ok(!JSON.stringify(packet).includes('核验升级结果'));
    await act('import');
    await el('#tkv-import [name=receipt]').fill('{"broken":');
    await save('import',400);
    await show('.tkv-error');
    await act('sample');
    const sample=JSON.parse(await el('#tkv-import [name=receipt]').inputValue());
    assert.equal(sample.delivery,packet.receipt.delivery);
    await el('#tkv-import [name=receipt]').fill('');
    await el('#tkv-import [name=file]').setInputFiles({name:'receipt.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(sample))});
    await save('import');
    await show('.tkv-result');
    assert.match(await el('#tkv-board').innerText(),/外部完成/);
    assert.match(await el('#tkv-board').innerText(),/待办理回执/);
    await inspect('detail');
    await go('tickets/detail/'+orders[1]);
    await act('link');
    await el('#tkv-link [name=binding]').selectOption(binding);
    assert.equal(await el('#tkv-link [name=ref]').inputValue(),'OPS-51');
    await save('link');
    await act('collect');
    await save('collect');
    assert.match(await el('.tkv-result').innerText(),/处理中/);
    assert.equal(await page.locator('[data-action=tkv-collect]').count(),0);
    await go('tickets');
    await show('.tkv-table');
    await inspect('list');
    await click('[data-key=received]');
    assert.equal(await page.locator('.tkv-table tbody tr').count(),2);
    mode='readonly';
    await go('tickets/detail/'+orders[0]);
    await show('.tkv-result');
    assert.match(await el('#tkv-board').innerText(),/只读/);
    assert.equal(await page.locator('#tkv-board [data-action^="tkv-"]:not([data-action="tkv-refresh"])').count(),0);
    for(const problem of ['missing','other','tenant']){
      mode=problem;
      await act('refresh');
      await show('#main .callout.error');
      assert.equal(await page.locator('.tkv-metrics').count(),0);
      mode='';
      await click('#main [data-action=refresh]');
      await show('.tkv-result');
    }
    mode='revoke-access';
    await act('export');
    await save('export',403);
    await show('#tkv-board .tkv-result');
    await page.locator('#tkv-board .badge').filter({hasText:'只读'}).waitFor();
    assert.equal(await page.locator('[data-action=tkv-export]').count(),0);
    assert.equal(downloads.length,1);
    mode='';
    await act('refresh');
    await show('[data-action=tkv-export]');
    // An authorized export may complete after navigation. It must not start a stale download.
    mode='delayed-export';
    const started=new Promise(resolve=>{arrive=resolve});
    await act('export');
    await el('#tkv-export [name=confirm]').check();
    await click('#tkv-export button[type=submit]');
    await started;
    await go('tickets');
    await show('.tkv-table');
    const ended=page.waitForResponse(r=>r.url()===base+'/api/tickets/export');
    release();
    await ended;
    assert.equal(downloads.length,1);
    await go('tickets/detail/'+orders[0]);
    await act('revoke');
    await save('revoke');
    await show('[data-action=tkv-link]');
    mode='late';
    const pending=new Promise(resolve=>{arrive=resolve});
    await Promise.all([pending,go('tickets')]);
    await go('repairs');
    release();
    await show('#main a[href="#repairs/detail/'+orders[0]+'"]');
    assert.equal(await page.locator('#tkv-board').count(),0);
    assert.equal(downloads.length,1);
    assert.deepEqual(posts.map(x=>x.split('/').pop()),['link','remind','escalate','export','import','import','link','collect','export','export','revoke']);
    assert.deepEqual(errors,[]);
    console.log('Tickets OK: manual JSON, Jira, deadlines, review independence, failures, read-only and late replies. Chrome 1024–1920, light/dark.');
  }catch(error){
    if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'' )).slice(-900));
    console.error(error);process.exitCode=1;
  }finally{
    await browser?.close();
    app.stdin.end();
  }
})();
