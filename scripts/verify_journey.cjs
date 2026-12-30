// Disposable, loopback-only Chrome acceptance. No production configuration or external services.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');
const assert=require('node:assert/strict');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const server=spawn('python3',['-Bsu','-c',`
import sys, json, time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
sys.path.insert(0, 'tests')
from test_journey import seed

with TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1',0),Handler) as http, \\
        patch('tracelens.watch.Watch.start'), patch('socket.getaddrinfo',side_effect=AssertionError) as dns, \\
        patch('socket.socket.connect',side_effect=AssertionError) as external:
    app=http.app=Application(Storage(tmp))
    app.post('/api/mode',dict(mode='demo'))
    ids=seed(app)
    with patch('time.time',return_value=int(time.time())+90):
        Thread(target=http.serve_forever,daemon=True).start()
        print(json.dumps(dict(port=http.server_port,ids=ids)))
        try:
            input()
        except EOFError:
            pass
        finally:
            http.shutdown()
    dns.assert_not_called()
    external.assert_not_called()
`],{env,cwd:path.resolve(__dirname,'..'),stdio:['pipe','pipe','inherit']});
const stopped=once(server,'exit');

(async()=>{
  let browser;
  try{
    const {port,ids}=JSON.parse(await Promise.race([
      once(server.stdout,'data').then(([chunk])=>chunk.toString()),
      stopped.then(()=>{throw Error('Server stopped')})
    ]));
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context=await browser.newContext({viewport:{width:1440,height:900},deviceScaleFactor:1,
      timezoneId:'UTC',locale:'zh-CN',serviceWorkers:'block',acceptDownloads:true});
    const errors=[],downloads=[];
    let readOnly=false,revoke=false,held,release;
    await context.route('**/*',async route=>{
      const req=route.request(),url=new URL(req.url());
      if(url.origin!==base||!(req.method()==='GET'||req.method()==='POST'&&
          ['/api/journey/query','/api/journey/export','/api/repairs/detail','/api/policies/query','/api/relations/preview'].includes(url.pathname)&&req.postDataJSON().scope.startsWith('demo:'))){
        errors.push(req.method()+' '+url.pathname);
        return route.abort();
      }
      if(revoke&&url.pathname==='/api/journey/export')
        return route.fulfill({status:403,json:{error:'导出资格已撤销'}});
      if(readOnly&&url.pathname.startsWith('/api/journey')){
        const response=await route.fetch();
        return route.fulfill({response,json:{...await response.json(),can_export:false}});
      }
      if(held&&url.pathname==='/api/journey/query'&&req.postDataJSON().selection.sample==='missing'){
        const response=await route.fetch();
        const ready=held;
        held=null;
        await new Promise(resolve=>{release=resolve;ready()});
        return route.fulfill({response});
      }
      return route.continue();
    });
    const page=await context.newPage();
    page.setDefaultTimeout(9000);
    page.on('pageerror',error=>errors.push(error.message));
    page.on('download',item=>downloads.push(item));
    const el=s=>page.locator(s);
    const click=s=>el(s).click();
    const sample=k=>click('[data-sample="'+k+'"]');
    const ready=()=>el('#jrv-query').waitFor();
    const complete=()=>el('.jrv-summary:has-text("已确认复发")').waitFor();
    const open=async()=>{
      await page.goto(base+'/#journey');
      await ready();
    };
    const query=async()=>{
      for(const name of ['run_id','order_id'])await el('#jrv-pick-'+name).selectOption(ids[name]);
      await click('#jrv-query [type=submit]');
      await complete();
    };
    // The same order must remain selected across all three review entry points.
    const orderLink='#repairs/detail/'+ids.order_id;
    await page.goto(base+'/'+orderLink);
    await click('.rp-head a[href="#policies/order/'+ids.order_id+'"]');
    await el('.pav-summary:has-text("已确认复发")').waitFor();
    assert.equal(await el('#pav-order_id').inputValue(),ids.order_id);
    await click('#pav-board a[href="#journey/order/'+ids.order_id+'"]');
    await el('.jrv-summary').waitFor();
    assert.equal(await el('#jrv-pick-order_id').inputValue(),ids.order_id);
    await page.goto(base+'/'+orderLink);
    await click('.rp-head a[href="#relations/order/'+ids.order_id+'"]');
    await el('.rlv-options').waitFor();
    assert.equal(await el('#rlv-order_id').inputValue(),ids.order_id);
    await click('#tl-trail a[href="'+orderLink+'"]');
    await el('.rp-head').waitFor();
    assert.equal(new URL(page.url()).hash,orderLink);
    console.log('Order, scenario review, full journey and relation picker share an authorized selection');
    for(const [type,field] of [['order','order_id'],['run','run_id']]){
      await page.goto(base+'/#journey/'+type+'/'+ids[field]);
      await el('.jrv-summary').waitFor();
      assert.equal(await el('#jrv-'+field).inputValue(),ids[field]);
      assert.equal(await el('#jrv-'+(type==='order'?'run_id':'order_id')).inputValue(),'');
    }
    await open();
    assert.equal(await el('#main h1').innerText(),'运营验收');
    assert.equal(await el('#jrv-pick-run_id option:not([value=""])').first().getAttribute('value'),ids.run_id);
    assert.equal(await el('#jrv-pick-order_id option:not([value=""])').first().getAttribute('value'),ids.order_id);
    assert.equal(await el('#jrv-pick-case_id option:not([value=""])').first().getAttribute('value'),ids.case_id);
    await query();
    assert.equal(await el('.jrv-steps [data-state=ok]').count(),8);
    assert.equal(await el('.jrv-steps li:first-child a[href^="#case/'+ids.case_id+'/timeline/"]').count(),1);
    assert.equal(await el('.jrv-steps a[href="#recurrences/detail/'+ids.recurrence_id+'"]').count(),1);
    assert.ok(await el('.jrv-timeline li').count()>=10);
    const popup=context.waitForEvent('page');
    await click('.jrv-steps li:first-child a[href^="#case/"]');
    const evidence=await popup;
    await evidence.locator('#case-content').waitFor();
    assert.ok(evidence.url().includes('/#case/'+ids.case_id+'/timeline/'));
    await evidence.close();

    const save=page.waitForEvent('download');
    await click('[data-action=jrv-export]');
    const file=await save;
    let content='';
    for await(const chunk of await file.createReadStream())content+=chunk.toString();
    assert.equal(JSON.parse(content).steps.length,8);
    assert.match(JSON.parse(content).conclusion,/复发/);
    assert.equal(await el('.jrv-summary').getAttribute('data-risk'),'danger');
    assert.match(await el('.jrv-coverage').innerText(),/8 .*8/);
    assert.match(content,/合成演练台账/);
    assert.doesNotMatch(content,/private-only|CVE-|192\.0\.2\.|[a-f0-9]{32}|local|demo:|detail\//);
    await file.delete();
    for(const [width,height] of [[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      const colors=new Set();
      for(const theme of ['dark','light']){
        if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
        await el('html[data-theme='+theme+']').waitFor();
        await ready();
        if(!await el('.jrv-summary').count())await query();
        const layout=await page.evaluate(async()=>{
          await document.fonts.ready;
          await new Promise(requestAnimationFrame);
          const nodes=['html','#main','#jrv-board','.jrv-entry','.jrv-summary','.jrv-grid','.jrv-timeline'];
          return {overflow:nodes.filter(k=>{
            const box=document.querySelector(k);
            return box.scrollWidth>box.clientWidth+1||box.getBoundingClientRect().right>innerWidth+1;
          }),color:getComputedStyle(document.querySelector('.jrv-entry')).backgroundColor};
        });
        assert.deepEqual(layout.overflow,[]);
        colors.add(layout.color);
        if(process.env.TL_SHOTS&&width===1440&&theme==='dark'){
          await require('node:fs/promises').mkdir(process.env.TL_SHOTS,{recursive:true});
          await page.evaluate(()=>window.scrollTo(0,0));
          await page.screenshot({path:path.join(process.env.TL_SHOTS,'journey-400.png'),animations:'disabled',caret:'hide'});
        }
        if(process.env.TL_JOURNEY_SHOT&&width===1440&&theme==='dark')
          await page.screenshot({path:process.env.TL_JOURNEY_SHOT,animations:'disabled',fullPage:true});
        console.log(width+' × '+height,theme,'OK');
      }
      assert.equal(colors.size,2);
    }
    await sample('missing');
    await el('.jrv-summary:has-text("首个断点 · 独立复测")').waitFor();
    assert.equal(await el('.jrv-grid a').count(),0);
    await click('[data-action=jrv-filter]');
    assert.equal(await el('.jrv-steps li:visible').count(),3);
    await click('[data-action=jrv-filter]');
    assert.equal(await el('.jrv-steps li:visible').count(),8);
    await click('#jrv-query summary');
    await el('#jrv-order_id').fill('f'.repeat(32));
    assert.equal(await el('.jrv-summary').count(),0);
    await click('#jrv-query [type=submit]');
    await el('#jrv-output [role=alert]').waitFor();
    assert.equal(await el('[data-action=jrv-export]').count(),0);

    const delay=()=>new Promise(resolve=>{held=resolve});
    async function flush(){
      const late=page.waitForResponse(r=>r.url().endsWith('/api/journey/query'));
      release();
      await (await late).finished();
      await page.evaluate(()=>new Promise(requestAnimationFrame));
    }
    let waiting=delay();
    await sample('missing');
    await waiting;
    await sample('recurrence');
    await complete();
    await flush();
    await complete();
    assert.match(await el('.jrv-summary').innerText(),/内存模拟/);
    revoke=true;
    await click('[data-action=jrv-export]');
    await el('#jrv-output [role=alert]').waitFor();
    assert.equal(downloads.length,1);
    revoke=false;

    readOnly=true;
    await page.reload();
    await ready();
    await query();
    assert.equal(await el('[data-action=jrv-export]').count(),0);
    assert.match(await el('.jrv-summary').innerText(),/无导出权限/);
    readOnly=false;
    waiting=delay();
    await sample('missing');
    await waiting;
    await page.goto(base+'/#hub');
    await el('#hub-board').waitFor();
    await flush();
    assert.equal(await el('#jrv-board').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Native records, evidence, export, gaps, revocation, read-only and late responses OK');
  }finally{
    await browser?.close();
    server.stdin.end();
    assert.equal((await stopped)[0],0);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
