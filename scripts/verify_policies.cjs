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
from test_policies import fixture

with TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1',0),Handler) as http, \\
        patch('tracelens.watch.Watch.start'), patch('socket.getaddrinfo',side_effect=AssertionError) as dns, \\
        patch('socket.socket.connect',side_effect=AssertionError) as external:
    app=http.app=Application(Storage(tmp))
    app.post('/api/mode',dict(mode='demo'))
    ids=fixture(app)
    with patch('tracelens.policies.now',return_value=int(time.time())+60):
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
      timezoneId:'UTC',locale:'zh-CN',serviceWorkers:'block',acceptDownloads:false});
    const errors=[];
    let hold,release,fault;
    await context.route('**/*', async route=>{
      const req=route.request(),url=new URL(req.url());
      const query=url.pathname==='/api/policies/query'&&req.method()==='POST';
      if(url.origin!==base||!(req.method()==='GET'||query&&req.postDataJSON().scope==='demo://tracelens/training-v1')){
        errors.push(req.method()+' '+url.pathname);
        return route.abort();
      }
      if(query&&fault==='revoked')return route.fulfill({status:403,json:{error:'当前账号已无读取权限。'}});
      if(query&&fault){
        const response=await route.fetch(),data=await response.json();
        if(fault==='actor')data.actor='foreign';
        if(fault==='tenant')data.tenant='foreign';
        if(fault==='version')data.version='0';
        if(fault==='link')data.steps[0].path='https://invalid.example';
        if(fault==='skip')data.steps.find(s=>s.key==='verify').state='na';
        return route.fulfill({response,json:data});
      }
      if(query&&hold&&req.postDataJSON().selection.sample==='old'){
        const response=await route.fetch(),waiting=hold;
        hold=null;
        await new Promise(resolve=>{release=resolve;waiting()});
        return route.fulfill({response});
      }
      return route.continue();
    });
    const page=await context.newPage();
    page.setDefaultTimeout(9000);
    page.on('pageerror',error=>errors.push(error.message));
    page.on('download',()=>errors.push('unexpected download'));
    const el=s=>page.locator(s);
    const click=s=>el(s).click();
    const scene=k=>click('[data-scene="'+k+'"]');
    const sample=k=>click('[data-sample="'+k+'"]');
    const ready=()=>el('#pav-query').waitFor();
    const result=text=>el('.pav-summary:has-text("'+text+'")').waitFor();
    const enter=async key=>{
      if(key==='incident')await scene(key);
      if(key==='exception')await scene(key);
      for(const name of key==='direct'?['order_id']:key==='incident'?['run_id','order_id']:['exception_id'])
        await el('#pav-'+name).fill(ids[name]);
      await click('#pav-query [type=submit]');
      await result(key==='exception'?'未认定修复':'已确认复发');
    };
    await page.goto(base+'/#policies/order/'+ids.order_id);
    await result('已确认复发');
    assert.equal(await el('#pav-order_id').inputValue(),ids.order_id);
    assert.equal(await el('.pav-steps li[data-state=ok]').count(),6);
    assert.equal(await el('.pav-excluded [data-state=na]').count(),6);
    assert.equal(await el('.pav-steps a[href="#recurrences/detail/'+ids.recurrence_id+'"]').count(),1);
    await click('[data-action=pav-recheck]');
    await result('复核一致');
    await page.goto(base+'/#policies');
    await ready();
    assert.equal(await el('#main h1').innerText(),'场景验收');
    assert.equal(await el('#pav-options-order_id option').first().getAttribute('value'),ids.order_id);
    await enter('direct');
    await enter('incident');
    assert.equal(await el('.pav-steps li[data-state=ok]').count(),9);
    assert.equal(await el('.pav-steps a[href^="#case/'+ids.case_id+'/timeline/"]').count(),1);
    await enter('exception');
    assert.equal(await el('.pav-steps li[data-state=ok]').count(),4);
    assert.equal(await el('.pav-steps a[href="#exceptions/detail/'+ids.exception_id+'"]').count(),2);
    assert.doesNotMatch(await el('#pav-output').textContent(),/private-only|192\.0\.2\.|CVE-/);
    await click('#pav-history summary');
    await click('[data-action=pav-history][data-index="1"]');
    await result('复核一致');
    assert.equal(await el('#pav-run_id').inputValue(),ids.run_id);
    await click('#pav-history summary');
    for(const [width,height] of [[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      const colors=new Set();
      for(const theme of ['dark','light']){
        if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
        await el('html[data-theme='+theme+']').waitFor();
        await ready();
        for(const key of ['incident','direct','exception']){
          if(key==='direct')await scene(key);
          await enter(key);
          const layout=await page.evaluate(async()=>{
            await document.fonts.ready;
            await new Promise(requestAnimationFrame);
            const nodes=['html','#main','#pav-board','.pav-entry','#pav-query','.pav-summary','.pav-grid','.pav-meta','.pav-timeline'];
            return {overflow:nodes.filter(k=>{
              const box=document.querySelector(k);
              return box.scrollWidth>box.clientWidth+1||box.getBoundingClientRect().right>innerWidth+1;
            }),color:getComputedStyle(document.querySelector('.pav-entry')).backgroundColor};
          });
          assert.deepEqual(layout.overflow,[]);
          colors.add(layout.color);
          if(process.env.TL_POLICIES_SHOT&&key==='incident'&&width===1440&&theme==='dark'){
            await page.evaluate(()=>window.scrollTo(0,0));
            await page.screenshot({path:process.env.TL_POLICIES_SHOT,animations:'disabled',caret:'hide'});
          }
        }
        console.log(width+' × '+height,theme,'OK');
      }
      assert.equal(colors.size,2);
    }
    await sample('accepted');
    await result('未认定修复');
    await sample('expired');
    await result('过期');
    await scene('incident');
    await sample('recurrence');
    await result('已确认复发');
    await scene('direct');
    await sample('unobserved');
    await result('缺失');
    assert.equal(await el('.pav-grid a').count(),0);
    await sample('old');
    await result('过期');
    await click('[data-action=pav-filter]');
    assert.equal(await el('.pav-steps li:visible').count(),1);
    await click('[data-action=pav-filter]');
    assert.equal(await el('.pav-steps li:visible').count(),6);
    await el('#pav-order_id').fill('f'.repeat(32));
    assert.equal(await el('.pav-summary').count(),0);
    await click('#pav-query [type=submit]');
    await el('#pav-output [role=alert]').waitFor();
    for(const problem of ['actor','tenant','version','link','skip','revoked']){
      fault=problem;
      await sample('clear');
      await el('#pav-output [role=alert]').waitFor();
      assert.equal(await el('.pav-summary').count(),0);
      assert.equal(await el('#pav-history:visible').count(),0);
    }
    fault=null;
    const delay=()=>new Promise(resolve=>{hold=resolve});
    async function flush(){
      const late=page.waitForResponse(r=>r.url().endsWith('/api/policies/query'));
      release();
      await (await late).finished();
      await page.evaluate(()=>new Promise(requestAnimationFrame));
    }
    let waiting=delay();
    await sample('old');
    await waiting;
    await sample('clear');
    await result('明确不受影响');
    await flush();
    await result('明确不受影响');
    waiting=delay();
    await sample('old');
    await waiting;
    await page.goto(base+'/#hub');
    await el('#hub-board').waitFor();
    await flush();
    assert.equal(await el('#pav-board').count(),0);
    assert.deepEqual(errors,[]);
    console.log('All three scenarios, read-only exercise, history, invalid replies, revocation and late responses OK');
  }finally{
    await browser?.close();
    server.stdin.end();
    assert.equal((await stopped)[0],0);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
