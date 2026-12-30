// End-to-end role -> filtered list -> evidence handoff, on synthetic loopback data.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const backend=spawn('python3',['-Bsu','-c',`
import json, time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server, patch('socket.socket.connect',side_effect=AssertionError('external traffic')):
    base=int(time.time())
    with patch('time.time',return_value=base-10800):
        app=server.app=Application(Storage(root))
        app.post('/api/mode',dict(mode='demo'))
        def post(name,**args):
            return app.post('/api/'+name,dict(scope=DEMO_SOURCE,**args))
        post('vulns/demo',confirm=True)
        rows=app.get('/api/vulns')['items']
        examples=[]
        for index,row in enumerate(r for r in rows if r['cve'] in ('CVE-2099-0001','CVE-2099-0003')):
            order=post('repairs/create',vid=row['id'],rev=row['rev'],assignee='local',goal='CHG-01'+str(index+2)+' · 维护窗口复核',minutes=(60,120,360)[index])
            if index!=2:
                job=next(j for j in app.get('/api/desk')['jobs'] if j['id']==order['job'])
                post('desk/act',id=job['id'],revision=job['rev'],action='submit',performed=base-10900,note='完成演练变更，待核对独立复测')
            examples.append(order)
        post('governance/demo',confirm=True)
        candidate=next(r for r in rows if r['cve']=='CVE-2099-0005')
        post('governance/apply',vid=candidate['id'],rev=candidate['rev'],kind='pause',
             responsible='服务组',reason='等待维护窗口',controls='每日核对',review_at=base+3600,until=base+7200,reviewers=['local'])
    Thread(target=server.serve_forever,daemon=True).start()
    print(json.dumps(dict(port=server.server_port,id=examples[0]['id'],due=examples[0]['due'])))
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});
(async()=>{
 let browser,page;
 const stop=once(backend,'exit');
 try{
   const {port,id,due}=JSON.parse(await Promise.race([once(backend.stdout,'data').then(([b])=>String(b)),stop.then(()=>{throw Error('server stopped')})]));
   const base='http://127.0.0.1:'+port;
   browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking']});
   page=await browser.newPage({viewport:{width:1440,height:900},locale:'zh-CN',timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
   page.setDefaultTimeout(9000);
   const errors=[];
   page.on('pageerror',e=>errors.push(e.message));
   await page.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():r.abort());
   page.on('response',r=>{if(r.status()>=400)errors.push(r.status()+' '+r.url())});
   const el=s=>page.locator(s).first();
   const see=s=>el(s).waitFor({state:'visible'});
   const click=s=>el(s).click();
   const go=hash=>page.goto(base+'/#'+hash);
   const result=async(name,fn)=>{
     const [res]=await Promise.all([page.waitForResponse(r=>r.url()===base+'/api/'+name),fn()]);
     const body=await res.json();
     assert.ok(res.ok(),body.error);
     return body;
   };
   const screenshot=async(name)=>{
     const width=await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
     assert.ok(width<=0,'overflow '+name);
     if(!process.env.TL_SHOTS)return;
     await fs.mkdir(process.env.TL_SHOTS,{recursive:true});
     await page.waitForTimeout(240);
     await page.screenshot({path:path.join(process.env.TL_SHOTS,name+'.png'),animations:'disabled',caret:'hide'});
   };
   const work=await result('workspace',()=>go('home'));
   assert.equal(work.inbox.counts.overdue,2);
   await see('#wb-role');
   await el('#wb-role').selectOption('operator');
   await see('#main a[href="#inbox/overdue"]');
   await screenshot('workbench-310');
   await go('hub');
   await click('#hub-actions a[href="#repairs/overdue"]');
   await see('.rp-table');
   assert.equal(await page.locator('.rp-table tbody tr').count(),2);
   await go('home');
   await see('#wb-role');
   assert.equal(await el('#wb-role').inputValue(),'operator');
   await click('#main a[href="#inbox/overdue"]');
   await see('#ibx-detail');
   assert.equal(await page.locator('.ibx-row').count(),2);
   const target=work.inbox.items.find(i=>i.source_id===id);
   assert.ok(target.supplement);
   await click('.ibx-row[data-id="'+target.id+'"]');
   await screenshot('inbox-310');
   await el('#ibx-filter [name=kind]').selectOption('repair');
   await el('#ibx-board [name=order]').selectOption('due');
   await click('.ibx-row[data-id="'+target.id+'"]');
   await click('#ibx-detail a[data-inbox-origin]');
   await see('#rp-board');
   assert.equal(new URL(page.url()).hash,'#repairs/detail/'+id);
   // A second module must not discard the queue origin or add a second dialog.
   await click('#rp-board a[href^="#vulns/detail/"]');
   await see('#vl-drawer[open] .vl-expand');
   assert.equal(await page.locator('dialog[open]').count(),1);
   const fullPath=await el('#vl-drawer .vl-expand').getAttribute('href');
   assert.match(fullPath,/^#vulns\/detail\/[0-9a-f]{32}\/full$/);
   await click('#vl-drawer .vl-expand');
   await see('#vl-board #vl-panel');
   assert.equal(new URL(page.url()).hash,fullPath);
   assert.equal(await page.locator('dialog[open]').count(),0);
   const backToQueue='#tl-trail a[href="#inbox/item/'+target.id+'"]';
   const backToOrder='#tl-trail a[href="#repairs/detail/'+id+'"]';
   await see(backToQueue);
   await see(backToOrder);
   await screenshot('context-311');
   await click(backToOrder);
   await see('#rp-board');
   await click(backToQueue);
   await see('#ibx-detail [data-action=request-supplement]');
   assert.equal(await el('.ibx-row[aria-pressed=true]').getAttribute('data-id'),target.id);
   assert.equal(await el('#ibx-filter [name=kind]').inputValue(),'repair');
   assert.equal(await el('#ibx-board [name=order]').inputValue(),'due');
   assert.equal(await page.locator('.ibx-row').count(),2);
   await click('#ibx-detail [data-action=request-supplement]');
   await see('#tl-supplement');
   await el('#tl-supplement [name=reason]').selectOption('time');
   await screenshot('handoff-310');
   const finish=()=>click('#tl-supplement button[type=submit]');
   const task=await result('supplements/create',finish);
   assert.equal(task.state,'open');
   const reopened=page.waitForResponse(r=>r.url()===base+'/api/repairs/detail');
   for(const [action,status] of [['accept','accepted'],['respond','submitted'],['verify','received']]){
     await click('#ibx-detail [data-action=handle-supplement]');
     const operation=el('#tl-supplement [name=operation]');
     await operation.waitFor();
     assert.equal(await operation.inputValue(),action);
     if(action==='respond')await el('#hand-ref input').fill('QA-310');
     const handled=await result('supplements/act',finish);
     assert.equal(handled.id,task.id);
     assert.equal(handled.state,status);
   }
   const updated=await (await reopened).json();
   assert.equal(updated.id,id);
   assert.equal(updated.handoffs[0].reference,'QA-310');
   assert.equal(updated.due,due);
   assert.equal(updated.state,'submitted');
   assert.equal(updated.verification,null);
   await see('#rp-board');
   await click('[data-action=request-supplement]');
   await see('#tl-supplement details');
   await click('#tl-supplement summary');
   assert.match(await el('#tl-supplement').innerText(),/QA-310/);
   await page.keyboard.press('Escape');
   await page.keyboard.press('Control+k');
   await see('#tl-query');
   const records=await result('search',()=>el('#tl-query').fill('CVE-2099-0001'));
   const report=records.items.find(r=>r.kind==='vuln'&&r.exact);
   assert.ok(report);
   const dest='#tl-results a[href="#'+report.path+'"]';
   await see(dest);
   await screenshot('search-310');
   await click(dest);
   await see('#vl-drawer #vl-panel');
   assert.match(await el('#vl-drawer').innerText(),/CVE-2099-0001/);
   await page.keyboard.press('Escape');
   await click('#tl-notices');
   await see('#primary a[data-nav="desk/notices"][aria-current=page]');
   assert.equal(new URL(page.url()).hash,'#desk/notices');
   assert.deepEqual(errors,[]);
   console.log('Role retention, two overdue orders, inbox return, evidence handoff, unchanged SLA, exact search OK');
 }catch(e){
   if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'')).slice(-460));
   console.error(e);process.exitCode=1;
 }finally{
   backend.stdin.end();await browser?.close();const [code]=await stop;
   if(code!==0)process.exitCode=1;
 }
})();
