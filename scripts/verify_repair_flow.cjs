const dateTimeInput=require('./browser_datetime.cjs');
// Optional end-to-end regression. All traffic stays on a fresh loopback server.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('TRACELENS_')));
const app=spawn('python3',['-u','-c',`
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    server.app=Application(Storage(root))
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        sys.stdin.buffer.read(1)
    finally:
        server.shutdown()
`],{env,stdio:['pipe','pipe','inherit']});
(async()=>{
 let browser,page;
 const exited=once(app,'exit');
 try {
 const port=Number(await Promise.race([
   once(app.stdout,'data').then(([chunk])=>chunk.toString().trim()),
   exited.then(()=>{throw Error('demo server stopped')})
 ]));
 assert.ok(Number.isInteger(port)&&port>0);
 const base='http://127.0.0.1:'+port;
 browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
 page=await browser.newPage({viewport:{width:1440,height:900},acceptDownloads:true});
 page.setDefaultTimeout(7000);
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
 page.on('dialog',d=>d.accept());
 await page.route('**/*',r=>{
   const url=r.request().url();
   if(url.startsWith(base+'/')||url.startsWith('blob:'))return r.continue();
   errors.push('Unexpected external request');
   return r.abort();
 });
 const el=s=>page.locator(s).first();
 const click=s=>el(s).click();
 const show=s=>el(s).waitFor({state:'visible'});
 const shot=async name=>{
   if(!process.env.TL_SHOTS)return;
   await fs.mkdir(process.env.TL_SHOTS,{recursive:true});
   await page.waitForTimeout(280);
   await page.screenshot({path:path.join(process.env.TL_SHOTS,name+'.png'),animations:'disabled'});
 };
 const go=async hash=>page.goto(base+'/#'+hash);
 const submit=form=>click(form+' button[type=submit]');
 const awaitSave=async (name,trigger)=>{
   const [res]=await Promise.all([page.waitForResponse(r=>r.url()===base+'/api/'+name),trigger()]);
   const reply=await res.json();
   assert.ok(res.ok(),reply.error);
   return reply;
 };
 async function issue(code,ip,goal){
   await go('vulns');
   const row=page.locator('.vl-table tbody tr').filter({hasText:code}).filter({hasText:ip}).first();
   await row.locator('[data-action=vl-detail]').first().click();
   await click('#vl-drawer a[href^="#repairs/new/"]');
   await el('#rp-create [name=goal]').fill(goal);
   const order=await awaitSave('repairs/create',()=>submit('#rp-create'));
   await page.waitForURL('**/#repairs/detail/'+order.id);
   await show('.rp-receipt');
   return order;
 }
 async function receipt(order){
   await click('.rp-receipt');
   await click('[data-action=dk-submit]');
   const date=new Date();
   date.setMinutes(date.getMinutes()-date.getTimezoneOffset());
   await el('#dk-act [name=performed]').fill(dateTimeInput(date));
   await el('#dk-act [name=note]').fill('已完成演练变更，待复测');
   await submit('#dk-act');
   await page.waitForURL('**/#repairs/detail/'+order.id);
   await show('#rp-verify');
   assert.equal(await page.locator('[data-action=rp-close]').count(),0);
   // The sample represents a separate observation after the receipt, in whole seconds.
   await page.waitForTimeout(1100);
   await click('[data-action=rp-sample]');
   await page.waitForFunction(()=>document.querySelector('#rp-verify [name=reference]')?.value);
 }
 await go('home');
 await click('[data-action=ic-demo]');
 await show('#ic-detail');
 await go('vulns');
 await click('[data-action=vl-demo]');
 await submit('#vl-demo');
 await show('input[data-vl-row]');
 const finance=await issue('CVE-2099-0001','192.0.2.10','CHG-011 · 报表服务更新与复测');
 assert.equal(finance.priority,'P1');
 await receipt(finance);
 await el('#rp-verify [name=result]').selectOption('affected');
 const bad=await awaitSave('repairs/verify',()=>submit('#rp-verify'));
 assert.equal(bad.state,'failed');
 await click('[data-action=rp-return]');
 await el('#rp-return [name=note]').fill('本轮复测仍受影响，请再次办理');
 const rework=await awaitSave('repairs/return',()=>submit('#rp-return'));
 assert.equal(rework.round,2);
 assert.equal(rework.due,finance.due);
 assert.notEqual(rework.job,finance.job);
 await receipt(rework);
 const proof=await awaitSave('repairs/verify',()=>submit('#rp-verify'));
 assert.equal(proof.state,'verified');
 await show('[data-action=rp-close]');
 await page.waitForFunction(()=>document.getElementById('toast').hidden);
 await shot('repair-proof-211');
 await click('[data-action=rp-close]');
 await el('#rp-close [name=note]').fill('已核对变更回执和第二轮复测记录');
 await el('#rp-close [name=confirmed]').check();
 const closed=await awaitSave('repairs/close',()=>submit('#rp-close'));
 assert.equal(closed.state,'closed');
 await go('vulns/detail/'+finance.vid);
 await show('#vl-panel');
 assert.equal(await el('#vl-update [name=status]').inputValue(),'resolved');
 assert.equal(await el('#vl-drawer a[href^="#repairs/detail/"]').getAttribute('href'),'#repairs/detail/'+finance.id);
 await page.keyboard.press('Escape');
 const waiting=await issue('CVE-2099-0001','192.0.2.20','CHG-012 · 报表节点回归验证');
 await receipt(waiting);
 await page.waitForFunction(()=>document.getElementById('toast').hidden);
 await page.evaluate(()=>window.scrollTo(0,0));
 await shot('repair-evidence-211');
 await issue('CVE-2099-0003','192.0.2.30','CHG-013 · 归档组件变更');
 await issue('CVE-2099-0005','192.0.2.20','CHG-014 · 日志面板更新');
 await go('repairs');
 await show('.rp-table');
 assert.equal(await page.locator('.rp-table tbody tr').count(),4);
 await shot('repairs-211');
 await click('[data-action=rp-metric][data-key=rate]');
 assert.equal(await page.locator('.rp-table tbody tr').count(),1);
 await click('[data-action=rp-reset]');
 assert.equal(await page.locator('.rp-table tbody tr').count(),4);
 assert.deepEqual(errors,[]);
 console.log('Report → assignment → receipt → failed check → rework → verified → reviewed closure; SLA and sibling cases OK');
 }catch(e){
  if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'' )).slice(-650));
  console.error(e);process.exitCode=1;
 }finally{
   // Stop the disposable server explicitly before waiting for browser shutdown.
   // Other concurrent helpers can keep inherited pipes open after the last page.
   const watchdog=setTimeout(()=>{if(app.exitCode===null)app.kill('SIGTERM')},10000);
   try{
     if(app.stdin.writable)app.stdin.end('q');
     await browser?.close();
     const [code,signal]=await exited;
     assert.equal(code,0,'Synthetic backend shutdown failed: '+(signal||code));
   }finally{clearTimeout(watchdog)}
 }
})().then(()=>{
  // Assertions, browser close and the backend exit have all completed. Playwright's
  // pending transport timers should not hold this standalone test runner open.
  process.exit(process.exitCode||0);
},error=>{console.error(error);process.exit(1)});
