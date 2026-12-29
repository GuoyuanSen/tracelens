// Optional end-to-end regression. All traffic stays on a fresh loopback server.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('TRACELENS_')));
const app=spawn('python3',['-u','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    server.app=Application(Storage(root))
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{env,stdio:['pipe','pipe','inherit']});
(async()=>{
 let browser,page;
 try {
 const port=Number(await Promise.race([
   once(app.stdout,'data').then(([chunk])=>chunk.toString().trim()),
   once(app,'exit').then(()=>{throw Error('demo server stopped')})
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
 await go('home');
 await click('[data-action=ic-demo]');
 await show('#ic-detail');
 await go('vulns');
 await click('[data-action=vl-demo]');
 await submit('#vl-demo');
 await show('input[data-vl-row]');
 const settle=async (name,top=true)=>{
   await page.waitForFunction(()=>document.getElementById('toast').hidden);
   if(top)await page.evaluate(()=>window.scrollTo(0,0));
   await shot(name);
 };
 const rows=page.locator('.vl-table tbody tr').filter({hasText:'CVE-2099-0001'});
 const orderIds=[];
 for(let i=0;i<2;i++){
   await go('vulns');
   await rows.nth(i).locator('[data-action=vl-detail]').first().click();
   await click('#vl-drawer a[href^="#repairs/new/"]');
   await el('#rp-create [name=goal]').fill('维护窗口 · 节点 '+(i+1));
   const order=await awaitSave('repairs/create',()=>submit('#rp-create'));
   orderIds.push(order.id);
   await click('a[href="#integrations/new/'+order.id+'"]');
   await el('#ix-bind [name=profile]').selectOption('demo-patch');
   await el('#ix-bind [name=ref]').fill('PATCH-'+(i+1));
   await el('#ix-bind [name=confirm]').check();
   await awaitSave('integrations/bind',()=>submit('#ix-bind'));
 }
 await go('changes/new');
 for(const id of orderIds)await el('#chg-preview [name=order_id][value="'+id+'"]').check();
 const plan=await awaitSave('changes/preview',()=>submit('#chg-preview'));
 assert.equal(plan.eligible.length,2);
 for(const [key,value] of Object.entries({name:'报表组件 · 双节点灰度观察',rollback:'业务健康指标异常时停批并核对回退凭据',acceptance:'核对本批新回执和业务健康检查'})){
   await el('#chg-create [name='+key+']').fill(value);
 }
 await el('#chg-create [name=confirm]').check();
 const run=await awaitSave('changes/create',()=>submit('#chg-create'));
 assert.equal(run.waves.length,2);
 await page.waitForURL('**/#changes/detail/'+run.id);
 await show('#chg-board');
 await settle('change-detail');
 await go('changes');
 await show('#chg-board a[href="#changes/detail/'+run.id+'"]');
 await settle('changes');
 assert.deepEqual(errors,[]);
 console.log('Two distinct orders with imported receipts, explicit preview and pilot scope OK');
 }catch(e){
  if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'' )).slice(-650));
  console.error(e);process.exitCode=1;
 }finally{await browser?.close();app.stdin.end()}
})();
