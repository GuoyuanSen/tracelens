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
 await go('recurrences');
 await click('[data-action=gv-demo]');
 await awaitSave('governance/demo',()=>submit('#gv-demo'));
 await show('.gv-table tbody a[href^="#recurrences/detail/"]');
 await shot('recurrences-212');
 await click('.gv-table tbody a[href^="#recurrences/detail/"]');
 await show('[data-action=gv-confirm]');
 await shot('recurrence-detail-212');
 await click('[data-action=gv-confirm]');
 await el('#gv-confirm [name=note]').fill('已核对变更回执、复测依据和当前部署版本');
 await el('#gv-confirm [name=confirmed]').check();
 const decision=await awaitSave('governance/decide',()=>submit('#gv-confirm'));
 assert.equal(decision.state,'confirmed');
 await click('a[href^="#repairs/new/"]');
 await show('#rp-create');
 await go('vulns');
 await page.locator('.vl-table tbody tr').filter({hasText:'CVE-2099-0003'}).first().locator('[data-action=vl-detail]').first().click();
 await click('#vl-drawer a[href^="#exceptions/new/"]');
 const date=days=>{
   const d=new Date(Date.now()+days*86400000);
   return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
 };
 const field=(name,value)=>el('#gv-apply [name='+name+']').fill(value);
 await field('responsible','业务平台组');
 await field('reason','月末对账期间暂停变更，已排入下一个维护窗口。');
 await field('controls','限定服务访问来源，每日复核访问记录和异常告警。');
 await field('reference','CHG-212');
 await field('review_at',date(5));
 await field('until',date(7));
 await el('#gv-apply [name=reviewers]').check();
 const ex=await awaitSave('governance/apply',()=>submit('#gv-apply'));
 assert.equal(ex.state,'pending');
 const detail='exceptions/detail/'+ex.id;
 await page.waitForURL('**/#'+detail);
 await show('a[href="#desk/task/'+ex.job+'"]');
 await shot('exception-review-212');
 await click('a[href="#desk/task/'+ex.job+'"]');
 await click('[data-action=dk-approve]');
 await el('#dk-act [name=note]').fill('已确认责任人、访问限制和下次复核计划');
 await awaitSave('desk/act',()=>submit('#dk-act'));
 await go(detail);
 await show('[data-action=gv-renew]');
 await go('exceptions');
 await show('.gv-table');
 assert.match(await el('.gv-table').innerText(),/生效/);
 await shot('exceptions-212');
 await go(detail);
 await click('[data-action=gv-revoke]');
 await el('#gv-revoke [name=note]').fill('已提前安排变更，恢复处理');
 const end=await awaitSave('governance/revoke',()=>submit('#gv-revoke'));
 assert.equal(end.state,'revoked');
 assert.deepEqual(errors,[]);
 console.log('Recurrence → review → remediation and application → approval → withdrawal OK');
 }catch(e){
  if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'' )).slice(-650));
  console.error(e);process.exitCode=1;
 }finally{await browser?.close();app.stdin.end()}
})();
