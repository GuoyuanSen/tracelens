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
 await go('vulns/plans');
 await el('#vl-all').check();
 await show('a[href^="#rollouts/new/"]');
 await settle('fix-center-220');
 await click('a[href^="#rollouts/new/"]');
 await show('#ro-preview');
 assert.equal(await page.locator('[name=vid]:checked').count(),6);
 await el('#ro-preview [name=batch_size]').fill('1');
 await el('#ro-preview [name=name]').fill('业务组件 · 分批核对');
 await awaitSave('rollouts/save_template',()=>click('[data-action=ro-save]'));
 const plan=await awaitSave('rollouts/preview',()=>submit('#ro-preview'));
 assert.equal(plan.eligible.length,3);
 await show('#ro-create');
 await el('#ro-create [name=name]').fill('报表与归档组件 · 维护窗口演练');
 await el('#ro-create [name=reviewers]').check();
 await el('#ro-create [name=confirm]').check();
 await page.locator('#ro-result').evaluate(e=>e.scrollIntoView({block:'start'}));
 await settle('fix-plan-220',false);
 const run=await awaitSave('rollouts/create',()=>submit('#ro-create'));
 assert.equal(run.state,'pending');
 const detail='rollouts/detail/'+run.id;
 await page.waitForURL('**/#'+detail);
 await click('a[href="#desk/task/'+run.job+'"]');
 await show('[data-action=dk-approve]');
 await settle('fix-approval-220');
 await click('[data-action=dk-approve]');
 await awaitSave('desk/act',()=>submit('#dk-act'));
 await go(detail);
 await show('#ro-step');
 const simulate=async (scenario,form='#ro-step')=>{
   await el(form+' [name=scenario]').selectOption(scenario);
   if(form==='#ro-reconcile')await el(form+' [name=note]').fill('按原批次编号核对模拟回执和复测依据');
   return awaitSave('rollouts/'+form.slice(4),()=>submit(form));
 };
 assert.equal(await page.locator('[name=sequence]').count(),0);
 const pilot=await simulate('pass');
 assert.equal(pilot.state,'running');
 assert.equal(pilot.waves[1].state,'waiting');
 await show('#ro-step');
 await el('#ro-step [name=sequence]').check();
 const paused=await simulate('timeout');
 assert.equal(paused.waves[2].state,'waiting');
 assert.equal(paused.state,'paused');
 await show('#ro-reconcile');
 assert.equal(await page.locator('#ro-step').count(),0);
 await settle('fix-reconcile-220');
 const reconciled=await simulate('pass','#ro-reconcile');
 assert.equal(reconciled.state,'running');
 const done=await simulate('pass');
 assert.equal(done.state,'completed');
 await show('[data-action=ro-export]');
 assert.equal(await page.locator('#ro-board a[href^="#repairs/new/"]').count(),3);
 const [download]=await Promise.all([page.waitForEvent('download'),click('[data-action=ro-export]')]);
 const md=await fs.readFile(await download.path(),'utf8');
 assert.match(md,/模拟/);
 assert.doesNotMatch(md,/192\.0\.2\.|CVE-2099|synthetic-/);
 await go('rollouts');
 await show('.ro-table');
 const contained=await el('.ro-table progress').evaluate(p=>{
   const cell=p.closest('td').getBoundingClientRect(),bar=p.getBoundingClientRect();
   return bar.left>=cell.left&&bar.right<=cell.right&&bar.top>=cell.top&&bar.bottom<=cell.bottom;
 });
 assert.ok(contained,'progress must remain inside its row');
 await settle('rollouts-220');
 assert.match(await el('.ro-table').innerText(),/模拟完成/);
 // A separate approved run may continue after the pilot with an explicit opt-in.
 await go('rollouts/new');
 await el('#ro-all').check();
 await el('#ro-preview [name=batch_size]').fill('1');
 await awaitSave('rollouts/preview',()=>submit('#ro-preview'));
 await el('#ro-create [name=name]').fill('连续模拟 · 试点后两批');
 await el('#ro-create [name=reviewers]').check();
 await el('#ro-create [name=confirm]').check();
 const multi=await awaitSave('rollouts/create',()=>submit('#ro-create'));
 await click('a[href="#desk/task/'+multi.job+'"]');
 await click('[data-action=dk-approve]');
 await awaitSave('desk/act',()=>submit('#dk-act'));
 await go('rollouts/detail/'+multi.id);
 await simulate('pass');
 await el('#ro-step [name=sequence]').check();
 const last=page.waitForResponse(async r=>r.url()===base+'/api/rollouts/step'&&(await r.json()).state==='completed');
 await simulate('pass');
 const all=await (await last).json();
 assert.deepEqual(all.waves.map(w=>w.state),['passed','passed','passed']);
 await show('#ro-controls:has-text("本次模拟已完成")');
 assert.deepEqual(errors,[]);
 console.log('AI fix preview, template, Desk approval, pilot, timeout, reconciliation and redacted report OK');
 }catch(e){
  if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'' )).slice(-650));
  console.error(e);process.exitCode=1;
 }finally{await browser?.close();app.stdin.end()}
})();
