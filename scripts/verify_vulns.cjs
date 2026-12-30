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
 const base='http://127.0.0.1:'+port; browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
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
 const close=async()=>{await page.keyboard.press('Escape');await el('#vl-drawer').waitFor({state:'hidden'})};
 const shot=async name=>{
   if(!process.env.TL_SHOTS)return;
   await fs.mkdir(process.env.TL_SHOTS,{recursive:true});
   await page.waitForTimeout(280);
   await page.screenshot({path:path.join(process.env.TL_SHOTS,name+'.png'),animations:'disabled'});
 };
 const go=async hash=>{await page.goto(base+'/#'+hash);await show('#vl-board')};
 async function load(kind,file){
   await click('[data-action=vl-import]');
   await el('#vl-preview [name=kind]').selectOption(kind);
   await el('#vl-preview [name=file]').setInputFiles('docs/'+file);
   await click('#vl-preview button[type=submit]');
   await show('#vl-import');
   assert.ok(await el('#vl-import button[type=submit]').isEnabled(),await el('#dialog').innerText());
   // Each import closes the dialog before it reloads the inventory. A toast
   // from the previous import may still be present during that request.
   const previous=await el('.vl-head').elementHandle();
   await click('#vl-import button[type=submit]');
   await page.waitForFunction(old=>!old.isConnected,previous);
   await previous.dispose();
   await el('#dialog').waitFor({state:'hidden'});
   await show('#toast');
 }
 await go('vulns');
 await load('inventory','vuln-assets.csv');
 await load('report','vuln-report.csv');
 await load('cyclonedx','vuln-bom.json');
 await show('input[data-vl-row]');
 assert.equal(await page.locator('input[data-vl-row]').count(),4);
 await click('[data-action=vl-favorite]');
 await show('[data-action=vl-favorite][aria-pressed=true]');
 await el('input[data-vl-row]').check();
 await click('[data-action=vl-batch]');
 await click("#dialog details summary");
 await show('#dialog [data-action=vl-result]');
 await page.keyboard.press('Escape');
 await click('[data-action=vl-export]');
 await show('#vl-markdown');
 const [download]=await Promise.all([page.waitForEvent('download'),click('[data-action=vl-save]')]);
 assert.equal(download.suggestedFilename(),'TraceLens-vulns.md');
 const report=await fs.readFile(await download.path(),'utf8');
 assert.ok(report.includes('CVE-2099-0101')&&!/192\.0\.2\.|演练组甲|lab-finance/.test(report));
 console.log('Three imports, favorites, local batch and redacted download OK');
 await page.goto(base+'/#incidents');
 await click('[data-action=ic-demo]');
 await show('#ic-detail');
 await go('vulns');
 await click('[data-action=vl-demo]');
 await click('#vl-demo button[type=submit]');
 await show('input[data-vl-row]');
 assert.equal(await page.locator('input[data-vl-row]').count(),6);
 await page.waitForFunction(()=>document.getElementById('toast').hidden);
 await shot('vulns-210');
 const source=page.locator('.vl-table tbody tr').filter({hasText:'CVE-2099-0001'}).filter({hasText:'192.0.2.10'}).first();
 await source.locator('[data-action=vl-detail]').first().click();
 await show('#vl-panel');
 for(const k of ['overview','ai','assets','events','plan','history']){
   await click('#vl-tab-'+k);
   assert.equal(await el('#vl-tab-'+k).getAttribute('aria-selected'),'true');
   if(k==='ai'){
     assert.equal(await page.locator('#vl-panel .vl-agents article').count(),4);
     await shot('vuln-review-210');
   }
   if(k==='plan'){
     assert.ok((await el('#vl-panel').innerText()).includes('2.4.3'));
     await shot('vuln-plan-210');
   }
   if(k==='events')await show('#vl-panel a[href^="#incidents/"]');
 }
 await close();
 await page.goto(base+'/#chain');
 await click('main a[href^="#vulns/asset/"]');
 await show('input[data-vl-row]');
 assert.equal(await page.locator('input[data-vl-row]').count(),2);
 await page.goto(base+'/#incidents');
 await click('#ic-detail .ic-more summary');
 await click('#ic-detail a[href^="#vulns/event/"]');
 await show('input[data-vl-row]');
 assert.equal(await page.locator('input[data-vl-row]').count(),2);
 console.log('Synthetic evidence, six tabs and both reverse links OK');
 for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
  await page.setViewportSize({width,height});
  for(const theme of ['light','dark']){
   if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
   for(const hash of ['vulns','vulns/triage','vulns/plans']){
    await go(hash);
    await show('input[data-vl-row]');
    await page.waitForFunction(()=>document.querySelector('#primary a[aria-current=page]')?.hash===location.hash);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth),0,hash);
    if(width===1280&&theme==='light')await shot('light-'+hash.replace('/','-'));
   }
  }
  console.log(width+' desktop light/dark OK');
 }
 assert.deepEqual(errors,[]);
 }catch(e){
  if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'' )).slice(-450));
  console.error(e);process.exitCode=1;
 }finally{await browser?.close();app.stdin.end()}
})();
