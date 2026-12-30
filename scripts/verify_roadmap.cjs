const dateTimeInput=require('./browser_datetime.cjs');
// Optional end-to-end regression. All traffic stays on a fresh loopback server.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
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
`],{stdio:['pipe','pipe','inherit']});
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
 page=await browser.newPage({viewport:{width:1320,height:960}});
 page.setDefaultTimeout(6000);
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 page.on('response',r=>{if(r.status()>=400)errors.push([r.url(),r.status()])});
 await page.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():r.abort());
 page.on('dialog',d=>d.accept());
 const click=s=>page.locator(s).first().click();
 const fill=(k,v)=>page.locator('[name="'+k+'"]').last().fill(v);
 const submit=()=>click('dialog[open] button[type=submit]');
 const see=s=>page.getByText(s,{exact:false}).first().waitFor();
 const go=async h=>page.goto(base+'/#'+h);
 await go('incidents');
 await click('[data-action=ic-demo]');
 await click('#ic-detail a[href^="#remedy/"]');
 await click('[data-action=remedy-assign]');
 await fill('goal','财务端核对外联');
 await submit();
 await click('a[href^="#desk/task/"]');
 await click('[data-action=dk-submit]');
 let d=new Date(Date.now()-1800000);
 d.setMinutes(d.getMinutes()-d.getTimezoneOffset());
 await fill('performed',dateTimeInput(d));
 await fill('note','已登记回执');
 await submit();
 await page.locator('dialog[open]').waitFor({state:'hidden'});
 await go('remedy');
 await click('[data-action=remedy-verify]');
 await click('[data-action=remedy-close]');
 await fill('note','已复核');
 await submit();
 await see('人工验证关闭');
 await page.waitForTimeout(1050);
 await click('[data-action=remedy-simulate]');
 await see('已新增合成记录');
 await click('[data-action=remedy-verify]');
 await see('疑似复发');
 await click('[data-action=remedy-reopen]');
 await submit();
 await see('第 1 轮');
 console.log('finance flow OK');
 await go('chain');
 await see('行为时间线');
 await click('[data-action=chain-proof]');
 await see('原始证据 ·');
 await page.keyboard.press('Escape');
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth),0);
 await page.setViewportSize({width:1320,height:960});
 await go('value');
 await click('[data-key=recurrent]');
 await see('疑似复发率 ·');
 const [download]=await Promise.all([page.waitForEvent('download'),click('[data-action=value-export]')]);
 assert.equal(download.suggestedFilename(),'TraceLens-Management.md');
 const report=await require('node:fs/promises').readFile(await download.path(),'utf8');
 assert.ok(report.includes('管理报告')&&!report.includes('192.0.2.'));
 await go('copilot');
 await fill('question','192.0.2.10 有哪些外连？');
 await click('#copilot-ask button');
 await see('主机作为通信源');
 await click('[data-action=copilot-proof]');
 await see('证据核对');
 await page.keyboard.press('Escape');
 await page.getByText('有反证吗？',{exact:true}).first().click();
 await see('失败或角色冲突记录');
 console.log('copilot OK');
 await go('mssp');
 await see('当前为单工作区模式');
 await see('可办理任务');
 console.log('customer view OK');
 await go('autonomy');
 await click('[data-action=autonomy-create]');
 await page.locator('#autonomy-create [name=consent]').check();
 await submit();
 await click('[data-action=autonomy-pause]');
 await click('[data-action=autonomy-resume]');
 await click('#main a[href^="#desk/task/"]');
 await click('[data-action=dk-approve]');
 await fill('note','审核通过');
 await submit();
 await page.locator('dialog[open]').waitFor({state:'hidden'});
 await go('autonomy');
 await click('[data-action=autonomy-step]');
 await see('剧本执行');
 // Simulate the first dashboard read arriving while the playbook is still running.
 const replayId=(await page.locator('#main a[href^="#evaluation/replay/"]').first().getAttribute('href')).split('/').pop();
 await page.route('**/api/evaluation',async req=>{
   const response=await req.fetch();
   const body=await response.json();
   assert.ok(body.runs.some(row=>row.id===replayId));
   for(const run of body.runs)if(run.id===replayId)run.status='running';
   await req.fulfill({response,json:body});
 },{times:1});
 await click('#main a[href^="#evaluation/replay/"]');
 await see('本轮尚未结束');
 await see('执行时间线');
 console.log('policy and replay OK');
 if(errors.length)throw Error(JSON.stringify(errors));
 }catch(e){ console.log(e,await page?.locator('body').innerText().catch(()=>'')); process.exitCode=1 }
 finally{await browser?.close();app.stdin.end();}
})();