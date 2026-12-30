// Optional local Chrome regression. All workspaces, events and network failures are synthetic.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');
const {chromium}=require('playwright-core');

const app=spawn('python3',['-Bu','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    with patch('socket.socket.connect',side_effect=AssertionError('outbound')) as outbound:
        server.app=Application(Storage(root))
        server.app.sources.mode(True)
        Thread(target=server.serve_forever,daemon=True).start()
        print(server.server_port)
        try:
            input()
        finally:
            server.shutdown()
            outbound.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'},
  stdio:['pipe','pipe','inherit']});

(async()=>{
  const stopped=once(app,'exit');
  let browser;
  try{
    const port=Number(await Promise.race([once(app.stdout,'data').then(([b])=>b.toString().trim()),
      stopped.then(()=>{throw Error('临时服务未启动')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking','--no-proxy-server',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context=await browser.newContext({serviceWorkers:'block',timezoneId:'UTC',viewport:{width:1440,height:900}});
    const errors=[],writes=[];
    await context.route('**/*',route=>{
      const req=route.request(),url=new URL(req.url());
      if(url.origin!==base){errors.push('outbound');return route.abort()}
      if(req.method()==='POST'){
        writes.push(url.pathname);
        if(!/^\/api\/(mode|quality\/(preview|import|retry|discard))$/.test(url.pathname)){
          errors.push(url.pathname);return route.abort();
        }
      }
      return route.continue();
    });
    const page=await context.newPage();
    page.setDefaultTimeout(7500);
    page.on('pageerror',e=>errors.push(e.message));
    const el=s=>page.locator(s),click=s=>el(s).click(),see=s=>el(s).waitFor();
    const tap=(name,key)=>click(`[data-action="sqv-${name}"]`+(key?`[data-source="${key}"]`:''));
    const submit=action=>click('#sqv-'+action+' button[type=submit]');
    const text=(s,t)=>el(s).getByText(t,{exact:false}).first().waitFor();
    const data=async(action,trigger)=>{
      const [response]=await Promise.all([page.waitForResponse(base+'/api/quality'+(action?'/'+action:'')),trigger()]);
      const result=await response.json();
      assert.ok(response.ok(),result.error);
      return result;
    };
    const save=async action=>{
      const board=await data('',()=>submit(action));
      await see('#sqv-board table');
      return board;
    };
    const preview=()=>data('preview',()=>submit('preview'));
    const fixture=async csv=>el('#sqv-preview input[type=file]').setInputFiles({
      name:'synthetic.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
    async function layout(){
      for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
        await page.setViewportSize({width,height});
        for(const theme of ['light','dark']){
          const stats=await page.evaluate(theme=>{
            document.documentElement.dataset.theme=theme;
            const selectors='#sqv-board,.sqv-line,.sqv-table,.sqv-table .table-wrap,.sqv-log,.sqv-checks,.sqv-form,.sqv-steps,.sqv-counts';
            const bad=[...document.querySelectorAll(selectors)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.className);
            return {bad,overflow:document.documentElement.scrollWidth-innerWidth,grid:getComputedStyle(document.querySelector('#sqv-board')).display};
          },theme);
          assert.deepEqual(stats.bad,[],JSON.stringify({stats,width,theme}));
          assert.ok(stats.overflow<=1);
          assert.equal(stats.grid,'grid');
        }
      }
      await page.setViewportSize({width:1440,height:900});
    }
    const first=await data('',()=>page.goto(base+'/#quality'));
    await see('#sqv-board table');
    assert.equal(first.scope,'local://offline');
    assert.equal(await el('tr[data-feed]').count(),3);
    await text('.sqv-checks','连通性未知');
    await tap('check','tdp');await see('#sqv-config a[href="#settings"]');
    await page.keyboard.press('Escape');await el('#sqv-config').waitFor({state:'detached'});assert.deepEqual(writes,[]);
    const now=first.now-60,old=now-2*86400;
    const csv=['time,client_ip,domain,event_id',old+',192.0.2.10,demo.example.com,old',
      ',192.0.2.10,demo.example.com,second',old+',192.0.2.10,demo.example.com,old',
      (old-10)+',192.0.2.10,demo.example.com,late'].join('\n');
    await tap('wizard');await submit('choose');await fixture(csv);
    const partial=await preview();
    assert.deepEqual([partial.status,partial.done,partial.created],['failed',1,1]);
    await text('#sqv-import','第 2 条失败');await layout();
    await tap('edit');
    assert.equal(await el('#sqv-preview textarea').inputValue(),csv);
    await preview();
    const failed=await save('import');
    assert.ok(failed.items[0].pending);
    await text('tr[data-feed=onedns]','数据陈旧');await layout();
    if(process.env.QUALITY_SCREENSHOT)await page.screenshot({path:'build/quality-check.png',fullPage:true});
    await page.reload();await tap('begin','onedns');
    assert.ok(await el('#sqv-preview select').isDisabled());
    await fixture(csv.replace('\n,192','\n'+now+',192'));
    const retry=await preview();
    assert.deepEqual([retry.start,retry.created,retry.duplicates,retry.late],[1,2,1,1]);
    const done=await save('retry');
    assert.equal(done.items[0].records,3);
    await text('tr[data-feed=onedns]','已完成');
    await tap('begin','onesec');await el('#sqv-preview select').selectOption('json');
    await el('#sqv-preview textarea').fill('[]');await preview();await text('#sqv-import','空结果');
    await save('import');await text('tr[data-feed=onesec]','空结果');
    await tap('begin','edr');await el('#sqv-preview textarea').fill('time,type,device_id\n,asset,synthetic');
    await preview();await save('import');await tap('drop','edr');
    await save('discard');await text('tr[data-feed=edr]','已放弃断点');
    console.log('真实 Chrome · 文件预览、持久断点、迟到去重、空结果和放弃断点通过');

    const boardUrl=base+'/api/quality',previewUrl=boardUrl+'/preview';
    async function mockBoard(changes){
      await page.route(boardUrl,async r=>{
        const res=await r.fetch();await r.fulfill({json:{...await res.json(),...changes}});
      },{times:1});
      await page.reload();
    }
    await mockBoard({can_manage:false,can_configure:false,checks:{tdp:'denied',onedns:'denied',onesec:'denied',edr:'denied'}});
    await text('.sqv-checks','权限拒绝');
    assert.equal(await el('[data-action=sqv-begin],[data-action=sqv-wizard],[data-action=sqv-check]').count(),0);
    for(const changes of [{actor:'other'},{tenant:'other-space'},{scope:'https://other.example.org'},{items:[]}]){
      await mockBoard(changes);
      await text('#main','暂时无法加载');assert.equal(await el('#sqv-board').count(),0);
    }
    await page.reload();await tap('begin','onedns');await fixture(csv);
    await page.route(previewUrl,r=>r.fulfill({status:403,json:{error:'已撤销调查权限。'}}),{times:1});
    await submit('preview');await text('#main','权限拒绝');
    assert.equal(await el('dialog[open],#sqv-board table,#sqv-preview').count(),0);
    await page.reload();await tap('begin','onedns');await fixture(csv);
    let release,arrive;
    const wait=new Promise(resolve=>{release=resolve}),arrived=new Promise(resolve=>{arrive=resolve});
    await page.route(previewUrl,async r=>{const res=await r.fetch();arrive();await wait;await r.fulfill({response:res})},{times:1});
    await submit('preview');await arrived;
    await page.evaluate(()=>{location.hash='settings'});await see('#settings-form');
    await data('preview',async()=>release());
    await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    assert.equal(await el('#sqv-board,dialog[open],#sqv-import').count(),0);
    assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),/demo\.example|synthetic\.csv/);
    console.log('模拟只读、撤权、跨账号与租户、来源不匹配、缺失数据和迟到响应通过');

    await page.evaluate(async()=>{
      const {token}=await (await fetch('/api/bootstrap')).json();
      const response=await fetch('/api/mode',{method:'POST',headers:{'Content-Type':'application/json','X-TraceLens-Token':token},
        body:JSON.stringify({mode:'demo'})});
      if(!response.ok)throw Error('演练模式切换失败');
    });
    await page.reload();await see('#settings-form');
    await page.evaluate(()=>{location.hash='quality'});
    await text('.sqv-checks','断点演练');await tap('begin','onedns');
    assert.equal(await el('#sqv-preview textarea,#sqv-preview input').count(),0);
    await preview();await save('import');await tap('begin','onedns');await preview();
    const demo=await save('retry');
    assert.ok(demo.demo&&demo.items[0].records===3&&demo.items[1].rev===0);
    await layout();
    assert.deepEqual(errors,[]);
    console.log('演练隔离、1024–1920 桌面宽度与深浅主题通过，无外部请求');
  }finally{
    await browser?.close();
    app.stdin.end('\n');
    assert.equal((await stopped)[0],0);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
