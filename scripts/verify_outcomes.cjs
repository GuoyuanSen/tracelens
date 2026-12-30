// Run with playwright-core and installed Chrome. No profile, service or data is reused.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const child=spawn('python3',['-Bsu','-c',`
from tempfile import TemporaryDirectory
from unittest.mock import patch
from threading import Thread
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.demo import DEMO_SOURCE as scope
with TemporaryDirectory() as folder, ThreadingHTTPServer(('127.0.0.1',0), Handler) as server, \\
     patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS lookup')) as dns, \\
     patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound call')) as net:
    app=server.app=Application(Storage(folder))
    app.post('/api/mode', dict(mode='demo'))
    app.post('/api/governance/demo', dict(scope=scope,confirm=True))
    item,=app.recurrences.dashboard(scope)
    app.post('/api/governance/decide',dict(scope=scope,id=item['id'],rev=item['rev'],decision='confirm',note='private-fixture'))
    app.post('/api/vulns/demo',dict(scope=scope,confirm=True))
    for row in app.vulns.store.list(scope):
        if row['confirmed'] and row['status']=='open' and row['cve']=='CVE-2099-0001':
            app.post('/api/repairs/create',dict(scope=scope,vid=row['id'],rev=row['rev'],goal='演练变更',assignee='local'))
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
    net.assert_not_called()
    dns.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  const exited=once(child,'exit');
  let browser,page;
  try{
    const port=Number(await Promise.race([once(child.stdout,'data').then(([chunk])=>chunk.toString().trim()),
      exited.then(()=>{throw Error('Temporary server did not start')})]));
    assert.ok(port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:[
      '--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context=await browser.newContext({viewport:{width:1440,height:900},timezoneId:'UTC',locale:'zh-CN',
      serviceWorkers:'block',acceptDownloads:true});
    const errors=[],downloads=[];
    let mock='',hold,release;
    await context.route('**/*',async route=>{
      const request=route.request(),url=new URL(request.url());
      if(url.origin!==base||(request.method()!=='GET'&&(!request.postDataJSON().scope?.startsWith('demo:')||
          !/^\/api\/(outcomes\/(export|report|attribute)|repairs\/detail)$/.test(url.pathname)))){
        errors.push('unexpected request '+url.pathname);return route.abort();
      }
      if(mock==='revoked'&&url.pathname==='/api/outcomes/export')
        return route.fulfill({status:403,json:{error:'导出权限已撤销'}});
      if(mock==='slow'&&url.pathname==='/api/outcomes/export'){
        const response=await route.fetch();hold();
        await new Promise(resolve=>{release=resolve});
        return route.fulfill({response});
      }
      if(mock&&url.pathname==='/api/outcomes'){
        const response=await route.fetch(),json=await response.json();
        if(mock==='reader'){json.can_attribute=false;json.can_export=false}
        if(mock==='wrong')json.actor='other';
        if(mock==='invalid')delete json.periods[5].stats.covered;
        return route.fulfill({response,json});
      }
      return route.continue();
    });
    page=await context.newPage();
    page.setDefaultTimeout(9000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('download',d=>downloads.push(d));
    const el=s=>page.locator(s),click=s=>el(s).first().click();
    const action=k=>'[data-action="ocv-'+k+'"]';
    const board=()=>el('#ocv-board').waitFor();
    const refresh=async()=>{await page.reload();await board()};
    const loaded=page.waitForResponse(base+'/api/outcomes');
    await page.goto(base+'/#outcomes');await board();
    const data=await (await loaded).json(),stats=data.periods.at(-1).stats;
    assert.ok(stats.open>0);assert.equal(stats.confirmed,1);assert.equal(stats.causes.unknown,1);
    assert.equal(await el('.ocv-plot button').count(),6);
    assert.match(await el('#main').innerText(),/合成演练/);
    for(const [width,height] of [[1440,900],[1280,800],[1024,768],[1920,1080]]){
      await page.setViewportSize({width,height});
      const colors=new Set();
      for(const theme of ['light','dark']){
        if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
        await el('html[data-theme='+theme+']').waitFor();
        const geometry=await page.evaluate(async()=>{
          await document.fonts.ready;await new Promise(requestAnimationFrame);
          return {overflow:['html','#main','#ocv-board','.ocv-summary','.ocv-plot','.ocv-evidence'].filter(k=>{
            const node=document.querySelector(k);return node.scrollWidth>node.clientWidth+1;
          }),color:getComputedStyle(document.querySelector('.ocv-summary')).backgroundColor};
        });
        assert.deepEqual(geometry.overflow,[],width+' '+theme);colors.add(geometry.color);
      }
      assert.equal(colors.size,2);
    }
    if(process.env.TL_SHOTS){
      await page.setViewportSize({width:1440,height:900});
      await page.screenshot({path:path.join(process.env.TL_SHOTS,'outcomes.png'),animations:'disabled'});
    }
    await click(action('period')+'[data-key="0"]');
    assert.match(await el('#ocv-records').innerText(),/没有匹配记录/);
    await click(action('period')+'[data-key="5"]');
    const change=async days=>{
      const response=page.waitForResponse(base+'/api/outcomes/report');
      await el('#ocv-days').selectOption(String(days));
      assert.equal((await (await response).json()).days,days);
      await el('#ocv-board:not([aria-busy])').waitFor();
    };
    await change(90);await change(7);
    await el('#ocv-asset').selectOption('training-archive-01');
    assert.match(await el('.ocv-summary').innerText(),/100%/);
    await click(action('cause')+'[data-key="unknown"]');
    await click(action('edit'));
    await el('#ocv-attribute select').selectOption('redeploy');
    await el('#ocv-attribute [name=reference]').fill('SAFE-REF-07');
    await el('#ocv-attribute [name=confirm]').check();
    await click('#ocv-attribute [type=submit]');
    await el(action('cause')+'[data-key=redeploy]').waitFor();
    const [file]=await Promise.all([page.waitForEvent('download'),click(action('export'))]);
    const report=await fs.readFile(await file.path(),'utf8');
    assert.match(file.suggestedFilename(),/演练.*\.md$/);
    assert.match(report,/旧镜像或依赖再次部署/);
    assert.match(report,/7 日跟踪/);
    assert.doesNotMatch(report,/SAFE-REF|private-fixture|演练归档|training-archive|192\.0\.2|CVE-|[a-f0-9]{32}/);
    await file.delete();
    await click('#ocv-records a[href^="#recurrences/detail/"]');
    await page.waitForURL(/#recurrences\/detail/);await el('#main a[href^="#repairs/detail/"]').first().waitFor();
    await page.goBack();await board();
    await click('#ocv-records a[href^="#repairs/detail/"]');
    await page.waitForURL(/#repairs\/detail/);await el('#main h1').first().waitFor();
    await page.goBack();await board();
    mock='reader';await refresh();await click(action('records')+'[data-key=observations]');
    assert.equal(await el(action('edit')+','+action('export')).count(),0);
    for(const mode of ['wrong','invalid']){
      mock=mode;await page.reload();await el('#main .callout.error').waitFor();
      assert.equal(await el('#ocv-board').count(),0);
    }
    mock='revoked';await refresh();await click(action('export'));await el('#main [role=alert]').waitFor();
    assert.equal(await el('#ocv-board').count(),0);
    mock='slow';await click(action('retry'));await board();
    const received=new Promise(resolve=>{hold=resolve});
    await click(action('export'));await received;
    await page.goto(base+'/#hub');await el('#hub-board').waitFor();
    const complete=page.waitForResponse(base+'/api/outcomes/export');
    release();await complete;await page.evaluate(()=>new Promise(requestAnimationFrame));
    assert.equal(downloads.length,1);assert.equal(await el('#ocv-board').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Outcomes Chrome OK · 4 desktop widths × 2 themes · evidence, navigation, attribution, download, permissions, stale responses');
  }catch(error){
    if(page&&!page.isClosed())console.error((await page.locator('#main').innerText().catch(()=>'')).slice(0,750));
    throw error;
  }finally{
    await browser?.close();child.stdin.end();assert.equal((await exited)[0],0);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
