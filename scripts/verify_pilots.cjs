// Synthetic inputs only. A fresh offline server and disposable Chrome context per run.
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
with TemporaryDirectory() as folder, ThreadingHTTPServer(('127.0.0.1',0), Handler) as server, \\
     patch('tracelens.watch.Watch.start'), \\
     patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS lookup')) as dns, \\
     patch('socket.socket.connect', side_effect=AssertionError('unexpected outbound connection')) as net:
    server.app=Application(Storage(folder))
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        input()
    finally:
        server.shutdown()
    dns.assert_not_called()
    net.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

const row={
  case:'C00001',operator:'P001',source:'S01',reviewer1:'P003',reviewer2:'P004',arbitrator:null,
  seconds:100,wait:20,pages:3,reentry:1,arm:'baseline',stage:'field',task:'fix',risk:'high',sample:'natural',
  link:'manual',retest:'passed',recommendation:'close',intervene:'no',reason:'none',observation:'pending',
  first:'ready',second:'ready',ruling:null
};
(async()=>{
  let browser,page;
  const exit=once(child,'exit');
  try{
    const port=Number(await Promise.race([once(child.stdout,'data').then(([chunk])=>chunk.toString().trim()),
      exit.then(()=>{throw Error('Server failed to start')})]));
    assert.ok(port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:[
      '--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context=await browser.newContext({viewport:{width:1440,height:900},timezoneId:'UTC',locale:'zh-CN',
      serviceWorkers:'block',acceptDownloads:true});
    let mock='',release,hold,imports=0;
    const errors=[],downloads=[];
    await context.route('**/*',async route=>{
      const request=route.request(),url=new URL(request.url());
      if(url.origin!==base||request.method()!=='GET'&&(!/^\/api\/pilots\/(exercise|authorize|import|observe|feedback|export|revoke)$/.test(url.pathname)||
          request.postDataJSON().scope!=='local://offline')){
        errors.push('Unexpected request '+url.pathname);return route.abort();
      }
      if(url.pathname==='/api/pilots/import')imports++;
      if(mock==='revoked'&&url.pathname==='/api/pilots/export')
        return route.fulfill({status:403,json:{error:'导出权限已撤销'}});
      if(mock==='slow'&&url.pathname==='/api/pilots/export'){
        const response=await route.fetch();hold();
        await new Promise(resolve=>{release=resolve});
        return route.fulfill({response});
      }
      if(mock&&url.pathname==='/api/pilots'){
        const response=await route.fetch(),json=await response.json();
        if(mock==='reader'){json.can_write=false;json.can_export=false;delete json.teams[0].batches}
        if(mock==='wrong')json.actor='other';
        if(mock==='invalid')delete json.teams[0].groups[0].new.unsafe;
        if(mock==='stale')json.revision='0'.repeat(64);
        return route.fulfill({response,json});
      }
      return route.continue();
    });
    page=await context.newPage();
    page.setDefaultTimeout(6500);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('download',d=>downloads.push(d));
    const el=s=>page.locator(s),click=s=>el(s).first().click(),action=k=>'[data-action="ptv-'+k+'"]';
    const field=name=>el('#dialog [name="'+name+'"]');
    const board=()=>el('#ptv-board').waitFor();
    const reload=async()=>{await page.reload();await board()};
    const submit=async()=>{await field('confirm').check();await click('#dialog [type=submit]')};
    const closed=()=>el('#dialog[open]').waitFor({state:'hidden'});
    const download=async fn=>{
      const [file]=await Promise.all([page.waitForEvent('download'),fn()]);
      const result=JSON.parse(await fs.readFile(await file.path(),'utf8'));await file.delete();
      return result;
    };
    async function layout(label){
      for(const [width,height] of [[1440,900],[1280,800],[1024,768],[1920,1080]]){
        await page.setViewportSize({width,height});
        const colors=new Set();
        for(const theme of ['light','dark']){
          if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
          await el('html[data-theme='+theme+']').waitFor();
          const geometry=await page.evaluate(async()=>{
            await document.fonts.ready;await new Promise(requestAnimationFrame);
            const nodes=['html','#main','#ptv-board','.ptv-metrics','.ptv-verdict','.ptv-status','.page-heading'];
            return {overflow:nodes.filter(k=>{
              const node=document.querySelector(k);return node.scrollWidth>node.clientWidth+1;
            }),color:getComputedStyle(document.querySelector('.ptv-verdict')).backgroundColor};
          });
          assert.deepEqual(geometry.overflow,[],label+' '+width+' '+theme);colors.add(geometry.color);
          if(process.env.TL_SHOTS&&width===1440){
            await page.mouse.move(0,0);
            await page.evaluate(()=>document.fonts.ready);
            await page.screenshot({path:path.join(process.env.TL_SHOTS,'pilots-'+label+'-'+theme+'.png'),animations:'disabled',caret:'hide'});
          }
        }
        assert.equal(colors.size,2);
      }
    }
    await page.goto(base+'/#pilots');await board();
    assert.match(await el('#main').innerText(),/暂无真实试点数据/);
    await layout('empty');
    await click(action('exercise'));await el('#ptv-team').waitFor();
    assert.match(await el('.ptv-verdict').innerText(),/合成演练.*仅供练习/);
    assert.equal(await el(action('authorize')+','+action('export')).count(),0);
    await layout('synthetic');
    await el('#ptv-team').selectOption('X002');
    await el('#ptv-group').selectOption('1');
    assert.match(await el('#main').innerText(),/特选反例单列/);
    await reload();assert.equal(await el('#ptv-team').count(),0);
    await click(action('authorize'));
    await field('code').fill('T001');await field('grant').fill('G00001');
    await field('expires').fill(new Date(Date.now()+86400000).toISOString().slice(0,16));
    await field('method').selectOption('crossover');await field('allow_export').check();
    await submit();await closed();
    const template=await download(()=>click(action('template')));
    assert.equal(template.team,'T001');
    assert.deepEqual(Object.keys(template.rows[0]).sort(),Object.keys(row).sort());
    await click(action('record'));
    for(const [k,v] of Object.entries(row)){
      if(v===null)continue;
      if(await field(k).evaluate(e=>e.tagName==='SELECT'))await field(k).selectOption(v);
      else await field(k).fill(String(v));
    }
    await submit();await closed();
    const upload=rows=>field('file').setInputFiles({name:'fixture.json',mimeType:'application/json',
      buffer:Buffer.from(JSON.stringify({...template,rows}))});
    await click(action('import'));
    await upload([{...row,email:'PRIVATE'}]);await submit();
    await el('#ptv-import [role=alert]:not(:empty)').waitFor();assert.equal(imports,1);
    await upload([{...row,arm:'new',seconds:65,operator:'P002',link:'auto',retest:'expired'}]);
    await submit();await closed();assert.equal(imports,2);
    assert.match(await el('.ptv-verdict').innerText(),/暂停扩大使用/);
    assert.match(await el('.ptv-ledger').innerText(),/65 \/ 20/);
    await click(action('detail'));await click(action('cancel'));
    await click(action('observe'));await field('observation').selectOption('clear');await submit();await closed();
    await click(action('feedback'));await field('w2').check();await field('w3').check();
    await field('renew').selectOption('yes');await submit();await closed();
    await click(action('export'));
    const doc=await download(submit);
    assert.equal(doc.report.batches.length,2);assert.equal(doc.report.unsafe,1);
    assert.equal(doc.report.batches[1].rows[0].observation,'clear');
    assert.equal(doc.report.adopted,true);assert.equal(doc.production_approved,false);
    assert.doesNotMatch(JSON.stringify(doc),/G00001|PRIVATE|local:\/\/|workspace/);
    mock='reader';await reload();
    assert.equal(await el(action('export')+','+action('record')+','+action('authorize')+',.ptv-ledger').count(),0);
    for(const mode of ['wrong','invalid']){
      mock=mode;await page.reload();await el('#main [role=alert]').waitFor();
      assert.equal(await el('#ptv-board').count(),0);
    }
    for(const mode of ['revoked','stale']){
      mock='';await reload();mock=mode;
      await click(action('export'));await submit();await el('#main [role=alert]').waitFor();
      assert.equal(await el('#ptv-board').count(),0);
    }
    mock='';await reload();
    const held=new Promise(resolve=>{hold=resolve});mock='slow';
    await click(action('export'));await submit();await held;
    await page.evaluate(()=>{location.hash='hub'});await el('#hub-actions').waitFor();
    const late=page.waitForResponse(base+'/api/pilots/export');
    release();await late;mock='';await page.goBack();await board();
    assert.equal(downloads.length,2);
    await click(action('revoke'));await submit();await closed();
    assert.equal(await el(action('export')+',.ptv-ledger').count(),0);
    assert.match(await el('#main').innerText(),/已撤权/);
    assert.deepEqual(errors,[]);
    console.log('Pilots Chrome passed: two themes, four widths, consent, batches, evidence, export, isolation and late responses.');
  }catch(error){
    if(page)console.error((await page.locator('body').innerText()).slice(-950));
    throw error;
  }finally{
    await browser?.close();child.stdin.end('\n');
    const [code]=await exit;assert.equal(code,0);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
