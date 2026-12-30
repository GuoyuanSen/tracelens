// Real Chrome, a disposable loopback Application and synthetic records only.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');
const assert=require('node:assert/strict');

const server=spawn('python3',['-Bu','-c',String.raw`
import json, sys
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, \
        patch('socket.create_connection', side_effect=AssertionError('unexpected outbound call')) as calls:
    app = server.app = Application(Storage(root))
    app.post('/api/sources/offline', dict(offline=True))
    app.post('/api/mode', dict(mode='demo'))
    app.post('/api/vulns/demo', dict(scope=DEMO_SOURCE, confirm=True))
    app.get('/api/ownership')
    Thread(target=server.serve_forever, daemon=True).start()
    print(server.server_port)
    try:
        for line in sys.stdin:
            assert line.strip() in ('readonly','edit')
            roles = ['auditor'] if line.strip() == 'readonly' else []
            with app.desk.connect(True) as db:
                db.execute('INSERT OR REPLACE INTO desk.members VALUES (?,?,?,?)',('local',json.dumps(roles),'',1))
            print('ready')
    finally:
        server.shutdown()
    calls.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'},
  stdio:['pipe','pipe','inherit']});

async function layout(page){
  for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768],[760,900],[390,844]]){
    await page.setViewportSize({width,height});
    for(const theme of ['light','dark']){
      const result=await page.evaluate(theme=>{
        document.documentElement.dataset.theme=theme;
        const selectors=['#owv-board','.owv-head','.owv-card','.owv-fields','.owv-metrics','.owv-grid','.owv-summary',
          '.owv-steps','.owv-toolbar','.owv-options','.owv-log','.owv-table td','.owv-table th','.owv-line'];
        if(innerWidth>=1000)selectors.push('#owv-board .table-wrap');
        const bad=[...document.querySelectorAll(selectors.join(','))].filter(e=>e.scrollWidth>e.clientWidth+1);
        const filter=document.querySelector('#owv-filter');
        if(innerWidth>=1000&&filter&&filter.clientHeight>45)bad.push(filter);
        return {overflow:document.documentElement.scrollWidth-innerWidth,layout:getComputedStyle(document.querySelector('#owv-board')).display,
          bad:bad.map(e=>[e.className||e.tagName,e.scrollWidth,e.clientWidth,e.innerText.slice(0,32)])};
      },theme);
      const message=JSON.stringify({width,theme,result});
      assert.equal(result.layout,'grid',message);
      assert.ok(result.overflow<=1,message);
      assert.deepEqual(result.bad,[],message);
    }
  }
  await page.setViewportSize({width:1280,height:720});
}

(async()=>{
  let browser,page;
  const stopped=once(server,'exit');
  const read=()=>Promise.race([once(server.stdout,'data').then(([chunk])=>chunk.toString().trim()),
    stopped.then(()=>{throw Error('Temporary server exited')})]);
  const role=async name=>{const ready=read();server.stdin.write(name+'\n');assert.equal(await ready,'ready')};
  try{
    const port=Number(await read());
    assert.ok(port>0&&Number.isInteger(port));
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const context=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:'block'});
    const errors=[];
    await context.route('**/*',route=>{
      if(new URL(route.request().url()).origin===base)return route.continue();
      errors.push('unexpected external request');
      return route.abort();
    });
    page=await context.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',dialog=>dialog.accept());
    const el=selector=>page.locator(selector);
    const show=selector=>el(selector).first().waitFor();
    const click=selector=>el(selector).first().click();
    const text=async(selector,s)=>{await el(selector).filter({hasText:s}).first().waitFor()};
    const button=name=>'[data-action="owv-'+name+'"]';
    const send=name=>click('#owv-'+name+' button[type=submit]');
    const absent=async selector=>assert.equal(await el(selector).count(),0,selector);
    const response=async(action,fn,status=200)=>{
      const [r]=await Promise.all([page.waitForResponse(base+'/api/ownership'+(action?'/'+action:'')),fn()]);
      const result=await r.json();
      assert.equal(r.status(),status,action+' '+(result.error||''));
      return result;
    };
    const open=hash=>page.goto(base+'/#ownership'+hash);
    const summary=await response('',()=>open(''));
    await show('.owv-assets');
    assert.equal(summary.items.length,4);
    assert.ok(summary.demo&&summary.can_manage);
    const asset=summary.items.find(i=>i.asset_id==='synthetic-192.0.2.10');
    const href='#ownership/detail/'+asset.id;
    const checkAsset=()=>click('.owv-assets a[href="'+href+'"]');
    const goImport=()=>click('.owv-head a[href="#ownership/import"]');
    await text('.owv-head','合成演练');
    await text('.owv-metrics','0%');
    await goImport();
    await show('#owv-columns');
    await layout(page);
    await click(button('sample'));
    const content=await el('#owv-columns textarea').inputValue();
    const csv=content.replace('工号','内部编号').replace('财务系统组','<mark>财务系统组</mark>')+'\n'+
      Array.from({length:9},(_,i)=>'D04,研发组,U0'+i+',合成成员'+i+',,,').join('\n');
    const file=(name,data)=>el('#owv-file').setInputFiles({name,mimeType:'text/plain',buffer:Buffer.from(data)});
    await file('broken.csv','a,a\n1,1');
    await page.waitForFunction(()=>document.querySelector('#owv-columns textarea').value.startsWith('a,a'));
    await response('columns',()=>send('columns'),400);
    await text('.owv-alert','表头');
    await file('synthetic.csv',csv);
    await page.waitForFunction(()=>document.querySelector('#owv-columns textarea').value.includes('内部编号'));
    const columns=await response('columns',()=>send('columns'));
    assert.equal(columns.total,13);
    await show('#owv-preview');
    await layout(page);
    const select=el('#owv-preview select[name=person_id]');
    await select.selectOption('姓名');
    await send('preview');
    await text('.owv-alert','不同');
    await select.selectOption('内部编号');
    const projection=await response('preview',()=>send('preview'));
    assert.deepEqual(projection.stats,{added:13,removed:0,duplicates:0,matched:3,ambiguous:1,stale:0});
    await show('#owv-import');
    await text('.owv-directory','标识不足');
    await absent('#owv-board mark');
    await click(button('next'));
    assert.equal(await el('.owv-directory tbody tr').count(),3);
    await click(button('prev'));
    await layout(page);
    await click(button('remap'));
    assert.equal(await select.inputValue(),'内部编号');
    await send('preview');
    await el('#owv-import input[type=checkbox]').check();
    const imported=await response('import',()=>send('import'));
    assert.equal(imported.rev,1);
    await show('.owv-assets');
    await text('.owv-assets','待消歧');
    await layout(page);
    if(process.env.TL_SHOTS)await page.screenshot({path:path.join(process.env.TL_SHOTS,'ownership.png'),animations:'disabled'});
    await el('#owv-filter input').fill('E02');
    assert.equal(await el('.owv-assets tbody tr').count(),1);
    await click(button('reset'));
    await el('#owv-filter select').selectOption('blocked');
    await text('.owv-assets','待核实终端');
    await click(button('reset'));
    await checkAsset();
    await show('#owv-confirm textarea');
    assert.equal(await el('.owv-option input').count(),2);
    await absent('.owv-option input:checked');
    await layout(page);
    await click('.owv-source');
    await page.waitForURL(base+'/#assets/detail/'+asset.id);
    await text('.agv-profile','财务报表服务');
    await page.goBack();
    await show('#owv-confirm textarea');
    const choose=async()=>{
      await el('#owv-confirm input[value="E02"]').check();
      await el('#owv-confirm textarea').fill('按合成工号 E02 核对 <mark>测试</mark>');
    };
    await choose();
    const confirmed=await response('confirm',()=>send('confirm'));
    assert.equal(confirmed.id,asset.id);
    await text('.owv-current','E02');
    await page.reload();
    await text('.owv-current','基础平台组');
    await absent('#owv-board mark');
    await el('#owv-revoke textarea').fill('核实变更后撤销');
    await role('readonly');
    await response('revoke',()=>send('revoke'),403);
    await text('.owv-head','只读');
    await absent('#owv-board textarea,#owv-board button[type=submit]');
    await click('.owv-head a[href="#ownership"]');
    await text('.owv-metrics','25%');
    await absent('.owv-head a[href="#ownership/import"]');
    await open('/import');
    await text('.callout.error','只可查看');
    await role('edit');
    await page.reload();
    await show('#owv-columns');
    await click('.owv-head a[href="#ownership"]');
    await checkAsset();
    await el('#owv-revoke textarea').fill('核实变更后撤销');
    const revoked=await response('revoke',()=>send('revoke'));
    assert.equal(revoked.rev,3);
    await show('#owv-confirm textarea');
    await click('.owv-head a[href="#ownership"]');
    await click('.owv-toolbar a[href="#ownership/audit"]');
    await text('.owv-log','核实变更后撤销');
    await text('.owv-log','按合成工号');
    await absent('#owv-board mark');
    await layout(page);
    await click('.owv-toolbar a[href="#ownership/directory"]');
    await text('.owv-directory','标识不足');
    await el('#owv-filter select').selectOption('weak');
    assert.equal(await el('.owv-directory tbody tr').count(),1);
    await text('.owv-directory','林远');
    await absent('.owv-directory a');
    console.log('Chrome: CSV mapping, preview, identity checks, audit, role revocation, navigation and themes OK');
    await goImport();
    const json=JSON.stringify([{org_id:'A',org_name:'测试组织',person_id:'U9',person_name:'甲',asset_id:asset.asset_id}]);
    await file('snapshot.json',json);
    await page.waitForFunction(()=>document.querySelector('#owv-columns textarea').value.startsWith('['));
    await send('columns');
    await el('#owv-preview input[name=version]').fill('1');
    await response('preview',()=>send('preview'),409);
    await text('.owv-alert','版本冲突');
    await el('#owv-preview input[name=version]').fill('2');
    const next=await response('preview',()=>send('preview'));
    assert.equal(next.stats.removed,13);
    await el('#owv-change').selectOption('removed');
    await text('.owv-directory','E02');
    await text('.owv-directory','移除');
    await el('#owv-change').selectOption('added');
    assert.equal(await el('.owv-directory tbody tr').count(),1);
    await text('.owv-directory','U9');
    await click(button('remap'));
    // A late preview must not restore imported data in another view.
    let release,arrive;
    const paused=new Promise(resolve=>{release=resolve}),waiting=new Promise(resolve=>{arrive=resolve});
    await page.route('**/api/ownership/preview',async route=>{
      const result=await route.fetch();
      arrive();await paused;await route.fulfill({response:result});
    },{times:1});
    await send('preview');await waiting;
    await click('.owv-head a[href="#ownership"]');
    await show('.owv-assets');
    await response('preview',()=>release());
    await page.waitForLoadState('networkidle');
    await absent('#owv-import');
    await text('.owv-assets','待消歧');
    await page.route('**/api/ownership',async route=>{
      const r=await route.fetch();
      const data=await r.json();
      delete data.items;
      await route.fulfill({json:data});
    },{times:1});
    await click(button('refresh'));
    await text('.callout.error','不完整');
    await absent('.owv-metrics');
    await page.reload();
    await show('.owv-assets');
    await click('[data-action="live-mode"]');
    await page.waitForURL(base+'/#home');
    await show('.wb-help summary');
    await click('.wb-help summary');
    await show('[data-action="ic-demo"]');
    const live=await response('',()=>open(''));
    assert.equal(live.scope,'local://offline');
    assert.deepEqual([live.items,live.rows,live.history],[[],[],[]]);
    await text('.owv-metrics','—');
    await text('.owv-empty','暂无资产');
    await goImport();
    await show('#owv-columns');
    await absent(button('sample'));
    assert.deepEqual(errors,[]);
    console.log('Chrome: JSON version conflict, late response, unavailable metrics and demo isolation OK');
  }catch(err){
    if(page)console.error(page.url(),(await page.locator('#main').innerText().catch(()=>'')).slice(-700));
    console.error(err);process.exitCode=1;
  }finally{
    server.stdin.end();await browser?.close();
    const [code]=await stopped;
    if(code!==0)process.exitCode=1;
  }
})();
