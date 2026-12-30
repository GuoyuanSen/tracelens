// Real installed Chrome, disposable profile and local-only synthetic service.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');
const {chromium}=require('playwright-core');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const server=spawn('python3',['-Bsu','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import time
from tracelens.server import Application,Handler,ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.demo import DEMO_SOURCE as scope

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as http, \\
     patch('socket.getaddrinfo',side_effect=AssertionError('unexpected DNS')) as dns, \\
     patch('socket.socket.connect',side_effect=AssertionError('unexpected connection')) as net:
    app=http.app=Application(Storage(root))
    app.post('/api/mode',dict(mode='demo'))
    app.post('/api/vulns/demo',dict(scope=scope,confirm=True))
    row=next(r for r in app.vulns.store.list(scope) if r['asset_id'].endswith('.10') and r['fixed_version'])
    order=app.post('/api/repairs/create',dict(scope=scope,vid=row['id'],rev=row['rev'],assignee='local',goal='演练任务'))
    job=next(j for j in app.desk.dashboard(scope)['jobs'] if j['id']==order['job'])
    app.desk.dispatch('act',dict(scope=scope,id=job['id'],revision=job['rev'],action='submit',
                                 performed=int(time.time())-60,note='演练回执'))
    order=app.post('/api/repairs/detail',dict(scope=scope,id=order['id']))
    ticket=app.get('/api/tickets')
    app.post('/api/tickets/link',dict(scope=scope,actor='local',workspace=ticket['workspace'],id=order['id'],
        rev=0,order_rev=order['rev'],confirm=True,ref='OPS-42',binding=None,binding_rev=None,task='review'))
    Thread(target=http.serve_forever,daemon=True).start()
    print(http.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        http.shutdown()
    dns.assert_not_called()
    net.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  const exited=once(server,'exit');
  let browser,page,release;
  try{
    const port=Number(await Promise.race([once(server.stdout,'data').then(([b])=>b.toString().trim()),
      exited.then(()=>{throw Error('Temporary service unavailable')})]));
    assert.ok(port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const ctx=await browser.newContext({viewport:{width:1440,height:900},locale:'zh-CN',timezoneId:'UTC',
      serviceWorkers:'block',acceptDownloads:false});
    const errors=[];
    let mock='',held;
    await ctx.route('**/*',async route=>{
      const req=route.request(),url=new URL(req.url()),api=url.pathname;
      if(url.origin!==base||(req.method()!=='GET'&&(!/^\/api\/(feeds\/(preview|commit|page)|repairs\/detail)$/.test(api)
        ||!req.postDataJSON().scope?.startsWith('demo:')))){
        errors.push('unexpected '+api);return route.abort();
      }
      if(mock==='revoked'&&api==='/api/feeds/commit')return route.fulfill({status:403,json:{error:'权限已撤销'}});
      if(mock==='late'&&api==='/api/feeds/preview'){
        const response=await route.fetch();
        await new Promise(resolve=>{release=resolve;held()});
        return route.fulfill({response});
      }
      if(mock&&api==='/api/feeds'){
        const response=await route.fetch(),json=await response.json();
        if(mock==='reader')json.can_manage=false;
        if(mock==='other')json.actor='other';
        if(mock==='missing')delete json.channels[0].applied;
        return route.fulfill({response,json});
      }
      return route.continue();
    });
    page=await ctx.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror',error=>errors.push(error.message));
    const el=s=>page.locator(s),click=s=>el(s).first().click();
    const action=(key,kind='')=>'[data-action="fdv-'+key+'"]'+(kind?'[data-kind="'+kind+'"]':'');
    const ready=()=>el('#fdv-board:not([inert]) #fdv-list').waitFor();
    const send='#fdv-input [type=submit]',accept='#fdv-confirm [type=submit]';
    const preview=async()=>{await click(send);await el('#fdv-confirm').waitFor()};
    const commit=async()=>{
      await el('#fdv-confirm input').check();
      const reply=page.waitForResponse(base+'/api/feeds/commit');
      await click(accept);const result=await reply;
      assert.equal(result.status(),200);await ready();return result.json();
    };
    const grant=async kind=>{
      await click(action('grant',kind));
      await el('[name=source]').fill('lab-'+kind);await el('[name=reference]').fill('AUTH-001');
      await preview();await commit();await el(action('ingest',kind)).waitFor();
    };
    const reload=async()=>{await page.reload();await ready()};
    await page.goto(base+'/#feeds');await ready();
    assert.equal(await el(action('grant')).count(),3);
    await grant('cmdb');
    await click(action('ingest','cmdb'));
    await el('#fdv-content').fill('{wrong');await click(send);await el('#fdv-error:not(:empty)').waitFor();
    await click(action('sample'));
    const sample=JSON.parse(await el('#fdv-content').inputValue());
    const good=sample.records[0],other={...good,key:'CI-20',asset_id:'synthetic-192.0.2.20',observed:good.observed-1};
    const batch={...sample,records:[good,good,{...other,asset_id:'missing-host'}]};
    await el('#fdv-file').setInputFiles({name:'fixture.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(batch))});
    await preview();
    assert.equal(await el('.fdv-preview li').count(),3);
    await click(action('edit'));assert.equal(JSON.parse(await el('#fdv-content').inputValue()).records.length,3);
    await preview();
    const result=await commit();
    assert.deepEqual(result.stats,{applied:1,duplicate:1,historical:0,isolated:1,late:0});
    await click('[data-view=issues]');await click(action('retry'));
    await el('#fdv-content').fill(JSON.stringify({...sample,records:[other]}));
    await preview();assert.match(await el('.fdv-preview').innerText(),/迟到/);
    assert.equal((await commit()).stats.applied,1);
    await click('[data-view=issues]');await el('#fdv-list .fdv-empty').waitFor();
    await click('[data-view=records]');await click('#fdv-list a[href^="#ownership/detail/"]');
    await page.waitForURL(/#ownership\/detail/);await el('#owv-board').waitFor();
    await page.goBack();await ready();
    for(const kind of ['ticket','retest']){
      await grant(kind);await click(action('ingest',kind));await click(action('sample'));
      await preview();assert.equal((await commit()).stats.applied,1);
    }
    await click('#fdv-list a[href^="#tickets/detail/"]');await page.waitForURL(/#tickets\/detail/);
    await el('.tkv-result').waitFor();assert.match(await el('.tkv-result').innerText(),/处理中|进行中/);
    await page.goBack();await ready();
    await click('#fdv-list a[href^="#repairs/detail/"]');await page.waitForURL(/#repairs\/detail/);
    await el('#main').getByText(/人工复核/).first().waitFor();
    await page.goBack();await ready();
    for(const [width,height] of [[1024,768],[1280,800],[1440,900],[1920,1080]]){
      await page.setViewportSize({width,height});
      const colors=new Set();
      for(const theme of ['dark','light']){
        if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
        await el('html[data-theme='+theme+']').waitFor();
        const layout=await page.evaluate(async()=>{
          await document.fonts.ready;await new Promise(requestAnimationFrame);
          return {color:getComputedStyle(document.querySelector('.fdv-channel')).backgroundColor,
            overflow:[...document.querySelectorAll('html,#main,#fdv-board,.fdv-grid,.fdv-channel,.fdv-rows li,.fdv-line')]
              .filter(n=>n.scrollWidth>n.clientWidth+1).map(n=>n.className||n.id)};
        });
        assert.deepEqual(layout.overflow,[],width+' '+theme);
        colors.add(layout.color);
      }
      assert.equal(colors.size,2);
    }
    await el('#fdv-filter').selectOption('ticket');await ready();assert.equal(await el('.fdv-rows li').count(),1);
    await click('[data-view=audit]');await el('.fdv-audit').waitFor();assert.match(await el('.fdv-audit').innerText(),/AUTH-001/);
    await click(action('revoke','ticket'));await el('[name=reference]').fill('REVOKE-1');await preview();await commit();
    assert.equal(await el(action('ingest','ticket')).count(),0);
    assert.match(await el('.fdv-ticket').innerText(),/已撤权/);
    mock='reader';await reload();
    assert.match(await el('#fdv-board header').innerText(),/只读/);
    for(const op of ['ingest','grant','revoke'])assert.equal(await el(action(op)).count(),0);
    for(const mode of ['other','missing']){
      mock=mode;await page.reload();await el('#main .callout.error').waitFor();
      assert.equal(await el('#fdv-board').count(),0);
    }
    mock='revoked';await reload();
    await click(action('ingest','cmdb'));await click(action('sample'));await preview();
    await el('#fdv-confirm input').check();await click(accept);
    await el('#fdv-board [role=alert]').filter({hasText:'权限已撤销'}).waitFor();
    assert.equal(await el('#fdv-confirm').count(),0);
    mock='late';await reload();
    const started=new Promise(resolve=>{held=resolve});
    await click(action('ingest','cmdb'));await click(action('sample'));await click(send);await started;
    await page.goto(base+'/#hub');await el('#hub-board').waitFor();
    const complete=page.waitForResponse(base+'/api/feeds/preview');
    release();await complete;await page.evaluate(()=>new Promise(requestAnimationFrame));
    assert.equal(await el('#fdv-board').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Feeds Chrome OK · 4 desktop widths × 2 themes · file, retry, audit, projections, permissions, stale responses');
  }catch(error){
    if(page&&!page.isClosed())console.error((await page.locator('#main').innerText().catch(()=>'')).slice(0,900));
    throw error;
  }finally{
    release?.();await browser?.close();server.stdin.end();assert.equal((await exited)[0],0);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
