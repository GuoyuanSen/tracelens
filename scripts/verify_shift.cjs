// Chrome and playwright-core. Disposable loopback service, no external calls.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs/promises');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const service=spawn('python3',['-Bsu','-c',`
import json, time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server, \\
        patch('socket.getaddrinfo',side_effect=AssertionError('DNS')) as dns, \\
        patch('socket.socket.connect',side_effect=AssertionError('outbound')) as outbound:
    base=int(time.time())
    app=server.app=Application(Storage(tmp))
    app.post('/api/mode',dict(mode='demo'))
    def post(name,**args):
        return app.post('/api/'+name,dict(scope=DEMO_SOURCE,**args))
    with patch('time.time',return_value=base-10800):
        post('vulns/demo',confirm=True)
        rows=app.get('/api/vulns')['items']
        row=next(r for r in rows if r['cve']=='CVE-2099-0003')
        order=post('repairs/create',vid=row['id'],rev=row['rev'],assignee='local',
                   goal='CHG-012 · 仅限合成窗口',minutes=60)
        job=next(j for j in app.get('/api/desk')['jobs'] if j['id']==order['job'])
        post('desk/act',id=job['id'],revision=job['rev'],action='submit',performed=base-10900,
             note='合成回执正文不可进入队列')
        post('governance/demo',confirm=True)
        sample=next(r for r in rows if r['cve']=='CVE-2099-0005')
        post('governance/apply',vid=sample['id'],rev=sample['rev'],kind='pause',
             responsible='演练组',reason='等待维护窗口',controls='每日核对',
             review_at=base+3600,until=base+7200,reviewers=['local'])
    app.post('/api/mode',dict(mode='live'))
    Thread(target=server.serve_forever,daemon=True).start()
    print(json.dumps(dict(port=server.server_port,order=order['id'],due=order['due'])))
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
    outbound.assert_not_called()
    dns.assert_not_called()
`],{cwd:path.join(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  const stop=once(service,'exit'),errors=[];
  try{
    const info=JSON.parse(await Promise.race([once(service.stdout,'data').then(([b])=>String(b)),
      stop.then(()=>{throw Error('Temporary server exited')})]));
    const base='http://127.0.0.1:'+info.port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    page=await browser.newPage({locale:'zh-CN',timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
    page.setDefaultTimeout(8000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
    const writes=[];
    await page.route('**/*',r=>{
      const url=new URL(r.request().url());
      if(url.origin!==base){errors.push('External request');return r.abort()}
      if(/^\/api\/(?:desk\/act|supplements\/(?:act|create))$/.test(url.pathname))writes.push(url.pathname);
      return r.continue();
    });
    const el=s=>page.locator(s);
    const see=s=>el(s).waitFor();
    const absent=async s=>assert.equal(await el(s).count(),0,s);
    const read=s=>el(s).innerText();
    const go=hash=>page.goto(base+'/#'+hash);
    const press=key=>page.keyboard.press(key);
    const action=k=>el('[data-action="'+k+'"]');
    const row=i=>'.ibx-row[data-id="'+i.id+'"]';
    const result=async(name,fn)=>{
      const [r]=await Promise.all([page.waitForResponse(base+'/api/'+name),fn()]);
      assert.ok(r.ok(),name);
      return r.json();
    };
    async function layout(name,selector){
      await see(selector);
      for(const [width,height] of [[1280,720],[1440,900],[1920,1080]])for(const theme of ['dark','light']){
        await page.setViewportSize({width,height});
        await page.evaluate(async theme=>{
          document.documentElement.dataset.theme=theme;
          window.scrollTo(0,0);
          await document.fonts.ready;
          await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
        },theme);
        const failures=await page.evaluate(selector=>{
          const checked='#main,.wb-overview,.wb-first,.wb-metrics,.wb-records,.ibx-row,#ibx-detail,.ibx-head,dialog[open]';
          const overflow=[document.documentElement,...document.querySelectorAll(checked)]
            .filter(n=>n.scrollWidth>n.clientWidth+1).map(n=>n.id||n.className||n.tagName);
          const rect=document.querySelector(selector).getBoundingClientRect();
          if(rect.bottom>innerHeight||rect.top<0)overflow.push(selector);
          return overflow;
        },selector);
        assert.deepEqual(failures,[],[name,width,height,theme,failures].join(' '));
        if(process.env.TL_SHOTS&&width===1440){
          await fs.mkdir(process.env.TL_SHOTS,{recursive:true});
          await page.screenshot({path:path.join(process.env.TL_SHOTS,'shift-'+name+'-'+theme+'.png'),animations:'disabled'});
        }
      }
    }

    await go('home');
    await layout('welcome','.tl-demos [href="#fusion/import"]');
    await el('.tl-demos a').press('Enter');
    await see('#dialog[open] #fx-import');
    await press('Escape');
    await go('home');
    page.once('dialog',d=>d.accept());
    await el('.tl-demos [data-action=ic-demo]').click();
    await see('#ic-detail');
    const work=await result('workspace',()=>go('home'));
    const orders=work.inbox.items.filter(i=>i.source_id===info.order);
    assert.equal(orders.length,1);
    const order=orders[0],approval=work.inbox.items.find(i=>i.kind==='approval');
    assert.ok(order.supplement&&approval);
    assert.doesNotMatch(JSON.stringify(work.inbox),/仅限合成窗口|合成回执正文|CVE-2099/);
    assert.equal(work.inbox.counts.all,work.inbox.items.length);
    await el('#wb-role').selectOption('operator');
    await absent('#tl-detail,.wb [data-action^=dk-],.wb-help[open]');
    assert.equal(await el('.wb-first').getAttribute('href'),'#inbox/item/'+order.id);
    for(const word of ['CHG-012',order.risk,order.action,'第 1 轮','经办人 local','逾期'])
      assert.ok((await read('.wb-first')).includes(word),word);
    await layout('focus','.wb-action');

    await action('tl-records').press('Enter');
    await absent('.wb-first');
    const job=el('.tl-job[data-id="'+approval.source_id+'"]');
    await job.click();
    const vote='#tl-detail [data-action=dk-approve]';
    assert.equal(await el(vote).getAttribute('data-id'),approval.source_id);
    await el(vote).press('Enter');
    const code='TL-'+approval.source_id.slice(0,7).toUpperCase();
    assert.ok((await read('#dk-act')).includes(code));
    assert.match(await read('#dk-act'),/第 1 轮.*经办人 local/);
    assert.match(await read('#dk-act'),/截止[\s\S]*批准例外不代表漏洞已修复/);
    assert.doesNotMatch(await read('#dk-act'),/CHG-012/);
    await press('Escape');
    await action('tl-focus').click();
    await absent('#tl-detail,.wb [data-action^=dk-]');
    await el('.wb-first').press('Enter');
    await see(row(order)+'[aria-pressed=true]');
    assert.equal(await el('#ibx-detail a').getAttribute('href'),'#repairs/detail/'+info.order);
    assert.match(await read('#ibx-detail'),/CHG-012[\s\S]*风险尚未排除[\s\S]*补充复测报告/);
    await layout('inbox','#ibx-detail [data-action=request-supplement]');
    await el('.ibx-about summary').press('Enter');
    assert.match(await read('.ibx-about'),/只计一次待补证/);
    await press('Escape');
    await el(row(order)).press('End');
    await press('Home');
    await see('.ibx-row:first-child[aria-pressed=true]:focus');
    await el(row(order)).click();
    await press('ArrowRight');
    await see('#ibx-detail a:focus');
    await press('ArrowLeft');
    await see(row(order)+':focus');

    // Deliver a real options response after the user has changed rows.
    let release,received;
    const delayed=new Promise(done=>{release=done}),started=new Promise(done=>{received=done});
    const options=base+'/api/supplements/options';
    await page.route(options,async route=>{
      const response=await route.fetch();
      received();
      await delayed;
      await route.fulfill({response});
    },{times:1});
    const request=action('request-supplement');
    await request.click();
    await started;
    await el(row(approval)).click();
    await result('supplements/options',release);
    await page.evaluate(()=>new Promise(requestAnimationFrame));
    await absent('dialog[open],#ibx-detail [data-order]');
    assert.equal(await el('#ibx-detail a').getAttribute('href'),'#desk/task/'+approval.source_id);
    assert.ok((await read('#ibx-detail')).includes(code));
    assert.deepEqual(writes,[]);
    await el(row(order)).click();
    await request.press('Enter');
    await layout('handoff','#tl-supplement [type=submit]');
    const preview=await read('#tl-supplement');
    for(const word of ['CHG-012',info.order.slice(0,8),'第 1 轮','经办人','原工单截止','期限不变',order.risk])
      assert.ok(preview.includes(word),word);
    const refresh=page.waitForResponse(base+'/api/inbox');
    const task=await result('supplements/create',()=>el('#tl-supplement [type=submit]').click());
    await see('.ibx-row[aria-pressed=true][data-id="'+task.id+'"]');
    assert.equal(await el('[data-filter=evidence] span').textContent(),'1');
    await action('handle-supplement').click();
    const open=await read('#tl-supplement');
    assert.ok(open.includes(task.id.slice(0,8))&&open.includes('第 1 轮'));
    await press('Escape');
    await el(row(order)).click();
    await absent('#ibx-detail [data-order]');
    const updated=await (await refresh).json();
    assert.equal(updated.items.find(i=>i.id===order.id).due,info.due);
    assert.match(await read('#ibx-detail'),/补证跟进中/);
    assert.deepEqual(writes,['/api/supplements/create']);
    assert.deepEqual(errors,[]);
    console.log('Shift OK: 6 desktop layouts, authorized import, single selection, approval preview, stale response and handoff.');
  }catch(e){
    console.error(e,errors,await page?.locator('#main').innerText().then(t=>t.slice(0,600)).catch(()=>''));
    process.exitCode=1;
  }finally{
    service.stdin.end();
    await browser?.close();
    const [code]=await stop;
    if(code!==0)process.exitCode=1;
  }
})();
