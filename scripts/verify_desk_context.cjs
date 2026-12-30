const dateTimeInput=require('./browser_datetime.cjs');
// Isolated Chrome + real loopback Desk. No account, profile or external services.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const backend=spawn('python3',['-Bsu','-c',`
import json, time, uuid
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0), Handler) as server, patch('socket.socket.connect', side_effect=AssertionError('external traffic')):
    app=server.app=Application(Storage(root))
    app.post('/api/mode',dict(mode='demo'))
    def post(endpoint,**args):
        return app.post('/api/'+endpoint,dict(scope=DEMO_SOURCE,**args))
    now=int(time.time())
    post('vulns/demo',confirm=True)
    rows=app.get('/api/vulns')['items']
    item=next(r for r in rows if r['cve']=='CVE-2099-0003')
    repair=post('repairs/create',vid=item['id'],rev=item['rev'],assignee='local',goal='维护窗口复核',minutes=60)
    other=next(r for r in rows if r['risk']['priority']=='P1')
    ex=post('governance/apply',kind='accept',vid=other['id'],rev=other['rev'],reason='等待维护窗口',
            controls='每日核对记录',responsible='服务组',until=now+7200,review_at=now+3600,reviewers=['local'])
    args=dict(vids=[r['id'] for r in rows],template=dict(name='组件试点',batch_size=2,
              precheck='确认变更范围与上游依赖',rollback='业务异常时评估回退',acceptance='核对独立复测和业务健康结果'))
    plan=post('rollouts/preview',**args)
    rollout=post('rollouts/create',**args,name='维护验证',starts=now-60,ends=now+3600,reviewers=['local'],digest=plan['digest'],confirm=True)
    records={f'E{i}':dict(provider='edr',type='network',time=now-i) for i in range(6)}
    with app.desk.connect(True) as db:
        for i in range(18):
            run=dict(id=uuid.uuid4().hex,book_version=1,dry=True)
            node=dict(id='assign',type='assign',label=f'合成任务 <核对> {i}',config=dict(priority='high'))
            app.desk.create(db,DEMO_SOURCE,run,node,dict(refs=list(records),facts=[]),dict(records=records))
    Thread(target=server.serve_forever,daemon=True).start()
    print(json.dumps(dict(port=server.server_port,repair=repair['job'],exception=ex['job'],rollout=rollout['job'])))
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  const stop=once(backend,'exit');
  try{
    const {port,repair,exception,rollout}=JSON.parse(await Promise.race([
      once(backend.stdout,'data').then(([b])=>String(b)),stop.then(()=>{throw Error('local server exited')})
    ]));
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking']});
    page=await browser.newPage({viewport:{width:1280,height:720},locale:'zh-CN',serviceWorkers:'block'});
    page.setDefaultTimeout(8000);
    const errors=[],writes=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push(r.status()+' '+r.url())});
    await page.route('**/*',r=>{
      const req=r.request();
      if(!req.url().startsWith(base+'/')){errors.push('external request');return r.abort()}
      if(req.method()==='POST')writes.push([new URL(req.url()).pathname,req.postDataJSON()]);
      return r.continue();
    });
    const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
    const go=hash=>page.goto(base+'/#desk/'+hash);
    const hash=()=>new URL(page.url()).hash;
    const filter=name=>el('.dk-filters [name='+name+']');
    const peek='[data-action=dk-peek]',button=id=>peek+'[data-id="'+id+'"]';
    const link=id=>'a[href="#desk/task/'+id+'"]';
    const full='#dk-preview .tl-record-actions a';
    const esc=()=>page.keyboard.press('Escape');
    const focus=s=>page.waitForFunction(selector=>document.activeElement.matches(selector),s);
    const layout=async()=>{
      assert.ok(await page.evaluate(()=>[document.documentElement,document.querySelector('dialog[open]')]
        .every(e=>!e||e.scrollWidth<=e.clientWidth+1)),'horizontal overflow');
    };
    const open=async id=>{
      await click(button(id));
      await see(full);
      assert.equal(await el('dialog[open]').count(),1);
      // Preview stays read-only. Its only button opens the context assistant.
      assert.equal(await el('#dialog .tl-peek button:not(.cai-open),#dialog .tl-peek form').count(),0);
      assert.equal(await el('#dialog .tl-peek button.cai-open[aria-haspopup=dialog]').count(),1);
      assert.equal(await el(full).getAttribute('href'),'#desk/task/'+id);
      await layout();
    };
    const expand=async id=>{
      await click(full);
      await see('.dk-detail .tl-record-head');
      assert.equal(hash(),'#desk/task/'+id);
      assert.equal(await el('dialog[open]').count(),0);
      assert.match(await el('.dk-detail .tl-record-meta').innerText(),/责任人/);
      assert.match(await el('.dk-detail').innerText(),/证据摘要[\s\S]*执行记录/);
      await layout();
    };

    await go('board');
    await see('.dk-card');
    await click('[data-action=dk-switch]');
    const fields={owner:'local',status:'working',priority:'high'};
    for(const [name,value] of Object.entries(fields))await filter(name).selectOption(value);
    assert.equal(await el('.dk-row').count(),18);
    const item=el(peek).nth(12),id=await item.getAttribute('data-id');
    await item.evaluate(b=>{b.scrollIntoView({block:'center'});b.focus({preventScroll:true})});
    const y=await page.evaluate(()=>scrollY);
    assert.ok(y>0);
    const restored=async selector=>{
      await focus(selector);
      assert.equal(hash(),'#desk/board');
      assert.equal(await el('.dk-row').count(),18);
      for(const [k,v] of Object.entries(fields))assert.equal(await filter(k).inputValue(),v);
      assert.equal(await page.evaluate(()=>scrollY),y);
    };
    await page.keyboard.press('Enter');
    await see(full);
    assert.equal(hash(),'#desk/board');
    assert.equal(await el('.tl-peek .dk-proof').count(),3);
    assert.match(await el('.tl-peek').innerText(),/<核对>/);
    await esc();
    await restored(button(id));
    await open(id);await expand(id);
    assert.equal(await el('.dk-detail .dk-proof').count(),6);
    await click('[data-action=dk-submit]');await see('#dk-act');
    await esc();await see('.dk-detail');
    assert.equal(hash(),'#desk/task/'+id);
    await click('.dk-head a[href="#desk/board"]');
    await restored(button(id));
    await click('.dk-row '+link(id));await see('.dk-detail');
    await page.goBack();await restored(link(id));
    await click('[data-action=dk-switch]');
    await open(id);await expand(id);await esc();
    await focus('.dk-card '+button(id));
    assert.equal(await filter('priority').inputValue(),'high');
    console.log('Keyboard preview, task links, browser back, board mode, filters, scroll and focus OK');

    await go('review');await see(button(exception));
    await page.setViewportSize({width:390,height:760});
    for(const [task,text] of [[exception,/每日核对记录/],[rollout,/模拟窗口/]]){
      await open(task);
      assert.match(await el('.tl-peek').innerText(),text);
      await expand(task);
      assert.match(await el('.dk-detail').innerText(),text);
      await click('[data-action=dk-approve]');await see('#dk-act');
      assert.equal(await el('#dk-act textarea').count(),task===rollout?0:1);
      await esc();await click('.dk-head a[href="#desk/review"]');
      await focus(button(task));
    }
    assert.deepEqual(writes,[]);
    await go('issued');await see(button(repair));
    await open(repair);await expand(repair);
    await click('[data-action=dk-submit]');
    const date=new Date(Date.now()-60000);
    date.setMinutes(date.getMinutes()-date.getTimezoneOffset());
    await el('#dk-act [name=performed]').fill(dateTimeInput(date));
    await el('#dk-act [name=note]').fill('合成整改回执，等待复核');
    await click('#dk-act [type=submit]');
    await focus(button(repair));
    assert.equal(hash(),'#desk/issued');
    assert.equal(writes.length,1);
    assert.equal(writes[0][0],'/api/desk/act');
    assert.equal(writes[0][1].id,repair);
    await open(repair);await expand(repair);
    assert.match(await el('.dk-detail').innerText(),/实际完成时间/);
    assert.match(await el('.dk-audit').innerText(),/提交整改回执/);
    assert.equal(await el('[data-action=dk-submit]').count(),0);
    console.log('Narrow layout, read-only preview, explicit approval forms and server-checked receipt OK');

    await page.setViewportSize({width:1280,height:720});
    await go('mine');await see(button(id));
    const another=await el(peek).first().getAttribute('data-id');
    assert.notEqual(another,id);
    let release;
    const hold=new Promise(r=>{release=r});
    await page.route('**/api/desk',async r=>{
      const res=await r.fetch();await hold;await r.fulfill({response:res});
    },{times:1});
    const request=page.waitForRequest(base+'/api/desk');
    await click(button(id));await request;await esc();await focus(button(id));
    await open(another);
    const response=page.waitForResponse(base+'/api/desk');
    release();await response;
    assert.equal(await el(full).getAttribute('href'),'#desk/task/'+another);
    await click('#dialog .close-button');await focus(button(another));
    await open(id);
    await page.route('**/api/desk',async r=>{
      const res=await r.fetch();
      await r.fulfill({response:res,json:{...await res.json(),roles:['auditor']}});
    },{times:1});
    await page.evaluate(()=>window.dispatchEvent(new Event('focus')));
    await see('#main .callout.error');
    assert.equal(await el('dialog[open],.dk-row,.dk-detail,.tl-peek').count(),0);
    await go('board');await see('.dk-card');await open(id);await expand(id);
    await page.route('**/api/desk',async r=>{
      const res=await r.fetch(),data=await res.json();
      await r.fulfill({response:res,json:{...data,scope:'local://offline'}});
    },{times:1});
    await click('[data-action=dk-refresh]');
    await see('#main .callout.error');
    assert.equal(await el('.dk-detail,[data-action=dk-submit]').count(),0);
    assert.equal(writes.length,1);
    assert.deepEqual(errors,[]);
    console.log('Dismissed response, permission downgrade and workspace change clear the old view OK');
  }catch(err){
    console.error(err,page?.url(),(await page?.locator('body').innerText().catch(()=>''))?.slice(-650));
    process.exitCode=1;
  }finally{
    await browser?.close();
    backend.stdin.end();
    await stop;
  }
})();
