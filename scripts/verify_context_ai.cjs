// Exercise the real shell and HTTP handler with isolated synthetic ledgers.
// Both the browser and Python are blocked from making external requests.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const backend=spawn('python3',['-Bsu','-c',`
import json
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DemoClient, DEMO_SOURCE
from tracelens.identity import permissions
from tracelens.investigation import analyze
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.vulns import sample

def model(url, body, headers, timeout):
    assert url=='https://model.invalid/v1/chat/completions' and body['model']=='synthetic'
    assert not headers and body['stream'] is False
    packet=json.loads(body['messages'][1]['content'])
    for value in ('192.0.2.', 'CVE-', 'PRIVATE', 'local', '合成变更', 'platform.invalid'):
        assert value not in json.dumps(packet,ensure_ascii=False)
    option=packet['options'][0]
    text=json.dumps(dict(focus=option['code'],refs=option['refs']))
    return dict(choices=[dict(finish_reason='stop',message=dict(content=text))])

for action in ('list','ask','preview','ai'):
    required={'investigate','model'} if action in ('preview','ai') else {'investigate'}
    assert permissions('/api/context_ai/'+action,'POST',{})==required
    try:
        permissions('/api/context_ai/'+action,'GET',{})
    except AppError as exc:
        assert exc.status==404
    else:
        raise AssertionError('GET should not be allowed')
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0), Handler) as server, \\
        patch('socket.socket.connect',side_effect=AssertionError('external request')) as outgoing, \\
        patch('tracelens.context_ai.request_json',side_effect=model) as called:
    app=server.app=Application(Storage(root))
    now=app.demo_anchor
    live='https://platform.invalid'
    app.post('/api/config',dict(tdp_url=live,ai_url='https://default.invalid/v1',ai_model='default-test'))
    profile=app.models.save(dict(name='合成模型',model='synthetic',url='https://model.invalid/v1'))
    def seed(scope,mode):
        app.post('/api/mode',dict(mode=mode))
        report=sample(now-3600)
        view=app.vulns.store.preview(scope,report)
        app.vulns.store.commit(scope,dict(report,digest=view['digest'],confirm=True))
        rows=[r for r in app.vulns.store.list(scope) if r['fixed_version'] and r['confirmed']]
        for index,row in enumerate(rows[:2]):
            order=app.post('/api/repairs/create',dict(scope=scope,vid=row['id'],rev=row['rev'],
                assignee='local',goal='核对合成变更 CHG-00'+str(index)))
        return order
    live_order=seed(live,'live')
    order=seed(DEMO_SOURCE,'demo')
    ip='192.0.2.10'
    app.storage.create(ip,DEMO_SOURCE,analyze(ip,now-86400,now,DemoClient(now).logs(ip,now-86400,now)))
    app.get('/api/incidents')
    Thread(target=server.serve_forever,daemon=True).start()
    print(json.dumps(dict(port=server.server_port,id=order['id'],vid=order['vid'],job=order['job'],
                          live=live_order['id'],profile=profile['id'])))
    try:
        command=input()
        if command=='ok':
            called.assert_called_once()
            outgoing.assert_not_called()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{env,cwd:path.resolve(__dirname,'..'),stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page,done=false;
  const stopped=once(backend,'exit');
  try{
    const data=JSON.parse(await Promise.race([once(backend.stdout,'data').then(([b])=>String(b)),
      stopped.then(()=>{throw Error('Temporary server stopped')})]));
    const base='http://127.0.0.1:'+data.port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    page=await browser.newPage({viewport:{width:1360,height:860},locale:'zh-CN',serviceWorkers:'block'});
    page.setDefaultTimeout(6500);
    const errors=[],calls=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
    page.on('request',r=>{
      const pathname=new URL(r.url()).pathname;
      if(pathname.startsWith('/api/context_ai/'))calls.push({action:pathname.split('/').pop(),...r.postDataJSON()});
      if(r.method()==='POST'&&/^\/api\/(repairs|vulns|desk|incidents)\//.test(pathname)&&
          !/\/(query|detail)$/.test(pathname))errors.push('Unexpected mutation '+pathname);
    });
    await page.route('**/*',r=>{
      if(new URL(r.request().url()).origin===base)return r.continue();
      errors.push('Unexpected external request');
      return r.abort();
    });
    const el=s=>page.locator(s).first(),see=s=>el(s).waitFor({state:'visible'}),tap=s=>el(s).click();
    const gone=s=>el(s).waitFor({state:'detached'});
    const go=async(route,ready)=>{await page.goto(base+'/#'+route);await see(ready)};
    const body=()=>el('.cai-answer').innerText();
    const open=async(kind,id,button='#tl-advisor')=>{
      await tap(button);await see('.cai-answer');
      assert.equal(calls.at(-1).kind,kind);
      assert.equal(calls.at(-1).id,id);
      assert.match(await el('.cai-label').innerText(),new RegExp(id.slice(0,8)));
      assert.ok(await el('.cai-answer .cai-ref').count());
      assert.match(await body(),/反证与限制/);
      assert.match(await body(),/证据缺口/);
      assert.match(await body(),/下一步动作预览/);
    };
    const close=async()=>{await page.keyboard.press('Escape');await gone('#cai-dialog')};
    const fits=async()=>assert.ok(await el('#cai-dialog').evaluate(d=>{
      const body=d.querySelector('.cai-body'),r=d.getBoundingClientRect();
      return r.left>=-1&&r.right<=innerWidth+1&&body.scrollWidth<=body.clientWidth+1&&
        d.scrollWidth<=d.clientWidth+1&&d.scrollHeight<=d.clientHeight+1&&body.clientHeight>80;
    }),'Assistant should fit its viewport');
    await go('repairs/detail/'+data.id,'.rp-summary');
    await open('repair',data.id);
    assert.match(await body(),/暂不能关闭.*回执.*经办人是 local/);
    assert.match(await el('.cai-notice').innerText(),/演练/);
    await fits();
    if(process.env.TL_SHOTS){
      await require('node:fs/promises').mkdir(process.env.TL_SHOTS,{recursive:true});
      await page.evaluate(()=>document.fonts.ready);
      await page.screenshot({path:path.join(process.env.TL_SHOTS,'assistant-400.png'),animations:'disabled',caret:'hide'});
    }
    await el('#cai-ask input').fill('谁是经办人？');
    await el('#cai-ask input').press('Enter');
    await see('.cai-history');
    assert.match(await el('.cai-conclusion').innerText(),/local/);
    assert.match(calls.at(-1).basis,/^[0-9a-f]{64}$/);
    await tap('[data-question="有哪些反证？"]');
    await page.waitForFunction(()=>document.querySelector('.cai-answer h3')?.textContent==='有哪些反证？');
    assert.match(await el('.cai-conclusion').innerText(),/分派记录/);
    await tap('.cai-answer [data-ref=R3]');
    await see('#vl-drawer[open] .cai-open');
    await gone('#cai-dialog');
    await open('vuln',data.vid,'#vl-drawer .cai-open');
    await close();
    assert.equal(await el('#vl-drawer .cai-open').evaluate(b=>b===document.activeElement),true);
    await see('#vl-drawer[open]');
    await page.keyboard.press('Escape');
    await see('#vl-filter');
    await tap('.vl-title');
    const vid=(await el('.vl-expand').getAttribute('href')).split('/')[2];
    await open('vuln',vid,'#vl-drawer .cai-open');
    await close();
    await page.keyboard.press('Escape');
    await go('vulns/detail/'+vid+'/full','#vl-page #vl-caption');
    await open('vuln',vid);await close();
    console.log('Repair, follow-ups, linked evidence, vulnerability drawer and full page OK');

    await go('repairs','[data-action=rp-peek]');
    await tap('[data-action=rp-peek]');
    for(let i=0;i<2;i++){
      await see('#rp-drawer .cai-open');
      const key=(await el('.rp-peek-foot a').getAttribute('href')).split('/')[2];
      await open('repair',key,'#rp-drawer .cai-open');
      await close();
      if(!i)await page.keyboard.press('ArrowRight');
    }
    await page.keyboard.press('Escape');
    await go('desk/mine','[data-action=dk-peek]');
    await tap('[data-action=dk-peek][data-id="'+data.job+'"]');
    await open('desk',data.job,'#dk-preview .cai-open');
    await close();
    await see('#dialog[open] #dk-preview');
    await page.keyboard.press('Escape');
    await go('desk/task/'+data.job,'.dk-detail');
    await open('desk',data.job);await close();
    await go('inbox','#ibx-list .ibx-row[aria-pressed=true]');
    await page.locator('.ibx-row').nth(1).click();
    const todo=await el('.ibx-row[aria-pressed=true]').getAttribute('data-id');
    await open('inbox',todo);
    await close();
    console.log('Next repair, shared task preview, task and selected inbox row OK');

    await go('incidents','#ic-detail #ic-title');
    const first=(await el('.ic-ticket.chosen').getAttribute('href')).split('/')[1];
    await open('incident',first);await close();
    const other=page.locator('.ic-quick').nth(1);
    const second=await other.getAttribute('data-key');
    await other.click();
    await open('incident',second,'#ic-peek .cai-open');
    await close();
    await page.keyboard.press('Escape');
    await go('incidents/'+second+'/full','.ic-full');
    await open('incident',second);
    await tap('.cai-ref[href^="#case/"]');
    await page.waitForURL(/#case\/[a-f0-9]{32}\/timeline\/[a-f0-9]{32}$/);
    await gone('#cai-dialog');
    await go('copilot/'+first,'#copilot-ask');
    await open('incident',first);await close();
    await see('#copilot-ask');
    console.log('Selected event, different preview, original snapshot and legacy Copilot OK');

    await go('system','#main h1');
    await page.setViewportSize({width:380,height:720});
    await tap('#tl-advisor');await see('.cai-pick');
    await el('#cai-picker [name=kind]').selectOption('repair');
    await el('#cai-picker input').fill(data.id.slice(0,10));
    await el('#cai-picker input').press('Enter');
    await page.waitForFunction(id=>document.querySelectorAll('.cai-pick').length===1&&
      document.querySelector('.cai-pick').innerText.includes(id.slice(0,8).toUpperCase()),data.id);
    await open('repair',data.id,'.cai-pick');await fits();
    await tap('[data-cai=switch]');await see('.cai-pick');
    assert.equal(await page.locator('.cai-answer').count(),0);
    await close();
    let release;
    const delayed=new Promise(resolve=>release=resolve);
    const ready=page.waitForRequest(base+'/api/context_ai/ask');
    await page.route(base+'/api/context_ai/ask',async r=>{
      const response=await r.fetch();await delayed;await r.fulfill({response});
    },{times:1});
    await go('repairs/detail/'+data.id,'.rp-summary');
    await tap('#tl-advisor');await ready;
    await go('inbox','#ibx-board');
    await gone('#cai-dialog');
    const response=page.waitForResponse(base+'/api/context_ai/ask');
    release();await response;await gone('#cai-dialog');
    assert.equal(calls.filter(c=>['preview','ai'].includes(c.action)).length,0);
    console.log('Global selection, narrow viewport, stale response and local-only default OK');

    await page.setViewportSize({width:1280,height:800});
    await page.evaluate(async()=>{
      const {token}=await (await fetch('/api/bootstrap')).json();
      const r=await fetch('/api/mode',{method:'POST',headers:{'Content-Type':'application/json','X-TraceLens-Token':token},
        body:JSON.stringify({mode:'live'})});
      if(!r.ok)throw Error('Fixture switch failed');
    });
    await page.goto(base+'/?synthetic=1#repairs/detail/'+data.live);
    await see('.rp-summary');
    await open('repair',data.live);
    assert.equal(await el('#cai-model').inputValue(),'');
    assert.equal(await el('[data-cai=preview]').isDisabled(),true);
    await el('#cai-ask input').fill('PRIVATE 这张工单为什么不能关闭？');
    await el('#cai-ask input').press('Enter');await see('.cai-history');
    const preview=async()=>{
      await el('#cai-model').selectOption(data.profile);
      await tap('[data-cai=preview]');await see('#cai-packet');
      assert.doesNotMatch(await el('#cai-packet').innerText(),/PRIVATE|local|合成变更|192\.0\.2/);
      assert.equal(await el('[data-cai=send]').isDisabled(),true);
      assert.match(await el('.cai-confirm').innerText(),/model.invalid\/v1\/chat\/completions/);
    };
    await preview();await tap('[data-cai=back]');
    assert.equal(calls.filter(c=>c.action==='ai').length,0);
    await preview();
    await el('#cai-consent').check();
    await tap('[data-cai=send]');await see('.cai-suggestion');
    assert.equal(calls.filter(c=>c.action==='ai').length,1);
    assert.equal(await page.locator('#cai-consent').count(),0);
    assert.ok(await el('.cai-suggestion .cai-ref').count());
    await close();
    assert.deepEqual(errors,[]);
    done=true;
    console.log('Configured model, cancellation, exact one-use confirmation and citations OK');
  }catch(e){
    if(page&&!page.isClosed())console.error(await page.evaluate(()=>({
      page:location.hash,alerts:[...document.querySelectorAll('[role=alert]')].map(a=>a.textContent).filter(Boolean),
      status:document.querySelector('#cai-dialog')?.innerText.slice(0,350)})));
    throw e;
  }finally{
    if(backend.exitCode===null)backend.stdin.end(done?'ok\n':'stop\n');
    if(browser)await browser.close();
    const [code]=await stopped;
    assert.equal(code,0);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
