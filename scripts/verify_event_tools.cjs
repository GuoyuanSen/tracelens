// Run with playwright-core on NODE_PATH and local Chrome. Only synthetic loopback traffic.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');

const server=spawn('python3',['-B','-u','-c',`
import json
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.demo import DemoClient, DEMO_SOURCE
from tracelens.investigation import analyze

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as http:
    app=http.app=Application(Storage(root))
    now=app.demo_anchor
    sample=DemoClient(now)
    def add(ip,scope,rows):
        app.storage.create(ip,scope,analyze(ip,now-86400,now,dict(data=rows,total=len(rows))))
    scope='https://fixture.example.org'
    app.post('/api/config',dict(tdp_url=scope,ai_url='https://model.example.org/v1',ai_model='fixture',ai_key='fake'))
    add('192.0.2.10',scope,sample.logs('192.0.2.10',now-86400,now)['data'])
    app.post('/api/mode',dict(mode='demo'))
    rows=sample.logs('192.0.2.10',now-86400,now)['data']
    rows.extend(dict(sample.dataset()[2],id='repeat-%d'%i,time=now-6100+i) for i in range(40))
    add('192.0.2.10',DEMO_SOURCE,rows)
    for n in range(101,114):
        ip='192.0.2.%d'%n
        r=sample.dataset()[6]
        r['machine']=r['net']['src_ip']=ip
        r['assets']['asset_id']='fixture-'+ip
        add(ip,DEMO_SOURCE,[r])
    for _ in range(3):
        if not app.get('/api/incidents')['remaining']:
            break
    else:
        raise RuntimeError('synthetic index incomplete')
    reply=dict(claims=[dict(status='supported',conclusion='合成模型结论',support=['E001'],against=[],gaps=['process'],next_steps=['review'])])
    result=dict(choices=[dict(finish_reason='stop',message=dict(content=json.dumps(reply)))])
    with patch('tracelens.ai.request_json',return_value=result),patch('socket.create_connection',side_effect=AssertionError('external request')):
        Thread(target=http.serve_forever,daemon=True).start()
        print(http.server_port)
        try:
            input()
        except EOFError:
            pass
        finally:
            http.shutdown()
`],{cwd:path.resolve(__dirname,'..'),stdio:['pipe','pipe','inherit'],
  env:Object.fromEntries(Object.entries(process.env).filter(([name])=>!name.startsWith('TRACELENS_')))});

async function verify(page,base){
  const errors=[],sent=[];
  page.setDefaultTimeout(6000);
  page.on('dialog',d=>d.accept());
  page.on('pageerror',e=>errors.push(e.message));
  page.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
  page.on('request',r=>{if(r.url().endsWith('/api/copilot/ai'))sent.push(r.postDataJSON())});
  await page.context().route('**/*',r=>{
    if(r.request().url().startsWith(base+'/'))return r.continue();
    errors.push('Unexpected URL '+r.request().url());return r.abort();
  });
  const el=s=>page.locator(s).first();
  const click=s=>el(s).click();
  const visible=s=>el(s).waitFor();
  const absent=async s=>assert.equal(await page.locator(s).count(),0,s);
  const see=s=>page.getByText(s,{exact:false}).first().waitFor();
  const esc=()=>page.keyboard.press('Escape');
  const hash=h=>page.evaluate(h=>{location.hash=h},h);
  const painted=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve()))));
  const tool=k=>`#ic-detail [data-action=ic-tool][data-key=${k}]`;
  const switchTo=k=>click(`#ic-tools .ic-tabs [data-key=${k}]`);
  const ask=async question=>{
    await el('#copilot-ask input').fill(question);
    await click('#copilot-ask button');
  };
  const history=()=>page.locator('article.sec-card h3:first-child').allTextContents();
  const state=()=>page.evaluate(()=>({
    chosen:document.querySelector('.ic-ticket.chosen')?.hash,filter:document.querySelector('#ic-segment').value,
    search:document.querySelector('#ic-search input').value,top:document.querySelector('.ic-scroll').scrollTop,y:scrollY,
    tab:document.querySelector('#ic-detail .ic-tabs .selected')?.dataset.key,expanded:document.querySelectorAll('.ic-burst[open]').length
  }));
  async function proof(button,title){
    await click(button);
    await visible('#dialog[open] pre');
    assert.match(await el('#dialog-title').textContent(),title);
    assert.match(await el('#dialog pre').textContent(),/"synthetic": true/);
    await esc();
    await page.locator('#dialog[open]').waitFor({state:'hidden'});
    await page.waitForFunction(s=>document.querySelector(s)===document.activeElement,button);
  }
  async function late(endpoint,start,interrupt){
    let arrived,release;
    const ready=new Promise(resolve=>arrived=resolve),hold=new Promise(resolve=>release=resolve);
    const url=base+'/api/'+endpoint;
    await page.route(url,async r=>{
      const response=await r.fetch();
      arrived();await hold;await r.fulfill({response});
    },{times:1});
    await start();
    await Promise.race([ready,page.waitForTimeout(5000).then(()=>{throw Error('missing '+endpoint)})]);
    await interrupt();
    const done=page.waitForResponse(url);
    release();await (await done).finished();await painted();
  }
  await page.goto(base+'/#incidents');
  await visible(tool('chain'));
  await click('.ic-more summary');
  await visible('[data-action=ic-merge]');
  await visible('[data-action=ic-split]');
  await esc();
  assert.equal(await el('.ic-more summary').evaluate(e=>e===document.activeElement),true);
  assert.equal(await el('[data-action=ic-merge]').isVisible(),false);
  for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
    await page.setViewportSize({width,height});
    for(const theme of ['light','dark']){
      await click('#tl-theme');
      assert.equal(await el('html').getAttribute('data-theme'),theme);
      await page.evaluate(()=>window.scrollTo(0,0));
      const bounds=await page.locator('#ic-detail .ic-actions>:is(a,button,details)').evaluateAll(els=>
        els.map(e=>[Math.round(e.getBoundingClientRect().top),e.getBoundingClientRect().bottom]));
      assert.equal(new Set(bounds.map(b=>b[0])).size,1);
      assert.ok(bounds.every(b=>b[1]<height));
      await click(tool('chain'));
      await see('风险关注分');
      await see('行为时间线');
      assert.equal(await page.evaluate(()=>{
        const dialog=document.querySelector('#ic-tools'),r=dialog.getBoundingClientRect(),body=dialog.querySelector('.ic-tool-body');
        return r.right===innerWidth&&r.left>0&&r.height===innerHeight&&body.scrollWidth===body.clientWidth&&document.documentElement.scrollWidth===innerWidth;
      }),true);
      await switchTo('copilot');
      await visible('#copilot-ask');
      assert.equal(await el('#copilot-ask input').evaluate(e=>e===document.activeElement),true);
      assert.equal(await el('.ic-tool-body').evaluate(e=>e.scrollWidth===e.clientWidth),true);
      await esc();
      await absent('#ic-tools');
      assert.equal(await el(tool('chain')).evaluate(e=>e===document.activeElement),true);
    }
  }
  console.log('desktop actions, drawer geometry, themes and focus OK');
  await page.setViewportSize({width:1280,height:720});
  const query=async fn=>{
    const response=page.waitForResponse(base+'/api/incidents/detail');
    await fn();await response;await visible(tool('chain'));await painted();
  };
  await query(()=>el('#ic-segment').selectOption('all'));
  await el('#ic-search input').fill('192.0.2.1');
  await query(()=>click('#ic-search button'));
  const links=await page.locator('.ic-list .ic-ticket').evaluateAll(a=>a.map(e=>e.hash));
  assert.ok(links.length>=10);
  await query(()=>click(`a[href="${links[0]}"]`));
  await click('#ic-detail .ic-tabs [data-key=timeline]');
  await click('.ic-burst summary');
  await page.evaluate(()=>{document.querySelector('.ic-scroll').scrollTop=130;window.scrollTo(0,195)});
  const before=await state();
  assert.equal(before.top,130);assert.equal(before.y,195);assert.equal(before.expanded,1);
  await proof('[data-action=ic-raw]',/原始告警/);
  await page.evaluate(()=>window.scrollTo(0,195));
  await click(tool('chain'));
  await visible('[data-action=chain-proof]');
  assert.equal(new URL(page.url()).hash,links[0]);
  await proof('[data-action=chain-proof]',/原始证据/);
  await click('[data-action=chain-page][data-page="2"]');
  await visible('[data-action=chain-page][data-page="1"]');
  await click('[data-action=ic-dismiss]');
  assert.deepEqual(await state(),before);
  // Moving between tools changes the recent navigation list. It must only hold
  // literal feature routes, never questions, identifiers, records or model tickets.
  async function storage(){
    const {local,session,recent}=await page.evaluate(()=>{
      const session={...sessionStorage},key='tracelens.ui.navigation.v1.recent';
      const recent=JSON.parse(session[key]||'[]');
      delete session[key];
      return {local:{...localStorage},session,recent};
    });
    assert.ok(recent.every(k=>['incidents','chain','remedy','copilot','cases'].includes(k)),JSON.stringify(recent));
    return JSON.stringify([local,session]);
  }
  const originalStorage=await storage();
  await click(tool('copilot'));
  await ask('核查外连 A');
  await see('主机作为通信源');
  await proof('[data-action=copilot-proof]',/证据核对/);
  await click('[data-question="有反证吗？"]');
  await see('失败或角色冲突记录');
  assert.deepEqual(await history(),['有反证吗？','核查外连 A']);
  const otherTab=await page.context().newPage();
  try{
    await otherTab.goto(base+'/'+links[0].replace('incidents','copilot'));
    await otherTab.locator('#copilot-ask').waitFor({timeout:6000});
    assert.equal(await otherTab.locator('article.sec-card').count(),0);
  }finally{await otherTab.close()}
  await ask('192.0.2.101 有哪些外连？');
  await see('该目标对应其他事件');
  assert.deepEqual(await history(),['有反证吗？','核查外连 A']);
  await absent('[data-action=copilot-preview]');
  await click('.ic-tool-head a');
  await visible('#main>div article.sec-card');
  assert.deepEqual(await history(),['有反证吗？','核查外连 A']);
  await ask('192.0.2.101 有哪些外连？');
  await see('192.0.2.101 有哪些外连？');
  assert.deepEqual(await history(),['192.0.2.101 有哪些外连？']);
  await query(()=>hash('incidents'));
  assert.deepEqual(await state(),before);
  await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),['有反证吗？','核查外连 A']);
  await esc();
  await click('#ic-detail a[href^="#remedy/"]');await visible('[data-action=remedy-assign]');
  await query(()=>page.goBack());
  assert.deepEqual(await state(),before);
  console.log('filters, timeline, scroll, citations, pagination, follow-ups and event targeting OK');

  await late('chain/query',()=>click(tool('chain')),()=>switchTo('copilot'));
  await visible('#copilot-ask');await absent('[data-action=chain-proof]');
  await late('copilot/ask',()=>ask('不应保留的迟到回答'),()=>click('[data-action=copilot-reset]'));
  assert.deepEqual(await history(),[]);
  await ask('风险问题');await visible('[data-action=copilot-proof]');
  await late('incidents/evidence',()=>click('[data-action=copilot-proof]'),esc);
  await absent('#dialog[open]');await absent('#ic-tools');
  await click(tool('copilot'));
  await late('copilot/ask',()=>ask('切换事件前的提问'),()=>query(()=>hash(links[1])));
  await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),[]);
  await esc();
  await hash('chain');await visible('#chain-search');
  await query(()=>hash('incidents'));
  assert.equal((await state()).chosen,links[1]);
  await query(()=>hash(links[0]));
  await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),['风险问题']);
  for(let i=1;i<=12;i++){
    await ask('风险问题 '+i);await see('风险问题 '+i);
  }
  assert.equal((await history()).length,12);
  assert.equal((await history()).at(-1),'风险问题 1');
  assert.equal(await storage(),originalStorage);
  await esc();
  await click('[data-action=ic-review]');
  await el('#ic-review textarea').fill('合成事件版本变化');
  await query(()=>click('#ic-review button[type=submit]'));
  await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),[]);
  await ask('刷新后不保留');await see('刷新后不保留');
  await page.reload();await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),[]);
  await esc();
  console.log('late results, reset, version invalidation, turn limit and tab-only memory OK');

  for(const id of links.slice(0,9)){
    if(new URL(page.url()).hash!==id)await query(()=>hash(id));
    await click(tool('copilot'));
    await ask('事件容量 '+id.slice(-8));await see('事件容量 '+id.slice(-8));await esc();
  }
  await query(()=>hash(links[0]));await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),[]);
  await ask('演练来源');await see('演练来源');await esc();
  await query(()=>hash(links.at(-1)));
  await click('.ic-more summary');await visible('[data-action=ic-mute]');
  await click('[data-action=ic-merge]');
  await el('#ic-merge select').selectOption(links.at(-2).split('/')[1]);
  await el('#ic-merge textarea').fill('合成多资产核查');
  await query(()=>click('#ic-merge button[type=submit]'));
  await click(tool('chain'));
  const assets=el('.ic-asset-select select');
  await assets.waitFor();
  assert.equal(await assets.locator('option').count(),2);
  const previous=await el('#ic-tools .sec-card h2').textContent();
  await assets.selectOption({index:1});
  await visible('[data-action=chain-proof]');
  assert.notEqual(await el('#ic-tools .sec-card h2').textContent(),previous);
  await esc();
  await click('.exit-demo');
  await visible('.tl-strip');
  await query(()=>hash('incidents'));
  await click('.ic-more summary');await click('[data-action=ic-preview]');
  await visible('#ic-ai');
  assert.ok(await el('#ic-ai [name=consent]').evaluate(e=>e.required&&!e.checked));
  await esc();
  await page.waitForFunction(()=>document.activeElement===document.querySelector('.ic-more summary'));
  await click(tool('copilot'));await visible('#copilot-ask');assert.deepEqual(await history(),[]);
  await ask('PRIVATE 远控连接？');await visible('[data-action=copilot-preview]');
  const preview=()=>click('[data-action=copilot-preview]');
  await late('copilot/preview',preview,()=>switchTo('chain'));
  await absent('#dialog[open]');
  await switchTo('copilot');await preview();await visible('#dialog[open] pre');
  const packet=await el('#dialog pre').textContent();
  assert.doesNotMatch(packet,/PRIVATE|192\.0\.2\.10/);
  await esc();assert.equal(sent.length,0);
  await preview();await visible('[data-action=copilot-send]');
  await late('copilot/ai',()=>click('[data-action=copilot-send]'),esc);
  await absent('.ic-advice');
  await preview();await click('[data-action=copilot-send]');await see('合成模型结论');
  assert.equal(sent.length,2);
  assert.ok(sent.every(s=>s.approval.ticket&&s.approval.digest&&s.approval.consent));
  assert.notEqual(sent[0].approval.ticket,sent[1].approval.ticket);
  await esc();await click(tool('copilot'));await see('合成模型结论');
  await switchTo('chain');await visible('[data-action=chain-proof]');
  await click('.ic-tool-head a');await visible('#chain-search');
  await proof('[data-action=chain-proof]',/原始证据/);
  console.log('event limit, platform change, independent profile and one-time model approval OK');

  // Simulate Team bootstrap changes only. The fixture backend stays isolated and local.
  const user={account:'alice',tenant:'east',organization:'演练',org_id:'demo',session:'test',permissions:['investigate','model']};
  await page.route(base+'/api/bootstrap',async r=>{
    const response=await r.fetch();
    await r.fulfill({response,json:{...await response.json(),...user}});
  });
  await page.reload();
  await visible('#chain-search');
  await query(()=>hash('incidents'));
  for(const update of [{account:'bob'},{tenant:'west'},{permissions:[]}]){
    await click(tool('copilot'));await visible('#copilot-ask');
    assert.deepEqual(await history(),[]);
    await ask('当前会话风险');await visible('[data-action=copilot-preview]');
    await esc();
    Object.assign(user,update);
    const loaded=page.waitForEvent('load');
    await click(tool('copilot'));await loaded;await visible(tool('copilot'));
  }
  await absent('[data-action=ic-review],[data-action=ic-merge],[data-action=ic-split],[data-action=ic-mute],[data-action=ic-preview],[data-action=ic-collect]');
  await click(tool('copilot'));await visible('#copilot-ask');assert.deepEqual(await history(),[]);
  await ask('只读账号风险');await see('只读账号风险');await absent('[data-action=copilot-preview]');
  await proof('[data-action=copilot-proof]',/证据核对/);
  assert.equal(sent.length,2);
  await esc();
  await page.route(base+'/auth/logout',r=>r.fulfill({json:{ok:true}}));
  await page.route(base+'/login?error=logout',r=>r.fulfill({contentType:'text/html',body:'signed out'}));
  await click('#iam-logout');await see('signed out');
  await page.goto(base+'/#incidents');await click(tool('copilot'));await visible('#copilot-ask');
  assert.deepEqual(await history(),[]);
  console.log('Team account, tenant, capabilities, logout and read-only controls OK');

  assert.deepEqual(errors,[]);
}

(async()=>{
  let browser,page;
  try{
    const port=Number(await Promise.race([once(server.stdout,'data').then(([data])=>String(data).trim()),
      once(server,'exit').then(()=>{throw Error('fixture server stopped')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const context=await browser.newContext({viewport:{width:1280,height:720}});
    page=await context.newPage();
    await verify(page,'http://127.0.0.1:'+port);
  }catch(e){
    console.error(e,await page?.locator('body').innerText().then(t=>t.slice(-1200)).catch(()=>''));
    process.exitCode=1;
  }finally{
    await browser?.close();server.stdin.end();
  }
})();
