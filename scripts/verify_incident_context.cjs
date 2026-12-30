// Run with playwright-core on NODE_PATH and Chrome installed. Only synthetic loopback traffic.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');

const server=spawn('python3',['-Bu','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DemoClient, DEMO_SOURCE
from tracelens.intelligence import OFFLINE
from tracelens.investigation import analyze
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as http, \\
        patch('socket.create_connection',side_effect=AssertionError('external request')):
    app=http.app=Application(Storage(root))
    app.post('/api/mode',dict(mode='demo'))
    now=app.demo_anchor
    sample=DemoClient(now)
    def add(ip,rows,scope=DEMO_SOURCE):
        app.storage.create(ip,scope,analyze(ip,now-86400,now,dict(data=rows,total=len(rows))))
    # The same heartbeat has a different local reference in each snapshot.
    ip='192.0.2.10'
    add(ip,sample.logs(ip,now-86400,now)['data'])
    add(ip,[r for r in sample.dataset() if r['threat']['type']=='c2' and r['machine']==ip])
    add('192.0.2.30',[sample.dataset()[6]],OFFLINE)
    for n in range(101,161):
        r=sample.dataset()[6]
        addr='192.0.2.%d'%n
        r['machine']=r['net']['src_ip']=addr
        r['assets']['asset_id']='sample-'+addr
        r['time']=now-n
        add(addr,[r])
    for _ in range(8):
        if not app.get('/api/incidents')['remaining']:
            break
    else:
        raise RuntimeError('incomplete index')
    app.post('/api/vulns/demo',dict(scope=DEMO_SOURCE,confirm=True))
    Thread(target=http.serve_forever,daemon=True).start()
    print(http.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        http.shutdown()
`],{cwd:path.resolve(__dirname,'..'),stdio:['pipe','pipe','inherit'],
  env:Object.fromEntries(Object.entries(process.env).filter(([key])=>!key.startsWith('TRACELENS_')))});

async function verify(page,base){
  const errors=[];
  const missing='0'.repeat(32);
  page.setDefaultTimeout(8000);
  page.on('pageerror',e=>errors.push(e.message));
  page.on('response',r=>{
    if(r.status()===404&&r.url()===base+'/api/incidents/detail'&&r.request().postDataJSON().id===missing)return;
    if(r.status()>=400)errors.push([r.status(),r.url()]);
  });
  await page.context().route('**/*',r=>{
    if(r.request().url().startsWith(base+'/'))return r.continue();
    errors.push('Unexpected request');return r.abort();
  });
  const el=s=>page.locator(s).first();
  const count=s=>page.locator(s).count();
  const show=s=>el(s).waitFor();
  const click=s=>el(s).click();
  const esc=()=>page.keyboard.press('Escape');
  const hash=()=>new URL(page.url()).hash;
  const paint=()=>page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
  const load=async action=>{
    const response=page.waitForResponse(base+'/api/incidents/detail');
    await action();
    const data=await (await response).json();
    await show('#ic-title');await paint();
    return data;
  };
  const state=()=>page.evaluate(()=>({
    hash:location.hash,filter:document.querySelector('#ic-segment')?.value,order:document.querySelector('#ic-sort')?.value,
    query:document.querySelector('#ic-search input')?.value,chosen:document.querySelector('.ic-ticket.chosen')?.hash,
    top:document.querySelector('.ic-list .ic-scroll')?.scrollTop,y:scrollY,
    tab:document.querySelector('#ic-detail .ic-tabs .selected').dataset.key,open:document.querySelectorAll('.ic-burst[open]').length,
    highlight:document.querySelector('.ic-evidence.highlight')?.id,
    focus:document.activeElement.dataset.key||document.activeElement.getAttribute('href')||document.activeElement.id
  }));
  const oneDrawer=async()=>{
    assert.equal(await count('dialog[open]'),1);
    assert.equal(await page.evaluate(()=>{
      const view=document.querySelector('dialog[open]'),rect=view.getBoundingClientRect();
      const body=view.querySelector('.ic-peek-body,.ic-tool-body');
      return rect.right===innerWidth&&rect.height===innerHeight&&body.scrollWidth===body.clientWidth&&
        document.documentElement.scrollWidth===innerWidth;
    }),true);
  };
  const root='#incidents';
  await load(()=>page.goto(base+'/'+root));
  await load(()=>el('#ic-segment').selectOption('all'));
  await el('#ic-search input').fill('192.0.2.1');
  const incident=await load(()=>click('#ic-search button'));
  const id=incident.id,link=root+'/'+id,full=link+'/full';
  assert.ok(incident.count>10);
  await el('#ic-sort').selectOption('last');
  assert.notEqual(await el('.ic-ticket').getAttribute('href'),link);
  const selected=await load(()=>click('.ic-ticket'));
  assert.equal(hash(),root+'/'+selected.id);
  await click('[data-action=ic-citation]');
  await show('.ic-evidence.highlight:focus');
  const quick='[data-action=ic-peek][data-key="'+id+'"]';
  await el(quick).focus();
  await page.evaluate(()=>window.scrollTo(0,140));await paint();
  const queue=await state();
  assert.ok(queue.top>0&&queue.y>0&&queue.open===1&&queue.chosen!==link);
  async function preview(){
    await el(quick).press('Enter');
    await show('#ic-peek .tl-peek .ic-origin');
    await show('#ic-peek .close-button:focus');
    assert.equal(await el('#ic-peek .ic-expand').getAttribute('href'),full);
    assert.equal(hash(),queue.hash);
    await oneDrawer();
  }
  await preview();
  const first=incident.alerts.find(a=>a.id===incident.assessment.support[0]);
  assert.equal(first.origins.length,2);
  assert.notEqual(first.origins[0].ref,first.origins[1].ref);
  for(const [i,origin] of first.origins.entries()){
    const item=el('#ic-peek .ic-evidence').locator('.ic-origin').nth(i);
    assert.equal(await item.locator('a').getAttribute('href'),'#case/'+origin.case+'/timeline/'+origin.snapshot);
    const request=page.waitForRequest(base+'/api/incidents/evidence');
    await item.locator('summary').click();
    assert.deepEqual((await request).postDataJSON(),{scope:incident.scope,id,alert:first.id,snapshot:origin.snapshot,ref:origin.ref});
    assert.match(await item.locator('pre').textContent(),/"synthetic": true/);
    await oneDrawer();
  }
  await esc();await show(quick+':focus');
  assert.deepEqual(await state(),queue);
  await preview();
  await load(()=>click('#ic-peek .ic-expand'));
  await show('#ic-detail.ic-full .tl-record-head');
  assert.equal(hash(),full);
  assert.equal(await count('dialog[open],.ic-list'),0);
  assert.equal(await el('#ic-back').getAttribute('href'),queue.hash);
  await show('#primary [href="#incidents"][aria-current=page]');
  await click('.ic-more summary');await esc();await show('.ic-more summary:focus');
  await click('[data-action=ic-tool][data-key=chain]');await show('[data-action=chain-proof]');
  await oneDrawer();await esc();await show('[data-action=ic-tool][data-key=chain]:focus');
  assert.equal(hash(),full);
  await click('[data-action=ic-citation]');
  await show('.ic-evidence.highlight:focus');
  await click('.highlight [data-action=ic-raw]');await show('#dialog[open] .ic-raw');await esc();
  await show('.highlight [data-action=ic-raw]:focus');
  assert.equal(hash(),full);
  const snapshot='.ic-evidence.highlight .actions a';
  await el(snapshot).focus();await paint();
  const timeline=await state();
  assert.ok(timeline.y>0);
  await el(snapshot).press('Enter');
  await show('#timeline-items');
  assert.equal(hash(),timeline.focus);
  await show('#timeline-items [data-ref="'+first.origins[0].ref+'"]');
  await load(()=>page.goBack());
  assert.deepEqual(await state(),timeline);
  await load(esc);
  assert.deepEqual(await state(),queue);
  console.log('Separate selection, dual snapshot references, full detail, tool, Escape, scroll and focus OK');

  await preview();
  const vuln='#vulns/event/'+id;
  await click('#ic-peek a[href="'+vuln+'"]');
  await show('#vl-board input[data-vl-row]');
  assert.equal(hash(),vuln);
  assert.equal(await count('dialog[open]'),0);
  assert.equal(await count('#vl-board input[data-vl-row]'),2);
  await load(()=>page.goBack());
  assert.deepEqual(await state(),queue);
  await preview();
  await load(()=>click('#ic-peek .ic-expand'));
  await click('[data-action=ic-review]');
  await el('#ic-review select').selectOption('working');
  await el('#ic-review textarea').fill('合成事件核对');
  const reviewed=await load(()=>click('#ic-review button[type=submit]'));
  assert.equal(reviewed.state,'working');
  assert.ok(reviewed.rev>incident.rev);
  assert.equal(hash(),full);
  await show('.ic-full .ic-inference');
  await load(()=>click('#ic-back'));
  assert.deepEqual(await state(),queue);
  await load(()=>click('[data-action=ic-next]'));
  assert.ok(await count('.ic-ticket')<50);
  await el('.ic-expand').focus();
  const second=await state();
  await load(()=>el('.ic-expand').press('Enter'));
  await load(()=>click('#ic-back'));
  assert.deepEqual(await state(),second);
  await load(()=>click('[data-action=ic-prev]'));
  await page.goto(base+'/'+root+'/'+missing+'/full');
  await show('#ic-back:focus');
  assert.equal(await count('#ic-title'),0);
  await load(esc);
  console.log('Reverse vulnerability link, history, reviewed revision, pagination and explicit return OK');

  // Simulate an older detail response and a late result from a closed preview.
  const endpoint=base+'/api/incidents/detail';
  await page.route(endpoint,async r=>{
    const response=await r.fetch(),data=await response.json();
    delete data.intelligence;delete data.observations;delete data.similar;delete data.history;
    await r.fulfill({response,json:data});
  },{times:1});
  await load(()=>page.goto(base+'/'+link));await show('#ic-detail .ic-inference');
  await click('[data-action=ic-tab][data-key=similar]');await show('.ic-content .empty');
  await click('[data-action=ic-tab][data-key=log]');await show('.ic-content .empty');
  let release;
  const hold=new Promise(resolve=>release=resolve);
  await page.route(endpoint,async r=>{const response=await r.fetch();await hold;await r.fulfill({response})},{times:1});
  const started=page.waitForRequest(endpoint);
  await click(quick);await started;await esc();await show(quick+':focus');
  const finished=page.waitForResponse(endpoint);
  release();await (await finished).finished();await paint();
  assert.equal(await count('dialog[open],#ic-peek'),0);
  for(const [width,height] of [[390,844],[1280,720]]){
    await page.setViewportSize({width,height});await click('#tl-theme');
    await click(quick);await show('#ic-peek .ic-origin');await oneDrawer();
    await click('#ic-peek [data-action=ic-dismiss]');await show(quick+':focus');
  }
  console.log('Legacy detail, late response, narrow and desktop previews OK');

  await click('.exit-demo');
  await page.waitForURL(base+'/#home');
  const local=await load(()=>page.goto(base+'/'+root));
  assert.notEqual(local.scope,incident.scope);
  assert.equal(await count('.ic-ticket'),1);
  assert.equal(await el('#ic-segment').inputValue(),'active');
  assert.equal(await el('#ic-sort').inputValue(),'queue');
  assert.equal(await el('#ic-search input').inputValue(),'');
  assert.equal(await count(quick),0);
  await page.goto(base+'/#settings');
  await click('[data-action=demo-mode]');
  await page.waitForURL(base+'/#home');
  console.log('Source switch discards selection, filters and order OK');

  const user={account:'sample',session:'synthetic',tenant:'east',organization:'演练',org_id:'demo',permissions:['investigate']};
  await page.route(base+'/api/bootstrap',async r=>{
    const response=await r.fetch();
    await r.fulfill({response,json:{...await response.json(),...user}});
  });
  await page.reload();await show('#iam-logout');
  await load(()=>page.goto(base+'/'+root));
  await load(()=>el('#ic-segment').selectOption('all'));
  await el('#ic-sort').selectOption('count');
  user.permissions=[];
  const reloaded=page.waitForEvent('load');
  await click(quick);await reloaded;await show('#ic-title');
  assert.equal(await count('#ic-peek,[data-action=ic-review]'),0);
  assert.equal(await el('#ic-segment').inputValue(),'active');
  assert.equal(await el('#ic-sort').inputValue(),'queue');
  assert.deepEqual(errors,[]);
  console.log('Changed permissions discard the preview and queue context OK');
}

(async()=>{
  let browser,page;
  try{
    const stopped=once(server,'exit');
    const port=Number(await Promise.race([once(server.stdout,'data').then(([data])=>String(data).trim()),
      stopped.then(()=>{throw Error('fixture server stopped')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    page=await browser.newPage({viewport:{width:1280,height:720}});
    await verify(page,'http://127.0.0.1:'+port);
  }catch(error){
    console.error(error,await page?.locator('body').innerText().then(s=>s.slice(-550)).catch(()=>''));
    process.exitCode=1;
  }finally{
    await browser?.close();server.stdin.end();
  }
})();
