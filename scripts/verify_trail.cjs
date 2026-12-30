const dateTimeInput=require('./browser_datetime.cjs');
// NODE_PATH=/path/to/node_modules node scripts/verify_trail.cjs
// A disposable, synthetic workspace. Neither the browser nor the server needs an external connection.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const backend=spawn('python3',['-Bsu','-c',`
import json, time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, patch('socket.socket.connect',side_effect=AssertionError('external traffic')):
    app=Application(Storage(root))
    app.post('/api/mode',dict(mode='demo'))
    def post(name,**body):
        return app.post('/api/'+name,dict(scope=DEMO_SOURCE,**body))
    now=int(time.time())
    post('incidents/collect',targets=['192.0.2.10','192.0.2.20'],time_from=now-86400,time_to=now,confirm=True)
    app.get('/api/incidents')
    post('vulns/demo',confirm=True)
    rows=app.get('/api/vulns')['items']
    vuln=next(r for r in rows if r['cve']=='CVE-2099-0001' and r['ip']=='192.0.2.10')
    with patch('time.time',return_value=now-7200):
        order=post('repairs/create',vid=vuln['id'],rev=vuln['rev'],assignee='local',goal='CHG-DEMO · 回执演练',minutes=60)
        job=next(j for j in app.get('/api/desk')['jobs'] if j['id']==order['job'])
        post('desk/act',id=job['id'],revision=job['rev'],action='submit',performed=now-7300,note='仅限合成演练，待核对独立复测')
    pending=next(r for r in rows if r['cve']=='CVE-2099-0003')
    other=post('repairs/create',vid=pending['id'],rev=pending['rev'],assignee='local',goal='CHG-TEST · 待办演练',minutes=60)
    item=next(r for r in app.get('/api/inbox')['items'] if r['source_id']==order['id'])
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        server.app=app
        Thread(target=server.serve_forever,daemon=True).start()
        print(json.dumps(dict(port=server.server_port,inbox=item['id'],order=order['id'],job=order['job'],
                              other=other['id'],vid=vuln['id'],eid=vuln['links']['events'][0]['id'])))
        try:
            input()
        except EOFError:
            pass
        finally:
            server.shutdown()
`],{env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  const stop=once(backend,'exit');
  try{
    const ids=JSON.parse(await Promise.race([once(backend.stdout,'data').then(([chunk])=>String(chunk)),
      stop.then(()=>{throw Error('Server stopped')})]));
    const base='http://127.0.0.1:'+ids.port;
    const inbox='#inbox/item/'+ids.inbox,order='#repairs/detail/'+ids.order,job='#desk/task/'+ids.job;
    const vuln='#vulns/detail/'+ids.vid,incident='#incidents/'+ids.eid,related='#vulns/event/'+ids.eid;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking']});
    const context=await browser.newContext({viewport:{width:1280,height:800},serviceWorkers:'block'});
    const errors=[];
    context.on('weberror',e=>errors.push(e.error().message));
    context.on('response',r=>{if(r.status()>=400)errors.push([r.status(),r.url()])});
    await context.route('**/*',r=>{
      if(r.request().url().startsWith(base+'/'))return r.continue();
      errors.push('Unexpected external request');return r.abort();
    });
    page=await context.newPage();
    page.setDefaultTimeout(7000);
    const el=s=>page.locator(s).first();
    const click=s=>el(s).click();
    const see=s=>el(s).waitFor();
    const go=hash=>page.goto(base+'/'+hash);
    const link=hash=>'a[href="'+hash+'"]';
    const hash=()=>new URL(page.url()).hash;
    const trail=async(...expected)=>{
      await el('#tl-trail').waitFor({state:expected.length?'visible':'hidden'});
      assert.equal(await page.locator('#tl-trail').count(),1);
      assert.equal(await el('#tl-trail').isVisible(),!!expected.length,hash());
      const links=await page.locator('#tl-trail a').evaluateAll(nodes=>nodes.map(a=>a.getAttribute('href')));
      assert.deepEqual(links,expected,hash());
      if(expected[0]===inbox)assert.equal(await el('#tl-trail a').innerText(),'← 返回统一待办');
    };
    const back=()=>click('#tl-trail a:last-child');
    const openOrder=async()=>{
      await click('#ibx-detail a[data-inbox-origin]');
      await see('.rp-receipt');assert.equal(hash(),order);await trail(inbox);
    };
    const openVuln=async()=>{
      await click('#rp-board '+link(vuln));
      await see('#vl-panel');assert.equal(hash(),vuln);
    };
    await go('#inbox/overdue');
    await see('#ibx-detail a[data-inbox-origin]');await trail();
    await openOrder();await back();
    await see('#ibx-detail');assert.equal(hash(),inbox);await trail();
    assert.equal(await el('.ibx-tabs [aria-current]').getAttribute('href'),'#inbox/overdue');
    await go('#inbox/repairs');
    await click('.ibx-row[data-id="'+ids.inbox+'"]');
    assert.equal(hash(),inbox);
    await openOrder();await openVuln();await trail(inbox,order);
    await click('#vl-tab-events');await see('#vl-panel '+link(incident));await trail(inbox,order);
    await click('#vl-panel '+link(incident));await see('#ic-detail');await trail(inbox,vuln);
    await click('#ic-detail .ic-more summary');
    await click('#ic-detail '+link(related));await see('.vl-context');await trail(inbox,incident);
    await page.goBack();await see('#ic-detail');await trail(inbox,vuln);
    await page.goForward();await see('.vl-context');await trail(inbox,incident);
    await back();await see('#ic-detail');await trail(inbox,vuln);
    await back();await see('#vl-panel');await trail(inbox,order);
    await back();await see('.rp-receipt');await trail(inbox);
    await click('.rp-receipt');await see('.dk-detail');assert.equal(hash(),job);await trail(inbox,order);
    await click('#tl-trail a:first-child');await see('#ibx-detail');await trail();
    assert.equal(await el('.ibx-tabs [aria-current]').getAttribute('href'),'#inbox/repairs');
    assert.equal(await el('.ibx-row[aria-pressed=true]').getAttribute('data-id'),ids.inbox);
    console.log('Inbox selection, repair, vulnerability, incident, linked records, receipt, back and forward OK');

    // Both views of the same record share a level. The drawer is modal, so exercise actual clicks inside it.
    await openOrder();await openVuln();
    const replace=target=>page.evaluate(h=>history.replaceState(null,'',h),target);
    await replace(vuln+'/full');await trail(inbox,order);
    await replace(vuln);await trail(inbox,order);
    await click('#vl-drawer .vl-drawer-top '+link(order));await see('.rp-receipt');await trail(inbox);
    await openVuln();await page.keyboard.press('Escape');
    await el('#vl-drawer').waitFor({state:'hidden'});assert.equal(hash(),'#vulns');await trail(inbox,order);
    await click('#tl-trail a:first-child');await see('#ibx-detail');await trail();
    await go('#incidents');
    await click('.ic-list '+link(incident));await see('#ic-detail');await trail('#incidents');
    await replace(incident+'/full');await trail('#incidents');
    await click('#ic-detail .ic-more summary');await click('#ic-detail '+link(related));
    await see('.vl-context');await trail(incident+'/full');
    await click('.vl-title[data-key="'+ids.vid+'"]');await see('#vl-panel');await trail(related);
    await click('#vl-drawer .vl-drawer-top '+link(order));await see('.rp-receipt');await trail(vuln);
    await back();await see('#vl-panel');await trail(related);
    await back();await see('.vl-context');await trail(incident+'/full');
    await back();await see('#ic-detail');assert.equal(hash(),incident+'/full');await trail('#incidents');
    await back();await see('.ic-ticket');await trail();
    await go('#cases');
    await click('#lib-grid a.ip');await see('.case-heading');await trail('#cases');
    await click('.tl-case-tabs [data-tab=timeline]');
    assert.ok(hash().includes('/timeline/'));await trail('#cases');
    await back();await see('#lib-grid');await trail();
    console.log('View changes, nested drawers, list parents and cycle removal OK');

    await go('#repairs/active');
    await click('.rp-goal[href="#repairs/detail/'+ids.other+'"]');await see('.rp-receipt');
    await trail('#repairs/active');
    await click('.rp-receipt');await see('[data-action=dk-submit]');await trail('#repairs/detail/'+ids.other);
    await click('[data-action=dk-submit]');
    const date=new Date();
    date.setMinutes(date.getMinutes()-date.getTimezoneOffset());
    await el('#dk-act [name=performed]').fill(dateTimeInput(date));
    await el('#dk-act [name=note]').fill('演练回执 · 待核对复测');
    await click('#dk-act button[type=submit]');
    await see('#rp-verify');assert.equal(hash(),'#repairs/detail/'+ids.other);await trail('#repairs/active');
    await back();await see('.rp-table');await trail();
    console.log('Server-validated receipt and Desk replaceState return to the originating list OK');

    // Identical URLs reached independently must never recover another entry's trail.
    await go('#repairs/overdue');
    const goal='.rp-goal[href="'+order+'"]';
    await click(goal);await see('.rp-receipt');await trail('#repairs/overdue');
    await click('#primary a[href="#inbox"]');await see('#ibx-detail');await trail();
    await go(order);await see('.rp-receipt');await trail();
    await page.goBack();await see('#ibx-detail');await trail();
    await page.goBack();await see('.rp-receipt');await trail('#repairs/overdue');
    await page.reload();await see('.rp-receipt');await trail();
    await go('#repairs/overdue?returnUrl='+encodeURIComponent(inbox));
    await click(goal);await see('.rp-receipt');await trail();
    await go('#repairs');
    await el(goal).evaluate(a=>a.setAttribute('href',a.hash+'?returnUrl=%23inbox'));
    await click('.rp-goal[href*=returnUrl]');await see('#main .callout.error');await trail();
    await go('#repairs');
    await el(goal).evaluate(a=>a.addEventListener('click',e=>e.preventDefault(),{once:true}));
    await click(goal);assert.equal(hash(),'#repairs');
    await go(order);await see('.rp-receipt');await trail();
    await go('#repairs');
    await el(goal).evaluate(a=>a.click());await see('.rp-receipt');await trail();
    await go('#repairs');
    await el(goal).evaluate(a=>a.target='_blank');
    const [tab]=await Promise.all([page.waitForEvent('popup'),click(goal)]);
    await tab.locator('.rp-receipt').waitFor({timeout:7000});
    assert.ok(await tab.locator('#tl-trail').isHidden());await tab.close();
    assert.equal(hash(),'#repairs');await trail();
    await go(order);await see('.rp-receipt');await trail();
    await openVuln();await trail(order);
    const stored=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage,history.state]));
    for(const id of [ids.inbox,ids.vid,ids.order,ids.job,ids.eid,'CHG-DEMO','演练回执'])assert.ok(!stored.includes(id));
    console.log('Independent visits, reload, malformed URLs, cancelled and synthetic clicks, new tabs and privacy OK');

    // Simulate an older browser with no Navigation API. Only an opaque entry key is needed.
    const original=page;
    page=await context.newPage();
    page.setDefaultTimeout(7000);
    await page.addInitScript(()=>Object.defineProperty(window,'navigation',{value:undefined}));
    await go('#inbox/repairs');await click('.ibx-row[data-id="'+ids.inbox+'"]');
    await openOrder();await openVuln();await trail(inbox,order);
    await page.goBack();await see('.rp-receipt');await trail(inbox);
    await page.goForward();await see('#vl-panel');await trail(inbox,order);
    assert.deepEqual(await page.evaluate(()=>Object.keys(history.state)),['tlVisit']);
    assert.ok(!(await page.evaluate(()=>JSON.stringify(history.state))).includes(ids.vid));
    await back();await see('.rp-receipt');await trail(inbox);
    await page.close();page=original;
    console.log('History fallback without Navigation API OK');

    // Same tab, synthetic Team access fixture. The application rechecks permissions on focus.
    const boot=await (await page.request.get(base+'/api/bootstrap')).json();
    const profile={...boot,account:'example',tenant:'demo',organization:'演练',permissions:['investigate'],
      identity:{...boot.identity,team:true,actor:'example',admin:false,roles:['analyst']}};
    await page.route('**/api/bootstrap',r=>r.fulfill({json:profile}));
    await go('#incidents');await page.reload();
    await see('#tl-tenant');
    // The old list already has an #ic-detail. Wait for the requested record's render.
    await see('.ic-list '+link(incident));
    const loaded=page.waitForResponse(base+'/api/incidents/detail');
    await click('.ic-list '+link(incident));
    await (await loaded).finished();
    await see('#ic-detail '+link(incident+'/full'));await trail('#incidents');
    // Exercise a module-owned button switching view without a normal anchor.
    await page.evaluate(()=>{
      const button=document.createElement('button');
      button.id='fixture-full';button.textContent='整页';
      button.onclick=()=>{location.hash+='/full'};
      document.getElementById('ic-detail').prepend(button);
    });
    await click('#fixture-full');
    await el('#fixture-full').waitFor({state:'detached'});
    assert.equal(hash(),incident+'/full');await trail('#incidents');
    await see('#ic-detail.ic-full');
    await page.goBack();await see('#ic-detail '+link(incident+'/full'));await trail('#incidents');
    profile.permissions=[];
    await Promise.all([page.waitForEvent('load'),page.evaluate(()=>window.dispatchEvent(new Event('focus')))]);
    await see('#ic-detail');await trail();
    assert.deepEqual(errors,[]);
    console.log('Permission change clears the trail OK');
  }catch(e){
    console.error(page?.url(),e);
    process.exitCode=1;
  }finally{
    backend.stdin.end();await browser?.close();
    const [code]=await stop;
    if(code!==0)process.exitCode=1;
  }
})();
