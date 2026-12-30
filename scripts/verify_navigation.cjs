// Run from the repository root with Playwright Core and Chrome installed:
// NODE_PATH=/path/to/node_modules node scripts/verify_navigation.cjs
// The server has a disposable workspace. Team responses below are UI fixtures.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('TRACELENS_')));
const app=spawn('python3',['-Bu','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    server.app=Application(Storage(root))
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  try{
    const port=Number(await Promise.race([
      once(app.stdout,'data').then(([chunk])=>chunk.toString().trim()),
      once(app,'exit').then(()=>{throw Error('Demo server stopped')})
    ]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    page=await browser.newPage({viewport:{width:1280,height:720}});
    page.setDefaultTimeout(8000);
    const errors=[],prompts=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.url(),r.status()])});
    page.on('dialog',d=>{prompts.push(d.message());return d.accept()});
    await page.route('**/*',route=>{
      if(route.request().url().startsWith(base+'/'))return route.continue();
      errors.push('Unexpected external request');return route.abort();
    });
    const el=s=>page.locator(s);
    const click=s=>el(s).click();
    const press=k=>page.keyboard.press(k);
    const wait=s=>el(s).first().waitFor();
    const count=s=>el(s).count();
    const group=k=>'#primary [data-group="'+k+'"]';
    const current=path=>'#primary [aria-current="page"][href="#'+path+'"]';
    const ready=async(key,selector='#main h1')=>{
      await wait(current(key));await wait(selector);
      assert.equal(await count('#main .callout.error'),0,key);
    };
    async function go(hash,key=hash,selector){
      await page.goto(base+'/#'+hash);
      await ready(key,selector);
    }
    async function layout(){
      const metrics=await page.evaluate(()=>{
        const rect=s=>document.querySelector(s).getBoundingClientRect();
        const nav=rect('.tl-rail'),main=rect('#main'),active=rect('#primary [aria-current=page]'),list=rect('#primary');
        return {width:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth,
          separate:main.left>=nav.right&&main.right<=innerWidth,active:active.top>=list.top-1&&active.bottom<=list.bottom+1,
          columns:nav.width,secondary:document.getElementById('secondary').hidden};
      });
      assert.ok(metrics.columns>180&&metrics.separate&&metrics.secondary&&metrics.active&&metrics.overflow===0,
        page.url()+' '+JSON.stringify(metrics));
    }
    async function search(word,shortcut='Control+k'){
      await press(shortcut);await wait('#tl-query:focus');
      await el('#tl-query').fill(word);
    }
    // A bookmark can change while the initial session request is still pending.
    const pending=await browser.newPage();
    pending.on('pageerror',e=>errors.push(e.message));
    try{
      let unblock,arrived;
      const release=new Promise(resolve=>{unblock=resolve});
      const loading=new Promise(resolve=>{arrived=resolve});
      await pending.route('**/api/bootstrap',async r=>{arrived();await release;await r.continue()},{times:1});
      await pending.goto(base+'/#home',{waitUntil:'commit'});
      await loading;
      await pending.evaluate(()=>new Promise(resolve=>{
        addEventListener('hashchange',()=>resolve(),{once:true});
        location.hash='graph';
      }));
      unblock();
      await pending.locator('#gr-query').waitFor({timeout:8000});
      assert.equal(new URL(pending.url()).hash,'#graph');
    }finally{await pending.close()}
    await go('home');
    assert.deepEqual(await el('#primary .tl-category').evaluateAll(rows=>rows.map(a=>a.dataset.label)),
      ['工作台','常用收藏','最近访问','事件中心','调查中心','资产与风险','威胁情报','自动化','团队协作','运营分析','系统管理']);
    assert.equal(await count('#primary a[href="#identity"]'),0);
    await layout();
    await el('.tl-skip').focus();await press('Enter');await wait('#main:focus');
    await el(group('alert')).focus();
    await press('End');await wait(group('settings')+':focus');
    await press('ArrowRight');await press('ArrowRight');
    await wait('#tl-group-settings a[href="#system"]:focus');
    await press('ArrowLeft');await wait(group('settings')+':focus');
    await press('Home');await wait('#primary a[href="#home"]:focus');
    await search('系统管理');
    await press('ArrowDown');await wait('#tl-option-1.chosen');
    await press('ArrowUp');await press('Escape');
    await wait('#primary a[href="#home"]:focus');
    await search('资产画像','Meta+k');
    await press('Enter');await ready('chain');
    await click('#tl-pin');await wait('#tl-group-favorites a[href="#chain"]');
    await click('#tl-collapse');
    await el(group('monitor')).focus();await wait('#tl-nav-tip');
    // A queued scroll following focus must not dismiss the keyboard hint.
    await el('#primary').evaluate(nav=>nav.dispatchEvent(new Event('scroll')));
    assert.ok(await el('#tl-nav-tip').isVisible());
    assert.equal(await el('#tl-nav-tip').innerText(),'资产与风险');
    await press('Escape');
    await el('#primary').evaluate(nav=>nav.dispatchEvent(new Event('scroll')));
    assert.ok(await el('#tl-nav-tip').isHidden());
    assert.equal(await el(group('monitor')).getAttribute('aria-current'),'location');
    await page.reload();await wait('body.tl-compact #tl-collapse[aria-expanded=false]');
    await click(group('favorites'));await wait('#tl-group-favorites a[href="#chain"]');
    await click('#tl-group-favorites [data-favorite="chain"]');
    assert.equal(await count('#tl-group-favorites a'),0);
    await click('#tl-pin');await go('home');
    await click('.tl-demos [data-action=ic-demo]');
    await ready('incidents','#ic-detail');
    await page.waitForFunction(()=>document.querySelector('#tl-group-recent a')?.hash==='#incidents');
    assert.ok(prompts[0].includes('演练')&&prompts[0].includes('额度'));
    await go('cases','cases','#lib-grid tbody');
    await click('[data-action=lib-columns]');
    for(const input of await el('#lib-columns input').all())await input.check();
    await click('#lib-columns button[type=submit]');
    await wait('#lib-grid th:nth-child(10)');
    assert.ok(await el('#lib-grid .table-wrap').evaluate(wrap=>{
      wrap.scrollLeft=wrap.scrollWidth;
      const moved=wrap.scrollLeft>0&&window.scrollX===0;
      wrap.scrollLeft=0;
      return moved;
    }));
    await layout();
    await el('#lib-grid a.ip').first().click();
    await wait('.case-heading');
    await wait(current('cases'));
    await go('intel');
    await click('#tl-context .tl-back');await wait('.case-heading');
    await search('192.0.2.10');await wait('#tl-results [href^="#case/"]');
    await press('Escape');await el('#dialog').waitFor({state:'hidden'});
    await el('#tl-results').waitFor({state:'detached'});
    await click(group('intel'));
    await click('#tl-group-intel a[href="#graph"]');
    await ready('graph','#gr-query');
    assert.equal(new URL(page.url()).hash,'#graph');
    assert.equal(await count('dialog[open]'),0);
    await el('#gr-query [name=target]').fill('192.0.2.10');
    await click('#gr-query button[type=submit]');
    await ready('graph','#gr-plane');
    await go('about');await layout();
    await click(group('recent'));
    const recent=await el('#tl-group-recent a').evaluateAll(rows=>rows.map(a=>a.hash));
    assert.equal(recent[0],'#about');assert.ok(recent.includes('#cases'));
    assert.equal(recent.length,new Set(recent).size);
    assert.ok(recent.every(k=>!k.includes('/')));
    const stored=()=>page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
    assert.doesNotMatch(await stored(),/192\.0\.2\.|case\/|demo:|snapshot|tl-query/);
    await click('#tl-clear');assert.equal(await count('#tl-group-recent a'),0);
    await click(group('recent'));
    console.log('Navigation, shortcuts, focus, favorites, recent features and synthetic incidents OK');

    for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
      await page.setViewportSize({width,height});
      for(const theme of ['dark','light']){
        if((await el('html').getAttribute('data-theme'))!==theme)await click('#tl-theme');
        await wait('html[data-theme='+theme+']');
        await go('incidents','incidents','#ic-detail');await layout();
        await go('cases','cases','#lib-grid tbody');await layout();
        await go('playbooks/review','playbooks','.pb-node');await layout();
        const canvas=await el('.pb-field').boundingBox();
        assert.ok(canvas.width>=580&&canvas.height>=450&&canvas.y+canvas.height<=height,JSON.stringify(canvas));
        await click('#tl-collapse');
        assert.ok((await el('.pb-field').boundingBox()).width>canvas.width+100);
        await click('#tl-collapse');
        await go('home');await layout();
        assert.equal(await count('.tl-demos button'),2);
      }
      console.log(width+' × '+height+' dark/light, library and editor OK');
    }
    await click('.tl-demos [data-action=tl-demo]');
    await wait('#tl-list .tl-job');await wait('#tl-detail');
    await go('desk/review');await layout();
    await page.setViewportSize({width:1280,height:720});
    await go('settings');
    // Wait for the initial frame (including route scroll restoration) before scrolling.
    await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>{window.scrollTo(0,250);done()})));
    const scroll=await page.evaluate(()=>window.scrollY);
    assert.ok(scroll>0);
    await go('about');await page.goBack();await ready('settings');
    await page.waitForFunction(y=>Math.abs(window.scrollY-y)<2,scroll);
    await go('playbooks/runs');await layout();
    await go('system');
    await click('#quick-find');await wait('#tl-query');
    await press('Escape');await wait('#quick-find:focus');
    await click('#quick-find');await wait('#tl-query');
    await el('#tl-query').fill('人工复核模板');
    await press('Enter');await ready('playbooks','.pb-editor');
    await go('about');await click('#tl-pin');
    console.log('Offline review exercise and nested routes OK');

    // Reuse the same tab and synthetic token to exercise separation independently
    // of the normal server-side invalidation of sessions on role/tenant changes.
    const boot=await (await page.request.get(base+'/api/bootstrap')).json();
    const profile={account:'fixture-user-a',tenant:'fixture-blue',organization:'Fixture',permissions:['configure','mcp','investigate','automate']};
    let admin=true,roles=[];
    await page.route('**/api/bootstrap',r=>r.fulfill({json:{...boot,...profile,
      identity:{...boot.identity,team:true,actor:profile.account,admin,roles}}}));
    await page.route('**/api/workspace',r=>r.fulfill({json:{scope:boot.identity.scope,active:0,cases:[],runs:[],
      desk:{actor:profile.account,scope:boot.identity.scope,team:true,admin,roles,role_names:{},jobs:[],notices:[]}}}));
    await page.route('**/api/search',r=>r.fulfill({json:{scope:boot.identity.scope,actor:'different',
      items:[{id:'a'.repeat(32),kind:'desk',title:'Other actor',subtitle:'private-task',
        path:'desk/task/'+'a'.repeat(32),exact:false}],gaps:[],truncated:false}}));
    async function reloadTeam(){
      await page.reload();await wait('#tl-tenant');await ready('about');
      await page.waitForFunction(()=>document.querySelector('[data-group="recent"] small')?.textContent==='1');
      await layout();
    }
    await reloadTeam();
    assert.equal(await count('#tl-group-favorites a'),0);
    await search('组织与成员');await wait('#tl-results [href="#identity/members"]');await press('Escape');
    await go('system');await click('#tl-pin');
    await go('about');
    await page.reload();await wait('#tl-group-favorites a[href="#system"]');
    await click(group('recent'));await wait('#tl-group-recent a[href="#system"]');
    profile.tenant='fixture-green';await reloadTeam();
    assert.equal(await count('#tl-group-favorites a'),0);
    await go('mcp');await click('#tl-pin');await go('about');
    profile.account='fixture-user-b';await reloadTeam();
    assert.equal(await count('#tl-group-favorites a'),0);
    await go('mcp');await click('#tl-pin');await go('about');
    admin=false;profile.permissions=[];roles=['auditor'];
    await reloadTeam();
    for(const hash of ['mcp','management','sources','settings','playbooks/triggers','agent','overview']){
      assert.equal(await count('#primary [href="#'+hash+'"]'),0,hash);
    }
    await search('');await wait('#tl-results a[href="#identity/audit"]');
    assert.equal(await count('#tl-results a[href="#identity/members"],#tl-results a[href="#mcp"],#tl-results a[href="#playbooks/review"]'),0);
    await wait('#tl-results[aria-busy=false]');
    await el('#tl-query').fill('Other');await wait('#tl-results .op-hint');
    assert.equal(await count('#tl-results a'),0);
    await press('Escape');
    assert.doesNotMatch(await stored(),/fixture-|private-case|private-task|192\.0\.2\./);
    assert.ok(!(await stored()).includes(boot.token));
    // Simulate returning to this tab after an account switch elsewhere.
    profile.account='fixture-user-c';
    await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
    await page.waitForFunction(()=>document.querySelector('.avatar')?.title==='fixture-user-c');
    await wait('#tl-tenant');await ready('home','.tl-inbox-empty');
    assert.equal(await count('#tl-group-recent a,.tl-demos'),0);
    assert.deepEqual(errors,[]);
    console.log('Team UI fixtures: tenant, account, permissions and search isolation OK');
  }catch(error){
    console.error(page?.url(),error);process.exitCode=1;
  }finally{
    await browser?.close();app.stdin.end();
  }
})();
