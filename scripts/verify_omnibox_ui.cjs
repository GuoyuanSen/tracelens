// NODE_PATH=<existing Playwright modules> node scripts/verify_omnibox_ui.cjs
// Real shell + app + styles, disposable browser context, all I/O intercepted.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=file=>fs.readFileSync(path.join(root,file),'utf8');
const base='http://127.0.0.1:31327';
const demo='demo://tracelens/training-v1',local='local://offline';
const boot={token:'fixture-token',version:'fixture',identity:{actor:'local',roles:[],scope:local},
  config:{mode:'live',tdp_url:'',instance:'本机离线库',offline:true,ready:false}};
const id=i=>i.toString(16).padStart(32,'0');
const record=(kind,i,url,title,exact=false)=>({kind,id:id(i),path:url+id(i),title,exact,subtitle:'演练终端 · 192.0.2.10'});
const sample=[
  {...record('case',1,'case/','终端调查'),path:'case/'+id(1)+'/overview/'+id(2)},
  record('desk',3,'desk/task/','协作流程 TL-0000000'),
  record('vuln',4,'vulns/detail/','CVE-2099-1234 · 组件缺陷',true),
  record('asset',5,'assets/detail/','演练终端 01'),
  record('repair',6,'repairs/detail/','核对修复回执'),
  record('integration',7,'integrations/detail/','外部单号 SYN-42'),
  record('incident',8,'incidents/','异常外连'),
  record('exception',9,'exceptions/detail/','风险接受'),
  record('cloud',10,'cloud/detail/','云资源'),
  record('runbook',11,'runbooks/detail/','核查手册')
];
const calls=[],errors=[];
let response={},status=200,hold;
const reply=items=>({items,gaps:[],truncated:false});
function delay(){
  let release;
  const pending=new Promise(resolve=>release=resolve);
  hold=pending;
  return release;
}
async function handle(route){
  try{
    const req=route.request(),url=new URL(req.url()),p=url.pathname;
    assert.equal(url.origin,base);
    if(p==='/api/bootstrap')return await route.fulfill({json:boot});
    if(p==='/api/search'){
      assert.equal(req.method(),'POST');
      assert.equal(url.search,'');
      assert.equal(req.headers()['x-tracelens-token'],boot.token);
      const body=req.postDataJSON();
      assert.deepEqual(Object.keys(body).sort(),['q','scope']);
      assert.equal(body.scope,boot.identity.scope);
      assert.ok(body.q.trim()&&[...body.q].length<=160);
      const json={scope:body.scope,actor:boot.identity.actor,...response};
      const code=status;
      calls.push(body.q);
      if(hold){const pending=hold;hold=null;await pending}
      return await route.fulfill({json,status:code});
    }
    assert.equal(req.method(),'GET');
    if(p==='/'){
      // The integration branch owns the stylesheet registration.
      let html=read('index.html');
      if(!html.includes('/navigator.css'))html=html.replace('</head>','<link rel="stylesheet" href="/navigator.css"></head>');
      return await route.fulfill({body:html,contentType:'text/html; charset=utf-8'});
    }
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    if(p==='/app.js'){
      // Only the in-memory fixture can switch roles/source during a pending request.
      return await route.fulfill({body:read('app.js')+'\nwindow.fixture={state,shell};',contentType:'text/javascript; charset=utf-8'});
    }
    return await route.fulfill({path:path.join(root,p.slice(1))});
  }catch(err){errors.push(String(err));await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),click=s=>el(s).click(),press=k=>page.keyboard.press(k);
  const wait=s=>el(s).first().waitFor(),count=s=>el(s).count();
  const query=q=>el('#tl-query').fill(q),results='#tl-results',options=results+' a';
  const first=()=>el(options).first().getAttribute('href');
  const ready=()=>wait(results+'[aria-busy=false]');
  const filter=f=>click('#tl-search-scope [data-filter="'+f+'"]');
  const open=async(key='Control+k')=>{await press(key);await wait('#tl-query:focus')};
  const close=async()=>{await press('Escape');await el('#tl-query').waitFor({state:'detached'})};
  const search=async q=>{await query(q);await ready()};
  const start=async()=>{
    await page.goto(base+'/?fixture='+(boot.account?'team':'local')+'#about');
    await page.waitForFunction(()=>window.fixture&&document.querySelector('#primary [aria-current=page]'));
    await wait('#main h1');
  };
  const shot=async name=>{
    if(process.env.TL_SHOTS)await page.screenshot({path:path.join(process.env.TL_SHOTS,name+'.png'),caret:'hide'});
  };
  const pending=async q=>{
    const release=delay();
    const request=page.waitForRequest(r=>r.url()===base+'/api/search'&&r.postDataJSON().q===q);
    const result=page.waitForResponse(r=>r.url()===base+'/api/search'&&r.request().postDataJSON().q===q);
    await query(q);await request;
    return async()=>{
      release();await (await result).finished();
      await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done))));
    };
  };

  await start();
  const nav=k=>'#primary [data-nav="'+k+'"]';
  await el(nav('home')).focus();
  await press('ArrowDown');await wait(nav('hub')+':focus');
  await press('ArrowDown');await wait(nav('inbox')+':focus');
  await press('ArrowRight');await wait('#primary [data-favorite=inbox]:focus');
  await press('Enter');await wait('#tl-group-favorites a[href="#inbox"]');
  await click('#tl-collapse');await el(nav('inbox')).focus();await wait('#tl-nav-tip');
  assert.equal(await el('#tl-nav-tip').innerText(),'统一待办');
  assert.ok(await el(nav('inbox')).isVisible());
  await click('#tl-collapse');
  await el('#quick-find').focus();await press('Enter');await wait('#tl-query:focus');
  assert.equal(await first(),'#inbox');
  await shot('shortcuts');
  const links=await el(options).evaluateAll(rows=>rows.map(a=>a.hash));
  assert.equal(new Set(links).size,links.length);
  for(const key of ['mine','review','overdue','soon','repairs','evidence'])assert.ok(links.includes('#inbox/'+key));
  assert.ok(!links.includes('#inbox/team'));
  for(const key of ['mine','review','issued','metrics'])assert.ok(links.includes('#desk/'+key));
  await filter('records');await ready();await filter('features');
  await search('我的待办');assert.equal(await first(),'#inbox/mine');
  await search('协作 我的');assert.equal(await first(),'#desk/mine');
  await search('临期');assert.equal(await first(),'#inbox/soon');
  await search('ＣＶＥ 漏洞');assert.equal(await first(),'#vulns');
  await search('系统管理');await press('ArrowDown');await wait('#tl-option-1.chosen');
  assert.equal(await el('#tl-query').getAttribute('aria-activedescendant'),'tl-option-1');
  await press('ArrowUp');await press('ArrowUp');assert.ok(await el(options).last().evaluate(a=>a.matches('.chosen')));
  await close();await wait('#quick-find:focus');
  await open('Meta+k');await query('连接设置');await press('Enter');
  await wait('#settings-form');assert.equal(new URL(page.url()).hash,'#settings');
  await page.waitForTimeout(250);
  assert.deepEqual(calls,[]);
  console.log('Permanent navigation, legacy desk, favorites, focus, local aliases and shortcuts OK');

  await open();
  await el('#tl-query').dispatchEvent('compositionstart');
  await query('待办');await press('Enter');await page.waitForTimeout(270);
  assert.deepEqual(calls,[]);await wait('#tl-query:focus');
  await el('#tl-query').dispatchEvent('compositionend');
  response=reply(sample);
  await query('ＣＶ');await query('CVE-2099');await search('ＣＶＥ-2099-1234');
  assert.deepEqual(calls,['CVE-2099-1234']);
  assert.equal(await first(),'#'+sample[2].path);
  assert.equal(await el('#tl-option-0 mark').innerText(),'CVE-2099-1234');
  assert.equal(await count(options),10);
  assert.equal(await count(results+' [role=group]'),3);
  await filter('records');await ready();assert.equal(await count(options),2);
  await filter('risk');await ready();assert.equal(await count(options),8);
  await filter('all');await ready();
  for(const row of sample)assert.equal(await count(options+'[href="#'+row.path+'"]'),1);
  await close();

  response=reply(sample.slice(0,5));
  for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
    await page.setViewportSize({width,height});
    for(const theme of ['dark','light']){
      if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
      await open();await search('192.0.2.10');
      const bad=await page.evaluate(()=>{
        const selectors=['.tl-rail','.tl-top','.tl-right','#primary','#dialog','#tl-results','.tl-search-tools','#tl-search-help'];
        const bad=selectors.filter(s=>{
          const el=document.querySelector(s),box=el.getBoundingClientRect();
          return el.scrollWidth>el.clientWidth+1||box.left<0||box.right>innerWidth+1||box.bottom>innerHeight+1;
        });
        if(document.documentElement.scrollWidth!==innerWidth)bad.push('body');
        if(document.querySelector('#dialog').scrollHeight>document.querySelector('#dialog').clientHeight+1)bad.push('nested scroll');
        return bad;
      });
      assert.deepEqual(bad,[],width+' '+theme+' '+bad);
      if(width===1280)await shot('search-'+theme);
      await close();
    }
  }
  console.log('IME, debounce, typed results, exact ordering and 1280/1440/1920 dark/light layout OK');

  await open();
  const untrusted='<img src="no" data-bad> & <script>sentinel</script>';
  const match={...sample[0],title:'终端 '+untrusted,subtitle:'192.0.2.10 '+untrusted};
  response={items:[match,match,...[
    {id:id(8)}, {kind:'asset'}, {kind:'constructor'}, {kind:'__proto__'}, {path:'#'+match.path},
    {path:'https://invalid.example/'},{path:match.path+'?url=outside'},{path:'case/'+id(1)+'/notes/'+id(2)},
    {path:match.path+'/'},{path:match.path+'%0A'},{path:match.path+'\n'},{id:'../'},
    {title:[]},{exact:1}
  ].map(o=>({...match,title:'PRIVATE_FIXTURE',...o}))],truncated:true,gaps:['PRIVATE_FIXTURE']};
  await search('终端 192.0.2.10');
  assert.equal(await count(options),1);
  assert.equal(await count('#tl-results mark'),2);
  assert.ok((await el('#tl-results').innerText()).includes(untrusted));
  assert.equal(await count('#tl-results img,#tl-results script'),0);
  assert.doesNotMatch(await el('#dialog').innerText(),/PRIVATE_FIXTURE/);
  assert.match(await el('#tl-search-note').innerText(),/部分记录.*补充关键词/);
  for(const patch of [{scope:demo},{actor:'other'},{items:null}]){
    response={...reply([sample[0]]),...patch};
    await search('invalid'+JSON.stringify(patch));
    assert.equal(await count(options),0);await wait('#tl-search-note');
  }
  response=reply(Array.from({length:51},(_,i)=>record('asset',i,'assets/detail/','合成资产 '+i)));
  await search('合成资产');assert.equal(await count(options),50);
  assert.match(await el('#tl-search-note').innerText(),/补充关键词/);
  status=503;response={error:'PRIVATE_FIXTURE'};
  await search('整改工单');await wait('#tl-search-note button');
  assert.equal(await first(),'#repairs');
  assert.doesNotMatch(await el('#dialog').innerText(),/PRIVATE_FIXTURE/);
  status=200;response=reply([sample[2]]);await click('#tl-search-note button');await ready();
  assert.equal(await first(),'#'+sample[2].path);
  response=reply([]);
  await search('unknown');await wait('#tl-results .op-hint');
  assert.equal(await count(options),0);
  await press('Enter');await wait('#tl-query:focus');

  response=reply([{...sample[0],exact:true}]);
  const stable=await pending('系统管理');
  await press('ArrowDown');
  const focused=await el('#tl-results .chosen').getAttribute('href');
  await stable();assert.equal(await el('#tl-results .chosen').getAttribute('href'),focused);
  const earlier=await pending('old-query');
  response=reply([sample[1]]);
  await search('new-query');await earlier();
  assert.equal(await first(),'#'+sample[1].path);
  const outdated=await pending('discarded');
  await filter('features');await outdated();
  assert.equal(await count(options),0);
  await filter('all');await ready();
  const closed=await pending('closed');
  await close();await open();await closed();
  assert.equal(await count(options+'[href^="#desk/task/"]'),0);
  await close();
  console.log('Escaping, invalid routes, deduplication, errors, retry and stale responses OK');

  // The fixture can update nested state without a page reload.
  await open();
  const late=await pending('source-change');
  await page.evaluate(()=>window.fixture.state.config.instance='other');
  await late();await el('#tl-query').waitFor({state:'detached'});
  boot.config.mode='demo';boot.identity.scope=demo;
  // A mode change can complete before the workspace updates identity.scope.
  await page.evaluate(config=>window.fixture.state.config=config,boot.config);
  await open();await search('local-demo');assert.equal(await first(),'#'+sample[1].path);
  await close();
  boot.account='fixture-analyst';boot.tenant='fixture-blue';boot.org_id='blue';
  boot.organization='很长的合成租户名称供空间检查';boot.session='fixture-session';
  boot.identity={actor:boot.account,admin:false,team:true,roles:['lead'],lead:true,scope:demo};
  boot.permissions=['investigate','automate'];
  await page.setViewportSize({width:1280,height:720});
  await start();await wait('#tl-tenant');
  assert.equal(await count('#tl-group-favorites a'),0);
  await open();await wait(options+'[href="#inbox/team"]');
  await search('TL-0000000');assert.equal(await first(),'#'+sample[1].path);
  await close();
  await page.evaluate(async()=>{
    const {state,shell}=window.fixture;
    history.replaceState(null,'','#inbox/team');shell.sync('inbox','team');
    await shell.restore(state.routeVersion);
  });
  await wait('#primary [data-nav=inbox][aria-current=page]');
  await click('#tl-pin');await wait('#tl-group-favorites a[href="#inbox/team"]');
  await wait('#quick-find span');await wait('#quick-find kbd');
  await shot('team');
  const fits=await page.evaluate(()=>document.querySelector('.tl-top').scrollWidth<=document.querySelector('.tl-top').clientWidth);
  assert.ok(fits);
  await open();
  const revoked=await pending('permissions-change');
  await page.evaluate(()=>{
    const {state,shell}=window.fixture;
    state.permissions=[];state.identity.lead=false;state.identity.roles=['auditor'];
    shell.sync('inbox','team');
  });
  await revoked();await el('#tl-query').waitFor({state:'detached'});
  await open();
  for(const hash of ['inbox/team','overview','agent','playbooks/review','identity/members','mcp','sources']){
    assert.equal(await count('#primary [href="#'+hash+'"],#tl-results [href="#'+hash+'"]'),0,hash);
  }
  await wait(options+'[href="#identity/audit"]');
  const switched=await pending('account-change');
  await page.evaluate(()=>window.fixture.state.account='fixture-next');
  await switched();await el('#tl-query').waitFor({state:'detached'});
  await page.evaluate(()=>window.fixture.state.account=window.fixture.state.identity.actor);
  await open();
  const changed=await pending('tenant-change');
  await page.evaluate(()=>window.fixture.state.tenant='fixture-green');
  await changed();await el('#tl-query').waitFor({state:'detached'});
  const saved=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  assert.doesNotMatch(saved,/fixture-|192\.0\.2\.10|discarded|TL-0000000|PRIVATE_FIXTURE|CVE-2099|demo:|desk\/task\/|case\//);
  console.log('Source, actor, Team membership, permissions, tenant isolation and storage OK');
}

(async()=>{
  const browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
  try{
    const page=await browser.newPage({viewport:{width:1280,height:720},serviceWorkers:'block'});
    page.setDefaultTimeout(6000);
    page.on('pageerror',err=>errors.push(String(err)));
    await page.route('**/*',handle);
    await verify(page);
    assert.deepEqual(errors,[]);
  }catch(err){
    console.error(err,errors);process.exitCode=1;
  }finally{
    await browser.close();
  }
})().catch(err=>{console.error(err);process.exitCode=1});
