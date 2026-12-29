// NODE_PATH=<Playwright modules> node scripts/verify_correlations_ui.cjs
// No listener or upstream. Serve the application and synthetic API in memory.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.resolve(__dirname,'../tracelens/static');
const read=name=>fs.readFileSync(path.join(root,name),'utf8');
const base='http://127.0.0.1:31327',demo='demo://tracelens/training-v1',offline='local://offline';
const now=1793600000,marker='<i data-fixture="inert">合成说明</i>',report='# 跨平台关联摘要（脱敏）\n\n仅显示统计。\n';
const key=i=>i.toString(16).padStart(32,'0');
const boot={identity:{actor:'local',roles:[]},organization:'合成团队',permissions:[],token:'fixture',version:'fixture',
  config:{mode:'demo',offline:true,tdp_url:'',ready:true,instance:'示例来源',ai_ready:false}};
const scope=()=>boot.config.mode==='demo'?demo:offline;
const calls=[],errors=[],downloads=[];
const count=name=>calls.filter(c=>c.name===name).length;
const last=name=>calls.filter(c=>c.name===name).at(-1)?.body;
let items=[],canManage=true,canExport=true,delay,failure,patch;
function group(i,state='pending',conflict=false){
  const asset_id='asset_id=lab-'+i,indicator='sample-'+i+'.example.org',start=now-900-i*100;
  const platforms=i===1?['onedns','tdp','onesec']:['onedns','edr'];
  const timeline=platforms.map((platform,k)=>({
    id:key(1000+i*10+k),platform,asset_id:conflict&&k?'asset_id=second':asset_id,ip:'192.0.2.'+i,indicator,
    kind:['dns','incident','network'][k],title:platform+' 合成记录 '+i,observed:start+(i===2?0:k*13),
    source_id:key(2000+i*10+k),basis:'e'.repeat(64)
  }));
  const history=state==='pending'?[]:[{at:now-10,actor:boot.identity.actor,action:state==='dismissed'?'dismiss':'confirm',note:'复核 '+marker}];
  return {id:key(i),basis:key(3000+i).repeat(2),asset_id:conflict?'':asset_id,indicator,platforms,start,end:timeline.at(-1).observed,
    timeline:timeline.reverse(),reasons:['不同平台出现相同指标','仅作候选'],gaps:[conflict?'同一 IP 对应不同资产标识':'需核对设备归属'],
    state,conflict,rev:history.length,history};
}
function board(){
  const n=state=>items.filter(r=>r.state===state).length;
  return {scope:scope(),actor:boot.identity.actor,team:!!boot.account,demo:scope()===demo,now,can_manage:canManage,can_export:canExport,
    items,metrics:{total:items.length,pending:n('pending')+n('stale'),confirmed:n('confirmed'),dismissed:n('dismissed'),conflicts:items.filter(r=>r.conflict).length}};
}
function respond(name,b){
  if(name==='bootstrap')return boot;
  if(name==='correlations')return board();
  assert.ok(!boot.identity.roles.includes('auditor'));
  if(name==='export'){
    assert.ok(canExport);assert.deepEqual(b,{scope:scope()});return {markdown:report};
  }
  const r=items.find(r=>r.id===b.id);
  assert.ok(canManage&&r&&b.note.trim()&&b.note.length<=1000);
  assert.deepEqual(b,{scope:scope(),id:r.id,rev:r.rev,basis:r.basis,note:b.note.trim(),confirm:true});
  assert.equal(r.state!=='pending',name==='reopen');
  assert.ok(!r.conflict||name!=='confirm');
  r.rev++;r.state={confirm:'confirmed',dismiss:'dismissed',reopen:'pending'}[name];
  r.history.push({at:now,actor:boot.identity.actor,action:name,note:b.note});
  return r;
}

// Exercise the shared shell even when the router is being developed in another worktree.
let app=read('app.js'),html=read('index.html'),shell=read('shell.js');
if(!app.includes('createCorrelations')){
  app="import {createCorrelations} from './correlations.js';\n"+app
    .replace('const integrations=',"const correlations=createCorrelations({state,api,modal,closeModal,toast,route});\nconst integrations=")
    .replaceAll('integrations.destroy();','integrations.destroy();correlations.destroy();')
    .replace("'changes','integrations'","'changes','correlations','integrations'")
    .replace("if(page==='integrations')","if(page==='correlations')return await correlations.show(page,id,tab);\n    if(page==='integrations')")
    .replace("if(name.startsWith('ix-'))","if(name.startsWith('crv-'))return action(button,()=>correlations.click(button));\n  if(name.startsWith('ix-'))")
    .replace("if(form.id.startsWith('ix-'))","if(form.id.startsWith('crv-'))return correlations.submit(form,values);\n    if(form.id.startsWith('ix-'))");
  html=html.replace('</head>','<link rel="stylesheet" href="/correlations.css"></head>');
  shell=shell.replace("['integrations','集成中心']","['correlations','跨平台关联'],['integrations','集成中心']");
}
// Change one dimension mid-request without a normal router teardown.
app+='\nwindow.switchFixture=patch=>Object.assign(state,patch);\n';
function hold(name){
  const h={name};
  h.arrived=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('No request for '+name)),8000);
    h.arrive=()=>{clearTimeout(timer);resolve()};
  });
  h.pending=new Promise(resolve=>h.release=resolve);
  return delay=h;
}
async function fixture(route){
  try{
    const req=route.request(),url=new URL(req.url()),p=url.pathname;
    assert.equal(url.origin,base);
    if(p.startsWith('/api/')){
      assert.match(p,/^\/api\/(bootstrap|correlations(\/(confirm|dismiss|reopen|export))?)$/);
      const name=p.split('/').at(-1),body=req.postDataJSON();
      assert.equal(req.method(),['bootstrap','correlations'].includes(name)?'GET':'POST');
      calls.push({name,body});
      if(failure===name){failure=null;return route.fulfill({status:409,json:{error:'复核依据已变更。'+marker}})}
      const json=structuredClone(respond(name,body));
      if(patch?.name===name){Object.assign(json,patch.data);patch=null}
      if(delay?.name===name){const h=delay;delay=null;h.arrive();await h.pending}
      return route.fulfill({json});
    }
    assert.equal(req.method(),'GET');
    if(p==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"}});
    if(p==='/app.js'||p==='/shell.js')return route.fulfill({body:p==='/app.js'?app:shell,contentType:'text/javascript; charset=utf-8'});
    assert.match(p,/^\/[\w.-]+\.(js|css|png|svg)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(error){errors.push(error.stack);await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const btn=name=>'[data-action=crv-'+name+']',tap=name=>click(btn(name));
  const field=name=>el('[name='+name+']');
  const rows=async(s,n)=>assert.equal(await el(s).count(),n,s),absent=s=>rows(s,0);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const reload=async(target='.crv-list')=>{await page.reload();await see(target)};
  const go=async(part='',target='.crv-list')=>{
    const old=await page.$('#crv-board,.callout.error');
    await page.evaluate(value=>{location.hash=value},'correlations'+part);
    if(old)await page.waitForFunction(node=>!node.isConnected,old);
    await see(target);
  };
  const detail=r=>go('/detail/'+r.id,'.crv-summary');
  const prepare=async(name,note)=>{
    await tap(name);await see('#crv-'+name);await field('note').fill(note);await field('confirm').check();
  };
  const submit=()=>click('.crv-modal [type=submit]');
  const release=async h=>{
    const res=page.waitForResponse(r=>r.url().endsWith('/'+h.name));h.release();await (await res).finished();
    await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done))));
  };
  async function layout(){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768],[991,740]]){
      await page.setViewportSize({width,height});
      for(const theme of ['dark','light']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#crv-board,.crv-head,.crv-card,.crv-columns,.crv-stack,.crv-metric,.crv-list,.table-wrap,.crv-summary,.crv-chart,.crv-events,.crv-modal';
          const bad=[...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,display:getComputedStyle(document.querySelector('.crv-head')).display,
            bottom:document.querySelector('.crv-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const message=JSON.stringify({width,theme,stats});
        assert.equal(stats.display,'flex',message);assert.deepEqual(stats.bad,[],message);
        assert.ok(stats.overflow<=1&&(!stats.bottom||stats.bottom<height),message);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }

  await page.goto(base+'/#correlations');
  await see('.crv-empty');await text('.crv-empty','暂无');await absent(btn('export'));
  await text('.crv-head','合成演练');await text('.crv-head','不足以判定为同一事件');
  items=Array.from({length:13},(_,i)=>group(i+1,['pending','pending','stale','confirmed','dismissed'][i],i===1));
  const [first,conflict,stale,,long]=items;
  long.asset_id=marker+'W'.repeat(120);long.indicator='f'.repeat(64);
  long.reasons.push(marker);long.gaps.push(marker);
  Object.assign(long.timeline[0],{title:marker+'A'.repeat(200),source_id:'https://fixture.invalid/'+marker});
  long.timeline[1].source_id='demo-01';
  await reload();await rows('.crv-table tbody tr',10);await absent('[data-fixture]');await layout();
  await text('[data-key=pending] strong','11');await text('[data-key=conflicts] strong','1');
  await tap('next');await rows('.crv-table tbody tr',3);await tap('prev');
  await click('[data-key=conflicts]');await rows('.crv-table tbody tr',1);await text('#crv-rows','证据冲突');
  await field('status').selectOption('stale');await rows('.crv-table tbody tr',1);
  await text('#crv-rows','依据已变更');await tap('reset');
  await field('platform').selectOption('onesec');await rows('.crv-table tbody tr',1);
  await field('q').fill('SAMPLE-1.');await field('q').press('Enter');await rows('.crv-table tbody tr',1);
  await field('q').fill('192.0.2.2');await text('.crv-empty','没有匹配');
  await tap('reset');await field('q').fill('tdp 合成记录');await rows('.crv-table tbody tr',1);
  await click('.crv-title');await see('.crv-summary');await text('.crv-summary',first.indicator);
  await rows('.crv-lane',3);await rows('.crv-lane circle',3);
  assert.deepEqual(await el('#crv-events time').evaluateAll(es=>es.map(e=>Date.parse(e.dateTime)/1000)),[first.start,first.start+13,first.end]);
  await see('#crv-events a[href="#incidents/'+key(2011)+'"]');
  await see('#crv-events a[href="#fusion/'+first.indicator+'/'+(first.start-1)+'/'+(first.start+1)+'"]');
  await tap('platform');await rows('.crv-events li',1);await text('.crv-events','OneDNS');
  await tap('all');await rows('.crv-events li',3);await layout();
  await detail(long);await text('.crv-log',marker);await text('.crv-events',marker);await text('.crv-events','演练记录');
  await absent('.crv-events a,[data-fixture]');await prepare('reopen','取消复核');await layout();await tap('cancel');
  await el('.crv-modal').waitFor({state:'detached'});assert.equal(count('reopen'),0);
  console.log('Empty states, desktop themes, pagination, filters, chronological timeline, safe links and escaping OK');

  await detail(conflict);await text('.crv-warning','无法确认');await text('.crv-gaps','不同资产标识');
  await absent(btn('confirm'));await see(btn('dismiss'));await text('.crv-chart','同一秒');
  await detail(stale);await text('.crv-warning','已过期');await absent(btn('confirm')+','+btn('dismiss'));await see(btn('reopen'));
  await detail(first);await tap('confirm');await field('note').fill('未勾选');await submit();assert.equal(count('confirm'),0);
  await field('note').fill('    ');await field('confirm').check();await submit();
  await text('.crv-error','复核意见');assert.equal(count('confirm'),0);
  await page.keyboard.press('Escape');await el('.crv-modal').waitFor({state:'detached'});
  const note='核对三方证据 '+marker;
  await prepare('confirm',' '+note+' ');const confirmed=hold('confirm');await submit();await confirmed.arrived;
  assert.ok(await el('.crv-modal [type=submit]').isDisabled());
  await el('.crv-modal').evaluate(f=>f.requestSubmit());assert.equal(count('confirm'),1);
  await release(confirmed);await see(btn('reopen'));
  assert.deepEqual(last('confirm'),{scope:demo,id:first.id,basis:first.basis,rev:0,note,confirm:true});
  await text('.crv-summary','已确认');await text('.crv-log',note);await absent('[data-fixture]');
  await prepare('reopen','证据补充');await submit();await see(btn('dismiss'));
  assert.equal(last('reopen').rev,1);await text('.crv-summary','待复核');
  await prepare('dismiss','人工排除');await submit();await see(btn('reopen'));
  await text('.crv-summary','已排除');await rows('.crv-log li',3);await text('.crv-log li','人工排除');
  const [file]=await Promise.all([page.waitForEvent('download'),tap('export')]);
  assert.equal(file.suggestedFilename(),'TraceLens-correlations.md');
  assert.equal(fs.readFileSync(await file.path(),'utf8'),report);
  assert.deepEqual(last('export'),{scope:demo});
  failure='reopen';await prepare('reopen','版本已变化');await submit();
  await see('#toast.error:visible');await text('#toast',marker);await absent('[data-fixture],.crv-modal');await rows('.crv-log li',3);
  patch={name:'reopen',data:{basis:'b'.repeat(64)}};await prepare('reopen','检查依据');await submit();
  await see('#toast.error:has-text("不符")');await see(btn('confirm'));await rows('.crv-log li',4);
  console.log('Conflicting and stale evidence, consent, revision checking, duplicate submission, history and export OK');

  const pending=hold('confirm');await prepare('confirm','离开详情');await submit();await pending.arrived;
  await go();await release(pending);await absent('.crv-summary,.crv-modal,#toast:visible');
  const readWait=hold('correlations');
  await click('.crv-title');await readWait.arrived;
  await go('/detail/'+conflict.id,'.crv-warning');await release(readWait);
  await text('.crv-summary',conflict.indicator);await absent(btn('confirm'));
  const reads=count('correlations');
  for(const part of ['/detail/bad','/detail/'+first.id+'/extra','/bad/'+first.id]){
    await go(part,'.callout.error');await absent('#crv-board');
  }
  assert.equal(count('correlations'),reads);
  await go('/detail/'+key(500),'.crv-empty');await absent('.crv-log,#crv-events');
  await go();
  for(const data of [{team:true},{actor:'other'},{demo:false},{scope:offline},{scope:'demo://other'},{items:[first,first]},
      {items:[{...stale,history:[{...stale.history[0],actor:'other'}]}]},{items:[{...first,platforms:['tdp','tdp']}]},
      {items:[{...first,rev:-1}]},{items:[{...first,basis:'bad'}]},{items:[{...first,id:marker}]}]){
    patch={name:'correlations',data};await reload('.callout.error');await absent('#crv-board,[data-fixture]');
  }
  console.log('Stale reads and writes, invalid routes, missing records and malformed snapshots OK');

  boot.account=boot.identity.actor='operator';boot.config.mode='live';boot.identity.roles=['operator'];
  boot.permissions=['investigate','export'];items=[group(15)];canManage=canExport=false;
  await page.goto(base+'/?team=1#correlations/detail/'+items[0].id);await see('.crv-summary');
  await text('.crv-head','只读');await absent(btn('confirm')+','+btn('export'));
  canManage=canExport=true;boot.identity.roles=['auditor'];await reload('.crv-summary');
  await absent(btn('confirm')+','+btn('export'));
  boot.identity.roles=['operator'];boot.permissions=['investigate'];await reload('.crv-summary');
  await absent(btn('export'));await see(btn('confirm'));
  boot.permissions=['export'];await reload('.crv-summary');await see(btn('export'));await absent(btn('confirm'));
  boot.permissions=['investigate','export'];await reload('.crv-summary');
  const writes=count('confirm');
  await prepare('confirm','工作区已切换');
  await page.evaluate(()=>window.switchFixture({tenant:'different'}));await submit();
  await see('#toast.error');await absent('#crv-board,.crv-modal');assert.equal(count('confirm'),writes);
  await reload('.crv-summary');
  const lateExport=hold('export');await tap('export');await lateExport.arrived;
  await page.evaluate(()=>window.switchFixture({session:'different'}));await release(lateExport);
  await see('#toast.error');await absent('#crv-board');assert.equal(downloads.length,1);
  await reload('.crv-summary');
  await prepare('dismiss','权限切换');const lateWrite=hold('dismiss');await submit();await lateWrite.arrived;
  await page.evaluate(()=>window.switchFixture({permissions:[]}));await release(lateWrite);
  await see('#toast.error');await absent('#crv-board,.crv-modal');
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),
    /合成说明|核对三方证据|sample-1\.|asset_id=lab-|权限切换|192\.0\.2\./);
  console.log('Role and capability restrictions, mid-request workspace changes, discarded export and no persisted evidence OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:[
      '--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
    const context=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block',acceptDownloads:true});
    await context.route('**/*',fixture);
    page=await context.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',error=>errors.push(error.stack));
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errors.push(m.text())});
    page.on('dialog',d=>{errors.push('Unexpected dialog');d.dismiss()});
    page.on('download',f=>downloads.push(f));
    await verify(page);assert.deepEqual(errors,[]);
  }catch(error){
    console.error(error,errors,await page?.locator('body').innerText().then(t=>t.slice(-900)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
