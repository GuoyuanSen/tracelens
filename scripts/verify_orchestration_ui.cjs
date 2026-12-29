// NODE_PATH=<Playwright modules> node scripts/verify_orchestration_ui.cjs
// No server, accounts or real data. The context fulfills every request in memory.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static'),origin='http://127.0.0.1:31781';
const demo='demo://tracelens/training-v1',scope='https://fixture.invalid',now=1793600000;
const marker='<i data-unsafe="true">合成内容</i>';
const key=i=>i.toString(16).padStart(32,'0');
const state={identity:{actor:'local',roles:[]},config:{mode:'demo',tdp_url:'',offline:true,instance:'合成来源'},
  session:'fixture',permissions:[],routeVersion:0};
const roles=Object.entries({network:'网络调查',dns:'DNS 调查',endpoint:'终端调查',intel:'情报与历史',review:'交叉复核'})
  .map(([id,name])=>({id,name,description:'核对已有快照中的记录、身份和证据覆盖范围'}));
const sources=['外连与 DNS 拦截时序','合成档案 '+marker].map((name,i)=>({
  name,id:key(i+1),observed:now-1000,count:i+7,basis:(i?'a':'b').repeat(64)}));
const plan=roles.map(r=>r.id),errors=[],calls=[];
const count=a=>calls.filter(c=>c.a===a).length;
const latest=a=>calls.filter(c=>c.a===a).at(-1).body;
let runs=[],overrides={},delay,mutate,fail,stale;
function result(role){
  return {role,summary:role+' 核对摘要 '+marker,findings:[{status:'supported',text:'网络连接已确认。'+marker,
    refs:['N001',marker]}],gaps:role==='dns'?['存在记录缺口 '+marker]:[],internal:'PRIVATE_FIXTURE'};
}
function record(i,status='draft',done=0){
  const r={id:key(i+10),rev:1,owner:state.identity.actor,name:'合成编排 '+i,roles:plan,state:status,
    created:now-600,updated:now,source_id:sources[0].id,basis:sources[0].basis,history:[],results:[]};
  r.history.push({action:'create',actor:r.owner,at:r.created,note:marker});
  for(const id of plan.slice(0,done)){
    r.results.push(result(id));r.history.push({action:'next',actor:r.owner,at:now,note:''});r.rev++;
  }
  return r;
}
function dashboard(){
  const metrics={total:runs.length,with_gaps:runs.filter(r=>r.results.some(s=>s.gaps.length)).length};
  for(const k of ['completed','running','paused'])metrics[k]=runs.filter(r=>r.state===k).length;
  const team=!!state.account,demoMode=state.config.mode==='demo';
  return {team,actor:state.identity.actor,scope:demoMode?demo:scope,demo:demoMode,roles,runs,sources,metrics,
    can_manage:true,can_export:true,now,...overrides};
}
function api(a,body){
  const board=dashboard();
  if(a==='board')return board;
  assert.equal(body.scope,board.scope);
  const create=a==='create',exp=a==='export';
  const keys=create?['roles','basis','name','source_id']:['id','rev'];
  if(!exp){assert.equal(body.confirm,true);keys.push('confirm')}
  if(body.note)keys.push('note');
  assert.deepEqual(Object.keys(body).sort(),[...keys,'scope'].sort());
  let r=runs.find(x=>x.id===body.id);
  if(create){
    assert.equal(board.sources.find(x=>x.id===body.source_id).basis,body.basis);
    assert.ok(body.roles.length>0&&body.roles.length<=4&&new Set(body.roles).size===body.roles.length);
    assert.ok(body.roles.every(id=>plan.slice(0,-1).includes(id)));
    r={...record(runs.length+100),name:body.name,roles:[...body.roles,'review'],basis:body.basis,source_id:body.source_id};
    runs.unshift(r);return r;
  }
  assert.equal(body.rev,r.rev);
  if(exp)return {markdown:'# 合成脱敏报告'};
  assert.ok(({draft:['start','cancel'],running:['next','pause','cancel'],paused:['resume','cancel']})[r.state]?.includes(a));
  let action=a;
  if(a==='next'){
    if(stale){stale=false;action=r.state='stale'}
    else{
      const id=r.roles[r.results.length];
      r.results.push(result(id));if(id==='review')r.state='completed';
    }
  }else r.state={start:'running',resume:'running',pause:'paused',cancel:'cancelled'}[a];
  r.rev++;r.history.push({action,actor:r.owner,at:now,note:body.note||''});
  return r;
}
function hold(a){
  const h={a};
  h.arrived=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('No request for '+a)),7000);
    h.arrive=()=>{clearTimeout(timer);resolve()};
  });
  h.pending=new Promise(resolve=>h.release=resolve);
  return delay=h;
}

// Minimal host exercising the public module contract, including the shell's busy buttons.
function host(state,createOrchestration,createShell){
  window.fixture=state;
  const el=id=>document.getElementById(id),dialog=el('dialog');
  function toast(text){el('toast').hidden=false;el('toast').textContent=text}
  function modal(title,body){
    el('dialog-content').innerHTML='<div class="dialog-header"><h2 id="dialog-title"></h2></div><div class="dialog-body">'+body+'</div>';
    el('dialog-title').textContent=title;dialog.showModal();
  }
  const closeModal=()=>dialog.close();
  async function api(url,body){
    const response=await fetch(url,body?{method:'POST',body:JSON.stringify(body)}:{});
    const data=await response.json();
    if(!response.ok)throw Object.assign(Error(data.error),{status:response.status});
    return data;
  }
  const env={state,api,modal,closeModal,toast,route},ui=createOrchestration(env),shell=createShell(env);
  async function route(){
    ui.destroy();el('main').replaceChildren();el('toast').hidden=true;state.routeVersion++;
    const [page,section,id]=location.hash.slice(1).split('/');
    shell.sync(page,section);
    try{await ui.show(page,section,id)}catch(error){
      const div=document.createElement('div');div.id='fixture-error';div.textContent=error.message;el('main').append(div);
    }
  }
  async function busy(button,fn){
    if(button?.disabled)return;
    const nodes=button&&[...button.childNodes];
    if(button){button.disabled=true;button.textContent='处理中…'}
    try{await fn()}finally{if(button?.isConnected){button.disabled=false;button.replaceChildren(...nodes)}}
  }
  document.addEventListener('click',e=>{
    const button=e.target.closest('[data-action^="orc-"]');
    if(button)busy(button,()=>ui.click(button));
  });
  document.addEventListener('submit',e=>{
    e.preventDefault();const form=e.target,values=Object.fromEntries(new FormData(form));
    busy(form.querySelector('[type=submit]'),()=>ui.submit(form,values));
  });
  window.addEventListener('hashchange',route);
  window.addEventListener('pagehide',ui.destroy);
  route();
}
let html=fs.readFileSync(path.join(root,'index.html'),'utf8');
if(!html.includes('/orchestration.css'))html=html.replace('</head>','<link rel="stylesheet" href="/orchestration.css"></head>');
async function fixture(route){
  try{
    const request=route.request(),url=new URL(request.url()),p=url.pathname;
    assert.equal(url.origin,origin);
    if(p.startsWith('/api/')){
      const match=p.match(/^\/api\/orchestration(?:\/(create|start|next|pause|resume|cancel|export))?$/);
      assert.ok(match,p);
      const a=match[1]||'board',body=request.postDataJSON();
      assert.equal(request.method(),a==='board'?'GET':'POST');calls.push({a,body});
      if(fail===a){fail=null;return route.fulfill({status:409,json:{error:'记录已更新，请刷新。'}})}
      const json=structuredClone(api(a,body));
      if(mutate&&a!=='board'){mutate(json);mutate=null}
      if(delay?.a===a){const h=delay;delay=null;h.arrive();await h.pending}
      return route.fulfill({json});
    }
    assert.equal(request.method(),'GET');
    if(p==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',
      headers:{'Content-Security-Policy':"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'"}});
    if(p==='/app.js')return route.fulfill({contentType:'text/javascript; charset=utf-8',body:
      `import {createOrchestration} from './orchestration.js';import {createShell} from './shell.js';
      (${host})(${JSON.stringify(state)},createOrchestration,createShell);`});
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(e){errors.push(e.stack);await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const button=a=>'[data-action=orc-'+a+']',tap=a=>click(button(a)),field=a=>el('[name='+a+']');
  const submit=a=>click('#orc-'+a+' [type=submit]');
  const size=async(s,n)=>assert.equal(await el(s).count(),n,s);
  const absent=s=>size(s,0);
  const text=async(s,t)=>{await see(s);assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t)};
  const go=async(part='',target='.orc-list')=>{
    const hash='#orchestration'+part;
    if(!page.url().startsWith(origin))await page.goto(origin+'/'+hash);
    else if(page.url().endsWith(hash))await page.reload();
    else{
      const before=await page.$('#orc-board,#fixture-error');
      await page.evaluate(h=>{location.hash=h},hash);
      if(before)await page.waitForFunction(e=>!e.isConnected,before);
    }
    await see(target);
  };
  const reload=async target=>{await page.reload();await see(target)};
  const detail=r=>go('/detail/'+r.id,'.orc-summary');
  const continuous=async()=>{await tap('continuous');await submit('continuous')};
  const safe=async()=>{await absent('[data-unsafe]');assert.ok(!(await el('body').innerText()).includes('PRIVATE_FIXTURE'))};
  async function layout(){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const result=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const selectors='#orc-board,.orc-head,.orc-metrics,.orc-metrics button,.orc-line,.orc-preset,.orc-list,.table-wrap,'+
            '.orc-summary,.orc-steps,.orc-result,.orc-history,.orc-modal,.orc-choices,.orc-fields,#orc-order,#orc-order li,dialog[open]';
          const bad=[...document.querySelectorAll(selectors)].filter(n=>n.scrollWidth>n.clientWidth+1).map(n=>n.id||n.className);
          for(const progress of document.querySelectorAll('.orc-progress progress')){
            const bar=progress.getBoundingClientRect(),cell=progress.closest('td').getBoundingClientRect();
            if(!bar.width||bar.left<cell.left||bar.right>cell.right||bar.top<cell.top||bar.bottom>cell.bottom)bad.push('progress');
          }
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,
            display:getComputedStyle(document.querySelector('#orc-board')).display,
            third:document.querySelector('.orc-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const msg=JSON.stringify({width,theme,result});
        assert.equal(result.display,'grid',msg);assert.deepEqual(result.bad,[],msg);
        assert.ok(result.overflow<=1&&(!result.third||result.third<height),msg);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  await go();await text('.orc-empty','暂无编排');await text('.orc-head','不主动取证');await text('.orc-head','合成演练');
  await size('.orc-preset',3);await size('.orc-metrics button',5);
  overrides={sources:[]};await reload('.orc-list');await absent(button('new')+',.orc-preset');await text('.orc-notice','暂无可用快照');
  overrides={};
  runs=Array.from({length:13},(_,i)=>record(i,i===0?'completed':i===1?'stale':i===2?'paused':'running',i===0?5:i===2?2:1));
  runs[0].name=marker+'A'.repeat(80);
  await reload('.orc-list');await size('tbody tr',10);await safe();await layout();
  await tap('more');await size('tbody tr',3);await tap('prev');await size('tbody tr',10);
  await click('[data-key=with_gaps]');await size('tbody tr',2);await field('status').selectOption('paused');await size('tbody tr',1);
  await tap('reset');await click('[data-key=completed]');await size('tbody tr',1);await tap('reset');
  await field('q').fill('不存在');await text('.orc-empty','没有匹配');await field('q').fill('合成编排 8');await size('tbody tr',1);
  await tap('reset');await field('status').selectOption('stale');await size('tbody tr',1);await click('.orc-name');
  await text('.orc-summary','证据已变化');await absent(button('next')+','+button('resume'));await go();
  console.log('Desktop themes, dashboard, paging, filters and empty states OK');

  await tap('new');await see('#orc-create');await layout();
  await field('name').fill('  快照复核  ');await field('confirm').check();await field('source_id').selectOption(sources[1].id);
  assert.equal(await field('confirm').isChecked(),false);await text('#orc-source',marker);await safe();
  await click('[data-action=orc-choose][data-index="1"]');await size('#orc-order li',3);
  await click('[data-action=orc-choose][data-index="2"]');await size('#orc-order li',3);
  for(const id of ['endpoint','intel'])await el('[name=roles][value='+id+']').uncheck();
  await field('confirm').check();await submit('create');await text('.orc-error','1 至 4');assert.equal(count('create'),0);
  await el('[name=roles][value=dns]').check();await size('#orc-order li',2);await absent('[data-role=review]');
  await tap('dismiss');await absent('dialog[open]');await click('.orc-preset');await see('#orc-create');
  await field('name').fill('  快照复核  ');await field('source_id').selectOption(sources[1].id);await field('confirm').check();
  await click('[data-action=orc-down][data-role=network]');assert.equal(await field('confirm').isChecked(),false);
  await click('[data-action=orc-up][data-role=intel]');
  assert.deepEqual(await el('#orc-order b').allTextContents(),['DNS 调查','网络调查','情报与历史','终端调查','交叉复核']);
  await submit('create');assert.equal(count('create'),0);await field('confirm').check();
  const created=hold('create');
  await submit('create');await created.arrived;
  await el('#orc-create').evaluate(form=>form.requestSubmit());assert.equal(count('create'),1);
  created.release();await see(button('start'));
  assert.deepEqual(latest('create'),{name:'快照复核',source_id:sources[1].id,basis:sources[1].basis,
    roles:['dns','network','intel','endpoint'],confirm:true,scope:demo});
  const r=runs[0];
  assert.ok(page.url().endsWith('/detail/'+r.id));await text('.orc-summary','草稿');await safe();await layout();
  await tap('start');await see(button('next'));assert.equal(count('next'),0);
  await tap('next');await see('.orc-findings');assert.equal(count('next'),1);await text('.orc-description','dns 核对');
  await text('.orc-refs','N001');await text('.orc-result','记录缺口');await safe();
  await tap('pause');await field('note').fill(marker);await submit('pause');await see(button('resume'));
  await absent(button('next'));assert.equal(latest('pause').note,marker);await text('.orc-history',marker);
  await tap('resume');await see(button('next'));await tap('continuous');await text('#orc-continuous','剩余 4 步');
  await tap('dismiss');assert.equal(count('next'),1);await continuous();await see('.orc-summary .badge.green');
  assert.equal(count('next'),5);assert.deepEqual(r.results.map(x=>x.role),r.roles);await text('.orc-description','review 核对');
  await absent(button('next')+','+button('continuous')+','+button('cancel'));
  const writes=calls.filter(c=>!['board','create'].includes(c.a));
  assert.deepEqual(writes.map(c=>c.a),['start','next','pause','resume','next','next','next','next']);
  writes.forEach(({body},i)=>assert.deepEqual([body.id,body.rev,body.scope],[r.id,i+1,demo]));
  await click('.orc-history [data-index="0"]');await text('.orc-description','dns 核对');
  await click('.orc-steps [data-index="1"]');await text('.orc-description','network 核对');
  await layout();await safe();
  const [download]=await Promise.all([page.waitForEvent('download'),tap('export')]);
  assert.equal(fs.readFileSync(await download.path(),'utf8'),'# 合成脱敏报告');
  assert.deepEqual(latest('export'),{id:r.id,rev:r.rev,scope:demo});
  console.log('Source pinning, presets, role order, confirmation, single step, pause, resume, continuous review, replay and export OK');

  const draft=record(90);runs=[draft];await detail(draft);await tap('cancel');await tap('dismiss');assert.equal(count('cancel'),0);
  await tap('cancel');await submit('cancel');await see('.orc-summary:has-text("已取消")');await absent(button('start'));
  // A single explicit choice can cover only the remaining roles of this exact run.
  const running=async()=>{
    runs=[record(95,'running')];await detail(runs[0]);await see(button('next'));
  };
  const resumed=async(h,path='next')=>{
    const reply=page.waitForResponse(res=>res.url()===origin+'/api/orchestration'+(path?'/'+path:''));
    h.release();await reply;
  };
  const interrupt=async fn=>{
    await running();
    const before=count('next'),h=hold('next');
    await continuous();await h.arrived;
    await fn();await resumed(h);
    await page.waitForTimeout(550);
    assert.equal(count('next'),before+1);
  };
  await interrupt(()=>tap('stop'));await see(button('next'));await text('.orc-summary','已完成 1 / 5');
  await interrupt(()=>page.evaluate(()=>{
    Object.defineProperty(document,'hidden',{configurable:true,value:true});
    document.dispatchEvent(new Event('visibilitychange'));delete document.hidden;
  }));
  await see(button('next'));
  await interrupt(()=>go());await absent('.orc-summary');await see('.orc-list');
  await interrupt(()=>page.evaluate(()=>{window.fixture.session='changed'}));
  await absent('#orc-board');await text('#toast','工作区');await reload('.orc-summary');
  await running();stale=true;await continuous();await see('.orc-summary:has-text("证据已变化")');
  await absent(button('next'));await text('.orc-summary','已停止');
  await running();fail='next';await continuous();await see('#toast:has-text("记录已更新")');
  await text('#toast','连续执行已停止');await text('.orc-error','刷新');await absent(button('next'));
  await tap('refresh');await see(button('next'));await absent('.orc-error');
  for(const corrupt of [r=>r.id=key(199),r=>r.rev++,r=>r.owner='other',r=>r.basis='0'.repeat(64),
      r=>r.source_id=key(999),r=>r.roles.reverse(),r=>r.results[0].role='dns',r=>r.results.push(result('dns'))]){
    await running();const before=count('next');mutate=corrupt;
    await continuous();await see('#toast:has-text("不匹配")');
    await text('.orc-summary','已完成 0 / 5');await absent('.orc-description');
    assert.equal(count('next'),before+1);
  }
  await go();const pending=hold('board');
  await click('.orc-name');await pending.arrived;await go();await resumed(pending,'');await see('.orc-list');
  await absent('.orc-summary');
  console.log('Manual stop, hidden tab, navigation, session change, stale evidence, conflicts and inconsistent replies OK');

  state.account=state.identity.actor='member';state.identity.roles=['operator'];state.tenant='sample';
  state.org_id='team-1';state.permissions=['investigate','automate','export'];
  state.config={mode:'live',offline:false,tdp_url:scope+'/',instance:'虚构来源'};
  runs=[record(96,'running')];await reload('.orc-list');
  await detail(runs[0]);await see(button('next'));await see(button('export'));
  await tap('next');await see('.orc-description');assert.equal(latest('next').scope,scope);
  for(const permissions of [[],['investigate'],['automate'],['export'],['investigate','automate']]){
    state.permissions=permissions;await reload('.orc-summary');
    if(!permissions.includes('export'))await absent(button('export'));else await see(button('export'));
    if(permissions.length<2){await absent(button('next'));await text('.orc-head','只读')}
    else await see(button('next'));
  }
  state.permissions=['investigate','automate','export'];state.identity.roles=['auditor'];await reload('.orc-summary');
  await absent(button('next')+','+button('export'));await go();await absent(button('new')+',.orc-preset');
  state.identity.roles=['operator'];overrides={can_manage:false,can_export:false};
  await detail(runs[0]);await absent(button('next')+','+button('export'));
  for(const mismatch of [{actor:'other'},{team:false},{scope:demo},{demo:true},{runs:[{...runs[0],owner:'other'}]},
      {sources:[{...sources[0],basis:'bad'}]},{runs:[{...runs[0],roles:['dns','dns','review']}]}]){
    overrides=mismatch;await reload('#fixture-error');await absent('#orc-board');
  }
  overrides={};
  for(const path of ['/new','/detail/bad','/detail/'+key(999),'/detail/'+runs[0].id+'/more'])await go(path,'#fixture-error');
  await go();await tap('new');await field('name').fill('切换前的合成名称');await field('confirm').check();
  const before=count('create');
  await page.evaluate(()=>{window.fixture.tenant='another'});await submit('create');await see('#toast:has-text("工作区")');
  await absent('dialog[open],#orc-board');assert.equal(count('create'),before);
  await reload('.orc-list');await detail(runs[0]);
  let downloads=0;
  page.on('download',()=>downloads++);
  const exp=hold('export');await tap('export');await exp.arrived;await go();await resumed(exp,'export');
  await page.waitForTimeout(100);assert.equal(downloads,0);
  await safe();
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),
    /合成名称|快照复核|data-unsafe|N001|PRIVATE_FIXTURE/);
  console.log('Team rights, auditor, board flags, tenant and owner isolation, safe text, invalid routes and late export OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const context=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
    await context.route('**/*',fixture);
    page=await context.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',e=>errors.push(e.stack));
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errors.push(m.text())});
    await verify(page);assert.deepEqual(errors,[]);
  }catch(e){
    console.error(e,errors,await page?.locator('body').innerText().then(s=>s.slice(-750)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
