// NODE_PATH=<Playwright modules> node scripts/verify_access_ui.cjs
// Isolated UI exercise. No listener, credentials, storage service or real directory.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.resolve(__dirname,'../tracelens/static');
const base='http://127.0.0.1:31329',demo='demo://tracelens/training-v1',other='https://fixture.invalid';
const now=1793600000,marker='<i data-fixture="inert">合成文本</i>';
const key=i=>i.toString(16).padStart(32,'0');
const report='# 权限复核摘要（脱敏）\n\n仅含合成统计。\n';
const local={identity:{actor:'local',roles:[],admin:false,scope:demo},config:{mode:'demo',offline:true,tdp_url:''},permissions:[]};
const team={identity:{actor:'owner',admin:true,roles:['lead']},account:'owner',tenant:'alpha',org_id:'sample',
  permissions:['investigate','export'],session:'sample',config:{mode:'live',offline:false,tdp_url:other+'/'}};
const calls=[],errors=[],downloads=[];
let board,override,delay,failure;
const count=action=>calls.filter(c=>c.action===action).length;
const last=action=>calls.filter(c=>c.action===action).at(-1).body;
function record(i,extra={}){
  const conflict=i%5===1,privileged=conflict||i%5===2;
  return {id:key(i),name:'演练成员 '+i,unit:'合成组 '+(i%3),profile:privileged?'operator':'read',admin:false,
    roles:conflict?['reviewer']:[],capabilities:privileged?['investigate','automate']:[],synthetic:true,enabled:true,
    rev:0,basis:key(i).repeat(2),due:0,responsible:'',decision:'pending',review_state:'pending',history:[],
    rating:{level:conflict?'high':privileged?'medium':'low',privileged,conflict,
      reasons:['合成依据 '+marker],gaps:['待核对 '+marker],actions:['核实授权 '+marker]},...extra};
}
function install(items,extra={}){
  board={scope:demo,actor:'local',demo:true,team:false,can_manage:true,can_export:true,now,items,...extra};
}
function dashboard(){
  const members=board.items,total=members.length,reviewed=members.filter(r=>r.review_state==='reviewed').length;
  const metrics={total,reviewed,privileged:members.filter(r=>r.rating.privileged).length,conflicts:members.filter(r=>r.rating.conflict).length,
    overdue:members.filter(r=>r.due>0&&r.due<=now&&r.review_state!=='reviewed').length,coverage:total?Math.round(1000*reviewed/total)/10:null};
  return {...board,metrics,...override};
}
function hold(action){
  const h={action};
  h.arrived=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('Missing request '+action)),6000);
    h.arrive=()=>{clearTimeout(timer);resolve()};
  });
  h.pending=new Promise(r=>h.release=r);
  return delay=h;
}
async function mockApi(url,body){
  try{
    const action=url==='/api/access'?'board':url.match(/^\/api\/access\/(assign|review|export)$/)?.[1];
    assert.ok(action,'Unexpected API '+url);
    calls.push({action,body});
    let result;
    if(action==='board'){
      assert.equal(body,undefined);result=dashboard();
    }else if(action==='export'){
      assert.equal(board.can_export,true);
      assert.deepEqual(body,{scope:board.scope});result={markdown:report};
    }else{
      assert.equal(board.can_manage,true);
      const r=board.items.find(o=>o.id===body.id);
      assert.deepEqual([body.scope,body.rev,body.basis],[board.scope,r.rev,r.basis]);
      assert.deepEqual(Object.keys(body).sort(),['scope','id','rev','basis','note',...(
        action==='assign'?['responsible','due']:['decision'])].sort());
      if(action==='assign'){
        assert.ok(body.responsible.trim()&&Number.isSafeInteger(body.due)&&body.due>now);
      }else{
        assert.ok(body.note.trim()&&['retain','reduce','revoke'].includes(body.decision));
        assert.ok(!board.team||board.demo||r.name!==board.actor);
      }
      if(!failure){
        if(action==='assign')Object.assign(r,{responsible:body.responsible,due:body.due,decision:'pending',review_state:'pending'});
        else Object.assign(r,{decision:body.decision,review_state:'reviewed'});
        r.rev++;r.history.push({at:now,actor:board.actor,action,note:body.note});
      }
      result=r;
    }
    const reply=structuredClone(failure||{result});
    failure=null;
    if(delay?.action===action){const h=delay;delay=null;h.arrive();await h.pending}
    return reply;
  }catch(error){errors.push(error.stack);throw error}
}

// Only the host callbacks are doubles. The module, styles and dialog elements are real.
async function host(state){
  const {createAccess}=await import('/access.js');
  const $=id=>document.getElementById(id),dialog=$('dialog');
  const api=async(...args)=>{
    const {status,error,result}=await window.mockApi(...args);
    if(error)throw Object.assign(Error(error),{status});
    return result;
  };
  const modal=(title,body)=>{
    $('dialog-content').innerHTML=`<div class="dialog-header"><h2 id="dialog-title">${title}</h2></div><div class="dialog-body">${body}</div>`;
    dialog.showModal();
  };
  const toast=message=>{$('toast').textContent=message};
  const ui=createAccess({state,api,modal,closeModal:()=>dialog.close(),toast,route});
  const run=async(button,fn)=>{
    if(button)button.disabled=true;
    window.test.pending++;
    try{await fn()}finally{window.test.pending--;if(button)button.disabled=false}
  };
  async function route(){
    ui.destroy();
    $('main').replaceChildren();$('toast').textContent='';
    state.routeVersion=(state.routeVersion||0)+1;
    const parts=location.hash.slice(1).split('/');
    if(parts[0]!=='access')return;
    try{await ui.show(...parts)}catch(e){
      const alert=document.createElement('p');alert.className='callout error';alert.textContent=e.message;
      $('main').replaceChildren(alert);
    }
  }
  window.test={state,ui,route,pending:0};
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-action^=iav-]');
    if(b)run(b,()=>ui.click(b));
  });
  document.addEventListener('submit',e=>{
    e.preventDefault();
    const f=e.target,values=Object.fromEntries(new FormData(f));
    run(f.querySelector('button[type=submit]'),()=>ui.submit(f,values));
  });
  window.addEventListener('hashchange',route);
  await route();
}

async function fixture(route){
  try{
    const req=route.request(),url=new URL(req.url()),p=url.pathname;
    assert.equal(url.origin,base);assert.equal(req.method(),'GET');
    if(p==='/'){
      const html=fs.readFileSync(path.join(root,'index.html'),'utf8').replace(/<script\b[^>]*><\/script>/g,'');
      return route.fulfill({body:html.includes('href="/access.css"')?html:
        html.replace('</head>','<link rel="stylesheet" href="/access.css"></head>'),contentType:'text/html; charset=utf-8',headers:{
          'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'"}});
    }
    assert.match(p,/^\/[\w.-]+\.(css|js|png|svg)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(error){errors.push(error.stack);await route.abort()}
}

async function main(){
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,
      args:['--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
    const context=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',
      serviceWorkers:'block',acceptDownloads:true});
    await context.route('**/*',fixture);
    page=await context.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',e=>errors.push(e.stack));
    page.on('console',m=>{if(m.type()==='error')errors.push(m.text())});
    page.on('download',d=>downloads.push(d.suggestedFilename()));
    await page.exposeFunction('mockApi',mockApi);
    await page.goto(base+'/#access');
    install([]);
    await page.evaluate(host,local);
    await verify(page);
    assert.deepEqual(errors,[]);
  }catch(error){
    console.error(error,errors,await page?.locator('body').innerText().then(t=>t.slice(-800)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
}
main();

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const button=k=>'[data-action="iav-'+k+'"]',tap=k=>click(button(k)),metric=k=>click('[data-key="'+k+'"]');
  const field=name=>el('[name="'+name+'"]'),submit=k=>click('#iav-'+k+' [type=submit]');
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const number=async(s,n)=>assert.equal(await el(s).count(),n,s);
  const rows=n=>number('.iav-table tbody tr',n),absent=s=>number(s,0);
  const reload=async(data,target='.iav-list')=>{
    await page.evaluate(async data=>{
      const {state,route}=window.test;
      if(data){
        for(const k of Object.keys(state))if(k!=='routeVersion')delete state[k];
        Object.assign(state,data);
      }
      await route();
    },data);
    await see(target);
  };
  const go=async(hash='',target='.iav-list')=>{
    const old=await page.$('#iav-board,.callout.error');
    await page.evaluate(hash=>{location.hash='access'+hash},hash);
    if(old)await page.waitForFunction(e=>!e.isConnected,old);
    await see(target);
  };
  const detail=r=>go('/detail/'+r.id,'.iav-columns');
  const fillReview=async(decision,note)=>{
    await tap('review');await field('decision').selectOption(decision);await field('note').fill(note);
  };
  const closed=()=>el('.iav-modal').waitFor({state:'detached'});
  async function layout(list=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#iav-board,.iav-metric,.iav-head,.iav-card,.iav-list,.iav-facts,.iav-pair,.iav-modal,.iav-log,.table-wrap,.iav-table th,.iav-table td';
          const bad=[...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className||e.innerText);
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,
            display:getComputedStyle(document.querySelector('.iav-head')).display,
            bottom:document.querySelector('.iav-table tbody tr:nth-child(5)')?.getBoundingClientRect().bottom};
        },theme);
        const msg=JSON.stringify({width,theme,stats});
        assert.equal(stats.display,'flex',msg);assert.deepEqual(stats.bad,[],msg);
        assert.ok(stats.overflow<=1&&(!list||stats.bottom<height),msg);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  await text('.iav-empty','暂无可见成员');await absent(button('export'));
  const items=Array.from({length:13},(_,i)=>record(i+1)),r=items[0];
  items[1].due=now-1;items[1].responsible='负责人乙';items[1].review_state='stale';
  items[2].review_state='reviewed';items[2].decision='retain';items[2].due=now-1;
  items[3].enabled=false;items[3].rating.level='pending';
  items[4].roles=['analyst',marker];items[4].profile=marker+'X'.repeat(80);items[4].unit=marker;items[4].name=marker+'Y'.repeat(64);
  items[4].capabilities=['configure',marker];
  install(items);
  await reload();await rows(10);await absent('[data-fixture]');await layout(true);
  await text('.iav-head','合成演练');await text('.iav-head','不会修改 IAM 权限');
  await text('[data-key=coverage] strong','7.7%');await text('[data-key=overdue] strong','1');
  await tap('next');await rows(3);await tap('prev');await rows(10);
  await metric('overdue');await rows(1);await text('.iav-table','复核已失效');
  await metric('conflicts');await rows(3);await metric('coverage');await rows(1);await text('.iav-table','建议保留');
  await metric('privileged');await rows(6);
  await field('right').selectOption('reviewer');await rows(3);
  await field('q').fill('成员 11');await rows(1);await field('level').selectOption('low');await text('.iav-empty','没有匹配');
  await tap('reset');await field('status').selectOption('stale');await rows(1);
  await field('q').fill('负责人乙');await field('q').press('Enter');await rows(1);
  await metric('total');await rows(10);
  await field('right').selectOption('disabled');await rows(1);await text('.iav-table','已停用');
  await tap('reset');await field('right').selectOption('configure');await rows(1);
  await click('.iav-name');await see('.iav-columns');await layout();await text('.iav-card',marker);await absent('[data-fixture]');
  console.log('Directory, permission matrix, filters, paging, escaped fields and both desktop themes OK');

  await detail(r);await text('.iav-advice',marker);await text('.iav-notice',marker);await absent('[data-fixture]');
  await tap('assign');await layout();await tap('dismiss');await closed();assert.equal(count('assign'),0);
  await tap('assign');assert.equal(await field('due').inputValue(),'');await field('due').fill('2028-02-29T09:15');
  await field('responsible').fill('   ');await submit('assign');await text('.iav-error','负责人');
  await field('responsible').fill('  合成责任组  ');await field('due').fill('2020-01-01T09:10');
  await submit('assign');await text('.iav-error','晚于');assert.equal(count('assign'),0);
  await field('due').fill('2028-02-29T09:15');await field('note').fill(marker);
  const save=hold('assign');
  await submit('assign');await save.arrived;
  assert.ok(await el('#iav-assign [type=submit]').isDisabled());
  await el('#iav-assign').evaluate(f=>f.requestSubmit());assert.equal(count('assign'),1);
  save.release();await closed();await text('.iav-log',marker);await absent('[data-fixture]');
  assert.deepEqual(last('assign'),{scope:demo,id:r.id,rev:0,basis:r.basis,responsible:'合成责任组',due:Date.parse('2028-02-29T09:15+08:00')/1000,note:marker});
  await fillReview('reduce','  ');await submit('review');await text('.iav-error','授权依据');assert.equal(count('review'),0);
  await field('note').fill('草稿');await page.keyboard.press('Escape');await closed();
  await tap('review');assert.equal(await field('note').inputValue(),'');assert.equal(await field('decision').inputValue(),'');
  await field('decision').selectOption('reduce');await field('note').fill('核对后缩减 '+marker);
  failure={error:'说明格式错误 '+marker,status:400};await submit('review');await see('.iav-error:not(:empty)');await text('.iav-error',marker);await absent('[data-fixture]');
  await submit('review');await closed();await text('.iav-columns','建议缩减');await text('.iav-log li','核对后缩减');await absent('[data-fixture]');
  assert.deepEqual(last('review'),{scope:demo,id:r.id,rev:1,basis:r.basis,decision:'reduce',note:'核对后缩减 '+marker});
  await tap('assign');assert.equal(await field('due').inputValue(),'');
  await field('due').fill('2028-03-31T10:20');await submit('assign');await closed();
  assert.equal(last('assign').rev,2);await text('.iav-status','待复核');
  r.due+=33;
  await reload(null,'.iav-columns');await tap('assign');await submit('assign');await closed();
  assert.equal(last('assign').due,Date.parse('2028-03-31T10:20:33+08:00')/1000);
  await go();await metric('conflicts');
  const download=page.waitForEvent('download');await tap('export');
  assert.equal(fs.readFileSync(await (await download).path(),'utf8'),report);
  assert.deepEqual(last('export'),{scope:demo});assert.deepEqual(downloads,['TraceLens-access.md']);
  console.log('Assignment, timezone, single submission, manual review, drafts, re-assignment and redacted report OK');

  const idle=()=>page.waitForFunction(()=>window.test.pending===0);
  await detail(r);
  await fillReview('retain','未保存草稿');
  failure={status:409,error:'权限已变更，请重新核对。'};
  r.review_state='stale';
  const before=count('board');
  await submit('review');await idle();await closed();await text('.iav-columns','原复核已失效');
  assert.equal(count('board'),before+1);await text('#toast','权限已变更');
  for(const invalid of [{basis:'f'.repeat(64)},{rev:r.rev},{id:key(92)},{decision:'retain'}]){
    await fillReview('revoke','合成依据');
    failure={result:{...r,rev:r.rev+1,review_state:'reviewed',decision:'revoke',unit:'不应显示',...invalid}};
    await submit('review');await idle();await closed();await text('#toast','快照');
    assert.ok(!(await el('#iav-board').innerText()).includes('不应显示'));
  }
  const lateWrite=hold('review');
  await fillReview('retain','旧页面记录');await submit('review');await lateWrite.arrived;
  await detail(items[1]);await closed();lateWrite.release();await idle();
  await text('.iav-card',items[1].name);await absent('.iav-log');
  const lateRead=hold('board');
  await page.evaluate(()=>{window.test.wait=window.test.route()});await lateRead.arrived;
  await go();lateRead.release();await page.evaluate(()=>window.test.wait);
  await see('.iav-list');await absent('.iav-columns');
  const lateExport=hold('export');
  await tap('export');await lateExport.arrived;await detail(r);
  lateExport.release();await idle();await absent('.iav-list');
  await go();await go('/detail/'+key(99),'.iav-empty');await absent(button('assign')+','+button('review'));
  const reads=count('board');
  for(const route of ['/new','/detail','/detail/bad','/detail/'+key(1)+'/extra','/detail/'+'A'.repeat(32)]){
    await go(route,'.callout.error');await absent('#iav-board');
  }
  assert.equal(count('board'),reads);
  await go();
  for(const mismatch of [{scope:other},{scope:'demo://wrong'},{actor:'other'},{demo:false},{team:true},
    {items:[r,r,...items.slice(2)]},...[{synthetic:false},{basis:'bad'},{rev:-1},{id:'invalid'}].map(bad=>({items:[{...r,...bad},...items.slice(1)]}))]){
    override=mismatch;await reload(null,'.callout.error');await absent('#iav-board');
  }
  override=null;
  console.log('Conflict refresh, mismatched replies, stale reads/writes/downloads and invalid routes OK');

  const self=record(35,{name:'owner',admin:true,synthetic:false}),peer=record(36,{name:'sample',synthetic:false});
  const teamView={actor:team.account,team:true,demo:false,scope:other};
  install([self,peer],teamView);
  await reload(team);await detail(self);
  await see(button('assign'));await absent(button('review'));await text('.iav-columns','其他管理员');
  await detail(peer);await see(button('review'));await see(button('export'));
  board.can_manage=false;await reload(null,'.iav-columns');
  await text('.iav-head','只读');await absent(button('assign')+','+button('review'));await see(button('export'));
  board.can_manage=true;board.can_export=false;await reload(null,'.iav-columns');await absent(button('export'));
  board.can_export=true;
  await reload({...team,permissions:['investigate']},'.iav-columns');await absent(button('export'));await see(button('review'));
  await reload({...team,permissions:['export']},'.iav-columns');await see(button('export'));await absent(button('assign'));
  await reload({...team,identity:{...team.identity,roles:['auditor']}},'.iav-columns');
  await absent([button('assign'),button('review'),button('export')].join(','));
  const viewer={...team,identity:{...team.identity,admin:false}};
  await reload(viewer,'.callout.error');await absent('#iav-board');
  install([{...self,admin:false,history:[{at:now,actor:'someone',action:'review',note:'其他人的意见'}]}],teamView);
  await reload(viewer,'.callout.error');await absent('#iav-board');
  install([{...self,admin:false}],teamView);
  await reload(viewer,'.iav-empty');await detail(self);
  await absent(button('assign')+','+button('review'));await text('.iav-head','只读');

  install([self,peer],teamView);
  await reload(team,'.iav-columns');await detail(peer);
  const writes=count('review');
  await fillReview('revoke','租户草稿');
  await page.evaluate(()=>{window.test.state.tenant='beta'});
  await submit('review');await idle();await closed();await absent('#iav-board');assert.equal(count('review'),writes);
  await reload(team,'.iav-columns');
  const change=hold('review');
  await fillReview('reduce','权限变化前');await submit('review');await change.arrived;
  await page.evaluate(()=>{window.test.state.permissions=[]});change.release();await idle();
  await absent('#iav-board,.iav-modal');await text('#toast','工作区已切换');
  await reload(team,'.iav-columns');
  const wait=hold('export');
  await tap('export');await wait.arrived;
  await page.evaluate(()=>{window.test.state.session='changed'});wait.release();await idle();
  await absent('#iav-board');assert.deepEqual(downloads,['TraceLens-access.md']);

  const personal={identity:{actor:'local',roles:[]},config:{mode:'live',tdp_url:'',offline:true}};
  install([record(88,{name:'local',synthetic:false})],{demo:false,scope:'local://offline'});
  await reload(personal,'.iav-empty');await absent('.iav-log');await detail(board.items[0]);
  await text('.iav-head','单人自查');await text('.iav-columns','未经独立复核');
  await fillReview('retain','个人自查');await submit('review');await closed();await text('.iav-log','个人自查');
  await tap('assign');await field('note').fill('本地草稿');
  await page.evaluate(()=>window.test.ui.destroy());await absent('#iav-board,.iav-modal,dialog[open]');
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),
    /data-fixture|合成责任组|权限变化前|演练成员|租户草稿|本地草稿/);
  console.log('Team self-review, read-only roles, account privacy, tenant/session changes and Local self-check OK');
}
