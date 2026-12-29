// Run with playwright-core on NODE_PATH and local Chrome. Everything, including
// app assets, is fulfilled in memory. No listener, real account or live service.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=name=>fs.readFileSync(path.join(root,name),'utf8');
const base='http://127.0.0.1:31312';
const errors=[],calls=[];
const hasBridge=read('desk.js').includes('.rp-receipt');
const now=1793600000; // Fixed synthetic clock, Unix seconds.
const key=n=>n.toString(16).padStart(32,'0');
const marker='<img src=x onerror=alert(1)>';
const demo='demo://tracelens/training-v1';
const defaults={P1:1440,P2:4320,P3:10080,P4:43200};
const config={mode:'demo',tdp_url:'',offline:true,ready:true,instance:'合成演练'};
const boot={config,version:'fixture',identity:{actor:'local',roles:[]},permissions:[],token:'fixture'};
const v={id:key(1),rev:17,cve:'CVE-2099-1234',title:'[合成] 报表组件安全更新',asset_id:'synthetic-01',
  asset_name:'演练服务器',ip:'192.0.2.10',node:'演练节点',component:'报表组件',version:'2.4.1',fixed_version:'2.4.3',
  evidence:'修复版本：2.4.3；'+marker,source:'合成报告',risk:{priority:'P1'},status:'open',confirmed:true};
const evidence={asset_id:v.asset_id,cve:v.cve,component:v.component,version:v.fixed_version,observed_at:now-35,
  result:'clear',source:'合成复测报告',reference:'TEST-2026-01'};
let scope=demo,items=[],conflict=false,delay,job;
const actor=()=>boot.identity.actor;
const members=()=>boot.account?[actor(),'analyst']:['local'];
const count=action=>calls.filter(c=>c.action===action).length;
function record(n,state='assigned',remaining=3600){
  const due=now+remaining,minutes=120;
  const o={id:key(n+10),vid:key(n+5000),rev:2,created:due-60*minutes,due,minutes,priority:['P1','P2','P3','P4'][n%4],
    owner:actor(),assignee:actor(),goal:'合成整改目标 '+n,job:key(n+8000),round:1,state,baseline:{...v},stale:false,
    performed:state==='assigned'?0:now-150,receipt:state==='assigned'?'':'合成回执 '+marker,verification:null,
    closed:['closed','cancelled'].includes(state)?now:0,
    history:[{at:due-minutes*60,actor:actor(),action:'create',note:'分派说明 '+marker,round:1}]};
  return o;
}
function describe(o){
  const remaining=o.due-(o.closed||now),warning_at=o.due-Math.min(o.minutes*12,86400);
  const state=o.state==='cancelled'?'excluded':o.state==='closed'?(remaining>=0?'met':'missed'):
    remaining<=0?'overdue':now>=warning_at?'warning':'normal';
  return {...o,sla:{remaining,state,warning_at,elapsed:(o.closed||now)-o.created}};
}
function dashboard(){
  const rows=items.map(describe),total=rows.length;
  const number=k=>rows.filter(o=>o.sla.state===k).length;
  const met=number('met'),missed=number('missed'),closed=met+missed,cancelled=number('excluded');
  const awaiting=rows.filter(o=>['submitted','verified','inconclusive','failed'].includes(o.state)).length;
  return {scope,team:!!boot.account,actor:actor(),members:members(),defaults,now,items:rows,
    stats:{total,active:total-closed-cancelled,warning:number('warning'),overdue:number('overdue'),
      awaiting,closed,met,missed,cancelled,rate:closed?met*100/closed:null}};
}
function receipt(o,performed,note){
  o.rev++;o.state='submitted';o.performed=performed;o.receipt=note;
  o.history.push({at:now,actor:o.assignee,action:'submit',note,round:o.round,performed});
}
function desk(){
  const o=items[0];
  job={id:o.job,rev:1,owner:actor(),assignee:actor(),repair:true,run:o.id,status:'working',label:o.goal,
    actions:['submit'],round:o.round,due:o.due,minutes:o.minutes,priority:o.priority,evidence:[]};
  return {scope,actor:actor(),team:false,notices:[],events:[],jobs:[job],roles:[],labels:{}};
}
function api(action,b){
  if(action==='bootstrap')return boot;
  if(action==='list')return dashboard();
  if(action==='desk')return desk();
  assert.equal(b.scope,scope);
  if(action==='act'){
    assert.equal(b.id,job.id);assert.equal(b.action,'submit');assert.equal(b.revision,job.rev);
    assert.equal(b.performed,now-150);assert.equal(b.note,'合成回执');
    receipt(items[0],b.performed,b.note);
    return {...job,status:'submitted',run_id:job.run};
  }
  if(action==='vuln'){
    assert.deepEqual(b,{scope,id:v.id});return {item:v,review:{}};
  }
  if(action==='create'){
    assert.deepEqual(b,{scope,vid:v.id,rev:v.rev,goal:'合成整改目标',assignee:actor(),minutes:15});
    const o=record(0);Object.assign(o,{vid:v.id,minutes:b.minutes,created:now-600,due:now+300,goal:b.goal});
    o.history[0].at=o.created;
    items=[o];return describe(o);
  }
  const o=items.find(x=>x.id===b.id);
  if(action==='detail'){assert.deepEqual(b,{scope,id:o.id});return describe(o)}
  assert.equal(b.rev,o.rev);
  assert.equal(o.stale&&action!=='cancel',false);
  const event={at:now,action,note:b.note,actor:actor(),round:o.round};
  if(action==='verify'){
    assert.deepEqual(Object.keys(b).sort(),['evidence','id','rev','scope']);
    const e=b.evidence;
    assert.ok(Number.isInteger(e.observed_at));
    o.state=e.result==='clear'?'verified':e.result==='affected'?'failed':'inconclusive';
    const ok=o.state==='verified',reason=ok?'结论可核对':'请核对依据 '+marker;
    o.verification={state:o.state,summary:ok?'比对通过，仍需人工复核':'未通过或缺证',
      checks:[{ok,label:'报告结论',reason}],gaps:ok?[]:[reason],digest:'0'.repeat(64),evidence:e};
    event.note=o.verification.summary;event.verification=o.verification;
  }else{
    assert.ok(['close','cancel','move','return'].includes(action));assert.ok(b.note.trim());
    if(action==='close'||action==='cancel'){
      assert.deepEqual(Object.keys(b).sort(),['id','note','rev','scope']);
      if(action==='close')assert.equal(o.state,'verified');
      o.state=action==='close'?'closed':'cancelled';o.closed=now;
    }else{
      assert.deepEqual(Object.keys(b).sort(),['assignee','id','note','rev','scope']);
      assert.ok(members().includes(b.assignee));o.assignee=b.assignee;
      if(action==='return'){
        o.round++;event.round=o.round;
        Object.assign(o,{job:key(9100),state:'assigned',receipt:'',performed:0,verification:null});
      }
    }
  }
  o.rev++;o.history.push(event);return describe(o);
}

// Use production wiring when present. Only the pre-integration 2.1.0 shell
// needs the following in-memory route and event bindings.
function shell(){
  const source=read('app.js');
  if(source.includes('createRepairs'))return source;
  return "import {createRepairs} from './repairs.js';\n"+source
    .replace('const vulns=createVulns','const repairs=createRepairs({state,api,modal,closeModal,toast,route});\nconst vulns=createVulns')
    .replaceAll('vulns.destroy();','vulns.destroy();repairs.destroy();')
    .replace("if(page==='vulns')","if(page==='repairs')return await repairs.show(id,tab);\n    if(page==='vulns')")
    .replace("if(name.startsWith('vl-'))","if(name.startsWith('rp-'))return action(button,()=>repairs.click(button));\n  if(name.startsWith('vl-'))")
    .replace("if(form.id.startsWith('vl-'))","if(form.id.startsWith('rp-'))return repairs.submit(form,values);\n    if(form.id.startsWith('vl-'))");
}
async function fixture(route){
  const req=route.request(),url=new URL(req.url()),p=url.pathname;
  try{
    assert.equal(url.origin,base);
    if(p.startsWith('/api/')){
      const action=({'/api/bootstrap':'bootstrap','/api/repairs':'list','/api/vulns/detail':'vuln',
        '/api/desk':'desk','/api/desk/act':'act'})[p]||p.match(/^\/api\/repairs\/(create|move|detail|return|verify|close|cancel)$/)?.[1];
      assert.ok(action,p);
      assert.equal(req.method(),['bootstrap','list','desk'].includes(action)?'GET':'POST');
      const body=req.postDataJSON();
      calls.push({action,body});
      if(delay?.action===action){const wait=delay;delay=null;await wait.hold}
      if(conflict&&action==='move'){
        conflict=false;return route.fulfill({status:409,json:{error:'工单已更新，请刷新后重试。'}});
      }
      return route.fulfill({json:api(action,body)});
    }
    if(p==='/'){
      let html=read('index.html');
      if(!read('app.js').includes('createRepairs'))html=html.replace('</head>','<link rel="stylesheet" href="/repairs.css"></head>');
      return route.fulfill({contentType:'text/html; charset=utf-8',body:html,headers:{
        'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"
      }});
    }
    if(p==='/app.js')return route.fulfill({body:shell(),contentType:'text/javascript; charset=utf-8'});
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(error){errors.push(String(error));await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const btn=name=>`[data-action="rp-${name}"]`,tap=name=>click(btn(name));
  const submit=name=>click(`#rp-${name} button[type=submit]`);
  const input=(form,k)=>el(`#rp-${form} [name=${k}]`);
  const visibleText=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),`${s} should include ${t}`);
  const absent=async s=>assert.equal(await el(s).count(),0,s);
  const refresh=async ready=>{await page.reload();await see(ready)};
  const navigate=async(part='',ready='.rp-list')=>{
    await page.goto(base+'/#repairs'+part);await see(ready);
  };
  async function layout(queue=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const dims=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const selectors='#rp-board,.rp-metrics,.rp-metric,.rp-head,.rp-card,.rp-list,#rp-filter,.rp-summary,.rp-steps,.rp-pair,.rp-columns,.rp-form,.table-wrap';
          const bad=[...document.querySelectorAll(selectors)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          return {overflow:document.documentElement.scrollWidth-innerWidth,bad,display:getComputedStyle(document.querySelector('.rp-head')).display,
            bottom:document.querySelector('.rp-table tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        assert.equal(dims.display,'flex','repairs.css must be loaded');
        assert.deepEqual(dims.bad,[],JSON.stringify({width,theme,dims}));
        assert.ok(dims.overflow<=1&&(!queue||dims.bottom<=height),JSON.stringify({width,theme,dims}));
      }
    }
  }
  const local=t=>new Date(t*1000).toISOString().slice(0,19);
  const note=(action,text)=>input(action,'note').fill(text);
  const target='/detail/'+key(10),newOrder='/new/'+v.id;
  const rows=async n=>assert.equal(await el('.rp-table tbody tr').count(),n);
  const loadJson=async(data,file=false)=>{
    await tap('json');
    if(file)await input('json','file').setInputFiles({name:'test.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
    else await input('json','content').fill(JSON.stringify(data));
    await submit('json');await see('.rp-filled:not(:empty)');
  };
  await navigate();
  await visibleText('.rp-empty','还没有发起工单');await visibleText('[data-key=rate] strong','—');
  await see('.rp-head a[href="#vulns"]');await see('.rp-head a[href="#desk/mine"]');
  items=[record(0,'assigned',-120),record(1,'closed',120),record(2,'closed',-60),record(3,'cancelled'),
    record(4,'submitted',7),record(5,'failed',70),record(6,'inconclusive',-15),record(7,'verified'),
    ...Array.from({length:8},(_,i)=>record(8+i))];
  items[0].goal='长文本'+marker+'x'.repeat(80);
  items[0].baseline.asset_name='A'.repeat(230);
  await refresh('.rp-table');await layout(true);
  await absent('#rp-board img');await visibleText('.rp-table tbody tr:first-child','超时 2分');
  await rows(10);await tap('next');await rows(6);await el('#rp-size').selectOption('20');await rows(16);
  for(const [k,n] of Object.entries({active:13,awaiting:4,warning:2,overdue:2,rate:2})){
    const metric=`.rp-metric[data-key=${k}]`;
    assert.equal(await el(metric+' strong').innerText(),k==='rate'?'50.0%':String(n));
    await click(metric);await rows(n);
  }
  await input('filter','sla').selectOption('missed');await rows(1);
  await tap('clear');await tap('reset');
  await input('filter','priority').selectOption('P1');await input('filter','state').selectOption('submitted');
  await input('filter','assignee').selectOption('local');await rows(1);
  await input('filter','q').fill('no matching items');await submit('filter');await see('.rp-empty');
  await tap('reset');await input('filter','q').fill('合成整改目标 5');await submit('filter');await rows(1);
  await click('.rp-goal');await see('.rp-log');await visibleText('.rp-log','分派说明');
  await absent('#rp-board img');
  console.log('Queue, SLA drill-down, pagination, escaping and desktop layouts OK');

  items=[];v.status='pending';await navigate(newOrder,'.rp-notice');await absent('#rp-create');
  v.status='open';await refresh('#rp-create');await layout();
  assert.equal(await input('create','assignee').inputValue(),'local');
  assert.equal(await input('create','goal').inputValue(),'');
  assert.equal(await input('create','minutes').inputValue(),'');
  await input('create','goal').fill('合成整改目标');
  await input('create','minutes').fill('43201');await submit('create');assert.equal(count('create'),0);
  await input('create','minutes').fill('15');await submit('create');
  await see('#main .rp-receipt');await page.waitForURL('**/#repairs'+target);
  assert.equal(count('create'),1);await absent('#rp-verify');await absent(btn('close'));await absent(btn('move'));
  assert.equal(await el('#main .rp-receipt').getAttribute('href'),'#desk/task/'+items[0].job);
  await navigate(newOrder,'.rp-notice');await absent('#rp-create');await visibleText('.rp-notice','已有未结工单');
  await click(`a[href="#repairs${target}"]`);await see('#main .rp-receipt');
  if(hasBridge){
    await click('#main .rp-receipt');await see('[data-action=dk-submit]');
    assert.doesNotMatch(await el('#main').innerText(),/synthetic-01|CVE-2099|192\.0\.2/);
    await click('[data-action=dk-submit]');
    await el('#dk-act [name=performed]').fill(local(now-150));await el('#dk-act [name=note]').fill('合成回执');
    await click('#dk-act [type=submit]');await page.waitForURL('**/#repairs'+target);
    await see('#rp-verify');assert.equal(count('act'),1);
  }else{
    receipt(items[0],now-150,'合成回执');await refresh('#rp-verify');
  }
  await layout();await visibleText('.rp-note','合成回执');
  await absent(btn('close'));assert.equal(await input('verify','result').inputValue(),'');
  await tap('sample');await visibleText('.rp-filled','合成演练');
  assert.equal(await input('verify','version').inputValue(),v.fixed_version);
  assert.equal(count('verify'),0);assert.equal(count('close'),0);
  await submit('verify');await see(btn('close'));await layout();
  assert.equal(count('verify'),1);assert.equal(count('close'),0);
  await tap('close');await visibleText('#rp-close','DEMO-');await note('close','确认已完成');await submit('close');assert.equal(count('close'),0);
  await input('close','confirmed').check();await submit('close');await see('[data-sla=met]');
  assert.equal(count('close'),1);await absent('#rp-verify');await absent(btn('cancel'));
  await visibleText('.rp-log','确认已完成');
  console.log('Eligibility, scoped creation, duplicate prevention, '+(hasBridge?'Desk round trip':'Desk link')+', explicit sample and manual closure OK');

  config.mode='offline';scope='local://offline';
  items=[record(0,'submitted',-12)];await refresh('#rp-verify');
  await absent(btn('sample'));await absent(btn('close'));
  assert.equal(await input('verify','version').inputValue(),'');assert.equal(await input('verify','result').inputValue(),'');
  await tap('json');
  for(const invalid of ['{}','[]','[','x'.repeat(16400),JSON.stringify({...evidence,unexpected:true}),JSON.stringify({...evidence,observed_at:'123'})]){
    await input('json','content').fill(invalid);await submit('json');await see('#rp-json .rp-error:not(:empty)');
  }
  await tap('dismiss');await loadJson({...evidence,result:'affected'},true);
  assert.equal(count('verify'),1);await submit('verify');await see('.rp-checks');
  assert.deepEqual(calls.filter(c=>c.action==='verify').at(-1).body.evidence,{...evidence,result:'affected'});
  await absent(btn('close'));await absent('#rp-board img');await visibleText('.rp-checks','请核对依据');
  await loadJson({...evidence,result:'unknown'});
  await submit('verify');await see('#rp-board .rp-line .badge.orange:text("待补证")');
  assert.equal(count('close'),1);await absent(btn('close'));
  const due=items[0].due;
  await tap('return');await note('return','重新办理');await submit('return');
  await see(`.rp-receipt[href="#desk/task/${key(9100)}"]`);
  await absent('#rp-verify');await absent('.rp-checks');await visibleText('.rp-log','TEST-2026-01');
  assert.equal(items[0].due,due);assert.equal(items[0].round,2);
  receipt(items[0],now-150,'第二轮回执');await refresh('#rp-verify');
  for(const [k,value] of Object.entries(evidence)){
    if(k==='result')await input('verify',k).selectOption(value);
    else await input('verify',k).fill(k==='observed_at'?local(value):value);
  }
  await submit('verify');await see(btn('close'));
  assert.deepEqual(calls.filter(c=>c.action==='verify').at(-1).body.evidence,evidence);
  assert.equal(count('close'),1);
  items[0].stale=true;await refresh('.rp-checks');
  await visibleText('.rp-notice','关键依据已变更');
  for(const k of ['return','close','sample'])await absent(btn(k));
  await absent('#rp-verify');await tap('cancel');await note('cancel','原始依据已变更');await submit('cancel');
  await see('[data-sla=excluded]');assert.equal(count('cancel'),1);
  console.log('JSON/file and manual evidence, gaps, failed retest, overdue return, previous evidence and stale cancellation OK');

  boot.account='synthetic-owner';boot.identity={actor:boot.account,roles:['lead']};boot.permissions=['investigate'];
  items=[record(0)];await refresh(btn('move'));await tap('move');
  await input('move','assignee').selectOption('analyst');
  await note('move','  ');await submit('move');await visibleText('#rp-move .rp-error','请填写');
  assert.equal(count('move'),0);
  conflict=true;await note('move','合成改派');await submit('move');await see('#rp-move .rp-error:text("请刷新")');
  assert.equal(await input('move','note').inputValue(),'合成改派');
  await submit('move');await see('.rp-summary b:text("analyst")');await visibleText('.rp-receipt','查看协作任务');
  assert.equal(items[0].due,now+3600);
  items[0].assignee='former-member';receipt(items[0],now-90,'改派前回执');
  await refresh('.rp-log');await visibleText('.rp-notice','办理人已不可选');
  await see(btn('return'));await absent('#rp-verify');await absent(btn('close'));
  for(const roles of [['auditor'],['operator']]){
    boot.identity.roles=roles;boot.permissions=roles.includes('auditor')?['investigate']:[];
    items=[record(0,'submitted')];await refresh('.rp-log');await visibleText('.rp-head','只读');
    await absent('#rp-board form');for(const k of ['cancel','move','return','close'])await absent(btn(k));
    await navigate(newOrder,'.rp-notice');await absent('#rp-create');await navigate(target,'.rp-log');
  }
  boot.identity.roles=['lead'];boot.permissions=['investigate'];items=Array.from({length:2000},(_,i)=>record(i));
  await navigate();await refresh('.rp-list');await visibleText('.rp-title','共 2000 单');
  await el('#rp-size').selectOption('50');await rows(50);
  let release;
  delay={action:'detail',hold:new Promise(r=>release=r)};
  const pending=page.waitForRequest(r=>r.url().endsWith('/repairs/detail'));
  await click('.rp-goal');await pending;
  await navigate();const late=page.waitForResponse(r=>r.url().endsWith('/repairs/detail'));
  release();await late;await see('.rp-list');await absent('.rp-log');
  const storage=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  assert.doesNotMatch(storage,/TEST-2026|CVE-2099|synthetic-01|合成回执/);
  items[0].owner='different-account';await refresh('#main .callout.error');await absent('#rp-board');
  items=[];scope='demo://different';await refresh('#main .callout.error');await absent('#rp-board');
  assert.deepEqual(errors,[]);
  console.log('Team transfer, revision conflict, auditor and read-only roles, 2,000 rows, late responses and source isolation OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const ctx=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'UTC',serviceWorkers:'block'});
    await ctx.route('**/*',fixture);
    page=await ctx.newPage();page.setDefaultTimeout(5000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>{errors.push('Unexpected dialog');d.dismiss()});
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errors.push(m.text())});
    await verify(page);
  }catch(e){
    console.error(e,errors,await page?.locator('body').innerText().then(t=>t.slice(-1200)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
