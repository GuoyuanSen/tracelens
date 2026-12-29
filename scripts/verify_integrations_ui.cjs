// NODE_PATH=<Playwright modules> node scripts/verify_integrations_ui.cjs
// No listener or upstream. Every request must match a local asset or a synthetic API below.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=name=>fs.readFileSync(path.join(root,name),'utf8');
const base='http://127.0.0.1:31319',demo='demo://tracelens/training-v1',live='https://fixture.invalid',now=1793600000;
const marker='<i data-fixture="inert">合成说明</i>';
const key=i=>i.toString(16).padEnd(16,'0')+i.toString(16).padStart(16,'0');
const examples={jira:'OPS-42',servicenow:'a'.repeat(32),webhook:'EV-42',gitlab:'42',jenkins:'42',patch:'PATCH-42'};
const receipt=kind=>['webhook','patch'].includes(kind);
const boot={identity:{actor:'local',roles:[]},organization:'合成团队',permissions:[],token:'fixture',version:'fixture',
  config:{mode:'demo',offline:true,tdp_url:'',ready:true,instance:'示例来源',ai_ready:false}};
const actor=()=>boot.identity.actor;
const scope=()=>boot.config.mode==='demo'?demo:live;
const profiles=()=>Object.keys(examples).map(kind=>({id:(scope()===demo?'demo-':'sample-')+kind,
  name:kind==='jira'?marker+'W'.repeat(56):'演练 '+kind,kind,enabled:true}));
const sample=Array.from({length:8},(_,i)=>({id:key(i+1),goal:'合成目标 '+(i+1)+(i?'':marker+'X'.repeat(90)),state:'assigned',
  baseline:{cve:'CVE-2099-'+(1001+i),component:'组件 '+(i+1)+(i?'':marker+'Y'.repeat(70))}}));
const errors=[],calls=[];
let configs=profiles(),orders=[],items=[],canManage=true,source={},override={},failure,delay;
const count=name=>calls.filter(c=>c.name===name).length;
const last=name=>calls.filter(c=>c.name===name).at(-1)?.body;
function record(i,kind='jira',state='running'){
  return {id:key(100+i),rev:2,order_id:sample[i%8].id,ref:kind==='jira'?'OPS-'+(100+i):examples[kind],kind,state,
    profile:configs.find(p=>p.kind===kind).id,version:'2.4.3',observed:now-90,checked:now-60,summary:'合成摘要 '+marker,
    automatic:false,paused:false,failed:false,next_at:0,history:[{at:now-60,action:'bind',note:'合成绑定 '+marker}]};
}
function api(name,b){
  if(name==='bootstrap')return boot;
  const common={actor:actor(),scope:scope(),team:!!boot.account};
  if(name==='board')return {...common,items,profiles:configs,demo:scope()===demo,can_manage:canManage,now,...override};
  if(name==='repairs')return {...common,items:orders.map(o=>({...o,owner:actor()})),...source};
  assert.ok(canManage&&!boot.identity.roles.includes('auditor'));
  assert.equal(b.scope,scope());assert.equal(b.confirm,true);
  const bind=name==='bind',old=items.find(r=>r.id===b.id),p=configs.find(p=>p.id===(bind?b.profile:old.profile));
  if(name!=='pause')assert.ok(p?.enabled);
  const keys=bind?['profile','order_id','ref','automatic']:['id','rev'];
  if('payload' in b){
    assert.ok((bind||name==='sync')&&receipt(p.kind));
    assert.equal(b.payload.ref,bind?b.ref:old.ref);
    keys.push('payload');
  }else if(scope()!==demo&&(bind||name==='sync'))assert.ok(!receipt(p.kind));
  assert.deepEqual(Object.keys(b).sort(),[...keys,'scope','confirm'].sort());
  let r=old;
  if(bind){
    assert.ok(orders.some(o=>o.id===b.order_id));
    assert.equal(typeof b.automatic,'boolean');
    if(receipt(p.kind))assert.equal(b.automatic,false);
    r={...record(items.length+200,p.kind),rev:0,ref:b.ref,automatic:b.automatic,order_id:b.order_id,history:[]};
    items.unshift(r);
  }else{
    assert.equal(b.rev,r.rev);assert.equal(r.paused,name==='resume');
    if(name!=='sync')r.paused=name==='pause';
  }
  r.rev++;
  if(bind||name==='sync'){
    r.checked=now;r.failed=failure===name;r.observed=b.payload?.observed||now;
    if(!r.failed)r.state=b.payload?.state||'succeeded';
    r.version=b.payload?.version||'';
  }
  r.next_at=r.automatic&&!r.paused?now+900:0;
  r.history.push({at:now,action:r.failed?'failed':name,note:'已记录 '+marker});
  return r;
}

// During parallel development only, serve shell wiring from memory. Integrated builds run unchanged.
let app=read('app.js'),html=read('index.html'),shell=read('shell.js');
if(!app.includes('createIntegrations')){
  app="import {createIntegrations} from './integrations.js';\n"+app
    .replace('const rollouts=',"const integrations=createIntegrations({state,api,modal,closeModal,toast,route});\nconst rollouts=")
    .replaceAll('rollouts.destroy();','rollouts.destroy();integrations.destroy();')
    .replace("if(page==='rollouts')","if(page==='integrations')return await integrations.show(page,id,tab);\n    if(page==='rollouts')")
    .replace("if(name.startsWith('ro-'))","if(name.startsWith('ix-'))return action(button,()=>integrations.click(button));\n  if(name.startsWith('ro-'))")
    .replace("if(form.id.startsWith('ro-'))","if(form.id.startsWith('ix-'))return integrations.submit(form,values);\n    if(form.id.startsWith('ro-'))");
  html=html.replace('</head>','<link rel="stylesheet" href="/integrations.css"></head>');
  shell=shell.replace("['repairs','整改工单']","['repairs','整改工单'],['integrations','集成中心']");
}
function hold(name){
  const h={name};
  h.arrived=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('No request for '+name)),8000);
    h.arrive=()=>{clearTimeout(timer);resolve()};
  });
  h.pending=new Promise(r=>h.release=r);
  return delay=h;
}
async function fixture(route){
  try{
    const req=route.request(),url=new URL(req.url()),p=url.pathname;
    assert.equal(url.origin,base);
    if(p.startsWith('/api/')){
      const name=({'/api/bootstrap':'bootstrap','/api/integrations':'board','/api/repairs':'repairs'})[p]||
        p.match(/^\/api\/integrations\/(bind|sync|pause|resume)$/)?.[1];
      assert.ok(name,p);
      assert.equal(req.method(),['bootstrap','board','repairs'].includes(name)?'GET':'POST');
      const body=req.postDataJSON();
      calls.push({name,body});
      const json=api(name,body);
      if(delay?.name===name){const h=delay;delay=null;h.arrive();await h.pending}
      if(failure===name){failure=null;return route.fulfill({status:409,json:{error:'记录已更新，请核对。'}})}
      return route.fulfill({json});
    }
    assert.equal(req.method(),'GET');
    if(p==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"}});
    if(['/app.js','/shell.js'].includes(p))return route.fulfill({body:p==='/app.js'?app:shell,contentType:'text/javascript; charset=utf-8'});
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(error){errors.push(error.stack);await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const btn=name=>'[data-action=ix-'+name+']',tap=name=>click(btn(name));
  const submit=name=>click('#ix-'+name+' [type=submit]');
  const input=name=>el('[name='+name+']');
  const rows=async(s,n)=>assert.equal(await el(s).count(),n,s);
  const absent=s=>rows(s,0);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const go=async(part='',target='.ix-list')=>{
    const old=await page.$('#ix-board,.callout.error');
    if(!old)await page.goto(base+'/#integrations'+part);
    else{
      await page.evaluate(s=>{location.hash='integrations'+s},part);
      await page.waitForFunction(node=>!node.isConnected,old);
    }
    await see(target);
  };
  const reload=async target=>{await page.reload();await see(target)};
  const form=id=>go('/new'+(id?'/'+id:''),'#ix-bind');
  const detail=r=>go('/detail/'+r.id,'.ix-log');
  const choose=kind=>input('profile').selectOption(configs.find(p=>p.kind===kind).id);
  const confirm=async()=>{await input('confirm').check();await submit('bind')};
  async function layout(queue=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#ix-board,.ix-head,.ix-card,.ix-columns,.ix-catalog,.ix-adapter,.ix-metric,.ix-list,.table-wrap,.ix-facts,.ix-modal,.ix-order,.ix-stack';
          const bad=[...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,
            display:getComputedStyle(document.querySelector('.ix-head')).display,
            bottom:document.querySelector('.ix-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const msg=JSON.stringify({width,theme,stats});
        assert.equal(stats.display,'flex',msg);assert.deepEqual(stats.bad,[],msg);
        assert.ok(stats.overflow<=1&&(!queue||stats.bottom<height),msg);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  await go();await rows('.ix-adapter',6);await text('.ix-empty','暂无绑定');await see('.ix-empty a[href="#vulns"]');
  await text('.ix-head','不自动执行修复');await text('.ix-head','不直接关闭');await text('.ix-head','合成演练');
  await click('a[href="#integrations/new"]');await see('.ix-empty:has-text("暂无整改工单")');await absent('#ix-bind');
  orders=sample;items=Array.from({length:13},(_,i)=>record(i,i===0?'servicenow':'jira',i%2?'failed':'running'));
  items[0].paused=true;items[2].failed=true;items[4].automatic=true;
  await go();await rows('.ix-table tbody tr',10);await absent('[data-fixture]');await layout(true);
  await tap('guide');await see('#ix-guide a[href="#vulns"]');await text('#ix-guide','OPS-42');await tap('guide');
  await text('[data-key=review] strong','7');await text('.ix-list','同步失败');await text('.ix-list','上次回执');
  await tap('next');await rows('.ix-table tbody tr',3);await tap('prev');
  await click('[data-key=paused]');await rows('.ix-table tbody tr',1);await tap('reset');
  await click('[data-key=jira]');await text('.ix-pager','共 12 条');
  await input('status').selectOption('failed');await rows('.ix-table tbody tr',6);
  await input('q').fill('OPS-101');await submit('filter');await rows('.ix-table tbody tr',1);
  await input('q').fill('not-found');await text('.ix-empty','没有匹配');
  await tap('reset');await rows('.ix-table tbody tr',10);
  console.log('Overview, adapter and status filters, paging, empty states and desktop themes OK');

  await form(sample[7].id);
  assert.equal(await el('[name=order_id]:checked').inputValue(),sample[7].id);
  await see('#ix-selection a[href="#repairs/detail/'+sample[7].id+'"]');
  await tap('prev');await absent('[name=order_id]:checked');await confirm();await text('.ix-error','请选择');
  await el('#ix-query').fill('2099-1001');await rows('.ix-order',1);
  await click('[name=order_id]');await text('#ix-selection',marker);await absent('[data-fixture]');
  assert.ok(!(await input('confirm').isChecked()));
  await input('ref').fill('https://invalid.invalid/');await confirm();await text('.ix-error','工单键');
  assert.equal(count('bind'),0);
  for(const [kind,ref] of Object.entries(examples)){
    await choose(kind);assert.equal(await input('ref').inputValue(),ref);
    if(receipt(kind)){await absent('[name=automatic]');await see('[name=payload]')}
    else{await absent('[name=payload]');assert.ok(!(await input('automatic').isChecked()))}
  }
  await choose('patch');await input('payload').fill('{"sensitive":1}');await input('confirm').check();
  await choose('jira');await absent('[name=payload]');assert.ok(!(await input('confirm').isChecked()));
  await el('#ix-query').fill('');await click('[name=order_id]');await input('automatic').check();await layout();
  const h=hold('bind');
  await confirm();await h.arrived;
  assert.ok(await el('#ix-bind [type=submit]').isDisabled());
  await el('#ix-bind').evaluate(f=>f.requestSubmit());assert.equal(count('bind'),1);
  h.release();await see('.ix-log');
  assert.deepEqual(last('bind'),{scope:demo,profile:'demo-jira',order_id:sample[0].id,ref:'OPS-42',automatic:true,confirm:true});
  const r=items[0];
  assert.ok(page.url().endsWith('#integrations/detail/'+r.id));
  await see('.ix-card a[href="#repairs/detail/'+r.order_id+'"]');await text('.ix-facts','每 15 分钟');
  await text('.ix-log',marker);await text('#ix-board','不能判定已修复');await absent('[data-fixture]');await layout();
  console.log('Order preselection, search, six adapter forms, safe text, explicit approval and single submission OK');

  const op=async name=>{
    const rev=r.rev;
    await tap(name);await see('#ix-'+name);await submit(name);
    await el('.ix-modal').waitFor({state:'detached'});
    assert.deepEqual(last(name),{scope:demo,id:r.id,rev,confirm:true});
  };
  await tap('pause');await tap('dismiss');await absent('dialog[open]');assert.equal(count('pause'),0);
  await op('pause');await see(btn('resume'));await absent(btn('sync'));await text('.ix-facts','已暂停');
  await op('resume');await see(btn('sync'));await absent(btn('resume'));
  await op('sync');await text('.ix-log','同步回执');await absent('[data-fixture]');
  failure='sync';await op('sync');await see('.ix-notice:has-text("上一次")');await text('.ix-log','同步失败');
  await op('sync');await absent('.ix-notice');
  const wait=hold('sync');
  await tap('sync');await submit('sync');await wait.arrived;
  await go();const late=page.waitForResponse(res=>res.url().endsWith('/api/integrations/sync'));wait.release();await late;
  await see('.ix-list');await absent('.ix-log,.ix-modal');
  console.log('Pause, resume, failed sync, revision recovery and navigation during sync OK');

  await form(sample[0].id);await choose('webhook');await confirm();await see('.ix-log');
  assert.deepEqual(last('bind'),{scope:demo,profile:'demo-webhook',order_id:sample[0].id,ref:'EV-42',automatic:false,confirm:true});
  await tap('sync');await see('#ix-sync');await layout();
  const data={ref:'EV-42',state:'running',observed:now,version:'2.4.3'};
  const before=count('sync');
  for(const bad of ['[',[],{...data,headers:'fixture-secret'},{...data,ref:'EV-43'},{...data,state:'bogus'},
      {...data,observed:now*1000},{...data,observed:1.5},{...data,version:'https://invalid.invalid'}]){
    await input('payload').fill(typeof bad==='string'?bad:JSON.stringify(bad));await submit('sync');
    await see('.ix-modal .ix-error:not(:empty)');assert.equal(count('sync'),before);
  }
  const file=buffer=>input('file').setInputFiles({name:'receipt.json',mimeType:'application/json',buffer});
  await file(Buffer.alloc(16385));await submit('sync');await text('.ix-error','只能选择一种');
  await input('payload').fill('');await submit('sync');await text('.ix-error','16 KiB');
  await file(Buffer.from(JSON.stringify(data)));await submit('sync');
  await el('.ix-modal').waitFor({state:'detached'});
  assert.deepEqual(last('sync'),{scope:demo,id:items[0].id,rev:1,confirm:true,payload:data});
  await text('.ix-facts','2.4.3');await text('.ix-card','进行中');
  await tap('sync');await input('payload').fill('fixture-secret');await page.keyboard.press('Escape');
  await el('.ix-modal').waitFor({state:'detached'});
  await form(sample[1].id);await choose('patch');await input('payload').fill(JSON.stringify({...data,ref:'PATCH-42'}));
  await confirm();await see('.ix-log');assert.deepEqual(last('bind').payload,{...data,ref:'PATCH-42'});
  assert.equal(last('bind').automatic,false);await text('.ix-facts','手动导入');
  console.log('Synthetic receipts, JSON and file import, wrong reference, invalid state/time/version and size limits OK');

  // All non-demo variants also use in-memory, reserved .invalid data only.
  boot.account=boot.identity.actor='owner';boot.identity.roles=['operator'];boot.permissions=['investigate','automate'];
  boot.config={...boot.config,mode:'live',offline:false,tdp_url:live+'/'};
  configs=profiles();configs[1].enabled=false;items=[record(0)];
  await page.goto(base+'/?team=1#integrations');await see('.ix-list');
  await tap('guide');await see('#ix-guide a[href="#vulns"]');await absent('#ix-guide a[href="#settings"]');
  await text('[data-key=servicenow]','已禁用');await text('.ix-head','集成中心');
  await form(sample[2].id);await absent('[value=sample-servicenow]');assert.equal(await input('ref').inputValue(),'');
  await choose('patch');await input('ref').fill('PATCH-8');
  const submitted=count('bind');await confirm();await text('.ix-error','请提供');assert.equal(count('bind'),submitted);
  const patch={ref:'PATCH-8',state:'pending',observed:now-12};
  await input('payload').fill(JSON.stringify(patch));await confirm();await see('.ix-log');
  assert.deepEqual(last('bind'),{scope:live,order_id:sample[2].id,profile:'sample-patch',ref:patch.ref,
    automatic:false,confirm:true,payload:patch});
  await tap('sync');await submit('sync');await text('.ix-modal .ix-error','请提供');
  await tap('dismiss');await go();
  await form(sample[2].id);await choose('jenkins');await input('ref').fill('0');await confirm();await text('.ix-error','构建编号');
  await input('ref').fill('87');await confirm();await see('.ix-log');
  assert.deepEqual(last('bind'),{scope:live,order_id:sample[2].id,profile:'sample-jenkins',ref:'87',automatic:false,confirm:true});
  await text('.ix-facts','手动同步');await absent('[data-fixture]');
  boot.config.offline=true;await reload('.ix-log');await absent(btn('sync'));await see(btn('pause'));await text('.ix-notice','配置不可用');
  await go();await absent('a[href="#integrations/new"]');await text('.ix-notice','离线');
  await go('/new','.ix-empty');await absent('#ix-bind');
  boot.config.offline=false;configs=[];await reload('.ix-empty');await text('.ix-empty','暂无可用配置');await see('.ix-empty a[href="#vulns"]');
  await detail(items[0]);await absent(btn('sync'));await see(btn('pause'));
  configs=profiles();canManage=false;await reload('.ix-log');await text('.ix-head','只读');await absent(btn('sync')+','+btn('pause'));
  const reads=count('repairs');await go('/new','.ix-empty');await absent('#ix-bind');assert.equal(count('repairs'),reads);
  canManage=true;boot.identity.roles=['auditor'];await reload('.ix-empty');await text('.ix-empty','只读');await absent('#ix-bind');
  boot.identity.roles=['operator'];boot.permissions=['investigate'];await reload('.ix-empty');await absent('#ix-bind');
  boot.permissions=['automate'];await reload('.ix-empty');await absent('#ix-bind');assert.equal(count('repairs'),reads);
  console.log('Manual defaults, mandatory imported evidence, disabled and offline profiles, Team rights and auditors OK');

  boot.permissions=['investigate','automate'];source={scope:demo};await reload('.callout.error');
  await text('.callout.error','工作区');await absent('#ix-bind');
  source={items:[{...sample[0],owner:'other'}]};await reload('.callout.error');await absent('#ix-bind');source={};
  for(const mismatch of [{actor:'other'},{team:false},{demo:true},{scope:demo}]){
    override=mismatch;await reload('.callout.error');await text('.callout.error','工作区');await absent('#ix-board');
  }
  override={};await go('/detail/bad-id','.callout.error');await go('/new/'+key(99),'.callout.error');
  await go('/new/'+sample[0].id+','+sample[1].id,'.callout.error');await go('/detail/'+key(99),'.callout.error');
  await go();const waitRead=hold('repairs');
  await click('#ix-board a[href="#integrations/new"]');await waitRead.arrived;
  await page.evaluate(()=>{location.hash='integrations'});await see('.ix-list');
  const result=page.waitForResponse(res=>res.url().endsWith('/api/repairs'));
  waitRead.release();await result;await see('.ix-list');await absent('#ix-bind');
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),
    /fixture-secret|EV-42|PATCH-8|OPS-42|合成目标|data-fixture|CVE-2099/);
  console.log('Account and source isolation, invalid routes, stale reads and no persisted form contents OK');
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
    page.on('dialog',d=>{errors.push('Unexpected dialog');d.dismiss()});
    await verify(page);assert.deepEqual(errors,[]);
  }catch(error){
    console.error(error,errors,await page?.locator('body').innerText().then(t=>t.slice(-1000)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
