const dateTimeInput=require('./browser_datetime.cjs');
// NODE_PATH=<existing Playwright modules> node scripts/verify_governance_ui.cjs
// Local Chrome, fully intercepted requests. No server, customer data or real model.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=file=>fs.readFileSync(path.join(root,file),'utf8');
const base='http://127.0.0.1:31312';
const demo='demo://tracelens/training-v1';
const now=1793600000,day=86400;
const key=n=>n.toString(16).padStart(32,'0');
const marker='<b title="合成">应显示为文本</b>';
const config={mode:'demo',tdp_url:'',offline:true,ai_ready:false,ready:true,instance:'合成演练'};
const boot={config,organization:'合成组织',identity:{actor:'local',roles:[]},permissions:[],token:'fixture',version:'fixture'};
const source={cve:'CVE-2099-8100',component:'合成报表组件',version:'2.4.1',asset_id:'synthetic-01',ip:'192.0.2.10'};
const item={...source,id:key(1),title:'演练记录 '+marker,source:'合成报告',risk:{priority:'P1'},status:'open',rev:17};
const review={advice:'仅供人工审批参考',gaps:['核对证据 '+marker],reasons:['高风险'],recommendations:['复核措施']};
const fields={responsible:'业务甲',controls:'临时限制访问并每日复核',reference:'REF-01',reason:'申请维护窗口'};
const calls=[],errors=[];
let scope=demo,recurrences=[],exceptions=[],canApply=true,reviewers=['local'],conflict='',delay;
const actor=()=>boot.identity.actor;
const count=action=>calls.filter(c=>c.action===action).length;
const last=action=>calls.filter(c=>c.action===action).at(-1).body;
const keys=(b,expected)=>assert.deepEqual(Object.keys(b).sort(),expected.sort());
function rec(i,state='suspected'){
  return {...source,id:key(100+i),vid:key(200+i),order_id:key(300+i),rev:3,owner:actor(),state,reason:'请核对合成报告 '+marker,
    asset_id:'synthetic-'+i,source:'报告 '+i,closed:now-2*day,observed:state==='inconclusive'?0:now-i,
    evidence:'合成新证据 '+marker,baseline_source:'原报告',baseline_asset_id:'synthetic-'+i,baseline_ip:source.ip,baseline_version:'2.4.0',fixed_version:'2.4.2',
    history:[{at:now,action:'observe',actor:actor(),note:'观测 '+marker}]};
}
function ex(i,state='active',kind='accept'){
  return {...source,...fields,id:key(500+i),vid:key(600+i),job:key(700+i),rev:2,owner:actor(),state,kind,priority:'P1',
    responsible:'业务组 '+i,created:now-day,review_at:now-1800,until:now+day+i,reviewers:[...reviewers],decided:state==='active'?now-3600:0,
    history:[{at:now-day,actor:actor(),action:'apply',note:'申请 '+marker}],review};
}
function dashboard(){
  return {scope,demo:scope===demo,team:!!boot.account,actor:actor(),now,can_apply:canApply,reviewers,
    profiles:[{id:'alternate',name:'合成模型'}],recurrences,exceptions,
    metrics:{recurrence_rate:recurrences.length?25:null,confirmed:1,observed:4,observing:2,unobserved:1,mean_recurrence_days:1.25,
      first_pass_rate:60,first_pass:3,first_pass_total:5,window_days:30,accepted:2,expiring:1,extensions:4,
      approval_hours:0,control_rate:75,controlled:3,control_total:4}};
}
function api(action,b){
  if(action==='bootstrap')return boot;
  if(action==='list')return dashboard();
  assert.equal(b.scope,scope);
  if(action==='vuln'){
    assert.deepEqual(b,{scope,id:item.id});
    return {item,review:{},history:[]};
  }
  if(action==='demo'){
    assert.deepEqual(b,{scope:demo,confirm:true});
    recurrences=['suspected','suspected','inconclusive','historical','stale','clear','dismissed','confirmed'].map((state,i)=>rec(i,state));
    recurrences.push(...Array.from({length:5},(_,i)=>rec(i+8,'historical')));
    recurrences[0].component=marker+'X'.repeat(220);
    exceptions=[ex(0,'pending','pause'),ex(1),ex(2,'expired','extension'),ex(3,'invalidated','false_positive')];
    return {ok:true};
  }
  if(action==='decide'){
    keys(b,['scope','id','rev','decision','note']);
    const r=recurrences.find(r=>r.id===b.id);
    assert.equal(r.state,'suspected');assert.equal(b.rev,r.rev);
    assert.ok(['confirm','dismiss'].includes(b.decision));assert.ok(b.note.trim());
    r.state=b.decision==='confirm'?'confirmed':'dismissed';r.rev++;
    r.history.push({at:now,action:b.decision,actor:actor(),note:b.note});
    return r;
  }
  const e=exceptions.find(e=>e.id===b.id);
  if(action!=='apply')assert.equal(e.rev,b.rev);
  if(action==='apply'||action==='renew'){
    keys(b,['scope','rev',...Object.keys(fields),'until','review_at','reviewers',...(e?['id']:['vid','kind'])]);
    if(e)assert.equal(e.state,'active');
    else{assert.equal(b.vid,item.id);assert.equal(b.rev,item.rev)}
    assert.equal(b.until,now+3*day);assert.equal(b.review_at,now+day);
    assert.deepEqual(b.reviewers,boot.account?(item.risk.priority==='P1'?['alpha','beta']:['alpha']):['local']);
    const next=Object.assign(ex(20+exceptions.length,'pending',e?.kind||b.kind),{
      vid:e?.vid||b.vid,priority:e?.priority||item.risk.priority,until:b.until,review_at:b.review_at,reviewers:b.reviewers,
      order_id:item.repair_id,original_due:now+3600,prior_due:now+3600});
    for(const k in fields)next[k]=b[k];
    exceptions.push(next);return next;
  }
  if(action==='revoke'){
    keys(b,['scope','id','rev','note']);assert.ok(b.note.trim());
    e.state='revoked';e.rev++;e.history.push({at:now,actor:actor(),action,note:b.note});
    return e;
  }
  assert.equal(config.offline,false);assert.notEqual(scope,demo);
  const payload={scope,id:e.id,rev:e.rev,profile:'alternate'};
  if(action==='preview_model'){
    assert.deepEqual(b,payload);
    return {ticket:'fixture-ticket',digest:'fixture-digest',masked:true,endpoint:'https://model.invalid',model:'mock-model',
      instructions:'仅供复核',packet:{role:'exception-review',options:[marker]}};
  }
  assert.equal(action,'ai');
  assert.deepEqual(b,{...payload,approval:{ticket:'fixture-ticket',digest:'fixture-digest',consent:true}});
  return {...review,advice:'合成补充意见 '+marker};
}

const app=read('app.js'),html=read('index.html');
async function fixture(route){
  const req=route.request(),url=new URL(req.url()),p=url.pathname;
  try{
    assert.equal(url.origin,base);
    if(p.startsWith('/api/')){
      const action=({'/api/bootstrap':'bootstrap','/api/governance':'list','/api/vulns/detail':'vuln'})[p]||
        p.match(/^\/api\/governance\/(decide|apply|renew|revoke|demo|preview_model|ai)$/)?.[1];
      assert.ok(action,p);
      assert.equal(req.method(),['bootstrap','list'].includes(action)?'GET':'POST');
      const body=req.postDataJSON();
      calls.push({action,body});
      if(delay?.action===action){const wait=delay;delay=null;await wait.hold}
      if(conflict===action){
        conflict='';return route.fulfill({status:409,json:{error:'记录已更新，请重新核对。'}});
      }
      return route.fulfill({json:api(action,body)});
    }
    if(p==='/')return route.fulfill({contentType:'text/html; charset=utf-8',body:html,headers:{
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"}});
    if(p==='/app.js')return route.fulfill({contentType:'text/javascript; charset=utf-8',body:app});
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(error){errors.push(String(error));await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const btn=name=>`[data-action="gv-${name}"]`,tap=name=>click(btn(name));
  const submit=name=>click(`#gv-${name} button[type=submit]`);
  const input=(form,key)=>el(`#gv-${form} [name="${key}"]`);
  const absent=async s=>assert.equal(await el(s).count(),0,s);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),`${s} should include ${t}`);
  const rows=async n=>assert.equal(await el('.gv-table tbody tr').count(),n);
  const navigate=async(part,ready='.gv-list')=>{
    await page.goto(base+'/#'+part);await see(ready);
  };
  const reload=async ready=>{await page.reload();await see(ready)};
  const detail=(section,row)=>section+'/detail/'+row.id;
  const newRoute='exceptions/new/'+item.id;
  const link=hash=>see(`#gv-board a[href="#${hash}"]`);
  const local=t=>dateTimeInput(new Date((t+8*3600)*1000)); // Asia/Shanghai
  async function materials(form,until=now+3*day){
    for(const [k,value] of Object.entries(fields))await input(form,k).fill(value);
    await input(form,'review_at').fill(local(now+day));
    await input(form,'until').fill(local(until));
  }
  async function layout(queue=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const dims=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const selectors='#gv-board,.gv-head,.gv-list,.gv-metrics,.gv-metric,.gv-card,.gv-comparison,.gv-pair,.gv-facts,.gv-form,.gv-columns,.gv-modal,#gv-filter';
          const bad=[...document.querySelectorAll(selectors)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          const table=document.querySelector('.table-wrap');
          return {overflow:document.documentElement.scrollWidth-innerWidth,bad,
            display:getComputedStyle(document.querySelector('.gv-head')).display,
            table:table?table.scrollWidth-table.clientWidth:0,
            bottom:document.querySelector('.gv-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const msg=JSON.stringify({width,theme,dims});
        assert.equal(dims.display,'flex','governance.css must be loaded');
        assert.deepEqual(dims.bad,[],msg);assert.ok(dims.overflow<=1,msg);
        if(queue&&width>=1280)assert.ok(dims.table<=1&&dims.bottom<=height,msg);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }

  await navigate('recurrences');
  await text('.gv-empty','暂无复发观测');await text('[data-key=recurrence_rate] strong','—');
  await link('vulns');await tap('demo');await tap('cancel');assert.equal(count('demo'),0);
  await tap('demo');await submit('demo');await see('.gv-table');await layout(true);
  await rows(10);await tap('next');await rows(3);await tap('prev');await rows(10);
  await el('#gv-size').selectOption('20');await rows(13);
  await text('[data-key=recurrence_rate]','25.0%');await text('[data-key=first_pass_rate]','3 / 5');
  await text('[data-key=mean_recurrence_days]','1.25');await absent('#gv-board b[title]');
  await input('filter','sample').selectOption('reliable');await rows(5);
  await input('filter','state').selectOption('suspected');await rows(2);
  await input('filter','q').fill('synthetic-0');await submit('filter');await rows(1);
  await click('.gv-issue');await see('.gv-comparison');await layout();await text('.gv-log',marker);
  await link('repairs/detail/'+recurrences[0].order_id);
  await click('.gv-card summary');await text('.gv-card details','合成新证据 '+marker);await link('vulns/detail/'+recurrences[0].vid);
  await absent('#gv-board a[href^="#repairs/new/"]');await absent('#gv-board b[title]');
  await tap('confirm');await input('confirm','note').fill('已复核');await submit('confirm');assert.equal(count('decide'),0);
  await input('confirm','confirmed').check();conflict='decide';await submit('confirm');
  await see('#gv-confirm .gv-error:not(:empty)');assert.equal(await input('confirm','note').inputValue(),'已复核');
  await submit('confirm');await link('repairs/new/'+recurrences[0].vid);
  await absent(btn('confirm'));await text('.gv-log','已复核');
  await navigate(detail('recurrences',recurrences[1]),btn('dismiss'));
  await tap('dismiss');await input('dismiss','note').fill('  ');await submit('dismiss');
  await text('#gv-dismiss .gv-error','请填写');await input('dismiss','note').fill('已核对无需重开');
  await submit('dismiss');await see('.gv-log:has-text("排除复发")');await absent('#gv-board a[href^="#repairs/new/"]');
  assert.equal(last('decide').decision,'dismiss');
  for(const r of recurrences.slice(2,6)){
    await navigate(detail('recurrences',r),'.gv-comparison');
    await absent(btn('confirm'));await absent(btn('dismiss'));
    if(!r.observed)await text('.gv-comparison','未提供');
  }
  const held=rec(99);
  recurrences=[held];exceptions[0].vid=held.vid;
  await navigate(detail('recurrences',held),'.gv-comparison');
  await absent(btn('confirm'));await absent(btn('dismiss'));await link(detail('exceptions',exceptions[0]));
  await text('.gv-notice','先核对例外记录');
  held.state='confirmed';await reload('.gv-comparison');await absent('#gv-board a[href^="#repairs/new/"]');
  console.log('Demo consent, metrics, filters, pagination, comparison, conflicts and manual decisions OK');

  await navigate('exceptions');await layout(true);
  await link('vulns');await link('desk/review');await rows(4);
  await text('[data-key=approval_hours]','0.00');await text('[data-key=control_rate]','3 / 4');
  await input('filter','kind').selectOption('pause');await rows(1);
  await input('filter','state').selectOption('expired');await see('.gv-empty');await tap('reset');await rows(4);
  await click('.gv-issue');await see('.gv-log');await link('desk/task/'+exceptions[0].job);
  await text('#gv-board','仅供人工审批参考');await absent('#gv-preview_model');await absent(btn('renew'));
  await absent('#gv-board b[title]');await layout();
  await navigate(newRoute,'#gv-apply');await layout();await text('#gv-apply','本人自审');
  assert.equal(await input('apply','kind').locator('option').count(),3);
  await input('apply','kind').selectOption('false_positive');
  await materials('apply');await input('apply','controls').fill('');await input('apply','reference').fill('');
  await submit('apply');assert.equal(count('apply'),0);
  await input('apply','reference').fill('REF-01');await submit('apply');await text('#gv-apply .gv-error','本人');
  await input('apply','reviewers').check();await input('apply','review_at').fill(local(now+4*day));
  await submit('apply');await text('#gv-apply .gv-error','早于到期');
  await input('apply','review_at').fill(local(now+day));await input('apply','until').fill(local(now+366*day));
  await submit('apply');await text('#gv-apply .gv-error','365');assert.equal(count('apply'),0);
  await input('apply','until').fill(local(now+3*day));await submit('apply');await see('.gv-log');
  const pending=exceptions.at(-1);
  await link('desk/task/'+pending.job);assert.equal(last('apply').kind,'false_positive');assert.equal(last('apply').controls,'');
  await navigate(newRoute,'.gv-notice');await absent('#gv-apply');await link(detail('exceptions',pending));
  await click('a[href="#'+detail('exceptions',pending)+'"]');await see(btn('revoke'));
  await tap('revoke');await input('revoke','note').fill('撤回申请');await submit('revoke');
  await see('.gv-log:has-text("撤回申请")');await absent(btn('revoke'));
  const active=exceptions[1];
  await navigate(detail('exceptions',active),btn('renew'));await tap('renew');await see('#gv-renew');await layout();
  await materials('renew',active.until);await input('renew','reviewers').check();
  await submit('renew');await text('#gv-renew .gv-error','晚于原到期时间');assert.equal(count('renew'),0);
  await input('renew','until').fill(local(now+3*day));await submit('renew');await see('.gv-log:has-text("申请")');
  await page.waitForURL('**/#'+detail('exceptions',exceptions.at(-1)));
  assert.equal(active.state,'active');await link(detail('exceptions',active));
  await navigate(detail('exceptions',active),'.gv-notice');await absent(btn('renew'));
  await tap('revoke');await text('#gv-revoke','续期申请也会失效');await tap('cancel');
  console.log('Exception queue, Desk links, Local self-review, date checks, renewal and withdrawal OK');

  config.mode='offline';scope='local://offline';boot.account='owner';boot.identity={actor:'owner',roles:['lead']};
  boot.permissions=['investigate','model'];reviewers=['owner','alpha','beta','alpha'];exceptions=[];recurrences=[rec(1)];
  item.repair_id=key(999);
  await reload('#main .callout.error');await navigate(newRoute,'#gv-apply');await absent(btn('demo'));
  assert.equal(await input('apply','kind').inputValue(),'extension');
  assert.equal(await input('apply','kind').locator('option').count(),1);
  await link('repairs/detail/'+item.repair_id);await absent('[name=reviewers][value=owner]');
  assert.equal(await input('apply','reviewers').count(),2);
  await materials('apply');await input('apply','reviewers').first().check();await submit('apply');
  await text('#gv-apply .gv-error','至少选择 2 名');assert.equal(count('apply'),1);
  await input('apply','reviewers').last().check();await submit('apply');await see('.gv-log');
  await text('#gv-board','独立审批人');await absent('#gv-preview_model');
  assert.equal(last('apply').kind,'extension');
  const team=exceptions[0];await link('desk/task/'+team.job);await link('repairs/detail/'+item.repair_id);
  reviewers=['owner','alpha'];delete item.repair_id;team.vid=key(3210);
  await navigate(newRoute,'.gv-notice');await absent('#gv-apply');await text('.gv-notice','人数不足');
  reviewers=['owner','alpha','beta'];item.risk.priority='P2';await reload('#gv-apply');
  await input('apply','kind').selectOption('pause');await materials('apply');await input('apply','reference').fill('');
  await input('apply','reviewers').first().check();await submit('apply');await see('.gv-log');
  assert.deepEqual(last('apply').reviewers,['alpha']);assert.equal(last('apply').kind,'pause');
  await navigate(detail('exceptions',team),'.gv-log');
  config.offline=false;config.mode='live';config.tdp_url='https://tenant.invalid/';scope='https://tenant.invalid';
  await reload('#gv-preview_model');await submit('preview_model');await see('#gv-ai');
  await text('#gv-ai','https://model.invalid');await text('#gv-ai',JSON.stringify(marker));await absent('#gv-ai b[title]');
  assert.doesNotMatch(await el('#gv-ai').innerText(),/192\.0\.2|CVE-2099|synthetic-01|fixture-ticket/);
  await submit('ai');assert.equal(count('ai'),0);await tap('cancel');
  await submit('preview_model');await see('#gv-ai');await input('ai','consent').check();
  conflict='ai';await submit('ai');await see('#toast:text("记录已更新")');await absent('dialog[open] #gv-ai');
  await submit('preview_model');await see('#gv-ai');await input('ai','consent').check();
  await submit('ai');await see('#gv-supplement:has-text("合成补充意见")');
  assert.equal(count('ai'),2);await absent('#gv-board b[title]');await text('#gv-board','待审批');
  await tap('refresh');await see('#gv-preview_model');assert.equal(await el('#gv-supplement').innerText(),'');
  console.log('Team P1 quorum, P2 single reviewer, extension eligibility, UTC seconds, preview, one-use consent and transient advice OK');

  for(const role of ['auditor','operator']){
    boot.identity.roles=[role];boot.permissions=role==='auditor'?['investigate','model']:[];
    await reload('.gv-log');await text('.gv-head','只读');await absent('#gv-preview_model');await absent(btn('revoke'));
    await navigate(newRoute,'.gv-notice');await absent('#gv-apply');
    await navigate(detail('recurrences',recurrences[0]),'.gv-comparison');await absent(btn('confirm'));
    await navigate(detail('exceptions',team),'.gv-log');
  }
  boot.identity.roles=['lead'];boot.permissions=['investigate'];canApply=false;
  exceptions=[];recurrences=Array.from({length:2000},(_,i)=>rec(i));
  await reload('#main .callout.error');await absent('#gv-board');
  await navigate(newRoute,'.gv-notice');await absent('#gv-apply');canApply=true;
  await navigate('recurrences');await text('.gv-title','共 2000 条');await rows(10);
  await el('#gv-size').selectOption('50');await rows(50);await absent(btn('demo'));
  let release;
  delay={action:'vuln',hold:new Promise(resolve=>release=resolve)};
  const pendingRequest=page.waitForRequest(r=>r.url().endsWith('/vulns/detail'));
  await page.goto(base+'/#'+newRoute);await pendingRequest;
  await navigate('exceptions','.gv-empty');await absent(btn('demo'));
  const late=page.waitForResponse(r=>r.url().endsWith('/vulns/detail'));
  release();await (await late).finished();await see('.gv-empty');await absent('#gv-apply');
  const storage=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  assert.doesNotMatch(storage,/fixture-ticket|CVE-2099|synthetic-01|合成补充意见/);
  exceptions=[{...team,owner:'another-user'}];await reload('#main .callout.error');await absent('#gv-board');
  exceptions=[];scope='demo://different';await reload('#main .callout.error');await absent('#gv-board');
  assert.deepEqual(errors,[]);
  console.log('Read-only roles, 2,000 rows, late response, workspace isolation and desktop layouts OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const ctx=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
    await ctx.route('**/*',fixture);
    page=await ctx.newPage();page.setDefaultTimeout(5000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>{errors.push('Unexpected dialog');d.dismiss()});
    page.on('console',msg=>{if(msg.type()==='error'&&!msg.text().includes('409'))errors.push(msg.text())});
    await verify(page);
  }catch(error){
    console.error(error,errors,await page?.locator('body').innerText().then(t=>t.slice(-1100)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
