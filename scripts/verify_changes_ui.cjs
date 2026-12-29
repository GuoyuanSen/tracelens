// NODE_PATH=<Playwright modules> node scripts/verify_changes_ui.cjs
// No server or upstream. Intercept every request in an isolated browser context.
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=name=>fs.readFileSync(path.join(root,name),'utf8');
const base='http://127.0.0.1:31320',demo='demo://tracelens/training-v1',other='https://fixture.invalid';
const key=i=>i.toString(16).padEnd(16,'0')+i.toString(16).padStart(16,'0');
const marker='<b data-fixture="untrusted">合成文本</b>';
const boot={identity:{actor:'local',roles:[]},organization:'合成组织',permissions:[],version:'fixture',token:'fixture',
  config:{mode:'demo',offline:true,tdp_url:'',ready:true,instance:'合成来源',ai_ready:false}};
const actor=()=>boot.identity.actor;
const scope=()=>boot.config.mode==='demo'?demo:other;
const sample=Array.from({length:52},(_,i)=>({id:key(i+1),state:'assigned',goal:'合成目标 '+(i+1),
  baseline:{component:'组件 '+(i+1)+(i?'':marker+'W'.repeat(80)),version:'1.2',cve:'CVE-2099-'+(1001+i),asset_id:'asset-'+(i+1)}}));
const ids=sample.map(o=>o.id);
const errorLog=[],calls=[],receipts=new Map();
const count=name=>calls.filter(c=>c.name===name).length;
const last=name=>calls.filter(c=>c.name===name).at(-1)?.body;
const defaults={batch_size:2,name:'灰度观察 '+marker,rollback:'出现业务异常立即核对回退',acceptance:'核对核心业务与错误率 '+marker};
let now=1793600000,runs=[],orders=[],board={},source={},canManage=true,canExport=true,blocked=new Set();
let delay,failure,patch,serial=100;

function planFor(ids){
  const items=ids.map(id=>{
    const {baseline}=sample.find(o=>o.id===id),eligible=!blocked.has(id);
    return {...baseline,order_id:id,target:eligible?'2.1':'',owner:actor(),priority:'P2',eligible,ref_count:eligible?1:0,
      basis:'b'.repeat(64),blockers:eligible?[]:['请先绑定已有记录 '+marker]};
  });
  return {items,eligible:items.filter(i=>i.eligible).map(i=>i.order_id).reverse(),digest:'d'.repeat(64)};
}
function start(selected=ids.slice(0,4),settings=defaults){
  const plan=planFor(selected),rest=plan.eligible.slice(1);
  const waves=[{number:1,orders:plan.eligible.slice(0,1),state:'watching',started:now,finished:0,results:[]}];
  while(rest.length)waves.push({number:waves.length+1,orders:rest.splice(0,settings.batch_size),state:'waiting',started:0,finished:0,results:[]});
  return {id:key(serial++),rev:1,owner:actor(),...settings,plan,waves,created:now,updated:now,state:'watching',
    history:[{at:now,actor:actor(),action:'create',wave:1,note:'开始单项试点 '+marker}]};
}
function advance(r,action,b){
  assert.ok(({watching:['review','pause','cancel'],paused:['resume','cancel'],rollback:['revert']})[r.state]?.includes(action));
  const w=r.waves.find(w=>w.state!=='passed');
  if(action==='review'){
    assert.ok(['ok','bad','unknown'].includes(b.health));
    const checks=w.orders.map(order_id=>{
      const receipt=receipts.get(order_id);
      const state=receipt?.observed>w.started?receipt.state:'wait';
      const reason={pass:'回执成功，仍须独立复测。',wait:'等待新观测，已有回执过期或未知。',stop:'回执失败，已停批。'}[state];
      return {order_id,at:now,health:b.health,state,reason:reason+marker,observed:receipt?.observed||0,refs:['jira']};
    });
    w.results.push(...checks);
    if(b.health==='bad'||checks.some(c=>c.state==='stop')){
      w.state='failed';w.finished=now;r.state='rollback';
    }else if(b.health!=='ok'||checks.some(c=>c.state!=='pass')){
      w.state='held';r.state='paused';
    }else{
      w.state='passed';w.finished=now;
      const next=r.waves[w.number];
      if(next)Object.assign(next,{state:'watching',started:now});
      else r.state='completed';
    }
  }else{
    r.state=({pause:'paused',resume:'watching',cancel:'cancelled',revert:'reverted'})[action];
    w.state=({pause:'held',resume:'watching',cancel:'held',revert:'reverted'})[action];
    if(action==='revert'||action==='cancel')w.finished=now;
  }
  r.history.push({at:now,actor:actor(),wave:w.number,action,note:b.note,reference:b.reference,health:b.health,state:r.state});
  r.updated=now;r.rev++;
  return r;
}

function respond(name,b){
  if(name==='bootstrap')return boot;
  const context={actor:actor(),scope:scope(),team:!!boot.account};
  if(name==='board')return {...context,now,can_manage:canManage,can_export:canExport,demo:scope()===demo,runs,
    metrics:{total:runs.length,completed:0,held:0,reverted:0,reviewed:0,passed:0,pass_rate:null,mean_minutes:null,failures:[]},...board};
  if(name==='repairs')return {...context,items:orders.map(o=>({...o,owner:actor()})),...source};
  assert.equal(b.scope,scope());
  assert.ok(!boot.identity.roles.includes('auditor'));
  const keys={preview:['ids'],create:['ids','digest',...Object.keys(defaults)],review:['id','rev','health','note'],
    export:['id','rev'],revert:['id','rev','reference','note']}[name]||['id','rev','note'];
  if(name!=='export')assert.ok(canManage);
  if(!['preview','export'].includes(name)){assert.equal(b.confirm,true);keys.push('confirm')}
  assert.deepEqual(Object.keys(b).sort(),['scope',...keys].sort());
  if(name==='preview'||name==='create'){
    assert.ok(b.ids.length&&b.ids.length<=50&&new Set(b.ids).size===b.ids.length);
    assert.ok(b.ids.every(id=>orders.some(o=>o.id===id)));
    const plan=planFor(b.ids);
    if(name==='preview')return plan;
    assert.ok(plan.eligible.length);assert.equal(b.digest,plan.digest);
    assert.ok(Number.isInteger(b.batch_size)&&b.batch_size>=1&&b.batch_size<=10);
    const settings=Object.fromEntries(Object.keys(defaults).map(k=>[k,b[k]]));
    runs.unshift(start(b.ids,settings));return runs[0];
  }
  const r=runs.find(r=>r.id===b.id);
  assert.equal(r.owner,actor());assert.equal(r.rev,b.rev);
  if(name==='export'){assert.ok(canExport);return {markdown:'# 合成脱敏报告\n'}}
  assert.ok(b.note.trim());
  if(name==='revert')assert.ok(b.reference.trim());
  return advance(r,name,b);
}

// Exercise the actual shell. Before the independent routing commit, supply its
// entry points in memory only. Once wired, use the shipped assets verbatim.
let app=read('app.js'),html=read('index.html'),shell=read('shell.js');
if(!app.includes('createChanges')){
  app="import {createChanges} from './changes.js';\n"+app
    .replace('const integrations=', 'const changes=createChanges({state,api,modal,closeModal,toast,route});\nconst integrations=')
    .replaceAll('integrations.destroy();','integrations.destroy();changes.destroy();')
    .replaceAll('|integrations|','|integrations|changes|')
    .replace("'integrations','recurrences'","'integrations','changes','recurrences'")
    .replace("if(page==='integrations')","if(page==='changes')return await changes.show(page,id,tab);\nif(page==='integrations')")
    .replace("if(name.startsWith('ix-'))","if(name.startsWith('chg-'))return action(button,()=>changes.click(button));\nif(name.startsWith('ix-'))")
    .replace("if(form.id.startsWith('ix-'))","if(form.id.startsWith('chg-'))return changes.submit(form,values);\nif(form.id.startsWith('ix-'))");
  html=html.replace('</head>','<link rel="stylesheet" href="/changes.css"></head>');
  shell=shell.replace("['integrations','集成中心']","['integrations','集成中心'],['changes','变更观察']");
  console.log('Using in-memory route fixture on the pre-integration branch');
}
function hold(name){
  const h={name};
  h.arrived=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('Request not received: '+name)),8000);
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
      const name=({'/api/bootstrap':'bootstrap','/api/changes':'board','/api/repairs':'repairs'})[p]||
        p.match(/^\/api\/changes\/(preview|create|review|pause|resume|cancel|revert|export)$/)?.[1];
      assert.ok(name,p);
      assert.equal(req.method(),['bootstrap','board','repairs'].includes(name)?'GET':'POST');
      const body=req.postDataJSON();
      calls.push({name,body});
      if(failure===name){failure=null;return route.fulfill({status:409,json:{error:'记录冲突，请核对。'}})}
      let json=structuredClone(respond(name,body));
      if(patch?.name===name){json=patch.apply(json);patch=null}
      if(delay?.name===name){const h=delay;delay=null;h.arrive();await h.pending}
      return route.fulfill({json});
    }
    assert.equal(req.method(),'GET');
    if(p==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"}});
    if(p==='/app.js'||p==='/shell.js')return route.fulfill({body:p==='/app.js'?app:shell,contentType:'text/javascript; charset=utf-8'});
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(e){errorLog.push(e.stack);await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const input=name=>el('[name='+name+']'),btn=name=>'[data-action=chg-'+name+']',tap=name=>click(btn(name));
  const submit=name=>click('#chg-'+name+' [type=submit]');
  const check=async name=>{await input('confirm').check();await submit(name)};
  const rows=async(s,n)=>assert.equal(await el(s).count(),n,s);
  const absent=s=>rows(s,0);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const go=async(part='',target='.chg-list')=>{
    const old=await page.$('#chg-board,.callout.error');
    if(!old)await page.goto(base+'/#changes'+part);
    else{
      await page.evaluate(s=>{location.hash='changes'+s},part);
      await page.waitForFunction(node=>!node.isConnected,old);
    }
    await see(target);
  };
  const reload=async target=>{await page.reload();await see(target)};
  const pick=()=>go('/new','#chg-preview'),detail=r=>go('/detail/'+r.id,'.chg-log');
  const choose=i=>el('[name=order_id][value="'+ids[i]+'"]').check();
  async function layout(queue=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#chg-board,.chg-head,.chg-columns,.chg-card,.chg-order,.chg-list,.chg-metrics,.chg-modal,.table-wrap,.chg-wave,.chg-item,.chg-check,.chg-summary,.chg-log';
          const bad=[...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          for(const bar of document.querySelectorAll('.chg-progress progress')){
            const rect=bar.getBoundingClientRect(),box=bar.parentElement.getBoundingClientRect();
            if(!rect.height||!rect.width||rect.top<box.top||rect.bottom>box.bottom||rect.left<box.left||rect.right>box.right)
              bad.push('progress');
          }
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,display:getComputedStyle(document.querySelector('.chg-head')).display,
            bottom:document.querySelector('.chg-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const msg=JSON.stringify({width,theme,stats});
        assert.equal(stats.display,'flex',msg);assert.deepEqual(stats.bad,[],msg);
        assert.ok(stats.overflow<=1&&(!queue||stats.bottom<height),msg);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  await go();await text('.chg-empty','暂无变更观察');await see('.chg-empty a[href="#vulns"]');
  await see('.chg-empty a[href="#integrations"]');await see('.chg-empty a[href="#repairs"]');
  await text('.chg-head','不执行变更');await text('.chg-head','合成演练');await text('[data-key=pass_rate] strong','—');
  await click('a[href="#changes/new"]');await see('.chg-empty:has-text("暂无整改工单")');await absent('#chg-preview');

  orders=sample;
  runs=Array.from({length:12},(_,i)=>start([ids[i]],{...defaults,name:'记录 '+(i+1)+(i?'':marker+'W'.repeat(80))}));
  advance(runs[0],'review',{health:'bad',note:'异常'});advance(runs[1],'pause',{note:'暂停'});
  board={metrics:{total:12,completed:0,held:2,reverted:0,reviewed:1,passed:0,pass_rate:0,mean_minutes:null,
    failures:[{label:'业务健康异常 '+marker,count:1}]}};
  await go();await rows('.chg-table tbody tr',10);await text('.chg-table tbody tr','待核对回退');
  await text('[data-key=pass_rate] strong','0%');await text('.chg-failures',marker);await absent('[data-fixture]');await layout(true);
  await tap('next');await rows('.chg-table tbody tr',2);await tap('prev');
  await input('status').selectOption('paused');await rows('.chg-table tbody tr',1);
  await input('q').fill('missing');await text('.chg-empty','没有匹配');await tap('reset');
  await input('q').fill('CVE-2099-1012');await submit('filter');await rows('.chg-table tbody tr',1);
  await tap('reset');await click('.chg-table a.chg-title');await see(btn('revert'));await text('.chg-check',marker);
  await absent(btn('review')+','+btn('cancel'));await layout();
  console.log('Overview, synthetic guidance, search, paging, metrics, safe rendering and desktop themes OK');

  runs=[];board={};blocked=new Set([ids[0]]);
  await pick();await submit('preview');await text('.chg-error','请选择');assert.equal(count('preview'),0);
  await layout();await el('#chg-query').fill('2099-1001');await rows('.chg-order',1);
  await choose(0);await submit('preview');await see('.chg-blocked');await absent('#chg-create');
  await text('.chg-blocked',marker);await absent('[data-fixture]');await see('a[href="#integrations/new/'+ids[0]+'"]');
  await tap('edit');await el('#chg-query').fill('');await tap('clear');
  for(let i=0;i<7;i++){await el('#chg-all').check();await tap('next')}
  await el('#chg-all').click();await text('#chg-count','49 / 50');await text('#toast','最多选择 50');
  await choose(49);await text('#chg-count','50 / 50');await tap('clear');await text('#chg-count','已选 0');
  await choose(0);await choose(1);await choose(2);await choose(3);await tap('next');await choose(7);
  await el('#chg-only').check();await rows('.chg-order',5);
  patch={name:'preview',apply:p=>({...p,eligible:[ids[9]]})};
  await submit('preview');await see('.chg-error:has-text("不一致")');await absent('#chg-create');
  await submit('preview');await see('#chg-create');
  const selection=[ids[0],ids[1],ids[2],ids[3],ids[7]];
  assert.deepEqual(last('preview'),{scope:demo,ids:selection});
  await rows('.chg-group',2);await rows('.chg-group:first-of-type .chg-item',1);
  await see('.chg-group:first-of-type a[href="#repairs/detail/'+ids[7]+'"]');await rows('.chg-blocked .chg-item',1);
  await input('confirm').check();await input('batch_size').fill('11');await text('#chg-groups','1 至 10');
  assert.ok(!await input('confirm').isChecked());await input('batch_size').fill('2');await rows('.chg-group',3);
  await layout();
  async function fillSettings(){
    for(const [k,v] of Object.entries(defaults))await input(k).fill(String(v));
  }
  await fillSettings();await submit('create');assert.equal(count('create'),0);
  failure='create';await check('create');await see('#chg-preview .chg-error:has-text("重新预检")');await absent('#chg-create');
  await submit('preview');await see('#chg-create');await fillSettings();
  const h=hold('create');
  await check('create');await h.arrived;
  assert.ok(await el('#chg-create [type=submit]').isDisabled());
  await el('#chg-create').evaluate(f=>f.requestSubmit());h.release();await see('.chg-log');assert.equal(count('create'),2);
  assert.deepEqual(last('create'),{scope:demo,ids:selection,digest:'d'.repeat(64),...defaults,confirm:true});
  const r=runs[0];
  assert.ok(page.url().endsWith('#changes/detail/'+r.id));
  await rows('.chg-wave',3);await rows('.chg-wave[open]',1);await text('#chg-latest','试点');
  await text('.chg-facts',marker);await text('.chg-log',marker);await absent('[data-fixture]');await layout();
  console.log('50-order limit, cross-page selection, blocked plans, exact pilot ordering, stale preflight and duplicate submit OK');

  async function record(name,extra={}){
    const rev=r.rev,note='合成核对记录 '+marker;
    await tap(name);await see('#chg-'+name);
    if(name==='review')assert.equal(await input('health').inputValue(),'unknown');
    for(const [k,v] of Object.entries(extra)){
      if(k==='health')await input(k).selectOption(v);
      else await input(k).fill(v);
    }
    await input('note').fill(note);await check(name);
    await el('.chg-modal').waitFor({state:'detached'});
    assert.deepEqual(last(name),{id:r.id,rev,scope:demo,confirm:true,note,...extra});
    await absent('[data-fixture]');
  }
  await tap('pause');await tap('dismiss');await absent('dialog[open]');assert.equal(count('pause'),0);
  await tap('review');await input('note').fill('合成备注');await input('confirm').check();await input('health').selectOption('ok');
  assert.ok(!await input('confirm').isChecked());await layout();
  await page.keyboard.press('Escape');await el('.chg-modal').waitFor({state:'detached'});assert.equal(count('review'),0);
  // An old binding cannot qualify even if a person reports healthy business.
  receipts.set(ids[7],{state:'pass',observed:r.created-1});
  await record('review',{health:'ok'});await text('.chg-check','等待新观测');await see(btn('resume'));
  await text('.chg-summary','已暂停');await absent(btn('review'));await text('.chg-progress','0 / 3');
  const observe=(id,state='pass')=>receipts.set(id,{state,observed:++now});
  observe(ids[7]);await record('resume');await record('review',{health:'unknown'});
  await see(btn('resume'));await text('.chg-check','尚未确认');await text('.chg-progress','0 / 3');await see('.chg-previous');
  await record('resume');await record('review',{health:'ok'});await text('#chg-latest','第 2 批');await text('.chg-progress','1 / 3');
  await click('#chg-latest summary');await tap('latest');await see('#chg-latest[open] .chg-item');
  await record('pause');await absent(btn('review'));await record('resume');
  observe(ids[2]);observe(ids[3],'stop');await record('review',{health:'ok'});
  await see(btn('revert'));await text('.chg-summary','待核对回退');await text('#chg-latest','回执失败');
  await absent([btn('resume'),btn('review'),btn('pause'),btn('cancel')].join(','));
  await tap('revert');await input('note').fill('未核对');await check('revert');assert.equal(count('revert'),0);
  await input('reference').fill('   ');await check('revert');await text('.chg-error','编号');assert.equal(count('revert'),0);
  await tap('dismiss');await record('revert',{reference:'BACK-205'});
  await text('.chg-summary','回退已核对');await text('.chg-log','BACK-205');await absent('#chg-controls button');await layout();
  const download=page.waitForEvent('download');await tap('export');
  const file=await download;
  assert.equal(file.suggestedFilename(),'TraceLens-change-'+r.id.slice(0,8)+'.md');
  assert.equal(fs.readFileSync(await file.path(),'utf8'),'# 合成脱敏报告\n');
  assert.deepEqual(last('export'),{scope:demo,id:r.id,rev:r.rev});
  console.log('Expired receipt, unknown business status, single-wave progression, pause/resume, stop, manual rollback and export OK');

  const single=start([ids[4]]);
  runs=[single];await detail(single);observe(ids[4]);
  await tap('review');await input('health').selectOption('ok');await input('note').fill('业务验收通过');
  await check('review');await see('.chg-summary:has-text("观察完成")');await absent('#chg-controls button');
  await text('.chg-hint','不能替代复测');await see('.chg-hint a[href="#repairs"]');
  const pending=start([ids[2]]);
  runs=[pending];await detail(pending);
  failure='pause';await tap('pause');await input('note').fill('稍后再核对');await check('pause');
  await see('#toast:has-text("记录冲突")');await see(btn('pause'));await absent('dialog[open]');
  patch={name:'pause',apply:x=>({...x,id:key(999)})};
  await tap('pause');await input('note').fill('暂停');await check('pause');
  await see('.chg-error:has-text("刷新")');await text('.chg-summary','观察中');
  await tap('dismiss');await tap('refresh');await see(btn('resume'));
  await tap('cancel');await input('note').fill('取消本次观察');await check('cancel');
  await see('.chg-summary:has-text("已取消")');await absent('#chg-controls button');
  console.log('Completion, cancellation, revision conflicts and mismatched mutation results OK');

  const late=start([ids[4]]);
  runs=[late];await detail(late);
  const waitWrite=hold('pause');
  await tap('pause');await input('note').fill('不应留在下一页');await check('pause');await waitWrite.arrived;
  await go();const posted=page.waitForResponse(res=>res.url().endsWith('/api/changes/pause'));waitWrite.release();await posted;
  await see('.chg-list');await absent('.chg-log,.chg-modal');
  const waitRead=hold('repairs');
  await click('a[href="#changes/new"]');await waitRead.arrived;
  await page.evaluate(()=>{location.hash='changes'});await see('.chg-list');
  const received=page.waitForResponse(res=>res.url().endsWith('/api/repairs'));waitRead.release();await received;
  await see('.chg-list');await absent('#chg-preview');
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),/BACK-205|合成核对记录|data-fixture|不应留在下一页|CVE-2099/);

  // Team and non-demo modes use the same local mock and reserved .invalid source.
  boot.account=boot.identity.actor='owner';boot.identity.lead=true;boot.identity.roles=['lead'];
  boot.permissions=['investigate','automate','export'];boot.config={...boot.config,mode:'live',tdp_url:other+'/',offline:false};
  runs=[start()];await page.goto(base+'/?team=1#changes/detail/'+runs[0].id);await see(btn('review'));await see(btn('export'));
  await absent('.chg-head .badge.blue');
  canManage=false;await reload('.chg-log');await text('.chg-head','只读');await absent('#chg-controls button');await see(btn('export'));
  canExport=false;await reload('.chg-log');await absent(btn('export'));
  const reads=count('repairs');await go('/new','.chg-empty');await absent('#chg-preview');
  canManage=true;canExport=true;
  boot.identity.roles=['auditor'];await reload('.chg-empty');await detail(runs[0]);await absent('#chg-controls button,'+btn('export'));
  boot.identity.roles=['operator'];boot.identity.lead=false;await go('/new','.chg-empty');await absent('#chg-preview');
  boot.identity.lead=true;boot.identity.roles=['lead'];
  for(const permissions of [['investigate'],['automate']]){
    boot.permissions=permissions;await reload('.chg-empty');await absent('#chg-preview');
  }
  assert.equal(count('repairs'),reads);
  boot.permissions=['investigate','automate'];await reload('#chg-preview');await choose(1);await submit('preview');
  await see('#chg-create');assert.equal(last('preview').scope,other);
  await detail(runs[0]);await absent(btn('export'));await see(btn('review'));
  await pick();source={scope:demo};await reload('.callout.error');await absent('#chg-preview');
  source={items:[{...sample[0],owner:'someone'}]};await reload('.callout.error');await absent('#chg-preview');source={};
  for(const mismatch of [{actor:'another'},{team:false},{demo:true},{scope:demo},{runs:[{...runs[0],owner:'another'}]},
      {runs:[{...runs[0],rev:0}]},{runs:[{...runs[0],id:'invalid'}]}]){
    board=mismatch;await reload('.callout.error');await absent('#chg-board');
  }
  for(const bad of [{observed:now},{observed:now+1,simulated:true}]){
    const invalid=structuredClone(runs[0]),wave=invalid.waves[0];
    wave.results.push({...bad,order_id:wave.orders[0],state:'pass',refs:['jira']});
    board={runs:[invalid]};await reload('.callout.error');await absent('#chg-board');
  }
  board={};await go('/detail/invalid','.callout.error');await go('/new/'+ids[1],'.callout.error');
  await go('/detail/'+key(999),'.callout.error');await go();await see('a[href="#changes/new"]');
  console.log('Late responses, Team and export permissions, workspace isolation, invalid routes and no persisted form data OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const context=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block',offline:true});
    await context.route('**/*',fixture);
    page=await context.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',e=>errorLog.push(e.stack));
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errorLog.push(m.text())});
    page.on('dialog',d=>{errorLog.push('Unexpected dialog');d.dismiss()});
    await verify(page);assert.deepEqual(errorLog,[]);
  }catch(error){
    console.error(error,errorLog,await page?.locator('body').innerText().then(t=>t.slice(-1100)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
