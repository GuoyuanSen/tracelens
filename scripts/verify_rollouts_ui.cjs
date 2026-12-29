// NODE_PATH=<existing Playwright modules> node scripts/verify_rollouts_ui.cjs
// Synthetic responses only. Chrome never reaches a listener, a target or a model.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=file=>fs.readFileSync(path.join(root,file),'utf8');
const base='http://127.0.0.1:31314';
const scope='demo://tracelens/training-v1',now=1793600000,day=86400;
const key=n=>n.toString(16).padStart(32,'0');
const marker='<em data-fixture="inert">合成文本</em>';
const boot={identity:{actor:'local',roles:[]},organization:'合成团队',token:'fixture',permissions:[],version:'fixture',
  config:{mode:'demo',offline:true,tdp_url:'',ready:true,instance:'合成来源',ai_ready:false}};
const actor=()=>boot.identity.actor;
const template={name:'双项核对',batch_size:2,precheck:'确认依据 '+marker,rollback:'复核回退条件',acceptance:'核对模拟结果'};
const sample=Array.from({length:60},(_,i)=>({
  id:key(i+1),asset_id:'合成资产-'+(i+1),ip:'192.0.2.'+(i+1),cve:'CVE-2099-'+(3001+i),risk:{priority:i===0?'P1':'P2'},
  component:'示例组件 '+(i===0?marker+'X'.repeat(150):i+1),version:'1.2',fixed_version:'1.3',confirmed:i!==2,
  title:'合成报告记录',source:'示例报告 '+marker
}));
const ids=sample.slice(0,6).map(r=>r.id);
const errors=[],calls=[];
const count=name=>calls.filter(c=>c.name===name).length;
const last=name=>calls.filter(c=>c.name===name).at(-1)?.b;
const fields=(b,keys)=>assert.deepEqual(Object.keys(b).sort(),['scope',...keys].sort());
let items=[],templates=[],runs=[],reviewers=['local'],canManage=true,canExport=true,reportScope=scope;
let preview,request,conflict,delay;
function plan(vids,t=template){
  const rows=sample.filter(i=>vids.includes(i.id)).map(i=>({
    vid:i.id,rev:2,basis:'fixture',priority:i.risk.priority,asset_id:i.asset_id,ip:i.ip,cve:i.cve,component:i.component,
    version:i.version,target:i.confirmed?i.fixed_version:'',eligible:i.confirmed,blockers:i.confirmed?[]:['原报告尚未确认 '+marker],
    dependencies:['核实依赖'],window_hint:'低峰期演练',warnings:['只模拟 '+marker],plan:{goal:'复核目标',action:'核对版本',
      mitigation:'复核缓解措施',impact:'核对业务影响',preparation:'核对窗口',rollback:'准备回退',verification:'复核验收要求',
      references:['模拟依据 '+marker]}
  }));
  const eligible=rows.filter(i=>i.eligible);
  return {items:rows,eligible:eligible.map(i=>i.vid),priority:eligible[0]?.priority||'pending',template:t,digest:'d'.repeat(64)};
}
function fixtureRun(i,state='ready',p=plan(ids)){
  const groups=[p.eligible.slice(0,1)];
  for(let j=1;j<p.eligible.length;j+=p.template.batch_size)groups.push(p.eligible.slice(j,j+p.template.batch_size));
  return {id:key(100+i),rev:2,owner:actor(),name:'模拟演练 '+i,starts:now-60,ends:now+3600,created:now-180+i,priority:p.priority,
    job:key(500+i),plan:p,reviewers:[...reviewers],state,history:[{at:now-180+i,actor:actor(),action:'create',note:'仅模拟 '+marker}],
    waves:groups.map((vids,index)=>({number:index+1,vids,state:'waiting',scenario:'',started:0,finished:0,checks:[]}))};
}
function api(name,b){
  if(name==='bootstrap')return boot;
  if(name==='vulns')return {scope:reportScope,items};
  if(name==='list')return {scope,actor:actor(),demo:true,team:!!boot.account,now,can_manage:canManage,can_export:canExport,
    reviewers,templates,runs,metrics:{total:runs.length,completed:0,attempted:runs.length?4:0,passed:runs.length?2:0,
      failed:runs.length?1:0,unresolved:runs.length?1:0,pass_rate:runs.length?50:null,mean_minutes:null,
      failures:runs.length?[{label:'模拟失败 '+marker,count:1}]:[]}};
  assert.equal(b.scope,scope);
  assert.ok(name==='export'?canExport:canManage);
  if(name==='save_template'){
    fields(b,['template']);assert.deepEqual(b.template,template);
    const saved={id:key(911),...b.template};templates.push(saved);return saved;
  }
  if(name==='remove_template'){
    assert.deepEqual(b,{scope,id:key(911)});templates=[];return {ok:true};
  }
  if(name==='preview'){
    fields(b,['vids','template']);
    assert.ok(b.vids.length>=1&&b.vids.length<=50);assert.equal(new Set(b.vids).size,b.vids.length);
    assert.ok(b.vids.every(id=>sample.some(i=>i.id===id)));
    assert.deepEqual(Object.keys(b.template).sort(),Object.keys(template).sort());
    assert.ok(Number.isInteger(b.template.batch_size));
    request=b;preview=plan(b.vids,b.template);return preview;
  }
  if(name==='create'){
    fields(b,['vids','template','digest','name','starts','ends','reviewers','confirm']);
    assert.deepEqual(b.vids,request.vids);assert.deepEqual(b.template,request.template);
    assert.equal(b.digest,preview.digest);assert.equal(b.confirm,true);assert.ok(b.name);
    assert.ok(Number.isSafeInteger(b.starts)&&Number.isSafeInteger(b.ends)&&b.ends>Math.max(now,b.starts)&&b.ends<=now+30*day);
    assert.deepEqual(b.reviewers,boot.account?(preview.priority==='P1'?['甲','乙']:['甲']):['local']);
    const r={...fixtureRun(100+runs.length,'pending',preview),rev:1,starts:b.starts,ends:b.ends,name:b.name,reviewers:b.reviewers};
    runs.unshift(r);return r;
  }
  const r=runs.find(row=>row.id===b.id);
  assert.ok(r);assert.equal(b.rev,r.rev);
  if(name==='export'){
    fields(b,['id','rev']);return {markdown:'# 仅模拟 · 脱敏报告\n人工复核'};
  }
  const wave=r.waves.find(w=>w.state!=='passed');
  const reconcile=name==='reconcile',step=name==='step';
  fields(b,['id','rev',...(step?[]:['note']),...(step||reconcile?['scenario']:[])]);
  if(!step)assert.ok(b.note.trim());
  if(step||reconcile){
    assert.ok(r.starts<=now&&r.ends>now);
    assert.ok(reconcile?r.state==='paused'&&['missing','unknown'].includes(wave.state):
      ['ready','running'].includes(r.state)&&wave.state==='waiting');
    const s=b.scenario;
    if(reconcile)assert.ok(['pass','affected','health_failed'].includes(s));
    wave.started=now;wave.scenario=s;
    wave.state={pass:'passed',health_failed:'failed',affected:'failed',timeout:'unknown',missing:'missing'}[s];
    assert.ok(wave.state);
    r.state=wave.state==='passed'?(wave===r.waves.at(-1)?'completed':'running'):wave.state==='failed'?'failed':'paused';
    for(const vid of wave.vids)wave.checks.push({vid,scenario:s,state:s==='pass'?'passed':s,at:now,summary:'预设模拟 '+marker,
      checks:[{label:'版本',ok:true,detail:'版本比对'},{label:'健康检查',ok:s!=='health_failed',detail:'模拟运行 '+marker},
        {label:'复测',ok:r.state==='paused'?null:s==='pass',detail:'模拟核对'}],rollback:'核对回退预案'});
  }else if(name==='cancel')r.state='cancelled';
  else if(name==='pause')r.state='paused';
  else if(name==='resume')r.state=r.waves[0].started?'running':'ready';
  else throw Error('Unexpected action '+name);
  r.rev++;r.history.push({action:name,at:now,actor:actor(),note:b.note||'模拟一批'});
  return r;
}

// In the isolated UI worktree only, supply the missing shell bindings in memory.
// When integrated, exercise the actual HTML, router and event dispatch unchanged.
let app=read('app.js'),html=read('index.html');
if(!app.includes('createRollouts')){
  html=html.replace('</head>','<link rel="stylesheet" href="/rollouts.css"></head>');
  app="import {createRollouts} from './rollouts.js';\n"+app
    .replace('const repairs=',"const rollouts=createRollouts({state,api,modal,closeModal,toast,route});\nconst repairs=")
    .replaceAll('repairs.destroy();','repairs.destroy();rollouts.destroy();')
    .replace("if(page==='repairs')","if(page==='rollouts')return await rollouts.show(page,id,tab);\n    if(page==='repairs')")
    .replace("if(name.startsWith('rp-'))","if(name.startsWith('ro-'))return action(button,()=>rollouts.click(button));\n  if(name.startsWith('rp-'))")
    .replace("if(form.id.startsWith('rp-'))","if(form.id.startsWith('ro-'))return rollouts.submit(form,values);\n    if(form.id.startsWith('rp-'))");
}
async function fixture(route){
  try{
    const req=route.request(),url=new URL(req.url()),p=url.pathname;
    assert.equal(url.origin,base);
    if(p.startsWith('/api/')){
      const name=({'/api/bootstrap':'bootstrap','/api/rollouts':'list','/api/vulns':'vulns'})[p]||
        p.match(/^\/api\/rollouts\/(preview|create|save_template|remove_template|step|reconcile|pause|resume|cancel|export)$/)?.[1];
      assert.ok(name,p);assert.equal(req.method(),['bootstrap','list','vulns'].includes(name)?'GET':'POST');
      const b=req.postDataJSON();
      calls.push({name,b});
      if(conflict===name){
        conflict='';return route.fulfill({status:409,json:{error:'合成记录已变更，请刷新。'}});
      }
      const json=api(name,b);
      if(delay?.name===name){
        const hold=delay;delay=null;hold.arrive();await hold.pending;
      }
      return route.fulfill({json});
    }
    if(p==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"}});
    if(p==='/app.js')return route.fulfill({body:app,contentType:'text/javascript; charset=utf-8'});
    assert.match(p,/^\/[\w.-]+\.(js|css|svg|png)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(e){errors.push(e.stack);await route.abort()}
}
function defer(name){
  const hold={name};
  hold.arrived=new Promise(r=>hold.arrive=r);
  hold.pending=new Promise(r=>hold.release=r);
  return delay=hold;
}


async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const btn=name=>`[data-action=ro-${name}]`,tap=name=>click(btn(name));
  const submit=name=>click(`#ro-${name} [type=submit]`);
  const input=(name,k)=>el(`#ro-${name} [name=${k}]`);
  const absent=async s=>assert.equal(await el(s).count(),0,s);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const rows=async(s,n)=>assert.equal(await el(s).count(),n,s);
  const go=async(part='',target='.ro-list')=>{
    const old=await page.$('#ro-board,.callout.error');
    if(!old)await page.goto(base+'/#rollouts'+part);
    else{
      await page.evaluate(part=>{location.hash='rollouts'+part},part);
      await page.waitForFunction(el=>!el.isConnected,old);
    }
    await see(target);
  };
  const reload=async target=>{await page.reload();await see(target)};
  const detail=(r,target='#ro-controls')=>go('/detail/'+r.id,target);
  const local=t=>new Date((t+8*3600)*1000).toISOString().slice(0,16);
  const delayAction=async(name,change)=>{
    const pending=defer(name);
    await submit(name);await pending.arrived;
    await change();
    const response=page.waitForResponse(r=>r.url().endsWith('/api/rollouts/'+name));
    pending.release();await response;
  };
  async function layout(queue=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#ro-board,.ro-head,.ro-columns,.ro-card,.ro-stack,.ro-people,.ro-pair,.ro-list,.ro-metric,.ro-wave,.ro-facts,.ro-target,.table-wrap';
          const bad=[...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          for(const bar of document.querySelectorAll('.ro-table progress')){
            const rect=bar.getBoundingClientRect(),cell=bar.closest('td').getBoundingClientRect();
            if(!rect.width||rect.top<cell.top||rect.bottom>cell.bottom||rect.left<cell.left||rect.right>cell.right)bad.push('progress');
          }
          return {overflow:document.documentElement.scrollWidth-innerWidth,bad,display:getComputedStyle(document.querySelector('.ro-head')).display,
            bottom:document.querySelector('.ro-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const msg=JSON.stringify({width,theme,stats});
        assert.equal(stats.display,'flex',msg);assert.deepEqual(stats.bad,[],msg);assert.ok(stats.overflow<=1,msg);
        if(queue)assert.ok(stats.bottom<height,msg);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  await go();await text('.ro-empty','暂无模拟计划');await text('[data-key=pass_rate] strong','—');
  await see('.ro-empty a[href="#vulns"]');await see('#ro-board a[href="#vulns/plans"]');
  await click('#ro-board a[href="#rollouts/new"]');await see('.ro-empty:has-text("暂无可选报告") a[href="#vulns"]');await text('.ro-empty','暂无可选报告');
  await absent('#ro-preview');
  items=sample;
  runs=Array.from({length:13},(_,i)=>fixtureRun(i,i%2?'pending':'ready'));
  runs[12].name='长名称 '+marker+'W'.repeat(40);
  await go();await rows('.ro-table tbody tr',10);await layout(true);
  await text('.ro-head','仅模拟');await text('[data-key=pass_rate] strong','50.0%');await text('.ro-failures',marker);
  await absent('#ro-board [data-fixture]');await tap('next');await rows('.ro-table tbody tr',3);await tap('prev');
  await input('filter','status').selectOption('pending');await rows('.ro-table tbody tr',6);
  await input('filter','q').fill('演练 9');await submit('filter');await rows('.ro-table tbody tr',1);
  await tap('reset');await rows('.ro-table tbody tr',10);
  console.log('Empty states, metrics, search, pagination, long labels and both desktop themes OK');

  await go('/new/'+ids[2],'#ro-preview');
  await text('#ro-count','已选 1');await submit('preview');await see('.ro-blocked');await absent('#ro-create');
  await text('.ro-blocked','原报告尚未确认');await absent('#ro-board [data-fixture]');
  await tap('clear');await submit('preview');await text('.ro-error','请选择');
  await el('#ro-query').fill('CVE-2099-3001');await rows('.ro-record',1);
  await click('[name=vid]');await text('#ro-count','已选 1');
  await el('#ro-query').fill('');
  await delayAction('preview',()=>click('.ro-record:nth-child(2) input'));
  await see('.ro-error:not(:empty)');await text('.ro-error','重新预检');await absent('#ro-create');
  await delayAction('preview',()=>click('#ro-board a[href="#rollouts"]'));
  await see('.ro-list');await absent('#ro-result');
  await go('/new','#ro-preview');
  for(let i=0;i<8;i++){await click('#ro-all');await tap('next')}
  await click('[name=vid]');await click('.ro-record:nth-child(2) input');await click('.ro-record:nth-child(3) input');
  await text('#ro-count','已选 50');await text('#toast','最多选择 50');
  await submit('preview');await see('#ro-create');assert.equal(last('preview').vids.length,50);
  await tap('clear');await absent('#ro-create');await text('#ro-result','重新预检');
  console.log('Blocked reports, 50-item limit, edited drafts and late responses OK');

  await go('/new/'+ids.join(','),'#ro-preview');
  await text('#ro-count','已选 6');await layout();
  for(const [k,v] of Object.entries(template))await input('preview',k).fill(String(v));
  await tap('save');await see(btn('remove'));
  assert.equal(await el('#ro-template').inputValue(),key(911));
  await el('#ro-template').selectOption('');await el('#ro-template').selectOption(key(911));
  assert.equal(await input('preview','precheck').inputValue(),template.precheck);
  await tap('remove');await tap('dismiss');assert.equal(count('remove_template'),0);
  await tap('remove');await submit('remove_template');await el('#ro-template option[value="'+key(911)+'"]').waitFor({state:'detached'});
  assert.equal(count('remove_template'),1);
  for(const [k,v] of Object.entries(template))await input('preview',k).fill(String(v));
  await submit('preview');await see('#ro-create');await rows('.ro-group',3);
  assert.deepEqual(await el('.ro-group').evaluateAll(groups=>groups.map(g=>g.querySelectorAll('.ro-item').length)),[1,2,2]);
  await text('.ro-blocked','原报告尚未确认');await text('#ro-create','本人审批');
  await click('.ro-item summary');await text('.ro-guidance','核实依赖');await text('.ro-guidance','复核验收要求');
  await absent('#ro-board [data-fixture]');await layout();
  await input('preview','batch_size').fill('4');await absent('#ro-create');await text('#ro-result','重新预检');
  await input('preview','batch_size').fill('2');await submit('preview');await see('#ro-create');
  const prepare=async name=>{
    await input('create','name').fill(name);
    await input('create','starts').fill(local(now-60));await input('create','ends').fill(local(now+3600));
    await input('create','confirm').check();
  };
  await prepare('合成计划 '+marker);await submit('create');await text('#ro-create .ro-error','审批人');
  await input('create','reviewers').check();await input('create','ends').fill(local(now+31*day));
  await submit('create');await text('#ro-create .ro-error','30 天');assert.equal(count('create'),0);
  await input('create','ends').fill(local(now+3600));
  conflict='create';await submit('create');await see('#ro-preview .ro-error:not(:empty)');await absent('#ro-create');
  await submit('preview');await see('#ro-create');await prepare('合成计划 '+marker);
  await input('create','reviewers').check();await submit('create');await see('#ro-controls');
  const r=runs[0];assert.equal(r.state,'pending');assert.equal(last('create').starts,Date.parse(local(now-60)+'+08:00')/1000);
  await see(`#ro-controls a[href="#desk/task/${r.job}"]`);await absent('#ro-step');await absent(btn('pause'));
  await text('#ro-controls','审批任务');await absent('#ro-board [data-fixture]');
  console.log('Template save, apply and removal, pilot preview, digest conflict, local review and approval link OK');

  const op=async name=>{
    await tap(name);await input(name,'note').fill('  ');await submit(name);
    await text('.ro-modal .ro-error','操作说明');
    await input(name,'note').fill('合成说明 '+marker);await submit(name);
    await el('.ro-modal').waitFor({state:'detached'});
  };
  const simulate=async (s,reconcile=false)=>{
    const name=reconcile?'reconcile':'step';
    await input(name,'scenario').selectOption(s);
    if(reconcile)await input(name,'note').fill('模拟补证记录 '+marker);
    const old=await el('#ro-'+name).elementHandle();
    await submit(name);await old.waitForElementState('hidden');
  };
  r.state='ready';r.rev++;
  await tap('refresh');await see('#ro-step');await layout();
  assert.equal(count('step'),0);await rows('#ro-step option',5);
  await op('pause');await absent('#ro-step');await absent('#ro-reconcile');await see(btn('resume'));
  await op('resume');await see('#ro-step');
  conflict='step';await submit('step');await see('#ro-step .ro-error:not(:empty)');await text('#ro-step .ro-error','刷新');
  await tap('refresh');await see('#ro-step');
  const prior=count('step');
  await delayAction('step',async()=>{
    assert.ok(await el('#ro-step [type=submit]').isDisabled());
    await el('#ro-step').evaluate(form=>form.requestSubmit());
    assert.equal(count('step'),prior+1);
  });
  await see(btn('latest'));await click('#ro-latest>summary');await tap('latest');await see('#ro-latest[open]');
  await text('#ro-step','第 2 批');assert.deepEqual(r.waves.map(w=>w.state),['passed','waiting','waiting']);
  await simulate('timeout');await see('#ro-reconcile');await absent(btn('resume'));await absent('#ro-step');
  await rows('#ro-reconcile option',3);await text('#ro-controls','不重复派发');
  await input('reconcile','note').fill(' ');await submit('reconcile');await text('#ro-reconcile .ro-error','操作说明');
  await simulate('pass',true);await text('#ro-step','第 3 批');assert.equal(r.waves[1].checks.length,4);
  await rows('.ro-wave:nth-child(2) .ro-outcome',4);
  await click('.ro-wave:nth-child(2) .ro-outcome summary');await text('.ro-wave:nth-child(2)','待核实');
  await text('.ro-wave:nth-child(2)','模拟补证');await text('.ro-log','模拟补证记录');
  await absent('#ro-board [data-fixture]');await layout();
  await simulate('missing');await see('#ro-reconcile');await absent(btn('resume'));
  await simulate('pass',true);await text('#ro-controls','模拟已完成');
  await absent('#ro-step,#ro-reconcile,'+btn('cancel'));assert.equal(r.state,'completed');
  const file=page.waitForEvent('download');await tap('export');
  const download=await file;
  assert.equal(download.suggestedFilename(),`TraceLens-rollout-${r.id.slice(0,8)}.md`);
  assert.equal(fs.readFileSync(await download.path(),'utf8'),'# 仅模拟 · 脱敏报告\n人工复核');
  const [health,affected,cancel,early,expired,stale]=[501,502,503,504,505,506].map(i=>fixtureRun(i));
  expired.ends=now-2;stale.state='invalidated';runs.push(health,affected,cancel,early,expired,stale);
  await detail(health);await simulate('health_failed');await text('#ro-controls','停批');await absent('#ro-step');
  await detail(affected);await simulate('affected');await text('#ro-controls','停批');await absent('#ro-step');
  await detail(cancel);await op('cancel');await text('#ro-controls','已撤销');await absent(btn('resume'));
  early.starts=now+1;early.ends=now+3;
  const attempts=count('step');
  await detail(early);await text('#ro-controls','尚未开始');await absent('#ro-step');
  await see('#ro-step');await el('#ro-step').waitFor({state:'detached'});await text('#ro-controls','窗口已结束');
  assert.equal(count('step'),attempts);
  await detail(expired);await text('#ro-controls','窗口已结束');await absent('#ro-step,'+btn('cancel'));
  await detail(stale);await text('#ro-controls','已失效');await absent('#ro-step,'+btn('cancel'));
  console.log('One wave per action, all five scenarios, pause, resume, reconcile, cancel, expiry, history and redacted download OK');

  boot.account=boot.identity.actor='负责人';boot.identity.roles=['operator'];boot.permissions=['investigate','automate','export'];
  reviewers=[actor(),'甲','乙','乙'];runs=[];templates=[];
  await page.goto(base+'/?team=1#rollouts/new/'+ids[0]);await see('#ro-preview');await submit('preview');await see('#ro-create');
  await rows('#ro-create [name=reviewers]',2);await absent('#ro-create input[value="负责人"]');
  await prepare('模拟双人会签');await input('create','reviewers').first().check();
  const before=count('create');await submit('create');await text('#ro-create .ro-error','至少选择 2 名');assert.equal(count('create'),before);
  await input('create','reviewers').nth(1).check();await submit('create');await see('#ro-controls');
  await text('#ro-controls','全员通过');
  await go('/new/'+ids[1],'#ro-preview');await submit('preview');await see('#ro-create');
  await prepare('一般优先级模拟');await input('create','reviewers').first().check();await submit('create');await see('#ro-controls');
  const teamRun=runs[0];teamRun.state='ready';teamRun.rev++;
  canManage=false;await reload('#ro-controls');await text('.ro-head','只读');await absent('#ro-step,'+btn('cancel'));await see(btn('export'));
  const reads=count('vulns');await go('/new','.ro-notice');await absent('#ro-preview');assert.equal(count('vulns'),reads);
  await go();await absent('a[href="#rollouts/new"]');
  canManage=true;canExport=false;await detail(teamRun);await see('#ro-step');await absent(btn('export'));
  boot.identity.roles=['auditor'];canExport=true;await reload('#ro-controls');await absent('#ro-step,'+btn('export')+','+btn('cancel'));
  boot.identity.roles=['operator'];boot.permissions=['investigate'];await reload('#ro-controls');await absent('#ro-step,'+btn('export'));
  boot.permissions=['investigate','automate'];reportScope='other';await page.goto(base+'/?scope=1#rollouts/new');
  await see('.callout.error');await text('.callout.error','来源已切换');await absent('#ro-preview');
  reportScope=scope;
  await go('/new/'+ids[0]+','+ids[0],'.callout.error');await absent('#ro-preview');
  await go('/new/'+sample.slice(0,51).map(r=>r.id).join(','),'.callout.error');await absent('#ro-preview');
  await go('/detail/bad-id','.callout.error');await absent('#ro-controls');
  const storage=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  assert.doesNotMatch(storage,/合成说明|模拟双人会签|合成计划|CVE-2099|data-fixture/);
  assert.deepEqual(errors,[]);
  console.log('Team quorum, no self-review, separate export rights, auditor, malformed routes and scope isolation OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const ctx=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
    await ctx.route('**/*',fixture);page=await ctx.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',e=>errors.push(e.stack));
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errors.push(m.text())});
    page.on('dialog',d=>{errors.push('Unexpected dialog');d.dismiss()});
    await verify(page);
  }catch(e){
    console.error(e,errors,await page?.locator('body').innerText().then(t=>t.slice(-1200)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
