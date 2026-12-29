
// Run from the repository root with playwright-core on NODE_PATH and local Chrome.
// The real app shell and all API fixtures are served from memory. No HTTP listener.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const root=path.join(__dirname,'../tracelens/static');
const base='http://127.0.0.1:31311';
const read=name=>fs.readFileSync(path.join(root,name),'utf8');
const now=Math.floor(Date.now()/1000);
const marker='<img src=x onerror=alert(1)>';
const scope='synthetic-01';
const calls=[],errors=[];
const conf={mode:'live',ready:true,ai_ready:true,instance:'合成工作区',offline:false};
const boot={identity:{actor:'synthetic',roles:[]},config:conf,version:'fixture',token:'synthetic',permissions:[]};
const review={summary:'合成研判结论 '+marker,agents:[{role:'复核',conclusion:'核实来源',refs:['报告 01']}],
  plan:{goal:'合成目标',action:'人工核对',mitigation:'限制变更',impact:'合成影响',preparation:'等待窗口',
    rollback:'核对回退方案',verification:'验证结果',references:['合成依据']},warnings:['请人工复核']};
function row(i){
  const id=(i+1).toString(16).padStart(32,'0'),n=i%8;
  const cve='CVE-2099-'+(1000+i%28),severity=['critical','high','medium','low','unknown'][i%5];
  return {id,rev:1,cve,title:['合成网关访问控制异常','示例组件校验缺失','合成解析服务风险','工作站服务配置问题'][i%4],
    asset_name:n===0?'合成财务网关':'合成应用节点 '+n,asset_id:i>=28?'':'asset-'+n,node:'测试区',
    ip:i>=28?'192.0.2.90':'192.0.2.'+(n+1),exposure:n?'internal':'external',criticality:'high',
    owner:i%4?['运维一组','张三','李四'][i%3]:'',severity,cvss:i%5===0?9.1:null,
    component:'sample-service',version:'1.2.'+i,confirmed:i%2===0,source:'测试报告',favorite:false,
    status:['open','pending','reviewing','resolved','accepted','false_positive'][i%6],basis:'synthetic-basis-'+i,
    advisory:'javascript:alert(1)',fixed_version:i%4?'':'合成版本',mitigation:'评估临时措施',
    evidence:marker,first_seen:now-86400*(i%14),last_seen:now-i*100,
    risk:{priority:['P1','pending','P2','P3','P4'][i%5],confidence:'high',severity,reasons:['来自合成报告'],gaps:i%2?['核对资产']:[]},
    intel:{kev:i%5?i%3===1?null:false:true,epss:0,updated:now,links:[{label:marker,url:'javascript:alert(1)'}]},
    links:{asset:i>=28?null:{key:'key-'+n,stable:'asset-'+n},gaps:[],events:i===0?
      [{id:'event-0',title:'合成事件',priority:3,last:now,state:'working'}]:[]}};
}
const sample=Array.from({length:30},(_,i)=>row(i));
const board={scope,demo:false,items:structuredClone(sample),sync_enabled:true,profiles:[{id:'test',name:'测试配置 '+marker}],
  fields:{cve:'漏洞编号',asset_id:'资产标识',title:'标题'}};
const log=[{at:now,actor:'测试人员',action:'导入报告',note:'已核对来源'}];
const csv='编号,资产\nCVE-2099-1000,asset-0';
let preview,delay,modelRequest,conflict=false;
function api(action,b){
  if(action==='bootstrap')return boot;
  if(action==='mode'){
    assert.deepEqual(b,{mode:'demo'});
    board.demo=true;board.scope='synthetic-demo';board.items=[];conf.mode='demo';return conf;
  }
  if(action==='list')return board;
  assert.equal(b.scope,board.scope);
  if(board.demo)assert.ok(['demo','update','detail','batch','export'].includes(action));
  const found=board.items.find(r=>r.id===b.id);
  if(action==='detail')return {item:found,history:log,review};
  if(action==='update'){
    assert.equal(b.rev,found.rev);
    if(b.status)assert.ok(b.note);
    for(const k of ['owner','status','favorite'])if(k in b)found[k]=b[k];
    found.rev++;
    return found;
  }
  if(['batch','export'].includes(action)){
    assert.ok(b.ids.length>0&&b.ids.length<=50);
    for(const id of b.ids)assert.equal(b.revs[id],board.items.find(r=>r.id===id).rev);
    return action==='batch'?{items:b.ids.map(id=>({id,review}))}:{markdown:'# 合成脱敏报告\n'+marker};
  }
  if(action==='preview'){
    preview=b;
    const mapped=b.mapping.cve==='编号';
    return {total:1,created:1,updated:0,columns:['编号','资产',marker],items:mapped?[sample[0]]:[],
      mapping:b.mapping,errors:mapped?[]:['请映射漏洞编号'],digest:mapped?'digest-2':'digest-1'};
  }
  if(action==='import'){
    assert.deepEqual(b,{...preview,digest:'digest-2',confirm:true});
    assert.equal(b.content,csv);assert.equal(b.source,'合成报告');
    assert.deepEqual(b.mapping,{cve:'编号',asset_id:'资产'});
    board.items.push(row(30));
    return {created:1,updated:0,unchanged:0};
  }
  if(action==='demo'){
    assert.deepEqual(b,{scope:board.scope,confirm:true});
    board.items=structuredClone(sample);return {created:board.items.length};
  }
  if(action==='sync'){
    assert.ok(!conf.offline&&board.sync_enabled&&b.confirm);
    assert.equal(b.kind,'epss');assert.equal(b.cves.length,10);
    assert.ok(b.cves.every(c=>board.items.some(r=>r.cve===c)));
    return {};
  }
  if(action==='intel'){
    assert.deepEqual(b,{scope,confirm:true,kind:'nvd',content:'{"synthetic":true}'});return {};
  }
  if(action==='preview_model'){
    modelRequest=b;
    assert.deepEqual(b,{scope,id:found.id,rev:found.rev,basis:found.basis,role:'risk',profile:'test'});
    return {model:'测试模型',packet:{sample:marker},endpoint:'模型夹具',digest:'example-digest',ticket:'example-ticket'};
  }
  if(action==='ai'){
    assert.deepEqual(b,{...modelRequest,approval:{ticket:'example-ticket',digest:'example-digest',consent:true}});
    modelRequest=null;log.push({at:now+1,actor:"测试人员",action:"ai",note:"合成授权记录"});
    return {...review,summary:'合成模型补充'};
  }
  throw Error('Unexpected fixture action '+action);
}

// The standalone feature branch predates shell registration. Supply only the
// missing dispatch hooks in memory. Integrated builds use app.js as shipped.
function shell(){
  const js=read('app.js');
  if(js.includes('createVulns'))return js;
  return "import {createVulns} from './vulns.js';\n"+js
    .replace('const shell=createShell','const vl=createVulns({state,api,modal,closeModal,toast,route,setConfig});\nconst shell=createShell')
    .replace('workspace.destroy();','workspace.destroy();vl.destroy();')
    .replace("if(page==='incidents')return", "if(page==='vulns')return await vl.show(id,tab);\n    if(page==='incidents')return")
    .replace("if(name.startsWith('ic-'))","if(name.startsWith('vl-'))return action(button,()=>vl.click(button));\n  if(name.startsWith('ic-'))")
    .replace("if(form.id.startsWith('ic-'))","if(form.id.startsWith('vl-'))return vl.submit(form,values);\n    if(form.id.startsWith('ic-'))");
}
async function fixture(route){
  const req=route.request(),url=new URL(req.url()),p=url.pathname;
  try{
    assert.equal(url.origin,base);
    if(p.startsWith('/api/')){
      const action=p==='/api/vulns'?'list':p.split('/').at(-1);
      const body=req.postDataJSON();
      assert.equal(req.method(),['bootstrap','list'].includes(action)?'GET':'POST');
      calls.push({action,body});
      if(delay?.action===action){delay.arrive();await delay.hold;delay=null}
      if(action==='update'&&conflict){
        conflict=false;return route.fulfill({status:409,json:{error:'记录已更新，请刷新后再试。'}});
      }
      return route.fulfill({json:api(action,body)});
    }
    assert.match(p,/^\/(?:[\w.-]+\.(?:css|js|svg|png))?$/);
    if(p==='/'){
      let html=read('index.html');
      if(!html.includes('vulns.css'))html=html.replace('</head>','<link rel="stylesheet" href="/vulns.css"></head>');
      return route.fulfill({contentType:'text/html; charset=utf-8',body:html,headers:{
        'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"
      }});
    }
    if(p==='/app.js')return route.fulfill({contentType:'application/javascript',body:shell()});
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(e){errors.push(e.message);await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s).first(),see=s=>el(s).waitFor(),click=s=>el(s).click();
  const action=(key,id)=>`[data-action=vl-${key}]${id===undefined?'':`[data-key="${id}"]`}`;
  const tap=(key,id)=>click(action(key,id)),submit=id=>click(`#vl-${id} [type=submit]`);
  const go=async(hash='vulns')=>{await page.goto(base+'/#'+hash);await see('.vl-board h1')};
  const load=async()=>{await page.reload();await see('.vl-board h1')};
  const navigate=async hash=>{
    await page.evaluate(h=>{location.hash=h},hash);
    await page.waitForFunction(h=>document.querySelector('.vl-board h1')?.textContent===h,
      hash==='vulns/triage'?'AI 漏洞研判':hash==='vulns/plans'?'修复建议中心':'漏洞管理中心');
  };
  const count=action=>calls.filter(c=>c.action===action).length;
  const esc=()=>page.keyboard.press('Escape');
  const tab=k=>tap('tab',k);
  const rows=()=>page.locator('.vl-table tbody tr').count();
  const assertText=async (s,part)=>assert.ok((await el(s).innerText()).includes(part),s+' expected '+part);
  const absent=async s=>assert.equal(await page.locator(s).count(),0,s);
  const verifyLayout=async(width,height,theme)=>{
    await page.setViewportSize({width,height});
    await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
    const dimensions=await page.evaluate(()=>({
      overflow:document.documentElement.scrollWidth-innerWidth,
      bottom:document.querySelector('.vl-table tbody tr:nth-child(2)').getBoundingClientRect().bottom,
      horizontal:[...document.querySelectorAll('.vl-board,.vl-metrics,.vl-charts,.vl-chart,.table-wrap,#vl-filter,.vl-head')].map(e=>e.scrollWidth-e.clientWidth)
    }));
    assert.ok(dimensions.bottom<height,JSON.stringify(dimensions));
    assert.ok(dimensions.horizontal.every(x=>x<=1)&&dimensions.overflow<=1,JSON.stringify(dimensions));
  };
  await go();
  for(const [w,h] of [[1920,1080],[1440,900],[1280,720]])for(const t of ['light','dark'])await verifyLayout(w,h,t);
  assert.equal(await page.locator('.vl-metric').count(),6);
  for(const k of ['all','urgent','kev','pending','assets','resolved']){
    const val=Number(await el(action('metric',k)+' strong').textContent());
    await tap('metric',k);
    if(k==='assets'){
      await see('.vl-grouped');assert.equal(val,10);
      await tap('within');assert.ok(await rows()>=1);
    }else await assertText('.vl-tools',`共 ${val} 条`);
  }
  await tap('severity','critical');await assertText('.vl-tools','共 6 条');
  await tap('day');await assertText('.vl-tools','首次发现');
  await tap('asset');await assertText('.vl-tools','资产 ·');
  await tap('reset');
  await el('#vl-filter [name=status]').selectOption('open');
  await el('#vl-filter [name=owner]').selectOption('@');
  assert.equal(await rows(),3);
  await el('#vl-filter input').fill('CVE-2099-1000');await submit('filter');assert.equal(await rows(),1);
  await el('#vl-filter input').fill('no-such-title');await submit('filter');await see('.vl-results .vl-empty');
  await tap('reset');
  await tap('favorite');await see('.vl-star[aria-pressed=true]');
  await tap('favorites');assert.equal(await rows(),1);await tap('reset');
  await click('#vl-all');await tap('page',2);
  await click('[data-vl-row]');await assertText('#vl-actions','已选 11');
  await tap('batch');await see('.vl-modal details');
  assert.equal(calls.find(c=>c.action==='batch').body.ids.length,11);
  await click('.vl-modal summary');await tap('result');await see('#vl-tab-ai[aria-selected=true]');await esc();
  await tap('export');await see('#vl-markdown');await absent('#vl-markdown img');
  const download=page.waitForEvent('download');await tap('save');
  assert.equal((await download).suggestedFilename(),'TraceLens-vulns.md');
  await tap('reset');
  console.log('Themes, 1280/1440/1920, metrics, asset identity, filters, favorites, batch and download OK');
  const first=sample[0].id;
  await tap('detail',first);await see('#vl-update');
  assert.equal(await page.locator('.vl-tab').count(),6);
  await absent('#vl-panel img,#vl-panel a[href^="javascript:"]');
  await assertText('#vl-panel','0.00%');
  await page.keyboard.press('ArrowRight');await see('#vl-model');
  await page.keyboard.press('End');await assertText('#vl-panel','已核对来源');
  await tab('assets');await see('#vl-panel a[href="#chain//key-0/1"]');
  await tab('events');await see('#vl-panel a[href="#incidents/event-0"]');
  await tab('plan');await assertText('#vl-panel','核对回退方案');
  await tab('overview');
  await el('#vl-update [name=status]').selectOption('resolved');await submit('update');
  await assertText('.vl-error','请填写操作说明');
  await el('#vl-update [name=owner]').fill('合成责任人');
  await el('#vl-update [name=note]').fill('合成记录');
  conflict=true;await submit('update');await see('.vl-error:not(:empty)');await assertText('.vl-error','请刷新');
  await submit('update');
  await see('#vl-update [value="合成责任人"]');assert.equal(board.items[0].status,'resolved');
  await tab('ai');
  for(let i=0;i<2;i++){
    await el('#vl-model [name=role]').selectOption('risk');await el('#vl-model [name=profile]').selectOption('test');
    await submit('model');await see('#vl-ai');await absent('.vl-modal img');
    assert.equal(count('ai'),0);
    if(i===0){
      await esc();
      await page.waitForFunction(()=>document.activeElement.matches('#vl-model button[type=submit]'));
    }
  }
  await click('#vl-ai input');await submit('ai');await page.getByText('合成模型补充',{exact:true}).waitFor();
  assert.equal(count('ai'),1);await tab('history');
  await page.getByText('合成授权记录',{exact:true}).waitFor();await esc();
  console.log('Six detail tabs, revision conflict, mandatory notes, escaped evidence, single-use model consent OK');
  const pending=new Promise(arrive=>{delay={action:'preview',arrive};delay.hold=new Promise(r=>delay.release=r)});
  await tap('import');await el('#vl-preview textarea').fill(csv);await submit('preview');await pending;
  await esc();await tap('import');
  const previewReply=page.waitForResponse(r=>r.url().endsWith('/api/vulns/preview'));delay.release();await previewReply;
  await see('#vl-preview');await absent('#vl-import');
  await el('#vl-preview [name=source]').fill('合成报告');
  await el('#vl-preview [name=file]').setInputFiles({name:'synthetic.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
  await submit('preview');await see('#vl-remap');assert.ok(await el('#vl-import [type=submit]').isDisabled());
  await el('#vl-remap [name=col0]').selectOption('编号');await el('#vl-remap [name=col1]').selectOption('资产');
  await submit('remap');await see('.vl-modal table');
  await click('#vl-mapping summary');await el('#vl-remap [name=col1]').selectOption('');
  assert.ok(await el('#vl-import [type=submit]').isDisabled());
  await el('#vl-remap [name=col1]').selectOption('资产');await submit('remap');await see('#vl-import button[type=submit]:enabled');
  assert.equal(count('import'),0);await submit('import');await page.getByText('共 31 条',{exact:true}).waitFor();
  await tap('intel');await el('#vl-intel [name=kind]').selectOption('nvd');
  await el('#vl-intel textarea').fill('{"synthetic":true}');await click('#vl-intel [name=consent]');await submit('intel');
  await el('#dialog[open]').waitFor({state:'hidden'});await page.getByText('已导入离线情报',{exact:true}).waitFor();
  await tap('intel');await click('details:has(#vl-sync)>summary');
  await el('#vl-sync [name=kind]').selectOption('epss');
  for(let i=0;i<10;i++)await page.locator('#vl-sync [name=cve]').nth(i).check();
  assert.ok(await page.locator('#vl-sync [name=cve]').nth(10).isDisabled());
  assert.equal(count('sync'),0);await click('#vl-sync [name=consent]');await submit('sync');
  await page.getByText('已完成本次情报同步',{exact:true}).waitFor();
  assert.equal(count('sync'),1);
  const storage=await page.evaluate(()=>JSON.stringify([sessionStorage,localStorage]));
  assert.doesNotMatch(storage,/synthetic-basis|CVE-2099|example-ticket|合成报告|合成责任人|模型补充/);
  console.log('Import preview, re-mapping, digest, local intelligence and bounded per-call sync OK');
  const previous=board.items;
  board.items=Array.from({length:2000},(_,i)=>row(i));await load();
  await assertText('.vl-tools','共 2000 条');await el('#vl-size').selectOption('50');
  await click('#vl-all');await assertText('#vl-actions','已选 50');
  await tap('page',2);await click('[data-vl-row]');assert.ok(!await el('[data-vl-row]').isChecked());
  await assertText('#toast','最多选择 50');
  await tap('batch');await see('.vl-modal details');
  assert.equal(calls.filter(c=>c.action==='batch').at(-1).body.ids.length,50);await esc();
  board.items=previous;
  console.log('2,000-record board, 50-item ceiling and cancelled preview isolation OK');
  await navigate('vulns/triage');await tap('queue','verify');await tap('detail');await see('#vl-tab-ai[aria-selected=true]');await esc();
  await navigate('vulns/plans');await tap('queue','version');await tap('detail');await see('#vl-tab-plan[aria-selected=true]');await esc();
  await navigate('vulns/event/event-0');await see('.vl-context');assert.equal(await rows(),1);
  await navigate('vulns/asset/key-1');await page.getByText(/关联资产 · key-1/).waitFor();assert.equal(await rows(),4);
  await navigate('vulns/detail/'+first);await see('#vl-update');await esc();
  await page.waitForURL('**/#vulns');
  const arrived=new Promise(arrive=>{delay={action:'detail',arrive};delay.hold=new Promise(r=>delay.release=r)});
  await tap('detail');await arrived;await navigate('vulns/plans');
  const finished=page.waitForResponse(r=>r.url().endsWith('/api/vulns/detail'));delay.release();await finished;
  await absent('#vl-drawer[open]');
  await navigate('vulns');
  conf.offline=true;await load();await tap('intel');await absent('#vl-sync');await esc();
  await tap('detail');await tab('ai');await absent('#vl-model');await esc();
  conf.offline=false;board.sync_enabled=false;await load();await tap('intel');await absent('#vl-sync');await esc();
  const profiles=board.profiles;
  conf.ai_ready=false;board.profiles=[];await load();await tap('detail');await tab('ai');
  await absent('#vl-model');await see('#vl-panel a[href="#management/models"]');await esc();
  board.profiles=profiles;conf.ai_ready=true;
  boot.account='team-fixture';boot.identity.roles=['auditor'];boot.permissions=['export','investigate','model','configure'];
  await load();
  for(const key of ['import','batch','intel','export','favorite'])await absent(action(key));
  await tap('detail');await see('#vl-panel');await absent('#vl-update');await tab('ai');await absent('#vl-model');await esc();
  boot.identity.roles=['operator'];boot.permissions=['export','investigate'];await load();
  await see(action('import'));await absent(action('intel'));await tap('detail');await tab('ai');await absent('#vl-model');await esc();
  delete boot.account;boot.identity.roles=[];board.items=[];await load();await see('.vl-empty');await tap('demo');await submit('demo');
  await page.getByText('尚未载入演练案例',{exact:true}).waitFor();await tap('demo');await submit('demo');await see('.vl-table');
  await absent(action('import'));await absent(action('intel'));await tap('detail');await tab('ai');await absent('#vl-model');
  assert.equal(count('ai'),1);assert.equal(count('demo'),1);assert.deepEqual(errors,[]);
  console.log('Routes, late response, offline, read-only Team, operator, empty state and demo isolation OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    const ctx=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:'block'});
    await ctx.route('**/*',fixture);
    page=await ctx.newPage();page.setDefaultTimeout(5000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>{errors.push('Unexpected browser dialog');d.dismiss()});
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errors.push(m.text())});
    await verify(page);
  }catch(e){
    console.error(e,errors,await page?.locator('body').innerText().then(t=>t.slice(-1200)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
