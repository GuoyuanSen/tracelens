// NODE_PATH=<existing Playwright modules> node scripts/verify_assets_ui.cjs
// All requests, including scripts and styles, are intercepted. No server or user profile.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const read=file=>fs.readFileSync(path.join(root,file),'utf8');
const base='http://127.0.0.1:31317';
const scope='demo://tracelens/training-v1',now=1793600000,day=86400;
const boot={identity:{actor:'local',roles:[]},token:'fixture',organization:'演练团队',version:'fixture',permissions:[],
  config:{mode:'demo',instance:'演练来源',tdp_url:'',ready:true,offline:true,ai_ready:false}};
const key=i=>i.toString(16).padStart(32,'0');
const marker='<em data-fixture="unsafe">合成文本</em>';
const report='# 资产治理摘要（脱敏）\n只统计已有记录。\n';
const calls=[],errors=[];
const count=name=>calls.filter(row=>row.name===name).length;
const last=name=>calls.filter(row=>row.name===name).at(-1)?.body;
let items=[],canManage=true,canExport=true,failed,patch,delay;
function asset(i){
  const level=['urgent','high','medium','low','pending'][Math.min(i,4)];
  const stale=i===1,reviewed=i===2,unknown=level==='pending';
  const xss=i===3?marker+'Z'.repeat(175):'';
  const finding={id:key(100+i),cve:'CVE-2099-'+(9000+i),component:'演练组件'+xss,version:'2.4.1',status:'open',risk:{priority:i?'P3':'P1'}};
  return {id:key(i+1),basis:key(100+i).repeat(2),name:['演练报表服务','业务中间件','归档服务'][i]||'合成终端 '+i+xss,
    asset_id:i===4?'':'demo-'+(100+i)+xss,ip:'192.0.2.'+(i===4?1:i+1),node:'演练节点'+xss,owner:'台账成员'+i+xss,
    criticality:i?'medium':'high',exposure:unknown?'unknown':i?'internal':'external',stable:i!==4,conflict:i===5,
    findings:i===4?[]:[finding],events:i?0:3,open_orders:i?0:1,overdue:i?0:1,exceptions:i?0:1,recurrences:i?0:2,last_seen:now-i*3600,
    rating:{level,score:[92,57,32,10][i]??null,reasons:['已报告漏洞 1 条。'+xss,'核对现有记录。'],
      gaps:unknown?['缺少影响依据。']:[xss].filter(Boolean),actions:['核对原报告与业务范围。'+xss,'核实已登记的整改进度。'],
      open_count:i===4?0:1,priority_count:i?0:1},
    responsible:i?'演练成员'+i+xss:'',label:i?'业务线'+i+xss:'',due:i?now+(i<3?-1:i)*day:0,
    review_state:stale?'stale':reviewed?'reviewed':'pending',rev:i?1:0,
    history:i?[{action:stale||reviewed?'review':'assign',note:'先前记录'+xss,actor:'演练成员'+xss,at:now-day}]:[]};
}
function board(){
  const total=items.length,n=test=>items.filter(test).length;
  const reviewed=n(r=>r.review_state==='reviewed');
  return {scope:boot.config.mode==='demo'?scope:'local://offline',actor:boot.identity.actor,team:!!boot.account,
    demo:boot.config.mode==='demo',can_manage:canManage,can_export:canExport,items,now,
    metrics:{total,urgent:n(r=>r.rating.level==='urgent'),unknown:n(r=>r.rating.level==='pending'),
      unassigned:n(r=>!r.responsible),overdue:n(r=>r.review_state!=='reviewed'&&r.due&&r.due<=now),reviewed,
      coverage:total?Math.round(reviewed/total*1000)/10:null}};
}
function respond(name,b){
  if(name==='bootstrap')return boot;
  if(name==='assets')return board();
  assert.equal(b.scope,scope);
  if(name==='export'){
    assert.ok(canExport);assert.deepEqual(b,{scope});return {markdown:report};
  }
  assert.ok(canManage);
  const r=items.find(r=>r.id===b.id);
  assert.ok(r);
  const fields=['id','scope','basis','rev','note'];
  assert.deepEqual(Object.keys(b).sort(),(name==='assign'?[...fields,'responsible','due','label']:fields).sort());
  assert.equal(r.basis,b.basis);assert.equal(r.rev,b.rev);
  if(name==='assign'){
    assert.ok(b.responsible.trim()&&Number.isSafeInteger(b.due)&&b.due>now);
    Object.assign(r,{responsible:b.responsible,due:b.due,label:b.label});
  }else{
    assert.equal(name,'review');assert.ok(b.note.trim());r.review_state='reviewed';
  }
  r.rev++;r.history.push({at:now,action:name,actor:boot.identity.actor,note:b.note});return r;
}

// Before the shared router lands, install the same hooks in the in-memory fixture only.
let app=read('app.js'),html=read('index.html'),shell=read('shell.js');
if(!app.includes('createAssets')){
  app="import {createAssets} from './assets.js';\n"+app
    .replace('const rollouts=',"const assets=createAssets({state,api,modal,closeModal,toast,route});\nconst rollouts=")
    .replaceAll('rollouts.destroy();','rollouts.destroy();assets.destroy();')
    .replace("'repairs','rollouts','changes'","'repairs','rollouts','assets','changes'")
    .replace("if(page==='rollouts')","if(page==='assets')return await assets.show(page,id,tab);\n    if(page==='rollouts')")
    .replace("if(name.startsWith('ro-'))","if(name.startsWith('agv-'))return action(button,()=>assets.click(button));\n  if(name.startsWith('ro-'))")
    .replace("if(form.id.startsWith('ro-'))","if(form.id.startsWith('agv-'))return assets.submit(form,values);\n    if(form.id.startsWith('ro-'))");
  html=html.replace('</head>','<link rel="stylesheet" href="/assets.css"></head>');
  shell=shell.replace("['vulns','漏洞管理中心']","['assets','资产治理'],['vulns','漏洞管理中心']");
}
function hold(name){
  const h={name};
  h.arrived=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('No request for '+name)),7000);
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
      assert.match(p,/^\/api\/(bootstrap|assets(\/(assign|review|export))?)$/);
      const name=p.split('/').at(-1),body=req.postDataJSON();
      assert.equal(req.method(),['bootstrap','assets'].includes(name)?'GET':'POST');
      calls.push({name,body});
      if(failed===name){failed=null;return route.fulfill({status:409,json:{error:'复核依据已变更。'+marker}})}
      const json=structuredClone(respond(name,body));
      if(patch?.name===name){Object.assign(json,patch.data);patch=null}
      if(delay?.name===name){
        const h=delay;delay=null;h.arrive();await h.pending;
      }
      return route.fulfill({json});
    }
    assert.equal(req.method(),'GET');
    if(p==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"}});
    if(p==='/app.js'||p==='/shell.js')return route.fulfill({body:p==='/app.js'?app:shell,contentType:'text/javascript; charset=utf-8'});
    assert.match(p,/^\/[\w.-]+\.(js|css|png|svg)$/);
    return route.fulfill({path:path.join(root,p.slice(1))});
  }catch(e){errors.push(e.stack);await route.abort()}
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const rows=async(s,n)=>assert.equal(await el(s).count(),n,s),absent=s=>rows(s,0);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const go=async(part='',target='.agv-list')=>{
    const old=await page.$('#agv-board,.callout.error');
    if(!old)await page.goto(base+'/#assets'+part);
    else{
      await page.evaluate(s=>{location.hash='assets'+s},part);
      await page.waitForFunction(node=>!node.isConnected,old);
    }
    await see(target);
  };
  const reload=async target=>{await page.reload();await see(target)};
  const detail=r=>go('/detail/'+r.id,'.agv-profile');
  const field=(name,k)=>el('#agv-'+name+' [name='+k+']');
  const input=k=>field('filter',k),btn=name=>'[data-action=agv-'+name+']',tap=name=>click(btn(name));
  const submit=name=>click('#agv-'+name+' [type=submit]');
  const local=t=>new Date((t+8*3600)*1000).toISOString().slice(0,16);
  const table='.agv-table tbody tr';
  async function layout(){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768],[760,900],[390,844]]){
      await page.setViewportSize({width,height});
      for(const theme of ['dark','light']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#agv-board,.agv-head,.agv-columns,.agv-card,.agv-detail,.agv-metrics,.agv-distribution,.agv-profile,.agv-log,.agv-actions,.agv-facts,.agv-counts,.agv-pair,.agv-list,#agv-filter,.agv-table,.agv-table td,.agv-table th';
          const bad=[...document.querySelectorAll(nodes+(innerWidth>790?',.agv-list .table-wrap':''))]
            .filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className||e.innerText.slice(0,30));
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,display:getComputedStyle(document.querySelector('.agv-head')).display,
            bottom:document.querySelector('.agv-table tbody tr:nth-child(3)')?.getBoundingClientRect().bottom};
        },theme);
        const message=JSON.stringify({width,theme,stats});
        assert.equal(stats.display,'flex',message);assert.deepEqual(stats.bad,[],message);
        assert.ok(stats.overflow<=1&&(!stats.bottom||width<1000||stats.bottom<height),message);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  await go('','.agv-empty');
  await text('.agv-empty','载入演练数据');await see('.agv-empty a[href="#vulns"]');
  await text('[data-key=coverage] strong','—');await absent(btn('export'));
  boot.config.mode='live';await reload('.agv-empty');await text('.agv-empty','导入数据');await text('.agv-empty','进入合成演练');
  boot.config.mode='demo';items=Array.from({length:13},(_,i)=>asset(i));
  await reload('.agv-list');await text('.agv-head','合成演练');await absent('[data-fixture]');
  await rows(table,10);await text(table,'演练报表服务');await text('[data-key=coverage] strong','7.7%');await layout();
  await tap('next');await rows(table,3);await tap('prev');await rows(table,10);
  await click('[data-key=unknown]');await rows(table,9);await text(table,'待核实');await text(table,'—');
  await input('exposure').selectOption('external');await text('#agv-rows','没有匹配');await tap('reset');
  await click('[data-key=overdue]');await rows(table,1);await text(table,'复核已过期');
  await click('[data-key=coverage]');await rows(table,1);await text(table,'归档服务');
  await click('[data-key=unassigned]');await rows(table,1);await text(table,'演练报表服务');await tap('reset');
  await input('q').fill('192.0.2.1');await input('level').selectOption('urgent');await rows(table,1);
  await tap('reset');await input('q').fill('cve-2099-9002');await rows(table,1);await text(table,'归档服务');
  await input('q').fill('业务线1');await text(table,'业务中间件');
  await input('q').fill('');await input('sort').selectOption('due');await text(table,'业务中间件');
  await input('sort').selectOption('risk');await text(table,'演练报表服务');
  const file=page.waitForEvent('download');await tap('export');
  const download=await file;
  assert.equal(download.suggestedFilename(),'TraceLens-assets.md');
  assert.equal(fs.readFileSync(await download.path(),'utf8'),report);
  console.log('Empty states, scoped summary, review deadlines, risk order, filters, pagination and themes OK');

  await click('.agv-table a[href="#assets/detail/'+items[0].id+'"]');await see('.agv-profile');
  await text('.agv-profile','台账成员0');await text('.agv-profile','超期工单');await text('.agv-card','不能据此认定');
  await see('.agv-actions li');await see('a[href="#vulns/detail/'+items[0].findings[0].id+'"]');
  await layout();
  const assign=k=>field('assign',k),review=field('review','note');
  await assign('responsible').fill('  ');await assign('due').fill(local(now+day));
  await submit('assign');await text('#agv-assign .agv-error','负责人');
  await assign('responsible').fill('  合成负责人  ');await assign('due').fill(local(now-60));
  await submit('assign');await text('#agv-assign .agv-error','期限');assert.equal(count('assign'),0);
  await review.fill(' ');await submit('review');await text('#agv-review .agv-error','复核意见');assert.equal(count('review'),0);
  await review.fill('仅复核记录 '+marker);
  await assign('due').fill(local(now+day));await assign('label').fill('财务 '+marker);
  await assign('note').fill('安排核对');
  const holdAssign=hold('assign');
  await submit('assign');await holdAssign.arrived;
  assert.ok(await el('#agv-assign [type=submit]').isDisabled());
  assert.equal(await assign('responsible').isEditable(),false);
  await el('#agv-review').evaluate(f=>f.requestSubmit());assert.equal(count('review'),0);
  holdAssign.release();
  await see('.agv-log li');await text('.agv-log','安排核对');
  assert.deepEqual(last('assign'),{scope,id:items[0].id,rev:0,basis:items[0].basis,note:'安排核对',responsible:'合成负责人',
    label:'财务 '+marker,due:Date.parse(local(now+day)+'+08:00')/1000});
  assert.equal(await review.inputValue(),'仅复核记录 '+marker);
  assert.equal(await assign('label').inputValue(),'财务 '+marker);
  await submit('review');await see('.agv-log li:nth-child(2)');
  assert.deepEqual(last('review'),{scope,id:items[0].id,rev:1,basis:items[0].basis,note:'仅复核记录 '+marker});
  await text('.agv-log li','仅复核记录');await text('.agv-detail','已复核');await absent('[data-fixture]');
  await detail(items[1]);await text('.agv-notice','复核已过期');await text('.agv-log','先前记录');
  await review.fill('重新核对');failed='review';await submit('review');
  await see('#agv-review .agv-error:not(:empty)');await text('#agv-review .agv-error','刷新');
  await absent('[data-fixture]');assert.equal(items[1].rev,1);assert.equal(await review.inputValue(),'重新核对');
  await click('#agv-review .agv-error '+btn('refresh'));await see('#agv-review');assert.equal(await review.inputValue(),'');
  await detail(items[3]);await text('.agv-log',marker);await absent('[data-fixture]');await layout();
  const due=items[3].due;
  await assign('label').fill('更新标签');await submit('assign');await text('#agv-assign .agv-error','128');
  await assign('responsible').fill('演练成员');await submit('assign');await see('.agv-log li:nth-child(2)');
  assert.equal(last('assign').due,due);assert.equal(last('assign').note,'');
  await detail(items[4]);await text('.agv-profile','缺少稳定标识');await text('.agv-detail','暂无已报告的漏洞');
  await absent('a[href^="#vulns/detail/"]');await detail(items[5]);await text('.agv-profile','身份存在冲突');
  console.log('Asset evidence, original finding links, assignment, local dates, review, stale evidence, conflict and escaping OK');

  const late=hold('review');
  await review.fill('迟到的响应');await submit('review');await late.arrived;
  await click('#agv-board a[href="#assets"]');await see('.agv-list');
  const done=page.waitForResponse(base+'/api/assets/review');late.release();await done;
  await detail(items[2]);await text('.agv-profile','归档服务');await absent('.agv-log:has-text("迟到的响应")');
  const fileRequest=hold('export'),downloads=[];
  page.on('download',file=>downloads.push(file.suggestedFilename()));
  await tap('export');await fileRequest.arrived;await go();
  const finished=page.waitForResponse(base+'/api/assets/export');
  fileRequest.release();await finished;
  await detail(items[2]);
  patch={name:'review',data:{id:items[1].id,name:'错误资产'}};
  await review.fill('核实资产');await submit('review');await see('#agv-review .agv-error:not(:empty)');
  await text('#agv-review .agv-error','刷新');await text('.agv-profile','归档服务');
  const readCount=count('assets');
  await go('/detail/invalid','.callout.error');assert.equal(count('assets'),readCount);
  await go('/detail/'+key(999),'.agv-empty');await absent('#agv-assign');
  for(const data of [{scope:'local://offline'},{actor:'他人'},{team:true},{demo:false},{items:[items[0],items[0]]}]){
    patch={name:'assets',data};await reload('.callout.error');await absent('#agv-board');
  }
  boot.account=boot.identity.actor='合成成员';boot.identity.roles=['analyst'];boot.permissions=['investigate','export'];
  await go('/detail/'+items[0].id,'.callout.error');await reload('#agv-review');await see(btn('export'));
  canManage=false;await reload('.agv-profile');await text('.agv-head','只读');await text('.agv-detail','合成负责人');
  await absent('#agv-assign,#agv-review');await see(btn('export'));
  canManage=true;canExport=false;await reload('#agv-review');await absent(btn('export'));
  canExport=true;boot.permissions=['export'];await reload('.agv-profile');await absent('#agv-assign,#agv-review');await see(btn('export'));
  boot.permissions=['investigate','export'];boot.identity.roles=['auditor'];await reload('.agv-profile');
  await absent('#agv-assign,#agv-review,'+btn('export'));
  const storage=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  assert.doesNotMatch(storage,/合成负责人|仅复核记录|CVE-2099|data-fixture|192\.0\.2\./);
  assert.deepEqual(downloads,[]);assert.deepEqual(errors,[]);
  console.log('Route changes, late responses, invalid identifiers, account isolation and separate manage/export rights OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,
      args:['--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
    const ctx=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
    await ctx.route('**/*',fixture);
    page=await ctx.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',e=>errors.push(e.stack));
    page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('409'))errors.push(m.text())});
    page.on('dialog',d=>{errors.push('Unexpected dialog');d.dismiss()});
    await verify(page);
  }catch(e){
    console.error(e,errors,await page?.locator('body').innerText().then(t=>t.slice(-950)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
