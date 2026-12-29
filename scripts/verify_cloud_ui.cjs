// NODE_PATH=<Playwright modules> node scripts/verify_cloud_ui.cjs
// Isolated browser fixture. No listener, platform, account, or persistent profile.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static');
const base='http://127.0.0.1:31352';
const demo='demo://tracelens/training-v1',offline='local://offline',now=1793600000;
const marker='<i data-fixture="inert">合成说明</i>';
const key=n=>n.toString(16).padStart(32,'0');
function resource(i){
  const container=i%2===0,stale=i===0;
  const level=['high','medium','pending','low'][i%4];
  return {id:key(i+1),rev:1,basis:key(i+1).repeat(2),kind:container?'container':'cloud',
    provider:'sample-cloud',account:'sample-team',region:'east',cluster:container?'cluster-1':'',namespace:container?'sample':'',
    resource_id:'sample-'+i,name:i?'合成资源 '+i:marker+'W'.repeat(100),owner:i?'演练组':marker,
    observed:now-(stale?4000000:600),policy:level==='high'?'fail':level==='pending'?'unknown':'pass',
    public:false,encrypted:true,privileged:stale?null:false,review_state:stale?'stale':i===1?'reviewed':'pending',
    rating:{level,stale,reasons:['已核对策略',marker],actions:['人工核实'],gaps:stale?['缺少特权标记']:[]},
    responsible:i?'示例负责人':'',due:i?0:now-100,
    history:[{action:'import',actor:'local',at:now-300,note:marker}]};
}
function board(size,options={}){
  const items=Array.from({length:size},(_,i)=>resource(i)),n=test=>items.filter(test).length;
  if(options.actor)for(const r of items)r.history[0].actor=options.actor;
  return {scope:demo,actor:'local',team:false,demo:true,can_manage:true,can_export:true,now,items,
    metrics:{total:size,cloud:n(r=>r.kind==='cloud'),containers:n(r=>r.kind==='container'),high:n(r=>r.rating.level==='high'),
      unknown:n(r=>r.rating.level==='pending'),reviewed:n(r=>r.review_state==='reviewed'),overdue:n(r=>r.due>0&&r.due<=now)},...options};
}
async function boot(){
  const {createCloud}=await import('/cloud.js');
  const state={routeVersion:0,config:{mode:'demo',tdp_url:'',offline:true},identity:{actor:'local',roles:[]},permissions:[]};
  const $=id=>document.getElementById(id),dialog=$('dialog');
  const f=window.fixture={state,calls:[],notices:[],replies:{},hold:'',pending:{},errors:[]};
  const api=async(path,body)=>{
    const name=path==='/api/cloud'?'board':path.match(/^\/api\/cloud\/(preview|import|demo|assign|review|export)$/)?.[1];
    if(!name||!Object.hasOwn(f.replies,name)){f.errors.push(path);throw Error('Unexpected request')}
    f.calls.push({name,body});
    const reply=structuredClone(f.replies[name]);
    if(name===f.hold){
      f.hold='';
      await new Promise(resolve=>f.pending[name]=resolve);
      delete f.pending[name];
    }
    if(reply.error)throw Object.assign(Error(reply.error),{status:reply.status});
    return reply;
  };
  const toast=(t,error)=>f.notices.push({t,error});
  const modal=(title,body)=>{
    $('dialog-content').innerHTML='<div class="dialog-header"><h2>'+title+'</h2></div><div class="dialog-body">'+body+'</div>';
    if(!dialog.open)dialog.showModal();
  };
  async function route(){
    state.routeVersion++;cloud.destroy();$('main').replaceChildren();
    try{await cloud.show(...location.hash.slice(1).split('/'))}
    catch(e){$('main').textContent=e.message}
  }
  const cloud=createCloud({state,api,toast,modal,closeModal:()=>dialog.close(),route});
  f.route=route;
  async function run(button,fn){
    if(button?.disabled)return;
    if(button)button.disabled=true;
    try{await fn()}catch(e){f.errors.push(e.stack)}
    finally{if(button)button.disabled=false}
  }
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-action^="cgv-"]');
    if(b)run(b,()=>cloud.click(b));
  });
  document.addEventListener('submit',e=>{
    e.preventDefault();
    const form=e.target,values=Object.fromEntries(new FormData(form));
    run(form.querySelector('[type=submit]'),()=>cloud.submit(form,values));
  });
  window.addEventListener('hashchange',route);
}
async function verify(page){
  const loc=s=>page.locator(s);
  const see=s=>loc(s).first().waitFor({state:'visible'});
  const gone=s=>loc(s).first().waitFor({state:'detached'});
  const btn=a=>'[data-action=cgv-'+a+']';
  const tap=a=>loc(btn(a)).first().click();
  const submit=a=>loc('#cgv-'+a+' [type=submit]').click();
  const field=(form,name)=>loc('#cgv-'+form+' [name='+name+']');
  const text=(s,t)=>loc(s).filter({hasText:t}).first().waitFor({state:'visible'});
  const size=async(s,n)=>assert.equal(await loc(s).count(),n,s);
  const rows=n=>size('.cgv-table tbody tr',n);
  const replies=values=>page.evaluate(v=>Object.assign(fixture.replies,v),values);
  const show=async data=>{await replies({board:data});await page.evaluate(()=>fixture.route())};
  const calls=name=>page.evaluate(n=>fixture.calls.filter(r=>r.name===n).map(r=>r.body),name);
  const last=async name=>(await calls(name)).at(-1);
  const hold=name=>page.evaluate(n=>fixture.hold=n,name);
  const release=async name=>{
    await page.evaluate(n=>fixture.pending[n](),name);
    await page.waitForFunction(n=>!(n in fixture.pending),name);
  };
  const setState=values=>page.evaluate(v=>Object.assign(fixture.state,v),values);
  async function layout(queue=false){
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const stats=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='#cgv-board,.cgv-head,.cgv-metrics,.cgv-metric,.cgv-total,.cgv-list,.cgv-columns,.cgv-card,.cgv-stack,.table-wrap,.cgv-facts,.cgv-modal,.cgv-table td';
          const bad=[...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className||e.innerText.slice(0,25));
          return {bad,overflow:document.documentElement.scrollWidth-innerWidth,grid:getComputedStyle(document.querySelector('#cgv-board')).display,
            bottom:document.querySelector('.cgv-table tbody tr:nth-child(4)')?.getBoundingClientRect().bottom};
        },theme);
        const message=JSON.stringify({theme,width,stats});
        assert.deepEqual(stats.bad,[],message);assert.equal(stats.grid,'grid',message);
        assert.ok(stats.overflow<=1&&(!queue||stats.bottom<height),message);
      }
    }
    await page.setViewportSize({width:1280,height:720});
  }
  const data=board(13),first=data.items[0];
  await show(board(0));await text('.cgv-empty','载入演练数据');await gone(btn('import')+','+btn('export'));
  await tap('demo');await tap('dismiss');assert.equal((await calls('demo')).length,0);
  await replies({demo:{created:5,updated:0,unchanged:0},board:board(5)});
  await tap('demo');await submit('demo');await see('.cgv-table');await rows(5);
  assert.deepEqual(await last('demo'),{scope:demo,confirm:true});
  await show(data);await rows(10);await gone('[data-fixture]');await layout(true);
  await tap('next');await rows(3);await tap('prev');await rows(10);
  await loc('[data-key=high]').click();await rows(4);await text('[data-key=high] strong','4');
  await field('filter','kind').selectOption('cloud');await text('.cgv-empty','没有匹配');await tap('reset');
  await loc('[data-key=container]').click();await rows(7);await field('filter','level').selectOption('pending');await rows(3);
  await loc('[data-key=unknown]').click();await rows(7);
  await field('filter','q').fill('sample-12');await rows(1);await tap('reset');
  await loc('[data-key=overdue]').click();await rows(1);await text('.cgv-table','逾期');await tap('reset');
  await field('filter','status').selectOption('reviewed');await rows(1);await tap('reset');
  await loc('.cgv-title').first().click();await see('#cgv-assign');await layout();await gone('[data-fixture]');
  await text('.cgv-profile','未知');await text('.cgv-profile','命名空间');await text('.cgv-log',marker);
  await text('#cgv-board','此前复核已失效');await text('#cgv-board','缺少特权标记');
  console.log('Demo confirmation, paging, filters, untrusted labels, evidence gaps and both desktop themes OK');

  const due='2030-01-01T12:30',seconds=Date.parse(due+':00+08:00')/1000;
  await field('assign','responsible').fill(' 演练负责人 ');
  await field('assign','due').fill('2020-01-01T00:00');await submit('assign');await text('#cgv-assign .cgv-error','期限');
  await field('assign','due').fill(due);await field('assign','note').fill(' 范围已核对 ');
  await field('review','note').fill('  ');await submit('review');await text('#cgv-review .cgv-error','复核意见');
  await field('review','note').fill(' 记录 '+marker+' ');
  const assigned={...first,rev:2,responsible:'演练负责人',due:seconds,history:[...first.history,{action:'assign',note:'范围已核对',actor:'local',at:now}]};
  await replies({assign:assigned});await hold('assign');await submit('assign');
  await page.waitForFunction(()=>fixture.pending.assign!==undefined);
  await loc('#cgv-assign').evaluate(f=>f.requestSubmit());assert.equal((await calls('assign')).length,1);
  await release('assign');await text('.cgv-log','范围已核对');
  const target={scope:demo,id:first.id,basis:first.basis};
  assert.deepEqual(await last('assign'),{...target,rev:1,responsible:assigned.responsible,due:seconds,note:'范围已核对'});
  assert.equal(await field('review','note').inputValue(),' 记录 '+marker+' ');
  const reviewed={...assigned,rev:3,review_state:'reviewed',history:[...assigned.history,{action:'review',actor:'local',at:now,note:'记录 '+marker}]};
  await replies({review:{...reviewed,basis:'f'.repeat(64)}});await submit('review');await text('#cgv-review .cgv-error','依据已变化');
  await replies({review:{error:'记录已更新',status:409}});await submit('review');await see('#cgv-review '+btn('refresh'));
  await replies({review:reviewed});await submit('review');await text('.cgv-log','记录 '+marker);await gone('[data-fixture]');
  assert.deepEqual(await last('review'),{...target,rev:2,note:'记录 '+marker});
  await text('#cgv-board','已复核');await text('.cgv-profile','高风险');
  const markdown='# 脱敏统计\n\n共 13 条';
  await replies({export:{markdown}});
  const [file]=await Promise.all([page.waitForEvent('download'),tap('export')]);
  assert.deepEqual(await last('export'),{scope:demo});assert.equal(file.suggestedFilename(),'TraceLens-cloud.md');
  assert.equal(fs.readFileSync(await file.path(),'utf8'),markdown);
  await hold('review');await field('review','note').fill('延迟返回');await submit('review');
  await loc('a[href="#cloud"]').click();await see('.cgv-list');await release('review');await gone('#cgv-review');
  console.log('Deadlines, revisions, duplicate submits, stale responses, retained drafts and summary download OK');

  const team=board(13,{scope:offline,demo:false,actor:'sample-user',team:true});
  await setState({config:{mode:'live',tdp_url:'',offline:true},identity:{actor:team.actor,roles:['operator']},
    account:team.actor,permissions:['investigate','export'],tenant:'sample-tenant'});
  const counts={created:9,updated:3,unchanged:1},preview={...counts,digest:'a'.repeat(64),items:team.items.slice(0,10)};
  const pasted=JSON.stringify(team.items.map(({kind,provider,region,account,resource_id,name,observed,cluster,namespace})=>
    ({kind,provider,region,account,resource_id,name,observed,cluster,namespace})));
  const csv=['kind,provider,account,region,resource_id,observed,cluster,namespace',
    ...team.items.map(r=>[r.kind,r.provider,r.account,r.region,r.resource_id,r.observed,r.cluster,r.namespace].join(','))].join('\r\n');
  const upload=buffer=>field('preview','file').setInputFiles({name:'sample.csv',mimeType:'text/csv',buffer});
  await show(team);await gone(btn('demo'));await tap('import');await layout();
  await submit('preview');await text('.cgv-modal .cgv-error','非空文件');
  await upload(Buffer.alloc(1048577));await submit('preview');await text('.cgv-modal .cgv-error','1 MiB');
  await upload(Buffer.from([0xff,0xff]));await submit('preview');await text('.cgv-modal .cgv-error','UTF-8');
  await field('preview','content').fill(pasted);await submit('preview');await text('.cgv-modal .cgv-error','不能同时');
  assert.equal((await calls('preview')).length,0);await field('preview','file').setInputFiles([]);
  await replies({preview:{...preview,digest:'bad'}});await submit('preview');await text('.cgv-error','不完整');await gone('#cgv-import');
  await replies({preview});await submit('preview');await see('#cgv-import');await layout();
  assert.deepEqual(await last('preview'),{scope:offline,content:pasted});await size('.cgv-preview tbody tr',10);
  await gone('[data-fixture]');await text('.cgv-modal','新增 9');await text('.cgv-modal','未变 1');
  await tap('back');assert.equal(await field('preview','content').inputValue(),pasted);await gone('#cgv-import');
  await field('preview','content').fill('');await upload(Buffer.from(csv));await submit('preview');await see('#cgv-import');
  assert.deepEqual(await last('preview'),{scope:offline,content:csv});assert.equal((await calls('import')).length,0);
  await replies({import:{status:409,error:'台账已变化'}});await submit('import');await gone('#cgv-import');
  assert.deepEqual(await last('import'),{scope:offline,content:csv,digest:preview.digest,confirm:true});
  await text('.cgv-error','重新预览');await tap('dismiss');
  await tap('import');assert.equal(await field('preview','content').inputValue(),'');
  const newDigest='b'.repeat(64);
  await replies({preview:{...preview,digest:newDigest},import:counts});
  await field('preview','content').fill(pasted);await submit('preview');await submit('import');await gone('.cgv-modal');
  assert.deepEqual(await last('import'),{scope:offline,content:pasted,digest:newDigest,confirm:true});
  await see('.cgv-list');
  await tap('import');await field('preview','content').fill(pasted);await hold('preview');await submit('preview');
  await page.keyboard.press('Escape');await gone('.cgv-modal');await release('preview');await gone('dialog[open]');
  console.log('UTF-8 paste and file input, byte limits, preview binding, cancellation and import conflicts OK');

  await show({...team,can_manage:false});await gone(btn('import'));await see(btn('export'));await text('.cgv-head','只读');
  await loc('.cgv-title').first().click();await see('.cgv-profile');await gone('#cgv-assign,#cgv-review');
  await setState({identity:{actor:team.actor,roles:['auditor']}});await show(team);await gone('#cgv-assign,#cgv-review,'+btn('export'));
  await setState({identity:{actor:team.actor,roles:[]},permissions:['investigate']});await show(team);await see('#cgv-assign');await gone(btn('export'));
  await setState({permissions:['export']});await show(team);await gone('#cgv-assign,#cgv-review');await see(btn('export'));
  await setState({permissions:['investigate','export']});
  for(const mismatch of [{actor:'other'},{scope:demo},{demo:true},{team:false}]){
    await show({...team,...mismatch});await gone('#cgv-board');await text('#main','工作区');
  }
  for(const bad of [{rev:0},{id:'invalid'},{basis:'bad'},{history:first.history},{id:team.items[1].id}]){
    await show({...team,items:[{...team.items[0],...bad},...team.items.slice(1)]});await gone('#cgv-board');await text('#main','不完整');
  }
  await show(team);await hold('export');
  let downloads=0;page.on('download',()=>downloads++);
  await tap('export');await setState({tenant:'other'});await release('export');await gone('#cgv-board');assert.equal(downloads,0);
  await replies({board:team});await hold('board');await page.evaluate(()=>{void fixture.route()});
  await show({...team,can_manage:false});await release('board');await gone('#cgv-assign');await text('.cgv-head','只读');
  await loc('a[href="#cloud"]').click();await see('.cgv-list');await show(team);
  await tap('import');await field('preview','content').fill('private-fixture');await submit('preview');await see('#cgv-import');
  await setState({session:'replaced'});await submit('import');await gone('dialog[open],#cgv-board');
  assert.equal((await calls('import')).length,2);
  await page.evaluate(()=>{location.hash='cloud/detail/bad-id'});await page.waitForFunction(()=>document.querySelector('#main').textContent.includes('重新选择'));
  assert.deepEqual(await page.evaluate(()=>fixture.errors),[]);
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([sessionStorage,localStorage])),/private-fixture|sample-|data-fixture/);
  console.log('Team permissions, read-only controls, invalid identities, late reads and workspace switches OK');
}

(async()=>{
  let browser,page;
  const errors=[];
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
    const context=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:'block',timezoneId:'Asia/Shanghai'});
    const styles=fs.readFileSync(path.join(root,'index.html'),'utf8').match(/<link [^>]*rel="stylesheet"[^>]+>/g);
    if(!styles.some(s=>s.includes('/cloud.css')))styles.push('<link rel="stylesheet" href="/cloud.css">');
    const html=`<!doctype html><html lang="zh-CN"><meta charset="utf-8">${styles.join('')}
      <body><header class="tl-header"><div class="tl-top"></div></header><main id="main"></main>
      <dialog id="dialog"><div id="dialog-content"></div></dialog></body></html>`;
    await context.route('**/*',r=>{
      const url=new URL(r.request().url());
      if(url.origin===base){
        if(url.pathname==='/')return r.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
          'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'"}});
        if(/^\/(?:[\w-]+\.css|(?:cloud|ui|desk)\.js)$/.test(url.pathname))
          return r.fulfill({path:path.join(root,url.pathname.slice(1))});
      }
      errors.push('Unexpected request '+url.pathname);return r.abort();
    });
    page=await context.newPage();page.setDefaultTimeout(5500);
    page.on('pageerror',e=>errors.push(e.stack));
    page.on('console',m=>{if(m.type()==='error')errors.push(m.text())});
    await page.goto(base+'/#cloud');await page.evaluate(boot);
    await verify(page);assert.deepEqual(errors,[]);
  }catch(error){
    console.error(error,errors,await page?.locator('body').innerText().then(t=>t.slice(-750)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
