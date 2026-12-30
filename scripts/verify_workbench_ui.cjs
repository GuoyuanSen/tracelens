
// NODE_PATH=<directory containing playwright-core> node scripts/verify_workbench_ui.cjs
// Chrome receives only in-memory fixtures and static files. No service or listener.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.resolve(__dirname,'../tracelens/static');
const base='http://127.0.0.1:31628';
const demo='demo://tracelens/training-v1',offline='local://offline',source='https://fixture.invalid';
const now=Math.floor(Date.now()/1000),id=n=>n.toString(16).padStart(7,'0').padEnd(32,'0');
const marker='<img data-secret="inert" src="/private" onerror="alert(1)">';
const roles=['analyst','lead','operator','reviewer','executive'];
const item=(n,kind,title,action,reason,filters,due,priority)=>({
  id:id(n),source_id:id(n+100),kind,title,summary:'合成摘要',priority,status:'待核实',owner:'值班组',assignee:'分析员',
  due,updated:now,reason,action,path:'https://blocked.invalid/'+n,supplement:false,filters:['all',...filters]
});
const items=[
  item(1,'repair','核验边界网关的修复回执','核验回执','已收到回执，仍缺少复测证据。',['repairs','overdue','evidence'],now-7200,'P1'),
  item(2,'approval','复核访问例外申请','查阅申请','需要独立审批人确认剩余风险。',['review','soon'],now+1800,'P2'),
  item(3,'incident','调查财务终端异常外连','核对证据','DNS 拦截前已建立连接，请核对进程与终端归属。',[],0,'P1'),
  item(4,'supplement','补充整改后的复测记录','提交补证','缺少复测结果。',['mine','evidence'],now+10800,'P3'),
  item(5,'change','检查异常变更记录','核对变更','变更窗口与计划不符。',[],0,'pending')
];
function job(n,status,label,actions){
  return {id:id(n),run:id(n+100),status,label,actions,reviewers:[],votes:[],owner:'分析员',assignee:'值班组',
    kind:'assign',round:1,due:now+1800,updated:now,rev:1,trial:true,prior:[],
    basis:[{code:'before_block',status:'supported',title:'时序核查',support:['H001','D002']}],
    evidence:[{source:'edr',time:now-36,type:'network',ref:'H001'},
      {source:'onedns',time:now,type:'dns',blocked:true,ref:'D002'}]};
}

function fixture({scope=demo,account='',tenant='fixture-blue',admin=false,duties=[],permissions=['investigate','automate'],
    available=roles,recommended='analyst',blank=false,rows=items}={}){
  const team=!!account,actor=account||'local',lead=admin||duties.includes('lead');
  const identity={actor,team,scope,admin,lead,roles:duties};
  const config={mode:scope===demo?'demo':'live',offline:scope===source,ready:scope===demo,
    tdp_url:scope===source?source+'/':'',instance:'演练环境'};
  const state={identity,config,permissions,account,tenant:team?tenant:'',session:'fixture-session',token:'fixture-token'};
  const jobs=blank?[]:[job(30,'working','核对外连与 DNS 拦截时序',['submit']),job(31,'submitted','核对设备归属',[])];
  const desk={...identity,jobs,notices:[{seen:false}],events:[],labels:{assign:'任务分派'},actions:{},role_names:{reviewer:'审批人'}};
  const visible=blank?[]:structuredClone(rows);
  const counts=Object.fromEntries(['all','overdue','mine','team','review','repairs','soon','evidence'].map(k=>
    [k,visible.filter(x=>x.filters.includes(k)).length]));
  const inbox={actor,team,scope,demo:scope===demo,now,roles:available,default_role:recommended,items:visible,counts,gaps:[],truncated:false};
  return {state,data:{scope,desk,inbox,active:jobs.length?1:0,
    runs:blank?[]:[{id:id(130),book_name:'外连核查',target:'合成案例',status:'waiting_human',started_at:now}],
    cases:blank?[]:[{id:id(140),ip:'192.0.2.10',source:scope,status:'investigating',updated_at:now}]}};
}

async function host(){
  const {createWorkspace}=await import('/workspace.js');
  const {createDesk}=await import('/desk.js');
  const {createShell}=await import('/shell.js');
  const state={routeVersion:0},calls=[],$=id=>document.getElementById(id);
  let data,hold;
  const api=async(path,body)=>{
    calls.push([path,body]);
    if(path==='/api/bootstrap')return structuredClone(state);
    if(path==='/api/desk')return structuredClone(data.desk);
    if(path!=='/api/workspace'||body!==undefined)throw Error('Unexpected endpoint '+path);
    const result=structuredClone(data);
    if(hold)await hold;
    return result;
  };
  const modal=(title,html)=>{
    $('dialog-content').innerHTML=html;
    $('dialog').showModal();
  };
  const common={state,api,modal,route,toast:text=>{$('toast').textContent=text},closeModal:()=>$('dialog').close()};
  const shell=createShell(common),desk=createDesk(common),ui=createWorkspace({...common,desk});
  async function route(fixture){
    ui.destroy();desk.destroy();
    state.routeVersion++;
    if(fixture){data=fixture.data;Object.assign(state,fixture.state)}
    $('main').replaceChildren();
    $('connection-badge').textContent=data.inbox?.demo?'演练 · 合成数据':state.config.offline?'离线模式':'未配置连接';
    shell.sync('home');
    try{await ui.show()}catch(e){$('main').textContent=e.message}
  }
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-action]');
    if(!b)return;
    if(b.dataset.action.startsWith('dk-'))desk.click(b);
    else if(b.dataset.action.startsWith('tl-'))ui.click(b);
  });
  window.test={state,calls,route,ui,async stale(change){
    let release;
    hold=new Promise(resolve=>{release=resolve});
    const previous=route();
    hold=null;
    if(change==='destroy')ui.destroy();
    else if(change==='route')state.routeVersion++;
    else if(change==='newer')await route(fixtureForRace());
    else if(change==='permissions')state.permissions=[];
    else if(change==='source')state.config.tdp_url='https://other.invalid';
    else if(change==='role')state.identity.roles=['auditor'];
    else state[change]='switched';
    release();
    await previous;
    function fixtureForRace(){
      const next=structuredClone(data);
      next.inbox.items.forEach(i=>i.title='新请求');
      return {state:structuredClone(state),data:next};
    }
  }};
}

async function main(){
  let browser,page;
  const errors=[];
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:[
      '--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
    const context=await browser.newContext({serviceWorkers:'block',timezoneId:'Asia/Shanghai',locale:'zh-CN'});
    await context.route('**/*',async route=>{
      try{
        const request=route.request(),url=new URL(request.url());
        assert.equal(url.origin,base);assert.equal(request.method(),'GET');
        if(url.pathname==='/'){
          let html=fs.readFileSync(path.join(root,'index.html'),'utf8').replace(/<script\b[^>]*><\/script>/g,'');
          if(!html.includes('href="/workbench.css'))html=html.replace('</head>','<link rel="stylesheet" href="/workbench.css"></head>');
          return await route.fulfill({body:html,contentType:'text/html; charset=utf-8',headers:{
            'Content-Security-Policy':"default-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'"}});
        }
        assert.match(url.pathname,/^\/[\w.-]+\.(css|js|svg|png)$/);
        await route.fulfill({path:path.join(root,url.pathname.slice(1))});
      }catch(error){errors.push(error.message);await route.abort()}
    });
    page=await context.newPage();
    page.setDefaultTimeout(5000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>{errors.push(d.message());d.dismiss()});
    await page.goto(base+'/#home');
    await page.evaluate(host);
    await verify(page);
    assert.deepEqual(errors,[]);
  }catch(error){
    console.error(error,errors,await page?.locator('#main').innerText().then(t=>t.slice(0,600)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
}
main();

async function verify(page){
  const el=s=>page.locator(s),text=s=>el(s).innerText(),press=key=>page.keyboard.press(key);
  const count=async(s,n)=>assert.equal(await el(s).count(),n,s);
  const absent=s=>count(s,0);
  const install=async(f,ok=true)=>{
    await page.evaluate(f=>window.test.route(f),f);
    if(ok)await count('.wb',1);
  };
  const choose=k=>el('#wb-role').selectOption(k);
  const records=async()=>{
    await el('[data-action=tl-records]').click();
    await absent('.wb-first');
    await count('#tl-keyword:focus',1);
  };
  const role=async k=>assert.equal(await el('#wb-role').inputValue(),k);
  const first=async n=>assert.equal(await el('.wb-first').getAttribute('href'),'#inbox/item/'+id(n));
  const cards=async keys=>assert.deepEqual(await el('.wb-metrics a').evaluateAll(rows=>rows.map(a=>a.hash)),keys.map(k=>'#inbox/'+k));
  const resetHash=hash=>page.evaluate(hash=>history.replaceState(null,'',hash),hash);

  async function layout(name){
    for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
      await page.setViewportSize({width,height});
      for(const theme of ['dark','light']){
        const result=await page.evaluate(async theme=>{
          document.documentElement.dataset.theme=theme;
          window.scrollTo(0,0);
          await document.fonts.ready;
          await new Promise(requestAnimationFrame);
          const selectors='#main,.wb,.wb-overview,.wb-first,.wb-next,.wb-metrics,.wb-metrics a,.tl-detail,.tl-queue,.wb .page-heading,.tl-welcome,.tl-scenarios';
          const overflow=[...document.querySelectorAll(selectors)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.id||e.className);
          const aboveFold=[...document.querySelectorAll('.wb-action,.wb-metrics a,.tl-welcome .tl-demos>*,.tl-scene-card,.wb-task button')].every(e=>e.getBoundingClientRect().bottom<=innerHeight);
          return {overflow,aboveFold,width:document.documentElement.scrollWidth-innerWidth};
        },theme);
        assert.deepEqual(result,{overflow:[],aboveFold:true,width:0},JSON.stringify({name,width,height,theme,result}));
        if(process.env.TL_SHOTS&&width===1440){
          fs.mkdirSync(process.env.TL_SHOTS,{recursive:true});
          await page.screenshot({path:path.join(process.env.TL_SHOTS,name+'-'+theme+'.png'),animations:'disabled'});
        }
      }
    }
  }

  await install(fixture({scope:offline,blank:true}));
  await count('.tl-demos [data-action=ic-demo],.tl-demos [href="#fusion/import"]',2);
  await count('.tl-startpage .tl-scene-card',3);
  await count('#main a[href="#hub"]',1);
  await count('.wb [href="#settings"]',1);
  await layout('welcome');
  await install(fixture());
  await layout('workbench');
  await count('#main a[href="#hub"]',1);
  await count('#main [data-action=tl-launch]',1);
  await absent('#tl-list,.wb [data-action^="dk-"]');
  await count('.wb-help:not([open]) .tl-demos button',2);
  assert.deepEqual(await el('#wb-role option').evaluateAll(opts=>opts.map(o=>o.value)),roles);
  await role('analyst');await first(3);
  await cards(['mine','overdue','soon','evidence']);
  assert.match(await text('.wb-priorities'),/逾期 2 小时/);
  assert.match(await text('.wb-priorities'),/剩余 30 分钟/);
  assert.match(await text('.wb-first'),/截止时间未知/);
  await choose('lead');await absent('#main [href="#inbox/team"],#main [href="#identity/members"]');
  await choose('executive');await first(1);await cards(['overdue','repairs','soon','all']);
  await choose('operator');await first(4);
  await choose('reviewer');await first(2);await cards(['review','evidence','overdue','soon']);
  assert.deepEqual(await page.evaluate(()=>window.test.calls.map(c=>c[0])),['/api/workspace','/api/workspace']);
  await el('.wb-first').focus();await press('Enter');await page.waitForURL(base+'/#inbox/item/'+id(2));
  await resetHash('#home');
  await el('[data-wb-filter=review]').click();await page.waitForURL(base+'/#inbox/review');
  await resetHash('#home');
  await install(fixture());await role('reviewer');
  await records();await count('#tl-list .tl-job',2);
  await layout('records');
  await el('#tl-keyword').focus();await press('ArrowDown');await press('End');
  await count('.tl-job:focus[aria-pressed=true]',1);
  assert.match(await text('#tl-detail'),/核对设备归属/);
  await press('Home');
  assert.match(await text('#tl-detail .tl-insight'),/36 秒/);
  await el('[data-action=tl-proof]').first().click();await count('#dialog[open] .tl-kv',3);
  await press('Escape');
  await el('#tl-detail [data-action=dk-submit]').click();await count('#dialog[open] #dk-act',1);
  await press('Escape');
  await el('#tl-keyword').fill('设备归属');await count('.tl-job',1);
  await choose('operator');await absent('.tl-job,.wb [data-action^="dk-"]');
  await records();await count('.tl-job',1);
  await el('#tl-keyword').fill('fixture-missing');await absent('.tl-job');
  await el('#tl-detail [data-action=tl-filter]').click();await count('.tl-job',2);
  await el('#tl-filters [data-id=done]').click();await count('.tl-job',1);
  await install(fixture({scope:source}));await role('analyst');
  await records();await count('.tl-job',2);await count('.wb-connection',1);
  await el('#tl-keyword').fill('fixture-term');
  await install(fixture());await role('operator');await records();assert.equal(await el('#tl-keyword').inputValue(),'');
  const long=fixture();
  long.data.desk.jobs=Array.from({length:500},(_,i)=>job(i+1000,'working','合成任务 '+i,['submit']));
  await install(long);await records();
  await el('#tl-keyword').focus();await press('ArrowDown');await press('End');
  await count('#tl-list [tabindex="0"]',1);
  assert.match(await text('#tl-detail h2'),/合成任务 499/);
  await press('Tab');await count('#tl-detail a:focus',1);
  await el('#tl-keyword').fill('TL-'+id(1080).slice(0,7));await count('.tl-job',1);
  assert.match(await text('#tl-detail h2'),/合成任务 80/);
  await page.evaluate(()=>{
    for(const key of Object.keys(localStorage)){
      if(key.startsWith('tracelens.ui.workbench.'))localStorage.setItem(key,'admin');
    }
  });
  await install(fixture());await role('analyst');await absent('#wb-role option[value=admin]');
  console.log('First visit, six desktop/theme combinations, scoped preferences, inbox links and Desk keyboard actions OK');

  const team={account:'fixture-actor',admin:true,duties:['reviewer'],available:[...roles,'admin'],recommended:'admin'};
  const data=fixture(team);
  data.data.inbox.items[0].filters.push('team');data.data.inbox.counts.team=1;
  await install(data);await role('admin');await first(5);
  await count('#main [href="#identity/members"]',1);await count('#main [href="#inbox/team"]',1);
  await choose('lead');await first(1);
  await choose('reviewer');await install(data);await role('reviewer');
  await install(fixture({...team,tenant:'fixture-green'}));await role('admin');
  await install(fixture({...team,account:'fixture-other'}));await role('admin');
  await install(fixture({...team,permissions:['investigate']}));await role('admin');
  await absent('.wb [data-action=tl-demo]');
  const restricted=fixture({account:team.account,permissions:[],available:['executive'],recommended:'admin',blank:true});
  await install(restricted);
  await absent('#wb-role,.tl-demos,.wb [data-action=tl-launch],.wb [href="#identity/members"],.wb [href="#inbox/team"]');
  await count('.tl-inbox-empty',1);
  assert.match(await text('.wb .page-heading'),/管理视角/);
  const audit=fixture({account:team.account,permissions:[],duties:['auditor'],available:['auditor'],recommended:'auditor'});
  await install(audit);
  await absent('#wb-role,.tl-demos,.tl-recents,.wb [data-action^=dk-],#tl-filters [data-id=mine],.wb [href="#identity/members"]');
  await count('.wb [href="#identity/audit"]',1);
  assert.match(await text('.wb-first'),/查阅记录/);
  await records();await absent('.wb [data-action^=dk-],#tl-filters [data-id=mine]');
  const legacy=fixture();delete legacy.data.inbox;
  await install(legacy);await absent('#wb-role,.wb-metrics');
  await count('#tl-list .tl-job',2);await count('#tl-detail .tl-insight',1);
  const oldBlank=fixture({scope:offline,blank:true});delete oldBlank.data.inbox;
  await install(oldBlank);await count('.tl-demos [data-action=ic-demo],.tl-demos [href="#fusion/import"]',2);await absent('.wb [href="#inbox"]');
  const incomplete=fixture({scope:offline,blank:true});incomplete.data.inbox.gaps=['来源尚未配置'];
  await install(incomplete);await count('.tl-startpage',1);await count('.wb-gaps',1);
  console.log('Team, administrator, read-only, audit, permission downgrade and legacy responses OK');

  const malformed=fixture();
  const box=malformed.data.inbox;
  box.gaps=[marker];box.truncated=true;box.roles.push('admin','__proto__',marker);
  box.items.unshift({...items[0],id:'a" onclick="alert(1)',title:'SKIP'});
  box.items.forEach(i=>Object.assign(i,{title:i.title==='SKIP'?'SKIP':marker,reason:marker,action:marker,status:marker}));
  malformed.data.desk.jobs[0].label=marker;
  malformed.data.desk.jobs[0].run='../../other';
  malformed.data.desk.jobs[0].round=marker;
  malformed.data.cases[0].source='https://other.invalid';
  malformed.data.runs[0].id='x" onclick="alert(1)';
  await install(malformed);
  await absent('.wb [data-secret],.wb [onclick],.wb a[href*=".."],.wb a[href^="http"],.wb option[value=admin],.wb .tl-recent');
  assert.ok((await text('.wb')).includes(marker));assert.doesNotMatch(await text('.wb'),/SKIP/);
  assert.match(await text('.wb-gaps summary'),/已截断/);
  const stored=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  assert.doesNotMatch(stored,/fixture|demo:|https:|192\.0\.2\.|设备归属|data-secret|核对外连/);
  for(const [name,k,value] of [['desk','scope',offline],['inbox','actor','different'],['inbox','scope',source],
      ['inbox','team',true],['inbox','demo',false],['desk','actor','other'],['desk','admin',true],['desk','roles',['auditor']]]){
    const f=fixture();f.data[name][k]=value;
    await install(f,false);await absent('.wb');assert.match(await text('#main'),/切换/);
  }
  await resetHash('#home/invalid');await install(fixture(),false);await absent('.wb');
  await resetHash('#home');
  for(const change of ['account','tenant','session','permissions','role','source','route','destroy','newer']){
    await install(fixture(team));
    await page.evaluate(k=>window.test.stale(k),change);
    if(change==='newer')assert.match(await text('.wb-first'),/新请求/);
    else await absent('.wb');
  }
  console.log('Escaped text, invalid IDs, missing data, strict hashes and discarded late requests OK');
}
