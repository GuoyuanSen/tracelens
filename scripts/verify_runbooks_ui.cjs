// NODE_PATH=<Playwright modules> node scripts/verify_runbooks_ui.cjs
// No HTTP listener or upstream service. Browser requests are fulfilled from the static tree.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright-core');
const root=path.join(__dirname,'../tracelens/static'),base='http://127.0.0.1:31260';
const now=1793600000,scope='demo://tracelens/training-v1',id=n=>n.toString(16).padStart(32,'0');
const marker='<i data-fixture="inert">合成</i>';
const local={identity:{actor:'local',roles:[]},permissions:[],config:{mode:'demo',tdp_url:'',offline:true,instance:'示例来源'}};
const blank={scope,actor:'local',team:false,demo:true,now,can_manage:true,can_export:true,items:[]};
const calls=[],errors=[],downloads=[];
let board,hold,fail,override;
const count=action=>calls.filter(c=>c.action===action).length;
const last=action=>calls.filter(c=>c.action===action).at(-1).body;
function record(i,state='published'){
  return {id:id(i),owner:board.actor,title:'交接核对 '+i,category:i%2?'运营复核':'交接记录',tags:['交接','资料'],
    situation:'两份记录结论有差异',steps:['核对来源','回看记录'],references:['OPS-'+i],expires:now+7200,state,rev:3,
    version:['retired','published'].includes(state)?1:0,versions:[],history:[{action:'create',at:now-60,actor:board.actor,note:'记录建立'}]};
}
function delay(action){
  const h={action};
  h.arrival=new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('No request for '+action)),7000);
    h.arrived=()=>{clearTimeout(timer);resolve()};
  });
  h.pending=new Promise(r=>h.release=r);
  return hold=h;
}
function fixture(action,body){
  if(action==='board'){assert.equal(body,undefined);return board}
  assert.equal(body.scope,board.scope);
  assert.equal(action==='export'?board.can_export:board.can_manage,true);
  const fields=['title','category','tags','situation','steps','references','expires'];
  const keys=(...keys)=>assert.deepEqual(Object.keys(body).sort(),['scope',...keys].sort());
  if(action==='search'){
    keys('q');assert.equal(typeof body.q,'string');
    return {items:board.items.filter(r=>r.state==='published'&&r.expires>now&&
      (!body.q||r.title.includes(body.q)||r.tags.includes(body.q.slice(1)))).map(r=>({
        id:r.id,title:r.title,version:r.version,category:r.category,score:body.q?17:0,
        summary:r.situation,matched:body.q?['标签精确匹配 +17',marker]:[]}))};
  }
  const r=action==='create'?{...record(500,'draft'),history:[],rev:0}:board.items.find(r=>r.id===body.id);
  if(action!=='create')assert.equal(body.rev,r.rev);
  if(action==='export'){
    keys('id','rev');assert.equal(r.state,'published');assert.ok(r.expires>now);
    return {markdown:'# '+r.title+'\n'+r.references.join('、')+'\n'};
  }
  if(action==='create'||action==='revise'){
    keys(...fields,...(action==='create'?[]:['id','rev','note']));
    if(action==='create')board.items.unshift(r);
    if(r.state==='published')r.versions.push({...Object.fromEntries(fields.map(k=>[k,r[k]])),version:r.version,published:now-60});
    for(const k of fields)r[k]=body[k];
    assert.ok(Number.isSafeInteger(r.expires)&&r.expires>now);
    r.state='draft';
  }else{
    keys('id','rev','confirm','note');
    assert.equal(body.confirm,true);assert.ok(body.note.trim());
    assert.equal(r.state,({submit:'draft',reject:'pending',approve:'pending',retire:'published'})[action]);
    r.state=({submit:'pending',reject:'rejected',approve:'published',retire:'retired'})[action];
    if(action==='approve')r.version++;
  }
  r.rev++;r.history.push({action,note:body.note||'新建草稿',actor:r.owner,at:now});
  return r;
}
async function api(url,body){
  try{
    assert.match(url,/^\/api\/runbooks(\/(create|revise|submit|reject|approve|retire|search|export))?$/);
    const action=url.split('/')[3]||'board';
    calls.push({action,body});
    if(action===fail){fail=null;return {error:'条目已变化，请刷新后核对。'}}
    const data=structuredClone(override||fixture(action,body));override=null;
    if(hold?.action===action){
      const h=hold;hold=null;h.arrived();await h.pending;
    }
    return {data};
  }catch(error){errors.push(error.stack);throw error}
}

// Mount the public module contract independently of the host's routing changes.
async function install(initial){
  const {createRunbooks}=await import('/runbooks.js');
  const $=id=>document.getElementById(id),state=window.fixtureState={...initial,routeVersion:0};
  const toast=message=>{$('toast').hidden=false;$('toast').textContent=message};
  const modal=(title,body)=>{
    $('dialog-content').innerHTML='<div class="dialog-header"><h2 id="dialog-title"></h2></div><div class="dialog-body">'+body+'</div>';
    $('dialog-title').textContent=title;$('dialog').showModal();
  };
  const api=async(url,body)=>{
    const result=await window.fixtureApi(url,body);
    if(result.error)throw Error(result.error);
    return result.data;
  };
  const ui=createRunbooks({state,api,modal,closeModal:()=>$('dialog').close(),toast,route});
  async function route(){
    ui.destroy();state.routeVersion++;$('main').textContent='';$('toast').hidden=true;
    try{await ui.show(...location.hash.slice(1).split('/'))}
    catch(e){$('main').textContent=e.message}
  }
  window.route=route;
  addEventListener('hashchange',route);
  async function act(btn,fn){
    if(btn.disabled)return;
    const children=[...btn.childNodes];btn.disabled=true;btn.textContent='处理中…';
    try{await fn()}finally{btn.disabled=false;btn.replaceChildren(...children)}
  }
  document.addEventListener('click',e=>{
    const btn=e.target.closest('[data-action^="kbv-"]');
    if(btn)act(btn,()=>ui.click(btn));
  });
  document.addEventListener('submit',e=>{
    e.preventDefault();
    const form=e.target,values=Object.fromEntries(new FormData(form));
    act(form.querySelector('[type=submit]'),()=>ui.submit(form,values));
  });
  await route();
}

async function verify(page){
  const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),click=s=>el(s).first().click();
  const btn=a=>'[data-action=kbv-'+a+']',tap=a=>click(btn(a));
  const submit=a=>click('#kbv-'+a+' [type=submit]'),field=k=>el('dialog [name='+k+']');
  const rows=async n=>assert.equal(await el('.kbv-table tbody tr').count(),n);
  const absent=async s=>assert.equal(await el(s).count(),0,s);
  const text=async(s,t)=>assert.ok((await el(s).first().innerText()).includes(t),s+' should include '+t);
  const reload=()=>page.evaluate(()=>window.route());
  const go=async(hash='runbooks',target='.kbv-list')=>{
    await page.evaluate(hash=>{location.hash=hash},hash);await see(target);
  };
  const detail=r=>go('runbooks/detail/'+r.id,'.kbv-log');
  const setState=patch=>page.evaluate(p=>Object.assign(window.fixtureState,p),patch);
  const search=async q=>{await el('#kbv-search input').fill(q);await submit('search');await see('#kbv-states '+btn('reset'))};
  const layout=async()=>{
    for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        const bad=await page.evaluate(theme=>{
          document.documentElement.dataset.theme=theme;
          const nodes='html,#kbv-board,.kbv-head,.kbv-list,#kbv-states,.table-wrap,.kbv-search-main,.kbv-card,.kbv-columns,.kbv-content,.kbv-modal,dialog[open]';
          return [...document.querySelectorAll(nodes)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>[e.id||e.className,e.scrollWidth-e.clientWidth]);
        },theme);
        assert.deepEqual(bad,[],JSON.stringify({width,height,theme,bad}));
      }
    }
    await page.setViewportSize({width:1280,height:720});
  };
  board=structuredClone(blank);
  await page.goto(base+'/#runbooks');await page.evaluate(install,local);
  await see('.kbv-empty');await text('.kbv-head','本人复核');await text('.kbv-head','不会共享');
  await see('a[href="#memory"]');await text('.kbv-empty','演练示例');
  await tap('create');await tap('demo');assert.equal(count('create'),0);
  const title=await field('title').inputValue();assert.ok(title);await layout();
  await tap('dismiss');await absent('dialog[open]');assert.equal(count('create'),0);
  await tap('create');assert.equal(await field('title').inputValue(),'');
  await field('title').fill('待整理内容');await tap('demo');assert.equal(await field('title').inputValue(),'待整理内容');
  await field('title').fill('');await tap('demo');
  await field('references').fill('https://example.invalid');await submit('create');
  await text('.kbv-modal .kbv-error','内部编号');assert.equal(count('create'),0);
  await field('references').fill('OPS-12，REF_22');
  const pending=delay('create');await submit('create');await pending.arrival;
  assert.ok(await el('#kbv-create button[type=submit]').isDisabled());
  await el('#kbv-create').evaluate(f=>f.requestSubmit());assert.equal(count('create'),1);
  pending.release();await see('.kbv-log');
  const draft=board.items[0];
  assert.deepEqual(last('create').references,['OPS-12','REF_22']);
  assert.ok(last('create').steps.length>1&&last('create').tags.length>1);
  assert.ok(page.url().endsWith('#runbooks/detail/'+draft.id));
  await absent(btn('approve')+','+btn('export'));
  const review=async action=>{
    const rev=draft.rev;
    await tap(action);await field('note').fill('已核对依据');await submit(action);
    assert.equal(draft.rev,rev);
    await field('confirm').check();await submit(action);
    await el('.kbv-modal').waitFor({state:'detached'});
    assert.deepEqual(last(action),{scope,id:draft.id,rev,note:'已核对依据',confirm:true});
  };
  await review('submit');await review('reject');await text('.kbv-card','已驳回');await absent(btn('submit'));
  await tap('revise');await field('note').fill('补充来源');await submit('revise');
  await see(btn('submit'));await review('submit');await review('approve');
  await see(btn('export'));await layout();
  const [download]=await Promise.all([page.waitForEvent('download'),tap('export')]);
  assert.deepEqual(last('export'),{scope,id:draft.id,rev:draft.rev});
  assert.match(download.suggestedFilename(),/-v1\.md$/);
  assert.equal(fs.readFileSync(await download.path(),'utf8'),'# '+title+'\nOPS-12、REF_22\n');
  await tap('revise');await text('.kbv-warning','转为草稿');
  await field('title').fill('第三班交接');await field('note').fill('完善说明');await submit('revise');
  await see('.kbv-versions summary');await click('.kbv-versions summary');
  await text('.kbv-versions',title);await text('.kbv-versions','REF_22');await absent(btn('export'));
  await review('submit');await review('approve');assert.equal(draft.version,2);
  await review('retire');await text('.kbv-card','已停用');await absent(btn('export')+','+btn('revise'));
  console.log('Manual draft, validation, single submission, rejection, self-review, preserved versions, export and retirement OK');

  board.items=Array.from({length:14},(_,i)=>record(i+1,['published','draft','rejected','pending','retired'][i%5]));
  const [first,second]=board.items;
  Object.assign(first,{title:marker+'T'.repeat(80),tags:['交接',marker],references:['R'.repeat(64)],
    situation:marker+'S'.repeat(700),steps:[marker,'A'.repeat(470)],category:marker+'Y'.repeat(30),
    versions:[{...record(50),title:marker}],history:[{at:now,action:'approve',note:marker,actor:board.actor}]});
  board.items[5].expires=now;
  await go();await rows(10);await absent('[data-fixture]');await layout();
  await tap('next');await rows(4);await tap('prev');await rows(10);
  await click('[data-key=expired]');await rows(1);await text('tbody','已过期');await tap('reset');
  await click('[data-key=published]');await rows(2);await tap('reset');
  await el('#kbv-category').selectOption(first.category);await rows(1);await tap('reset');
  await search('#交接');await rows(2);await text('.kbv-match','标签精确匹配');await text('.kbv-match','17');
  await absent('[data-fixture]');await layout();
  await search('没有结果');await text('.kbv-empty','未找到');await search('');await rows(2);
  await tap('reset');await rows(10);
  override={items:[{id:first.id,version:8,title:first.title,category:first.category,score:1,matched:[],summary:'其他版本'}]};
  await submit('search');await see('#kbv-search .kbv-error:not(:empty)');await absent('.kbv-match');
  const slow=delay('search');
  await el('#kbv-search input').fill('#交接');await submit('search');await slow.arrival;
  await el('#kbv-search input').fill('另一个词');slow.release();
  await see('#kbv-search [type=submit]:enabled');await absent('.kbv-match');await rows(10);
  await detail(first);await click('.kbv-versions summary');await absent('[data-fixture]');
  await text('.kbv-log',marker);await layout();await tap('revise');await layout();
  assert.equal(await field('title').inputValue(),first.title);await absent('[data-fixture]');
  await page.keyboard.press('Escape');await el('.kbv-modal').waitFor({state:'detached'});
  console.log('Paging, status and category filters, match reasons, stale queries, escaping and desktop themes OK');

  await go();await detail(board.items[5]);await absent(btn('export'));await text('.kbv-warning','有效期');
  await see(btn('revise'));await see(btn('retire'));
  board.items[3].expires=now;await go();await detail(board.items[3]);await absent(btn('approve'));await see(btn('reject'));
  await go();await detail(second);await tap('submit');await field('confirm').check();await field('note').fill('合成记录');
  fail='submit';await submit('submit');await see('.kbv-modal .kbv-error:not(:empty)');
  await text('.kbv-modal .kbv-error','刷新');
  override={...second,state:'pending',rev:second.rev+1,id:first.id};
  await submit('submit');await see('.kbv-modal .kbv-error:has-text("不符")');
  await tap('dismiss');await see(btn('submit'));
  const late=delay('submit');await tap('submit');await field('confirm').check();await field('note').fill('合成记录');
  await submit('submit');await late.arrival;await go();late.release();await see('.kbv-list');
  await absent('.kbv-modal,.kbv-log');await rows(10);

  // The same URL can belong to another session. Check before and after every operation.
  await detail(first);
  const exportHold=delay('export');await tap('export');await exportHold.arrival;
  await setState({session:'changed'});exportHold.release();await see('#toast:has-text("工作区")');
  await absent('#kbv-board');assert.equal(downloads.length,1);
  await setState({session:'fresh'});await reload();await tap('revise');
  await setState({tenant:'other'});await field('note').fill('当前个人记录');
  const before=count('revise');await submit('revise');await absent('#kbv-board,dialog[open]');assert.equal(count('revise'),before);
  await setState({tenant:''});await reload();await go();
  const read=delay('board');
  await page.evaluate(hash=>{location.hash=hash},'runbooks/detail/'+first.id);await read.arrival;
  await go();read.release();await see('.kbv-list');await absent('.kbv-log');
  const requests=count('board');
  await go('runbooks/detail/bad','main:has-text("重新选择")');assert.equal(count('board'),requests);
  await go('runbooks/detail/'+id(999),'main:has-text("未找到")');await absent('#kbv-board');
  await go();
  for(const mismatch of [{actor:'other'},{scope:'local://offline'},{team:true},{demo:false},{items:[{...first,owner:'other'}]},
      {items:[{...first,history:[{...first.history[0],actor:'other'}]}]},
      {items:[{...first,versions:[{...first.versions[0],owner:'other'}]}]},{items:[{...first,id:'bad'}]},{items:[{...first,rev:0}]},{items:[first,first]}]){
    override={...board,...mismatch};await reload();await absent('#kbv-board');
  }
  await reload();await see('.kbv-list');
  const team={account:'operator',tenant:'fixture',identity:{actor:'operator',roles:['operator']},permissions:['export'],
    config:{mode:'live',tdp_url:'https://fixture.invalid/',instance:'示例来源',offline:true}};
  await setState(team);
  board={...blank,actor:'operator',demo:false,team:true,scope:'https://fixture.invalid',items:[]};
  const live=record(100);board.items=[live];
  await reload();await text('.kbv-head','只读');await absent('#kbv-search,'+btn('create'));
  await detail(live);await see(btn('export'));await absent(btn('revise'));
  await setState({permissions:['investigate']});await reload();await absent(btn('export'));await see(btn('revise'));
  await go();await tap('create');await absent(btn('demo'));await tap('dismiss');
  board.can_manage=false;await reload();await absent('#kbv-search,'+btn('create'));
  board.can_manage=true;board.can_export=false;await setState({permissions:['investigate','export']});
  await detail(live);await absent(btn('export'));
  board.can_export=true;await setState({identity:{actor:'operator',roles:['auditor']}});await reload();
  await absent(btn('revise')+','+btn('export'));await text('.kbv-head','只读');
  await setState({identity:team.identity});
  live.expires=now+1;await reload();await see(btn('export'));await see('.kbv-warning');await absent(btn('export'));
  assert.equal(downloads.length,1);
  assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),/交接|OPS-12|data-fixture/);
  console.log('Expiry, conflicts, late reads/writes, invalid routes, actor/source/session/tenant changes and independent permissions OK');
}

(async()=>{
  let browser,page;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
    const context=await browser.newContext({viewport:{width:1280,height:720},timezoneId:'Asia/Shanghai',serviceWorkers:'block'});
    const html=fs.readFileSync(path.join(root,'index.html'),'utf8').replace(/<script[^>]*><\/script>/g,'')
      .replace('</head>','<link rel="stylesheet" href="/runbooks.css"></head>');
    await context.route('**/*',async route=>{
      try{
        const req=route.request(),url=new URL(req.url());
        assert.equal(url.origin,base);assert.equal(req.method(),'GET');
        if(url.pathname==='/')return route.fulfill({body:html,contentType:'text/html; charset=utf-8',
          headers:{'Content-Security-Policy':"default-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'"}});
        assert.match(url.pathname,/^\/[\w.-]+\.(css|svg|png|js)$/);
        return route.fulfill({path:path.join(root,url.pathname.slice(1))});
      }catch(error){errors.push(error.stack);await route.abort()}
    });
    page=await context.newPage();page.setDefaultTimeout(6000);
    page.on('pageerror',error=>errors.push(error.stack));
    page.on('console',message=>{if(message.type()==='error')errors.push(message.text())});
    page.on('download',download=>downloads.push(download.suggestedFilename()));
    await page.exposeFunction('fixtureApi',api);
    await verify(page);assert.deepEqual(errors,[]);
  }catch(error){
    console.error(error,errors,await page?.locator('body').innerText().then(t=>t.slice(-700)).catch(()=>''));
    process.exitCode=1;
  }finally{await browser?.close()}
})();
