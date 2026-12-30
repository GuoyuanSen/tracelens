// Run with playwright-core and Chrome. Every browser request is fulfilled in memory or blocked.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');

const base='http://127.0.0.1:37103';
const assets=path.join(__dirname,'../tracelens/static');
const now=1798619400;
const id=n=>(n+256).toString(16).padStart(8,'0').repeat(4);
const key=n=>id(n+100);
const demo='demo://tracelens/training-v1';
const actor='用户甲';
const titles=['支付网关修复后仍缺复测记录','生产区高权限账户申请延期','核对财务终端的异常外连','复核云存储对外访问范围'];
const make=(n,kind,prefix,filters,changes={})=>({
  id:id(n),source_id:key(n),kind,path:prefix+'/'+key(n),filters:['all',...filters],
  title:titles[n]||'网关修复 · 复测记录 '+(n+1),status:'待复测',priority:'P2',owner:actor,assignee:'林辰',
  due:now+3600*(n+1),updated:now-3600+n,summary:'工单已收到办理回执，最近一次复测未覆盖本次修复的服务。',
  reason:'缺少对应版本的复测结果，暂时无法关闭。',action:'核对回执，向经办人请求补充复测证据。',
  facts:[{label:'最近回执',value:'已完成版本升级'},{label:'报告编号',value:'TEST-'+(3100+n)}],
  supplement:false,...changes
});
function fixture(){
  const items=[
    make(0,'repair','repairs/detail',['repairs','mine','overdue','evidence'],{priority:'P1',due:now-10920,supplement:true}),
    make(1,'approval','desk/task',['mine','review','soon'],{priority:'P1',status:'待审批'}),
    make(2,'desk','desk/task',['mine','team'],{priority:'pending',due:0,status:'待领取'}),
    make(3,'cloud','cloud/detail',['soon'],{priority:'P3',status:'待复核'}),
    ...Array.from({length:22},(_,i)=>make(i+4,'repair','repairs/detail',['repairs','mine'])),
    ...['accept','respond','verify','cancel'].map((response_action,i)=>make(26+i,'supplement','inbox/item',['evidence'],
      {response_action,path:'inbox/item/'+id(26+i),status:'待补证',title:'补证单 '+i}))
  ];
  const counts=Object.fromEntries(['all','mine','review','team','repairs','overdue','soon','evidence']
    .map(k=>[k,items.filter(i=>i.filters.includes(k)).length]));
  return {team:true,demo:true,actor,scope:demo,roles:['analyst','operator','lead','reviewer','executive'],
    default_role:'analyst',items,counts,now,truncated:false,gaps:[]};
}

// The router, GET response and return from a business page are synthetic. Load the real ES module and styles.
async function install(data){
  const {createInbox}=await import('/inbox.js');
  const state={account:data.actor,identity:{actor:data.actor,scope:data.scope,lead:true,roles:[]},
    config:{mode:'demo',tdp_url:'',instance:'演练',offline:false},routeVersion:0,permissions:['investigate','automate']};
  const main=document.getElementById('main');
  const test=window.test={state,data,requests:[],messages:[],route};
  function api(url,body){
    if(url!=='/api/inbox'||body!==undefined)throw Error('Unexpected API call');
    test.requests.push(url);
    const next=structuredClone(test.data);
    if(test.pause){
      test.pause=false;
      return new Promise(resolve=>{test.release=()=>resolve(next)});
    }
    return Promise.resolve(next);
  }
  const screen=createInbox({state,route,api,toast:message=>test.messages.push(message)});
  async function route(hash){
    if(hash)history.replaceState(null,'',hash);
    screen.destroy();
    const version=++state.routeVersion;
    const [page,section,id]=location.hash.slice(1).split('/');
    if(page!=='inbox'){main.textContent='模拟业务页';return}
    try{await screen.show(page,section,id)}
    catch(error){if(state.routeVersion===version)main.textContent='错误 '+error.message}
  }
  document.addEventListener('click',async e=>{
    const btn=e.target.closest('[data-action^="ibx-"]');
    if(!btn||btn.disabled)return;
    btn.disabled=true;
    const nodes=[...btn.childNodes];
    btn.textContent='处理中…';
    try{await screen.click(btn)}finally{
      if(btn.isConnected){btn.disabled=false;btn.replaceChildren(...nodes)}
    }
  });
  document.addEventListener('submit',e=>{
    e.preventDefault();
    screen.submit(e.target,Object.fromEntries(new FormData(e.target)));
  });
  window.addEventListener('hashchange',()=>route());
  await route();
}

(async()=>{
  const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR};
  const browser=await chromium.launch({channel:'chrome',headless:true,env,
    args:['--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
  const failures=[];
  try{
    let html=(await fs.readFile(path.join(assets,'index.html'),'utf8')).replace(/<script\b[^>]*><\/script>/g,'');
    if(!html.includes('/inbox.css'))html=html.replace('</head>','<link rel="stylesheet" href="/inbox.css"></head>');
    const context=await browser.newContext({locale:'zh-CN',timezoneId:'Asia/Shanghai',serviceWorkers:'block',acceptDownloads:false});
    await context.route('**/*',async route=>{
      const r=route.request(),url=new URL(r.url());
      if(url.origin===base&&r.method()==='GET'){
        if(url.pathname==='/')return route.fulfill({contentType:'text/html',body:html});
        if(/^\/(?:[a-z_-]+\.css|(?:inbox|desk|ui)\.js|favicon\.svg)$/.test(url.pathname))
          return route.fulfill({path:path.join(assets,url.pathname.slice(1))});
      }
      failures.push('Blocked '+r.method()+' '+r.url());
      return route.abort();
    });
    const page=await context.newPage();
    page.on('pageerror',e=>failures.push(e.message));
    page.setDefaultTimeout(5000);
    await page.goto(base+'/#inbox');
    await page.evaluate(install,fixture());
    const loc=selector=>page.locator(selector);
    const go=hash=>page.evaluate(hash=>window.test.route(hash),hash);
    const detail=loc('#ibx-detail'),query=loc('#ibx-filter [name=q]');
    const button=action=>loc('[data-action="ibx-'+action+'"]');
    const select=(name,value)=>loc('#ibx-board select[name='+name+']').selectOption(value);
    const active=()=>loc('.ibx-row[aria-pressed=true]').getAttribute('data-id');
    const tab=k=>loc('#ibx-board [data-filter='+k+']');
    const count=()=>loc('#ibx-count').textContent();
    const request=loc('[data-action=request-supplement]'),handle=loc('[data-action=handle-supplement]');
    assert.equal(await loc('#main h1').textContent(),'统一待办');
    assert.equal(await count(),'30 项');
    assert.equal(await active(),id(0));
    assert.match(await detail.textContent(),/逾期 3 小时 2 分/);
    assert.match(await detail.textContent(),/TEST-3100/);
    assert.equal(await request.getAttribute('data-order'),key(0));
    assert.equal(await detail.locator('a').getAttribute('data-inbox-origin'),id(0));

    for(const theme of ['dark','light'])for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
      await page.setViewportSize({width,height});
      await page.evaluate(theme=>document.documentElement.dataset.theme=theme,theme);
      const layout=await page.evaluate(async()=>{
        await document.fonts.ready;
        await new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)));
        const rect=s=>document.querySelector(s).getBoundingClientRect();
        return {overflow:[document.documentElement,...document.querySelectorAll('#ibx-board,.ibx-tabs,#ibx-filter,.ibx-row,#ibx-detail')]
          .some(el=>el.scrollWidth>el.clientWidth+1),columns:rect('.ibx-queue').right<rect('#ibx-detail').left,
          actions:rect('#ibx-detail .button').bottom<=innerHeight,pager:rect('#ibx-pages').bottom<=innerHeight,
          visibleRows:rect('#ibx-list').height/rect('.ibx-row').height};
      });
      assert.ok(!layout.overflow&&layout.columns&&layout.actions&&layout.pager&&layout.visibleRows>=3,
        JSON.stringify({theme,width,height,layout}));
      if(process.env.IBX_PREVIEW_DIR)await page.screenshot({animations:'disabled',path:path.join(process.env.IBX_PREVIEW_DIR,theme+'-'+width+'.png')});
    }

    await button('select').nth(1).click();
    assert.equal(await active(),id(1));
    assert.equal(await request.count(),0);
    await page.keyboard.press('ArrowDown');
    assert.equal(await active(),id(2));
    assert.match(await detail.textContent(),/截止时间未知/);
    await page.keyboard.press('ArrowRight');
    assert.equal(await detail.locator('a:focus').count(),1);
    await page.keyboard.press('ArrowLeft');
    assert.equal(await loc('.ibx-row:focus').getAttribute('data-id'),id(2));
    for(const [key,n] of Object.entries(fixture().counts)){
      await tab(key).click();
      await loc('#ibx-board [data-filter='+key+'][aria-current]').waitFor();
      assert.equal(await count(),n+' 项');
    }
    await go('#inbox/mine');
    await select('kind','repair');
    await select('priority','P2');
    await query.fill('网关 林辰');
    await query.press('Enter');
    assert.equal(await count(),'22 项');
    await button('next').click();
    assert.equal(await active(),id(14));
    await button('select').nth(2).click();
    assert.equal(await active(),id(16));
    assert.equal(page.url(),base+'/#inbox/item/'+id(16));
    assert.equal(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage,history.state]).includes('林辰')),false);
    await detail.locator('[data-inbox-origin]').click();
    await loc('#main').getByText('模拟业务页').waitFor();
    await page.evaluate(()=>window.test.data.items[16].status='已收到回执');
    await go('#inbox/item/'+id(16));
    assert.equal(await active(),id(16));
    assert.match(await detail.textContent(),/已收到回执/);
    assert.equal(await query.inputValue(),'网关 林辰');
    assert.equal(await tab('mine').getAttribute('aria-current'),'page');
    assert.match(await loc('#ibx-pages').textContent(),/2 \/ 3/);
    await page.evaluate(()=>window.test.data.items.splice(16,1));
    await button('refresh').click();
    assert.match(await loc('#ibx-notice').textContent(),/已不在当前队列/);
    assert.equal(await query.inputValue(),'网关 林辰');
    assert.equal(await loc('.ibx-row[aria-pressed=true],#ibx-detail .button').count(),0);
    await loc('.ibx-row[tabindex="0"]').press('Enter');
    assert.equal(await active(),id(14));
    await button('prev').click();
    await button('reset').click();
    assert.equal(await query.inputValue(),'');
    await query.fill('ＴＬ－'+key(5).slice(0,8).toUpperCase());
    assert.equal(await active(),id(5));
    await query.fill('TEST-3103');
    assert.equal(await count(),'0 项');
    assert.equal(await detail.locator('a').count(),0);
    await go('#inbox');
    await query.fill('TEST-3103');
    assert.equal(await active(),id(3));
    await query.fill(id(1));
    assert.equal(await active(),id(1));
    await query.fill('');
    await select('order','updated');
    assert.equal(await active(),id(29));
    await select('order','due');
    assert.equal(await active(),id(0));
    await go('#inbox/item/'+id(24));
    assert.equal(await active(),id(24));
    assert.match(await loc('#ibx-pages').textContent(),/3 \/ 3/);
    assert.ok(await page.evaluate(()=>{
      const row=document.querySelector('.ibx-row[aria-pressed=true]').getBoundingClientRect();
      const list=document.querySelector('#ibx-list').getBoundingClientRect();
      return row.top>=list.top-1&&row.bottom<=list.bottom+1;
    }));
    for(const n of [26,27,28,29]){
      await go('#inbox/item/'+id(n));
      assert.equal(await handle.getAttribute('data-order'),key(n));
      assert.equal(await detail.locator('a').count(),0);
      assert.equal(await request.count(),0);
    }

    // The business order ID and Desk task ID are intentionally different.
    await page.evaluate(job=>{
      Object.assign(test.data.items[4],{assignee:test.data.actor,path:'desk/task/'+job,title:'整改工单 · '+test.data.items[4].source_id.slice(0,8)});
      test.data.items.at(-1).order_path=test.data.items[0].path;
    },id(888));
    await go('#inbox/item/'+id(4));
    assert.equal(await detail.locator('a').getAttribute('href'),'#desk/task/'+id(888));
    assert.equal(await request.count(),0);
    await go('#inbox/item/'+id(29));
    assert.equal(await detail.locator('a').getAttribute('href'),'#repairs/detail/'+key(0));
    assert.equal(await handle.count(),1);
    await page.evaluate(()=>test.data.items.at(-1).order_path='repairs/detail/'+'f'.repeat(32));
    await go('#inbox/item/'+id(29));
    assert.equal(await detail.locator('a').count(),0);

    const routes={desk:'desk/task',approval:'desk/task',repair:'repairs/detail',exception:'exceptions/detail',
      recurrence:'recurrences/detail',asset:'assets/detail',access:'access/detail',cloud:'cloud/detail',
      incident:'incidents',change:'changes/detail',integration:'integrations/detail'};
    const all=Object.entries(routes).map(([kind,prefix],n)=>make(n,kind,prefix,['mine']));
    await page.evaluate(items=>test.data.items=items,all);
    for(const row of all){
      await go('#inbox/item/'+row.id);
      assert.equal(await detail.locator('a').getAttribute('href'),'#'+row.path);
    }
    await page.setViewportSize({width:1280,height:720});
    await page.evaluate(()=>{
      const long='ABCDE'.repeat(90);
      Object.assign(test.data.items[0],{title:long,reason:long,assignee:long,facts:[{label:long,value:long}]});
    });
    await go('#inbox/item/'+id(0));
    assert.ok(await page.evaluate(()=>[document.documentElement,...document.querySelectorAll('#ibx-detail,.ibx-row')]
      .every(el=>el.scrollWidth<=el.clientWidth+1)));
    await page.evaluate(()=>test.data.items[0].source_id='not-an-id');
    await go('#inbox');
    assert.match(await loc('#main').textContent(),/数据不完整/);
    await page.evaluate(data=>test.data=data,fixture());
    const before=await page.evaluate(()=>test.requests.length);
    for(const hash of ['#inbox/constructor','#inbox/evil','#inbox/','#inbox/item/'+id(0)+'/x',
      '#inbox/mine/extra','#inbox/item/%2F','#inbox/item/abcdef','#inbox/team?q=leak']){
      await go(hash);
      assert.match(await loc('#main').textContent(),/地址无效/);
    }
    assert.equal(await page.evaluate(()=>test.requests.length),before);
    const injection='<img src=x onerror=alert(1)>';
    await page.evaluate(s=>{
      Object.assign(test.data.items[0],{title:s,action:s,reason:s,facts:[{label:s,value:s}]});
      Object.assign(test.data,{gaps:[s],truncated:true});
    },injection);
    for(const path of ['https://example.invalid','javascript:alert(1)','//evil.invalid','cases/raw/'+key(0),
      'repairs/detail/'+key(1),'repairs/detail/'+key(0)+'?x=y','repairs/detail/'+key(0)+'/..']){
      await page.evaluate(p=>test.data.items[0].path=p,path);
      await go('#inbox/item/'+id(0));
      assert.equal(await detail.locator('a,button').count(),0);
      assert.equal(await loc('#ibx-board img').count(),0);
    }
    assert.ok((await detail.textContent()).includes(injection));
    assert.match(await loc('.ibx-gaps').textContent(),/已截断/);
    await page.evaluate(data=>{
      test.data=data;
      test.data.items[0].supplement='true';
      test.data.items[26].response_action='constructor';
    },fixture());
    await go('#inbox');
    assert.equal(await request.count(),0);
    await go('#inbox/item/'+id(26));
    assert.equal(await handle.count(),0);
    await go('#inbox/item/'+id(555));
    assert.match(await loc('#ibx-notice').textContent(),/不可见/);

    await page.evaluate(data=>{
      test.data={...data,team:true,roles:['auditor']};
      Object.assign(test.state,{account:data.actor,tenant:'A',session:'stub',identity:{actor:data.actor,lead:false,roles:['auditor']}});
    },fixture());
    await go('#inbox');
    assert.equal(await tab('team').count(),0);
    assert.match(await loc('.ibx-head').textContent(),/只读/);
    assert.equal(await request.count(),0);
    await go('#inbox/item/'+id(26));
    assert.equal(await handle.count(),0);
    await go('#inbox/team');
    assert.match(await loc('#main').textContent(),/无团队队列权限/);

    await page.evaluate(()=>{
      test.data.roles=['lead'];
      test.state.identity={actor:test.data.actor,lead:true,roles:['lead']};
      test.state.permissions=['investigate','automate'];
    });
    await go('#inbox/team');
    assert.equal(await count(),'1 项');
    await go('#inbox');
    for(const patch of [{tenant:'B'},{org_id:'new'},{session:'new'},{permissions:[]}]){
      await query.fill('TEST-3100');
      await page.evaluate(patch=>Object.assign(test.state,patch),patch);
      await go('#inbox');
      assert.equal(await query.inputValue(),'');
    }
    assert.equal(await request.count(),0);
    await page.evaluate(()=>{
      test.state.account=test.state.identity.actor=test.data.actor='用户乙';
      test.state.config={mode:'live',tdp_url:'',offline:true};
      test.data.demo=false;
      test.data.scope='local://offline';
    });
    await go('#inbox');
    assert.match(await loc('.ibx-head').textContent(),/离线/);
    await page.evaluate(()=>test.data.scope='https://other.invalid');
    await go('#inbox');
    assert.match(await loc('#main').textContent(),/切换/);
    await page.evaluate(()=>{test.data.scope='local://offline';test.data.actor='用户甲'});
    await go('#inbox');
    assert.match(await loc('#main').textContent(),/切换/);
    await page.evaluate(()=>{
      test.data.actor=test.state.account;
      test.data.items[0].title='过期响应';
      test.pause=true;
      test.first=test.route('#inbox');
    });
    await page.evaluate(()=>test.data.items[0].title='新响应');
    await go('#inbox/mine');
    await page.evaluate(async()=>{test.release();await test.first});
    assert.match(await detail.textContent(),/新响应/);
    assert.doesNotMatch(await loc('#main').textContent(),/过期响应/);
    await page.evaluate(async()=>{
      test.pause=true;
      const pending=test.route('#inbox');
      test.state.config.instance='new';
      test.release();await pending;
    });
    assert.equal(await loc('#ibx-board').count(),0);
    await go('#inbox');
    await page.evaluate(()=>{
      test.state.identity.roles=['auditor'];
      document.querySelector('[data-inbox-origin]').click();
    });
    assert.equal(await loc('#ibx-board').count(),0);
    assert.equal(page.url(),base+'/#inbox');
    await page.evaluate(()=>{
      test.state.account=undefined;
      test.state.identity.roles=[];
      test.data.team=false;
      test.data.roles=['analyst','lead','reviewer','operator','executive'];
      test.data.items=[];
    });
    await go('#inbox');
    assert.equal(await tab('team').count(),0);
    assert.match(await loc('.ibx-empty').textContent(),/暂无待办/);
    assert.deepEqual(failures,[]);
    console.log('Inbox UI passed: 6 desktop layouts, queue, return context, permissions, routing and stale responses.');
  }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
