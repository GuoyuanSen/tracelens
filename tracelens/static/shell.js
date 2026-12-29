import {icon,esc,stamp,badge} from './ui.js';

const $=id=>document.getElementById(id);
const themeKey='tracelens.ui.theme.v1';
const railKey='tracelens.ui.collapsed.v1';
const prefsKey='tracelens.ui.navigation.v1';
const teamKey=prefsKey+'.team';

// All navigation surfaces use the same list. Only literal feature paths from this
// list may be pinned or remembered, never a URL from the address bar or an API.
export function navigation(state){
  const team=!!state.account,admin=team&&state.identity.admin;
  const audit=state.identity.roles.includes('auditor');
  const can=k=>!team||state.permissions.includes(k);
  const investigate=can('investigate')&&!audit,automate=investigate&&can('automate');
  const groups=[],features=new Map();
  function group(key,title,links,shortcuts=[],branches=[]){
    function entries(rows,branch){
      return rows.filter(Boolean).map(([path,name])=>{
        const feature={path,name,key,title,branch};
        features.set(path,feature);
        return feature;
      });
    }
    const direct=entries(links);
    const nested=branches.map(([id,label,rows])=>({id,label,items:entries(rows,{id,label})})).filter(b=>b.items.length);
    const items=direct.concat(nested.flatMap(b=>b.items));
    entries(shortcuts);
    if(items.length)groups.push({key,title,direct,nested,items});
  }
  group('home','工作台',[['home','工作台'],['hub','运营概览']]);
  group('alert','事件中心',[['incidents','智能事件中心'],investigate&&['overview','告警总览'],['remedy','处置验证']]);
  group('cases','调查中心',[['cases','调查档案'],['copilot','调查助手'],investigate&&['agent','自主调查'],investigate&&['collab','协同调查']]);
  group('monitor','资产与风险',[['chain','资产画像与攻击链'],['correlations','跨平台关联'],['assets','资产治理'],['access','身份风险与权限治理'],['cloud','云与容器治理']],[],[
    ['risk','漏洞与例外',[['vulns','漏洞管理中心'],['vulns/triage','AI 漏洞研判'],['recurrences','复发检测'],['exceptions','风险接受与例外']]],
    ['repair','整改与变更',[['vulns/plans','AI 修复中心'],['repairs','整改工单'],['rollouts','自动化整改'],['integrations','集成中心'],['changes','变更观察']]]
  ]);
  group('intel','威胁情报',[['intel','情报中心'],['fusion','证据关联'],['graph','关系图谱'],automate&&['exchange','情报交换'],['memory','知识库'],['runbooks','运营知识库']],
    [['memory/history','历史案例'],investigate&&['fusion/import','导入日志']]);
  group('playbooks','自动化',[automate&&['playbooks','剧本中心'],['autonomy','自主安全运营'],['orchestration','Agent 编排'],automate&&['market','模板市场'],
    ['playbooks/runs','执行中心'],automate&&['playbooks/triggers','自动触发'],automate&&['watch','持续值守']],
    [automate&&['playbooks/review','人工复核模板'],automate&&['playbooks/new','新建剧本']]);
  group('users','团队协作',[['desk','协作中心'],['desk/board',team?'团队看板':'任务看板'],['desk/review','审批中心'],['desk/notices','站内通知'],['desk/audit','操作审计']],
    [['desk/mine','我的待办'],['desk/issued','我发起的'],['desk/metrics','协作统计']]);
  group('ops','运营分析',[['ops','运营总览'],['value','价值驾驶舱'],['mssp','客户运营'],['evaluation','评估中心']],
    [['ops/team','团队效率'],['ops/nodes','耗时热力图'],['ops/trends','趋势与报表'],['evaluation/replay','任务回放'],investigate&&['evaluation/compare','效果对比']]);
  group('settings','系统管理',[['system','系统检查'],['readiness','运行诊断'],team&&['identity',admin?'企业管理':'账号与安全'],can('configure')&&['sources','数据源'],
    can('configure')&&['settings','连接设置'],can('configure')&&['management','Agent 与模型'],can('mcp')&&['mcp','MCP 管理'],['about','关于 TraceLens']],
    [can('configure')&&['management/models','模型管理'],team&&['identity/sessions','登录会话'],admin&&['identity/members','组织与成员'],
      admin&&['identity/roles','角色权限'],admin&&['identity/source','身份源配置'],admin&&state.tenant&&['identity/subscription','套餐与用量'],
      team&&(admin||audit)&&['identity/audit','安全审计']]);
  return {groups,features,investigate,automate};
}

function applyTheme(theme){
  document.documentElement.dataset.theme=theme==='light'?'light':'dark';
  const label=theme==='light'?'切换到深色':'切换到浅色';
  $('tl-theme').innerHTML=icon(theme==='light'?'moon':'sun');
  $('tl-theme').title=label;$('tl-theme').setAttribute('aria-label',label);
}

function userContext(state){
  const {actor,admin,roles}=state.identity;
  return JSON.stringify([state.account,state.tenant,state.org??state.organization,state.org_id,state.session,actor,admin,roles,state.permissions]);
}

// Team preferences live only in this tab, partitioned by login and tenant.
// No account names, tenant identifiers or tokens are written to web storage.
async function preferenceKey(state){
  if(!state.account)return prefsKey;
  if(!crypto.subtle||!state.token)return null;
  const bytes=new TextEncoder().encode(JSON.stringify([state.tenant,state.org,state.account,state.identity.actor,state.token]));
  const hash=await crypto.subtle.digest('SHA-256',bytes);
  return prefsKey+'.'+Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('');
}

export function createShell({state,api,modal,closeModal,toast}){
  const top=$('primary'),sub=$('secondary'),pin=$('tl-pin'),toggle=$('tl-collapse'),tip=$('tl-nav-tip');
  const desktop=matchMedia('(min-width: 991px)');
  const positions=new Map(),sections=new Set();
  let cache,activeCase,previous='',context,menu,current,selected,expanded='',branch,compact=false;
  let favorites=[],recent=[],storageKey,loading;
  try{
    applyTheme(localStorage.getItem(themeKey));
    compact=localStorage.getItem(railKey)==='1';
  }catch{applyTheme('dark')}
  $('quick-find').innerHTML=icon('search')+'<span>搜索</span><kbd>'+(navigator.platform.includes('Mac')?'⌘':'Ctrl')+' K</kbd>';
  $('system-link').innerHTML=icon('settings');
  document.querySelector('.tl-skip').onclick=e=>{e.preventDefault();$('main').focus()};

  function save(){
    if(!storageKey)return;
    try{
      if(state.account){
        // A switch replaces the previous login's preferences in this tab.
        sessionStorage.setItem(teamKey,JSON.stringify({owner:storageKey,favorites,recent}));
      }else{
        localStorage.setItem(storageKey,JSON.stringify(favorites));
        sessionStorage.setItem(storageKey+'.recent',JSON.stringify(recent));
      }
    }catch{storageKey=null}
  }
  function read(store,key){
    try{
      return JSON.parse(window[store].getItem(key));
    }catch{/* Private windows may disable storage. */}
    return null;
  }
  function authorized(keys){
    return Array.isArray(keys)?[...new Set(keys.filter(k=>menu.features.has(k)&&k!=='home'))]:[];
  }
  async function loadPreferences(){
    const owner=context;
    const key=await preferenceKey(state).catch(()=>null);
    if(!key||context!==owner)return;
    storageKey=key;
    if(state.account){
      const prefs=read('sessionStorage',teamKey);
      if(prefs?.owner===key){
        favorites=authorized(prefs.favorites);
        recent=authorized(prefs.recent).slice(0,6);
      }
    }else{
      favorites=authorized(read('localStorage',key));
      recent=authorized(read('sessionStorage',key+'.recent')).slice(0,6);
    }
    if(favorites.length)sections.add('favorites');
    save();
    paint();revealCurrent();
  }
  function changeUser(next){
    reset();
    context=next;
    menu=navigation(state);
    favorites=[];recent=[];storageKey=null;sections.clear();
    loading=loadPreferences();
  }
  function reset(){
    activeCase=null;positions.clear();previous='';cache=null;
    $('tl-context').replaceChildren();
    if($('tl-query')){closeModal();$('dialog-content').replaceChildren()}
  }
  function setCompact(value){
    compact=value;
    try{localStorage.setItem(railKey,compact?'1':'0')}catch{/* In-memory preference. */}
  }
  function favoriteButton(item){
    const on=favorites.includes(item.path),label=(on?'取消收藏':'收藏')+'「'+item.name+'」';
    return `<button type="button" data-favorite="${item.path}" aria-pressed="${on}" aria-label="${label}" title="${label}">${icon('star')}</button>`;
  }
  function row(item,shortcut=false){
    const hub=item.path==='hub',fixed=hub&&!shortcut;
    const active=!shortcut&&selected===item.path&&(fixed||(!compact&&expanded===item.key&&(!item.branch||branch===item.branch.id)));
    return `<div class="tl-nav-row${fixed?' hub-nav':''}"><a href="#${item.path}" ${shortcut?'':`data-nav="${item.path}"`} ${active?'class="active" aria-current="page"':''}
      ${fixed?`aria-label="${item.name}" data-label="${item.name}"`:''}>
      ${hub?icon('overview'):shortcut?icon(item.key):''}<span>${item.name}</span></a>${favoriteButton(item)}</div>`;
  }
  function groupButton(key,title,open,count=''){
    const active=current?.key===key;
    return `<button type="button" class="tl-category${active?' is-current':''}" data-group="${key}" data-label="${title}"
      aria-label="${title}" aria-expanded="${open}" aria-controls="tl-group-${key}" ${active&&!open?'aria-current="location"':''}>
      ${icon(key==='favorites'?'star':key==='recent'?'clock':key)}<span>${title}</span>${count!==''?`<small>${count}</small>`:''}${icon('chevron')}</button>`;
  }
  function collection(key,title,items,empty){
    const show=!compact&&sections.has(key);
    return groupButton(key,title,show,items.length)+`<div class="tl-nav-items tl-collection" id="tl-group-${key}" ${show?'':'hidden'}>
      ${items.map(path=>row(menu.features.get(path),true)).join('')||`<p>${empty}</p>`}
      ${key==='recent'&&items.length?'<button type="button" id="tl-clear">清空最近访问</button>':''}</div>`;
  }
  function branchMenu({id,label,items},visible){
    const open=branch===id,active=current?.branch?.id===id;
    return `<button type="button" class="tl-branch${active?' is-current':''}" data-branch="${id}"
      aria-expanded="${open}" aria-controls="tl-branch-${id}" aria-label="${label}" title="${items.map(i=>i.name).join('、')}"
      ${visible&&active&&!open?'aria-current="location"':''}><span>${label}</span><small>${items.length}</small>${icon('chevron')}</button>
      <div class="tl-branch-items" id="tl-branch-${id}" ${open?'':'hidden'}>${items.map(item=>row(item)).join('')}</div>`;
  }
  function sidebar(){
    const label=compact?'展开导航':'收起导航';
    toggle.setAttribute('aria-expanded',String(!compact));
    toggle.title=toggle.dataset.label=label;toggle.setAttribute('aria-label',label);
    toggle.innerHTML=icon('sidebar')+`<span>${label}</span>`;
    top.innerHTML=`<a data-nav="home" href="#home" class="tl-category${selected==='home'?' active':''}" aria-label="工作台" data-label="工作台"
        ${selected==='home'?'aria-current="page"':''}>${icon('home')}<span>工作台</span></a>
      ${row(menu.features.get('hub'))}
      ${collection('favorites','常用收藏',favorites,'点击功能旁的星标即可收藏')}
      ${collection('recent','最近访问',recent,'暂无访问记录')}
      <div class="tl-separator"></div>`+
      menu.groups.slice(1).map(({key,title,direct,nested})=>{
        const open=!compact&&expanded===key;
        return groupButton(key,title,open)+`<div class="tl-nav-items" id="tl-group-${key}" ${open?'':'hidden'}>
          ${direct.map(item=>row(item)).join('')}${nested.map(b=>branchMenu(b,open)).join('')}</div>`;
      }).join('');
  }
  function narrowNav(actions){
    const group=menu.groups.find(g=>g.key===current?.key);
    const tab=(path,title,active)=>`<a data-nav="${path}" href="#${path}" ${active?'class="active" aria-current="page"':''}>${title}</a>`;
    top.innerHTML=menu.groups.slice(0,-1).map(g=>g.key==='home'?
      g.items.map(i=>tab(i.path,i.name,selected===i.path)).join(''):tab(g.items[0].path,g.title,group===g)).join('');
    sub.hidden=!group||group.key==='home'||location.hash.startsWith('#case/');
    sub.innerHTML=sub.hidden?'':`<div class="tl-sub">${group.items.map(i=>`<a href="#${i.path}" ${i.path===selected?'class="active" aria-current="page"':''}>${i.name}</a>`).join('')}${actions}</div>`;
    const link=sub.querySelector('.active');
    if(link)link.parentNode.scrollLeft=link.offsetLeft-link.parentNode.offsetLeft-80;
  }
  function reveal(el){
    if(!el||!el.offsetHeight)return;
    const rect=el.getBoundingClientRect(),bounds=top.getBoundingClientRect();
    if(rect.top<bounds.top)top.scrollTop+=rect.top-bounds.top-6;
    else if(rect.bottom>bounds.bottom)top.scrollTop+=rect.bottom-bounds.bottom+6;
  }
  function paint(){
    if(!menu)return;
    const focus=top.contains(document.activeElement)?document.activeElement:null;
    const section=focus?.closest('.tl-nav-items')?.id;
    const scroll=top.scrollTop;
    tip.hidden=true;
    document.body.classList.toggle('tl-compact',desktop.matches&&compact);
    $('system-link').classList.toggle('active',current?.key==='settings');
    const actions=current?.key==='cases'&&current.path!=='cases'&&menu.investigate?
      `<button class="tl-link" data-action="tl-launch">${icon('plus')} 发起调查</button>`:
      activeCase&&current?.key==='intel'?`<a class="tl-back" href="${esc(activeCase)}">← 返回调查</a>`:'';
    $('tl-context').innerHTML=desktop.matches?actions:'';
    $('tl-crumb').innerHTML=current?`${current.title===current.name?'':`<span>${current.title}</span>${icon('chevron')}`}<strong>${current.name}</strong>`:'TraceLens';
    pin.hidden=!current||current.path==='home';
    if(!pin.hidden){
      pin.innerHTML=icon('star');
      pin.dataset.favorite=current.path;
      const on=favorites.includes(current.path);
      pin.setAttribute('aria-pressed',String(on));
      pin.title=(on?'取消收藏':'收藏')+'「'+current.name+'」';pin.setAttribute('aria-label',pin.title);
    }
    if(!desktop.matches){narrowNav(actions);return}
    sub.hidden=true;sub.replaceChildren();
    sidebar();
    top.scrollTop=scroll;
    if(focus){
      const {group,branch,favorite}=focus.dataset,link=focus.getAttribute('href');
      const container=section?$(section):top;
      const selector=group?`[data-group="${group}"]`:branch?`[data-branch="${branch}"]`:
        favorite?`[data-favorite="${favorite}"]`:link?`a[href="${link}"]`:'#tl-clear';
      const replacement=container?.querySelector(selector);
      replacement?.focus({preventScroll:true});
    }
  }
  function revealCurrent(){
    if(!desktop.matches)return;
    const active=top.querySelector('[aria-current]');
    const group=active?.closest('.tl-nav-items');
    if(group&&group.offsetHeight+60<top.clientHeight){
      reveal(group);
      reveal(group.previousElementSibling);
    }
    reveal(active);
  }
  function sync(page,id){
    const next=userContext(state);
    if(context!==next)changeUser(next);
    const hash=location.hash||'#home',changed=previous!==hash;
    if(previous)positions.set(previous,window.scrollY);
    if(positions.size>64)positions.delete(positions.keys().next().value);
    previous=hash;
    const root=page==='case'?'cases':page||'home';
    const path=page==='playbooks'&&id==='run'?'playbooks/runs':root+'/'+id;
    current=menu.features.get(path)||menu.features.get(root);
    const group=menu.groups.find(g=>g.key===current?.key);
    selected=group?.items.find(i=>i.path===current.path)?.path||root;
    if(changed){
      expanded=root==='home'?'alert':group?.key;
      branch=current?.branch?.id;
    }
    document.title=(page==='case'?'调查详情':current?.name||'工作区')+' · TraceLens 威胁透镜';
    const badge=$('connection-badge');
    if(menu.features.has('sources'))badge.href='#sources';
    else{badge.removeAttribute('href');badge.title=badge.textContent}
    paint();
    if(changed)revealCurrent();
  }
  function rememberCase(c,snap,tab){activeCase=`#case/${c.id}/${tab}/${snap.id}`}
  async function restore(version,{scroll=true}={}){
    if(version!==state.routeVersion)return;
    const y=positions.get(location.hash||'#home')||0;
    if(scroll)requestAnimationFrame(()=>{if(version===state.routeVersion)window.scrollTo(0,y)});
    if(context!==userContext(state))sync(...location.hash.slice(1).split('/'));
    await loading;
    if(version!==state.routeVersion||!current||current.path==='home'||$('main').querySelector('.callout.error'))return;
    if(recent[0]!==current.path){
      recent=[current.path,...recent.filter(k=>k!==current.path)].slice(0,6);
      save();paint();revealCurrent();
    }
  }

  toggle.onclick=()=>{if(menu){setCompact(!compact);paint();revealCurrent()}};
  function showGroup(button,open){
    const {group:key,branch:id}=button.dataset;
    if(compact)setCompact(false);
    if(id)branch=open?id:null;
    else if(key==='favorites'||key==='recent'){
      if(open)sections.add(key);else sections.delete(key);
    }else{
      expanded=open?key:'';
      branch=open&&current?.key===key?current.branch?.id:null;
    }
    paint();
    const heading=top.querySelector(id?`[data-branch="${id}"]`:`[data-group="${key}"]`);
    heading.focus({preventScroll:true});
    if(open)reveal(heading.nextElementSibling);
    reveal(heading);
  }
  top.onclick=e=>{
    const button=e.target.closest('[data-group],[data-branch]');
    if(button)showGroup(button,button.getAttribute('aria-expanded')!=='true');
    if(e.target.id==='tl-clear'){
      recent=[];save();paint();
      top.querySelector('[data-group="recent"]').focus();
    }
  };
  document.querySelector('.tl-header').addEventListener('click',async e=>{
    const button=e.target.closest('[data-favorite]');
    if(!button)return;
    await loading;
    const key=button.dataset.favorite;
    if(!button.isConnected||!menu.features.has(key))return;
    const remove=favorites.includes(key);
    favorites=remove?favorites.filter(k=>k!==key):[key,...favorites];
    if(!remove)sections.add('favorites');
    const source=button.closest('.tl-nav-items')?.id;
    save();paint();
    if(source){
      const list=$(source);
      const target=list.querySelector(`[data-favorite="${key}"]`)||list.previousElementSibling;
      target.focus({preventScroll:true});reveal(target);
    }
    if(!source)revealCurrent();
    if(!storageKey)toast('当前环境仅在此页面保留导航偏好。');
  });
  top.onkeydown=e=>{
    if(!desktop.matches||e.altKey||e.metaKey||e.ctrlKey)return;
    const button=e.target.closest('[data-group],[data-branch]');
    const parent=e.target.closest('.tl-branch-items,.tl-nav-items')?.previousElementSibling;
    const row=e.target.closest('.tl-nav-row');
    if(['ArrowUp','ArrowDown','Home','End'].includes(e.key)){
      e.preventDefault();
      const links=[...top.querySelectorAll('.tl-category,.tl-branch,a,#tl-clear')].filter(a=>a.offsetHeight);
      const i=links.indexOf(row?.querySelector('a')||e.target);
      const index=({Home:0,End:links.length-1,ArrowDown:i+1,ArrowUp:i-1})[e.key];
      const link=links[(index+links.length)%links.length];
      link.focus({preventScroll:true});reveal(link);
    }else if(e.key==='ArrowRight'&&button){
      e.preventDefault();
      if(button.getAttribute('aria-expanded')!=='true')showGroup(button,true);
      else button.nextElementSibling.querySelector('a')?.focus();
    }else if(e.key==='ArrowRight'&&row){
      e.preventDefault();row.querySelector('[data-favorite]').focus();
    }else if(e.key==='ArrowLeft'||e.key==='Escape'){
      if(row&&e.target.matches('[data-favorite]')){e.preventDefault();row.querySelector('a').focus()}
      else if(button?.getAttribute('aria-expanded')==='true'){e.preventDefault();showGroup(button,false)}
      else if(parent){e.preventDefault();parent.focus()}
    }
  };
  const rail=document.querySelector('.tl-rail');
  function hint(e){
    const item=e.target.closest('[data-label]');
    if(!desktop.matches||!compact||!item)return;
    const rect=item.getBoundingClientRect();
    tip.textContent=item.dataset.label;
    tip.style.top=Math.min(innerHeight-38,Math.max(6,rect.top+(rect.height-32)/2))+'px';
    tip.hidden=false;
  }
  rail.addEventListener('focusin',hint);
  rail.addEventListener('mouseover',hint);
  rail.addEventListener('focusout',()=>tip.hidden=true);
  rail.addEventListener('mouseout',()=>tip.hidden=true);
  top.onscroll=()=>tip.hidden=true;
  desktop.addEventListener('change',paint);
  window.addEventListener('resize',revealCurrent);
  // A login in another tab can replace a Team session without a tenant switch.
  // Keep the old page covered until the active identity has been checked.
  window.addEventListener('pagehide',e=>{
    if(e.persisted&&state.account)document.body.classList.add('tl-checking');
  });
  window.addEventListener('pageshow',e=>{
    if(e.persisted&&state.account&&!state.tenant)location.replace('/');
  });
  let checkVersion=0;
  async function verifyAccount(){
    if(!state.account||!menu)return;
    const version=++checkVersion;
    document.body.classList.add('tl-checking');
    if(document.hidden)return;
    $('tl-check').textContent='正在确认当前账号…';
    try{
      const boot=await api('/api/bootstrap');
      if(version!==checkVersion)return;
      if(boot.token!==state.token||!boot.identity||userContext(boot)!==context){
        location.replace('/');return;
      }
      if(!document.hidden)document.body.classList.remove('tl-checking');
    }catch{
      if(version!==checkVersion)return;
      closeModal();
      $('tl-check').textContent='未能确认当前账号，点击重试';
    }
  }
  $('tl-check').onclick=verifyAccount;
  document.addEventListener('visibilitychange',verifyAccount);

  async function search(opener){
    if(!menu||$('dialog').open)return;
    const serial=state.routeVersion,owner=context,hash=location.hash;
    modal('全局搜索',`<div class="tl-search"><input type="search" id="tl-query" role="combobox" aria-controls="tl-results"
      aria-expanded="true" aria-autocomplete="list" aria-label="搜索功能、对象或任务" aria-describedby="tl-search-help"
      placeholder="输入功能、IP、域名或任务编号，可用空格分词" autocomplete="off" maxlength="160">
      <div class="tl-search-tools"><div role="group" aria-label="搜索范围" id="tl-search-scope">
        <button type="button" data-filter="all" aria-pressed="true">全部</button>
        <button type="button" data-filter="features" aria-pressed="false">功能</button>
        <button type="button" data-filter="records" aria-pressed="false">档案与任务</button>
      </div><small id="tl-search-status" role="status"></small></div>
      <div id="tl-results" role="listbox" aria-busy="false" aria-label="搜索结果"></div>
      <small id="tl-search-help">↑ ↓ 选择　Enter 打开　Esc 关闭</small></div>`);
    const dialog=$('dialog'),input=$('tl-query'),results=$('tl-results'),filters=$('tl-search-scope');
    const valid=()=>serial===state.routeVersion&&hash===location.hash&&input.isConnected&&dialog.open&&owner===userContext(state);
    let at=0,filter='all',timer,started=false,loaded=false,incomplete=false;
    dialog.addEventListener('close',function cleanup(){
      // A queued close from an earlier dialog can arrive after this search opens.
      if(dialog.open&&input.isConnected)return;
      dialog.removeEventListener('close',cleanup);
      clearTimeout(timer);
      if(dialog.open)return;
      if(input.isConnected)$('dialog-content').replaceChildren();
      if(opener?.isConnected&&serial===state.routeVersion&&document.activeElement===document.body)opener.focus({preventScroll:true});
    });
    const normalize=text=>text.normalize('NFKC').toLowerCase();
    const result=(path,name,type)=>({path,name,type,text:normalize(`#${path} ${name} ${type}`)});
    const paths=[...new Set([...favorites,...recent,...menu.features.keys()])];
    const features=paths.map(path=>{
      const item=menu.features.get(path);
      const from=favorites.includes(path)?'常用收藏 · ':recent.includes(path)?'最近访问 · ':'';
      const row=result(path,item.name,from+item.title+(item.branch?' / '+item.branch.label:''));
      row.label=normalize(item.name).replace(/\s+/g,'');
      return row;
    });
    const records=[];
    function choose(index){
      const rows=results.querySelectorAll('a');
      if(!rows.length){input.removeAttribute('aria-activedescendant');return}
      const old=results.querySelector('.chosen');
      if(old){old.classList.remove('chosen');old.setAttribute('aria-selected','false')}
      at=(index+rows.length)%rows.length;
      rows[at].classList.add('chosen');rows[at].setAttribute('aria-selected','true');
      input.setAttribute('aria-activedescendant',rows[at].id);
      rows[at].scrollIntoView({block:'nearest'});
    }
    function paintResults(){
      clearTimeout(timer);
      const word=normalize(input.value.trim()),terms=word.split(/\s+/);
      const includeRecords=filter==='records'||(filter==='all'&&!!word);
      const busy=includeRecords&&!loaded;
      // Opening the feature list or navigating immediately needn't read the full library and desk.
      if(busy&&!started)timer=setTimeout(loadRecords,180);
      const matches=row=>terms.every(term=>row.text.includes(term)||row.label?.includes(term));
      const list=filter==='records'?[]:features.filter(matches);
      // Prefer a feature's own name to a match in its parent category.
      if(word){
        const rank=row=>row.label===word||row.path===word?0:terms.every(t=>row.label.includes(t))?1:2;
        list.sort((a,b)=>rank(a)-rank(b));
      }
      const limit=Math.max(50,list.length);
      let more=false;
      if(includeRecords)for(const record of records){
        if(!matches(record))continue;
        if(list.length>=limit){more=true;break}
        list.push(record);
      }
      results.setAttribute('aria-busy',String(busy));
      $('tl-search-status').textContent=busy?'正在查找档案与任务…':includeRecords&&incomplete?'部分记录不可用':
        more?'仅显示前 '+limit+' 项，请补充关键词':list.length+' 项';
      results.innerHTML=list.map(({path,name,type},i)=>`<a href="#${esc(path)}" role="option" id="tl-option-${i}" tabindex="-1" aria-selected="false"><span>${esc(name)}</span><small>${esc(type)}</small></a>`).join('')||
        (busy?'':'<p class="op-hint">当前范围内未找到匹配项</p>');
      choose(at);
    }
    filters.onclick=e=>{
      if(!e.target.dataset.filter)return;
      filter=e.target.dataset.filter;
      for(const b of filters.children)b.setAttribute('aria-pressed',String(b===e.target));
      at=0;input.focus();paintResults();
    };
    input.oninput=()=>{at=0;paintResults()};
    input.onkeydown=e=>{
      if(e.isComposing)return;
      if(['ArrowUp','ArrowDown','Enter','Escape'].includes(e.key))e.preventDefault();
      if(e.key==='Escape')closeModal();
      if(e.key==='Enter')results.querySelector('.chosen')?.click();
      if(e.key==='ArrowUp'||e.key==='ArrowDown')choose(at+(e.key==='ArrowDown'?1:-1));
    };
    results.onclick=e=>{
      if(!e.target.closest('a'))return;
      if(!valid())e.preventDefault();
      closeModal();
    };
    paintResults();
    async function loadRecords(){
      if(!valid())return;
      started=true;
      const [archive,work]=await Promise.allSettled([api('/api/workspace/library'),api('/api/desk')]);
      if(!valid())return;
      const scopeMatches=s=>typeof s==='string'&&(state.config.mode==='demo'?
        s.startsWith('demo:')&&(!state.identity.scope?.startsWith('demo:')||state.identity.scope===s):
        s===((state.config.tdp_url||'').replace(/\/+$/,'')||'local://offline'));
      const desk=work.value,library=archive.value;
      const deskMatches=Array.isArray(desk?.jobs)&&desk.actor===state.identity.actor&&scopeMatches(desk.scope);
      const libraryMatches=Array.isArray(library?.cases)&&scopeMatches(library.scope)&&(!state.account||(deskMatches&&desk.scope===library.scope));
      const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
      if(libraryMatches)for(const c of library.cases){
        if(validId(c?.id)&&validId(c.snapshot))records.push(result('case/'+c.id+'/overview/'+c.snapshot,c.title,'调查档案 · '+c.ip));
      }
      if(deskMatches)for(const j of desk.jobs){
        if(validId(j?.id))records.push(result('desk/task/'+j.id,j.label,'协作任务 · TL-'+j.id.slice(0,7)));
      }
      loaded=true;incomplete=!deskMatches||!libraryMatches;
      paintResults();
    }
  }
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape')tip.hidden=true;
    if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'&&!e.isComposing){
      e.preventDefault();
      if($('dialog').open)$('tl-query')?.select();
      else search().catch(err=>toast(err.message,true));
    }
  });
  async function system(){
    const v=state.routeVersion,info=await api('/api/workspace/health');
    if(v!==state.routeVersion)return;
    const rows=[
      ...(state.tenant?[['sources','租户数据库','可读取','PostgreSQL · '+state.org+' / '+state.tenant,'identity']]:[]),
      ['sources','数据源',info.demo?'合成演练':info.offline?'已离线':info.configured?'已配置':'待配置',info.platform+' · '+(info.last?'最近请求 '+stamp(info.last.at)+' · '+info.last.status:'尚无请求记录'),'sources'],
      ['cases','档案与协作','可读取','档案库和任务记录可访问 · 当前待人工处理 '+info.stats.waiting+' 轮','cases'],
      ['watch','后台调度',info.scheduler?'运行中':'未运行',info.stats.watch+' 个值守任务 · '+info.stats.triggers+' 个触发器','watch'],
      ['playbooks','调查执行权',info.occupied?'占用中':'空闲','同一工作区同时执行一轮调查，人工等待会释放执行权','playbooks/runs'],
      ['management','默认模型',info.model?'已配置':'未配置','模型为可选能力，可以使用本地规则调查','management/models'],
      ['mcp','MCP 服务',info.mcp?'已启用':'已关闭','90 个工具 · 83 个只读，实际能力以令牌授权为准','mcp']];
    $('main').innerHTML=`<div class="page-heading"><div><h1>系统检查</h1><p class="subtitle">本地状态 · ${stamp(info.at)} · 不向数据源或模型发出请求</p></div>
      <div class="actions"><a class="button primary" href="#readiness">${icon('activity')} 运行诊断</a>
      <button class="button" data-action="refresh">${icon('refresh')} 重新检查</button></div></div>
      <div class="tl-services">${rows.filter(row=>menu.features.has(row[4])).map(([i,title,status,desc,url])=>`<a class="panel" href="#${url}"><div class="op-row">
      <h2>${icon(i)} ${title}</h2>${badge(status,/可读取|已配置|空闲|运行中|已启用/.test(status)?'green':'outline')}</div><p>${esc(desc)}</p></a>`).join('')}</div>
      <div class="op-split"><section class="panel panel-body"><h2>运行记录</h2><p class="subtitle">按功能查看最近请求、失败和授权情况。</p>
        <div class="tl-group">${menu.features.has('sources')?'<a href="#sources">连接记录 ↗</a>':''}${menu.features.has('mcp')?'<a href="#mcp">MCP 审计 ↗</a>':''}<a href="#desk/audit">协作审计 ↗</a><a href="#playbooks/runs">执行日志 ↗</a></div>
        ${info.logs.slice(0,8).map(x=>`<div class="tl-kv"><span>${stamp(x.at)}</span>${{'status-investigating':'批量调整 · 调查中','status-closed':'批量调整 · 已归档','status-monitoring':'批量调整 · 持续观察',
          vuln_sync:'同步漏洞情报',vuln_intel:'导入漏洞情报',vuln_demo:'载入演练情报'}[x.action]||'状态调整'} · ${x.count} 条</div>`).join('')}</section>
        <section class="panel panel-body"><h2>升级与恢复</h2><p class="subtitle">先停止写入并备份工作区。备份文件包含凭据与敏感证据，恢复时使用独立目录复核，再切换实例。</p>
         <a href="https://github.com/GuoyuanSen/tracelens/blob/v2.9.0/docs/backup.md" rel="noreferrer" target="_blank">查看备份与恢复手册 ↗</a></section></div>`;
  }
  function about(){
    $('main').innerHTML=`<section class="panel tl-about"><img src="/favicon.svg" alt="" width="76" height="76"><h1>TraceLens · 威胁透镜</h1>
      <div class="actions">${badge('v'+state.version,'green')}${badge(state.account?'Team 私有部署':'Local 本地运行','outline')}</div>
      <h2>AI 驱动的企业安全运营与风险治理平台</h2>
      <p>从运营概览查看优先事项，核对告警与资产证据，跟进漏洞整改、复测和例外审批。</p>
      <p>TraceLens 为独立的非官方项目，未获得 ThreatBook 官方背书。支持与已授权的 ThreatBook TDP 环境对接，产品名称仅用于说明兼容性。</p>
      <div class="actions"><a href="#hub" class="button primary">运营概览</a><a href="#system" class="button">系统检查</a><a target="_blank" rel="noreferrer" class="button" href="https://github.com/GuoyuanSen/tracelens/tree/v2.0.0/docs">使用文档 ↗</a></div></section>`;
  }
  async function launch(target='',mode='single'){
    if(!menu?.investigate)throw new Error('当前账号没有发起调查的权限。');
    const version=state.routeVersion;
    const [catalog,management]=await Promise.all([api('/api/playbooks'),api('/api/management')]);
    if(version!==state.routeVersion)return;
    const demo=state.config.mode==='demo';
    const books=catalog.books.filter(b=>b.version&&b.enabled);
    const teams=Object.values(management.teams).filter(t=>t.enabled);
    cache={scope:catalog.scope,books};
    if((state.config.mode==='demo')!==catalog.scope.startsWith('demo:')||
       (state.config.mode!=='demo'&&state.config.ready&&state.config.tdp_url.replace(/\/$/,'')!==catalog.scope))
      throw new Error('连接已改变，请刷新工作台再发起调查。');
    const now=Math.floor(Date.now()/1000);
    const range=location.hash==='#overview'&&state.range?state.range:{time_from:now-86400,time_to:now};
    modal('发起调查',`<form class="tl-start" id="tl-launch">
      <div class="op-row"><span class="muted">数据来源</span>${badge(demo?'合成演练':state.config.ready?state.config.instance:'未连接',demo?'orange':'blue')}</div>
      <label class="field">调查对象<input name="target" value="${esc(target)}" placeholder="输入 IP 地址或完整域名" required autocomplete="off"></label>
      ${demo?'<div class="actions"><button class="button small" data-action="tl-fill" type="button">财务终端 · 192.0.2.10</button><button class="button small" data-action="tl-domain" type="button">示例域名</button></div>':''}
      <div class="tl-range"><label class="field">开始时间<input type="datetime-local" name="start" value="${local(range.time_from)}" required></label>
      <label class="field">结束时间<input type="datetime-local" name="end" value="${local(range.time_to)}" required></label></div>
      <div class="tl-modes">${[['single','search','单次查询','留存当前证据'],['agent','agent','自主调查','最多追加 2 次查询'],['collab','collab','协同调查','专业角色交叉复核'],['playbook','playbooks','剧本调查','按发布版本执行']].filter(([k])=>k!=='playbook'||menu.automate).map(([k,i,title,desc])=>`<label><input type="radio" name="kind" value="${k}" ${k===mode?'checked':''}><span>${icon(i)}<strong>${title}</strong><small>${desc}</small></span></label>`).join('')}</div>
      <label class="field" id="tl-plan">已发布剧本<select name="plan">${books.map(b=>`<option value="${esc(b.id)}">${esc(b.published_name||b.name)} · v${b.version}</option>`).join('')}</select></label>
      <label class="field" id="tl-team">分析团队<select name="team">${teams.map(t=>`<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('')}</select></label>
      <div class="op-hint" id="tl-scope"></div>
      ${!state.config.ready?`<div class="actions">${menu.features.has('settings')?'<a href="#settings">连接 TDP ↗</a>':''}<a href="#fusion/import">导入已有数据 ↗</a>
        ${menu.automate?'<button type="button" class="button small" data-action="tl-demo">体验离线调查</button>':''}</div>`:''}
      <div class="form-footer"><span role="alert" class="inline-error"></span><button type="submit" class="button primary" ${state.config.ready?'':'disabled'}>开始调查</button></div></form>`);
    const f=$('tl-launch');
    const update=()=>{
      const type=f.elements.kind.value;
      $('tl-team').hidden=type!=='collab';$('tl-plan').hidden=type!=='playbook';
      $('tl-scope').textContent=!state.config.ready?'未配置可用连接。可以使用已有快照，或体验离线调查。':type==='playbook'?
        '确认后建立起点快照并运行剧本。按剧本设置可能刷新 TDP、创建共享任务和发送提醒，模型调用仍需逐次授权。':
        type==='collab'?'保存起点快照并启动标准协同调查，按团队预算追加只读查询。本次不请求模型。':
        '将只读查询并保存证据快照，本次不请求模型。';
    };
    f.onchange=update;update();
  }
  async function submit(form,v){
    const serial=state.routeVersion;
    let c;
    const scope=cache.scope,book=cache.books.find(b=>b.id===v.plan);
    try{
      if(v.kind==='playbook'&&!book)throw new Error('请先选择已发布剧本');
      if(v.kind==='collab'&&!v.team)throw new Error('请先启用分析团队');
      c=await api('/api/investigate',{ip:v.target.trim(),time_from:Math.floor(Date.parse(v.start)/1000),
        time_to:Math.floor(Date.parse(v.end)/1000),expected_source:scope.startsWith('demo:')?'demo:':scope});
      if(serial!==state.routeVersion||!form.isConnected)return;
      const snap=c.snapshots[0],args={case_id:c.id,snapshot_id:snap.id};
      let to='case/'+c.id+'/overview/'+snap.id;
      if(v.kind==='agent'){
        await api('/api/cases/'+c.id+'/agent',{snapshot_id:snap.id,budget:2,max_depth:2,use_ai:false});
        to='case/'+c.id+'/agent/'+snap.id;
      }else if(v.kind==='collab'){
        const r=await api('/api/collab/start',{...args,mode:'standard',team:v.team});
        to='collab/'+r.id;
      }else if(v.kind==='playbook'){
        const r=await api('/api/playbooks/start',{...args,scope,id:book.id,version:book.version,consent:true});
        to='playbooks/run/'+r.id;
      }
      if(serial===state.routeVersion){closeModal();location.hash=to}
    }catch(err){
      if(!form.isConnected)return;
      const node=form.querySelector('.inline-error');node.textContent=err.message;
      if(c){const a=document.createElement('a');a.href='#case/'+c.id;a.textContent=' 起点已保存，返回档案 ↗';node.append(a)}
    }
  }
  function local(seconds){
    const d=new Date(seconds*1000);d.setMinutes(d.getMinutes()-d.getTimezoneOffset());return d.toISOString().slice(0,16);
  }
  async function click(b){
    const name=b.dataset.action.slice(3);
    if(name==='theme'){
      const theme=document.documentElement.dataset.theme==='light'?'dark':'light';
      applyTheme(theme);
      try{localStorage.setItem(themeKey,theme)}catch{toast('当前浏览器不会保留主题偏好。')}
    }
    if(name==='find')search(b).catch(err=>toast(err.message,true));
    if(name==='launch')return launch(b.dataset.ip||'');
    if(name==='domain'||name==='fill')$('tl-launch').elements.target.value=name==='domain'?'c2-demo.example.com':'192.0.2.10';
  }
  return {sync,reset,restore,system,about,launch,submit,click,rememberCase};
}
