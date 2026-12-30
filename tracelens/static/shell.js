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
  const teamQueue=team&&investigate&&(admin||state.identity.lead===true||state.identity.roles.includes('lead'));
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
  group('home','工作台',[['home','工作台'],['hub','运营概览'],['inbox','统一待办']],[
    ['inbox/mine','我的待办'],['inbox/review','待审批'],['inbox/overdue','已逾期待办'],['inbox/soon','即将到期'],
    teamQueue&&['inbox/team','团队待办'],['inbox/repairs','整改待办'],['inbox/evidence','待补证']
  ]);
  group('alert','事件调查',[
    ['incidents','智能事件中心'],investigate&&['overview','告警总览'],['cases','调查档案'],
    ['copilot','事件调查助手'],investigate&&['agent','自主调查'],investigate&&['collab','协同调查'],
    ['remedy','处置验证']
  ],[['memory/history','历史案例'],investigate&&['fusion/import','导入日志']],[
    ['intel','威胁情报',[['intel','情报中心'],['fusion','证据关联'],['graph','关系图谱'],automate&&['exchange','情报交换']]],
    ['knowledge','调查知识',[['memory','知识库'],['runbooks','运营知识库'],['curation','团队知识共享']]]
  ]);
  group('monitor','风险治理',[['assets','资产治理'],['ownership','CMDB 与责任映射'],['vulns','漏洞管理中心'],['repairs','整改工单'],
    ['chain','资产画像与攻击链'],['correlations','跨平台关联'],['relations','证据关联与交接'],['access','身份风险与权限治理'],['cloud','云与容器治理']],[],[
    ['risk','漏洞与例外',[['vulns/triage','AI 漏洞研判'],['recurrences','复发检测'],['exceptions','风险接受与例外']]],
    ['repair','整改与变更',[['vulns/plans','AI 修复中心'],['rollouts','自动化整改'],['tickets','企业工单协同'],['handover','交接与回写'],['integrations','集成中心'],['changes','变更观察']]]
  ]);
  group('playbooks','自动化',[automate&&['playbooks','剧本中心'],['autonomy','自主安全运营'],['orchestration','Agent 编排'],
    ['playbooks/runs','执行中心'],automate&&['playbooks/triggers','自动触发'],automate&&['watch','持续值守'],
    automate&&['market','模板市场'],['desk/review','审批中心']],
    [automate&&['playbooks/review','人工复核模板'],automate&&['playbooks/new','新建剧本'],
     ['desk/mine','我的协作任务'],['desk/issued','我发起的'],['desk/metrics','协作统计']],[
      ['cooperation','团队协作',[['desk','协作中心'],['desk/board',team?'团队看板':'任务看板'],
        ['desk/notices','通知中心'],['desk/audit','操作审计']]]
    ]);
  group('ops','运营分析',[
    ['journey','运营验收'],['policies','场景验收'],['outcomes','风险趋势与治理成效'],
    ['portfolio','组织治理与客户报告'],['pilots','试点对照与验收'],['ops','流程统计']
  ],[['ops/team','团队效率'],['ops/nodes','耗时热力图'],['ops/trends','趋势与报表'],
    ['evaluation/replay','任务回放'],investigate&&['evaluation/compare','效果对比']],[
    ['management-reports','管理视图',[['value','价值驾驶舱'],['mssp','客户运营']]],
    ['evaluation-tools','评测与准入',[['evaluation','评估中心'],['grading','AI 研判质量'],['assurance','AI 策略审核']]]
  ]);
  group('settings','系统管理',[['system','系统检查'],['readiness','运行诊断'],['quality','同步质量'],['feeds','企业数据接入'],team&&['identity',admin?'企业管理':'账号与安全'],can('configure')&&['sources','数据源'],
    can('configure')&&['settings','连接设置'],can('configure')&&['management','Agent 与模型'],can('mcp')&&['mcp','MCP 管理'],['about','关于 TraceLens']],
    [can('configure')&&['management/models','模型管理'],team&&['identity/sessions','登录会话'],admin&&['identity/members','组织与成员'],
      admin&&['identity/roles','角色权限'],admin&&['identity/source','身份源配置'],admin&&state.tenant&&['identity/subscription','套餐与用量'],
      team&&(admin||audit)&&['identity/audit','安全审计']]);
  return {groups,features,investigate,automate};
}

// Search indexes only authorized features. Aliases add vocabulary, never routes.
const aliases={
  pilots:'评估 基线 试点验收 实测',
  portfolio:'组织报告 部门 客户报表',
  assurance:'策略准入 模型审核 退回 回放 误放行',
  handover:'交接 评论 补证 外部回执',
  feeds:'连接器 增量同步 复测报告 CMDB',
  policies:'验收规则 例外 直接整改 风险接受',
  relations:'关联工单 手工确认 证据链 跨班次 协作',
  outcomes:'管理报告 复发成因 整改 证据覆盖',
  home:'首页 主页 工作队列 dashboard',hub:'全局总览 运营大盘 风险概览',
  inbox:'待办中心 任务中心 todo 待处理','inbox/mine':'我的任务 本人办理 分配给我 我来办',
  'inbox/review':'我的审批 待我审批 待审核 复核','inbox/overdue':'超期 超时 过期',
  'inbox/soon':'临期 快到期 即将逾期','inbox/team':'团队队列 团队任务 负责人',
  'inbox/repairs':'待整改 工单 修复','inbox/evidence':'待补充证据 补充材料 回执',
  desk:'团队协作 协作任务 工单流转','desk/mine':'我的待办 个人协作 待办理','desk/issued':'我发起的任务 跟进',
  'desk/review':'协作审批 审核','desk/notices':'站内通知 消息 提醒 未读 已读',
  incidents:'安全事件 告警 incident 事件中心',overview:'报警 alert',cases:'调查中心 案例 案件 历史调查 case ip 域名',
  ownership:'CMDB 组织 人员 负责人 归属 资产映射',
  copilot:'调查问答 AI',assets:'资产与风险 资产清单 终端 主机 ip',chain:'攻击路径 资产调查',
  vulns:'漏洞台账 cve 漏洞报告',repairs:'修复 工单 复测 ticket',exceptions:'豁免 风险接受',
  tickets:'回执 催办 升级 关联 企业工单 jira servicenow',
  integrations:'外部编号 jira 绑定',access:'权限 身份账号',cloud:'容器 kubernetes k8s',
  journey:'运营验收 证据追溯 断点 复测缺证 复发跟踪',
  grading:'引用检查 人工纠正 漏报 误判 效果重放',
  curation:'团队知识库 共享评审 脱敏 证据卡',
  runbooks:'操作手册 sop',playbooks:'工作流 自动化编排',ops:'运营报表 统计',
  quality:'数据源 接入向导 增量同步 导入 断点 失败重试',readiness:'健康检查 诊断',sources:'实例 平台 来源',settings:'配置 连接 tdp'
};
const featureGroup=item=>item.path.startsWith('inbox/')?'统一待办':item.title;
function featureIcon(item){
  if(item.branch?.id==='intel')return 'intel';
  if(item.path==='desk'||item.path.startsWith('desk/'))return 'desk';
  if(item.path==='hub')return 'overview';
  if(item.path==='inbox'||item.path.startsWith('inbox/'))return 'desk';
  return item.key;
}
const normalize=text=>text.normalize('NFKC').toLowerCase();
function featureIndex(menu,favorites,recent){
  const quick=['inbox/mine','cases','incidents','repairs','hub','desk/notices'];
  const paths=new Set([...favorites,...recent,...quick,...menu.features.keys()]);
  return [...paths].filter(path=>menu.features.has(path)).map(path=>{
    const item=menu.features.get(path),name=item.name;
    const subtitle=featureGroup(item)+(item.branch?' / '+item.branch.label:'');
    const group=favorites.includes(path)?'常用收藏':recent.includes(path)?'最近访问':
      quick.includes(path)?'快捷入口':featureGroup(item);
    const label=normalize(name).replace(/\s+/g,'');
    const text=normalize([name,label,subtitle,group,'#'+path,aliases[path]||''].join(' '));
    return {path,name,subtitle,group,label,text,icon:featureIcon(item)};
  });
}
function matchingFeatures(features,word,terms){
  if(!word)return features;
  const rank=row=>row.label===word||row.path===word||'#'+row.path===word?0:
    terms.every(t=>row.label.includes(t))?1:2;
  return features.filter(row=>terms.every(t=>row.text.includes(t))).sort((a,b)=>rank(a)-rank(b));
}

// Mark plain text spans without interpolating the query into HTML or a regexp.
// Keep the original spelling even when full-width or compatibility forms match.
function highlighted(value,terms){
  if(!terms.length)return esc(value);
  const text=normalize(value),hits=new Set();
  for(const term of terms){
    for(let start=text.indexOf(term);start!==-1;start=text.indexOf(term,start+term.length)){
      for(let i=start;i<start+term.length;i++)hits.add(i);
    }
  }
  if(!hits.size)return esc(value);
  let html='',offset=0,marked=false;
  for(const ch of value){
    const next=hits.has(offset);
    if(next!==marked)html+=next?'<mark>':'</mark>';
    marked=next;html+=esc(ch);offset+=normalize(ch).length;
  }
  return html+(marked?'</mark>':'');
}

const recordKinds={
  case:['调查档案','cases','case/'],desk:['协作任务','users','desk/task/'],
  vuln:['漏洞','shield','vulns/detail/'],asset:['资产','monitor','assets/detail/'],
  repair:['整改工单','desk','repairs/detail/'],integration:['集成记录','exchange','integrations/detail/'],
  incident:['安全事件','alert','incidents/'],exception:['风险例外','clock','exceptions/detail/'],
  cloud:['云与容器','box','cloud/detail/'],runbook:['运营知识','memory','runbooks/detail/']
};
const recordGroup=row=>row.kind==='case'||row.kind==='desk'?'records':'risk';
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
function searchRecord(item){
  if(!item||!validId(item.id)||typeof item.kind!=='string'||!Object.hasOwn(recordKinds,item.kind)||
     typeof item.path!=='string'||item.path.length>96||typeof item.title!=='string'||!item.title.trim()||
     typeof item.subtitle!=='string'||typeof item.exact!=='boolean')return null;
  const [type,icon,prefix]=recordKinds[item.kind];
  let path=prefix+item.id;
  if(item.kind==='case'){
    const snapshot=item.path.split('/')[3];
    if(!validId(snapshot))return null;
    path+='/overview/'+snapshot;
  }
  if(path!==item.path)return null;
  return {path,type,icon,kind:item.kind,exact:item.exact,name:item.title.slice(0,240),subtitle:item.subtitle.slice(0,280)};
}
function searchContext(state){
  const {mode,tdp_url,instance,offline}=state.config;
  return JSON.stringify([userContext(state),state.token,state.identity.scope,mode,tdp_url,instance,offline]);
}
function searchScope(state){
  if(state.config.mode!=='demo')return (state.config.tdp_url||'').replace(/\/+$/,'')||'local://offline';
  return state.identity.scope?.startsWith('demo:')?state.identity.scope:null;
}

function applyTheme(theme){
  document.documentElement.dataset.theme=theme==='light'?'light':'dark';
  const label=theme==='light'?'切换到深色':'切换到浅色';
  $('tl-theme').innerHTML=icon(theme==='light'?'moon':'sun');
  $('tl-theme').title=label;$('tl-theme').setAttribute('aria-label',label);
}

function userContext(state){
  const {actor,admin,roles,lead}=state.identity;
  return JSON.stringify([state.account,state.tenant,state.org??state.organization,state.org_id,state.session,actor,admin,!!lead,roles,state.permissions]);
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
  $('quick-find').innerHTML=icon('search')+'<span>搜索功能、任务或编号</span><kbd>'+(navigator.platform.includes('Mac')?'⌘':'Ctrl')+' K</kbd>';
  $('system-link').innerHTML=icon('settings');
  const notices=$('tl-notices');
  if(notices)notices.innerHTML=icon('bell');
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
    const fixed=item.key==='home'&&!shortcut;
    const active=!shortcut&&selected===item.path&&(fixed||(!compact&&expanded===item.key&&(!item.branch||branch===item.branch.id)));
    return `<div class="tl-nav-row${fixed?' tl-fixed-nav'+(item.path==='hub'?' hub-nav':''):''}"><a href="#${item.path}" ${shortcut?'':`data-nav="${item.path}"`} ${active?'class="active" aria-current="page"':''}
      ${fixed?`aria-label="${item.name}" data-label="${item.name}"`:''}>
      ${fixed||shortcut?icon(featureIcon(item)):''}<span>${item.name}</span></a>${favoriteButton(item)}</div>`;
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
      ${row(menu.features.get('inbox'))}
      <div class="tl-separator"></div>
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
    if(notices){
      notices.hidden=!menu.features.has('desk/notices');
      notices.classList.toggle('active',selected==='desk/notices');
    }
    const actions=['copilot','agent','collab'].includes(current?.path)&&menu.investigate?
      `<button class="tl-link" data-action="tl-launch">${icon('plus')} 发起调查</button>`:
      activeCase&&['intel','knowledge'].includes(current?.branch?.id)?`<a class="tl-back" href="${esc(activeCase)}">← 返回调查</a>`:'';
    $('tl-context').innerHTML=desktop.matches?actions:'';
    const parent=current&&featureGroup(current);
    $('tl-crumb').innerHTML=current?`${parent===current.name?'':`<span>${parent}</span>${icon('chevron')}`}<strong>${current.name}</strong>`:'TraceLens';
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
      expanded=group?.key;
      branch=current?.branch?.id;
    }
    document.title=(page==='case'?'调查详情':current?.name||'工作区')+' · TraceLens 威胁透镜';
    const badge=$('connection-badge');
    if(menu.features.has('sources'))badge.href='#sources';
    else{badge.removeAttribute('href');badge.title=badge.textContent}
    paint();
    if(changed)revealCurrent();
  }
  function rememberCase(c,snap,tab){
    const tabs=['overview','timeline','groups','network','related','work','agent','notes','memory','remediation','ai'];
    activeCase=validId(c.id)&&validId(snap.id)&&tabs.includes(tab)?`#case/${c.id}/${tab}/${snap.id}`:null;
  }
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
      reveal(link);link.focus({preventScroll:true});
    }else if(e.key==='ArrowRight'&&button){
      e.preventDefault();
      if(button.getAttribute('aria-expanded')!=='true')showGroup(button,true);
      else button.nextElementSibling.querySelector('a')?.focus();
    }else if(e.key==='ArrowRight'&&row&&!compact){
      e.preventDefault();row.querySelector('[data-favorite]').focus();
    }else if(e.key==='ArrowLeft'||e.key==='Escape'){
      if(row&&e.target.matches('[data-favorite]')){e.preventDefault();row.querySelector('a').focus()}
      else if(button?.getAttribute('aria-expanded')==='true'){e.preventDefault();showGroup(button,false)}
      else if(parent){e.preventDefault();parent.focus()}
    }
  };
  const rail=document.querySelector('.tl-rail');
  function hint(item){
    if(!desktop.matches||!compact||!item){tip.hidden=true;return}
    const rect=item.getBoundingClientRect();
    if(top.contains(item)){
      const bounds=top.getBoundingClientRect();
      if(rect.bottom<=bounds.top||rect.top>=bounds.bottom){tip.hidden=true;return}
    }
    tip.textContent=item.dataset.label;
    tip.style.top=Math.min(innerHeight-38,Math.max(6,rect.top+(rect.height-32)/2))+'px';
    tip.hidden=false;
  }
  function focusedHint(){
    // Scrolling a freshly focused entry into view can fire after focusin.
    const active=document.activeElement;
    hint(rail.contains(active)?active.closest('[data-label]'):null);
  }
  rail.addEventListener('focusin',focusedHint);
  rail.addEventListener('mouseover',e=>hint(e.target.closest('[data-label]')));
  rail.addEventListener('focusout',()=>tip.hidden=true);
  rail.addEventListener('mouseout',()=>{if(!tip.hidden)focusedHint()});
  top.onscroll=()=>{if(!tip.hidden)focusedHint()};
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
      if(boot.token!==state.token||!boot.identity||userContext(boot)!==context||
         ['mode','tdp_url','instance','offline'].some(k=>boot.config[k]!==state.config[k])){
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

  async function search(opener=document.activeElement){
    const dialog=$('dialog');
    if(!menu||dialog.open||document.body.classList.contains('tl-checking'))return;
    if(context!==userContext(state))sync(...location.hash.slice(1).split('/'));
    const serial=state.routeVersion,owner=searchContext(state),hash=location.hash;
    const features=featureIndex(menu,favorites,recent);
    const source=state.config.mode==='demo'?'合成演练':state.config.offline?'离线留存':
      state.config.tdp_url?'当前数据源':'本机离线库';
    modal('全局搜索',`<div class="tl-search">
      <div class="tl-query-box">${icon('search')}<input type="search" id="tl-query" role="combobox" aria-controls="tl-results"
        aria-expanded="true" aria-autocomplete="list" aria-label="搜索功能或业务记录" aria-describedby="tl-search-help"
        placeholder="输入功能、IP、域名、CVE 或工单号，空格分词" autocomplete="off" spellcheck="false" maxlength="160"></div>
      <div class="tl-search-tools"><div role="group" aria-label="搜索范围" id="tl-search-scope">
        <button type="button" data-filter="all" aria-pressed="true">全部</button>
        <button type="button" data-filter="features" aria-pressed="false">功能</button>
        <button type="button" data-filter="records" aria-pressed="false">档案与任务</button>
        <button type="button" data-filter="risk" aria-pressed="false">风险与运营</button>
      </div><small id="tl-search-status" role="status"></small></div>
      <div id="tl-search-note" role="status" hidden></div>
      <div id="tl-results" role="listbox" aria-busy="false" aria-label="搜索结果"></div>
      <div id="tl-search-help"><span><kbd>↑</kbd><kbd>↓</kbd> 选择　<kbd>Enter</kbd> 打开　<kbd>Esc</kbd> 关闭</span>
        <span>${icon('shield')}${source} · 仅限可见记录</span></div></div>`);
    const input=$('tl-query'),results=$('tl-results'),filters=$('tl-search-scope'),note=$('tl-search-note');
    let at=0,filter='all',timer,timeout,revision=0,composing=false,moved=false;
    function valid(){
      if(!input.isConnected||!dialog.open)return false;
      if(serial===state.routeVersion&&hash===location.hash&&owner===searchContext(state))return true;
      closeModal();
      return false;
    }
    function cancel(){
      revision++;
      clearTimeout(timer);
      clearTimeout(timeout);
    }
    dialog.addEventListener('close',function cleanup(){
      // A queued close from an earlier dialog can arrive after this search opens.
      if(dialog.open&&input.isConnected)return;
      dialog.removeEventListener('close',cleanup);
      cancel();
      if(dialog.open)return;
      if(input.isConnected)$('dialog-content').replaceChildren();
      if(opener?.isConnected&&serial===state.routeVersion&&document.activeElement===document.body)opener.focus({preventScroll:true});
    });
    function choose(index){
      const rows=results.querySelectorAll('a');
      if(!rows.length){input.removeAttribute('aria-activedescendant');return}
      const old=results.querySelector('.chosen');
      if(old){old.classList.remove('chosen');old.setAttribute('aria-selected','false')}
      at=(index+rows.length)%rows.length;
      rows[at].classList.add('chosen');rows[at].setAttribute('aria-selected','true');
      input.setAttribute('aria-activedescendant',rows[at].id);
      if(!at)results.scrollTop=0;
      else rows[at].scrollIntoView({block:'nearest'});
    }
    function render(query,{records=[],busy=false,notice='',retry=false}={}){
      const {word,terms,local}=query,groups=new Map();
      function add(group,row){
        if(!groups.has(group))groups.set(group,[]);
        groups.get(group).push(row);
      }
      const visible=records.filter(row=>filter==='all'||filter===recordGroup(row));
      for(const row of visible)if(row.exact)add('精确匹配',row);
      for(const row of local)add(word?'功能入口':row.group,row);
      for(const row of visible)if(!row.exact)add(recordGroup(row)==='records'?'档案与任务':'风险与运营',row);
      const previous=moved&&results.querySelector('.chosen')?.hash;
      let index=0,target=0;
      function option(row){
        const {path,name,subtitle,type}=row;
        if('#'+path===previous)target=index;
        const text=s=>highlighted(s,terms);
        return `<a href="#${esc(path)}" role="option" id="tl-option-${index++}" tabindex="-1" aria-selected="false"
          title="${esc(name+(subtitle?' · '+subtitle:''))}">
          <span class="tl-result-icon">${icon(row.icon)}</span>
          <span class="tl-result-text"><strong>${text(name)}</strong>${type&&subtitle?`<small>${text(subtitle)}</small>`:''}</span>
          <small>${text(type||subtitle)}</small>${icon('arrow')}</a>`;
      }
      results.setAttribute('aria-busy',String(busy));
      note.hidden=!notice;
      note.innerHTML=esc(notice)+(retry?' <button type="button">重试</button>':'');
      const empty=!word?'输入关键词查找当前工作区的记录':busy?'正在查找可见记录…':
        notice?'可更换关键词或切换搜索范围':'当前范围内未找到匹配项';
      results.innerHTML=[...groups].map(([label,rows])=>`<div role="group" aria-label="${label}">
        <div class="tl-result-group" aria-hidden="true">${label}<span>${rows.length}</span></div>${rows.map(option).join('')}</div>`).join('')||
        `<p class="op-hint">${empty}</p>`;
      $('tl-search-status').textContent=busy?'正在搜索…':index+' 项';
      choose(target);
    }
    function refresh(){
      cancel();
      if(!valid()||composing)return;
      const q=input.value.normalize('NFKC').trim(),word=normalize(q);
      const terms=word?word.split(/\s+/):[];
      const local=filter==='all'||filter==='features'?matchingFeatures(features,word,terms):[];
      const query={word,terms,local,q};
      moved=false;
      if(filter==='features'||!q)return render(query);
      if([...q].length>160)return render(query,{notice:'关键词过长，请缩短至 160 字以内。'});
      render(query,{busy:true});
      const version=revision;
      timer=setTimeout(()=>loadRecords(query,version),200);
    }
    async function loadRecords(query,version){
      const current=()=>version===revision&&valid();
      if(!current())return;
      if(state.account&&state.account!==state.identity.actor)return closeModal();
      timeout=setTimeout(()=>{
        if(!current())return;
        cancel();
        render(query,{notice:'搜索超时，请重试。',retry:true});
      },12000);
      const changed='无法确认当前账号或数据源，请刷新页面后重试。';
      try{
        let scope=searchScope(state);
        // A switch into demo can precede the next workspace identity refresh.
        if(!scope){
          const boot=await api('/api/bootstrap');
          if(!current())return;
          if(boot.token!==state.token||!boot.identity||userContext(boot)!==context||boot.config.mode!=='demo')
            return render(query,{notice:changed});
          scope=searchScope(boot);
          if(!scope)return render(query,{notice:changed});
        }
        const data=await api('/api/search',{scope,q:query.q});
        if(!current())return;
        if(data?.scope!==scope||!data.actor||data.actor!==state.identity.actor||(state.account&&data.actor!==state.account))
          return render(query,{notice:changed});
        if(!Array.isArray(data.items)||!Array.isArray(data.gaps)||typeof data.truncated!=='boolean')
          return render(query,{notice:'搜索响应不完整，请重试。',retry:true});
        const seen=new Set(),records=[];
        let incomplete=data.gaps.length>0;
        for(const item of data.items.slice(0,50)){
          const row=searchRecord(item);
          if(!row){incomplete=true;continue}
          if(seen.has(row.path))continue;
          seen.add(row.path);records.push(row);
        }
        const notice=[incomplete?'部分记录不可用。':'',data.truncated||data.items.length>50?'仅显示部分匹配，请补充关键词。':''].join('');
        render(query,{records,notice});
      }catch(error){
        if(!current())return;
        const retry=![401,403,409].includes(error.status);
        render(query,{notice:retry?'暂时无法搜索业务记录。':changed,retry});
      }finally{
        if(version===revision)clearTimeout(timeout);
      }
    }
    filters.onclick=e=>{
      const button=e.target.closest('[data-filter]');
      if(!button)return;
      filter=button.dataset.filter;
      for(const b of filters.children)b.setAttribute('aria-pressed',String(b===button));
      input.focus();refresh();
    };
    note.onclick=e=>{if(e.target.closest('button')){input.focus();refresh()}};
    input.addEventListener('compositionstart',()=>{composing=true;cancel()});
    input.addEventListener('compositionend',()=>{composing=false;refresh()});
    input.oninput=e=>{if(!e.isComposing)refresh()};
    input.onkeydown=e=>{
      if(composing||e.isComposing||e.keyCode===229)return;
      if(['ArrowUp','ArrowDown','Enter','Escape'].includes(e.key))e.preventDefault();
      if(e.key==='Escape')closeModal();
      if(e.key==='Enter')results.querySelector('.chosen')?.click();
      if(e.key==='ArrowUp'||e.key==='ArrowDown'){moved=true;choose(at+(e.key==='ArrowDown'?1:-1))}
    };
    results.onclick=e=>{
      if(!e.target.closest('a'))return;
      if(!valid()||composing){e.preventDefault();return}
      closeModal();
    };
    refresh();
  }
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape')tip.hidden=true;
    if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'&&!e.isComposing&&e.keyCode!==229){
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
         <a href="https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/backup.md" rel="noreferrer" target="_blank">查看备份与恢复手册 ↗</a></section></div>`;
  }
  function about(){
    $('main').innerHTML=`<section class="panel tl-about"><img src="/favicon.svg" alt="" width="76" height="76"><h1>TraceLens · 威胁透镜</h1>
      <div class="actions">${badge('v'+state.version,'green')}${badge(state.account?'Team 私有部署':'Local 本地运行','outline')}</div>
      <h2>AI 驱动的企业安全运营与风险治理平台</h2>
      <p>从待办追溯原始证据，核对每次审批、回执、复测与复发记录。AI 建议保留引用，业务操作由获授权的人员确认。</p>
      <p>TraceLens 为独立的非官方项目，未获得 ThreatBook 官方背书。支持与已授权的 ThreatBook TDP 环境对接，产品名称仅用于说明兼容性。</p>
      <div class="actions"><a href="#journey" class="button primary">运营验收</a><a href="#pilots" class="button">试点对照</a><a href="#hub" class="button">运营概览</a><a href="#system" class="button">系统检查</a><a target="_blank" rel="noreferrer" class="button" href="https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/README.md">使用文档 ↗</a></div></section>`;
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
