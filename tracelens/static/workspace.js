import {esc,badge,icon,stamp} from './ui.js';
import {navigation} from './shell.js';
import {mine,pending,buttons,status,whom,checkWorkspace,approvalSummary} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const btn=(action,title,id='',cls='small')=>`<button type="button" data-action="tl-${action}" data-id="${esc(id)}" class="button ${cls}">${title}</button>`;
const link=(hash,title,cls='small')=>`<a class="button ${cls}" href="#${esc(hash)}">${title}</a>`;
const clock=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false});
const remaining=j=>{
  if(!pending(j))return stamp(j.ended||j.updated);
  if(!j.due)return j.status==='overdue'?'已逾期':'未设截止时间';
  const minutes=Math.ceil((j.due-Date.now()/1000)/60);
  return minutes<=0||j.status==='overdue'?'已逾期':minutes>=60?'剩余 '+Math.floor(minutes/60)+' 小时'+(minutes%60?' '+minutes%60+' 分':''):'剩余 '+minutes+' 分钟';
};
const refNames={tdp:'TDP',onedns:'OneDNS',onesec:'OneSEC',edr:'EDR',intel:'情报',knowledge:'知识',memory:'历史'};
const eventTitle=e=>e.type==='dns'?e.blocked===true?'DNS 查询被拦截':e.blocked===false?'DNS 解析记录':'DNS 查询':
  e.type==='network'?'终端进程外连':e.type==='file'?'文件记录':e.type==='process'?'进程活动':e.type==='alert'?'终端告警':e.connected?'已建立连接':'关联记录';
const code=j=>'TL-'+j.id.slice(0,7).toUpperCase();
const empty=title=>`<div class="tl-empty">${icon('archive')}<h3>${title}</h3></div>`;

function demos(automate,hero=false){
  return `<div class="actions tl-demos">
    <button type="button" class="button ${hero?'primary':'small'}" data-action="ic-demo">${icon('alert')} 体验合成事件</button>
    ${automate?btn('demo',icon('desk')+' 体验离线调查','',hero?'':'small'):''}</div>`;
}
export function welcome(can){
  // The unconfigured overview and agent routes also call welcome(), without a workspace.
  if(!can)return `<div class="page-heading"><h1>${location.hash==='#agent'?'自主调查':'告警总览'}</h1></div>
    <section class="empty panel"><h2>尚未连接数据源</h2><p>在工作台查看可用的演练和连接选项。</p>${link('home','返回工作台','primary')}</section>`;
  return `<div class="tl-startpage"><section class="tl-welcome">
    <div class="tl-pitch"><div class="tl-kicker">${icon('shield')} 合成演练　/　异常外连</div>
      <h2>从一条异常外连开始调查</h2>
      <p>DNS 拦截前，终端是否已经连出？比对解析与进程记录，核实事件经过，再提交意见交给审批人。</p>
      ${demos(true,true)}
      <div class="tl-note">${icon('check')} 仅使用合成数据，无需连接 TDP 或配置模型</div>
    </div><img class="tl-scene" src="/scene.svg" alt="DNS 解析、进程外连和拦截三条证据汇合到同一份调查"></section>
    <section><div class="op-row tl-section"><h2>专项演练</h2><a href="#market">浏览模板市场 →</a></div>
    <div class="tl-scenarios">${[
      ['co-demo','agent','协同调查','多角色复核','核对解析、外连和拦截时间，比对各方证据。'],
      ['tl-trial','playbooks','剧本编排','流程回放','沿剧本分支核查异常外连，定位证据缺口。'],
      ['tl-demo','desk','人工复核','审批演练','提交核查意见，尝试退回补证或审批通过。']
    ].map(([act,i,title,label,desc])=>`<button class="panel tl-scene-card" data-action="${act}"><span class="op-row"><span class="tl-tile">${icon(i)}</span>${icon('arrow')}</span>
       <strong>${title}</strong><span>${desc}</span><small>${label}　↗</small></button>`).join('')}</div></section>
    <div class="tl-guides">${can('configure')?`<a href="#settings">${icon('sources')} 连接数据源</a>`:''}
    <a href="#fusion/import">${icon('archive')} 导入证据</a><a href="#system">${icon('settings')} 配置检查</a><a href="#about">${icon('help')} 关于 TraceLens</a>
    </div></div>`;
}
function headline(j){
  const fact=j.basis.find(f=>f.code==='before_block'&&f.status==='supported');
  if(fact){
    const evidence=j.evidence.filter(e=>fact.support.includes(e.ref)&&e.time);
    const net=evidence.find(e=>e.type==='network'),block=evidence.find(e=>e.blocked);
    if(net&&block&&block.time>net.time)return '进程外连早于 DNS 拦截 '+(block.time-net.time)+' 秒';
  }
  return j.basis.find(f=>f.status==='conflicted')?.title||j.basis.find(f=>f.status==='supported')?.title||j.label;
}
function relatedRecord(d,j){
  if(!validId(j.run)||j.owner!==d.actor)return '<small>仅限本次协作</small>';
  if(j.repair)return link('repairs/detail/'+j.run,'查看整改工单 ↗','ghost small');
  if(j.rollout)return link('rollouts/detail/'+j.run,'查看模拟计划 ↗','ghost small');
  if(j.exception)return link('exceptions/detail/'+j.run,'查看例外申请 ↗','ghost small');
  if(j.policy)return link('autonomy','查看调查策略 ↗','ghost small');
  if(j.remedy)return link('remedy','查看处置验证 ↗','ghost small');
  return link('playbooks/run/'+j.run,'执行记录与报告 ↗','ghost small');
}
function jobView(d,j){
  const proof=[...j.evidence].sort((a,b)=>(a.time||0)-(b.time||0));
  const last=[...j.prior].reverse().find(x=>x.opinion);
  const log=d.events.filter(e=>e.job===j.id);
  const note=log.find(e=>e.action==='return'&&e.note);
  const advice=j.basis.filter(f=>f.status==='insufficient'||f.status==='conflicted').slice(0,3).map(f=>f.title).join(' · ');
  const special=j.rollout?'整改模拟审批':j.exception?'例外审批':j.repair?'整改工单':'';
  const guidance=j.rollout?'请核对下方范围、批次和窗口。审批仅允许离线模拟。':
    j.exception?'请核对下方期限、补偿措施和剩余风险。批准例外不会关闭漏洞。':
    j.repair?'核对实际完成时间和整改依据，提交回执后由发起人复核。':
    '结论限于当前证据范围，需核实设备身份和业务授权。';
  const label=k=>j.rollout&&k==='approve'?'批准模拟':j.repair&&k==='submit'?'提交整改回执':buttons[k];
  const actions=d.roles.includes('auditor')?'':['take','submit','revise','return','reject','approve'].filter(k=>j.actions.includes(k)).map(k=>
    `<button type="button" class="button small ${['take','submit','revise','approve'].includes(k)?'primary':k==='reject'?'stop':''}" data-action="dk-${k}" data-id="${j.id}">${label(k)}</button>`).join('');
  return `<div class="tl-detail-head"><div class="op-row"><div class="actions"><span class="tl-code">${code(j)}</span>${j.trial?badge('合成演练','blue'):''}${status(j)}</div>
      <a href="#desk/task/${j.id}">任务详情 ↗</a></div>
     <div class="wb-task"><h2>${esc(j.label)}</h2>${actions?`<div class="actions">${actions}</div>`:''}</div>
     <div class="tl-subtitle">${esc(special||d.labels[j.kind])}　·　${esc(j.owner)} 发起　·　第 ${esc(j.round)} 轮　·　${esc(remaining(j))}</div></div>
    <div class="tl-detail-body">
     <div class="tl-insight"><strong>${esc(special||headline(j))}</strong><p>${esc(advice||guidance)}</p></div>
     ${last||j.opinion?`<div class="tl-opinion"><small>${esc(j.writer||last?.writer)} · 核查意见</small><p>${esc(j.opinion||last?.opinion)}</p></div>`:''}
     ${j.status==='returned'&&note?`<div class="callout warning">补证要求 · ${esc(note.note)}</div>`:''}
     ${j.rollout||j.exception?`<div class="wb-approval">${approvalSummary(j)}</div>`:
       j.repair?`<div class="wb-receipt"><b>办理期限</b> ${esc(stamp(j.due))}　·　${esc(whom(j))}</div>`:
       `     <div class="op-row tl-section"><h3>关键证据 <small>${proof.length} 条</small></h3><small>仅展示获授权的摘要</small></div>
     <div class="tl-evidence">${proof.slice(0,6).map(e=>`<button data-action="tl-proof" data-id="${esc(e.ref)}">
      <time>${e.time?clock(e.time):'—'}</time><i class="${e.blocked?'blocked':''}"></i>
      <span>${esc(eventTitle(e))}</span><small>${esc(refNames[e.source]||'其他')}</small><b>${esc(e.ref)} ↗</b></button>`).join('')||
      '<p class="tl-subtitle">暂无可见引用，请从任务详情核对依据或联系发起人。</p>'}</div>
      ${proof.length>6?link('desk/task/'+j.id,'查看全部证据 →','small ghost'):''}`}
      <details class="tl-history"><summary>办理记录 · ${log.length}</summary>${log.map(e=>`<p><small>${stamp(e.at)}</small> ${esc(e.actor)} · ${esc(d.actions[e.action])}　${esc(e.note)}</p>`).join('')}</details></div>
     <div class="tl-detail-footer">${relatedRecord(d,j)}
       ${!pending(j)?badge('已办结','green'):actions?'':link('desk/task/'+j.id,'查看办理进度')}</div>`;
}


// Views only change the order and shortcuts of records supplied by the server.
const views={
  analyst:{name:'调查',focus:'先核实事件经过，再跟进证据缺口和整改进度',keys:['mine','overdue','soon','evidence'],
    paths:['incidents','overview','cases','market','desk']},
  lead:{name:'负责人',focus:'关注逾期与临期任务，核对办理人和分派进度',keys:['team','overdue','soon','review'],
    paths:['desk/board','desk/issued','ops/team','incidents','desk']},
  operator:{name:'办理',focus:'优先办理分配给我的任务，补齐证据并提交回执',keys:['mine','evidence','overdue','soon'],
    paths:['desk/mine','repairs','incidents','desk']},
  reviewer:{name:'审批',focus:'先查阅待审批事项的依据、核查意见和缺失证据',keys:['review','evidence','overdue','soon'],
    paths:['desk/review','exceptions','rollouts','desk/audit']},
  executive:{name:'管理',focus:'关注逾期风险与整改进展，结合运营趋势核对处置效果',keys:['overdue','repairs','soon','all'],
    paths:['value','ops','ops/trends','repairs','recurrences']},
  admin:{name:'管理员',focus:'核对异常变更与团队积压，检查授权和系统运行情况',keys:['team','overdue','review','all'],
    paths:['identity/members','identity/audit','system','changes','ops']},
  auditor:{name:'审计',focus:'只读查阅授权范围内的协作记录、审批意见与操作轨迹',keys:['all','overdue','soon','review'],
    paths:['identity/audit','desk/board','ops/team']},
};
const general={focus:'查看当前账号可见的任务和办理进度',keys:['all','overdue','soon','repairs'],paths:['incidents','desk/board','desk']};
const kinds={desk:'协作任务',approval:'审批',repair:'整改工单',exception:'风险例外',recurrence:'复发',
  asset:'资产复核',access:'身份复核',cloud:'云资源',incident:'事件',change:'变更',integration:'集成',supplement:'补证'};
const categories={
  all:['全部待办','columns'],mine:['我的待办','desk'],review:['待审批','check'],overdue:['已逾期','alert'],
  soon:['即将到期','clock'],team:['团队待办','users'],repairs:['整改工单','shield'],evidence:['待补证','archive']
};
const home=()=>location.hash==='#home'||!location.hash;
const audience=s=>[s.tenant,s.org_id,s.org,s.session,s.account,s.identity.actor,s.identity.team,
  s.identity.admin,s.identity.lead,s.identity.roles,s.permissions];
const context=s=>JSON.stringify([audience(s),s.identity.scope,s.config.mode,s.config.tdp_url,
  s.config.instance,s.config.offline,s.config.ready,s.token]);
const changed='账号、权限或数据源已切换，请刷新后重新进入。';
const sameRights=(a,b)=>['team','admin','lead'].every(k=>a[k]===undefined||!!a[k]===!!b[k])&&
  JSON.stringify([...a.roles].sort())===JSON.stringify([...b.roles].sort());

function validate(state,{scope,desk:d,inbox:box}){
  const demo=state.config.mode==='demo',previous=state.identity.scope;
  if(!scope||typeof scope!=='string'||!d?.actor||scope!==d.scope||d.team!==!!state.account||!sameRights(state.identity,d)||
     (demo&&previous?.startsWith('demo:')&&scope!==previous)||
     (box&&(box.actor!==d.actor||box.scope!==scope||box.team!==d.team||box.demo!==demo)))throw Error(changed);
  checkWorkspace(state,scope,d.actor);
  if(box&&(!Array.isArray(box.roles)||!Array.isArray(box.items)||!Array.isArray(box.gaps)))
    throw Error('无法核对统一待办，请刷新后重试。');
}

function perspectives(d,box){
  const audit=d.roles.includes('auditor');
  if(!box)return {roles:[],recommended:audit?'auditor':d.admin?'admin':d.lead?'lead':'analyst'};
  const roles=Object.keys(views).filter(k=>box.roles.includes(k)&&(audit?k==='auditor':
    k!=='auditor'&&(k!=='admin'||d.team&&d.admin)&&(k!=='lead'||!d.team||d.lead)));
  const choices=[box.default_role,box.counts?.review&&'reviewer',box.counts?.mine&&'operator',
    d.admin&&'admin',d.lead&&'lead','analyst',...roles];
  return {roles,recommended:choices.find(k=>roles.includes(k))||''};
}

// Persist one role key, never names, tokens, source paths, queries or task identifiers.
// A Team login keeps its preference only in this tab. Without storage use memory.
async function preferenceKey(s,roles){
  if(!crypto.subtle||s.account&&!s.session&&!s.token)return;
  const bytes=new TextEncoder().encode(JSON.stringify([audience(s),s.account?s.token:null,
    s.identity.scope,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline,roles]));
  const hash=await crypto.subtle.digest('SHA-256',bytes);
  return 'tracelens.ui.workbench.v1.'+Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('');
}

function timeLeft(item,now){
  const overdue=item.filters.includes('overdue'),soon=item.filters.includes('soon');
  let label=overdue?'已逾期':soon?'即将到期':'未设截止时间';
  if(Number.isSafeInteger(item.due)&&item.due>0&&Number.isSafeInteger(now)){
    const delta=item.due-now,minutes=Math.ceil(Math.abs(delta)/60);
    const duration=minutes>=1440?Math.floor(minutes/1440)+' 天':minutes>=60?Math.floor(minutes/60)+' 小时':minutes+' 分钟';
    if(overdue&&delta<0)label='逾期 '+duration;
    else if(!overdue)label=delta>0?'剩余 '+duration:'截止 '+stamp(item.due);
  }
  return `<span class="wb-time ${overdue?'wb-late':soon?'wb-soon':''}" title="${esc(item.due?stamp(item.due):label)}">${icon('clock')}${esc(label)}</span>`;
}

function priorities(box,role){
  // Keep the server's urgency order inside each view's area of responsibility.
  const match={
    analyst:i=>['incident','asset','access','cloud','recurrence'].includes(i.kind),
    operator:i=>i.filters.includes('mine')&&['desk','repair','supplement'].includes(i.kind),reviewer:i=>i.filters.includes('review'),
    lead:i=>i.filters.includes('team'),executive:i=>i.filters.includes('overdue')||i.filters.includes('repairs'),
    admin:i=>['change','integration'].includes(i.kind)
  }[role];
  if(!match)return box.items.slice(0,3);
  const first=[],rest=[];
  for(const item of box.items){
    const list=match(item)?first:rest;
    if(list.length<3)list.push(item);
    if(first.length===3)break;
  }
  return first.concat(rest).slice(0,3);
}

function priorityRow(item,now,first,audit){
  const level=/^P[1-4]$/.test(item.priority)?item.priority:'待定';
  const priority=badge(level,level==='P1'?'red':level==='P2'?'orange':'outline');
  const title=esc(item.title||'未命名事项'),action=esc(audit?'查阅记录':item.action||'查看详情');
  const meta=[Object.hasOwn(kinds,item.kind)?kinds[item.kind]:'待办',item.status,item.assignee].filter(Boolean).join(' · ');
  const reason=item.reason||item.summary||'请打开待办核对处理要求。';
  const when=timeLeft(item,now);
  // An item can only preselect a validated Inbox id. Never use an API-supplied path.
  return `<a class="${first?'wb-first':'wb-next'}" href="#inbox/item/${item.id}">
    ${first?`<span class="wb-meta">${priority}<span>${esc(meta)}</span>${when}</span>
      <span class="wb-focus"><span><strong>${title}</strong><span class="wb-reason">${esc(reason)}</span></span>
      <span class="wb-action"><span>${action}</span>${icon('arrow')}</span></span>`:
    `${priority}<span class="wb-subject">${title}</span>${when}<span class="wb-step">${action}</span>${icon('chevron')}`}</a>`;
}

function overview(box,d,role,view){
  const audit=d.roles.includes('auditor'),partial=box.truncated||box.gaps.length;
  const picks=priorities(box,role);
  const cards=view.keys.map(k=>k==='team'&&(!d.team||!d.lead)?'mine':k);
  const blank=`<div class="tl-inbox-empty wb-empty"><span class="tl-tile">${icon(partial?'help':'check')}</span>
    <div><h3>${partial?'可见范围内暂无待办':'暂无待办任务'}</h3>
    <p>${partial?'部分数据尚未核实，请查看下方说明。':audit?'可从操作审计追溯已办结任务。':'可从下方快捷入口继续工作，或查看协作进度。'}</p></div></div>`;
  return `<div class="wb-overview">
    <section class="panel wb-priorities" aria-labelledby="wb-priority-title">
      <div class="wb-section"><h2 id="wb-priority-title">${icon('desk')}${audit?'优先查阅':'优先处理'}</h2>
        <a href="#inbox">统一待办 ${icon('arrow')}</a></div>
      ${picks.map((item,i)=>priorityRow(item,box.now,i===0,audit)).join('')||blank}
    </section>
    <section class="panel wb-summary" aria-labelledby="wb-summary-title">
      <div class="wb-section"><h2 id="wb-summary-title">${icon('overview')}待办概览</h2>
        <small>${partial?'部分数据 · ':''}${box.now?clock(box.now)+' 更新':'更新时间未知'}</small></div>
      <div class="wb-metrics">${cards.map(key=>{
        const [label,symbol]=categories[key],n=box.counts?.[key],known=Number.isSafeInteger(n)&&n>=0;
        return `<a href="#inbox/${key}" data-wb-filter="${key}" class="${known&&n?'wb-active':''}">
          <span>${icon(symbol)}${label}</span><strong>${known?n:'—'}</strong>${icon('chevron')}</a>`;
      }).join('')}</div>
    </section></div>`;
}

function gaps(box){
  if(!box||!box.truncated&&!box.gaps.length)return '';
  return `<details class="wb-gaps"><summary>${box.truncated?'待办已截断，仅展示部分记录':'部分数据未核实'} · 查看说明</summary>
    ${box.gaps.map(gap=>`<p>${esc(gap)}</p>`).join('')}</details>`;
}

function heading(state,d,roles,recommended,choice,menu){
  const audit=d.roles.includes('auditor'),unread=d.notices.filter(n=>!n.seen).length;
  const who=audit?'审计员':d.admin?'协作管理员':d.lead?'值班负责人':
    d.roles.map(k=>d.role_names[k]).filter(Boolean).join(' · ')||(d.team?'团队成员':'个人工作区');
  const selector=roles.length>1?`<div class="wb-chooser">${icon('users')}
    <select aria-label="切换工作台视角" id="wb-role" aria-controls="wb-content">
      ${roles.map(k=>`<option value="${k}" ${k===choice?'selected':''}>${views[k].name}视角${k===recommended?' · 推荐':''}</option>`).join('')}
    </select>${icon('chevron')}</div>`:roles.length?badge(views[choice].name+'视角','blue'):'';
  return `<div class="page-heading">
    <div><div class="actions"><h1>${audit?'审计工作台':d.lead?'团队工作台':'安全运营工作台'}</h1>${selector}</div>
      <p class="subtitle">${esc([state.org,who].filter(Boolean).join(' · '))}　/　<span id="wb-hint" role="status"></span></p></div>
    <div class="actions">${link('hub',icon('overview')+' 运营概览')}${btn('reload',icon('refresh')+' 刷新')}
      ${link('desk/notices','通知中心'+(unread?' · '+unread+' 未读':''))}
      ${audit?link('desk/audit','审计记录','primary'):menu.investigate?btn('launch',icon('plus')+' 发起调查','','primary'):
        d.team?link('identity','账号与安全'):''}</div></div>`;
}

function shortcuts(view,menu,firstVisit,box){
  const paths=view.paths.filter(key=>menu.features.has(key)&&!(firstVisit&&key==='market'));
  return `<div class="tl-strip"><div class="actions wb-links">${icon('star')}
    ${paths.map(key=>link(key,esc(menu.features.get(key).name),'small ghost')).join('')}</div>
    ${firstVisit?(box?link('inbox',icon('desk')+' 统一待办','ghost small'):''):menu.investigate?demos(menu.automate):''}</div>`;
}

function queue(d){
  if(!d.jobs.length)return '';
  return `<div class="tl-grid"><section class="panel tl-queue">
    <div class="op-row"><h2>工作队列</h2><small>协作任务 · ${d.jobs.filter(pending).length} 项未完成</small></div>
    <input type="search" placeholder="搜索任务、成员或编号" id="tl-keyword" aria-label="搜索任务" maxlength="160" autocomplete="off">
    <div class="tl-filters" id="tl-filters"></div><div id="tl-list" aria-label="协作任务列表" role="group"></div></section>
    <section id="tl-detail" class="panel tl-detail" aria-label="任务详情"></section></div>`;
}

export function createWorkspace({state,api,desk,modal,closeModal,toast,setConfig,route}){
  let w,selected='',filter='all',term='',timer,scope,job,pinned,root,epoch=0,current,preferred;
  function destroy(){
    epoch++;
    clearTimeout(timer);
    root?.remove();
    root=w=job=current=null;
  }
  function guard(){
    const n=epoch,version=state.routeVersion,owner=context(state),hash=location.hash;
    return ()=>{
      if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
      if(owner===context(state))return true;
      destroy();
      toast(changed,true);
      return false;
    };
  }
  function renderQueue(){
    const d=w.desk,rows=d.jobs.filter(pending),due=j=>pending(j)&&j.due>0&&j.due<=Date.now()/1000+1800;
    const sorted=[...d.jobs].sort((a,b)=>Number(pending(b))-Number(pending(a))||Number(!!mine(b))-Number(!!mine(a))||
      (pending(a)?a.due-b.due:b.updated-a.updated));
    const list=sorted.filter(j=>(filter==='all'||filter==='mine'&&mine(j)||filter==='due'&&due(j)||filter==='done'&&!pending(j))&&
      [j.label,j.owner,j.assignee,j.id,code(j),...j.reviewers].join(' ').toLowerCase().includes(term.toLowerCase()));
    job=list.find(j=>j.id===selected)||list[0];
    selected=job?.id||'';
    const modes=[['all','全部',d.jobs.length],...(!d.roles.includes('auditor')?[['mine','我的待办',d.jobs.filter(mine).length]]:[]),
      ['due','临期',rows.filter(due).length],['done','已办结',d.jobs.length-rows.length]];
    $('tl-filters').innerHTML=modes.map(([k,label,n])=>`<button data-action="tl-filter" data-id="${k}" aria-pressed="${k===filter}">${label} <b>${n}</b></button>`).join('');
    $('tl-list').innerHTML=list.length?list.map(j=>`<button class="tl-job" data-action="tl-choose" aria-controls="tl-detail"
        data-id="${j.id}" aria-pressed="${selected===j.id}" tabindex="${selected===j.id?0:-1}">
        <span class="op-row"><span class="tl-code">${code(j)}</span>${status(j)}</span>
        <strong>${esc(j.label)}</strong><span class="op-row"><small>${esc(whom(j))}</small><small class="${due(j)?'tl-gold':''}">${esc(remaining(j))}</small></span></button>`).join(''):empty('暂无匹配任务');
    $('tl-detail').innerHTML=job?jobView(d,job):`<div class="tl-empty">${icon('check')}<h2>当前队列没有匹配任务</h2><p>查看最近调查或切换筛选条件。</p>${btn('filter','查看全部','all')}</div>`;
  }
  function recent(){
    if(!w.cases.length&&!w.runs.length)return '';
    const states={running:'执行中',waiting_human:'等待办理',finished:'已完成',paused:'暂停中',failed:'失败',interrupted:'中断',stopped:'已停止',investigating:'调查中',monitoring:'持续观察',closed:'已归档'};
    const line=(url,i,title,desc,r)=>`<a class="tl-recent" href="#${esc(url)}"><span class="tl-tile">${icon(i)}</span>
      <div><strong>${esc(title)}</strong><small>${esc(desc)}</small></div>${badge(states[r.status]||r.status,r.status==='finished'?'green':'outline')}${icon('arrow')}</a>`;
    return `<div class="tl-recents"><section class="panel">${head('最近调查','cases','全部档案')}
      ${w.cases.slice(0,5).map(c=>line('case/'+c.id,'archive',c.ip,stamp(c.updated_at),c)).join('')||empty('还没有调查档案')}</section>
      <section class="panel">${head('剧本执行','playbooks/runs','执行中心')}
      ${w.runs.slice(0,5).map(r=>line('playbooks/run/'+r.id,'playbooks',r.book_name,r.target+' · '+stamp(r.started_at),r)).join('')||empty('还没有剧本执行记录')}</section></div>`;
  }
  function head(title,key,text){return `<div class="panel-header"><h2>${title}</h2><a href="#${key}">${text} ↗</a></div>`}


  function bindQueue(active){
    const field=$('tl-keyword'),list=$('tl-list');
    if(!field)return;
    field.value=term;
    renderQueue();
    field.oninput=()=>{if(active()){term=field.value.trim();renderQueue()}};
    field.onkeydown=e=>{
      if(e.isComposing||!active())return;
      if(e.key==='ArrowDown'){
        e.preventDefault();
        list.querySelector('[aria-pressed=true]')?.focus();
      }
    };
    list.onkeydown=e=>{
      if(!['ArrowDown','ArrowUp','Home','End'].includes(e.key)||e.altKey||e.ctrlKey||e.metaKey||!active())return;
      const rows=[...list.querySelectorAll('.tl-job')],at=rows.indexOf(e.target);
      if(at<0)return;
      e.preventDefault();
      const index=e.key==='Home'?0:e.key==='End'?rows.length-1:at+(e.key==='ArrowDown'?1:-1);
      rows[index]?.click();
    };
  }

  function connect(menu){
    if(state.config.ready)return '';
    return `<div class="wb-connection actions">${icon('sources')}
      ${state.config.offline?'当前已离线，仍可使用留存证据。':'尚未连接 TDP。'}
      ${menu.features.has('settings')?link('settings','配置连接','small ghost'):''}
      ${menu.investigate?link('fusion/import','导入证据','small ghost'):''}</div>`;
  }

  async function show(){
    destroy();
    if(!home())throw Error('请从导航重新进入工作台。');
    const loading=guard();
    let data;
    try{data=await api('/api/workspace')}catch(error){if(loading())throw error;return}
    if(!loading())return;
    validate(state,data);
    const {desk:d,inbox:box}=data;
    const {roles,recommended}=perspectives(d,box);
    d.jobs=d.jobs.filter(j=>validId(j.id));
    data.cases=data.cases.filter(c=>validId(c.id)&&(!c.source||c.source===data.scope));
    data.runs=data.runs.filter(r=>validId(r.id));
    if(box){
      const valid=i=>validId(i?.id)&&Array.isArray(i.filters)&&i.filters.includes('all');
      if(!box.items.every(valid)){
        box.items=box.items.filter(valid);
        box.gaps.push('部分待办编号或分类无效，已跳过。');
      }
    }
    state.identity={...state.identity,actor:d.actor,admin:d.admin,lead:d.lead,team:d.team,roles:d.roles,scope:data.scope};
    const active=guard(),owner=context(state);
    const key=roles.length>1?await preferenceKey(state,roles).catch(()=>null):null;
    if(!active())return;
    const group=JSON.stringify([owner,roles]);
    if(scope!==group){filter='all';term='';selected='';scope=group;preferred=''}
    const storage=d.team?'sessionStorage':'localStorage';
    try{if(key)preferred=window[storage].getItem(key)}catch{/* Storage may be disabled. */}
    const choice=roles.includes(preferred)?preferred:recommended;
    w=data;current=active;
    desk.attach(d);
    if(pinned?.owner!==owner)pinned=null;
    if(pinned){
      const entry=d.jobs.find(j=>j.run===pinned.run&&pending(j));
      if(entry){selected=entry.id;pinned=null}
      else if(w.runs.some(r=>r.id===pinned.run&&['stopped','failed','finished','interrupted'].includes(r.status)))pinned=null;
    }

    const menu=navigation(state),audit=d.roles.includes('auditor');
    const firstVisit=!state.config.ready&&!state.config.offline&&!d.jobs.length&&!w.cases.length&&!w.runs.length&&
      !box?.items.length&&!box?.counts?.all&&!box?.truncated&&menu.automate&&!d.admin&&!d.lead&&!d.roles.length;
    root=document.createElement('div');
    root.className='wb';
    root.innerHTML=heading(state,d,roles,recommended,choice,menu)+
      (firstVisit?'':connect(menu))+'<div id="wb-content"></div>'+
      (firstVisit?welcome(k=>!d.team||state.permissions.includes(k)):queue(d)+(audit?'':recent()));
    $('main').replaceChildren(root);
    root.onclick=e=>{if(!active()){e.preventDefault();e.stopPropagation()}};
    function paint(role){
      const view=views[role]||general;
      $('wb-hint').textContent=view.focus;
      const blank=`<section class="panel tl-inbox-empty wb-empty"><span class="tl-tile">${icon('check')}</span>
        <div><h2>暂无待办任务</h2><p>可查看当前平台的协作进度。</p></div>${link('desk/board','查看任务看板')}</section>`;
      const summary=firstVisit?'':box?overview(box,d,role,view):d.jobs.length?'':blank;
      $('wb-content').innerHTML=summary+gaps(box)+shortcuts(view,menu,firstVisit,box);
    }
    paint(choice);
    const selector=$('wb-role');
    if(selector)selector.onchange=()=>{
      if(!active())return;
      if(!roles.includes(selector.value)){selector.value=roles.includes(preferred)?preferred:recommended;return}
      preferred=selector.value;
      try{if(key)window[storage].setItem(key,preferred)}catch{/* Keep the in-memory choice. */}
      paint(preferred);
    };
    bindQueue(active);
    if(firstVisit)return;
    const poll=async()=>{
      if(!active())return;
      if(!$('dialog').open&&!document.hidden&&!$('tl-keyword')?.matches(':focus')&&!selector?.matches(':focus')){
        try{
          const next=await api('/api/desk');
          if(!active())return;
          if(next.actor!==d.actor||next.scope!==d.scope||!sameRights(d,next))return route();
          const notices=root.querySelector('a[href="#desk/notices"]');
          const unread=next.notices.filter(n=>!n.seen).length;
          if(notices)notices.textContent='通知中心'+(unread?' · '+unread+' 未读':'');
          if(!$('dialog').open&&(next.jobs.length!==d.jobs.length||
              next.jobs.some((j,i)=>j.rev!==d.jobs[i].rev||j.id!==d.jobs[i].id||
                JSON.stringify(j.actions)!==JSON.stringify(d.jobs[i].actions))))return route();
        }catch(e){if(active())toast(e.message,true)}
      }
      if(active())timer=setTimeout(poll,15000);
    };
    timer=setTimeout(poll,pinned?800:15000);
  }

  async function demo(){
    closeModal();
    let active=guard();
    if(state.config.mode!=='demo'){
      if(state.config.tdp_url&&!confirm('切换到演练会暂停当前平台的自动复查，确认继续？'))return;
      const config=await api('/api/mode',{mode:'demo'});
      if(!active())return;
      if(config.mode!=='demo')throw Error(changed);
      setConfig(config);
      clearTimeout(timer);
      active=guard();
    }
    const d=await api('/api/desk');
    if(!active())return;
    validate(state,{scope:d.scope,desk:d});
    const book=await api('/api/desk/example',{scope:d.scope});
    if(!active())return;
    const r=await api('/api/playbooks/debug',{book,scope:d.scope,sample:'timing',interactive:true});
    if(!active())return;
    if(!validId(r.id))throw Error('演练记录编号无效。');
    filter='all';selected='';term='';
    pinned={run:r.id,owner:context({...state,identity:{...state.identity,scope:d.scope}})};
    for(let i=0;i<45;i++){
      const result=await api('/api/playbooks/run',{scope:d.scope,run_id:r.id});
      if(!active())return;
      if(result.status==='waiting_human')break;
      if(result.status!=='running'){location.hash='playbooks/run/'+r.id;return}
      await new Promise(resolve=>setTimeout(resolve,100));
      if(!active())return;
    }
    if(home())await route();else location.hash='home';
  }

  async function click(b){
    const action=b.dataset.action.slice(3),id=b.dataset.id;
    // The investigation launch dialog can also start a demo outside #home.
    if(action==='demo'&&navigation(state).automate&&(root?.contains(b)||$('tl-launch')?.contains(b)))return demo();
    if(!root?.contains(b)||!current())return;
    if(action==='reload')return route();
    if(action==='trial'&&navigation(state).automate){
      const active=current,meta=await api('/api/playbooks');
      if(!active())return;
      if(meta.scope!==w.scope)throw Error(changed);
      const r=await api('/api/playbooks/start',{scope:meta.scope,id:'outbound',sample:'timing'});
      if(!active())return;
      if(!validId(r.id))throw Error('演练记录编号无效。');
      location.hash='playbooks/run/'+r.id;return;
    }
    if(action==='filter'||action==='choose'){
      if(action==='filter'){filter=id;term='';$('tl-keyword').value=''}
      else selected=id;
      renderQueue();
      const list=action==='filter'?'tl-filters':'tl-list';
      $(list).querySelector('[aria-pressed=true]')?.focus();
      if(action==='choose'&&innerWidth<820)$('tl-detail').scrollIntoView({block:'start'});
      return;
    }
    if(action==='proof'){
      const e=job?.evidence.find(x=>x.ref===id);
      if(!e)return;
      modal('证据摘要 · '+id,`<div class="tl-kv">来源<b>${esc(refNames[e.source]||'其他')}</b></div>
        <div class="tl-kv">记录<b>${esc(eventTitle(e))}</b></div><div class="tl-kv">时间<b>${e.time?stamp(e.time):'未知'}</b></div>
        <p class="op-hint">当前任务共享了脱敏摘要。请结合设备标识、原始记录和覆盖范围判断，避免仅凭单个事件推断失陷。</p>
        ${validId(job.run)?link('playbooks/run/'+job.run,'回到原始调查 ↗'):''}`);
      $('dialog').classList.add('evidence-drawer');
    }
  }
  function follow(){
    if(validId(job?.run)&&current()){
      pinned={run:job.run,owner:context(state)};selected='';filter='all';term='';
    }
  }
  return {show,click,follow,destroy};
}
