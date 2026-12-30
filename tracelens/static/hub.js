import {esc,icon,badge,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';
import {navigation} from './shell.js';

const groups={
  investigate:['事件调查','search'],
  govern:['风险治理','shield'],
  operate:['运营概况','activity']
};
const states={attention:'需关注',normal:'正常',unknown:'未知'};
const priorities={high:['高优先级','red',0],medium:['中优先级','orange',1],normal:['常规','blue',2]};
const count=n=>Number.isSafeInteger(n)&&n>=0;
const text=s=>typeof s==='string'&&s.trim();
const workspace=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity.actor,s.identity.scope,
  s.identity.admin,s.identity.lead,s.identity.roles,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);

function validate(state,data){
  if(!text(data?.scope)||!text(data.actor)||data.team!==!!state.account||data.demo!==(state.config.mode==='demo')||
      (data.demo&&state.identity.scope?.startsWith('demo:')&&data.scope!==state.identity.scope))
    throw Error('工作区已切换，请刷新后重新进入。');
  checkWorkspace(state,data.scope,data.actor);
  const invalid='无法核对运营概览，请刷新后重试。';
  if(!count(data.now)||!data.now||!Number.isFinite(new Date(data.now*1000).getTime())||
      !Array.isArray(data.sections)||!Array.isArray(data.actions)||!Array.isArray(data.gaps)||!data.gaps.every(text))
    throw Error(invalid);
  const ids=new Set();
  for(const item of data.sections){
    if(!item||![item.id,item.title,item.description,item.state,item.group].every(text)||ids.has(item.id)||
        typeof item.unit!=='string'||!Object.hasOwn(groups,item.group)||!Object.hasOwn(states,item.state)||
        !(count(item.value)||item.value===null&&item.state==='unknown'))throw Error(invalid);
    ids.add(item.id);
  }
  for(const action of data.actions){
    if(!action||![action.title,action.reason,action.priority].every(text)||!Object.hasOwn(priorities,action.priority)||
        !count(action.count))throw Error(invalid);
  }
}

// Resolve only fixed feature paths already available in this visitor's navigation.
function row(features,path,cls,content,subset){
  const target=typeof path==='string'&&features.get(path.replace(/^#/,''));
  if(!target||target.path==='hub')return `<div class="${cls}">${content}</div>`;
  const dest=target.path==='repairs'&&subset?'repairs/'+subset:target.path;
  return `<a class="${cls}" href="#${dest}" title="查看${target.name}">${content}${icon('chevron')}</a>`;
}

function emptyQueue(sections){
  const [title,hint]=sections.every(s=>s.state==='unknown')?
    ['暂无可核实的业务指标','可从下方指标进入对应模块，核对数据来源和可见范围。']:
    sections.some(s=>s.state==='attention')?
    ['当前账号暂无可办理的优先事项','部分指标仍需关注，可在下方查看授权范围内的记录。']:
    ['暂无优先事项','当前可见记录未产生待办，未知指标不参与判断。'];
  return `<div class="hub-empty">${icon('desk')}<strong>${title}</strong><p>${hint}</p></div>`;
}

function queue({actions,sections},features){
  const sorted=[...actions].sort((a,b)=>priorities[a.priority][2]-priorities[b.priority][2]);
  return `<section id="hub-actions" class="panel" aria-labelledby="hub-next">
    <div class="panel-header"><h2 id="hub-next">${icon('desk')} 优先处理</h2>
      ${sorted.length?`<small>按优先级排序 · ${sorted.length} 类</small>`:''}</div>
    <div class="hub-queue">${sorted.map(a=>{
      const [label,tone]=priorities[a.priority];
      return row(features,a.route,'hub-action',`${badge(label,tone)}
        <span class="hub-copy"><strong>${esc(a.title)}</strong><small>${esc(a.reason)}</small></span>
        <b class="hub-value">${a.count}</b>`,a.priority==='high'?'overdue':'active');
    }).join('')||emptyQueue(sections)}</div>
  </section>`;
}

// Count indicators, never sum workloads with different units or overlapping records.
function distribution(sections){
  const total=sections.length;
  const entries=Object.entries(states).map(([key,label])=>[key,label,sections.filter(s=>s.state===key).length]);
  let offset=0;
  const arcs=entries.map(([key,,n])=>{
    if(!n)return '';
    const size=n/total*100;
    const arc=`<circle data-state="${key}" cx="50" cy="50" r="42" pathLength="100"
      stroke-dasharray="${size} 100" stroke-dashoffset="${-offset}"/>`;
    offset+=size;
    return arc;
  }).join('');
  return `<section class="panel hub-summary" aria-labelledby="hub-distribution">
    <div class="panel-header"><h2 id="hub-distribution">${icon('overview')} 指标状态</h2><small>按指标项数统计</small></div>
    <div class="hub-chart"><div class="hub-ring">
      <svg viewBox="0 0 100 100" aria-hidden="true" fill="none" stroke-width="10">
        <circle cx="50" cy="50" r="42"/>${arcs}</svg>
      <strong>${total}</strong><small>全部指标</small></div>
      <dl>${entries.map(([key,label,n])=>`<div data-state="${key}"><dt>${label}</dt><dd>${n}</dd></div>`).join('')}</dl>
    </div>
  </section>`;
}

function metric(item,features){
  return row(features,item.route,'hub-metric',`<span class="hub-copy">
    <strong>${esc(item.title)}</strong><small>${esc(item.description)}</small></span>
    <span class="hub-reading" data-state="${item.state}">
      <span class="hub-value">${item.value===null?'—':item.value+'<small>'+esc(item.unit)+'</small>'}</span>
      <span class="hub-state">${states[item.state]}</span></span>`);
}

function render(data,features,offline){
  const source=data.demo?'合成演练':data.scope==='local://offline'?'本机离线库':offline?'离线留存':'当前数据源';
  const ordered=Object.keys(states).flatMap(key=>data.sections.filter(s=>s.state===key));
  return `<div class="page-heading">
    <div><div class="actions"><h1>运营概览</h1>${badge(source,data.demo?'orange':'blue')}</div>
      <p class="subtitle">${data.team?'团队工作区':'个人工作区'} · 仅显示当前账号可见的已有记录　${icon('clock')} ${stamp(data.now)} 统计</p></div>
    <div class="actions"><a class="button" href="#home">${icon('home')} 返回工作台</a>
      <button class="button primary" type="button" data-action="hub-refresh">${icon('refresh')} 刷新概览</button></div>
  </div>
  <div class="hub-top">${queue(data,features)}${distribution(data.sections)}</div>
  <div class="hub-tools">
    <h2>业务指标 <small role="status" id="hub-count"></small></h2>
    <form id="hub-filter" aria-label="按指标状态筛选">
      ${Object.entries({all:'全部',...states}).map(([key,label])=>`<label>
        <input type="radio" name="status" value="${key}" aria-controls="hub-groups" ${key==='all'?'checked':''}>${label}</label>`).join('')}
    </form>
  </div>
  <div id="hub-groups">${Object.entries(groups).map(([key,[label,symbol]])=>`<section class="panel hub-group" aria-labelledby="hub-${key}">
    <div class="panel-header"><h3 id="hub-${key}">${icon(symbol)} ${label}</h3></div>
    ${ordered.filter(s=>s.group===key).map(s=>metric(s,features)).join('')}
    <p class="hub-blank" hidden>暂无匹配指标</p></section>`).join('')}</div>
  ${data.gaps.length?`<details class="panel hub-gaps" open><summary>数据缺口与统计说明 · ${data.gaps.length} 条</summary>
    <ul>${data.gaps.map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul></details>`:''}`;
}

export function createHub({state,api,toast,route}){
  let epoch=0,version,context,root;
  function destroy(){
    epoch++;
    root?.remove();
    root=context=null;
  }
  function current(n){
    if(n!==epoch||version!==state.routeVersion||location.hash!=='#hub')return false;
    if(workspace(state)!==context){
      destroy();
      toast('工作区已切换，请刷新后重新进入。',true);
      return false;
    }
    return true;
  }
  function filter(status){
    let visible=0;
    for(const group of root.querySelectorAll('.hub-group')){
      const rows=group.querySelectorAll('.hub-metric');
      let matches=0;
      for(const item of rows){
        item.hidden=status!=='all'&&item.querySelector('[data-state]').dataset.state!==status;
        if(!item.hidden)matches++;
      }
      visible+=matches;
      const empty=group.querySelector('.hub-blank');
      empty.hidden=matches>0;
      empty.textContent=rows.length?'暂无匹配指标':'暂无可见指标';
    }
    root.querySelector('#hub-count').textContent=(states[status]||'全部')+' · '+visible+' 项';
  }
  function submit(form,values){
    if(form.id==='hub-filter'&&root?.contains(form)&&current(epoch)&&
        (values.status==='all'||Object.hasOwn(states,values.status)))filter(values.status);
  }
  async function click(button){
    if(button.dataset.action!=='hub-refresh'||!root?.contains(button)||!current(epoch))return;
    const owner=context,reload=route(),expected=state.routeVersion;
    await reload;
    if(expected===state.routeVersion&&context===owner&&root&&current(epoch)&&document.activeElement===document.body)
      root.querySelector('[data-action="hub-refresh"]').focus({preventScroll:true});
  }
  async function show(page,section,id){
    destroy();
    if(page!=='hub'||section||id||location.hash!=='#hub')throw Error('请从工作台重新打开运营概览。');
    const n=epoch;
    version=state.routeVersion;context=workspace(state);
    let data;
    try{data=await api('/api/hub')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    validate(state,data);
    root=document.createElement('div');
    root.id='hub-board';
    root.innerHTML=render(data,navigation(state).features,state.config.offline);
    root.querySelector('#hub-filter').onchange=e=>e.currentTarget.requestSubmit();
    root.onclick=e=>{if(e.target.closest('a')&&!current(n))e.preventDefault()};
    filter('all');
    document.getElementById('main').replaceChildren(root);
  }
  return {show,click,submit,destroy};
}
