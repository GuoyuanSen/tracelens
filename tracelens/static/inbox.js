import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const filters={all:'全部',mine:'我的待办',review:'待审批',overdue:'已逾期',soon:'即将到期',evidence:'待补证',repairs:'整改工单',team:'团队'};
const sources={
  desk:['协作任务','desk/task'],approval:['审批任务','desk/task'],repair:['整改工单','repairs/detail'],
  exception:['风险例外','exceptions/detail'],recurrence:['复发记录','recurrences/detail'],
  asset:['资产治理','assets/detail'],access:['身份风险','access/detail'],cloud:['云与容器','cloud/detail'],
  incident:['安全事件','incidents'],change:['变更观察','changes/detail'],integration:['集成记录','integrations/detail'],
  supplement:['工单补证','inbox/item']
};
const priorities={P1:'P1',P2:'P2',P3:'P3',P4:'P4',pending:'待定'};
const ordering={rank:'优先处理',due:'最早到期',updated:'最近更新'};
const responses={accept:'确认接单',respond:'提交补证编号',verify:'核收编号',cancel:'撤回请求'};
const size=10;
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const seconds=n=>Number.isSafeInteger(n)&&n>=0&&Number.isFinite(new Date(n*1000).getTime());
const text=s=>typeof s==='string'&&s.trim();
const workspace=s=>JSON.stringify([s.tenant,s.org,s.org_id,s.session,s.token,s.account,s.identity.actor,s.identity.scope,s.identity.team,
  s.identity.admin,s.identity.lead,s.identity.roles,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const defaults=(filter='all')=>({filter,q:'',kind:'',priority:'',order:'rank',page:1,selected:'',scroll:0});
const filterHash=filter=>filter==='all'?'#inbox':'#inbox/'+filter;
const itemHash=id=>'#inbox/item/'+id;

function validate(state,data){
  const demo=state.identity.scope;
  if(!text(data?.scope)||!text(data.actor)||data.team!==!!state.account||data.demo!==(state.config.mode==='demo')||
     (data.demo&&demo?.startsWith('demo:')&&data.scope!==demo))
    throw Error('当前工作区已切换，请刷新后重新进入统一待办。');
  checkWorkspace(state,data.scope,data.actor);
  const invalid='待办数据不完整，请刷新后重新核对。';
  if(!seconds(data.now)||!data.now||!Array.isArray(data.roles)||!Array.isArray(data.items)||
    !Array.isArray(data.gaps)||!data.gaps.every(text)||typeof data.truncated!=='boolean')throw Error(invalid);
  const ids=new Set();
  for(const item of data.items){
    if(!validId(item?.id)||ids.has(item.id)||!validId(item.source_id)||!text(item.kind)||!Object.hasOwn(sources,item.kind)||
        !text(item.priority)||!Object.hasOwn(priorities,item.priority)||!text(item.title)||!text(item.status)||
        !seconds(item.due)||!seconds(item.updated)||item.risk!=null&&typeof item.risk!=='string'||!Array.isArray(item.filters)||!item.filters.includes('all')||
        !item.filters.every(f=>text(f)&&Object.hasOwn(filters,f))||
        item.facts!=null&&(!Array.isArray(item.facts)||!item.facts.every(f=>text(f?.label)&&
          (typeof f.value==='string'||Number.isFinite(f.value)))))throw Error(invalid);
    ids.add(item.id);
  }
}

export function remaining(due,now){
  if(!due||!seconds(due)||!seconds(now))return '截止时间未知';
  const delta=due-now,abs=Math.abs(delta);
  if(!delta)return '已到期';
  const days=Math.floor(abs/86400),hours=Math.floor(abs%86400/3600),minutes=Math.floor(abs%3600/60);
  const span=days?days+' 天'+(hours?' '+hours+' 小时':''):hours?hours+' 小时'+(minutes?' '+minutes+' 分':''):
    minutes?minutes+' 分钟':'不足 1 分钟';
  return (delta<0?'逾期 ':'剩余 ')+span;
}
// Home and Inbox use the same authorized projection, including the server clock.
// Never infer a risk outcome from priority, elapsed time or workflow completion.
export function briefing(item,readOnly){
  const {kind,source_id:id,assignee,filters}=item;
  const task=kind==='desk'||kind==='approval';
  const number=item.facts?.find(f=>f?.label==='当前轮次')?.value;
  const round=/^[1-9]\d{0,8}$/.test(number)?'第 '+number+' 轮':'';
  const code=task?'TL-'+id.slice(0,7).toUpperCase():'#'+id.slice(0,8);
  const suffix=' · '+id.slice(0,8);
  const title=item.title?.endsWith(suffix)?item.title.slice(0,-suffix.length):item.title||'未命名事项';
  const person=assignee||(item.status==='待领取'?'待领取':filters.includes('mine')&&!readOnly?'本人':'待核对');
  const risk=item.risk||({
    approval:'审批结果不代表风险已解除',supplement:'补证后仍需独立复测',recurrence:'疑似复发，尚待人工确认',
    integration:'回执读取失败，执行结果未知',incident:'事件影响范围待核实'
  })[kind];
  const judgment=risk||item.reason||item.summary||'请在原记录中核对依据。';
  const step=readOnly?'查阅记录':item.action||'核对当前状态与处理记录';
  return {title,code,round,person,judgment,step,reason:risk?item.reason:'',type:sources[kind]?.[0]||'待办'};
}
function deadline(item,now){
  const tone=item.filters.includes('overdue')?'late':item.filters.includes('soon')?'soon':'';
  return `<span class="ibx-due ${tone}" title="${esc(stamp(item.due))}">${remaining(item.due,now)}</span>`;
}
const normalize=s=>s.normalize('NFKC').trim().toLowerCase();
function matches(items,view){
  const terms=normalize(view.q).split(/\s+/).map(term=>term.replace(/^(?:tl-|#)(?=[a-f0-9]+$)/,''));
  const result=items.filter(i=>{
    if(!i.filters.includes(view.filter)||view.kind&&i.kind!==view.kind||view.priority&&i.priority!==view.priority)return false;
    if(!view.q)return true;
    const searchable=normalize([i.title,i.summary,i.status,i.owner,i.assignee,i.source_id,i.id,i.reason,i.risk,i.action,
      sources[i.kind][0],...(i.facts||[]).map(f=>f.value)].join(' '));
    return terms.every(term=>searchable.includes(term));
  });
  if(view.order==='due')result.sort((a,b)=>(a.due||Infinity)-(b.due||Infinity));
  if(view.order==='updated')result.sort((a,b)=>b.updated-a.updated);
  return result;
}

function select(name,title,values,current){
  return `<select name="${name}" aria-label="${title}">${Object.entries(values).map(([k,v])=>
    `<option value="${k}" ${k===current?'selected':''}>${v}</option>`).join('')}</select>`;
}
function toolbar(data,view,team,readOnly,offline){
  const kinds=Object.entries(sources).filter(([key])=>key===view.kind||data.items.some(i=>i.kind===key));
  const notices=[...(data.truncated?['仅列出部分待办，筛选和搜索限于已载入的记录。']:[]),...data.gaps];
  const tabs=Object.entries(filters).filter(([k])=>k!=='team'||team).map(([k,label])=>{
    const count=data.items.filter(item=>item.filters.includes(k)).length;
    return `<a href="${filterHash(k)}" data-filter="${k}" ${k===view.filter?'aria-current="page"':''}>${label}<span${k==='overdue'&&count?' class="late"':''}>${count}</span></a>`;
  });
  return `<div class="ibx-head"><div class="actions"><h1>统一待办</h1>
      ${data.demo?badge('合成演练','orange'):offline?badge('离线','outline'):''}${readOnly?badge('只读','outline'):''}</div>
    <div class="ibx-scope">当前来源 · 获授权的未完成事项，分类可重叠，请以「全部」为准</div>
    <div class="actions"><details class="ibx-about"><summary>计数说明</summary><div>
      <p>每条待办在「全部」中只计一次。我的待办仅含本人需办理的事项，待审批仅含待本人表决的事项。即将到期指未来 24 小时。</p>
      <p>发起人的工单与本轮回执合计一项。补证请求按独立期限另列，办理期间只计一次待补证。协作记录含历史任务，不能与待办相加。</p>
      <p>分类计数以本次载入为准，搜索和条件筛选只改变下方队列。空队列不代表没有风险。</p>
    </div></details><small title="${esc(stamp(data.now))}">${new Date(data.now*1000).toLocaleTimeString('zh-CN',{hour12:false})} 更新</small>
      <button type="button" class="button small" data-action="ibx-refresh">${icon('refresh')} 刷新</button></div></div>
    ${notices.length?`<details class="ibx-gaps"><summary>${data.truncated?'待办已截断，查看范围说明':'部分数据暂时无法核实'}</summary>
      <ul>${notices.map(g=>`<li>${esc(g)}</li>`).join('')}</ul></details>`:''}
    <section class="panel ibx-tools" aria-label="筛选待办">
      <div class="ibx-tabs" role="navigation" aria-label="待办范围">${tabs.join('')}</div>
      <form id="ibx-filter" autocomplete="off" role="search">
        <label class="ibx-search">${icon('search')}<input type="search" name="q" maxlength="160" placeholder="搜索标题、编号、经办人或关键词" aria-label="搜索待办" value="${esc(view.q)}"></label>
        ${select('kind','来源类别',{'':'全部来源',...Object.fromEntries(kinds.map(([key,[label]])=>[key,label]))},view.kind)}
        ${select('priority','优先级',{'':'全部优先级',...priorities},view.priority)}
        <button type="submit" class="button">搜索</button><button type="button" class="button ghost" data-action="ibx-reset">重置</button>
      </form>
    </section>
    <p id="ibx-notice" role="status" hidden></p>
    <div class="ibx-columns">
      <section class="panel ibx-queue" aria-label="待办队列">
        <div class="ibx-line"><h2>待办队列 <small id="ibx-count" role="status"></small></h2>${select('order','排序方式',ordering,view.order)}</div>
        <div id="ibx-list"></div><div id="ibx-pages"></div>
      </section>
      <section id="ibx-detail" class="panel" tabindex="-1" aria-label="待办详情" aria-live="polite"></section>
    </div>`;
}

function row(item,now,active,readOnly){
  const {id,priority,status}=item;
  const {title,round,code,person}=briefing(item,readOnly);
  const meta=[status,round,person].filter(Boolean).join(' · ');
  return `<button type="button" class="ibx-row" data-action="ibx-select" data-id="${id}" aria-pressed="${active}" tabindex="${active?0:-1}" aria-controls="ibx-detail" aria-keyshortcuts="ArrowDown ArrowUp ArrowRight Home End">
    <span class="ibx-rank" data-rank="${esc(priority)}">${priorities[priority]}</span>
    <span class="ibx-copy"><strong>${esc(title)}</strong><span>${esc(meta)}</span></span>
    <span class="ibx-time">${deadline(item,now)}<small>${code}</small></span>${icon('chevron')}
  </button>`;
}

// A repair assigned to its owner can point to a separate Desk receipt task.
// Other destinations must match their source type and object ID exactly.
function actions(item,board,readOnly){
  const {source_id:id,kind,response_action:response,path}=item;
  const [label,prefix]=sources[kind];
  const link=(target,title,primary=true)=>`<a class="button${primary?' primary':''}" href="#${target}" data-inbox-origin="${item.id}">${title}${icon('arrow')}</a>`;
  if(kind==='repair'&&item.filters.includes('mine')&&item.assignee===board.actor&&
     typeof path==='string'&&/^desk\/task\/[a-f0-9]{32}$/.test(path))
    return link(path,readOnly?'查看回执任务':'前往回执任务');
  if(path!==prefix+'/'+(kind==='supplement'?item.id:id))return '<small>办理入口不可用，请刷新后核对。</small>';
  if(kind==='supplement'){
    const original=board.items.find(i=>i.kind==='repair'&&i.path===item.order_path&&i.path==='repairs/detail/'+i.source_id);
    const handle=!readOnly&&text(response)&&Object.hasOwn(responses,response)?
      `<button type="button" class="button ${response==='cancel'?'stop':'primary'}" data-action="handle-supplement" data-order="${id}">${responses[response]}${icon('arrow')}</button>`:'';
    return handle+(original?link(original.path,'查看原工单',false):'');
  }
  return link(path,(readOnly?'查看':'前往')+label)+(!readOnly&&kind==='repair'&&item.owner===board.actor&&item.supplement===true?
    `<button type="button" class="button" data-action="request-supplement" data-order="${id}">请求补证</button>`:'');
}

function factValue(f){
  const utc=typeof f.value==='string'&&/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/.test(f.value);
  if(utc)return stamp(Date.parse(f.value.slice(0,19).replace(' ','T')+'Z')/1000);
  return f.value;
}
function detail(item,board,readOnly){
  const {status,priority,summary,owner}=item;
  const {title,code,round,person,type,judgment,step,reason}=briefing(item,readOnly);
  const facts=(item.facts||[]).filter(f=>!round||f.label!=='当前轮次');
  const source=item.kind==='supplement'?'补证期限':item.kind==='exception'?'有效期至':'截止';
  return `<div class="ibx-line tl-record-head">
      <div class="ibx-type">${icon('desk')}${type} <span class="ibx-rank" data-rank="${esc(priority)}">${priorities[priority]}</span></div>
      ${badge(status,'blue')}
    </div>
    <div class="ibx-body">
      <div class="ibx-subject"><h2 id="ibx-subject">${esc(title)}</h2><span>${code}</span></div>
      <div class="ibx-people">${round?`<b>${round}</b>`:''}<span>经办人　${esc(person)}</span><span>发起人　${esc(owner||'未知')}</span></div>
      <div class="ibx-deadline tl-record-meta">${icon('clock')}${deadline(item,board.now)}${item.due?`<small>${source}　${esc(stamp(item.due))}</small>`:''}</div>
      <div class="ibx-assessment">
        <h3>${item.risk?'风险结论':'当前判断'}</h3>
        <strong>${esc(judgment)}</strong>
        ${reason?`<p class="ibx-reason">${esc(reason)}</p>`:''}
      </div>
      <div class="ibx-next">
        <h3>下一步</h3><p>${esc(step)}</p>
        <div class="actions tl-record-actions">${actions(item,board,readOnly)}</div>
      </div>
      <h3>证据与处理记录</h3>
      ${summary?`<p class="ibx-summary">${esc(summary)}</p>`:''}
      <dl class="ibx-facts">
        ${facts.map(f=>`<div><dt>${esc(f.label)}</dt><dd>${esc(factValue(f))}</dd></div>`).join('')}
        <div><dt>最近更新</dt><dd>${esc(stamp(item.updated))}</dd></div>
        <div><dt>业务编号</dt><dd class="ibx-id">${item.source_id}</dd></div>
      </dl>
    </div>`;
}

// The handoff dialog can outlive a selection while its preview is loading.
// Bind actions to the actual rendered button, never a title, row index or URL.
const handoffs=new WeakMap();
export function inboxSelection(button){
  return handoffs.get(button)?.();
}

export function createInbox({state,api,toast,route}){
  let epoch=0,version,context,hash,root,board,readOnly,results;
  // Store only view state in this tab. Reload authorized rows on every visit.
  let owner,resume,view=defaults();
  const find=selector=>root.querySelector(selector);

  function destroy(){
    epoch++;
    if(root){
      view.scroll=find('#ibx-list').scrollTop;
      resume={id:view.selected,offset:find('#ibx-detail').scrollTop};
      root.remove();
    }
    root=board=results=null;
    if(context&&context!==workspace(state)){view=defaults();owner=resume=null}
  }
  function current(n){
    if(epoch!==n||version!==state.routeVersion||hash!==location.hash)return false;
    if(context===workspace(state))return true;
    destroy();
    toast('工作区已切换，请刷新后重新进入。',true);
    return false;
  }
  function replaceHash(next){
    if(next===hash)return;
    history.replaceState(history.state,'',next);
    hash=next;
  }
  function notice(message){
    const box=find('#ibx-notice');
    box.hidden=!message;
    box.textContent=message;
  }
  function paint(missing=false){
    const total=results.length,pages=Math.ceil(total/size);
    const selected=results.findIndex(i=>i.id===view.selected);
    view.page=selected>=0?Math.floor(selected/size)+1:Math.max(1,Math.min(view.page,pages));
    const start=(view.page-1)*size,rows=results.slice(start,start+size);
    const active=missing?null:results[selected]||rows[0];
    view.selected=active?.id||'';
    const list=find('#ibx-list'),pager=find('#ibx-pages'),pane=find('#ibx-detail');
    find('#ibx-count').textContent=total+' 项';
    find('.ibx-columns').classList.toggle('ibx-blank',!total);
    pane.hidden=pager.hidden=!total;
    if(!total){
      pane.replaceChildren();
      pager.replaceChildren();
      const filtered=view.q||view.priority||view.kind;
      list.innerHTML=`<div class="ibx-empty">${icon(filtered?'search':'desk')}
        <h3>${filtered?'没有匹配的待办':'当前范围暂无待办'}</h3>
        <p>${filtered?'试试其他关键词，或清除来源和优先级筛选。':'仅显示当前来源和账号可见的未完成事项。'}</p>
        ${filtered?'<button type="button" class="button" data-action="ibx-reset">清除筛选</button>':
          view.filter!=='all'?'<a class="button" href="#inbox">查看全部待办</a>':'<a class="button" href="#home">返回工作台</a>'}</div>`;
      return;
    }
    list.innerHTML=rows.map(i=>row(i,board.now,i===active,readOnly)).join('');
    pager.innerHTML=`<small>第 ${start+1}–${start+rows.length} 项</small>
      <div class="actions"><button type="button" class="button small" data-action="ibx-prev" ${view.page===1?'disabled':''}>上一页</button>
      <span>${view.page} / ${pages}</span><button type="button" class="button small" data-action="ibx-next" ${view.page===pages?'disabled':''}>下一页</button></div>`;
    pane.scrollTop=0;
    list.scrollTop=view.scroll;
    if(!active){
      pane.innerHTML='<div class="ibx-empty"><h3>请重新选择待办</h3><p>原事项已移出队列，未切换到其他对象。</p></div>';
      find('.ibx-row').tabIndex=0;
      return;
    }
    pane.innerHTML=detail(active,board,readOnly);
    const n=epoch;
    for(const button of pane.querySelectorAll('[data-order]')){
      handoffs.set(button,()=>button.isConnected&&root?.contains(button)&&current(n)&&
        view.selected===active.id&&!readOnly?active:null);
    }
    const target=find('.ibx-row[aria-pressed=true]');
    const offset=target.getBoundingClientRect().top-list.getBoundingClientRect().top;
    if(offset<0)list.scrollTop+=offset;
    else if(offset+target.offsetHeight>list.clientHeight)list.scrollTop+=offset+target.offsetHeight-list.clientHeight;
  }

  function choose(item){
    if(!item)return;
    notice('');
    view.scroll=find('#ibx-list').scrollTop;
    view.selected=item.id;
    replaceHash(itemHash(item.id));
    paint();
    find('.ibx-row[aria-pressed=true]').focus({preventScroll:true});
  }
  function submit(form,values){
    if(form.id!=='ibx-filter'||!root?.contains(form)||!current(epoch))return;
    view.q=String(values.q||'').slice(0,160);
    view.kind=Object.hasOwn(sources,values.kind)?values.kind:'';
    view.priority=Object.hasOwn(priorities,values.priority)?values.priority:'';
    view.order=find('[name=order]').value;
    results=matches(board.items,view);
    view.page=1;view.selected='';view.scroll=0;
    if(hash.startsWith('#inbox/item/'))replaceHash(filterHash(view.filter));
    notice('');
    paint();
  }
  async function click(button){
    if(!root?.contains(button)||!current(epoch))return;
    const {action,id}=button.dataset;
    if(action==='ibx-refresh'){
      const previous=context,loading=route(),expected=state.routeVersion;
      await loading;
      if(root&&context===previous&&state.routeVersion===expected&&current(epoch)&&document.activeElement===document.body)
        find('[data-action=ibx-refresh]').focus({preventScroll:true});
    }
    if(action==='ibx-select')return choose(results.find(i=>i.id===id));
    if(action==='ibx-prev'||action==='ibx-next'){
      const page=view.page+(action==='ibx-prev'?-1:1);
      if(!results[(page-1)*size])return;
      view.page=page;view.scroll=0;view.selected='';
      if(hash.startsWith('#inbox/item/'))replaceHash(filterHash(view.filter));
      notice('');
      paint();
      find('.ibx-row').focus({preventScroll:true});
    }
    if(action==='ibx-reset'){
      const form=find('#ibx-filter');
      for(const field of ['q','kind','priority'])form.elements[field].value='';
      find('[name=order]').value='rank';
      submit(form,{});
      form.elements.q.focus();
    }
  }
  function bind(n){
    const form=find('#ibx-filter'),about=find('.ibx-about');
    about.onkeydown=e=>{
      if(e.key==='Escape'){about.open=false;about.querySelector('summary').focus()}
    };
    about.onfocusout=e=>{if(!about.contains(e.relatedTarget))about.open=false};
    const search=()=>{if(current(n))submit(form,Object.fromEntries(new FormData(form)))};
    form.oninput=e=>{if(e.target.name==='q'&&!e.isComposing)search()};
    form.oncompositionend=search;
    form.onchange=e=>{if(e.target.tagName==='SELECT')search()};
    find('[name=order]').onchange=search;
    root.addEventListener('click',e=>{
      const button=e.target.closest('[data-order]');
      if(!current(n)||button&&inboxSelection(button)?.source_id!==button.dataset.order){e.preventDefault();e.stopPropagation();return}
      const tab=e.target.closest('[data-filter]');
      if(tab?.getAttribute('href')===hash){e.preventDefault();form.elements.q.focus()}
    },true);
    form.elements.q.onkeydown=e=>{
      if(e.key==='ArrowDown'&&!e.isComposing&&current(n)){
        e.preventDefault();
        find('.ibx-row[tabindex="0"]')?.focus();
      }
    };
    find('#ibx-detail').onkeydown=e=>{
      if(e.key==='ArrowLeft'&&!e.altKey&&!e.ctrlKey&&!e.metaKey&&current(n)){
        e.preventDefault();
        find('.ibx-row[tabindex="0"]')?.focus({preventScroll:true});
      }
    };
    find('#ibx-list').onkeydown=e=>{
      const button=e.target.closest('.ibx-row');
      if(!button||e.altKey||e.ctrlKey||e.metaKey||!current(n))return;
      const index=results.findIndex(i=>i.id===button.dataset.id);
      if(e.key==='Home'||e.key==='End'){
        e.preventDefault();
        choose(e.key==='Home'?results[0]:results.at(-1));
      }else if(e.key==='ArrowDown'||e.key==='ArrowUp'){
        e.preventDefault();
        choose(results[index+(e.key==='ArrowDown'?1:-1)]);
      }else if(e.key==='ArrowRight'){
        e.preventDefault();
        (find('#ibx-detail .button')||find('#ibx-detail')).focus();
      }
    };
  }
  async function show(page,section,id){
    destroy();
    const n=epoch;
    const target=section==='item',filter=section||'all';
    hash=location.hash;
    if(page!=='inbox'||(target?!validId(id)||hash!==itemHash(id):
      !Object.hasOwn(filters,filter)||id!==undefined||hash!==(section?'#inbox/'+filter:'#inbox')))
      throw Error('待办地址无效，请从工作台重新进入。');
    version=state.routeVersion;
    context=workspace(state);
    let data;
    try{data=await api('/api/inbox')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    validate(state,data);
    readOnly=data.roles.includes('auditor')||state.identity.roles?.includes('auditor')||
      (data.team&&!state.permissions?.includes('investigate'));
    const team=data.team&&!readOnly&&(state.identity.lead===true||state.identity.admin===true||state.identity.roles?.includes('lead'))&&
      data.roles.some(role=>role==='lead'||role==='admin');
    if(filter==='team'&&!team)throw Error('当前账号无团队队列权限。');
    const key=JSON.stringify([context,data.scope,data.roles]);
    if(owner!==key||(!target&&view.filter!==filter)||(target&&view.selected!==id)){
      view=defaults(target?'all':filter);
      resume=null;
    }
    owner=key;
    board=data;
    const requested=target?id:view.selected;
    results=matches(board.items,view);
    const missing=requested&&!results.some(i=>i.id===requested);
    view.selected=missing?'':requested;
    root=document.createElement('div');
    root.id='ibx-board';
    root.innerHTML=toolbar(data,view,team,readOnly,state.config.offline||data.scope==='local://offline');
    document.getElementById('main').replaceChildren(root);
    if(missing){
      notice('原待办已不在当前队列中，可能已处理、状态改变或不可见。');
      replaceHash(filterHash(view.filter));
    }
    paint(missing);
    bind(n);
    if(resume?.id&&resume.id===view.selected&&!missing){
      find('#ibx-detail').scrollTop=resume.offset;
      if(document.activeElement===document.body)
        find('.ibx-row[aria-pressed=true]')?.focus({preventScroll:true});
    }
    resume=null;
  }
  return {show,click,submit,destroy};
}
