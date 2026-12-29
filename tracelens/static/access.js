import {badge,esc,icon,localInput,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const timestamp=t=>Number.isSafeInteger(t)&&t>0&&t<1e10;
const strings=a=>Array.isArray(a)&&a.every(v=>typeof v==='string');
const levels={high:'高风险',medium:'中风险',low:'低风险',pending:'待核实'};
const reviews={pending:'待复核',reviewed:'已复核',stale:'复核已失效'};
const decisions={retain:'建议保留',reduce:'建议缩减',revoke:'建议撤销'};
const roles={lead:'值班负责人',analyst:'安全分析员',reviewer:'审批人',auditor:'审计员'};
const profiles={read:'只读观察',operator:'调查与值守',standard:'个人工作区'};
const caps={investigate:'发起调查',automate:'自动化',configure:'配置连接与模型',export:'导出数据',model:'请求模型',mcp:'使用与管理 MCP'};
const actions={assign:'安排复核',review:'记录复核意见'};
const label=(map,key)=>Object.hasOwn(map,key)?map[key]:key;
const rolesOf=r=>[r.admin?'管理员':'',...r.roles.map(k=>label(roles,k))].filter(Boolean).join('、')||'无协作角色';
const profileOf=r=>label(profiles,r.profile)||'未指定角色';
const overdue=(r,now)=>r.due>0&&r.due<=now&&r.review_state!=='reviewed';
const metrics={
  total:['全部成员','users',()=>true],
  privileged:['特权账号','shield',r=>r.rating.privileged],
  conflicts:['职责冲突','alert',r=>r.rating.conflict],
  overdue:['复核逾期','clock',overdue],
  coverage:['复核覆盖率','desk',r=>r.review_state==='reviewed']
};
const rights={investigate:'调查',reviewer:'审批',automate:'自动化'};
const has=(r,k)=>k==='reviewer'?r.roles.includes(k):r.capabilities.includes(k);
const pageSize=10;
const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
const clip=t=>`<span class="iav-clip" title="${esc(t)}">${esc(t)}</span>`;
const risk=level=>badge(levels[level],{high:'red',medium:'orange',low:'green',pending:'outline'}[level]);
const status=r=>`<span class="iav-status" data-state="${r.review_state}">${reviews[r.review_state]}</span>`;
const button=(key,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="iav-${key}" ${attrs}>${text}</button>`;
const options=map=>Object.entries(map).map(([k,v])=>`<option value="${k}">${v}</option>`).join('');
const card=(name,content,extra='')=>`<section class="panel iav-card"><div class="iav-line"><h2>${name}</h2>${extra}</div>${content}</section>`;
const facts=rows=>`<dl class="iav-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>`;
const empty=(title,help)=>`<div class="iav-empty" role="status">${icon('users')}<h3>${title}</h3><p>${help}</p></div>`;
const back='<a class="button small" href="#access">返回成员列表</a>';
const refresh=button('refresh',icon('refresh')+'刷新');
const boundary='仅记录复核依据和调整建议，不会修改 IAM 权限。';

function validItem(r,demo){
  const a=r?.rating;
  return r&&validId(r.id)&&Number.isSafeInteger(r.rev)&&r.rev>=0&&typeof r.basis==='string'&&/^[a-f0-9]{64}$/.test(r.basis)&&
    typeof r.name==='string'&&r.name&&typeof r.unit==='string'&&typeof r.profile==='string'&&strings(r.roles)&&
    strings(r.capabilities)&&r.synthetic===demo&&typeof r.admin==='boolean'&&typeof r.enabled==='boolean'&&
    a&&typeof a.level==='string'&&Object.hasOwn(levels,a.level)&&typeof a.privileged==='boolean'&&typeof a.conflict==='boolean'&&
    strings(a.reasons)&&strings(a.gaps)&&strings(a.actions)&&typeof r.responsible==='string'&&(r.due===0||timestamp(r.due))&&
    typeof r.review_state==='string'&&Object.hasOwn(reviews,r.review_state)&&typeof r.decision==='string'&&
    (r.decision==='pending'||Object.hasOwn(decisions,r.decision))&&
    Array.isArray(r.history)&&r.history.every(h=>h&&timestamp(h.at)&&[h.actor,h.action,h.note].every(s=>typeof s==='string'));
}

function overview(m){
  return `<section class="iav-metrics" aria-label="成员与复核概览">${Object.entries(metrics).map(([key,[title,symbol]])=>{
    const coverage=key==='coverage',value=coverage?(Number.isFinite(m.coverage)?m.coverage+'%':'—'):m[key];
    return `<button type="button" class="panel iav-metric" data-action="iav-metric" data-key="${key}" aria-pressed="${key==='total'}"
      title="${coverage?'筛选已复核成员':'筛选'+title}" ${m.total?'':'disabled'}>
      <span>${icon(symbol)}${title}</span><strong>${esc(value)}</strong>
      ${coverage?`<small>已复核 ${m.reviewed} / ${m.total}</small>
        <progress max="${m.total||1}" value="${m.reviewed}" aria-label="已复核成员"></progress>`:''}</button>`;
  }).join('')}</section>`;
}

function row(r,now){
  const href='#access/detail/'+r.id,late=overdue(r,now);
  const due=r.due?localInput(r.due).replace('T',' '):'未设时间';
  const flag=r.rating.conflict?'职责冲突':r.rating.privileged?'特权账号':'';
  const matrix=Object.entries(rights).map(([k,v])=>{
    const granted=has(r,k),text=(k==='reviewer'?v+'角色':v+'权限')+(granted?'已配置':'未配置')+(r.enabled?'':'，账号已停用');
    return `<td class="iav-right"><span class="${granted&&r.enabled?'iav-granted':''}" role="img" title="${text}" aria-label="${text}">
      ${granted?icon('check'):'—'}</span></td>`;
  }).join('');
  return `<tr><td><a class="iav-name" href="${href}">${clip(r.name)}</a>
      <small class="${r.enabled?'':'iav-late'}">${clip((r.enabled?'':'已停用 · ')+(r.unit||'未分组'))}</small></td>
    <td>${clip(rolesOf(r))}<small>${clip(profileOf(r))}</small></td>${matrix}
    <td>${risk(r.rating.level)}${flag?`<small>${flag}</small>`:''}</td>
    <td>${status(r)}${r.review_state==='reviewed'&&r.decision!=='pending'?`<small>${decisions[r.decision]}</small>`:''}</td>
    <td>${clip(r.responsible||'未分配')}<small class="${late?'iav-late':''}" title="${esc(r.due?stamp(r.due):due)}">${late?'逾期 '+due.slice(0,10):due}</small></td>
    <td><a href="${href}" aria-label="查看 ${esc(r.name)} 的权限详情">详情${icon('chevron')}</a></td></tr>`;
}

function profile(r){
  const rights=r.capabilities.map(k=>`<span title="${esc(k)}">${esc(label(caps,k))}</span>`).join('');
  const identity=`<div class="iav-line"><div class="actions"><h2>${esc(r.name)}</h2>
    ${r.admin?badge('管理员','blue'):''}${badge(r.enabled?'已启用':'已停用',r.enabled?'green':'outline')}</div>
    <small>记录版本 ${r.rev}</small></div>`;
  return `<section class="panel iav-card">${identity}
    ${facts([['组织分组',r.unit||'未分组'],['功能角色',profileOf(r)],['协作角色',r.roles.map(k=>label(roles,k)).join('、')||'无']])}
    <div><h3>功能权限</h3><div class="iav-caps">${rights||'未列出功能权限'}</div></div>
    <details><summary>查看当前权限快照标识</summary><code>${r.basis}</code></details></section>`;
}

function assessment({rating:a}){
  const list=items=>`<ul>${items.map(t=>`<li>${esc(t)}</li>`).join('')}</ul>`;
  const flags=`<div class="actions">${a.privileged?badge('特权账号','outline'):''}${a.conflict?badge('职责冲突','orange'):''}${risk(a.level)}</div>`;
  const reasons=a.reasons.length?list(a.reasons):'<p>现有记录不足，请核对授权依据。</p>';
  const gaps=a.gaps.length?`<div class="iav-notice"><h3>待核实信息</h3>${list(a.gaps)}</div>`:'';
  const advice=a.actions.length?`<div class="iav-advice"><h3>复核建议</h3>${list(a.actions)}</div>`:'';
  return card('风险依据',reasons+gaps+advice+'<small>风险提示仅用于核对权限组合，不能据此认定权限已被滥用。</small>',flags);
}

function history(r){
  const rows=[...r.history].reverse().map(h=>`<li>
    <div class="iav-line"><b>${esc(label(actions,h.action))}</b><small>${esc(stamp(h.at))}</small></div>
    <small>${esc(h.actor)}</small><p>${esc(h.note)}</p></li>`).join('');
  return card('复核历史',rows?`<ol class="iav-log">${rows}</ol>`:'<p>暂无复核记录</p>',`<small>最近 ${r.history.length} 条</small>`);
}

function download(markdown){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('没有可下载的脱敏报告，请刷新后重试。');
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  link.download='TraceLens-access.md';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

export function createAccess({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,hash,context,board,root,item,page,metric,saving,editing,loadedAt;
  const workspace=()=>JSON.stringify([state.tenant,state.org_id,state.org,state.session,state.account,state.identity.actor,state.identity.scope,
    state.identity.admin,state.identity.roles,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  const can=right=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(right));
  const manage=()=>board.can_manage===true&&can('investigate')&&(!board.team||state.identity.admin===true);
  const canExport=()=>board.can_export===true&&can('export');
  const personal=()=>!board.demo&&!board.team;
  const self=()=>!board.demo&&board.team&&item.name===board.actor;
  const canReview=()=>manage()&&!self();
  function current(n){
    if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
    if(context!==workspace()){
      destroy();toast('工作区已切换，请刷新后重新进入。',true);return false;
    }
    return !root||root.isConnected;
  }
  function validate(data){
    if(typeof data?.scope!=='string'||data.team!==!!state.account||data.demo!==(state.config.mode==='demo')||
      (data.demo&&state.identity.scope?.startsWith('demo:')&&data.scope!==state.identity.scope))
      throw Error('工作区已切换，请刷新后重试。');
    checkWorkspace(state,data.scope,data.actor);
    const personalOnly=!data.demo&&(!data.team||state.identity.admin!==true);
    if(!timestamp(data.now)||!Array.isArray(data.items)||new Set(data.items.map(r=>r?.id)).size!==data.items.length||
      !data.items.every(r=>validItem(r,data.demo)&&(!personalOnly||r.name===data.actor)&&
        (!data.team||state.identity.admin===true||r.history.every(h=>h.actor===data.actor)))||
      data.metrics?.total!==data.items.length||!['privileged','conflicts','overdue','reviewed'].every(k=>
        Number.isSafeInteger(data.metrics[k])&&data.metrics[k]>=0&&data.metrics[k]<=data.metrics.total))
      throw Error('无法核对成员范围或权限快照，请刷新后重试。');
  }
  function heading(title,detail=false){
    const exportButton=canExport()&&board.items.length?button('export',icon('download')+'导出脱敏报告','primary',
      'title="导出当前范围全部成员的脱敏报告，不受列表筛选影响"'):'';
    return `<div class="iav-line iav-head"><div><div class="actions"><h1>${title}</h1>
      ${board.demo?badge('合成演练','blue'):personal()?badge('单人自查','outline'):''}${manage()?'':badge('只读','outline')}</div>
      <p>${boundary}</p></div><div class="actions">${detail?back:''}${refresh}${exportButton}</div></div>`;
  }
  function list(){
    const choices={investigate:'调查权限',reviewer:'审批角色',automate:'自动化权限',configure:'配置权限',admin:'管理员',disabled:'已停用'};
    const filters=`<form id="iav-filter" class="actions" autocomplete="off">
      <label class="iav-search">${icon('search')}<input name="q" type="search" maxlength="160" aria-label="搜索成员、分组、角色或负责人" placeholder="成员、分组、角色或负责人"></label>
      <select name="right" aria-label="权限与角色"><option value="">全部权限</option>${options(choices)}</select>
      <select name="level" aria-label="风险等级"><option value="">全部风险</option>${options(levels)}</select>
      <select name="status" aria-label="复核状态"><option value="">全部状态</option>${options(reviews)}<option value="unassigned">未分配</option></select>
      ${button('reset','重置','ghost')}</form>`;
    const hint=board.demo?'仅展示合成账号':board.team&&state.identity.admin?'当前组织成员':'仅展示本人';
    root.innerHTML=heading('身份风险与权限治理')+overview(board.metrics)+`<section class="panel iav-list">
      <div class="iav-line iav-toolbar"><h2>成员权限</h2>${board.items.length?filters:''}</div>
      <div id="iav-rows"></div></section>`;
    if(!board.items.length){
      $('iav-rows').innerHTML=empty('暂无可见成员','请核对当前账号和组织范围后刷新。');return;
    }
    $('iav-filter').addEventListener('input',()=>{if(current(epoch))listRows(1)});
    $('iav-rows').insertAdjacentHTML('afterend',`<div class="iav-legend"><span>${icon('check')} 表示目录已配置相应权限或审批角色</span>
      <span>${hint} · 更新于 ${esc(stamp(board.now))}</span></div>`);
    metric='total';listRows(1);
  }
  function listRows(number){
    const {q,right,level,status}=Object.fromEntries(new FormData($('iav-filter')));
    const query=q.trim().toLowerCase();
    const rows=board.items.filter(r=>{
      if(!metrics[metric][2](r,board.now)||level&&level!==r.rating.level)return false;
      if(right&&(right==='disabled'?r.enabled:right==='admin'?!r.admin:!has(r,right)))return false;
      if(status&&(status==='unassigned'?r.responsible:status!==r.review_state))return false;
      return !query||[r.name,r.unit,r.responsible,r.profile,rolesOf(r),profileOf(r),...r.roles,...r.capabilities,
        ...r.capabilities.map(k=>label(caps,k))].some(v=>v.toLowerCase().includes(query));
    });
    for(const b of root.querySelectorAll('.iav-metric'))b.setAttribute('aria-pressed',String(b.dataset.key===metric));
    const pages=Math.ceil(rows.length/pageSize);
    page=Math.max(1,Math.min(number,pages));
    $('iav-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="iav-table" aria-label="成员权限和复核状态">
      <thead><tr><th>成员 / 分组</th><th>协作角色 / 功能角色</th>
      ${Object.values(rights).map(t=>`<th class="iav-right">${t}</th>`).join('')}
      <th>身份风险</th><th>复核状态</th><th>负责人 / 复核时间</th><th>操作</th></tr></thead>
      <tbody>${rows.slice((page-1)*pageSize,page*pageSize).map(r=>row(r,board.now)).join('')}</tbody></table></div>
      <div class="iav-line iav-pager"><span role="status">共 ${rows.length} 位成员</span>${pages>1?`<div class="actions">
        ${button('prev','上一页','',page===1?'disabled':'')} ${page} / ${pages} ${button('next','下一页','',page===pages?'disabled':'')}</div>`:''}</div>`:
      empty('没有匹配的成员','请调整条件，或'+button('reset','清除筛选','ghost'));
  }
  function governance(r){
    const stale=r.review_state==='stale'?'<p class="iav-notice">原复核已失效，请按当前权限快照重新核对。历史意见仅供参考。</p>':'';
    const reviewed=r.review_state==='reviewed';
    const decision=reviewed&&r.decision!=='pending'?decisions[r.decision]:'待复核';
    const fields=facts([['复核负责人',r.responsible||'未分配'],[reviewed?'本轮复核期限':'下次复核时间',r.due?stamp(r.due):'未设置'],['复核意见',decision]]);
    const hint=personal()?'本机单人自查，未经独立复核。':self()?'本人不能复核自己的权限，请由其他管理员独立复核。':
      !manage()?'当前账号只可查看成员权限与复核记录。':'成员或权限变化后，需重新核对授权依据。';
    const tools=manage()?`<div class="actions">${button('assign',reviewed?'安排下次复核':r.responsible?'调整安排':'安排复核',canReview()?'':'primary')}
      ${canReview()?button('review',personal()?'记录自查':'记录复核','primary'):''}</div>`:'';
    const flags=`<div class="actions">${status(r)}${overdue(r,board.now)?badge('复核逾期','red'):''}</div>`;
    return card('权限复核',stale+fields+`<small>${hint}</small>`+tools,flags);
  }
  function detail(){
    root.innerHTML=heading('成员权限详情',true)+`<div class="iav-columns">
      <div class="iav-stack">${profile(item)}${assessment(item)}</div>
      <div class="iav-stack">${governance(item)}${history(item)}</div></div>`;
  }

  function ask(action){
    const r=item,assign=action==='assign';
    const title=assign?actions.assign:personal()?'记录单人自查':actions.review;
    const due=r.due>now()&&r.review_state!=='reviewed'?localInput(r.due):'';
    const fields=assign?`<div class="iav-pair">
        <label class="field">复核负责人<input name="responsible" required maxlength="128" value="${esc(r.responsible)}" placeholder="负责人或内部代号"></label>
        <label class="field">下次复核时间（${esc(zone)}）<input type="datetime-local" name="due" required value="${due}"></label></div>`:
      `<label class="field">复核意见<select name="decision" required><option value="">请选择调整建议</option>${options(decisions)}</select></label>`;
    modal(title,`<form id="iav-${action}" class="iav-stack iav-modal" autocomplete="off">
      <div class="iav-line"><div class="actions"><b>${esc(r.name)}</b>${risk(r.rating.level)}</div><small>权限快照 ${r.basis.slice(0,12)}…</small></div>
      ${fields}${assign?'<small>安排仅保存在当前账号，不会通知负责人。保存后将开启新一轮复核。</small>':''}
      <label class="field">${assign?'安排说明（选填）':'复核依据'}<textarea name="note" rows="3" maxlength="1000" ${assign?'':'required'}
        placeholder="${assign?'说明复核范围和时间安排':'填写授权依据、职责核对结果和后续建议'}"></textarea></label>
      <small>${boundary}请勿填写凭据或敏感信息。</small><div class="iav-error" role="alert"></div>
      <div class="actions">${button('dismiss','取消')}<button type="submit" class="button primary">${assign?'保存安排':personal()?'保存自查记录':'保存复核意见'}</button></div>
    </form>`);
    const form=$('iav-'+action);
    editing={form,action,target:r};
    form.closest('dialog').addEventListener('close',()=>{
      if(editing?.form===form)editing=null;
      form.remove();
    },{once:true});
    (assign?form.elements.responsible:form.elements.decision).focus();
  }

  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected||saving)return;
    const {action,key}=btn.dataset;
    if(action==='iav-dismiss'&&editing?.form.contains(btn))return closeModal();
    if(!root.contains(btn))return;
    if(action==='iav-refresh')return route();
    if(action==='iav-export'&&canExport())return send('export',btn);
    if(action==='iav-assign'&&item&&manage())return ask('assign');
    if(action==='iav-review'&&item&&canReview())return ask('review');
    const filters=$('iav-filter');
    if(!filters)return;
    if(action==='iav-next'||action==='iav-prev'){
      listRows(page+(action==='iav-next'?1:-1));
      filters.scrollIntoView({block:'nearest'});return;
    }
    if(action==='iav-reset'){filters.reset();metric='total'}
    else if(action==='iav-metric'&&Object.hasOwn(metrics,key)){
      metric=metric===key?'total':key;
      if(key==='total')filters.reset();
    }else return;
    listRows(1);
  }
  function submit(form,values){
    if(!board||!current(epoch)||saving||!form.isConnected)return;
    if(form===$('iav-filter'))return listRows(1);
    if(!manage()||!item||editing?.form!==form||editing.target!==item||!form.closest('dialog')?.open)return;
    if(editing.action==='review'&&!canReview())return;
    return send(editing.action,form,values);
  }
  function payload(action,values){
    if(action==='export')return {scope:board.scope};
    const note=values.note.trim();
    if(note.length>1000)throw Error('说明或复核依据不能超过 1000 字。');
    const body={scope:board.scope,id:item.id,rev:item.rev,basis:item.basis,note};
    if(action==='assign'){
      const responsible=values.responsible.trim();
      if(!responsible||responsible.length>128)throw Error('请填写 128 字以内的复核负责人。');
      // A minute-precision picker should not erase seconds from an unchanged deadline.
      const due=item.due&&localInput(item.due)===values.due?item.due:Date.parse(values.due)/1000;
      if(!timestamp(due)||localInput(due)!==values.due||due<=now())throw Error('请选择晚于当前时间的有效复核时间。');
      return {...body,responsible,due};
    }
    if(!Object.hasOwn(decisions,values.decision))throw Error('请选择复核意见。');
    if(!note)throw Error('请填写本次复核的授权依据。');
    return {...body,decision:values.decision};
  }
  async function send(action,source,values){
    const n=epoch,slot=source.querySelector('.iav-error');
    if(slot)slot.textContent='';
    saving=true;source.inert=true;
    try{
      checkWorkspace(state,board.scope,board.actor);
      const body=payload(action,values);
      const result=await api('/api/access/'+action,body);
      if(!current(n))return;
      checkWorkspace(state,board.scope,board.actor);
      if(action==='export'){
        if(canExport()&&root.contains(source))download(result?.markdown);
        return;
      }
      if(!validItem(result,board.demo)||result.id!==body.id||result.name!==item.name||result.basis!==body.basis||
          result.rev!==body.rev+1||(action==='review'&&(result.decision!==body.decision||result.review_state!=='reviewed'))||
          (action==='assign'&&(result.due!==body.due||result.responsible!==body.responsible)))
        throw Object.assign(Error('权限快照或记录版本已变化，请重新核对。'),{status:409});
      if(source.isConnected&&source.closest('dialog')?.open)closeModal();
      item=result;detail();
      root.querySelector(`[data-action="iav-${action}"]`)?.focus({preventScroll:true});
      toast(action==='assign'?'已保存复核安排。':'已记录复核意见，IAM 权限未变更。');
    }catch(error){
      if(!current(n))return;
      if([403,404,409].includes(error.status)){
        // Discard the draft and reload the directory before another decision.
        const previous=context,locationBefore=hash;
        const reload=route(),nextVersion=state.routeVersion;
        await reload;
        if(nextVersion===state.routeVersion&&previous===context&&hash===locationBefore&&current(epoch))toast(error.message,true);
        return;
      }
      if(!slot||!source.isConnected||!source.closest('dialog')?.open)return toast(error.message,true);
      slot.textContent=error.message;slot.scrollIntoView({block:'nearest'});
    }finally{
      if(n===epoch){source.inert=false;saving=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    const form=editing?.form;
    if(form?.closest('dialog')?.open)closeModal();
    form?.remove();root?.remove();
    root=board=item=context=editing=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;hash=location.hash;context=workspace();
    if(name!=='access'||(section==='detail'?!validId(id):section||id)||
       (hash.startsWith('#access')&&hash!==(section?'#access/detail/'+id:'#access')))
      throw Error('请从成员列表重新选择需要复核的账号。');
    let data;
    try{data=await api('/api/access')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    validate(data);
    board=data;loadedAt=performance.now();
    root=document.createElement('div');root.id='iav-board';
    $('main').replaceChildren(root);
    if(section==='detail'){
      item=board.items.find(r=>r.id===id);
      if(!item){
        root.innerHTML=heading('成员权限详情',true)+empty('未找到该成员','请返回成员列表核对账号和可见范围。');
        return;
      }
      return detail();
    }
    list();
  }
  return {show,click,submit,destroy};
}
