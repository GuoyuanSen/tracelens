import {badge,esc,icon,localInput,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const levels={urgent:'紧急',high:'高风险',medium:'中风险',low:'低风险',pending:'待核实'};
const exposures={external:'外网',internal:'内网',unknown:'未知'};
const criticality={high:'高',medium:'中',low:'低'};
const reviews={pending:'待复核',reviewed:'已复核',stale:'复核已过期'};
const statuses={pending:'待核实',open:'待修复',reviewing:'研判中',resolved:'已修复',accepted:'已接受',false_positive:'误报'};
const tones={urgent:'red',high:'orange',medium:'blue',low:'green',reviewed:'green',stale:'orange',
  P1:'red',P2:'orange',P3:'blue',P4:'green'};
const actions={assign:'更新治理安排',review:'记录复核意见'};
const label=(map,key,fallback='未知')=>Object.hasOwn(map,key)?map[key]:fallback;
const levelOf=r=>Object.hasOwn(levels,r.rating.level)?r.rating.level:'pending';
const nameOf=r=>r.name||r.asset_id||'未命名资产';
const num=n=>Number.isFinite(n)?n:'—';
const overdue=(r,now)=>r.due>0&&r.due<=now&&r.review_state!=='reviewed';
const tone=k=>label(tones,k,'outline');
const reviewBadge=r=>badge(label(reviews,r.review_state),tone(r.review_state));
const clip=t=>`<span class="agv-clip" title="${esc(t)}">${esc(t||'—')}</span>`;
const btn=(name,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="agv-${name}" ${attrs}>${text}</button>`;
const submitButton=t=>`<button type="submit" class="button small primary">${t}</button>`;
const select=(name,title,values)=>`<select name="${name}" aria-label="${title}">${Object.entries(values)
  .map(([k,t])=>`<option value="${k}">${t}</option>`).join('')}</select>`;
const card=(title,body,tools='')=>`<section class="panel agv-card"><div class="agv-line"><h2>${title}</h2>${tools}</div>${body}</section>`;
const facts=entries=>`<dl class="agv-facts">${entries.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v||'未知')}</dd></div>`).join('')}</dl>`;
const notice=t=>`<p class="agv-notice">${esc(t)}</p>`;
const errorSlot='<div class="agv-error" role="alert"></div>';
const back='<a class="button small" href="#assets">返回资产列表</a>';
const refresh=btn('refresh',icon('refresh'),'','aria-label="刷新资产" title="刷新资产"');
const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
const pageSize=10;

function risk(r){
  const key=levelOf(r),score=r.rating.score;
  return `<span class="agv-risk" data-level="${key}">${badge(levels[key],tone(key))}
    <strong title="${Number.isFinite(score)?'风险评分，满分 100':'依据不足，暂不计分'}">${num(score)}</strong></span>`;
}
function metrics({items,metrics:m}){
  const counts={urgent:m.urgent,pending:m.unknown};
  for(const k of ['high','medium','low'])counts[k]=items.filter(r=>levelOf(r)===k).length;
  let offset=0;
  const bar=Object.keys(levels).map(k=>{
    const width=m.total?num(counts[k])*100/m.total:0;
    const start=offset;offset+=width;
    return width?`<rect data-level="${k}" x="${start}" y="0" width="${width}" height="8"/>`:'';
  }).join('');
  const legend=Object.entries(levels).map(([k,title])=>`<button type="button" data-action="agv-level" data-level="${k}"
    data-key="${k==='pending'?'unknown':k}" aria-pressed="false"><i></i>${title} <b>${num(counts[k])}</b></button>`).join('');
  const coverage=Number.isFinite(m.coverage)?m.coverage:null;
  return `<section class="agv-metrics" aria-label="全部资产指标">
    <div class="panel agv-distribution"><div class="agv-line"><h2>风险分布</h2><span data-key="total">共 <b>${num(m.total)}</b> 项资产</span></div>
      <svg class="agv-bar" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">${bar}</svg>
      <div class="agv-legend">${legend}</div></div>
    ${[['unassigned','未分配','users',num(m.unassigned),'治理负责人待定'],['overdue','复核逾期','clock',num(m.overdue),'已到期且待复核'],
        ['coverage','复核覆盖率','shield',coverage===null?'—':coverage+'%',`已复核 ${num(m.reviewed)} 项`]]
      .map(([key,title,symbol,value,info])=>`<button type="button" class="panel agv-metric" data-action="agv-metric" data-key="${key}" aria-pressed="false">
        <span class="agv-line">${title}${icon(symbol)}</span><strong>${value}</strong><small>${info}</small></button>`).join('')}
  </section>`;
}

function row(r,now){
  const href='#assets/detail/'+r.id,title=nameOf(r);
  const identity=r.conflict?'身份冲突':!r.stable?'身份待核实':'';
  const late=overdue(r,now);
  const due=r.due?localInput(r.due).replace('T',' '):'未设期限';
  return `<tr>
    <td><a class="agv-title" href="${href}">${clip(title)}</a>
      <small>${clip([r.ip||r.asset_id||'地址未知',identity||r.node].filter(Boolean).join(' · '))}</small></td>
    <td>${risk(r)}</td>
    <td>${label(exposures,r.exposure)}<small>重要性 ${label(criticality,r.criticality)}</small></td>
    <td><b>${num(r.rating.open_count)}</b><small>P1/P2 · ${num(r.rating.priority_count)}</small></td>
    <td>事件 ${num(r.events)} · 工单 ${num(r.open_orders)}<small>复发 ${num(r.recurrences)} · 例外 ${num(r.exceptions)}</small></td>
    <td>${clip(r.responsible||'未分配')}<small>${clip(r.label||'暂无标签')}</small></td>
    <td>${reviewBadge(r)}<small class="${late?'agv-late':''}" title="${esc(r.due?stamp(r.due):due)}">${late?'逾期 ':''}${esc(late?due.slice(0,10):due)}</small></td>
    <td><a href="${href}" aria-label="查看 ${esc(title)} 的资产详情">详情${icon('chevron')}</a></td>
  </tr>`;
}
function profile(r){
  const identity=r.conflict?'标识冲突':r.stable?'稳定标识':'标识待核实';
  const alert=r.conflict?'资产身份存在冲突，请先核对节点和台账标识。':!r.stable?'缺少稳定标识，不能只凭相同 IP 合并资产。':'';
  const fields=[['资产 ID',r.asset_id],['IP 地址',r.ip],['所属节点',r.node],['台账责任人',r.owner],
    ['暴露面',label(exposures,r.exposure)],['业务重要性',label(criticality,r.criticality)],['最近观测',r.last_seen?stamp(r.last_seen):'暂无观测'],['资产身份',identity]];
  const evidence=[['未结漏洞',r.rating.open_count],['未结 P1/P2',r.rating.priority_count],['关联事件',r.events],
    ['未结工单',r.open_orders],['超期工单',r.overdue],['有效例外',r.exceptions],['复发记录',r.recurrences]];
  return `<section class="panel agv-profile" aria-label="资产画像"><div class="agv-line">
    <h2>${icon('monitor')}${esc(nameOf(r))}</h2>${risk(r)}</div>${alert?notice(alert):''}
    ${facts(fields)}<dl class="agv-counts">${evidence.map(([k,n])=>`<div><dt>${k}</dt><dd>${num(n)}</dd></div>`).join('')}</dl></section>`;
}
function assessment({rating,events}){
  const items=(cls,values)=>`<ul class="${cls}">${values.map(v=>`<li>${esc(v)}</li>`).join('')}</ul>`;
  const basis=rating.reasons.length?items('agv-reasons',rating.reasons):'<p>当前证据不足，风险待核实。</p>';
  const gaps=rating.gaps.length?`<div class="agv-notice"><h3>证据缺口</h3>${items('',rating.gaps)}</div>`:'';
  const advice=rating.actions.length?items('agv-actions',rating.actions):'<p>暂无建议，请人工核对现有记录。</p>';
  const caution=events&&!rating.reasons.some(t=>t.includes('不能据此认定'))?
    '<small>关联事件仅用于核对上下文，不能据此认定漏洞已被利用。</small>':'';
  return card('风险依据',basis+caution+gaps+
    `<div class="agv-advice"><h3>${icon('agent')}本地 AI 复核建议</h3>${advice}</div>`);
}
function findings({findings}){
  if(!findings.length)return card('漏洞证据','<p>暂无已报告的漏洞。缺少观测记录，不能据此判断为低风险。</p>');
  const entries=findings.map(f=>{
    const p=f.risk?.priority;
    const link=validId(f.id)?`<a href="#vulns/detail/${f.id}">${esc(f.cve||'查看原记录')}${icon('arrow')}</a>`:esc(f.cve||'编号待核实');
    return `<li>${/^P[1-4]$/.test(p)?badge(p,tone(p)):badge('待核实','outline')}
      <div>${link}<p>${esc(f.component||'组件未知')} · ${esc(f.version||'版本未知')}</p></div>${label(statuses,f.status)}</li>`;
  }).join('');
  return card('漏洞证据',`<ul class="agv-findings">${entries}</ul>`,`<small>已报告 ${findings.length} 条</small>`);
}
function history(r){
  const rows=[...r.history].reverse().map(h=>`<li>
    <div class="agv-line"><b>${esc(label(actions,h.action,h.action))}</b><small>${esc(stamp(h.at))}</small></div>
    <small>${esc(h.actor)}</small><p>${esc(h.note)}</p></li>`).join('');
  return card('历史回放',rows?`<ol class="agv-log">${rows}</ol>`:'<small>暂无治理记录</small>',`<small>版本 ${r.rev}</small>`);
}

function governance(r,manage,now){
  const late=overdue(r,now)?badge('复核逾期','red'):'';
  const stale=r.review_state==='stale'?notice('原复核已过期，请按当前证据重新复核。此前意见保留在历史回放中。'):'';
  if(!manage)return card('治理安排',stale+facts([['治理负责人',r.responsible||'未分配'],['业务标签',r.label||'未设置'],
    ['复核期限',r.due?stamp(r.due):'未设置']])+'<small>当前账号只可查看治理安排和复核记录。</small>',reviewBadge(r)+late);
  const assign=`<form id="agv-assign" class="agv-stack" autocomplete="off">
    <div class="agv-pair"><label class="field">治理负责人<input name="responsible" required maxlength="128" value="${esc(r.responsible)}" placeholder="未分配"></label>
    <label class="field">业务标签（选填）<input name="label" maxlength="80" value="${esc(r.label)}" placeholder="例如 财务系统"></label></div>
    <label class="field">复核期限（${esc(zone)}）<input type="datetime-local" name="due" required value="${r.due?localInput(r.due):''}"></label>
    <label class="field">分派说明（选填）<textarea name="note" rows="2" maxlength="1000" placeholder="记录分工和复核范围"></textarea></label>
    ${errorSlot}<div class="actions">${submitButton('保存治理安排')}</div></form>`;
  const review=`${stale}<form id="agv-review" class="agv-stack" autocomplete="off">
    <label class="field">复核意见<textarea name="note" rows="3" maxlength="1000" required placeholder="记录已核对的依据、结论和后续事项"></textarea></label>
    <small>仅记录本次人工复核，不改变漏洞或工单状态。</small>
    ${errorSlot}<div class="actions">${submitButton('提交复核')}</div></form>`;
  return card('治理安排',assign,late)+card('人工复核',review,reviewBadge(r));
}
function download(markdown){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('暂无可导出的摘要，请刷新后重试。');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  a.download='TraceLens-assets.md';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createAssets({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,board,item,page,saving,loadedAt;
  const workspace=()=>JSON.stringify([state.account,state.tenant,state.org_id,state.session,state.identity.actor,
    state.identity.roles,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
  const can=right=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(right));
  const manage=()=>board.can_manage===true&&can('investigate');
  const canExport=()=>board.can_export===true&&can('export');
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  function current(n){
    if(n!==epoch||version!==state.routeVersion)return false;
    if(context!==workspace()){destroy();toast('工作区已切换，请刷新后重新进入。',true);return false}
    return true;
  }
  function heading(detail){
    const tools=canExport()&&board.items.length?btn('export',icon('download')+' 导出脱敏摘要','primary',
      'title="导出当前工作区全部资产的脱敏统计，不受列表筛选影响"'):'';
    return `<div class="agv-head agv-line"><div><div class="actions"><h1>${detail?'资产详情':'资产治理'}</h1>
      ${board.demo?badge('合成演练','orange'):''}${manage()?'':badge('只读','outline')}</div>
      <p>${detail?'治理安排和复核意见仅保存在当前账号，不会通知负责人或执行修复。':'汇总当前工作区的台账和已有报告，不探测资产或执行修复。'}</p></div>
      <div class="actions">${detail?back:'<a class="button small" href="#vulns">漏洞管理中心</a>'}${!detail||validId(item?.id)?`<a class="button small" href="#ownership${detail?'/detail/'+item.id:''}">${detail?'核对资产责任':'CMDB 与责任映射'}</a>`:''}${refresh}${tools}</div></div>`;
  }
  function empty(){
    const hint=!manage()?'有调查权限的成员导入台账或报告后，可在这里核对资产。':board.demo?
      '前往漏洞管理中心，选择「载入演练数据」，再返回这里练习分配和复核。':
      '前往漏洞管理中心，选择「导入数据」添加已有资产台账或漏洞报告，也可选择「进入合成演练」。';
    return `<section class="panel agv-empty">${icon('monitor')}<h2>暂无资产记录</h2><p>${hint}</p>
      <a class="button primary" href="#vulns">前往漏洞管理中心 ${icon('arrow')}</a></section>`;
  }
  function list(){
    const filters=`<section class="panel agv-list"><div class="agv-line agv-toolbar">
      <h2>资产清单</h2><form id="agv-filter" class="actions" autocomplete="off">
      <label class="agv-search">${icon('search')}<input name="q" type="search" maxlength="160" aria-label="搜索资产、IP、负责人、业务标签或漏洞" placeholder="资产、IP、负责人或漏洞"></label>
      ${select('level','风险等级',{'':'全部风险',...levels})}
      ${select('exposure','暴露面',{'':'全部暴露面',...exposures})}
      ${select('status','治理状态',{'':'全部状态',...reviews,unassigned:'未分配',overdue:'复核逾期'})}
      ${select('sort','排序方式',{risk:'风险优先',due:'期限最近',seen:'最近观测',open:'未结漏洞最多'})}
      ${btn('reset','重置','ghost')}</form></div><div id="agv-rows"></div></section>`;
    $('agv-board').innerHTML=heading(false)+metrics(board)+(board.items.length?filters:empty());
    if(!board.items.length){
      for(const b of document.querySelectorAll('.agv-metrics button'))b.disabled=true;
      return;
    }
    $('agv-filter').addEventListener('input',()=>{if(current(epoch))listRows(1)});
    listRows(1);
  }
  function listRows(number){
    const {q,level,exposure,status,sort}=Object.fromEntries(new FormData($('agv-filter')));
    const query=q.trim().toLowerCase();
    for(const b of document.querySelectorAll('.agv-legend button'))b.setAttribute('aria-pressed',b.dataset.level===level);
    for(const b of document.querySelectorAll('.agv-metric'))b.setAttribute('aria-pressed',b.dataset.key===(status==='reviewed'?'coverage':status));
    const contains=t=>t?.toLowerCase().includes(query);
    const rows=board.items.filter(r=>{
      if(level&&levelOf(r)!==level||exposure&&(r.exposure||'unknown')!==exposure)return false;
      if(status==='unassigned'){if(r.responsible)return false}
      else if(status==='overdue'){if(!overdue(r,board.now))return false}
      else if(status&&r.review_state!==status)return false;
      return !query||[r.name,r.asset_id,r.node,r.ip,r.owner,r.responsible,r.label].some(contains)||
        r.findings.some(f=>[f.cve,f.component,f.version].some(contains));
    });
    // The service orders assets by impact. Alternate views only sort the filtered copy.
    if(sort==='due')rows.sort((a,b)=>(a.due||Infinity)-(b.due||Infinity));
    if(sort==='seen')rows.sort((a,b)=>b.last_seen-a.last_seen);
    if(sort==='open')rows.sort((a,b)=>b.rating.open_count-a.rating.open_count);
    const pages=Math.ceil(rows.length/pageSize);
    page=Math.max(1,Math.min(number,pages));
    const offset=(page-1)*pageSize;
    $('agv-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="agv-table" aria-label="资产清单">
      <thead><tr><th>资产 / IP</th><th>风险评分</th><th>暴露面</th><th>未结漏洞</th><th>关联记录</th><th>治理负责人</th><th>复核状态 / 期限</th><th>操作</th></tr></thead>
      <tbody>${rows.slice(offset,offset+pageSize).map(r=>row(r,board.now)).join('')}</tbody></table></div>
      <div class="agv-line agv-pager"><span role="status">共 ${rows.length} 项资产</span>
        <div class="actions">${btn('prev','上一页','',page<=1?'disabled':'')}${page} / ${pages}${btn('next','下一页','',page>=pages?'disabled':'')}</div></div>`:
      `<div class="agv-empty" role="status">没有匹配的资产，请调整筛选条件。${btn('reset','清除筛选')}</div>`;
  }
  function detail(){
    $('agv-board').innerHTML=heading(true)+(item?`<div class="agv-detail agv-stack">${profile(item)}
      <div class="agv-columns"><div class="agv-stack">${assessment(item)}${findings(item)}</div>
        <div class="agv-stack">${governance(item,manage(),now())}${history(item)}</div></div></div>`:
      '<section class="panel agv-empty"><h2>未找到此资产</h2><p>请返回列表，重新核对当前来源和资产身份。</p></section>');
  }

  function click(button){
    if(!board||!current(epoch)||!button.isConnected||saving||!$('agv-board')?.contains(button))return;
    const name=button.dataset.action;
    if(name==='agv-refresh')return route();
    if(name==='agv-export'&&canExport())return send('export',button);
    const filters=$('agv-filter');
    if(!filters)return;
    if(name==='agv-next'||name==='agv-prev'){
      listRows(page+(name==='agv-next'?1:-1));
      filters.scrollIntoView({block:'nearest'});return;
    }
    if(name==='agv-reset')filters.reset();
    else if(name==='agv-level'||name==='agv-metric'){
      const {level,key}=button.dataset;
      const field=filters.elements[level?'level':'status'],value=level||(key==='coverage'?'reviewed':key);
      field.value=field.value===value?'':value;
    }else return;
    listRows(1);
  }
  function submit(form,values){
    if(!board||!current(epoch)||saving||!form.isConnected||!$('agv-board')?.contains(form))return;
    if(form===$('agv-filter'))return listRows(1);
    if(!manage()||!item)return;
    if(form===$('agv-assign'))return send('assign',form,values);
    if(form===$('agv-review'))return send('review',form,values);
  }
  function payload(action,values){
    const body={scope:board.scope};
    if(action==='export')return body;
    const note=values.note.trim();
    if(action==='review'&&!note)throw Error('请填写复核意见。');
    if(note.length>1000)throw Error('说明或意见不能超过 1000 字。');
    Object.assign(body,{id:item.id,rev:item.rev,basis:item.basis,note});
    if(action==='assign'){
      const responsible=values.responsible.trim(),label=values.label.trim();
      // The picker shows minutes. Preserve any reported seconds unless the user edits the deadline.
      const due=item.due&&localInput(item.due)===values.due?item.due:Date.parse(values.due)/1000;
      if(!responsible||responsible.length>128)throw Error('请填写 128 字以内的治理负责人。');
      if(label.length>80)throw Error('业务标签不能超过 80 字。');
      if(!Number.isSafeInteger(due)||due>9999999999||localInput(due)!==values.due||due<=now())throw Error('请选择晚于当前时间的有效复核期限。');
      Object.assign(body,{responsible,label,due});
    }
    return body;
  }
  async function send(action,source,values){
    const n=epoch,slot=source.querySelector('.agv-error'),fields=source.querySelectorAll('input,textarea');
    if(slot)slot.textContent='';
    saving=true;
    try{
      checkWorkspace(state,board.scope,board.actor);
      const body=payload(action,values);
      for(const field of fields)field.readOnly=true;
      const result=await api('/api/assets/'+action,body);
      if(!current(n)||!source.isConnected)return;
      checkWorkspace(state,board.scope,board.actor);
      if(action==='export')return download(result.markdown);
      if(!validItem(result)||result.id!==body.id||result.rev!==body.rev+1||result.basis!==body.basis)
        throw Error('资产或复核依据已变化，请刷新后核对保存结果。');
      // Keep drafts in the other form only for the same asset and evidence.
      const sibling=action==='assign'?'agv-review':'agv-assign';
      const draft=new FormData($(sibling));
      item=result;detail();
      for(const [key,value] of draft)$(sibling).elements[key].value=value;
      toast(action==='assign'?'已保存治理安排':'已记录复核意见');
    }catch(error){
      if(!current(n)||!source.isConnected)return;
      if(!slot)return toast(error.message,true);
      slot.textContent=error.message;
      if(error.status===409)slot.insertAdjacentHTML('beforeend',btn('refresh','刷新资产','ghost'));
      slot.scrollIntoView({block:'nearest'});
    }finally{
      for(const field of fields)field.readOnly=false;
      if(n===epoch)saving=false;
    }
  }
  function validItem(r){
    return r&&validId(r.id)&&Number.isSafeInteger(r.rev)&&r.rev>=0&&typeof r.basis==='string'&&/^[a-f0-9]{64}$/.test(r.basis)
      &&r.rating&&[r.rating.reasons,r.rating.gaps,r.rating.actions,r.findings,r.history].every(Array.isArray)
      &&Number.isSafeInteger(r.due)&&r.due>=0&&r.due<1e10;
  }
  function destroy(){
    epoch++;saving=false;
    $('agv-board')?.remove();
    board=item=context=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace();
    if(name!=='assets'||(section==='detail'?!validId(id):section||id))throw Error('请从资产治理列表重新选择资产。');
    const data=await api('/api/assets');
    if(!current(n))return;
    checkWorkspace(state,data.scope,data.actor);
    if(data.team!==!!state.account||data.demo!==(state.config.mode==='demo'))throw Error('工作区已切换，请刷新后重试。');
    if(!Array.isArray(data.items)||!data.items.every(validItem)||new Set(data.items.map(r=>r.id)).size!==data.items.length)
      throw Error('资产记录不完整或身份重复，请刷新后核对。');
    board=data;loadedAt=performance.now();
    $('main').innerHTML='<div id="agv-board"></div>';
    if(section==='detail'){
      item=data.items.find(r=>r.id===id);
      return detail();
    }
    list();
  }
  return {show,click,submit,destroy};
}
