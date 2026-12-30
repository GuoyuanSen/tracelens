import {esc, stamp, badge, icon} from './ui.js';
import {checkWorkspace} from './desk.js';
import {checkViews,savedViews} from './library.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const states={assigned:'待回执',submitted:'待复测',inconclusive:'待补证',failed:'未通过',verified:'待复核',closed:'已关闭',cancelled:'已撤销'};
const tones={assigned:'blue',submitted:'blue',inconclusive:'orange',failed:'red',verified:'green',closed:'green'};
const stages={normal:'正常',warning:'临期',overdue:'超时',met:'按时关闭',missed:'超时关闭',excluded:'不计入'};
const priorities={P1:'red',P2:'orange',P3:'blue',P4:'green'};
const findings={clear:'未受影响',affected:'仍受影响',unknown:'无法判断'};
const actions={create:'发起工单',move:'改派',submit:'提交回执',receipt:'收到回执',stale:'原始依据变更',verify:'Agent 复测',
  return:'退回重办',close:'复核关闭',cancel:'撤销工单',warning:'临期提醒',overdue:'超时提醒'};
const fields={asset_id:'资产 ID',cve:'漏洞编号',component:'组件',version:'复测实际版本',source:'复测来源',
  reference:'复测报告编号',observed_at:'复测时间',result:'复测结论',node:'节点',ip:'IP'};
const maxLength=key=>key==='cve'?128:key==='source'?160:256;
const optional=k=>k==='node'||k==='ip';
const ended=o=>['closed','cancelled'].includes(o.state);
const awaiting=o=>['submitted','failed','inconclusive','verified'].includes(o.state);
const columns={goal:'整改目标 / 漏洞',priority:'优先级',asset:'资产 / 组件',assignee:'办理人',state:'状态',due:'SLA / 截止时间',created:'发起时间'};
const initial=()=>({columns:['priority','asset','assignee','state','due'],pin:'goal',actions:false,view:'',sort:'due',desc:false});
const sorts={due:'未结优先，按截止时间升序',priority:'优先级从高到低',recent:'最近发起'};
const sortOption=f=>f.sort==='created'&&f.desc?'recent':f.sort+(f.desc?'-desc':'');
const compare=new Intl.Collator('zh-CN',{numeric:true});
const sortValue=(o,k)=>k==='asset'?o.baseline.asset_name||o.baseline.asset_id:k==='state'?states[o.state]:o[k];
const byDue=(a,b)=>Number(ended(a))-Number(ended(b))||(ended(a)?b.closed-a.closed:a.due-b.due);
const queueRoutes=['#repairs','#repairs/active','#repairs/overdue'];
const inTrip=hash=>queueRoutes.includes(hash)||/^#(?:repairs\/detail|vulns\/detail|desk\/task)\/[a-f0-9]{32}$/.test(hash);
const workspace=s=>JSON.stringify([s.tenant,s.org,s.org_id,s.session,s.account,s.identity.actor,s.identity.scope,
  s.identity.admin,s.identity.lead,s.identity.roles,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const metrics=[
  ['active','未结工单','desk',o=>!ended(o)],
  ['awaiting','待验收','agent',awaiting],
  ['warning','即将到期','clock',o=>o.sla.state==='warning'],
  ['overdue','已超时','alert',o=>o.sla.state==='overdue'],
  ['rate','按时关闭率','check',o=>o.state==='closed']
];
const label=(map,k,fallback='未知')=>Object.hasOwn(map,k)?map[k]:fallback;
const priority=p=>badge(p,label(priorities,p,'outline'));
const status=o=>badge(label(states,o.state),label(tones,o.state,'outline'));
const clip=value=>`<span class="rp-clip" title="${esc(value)}">${esc(value)}</span>`;
const detailLink=id=>`#repairs/detail/${esc(id)}`;
const errorSlot='<div class="rp-error" role="alert"></div>';
const option=(k,v,current)=>`<option value="${esc(k)}" ${k===current?'selected':''}>${esc(v)}</option>`;
const options=(map,current)=>Object.entries(map).map(([k,v])=>option(k,v,current)).join('');
const button=(action,text,style='',attrs='')=>`<button type="button" data-action="rp-${action}" class="button small ${style}" ${attrs}>${text}</button>`;
const submitButton=(text,style='primary')=>`<button type="submit" class="button ${style}">${text}</button>`;
const facts=rows=>`<dl class="rp-facts">${rows.map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v||'—')}</dd></div>`).join('')}</dl>`;
const notice=text=>`<div class="rp-notice">${esc(text)}</div>`;
const card=(title,content,tools='')=>`<section class="panel rp-card"><div class="rp-line"><h2>${title}</h2>${tools}</div>${content}</section>`;
const localZone=Intl.DateTimeFormat().resolvedOptions().timeZone;
function duration(seconds){
  const t=Math.abs(seconds);
  const [d,h,m,s]=[Math.floor(t/86400),Math.floor(t/3600)%24,Math.floor(t/60)%60,t%60];
  const parts=[d&&d+'天',h&&h+'小时',m&&m+'分',s&&s+'秒'].filter(Boolean);
  return parts.slice(0,2).join(' ')||'0秒';
}
function deadline(o){
  const {state,remaining}=o.sla;
  const text=ended(o)?label(stages,state):`${state==='overdue'?'超时':state==='warning'?'临期 · 剩余':'剩余'} ${duration(remaining)}`;
  return `<strong class="rp-time" data-sla="${esc(state)}">${text}</strong><small>截止 ${esc(stamp(o.due))}</small>`;
}
function report(v,vid){
  return card('原始报告',`<h3>${esc(v.title||v.cve)}</h3>
    ${facts([['漏洞编号',v.cve],['资产 ID',v.asset_id],['资产名称',v.asset_name],['组件',v.component],
      ['原版本',v.version],['报告所列修复版本',v.fixed_version],['节点',v.node],['IP',v.ip]])}
    <div><small>报告来源</small><p>${esc(v.source||'未提供')}</p></div>
    <details><summary>查看原始依据</summary><p>${esc(v.evidence||'暂无依据')}</p>${v.advisory?`<p>${esc(v.advisory)}</p>`:''}</details>
    ${!v.fixed_version?notice('缺少明确的修复版本，复测时需补充依据。'):''}`,
    `<a href="#vulns/detail/${esc(vid)}">查看漏洞 ${icon('arrow')}</a>`);
}
function evidenceDetails(result){
  const e=result.evidence||{};
  return `<details><summary>复测依据 · ${esc(e.reference||'未提供编号')}</summary>
    ${facts(Object.entries(fields).map(([k,title])=>[title,k==='observed_at'?stamp(e[k]):k==='result'?label(findings,e[k]):e[k]]))}
    <small>证据摘要</small><p class="rp-digest">${esc(result.digest)}</p></details>`;
}
function timeline(history){
  return card('处理时间线',`<ol class="rp-log">${[...history].reverse().map(entry=>
    `<li><div class="rp-line"><b>${esc(label(actions,entry.action,entry.action))}</b><small>${esc(stamp(entry.at))}</small></div>
      <small>${esc(entry.actor)}${entry.round?` · 第 ${esc(entry.round)} 轮`:''}</small>
      ${entry.performed?`<p>实际处置 ${esc(stamp(entry.performed))}</p>`:''}${entry.note?`<p>${esc(entry.note)}</p>`:''}
      ${entry.verification?evidenceDetails(entry.verification):''}</li>`).join('')}</ol>`);
}
function comparison(o){
  const v=o.baseline,e=o.verification.evidence||{};
  const rows=[['资产 ID',v.asset_id,e.asset_id],['漏洞编号',v.cve,e.cve],['组件',v.component,e.component],
    ['修复 / 实际版本',v.fixed_version,e.version],['报告来源',v.source,e.source]];
  return `<div class="rp-compare"><div class="rp-line"><b>证据核对</b>${badge(label(findings,e.result),'outline')}</div>
    <table aria-label="原始报告与复测报告对照"><thead><tr><th>核对项</th><th>原始报告</th><th>复测报告</th></tr></thead>
      <tbody>${rows.map(([title,before,after])=>`<tr><th scope="row">${title}</th><td>${esc(before||'—')}</td><td>${esc(after||'—')}</td></tr>`).join('')}</tbody></table>
    <small>处置完成 ${esc(stamp(o.performed))}　·　复测 ${esc(stamp(e.observed_at))}　·　报告编号 ${esc(e.reference||'未提供')}</small></div>`;
}
function proof(o){
  const {verification:result,stale}=o;
  const conclusion=stale?'原结论已失效':result.state==='verified'?'验证通过':label(states,result.state);
  return card('Agent 复测结果',`<p>${esc(result.summary)}</p>${comparison(o)}
    ${result.gaps.length?notice(result.gaps.join('\n')):''}
    <ul class="rp-checks rp-proof">${result.checks.map(c=>`<li>${badge(c.ok?'通过':'未通过',c.ok?'green':'orange')}
      <span><b>${esc(c.label)}</b>　${esc(c.reason)}</span></li>`).join('')}</ul>
    ${evidenceDetails(result)}`,
    badge(conclusion,stale?'orange':label(tones,result.state,'outline')));
}

// Keep seconds, including the original instant of an imported report in a repeated DST hour.
function localTime(seconds){
  const date=new Date(seconds*1000);
  return new Date((seconds-date.getTimezoneOffset()*60)*1000).toISOString().slice(0,19);
}
function readEvidence(form,values){
  const evidence={};
  for(const [key,title] of Object.entries(fields)){
    const value=values[key]?.trim();
    if(!value&&optional(key))continue;
    if(!value)throw Error(`请填写${title}。`);
    if(key==='observed_at'){
      const original=form.elements.observed_at.dataset.seconds;
      evidence[key]=original?Number(original):Date.parse(value)/1000;
      if(!Number.isSafeInteger(evidence[key])||localTime(evidence[key])!==(value.length===16?value+':00':value))
        throw Error('请核对当前时区的复测时间，精确到秒。');
    }else evidence[key]=value;
  }
  return evidence;
}
async function parseReport(form){
  const file=form.elements.file.files[0],content=form.elements.content.value.trim();
  if(file&&content)throw Error('请选择文件或粘贴 JSON，只能载入一份报告。');
  if((file?.size??new Blob([content]).size)>16384)throw Error('单条 JSON 不能超过 16 KiB。');
  let data;
  const raw=file?await file.text():content;
  try{data=JSON.parse(raw)}catch{throw Error('请提供有效的 JSON 对象。')}
  if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).some(k=>!Object.hasOwn(fields,k)))
    throw Error('仅支持一条复测报告，请核对字段名并移除额外字段。');
  if(!Number.isSafeInteger(data.observed_at)||data.observed_at<1||data.observed_at>=10000000000)
    throw Error('observed_at 应为 Unix 时间戳，单位为秒。');
  if(!Object.hasOwn(findings,data.result))throw Error('result 应为 clear、affected 或 unknown。');
  for(const [k,name] of Object.entries(fields)){
    if(k==='observed_at'||(optional(k)&&!Object.hasOwn(data,k)))continue;
    if(typeof data[k]!=='string'||(!optional(k)&&!data[k].trim())||data[k].length>maxLength(k)||/[\r\n]/.test(data[k]))
      throw Error(`请核对${name}（${k}），应为单行文本。`);
  }
  return data;
}

export function createRepairs({state,api,modal,closeModal,toast,route}){
  let board,order,vuln,filters,page,size,version,epoch=0,saving=false,loadedAt;
  let hash,context,results,queue,returnPoint,origin,views;
  function current(n){
    if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
    if(context===workspace(state))return true;
    destroy();toast('工作区已切换，请刷新后重新进入。',true);
    return false;
  }
  const demo=()=>state.config.mode==='demo'&&board.scope.startsWith('demo:');
  const editable=()=>!board.readonly&&board.members.length>0&&!state.identity?.roles?.includes('auditor')&&
    (!state.account||state.permissions?.includes('investigate'));
  const post=(key,body)=>api('/api/repairs/'+key,{...body,scope:board.scope});
  const activeFor=vid=>board.items.find(o=>o.vid===vid&&!ended(o));
  const candidates=action=>board.members.filter(name=>action!=='move'||name!==order.assignee);
  const reset=()=>{filters=initial();page=1};
  const mount=body=>{$('rp-board').innerHTML=body};
  function heading(title,sub,tools=''){
    const detail=title==='工单详情';
    return `<div class="rp-line rp-head ${detail?'tl-record-head':''}"><div><div class="actions"><h1>${title}</h1>
      ${demo()?badge('合成演练','orange'):''}${!editable()?badge('只读','outline'):''}</div>
      <p class="${detail?'tl-record-meta':''}">${sub}</p></div><div class="actions ${detail?'tl-record-actions':''}">
      ${title!=='整改工单'?`<a class="button small" href="${esc(queue?.hash||'#repairs')}">返回工单列表</a>`:''}
      ${button('refresh',icon('refresh'),'','aria-label="刷新工单" title="刷新工单"')}${tools}</div></div>`;
  }
  function overview(){
    const s=board.stats;
    const captions={active:`共 ${s.total} 单，含撤销 ${s.cancelled} 单`,awaiting:'已回执，待复测或复核',
      warning:'剩余 20% 内，最多 24 小时',overdue:'超时后仍可办理',rate:`按时 ${s.met} / 已关闭 ${s.closed}`};
    return `<section class="rp-metrics" aria-label="工单与 SLA 指标">${metrics.map(([key,name,symbol])=>{
      const value=key==='rate'?s.rate==null?'—':s.rate.toFixed(1)+'%':s[key];
      const art=key==='rate'?`<svg class="rp-ring" viewBox="0 0 40 40">
        <circle cx="20" cy="20" r="16"/><circle cx="20" cy="20" r="16" pathLength="100" stroke-dasharray="${esc(s.rate??0)} 100"/></svg>`:icon(symbol);
      return `<button type="button" class="panel rp-metric" data-action="rp-metric" data-key="${key}" aria-pressed="${filters.metric===key}"
        title="筛选${key==='rate'?'已关闭':name}工单"><span>${name}</span><strong>${esc(value)}</strong>
        ${art}<small>${esc(captions[key])}</small></button>`;
    }).join('')}</section>`;
  }
  function toolbar(count){
    const f=filters,order=sortOption(f);
    const choices={...sorts};
    if(!Object.hasOwn(choices,order))choices[order]=columns[f.sort]+(f.desc?' ↓':' ↑');
    const people=[...new Set(board.items.map(o=>o.assignee))].sort((a,b)=>a.localeCompare(b,'zh-CN'));
    const select=(key,title,items)=>`<select name="${key}" aria-label="${title}">${option('',title,f[key])}${items}</select>`;
    const drill=f.metric==='rate'?'已关闭':metrics.find(m=>m[0]===f.metric)?.[1];
    return `<div class="rp-line rp-title"><div class="actions"><h2>我发起的工单</h2>
      <small role="status">共 ${count} 单</small>${drill?button('clear',esc(drill)+' ×','rp-chip','aria-label="清除指标筛选"'):''}</div>
      <div class="actions"><small>统计于 ${esc(stamp(board.now))}</small>
        <select id="rp-sort" name="sort" aria-label="工单排序" form="rp-filter">${options(choices,order)}</select></div>${views.toolbar()}</div>
      <form id="rp-filter" autocomplete="off">
        <label class="rp-search">${icon('search')}<input type="search" name="q" maxlength="160" value="${esc(f.q)}"
          placeholder="目标、单号、漏洞、组件或资产" aria-label="搜索工单"></label>
        ${select('priority','全部优先级',Object.keys(priorities).map(k=>option(k,k,f.priority)).join(''))}
        ${select('state','全部状态',options(states,f.state))}
        ${select('sla','全部 SLA',options(stages,f.sla))}
        ${select('assignee','全部办理人',people.map(name=>option(name,name,f.assignee)).join(''))}
        ${submitButton('筛选','primary small')}${button('reset','重置','ghost')}
      </form>`;
  }
  function row(o,layout){
    const v=o.baseline,href=detailLink(o.id);
    const cells=layout.cells(k=>{
      if(k==='priority')return priority(o.priority);
      if(k==='goal')return `<a class="rp-goal" href="${href}">${clip(o.goal)}</a><small>${clip('#'+o.id.slice(0,8)+' · '+v.cve)}</small>`;
      if(k==='asset')return `${clip(v.asset_name||v.asset_id)}<small>${clip(v.component+' '+v.version)}</small>`;
      if(k==='assignee')return `${clip(o.assignee)}<small>第 ${esc(o.round)} 轮</small>`;
      if(k==='state')return `${status(o)}${o.stale?'<small class="rp-warn">依据已变更</small>':''}`;
      if(k==='due')return deadline(o);
      if(k==='created')return esc(stamp(o.created));
      return `<div class="actions rp-row-tools">
        ${button('peek','快捷查看','',`aria-haspopup="dialog" aria-label="快捷查看 ${esc(o.goal)}"`)}
        <a href="${href}" aria-label="查看工单 ${esc(o.id)}">详情</a></div>`;
    });
    return `<tr data-id="${o.id}">${cells}</tr>`;
  }
  function list(focus){
    origin=null;
    const f=filters,metric=metrics.find(m=>m[0]===f.metric);
    const items=board.items.filter(o=>{
      const v=o.baseline;
      return (!metric||metric[3](o))&&(!f.state||f.state===o.state)&&(!f.priority||f.priority===o.priority)&&
        (!f.sla||f.sla===o.sla.state)&&(!f.assignee||f.assignee===o.assignee)&&
        (!f.q||[o.goal,'#'+o.id,o.assignee,v.cve,v.title,v.asset_id,v.asset_name,v.ip,v.component,v.version]
          .some(value=>value?.toLowerCase().includes(f.q.toLowerCase())));
    }).sort((a,b)=>{
      const diff=f.sort==='due'?byDue(a,b):compare.compare(sortValue(a,f.sort),sortValue(b,f.sort));
      return diff*(f.desc?-1:1)||(f.sort==='priority'?byDue(a,b):0);
    });
    const layout=views.layout();
    results=items;
    const pages=Math.max(1,Math.ceil(items.length/size));
    page=Math.min(page,pages);
    const start=(page-1)*size;
    const empty=board.items.length?`<h3>没有匹配的工单</h3>${button('reset','清空筛选')}`:
      `${icon('desk')}<h3>还没有发起工单</h3><p>在漏洞管理中心选择一条已确认受影响的未结记录，核对资产与版本后发起工单。</p>
        <p>其他人分派给你的工单在 <a href="#desk/mine">我的待办</a> 中办理。</p>`;
    mount(heading('整改工单','仅展示当前账号在本来源发起的工单。SLA 按人工复核关闭时间计算，撤销不计入关闭率。',
      `<a class="button small" href="#desk/mine">${icon('desk')} 我的待办</a>
       <a class="button small ${editable()?'primary':''}" href="#vulns">${editable()?icon('plus')+' 从漏洞发起':'查看漏洞'}</a>`)+
      overview()+`<section class="panel rp-list" tabindex="-1">${toolbar(items.length)}
       ${items.length?`<div class="table-wrap"><table class="rp-table sv-table" aria-label="我的工单">
        <thead><tr>${layout.header}</tr></thead>
        <tbody>${items.slice(start,start+size).map(o=>row(o,layout)).join('')}</tbody></table></div>
        <div class="rp-line rp-pager"><span>${start+1} – ${start+Math.min(size,items.length-start)} / ${items.length} 单</span>
        <div class="actions"><select id="rp-size" aria-label="每页工单数">${[10,20,50].map(k=>option(k,k+' 单 / 页',size)).join('')}</select>
          ${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${button('next','下一页','',page===pages?'disabled':'')}</div></div>`:
          `<div class="rp-empty">${empty}</div>`}</section>`);
    views.bind();
    if(focus)$('rp-board').querySelector(focus)?.focus({preventScroll:true});
  }
  function filter(form,focus){
    const values=Object.fromEntries(new FormData(form));
    const {sort,...fields}=values;
    filters={...filters,...fields,q:values.q.trim()};
    if(sort!==sortOption(filters)&&Object.hasOwn(sorts,sort)){
      filters.sort=sort==='recent'?'created':sort;
      filters.desc=sort==='recent';
    }
    page=1;list(focus);
  }
  function person(action){
    const current=action==='create'?board.actor:order.assignee;
    return `<label class="field">办理人<select name="assignee" required>
      ${option('','请选择办理人',current)}${candidates(action).map(name=>option(name,name===board.actor?`${name}（本人）`:name,current)).join('')}
      </select></label>`;
  }
  function creationBlock(){
    if(!editable())return '当前账号只可查看工单。';
    if(activeFor(vuln.id))return '这条记录已有未结工单。';
    if(!vuln.confirmed||!['open','reviewing'].includes(vuln.status)||!vuln.asset_id||!vuln.component||!vuln.version||
        !Object.hasOwn(priorities,vuln.risk?.priority))return '请先确认受影响范围、资产 ID、组件、版本及优先级，并选择待修复或研判中的漏洞。';
    return '';
  }
  function create(){
    const prior=activeFor(vuln.id),reason=creationBlock(),p=vuln.risk?.priority;
    const minutes=board.defaults[p];
    const content=reason?notice(reason)+(prior?`<a href="${detailLink(prior.id)}">打开已有工单 ${icon('arrow')}</a>`:''):
      `<form id="rp-create" class="rp-form" autocomplete="off">
        <label class="field">脱敏整改目标（办理人可见）<input name="goal" required maxlength="120" placeholder="填写内部工单代号和预期结果，限 120 字"></label>
        <small>请通过已授权的内部渠道传递具体身份。目标中请勿填写资产标识、IP、凭据或原始报告。</small>
        <div class="rp-pair">${person('create')}
          <label class="field">SLA 时限（分钟）<input type="number" name="minutes" min="1" max="43200" step="1" placeholder="默认 ${esc(minutes)} 分钟"></label></div>
        <p>${esc(p)} 默认时限为 ${duration(minutes*60)}。从发起时连续计时，改派和退回重办均保留原截止时间。</p>
        ${errorSlot}<div class="actions">${submitButton('确认发起工单')}<small>仅创建站内任务，不执行修复。</small></div></form>`;
    mount(heading('发起整改工单','核对个人库中的报告，为当前漏洞记录指定办理人和截止时限。')+
      `<div class="rp-columns">${card('分派信息',content,priority(Object.hasOwn(priorities,p)?p:'待核实'))}${report(vuln,vuln.id)}</div>`);
  }

  function allowed(action,o=order){
    if(!editable()||!o||o.owner!==board.actor||ended(o))return false;
    if(action==='cancel')return true;
    if(o.stale)return false;
    if(action==='move')return o.state==='assigned'&&candidates(action).length>0;
    if(action==='return')return awaiting(o);
    if(!board.members.includes(o.assignee))return false;
    if(action==='verify')return awaiting(o);
    if(action==='close')return o.state==='verified'&&o.verification?.state==='verified';
    return false;
  }
  const canRetest=o=>allowed('verify',o)&&o.state!=='verified';
  function peekNote(o){
    if(o.stale)return notice('原始依据已变更，旧结论不可用于关闭。');
    if(o.verification){
      const {summary,gaps}=o.verification;
      return `<p>${esc(summary)}</p>${gaps.length?notice(gaps.join('\n')):''}`;
    }
    if(ended(o))return '<p>本轮没有复测记录。</p>';
    if(!o.performed)return '<p>等待办理人提交回执后再复测。</p>';
    return canRetest(o)?'<p>请核对本轮回执，并在工单详情中提供独立复测报告。</p>':'<p>已收到本轮回执，等待复测。</p>';
  }
  function peekContent(o){
    const v=o.baseline,result=o.verification,e=result?.evidence;
    const target=canRetest(o)?'verify':result?'proof':'';
    return `<div class="rp-stack rp-peek-body" tabindex="0">
      <div class="rp-peek-intro"><div class="actions">${priority(o.priority)}${status(o)}${!editable()?badge('只读','outline'):''}
        ${demo()?badge('合成演练','orange'):''}
        <small>#${esc(o.id.slice(0,8))} · 第 ${esc(o.round)} 轮</small></div>
        <h2>${esc(o.goal)}</h2><div class="tl-record-meta actions">办理人 ${esc(o.assignee)}${deadline(o)}</div></div>
      ${card('关联漏洞',facts([['漏洞编号',v.cve],['资产名称',v.asset_name],['资产 ID',v.asset_id],['组件',v.component],
        ['原版本',v.version],['报告所列修复版本',v.fixed_version]]),
        `<a href="#vulns/detail/${esc(o.vid)}">查看漏洞 ${icon('arrow')}</a>`)}
      ${card('回执与复测',`${o.performed?`<small>实际处置 ${esc(stamp(o.performed))}</small><p class="rp-note">${esc(o.receipt)}</p>`:''}
        ${peekNote(o)}${e?facts([['报告编号',e.reference],['复测时间',stamp(e.observed_at)],['复测实际版本',e.version],['报告结论',label(findings,e.result)]]):''}`)}
      </div><div class="rp-line rp-peek-foot tl-record-actions">
        <a class="button small ${target?'':'primary'}" href="${detailLink(o.id)}">完整详情 ${icon('arrow')}</a>
        ${target?`<a class="button small primary" data-rp-jump="${target}" href="${detailLink(o.id)}">${target==='verify'?'进入详情复测':'核对复测证据'}</a>`:''}
      </div>`;
  }
  function preview(opener){
    if($('rp-drawer')||$('dialog').open)return;
    const n=epoch,id=opener.closest('tr').dataset.id;
    let index=results.findIndex(o=>o.id===id),ticket=0;
    if(index<0)return;
    const drawer=document.createElement('dialog');
    drawer.id='rp-drawer';
    drawer.setAttribute('aria-labelledby','rp-peek-title');
    drawer.innerHTML=`<div class="tl-peek rp-peek">
      <div class="rp-line tl-record-head"><div class="actions"><h2 id="rp-peek-title">工单速览</h2>
        <small id="rp-index" role="status"></small></div>
        <div class="actions tl-record-actions">
          <button type="button" class="button small" aria-keyshortcuts="ArrowLeft">上一单</button>
          <button type="button" class="button small" aria-keyshortcuts="ArrowRight">下一单</button>
          <button type="button" class="close-button" aria-label="关闭快捷查看" title="关闭 (Esc)" autofocus>×</button>
        </div></div><div id="rp-peek-content"></div></div>`;
    $('rp-board').append(drawer);
    const [prev,next,close]=drawer.querySelectorAll('button');
    const content=$('rp-peek-content');
    function dismiss(){
      drawer.close();drawer.remove();
      if(current(n)&&opener.isConnected)opener.focus({preventScroll:true});
    }
    async function read(i){
      if(!current(n)||!results[i])return;
      index=i;
      const row=results[i],serial=++ticket;
      const active=()=>current(n)&&drawer.isConnected&&drawer.open&&serial===ticket;
      const focused=document.activeElement;
      prev.disabled=i===0;next.disabled=i===results.length-1;
      if(content.contains(focused)||focused.disabled)close.focus({preventScroll:true});
      $('rp-index').textContent=`${i+1} / ${results.length} 单`;
      content.innerHTML='<div class="loading" role="status">正在读取工单…</div>';
      try{
        const data=await post('detail',{id:row.id});
        if(!active())return;
        checkWorkspace(state,board.scope,board.actor);
        validateOrder(data,row.id,row);
        content.innerHTML=peekContent(data);
      }catch(error){
        if(!active())return;
        content.innerHTML=`<div class="rp-card"><p class="rp-error" role="alert">${esc(error.message)}</p>
          <button type="button" class="button small">重新读取</button></div>`;
        content.querySelector('button').onclick=()=>read(i);
      }
    }
    prev.onclick=()=>read(index-1);next.onclick=()=>read(index+1);
    close.onclick=dismiss;
    drawer.oncancel=e=>{e.preventDefault();dismiss()};
    drawer.onclick=e=>{if(e.target===drawer)dismiss()};
    drawer.onkeydown=e=>{
      if(e.isComposing)return;
      if(e.metaKey||e.ctrlKey){
        if(e.key.toLowerCase()==='k')dismiss();
        return;
      }
      if(e.altKey||e.shiftKey)return;
      if(e.key==='ArrowLeft'||e.key==='ArrowRight'){
        e.preventDefault();read(index+(e.key==='ArrowLeft'?-1:1));
      }
    };
    drawer.showModal();read(index);
  }
  function steps(){
    const step=order.state==='assigned'?0:order.state==='closed'?3:order.state==='verified'?2:1;
    return `<ol class="rp-steps" aria-label="本轮进度">${['办理回执','Agent 复测','人工复核'].map((name,i)=>
      `<li ${i===step?'aria-current="step"':''} class="${i<step?'rp-done':''}"><span>${i<step?icon('check'):i+1}</span>${name}</li>`).join('')}</ol>`;
  }
  function summary(){
    const o=order;
    return `<section class="panel rp-card">
      <div class="rp-line"><div class="actions">${priority(o.priority)}${status(o)}<h2>${esc(o.goal)}</h2></div>
        <div class="actions">${allowed('move')?button('move','改派'):''}${allowed('cancel')?button('cancel','撤销工单','ghost'):''}</div></div>
      <div class="rp-summary"><div><small>发起人</small><b>${esc(o.owner)}</b></div>
        <div><small>办理人 · 第 ${esc(o.round)} 轮</small><b>${esc(o.assignee)}</b></div>
        <div><small>发起时间</small>${esc(stamp(o.created))}</div>
        <div><small>SLA 时限 ${duration(o.minutes*60)} · 已用 ${duration(o.sla.elapsed)}</small>
          ${ended(o)?(o.state==='closed'?'关闭':'撤销')+'于 '+esc(stamp(o.closed)):'临期时间 '+esc(stamp(o.sla.warning_at))}</div>
        <div>${deadline(o)}</div></div>
      ${o.stale?notice(ended(o)?'原始报告的关键依据已变更，本单已撤销。':'原始报告的关键依据已变更，旧验证不可用于关闭。请撤销工单并核对最新漏洞记录，再重新发起。'):
        o.state==='cancelled'?'':steps()}</section>`;
  }
  function evidenceLog(){
    if(!order.handoffs?.length)return '';
    const text={open:'待接单',accepted:'待补充',submitted:'待核收',received:'已核收编号',ended:'原工单已更新',cancelled:'已撤回'};
    const recent=order.handoffs[0];
    return card('补证记录',`<p class="rp-note">${esc(label(text,recent.state))} · ${esc(recent.recipient)}
      ${recent.reference?' · '+esc(recent.reference):''}</p>
      <small>补证编号用于追溯，复测需要另行核实报告原件。</small>
      <details><summary>查看记录 · ${order.handoffs.length} 次</summary>
      ${order.handoffs.map(h=>`<p class="rp-note">${esc(stamp(h.at))} · ${esc(h.recipient)} · ${esc(label(text,h.state))}
        ${h.reference?' · '+esc(h.reference):''}</p>`).join('')}</details>`);
  }
  function receipt(){
    const o=order;
    const mine=o.state==='assigned'&&o.assignee===board.actor&&!o.stale&&editable();
    const body=o.performed?`<small>实际处置时间　${esc(stamp(o.performed))}</small><p class="rp-note">${esc(o.receipt)}</p>`:
      `<p>${o.state==='cancelled'||o.stale?'本轮未提交回执。':mine?'请在协作中心记录实际处置时间和办理意见，提交后再提供复测报告。':'等待办理人提交处置时间与办理意见。'}</p>`;
    const link=!o.synthetic_history&&validId(o.job)&&(!o.stale||o.performed)?`<a class="rp-receipt button small ${mine?'primary':''}" href="#desk/task/${esc(o.job)}">
      ${mine?'办理回执':'查看协作任务'} ${icon('arrow')}</a>`:'';
    const back=allowed('return')&&!allowed('close')?button('return','退回重办'):'';
    const revoked=editable()&&!ended(o)&&!o.stale&&!board.members.includes(o.assignee);
    const help=revoked?notice(o.performed?'当前办理人已不可选，请退回重办并重新指定办理人。':'当前办理人已不可选，请改派。'):'';
    const request=editable()&&!o.stale&&['submitted','inconclusive'].includes(o.state)
      ?`<button type="button" class="button small" data-action="request-supplement" data-order="${esc(o.id)}">补证协作</button>`:'';
    return card('办理回执',body+help+request,`<div class="actions">${back}${link}</div>`);
  }
  function verificationForm(){
    const controls=Object.entries(fields).map(([key,name])=>{
      const input=key==='result'?`<select name="result" required>${option('','请选择复测结论')}${options(findings)}</select>`:
        `<input name="${key}" ${key==='observed_at'?'type="datetime-local" step="1"':`maxlength="${maxLength(key)}"`} ${optional(key)?'':'required'}>`;
      return `<label class="field">${name}${optional(key)?'（可选）':''}${input}</label>`;
    }).join('');
    return card(order.verification?'重新复测':'Agent 复测',`<p>按独立复测报告填写，时间须晚于实际处置且不晚于当前时间。当前时区为 ${esc(localZone)}。</p>
      ${facts([['实际处置时间',stamp(order.performed)],['报告所列修复版本',order.baseline.fixed_version]])}
      <form id="rp-verify" class="rp-form" autocomplete="off">
        <div role="status" class="rp-filled"></div>
        <div class="rp-pair">${controls}</div>
        ${errorSlot}<div class="actions">${submitButton(icon('agent')+' 运行只读验证')}<small>仅比对报告依据，不访问资产，也不会自动关闭。</small></div>
      </form>`,`<div class="actions">${demo()?button('sample','填入合成样例'):''}${button('json','载入单条 JSON')}</div>`);
  }
  function review(){
    if(!allowed('close'))return allowed('verify')?verificationForm():'';
    return card('人工复核','<p>请核对本轮回执、复测依据和检查结果。复核关闭后，关联漏洞将标记为已修复。</p>',
      `<div class="actions">${button('return','退回重办')}${button('close','复核关闭','primary')}</div>`)+
      `<details class="rp-retest"><summary>提供新报告重新验证</summary>${verificationForm()}</details>`;
  }
  function jump(selector){
    const target=$('rp-board').querySelector(selector)?.closest('.rp-card,.rp-head');
    if(!target)return;
    target.tabIndex=-1;target.focus({preventScroll:true});target.scrollIntoView({block:'start'});
  }
  function detail(focus){
    const reviewLink=order.synthetic_history?'':`<a class="button small" href="#policies/order/${esc(order.id)}">整改验收</a><a class="button small" href="#relations/order/${esc(order.id)}">关联证据</a>`;
    const tools=reviewLink+(order.verification?button('proof','核对证据'):'')+
      (canRetest(order)?button('retest',order.verification?'重新复测':'填写复测报告','primary'):'');
    mount(heading('工单详情',`工单号 ${esc(order.id)}${ended(order)?'':'　·　SLA 更新于 '+esc(stamp(order.created+order.sla.elapsed))}`,tools)+summary()+
      `<div class="rp-columns"><div class="rp-stack">${!order.synthetic_history&&editable()&&(!state.account||state.permissions?.includes('automate'))?`<div class="actions"><a class="button small" href="#integrations/new/${esc(order.id)}">关联外部记录 ↗</a>${!ended(order)?`<a class="button small" href="#tickets/detail/${esc(order.id)}">企业工单协同 ↗</a>`:''}</div>`:''}${receipt()}${evidenceLog()}
        ${order.verification?proof(order):''}${review()}</div>
        <div class="rp-stack">${report(order.baseline,order.vid)}${timeline(order.history)}</div></div>`);
    const time=$('rp-verify')?.elements.observed_at;
    time?.addEventListener('input',()=>delete time.dataset.seconds);
    if(focus)jump(focus);
  }
  function fill(data,message){
    const form=$('rp-verify');
    for(const key of Object.keys(fields)){
      const input=form.elements[key];
      if(key==='observed_at'){
        input.value=localTime(data.observed_at);
        input.dataset.seconds=data.observed_at;
      }else input.value=data[key]??'';
    }
    form.querySelector('.rp-error').textContent='';
    form.querySelector('.rp-filled').textContent=message+'，请核对后手动运行验证。';
    form.elements.asset_id.focus();
  }
  function sample(){
    const v=order.baseline,now=board.now+Math.floor((performance.now()-loadedAt)/1000);
    if(now<=order.performed)return toast('复测时间须晚于处置时间，请稍后再填入样例。',true);
    fill({asset_id:v.asset_id,cve:v.cve,component:v.component,version:v.fixed_version||v.version,node:v.node,ip:v.ip,
      source:'合成复测报告',reference:`DEMO-${order.id.slice(0,8)}-${order.round}`,observed_at:now,
      result:v.fixed_version?'clear':'unknown'},'已填入合成演练样例');
  }
  function popup(action){
    const json=action==='json',o=order;
    const hints={
      move:'改派后由新办理人提交回执，原截止时间保持不变。',
      return:'退回后保留本轮历史，新一轮须重新提交回执和复测报告，原截止时间保持不变。',
      close:'复核通过将关闭工单，并将对应漏洞标记为已修复。',
      cancel:'撤销后本单停止跟踪，关联漏洞仍未结案。'
    };
    const content=json?`<p>仅载入一条报告，最多 16 KiB。载入将替换表单内容，不会提交验证。</p>
      <small>必填字段有 asset_id、cve、component、version、observed_at（Unix 秒整数）、result（clear、affected 或 unknown）、source、reference。可选字段有 ip 和 node。</small>
      <label class="field">选择 JSON 文件<input type="file" name="file" accept=".json,application/json"></label>
      <label class="field">或粘贴 JSON 对象<textarea name="content" spellcheck="false" rows="5"></textarea></label>`:
      `<p>${hints[action]}</p><p class="rp-note">${esc(o.goal)}　·　第 ${esc(o.round)} 轮　·　截止 ${esc(stamp(o.due))}</p>
      ${action==='close'?facts([['复测报告编号',o.verification.evidence.reference],['复测时间',stamp(o.verification.evidence.observed_at)],
        ['复测实际版本',o.verification.evidence.version],['办理人',o.assignee]]):''}
      ${['move','return'].includes(action)?person(action):''}
      <label class="field">${action==='close'?'复核意见':actions[action]+'原因'}<textarea name="note" rows="3" required maxlength="500" placeholder="请填写脱敏说明"></textarea></label>
      ${action==='close'?'<label class="check"><input type="checkbox" name="confirmed" required>我已核对本轮回执和复测依据，确认修复完成。</label>':''}`;
    modal(json?'载入单条 JSON':actions[action],`<form class="rp-modal rp-form" id="rp-${action}" autocomplete="off">
      ${content}${errorSlot}<div class="actions">${button('dismiss','取消')}${submitButton(json?'载入表单':'确认'+actions[action],action==='cancel'?'stop':'primary')}</div></form>`);
    $('dialog').querySelector('.rp-modal :is(select,textarea)').focus();
  }

  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected)return;
    const {action,key}=btn.dataset,name=action.slice(3);
    if(name==='dismiss')return closeModal();
    if(saving)return;
    if(name==='refresh')return route();
    if(views&&['save','columns','remove'].includes(name))return views.click(name);
    if(name==='sort'&&Object.hasOwn(columns,key)){
      filters.desc=filters.sort===key?!filters.desc:false;filters.sort=key;page=1;
      return list(`[data-action="rp-sort"][data-key="${key}"]`);
    }
    if(name==='peek')return preview(btn);
    if(name==='proof'&&order?.verification)return jump('.rp-proof');
    if(name==='retest'&&canRetest(order))return jump('#rp-verify');
    if(name==='reset'){reset();return list('#rp-filter input')}
    if(name==='clear'){delete filters.metric;page=1;return list('.rp-list')}
    if(name==='metric'){
      const {metric,sort,desc,pin,actions,columns,view}=filters;
      filters={sort,desc,pin,actions,columns,view};page=1;
      if(key!==metric)filters.metric=key;
      return list(`.rp-metric[data-key="${key}"]`);
    }
    if(name==='prev'||name==='next'){
      page+=name==='next'?1:-1;
      list('.rp-list');$('rp-filter').scrollIntoView({block:'nearest'});return;
    }
    if(name==='sample'&&allowed('verify')&&demo())return sample();
    if(name==='json'&&allowed('verify'))return popup(name);
    if(['move','return','close','cancel'].includes(name)&&allowed(name))popup(name);
  }
  function payload(action,form,v){
    if(action==='create'){
      if(!vuln||creationBlock())throw Error('无法发起工单，请刷新并核对原记录。');
      const body={vid:vuln.id,rev:vuln.rev,goal:v.goal.trim(),assignee:v.assignee};
      if(!body.goal)throw Error('请填写脱敏整改目标。');
      if(v.minutes){
        const minutes=Number(v.minutes);
        if(!Number.isInteger(minutes)||minutes<1||minutes>43200)throw Error('SLA 时限须为 1 至 43200 之间的整数分钟。');
        body.minutes=minutes;
      }
      return body;
    }
    if(!allowed(action))throw Error('当前工单不支持该操作，请刷新后核对。');
    const body={id:order.id,rev:order.rev};
    if(action==='verify')return {...body,evidence:readEvidence(form,v)};
    if(action==='close'&&!v.confirmed)throw Error('请先确认已核对本轮依据。');
    body.note=v.note.trim();
    if(!body.note)throw Error('请填写操作说明。');
    if(['move','return'].includes(action))body.assignee=v.assignee;
    return body;
  }
  function validateOrder(o,id,prior=board.items.find(item=>item.id===id)){
    if(!validId(o?.id)||o.id!==id||o.owner!==board.actor||!validId(o.vid))
      throw Error('工单身份不匹配，请刷新后重试。');
    if(!Number.isSafeInteger(o.rev)||prior&&(o.vid!==prior.vid||o.rev<prior.rev))
      throw Error('工单已变更，请刷新列表后重新核对。');
    return o;
  }
  async function submit(form,values){
    const n=epoch,action=form.id.slice(3);
    if(!board||!current(n)||!form.isConnected||saving)return;
    if(views&&['save','columns'].includes(action))return views.submit(form,values);
    if(action==='filter')return filter(form,'#rp-filter input');
    const dialog=form.closest('dialog');
    const visible=()=>current(n)&&form.isConnected&&(!dialog||dialog.open);
    if(!editable()||!visible())return;
    const slot=form.querySelector('.rp-error');
    slot.textContent='';
    saving=true;
    try{
      checkWorkspace(state,board.scope,board.actor);
      if(action==='json'&&allowed('verify')){
        const data=await parseReport(form);
        if(visible()){closeModal();fill(data,'已载入一条复测报告')}
        return;
      }
      const body=payload(action,form,values);
      if(['create','return','move'].includes(action)&&!candidates(action).includes(body.assignee))
        throw Error('请重新选择有效的办理人。');
      const result=await post(action,body);
      if(!current(n))return;
      checkWorkspace(state,board.scope,board.actor);
      if(action==='create'){
        validateOrder(result,result.id);
        if(result.vid!==vuln.id)throw Error('关联记录已变更，请刷新后核对。');
        location.hash='repairs/detail/'+result.id;
        return;
      }
      order=validateOrder(result,body.id,order);
      if(dialog?.open&&form.isConnected)closeModal();
      detail(action==='verify'?'.rp-proof':'.rp-head');
      toast(action==='verify'?order.verification.summary:actions[action]+'成功');
    }catch(e){
      if(!current(n))return;
      if(!visible())return toast(e.message,true);
      slot.textContent=e.message;slot.scrollIntoView({block:'nearest'});
    }finally{if(current(n))saving=false}
  }
  // Keep navigation state only for this trip. Always reload orders and evidence from the service.
  function remember(){
    const next=location.hash;
    if(!inTrip(next)||(context&&context!==workspace(state))){
      context=queue=returnPoint=null;
      return;
    }
    if(!$('rp-board'))return;
    if(filters&&queueRoutes.includes(hash)){
      const wrap=$('rp-board').querySelector('.table-wrap');
      queue={hash,scope:board.scope,viewKey:board.view_key,editable:editable(),filters,page,size,origin,top:window.scrollY,left:wrap?.scrollLeft||0};
    }else if(order&&next==='#vulns/detail/'+order.vid){
      returnPoint={hash,top:window.scrollY};
    }
  }
  function restore(point,n){
    // The shell restores its own hash position in the first frame after routing.
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(!current(n)||!$('rp-board')||$('rp-drawer'))return;
      if(point.jump){
        if(point.jump==='verify'&&canRetest(order))jump('#rp-verify');
        else if(order.verification)jump('.rp-proof');
        return;
      }
      const root=$('rp-board'),wrap=root.querySelector('.table-wrap');
      if(wrap)wrap.scrollLeft=point.left;
      window.scrollTo(0,point.top);
      const target=order?root.querySelector('a[href^="#vulns/detail/"]'):
        point.origin&&root.querySelector(`tr[data-id="${point.origin.id}"] ${point.origin.control}`);
      target?.focus({preventScroll:true});
    }));
  }
  function destroy(){
    remember();
    epoch++;saving=false;
    $('rp-drawer')?.close();
    const dialog=$('dialog');
    const form=dialog?.querySelector('.rp-modal');
    if(form&&dialog.open)closeModal();
    form?.remove();$('rp-board')?.remove();
    board=order=vuln=filters=results=origin=views=null;
  }
  async function show(section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;hash=location.hash;context=workspace(state);
    if(['new','detail'].includes(section)&&!validId(id))throw Error('请重新选择工单或漏洞记录。');
    const data=await api('/api/repairs');
    if(!current(n))return;
    if(queue&&(queue.viewKey!==data.view_key||queue.scope!==data.scope||data.actor!==state.identity.actor))queue=returnPoint=null;
    checkWorkspace(state,data.scope,data.actor);
    const scope=state.identity.scope;
    if(data.team!==!!state.account||data.items.some(o=>o.owner!==data.actor||!validId(o.id)||!validId(o.vid))||
        (state.config.mode==='demo'&&scope?.startsWith('demo:')&&scope!==data.scope)){
      queue=returnPoint=null;
      throw Error('工作区已切换，请刷新后重新进入。');
    }
    if(data.view_key)checkViews(state,data);
    board=data;loadedAt=performance.now();
    if(queue&&queue.editable!==editable())queue=returnPoint=null;
    if(section==='new'){
      const {item}=await api('/api/vulns/detail',{scope:data.scope,id});
      if(!current(n))return;
      if(item.id!==id)throw Error('漏洞记录已变更，请刷新后重试。');
      vuln=item;
    }else if(section==='detail'){
      const result=await post('detail',{id});
      if(!current(n))return;
      order=validateOrder(result,id);
    }
    checkWorkspace(state,data.scope,data.actor);
    $('main').innerHTML='<div id="rp-board"></div>';
    if(vuln)return create();
    const point=returnPoint;
    returnPoint=null;
    if(order){
      detail();
      if(point?.hash===hash)restore(point,n);
      return;
    }
    views=savedViews({table:'repairs',labels:columns,primary:'goal',data,api,modal,closeModal,toast,
      current:()=>current(n),settings:()=>({...filters,size}),apply:(values,replace)=>{
        if(replace){reset();size=values.size||10}
        const {size:ignored,...patch}=values;
        filters={...filters,...patch};list('.rp-list');
      }});
    size=10;reset();
    if(queue?.hash===hash){
      ({filters,page,size}=queue);
      if(!data.views?.some(v=>v.name===filters.view))filters.view='';
      if(filters.assignee&&!data.items.some(o=>o.assignee===filters.assignee))filters.assignee='';
    }else{
      queue=null;
      if(section==='overdue'||section==='active')filters.metric=section;
    }
    list();
    if(queue)restore(queue,n);
    $('rp-board').addEventListener('click',e=>{
      if(!current(n)){e.preventDefault();e.stopPropagation();return}
      const link=e.target.closest('[data-rp-jump]');
      if(link&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey&&!e.altKey)returnPoint={hash:link.hash,jump:link.dataset.rpJump};
      const row=e.target.closest('tr[data-id]');
      if(row){
        const control=e.target.closest('button')?'button':e.target.closest('.rp-goal')?'.rp-goal':'.rp-row-tools a';
        origin={id:row.dataset.id,control};
      }
    },true);
    $('rp-board').addEventListener('change',e=>{
      if(!current(n))return;
      if(e.target.matches('#rp-filter select,#rp-sort'))filter(e.target.form,`[name="${e.target.name}"]`);
      if(e.target.id==='rp-size'){size=Number(e.target.value);page=1;list('#rp-size')}
    });
  }
  return {show,click,submit,destroy};
}
