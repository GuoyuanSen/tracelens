import {esc, stamp, badge, icon} from './ui.js';

const $=id=>document.getElementById(id);
const statuses={pending:'待核实',open:'待修复',reviewing:'研判中',resolved:'已修复',accepted:'已接受',false_positive:'误报'};
const severities={critical:'严重',high:'高危',medium:'中危',low:'低危',unknown:'未知'};
const priorities={P1:'P1',P2:'P2',P3:'P3',P4:'P4',pending:'待核实'};
const levels={high:'高',medium:'中',low:'低',unknown:'未知'};
const exposures={external:'外网',internal:'内网',unknown:'未知'};
const historyLabels={repair_create:'发起整改',repair_submit:'提交回执',repair_verify:'复测核对',repair_return:'退回重办',
  repair_move:'改派工单',repair_cancel:'撤销工单',repair_close:'复核关闭',repair_stale:'依据已更新',repair:'整改工单',import:'导入记录',update:'更新记录',status:'变更状态',owner:'分配责任人',favorite:'收藏变更',batch:'本地批量研判',export:'导出报告',ai:'模型补充',preview_model:'预览模型请求',intel:'导入情报',sync:'同步情报'};
const roles={analyst:'漏洞分析',risk:'风险评估',remediation:'修复建议',reviewer:'复核'};
const sources={kev:'CISA KEV',epss:'FIRST EPSS',nvd:'NVD'};
const titles={home:'漏洞管理中心',triage:'AI 漏洞研判',plans:'AI 修复中心'};
const tabs={overview:'概况',ai:'AI 研判',assets:'影响资产',events:'关联事件',plan:'修复建议',history:'操作记录'};
const label=(dict,key)=>Object.hasOwn(dict,key)?dict[key]:'未知';
const priority=r=>r.risk?.priority||'pending';
const severity=r=>r.risk?.severity||r.severity||'unknown';
const active=r=>['open','pending','reviewing'].includes(r.status);
const events=r=>r.links?.events||[];
const kev=r=>r.intel?.kev===true;
const assetName=r=>r.asset_name||r.asset_id||r.ip||'身份待核实';
const assetKey=r=>r.links?.asset?.key?'link:'+r.links.asset.key:
  r.asset_id?JSON.stringify([r.node,r.asset_id]):'row:'+r.id;
const distinct=values=>[...new Set(values.filter(Boolean))];
const order=Object.keys(priorities);
const sorts={risk:'未结优先，按优先级排序',recent:'最近发现优先',first:'最早发现优先'};
const sorted=rows=>[...rows].sort((a,b)=>Number(active(b))-Number(active(a))||
  order.indexOf(priority(a))-order.indexOf(priority(b))||
  Number(kev(b))-Number(kev(a))||b.last_seen-a.last_seen);
const sortRows=(rows,sort)=>sort==='recent'?rows.sort((a,b)=>b.last_seen-a.last_seen):
  sort==='first'?rows.sort((a,b)=>a.first_seen-b.first_seen):sorted(rows);
const day=t=>t?new Date(t*1000).toLocaleDateString('zh-CN',{month:'2-digit',day:'2-digit'}):'未知';
const dateKey=t=>t?new Date(t*1000).toLocaleDateString('sv-SE'):'';
const pr=r=>badge(label(priorities,priority(r)),({P1:'red',P2:'orange',P3:'blue',P4:'green'})[priority(r)]||'outline');
const sev=r=>`<span class="vl-sev" data-level="${esc(severity(r))}">${label(severities,severity(r))}</span>`;
const status=r=>badge(label(statuses,r.status),r.status==='resolved'?'green':r.status==='reviewing'?'blue':r.status==='pending'?'orange':'');
const button=(action,text,key='',cls='button small',attr='')=>
  `<button type="button" class="${cls}" data-action="vl-${action}" data-key="${esc(key)}" ${attr}>${text}</button>`;
const pressed=on=>`aria-pressed="${!!on}"`;
const submitButton=text=>`<button type="submit" class="button primary small">${text}</button>`;
const option=(key,text,current)=>`<option value="${esc(key)}" ${key===current?'selected':''}>${esc(text)}</option>`;
const choices=(dict,current)=>Object.entries(dict).map(([k,v])=>option(k,v,current)).join('');
const field=(name,caption,content)=>`<label class="field"><span>${caption}</span><select name="${name}">${content}</select></label>`;
const fact=(name,value)=>`<div><dt>${name}</dt><dd>${esc(value===''||value==null?'未知':value)}</dd></div>`;
const facts=rows=>`<dl class="vl-facts">${rows.map(([k,v])=>fact(k,v)).join('')}</dl>`;
const clipped=text=>`<span class="vl-clip" title="${esc(text)}">${esc(text)}</span>`;
const bullets=items=>items?.length?`<ul>${items.map(t=>`<li>${esc(t)}</li>`).join('')}</ul>`:'';
const warning=items=>items?.length?`<div class="vl-notice">${bullets(items)}</div>`:'';
const errorSlot='<div role="alert" class="vl-error"></div>';
const consent=text=>`<label class="check"><input name="consent" type="checkbox" required>${text}</label>`;
const pane=(title,html,cls='')=>`<section class="vl-pane${cls?' '+cls:''}"><h3>${title}</h3>${html}</section>`;
const dataFormat='<small>选择已授权的本地文件或粘贴文本。请求体上限 1 MiB，较大的文件请分批导入。</small>';
const fileInput=`<label class="field">选择文件<input type="file" name="file" accept=".csv,.json,text/csv,application/json"></label>
  <label class="field">粘贴内容<textarea rows="5" name="content" spellcheck="false" placeholder="CSV 或 JSON"></textarea></label>`;
const gaps=r=>distinct([...(r.risk?.gaps||[]),...(r.links?.gaps||[])]);
const waiting=r=>r.status==='pending'||(active(r)&&priority(r)==='pending');
const affected=r=>r.confirmed&&r.asset_id&&['open','reviewing'].includes(r.status);
const metrics=[
  ['all','漏洞总量','overview',()=>true,'按漏洞编号去重，点开查看全部资产记录'],
  ['urgent','严重及高危','alert',r=>['critical','high'].includes(severity(r)),'按严重或高危的漏洞记录计数'],
  ['kev','KEV 收录','intel',kev,'按已收录的漏洞编号去重，详见来源时间'],
  ['assets','受影响资产','monitor',affected,'报告确认受影响且尚未结案的资产，按稳定身份分组'],
  ['open','待修复','shield',r=>r.status==='open','待修复的资产与组件记录'],
  ['pending','待核实','clock',waiting,'影响范围或定级依据仍待核实的记录']
];
const queues={
  triage:[['verify','待核实','尚未明确影响或优先级',waiting],['gaps','证据缺口','核对资产与来源依据',r=>active(r)&&gaps(r).length],
    ['events','关联事件','复核本地事件上下文',r=>active(r)&&events(r).length],['review','研判中','继续人工复核',r=>r.status==='reviewing']],
  plans:[['open','待修复','核对修复与回退方案',r=>r.status==='open'],['version','有修复版本','校对来源后安排变更',r=>active(r)&&r.fixed_version],
    ['mitigate','有缓解措施','评估临时措施与影响',r=>active(r)&&r.mitigation],['unassigned','未分配','指定跟进责任人',r=>active(r)&&!r.owner]]
};
function assets(rows){
  const groups=new Map();
  for(const row of rows){
    const key=assetKey(row);
    if(!groups.has(key))groups.set(key,{key,row,items:[],urgent:0,active:0});
    const group=groups.get(key);
    group.items.push(row);
    if(active(row)){
      group.active++;
      if(['P1','P2'].includes(priority(row)))group.urgent++;
    }
  }
  return [...groups.values()].sort((a,b)=>b.urgent-a.urgent||b.active-a.active||b.items.length-a.items.length);
}

function trend(rows){
  const today=new Date();
  const bins=new Map();
  for(let i=13;i>=0;i--){
    const date=new Date(today.getFullYear(),today.getMonth(),today.getDate()-i);
    bins.set(dateKey(+date/1000),0);
  }
  for(const r of rows){
    const date=dateKey(r.first_seen);
    if(bins.has(date))bins.set(date,bins.get(date)+1);
  }
  const max=Math.max(1,...bins.values()),total=[...bins.values()].reduce((a,b)=>a+b,0);
  return `<div class="vl-chart"><div class="vl-line"><h3>新增趋势</h3><small>近 14 天首次发现 · ${total} 条</small></div>
    <div class="vl-bars">${[...bins].map(([date,n],i)=>{
      const hint=esc(`${date} 新增 ${n} 条`),height=61*n/max;
      return button('day',`<span>${n||''}</span><svg viewBox="0 0 16 64" preserveAspectRatio="none">
        <rect x="1" y="${63-height}" width="14" height="${height}" rx="2"/></svg>
        <small>${i===0||i===13||i===7?date.slice(5).replace('-','/'):'&nbsp;'}</small>`,date,'vl-day',`title="${hint}" aria-label="${hint}" ${n?'':'disabled'}`);
    }).join('')}</div></div>`;
}

function distribution(rows){
  let start=0;
  const groups=Object.entries(severities).map(([key,name])=>({key,name,n:rows.filter(r=>severity(r)===key).length}));
  const arcs=groups.map(({key,n})=>{
    const width=n*100/rows.length,offset=start;
    start+=width;
    return n?`<circle cx="50" cy="50" r="41" pathLength="100" data-level="${key}" fill="none" stroke="currentColor" stroke-width="12"
      stroke-dasharray="${width} ${100-width}" stroke-dashoffset="${-offset}" transform="rotate(-90 50 50)"/>`:'';
  }).join('');
  return `<div class="vl-chart"><h3>严重度分布</h3><div class="vl-mix"><div class="vl-ring">
    <svg viewBox="0 0 100 100">${arcs}</svg><b>${rows.length}</b></div>
    <div>${groups.map(({key,name,n})=>button('severity',`<span class="vl-sev" data-level="${key}">${name}</span><b>${n}</b>`,key,'vl-legend')).join('')}</div></div></div>`;
}

function charts(rows,groups){
  const top=groups.filter(g=>g.active).slice(0,3);
  return `<section class="panel vl-charts">${trend(rows)}${distribution(rows)}
    <div class="vl-chart"><div class="vl-line"><h3>重点资产</h3><small>未结 P1、P2 / 全部未结</small></div>
    <div class="vl-top">${top.map(({row,key,urgent,active},i)=>button('asset',`<small>0${i+1}</small>${clipped(assetName(row))}
      <b>${urgent}<small> / ${active}</small></b>${icon('chevron')}`,key,'vl-rank')).join('')||'<small>暂无未结记录</small>'}</div></div></section>`;
}

function ref(url,text=url){
  try{
    const parsed=new URL(url);
    if(parsed.protocol==='https:'&&!parsed.username&&!parsed.password)
      return `<a href="${esc(parsed.href)}" target="_blank" rel="noopener noreferrer" title="${esc(parsed.hostname)}">${esc(text||parsed.hostname)} ↗</a>`;
  }catch{/* Keep non-URL citations as plain text. */}
  return esc(text);
}

function evaluation(review){
  return `<p>${esc(review.summary)}</p>${warning(review.warnings)}
    <div class="vl-agents">${(review.agents||[]).map(a=>`<article><strong>${esc(Object.hasOwn(roles,a.role)?roles[a.role]:a.role)}</strong>
      <p>${esc(a.conclusion)}</p><small>${(a.refs||[]).map(esc).join(' · ')}</small></article>`).join('')}</div>`;
}
function plan(review){
  const p=review.plan||{};
  return `<ol class="vl-plan">${Object.entries({goal:'修复目标',preparation:'变更准备',action:'建议操作',mitigation:'缓解措施',impact:'影响评估',rollback:'回退方案',verification:'验证步骤'})
    .map(([key,title])=>`<li><b>${title}</b><p>${esc(p[key]||'暂无依据，待人工核对')}</p></li>`).join('')}</ol>
    ${p.references?.length?`<h3>参考依据</h3>${p.references.map(t=>`<p>${ref(t)}</p>`).join('')}`:''}`;
}

export function createVulns({state,api,modal,closeModal,toast,route,setConfig}){
  let data,section,link,filters,view,page,size,sort,selected,visible,drawer,recordView,detail,tab,opener,dialogOpener;
  let context,hash,listHash,saved,full;
  let pendingImport,request,supplement,batch,controller,version,epoch=0,seq=0,refreshId=0;
  const submitting=new WeakSet();
  const workspace=()=>JSON.stringify([state.account,state.tenant,state.org_id,state.org,state.session,state.identity?.actor,
    state.identity?.admin,state.identity?.lead,state.identity?.roles,state.permissions,state.config.mode,
    state.config.tdp_url,state.config.instance,state.config.offline]);
  const can=cap=>!state.identity?.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(cap));
  const edit=()=>can('investigate');
  const managePlans=()=>edit()&&can('automate')&&(!state.account||state.identity?.admin||state.identity?.roles?.includes('lead'));
  const intel=()=>edit()&&can('configure')&&!data.demo;
  const online=()=>!data.demo&&!state.config.offline;
  const hasModel=()=>state.config.ai_ready!==false||data.profiles?.length>0;
  const model=()=>edit()&&can('model')&&online()&&hasModel();
  const sync=()=>intel()&&online()&&data.sync_enabled;
  const selectable=()=>edit()||can('export');
  const find=id=>data.items.find(r=>r.id===id);
  function current(n){
    if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
    if(context===workspace())return true;
    destroy();
    toast('工作区已切换，请刷新后重新进入。',true);
    return false;
  }
  const post=(action,body)=>api('/api/vulns/'+action,{...body,scope:data.scope});
  const modalOpen=()=>$('dialog').open&&$('dialog').querySelector('.vl-modal');
  const reset=()=>{filters={};page=1;sort='risk';selected=new Set()};
  const filter=(key,value)=>{filters[key]=value;page=1;selected.clear()};
  const scopeRows=()=>data.items.filter(r=>!link||(link.type==='asset'?r.links?.asset?.key===link.id:events(r).some(e=>e.id===link.id)));
  const queuesForPage=()=>queues[section]||[];
  function matches(r){
    const f=filters;
    return (!f.metric||metrics.find(m=>m[0]===f.metric)?.[3](r))&&
      (!f.queue||queuesForPage().find(q=>q[0]===f.queue)?.[3](r))&&
      (!f.day||dateKey(r.first_seen)===f.day)&&(!f.asset||assetKey(r)===f.asset)&&
      (!f.severity||severity(r)===f.severity)&&(!f.priority||priority(r)===f.priority)&&
      (!f.status||r.status===f.status)&&(!f.owner||'@'+(r.owner||'')===f.owner)&&
      (!f.favorite||r.favorite)&&(!f.q||[r.cve,r.title,r.component,r.version,r.asset_name,r.ip,r.asset_id,r.node,r.source,r.owner]
        .some(t=>t?.toLowerCase().includes(f.q.toLowerCase())));
  }
  function heading(){
    const title=titles[section],demo=data.demo;
    return `<div class="vl-head"><div class="actions"><h1>${title}</h1>
      ${!edit()?badge('只读','outline'):demo?badge('合成演练','orange'):''}
      <div class="vl-links">${Object.entries(titles).filter(([k])=>k!==section).map(([k,v])=>
        `<a href="#vulns${k==='home'?'':'/'+k}">${v} ${icon('arrow')}</a>`).join('')}</div></div>
      <div class="actions">${button('refresh',icon('refresh'),'','button small','aria-label="刷新记录" title="刷新记录"')}
      ${intel()?button('intel',icon('intel')+' 漏洞情报'):''}
      ${edit()?(demo?button('demo',icon('plus')+' 载入演练数据','','button small primary'):
        button('import',icon('plus')+' 导入数据','','button small primary')):''}</div></div>`;
  }
  function empty(){
    return `<section class="panel vl-empty">${icon('shield')}<h2>${data.demo?'尚未载入演练案例':'当前来源还没有漏洞记录'}</h2>
      <p>${!edit()?'有调查权限的成员导入记录后，可在这里查看详情。':data.demo?
        '载入合成报告，练习优先级判断、责任分配和修复复核。演练数据与其他来源隔离。':
        '导入已有的漏洞报告，或包含明确漏洞及影响对象的 CycloneDX 文件。资产台账可用于补全资产信息。'}</p>
      ${edit()?`<div class="actions">${data.demo?button('demo','载入演练数据','','button primary'):
        button('import','导入漏洞报告','','button primary')+button('demo','进入合成演练','','button')}</div>
        <small>仅整理授权记录。不会扫描资产或执行修复。</small>`:''}</section>`;
  }
  function overview(rows){
    if(section!=='home')return `<section class="panel vl-queue"><div class="vl-queue-info">
      ${icon(section==='triage'?'agent':'desk')}<strong>${section==='triage'?'本地研判':'修复跟进'}</strong>
      <small>${section==='triage'?'默认不调用模型':'仅建议，不执行变更'}</small></div>
      ${queuesForPage().map(([key,title,hint,test])=>button('queue',`<span>${title} <b>${rows.filter(test).length}</b></span><small>${hint}</small>`,
        key,'vl-lane',pressed(filters.queue===key))).join('')}</section>`;
    const groups=assets(rows);
    return `<section class="vl-metrics" aria-label="漏洞概览">${metrics.map(([key,title,symbol,test,hint])=>{
      const matches=rows.filter(test);
      const n=key==='assets'?assets(matches).length:
        ['all','kev'].includes(key)?distinct(matches.map(r=>r.cve||r.id)).length:matches.length;
      const unit=key==='assets'?'台':key==='all'||key==='kev'?'个编号':'条记录';
      return button('metric',`<span>${title}</span><strong data-unit="${unit}">${n}</strong>${icon(symbol)}`,key,'panel vl-metric',
        `${pressed(filters.metric===key)} title="${esc(hint)}" aria-label="${title}，${n} ${unit}，${esc(hint)}"`);
    }).join('')}</section>${rows.length?charts(rows,groups):''}`;
  }
  function actions(){
    const n=selected.size;
    return `<small aria-live="polite">${n?'已选 '+n+' / 50':''}</small>${n?button('deselect','取消选择','','vl-text'):''}
      ${edit()?button('batch',icon('agent')+' 批量研判','',`button small ${section==='triage'?'primary':''}`,n?'':'disabled title="请先选择记录，最多 50 条"'):''}
      ${managePlans()&&(n||section==='plans')?`<a class="button small primary" href="#rollouts/new${n?'/'+esc([...selected].join(',')):''}">生成修复方案</a>`:''}
      ${can('export')?button('export',icon('download')+' 导出','','button small',n?'':'disabled title="请先选择记录，最多 50 条"'):''}`;
  }
  function toolbar(rows,count){
    const owners=distinct(rows.map(r=>r.owner)).sort((a,b)=>a.localeCompare(b,'zh-CN'));
    const select=(key,name,content)=>`<select name="${key}" aria-label="${name}">${option('',name,filters[key])}${content}</select>`;
    const f=filters;
    const extra=[metrics.find(m=>m[0]===f.metric)?.[1],queuesForPage().find(q=>q[0]===f.queue)?.[1],
      f.day&&'首次发现 '+f.day,f.asset&&'资产 · '+f.assetName].filter(Boolean).join(' / ');
    return `<div class="vl-line vl-tools"><div class="actions"><div class="vl-switch">
      ${button('view',icon('columns')+' 漏洞列表','list','vl-view',pressed(view==='list'))}
      ${button('view',icon('monitor')+' 资产视图','assets','vl-view',pressed(view==='assets'))}</div>
      <small aria-live="polite">共 ${count} 条</small>
      ${extra?button('reset',clipped(extra)+' ×','','vl-chip','aria-label="清除下钻筛选"'):''}</div>
      ${view==='list'?`<div class="actions" id="vl-actions">${actions()}</div>`:'<small>无稳定标识的记录单列，不按 IP 合并</small>'}</div>
      <form id="vl-filter" autocomplete="off">
        <label class="vl-search">${icon('search')}<input type="search" name="q" value="${esc(f.q)}" maxlength="160" aria-label="搜索漏洞或资产" placeholder="编号、标题、组件、资产或 IP"></label>
        ${select('priority','全部优先级',choices(priorities,f.priority))}
        ${select('severity','全部严重度',choices(severities,f.severity))}
        ${select('status','全部状态',choices(statuses,f.status))}
        ${select('owner','全部责任人',option('@','未分配',f.owner)+owners.map(o=>option('@'+o,o,f.owner)).join(''))}
        ${button('favorites',icon('star')+' 收藏','','button small vl-fav',pressed(f.favorite))}
        ${submitButton('筛选')}${button('reset','重置','','vl-text')}
      </form>`;
  }
  function favorite(r){
    const text=r.favorite?'取消收藏':'收藏';
    return edit()?button('favorite',icon('star'),r.id,'vl-star',`${pressed(r.favorite)} aria-label="${text} ${esc(r.cve||r.title)}" title="${text}"`):
      r.favorite?`<span class="vl-star" aria-label="已收藏" aria-pressed="true">${icon('star')}</span>`:'';
  }
  function record(r){
    const extra=section==='triage'?[r.risk?.reasons?.[0]||'尚无研判依据',`置信度${label(levels,r.risk?.confidence)} · ${gaps(r).length} 项缺口`]:
      section==='plans'?[r.fixed_version?'来源标注 '+r.fixed_version:'修复版本待核对',r.mitigation||'暂无缓解措施']:
      [r.component||'未知组件',r.version||'版本未知'];
    const action=section==='triage'?'研判':section==='plans'?'方案':'详情';
    const title=r.title||r.cve||'未命名记录';
    return `<tr>${selectable()?`<td><input type="checkbox" data-vl-row="${esc(r.id)}" aria-label="选择 ${esc(title)}" ${selected.has(r.id)?'checked':''}></td>`:''}
      <td>${favorite(r)}</td><td>${pr(r)}</td>
      <td>${button('detail',clipped(title),r.id,'vl-title')}<div class="vl-meta">${clipped(r.cve||'无编号')}
        ${kev(r)?'<span class="vl-kev">KEV</span>':''}${events(r).length?button('events',`${icon('activity')}${events(r).length}`,r.id,'vl-text',`title="关联事件" aria-label="关联事件 ${events(r).length} 起"`):''}</div></td>
      <td>${sev(r)}<small>${esc(r.cvss??r.intel?.cvss??'—')}</small></td>
      <td>${clipped(assetName(r))}<small>${clipped(r.ip||r.node||r.asset_id||'身份待核实')}</small></td>
      <td>${clipped(extra[0])}<small>${clipped(extra[1])}</small></td>
      <td>${status(r)}</td><td>${clipped(r.owner||'未分配')}</td>
      <td title="${esc(stamp(r.last_seen))}">${esc(day(r.last_seen))}</td>
      <td>${button('detail',action,r.id,'vl-text')}</td></tr>`;
  }
  function list(){
    return `<table class="vl-table"><thead><tr>
      ${selectable()?'<th class="vl-select"><input id="vl-all" type="checkbox" aria-label="选择本页"></th>':''}
      <th class="vl-select" aria-label="收藏"></th><th class="vl-pr">优先级</th><th>漏洞名称 / 编号</th>
      <th class="vl-level">严重度</th><th class="vl-asset">资产</th><th class="vl-component">${section==='triage'?'研判依据':section==='plans'?'修复与缓解':'组件 / 版本'}</th>
      <th class="vl-status">状态</th><th class="vl-owner">责任人</th><th class="vl-date">最近发现</th><th class="vl-go">操作</th>
      </tr></thead><tbody>${visible.map(record).join('')}</tbody></table>`;
  }
  function grouped(){
    return `<table class="vl-table vl-grouped"><thead><tr><th>资产 / 标识</th><th>IP / 节点</th><th>暴露面</th><th>责任人</th>
      <th>记录数</th><th>未结 P1 / P2</th><th>待核实</th><th>已修复</th><th>操作</th></tr></thead><tbody>
      ${visible.map(({row:r,key,items,urgent})=>`<tr><td>${button('within',clipped(assetName(r)),key,'vl-title')}
        <small>${clipped(r.asset_id||r.links?.asset?.stable||'身份待核实')}</small></td>
        <td>${clipped(distinct(items.map(i=>i.ip)).join('、')||'未知')}<small>${clipped(r.node||'节点未知')}</small></td>
        <td>${clipped(distinct(items.map(i=>label(exposures,i.exposure))).join('、'))}</td>
        <td>${clipped(distinct(items.map(i=>i.owner||'未分配')).join('、'))}</td>
        <td>${items.length}</td><td>${urgent}</td><td>${items.filter(i=>i.status==='pending').length}</td>
        <td>${items.filter(i=>i.status==='resolved').length}</td><td>${button('within','查看漏洞',key,'vl-text')}</td></tr>`).join('')}</tbody></table>`;
  }
  function render(focus){
    const rows=scopeRows(),filtered=sortRows(rows.filter(matches),view==='assets'?'risk':sort),items=view==='assets'?assets(filtered):filtered;
    const pages=Math.max(1,Math.ceil(items.length/size));
    page=Math.max(1,Math.min(pages,page));
    visible=items.slice((page-1)*size,page*size);
    const content=`${link?`<div class="vl-line vl-context">${link.type==='asset'?'关联资产':'关联事件'} · ${esc(link.id)} · ${rows.length} 条记录<a href="#vulns">查看全部</a></div>`:''}
      ${section==='plans'?`<div class="vl-line vl-context"><span>选择同一维护窗口的记录，核对目标版本、回退条件和试点批次。仅模拟，不会修改设备。</span>
        <a href="#rollouts">查看自动化整改 ↗</a></div>`:''}
      ${overview(rows)}<section class="panel vl-results" id="vl-results" tabindex="-1">
      ${toolbar(rows,filtered.length)}
      ${visible.length?`<div class="table-wrap">${view==='assets'?grouped():list()}</div>
        <div class="vl-line vl-pager">${view==='assets'?`<small>${items.length} 个资产分组</small>`:
          `<label class="actions">排序<select id="vl-sort">${choices(sorts,sort)}</select></label>`}
        <div class="actions"><select id="vl-size" aria-label="每页行数">${[10,20,50].map(n=>option(n,n+' 条 / 页',size)).join('')}</select>
        ${button('page','上一页',page-1,'button small',page<=1?'disabled':'')} ${page} / ${pages}
        ${button('page','下一页',page+1,'button small',page>=pages?'disabled':'')}</div></div>`:
        `<div class="vl-empty"><h3>${rows.length?'没有符合条件的记录':'当前来源没有匹配的关联记录'}</h3>
          ${rows.length?button('reset','清除筛选'):'<a href="#vulns">返回漏洞管理中心</a>'}</div>`}</section>`;
    $('vl-board').innerHTML=heading()+(data.items.length||link?content:empty());
    updateSelection();
    if(focus==='results'){
      $('vl-results')?.focus({preventScroll:true});
      if($('vl-results')?.getBoundingClientRect().top<60)$('vl-results').scrollIntoView({block:'start'});
    }else if(focus)($('vl-board').querySelector(focus)||$('vl-results'))?.focus({preventScroll:true});
  }
  function updateSelection(){
    if(!$('vl-all'))return;
    const n=visible.filter(r=>selected.has(r.id)).length;
    $('vl-all').checked=n===visible.length;
    $('vl-all').indeterminate=n>0&&n<visible.length;
    for(const box of $('vl-results').querySelectorAll('[data-vl-row]'))box.checked=selected.has(box.dataset.vlRow);
    $('vl-actions').innerHTML=actions();
  }
  function onChange(e){
    if(!current(epoch))return;
    const el=e.target;
    if(el.matches('#vl-filter select'))applyFilters(el.form,`#vl-filter [name="${el.name}"]`);
    if(el.id==='vl-size'){size=Number(el.value);page=1;render('results')}
    if(el.id==='vl-sort'){sort=el.value;page=1;render('#vl-sort')}
    if(el.id==='vl-all'||el.dataset.vlRow){
      const ids=el.id==='vl-all'?visible.map(r=>r.id):[el.dataset.vlRow];
      const next=new Set(selected);
      ids.forEach(id=>el.checked?next.add(id):next.delete(id));
      if(next.size>50)toast('一次最多选择 50 条记录。',true);
      else selected=next;
      updateSelection();
    }
  }
  function applyFilters(form,focus){
    const values=Object.fromEntries(new FormData(form));
    values.q=values.q.trim();
    Object.assign(filters,values);page=1;selected.clear();render(focus);
  }

  function governanceActions(r){
    const actions=[];
    if(r.recurrence_id)actions.push(`<a href="#recurrences/detail/${esc(r.recurrence_id)}">复发记录 ↗</a>`);
    if(r.exception_id)actions.push(`<a href="#exceptions/detail/${esc(r.exception_id)}">查看例外 ↗</a>`);
    else if(edit()&&['open','reviewing','pending'].includes(r.status))
      actions.push(`<a class="button small" href="#exceptions/new/${esc(r.id)}">${r.repair_id?'申请延期':'申请例外'}</a>`);
    return actions.join('');
  }
  function repairAction(r){
    if(r.repair_id)return `<a class="button primary small" href="#repairs/detail/${esc(r.repair_id)}">查看整改工单</a>`;
    const last=r.last_repair_id?`<a class="button small" href="#repairs/detail/${esc(r.last_repair_id)}">查看上次工单</a>`:'';
    if(r.exception_id||!edit()||!['open','reviewing'].includes(r.status)||
      !r.confirmed||!r.asset_id||!r.version||!r.component||priority(r)==='pending')return last;
    return last+`<a class="button primary small" href="#repairs/new/${esc(r.id)}">发起整改</a>`;
  }
  const historyName=h=>esc(Object.hasOwn(historyLabels,h.action)?historyLabels[h.action]:h.action);
  function followup(r){
    if(r.exception_id)return pane('风险例外',`<p>${status(r)} · <a href="#exceptions/detail/${esc(r.exception_id)}">核对审批与有效期 ↗</a></p>`,'vl-followup');
    if(r.repair_id)return pane('相关工单',`<p>当前工单由 ${esc(r.owner||'未分配')} 跟进。请在工单中查看回执与验证结果，或变更责任人和治理状态。</p>`,'vl-followup');
    if(!edit())return '';
    return pane('跟进记录',`<form id="vl-update" autocomplete="off">
      ${field('status','治理状态',choices(Object.fromEntries(Object.entries(statuses).filter(([k])=>k===r.status||!['accepted','false_positive'].includes(k))),r.status))}
      <label class="field">责任人<input name="owner" value="${esc(r.owner)}" maxlength="120" placeholder="未分配"></label>
      <label class="field">操作说明<input name="note" maxlength="500" placeholder="变更状态时必填"></label>
      ${submitButton('保存')}</form>`,'vl-followup');
  }
  function overviewTab(r){
    const i=r.intel||{},risk=r.risk||{},latest=detail.history?.[0];
    return `${followup(r)}
      ${pane('优先级依据',`<div class="actions">${pr(r)} ${sev(r)} ${badge('置信度 · '+label(levels,risk.confidence),'outline')}
        ${badge(r.confirmed?'来源确认受影响':'来源未确认影响',r.confirmed?'blue':'orange')}</div>
        ${bullets(risk.reasons)||'<p>暂无明确判断依据</p>'}${warning(gaps(r))}`)}
      ${pane('来源与证据',facts([['来源',r.source],['责任人',r.owner||'未分配'],['组件',r.component],['报告版本',r.version],
        ['首次发现',stamp(r.first_seen)],['最近发现',stamp(r.last_seen)]])+`<p class="vl-evidence">${esc(r.evidence||'未提供文本依据')}</p>`)}
      ${pane('公开情报',facts([['CISA KEV',i.kev===true?'已收录 · 已知被利用':i.kev===false?'未收录':'未知'],
        ['EPSS',i.epss==null?'未知':(i.epss*100).toLocaleString('zh-CN',{minimumFractionDigits:2,maximumFractionDigits:5})+'%'],['报告 CVSS',r.cvss],['情报 CVSS',i.cvss],...Object.entries(sources).map(([k,label])=>[label+' 日期',i[k+'_updated']?stamp(i[k+'_updated']):'未知'])])+
        `<small>KEV 反映公开收录情况，不能证明该资产发生过利用。请结合情报更新时间和本地证据复核。</small>
        <div class="actions">${(i.links||[]).map(l=>ref(l.url,l.label)).join('')}</div>`)}
      ${latest?pane('最近操作',`<div class="vl-line"><span>${historyName(latest)} · ${esc(latest.actor)}</span>
        <small>${esc(stamp(latest.at))}</small></div><p>${esc(latest.note)}</p>${button('history','查看操作记录','','vl-text')}`):''}`;
  }
  function modelUnavailable(){
    if(data.demo)return '合成演练不调用真实模型。';
    if(state.config.offline)return '离线模式下已停用模型请求。';
    if(!edit()||!can('model'))return '当前账号没有模型补充权限。';
    return '当前没有可用的模型配置。'+(can('configure')?'<a href="#management/models">管理模型 ↗</a>':'请联系管理员配置模型。');
  }
  function modelForm(fix){
    const message=fix?'模型只选择需要优先核对的修复事项，不能改写目标版本、审批或模拟结果。':'可按角色选择模型。';
    const role=fix?'<input type="hidden" name="role" value="remediation">':field('role','研判角色',choices(roles,section==='plans'?'remediation':'analyst'));
    return pane(fix?'修复方案复核 · 可选模型':'单次模型补充',model()?`<small>${message}先在本地预览脱敏内容，确认后仅调用一次。结果只在当前详情中展示。</small>
      <form id="vl-model" autocomplete="off">${role}
        ${field('profile','模型配置（可选）',(state.config.ai_ready===false?'':option('','默认配置',''))+(data.profiles||[]).filter(p=>p.id!=='default'||!state.config.ai_ready).map(p=>option(p.id,p.name)).join(''))}
        ${submitButton('预览外发内容')}</form>`:`<p>${modelUnavailable()}</p>`);
  }
  function aiTab(){
    return `${pane('本地研判',evaluation(detail.review))}
      ${supplement?pane('模型补充 · 仅供复核',evaluation(supplement)+`<details><summary>补充建议</summary>${plan(supplement)}</details>`):''}
      ${modelForm(false)}
      ${basisNote()}`;
  }
  function basisNote(){
    const r=detail.item;
    return pane('判断依据',bullets(r.risk?.reasons)+warning(gaps(r))+`<p>${esc(r.evidence||'未提供来源证据')}</p>`);
  }
  function assetTab(r){
    const linked=r.links?.asset;
    const related=r.cve?data.items.filter(a=>a.cve===r.cve):[r];
    return `${pane('当前资产',facts([['资产名称',r.asset_name],['资产标识',r.asset_id],['IP',r.ip],['节点',r.node],
      ['重要性',label(levels,r.criticality)],['暴露面',label(exposures,r.exposure)]])+
      (linked?.key?`<a href="#chain//${esc(encodeURIComponent(linked.key))}/1">资产画像与攻击链 ↗</a>`:'<small>资产身份未关联，不按 IP 推断事件。</small>')+warning(r.links?.gaps))}
      ${pane(`同编号记录 · ${related.length} 条`,`<small>逐条列出报告中的影响对象，未确认记录仍需单独核实。</small>
        <div class="vl-related">${sorted(related).map(a=>`<div class="vl-line"><div>${esc(assetName(a))} · ${esc(a.component)} ${esc(a.version)}
          <small>${esc(a.ip||a.asset_id)} · ${a.confirmed?'来源已确认':'待核实影响'}</small></div>${status(a)}
          ${a.id===r.id?badge('当前记录','outline'):full?`<a href="${fullPath(a.id)}">查看详情 ↗</a>`:button('related','查看',a.id)}</div>`).join('')}</div>`)}`;
  }
  function eventsTab(r){
    return pane(`本地关联事件 · ${events(r).length}`,`<small>按同一工作区的资产身份关联。时间或身份关联不能证明漏洞已被利用。</small>${warning(r.links?.gaps)}
      <div class="vl-related">${events(r).map(e=>`<div class="vl-line"><div>${esc(e.title)}<small>
      ${esc(stamp(e.last))} · ${esc(['','低','中','高','紧急'][e.priority]||'未知')} · ${esc(({open:'待研判',working:'调查中',confirmed:'已确认',benign:'误报',closed:'已关闭'})[e.state]||e.state)}</small></div>
      <a href="#incidents/${esc(encodeURIComponent(e.id))}">查看事件 ↗</a></div>`).join('')||'<p>没有可核对的本地事件。缺少关联不代表没有风险。</p>'}</div>`);
  }
  function planTab(r){
    const focus=supplement?.agents?.find(a=>a.role==='remediation');
    return `${pane('修复依据',facts([['当前版本',r.version],['来源修复版本',r.fixed_version]])+
      `<p>${esc(r.mitigation||'来源未提供缓解措施')}</p>${r.advisory?(data.demo?'演练公告 · 虚构示例':ref(r.advisory)):''}`)}
      ${pane('本地建议 · 需人工复核',`<small>以下内容用于制定变更计划，不会执行修复。</small>${warning(detail.review.warnings)}${plan(detail.review)}`)}
      ${focus&&supplement.focusRole==='remediation'?pane('模型复核重点',`<p id="vl-focus">${esc(focus.conclusion)}</p>${bullets(focus.refs)}`):''}
      ${modelForm(true)}`;
  }
  function historyTab(r){
    const order=r.repair_id||r.last_repair_id;
    const related=order?`<p><a href="#repairs/detail/${esc(order)}">${r.repair_id?'查看当前整改工单':'查看上次整改工单'} ↗</a></p>`:'';
    return pane('操作记录',related+`<div class="vl-related">${[...(detail.history||[])].sort((a,b)=>b.at-a.at).map(h=>
      `<article><small>${esc(stamp(h.at))} · ${esc(h.actor)}</small><strong>${historyName(h)}</strong><p>${esc(h.note)}</p></article>`).join('')||'<p>暂无操作记录</p>'}</div>`);
  }
  const fullPath=id=>'#vulns/detail/'+encodeURIComponent(id)+'/full';
  const back=()=>full?`<a class="button small vl-return" href="${esc(listHash)}">← 返回列表</a>`:
    button('close','×','','vl-close','aria-label="关闭漏洞详情" title="关闭漏洞详情 (Esc)"');
  function recordHead(r){
    const title=esc(r.title||r.cve||'漏洞详情'),tag=full?'h1':'h2';
    return `<header class="tl-record-head vl-drawer-top">
      <div class="vl-line"><div class="actions">${pr(r)}${sev(r)}${status(r)}<b>${esc(r.cve||'无编号')}</b>
        ${!edit()?badge('只读','outline'):data.demo?badge('合成演练','orange'):''}</div>
        <div class="actions tl-record-actions">${full?'':`<a class="button small vl-expand" href="${fullPath(r.id)}">展开整页 ↗</a>`}${back()}</div></div>
      <${tag} id="vl-caption" title="${title}">${title}</${tag}>
      <div class="vl-line"><div class="tl-record-meta vl-summary">
        <span>${esc([assetName(r),r.ip].filter(Boolean).join(' · '))}</span>
        <span>${esc([r.component||'未知组件',r.version].filter(Boolean).join(' '))}</span>
        <span>责任人 · ${esc(r.owner||'未分配')}</span></div>
        <div class="actions tl-record-actions">${repairAction(r)}${governanceActions(r)}
          ${managePlans()&&!r.exception_id&&!r.repair_id&&['open','reviewing'].includes(r.status)?`<a class="button small" href="#rollouts/new/${esc(r.id)}">生成修复方案</a>`:''}
          ${can('export')?button('export-one',icon('download')+' 导出'):''}</div></div></header>`;
  }
  function drawTab(){
    const r=detail.item;
    const content={overview:overviewTab,ai:aiTab,assets:assetTab,events:eventsTab,plan:planTab,history:historyTab};
    recordView.innerHTML=`${recordHead(r)}
      <div class="vl-tabs" role="tablist" aria-label="漏洞详情">${Object.entries(tabs).map(([k,v])=>
        button('tab',v,k,'vl-tab',`role="tab" id="vl-tab-${k}" aria-controls="vl-panel" aria-selected="${tab===k}" tabindex="${tab===k?0:-1}"`)).join('')}</div>
      <div id="vl-panel" tabindex="0" role="tabpanel" aria-labelledby="vl-tab-${tab}">${errorSlot}${content[tab](r)}</div>`;
    const active=$('vl-tab-'+tab),strip=active.parentElement;
    active.focus({preventScroll:true});
    strip.scrollLeft+=active.getBoundingClientRect().left-strip.getBoundingClientRect().left-(strip.clientWidth-active.offsetWidth)/2;
  }
  function listPosition(trigger){
    const {action,key}=trigger?.dataset||{};
    const target=action?`[data-action="${action}"][data-key="${CSS.escape(key||'')}"]${trigger.matches('.vl-title')?'.vl-title':':not(.vl-title)'}`:'';
    return {target,y:window.scrollY,left:$('vl-results')?.querySelector('.table-wrap')?.scrollLeft||0};
  }
  function restoreList(position){
    const table=$('vl-results')?.querySelector('.table-wrap');
    if(table)table.scrollLeft=position.left;
    const trigger=position.target&&$('vl-board').querySelector(position.target);
    (trigger||$('vl-results')||$('main')).focus({preventScroll:true});
    window.scrollTo(0,position.y);
  }
  function dismiss(){
    if(full){location.hash=listHash;return}
    seq++;
    if(drawer.open)drawer.close();
    recordView.replaceChildren();
    detail=supplement=request=null;
    if(hash.startsWith('#vulns/detail/')){
      hash=listHash;
      history.replaceState(history.state,'',hash);
    }
    restoreList(opener);
    opener=null;
  }
  async function openDetail(id,next,trigger,draft){
    const n=epoch,seqNo=++seq;
    tab=next;
    detail=request=supplement=null;
    recordView.innerHTML=`<header class="tl-record-head vl-drawer-top vl-line"><h2 id="vl-caption">漏洞详情</h2>${back()}</header>
      <div class="loading" role="status"><span class="spinner"></span>正在读取本地记录…</div>${errorSlot}`;
    if(!full&&!drawer.open){
      opener=listPosition(trigger);
      drawer.showModal();
    }
    recordView.querySelector('button,a').focus({preventScroll:true});
    try{
      if(!find(id))throw Error('当前来源中未找到这条漏洞记录。');
      const result=await post('detail',{id});
      if(!current(n)||seqNo!==seq)return;
      if(result.item?.id!==id)throw Error('返回的漏洞记录不匹配，请重新加载。');
      detail=result;
      const same=draft&&draft.id===id&&draft.rev===result.item.rev&&draft.basis===result.item.basis;
      if(same&&model())supplement=draft.supplement;
      drawTab();
      if(same&&draft.fields&&$('vl-update')){
        for(const [name,value] of draft.fields)$('vl-update').elements[name].value=value;
      }
    }catch(error){
      if(!current(n)||seqNo!==seq)return;
      recordView.querySelector('.loading').innerHTML=button('retry','重新加载',id);
      recordView.querySelector('.vl-error').textContent=error.message;
    }
  }
  function switchTab(key){
    if(!Object.hasOwn(tabs,key))return;
    tab=key;drawTab();
    if(full)window.scrollTo(0,0);
    // Export and model approvals may add history after the original detail response.
    if(tab==='history'&&detail.refreshHistory){
      const n=epoch,panel=$('vl-panel'),opened=detail;
      post('detail',{id:opened.item.id}).then(result=>{
        if(!current(n)||detail!==opened||!panel.isConnected)return;
        if(result.item?.id!==opened.item.id)throw Error('返回的漏洞记录不匹配，请重新加载。');
        detail.history=result.history;
        detail.refreshHistory=false;
        panel.innerHTML=errorSlot+historyTab(opened.item);
      }).catch(error=>{
        if(current(n)&&detail===opened&&panel.isConnected)panel.querySelector('.vl-error').textContent=error.message;
      });
    }
  }
  function onKey(e){
    if(e.defaultPrevented||e.isComposing||$('dialog').open||!current(epoch))return;
    if(full&&e.key==='Escape'&&!e.repeat){
      e.preventDefault();dismiss();return;
    }
    if(!e.target.matches('.vl-tab'))return;
    const keys=Object.keys(tabs),i=keys.indexOf(tab);
    const next={ArrowRight:i+1,ArrowLeft:i-1,Home:0,End:keys.length-1}[e.key];
    if(typeof next!=='number')return;
    e.preventDefault();switchTab(keys[(next+keys.length)%keys.length]);
  }
  function popup(title,html,wide=false,trigger){
    if(!modalOpen())dialogOpener=trigger||document.activeElement;
    modal(title,`<div class="vl-modal${wide?' vl-wide':''}">${errorSlot}${html}</div>`);
    $('dialog').scrollTop=0;
    $('dialog').querySelector('.vl-modal :is(input,select,button,pre)')?.focus({preventScroll:true});
  }
  function clearPopup(){
    pendingImport=request=batch=null;
    if(dialogOpener?.isConnected)dialogOpener.focus({preventScroll:true});
    dialogOpener=null;
  }
  function closePopup(){
    closeModal();clearPopup();
  }
  function modelPreview(result,params,trigger){
    request={...params,approval:{ticket:result.ticket,digest:result.digest,consent:true}};
    popup('核对本次模型请求',`${facts([['角色',label(roles,params.role)],['模型',result.model],['服务地址',result.endpoint]])}
      <h3>本次发送内容</h3><pre tabindex="0">${esc([result.instructions,typeof result.packet==='string'?result.packet:JSON.stringify(result.packet,null,2)].filter(Boolean).join('\n\n'))}</pre>
      <form id="vl-ai" autocomplete="off">${consent('已核对脱敏内容与目的地址，授权本次模型调用。')}
        <div class="actions">${button('cancel','取消')}${submitButton('仅授权本次')}</div></form>`,false,trigger);
  }
  function batchResult(items,trigger){
    batch=items;
    popup('本地批量研判',`<div class="vl-line"><strong>完成 ${items.length} 条研判</strong><small>未调用模型，未变更治理状态</small></div>
      ${items.map(({id,review})=>{
        const r=find(id);
        return r?`<details class="vl-pane"><summary>${pr(r)} ${esc(r.cve||r.title)} · ${esc(assetName(r))}</summary>
          ${evaluation(review)}<div class="actions">${button('result','打开研判',id)}${button('result-plan','查看修复建议',id)}</div></details>`:'';
      }).join('')}`,true,trigger);
  }
  function exportPreview(result,trigger){
    popup('导出脱敏报告',`<small>请核对导出内容，妥善保存报告。</small>
      <pre id="vl-markdown" tabindex="0">${esc(result.markdown)}</pre>
      <div class="actions">${button('cancel','关闭')}${button('save',icon('download')+' 下载 Markdown','','button primary')}</div>`,true,trigger);
  }
  function download(){
    const a=document.createElement('a');
    a.download='TraceLens-vulns.md';
    a.href=URL.createObjectURL(new Blob([$('vl-markdown').textContent],{type:'text/markdown;charset=utf-8'}));
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);closePopup();
  }

  function importForm(){
    const old=pendingImport?.body||{};
    popup('导入数据',`<form id="vl-preview" autocomplete="off">
      ${field('kind','数据类型',choices({report:'漏洞报告 · CSV / JSON',inventory:'资产台账 · CSV / JSON',cyclonedx:'CycloneDX · JSON'},old.kind))}
      <small>台账仅补全资产。CycloneDX 只采信明确列出的漏洞与影响对象，不根据版本推断漏洞。</small>
      <label class="field">来源描述<input name="source" maxlength="160" value="${esc(old.source)}" placeholder="例如 12 月复核报告"></label>
      ${dataFormat}${fileInput}
      <div class="actions">${button('cancel','取消')}${submitButton('预览导入')}</div></form>`);
    if(old.content)$('vl-preview').elements.content.value=old.content;
  }
  async function content(form){
    const file=form.elements.file.files[0],text=form.elements.content.value;
    if(file&&text.trim())throw Error('请选择文件或粘贴内容，不能同时提供两份数据。');
    if(file?.size>1048576)throw Error('文件超过 1 MiB，请拆分后分批导入。');
    const value=file?await file.text():text;
    if(!value.trim())throw Error('请选择非空文件或粘贴内容。');
    if(new Blob([JSON.stringify(value)]).size>1048576)throw Error('请求体超过 1 MiB，请拆分后分批导入。');
    return value;
  }
  function drawPreview(body,result){
    pendingImport={body,digest:result.digest};
    const {total,created,updated,errors=[],columns=[],items=[],mapping={}}=result;
    const map=body.kind!=='cyclonedx'&&columns.length&&Object.keys(data.fields||{}).length;
    popup('核对导入预览',`<div class="vl-line"><strong>共 ${esc(total)} 条 · 新增 ${esc(created)} · 更新 ${esc(updated)}</strong>
      ${button('back','更换内容')}</div>
      <small>${esc(body.source||'未填写来源描述')} · ${body.kind==='inventory'?'台账仅用于补全已有记录':'重复导入保留人工状态'}</small>
      ${warning(errors)}
      ${map?`<details id="vl-mapping" ${errors.length?'open':''}><summary>字段映射 · 展开调整来源列</summary>
        <form id="vl-remap" autocomplete="off"><div class="vl-map">${Object.entries(data.fields).map(([k,name],i)=>
          field('col'+i,esc(name),option('','未映射',mapping[k])+columns.map(c=>option(c,c,mapping[k])).join(''))).join('')}</div>
          ${submitButton('重新映射并预览')}</form></details>`:''}
      ${items.length?`<div class="table-wrap"><table><caption>预览样例 · ${items.length} 条</caption>
        <thead><tr><th>漏洞编号 / 标题</th><th>资产 / IP</th><th>组件 / 版本</th><th>严重度</th><th>责任人</th></tr></thead><tbody>
        ${items.map(r=>`<tr><td>${esc(r.cve)}<small>${esc(r.title)}</small></td><td>${esc(assetName(r))}<small>${esc(r.ip)}</small></td>
          <td>${esc(r.component)}<small>${esc(r.version)}</small></td><td>${sev(r)}</td><td>${esc(r.owner)}</td></tr>`).join('')}</tbody></table></div>`:''}
      <p id="vl-map-status" role="status">${errors.length?'请先修正错误并重新预览。':''}</p>
      <form id="vl-import" autocomplete="off"><div class="actions">${button('cancel','取消')}
        <button class="button small primary" type="submit" ${errors.length||!result.digest||!total?'disabled':''}>确认导入</button></div></form>`,true);
    $('vl-remap')?.addEventListener('change',()=>{
      pendingImport.digest=null;
      $('vl-import').querySelector('button[type=submit]').disabled=true;
      $('vl-map-status').textContent='映射已更改，请重新预览后再确认导入。';
    });
  }
  function intelForm(){
    const cves=distinct(data.items.map(r=>r.cve)).filter(t=>/^CVE-\d{4}-\d{4,}$/.test(t)).sort();
    popup('漏洞情报',`<details class="vl-pane" open><summary>导入离线情报</summary>
      <form id="vl-intel" autocomplete="off">${field('kind','情报来源',choices(sources))}${dataFormat}${fileInput}
        ${consent('确认将所选情报导入当前来源的本地缓存。')}${submitButton('确认导入情报')}</form></details>
      <details class="vl-pane"><summary>按次同步公开情报</summary>
        ${!sync()?`<p>${state.config.offline?'离线模式下无法同步。':'部署未启用同步。可联系管理员核对 TRACELENS_VULN_SYNC 配置。'}</p>`:
          !cves.length?'<p>没有可同步的已导入 CVE 编号。</p>':
          `<form id="vl-sync" autocomplete="off">${field('kind','官方情报源',choices(sources))}
          <small>每次仅可选择 1 至 10 个已导入编号。请先核对本次查询范围。KEV 在本地匹配，NVD 和 EPSS 仅发送所选 CVE 编号。</small>
          <div class="vl-cves">${cves.map(c=>`<label class="check"><input type="checkbox" name="cve" value="${esc(c)}">${esc(c)}</label>`).join('')}</div>
          <p id="vl-outbound" role="status"></p>${consent('授权本次访问所选官方情报源，查询以上编号。')}${submitButton('确认本次同步')}</form>`}</details>`);
    const offline=$('vl-intel');
    offline.addEventListener('input',e=>{
      if(e.target!==offline.elements.consent)offline.elements.consent.checked=false;
    });
    const form=$('vl-sync');
    if(!form)return;
    function update(){
      const ids=new FormData(form).getAll('cve');
      form.elements.consent.checked=false;
      for(const box of form.querySelectorAll('[name=cve]'))box.disabled=ids.length>=10&&!box.checked;
      $('vl-outbound').textContent=`${sources[form.elements.kind.value]} · ${ids.length} / 10　${ids.join('、')}`;
      form.querySelector('[type=submit]').disabled=!ids.length;
    }
    form.addEventListener('change',e=>{if(e.target.name!=='consent')update()});
    update();
  }
  function demoForm(){
    const text=data.demo?'载入 6 条合成记录和模拟情报，编号与分值均为虚构。已有演练事件将按资产身份关联。不会连接真实平台或模型。':'切换到独立演练来源并暂停真实来源的自动复查，原记录保留。进入后可载入合成报告。';
    popup(data.demo?'载入合成演练':'进入合成演练',`<form id="vl-demo"><p>${text}</p>
      <div class="actions">${button('cancel','取消')}${submitButton(data.demo?'确认载入':'确认切换')}</div></form>`);
  }

  function drill(action,key){
    const prior=filters[action];
    if(action==='within'){
      filter('asset',key);
    }else{
      reset();
      if(action==='metric'&&key!=='all')filters.metric=key;
      if(action==='queue'&&prior!==key)filters.queue=key;
      if(action==='severity'||action==='day'||action==='asset')filters[action]=key;
    }
    if(filters.asset)filters.assetName=assetName(data.items.find(r=>assetKey(r)===key));
    view=action==='metric'&&key==='assets'?'assets':'list';
    render('results');
  }
  function click(el){
    return run(el,async valid=>{
      const {action,key}=el.dataset,name=action.slice(3);
      if(name==='refresh')return route();
      if(name==='reset'){reset();return render('#vl-filter input')}
      if(name==='page'){page=Number(key);return render('results')}
      if(name==='view'){view=key;page=1;selected.clear();return render(`.vl-view[data-key="${key}"]`)}
      if(name==='favorites'){filter('favorite',!filters.favorite);return render('.vl-fav')}
      if(['metric','queue','severity','day','asset','within'].includes(name))return drill(name,key);
      if(name==='deselect'){selected.clear();return updateSelection()}
      if(name==='close')return dismiss();
      if(name==='cancel')return closePopup();
      if(name==='tab'&&detail)return switchTab(key);
      if(name==='history'&&detail)return switchTab('history');
      if(name==='retry')return openDetail(key,tab);
      if(name==='detail'||name==='events'||name==='related')
        return void openDetail(key,name==='events'?'events':section==='triage'?'ai':section==='plans'?'plan':'overview',el);
      if((name==='result'||name==='result-plan')&&batch?.some(r=>r.id===key)){
        const trigger=dialogOpener;
        closePopup();return openDetail(key,name==='result'?'ai':'plan',trigger);
      }
      if(name==='save'&&can('export'))return download();
      if((name==='batch'&&edit())||(['export','export-one'].includes(name)&&can('export'))){
        const rows=name==='export-one'?[detail.item]:[...selected].map(find);
        if(!rows.length||rows.length>50)throw Error('请先选择 1 至 50 条记录。');
        const result=await post(name==='batch'?'batch':'export',{ids:rows.map(r=>r.id),revs:Object.fromEntries(rows.map(r=>[r.id,r.rev]))});
        if(valid()){
          if(name==='export-one')detail.refreshHistory=true;
          return name==='batch'?batchResult(result.items,el):exportPreview(result,el);
        }
        return;
      }
      if(!edit())return;
      if(name==='favorite'){
        const r=find(key);
        await post('update',{id:key,rev:r.rev,favorite:!r.favorite});
        if(valid())await reload(r.favorite?'已取消收藏':'已收藏',`[data-action=vl-favorite][data-key="${CSS.escape(key)}"]`);
      }
      if(name==='demo')demoForm();
      if((name==='import'||name==='back')&&!data.demo)importForm();
      if(name==='intel'&&intel())intelForm();
    });
  }
  async function submit(form,values){
    if(submitting.has(form))return;
    submitting.add(form);
    try{await run(form,valid=>send(form,values,valid))}
    finally{submitting.delete(form)}
  }
  async function send(form,values,valid){
    const action=form.id.slice(3),versionEpoch=epoch;
    if(action==='filter')return applyFilters(form,'#vl-filter input');
    if(!edit())return;
    if(action==='update'){
      const r=detail.item,body={id:r.id,rev:r.rev};
      if(values.status!==r.status)body.status=values.status;
      if(values.owner.trim()!==r.owner)body.owner=values.owner.trim();
      if(values.note.trim())body.note=values.note.trim();
      if(body.status&&!body.note)throw Error('变更状态时，请填写操作说明。');
      if(Object.keys(body).length===2)throw Error('请修改状态、责任人或填写操作说明。');
      await post('update',body);
      if(valid())await reload('已保存跟进记录',null,r.id);
    }
    if(action==='model'&&model()){
      const {id,rev,basis}=detail.item;
      const body={id,rev,basis,role:values.role};
      if(values.profile)body.profile=values.profile;
      const result=await post('preview_model',body);
      if(valid())modelPreview(result,body,form.querySelector('[type=submit]'));
    }
    if(action==='ai'&&model()&&values.consent&&request){
      const body=request;
      request=null;
      try{
        const result=await post('ai',body);
        if(!valid())return;
        closePopup();supplement={...result,focusRole:body.role};detail.refreshHistory=true;drawTab();
        if(tab==='plan')return $('vl-focus')?.scrollIntoView({block:'nearest'});
        recordView.querySelector('.vl-agents')?.parentElement.nextElementSibling?.scrollIntoView({block:'nearest'});
      }catch(error){
        if(valid()){closePopup();toast(error.message,true)}
      }
    }
    if((action==='preview'||action==='remap')&&!data.demo){
      let body;
      if(action==='preview'){
        body={kind:values.kind,source:values.source.trim(),content:await content(form),mapping:{}};
        if(!valid())return;
      }else{
        const mapping=Object.fromEntries(Object.keys(data.fields).map((k,i)=>[k,values['col'+i]]).filter(([,v])=>v));
        body={...pendingImport.body,mapping};
      }
      const result=await post('preview',body);
      if(valid())drawPreview(body,result);
    }
    if(action==='import'&&!data.demo&&pendingImport?.digest){
      const result=await post('import',{...pendingImport.body,digest:pendingImport.digest,confirm:true});
      if(valid()){
        closePopup();reset();
        await reload(`导入完成，新增 ${result.created} 条，更新 ${result.updated} 条，未变更 ${result.unchanged} 条。`);
      }
    }
    if(action==='intel'&&intel()&&values.consent){
      const text=await content(form);
      if(!valid())return;
      await post('intel',{kind:values.kind,content:text,confirm:true});
      if(valid()){closePopup();await reload('已导入离线情报')}
    }
    if(action==='sync'&&sync()&&values.consent){
      const cves=new FormData(form).getAll('cve');
      if(!cves.length||cves.length>10)throw Error('请选择 1 至 10 个编号。');
      await post('sync',{kind:values.kind,cves,confirm:true});
      if(valid()){closePopup();await reload('已完成本次情报同步')}
    }
    if(action==='demo'){
      if(data.demo){
        await post('demo',{confirm:true});
        if(valid()){closePopup();reset();await reload('已载入合成演练数据')}
      }else{
        const config=await api('/api/mode',{mode:'demo'});
        if(!current(versionEpoch))return;
        if(valid())closePopup();
        setConfig(config);
        await route();
      }
    }
  }
  function normalize(result){
    return {...result,items:[...new Map(result.items.map(r=>[r.id,r])).values()]};
  }
  function reconcile(){
    const rows=scopeRows();
    if(filters.owner&&filters.owner!=='@'&&!rows.some(r=>'@'+r.owner===filters.owner))filters.owner='';
    const ids=new Set(rows.filter(matches).map(r=>r.id));
    selected=new Set(selectable()?[...selected].filter(id=>ids.has(id)):[]);
  }
  async function reload(message,focus,id){
    const n=epoch,refresh=++refreshId,opened=detail;
    const result=await api('/api/vulns');
    if(!current(n)||refresh!==refreshId)return;
    if(result.scope!==data.scope||result.demo!==data.demo)return route();
    data=normalize(result);
    if(!full){reconcile();render(focus)}
    if(opened!==detail)return;
    if(id)await openDetail(id,tab);
    if(current(n)&&refresh===refreshId&&(!id||detail?.item.id===id))toast(message);
  }
  async function run(el,task){
    const n=epoch,opened=seq;
    if(!data||!current(n)||!el.isConnected)return;
    const dialog=el.closest('dialog');
    const valid=()=>current(n)&&seq===opened&&el.isConnected&&(!dialog||dialog.open);
    const error=(dialog||recordView)?.querySelector('.vl-error');
    if(error)error.textContent='';
    try{await task(valid)}
    catch(e){
      if(!valid())return;
      if(error){
        error.textContent=e.message;
        error.scrollIntoView({block:'nearest'});
      }else toast(e.message,true);
    }
  }
  function remember(){
    // Keep the list in memory only. Neither route carries filters or authorization tickets.
    if(!full||!saved){
      saved={context,scope:data.scope,demo:data.demo,listHash,section,filters,view,page,size,sort,selected,
        position:opener||listPosition()};
    }
    if(!detail)return;
    const {id,rev,basis}=detail.item;
    saved.id=id;saved.tab=tab;
    if(!full&&location.hash===fullPath(id)){
      const form=$('vl-update');
      saved.draft={id,rev,basis,supplement,fields:form&&!submitting.has(form)?new FormData(form):null};
    }
  }
  function destroy(){
    epoch++;controller?.abort();
    if(data)remember();
    if(saved&&saved.context!==workspace())saved=null;
    if(saved?.draft&&location.hash!==fullPath(saved.id))delete saved.draft;
    if(modalOpen())closeModal();
    if(drawer?.open)drawer.close();
    $('vl-board')?.remove();drawer?.remove();
    data=detail=link=selected=filters=pendingImport=request=supplement=batch=opener=dialogOpener=drawer=recordView=visible=null;
  }
  async function show(part,id,mode=location.hash.split('/')[3]){
    destroy();
    const n=epoch;
    version=state.routeVersion;
    context=workspace();hash=location.hash;
    full=part==='detail'&&mode==='full';
    listHash=part==='detail'?'#vulns':hash;
    section=['triage','plans'].includes(part)?part:'home';
    if(part==='asset'||part==='event')link={type:part,id:decodeURIComponent(id||'')};
    view='list';size=10;reset();
    const draft=saved?.draft;
    if(draft)delete saved.draft;
    const result=await api('/api/vulns');
    if(!current(n))return;
    data=normalize(result);
    const changed=saved&&(saved.scope!==data.scope||saved.demo!==data.demo||saved.context!==context);
    if(changed||(!full&&saved?.listHash!==listHash))saved=null;
    controller=new AbortController();
    const options={signal:controller.signal};
    $('dialog').addEventListener('close',()=>{if(!$('dialog').open)clearPopup()},options);
    if(full){
      if(saved){listHash=saved.listHash;section=saved.section}
      $('main').innerHTML='<div class="vl-board" id="vl-board"><article id="vl-page" class="vl-record" aria-labelledby="vl-caption"></article></div>';
      recordView=$('vl-page');
      document.addEventListener('keydown',onKey,options);
      await openDetail(id,saved?.id===id?saved.tab:'overview',null,saved&&draft);
      return;
    }
    if(saved){
      ({filters,view,page,size,sort,selected}=saved);
      reconcile();
    }
    $('main').innerHTML=`<div class="vl-board" id="vl-board"></div><dialog id="vl-drawer" aria-labelledby="vl-caption">
      <div class="tl-peek vl-record"></div></dialog>`;
    drawer=$('vl-drawer');
    recordView=drawer.querySelector('.vl-record');
    drawer.addEventListener('cancel',e=>{e.preventDefault();if(current(n))dismiss()},options);
    drawer.addEventListener('keydown',onKey,options);
    $('vl-board').addEventListener('change',onChange,options);
    render();
    if(part==='detail')return openDetail(id,'overview');
    const position=saved?.position;
    // The shell restores window scroll in the first frame after routing.
    if(position||changed)requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(!current(n)||drawer.open||$('dialog').open)return;
      if(position)restoreList(position);
      else window.scrollTo(0,0);
    }));
  }
  return {show,click,submit,destroy};
}
