import {badge,esc,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const proofLabels={verified:'复测通过',failed:'仍受影响',inconclusive:'证据不足',invalid:'依据失效',missing:'待复测',waiting:'待回执'};
const followLabels={immature:'未满 7 日',unseen:'无后续观测',unresolved:'未核实',negative:'不受影响或已排除',relapsed:'确认复发'};
const obsLabels={confirmed:'确认复发',dismissed:'已排除',clear:'明确不受影响',suspected:'疑似复发',inconclusive:'证据不足',stale:'依据已失效'};
const phases={closed:'复核关闭',open:'期末未结',cancelled:'已撤销'};
const sharedLabels={working:'待回执',submitted:'已回执',cancelled:'已撤销'};
const causes=['rollback','redeploy','partial','drift','bypass','other','unknown'];
const unresolved=['suspected','inconclusive','stale'];
const filters={...proofLabels,...phases,unverified:'未核实'};
const actions={orders:'整改工单',observations:'复发追踪',follow:'7 日跟踪',shared:'团队共享'};
const pageSize=12;
const validId=k=>typeof k==='string'&&/^[a-f0-9]{32}$/.test(k);
const digest=k=>typeof k==='string'&&/^[a-f0-9]{64}$/.test(k);
const count=n=>Number.isSafeInteger(n)&&n>=0;
const utc=n=>new Date(n*1000).toISOString().slice(0,19).replace('T',' ');
const date=n=>utc(n).slice(5,10).replace('-','/');
const pct=n=>n==null?'—':n+'%';
const ratio=(n,d)=>d?n+' / '+d:'无分母';
const option=(k,label,selected)=>`<option value="${esc(k)}" ${selected?'selected':''}>${esc(label)}</option>`;
const btn=(name,content,key='',cls='button small')=>`<button type="button" class="${cls}" data-action="ocv-${name}" data-key="${esc(key)}">${content}</button>`;
const workspace=s=>JSON.stringify([s.tenant,s.org_id,s.session,s.account,s.identity.actor,s.identity.scope,s.identity.team,
  s.identity.admin,s.identity.lead,s.identity.roles,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const validStats=s=>s&&['open','high','sample','closed','new','met','checks','covered','cancelled','waiting','missing','insufficient',
  'invalid','verified','failed','relapsed','mature','decisive','unresolved','unseen','immature','observed','unverified',
  ...Object.keys(obsLabels)].every(k=>count(s[k]))&&causes.every(k=>count(s.causes?.[k]))&&
  ['coverage','on_time','relapse_rate','follow_rate'].every(k=>s[k]===null||(Number.isFinite(s[k])&&s[k]>=0&&s[k]<=100))&&
  s.covered===s.verified+s.failed&&s.sample===s.open+s.closed&&s.covered<=s.sample&&s.relapsed<=s.decisive&&
  s.mature===s.decisive+s.unresolved+s.unseen&&s.confirmed===causes.reduce((n,k)=>n+s.causes[k],0);

function validate(state,d,days){
  if(!d?.scope||typeof d.scope!=='string'||d.team!==!!state.account||d.tenant!==(state.tenant||'')||
      d.org_id!==(state.org_id||'')||d.demo!==(state.config.mode==='demo')||
      (d.demo&&state.identity.scope?.startsWith('demo:')&&state.identity.scope!==d.scope))
    throw Error('账号、租户或来源已变化，请刷新后重试。');
  checkWorkspace(state,d.scope,d.actor);
  const error='报告不完整，请刷新后核对原始台账。';
  if(!digest(d.workspace)||!digest(d.revision)||d.days!==days||!count(d.now)||!d.now||d.now>=1e10||
      !Array.isArray(d.periods)||d.periods.length!==6||!d.orders||!d.observations||!count(d.historical)||
      !causes.every(k=>typeof d.causes?.[k]==='string')||!Array.isArray(d.notes)||!d.notes.every(n=>typeof n==='string'))
    throw Error(error);
  for(const [key,o] of Object.entries(d.orders)){
    if(!validId(key)||!validId(o.vid)||typeof o.asset!=='string'||!o.asset||typeof o.cve!=='string'||
       !count(o.created)||!count(o.closed)||!/^P[1-4]$/.test(o.priority))throw Error(error);
  }
  for(const [key,o] of Object.entries(d.observations)){
    if(!validId(key)||o.id!==key||!validId(o.order)||!d.orders[o.order]||!Object.hasOwn(obsLabels,o.state)||
       !causes.includes(o.cause)||!count(o.at)||!count(o.decision)||!count(o.observed)||!count(o.rev)||(o.age!==null&&!count(o.age))||
       !Array.isArray(o.history)||o.rev!==o.history.length||!o.history.every(h=>count(h.at)&&causes.includes(h.cause)))throw Error(error);
  }
  for(const [i,p] of d.periods.entries()){
    if(p.end!==d.now-(5-i)*days*86400||p.start!==p.end-days*86400||!validStats(p.stats)||
       !Array.isArray(p.rows)||!Array.isArray(p.shared)||!Array.isArray(p.assets)||
       !p.assets.every(g=>typeof g.asset==='string'&&validStats(g.stats))||
       !p.shared.every(j=>d.team&&validId(j.id)&&Object.hasOwn(sharedLabels,j.state))||
       !p.rows.every(r=>validId(r.order)&&d.orders[r.order]&&count(r.checks)&&
          (r.proof===null||Object.hasOwn(proofLabels,r.proof))&&(r.phase===null||Object.hasOwn(phases,r.phase))&&
          (r.follow===null||Object.hasOwn(followLabels,r.follow))&&Array.isArray(r.observations)&&
          r.observations.every(k=>validId(k)&&d.observations[k]?.order===r.order)))throw Error(error);
  }
}

function diff(value,prior,unit=''){
  if(value==null||prior==null)return '<small>暂无可比样本</small>';
  const change=+(value-prior).toFixed(1);
  return `<small>上期 ${prior}${unit} · ${change?(change>0?'+':'')+change+(unit?' 个百分点':''):'持平'}</small>`;
}

function summary(s,prev){
  const current=s?.sample?s:null,prior=prev?.sample?prev:null;
  const metric=(text,title,value,prior,caption,name,unit='')=>btn('records',
    `<span>${icon(text)} ${title}</span><strong>${value==null?'—':value+unit}</strong>${diff(value,prior,unit)}<span>${caption}</span>`,name,'ocv-metric');
  return `<section class="panel ocv-summary" aria-label="与上期比较">
    ${metric('alert','期末未结',current?.open,prior?.open,current?`高优先级 ${s.high} 张 · 新建 ${s.new} 张`:'暂无在办样本','open')}
    ${metric('check','复核关闭',current?.closed,prior?.closed,current?`按时 ${ratio(s.met,s.closed)} · ${pct(s.on_time)}`:'暂无在办样本','closed')}
    ${metric('shield','证据覆盖',s?.coverage,prev?.coverage,current?`明确结论 / 在办　${ratio(s.covered,s.sample)}`:'暂无在办样本','orders','%')}
    ${metric('activity','确认复发',s?.observed?s.confirmed:null,prev?.observed?prev.confirmed:null,
      s?.observed?`未核实 ${s.unverified} 条 · 未归因 ${s.causes.unknown} 条`:'暂无后续观测','observations')}
  </section>`;
}

function trend(periods,values,index){
  const max=Math.max(1,...values.flatMap(s=>s?[s.open,s.closed]:[]));
  const bar=(n,x,cls)=>`<rect class="${cls}" x="${x}" width="13" rx="2" y="${100-95*n/max}" height="${95*n/max}"/>`;
  return `<section class="panel ocv-trend">
    <div class="panel-header"><h2>${icon('ops')} 整改趋势</h2>
      <div class="ocv-key"><span>期末未结</span><span>复核关闭</span></div></div>
    <div class="ocv-plot">${periods.map((p,i)=>{
      const s=values[i],valid=s&&(s.sample||s.cancelled);
      return `<button type="button" data-action="ocv-period" data-key="${i}" aria-pressed="${index===i}"
        title="${utc(p.start)} 至 ${utc(p.end)} UTC" aria-label="第 ${i+1} 期，${valid?'未结 '+s.open+'，关闭 '+s.closed:'无在办样本'}">
        <span>${valid?`<b>${s.open}</b> / <b>${s.closed}</b>`:'—'}</span>
        <svg viewBox="0 0 52 100" preserveAspectRatio="none">${valid?bar(s.open,11,'ocv-blue')+bar(s.closed,28,'ocv-green'):''}</svg>
        <small>${date(p.end)}</small></button>`;
    }).join('')}</div>
    <p class="ocv-note">横轴为各期结束日期。选择一期查看上期对比和原始记录。</p>
  </section>`;
}

function follow(s,prev){
  return `<section class="panel ocv-follow">
    <div class="panel-header"><h2>${icon('clock')} 关闭后 7 日跟踪</h2>${btn('records','查看工单','follow','button ghost small')}</div>
    <div class="ocv-body"><div class="ocv-kicker">满期工单有结论覆盖 <b>${s?.mature?ratio(s.decisive,s.mature)+' · '+pct(s.follow_rate):'无分母'}</b></div>
    ${s?.mature?`<progress value="${s.decisive}" max="${s.mature}" aria-label="有结论覆盖"></progress>`:'<p class="ocv-blank">暂无满期工单</p>'}
    <div class="ocv-kicker">确认复发 / 有结论 <b>${s?ratio(s.relapsed,s.decisive):'无分母'}</b></div>
    <div class="ocv-kicker"><strong>${pct(s?.relapse_rate)}</strong>${diff(s?.relapse_rate,prev?.relapse_rate,'%')}</div>
    <div class="ocv-counts">${['unseen','unresolved','immature'].map(k=>`<span>${followLabels[k]} <b>${s?.[k]??'—'}</b></span>`).join('')}</div>
    <small>按满期时间归组。无记录或未核实均不计入复发占比分母。</small></div></section>`;
}

function evidence(s){
  const cells=[['verified','复测通过'],['failed','仍受影响'],['waiting','待回执'],['missing','待复测'],['insufficient','证据不足'],['invalid','依据失效']];
  return `<section class="panel"><div class="panel-header"><h2>${icon('shield')} 复测与证据缺口</h2>
    <small>在办样本 ${s?.sample??'—'} 张 · 期内登记复测 ${s?.checks??'—'} 次</small></div>
    <div class="ocv-evidence">${cells.map(([k,title])=>btn('proof',`${title}<strong>${s?.[k]??'—'}</strong>`,
      k==='insufficient'?'inconclusive':k,'ocv-chip')).join('')}</div>
    <p class="ocv-note">按期末或关闭时本轮结论统计。仍受影响计入覆盖，只有人工复核才能关闭。撤销 ${s?.cancelled??'—'} 张已剔除。</p></section>`;
}

function reasons(board,values,index){
  const s=values[index],prev=values[index-1];
  return `<section class="panel"><div class="panel-header"><h2>${icon('tag')} 复发成因</h2>
    <small>确认复发 ${s?.confirmed??'—'} 条 · 按首次登记期回看</small></div>
    <div class="ocv-reasons"><div class="ocv-reason"><small>人工归因</small><small>六期趋势</small><small>上期</small><small>所选期</small></div>
    ${causes.filter(k=>k==='unknown'||values.some(v=>v?.causes[k])).map(k=>btn('cause',
      `<span>${esc(board.causes[k])}</span><span class="ocv-series">${values.map((v,i)=>`<span class="${i===index?'ocv-selected':''}">${v?.confirmed?v.causes[k]:'—'}</span>`).join('')}</span>
       <span>${prev?.confirmed?prev.causes[k]:'—'}</span><b>${s?.confirmed?s.causes[k]:'—'}</b>`,k,'ocv-reason')).join('')}</div>
    <div class="ocv-note">观测 ${s?.observed??'—'} 条 · 已排除 ${s?.dismissed??'—'} · 明确不受影响 ${s?.clear??'—'}
      <div class="actions">${btn('records','未核实 '+(s?.unverified??'—')+' 条','unverified')}
      ${btn('records','追踪全部观测 '+icon('arrow'),'observations','button small ghost')}</div></div>
    </section>`;
}

function assetTable(periods,index,asset){
  const groups=i=>new Map(periods[i]?.assets.map(g=>[g.asset,g.stats]));
  const after=groups(index),before=groups(index-1);
  const names=[...new Set([...after.keys(),...before.keys()])].sort((a,b)=>
    (after.get(b)?.open||0)-(after.get(a)?.open||0)||a.localeCompare(b));
  return `<section class="panel"><div class="panel-header"><h2>${icon('monitor')} 分资产比较</h2>
    <small>上期 → 所选期 · 选择资产查看六期走势</small></div>
    <div class="table-wrap ocv-assets">${names.length?`<table><thead><tr><th>资产标识</th><th>未结</th><th>关闭</th><th>证据覆盖</th><th>复发</th></tr></thead><tbody>
    ${names.map(name=>{
      const pair=fn=>[before,after].map(m=>m.has(name)?fn(m.get(name)):'—').join(' → ');
      return `<tr><td>${btn('asset',esc(name),name,'ocv-link')}${asset===name?badge('当前','green'):''}</td>
        <td>${pair(s=>s.sample?s.open:'—')}</td><td>${pair(s=>s.sample?s.closed:'—')}</td>
        <td>${pair(s=>s.sample?s.covered+'/'+s.sample:'—')}</td><td>${pair(s=>s.observed?s.confirmed:'—')}</td></tr>`;
    }).join('')}</tbody></table>`:'<p class="ocv-blank">两期均无资产记录</p>'}</div>
  </section>`;
}

function attribution(board,o){
  const history=o.history.length?`<details><summary>归因历史 · ${o.rev}</summary>
    ${[...o.history].reverse().map(h=>`<p>${utc(h.at)} UTC　${esc(board.causes[h.cause])} · ${esc(h.reference)}</p>`).join('')}</details>`:'';
  return `<form id="ocv-attribute"><p>已确认复发 · ${esc(board.orders[o.order].asset)} · ${esc(board.orders[o.order].cve)}</p>
    <small>请根据已核实的复盘材料归因。依据编号仅保存在个人台账中，下载报告只汇总分类。</small>
    ${history}
    <label class="field">成因<select name="cause" required><option value="">请选择已核实的成因</option>
      ${causes.filter(k=>k!=='unknown'||o.cause!=='unknown').map(k=>option(k,k==='unknown'?'撤回归因，恢复为未归因':board.causes[k],k===o.cause)).join('')}</select></label>
    <label class="field">脱敏依据编号<input required maxlength="80" name="reference" autocomplete="off" placeholder="仅限文字、数字、下划线、点和短横线"></label>
    <label class="check"><input type="checkbox" name="confirm" required>已核对原始材料和复发记录，确认保存此次归因</label>
    <p class="danger" role="alert"></p><div class="actions"><button type="button" class="button" data-action="ocv-close">取消</button>
      <button type="submit" class="button primary">保存归因</button></div></form>`;
}

function record(board,tab,r,write,observations){
  if(tab==='shared')return `<article><a href="#desk/task/${r.id}">共享整改任务 · ${r.id.slice(0,8)} ↗</a>
    <span>${sharedLabels[r.state]}</span></article>`;
  const item=board.orders[r.order];
  const label=`<span><strong>${esc(item.asset)}</strong><small>${esc(item.cve)} · ${item.priority}</small></span>`;
  const order=`<a href="#repairs/detail/${r.order}">工单 ${r.order.slice(0,8)} ↗</a>`;
  const link=o=>`<a href="#recurrences/detail/${o.id}">${obsLabels[o.state]} ↗</a>`;
  if(tab==='observations'){
    const confirmed=r.state==='confirmed';
    const cause=confirmed?esc(board.causes[r.cause]):unresolved.includes(r.state)?'未核实':'不涉及归因';
    const detail=r.history.length?`<details><summary>归因历史 · ${r.rev}</summary>
      ${[...r.history].reverse().map(h=>`<small>${utc(h.at)} · ${esc(board.causes[h.cause])} · ${esc(h.reference)}</small>`).join('')}</details>`:'';
    return `<article>${label}<span>${link(r)}<small>登记 ${utc(r.at)}</small><small>观测 ${r.observed?utc(r.observed):'时间缺失'}</small></span>
      <span>${cause}${detail}<small>${r.age==null?'间隔待核实':'关闭后 '+(r.age/86400).toFixed(1)+' 天观测'}</small></span>
      <span>${order}${confirmed&&write&&r.rev<50?btn('edit',r.rev?'修订归因':'登记成因',r.id):''}</span></article>`;
  }
  if(tab==='follow'){
    const results=(observations.get(r.order)||[]).filter(o=>o.at<=item.closed+7*86400);
    return `<article>${label}<span>${followLabels[r.follow]}<small>关闭 ${utc(item.closed)}</small></span>
      <span>${results.map(link).join('')||'暂无观测'}</span>${order}</article>`;
  }
  return `<article>${label}<span>${phases[r.phase]}<small>发起 ${utc(item.created)}</small></span>
    <span>${r.proof?proofLabels[r.proof]:'不计入覆盖'}<small>期内复测 ${r.checks} 次</small></span>
    <span>${order}<a href="#vulns/detail/${item.vid}">原漏洞 ↗</a></span></article>`;
}

function download(markdown,d){
  const url=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  const a=document.createElement('a');
  a.href=url;
  a.download='TraceLens-'+(d.demo?'演练-':'')+'治理成效-'+d.days+'天-'+utc(d.now).slice(0,10)+'.md';
  document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}

export function createOutcomes({state,api,modal,closeModal,toast,route}){
  let board,root,retry,version,context,epoch=0,editing,editForm,index,asset,tab,filter,page;
  const active=()=>editForm?.isConnected&&editForm.closest('dialog')?.open;
  const can=cap=>!state.account||(!state.identity.roles.includes('auditor')&&state.permissions.includes(cap));
  const write=()=>board.can_attribute===true&&can('investigate');
  const exportable=()=>board.can_export===true&&can('export');
  function destroy(){
    epoch++;
    if(active())closeModal();
    editForm=editing=board=null;
    root?.remove();root=null;retry?.remove();retry=null;
  }
  function current(n){
    if(n!==epoch||state.routeVersion!==version||location.hash!=='#outcomes')return false;
    if(workspace(state)!==context){
      destroy();
      toast('工作区已变化，请重新进入。',true);
      return false;
    }
    return true;
  }
  function records(){
    const p=board.periods[index],rows=p.rows.filter(r=>!asset||board.orders[r.order].asset===asset);
    const observations=new Map();
    if(tab==='follow')for(const o of Object.values(board.observations)){
      if(!observations.has(o.order))observations.set(o.order,[]);
      observations.get(o.order).push(o);
    }
    const items=tab==='shared'?p.shared:tab==='observations'?
      rows.flatMap(r=>r.observations.map(k=>board.observations[k])).filter(o=>!filter||(filter==='unverified'?unresolved.includes(o.state):o.state==='confirmed'&&o.cause===filter))
        .sort((a,b)=>b.at-a.at):
      rows.filter(r=>tab==='follow'?r.follow:r.phase&&(!filter||r.proof===filter||r.phase===filter))
        .sort((a,b)=>board.orders[b.order].created-board.orders[a.order].created);
    const start=page*pageSize;
    const controls=Object.entries(actions).filter(([k])=>k!=='shared'||board.team)
      .map(([k,title])=>btn('records',title,k,'button small'+(tab===k?' primary':''))).join('');
    const hint=tab==='shared'?'仅本人可见的共享整改任务，按创建期和轮次计数，独立于个人资产筛选。回执不能证明修复。':
      tab==='follow'?'按满 7 日时已知结论统计，链接展示观测当前状态。':'时间均为 UTC，原始记录显示当前状态。';
    const section=root.querySelector('#ocv-records');
    section.innerHTML=`<div class="panel-header"><h2>${icon('desk')} 原始记录 · ${items.length}</h2><div class="actions">${controls}</div></div>
      <div class="ocv-note">${hint} ${filter?btn('records','清除筛选 · '+esc(filters[filter]||board.causes[filter]),tab):''}</div>
      ${items.slice(start,start+pageSize).map(r=>record(board,tab,r,write(),observations)).join('')||'<p class="ocv-blank">所选期没有匹配记录</p>'}
      ${items.length>pageSize?`<div class="pagination">${start?btn('page','上一页',page-1):'<span></span>'}
        第 ${page+1} / ${Math.ceil(items.length/pageSize)} 页 ${items.length>start+pageSize?btn('page','下一页',page+1):'<span></span>'}</div>`:''}`;
  }
  function render(){
    const {periods,demo,days,notes}=board;
    const assets=[...new Set(Object.values(board.orders).map(o=>o.asset))].sort();
    if(!assets.includes(asset))asset='';
    const p=periods[index],values=periods.map(p=>asset?p.assets.find(g=>g.asset===asset)?.stats:p.rows.length?p.stats:null);
    const s=values[index],prev=values[index-1];
    const sample=v=>v?.sample||v?.cancelled?v:null;
    const source=demo?'合成演练':board.scope==='local://offline'?'本机离线库':'当前数据源';
    root.innerHTML=`<div class="page-heading"><div><div class="actions"><h1>风险趋势与治理成效</h1>
      ${badge(source,demo?'orange':'blue')}${write()?'':badge('只读','outline')}</div>
      <p class="subtitle">个人台账 · 仅本人发起的整改，不代表全公司。统计截至 ${utc(board.now)} UTC</p></div>
      <div class="actions"><a class="button" href="#portfolio">组织治理</a>${btn('refresh',icon('refresh')+' 刷新','','button')}
      ${exportable()?btn('export',icon('download')+' 下载全部脱敏报告','','button primary'):''}</div></div>
      <div class="ocv-toolbar"><div class="actions"><label>每期 <select id="ocv-days">${[7,30,90].map(n=>option(n,n+' 天',days===n)).join('')}</select></label>
      <label>资产 <select id="ocv-asset">${option('','全部资产',!asset)}${assets.map(a=>option(a,a,asset===a)).join('')}</select></label></div>
      <span>第 ${index+1} 期 · ${utc(p.start)} 至 ${utc(p.end)} UTC（左开右闭）</span></div>
      ${assets.length?'':'<div class="panel ocv-empty">六期内暂无个人记录，无法评估风险变化。可前往 <a href="#repairs">整改工单 ↗</a> 或 <a href="#recurrences">复发检测 ↗</a> 核对来源。</div>'}
      ${summary(s,prev)}
      <div class="ocv-pair">${trend(periods,values,index)}${follow(s,prev)}</div>
      ${evidence(sample(s))}
      <div class="ocv-pair ocv-lower">${assetTable(periods,index,asset)}${reasons(board,values,index)}</div>
      ${board.team?`<section class="panel ocv-team"><div><h2>${icon('users')} 团队 · 可见共享整改任务</h2>
        <small>独立统计当前可见的任务轮次，回执不代表已复测，不与个人数据合计。</small></div>
        <div class="actions">${Object.entries(sharedLabels).map(([k,label])=>`<span>${label} ${p.shared.filter(j=>j.state===k).length}</span>`).join('')}
        ${btn('records','查看任务','shared')}</div></section>`:''}
      <section class="panel" tabindex="-1" id="ocv-records"></section>
      <details class="panel ocv-notes"><summary>统计口径与局限 · 六期剔除历史观测 ${board.historical} 条</summary>
        <ul>${notes.map(n=>`<li>${esc(n)}</li>`).join('')}<li>下载内容包含全部资产的六期汇总，资产以报告内代号替换，不含原始记录。</li></ul></details>`;
    records();
  }
  const base=()=>({scope:board.scope,actor:board.actor,workspace:board.workspace,days:board.days});
  const snapshot=()=>({...base(),revision:board.revision,now:board.now});
  function failure(error,n){
    if(!current(n))return;
    if([401,403,409].includes(error.status)){
      destroy();
      const panel=retry=document.createElement('div');
      panel.className='panel panel-body';
      panel.innerHTML=`<p class="danger" role="alert">${esc(error.message)}</p><button class="button" data-action="ocv-retry">重新加载</button>`;
      document.getElementById('main').replaceChildren(panel);
    }else if(active())editForm.querySelector('[role=alert]').textContent=error.message;
    else toast(error.message,true);
  }
  async function reload(days,reset){
    const n=++epoch;
    root.setAttribute('aria-busy','true');
    try{
      const response=await api('/api/outcomes/report',{...base(),days});
      if(!current(n))return;
      try{validate(state,response,days)}catch(error){throw Object.assign(error,{status:409})}
      if(response.workspace!==board.workspace)throw Object.assign(Error('工作区已变化，请重新加载。'),{status:403});
      board=response;
      if(reset){index=5;filter='';page=0}
      render();
    }catch(error){
      if(current(n))root.querySelector('#ocv-days').value=String(board.days);
      failure(error,n);
    }finally{if(current(n))root.removeAttribute('aria-busy')}
  }
  function drill(key,criteria=''){
    tab=key;filter=criteria;page=0;records();
    root.querySelector('#ocv-records').focus();
  }
  async function click(button){
    const {action,key}=button.dataset;
    if(!current(epoch))return;
    if(action==='ocv-retry'&&retry?.contains(button))return route();
    if(action==='ocv-close'&&active()&&editForm.contains(button))return closeModal();
    if(!root?.contains(button)||root.hasAttribute('aria-busy'))return;
    if(action==='ocv-refresh')return reload(board.days,true);
    if(action==='ocv-period'){index=Number(key);page=0;filter='';render();root.querySelector('[aria-pressed=true]').focus({preventScroll:true})}
    if(action==='ocv-asset'){asset=key;page=0;filter='';render();root.querySelector('#ocv-asset').focus()}
    if(action==='ocv-records'){
      if(key==='open'||key==='closed')drill('orders',key);
      else if(key==='unverified')drill('observations',key);
      else drill(key);
    }
    if(action==='ocv-page'){page=Number(key);records();root.querySelector('#ocv-records').focus()}
    if(action==='ocv-proof')drill('orders',key);
    if(action==='ocv-cause')drill('observations',key);
    if(action==='ocv-edit'&&write()){
      editing=board.observations[key];
      if(editing?.state!=='confirmed')return;
      modal('复发成因复核',attribution(board,editing));
      editForm=document.getElementById('ocv-attribute');
    }
    if(action==='ocv-export'&&exportable()){
      const n=epoch;
      try{
        const result=await api('/api/outcomes/export',snapshot());
        if(!current(n)||!exportable())return;
        if(result.workspace!==board.workspace||result.revision!==board.revision||
           typeof result.markdown!=='string'||!result.markdown.startsWith('# TraceLens'))throw Error('导出结果与当前报告不一致。');
        download(result.markdown,board);
      }catch(error){failure(error,n)}
    }
  }
  async function submit(form,values){
    if(!current(epoch)||form!==editForm||!active()||!editing||!write())return;
    const n=++epoch,item=editing;
    try{
      const result=await api('/api/outcomes/attribute',{...snapshot(),id:item.id,rev:item.rev,
        reference:values.reference,cause:values.cause,confirm:values.confirm==='on'});
      if(!current(n))return;
      if(result.workspace!==board.workspace||result.id!==item.id||result.rev!==item.rev+1)throw Error('归因已变化，请刷新核对。');
      if(active()&&editForm===form)closeModal();
      if(editForm!==form)return;
      filter='';page=0;
      await reload(board.days,false);
    }catch(error){failure(error,n)}
  }
  async function show(screen,section,id){
    destroy();
    if(screen!=='outcomes'||section||id||location.hash!=='#outcomes')throw Error('请重新打开治理成效报告。');
    const n=epoch;
    version=state.routeVersion;context=workspace(state);
    let data;
    try{data=await api('/api/outcomes')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    validate(state,data,30);
    board=data;asset=filter='';tab='orders';index=5;page=0;
    root=document.createElement('div');root.id='ocv-board';
    root.onchange=e=>{
      if(!current(epoch)||!root?.contains(e.target))return;
      if(e.target.id==='ocv-days')return reload(Number(e.target.value),true);
      if(e.target.id==='ocv-asset'){asset=e.target.value;page=0;filter='';render();root.querySelector('#ocv-asset').focus({preventScroll:true})}
    };
    root.onclick=e=>{if(e.target.closest('a')&&!current(epoch))e.preventDefault()};
    render();
    document.getElementById('main').replaceChildren(root);
  }
  return {show,destroy,click,submit};
}
