import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[0-9a-f]{32}$/.test(id);
const time=n=>Number.isSafeInteger(n)&&n>0&&n<=9999999999;
const text=s=>typeof s==='string';
const strings=a=>Array.isArray(a)&&a.every(text);
const states={pending:'待复核',confirmed:'已确认',dismissed:'已排除',stale:'依据已变更'};
const tones={pending:'blue',confirmed:'green',dismissed:'outline',stale:'orange'};
const actions={confirm:'确认关联',dismiss:'排除关联',reopen:'重新复核'};
const targetState={confirm:'confirmed',dismiss:'dismissed',reopen:'pending'};
const platformLabels={tdp:'TDP',onedns:'OneDNS',edr:'通用 EDR',onesec:'OneSEC',dns:'DNS',endpoint:'端点'};
const platformName=p=>Object.hasOwn(platformLabels,p)?platformLabels[p]:p;
const sources=r=>r.platforms.map(platformName).join(' · ');
const metrics={total:['全部候选','collab'],pending:['待复核','clock'],confirmed:['已确认','check'],
  dismissed:['已排除','stop'],conflicts:['证据冲突','alert']};
const metricHints={pending:'含依据已变更、需要重新复核的候选',conflicts:'冲突与复核状态分别统计，同一组可同时计入两项'};
const pageSize=10;
const status=r=>badge(states[r.state],tones[r.state]);
const clip=value=>`<span class="crv-clip" title="${esc(value)}">${esc(value||'—')}</span>`;
const option=(value,label)=>`<option value="${esc(value)}">${esc(label)}</option>`;
const button=(action,label,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="crv-${action}" ${attrs}>${label}</button>`;
const card=(title,content,tools='')=>`<section class="panel crv-card"><div class="crv-line"><h2>${title}</h2>${tools}</div>${content}</section>`;
const empty=(title,hint)=>`<div class="crv-empty" role="status">${icon('collab')}<h3>${title}</h3><p>${hint}</p></div>`;
const back='<a class="button small" href="#correlations">返回关联列表</a>';
const refresh=button('refresh',icon('refresh'),'','aria-label="刷新关联记录" title="刷新关联记录"');
const dateTime=t=>esc(stamp(t));
const elapsed=({start,end})=>end===start?'同一秒观测':`跨度 ${end-start} 秒`;

function validItem(r,actor){
  return r&&validId(r.id)&&text(r.basis)&&/^[0-9a-f]{64}$/.test(r.basis)&&
    Number.isSafeInteger(r.rev)&&r.rev>=0&&text(r.state)&&Object.hasOwn(states,r.state)&&typeof r.conflict==='boolean'&&
    time(r.start)&&time(r.end)&&r.start<=r.end&&text(r.asset_id)&&text(r.indicator)&&r.indicator.trim()&&
    (r.conflict?r.state!=='confirmed':r.asset_id.trim())&&strings(r.platforms)&&r.platforms.every(p=>p.trim())&&
    r.platforms.length>=2&&new Set(r.platforms.map(p=>p.toLowerCase())).size===r.platforms.length&&
    strings(r.reasons)&&strings(r.gaps)&&Array.isArray(r.timeline)&&r.timeline.length>=2&&
    r.timeline.every(f=>f&&validId(f.id)&&time(f.observed)&&f.observed>=r.start&&f.observed<=r.end&&
      r.platforms.includes(f.platform)&&[f.asset_id,f.indicator,f.ip,f.kind,f.title,f.source_id].every(text))&&
    new Set(r.timeline.map(f=>f.platform)).size===r.platforms.length&&
    Array.isArray(r.history)&&r.rev===r.history.length&&r.history.every(h=>h&&time(h.at)&&h.actor===actor&&
      text(h.action)&&Object.hasOwn(actions,h.action)&&text(h.note));
}

// Only recognized local record keys can become links. Never follow an upstream URL.
function origin({platform,source_id:id,indicator,observed}){
  if(/^demo-\d+$/.test(id))return `<small>演练记录 ${esc(id)}</small>`;
  if(validId(id)){
    if(platform==='tdp')return `<a href="#incidents/${id}">查看原事件 ${icon('arrow')}</a>`;
    // Fusion has no route by observation ID. Keep its evidence ID for manual comparison.
    if(['onedns','onesec','edr'].includes(platform)&&/^[a-z0-9.-]{1,254}$/i.test(indicator)&&indicator!=='import')
      return `<a href="#fusion/${encodeURIComponent(indicator)}/${observed-1}/${observed+1}" title="证据 ID ${id}">核对本地时间线 ${icon('arrow')}</a>`;
  }
  return '<small>暂无原记录链接</small>';
}
function row(r){
  const href='#correlations/detail/'+r.id;
  return `<tr>
    <td><a class="crv-title" href="${href}">${clip(r.asset_id||'资产待核对')}</a><small>${clip(r.indicator||'指标待核对')}</small></td>
    <td>${clip(sources(r))}<small>${r.platforms.length} 个平台 · ${r.timeline.length} 条记录</small></td>
    <td>${dateTime(r.start)}<small>${elapsed(r)}</small></td>
    <td>${r.conflict?badge('证据冲突','red'):clip(r.reasons[0]||'需人工核对')}${r.gaps.length?`<small>${clip(r.gaps[0])}</small>`:''}</td>
    <td>${status(r)}</td>
    <td><a href="${href}" aria-label="查看 ${esc(r.asset_id||r.indicator)} 的关联详情">详情 ${icon('chevron')}</a></td>
  </tr>`;
}
function summary(r){
  const details=[['资产标识',r.asset_id||'待核对'],['关联指标',r.indicator||'待核对'],['首次观测',stamp(r.start)],['最后观测',stamp(r.end)]];
  return `<div class="panel crv-summary"><dl>${details.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
    <div class="actions">${r.conflict?badge('证据冲突','red'):''}${status(r)}</div></div>`;
}
function assessment(r){
  const bullets=list=>`<ul>${list.map(s=>`<li>${esc(s)}</li>`).join('')}</ul>`;
  const reasons=r.reasons.length?bullets(r.reasons):'<p>暂无匹配说明，请核对每条记录的来源和内容。</p>';
  const gaps=r.gaps.length?`<div class="crv-gaps"><h3>${r.conflict?'冲突与证据缺口':'证据缺口'}</h3>${bullets(r.gaps)}</div>`:'';
  return card('匹配依据',reasons+gaps);
}
function history(r){
  const entries=[...r.history].reverse().map(h=>`<li>
    <div class="crv-line"><b>${actions[h.action]}</b><small>${dateTime(h.at)}</small></div>
    <small>${esc(h.actor)}</small><p>${esc(h.note)}</p></li>`).join('');
  return card('复核历史',entries?`<ol class="crv-log">${entries}</ol>`:'<small>尚无人工复核记录</small>',`<small>版本 ${r.rev}</small>`);
}

// Every lane uses the same time scale. Simultaneous observations stay separate in the list.
function timeline(r){
  const lanes=r.platforms.map((p,i)=>{
    const facts=r.timeline.filter(f=>f.platform===p);
    const points=facts.map(f=>{
      const x=r.end===r.start?50:100*(f.observed-r.start)/(r.end-r.start);
      return `<circle cx="${x}%" cy="50%" r="4"><title>${dateTime(f.observed)} · ${esc(f.title)}</title></circle>`;
    }).join('');
    return `<button type="button" class="crv-lane" data-action="crv-platform" data-index="${i}" data-color="${i%4}"
        aria-pressed="false" aria-label="仅看 ${esc(platformName(p))}，${facts.length} 条">
      ${clip(platformName(p))}<svg aria-hidden="true"><line x1="0" x2="100%" y1="50%" y2="50%"/>${points}</svg><small>${facts.length} 条</small></button>`;
  }).join('');
  return card('多源时间线',`<div class="crv-chart" role="group" aria-label="按平台筛选时间线">
    <div class="crv-line"><small>${r.platforms.length} 个平台 · ${r.timeline.length} 条记录 · ${elapsed(r)}</small>
      ${button('all','全部平台','ghost','aria-pressed="true"')}</div>${lanes}
    <div class="crv-axis"><span>${dateTime(r.start)}</span><span>${dateTime(r.end)}</span></div></div>
    <div id="crv-events"></div>`,'<small>按观测时间升序 · 本机时区</small>');
}
function evidence(r,platform){
  const records=r.timeline.filter(f=>!platform||f.platform===platform).sort((a,b)=>a.observed-b.observed);
  const entries=records.map(f=>`<li data-color="${r.platforms.indexOf(f.platform)%4}">
    <div class="crv-line"><div class="actions"><b>${esc(platformName(f.platform))}</b><time datetime="${new Date(f.observed*1000).toISOString()}">${dateTime(f.observed)}</time></div>
      ${origin(f)}</div>
    <h3>${esc(f.title||f.kind||'未命名记录')}</h3>
    <p>${esc(['资产 '+(f.asset_id||'未知'),f.ip,'指标 '+(f.indicator||'未知')].filter(Boolean).join(' · '))}</p>
    ${validId(f.source_id)?`<small>来源 ID　${f.source_id}</small>`:''}</li>`).join('');
  return `<small role="status">${platform?esc(platformName(platform)):'全部平台'} · ${records.length} 条记录</small><ol class="crv-events">${entries}</ol>`;
}
function download(markdown){
  if(!text(markdown)||!markdown.trim())throw Error('未收到脱敏摘要，请刷新后重试。');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  a.download='TraceLens-correlations.md';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createCorrelations({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,hash,context,board,item,page,saving,review;
  const workspace=()=>JSON.stringify([state.tenant,state.org_id,state.org,state.session,state.account,state.identity.actor,
    state.identity.roles,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
  const can=right=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(right));
  const manage=()=>board.can_manage===true&&can('investigate');
  const canExport=()=>board.can_export===true&&can('export')&&board.items.length>0;
  function current(n){
    if(epoch!==n||version!==state.routeVersion||hash!==location.hash)return false;
    if(context!==workspace()){
      destroy();
      $('main').innerHTML=empty('工作区已切换','请刷新后重新进入，或<a href="#home">返回工作台</a>。');
      toast('工作区已切换，请刷新后重新进入。',true);return false;
    }
    return true;
  }
  function allowed(name){
    if(!item||!manage())return false;
    if(name==='reopen')return item.state!=='pending';
    return item.state==='pending'&&(name==='dismiss'||(name==='confirm'&&!item.conflict));
  }
  function heading(detail){
    const tools=canExport()?button('export',icon('download')+'导出脱敏摘要','',
      'title="导出当前工作区的全部关联统计，不受筛选影响"'):'';
    const hint=detail?'仅记录人工意见，不会更改原始事件或处置记录。':
      '仅核对工作区已有记录。时间接近、IP 相同或来源标签相同，都不足以判定为同一事件。';
    return `<div class="crv-head crv-line"><div><div class="actions"><h1>${detail?'关联详情':'跨平台关联'}</h1>
      ${board.demo?badge('合成演练','orange'):''}${manage()?'':badge('只读','outline')}</div><p>${hint}</p></div>
      <div class="actions">${detail?back:''}${refresh}${tools}</div></div>`;
  }
  function list(){
    const tiles=Object.entries(metrics).map(([k,[label,symbol]])=>
      `<button type="button" class="panel crv-metric" data-action="crv-metric" data-key="${k}" aria-pressed="false"
          title="${metricHints[k]||'筛选'+label}" ${board.items.length?'':'disabled'}>
        ${icon(symbol)}<span>${label}</span><strong>${board.metrics[k]}</strong></button>`).join('');
    const root=$('crv-board');
    root.innerHTML=heading(false)+`<section class="crv-metrics" aria-label="关联概览">${tiles}</section>`;
    if(!board.items.length){
      root.insertAdjacentHTML('beforeend','<section class="panel">'+empty('暂无跨平台关联候选',
        '请在<a href="#incidents">智能事件中心</a>或<a href="#fusion">证据关联</a>核对已有记录。需要不同平台提供可比对的资产标识、指标和观测时间。')+'</section>');
      return;
    }
    const platforms=[...new Set(board.items.flatMap(r=>r.platforms))].sort();
    root.insertAdjacentHTML('beforeend',`<section class="panel crv-list">
      <div class="crv-line crv-toolbar"><h2>候选关联</h2>
        <form id="crv-filter" class="actions" autocomplete="off">
          <input type="search" name="q" maxlength="160" aria-label="搜索资产、指标、IP 或事件" placeholder="资产、指标、IP 或事件">
          <select name="platform" aria-label="来源平台"><option value="">全部平台</option>${platforms.map(p=>option(p,platformName(p))).join('')}</select>
          <select name="status" aria-label="复核状态">${Object.entries(metrics).map(([k,[label]])=>option(k,label)).join('')}${option('stale',states.stale)}</select>
          ${button('reset','重置','ghost')}</form></div><div id="crv-rows"></div></section>`);
    const n=epoch;
    $('crv-filter').addEventListener('input',()=>{if(current(n))listRows(1)});
    listRows(1);
  }
  function listRows(number){
    const {q,platform,status}=Object.fromEntries(new FormData($('crv-filter')));
    const query=q.trim().toLowerCase(),match=s=>s.toLowerCase().includes(query);
    const rows=board.items.filter(r=>{
      if(platform&&!r.platforms.includes(platform))return false;
      const matchesState=status==='total'||status===r.state||(status==='pending'&&r.state==='stale')||(status==='conflicts'&&r.conflict);
      if(!matchesState)return false;
      return !query||[r.asset_id,r.indicator,...r.platforms].some(match)||
        r.timeline.some(f=>[f.ip,f.asset_id,f.indicator,f.kind,f.title].some(match));
    });
    for(const b of $('crv-board').querySelectorAll('.crv-metric'))b.setAttribute('aria-pressed',b.dataset.key===status);
    const pages=Math.max(1,Math.ceil(rows.length/pageSize));
    page=Math.max(1,Math.min(number,pages));
    $('crv-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="crv-table" aria-label="跨平台关联候选">
      <thead><tr><th>资产 / 指标</th><th>来源平台</th><th>首次观测 / 跨度</th><th>匹配依据 / 缺口</th><th>复核状态</th><th>操作</th></tr></thead>
      <tbody>${rows.slice((page-1)*pageSize,page*pageSize).map(row).join('')}</tbody></table></div>
      <div class="crv-line crv-pager"><span role="status">共 ${rows.length} 组</span><div class="actions">
        ${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${button('next','下一页','',page>=pages?'disabled':'')}</div></div>`:
      empty('没有匹配的候选','请调整关键词、来源平台或复核状态。'+button('reset','清除筛选','ghost'));
  }

  function reviewCard(){
    const stale=item.state==='stale'?'<p class="crv-warning">证据已变化，原结论已过期。请重新复核当前时间线。</p>':'';
    const conflict=item.conflict?'<p class="crv-warning">证据冲突，无法确认关联。请对照各平台的资产、指标和观测记录，核对下方冲突说明。</p>':'';
    const tools=['dismiss','confirm','reopen'].filter(allowed).map(name=>button(name,actions[name],name==='dismiss'?'':'primary')).join('');
    const hint=!manage()?'当前账号仅可查看复核记录。':item.state==='pending'?
      '规则匹配仅提示可能的关联，需人工核对各来源记录。':'重新复核会将此组转为待复核，保留此前意见。';
    return card('人工复核',conflict+stale+`<p>${hint}</p><div class="actions">${tools}</div>`,status(item));
  }
  function detail(){
    $('crv-board').innerHTML=heading(true)+summary(item)+`<div class="crv-columns">${timeline(item)}
      <div class="crv-stack">${reviewCard()}${assessment(item)}${history(item)}</div></div>`;
    $('crv-events').innerHTML=evidence(item);
  }
  function ask(name){
    const title=actions[name],hint={
      confirm:'将此组标记为人工确认关联。此结论只适用于本次核对的证据。',
      dismiss:'将此组标记为已排除。各平台原始记录仍可独立查阅。',
      reopen:'将此组恢复为待复核，原有结论和意见保留在复核历史中。'
    }[name];
    modal(title,`<form id="crv-${name}" class="crv-modal" autocomplete="off">
      <div class="actions">${status(item)}<b>${esc(item.asset_id||'资产待核对')}</b>${esc(item.indicator)}</div>
      <small>${esc(sources(item))}　${dateTime(item.start)} 至 ${dateTime(item.end)}</small>
      <p>${hint}</p>
      <label class="field">复核意见<textarea name="note" rows="4" required maxlength="1000" placeholder="记录核对依据及判断理由，请勿填写凭据"></textarea></label>
      <label class="check"><input name="confirm" type="checkbox" required>我已核对本组证据，确认提交以上意见。</label>
      <div class="crv-error" role="alert"></div>
      <div class="actions">${button('cancel','取消')}<button type="submit" class="button primary">提交复核</button></div></form>`);
    const form=$('crv-'+name);
    review={form,name,item};
    form.closest('dialog').addEventListener('close',()=>{
      if(review?.form===form)review=null;
      form.remove();
    },{once:true});
    form.elements.note.focus();
  }
  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected||saving)return;
    const name=btn.dataset.action.slice(4);
    if(name==='cancel'&&review?.form.contains(btn))return closeModal();
    if(!$('crv-board')?.contains(btn))return;
    if(name==='refresh')return route();
    if(name==='export'&&canExport())return send(name,btn,{scope:board.scope});
    if(allowed(name))return ask(name);
    if(item&&(name==='platform'||name==='all')){
      const index=name==='platform'&&btn.getAttribute('aria-pressed')!=='true'?Number(btn.dataset.index):-1;
      for(const b of $('crv-board').querySelectorAll('.crv-chart button'))b.setAttribute('aria-pressed',Number(b.dataset.index??-1)===index);
      $('crv-events').innerHTML=evidence(item,item.platforms[index]);return;
    }
    const f=$('crv-filter');
    if(!f)return;
    if(name==='prev'||name==='next'){
      listRows(page+(name==='next'?1:-1));f.scrollIntoView({block:'nearest'});return;
    }
    if(name==='reset')f.reset();
    else if(name==='metric'){
      const field=f.elements.status;
      field.value=field.value===btn.dataset.key?'total':btn.dataset.key;
    }else return;
    listRows(1);
  }
  function submit(form,values){
    if(!board||!current(epoch)||saving||!form.isConnected)return;
    if(form===$('crv-filter'))return listRows(1);
    if(form!==review?.form||review.item!==item||!form.closest('dialog')?.open||!allowed(review.name))return;
    const note=values.note?.trim(),error=form.querySelector('.crv-error');
    if(!note||note.length>1000){error.textContent='请填写 1 至 1000 字的复核意见。';return}
    if(!form.elements.confirm.checked){error.textContent='请先核对并勾选确认。';return}
    return send(review.name,form,{scope:board.scope,id:item.id,rev:item.rev,basis:item.basis,note,confirm:true});
  }
  async function send(name,source,body){
    const n=epoch,slot=source.querySelector('.crv-error');
    saving=true;source.inert=true;
    if(slot)slot.textContent='';
    try{
      checkWorkspace(state,board.scope,board.actor);
      const result=await api('/api/correlations/'+name,body);
      if(!current(n)||!$('crv-board'))return;
      checkWorkspace(state,board.scope,board.actor);
      if(name==='export')return download(result?.markdown);
      if(!validItem(result,board.actor)||result.id!==body.id||result.basis!==body.basis||result.rev!==body.rev+1||
          result.state!==targetState[name]||result.conflict!==item.conflict||
          result.history.at(-1).action!==name||result.history.at(-1).note!==body.note)
        throw Object.assign(Error('返回的复核记录与提交内容不符，已重新读取。'),{status:409});
      if(review?.form===source&&source.closest('dialog')?.open)closeModal();
      item=result;detail();toast('复核意见已记录。');
    }catch(error){
      if(!current(n))return;
      if([403,404,409].includes(error.status)){
        const previous=context,locationAtSend=hash,reload=route(),retryVersion=state.routeVersion;
        await reload;
        if(previous===context&&retryVersion===state.routeVersion&&locationAtSend===location.hash&&$('crv-board'))
          toast(error.message,true);
      }else if(slot&&source.closest('dialog')?.open)slot.textContent=error.message;
      else toast(error.message,true);
    }finally{
      if(n===epoch){source.inert=false;saving=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    if(review?.form.closest('dialog')?.open)closeModal();
    review?.form.remove();$('crv-board')?.remove();
    board=item=context=review=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;hash=location.hash;context=workspace();
    if(name!=='correlations'||(section?section!=='detail'||!validId(id):!!id)||
        hash!==(section?'#correlations/detail/'+id:'#correlations'))throw Error('请从跨平台关联列表重新选择记录。');
    let data;
    try{data=await api('/api/correlations')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    if(!text(data?.scope)||!data.actor||data.team!==!!state.account||data.demo!==(state.config.mode==='demo')||
        (data.demo&&data.scope!=='demo://tracelens/training-v1'))
      throw Error('工作区已切换，请刷新后重新进入。');
    checkWorkspace(state,data.scope,data.actor);
    if(!Array.isArray(data.items)||!data.items.every(r=>validItem(r,data.actor))||new Set(data.items.map(r=>r.id)).size!==data.items.length||
        !Object.keys(metrics).every(k=>Number.isSafeInteger(data.metrics?.[k])&&data.metrics[k]>=0))
      throw Error('无法核对关联记录，请刷新后重试。');
    board=data;item=section?board.items.find(r=>r.id===id):null;
    $('main').innerHTML='<div id="crv-board"></div>';
    if(!section)return list();
    if(!item){
      $('crv-board').innerHTML=heading(true)+empty('未找到此组候选','请返回列表，核对当前来源和最新证据。');return;
    }
    detail();
  }
  return {show,click,submit,destroy};
}
