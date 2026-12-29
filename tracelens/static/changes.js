import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[0-9a-f]{32}$/.test(id);
const positive=value=>Number.isSafeInteger(value)&&value>0;
const states={watching:'观察中',paused:'已暂停',rollback:'待核对回退',reverted:'回退已核对',completed:'观察完成',cancelled:'已取消'};
const phases={waiting:'待观察',watching:'观察中',held:'已暂停',failed:'已停批',passed:'已通过',reverted:'回退已核对'};
const outcomes={wait:'待核实',pass:'回执通过',stop:'停止观察'};
const health={unknown:'尚未确认',ok:'业务正常',bad:'业务异常'};
const orderStates={assigned:'待回执',submitted:'待复测',inconclusive:'待补证',failed:'未通过',verified:'待复核',closed:'已关闭',cancelled:'已撤销'};
const actions={create:'开始观察',review:'业务复核',pause:'暂停观察',resume:'恢复观察',cancel:'取消观察',revert:'记录回退核对'};
const allowed={watching:['review','pause','cancel'],paused:['resume','cancel'],rollback:['revert']};
const tones={watching:'blue',paused:'orange',held:'orange',rollback:'red',failed:'red',completed:'green',passed:'green',
  reverted:'outline',wait:'orange',pass:'green',stop:'red',P1:'red',P2:'orange',P3:'blue',P4:'green'};
const label=(map,key,other='未知')=>Object.hasOwn(map,key)?map[key]:other;
const status=(map,key)=>badge(label(map,key),label(tones,key,'outline'));
const date=t=>positive(t)?stamp(t):'—';
const title=n=>n===1?'试点':`第 ${n} 批`;
const clip=text=>`<span class="chg-clip" title="${esc(text)}">${esc(text||'—')}</span>`;
const option=([k,v])=>`<option value="${k}">${v}</option>`;
const button=(action,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="chg-${action}" ${attrs}>${text}</button>`;
const submitButton=(text,style='primary')=>`<button type="submit" class="button ${style}">${text}</button>`;
const back='<a class="button small" href="#changes">返回变更观察</a>';
const refresh=button('refresh',icon('refresh'),'','aria-label="刷新观察记录" title="刷新观察记录"');
const repairs='<a href="#repairs">整改工单</a>',integrations='<a href="#integrations">集成中心</a>';
const problem='<div class="chg-error" role="alert"></div>';
const card=(name,body,tools='')=>`<section class="panel chg-card"><div class="chg-line"><h2>${name}</h2>${tools}</div>${body}</section>`;
const empty=(name,hint)=>`<div class="chg-empty">${icon('activity')}<h3>${name}</h3><p>${hint}</p></div>`;
const confirmField=text=>`<label class="check"><input type="checkbox" name="confirm" required>${text}</label>`;
const matches=(q,values)=>!q||values.some(v=>String(v??'').toLowerCase().includes(q));
const workspace=s=>JSON.stringify([s.account,s.identity.actor,s.identity.roles,s.identity.lead,s.permissions,s.org,s.org_id,s.tenant,s.session,
  s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);

function validatePlan(plan,ids){
  const invalid=()=>{throw Error('预检范围与工单不一致，请重新预检。')};
  if(!plan||!Array.isArray(plan.items)||!Array.isArray(plan.eligible)||typeof plan.digest!=='string'||!plan.digest.trim()||
      !plan.items.length||plan.items.length>50||ids&&plan.items.length!==ids.length)invalid();
  const seen=new Set(),eligible=new Set();
  for(const i of plan.items){
    if(!validId(i?.order_id)||seen.has(i.order_id)||ids&&!ids.includes(i.order_id)||!Array.isArray(i.blockers)||
        typeof i.eligible!=='boolean'||i.eligible&&i.blockers.length)invalid();
    seen.add(i.order_id);
    if(i.eligible)eligible.add(i.order_id);
  }
  if(eligible.size!==plan.eligible.length||!plan.eligible.every(id=>eligible.delete(id)))invalid();
}

// Preserve the gate's ordering, including its single-item pilot.
function batches(ids,size){
  const groups=ids.length?[ids.slice(0,1)]:[];
  for(let n=1;n<ids.length;n+=size)groups.push(ids.slice(n,n+size));
  return groups;
}
function validateRun(r,actor){
  const invalid=()=>{throw Error('无法核对观察记录，请刷新后重试。')};
  if(!validId(r?.id)||r.owner!==actor||!positive(r.rev)||!Object.hasOwn(states,r.state)||!positive(r.batch_size)||
      r.batch_size>10||!Array.isArray(r.history)||!Array.isArray(r.waves)||!r.waves.length)invalid();
  validatePlan(r.plan);
  const groups=batches(r.plan.eligible,r.batch_size);
  if(groups.length!==r.waves.length)invalid();
  r.waves.forEach((w,j)=>{
    if(w.number!==j+1||!Object.hasOwn(phases,w.state)||!Array.isArray(w.results)||
        JSON.stringify(w.orders)!==JSON.stringify(groups[j])||
        w.results.some(r=>!w.orders.includes(r.order_id)||r.simulated||'scenario' in r||!Object.hasOwn(outcomes,r.state)||
          r.state==='pass'&&(!positive(r.observed)||r.observed<=w.started||!r.refs?.length)))invalid();
  });
}
function pager(page,total,size){
  const pages=Math.max(1,Math.ceil(total/size));
  return `<div class="chg-line chg-pager"><span role="status">共 ${total} 条</span><div class="actions">
    ${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${button('next','下一页','',page===pages?'disabled':'')}</div></div>`;
}
function overview(m){
  const cells=[
    ['total','观察记录','desk',`完成 ${m.completed} 次 · 回退已核对 ${m.reverted} 次`],
    ['held','当前停批','alert','暂停或待核对回退'],
    ['reviewed','已复核工单','shield',`通过 ${m.passed} 单`],
    ['pass_rate','工单通过率','check','按已复核工单统计','%'],
    ['mean_minutes','平均用时','clock','已完成的观察','分钟']
  ];
  return `<section class="panel chg-metrics" aria-label="变更观察概览">${cells.map(([k,name,symbol,hint,unit])=>{
    const v=m[k],known=Number.isFinite(v);
    return `<div data-key="${k}"><div class="chg-line">${name}${icon(symbol)}</div>
      <strong>${known?unit?Number(v.toFixed(2)):v:'—'}${known&&unit?`<span>${unit}</span>`:''}</strong><small>${esc(hint)}</small></div>`;
  }).join('')}</section>${m.failures?.length?`<div class="actions chg-failures">${icon('alert')}停批原因
    ${m.failures.map(f=>badge(f.label+' · '+f.count,'red')).join('')}</div>`:''}`;
}
function progress(run){
  const passed=run.waves.filter(w=>w.state==='passed').length,total=run.waves.length;
  return `<div class="chg-progress"><span>${passed} / ${total} 批通过</span><progress aria-label="已通过批次" max="${total}" value="${passed}"></progress></div>`;
}
function row(r){
  const href='#changes/detail/'+r.id,current=r.state!=='cancelled'&&r.waves.find(w=>['watching','held','failed'].includes(w.state));
  return `<tr><td><a class="chg-title" href="${href}">${clip(r.name)}</a><small title="${r.id}">#${r.id.slice(0,8)} · ${r.plan.eligible.length} 单</small></td>
    <td>${status(states,r.state)}</td><td>${progress(r)}</td>
    <td>${current?`${title(current.number)} · ${current.orders.length} 单<small>${label(phases,current.state)}</small>`:'—'}</td>
    <td>${esc(date(r.updated))}<small>${clip(r.owner)}</small></td>
    <td><a href="${href}" aria-label="查看 ${esc(r.name)} 详情">详情</a></td></tr>`;
}
function download(markdown,id){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('没有可下载的复盘报告。');
  const a=document.createElement('a');
  a.download=`TraceLens-change-${id.slice(0,8)}.md`;
  a.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createChanges({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,board,orders,selected,plan,run,page,saving;
  const current=n=>n===epoch&&version===state.routeVersion;
  const can=p=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(p));
  const manage=()=>board.can_manage===true&&can('investigate')&&can('automate')&&(!state.account||state.identity.lead!==false);
  const canExport=()=>board.can_export===true&&can('export');
  const permits=action=>run&&manage()&&allowed[run.state]?.includes(action);
  const mount=html=>{$('chg-board').innerHTML=html};
  function check(data){
    if(context!==workspace(state)||typeof data?.scope!=='string'||data.team!==!!state.account||
        data.demo!==(state.config.mode==='demo'))throw Error('工作区已切换，请刷新后重试。');
    checkWorkspace(state,data.scope,data.actor);
  }
  function heading(name,tools){
    return `<div class="chg-line chg-head"><div><div class="actions"><h1>${name}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>只记录授权变更和人工复核，不执行变更、回退或关单。</p></div><div class="actions">${tools}</div></div>`;
  }
  function guide(){
    return `先在${repairs}确认已有工单，再到${integrations}绑定已有记录。${board.demo?'演练可从<a href="#vulns">漏洞管理中心</a>载入合成数据，发起整改后绑定演练回执。':''}`;
  }
  function list(){
    const tools=refresh+'<a class="button small" href="#integrations">集成中心</a>'+
      (manage()?`<a class="button primary" href="#changes/new">${icon('plus')}新建观察</a>`:'');
    mount(heading('变更观察',tools)+overview(board.metrics)+`<section class="panel chg-list">
      <div class="chg-line chg-toolbar"><h2>观察记录</h2>
        <form id="chg-filter" class="actions" autocomplete="off">
          <input type="search" name="q" aria-label="搜索观察记录" maxlength="160" placeholder="名称、编号、资产或组件">
          <select name="status" aria-label="观察状态"><option value="">全部状态</option>${Object.entries(states).map(option).join('')}</select>
          ${submitButton('筛选','small primary')}${button('reset','重置','ghost')}
        </form></div><div id="chg-rows"></div></section>`);
    listRows();
  }
  function listRows(){
    const f=$('chg-filter').elements,q=f.q.value.trim().toLowerCase();
    const rank=r=>r.state==='rollback'?0:['watching','paused'].includes(r.state)?1:2;
    const rows=board.runs.filter(r=>(!f.status.value||f.status.value===r.state)&&
      (matches(q,[r.name,'#'+r.id])||r.plan.items.some(i=>matches(q,[i.cve,i.component,i.asset_id,'#'+i.order_id]))))
      .sort((a,b)=>rank(a)-rank(b)||b.updated-a.updated);
    const start=(page-1)*10;
    $('chg-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="chg-table" aria-label="变更观察记录">
      <thead><tr><th>名称 / 范围</th><th>状态</th><th>观察进度</th><th>当前批次</th><th>最近更新 / 发起人</th><th>操作</th></tr></thead>
      <tbody>${rows.slice(start,start+10).map(row).join('')}</tbody></table></div>${pager(page,rows.length,10)}`:
      board.runs.length?empty('没有匹配的记录','请调整关键词或重置筛选条件。'):
        empty('暂无变更观察',manage()?guide()+'<br>新建观察并预检工单，从一单试点开始。':'当前账号只能查看已有的观察记录。');
  }

  function create(){
    const head=heading('新建变更观察',back+'<a class="button small" href="#integrations">集成中心</a>');
    if(!manage())return mount(head+empty('当前账号只读','请联系具备调查和自动化权限的负责人。'));
    if(!orders.length)return mount(head+empty('暂无整改工单',guide()));
    const picker=`<input id="chg-query" type="search" aria-label="搜索整改工单" maxlength="160" placeholder="工单 ID、漏洞编号、资产、组件或整改目标">
      <div class="chg-line"><div class="actions"><label class="check"><input type="checkbox" id="chg-all">本页全选</label>
      <label class="check"><input type="checkbox" id="chg-only">只看已选</label></div>${button('clear','清空选择','ghost')}</div>
      <div id="chg-orders"></div>`;
    const rules=`<ol class="chg-steps">
        <li><b>核对工单范围</b><p>每次最多选 50 单。需有稳定的资产标识、明确的目标版本和关联记录，每台资产仅观察一次。</p></li>
        <li><b>从一单试点开始</b><p>预检后核对分批顺序，填写回退条件和业务验收要求。未通过预检的工单不会进入批次。</p></li>
        <li><b>逐批查验新回执</b><p>仅核对${integrations}中本批开始后的有效回执。模拟结果不能作为依据，外部成功也不代表复测通过。</p></li>
      </ol>${problem}${submitButton('预检并查看批次 '+icon('arrow'))}`;
    mount(head+`<form id="chg-preview" class="chg-columns" autocomplete="off">
      ${card('选择整改工单',picker,'<b id="chg-count" role="status"></b>')}${card('观察流程',rules)}</form>
      <div id="chg-result" tabindex="-1" hidden></div>`);
    orderRows();
  }
  function orderRows(){
    const q=$('chg-query').value.trim().toLowerCase();
    const filtered=orders.filter(o=>($('chg-only').checked?selected.has(o.id):true)&&
      matches(q,['#'+o.id,o.goal,o.baseline.cve,o.baseline.asset_id,o.baseline.asset_name,o.baseline.component]));
    const size=7;
    page=Math.max(1,Math.min(page,Math.ceil(filtered.length/size)));
    const visible=filtered.slice((page-1)*size,page*size);
    $('chg-orders').innerHTML=(visible.map(o=>{
      const b=o.baseline;
      return `<div class="chg-order"><label><input type="checkbox" name="order_id" value="${o.id}" ${selected.has(o.id)?'checked':''}>
        <span><b>${clip([b.component,b.version].filter(Boolean).join(' ')||b.title)}</b><small>${clip(b.cve)}</small></span>
        <span>${clip(b.asset_id||'资产待确认')}<small>${clip(o.goal)}</small></span>
        ${o.stale?badge('依据变化','orange'):badge(label(orderStates,o.state),'outline')}</label>
        <a href="#repairs/detail/${o.id}" title="查看工单 ${o.id}">#${o.id.slice(0,8)}</a></div>`;
    }).join('')||empty('没有匹配的工单','请调整关键词或取消「只看已选」。'))+pager(page,filtered.length,size);
    const count=visible.filter(o=>selected.has(o.id)).length,all=$('chg-all');
    all.checked=count>0&&count===visible.length;
    all.indeterminate=count>0&&count<visible.length;
    all.disabled=!visible.length;
    $('chg-count').textContent=`已选 ${selected.size} / 50`;
  }
  function choose(field){
    const all=field.id==='chg-all',next=new Set(selected);
    const inputs=all?$('chg-orders').querySelectorAll('[name=order_id]'):[field];
    for(const input of inputs)field.checked?next.add(input.value):next.delete(input.value);
    if(next.size>50)toast('每次最多选择 50 单。',true);
    else selected=next;
    orderRows();
    if(!all&&validId(field.value))$('chg-orders').querySelector(`[value="${field.value}"]`)?.focus({preventScroll:true});
  }
  function itemLine(i,results=[]){
    const flags=`${badge(i.priority||'待定级',label(tones,i.priority,'outline'))} ${esc(i.cve||'漏洞编号待确认')}`;
    return `<article class="chg-item">
      <div class="chg-line"><div class="actions">${flags}<b>${esc(i.component)} → ${esc(i.target||'目标待确认')}</b></div>
        <a href="#repairs/detail/${i.order_id}" title="${i.order_id}">工单 #${i.order_id.slice(0,8)}</a></div>
      <p>资产 ${esc(i.asset_id||'待确认')} · 负责人 ${esc(i.owner||'—')} · ${esc(i.ref_count)} 条关联</p>
      ${i.basis?`<small>依据摘要 <code title="${esc(i.basis)}">${esc(i.basis.slice(0,12))}</code></small>`:''}
      ${i.blockers.length?`<p class="chg-block">${esc(i.blockers.join('、'))}</p>`:''}
      ${!i.ref_count&&manage()?`<a href="#integrations/new/${i.order_id}">去集成中心绑定记录 ${icon('arrow')}</a>`:''}
      ${results.length?evidence(results):''}</article>`;
  }
  function blocked(p){
    const items=p.items.filter(i=>!i.eligible);
    return items.length?`<details class="chg-blocked" open><summary>未纳入观察 · ${items.length} 单</summary>
      ${items.map(i=>itemLine(i)).join('')}</details>`:'';
  }
  function preview(){
    const count=plan.eligible.length;
    const summary=`<div class="chg-line"><b>${count} 单通过预检 · ${plan.items.length-count} 单受阻</b>
      <small>预检摘要 <code title="${esc(plan.digest)}">${esc(plan.digest.slice(0,12))}</code></small></div>
      ${count?'<div id="chg-groups"></div>':'<p class="chg-notice">暂无可观察工单。请核对受阻原因后重新选择。</p>'}${blocked(plan)}`;
    const form=`<form id="chg-create" class="chg-stack" autocomplete="off">
      <label class="field">观察名称<input name="name" required maxlength="80" placeholder="填写便于识别的变更名称"></label>
      <label class="field">试点后每批工单数<input type="number" name="batch_size" required min="1" max="10" step="1" value="3"></label>
      <label class="field">回退条件<textarea name="rollback" required maxlength="500" rows="3" placeholder="填写需停批并由业务方核对回退的具体条件"></textarea></label>
      <label class="field">业务验收要求<textarea name="acceptance" required maxlength="500" rows="3" placeholder="填写业务方逐批确认的指标与通过标准"></textarea></label>
      <small>请填写脱敏说明，不含凭据或原始回执。实际变更和回退由企业人员执行。</small>
      ${confirmField(`我已核对授权范围、批次及要求，确认仅观察通过预检的 ${count} 单。`)}
      ${problem}${submitButton('开始观察试点')}</form>`;
    $('chg-preview').hidden=true;
    const result=$('chg-result');
    result.className=count?'chg-columns':'chg-stack';
    result.innerHTML=card('预检与批次',summary,button('edit','重新选择'))+(count?card('观察要求',form):'');
    if(count)groupPreview();
    result.hidden=false;
    result.focus({preventScroll:true});
    result.scrollIntoView({block:'start'});
  }
  function editSelection(message=''){
    plan=null;
    $('chg-result').replaceChildren();
    $('chg-result').hidden=true;
    const form=$('chg-preview');
    form.hidden=false;
    form.querySelector('.chg-error').textContent=message;
    $('chg-query').focus({preventScroll:true});
    form.scrollIntoView({block:'start'});
  }
  function groupPreview(){
    const size=$('chg-create').elements.batch_size.valueAsNumber;
    if(!positive(size)||size>10){
      $('chg-groups').textContent='试点后每批须为 1 至 10 单。';
      return;
    }
    const items=new Map(plan.items.map(i=>[i.order_id,i])),groups=batches(plan.eligible,size);
    $('chg-groups').innerHTML=`<p class="chg-info">共 ${groups.length} 批。优先选业务影响较低的一单试点，后续按整改优先级与工单编号排序。</p>
      ${groups.map((ids,j)=>`<section class="chg-group"><h3>${title(j+1)} <small>· ${ids.length} 单</small></h3>
        ${ids.map(id=>itemLine(items.get(id))).join('')}</section>`).join('')}`;
  }
  function evidence(results){
    function observation(r){
      return `<div class="chg-check"><div class="chg-line"><div class="actions">${status(outcomes,r.state)}
        ${r.health?esc(label(health,r.health)):''}</div><small>复核于 ${esc(date(r.at))}</small></div>
        <p>${esc(r.reason)}</p><small>观测时间 ${esc(date(r.observed))} · 来源 ${esc(r.refs?.join('、')||'暂无')}</small></div>`;
    }
    return observation(results.at(-1))+(results.length>1?`<details class="chg-previous"><summary>更早的核对记录 · ${results.length-1} 次</summary>
      ${results.slice(0,-1).reverse().map(observation).join('')}</details>`:'');
  }
  function wave(w,items,latest){
    return `<details class="chg-wave" ${w===latest?'open id="chg-latest"':''}>
      <summary><b>${title(w.number)}</b> · ${w.orders.length} 单 ${status(phases,w.state)}
        <small>${w.started?'开始于 '+esc(date(w.started)):'尚未开始'}</small></summary>
      ${w.finished?`<small>结束于 ${esc(date(w.finished))}</small>`:''}
      ${w.started&&!w.results.length?'<p class="chg-info">本批暂无回执核对结果。</p>':''}
      ${w.orders.map(id=>itemLine(items.get(id),w.results.filter(r=>r.order_id===id))).join('')}</details>`;
  }
  function history(){
    return `<ol class="chg-log">${[...run.history].reverse().map(h=>`<li>
      <div class="chg-line"><b>${esc(label(actions,h.action,'状态更新'))}${positive(h.wave)?' · '+title(h.wave):''}</b>
      <small>${esc(date(h.at))}</small></div>
      <small>${esc(h.actor)}${h.health?' · '+esc(label(health,h.health)):''}${h.state?' · '+esc(label(states,h.state)):''}</small>
      <p>${esc(h.note)}</p>${h.reference?`<p>核对编号 ${esc(h.reference)}</p>`:''}</li>`).join('')}</ol>`;
  }
  function controls(){
    const hints={
      watching:'请核实本批开始后的新回执和业务状况。提交复核时，只有全部回执通过且业务正常才会推进。',
      paused:'已暂停本批。请核对下方操作记录、集成中心的回执和业务状况，恢复后重新复核。',
      rollback:'已停批。请对照回退条件，由企业人员独立核对实际回退结果，再记录核对编号和说明。',
      reverted:'已记录人工回退核对，后续批次已停止。请另行验证业务恢复情况。',
      completed:`全部批次观察完成。外部成功不能替代复测，请回到${repairs}核对复测与验收记录。`,
      cancelled:'观察已取消，核对历史已保留。取消观察不能证明已回退。'
    };
    const tools=['review','revert','resume','pause','cancel'].filter(permits).map(k=>
      button(k,k==='review'?'查验记录并复核':actions[k],k==='cancel'?'ghost':k==='pause'?'':'primary')).join('');
    return `<div class="chg-hint" data-state="${run.state}">${hints[run.state]}</div>
      ${tools?`<div class="actions">${tools}</div>`:''}
      <dl class="chg-facts"><dt>业务验收要求</dt><dd>${esc(run.acceptance)}</dd>
        <dt>回退条件</dt><dd>${esc(run.rollback)}</dd></dl>`;
  }
  function detail(){
    const tools=back+refresh+(canExport()?button('export',icon('download')+'下载脱敏报告'):'');
    const items=new Map(run.plan.items.map(i=>[i.order_id,i])),latest=[...run.waves].reverse().find(w=>w.started);
    const summary=`<section class="panel chg-summary chg-line">
      <div><div class="actions">${status(states,run.state)}<h2>${esc(run.name)}</h2></div>
      <small title="${run.id}">#${run.id.slice(0,8)} · ${esc(run.owner)} 发起于 ${esc(date(run.created))} · 更新于 ${esc(date(run.updated))}</small></div>
      ${progress(run)}</section>`;
    const timeline=run.waves.map(w=>wave(w,items,latest)).join('');
    const meta=`<div class="actions"><small>共 ${run.plan.eligible.length} 单 · 试点后每批最多 ${run.batch_size} 单</small>
      ${latest?.number>1?button('latest','定位'+title(latest.number),'ghost'):''}</div>`;
    mount(heading('变更观察详情',tools)+summary+`<div class="chg-columns">
      <div class="chg-stack">${card('批次与回执',`<div>${timeline}</div>${blocked(run.plan)}`,meta)}
        <small>时间按本机时区显示。仅核对已有回执，模拟结果不能作为外部证据。</small></div>
      <div class="chg-stack"><div id="chg-controls">${card('业务复核',controls(),'<a href="#integrations">查看集成中心 '+icon('arrow')+'</a>')}</div>
        ${card('操作记录',history(),`<small>共 ${run.history.length} 条</small>`)}</div></div>`);
  }
  function ask(action){
    const last=run.waves.find(w=>w.state!=='passed');
    const hints={
      review:'按本批开始后的现有回执核对，不发起同步。缺证或业务尚未确认将暂停，回执失败或业务异常将停批，转入回退核对。',
      pause:'暂停后保留本批记录，恢复观察后仍需人工复核。',
      resume:'恢复后继续观察原批次，需再次查验现有回执并复核业务。',
      cancel:'取消后不能恢复，已记录的批次和复核历史将保留。此操作不会执行回退。',
      revert:'仅记录已完成的人工核对，不执行回退。提交后本次观察结束，无法继续推进。'
    };
    const fields=action==='review'?`<label class="field">业务健康状况<select required name="health">${Object.entries(health).map(option).join('')}</select></label>`:
      action==='revert'?'<label class="field">回退核对记录编号<input name="reference" maxlength="256" required placeholder="填写独立的人工核对记录编号"></label>':'';
    const consent=action==='revert'?'我已独立核对实际回退结果，确认记录属实。':
      action==='review'?'我已核对业务状况，确认记录本次复核结果。':'我已核对当前批次，确认'+actions[action]+'。';
    modal(actions[action],`<form id="chg-${action}" data-key="${run.id}" data-rev="${run.rev}" class="chg-stack chg-modal" autocomplete="off">
      <div class="actions">${status(states,run.state)}<b>${esc(run.name)}</b> ${title(last.number)} · ${last.orders.length} 单</div>
      <p class="chg-info">${hints[action]}</p>${fields}
      <label class="field">操作说明<textarea name="note" rows="3" maxlength="500" required placeholder="填写脱敏说明，勿包含凭据或原始回执"></textarea></label>
      ${confirmField(consent)}${problem}<div class="actions">${button('dismiss','返回')}
        ${submitButton(action==='review'?'查验并提交复核':actions[action],action==='cancel'?'stop':'primary')}</div></form>`);
    const form=$('chg-'+action);
    form.closest('dialog').addEventListener('close',()=>form.remove(),{once:true});
    form.addEventListener('input',edit);
    form.querySelector('input,select,textarea').focus();
  }

  function edit({target}){
    if(saving||!current(epoch))return;
    const form=target.form;
    if(form?.id==='chg-filter'){page=1;return listRows()}
    if(!form)return;
    form.querySelector('.chg-error').textContent='';
    if(form.id==='chg-preview'){
      if(target.id==='chg-query'||target.id==='chg-only'){page=1;return orderRows()}
      if(target.id==='chg-all'||target.name==='order_id')choose(target);
      return;
    }
    if(target.name!=='confirm')form.elements.confirm.checked=false;
    if(target.name==='batch_size')groupPreview();
  }
  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected)return;
    const action=btn.dataset.action.slice(4);
    if(action==='dismiss')return closeModal();
    if(saving)return;
    if(action==='refresh')return route();
    check(board);
    if(action==='latest'){
      const latest=$('chg-latest');
      latest.open=true;
      latest.querySelector('summary').focus({preventScroll:true});
      return latest.scrollIntoView({block:'start'});
    }
    if(action==='reset'){$('chg-filter').reset();page=1;return listRows()}
    if(action==='prev'||action==='next'){
      page+=action==='next'?1:-1;
      if(orders)return orderRows();
      listRows();$('chg-filter').scrollIntoView({block:'nearest'});return;
    }
    if(action==='export'&&canExport()&&run)return send(action,btn);
    if(!manage())return;
    if(action==='clear'){
      selected.clear();$('chg-only').checked=false;page=1;return orderRows();
    }
    if(action==='edit')return editSelection();
    if(permits(action))ask(action);
  }
  function submit(form,values){
    if(!board||!current(epoch)||saving||!form.isConnected)return;
    const action=form.id.slice(4);
    if(action==='filter'){page=1;return listRows()}
    if(manage())return send(action,form,values);
  }
  function payload(action,form,v){
    const field=(key,name,max=500)=>{
      const text=v[key]?.trim();
      if(!text||text.length>max)throw Error(`请填写 ${max} 字以内的${name}。`);
      return text;
    };
    if(action==='export'&&run&&canExport())return {id:run.id,rev:run.rev};
    if(action==='preview'){
      if(!selected?.size||selected.size>50||plan)throw Error('请选择 1 至 50 单进行预检。');
      return {ids:[...selected]};
    }
    if(!form.elements.confirm?.checked)throw Error('请核对并确认本次操作。');
    if(action==='create'){
      if(!plan?.eligible.length)throw Error('请先预检工单。');
      const ids=[...selected],size=Number(v.batch_size);
      validatePlan(plan,ids);
      if(!positive(size)||size>10)throw Error('试点后每批须为 1 至 10 单。');
      return {ids,digest:plan.digest,name:field('name','观察名称',80),batch_size:size,
        rollback:field('rollback','回退条件'),acceptance:field('acceptance','业务验收要求'),confirm:true};
    }
    if(!permits(action)||form.dataset.key!==run.id||form.dataset.rev!==String(run.rev))
      throw Error('当前记录不支持此操作，请刷新后核对。');
    const body={id:run.id,rev:run.rev,note:field('note','操作说明'),confirm:true};
    if(action==='review'){
      if(!Object.hasOwn(health,v.health))throw Error('请核对业务健康状况。');
      body.health=v.health;
    }
    if(action==='revert')body.reference=field('reference','回退核对记录编号',256);
    return body;
  }
  async function send(action,form,v){
    const n=epoch,dialog=form.closest('dialog'),slot=form.querySelector('.chg-error');
    const visible=()=>form.isConnected&&(!dialog||dialog.open);
    if(!visible())return;
    if(slot)slot.textContent='';
    saving=true;form.inert=true;
    try{
      check(board);
      const body=payload(action,form,v);
      const result=await api('/api/changes/'+action,{scope:board.scope,...body});
      if(!current(n))return;
      check(board);
      if(action==='preview'){
        validatePlan(result,body.ids);
        if(!visible()||body.ids.length!==selected.size||!body.ids.every(id=>selected.has(id)))throw Error('选择已变化，请重新预检。');
        plan=result;return preview();
      }
      if(action==='export')return download(result.markdown,body.id);
      validateRun(result,board.actor);
      if(action==='create'){
        if(result.plan.digest!==body.digest||result.batch_size!==body.batch_size||
            JSON.stringify(result.plan.eligible)!==JSON.stringify(plan.eligible))
          throw Error('返回批次与预检不一致，请返回列表核对。');
        location.hash='changes/detail/'+result.id;return;
      }
      if(result.id!==body.id||result.rev!==body.rev+1||result.plan.digest!==run.plan.digest)
        throw Error('观察记录已变化，请刷新后核对。');
      if(visible())closeModal();
      run=result;detail();
      $('chg-controls').scrollIntoView({block:'nearest'});
      toast(`已保存核对记录 · ${label(states,run.state)}`);
    }catch(error){
      if(!current(n))return;
      if(context!==workspace(state)){destroy();return toast('工作区已切换，请重新进入。',true)}
      if(action==='create'&&error.status===409)return editSelection(error.message+' 请重新预检。');
      if(run&&error.status===409){
        if(dialog&&visible())closeModal();
        const prior=context,key=run.id;
        await route();
        if(context===prior&&run?.id===key)toast(error.message,true);
        return;
      }
      if(!slot||!visible())return toast(error.message,true);
      if(form.elements.confirm)form.elements.confirm.checked=false;
      slot.textContent=error.message;
      slot.scrollIntoView({block:'nearest'});
    }finally{
      if(current(n)){form.inert=false;saving=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    const dialog=$('dialog'),form=dialog?.querySelector('.chg-modal');
    if(form&&dialog.open)closeModal();
    form?.remove();$('chg-board')?.remove();
    board=orders=selected=plan=run=context=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace(state);page=1;
    if(name!=='changes'||section&&section!=='new'&&section!=='detail'||(section==='detail'?!validId(id):!!id))
      throw Error('请从变更观察列表重新选择记录。');
    const data=await api('/api/changes');
    if(!current(n))return;
    check(data);
    for(const r of data.runs)validateRun(r,data.actor);
    board=data;
    if(section==='detail'){
      run=board.runs.find(r=>r.id===id);
      if(!run)throw Error('未找到此观察记录，请返回变更观察。');
    }else if(section==='new'&&manage()){
      const source=await api('/api/repairs');
      if(!current(n))return;
      check(board);
      if(source.scope!==board.scope||source.actor!==board.actor||source.team!==board.team||
          !Array.isArray(source.items)||source.items.some(o=>!validId(o?.id)||o.owner!==board.actor||!o.baseline)||
          new Set(source.items.map(o=>o.id)).size!==source.items.length)
        throw Error('工单工作区或记录已变化，请刷新后重新选择。');
      orders=source.items;selected=new Set();
    }
    $('main').innerHTML='<div id="chg-board"></div>';
    $('chg-board').addEventListener('input',edit);
    if(section==='new')return create();
    if(run)return detail();
    list();
  }
  return {show,click,submit,destroy};
}
