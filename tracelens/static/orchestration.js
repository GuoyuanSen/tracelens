import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const endpoint='/api/orchestration';
const specialists=['network','dns','endpoint','intel'];
const symbols={network:'collab',dns:'globe',endpoint:'monitor',intel:'intel',review:'shield'};
const shortNames={network:'网络',dns:'DNS',endpoint:'终端',intel:'情报',review:'复核'};
const presets=[
  ['综合研判','agent',specialists],
  ['网络与解析','globe',['network','dns']],
  ['终端与情报','monitor',['endpoint','intel']]
];
const states={draft:['草稿','outline'],running:['运行中','blue'],paused:['已暂停','orange'],
  completed:['已完成','green'],cancelled:['已取消','outline'],stale:['证据已变化','red']};
const metrics={total:['全部编排','playbooks'],running:['运行中','activity'],paused:['已暂停','clock'],
  completed:['已完成','check'],with_gaps:['有证据缺口','alert']};
const findings={supported:['证据支持','green'],suspicious:['可疑迹象','orange'],conflicted:['证据冲突','red'],insufficient:['证据不足','orange']};
const actions={create:'创建编排',start:'开始运行',next:'执行下一步',pause:'暂停',resume:'恢复运行',
  cancel:'取消编排',continuous:'连续执行',stale:'证据已变化',export:'导出脱敏报告'};
const transitions={draft:['start','cancel'],running:['next','continuous','pause','cancel'],paused:['resume','cancel']};
const limit=10;
const validId=s=>typeof s==='string'&&/^[a-f0-9]{32}$/.test(s);
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const unique=arr=>new Set(arr).size===arr.length;
const sameOrder=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
const validPlan=ids=>Array.isArray(ids)&&ids.length>=1&&ids.length<=4&&unique(ids)&&ids.every(id=>specialists.includes(id));
const gaps=r=>r.results.reduce((n,result)=>n+result.gaps.length,0);
const status=r=>badge(...states[r.state]);
const date=t=>positive(t)?stamp(t):'—';
const clip=s=>`<span class="orc-clip" title="${esc(s)}">${esc(s)}</span>`;
const short=s=>`<code title="${s}">${s.slice(0,12)}…</code>`;
const button=(action,label,cls='',attrs='')=>`<button type="button" data-action="orc-${action}" class="button small ${cls}" ${attrs}>${label}</button>`;
const refresh=button('refresh',icon('refresh'),'','aria-label="刷新编排" title="刷新编排"');
const footer=(label,cls='primary')=>`<div class="orc-error" role="alert"></div><div class="actions orc-submit">
  ${button('dismiss','返回')}<button class="button ${cls}" type="submit">${label}</button></div>`;
const empty=(title,body)=>`<div class="orc-empty">${icon('agent')}<h3>${title}</h3><p>${body}</p></div>`;
const workspace=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity.actor,s.identity.roles,s.permissions,
  s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const changed='工作区已切换，请刷新后重试。';
const invalid='编排记录不匹配，请刷新后核对。';

function validateRun(r,actor){
  if(!r||!validId(r.id)||r.owner!==actor||!positive(r.rev)||!validId(r.source_id)||!digest(r.basis)||
      typeof r.name!=='string'||typeof r.state!=='string'||!Object.hasOwn(states,r.state)||!Array.isArray(r.roles)||r.roles.at(-1)!=='review'||
      !validPlan(r.roles.slice(0,-1))||!Array.isArray(r.results)||!Array.isArray(r.history)||
      r.results.length>r.roles.length||(r.state==='completed')!==(r.results.length===r.roles.length)||
      (r.state==='draft'&&r.results.length))throw Error(invalid);
  for(const [i,result] of r.results.entries()){
    if(result?.role!==r.roles[i]||typeof result.summary!=='string'||!Array.isArray(result.gaps)||
        !Array.isArray(result.findings)||result.findings.some(f=>!f||!Array.isArray(f.refs)))throw Error(invalid);
  }
}
function validateResponse(result,actor,action,body,previous){
  validateRun(result,actor);
  const creation=action==='create',plan=creation?body:previous;
  if(result.source_id!==plan.source_id||result.basis!==plan.basis||result.name!==plan.name||
      !sameOrder(result.roles,creation?[...plan.roles,'review']:plan.roles))throw Error(invalid);
  if(creation){
    if(result.state!=='draft')throw Error(invalid);
    return;
  }
  const advanced=action==='next'&&result.state!=='stale',done=previous.results.length+Number(advanced);
  const target={start:'running',next:done===plan.roles.length?'completed':'running',pause:'paused',resume:'running',cancel:'cancelled'};
  if(result.id!==previous.id||result.rev!==previous.rev+1||result.results.length!==done||
      (result.state!==target[action]&&result.state!=='stale'))throw Error(invalid);
}
function download(markdown,id){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('没有可下载的脱敏报告。');
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  link.download='TraceLens-orchestration-'+id.slice(0,8)+'.md';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

export function createOrchestration({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,hash,board,roles,sources,run,order,selected,metric,page,saving,sequence,failure;
  const current=n=>n===epoch&&version===state.routeVersion&&location.hash===hash;
  const can=p=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(p));
  const manage=()=>board.can_manage===true&&can('investigate')&&can('automate');
  const canExport=()=>board.can_export===true&&can('export');
  const allowed=action=>run&&manage()&&transitions[run.state]?.includes(action);
  const roleName=id=>roles.get(id).name;
  const sourceName=r=>sources.get(r.source_id)?.name||'快照不可用 · #'+r.source_id.slice(0,8);
  const path=ids=>ids.map(roleName).join(' → ');
  const mount=html=>{$('orc-board').innerHTML=html};
  function check(data){
    if(context!==workspace(state)||typeof data.scope!=='string'||!data.actor||data.team!==!!state.account||
        data.demo!==(state.config.mode==='demo'))throw Error(changed);
    checkWorkspace(state,data.scope,data.actor);
  }
  function header(title,tools){
    return `<div class="orc-line orc-head"><div><div class="actions"><h1>${title}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>仅分析当前工作区的已有快照，不主动取证，不调用外部模型，不执行变更。</p></div>
      <div class="actions">${tools}</div></div>`;
  }

  function overview(){
    const totals=Object.entries(metrics).map(([k,[title,symbol]])=>
      `<button type="button" data-action="orc-metric" data-key="${k}" aria-pressed="${metric===k}">
        ${icon(symbol)}<span>${title}</span><strong>${esc(board.metrics[k])}</strong></button>`).join('');
    const choices=presets.map(([title,symbol,ids],i)=>`<button type="button" class="orc-preset" data-action="orc-preset" data-index="${i}">
      ${icon(symbol)}<b>${title}</b><small>${ids.length+1} 步</small>
      <span title="${esc(path([...ids,'review']))}">${[...ids,'review'].map(id=>shortNames[id]).join(' → ')}</span>${icon('chevron')}</button>`).join('');
    const picker=manage()&&sources.size?`<section class="orc-presets" aria-label="预置组合">${choices}</section>`:'';
    return `<section class="panel orc-metrics" aria-label="编排概览">${totals}</section>${picker}`;
  }
  function list(){
    const create=manage()&&sources.size?button('new',icon('plus')+' 新建编排','primary'):'';
    const hint=!sources.size?`<p class="orc-notice">暂无可用快照。请在<a href="#cases">调查档案</a>核对当前账号和来源下已有的成功快照。
      ${!board.demo&&manage()&&(!state.account||can('configure'))?'也可从<a href="#settings">连接设置</a>进入合成演练。':''}</p>`:'';
    const filters=`<form id="orc-filter" class="actions" autocomplete="off">
      <input name="q" type="search" aria-label="搜索编排" placeholder="编排名称或快照" maxlength="160">
      <select name="status" aria-label="编排状态"><option value="">全部状态</option>
        ${Object.entries(states).map(([k,[s]])=>`<option value="${k}">${s}</option>`).join('')}</select>
      ${button('reset','重置','ghost')}</form>`;
    mount(header('Agent 编排',refresh+create)+overview()+hint+
      `<section class="panel orc-list"><div class="orc-line orc-toolbar"><h2>我的编排</h2>${filters}</div>
        <div id="orc-rows"></div></section>`);
    $('orc-filter').addEventListener('input',e=>{
      if(!active(e.target))return;
      if(e.target.name==='status'&&metric!=='with_gaps')metric=e.target.value||'total';
      page=1;rows();
    });
    rows();
  }
  function row(r){
    const href='#orchestration/detail/'+r.id,n=r.results.length,total=r.roles.length;
    const hint=r.state==='running'?'下一步 · '+roleName(r.roles[n]):path(r.roles);
    return `<tr><td><a class="orc-name" href="${href}">${clip(r.name)}</a><small>${clip(sourceName(r))}</small></td>
      <td>${status(r)}</td><td><div class="orc-progress"><progress max="${total}" value="${n}" aria-label="已完成步骤"></progress>
        ${n} / ${total}</div><small>${clip(hint)}</small></td>
      <td>${gaps(r)?badge(gaps(r)+' 项','orange'):n?'0':'—'}</td>
      <td>${date(r.updated)}</td><td><a href="${href}" aria-label="查看 ${esc(r.name)} 的详情">详情</a></td></tr>`;
  }
  function rows(){
    const f=$('orc-filter').elements,q=f.q.value.trim().toLowerCase();
    const list=board.runs.filter(r=>(!f.status.value||r.state===f.status.value)&&(metric!=='with_gaps'||gaps(r))&&
      [r.name,sourceName(r),r.id].some(v=>v.toLowerCase().includes(q)));
    const pages=Math.max(1,Math.ceil(list.length/limit));
    page=Math.max(1,Math.min(pages,page));
    for(const b of $('orc-board').querySelectorAll('[data-action=orc-metric]'))
      b.setAttribute('aria-pressed',String(b.dataset.key===metric));
    $('orc-rows').innerHTML=list.length?`<div class="table-wrap"><table class="orc-table" aria-label="我的编排">
      <thead><tr><th>编排名称 / 快照</th><th>状态</th><th>执行进度</th><th>证据缺口</th><th>最近更新</th><th>操作</th></tr></thead>
      <tbody>${list.slice((page-1)*limit,page*limit).map(row).join('')}</tbody></table></div>
      <div class="orc-line orc-pager"><span role="status">共 ${list.length} 条</span><div class="actions">
        ${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${button('more','下一页','',page===pages?'disabled':'')}</div></div>`:
      board.runs.length?empty('没有匹配的编排','请调整搜索条件或重置筛选。'):
      empty('暂无编排',!manage()?'当前账号仅可查看已有编排。':sources.size?'选择上方预置组合或新建编排，核对快照与角色顺序后保存草稿。':'有可用快照后即可新建编排。');
  }

  function openForm(action,title,body,label){
    modal(title,`<form id="orc-${action}" class="orc-modal" autocomplete="off">
      ${body}${footer(label,action==='cancel'?'stop':'primary')}</form>`);
    const form=$('orc-'+action);
    form.closest('dialog').addEventListener('close',()=>form.remove(),{once:true});
    return form;
  }
  function create(index){
    order=[...presets[index][2]];
    const options=board.sources.map(s=>`<option value="${s.id}">${esc(s.name)} · ${date(s.observed)}</option>`).join('');
    const controls=presets.map(([title],i)=>button('choose',title,'',`data-index="${i}"`)).join('');
    const choices=specialists.map(id=>`<label class="check" title="${esc(roles.get(id).description)}">
        <input type="checkbox" name="roles" value="${id}">${esc(roleName(id))}</label>`).join('');
    const form=openForm('create','新建编排',`<div class="orc-fields">
      <label class="field">编排名称<input name="name" required maxlength="80" placeholder="例如 财务终端外联复核"></label>
      <label class="field">证据来源<select name="source_id" required>${options}</select></label></div>
      <p id="orc-source"></p><div class="orc-line"><b>预置组合</b><div class="actions">${controls}</div></div>
      <div class="orc-choices">${choices}</div>
      <div><div class="orc-line"><b>执行顺序</b><small>选择 1 至 4 个分析角色，最后固定复核</small></div>
        <ol id="orc-order" aria-live="polite"></ol></div>
      <label class="check"><input type="checkbox" name="confirm" required>我已核对快照和执行顺序，确认创建草稿。创建后需手动开始。</label>`,'确认创建');
    function source(){
      const s=sources.get(form.elements.source_id.value);
      $('orc-source').innerHTML=`${icon('sources')} ${esc(s.name)} · ${s.count} 条记录 · 快照摘要 ${short(s.basis)}`;
    }
    form.addEventListener('input',e=>{
      const t=e.target;
      if(!active(t)||t.name==='confirm')return;
      invalidate(form);
      if(t.name==='roles'){
        order=t.checked?[...order,t.value]:order.filter(id=>id!==t.value);
        renderOrder();
      }
      if(t.name==='source_id')source();
    });
    source();renderOrder();form.elements.name.focus();
  }
  function invalidate(form){
    form.elements.confirm.checked=false;
    form.querySelector('.orc-error').textContent='';
  }
  function renderOrder(){
    const form=$('orc-create');
    for(const b of form.querySelectorAll('[data-action=orc-choose]'))
      b.setAttribute('aria-pressed',String(sameOrder(order,presets[b.dataset.index][2])));
    for(const el of form.querySelectorAll('[name=roles]'))el.checked=order.includes(el.value);
    $('orc-order').innerHTML=[...order,'review'].map((id,i)=>{
      const role=roles.get(id);
      const move=(action,label,disabled)=>button(action,icon('chevron'),'ghost',
        `data-role="${id}" aria-label="${label}${esc(role.name)}" title="${label}" ${disabled?'disabled':''}`);
      return `<li><span class="orc-number">${i+1}</span><b>${esc(role.name)}</b><small>${esc(role.description)}</small>
        <div class="actions">${id==='review'?badge('固定末步','green'):move('up','上移',!i)+move('down','下移',i===order.length-1)}</div></li>`;
    }).join('');
  }
  function reorder(button,action){
    const {index,role}=button.dataset;
    if(action==='choose')order=[...presets[index][2]];
    else{
      const i=order.indexOf(role),j=i+(action==='up'?-1:1);
      if(i<0||!order[j])return;
      [order[i],order[j]]=[order[j],order[i]];
    }
    invalidate($('orc-create'));renderOrder();
    if(role){
      const buttons=[...$('orc-order').querySelectorAll(`button[data-role="${role}"]:not(:disabled)`)];
      (buttons.find(b=>b.dataset.action===button.dataset.action)||buttons[0])?.focus();
    }
  }

  function controls(){
    if(failure)return button('refresh','刷新并核对','primary');
    if(sequence)return `<div class="actions" role="status"><span>${sequence.stopped?'当前步骤结束后停止':'连续执行中 · 离开本页即停止'}</span>
      ${sequence.stopped?'':button('stop','停止连续执行')}</div>`;
    if(saving)return '<span role="status">正在核对编排记录…</span>';
    const order=['cancel','pause','continuous','resume','start','next'];
    return order.filter(allowed).map(a=>button(a,actions[a],a==='cancel'?'ghost':['start','next','resume'].includes(a)?'primary':'')).join('');
  }
  function summary(){
    const r=run,s=sources.get(r.source_id),done=r.results.length;
    const unavailable=!s||s.basis!==r.basis,ended=['completed','cancelled','stale'].includes(r.state);
    const hint=r.state==='stale'?'快照已变化或不可用，本次编排已停止。需要继续时，请核对来源并新建编排。':
      unavailable?'原快照已变化或不可用，已有结果仅供回放。':'';
    const info=!unavailable?`${s.count} 条记录 · ${date(s.observed)} · `:'';
    return `<section class="panel orc-summary">
      <div class="orc-line"><div class="actions"><h2>${esc(r.name)}</h2>${status(r)}</div>
        <small>版本 ${r.rev} · 更新于 ${date(r.updated)}</small></div>
      <p>${icon('sources')} ${esc(sourceName(r))} <small>${info}快照摘要 ${short(r.basis)}</small></p>
      ${hint?`<p class="orc-notice">${hint}</p>`:''}
      ${failure?`<p class="orc-error" role="alert">${esc(failure)} 请刷新核对最新进度后再操作。</p>`:''}
      <div class="orc-line orc-controls"><div class="actions" role="status"><b>已完成 ${done} / ${r.roles.length} 步</b>
        ${gaps(r)?badge(gaps(r)+' 项证据缺口','orange'):''}
        ${ended?'':`<span>${r.state==='draft'?'首步':'下一步'} · ${esc(roleName(r.roles[done]))}</span>`}</div>
        <div class="actions">${controls()}</div></div></section>`;
  }
  function steps(){
    return run.roles.map((id,i)=>{
      const result=run.results[i],next=!result&&i===run.results.length&&['draft','running','paused'].includes(run.state);
      const hint=result?result.findings.length+' 条发现 · '+result.gaps.length+' 项缺口':
        next?'下一步':['cancelled','stale'].includes(run.state)?'未执行':'等待执行';
      return `<li class="${result?'orc-done':next?'orc-next':''}">
        <button type="button" data-action="orc-step" data-index="${i}" aria-pressed="${selected===i}" aria-controls="orc-result">
          <span class="orc-number">${result?icon('check'):i+1}</span>
          <span><b>${esc(roleName(id))}</b><small>${hint}</small></span>${icon('chevron')}</button></li>`;
    }).join('');
  }
  function resultPanel(){
    const id=run.roles[selected],result=run.results[selected];
    const title=`<div class="orc-line"><div class="actions">${icon(symbols[id])}<h2>第 ${selected+1} 步 · ${esc(roleName(id))}</h2></div>
      ${result?badge('已完成','green'):badge('未执行','outline')}</div>`;
    if(!result)return title+`<p>${esc(roles.get(id).description)}</p>`+
      empty('尚无分析结果',run.state==='draft'&&manage()?'开始运行后，选择执行下一步或连续执行。':'已执行的步骤可随时回放。');
    const items=result.findings.map(f=>{
      const mark=Object.hasOwn(findings,f.status)?badge(...findings[f.status]):badge(f.status,'outline');
      return `<li>${mark}<div><p>${esc(f.text)}</p>${f.refs.length?`<div class="orc-refs"><small>证据引用</small>
        ${f.refs.map(ref=>`<code>${esc(ref)}</code>`).join('')}</div>`:''}</div></li>`;
    }).join('');
    return title+`<p class="orc-description">${esc(result.summary)}</p>
      <div><h3>分析发现 · ${result.findings.length}</h3>
      ${items?`<ul class="orc-findings">${items}</ul>`:'<p>本步暂无发现。</p>'}</div>
      <div class="${result.gaps.length?'orc-notice':''}"><h3>证据缺口 · ${result.gaps.length}</h3>
        ${result.gaps.length?`<ul>${result.gaps.map(g=>`<li>${esc(g)}</li>`).join('')}</ul>`:'<p>本步未记录缺口。</p>'}</div>`;
  }
  function history(){
    let step=0;
    const events=run.history.map(h=>{
      const i=h.action==='next'?step++:-1;
      const label=Object.hasOwn(actions,h.action)?actions[h.action]:'记录更新';
      const link=i>=0&&run.results[i]?button('step','回放 · '+esc(roleName(run.roles[i])),'ghost',`data-index="${i}"`):'';
      return `<li><small>${date(h.at)}</small><b>${label}</b><span>${esc(h.actor)}</span><span>${link}${esc(h.note)}</span></li>`;
    });
    return `<section class="panel orc-history"><div class="orc-line"><h2>操作记录</h2>
      <small>共 ${events.length} 条 · 时间按本机时区显示</small></div>
      <ol>${events.reverse().join('')}</ol></section>`;
  }
  function detail(){
    const back='<a class="button small" href="#orchestration">返回编排列表</a>';
    const tools=back+(saving||failure?'':refresh+(canExport()?button('export',icon('download')+' 导出脱敏报告'):''));
    mount(header('编排详情',tools)+summary()+`<div class="orc-columns">
      <section class="panel orc-steps"><h2>步骤回放</h2><ol>${steps()}</ol></section>
      <section class="panel orc-result" id="orc-result" aria-live="polite">${resultPanel()}</section></div>`+history());
  }
  function replay(index,fromHistory){
    if(!run.roles[index])return;
    selected=index;
    for(const b of $('orc-board').querySelectorAll('.orc-steps button'))b.setAttribute('aria-pressed',String(+b.dataset.index===selected));
    $('orc-result').innerHTML=resultPanel();
    if(fromHistory)$('orc-result').scrollIntoView({block:'start'});
  }
  function confirm(action){
    const remaining=run.roles.slice(run.results.length);
    const hints={continuous:`按顺序执行剩余 ${remaining.length} 步，直至复核完成。离开本页、切换标签页或遇错将停止后续步骤，已提交的步骤可能完成。`,
      cancel:'取消后将保留已有结果和操作记录，不能恢复运行。',pause:'已完成的步骤会保留，恢复后仍需手动选择执行方式。'};
    const content=action==='continuous'?`<p class="orc-description">${esc(path(remaining))}</p>`:
      '<label class="field">操作说明（选填）<textarea name="note" rows="2" maxlength="500" placeholder="请勿填写敏感信息"></textarea></label>';
    openForm(action,actions[action],`<div class="actions"><b>${esc(run.name)}</b>${status(run)}</div>
      <p>${hints[action]}</p>${content}`,'确认'+actions[action]);
  }

  function stop(){
    if(!sequence||sequence.stopped)return;
    sequence.stopped=true;
    if(current(epoch)&&context===workspace(state))detail();
  }
  function onVisibility(){if(document.hidden)stop()}
  function active(node){
    if(!board||!current(epoch)||!node.isConnected||!node.closest('#orc-board,dialog[open] .orc-modal'))return false;
    if(context!==workspace(state)){destroy();toast(changed,true);return false}
    check(board);
    return true;
  }
  function click(btn){
    if(!active(btn))return;
    const {action,key,index}=btn.dataset,name=action.slice(4);
    if(name==='dismiss')return closeModal();
    if(name==='stop')return stop();
    if(saving)return;
    if(name==='refresh')return route();
    if(!run){
      if(name==='prev'||name==='more'){
        page+=name==='more'?1:-1;rows();$('orc-filter').scrollIntoView({block:'nearest'});return;
      }
      if(name==='metric'||name==='reset'){
        const f=$('orc-filter');
        if(name==='reset')f.reset();
        metric=name==='reset'||key===metric?'total':key;
        f.elements.status.value=['total','with_gaps'].includes(metric)?'':metric;
        page=1;return rows();
      }
      if(!manage()||!sources.size)return;
      if(name==='new'||name==='preset')return create(index||0);
      if(['up','down','choose'].includes(name)&&btn.closest('#orc-create'))return reorder(btn,name);
      return;
    }
    if(name==='step')return replay(Number(index),!!btn.closest('.orc-history'));
    if(failure)return;
    if(name==='export'&&canExport())return send(name);
    if(!allowed(name))return;
    if(['continuous','cancel','pause'].includes(name))return confirm(name);
    return send(name);
  }
  function submit(form,values){
    if(!active(form)||saving||failure)return;
    const action=form.id.slice(4);
    if(action==='filter'){page=1;return rows()}
    if(!manage())return;
    const slot=form.querySelector('.orc-error');
    if(action==='create'&&!run){
      const source=sources.get(values.source_id),name=values.name.trim();
      if(!name||name.length>80)slot.textContent='请填写 80 字以内的编排名称。';
      else if(!source)slot.textContent='请重新选择可用的快照。';
      else if(!validPlan(order))slot.textContent='请选择 1 至 4 个不同的分析角色。';
      else if(!form.elements.confirm.checked)slot.textContent='请核对并确认编排内容。';
      else return send(action,form,{name,source_id:source.id,basis:source.basis,roles:[...order]});
    }else if(allowed(action)&&['pause','cancel','continuous'].includes(action)){
      const note=values.note?.trim();
      return send(action,form,note?{note}:{});
    }
  }
  async function send(action,form,extra={}){
    const n=epoch,create=action==='create',continuous=action==='continuous',exporting=action==='export';
    const op=continuous?'next':action;
    const visible=()=>form?.isConnected&&form.closest('dialog')?.open;
    saving=true;
    if(create){
      form.querySelector('.orc-error').textContent='';
      form.inert=true;
    }else{
      if(form)closeModal();
      if(continuous)sequence={stopped:false};
      detail();
    }
    try{
      // Only an explicit continuous request may schedule another role. Each reply
      // must advance exactly one step of the same plan before we reuse its revision.
      do{
        if(!current(n))return;
        check(board);
        if(continuous&&(document.hidden||sequence.stopped||!allowed('next')))break;
        const body={scope:board.scope,...(create?{}:{id:run.id,rev:run.rev}),...extra};
        if(!exporting)body.confirm=true;
        const result=await api(endpoint+'/'+op,body);
        if(!current(n))return;
        check(board);
        if(exporting)return download(result.markdown,body.id);
        validateResponse(result,board.actor,op,body,run);
        if(create){
          if(visible()){closeModal();location.hash='orchestration/detail/'+result.id}
          else toast('草稿已创建，请刷新列表查看。');
          return;
        }
        run=result;selected=Math.max(0,run.results.length-1);
        if(!continuous||run.state!=='running'||sequence.stopped)break;
        detail();
        await new Promise(resolve=>setTimeout(resolve,400));
      }while(continuous);
      if(!current(n))return;
      check(board);
      if(run.state==='stale')toast('证据快照已变化，执行已停止。',true);
      else if(continuous&&run.state==='running')toast('连续执行已停止，可手动继续。');
      else toast(actions[action]+' · '+states[run.state][0]);
    }catch(error){
      if(!current(n))return;
      if(context!==workspace(state)){destroy();return toast(changed,true)}
      if(create&&visible()){
        invalidate(form);
        const slot=form.querySelector('.orc-error');
        slot.textContent=error.message;slot.scrollIntoView({block:'nearest'});
      }else{
        const message=(continuous?'连续执行已停止。':'')+error.message;
        if(!create&&!exporting)failure=message;
        toast(message,true);
      }
    }finally{
      if(current(n)){
        sequence=null;saving=false;
        if(create)form.inert=false;
        else detail();
      }
    }
  }
  function destroy(){
    epoch++;saving=false;sequence=failure=null;
    document.removeEventListener('visibilitychange',onVisibility);
    const form=$('dialog')?.querySelector('.orc-modal');
    if(form?.closest('dialog').open)closeModal();
    form?.remove();$('orc-board')?.remove();
    board=roles=sources=run=order=context=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace(state);hash=location.hash;
    if(name!=='orchestration'||(section?section!=='detail'||!validId(id):!!id)||
        hash!==(section?'#orchestration/detail/'+id:'#orchestration'))throw Error('请从编排列表重新选择记录。');
    let data;
    try{data=await api(endpoint)}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    check(data);
    if(!Array.isArray(data.sources)||!Array.isArray(data.runs)||!Array.isArray(data.roles)||
        Object.keys(metrics).some(key=>!Number.isSafeInteger(data.metrics?.[key])||data.metrics[key]<0)||
        data.sources.some(s=>!validId(s.id)||!digest(s.basis)||typeof s.name!=='string'||!Number.isSafeInteger(s.count)||s.count<0)||
        !unique(data.sources.map(s=>s.id))||!unique(data.runs.map(r=>r.id)))throw Error(invalid);
    for(const r of data.runs)validateRun(r,data.actor);
    roles=new Map(data.roles.map(r=>[r.id,r]));
    if(!unique(data.roles.map(r=>r.id))||[...specialists,'review'].some(id=>typeof roles.get(id)?.name!=='string'))throw Error('分析角色不完整，请刷新后重试。');
    if(section){
      run=data.runs.find(r=>r.id===id);
      if(!run)throw Error('未找到当前账号的编排记录，请返回编排列表。');
    }
    board=data;sources=new Map(data.sources.map(s=>[s.id,s]));
    $('main').innerHTML='<div id="orc-board"></div>';
    if(run){
      document.addEventListener('visibilitychange',onVisibility);
      selected=Math.max(0,run.results.length-1);return detail();
    }
    page=1;metric='total';list();
  }
  return {show,click,submit,destroy};
}
