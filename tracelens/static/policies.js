import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const scenarios={
  direct:{icon:'shield',ids:['order_id'],samples:{clear:'新报告核对通过',old:'复用旧报告',unobserved:'无后续观测'}},
  incident:{icon:'playbooks',ids:['run_id','order_id'],samples:{recurrence:'审批后确认复发'}},
  exception:{icon:'clock',ids:['exception_id'],samples:{accepted:'有期风险接受',expired:'例外到期'}}
};
const fields={order_id:'整改工单 ID',run_id:'剧本执行 ID',exception_id:'例外申请 ID'};
const investigation=['case','work','approval'],repair=['report','order','receipt','verify','close','follow'];
const risk=['materials','votes','grant'],nodes=[...investigation,...repair,...risk];
const required={direct:repair,incident:[...investigation,...repair],exception:['report',...risk]};
const states={ok:['已核对','green'],missing:['缺失','orange'],expired:['过期','orange'],
  conflict:['冲突','red'],denied:['无权限','red'],na:['不适用','outline']};
const outcomes={clear:'新报告明确不受影响',confirmed:'已确认复发，仍需整改',dismissed:'本次复发已人工排除',
  exception:'例外依据齐全，未认定修复',unknown:'尚有必要证据待核实'};
const record=/^[a-f0-9]{32}$/,digest=/^[a-f0-9]{64}$/;
const path=/^(?:cases|desk(?:\/(?:mine|review))?|repairs|recurrences|case\/[a-f0-9]{32}\/timeline\/[a-f0-9]{32}|(?:desk\/task|playbooks\/run|(?:vulns|repairs|recurrences|exceptions)\/detail)\/[a-f0-9]{32})$/;
const validTime=t=>Number.isSafeInteger(t)&&t>0&&t<1e10;
const validText=t=>typeof t==='string'&&t.length>0;
const same=(a,b)=>Array.isArray(a)&&a.length===b.length&&a.every((x,i)=>x===b[i]);
const context=s=>JSON.stringify([s.token,s.account,s.session,s.org_id,s.tenant,s.identity.actor,s.identity.scope,
  s.identity.lead,s.identity.admin,s.identity.roles,s.permissions,s.config.mode,s.config.instance,s.config.tdp_url,s.config.offline]);
const invalid='工作区、规则或核对依据已变化，请刷新后重试。';

function check(state,d,board){
  if(!validText(d?.scope)||d.demo!==(d.scope==='demo://tracelens/training-v1')||d.demo!==(state.config.mode==='demo')||
      d.team!==Boolean(state.account)||d.tenant!==(state.tenant||state.org_id||'')||!digest.test(d.access)||
      !validTime(d.now)||!validText(d.version)||board&&['actor','scope','access','version'].some(k=>d[k]!==board[k]))throw Error(invalid);
  checkWorkspace(state,d.scope,d.actor);
}
function validateBoard(d){
  if(!validText(d.effective)||nodes.some(k=>!validText(d.titles?.[k])))throw Error(invalid);
  for(const [scene,config] of Object.entries(scenarios)){
    const rule=d.rules?.[scene];
    if(!validText(rule?.title)||!validText(rule.applies)||!same(rule.fields,config.ids)||!same(rule.required,required[scene]))throw Error(invalid);
  }
  for(const key of Object.keys(fields)){
    if(!Array.isArray(d.recent?.[key])||d.recent[key].some(r=>!record.test(r.id)||!validTime(r.at)))throw Error(invalid);
  }
}
function validateResult(d,board,payload){
  const {scenario,selection,basis}=payload;
  const validLink=p=>p===''||!selection.sample&&typeof p==='string'&&path.test(p);
  if(d.scenario!==scenario||d.mode!==(selection.sample||'records')||!digest.test(d.basis)||
    d.comparison!==(!basis?'initial':basis===d.basis?'same':'changed')||
    !d.selection||Object.keys(d.selection).length!==Object.keys(selection).length||
    Object.keys(selection).some(k=>d.selection[k]!==selection[k])||
    !Array.isArray(d.steps)||!same(d.steps.map(s=>s.key),nodes)||
    d.steps.some(s=>s.title!==board.titles[s.key]||!Object.hasOwn(states,s.state)||!validText(s.reason)||!validLink(s.path)||
      (s.state==='na')===required[scenario].includes(s.key))||
    !Array.isArray(d.timeline)||d.timeline.some(e=>!validTime(e.at)||e.at>d.now||!validText(e.title)||!validLink(e.path))||
    !Number.isSafeInteger(d.revision)||d.revision<1||!Object.hasOwn(outcomes,d.outcome)||
    d.complete!==d.steps.every(s=>['ok','na'].includes(s.state))||d.complete===(d.outcome==='unknown')||
    (scenario==='exception'?(!validTime(d.until)||!validTime(d.review_at)||!validText(d.kind)||d.complete&&d.outcome!=='exception'):
      (!Number.isSafeInteger(d.round)||d.round<1||d.outcome==='exception')))throw Error(invalid);
}
const link=(p,title)=>p?`<a href="#${esc(p)}" target="_blank" rel="noopener noreferrer">${esc(title)} ↗</a>`:esc(title);
const source=d=>d.demo?'合成演练台账':d.scope==='local://offline'?'本机离线库':'授权工作区';

function header(d){
  return `<div class="page-heading"><div><div class="actions"><h1>场景验收</h1>${badge(source(d),d.demo?'orange':'blue')}</div>
    <p class="subtitle">按场景核对已留存的证据。只读查询不会变更业务状态或发出通知。</p></div>
    <div class="actions"><a class="button" href="${location.hash.startsWith('#policies/order/')?'#journey/order/'+location.hash.split('/')[2]:'#journey'}">核对完整调查链</a><button class="button" data-action="pav-refresh">${icon('refresh')} 刷新来源</button></div></div>
    <section class="panel pav-entry" aria-label="验收场景">
      <div class="pav-scenes">${Object.entries(scenarios).map(([key,s])=>`
        <button type="button" data-action="pav-scene" data-scene="${key}" aria-pressed="false">
          <span>${icon(s.icon)}<strong>${esc(d.rules[key].title)}</strong><small>${required[key].length} 项必核</small></span>
          ${esc(d.rules[key].applies)}</button>`).join('')}</div>
      <div id="pav-input"></div>
    </section>
    <div id="pav-output" aria-live="polite"></div>
    <details id="pav-history" class="panel" hidden><summary>本页历史复核</summary><div></div></details>`;
}

function form(d,scene){
  const s=scenarios[scene];
  return `<form id="pav-query">${s.ids.map(k=>`<label>${fields[k]}
    <input id="pav-${k}" name="${k}" list="pav-options-${k}" autocomplete="off" spellcheck="false" required
      pattern="[a-f0-9]{32}" maxlength="32" placeholder="选择最近记录或粘贴 32 位编号">
    <datalist id="pav-options-${k}">${d.recent[k].map(r=>`<option value="${esc(r.id)}">${stamp(r.at)}</option>`).join('')}</datalist>
    </label>`).join('')}<button class="button primary" type="submit">${icon('search')} 只读核对</button></form>
    <div class="pav-samples actions"><strong>合成演练</strong>
      ${Object.entries(s.samples).map(([key,label])=>`<button class="button small" data-action="pav-sample" data-sample="${key}">${label} ${icon('arrow')}</button>`).join('')}
      <small>独立模拟，不使用输入的编号</small></div>`;
}

function ruleInfo(d,scene){
  return `<div class="pav-rule"><div class="actions"><h2>${icon('shield')} ${esc(d.rules[scene].title)}</h2>
    ${badge('规则 v'+d.version,'outline')}${badge('已生效','green')}</div><p>${esc(d.effective)}</p></div>`;
}
function guide(d,scene){
  const keys=required[scene];
  return `<section class="panel pav-guide">${ruleInfo(d,scene)}
    <div class="pav-criteria"><h3>必核证据</h3><ol>${keys.map(k=>`<li>${esc(d.titles[k])}</li>`).join('')}</ol></div>
    <p>不适用　${nodes.filter(k=>!keys.includes(k)).map(k=>esc(d.titles[k])).join('、')}</p></section>`;
}

function report(d,board){
  const active=d.steps.filter(s=>s.state!=='na'),excluded=d.steps.filter(s=>s.state==='na');
  const done=active.filter(s=>s.state==='ok').length,first=active.find(s=>s.state!=='ok');
  const sample=d.mode!=='records';
  const alert=!d.complete||d.outcome==='confirmed';
  const comparison={same:'复核一致 · 依据与上次相同',changed:'复核有变化 · 已按最新依据重算',initial:''}[d.comparison];
  const info=d.scenario==='exception'?`${esc(d.kind)} · 复核 ${stamp(d.review_at)} · 到期 ${stamp(d.until)}`:`第 ${d.round} 轮`;
  const boundary=d.scenario==='exception'?'风险接受仅代表有期授权，不能作为修复或风险消除的依据。':'仅核对过程与报告一致性。没有新观测不能证明风险消除。';
  return `<section class="panel pav-summary" data-alert="${alert}">
    <div class="pav-total"><strong>${done}</strong> / ${active.length}<small>必核项已核对</small></div>
    <div><div class="actions">${badge(sample?'内存模拟 · '+scenarios[d.scenario].samples[d.mode]:source(d),sample||d.demo?'orange':'blue')}
      <h2>${outcomes[d.outcome]}</h2></div>
      <p>${first?'优先核对　'+link(first.path,first.title)+' · '+states[first.state][0]+'。':''}${boundary}</p>
      <small>${info} · 记录修订 ${d.revision} · 核对时间 ${stamp(d.now)}</small>
      ${comparison?`<p class="pav-comparison">${comparison}</p>`:''}</div>
    <button class="button" data-action="pav-recheck">${icon('refresh')} 重新复核</button>
  </section>
  <div class="pav-grid"><section class="panel">
    <div class="panel-header"><h2>${icon('desk')} 核对依据</h2>
      ${first?'<button class="button small" data-action="pav-filter" aria-pressed="false">只看待核项</button>':''}</div>
    <ol class="pav-steps">${active.map((s,i)=>`<li data-key="${s.key}" data-state="${s.state}">
      <span class="pav-index">${String(i+1).padStart(2,'0')}</span>
      <div><div class="actions"><h3>${esc(s.title)}</h3>${badge(...states[s.state])}</div><p>${esc(s.reason)}</p></div>
      ${s.path?link(s.path,'原记录'):''}</li>`).join('')}</ol>
    <details class="pav-excluded"><summary>不适用 · ${excluded.length} 项</summary>
      ${excluded.map(s=>`<p data-state="na"><strong>${esc(s.title)}</strong>　${esc(s.reason)}</p>`).join('')}</details>
    </section>
    <aside><section class="panel pav-meta">${ruleInfo(board,d.scenario)}
      <small>本次依据摘要 · SHA-256</small><code>${d.basis}</code></section>
      <section class="panel"><div class="panel-header"><h2>${icon('clock')} ${sample?'演练':'原始'}时间线</h2></div>
      <ol class="pav-timeline">${d.timeline.map(e=>`<li><time>${stamp(e.at)}</time><div>${link(e.path,e.title)}</div></li>`).join('')||
        '<li>暂无可靠时间记录</li>'}</ol></section></aside></div>`;
}

export function createPolicies({state,api,toast,route}){
  let root,board,output,scene,workspace,hash,version,last,history=[],epoch=0;
  function destroy(){
    epoch++;
    root?.remove();
    history=[];
    root=board=output=last=null;
  }
  function current(token){
    if(token!==epoch||hash!==location.hash||version!==state.routeVersion)return false;
    if(workspace!==context(state)){
      destroy();
      toast(invalid,true);
      return false;
    }
    return true;
  }
  function reset(){
    epoch++;
    last=null;
    output.innerHTML=guide(board,scene);
  }
  function select(key,values={}){
    scene=key;
    for(const b of root.querySelectorAll('[data-scene]'))b.setAttribute('aria-pressed',String(b.dataset.scene===key));
    root.querySelector('#pav-input').innerHTML=form(board,key);
    const query=root.querySelector('#pav-query');
    for(const k of scenarios[key].ids)query.elements[k].value=values[k]||'';
    query.oninput=reset;
    reset();
  }
  function recordReview(data){
    const {selection,scenario,basis,now,version}=data;
    last={selection,scenario,basis,now,version};
    history=[last,...history.filter(x=>x.basis!==basis)].slice(0,6);
    const panel=root.querySelector('#pav-history');
    panel.hidden=false;
    panel.querySelector('div').innerHTML=`<p>本页最多保留六份核对索引。复核将重读原件，离开页面即清空。</p>
      ${history.map((h,i)=>`<div class="pav-previous">
        <time>${stamp(h.now)}</time><strong>${esc(board.rules[h.scenario].title)} · v${esc(h.version)}</strong>
        <span>${h.selection.sample?'模拟 · '+scenarios[h.scenario].samples[h.selection.sample]:
          Object.values(h.selection).map(k=>esc(k.slice(0,8))).join(' / ')}</span>
        <code>${h.basis.slice(0,12)}</code><button class="button small" data-action="pav-history" data-index="${i}">复核此项</button>
      </div>`).join('')}`;
  }
  async function request(selection,prior){
    const token=++epoch;
    const {scope,actor,access,version}=board;
    const payload={scope,actor,access,version,scenario:scene,selection};
    if(prior)payload.basis=prior.basis;
    last=null;
    output.innerHTML='<p class="pav-loading" role="status">正在读取原始依据…</p>';
    try{
      const data=await api('/api/policies/query',payload);
      if(!current(token))return;
      check(state,data,board);
      validateResult(data,board,payload);
      output.innerHTML=report(data,board);
      recordReview(data);
    }catch(error){
      if(!current(token))return;
      if(error.status===403||error.status===409||error.message===invalid){
        board.recent={order_id:[],run_id:[],exception_id:[]};
        select(scene);
        history=[];
        root.querySelector('#pav-history').hidden=true;
        root.querySelector('#pav-history div').replaceChildren();
      }
      output.innerHTML=`<div class="callout error" role="alert">${esc(error.message)}</div>`;
    }
  }
  async function show(page,section,id){
    destroy();
    hash=location.hash;
    const linked=section==='order'&&record.test(id)&&hash==='#policies/order/'+id;
    if(page!=='policies'||hash!=='#policies'&&!linked)throw Error('请从运营分析重新打开场景验收。');
    version=state.routeVersion;
    workspace=context(state);
    const token=epoch;
    let data;
    try{data=await api('/api/policies')}catch(error){if(current(token))throw error;return}
    if(!current(token))return;
    check(state,data);
    validateBoard(data);
    board=data;
    root=document.createElement('div');
    root.id='pav-board';
    root.innerHTML=header(data);
    output=root.querySelector('#pav-output');
    root.onclick=e=>{if(e.target.closest('a')&&!current(epoch))e.preventDefault()};
    select('direct',linked?{order_id:id}:{});
    document.getElementById('main').replaceChildren(root);
    if(linked)await request({order_id:id});
  }
  async function click(button){
    if(!root?.contains(button)||!current(epoch))return;
    const {action,scene:key,sample,index}=button.dataset;
    if(action==='pav-refresh')return route();
    if(action==='pav-scene'&&Object.hasOwn(scenarios,key)){
      const order_id=root.querySelector('#pav-order_id')?.value;
      return select(key,{order_id});
    }
    if(action==='pav-sample'&&Object.hasOwn(scenarios[scene].samples,sample)){
      root.querySelector('form').reset();
      return request({sample});
    }
    if(action==='pav-recheck'&&last)return request(last.selection,last);
    if(action==='pav-history'&&/^[0-5]$/.test(index)&&history[index]){
      const prior=history[index];
      select(prior.scenario,prior.selection);
      output.scrollIntoView({block:'start'});
      return request(prior.selection,prior);
    }
    if(action==='pav-filter'){
      const active=button.getAttribute('aria-pressed')!=='true';
      button.setAttribute('aria-pressed',String(active));
      button.textContent=active?'查看全部':'只看待核项';
      for(const item of output.querySelectorAll('.pav-steps [data-state="ok"]'))item.hidden=active;
    }
  }
  async function submit(form,values){
    if(form.id!=='pav-query'||!root?.contains(form)||!current(epoch))return;
    const ids=scenarios[scene].ids;
    if(!ids.every(k=>record.test(values[k]))){
      reset();
      toast('请完整填写本场景的原始编号。',true);
      return;
    }
    return request(Object.fromEntries(ids.map(k=>[k,values[k]])));
  }
  return {show,destroy,click,submit};
}
