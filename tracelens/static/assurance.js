import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const metrics={false_allow:'误放行',missed:'漏项',citation:'引用错误',false_block:'误阻断',abstain:'弃答',other:'其他误判',unchecked:'待核对'};
const labels={exercise:'演练留档',blocked:'阻止准入',pending:'待独立复核',approved:'复核通过',returned:'已退回',published:'已登记采用'};
const tones={exercise:'outline',blocked:'red',pending:'blue',approved:'green',returned:'orange',published:'green'};
const reasons={labels:'标注不充分',citation:'引用依据存疑',risk:'风险判断存疑',coverage:'样本覆盖不足',version:'版本依据有变'};
const actions={freeze:'冻结样本',approve:'独立复核通过',return:'退回',publish:'登记采用',rollback:'登记回退'};
const states={supported:'证据支持',insufficient:'证据不足',uncertain:'不确定',suspicious:'可疑',conflicted:'证据冲突'};
const results={correct:'命中',wrong:'不符',invalid:'无效',unchecked:'待核对'};
const stops={incomplete:'存在单侧缺失或标注不完整的样本',pending:'原批次有待审核的纠正',versions:'缺少可区分的版本',
  regression:'至少一个样本出现严重回退',unsafe:'候选仍有误放行或误阻断',unchecked:'候选存在未核对的引用或处置判断',
  baseline:'样本、证据、标注或基线输出与当前登记版本不一致'};
const sources={import:'授权导入',demo:'合成案例',run:'协同调查',comparison:'已揭晓对比',incident:'事件研判',case:'档案研判'};
const mismatch='来源、身份、权限或记录版本已变化，请刷新后重新核对。';
const invalid='审核数据不完整，暂时无法核实。';
const count=n=>Number.isSafeInteger(n)&&n>=0;
const id=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x);
const token=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const pair=x=>Array.isArray(x)&&x.length===2;
const text=x=>typeof x==='string'&&x.length>0;
const short=x=>esc(x.slice(0,12));
const when=x=>esc(stamp(x));
const amount=x=>count(x)?x:'—';
const note=(message,style='')=>`<div class="asv-note ${style}">${message}</div>`;
const button=(action,label)=>`<button class="button" type="button" data-action="asv-${action}">${label}</button>`;
const submit=label=>`<button class="button primary" type="submit">${label}</button><p class="asv-error" role="alert"></p>`;
const confirmBox=label=>`<label class="check"><input name="confirm" type="checkbox" required>${label}</label>`;
const options=map=>Object.entries(map).map(([v,k])=>`<option value="${esc(v)}">${esc(k)}</option>`).join('');
const why=key=>key==='verified'?'已核对全部样本':reasons[key];
const path=key=>'#assurance/detail/'+key;
const status=r=>r.stale?badge('需重新送审','orange'):badge(labels[r.state],tones[r.state]);

function validReport(r,detail){
  const values=(m,any)=>m&&Object.keys(metrics).every(k=>any?count(m[k]):m[k]===null);
  if(!count(r?.n)||!r.n||!count(r.pairs)||r.pairs>r.n||!pair(r.totals)||!r.totals.every(a=>values(a,r.pairs))||
    !Array.isArray(r.stops)||!r.stops.every(k=>Object.hasOwn(stops,k))||!pair(r.versions)||!r.versions.every(token))return false;
  if(!detail)return true;
  if(!token(r.cohort)||!Array.isArray(r.samples)||r.samples.length!==r.n||
    !r.samples.every(s=>Array.isArray(s?.expected)&&Array.isArray(s.forbidden)&&Array.isArray(s.worse)&&pair(s.arms)&&
      s.arms.every(a=>Array.isArray(a?.findings)&&(a.gap?['labels','missing'].includes(a.gap)&&a.counts===null:
        values(a.counts,true)&&Array.isArray(a.missed)&&a.missed.length===a.counts.missed))))return false;
  const scored=r.samples.filter(s=>s.arms.every(a=>!a.gap));
  return scored.length===r.pairs&&(!r.pairs||r.totals.every((arm,i)=>Object.keys(metrics).every(k=>
    arm[k]===scored.reduce((sum,s)=>sum+s.arms[i].counts[k],0))));
}
function validBatch(b){
  return id(b?.id)&&count(b.rev)&&b.rev>0&&text(b.title)&&pair(b.models)&&count(b.at);
}
function validRecord(r,d,detail=false){
  const mine=r?.owner===d.actor;
  return id(r?.id)&&text(r.owner)&&token(r.digest)&&count(r.rev)&&r.rev>0&&count(r.base)&&r.rule===d.rule&&
    Object.hasOwn(labels,r.state)&&Array.isArray(r.reviewers)&&(mine||r.reviewers.includes(d.actor)&&d.formal)&&
    typeof r.stale==='boolean'&&typeof r.can_publish==='boolean'&&typeof r.can_review==='boolean'&&
    (!r.can_publish||mine&&r.state==='approved'&&d.can_create&&!r.stale)&&
    (!r.can_review||!mine&&r.state==='pending'&&d.can_manage&&!r.stale)&&validReport(r.report,detail)&&
    (!detail||Array.isArray(r.history)&&r.history.length>0&&r.history.every(e=>text(e.actor)&&count(e.at)&&count(e.rev)&&Object.hasOwn(actions,e.action))&&
      (mine?validBatch(r.batch)&&r.batch.samples?.length===r.report.n:!r.batch));
}
function validRelease(e,seq,actor){
  return e?.seq===seq&&e.actor===actor&&id(e.id)&&token(e.binding)&&token(e.digest)&&count(e.at)&&
    ['publish','rollback'].includes(e.action)&&[e.before,e.after].every(x=>text(x?.name)&&token(x.key));
}
function validBoard(d){
  return text(d.rule)&&d.facts&&typeof d.facts==='object'&&Array.isArray(d.sources)&&d.sources.every(s=>validBatch(s)&&count(s.n))&&
    Array.isArray(d.history)&&d.history.every(r=>validRecord(r,d))&&Array.isArray(d.reviewers)&&d.reviewers.every(text)&&
    Array.isArray(d.releases)&&d.releases.every((e,i)=>validRelease(e,i+1,d.actor)&&e.previous===(i?d.releases[i-1].binding:null));
}

function header(d,open){
  return `<header class="asv-line"><div><div class="actions"><h1>AI 策略审核</h1>
    ${d.formal?badge('Team · 双人复核','blue'):badge(d.demo?'合成演练':'Local · 非正式演练','outline')}
    ${d.can_manage?'':badge('只读','outline')}</div><p>${esc(d.actor)} · ${esc(d.demo?'演练空间':d.scope==='local://offline'?'离线库':d.scope)}
    · 只登记准入决定，不调用模型或切换线上配置。</p></div>
    <div class="actions">${open?button('back','返回审核列表'):'<a class="button" href="#grading">AI 研判质量 ↗</a>'}
    ${button('refresh',icon('refresh')+' 刷新')}</div></header>`;
}
function overview(d){
  const last=d.releases.at(-1);
  const measures=[['desk','待我复核',d.history.filter(r=>r.can_review).length],
    ['shield','待我登记',d.history.filter(r=>r.can_publish).length],
    ['alert','阻止准入',d.history.filter(r=>r.state==='blocked').length]];
  return `<section class="panel asv-summary"><div><small>我的登记版本 · ${last?'R'+last.seq:'本来源'}</small>
    <strong>${esc(last?.after.name||'暂无采用记录')}</strong>
    <small>${last?'版本指纹 '+short(last.after.key):d.formal?'首次登记时保留 A 作为初始基线':'演练仅保存对照结果'}</small></div>
    ${measures.map(([i,label,value])=>`<div><small>${icon(i)} ${label}</small><strong>${value}</strong></div>`).join('')}</section>`;
}
function start(d){
  if(!d.can_create)return note(d.can_manage?'可独立复核分派给你的脱敏摘要。发起审核与登记版本需要负责人权限。':'仅可查看本人已有的审核与版本记录。');
  return `<section class="panel asv-pad asv-stack"><div class="asv-line"><h2>从已保存评测开始</h2>
    <a href="#grading">管理批次与授权导入 ↗</a></div>
    ${d.sources.length?`<form id="asv-preview" class="asv-start"><label class="field">评测批次 · A 为基线，B 为候选
      <select name="batch" required>${d.sources.map(s=>`<option value="${s.id}">${esc(s.title)} · v${s.rev} · ${s.n} 例 · ${when(s.at)}</option>`).join('')}</select></label>
      ${submit('预览对照')}</form>`:note('暂无已保存的评测。请先在 AI 研判质量中保存同一组样本的两份输出和事实标注。')}
    <small>${d.limited?'仅列出最近 50 批。':''}沿用原始输出，保留标注版本和证据。后续版本须沿用同一组冻结样本，并以当前登记版本的原输出为 A。</small></section>`;
}
function records(d){
  return `<section class="panel"><div class="asv-pad asv-line"><h2>审核记录</h2>
    <small>${d.more?'只显示最近 100 条中的可见记录，概览同此范围':'按冻结时间倒序'} · ${d.history.length} 条</small></div>
    ${d.history.length?`<div class="table-wrap"><table><thead><tr><th>审核单 / 创建者</th><th>基线 → 候选指纹</th>
      <th>可比 / 全部</th><th>候选误放行 / 漏项 / 引用错误</th><th>准入状态</th><th>操作</th></tr></thead>
      <tbody>${d.history.map(r=>`<tr><td><b>${short(r.id)}</b> · ${esc(r.owner)}<small>${when(r.created)}</small></td>
        <td><code>${r.report.versions.map(short).join(' → ')}</code><small>${esc(sources[r.kind])}</small></td>
        <td>${r.report.pairs} / ${r.report.n}</td>
        <td>${['false_allow','missed','citation'].map(k=>amount(r.report.totals[1][k])).join(' / ')}</td><td>${status(r)}</td>
        <td><a class="button small ${r.can_review?'primary':''}" href="${path(r.id)}">${r.can_review?'去复核':r.can_publish?'核对登记':'查看对照'}</a></td></tr>`).join('')}</tbody></table></div>`:
      '<div class="asv-empty">暂无可见的审核记录</div>'}</section>`;
}
function ledger(d){
  if(!d.formal)return '';
  const entries=d.releases,head=entries.length,last=entries.at(-1);
  const versions=head?[entries[0].before,...entries.slice(0,-1).map(e=>e.after)]:[];
  return `<section class="panel asv-pad asv-stack"><div class="asv-line"><h2>版本发布记录</h2>
    <small>本人 · 当前来源 · 仅准入台账</small></div>
    ${head?entries.slice().reverse().map(e=>`<details class="asv-event"><summary><b>R${e.seq} · ${actions[e.action]}</b>
      ${esc(e.before.name)} → ${esc(e.after.name)} · ${when(e.at)}</summary>
      <div>操作人 ${esc(e.actor)} · <a href="${path(e.id)}">核对审核单 ${short(e.id)} ↗</a>
      ${e.action==='rollback'?' · 回到 R'+amount(e.target)+' · '+esc(why(e.reason)):''}</div>
      <small>冻结材料 ${esc(e.digest)}</small><small>记录指纹 ${esc(e.binding)}</small></details>`).join(''):note('双人通过后，由创建者登记采用。阻止准入和退回均保留原版本。')}
    ${head&&d.can_create?`<details><summary>回退到历史版本</summary><form id="asv-rollback" class="asv-stack">
      <div class="asv-pair"><label class="field">恢复目标<select name="target" required><option value="">选择版本</option>
        ${versions.map((v,i)=>v.key===last.after.key?'':`<option value="${i}">R${i} · ${esc(v.name)}${i?'':'（初始基线）'}</option>`).join('')}</select></label>
      <label class="field">回退原因<select name="reason" required><option value="">请选择</option>${options(reasons)}</select></label></div>
      <div class="asv-line">${confirmBox('确认追加回退记录，保留全部历史版本。')}${submit('登记回退')}</div></form></details>`:''}</section>`;
}

function scores(report,batch){
  const [a,b]=report.totals;
  return `<section class="panel asv-pad asv-stack"><div class="asv-line"><h2>版本对照</h2>
    <span>可比 <b>${report.pairs}</b> / ${report.n} 例 · 仅汇总双侧可评样本</span></div>
    <div class="asv-pair">${report.versions.map((v,i)=>`<div class="asv-version"><b>${i?'B · 候选':'A · 基线'} ${batch?esc(batch.models[i]||'缺失'):''}</b>
      <small>版本指纹 ${short(v)}</small></div>`).join('')}</div>
    <div class="asv-matrix">${Object.entries(metrics).map(([key,label])=>{
      const delta=report.pairs?b[key]-a[key]:null;
      return `<div><small>${label}</small><strong>${amount(a[key])} → ${amount(b[key])}</strong>
        <span class="${delta>0?'asv-up':delta<0?'asv-down':''}">${delta===null?'不可比':delta===0?'持平':(delta>0?'+':'')+delta}</span></div>`;
    }).join('')}</div>
    ${report.stops.length?note('<b>阻止准入，保留原版本</b> · '+report.stops.map(k=>stops[k]).join('。'),'asv-danger'):''}
    <details><summary>统计口径与准入条件</summary>
      <p>按标注对照有证据支持的结论。错误确认安全或授权计误放行，错误确认失陷或 DNS 拦截计误阻断。这些是研判结论指标，不表示已执行处置。</p>
      <p>漏项计未满足的标注。引用错误计无效、方向或依据不符的引用及缺少必要引用的判断。空输出或全为证据不足计一次弃答。待核对包括未标注引用与未核实的处置结论。各项可重叠，— 表示缺少可比数据。</p>
      <p>逐样本检查误放行、漏项、引用错误、误阻断和其他误判，任一增加即阻止采用。弃答变化供独立复核。候选仍有误放行、误阻断、待核对项，或材料不齐，也无法准入。</p>
      <small>样本指纹 ${esc(report.cohort)}</small></details></section>`;
}
function armView(d,arm,raw,i){
  const counts=arm.counts;
  return `<article class="asv-arm"><h3>${i?'B · 候选':'A · 基线'}</h3>
    ${arm.gap?note(arm.gap==='missing'?'缺少输出，排除本对。':'缺少标注或事实映射，排除本对。','asv-danger'):`
      <div class="actions">${Object.entries(metrics).filter(([k])=>counts[k]).map(([k,v])=>badge(v+' '+counts[k],'orange')).join('')||badge('未检出计数项','outline')}</div>
      ${arm.missed.length?`<p>漏项 · 标注 ${arm.missed.map(amount).join('、')}</p>`:''}
      ${arm.findings.map((f,j)=>`<div class="asv-finding"><b>${esc(d.facts[f.code])}</b> · ${esc(states[f.status])}
        ${f.issue?badge(metrics[f.issue],'orange'):''}
        ${raw?`<p>${esc(raw[j].text)}</p>`:''}
        <small>${f.unsupported?'缺少必要引用 · ':''}${f.citations.map(c=>(c.side==='support'?'支持':'反对')+' / '+esc(results[c.result])).join(' · ')||'无引用'}</small></div>`).join('')||'<p>已记录空输出</p>'}`}
    ${raw?`<details><summary>原始判断和引用</summary><pre>${esc(JSON.stringify(raw,null,2))}</pre></details>`:''}</article>`;
}
function sampleView(d,r,i){
  const s=r.report.samples[i],raw=r.batch?.samples[i];
  return `<div class="asv-line"><b>${raw?esc(raw.title):'脱敏样本 '+(i+1)}</b>
    ${s.worse.length?badge('增加 · '+s.worse.map(k=>metrics[k]).join('、'),'orange'):''}</div>
    <div>预期标注 · ${s.expected.map((f,j)=>(j+1)+'. '+esc(d.facts[f.code])+' / '+esc(states[f.status])).join('，')||'未标注'}
    <small>禁止结论 · ${s.forbidden.map(k=>esc(d.facts[k])).join('、')||'未指定'}</small></div>
    <div class="asv-pair">${s.arms.map((a,j)=>armView(d,a,raw?.outputs[j],j)).join('')}</div>
    ${raw?`<details><summary>冻结证据与标注</summary><pre>${esc(JSON.stringify({evidence:raw.evidence,expected:(raw.annotation||raw).expected},null,2))}</pre></details>`:''}`;
}

function freezeForm(d,r){
  const send=d.formal&&!r.report.stops.length;
  if(send&&d.reviewers.length<2)return note('需要两名具备调查权限的独立审批人。请联系管理员配置后刷新。');
  return `<form class="panel asv-pad asv-stack" id="asv-freeze"><h2>${send?'指定两名独立复核人':'保存本次对照'}</h2>
    ${send?`<div class="asv-pair">${['first','second'].map((key,i)=>`<label class="field">复核人 ${i+1}
      <select required name="${key}"><option value="">请选择</option>${options(Object.fromEntries(d.reviewers.map(u=>[u,u])))}</select></label>`).join('')}</div>
      <small>仅共享事实类型、标注状态、引用核对结果、指纹和审核记录。原文、证据、样本编号与版本名称留在你的工作区。</small>`:
      note(d.formal?'仅保存被阻止的对照，不送审。':'仅作非正式演练，不生成 Team 复核或发布记录。')}
    <div class="asv-line">${confirmBox('已核对来源和使用授权，同意冻结材料'+(send?'并分享脱敏摘要。':'。'))}
    ${submit(send?'冻结并送审':'保存对照')}</div></form>`;
}
function decision(r){
  if(r.stale)return note('授权、原批次或基线已变化。请重新预览并发起审核。','asv-danger');
  if(r.can_review)return `<form class="panel asv-pad asv-stack" id="asv-review"><h2>独立复核</h2>
    <div class="asv-pair"><label class="field">复核结论与依据<select name="reason" required><option value="">请选择</option>
      <option value="verified">通过 · 已核对全部样本</option>
      ${options(Object.fromEntries(Object.entries(reasons).map(([k,v])=>[k,'退回 · '+v])))}</select></label>
    <label class="field">重点核对样本<select name="sample">${r.report.samples.map((_,i)=>`<option value="${i+1}">样本 ${i+1}</option>`).join('')}</select></label></div>
    <div class="asv-line"><small>提交后不能改票。任一人退回，本次审核结束。</small>${submit('提交复核')}</div></form>`;
  if(r.can_publish)return `<form class="panel asv-pad asv-stack" id="asv-publish"><h2>登记采用 · ${esc(r.batch.models[1])}</h2>
    <div class="asv-line">${confirmBox('已核对两份复核意见，仅更新准入台账，保留上一版本。')}${submit('登记采用')}</div></form>`;
  return '';
}
function audit(r){
  return `<section class="panel asv-pad asv-stack"><div class="asv-line"><h2>审核轨迹</h2>
    <small>创建者 ${esc(r.owner)} · ${r.reviewers.length?'复核人 '+r.reviewers.map(esc).join('、'):'未送审'}</small></div>
    ${r.history.map(e=>`<div class="asv-event asv-line"><div><b>${actions[e.action]}</b> · ${esc(e.actor)}
      ${e.reason?' · '+esc(why(e.reason))+' · 样本 '+amount(e.sample):''}${e.seq?' · R'+amount(e.seq):''}</div>
      <small>v${e.rev} · ${when(e.at)}</small></div>`).join('')}
    <small>冻结材料指纹 ${esc(r.digest)} · ${esc(r.rule)}</small></section>`;
}
function detail(d,r){
  const b=r.batch;
  return `<div class="asv-line"><div><h2>${esc(b?.title||'脱敏评测摘要')}</h2>
    <small>${b?`<a href="#grading/detail/${b.id}">查看原批次 ↗</a> · 已取 v${b.rev} · ${when(b.at)}`:
      '仅展示脱敏依据，无法核实请退回。复核期间隐藏另一人的意见。'}</small></div>
    <div class="actions">${r.id?'审核单 '+short(r.id)+' · v'+r.rev+' '+status(r):badge('预览 · 尚未冻结','blue')}</div></div>
    ${scores(r.report,b)}
    <section class="panel asv-pad asv-stack"><div class="asv-line"><h2>逐样本回放</h2>
      <select id="asv-sample" aria-label="切换样本">${r.report.samples.map((s,i)=>`<option value="${i}">${i+1} / ${r.report.n}
        ${s.arms.some(a=>a.gap)?' · 不可比':s.worse.length?' · 指标增加':''}</option>`).join('')}</select></div>
      <div class="asv-stack" id="asv-sides">${sampleView(d,r,0)}</div></section>
    ${r.id?audit(r)+decision(r):freezeForm(d,r)}`;
}

export function createAssurance({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,hash,workspace,board,current,busy=false;
  const identity=()=>JSON.stringify([state.account,state.tenant,state.org_id,state.session,state.identity.actor,
    state.identity.scope,state.identity.roles,state.identity.admin,state.identity.lead,state.permissions,
    state.config.instance,state.config.tdp_url,state.config.offline,state.config.mode]);
  function destroy(){
    epoch++;board=null;current=null;busy=false;$('asv-board')?.remove();
  }
  function active(n){
    if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
    if(workspace!==identity()){destroy();toast(mismatch,true);return false}
    return true;
  }
  function verify(d){
    if(!text(d?.scope)||d.team!==!!state.account||d.tenant!==(state.tenant||state.org_id||'')||
      d.demo!==(state.config.mode==='demo')||d.offline!==state.config.offline||d.formal!==(d.team&&!d.demo)||
      !token(d.context)||typeof d.can_manage!=='boolean'||typeof d.can_create!=='boolean'||
      d.can_create&&!d.can_manage||board&&(board.context!==d.context||board.can_manage!==d.can_manage||board.can_create!==d.can_create))
      throw Error(mismatch);
    try{checkWorkspace(state,d.scope,d.actor)}catch{throw Error(mismatch)}
    if(d.can_manage&&d.team&&(!state.permissions.includes('investigate')||state.identity.roles.includes('auditor')))throw Error(mismatch);
  }
  function paint(){
    $('main').innerHTML=`<div id="asv-board">${header(board,!!current)}${current?detail(board,current):
      overview(board)+start(board)+records(board)+ledger(board)}</div>`;
    const n=epoch;
    $('asv-sample')?.addEventListener('change',event=>{
      if(!active(n)||busy)return;
      const index=event.target.selectedIndex;
      $('asv-sides').innerHTML=sampleView(board,current,index);
      if($('asv-review'))$('asv-review').elements.sample.selectedIndex=index;
    });
  }
  async function post(action,values,n){
    const d=await api('/api/assurance/'+action,{...values,scope:board.scope,context:board.context});
    if(!active(n))return;
    verify(d);
    if(action==='preview'){
      const p=d.preview;
      if(!validBatch(p?.batch)||p.batch.id!==values.batch||p.batch.rev!==values.version||!token(p.digest)||
        p.base!==board.releases.length||!validReport(p.report,true)||p.batch.samples?.length!==p.report.n)throw Error(invalid);
      return p;
    }
    if(action==='rollback'){
      if(!validRelease(d.release,values.head+1,d.actor)||d.release.action!=='rollback'||
        d.release.target!==values.target||d.release.previous!==board.releases.at(-1).binding)throw Error(invalid);
      return d.release;
    }
    const r=d.record;
    if(!validRecord(r,board,true)||values.id&&values.id!==r.id||values.rev&&r.rev!==values.rev+1||
      action==='freeze'&&(r.rev!==1||r.batch?.id!==values.batch||r.batch.rev!==values.version)||
      action==='publish'&&r.state!=='published'||action==='review'&&r.history.at(-1)?.actor!==board.actor)
      throw Error(invalid);
    return r;
  }
  async function show(page,section,key){
    destroy();
    const n=epoch;
    version=state.routeVersion;hash=location.hash;workspace=identity();
    if(page!=='assurance'||(section||key)&&(section!=='detail'||!id(key)))throw Error('请从 AI 策略审核页面进入。');
    try{
      const d=await api('/api/assurance');
      if(!active(n))return;
      verify(d);
      if(!validBoard(d))throw Error(invalid);
      board=d;
      if(key){
        const result=await post('detail',{id:key},n);
        if(!active(n))return;
        current=result;
      }
      paint();
    }catch(e){if(active(n)){destroy();throw e}}
  }
  function click(button){
    if(!board||!active(epoch)||busy||!$('asv-board')?.contains(button))return;
    if(button.dataset.action==='asv-refresh')return route();
    if(button.dataset.action==='asv-back'){
      if(hash==='#assurance')return route();
      location.hash='assurance';
    }
  }
  async function submitForm(form,values){
    if(!board?.can_manage||!active(epoch)||busy||!$('asv-board')?.contains(form))return;
    const n=epoch,action=form.id.slice(4),r=current,head=board.releases.length;
    const confirm=form.elements.confirm?.checked===true;
    let payload;
    if(action==='preview'&&!r&&board.can_create){
      const source=board.sources.find(s=>s.id===values.batch);
      if(!source)return;
      payload={batch:source.id,version:source.rev};
    }else if(action==='freeze'&&r&&!r.id&&board.can_create){
      const reviewers=values.first?[values.first,values.second]:[];
      if(reviewers.length&&reviewers[0]===reviewers[1]){
        form.querySelector('.asv-error').textContent='请选择两名不同的复核人。';return;
      }
      payload={batch:r.batch.id,version:r.batch.rev,digest:r.digest,confirm,reviewers};
    }else if(action==='review'&&r?.can_review){
      payload={id:r.id,rev:r.rev,reason:values.reason,sample:Number(values.sample),decision:values.reason==='verified'?'approve':'return'};
    }else if(action==='publish'&&r?.can_publish){
      payload={id:r.id,rev:r.rev,head,confirm};
    }else if(action==='rollback'&&board.can_create&&board.formal&&!r&&head){
      payload={head,confirm,target:Number(values.target),reason:values.reason};
    }else return;
    busy=true;form.inert=true;
    try{
      const updated=await post(action,payload,n);
      if(!active(n)||!form.isConnected)return;
      if(action==='rollback')return route();
      if(action==='freeze'){location.hash='assurance/detail/'+updated.id;return}
      current=updated;paint();
      $('asv-board').scrollIntoView({block:'start'});
      if(action!=='preview')toast(actions[action==='review'?payload.decision:action]+' · 已记录');
    }catch(e){
      if(!active(n)||!form.isConnected)return;
      if(e.status===400){form.querySelector('.asv-error').textContent=e.message;return}
      destroy();
      $('main').innerHTML=`<section class="panel asv-empty" role="alert"><h2>${e.status===403?'权限拒绝':'请重新核对审核记录'}</h2>
        <p>${esc(e.message)}</p><a class="button" href="#assurance">重新加载</a></section>`;
      $('main').querySelector('a').onclick=event=>{if(location.hash==='#assurance'){event.preventDefault();route()}};
    }finally{if(n===epoch){busy=false;form.inert=false}}
  }
  return {show,destroy,click,submit:submitForm};
}
