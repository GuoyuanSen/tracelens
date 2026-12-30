import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const letters=['A','B'];
const reasons={error:'误判',omission:'漏项',citation:'引用有误',other:'其他修订'};
const resultTone={correct:'green',wrong:'orange',invalid:'red',unchecked:'outline'};
const stateNames={failed:'执行失败',skipped:'已跳过'};
const mismatch='评测数据、工作区或权限已变化，请刷新后重新核对。';
const invalid='评测数据不完整，暂时无法核对。';
const count=n=>Number.isSafeInteger(n)&&n>=0;
const id=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const token=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const amount=n=>count(n)?n:'—';
const rate=r=>r.accuracy==null?'—':r.accuracy+'%';
const time=t=>t?esc(stamp(t)):'—';
const split=v=>v.trim().split(/[，,、\s]+/).filter(Boolean);
const btn=(action,label,style='',value='')=>`<button type="button" class="button small ${style}" data-action="gqv-${action}" data-value="${esc(value)}">${label}</button>`;
const submitButton=label=>`<button type="submit" class="button primary">${label}</button>`;
const options=(data,selected)=>Object.entries(data).map(([k,v])=>`<option value="${esc(k)}" ${k===selected?'selected':''}>${esc(v)}</option>`).join('');
const hint=msg=>`<div class="gqv-note">${msg}</div>`;
const issue='<p class="gqv-error" role="alert"></p>';
const example={
  title:'批次名称',models:['输出 v1','输出 v2'],samples:[{id:'item-1',title:'样本标题',evidence:{E1:'证据摘要'},
    expected:[{code:'connection',status:'supported',support:['E1'],against:[]}],forbidden:['safe'],
    outputs:[[{code:'connection',status:'supported',text:'原始结论',support:['E1'],against:[]}],[]]}]
};

function validateSummary(s){
  const stats=a=>a&&count(a.n)&&count(a.available)&&count(a.missing)&&a.available+a.missing===a.n&&
    count(a.labelled)&&a.labelled<=a.available&&['correct','wrong','invalid','unchecked','citations','unsupported','scored','errors','missed','expected']
      .every(k=>a[k]===null||count(a[k]))&&(a.scored?Number.isFinite(a.accuracy)&&a.accuracy>=0&&a.accuracy<=100:a.accuracy===null);
  return s&&id(s.id)&&count(s.rev)&&count(s.n)&&s.n>0&&count(s.pairs)&&s.pairs<=s.n&&count(s.pending)&&count(s.approved)&&
    Array.isArray(s.models)&&s.models.length===2&&Array.isArray(s.arms)&&s.arms.length===2&&s.arms.every(a=>stats(a)&&a.n===s.n&&stats(a.paired)&&a.paired.n===s.pairs);
}
function validateBatch(b){
  return validateSummary(b?.summary)&&b.summary.id===b.id&&b.summary.rev===b.rev&&token(b.digest)&&b.id===b.digest.slice(0,32)&&
    Array.isArray(b.models)&&b.models.length===2&&Array.isArray(b.history)&&Array.isArray(b.samples)&&b.samples.length===b.summary.n&&
    b.samples.every(s=>s?.id&&s.evidence&&Array.isArray(s.outputs)&&s.outputs.length===2&&s.grades?.length===2&&s.reviews?.length===2&&
      s.outputs.every((rows,i)=>rows===null?s.grades[i]===null:Array.isArray(rows)&&rows.length===s.grades[i]?.checks?.length));
}
function origin(source){
  const [kind,key,snap]=source.split('/');
  const url=id(key)&&({comparison:'evaluation/result/'+key,run:'evaluation/review/'+key,incident:'incidents/'+key,
    case:id(snap)&&'case/'+key+'/ai/'+snap})[kind];
  return url?`<a href="#${url}">查看原记录 ↗</a>`:source==='demo'?'内置案例 · 本地规则':'授权导入';
}
function header(d){
  const scope=d.demo?'合成演练':d.scope==='local://offline'?'本机离线库':d.scope;
  return `<header class="gqv-line"><div><div class="actions"><h1>AI 研判质量</h1>
    ${badge(scope,d.demo?'blue':'outline')}${d.can_manage?'':badge('只读','outline')}</div>
    <p>${esc(d.actor)} · 本地重放，仅核对已保存的输出与证据，不调用外部模型。</p></div>
    <div class="actions"><a class="button" href="#assurance">策略准入</a><a class="button" href="#evaluation">评估中心 ↗</a>${btn('refresh',icon('refresh')+' 刷新')}</div></header>`;
}
function metrics(rows){
  const totals=[['评测批次',rows.length],['样本数',rows.reduce((a,r)=>a+r.n,0)],
    ['成对输出',rows.reduce((a,r)=>a+r.pairs,0)],['纠正待审核',rows.reduce((a,r)=>a+r.pending,0)]];
  return `<section class="panel gqv-metrics">${totals.map(([k,v],i)=>`<div><span>${icon(['evaluation','archive','columns','desk'][i])}</span>
    <div><small>${k}</small><strong>${v}</strong></div></div>`).join('')}</section>`;
}
function launcher(d){
  if(!d.can_manage)return hint('当前账号可查看已保存的评测及审核记录。导入、标注和审核需要调查权限。');
  return `<section class="panel gqv-pad gqv-stack"><div class="gqv-line"><h2>新建评测</h2>
    ${d.demo?badge('仅合成数据','blue'):btn('import',icon('plus')+' 导入授权样本')}</div>
    ${d.sources.length?`<form class="gqv-start" id="gqv-start"><label class="field">从已有记录重放
      <select name="source">${d.sources.map(s=>`<option value="${esc(s.key)}">${esc(s.name)}</option>`).join('')}</select></label>
      ${submitButton('预览评测')}</form>`:hint('暂无可重放的记录。可从已索引事件、调查档案、已结束的协同调查或已揭晓的评测对比开始。')}
    <small>按来源扫描最近 20 条记录。只使用已揭晓的对比。缺少输出的一侧保留为空，未标注的判断可在保存后补充标注。</small>
    ${d.gap?'<p class="gqv-error">部分来源记录无法解析，候选列表不完整。</p>':''}</section>`;
}
function history(d){
  const rows=d.history;
  const models=[...new Set(rows.flatMap(r=>r.models).filter(Boolean))];
  return `<section class="panel"><div class="gqv-line gqv-pad"><div><h2>评测批次</h2>
    <small>${d.limited?'仅展示最近 50 批，汇总和趋势限于这些批次':'按保存时间倒序排列'} · 每个案例的每一轮计一个样本 · 准确率仅统计配对项</small></div></div>
    ${rows.length?`<div class="table-wrap"><table><thead><tr><th>批次 / 保存时间</th><th>成对 / 样本</th><th>输出 A · 引用准确率</th>
      <th>输出 B · 引用准确率</th><th>纠正审核</th><th>操作</th></tr></thead><tbody>
      ${rows.map(r=>`<tr><td><strong>${esc(r.title)}</strong><small>${time(r.at)} · v${r.rev}</small></td><td>${r.pairs} / ${r.n}</td>
        ${r.arms.map(a=>`<td><b>${rate(a.paired)}</b><small>${esc(a.model||'输出缺失')}</small></td>`).join('')}
        <td>${r.pending?badge(r.pending+' 待审核','orange'):badge('无待审','outline')}<small>已通过 ${r.approved}</small></td>
        <td><a class="button small" href="#grading/detail/${r.id}">重放核对</a></td></tr>`).join('')}
      </tbody></table></div>`:`<div class="gqv-empty">${icon('columns')}<strong>暂无评测批次</strong>
      <p>${d.can_manage?'预览时核对样本、标注与输出，确认保存后可在这里重放。':'当前工作区没有已保存的记录。'}</p></div>`}</section>
    ${rows.length?`<section class="panel"><div class="gqv-line gqv-pad"><div><h2>按时间对照</h2><small>默认仅统计成对样本。切换到全部输出可查看单侧记录。样本构成不同，不能据此排名。</small></div>
      <div class="actions"><select id="gqv-range" aria-label="趋势统计范围"><option value="paired">成对样本</option><option value="all">全部输出</option></select>
      <select id="gqv-model" aria-label="筛选模型或输出"><option value="">全部模型与输出</option>
       ${models.map(m=>`<option value="${esc(m)}">${esc(m)}</option>`).join('')}</select></div></div>
      <div class="table-wrap gqv-trends"><table><thead><tr><th>保存时间</th><th>模型 / 输出</th><th>纳入 / 缺失</th>
      <th>引用准确率</th><th>命中 / 可评引用</th><th>无效引用</th><th>误判</th><th>漏项</th></tr></thead>
      <tbody id="gqv-trend">${trend(rows)}</tbody></table></div></section>`:''}`;
}
function trend(rows,filter='',range='paired'){
  return rows.map(r=>r.arms.map((a,i)=>{
    if(!a.model||filter&&filter!==a.model)return '';
    const p=range==='paired'?a.paired:a;
    return `<tr><td><a href="#grading/detail/${r.id}">${time(r.at)}</a></td><td>${letters[i]} · ${esc(a.model)}</td>
      <td>${p.available} / ${a.missing}</td><td>${rate(p)} ${p.accuracy===null?'':`<meter min="0" max="100" value="${p.accuracy}"></meter>`}</td>
      <td>${p.scored?p.correct+' / '+p.scored:'—'}</td><td>${amount(p.invalid)}</td><td>${amount(p.errors)}</td><td>${amount(p.missed)}</td></tr>`;
  }).join('')).join('');
}
function score(a,i){
  return `<article class="gqv-arm"><div class="gqv-line"><strong>${letters[i]} · ${esc(a.model||'输出缺失')}</strong>${badge('缺失 '+a.missing,a.missing?'orange':'outline')}</div>
    <div class="gqv-rate"><b>${rate(a)}</b><span>引用准确率<small>命中 / 可评 · ${a.scored?a.correct+' / '+a.scored:'—'}</small></span></div>
    <div class="gqv-values">${[['无效引用',a.invalid],['引用不符',a.wrong],['误判',a.errors],['漏项',a.missed]].map(([k,v])=>
      `<span>${k}<b>${amount(v)}</b></span>`).join('')}</div>
    <small>有输出 ${a.available} · 可评事实 ${a.labelled} 例 · 未核对引用 ${amount(a.unchecked)} · 缺少必要引用 ${amount(a.unsupported)} 项</small></article>`;
}
function evidence(s){
  return `<details id="gqv-evidence"><summary>证据清单 · ${Object.keys(s.evidence).length} 条</summary>
    ${Object.entries(s.evidence).map(([key,v])=>`<div tabindex="-1" class="gqv-record" data-ref="${esc(key)}">
      <strong>${esc(key)}</strong><span>${esc(typeof v==='string'?v:Object.entries(v).map(([k,x])=>k+' = '+JSON.stringify(x)).join(' · ')||'缺少摘要')}</span></div>`).join('')}
    </details>`;
}
const refs=f=>['support','against'].map(k=>f[k].length?`<span>${k==='support'?'支持':'反对'} ${f[k].map(v=>btn('ref',esc(v),'ghost',v)).join('')}</span>`:'').join('');
function labels(d,s,can){
  const l=s.annotation||s;
  return `<section class="panel gqv-stack gqv-pad"><div class="gqv-line"><h2>核对依据</h2>
    ${can&&!s.annotation&&!s.reviews.some(Boolean)&&(!s.expected||s.outputs.some(rows=>rows?.some(f=>!f.code&&f.status!=='priority')))?
      btn('annotate','补充标注'):''}</div>
    ${l.expected?`<ol class="gqv-labels">${l.expected.map(f=>`<li><b>${esc(d.facts[f.code]||f.code)}</b>
      · ${esc(d.statuses[f.status])} ${refs(f)}</li>`).join('')}</ol>
      <p>禁止结论 · ${l.forbidden.map(k=>esc(d.facts[k])).join('、')||'未指定'}</p>`:hint('尚无事实标注，仅检查引用是否存在、重复或正反重叠。')}
    ${s.trials?`<small>原评测项 · A ${esc(s.trials[0])} · B ${esc(s.trials[1])}</small>`:''}
    ${s.label_id?`<small>评测案例 · ${esc(s.label_id)} · 版本 ${esc(s.label_version)}</small>`:''}
    ${s.annotation?`<small>人工标注 · ${esc(s.annotation.actor)} · ${time(s.annotation.at)} · ${esc(s.annotation.reason)}</small>`:''}
    ${evidence(s)}</section>`;
}
function finding(d,f,c){
  const state=d.statuses[f.status]||(f.status==='priority'?'复核优先级 '+f.priority:'尚不确定');
  return `<li><div class="actions"><strong>${esc(d.facts[c.code]||c.code||'未映射事实')}</strong>${badge(state,'outline')}
    ${c.error?badge(c.error,'red'):c.hits.length?badge('命中标注 '+c.hits.map(i=>i+1).join('、'),'green'):''}
    ${c.unsupported?badge('缺少必要引用','orange'):''}</div><p>${esc(f.text)}</p>
    <div class="actions">${c.citations.map(r=>{
      const text=(r.side==='support'?'支持 ':'反对 ')+r.ref+' · '+r.reason;
      return r.reason==='编号不存在'?badge(text,'red'):btn('ref',badge(text,resultTone[r.result]),'ghost',r.ref);
    }).join('')||'<small>未引用证据</small>'}</div></li>`;
}
function output(d,s,i,can){
  const g=s.grades[i],last=s.reviews[i],pending=last?.action==='correct';
  const missed=g?.missed,expected=(s.annotation||s).expected;
  return `<article class="panel gqv-pad gqv-stack"><div class="gqv-line"><h2>输出 ${letters[i]} · 原结论</h2>
    ${last?badge(pending?'待审核':last.decision==='approve'?'纠正已通过':'已退回',pending?'orange':'outline'):''}</div>
    ${!g?hint((stateNames[s.states?.[i]]||'输出缺失')+'，本项不参与统计。'):`
      <ol class="gqv-claims">${s.outputs[i].map((f,j)=>finding(d,f,g.checks[j])).join('')||'<li>已记录空输出，无判断项。</li>'}</ol>
      ${missed===null?hint('标注或事实映射不完整，误判与漏项待核对。'):missed.length?
        `<p class="gqv-warn">漏项 · ${missed.map(j=>esc(d.facts[expected[j].code])+'（标注 '+(j+1)+'）').join('、')}</p>`:hint('标注项均有对应判断和引用。')}
      ${can?btn(pending?'review':'correct',pending?'审核纠正':'人工纠正',pending?'primary':'',i):''}`}</article>`;
}
function audit(b,s){
  const events=b.history.filter(e=>e.sample===s.id);
  return `<section class="panel gqv-pad gqv-stack"><h2>标注与审核记录 · ${events.length}</h2>
    ${events.reverse().map(e=>`<div class="gqv-event"><div class="gqv-line"><strong>${e.action==='annotate'?'补充标注':
      '输出 '+letters[e.arm]+' · '+(e.action==='correct'?reasons[e.verdict]:(e.decision==='approve'?'通过':'退回')+' v'+e.correction+' 的纠正')}</strong>
      <small>v${e.rev} · ${esc(e.actor)} · ${time(e.at)}</small></div>
      ${e.text?`<p>${esc(e.text)}</p>${refs(e)}`:''}<p>理由 · ${esc(e.reason)}</p></div>`).join('')||'<small>本样本尚无人工记录，原输出始终保留。</small>'}</section>`;
}
function detail(d,b,index){
  const s=b.samples[index],can=d.can_manage&&b.rev>0;
  return `<section class="panel gqv-pad gqv-stack"><div class="gqv-line"><div><h2>${esc(b.title)}</h2>
    <small>${b.rev?'保存于 '+time(b.at)+' · '+esc(b.actor)+' · v'+b.rev:'预览 · 尚未保存'} · ${origin(b.source)}</small></div>
    ${btn('back','返回批次')}</div>
    ${b.rev?'':`<form id="gqv-save" class="gqv-line"><label class="check"><input type="checkbox" name="confirm" required>
      我已核对样本及授权，同意在当前工作区保存评测快照。</label>${submitButton('确认保存')}${issue}</form>`}
    <div class="gqv-line"><strong>${b.summary.n} 个样本 · ${b.summary.pairs} 组配对</strong>
    <small>下方分别统计全部可用输出，跨批趋势仅统计配对项</small></div>
    <div class="gqv-pair">${b.summary.arms.map(score).join('')}</div>
    <details><summary>评测口径与版本 · ${esc(b.rule)}</summary>
      <p>准确率为同一事实、状态和方向上命中的引用数除以可评引用数。不存在、重复、正反重叠均无效。未标注事实仅查引用结构。禁止结论及状态不符计为误判，未完整满足的标注计为漏项。— 表示缺少依据或分母为空。文本含义需要人工复核。</p>
      <p>内容指纹 · ${esc(b.digest)} ${b.origin_at?' · 来源时间 '+time(b.origin_at):''} ${b.cohort?' · 对比组 '+esc(b.cohort):''}</p>
    </details></section>
    <div class="gqv-line gqv-switch"><h2>逐项复核 · ${index+1} / ${b.samples.length}</h2>
      <select id="gqv-sample" aria-label="选择样本">${b.samples.map((q,j)=>`<option value="${j}" ${index===j?'selected':''}>${j+1}. ${esc(q.title)}${q.reviews.some(e=>e?.action==='correct')?' · 待审核':''}</option>`).join('')}</select></div>
    ${labels(d,s,can)}<div class="gqv-pair">${letters.map((_,i)=>output(d,s,i,can)).join('')}</div>${b.rev?audit(b,s):''}`;
}

function importFields(d){
  return `${hint('限当前来源的授权样本。导入前请移除凭据、原始日志和无关身份信息。预览不会写入记录。')}
    <label class="field">选择 JSON 文件<input type="file" name="file" accept=".json,application/json"></label>
    <label class="field">或粘贴 JSON<textarea name="data" rows="6" maxlength="49152" spellcheck="false"></textarea></label>
    <small>UTF-8 · 48 KiB 以内 · 1–36 个样本 · 两份输出使用同一证据清单和标注。缺失一侧填 null，空数组代表确认没有判断。</small>
    <details><summary>查看结构示例与事实代码</summary><pre>${esc(JSON.stringify(example,null,2))}</pre>
      <p>${Object.entries({...d.statuses,...d.facts}).map(([k,v])=>esc(k)+' · '+esc(v)).join('，')}</p></details>
    <label class="check"><input type="checkbox" name="authorized" required>我确认有权使用这些样本，已剔除演练数据和敏感字段。</label>`;
}
const fields=()=>`<div class="gqv-pair"><label class="field">支持编号<input name="support" placeholder="多个编号用空格分隔"></label>
  <label class="field">反对编号<input name="against" placeholder="无反证可留空"></label></div>`;
function expectedFields(d,removable=false){
  return `<fieldset class="gqv-stack"><div class="gqv-pair"><label class="field">预期事实<select name="code" required>
    <option value="">选择事实</option>${options(d.facts)}</select></label><label class="field">状态<select name="status">${options(d.statuses)}</select></label></div>
    ${fields()}${removable?btn('remove','移除本项'):''}</fieldset>`;
}
function edits(action,d,s,arm){
  const rows=s.outputs[arm],last=s.reviews[arm];
  const original=`<details open><summary>输出 ${letters[arm]} · 原结论</summary>${rows?.map(f=>`<p>${esc(f.text)}</p>`).join('')||'空输出'}</details>`;
  const evidenceList=`<small>可用证据编号 · ${esc(Object.keys(s.evidence).join('、')||'无')}</small>`;
  if(action==='correct')return `${original}<label class="field">纠正类别<select name="verdict">${options(reasons)}</select></label>
    <label class="field">纠正后的结论<textarea name="text" required maxlength="1200" rows="3"></textarea></label>
    ${evidenceList}${fields()}${hint('纠正保留原文与评测统计。提交后需单独审核。')}`;
  if(action==='review')return `${original}<strong>${esc(reasons[last.verdict])} · 纠正 v${last.rev}</strong><p>${esc(last.text)}</p>
    <p>支持 · ${esc(last.support.join('、')||'无')}　反对 · ${esc(last.against.join('、')||'无')}</p>
    <p>纠正理由 · ${esc(last.reason)}</p><label class="field">审核决定<select name="decision" required><option value="">请选择</option>
      <option value="approve">通过</option><option value="reject">退回</option></select></label>`;
  return `${hint('核对后锁定本样本的标注，再计算原输出。无对应事实的判断保留未映射，暂缓计算该侧误判与漏项。')}
    ${evidenceList}${s.expected?'沿用已审核的评测案例标注。':`<div id="gqv-expected" class="gqv-stack">${expectedFields(d)}</div>
    ${btn('add','＋ 添加预期事实')}<label class="field">禁止结论（可多选）<select name="forbidden" multiple>${options(d.facts)}</select></label>`}
    ${s.outputs.map((output,i)=>(output||[]).map((f,j)=>f.code||f.status==='priority'?'':`<label class="field">
      ${letters[i]} · ${esc(f.text)}<select name="code-${i}-${j}"><option value="">暂不映射</option>${options(d.facts)}</select></label>`).join('')).join('')}`;
}
function editBody(action,form,v,s,arm){
  const common={sample:s.id,reason:v.reason};
  if(action==='correct')return {...common,arm,text:v.text,verdict:v.verdict,support:split(v.support),against:split(v.against)};
  if(action==='review')return {...common,arm,decision:v.decision};
  const expected=s.expected||Array.from(form.querySelectorAll('fieldset'),f=>{
    const {code,status,support,against}=f.elements;
    return {code:code.value,status:status.value,support:split(support.value),against:split(against.value)};
  });
  const codes=s.outputs.map((rows,i)=>(rows||[]).map((f,j)=>f.code||v['code-'+i+'-'+j]||null));
  return {...common,codes,expected,forbidden:s.expected?s.forbidden:new FormData(form).getAll('forbidden')};
}
async function readFile(form){
  const {file,data,authorized}=form.elements,selected=file.files[0];
  if(!authorized.checked||!!selected===!!data.value.trim())throw Error('请确认授权并提供一份文件或粘贴内容。');
  if(selected?.size>49152)throw Error('文件上限 48 KiB。');
  let raw=data.value;
  if(selected)raw=new TextDecoder('utf-8',{fatal:true}).decode(await selected.arrayBuffer());
  const body={source:'import',data:raw,authorized:true};
  if(new TextEncoder().encode(JSON.stringify(body)).length>64000)throw Error('请求过大，请拆分样本。');
  return body;
}

export function createGrading({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,hash,context,board,batch,index=0,preview,popup,busy=false;
  const workspace=()=>JSON.stringify([state.tenant,state.org_id,state.session,state.account,state.identity.actor,
    state.identity.scope,state.identity.roles,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
  const sample=()=>batch.samples[index];
  function release(){
    if(!popup)return;
    popup.dialog.removeEventListener('close',closed);
    popup.form.remove();popup=null;
  }
  function closed(){if(!popup?.dialog.open)release()}
  function destroy(){
    epoch++;board=null;batch=null;index=0;preview=null;busy=false;
    if(popup?.dialog.open&&popup.form.isConnected)closeModal();
    release();$('gqv-board')?.remove();
  }
  function current(n){
    if(n!==epoch||hash!==location.hash||version!==state.routeVersion)return false;
    if(context!==workspace()){destroy();toast(mismatch,true);return false}
    return true;
  }
  function verify(d){
    if(typeof d?.scope!=='string'||d.team!==!!state.account||d.tenant!==(state.tenant||state.org_id||'')||
      d.demo!==(state.config.mode==='demo')||d.offline!==state.config.offline||!token(d.context)||typeof d.can_manage!=='boolean'||
      board&&board.context!==d.context)throw Error(mismatch);
    try{checkWorkspace(state,d.scope,d.actor)}catch{throw Error(mismatch)}
  }
  function paint(){
    $('main').innerHTML=`<div id="gqv-board">${header(board)}${batch?detail(board,batch,index):
      metrics(board.history)+launcher(board)+history(board)}</div>`;
    for(const key of ['gqv-model','gqv-range'])$(key)?.addEventListener('change',()=>{
      if(current(epoch))$('gqv-trend').innerHTML=trend(board.history,$('gqv-model').value,$('gqv-range').value);
    });
    $('gqv-sample')?.addEventListener('change',event=>{
      if(busy||!current(epoch))return;
      index=event.target.selectedIndex;paint();$('gqv-sample').focus();
    });
  }
  function open(action,arm){
    const titles={import:'导入授权样本',annotate:'补充事实标注',correct:'人工纠正',review:'审核纠正'};
    const saves={import:'预览评测',annotate:'确认标注',correct:'提交纠正',review:'提交审核'};
    const html=action==='import'?importFields(board):edits(action,board,sample(),arm)+
      '<label class="field">理由与依据<textarea name="reason" required rows="2" maxlength="500"></textarea></label>';
    modal(titles[action],`<form class="gqv-form gqv-stack" id="gqv-${action}" autocomplete="off">${html}
      ${issue}<div class="gqv-line">${btn('cancel','取消')}${submitButton(saves[action])}</div></form>`);
    const form=$('gqv-'+action),dialog=form.closest('dialog');
    popup={action,arm,dialog,form};
    dialog.addEventListener('close',closed);
    form.querySelector('select,textarea')?.focus();
  }
  async function call(action,body){
    const result=await api('/api/grading/'+action,{...body,scope:board.scope,context:board.context});
    if(!board)return;
    verify(result);
    if(!validateBatch(result.batch)||board.can_manage&&!result.can_manage)throw Error(invalid);
    const b=result.batch;
    if(body.id&&body.id!==b.id||action==='preview'&&(b.rev!==0||b.source!==body.source)||
      action==='save'&&(b.rev!==1||b.digest!==body.digest)||body.rev!==undefined&&b.rev!==body.rev+1||
      action==='detail'&&b.rev<1)throw Error(mismatch);
    return b;
  }
  async function show(page,section,key){
    destroy();
    const n=epoch;
    version=state.routeVersion;hash=location.hash;context=workspace();
    if(page!=='grading'||(section||key)&&(section!=='detail'||!id(key)))throw Error('请从研判质量页面进入。');
    try{
      const d=await api('/api/grading');
      if(!current(n))return;
      verify(d);
      if(!Array.isArray(d.history)||!d.history.every(validateSummary)||!Array.isArray(d.sources)||!d.statuses||!d.facts)throw Error(invalid);
      board={...d,can_manage:d.can_manage&&!state.identity.roles.includes('auditor')&&(!state.account||state.permissions.includes('investigate'))};
      if(key){
        const result=await call('detail',{id:key});
        if(!current(n))return;
        batch=result;
      }
      paint();
    }catch(e){if(current(n)){destroy();throw e}}
  }
  function click(button){
    if(!board||!current(epoch)||busy||!button.isConnected||
      !($('gqv-board')?.contains(button)||popup?.dialog.open&&popup.form.contains(button)))return;
    const action=button.dataset.action.slice(4),value=button.dataset.value;
    if(action==='refresh')return route();
    if(action==='back'){
      if(hash==='#grading')return route();
      location.hash='grading';return;
    }
    if(action==='ref'){
      const details=$('gqv-evidence');
      const row=Array.from(details.querySelectorAll('[data-ref]')).find(el=>el.dataset.ref===value);
      if(row){details.open=true;row.focus();row.scrollIntoView({block:'center'})}
      return;
    }
    if(!board.can_manage)return;
    if(action==='cancel')return closeModal();
    if(action==='import'&&!board.demo&&!batch)return open(action);
    if(!batch?.rev)return;
    if(action==='add'&&$('gqv-expected')?.children.length<16)$('gqv-expected').insertAdjacentHTML('beforeend',expectedFields(board,true));
    if(action==='remove')button.closest('fieldset')?.remove();
    if(['annotate','correct','review'].includes(action))return open(action,Number(value));
  }
  async function submit(form,v){
    if(!board?.can_manage||!current(epoch)||busy||!form.isConnected)return;
    const n=epoch,dialog=popup,kind=form.id.slice(4);
    const active=()=>current(n)&&form.isConnected&&(dialog?popup===dialog&&dialog.dialog.open&&form===dialog.form:$('gqv-board')?.contains(form));
    if(!active())return;
    busy=true;form.inert=true;
    try{
      let action=kind,body;
      if(kind==='start'||kind==='import'){
        action='preview';body=kind==='import'?await readFile(form):{source:v.source};
      }else if(kind==='save'&&preview&&v.confirm){
        body={...preview,confirm:true,digest:batch.digest};
      }else if(dialog&&batch?.rev&&kind===dialog.action){
        body={...editBody(kind,form,v,sample(),dialog.arm),id:batch.id,rev:batch.rev};
      }else return;
      if(!active())return;
      const fresh=await call(action,body);
      if(!active())return;
      if(dialog){closeModal();release()}
      if(action==='save'){location.hash='grading/detail/'+fresh.id;return}
      if(action==='preview'){
        const prior=board.history.find(r=>r.id===fresh.id);
        if(prior){location.hash='grading/detail/'+prior.id;return}
        preview=body;index=0;
      }
      batch=fresh;paint();
      if(action==='preview')$('gqv-board').scrollIntoView({block:'start'});
      else toast('已记录，当前版本 v'+batch.rev);
    }catch(e){
      if(!active())return;
      if([403,404,409].includes(e.status)||[mismatch,invalid].includes(e.message)){
        destroy();
        $('main').innerHTML=`<section class="panel gqv-empty" role="alert"><h2>${e.status===403?'权限拒绝':'无法继续评测'}</h2>
          <p>${esc(e.message)}</p><a class="button" href="#grading">重新加载</a></section>`;
        $('main').querySelector('a').onclick=event=>{if(location.hash==='#grading'){event.preventDefault();route()}};
      }else{
        const alert=form.querySelector('.gqv-error');
        if(alert)alert.textContent=e.message;
        else toast(e.message,true);
      }
    }finally{if(n===epoch){busy=false;form.inert=false}}
  }
  return {show,destroy,click,submit};
}
