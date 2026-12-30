import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const btn=(action,label,extra='',key='')=>`<button type="button" class="button ${extra}" data-action="ptv-${action}" data-key="${esc(key)}">${label}</button>`;
const option=(key,label,selected)=>`<option value="${esc(key)}" ${selected?'selected':''}>${esc(label)}</option>`;
const choices=(items,selected)=>Object.entries(items).map(([key,label])=>option(key,label,key===selected)).join('');
const workspace=s=>JSON.stringify([s.account,s.org_id,s.tenant,s.session,s.identity.actor,s.identity.scope,s.identity.roles,
  s.identity.admin,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const count=n=>Number.isSafeInteger(n)&&n>=0;
const ratio=(v,percent=true)=>v.d?`${v.n} / ${v.d}${percent?' · '+v.percent+'%':''}`:'—（无分母）';
const seconds=n=>n==null?'—':`${n} 秒`;
const select=(key,label,items,value='',optional=false)=>`<label class="field">${esc(label)}
  <select name="${esc(key)}" ${optional?'':'required'}>${option('',optional?'无':'请选择',!value)}${choices(items,value)}</select></label>`;
const check=(key,label,required=true)=>`<label class="check"><input name="${key}" type="checkbox" ${required?'required':''}>${esc(label)}</label>`;
const steps=[
  ['记录基线','邀请 2–3 支独立团队，每队选 30–50 张。按来源与风险分层，覆盖修复、缺证、复发和例外。'],
  ['影子验证','随机分组或交叉分配，避免同人记忆。两人独立复核，分歧交第三人仲裁，特选反例单列。'],
  ['只读试用','核实工单与独立复测来源。计时分开记录操作和等待，统计跨页、重复录入与打回原因。'],
  ['访谈与决策','核对异常、复发和分歧。分别访谈值班、IT 与预算负责人，确认独立使用周次、续用与付费。']
];
const targetText='建议中位耗时下降 ≥30%，免录正确关联 ≥80%，无效阻断与人工干预不恶化。至少两队连续独立使用并愿续用，至少一位预算负责人愿讨论付费验证。';
const statsKeys=['n','judged','timed','people','unsafe','gaps','missing_links','wrong','unchecked','disagreements','unresolved','untracked','pending','unclear','unknown'];
const rates=['linked','blocked','manual','retested','coverage','recurrence'];
const totals=['seconds','wait','pages','reentry'];
const validRate=r=>count(r?.n)&&count(r.d)&&r.n<=r.d&&(r.d?Number.isFinite(r.percent)&&r.percent>=0&&r.percent<=100:r.percent===null);
function validStats(s){
  return statsKeys.every(k=>count(s?.[k]))&&s.timed<=s.n&&s.people<=s.timed&&rates.every(k=>validRate(s[k])&&s[k].d<=s.n)&&
    totals.every(k=>count(s[k]?.n)&&s[k].n<=s.n&&(s[k].n?count(s[k].sum):s[k].sum===null))&&
    ['median','per_person'].every(k=>s.timed?Number.isFinite(s[k])&&s[k]>0:s[k]===null);
}
const invalid=()=>Object.assign(Error('试点记录、授权或工作区已变化，请重新加载。'),{status:409});
function validate(state,d,synthetic,previous){
  const digest=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
  if(typeof d?.scope!=='string'||!d.scope||d.team!==!!state.account||d.tenant!==(state.tenant||'')||
      d.org_id!==(state.org_id||'')||d.demo!==(state.config.mode==='demo')||
      (d.demo&&d.scope!==state.identity.scope&&state.identity.scope?.startsWith('demo:'))||
      !digest(d.revision)||!digest(d.workspace)||d.synthetic!==synthetic||!count(d.now)||!d.now||
      previous&&previous.workspace!==d.workspace)throw invalid();
  checkWorkspace(state,d.scope,d.actor);
  const s=d.summary;
  if(!Array.isArray(d.teams)||!Array.isArray(d.notes)||!Array.isArray(s?.reasons)||s.production_approved!==false||
     typeof s.reviewable!=='boolean'||!['active','cases','n','judged','gaps','unsafe'].every(k=>count(s[k]))||
     !['adopted','repeated','paid','renew','budget'].every(k=>validRate(s[k]))||
     s.reviewable&&(synthetic||d.demo||s.reasons.length||s.unsafe||s.gaps||s.active<2||s.cases<60||s.adopted.n<2||!s.budget.n)||
     (synthetic||d.demo)&&(d.can_write||d.can_export)||!synthetic&&d.demo&&d.teams.length)throw invalid();
  const active=d.teams.filter(t=>t.status==='active');
  for(const t of d.teams){
    if(!(synthetic?/^X\d{3}$/:/^T\d{3}$/).test(t.code)||!['active','expired','revoked'].includes(t.status))throw invalid();
    if(t.status!=='active')continue;
    if(!synthetic&&(!count(t.expires)||t.expires<=d.now)||!Array.isArray(t.limits)||!Array.isArray(t.groups)||
       !['n','judged','cases','unsafe','gaps'].every(k=>count(t[k]))||
       !t.groups.every(g=>Array.isArray(g.limits)&&validStats(g.new)&&validStats(g.baseline)&&
          (g.faster===null||Number.isFinite(g.faster)))||
       t.groups.reduce((v,g)=>v+g.new.n+g.baseline.n,0)!==t.n||
       (d.can_write||synthetic)&&(!Array.isArray(t.batches)||t.batches.reduce((v,b)=>v+b.rows.length,0)!==t.n))throw invalid();
  }
  if(s.active!==active.length||['n','judged','cases','unsafe','gaps'].some(k=>s[k]!==active.reduce((v,t)=>v+t[k],0)))throw invalid();
  return d;
}

function verdict(board){
  const {summary:s,synthetic}=board;
  const title=synthetic?'合成演练 · 仅供练习':!s.n?'暂无真实试点数据':s.unsafe||s.gaps?'暂停扩大使用':
    s.reviewable?'建议目标已满足，待人工评审':'真实证据不足，暂不扩大使用';
  const warning=synthetic?'以下为隔离样本，不保存、不导出、不参与正式评审。':
    !s.n?'先核对授权，导入基线组和新版组的脱敏原始记录。':s.reviewable?'请独立复核团队、范围与异常记录。':'';
  return `<section class="panel ptv-verdict" aria-label="评审结论">
    <div class="ptv-status"><div>${icon('shield')}<strong>${title}</strong>${badge('不授予生产准入','orange')}</div>
    <p>${warning}${esc(s.reasons.join(' · '))}</p></div>
    <div class="ptv-metrics">${[
      [synthetic?'模拟团队':'有效团队',s.active,'建议 2–3 支'],[synthetic?'模拟自然样本':'现场自然样本',s.cases,'按团队与样本去重'],
      ['误放行',s.judged?s.unsafe:'—',s.n?`已记录建议 ${s.judged} / ${s.n}`:'尚无判断'],['证据缺口',s.n?s.gaps:'—','含特选反例'],
      ['连续使用且愿续用',s.adopted.d?ratio(s.adopted,false):'—','建议至少 2 支'],
      ['愿讨论付费验证',s.budget.d?ratio(s.budget,false):'—','建议至少 1 支']
    ].map(([label,value,hint],i)=>`<div><span>${label}</span><b class="${[2,3].includes(i)&&value>0?'danger':''}">${value}</b><small>${hint}</small></div>`).join('')}</div>
    </section>`;
}

function guide(d){
  return `<details class="panel ptv-guide" ${!d.teams.length?'open':''}>
    <summary>四周试点安排与建议目标</summary>
    <div class="ptv-steps">${steps.map(([title,body],i)=>`<div><strong>第 ${i+1} 周 · ${title}</strong><p>${body}</p></div>`).join('')}</div>
    <p>${targetText}</p></details>`;
}

function comparison(d,g){
  const {baseline:a,new:b}=g;
  const max=Math.max(a.median,b.median,1);
  const labels=['sample','stage','source','task','risk'].map(k=>k==='source'?g.source:d.fields[k][1][g[k]]);
  const total=(s,k,suffix='')=>`${s[k].sum===null?'—':s[k].sum+suffix}（${s[k].n}/${s.n}）`;
  const rate=(s,k)=>ratio(s[k],g.faster!==null);
  const rows=[
    ['样本 / 有计时 / 人数',s=>`${s.n} / ${s.timed} / ${s.people}`,'按组独立统计'],
    ['单单中位操作时间',s=>`<span class="ptv-time">${seconds(s.median)}
      ${s.median?`<meter min="0" max="${max}" value="${s.median}"></meter>`:''}</span>`,'建议下降 ≥30%'],
    ['人均操作时间',s=>seconds(s.per_person),'有效总秒数 ÷ 计时人数'],
    ['操作总时长',s=>total(s,'seconds',' 秒'),'括号内为记录数 / 样本数'],
    ['外部等待总时长',s=>total(s,'wait',' 秒'),'不计入实际操作'],
    ['跨页 / 重复录入',s=>total(s,'pages')+' / '+total(s,'reentry'),'累计次数'],
    ['免录正确关联',s=>rate(s,'linked'),'应关联为分母，建议 ≥80%'],
    ['错联 / 缺失 / 待核实',s=>`${s.wrong} / ${s.missing_links} / ${s.unchecked}`,'缺失保留在分母内'],
    ['误放行',s=>s.judged?`<b class="${s.unsafe?'danger':''}">${s.unsafe} / ${s.judged}</b>`:'—','已记录建议为分母，发现即暂停'],
    ['无效阻断',s=>rate(s,'blocked'),'满足关闭条件为分母，不恶化'],
    ['人工干预',s=>rate(s,'manual'),'已记录干预情况为分母，不恶化'],
    ['复测证据覆盖',s=>rate(s,'retested'),'有效复测 ÷ 全部样本'],
    ['证据缺口 / 分歧 / 待裁定',s=>`${s.gaps} / ${s.disagreements} / ${s.unresolved}`,'缺证须暂停扩大使用'],
    ['观察覆盖',s=>rate(s,'coverage'),'有观测 ÷ 满期'],
    ['确认复发',s=>rate(s,'recurrence'),'复发 ÷ 满期且证据充分'],
    ['未跟踪 / 不足 / 未满 / 未知',s=>`${s.untracked} / ${s.unclear} / ${s.pending} / ${s.unknown}`,'首期先记录基线']
  ];
  return `<div class="ptv-section"><div class="ptv-bar"><strong>${esc(labels.join(' · '))}</strong>
    ${badge(g.faster===null?'仅列原数':g.faster<0?'耗时上升 '+(-g.faster)+'%':'耗时下降 '+g.faster+'%',g.limits.length?'orange':'blue')}</div>
    <p>${esc(g.limits.join(' · ')||'本层满足对照建议，仍须核对全部团队与异常。')}</p>
    <div class="ptv-scroll"><table><thead><tr><th>指标</th><th>基线组</th><th>新版组</th><th>分母与目标</th></tr></thead>
    <tbody>${rows.map(([label,value,note])=>`<tr><th scope="row">${label}</th><td>${value(a)}</td><td>${value(b)}</td><td>${note}</td></tr>`).join('')}</tbody>
    </table></div></div>`;
}

function raw(d,t,index,write){
  const batch=t.batches[index];
  const describe=(r,k)=>esc(r[k]===null?'—':d.fields[k][1]?.[r[k]]??r[k]);
  return `<section class="panel"><div class="panel-header"><h2>${icon('clock')} 脱敏原始记录</h2>
    <select id="ptv-batch" aria-label="录入批次">${t.batches.map((b,i)=>option(i,`第 ${i+1} 批 · ${b.rows.length} 条 · ${b.at?stamp(b.at):'演练'}`,i===index)).join('')}</select></div>
    <div class="ptv-scroll ptv-ledger"><table><thead><tr><th>样本 / 操作人</th><th>组别</th><th>操作 / 等待（秒）</th>
      <th>关联</th><th>复测 / 建议</th><th>观察</th><th>核对</th></tr></thead><tbody>${batch.rows.map((r,i)=>`<tr>
      <th scope="row">${describe(r,'case')} / ${describe(r,'operator')}</th><td>${describe(r,'arm')}</td>
      <td>${describe(r,'seconds')} / ${describe(r,'wait')}</td><td>${describe(r,'link')}</td>
      <td>${describe(r,'retest')} / ${describe(r,'recommendation')}</td><td>${describe(r,'observation')}</td>
      <td>${btn('detail','明细','small',i)} ${write&&['pending','missing','unclear','unknown'].includes(r.observation)?btn('observe','补观察','small',i):''}</td></tr>`).join('')}</tbody></table></div></section>`;
}


function adoption(d,t,write){
  const f=t.feedback,s=d.summary;
  return `<section class="panel"><div class="panel-header"><h2>${icon('users')} 团队访谈 · ${esc(t.code)}</h2>
    ${write?btn('feedback',f?'更新访谈':'登记访谈','small'):''}</div><div class="ptv-section">
    ${f?`<div class="ptv-facts">${Object.entries(d.feedback).map(([k,[label,items]])=>`<span>${esc(label)}<b>${esc(items[f[k]])}</b></span>`).join('')}
      <span>无人陪同使用周次<b>${f.weeks===null?'未核实':f.weeks.length?'第 '+f.weeks.join('、')+' 周':'无'}</b></span></div>`:'<p>尚未登记访谈，未知意愿不按拒绝统计。</p>'}
    <p>全部有效团队 · 无人陪同连续使用 ${ratio(s.repeated,false)}　愿续用 ${ratio(s.renew,false)}　已付费 ${ratio(s.paid,false)}　分母为各项已核实团队数。</p>
    </div></section>`;
}

function dictionary(d){
  return `<details class="panel ptv-guide"><summary>脱敏模板字段与统计口径</summary>
    <p>仅填写代号与枚举键，禁止姓名、工单号、真实标识或密钥。数值缺测填 null，仲裁人与裁决仅在分歧仲裁时填写。每批最多 100 条。</p>
    <dl class="ptv-dict">${Object.entries(d.fields).map(([k,[label,rule,hi]])=>`<dt>${esc(k)} · ${esc(label)}</dt>
      <dd>${esc(typeof rule==='object'?Object.entries(rule).map(([key,v])=>key+' = '+v).join('，'):hi?rule+'–'+hi:rule)}</dd>`).join('')}</dl>
    <ul>${d.notes.map(n=>`<li>${esc(n)}</li>`).join('')}</ul></details>`;
}

function codeField(key,label,pattern,optional=false){
  return `<label class="field">${esc(label)}<input name="${esc(key)}" autocomplete="off" pattern="${esc(pattern)}"
    ${optional?'':'required'} placeholder="${esc(pattern[0]+'0'.repeat(Number(pattern.at(-2))))}"></label>`;
}
function editRow(fields){
  const order=['case','operator','arm','stage','task','risk','source','sample','seconds','wait','pages','reentry',
    'link','retest','recommendation','intervene','reason','observation','reviewer1','first','reviewer2','second','arbitrator','ruling'];
  return `<p>只用脱敏代号，计数未知留空。仲裁人和裁决仅在分歧仲裁时填写。</p><div class="ptv-inputs">${order.map(k=>{
    const [label,rule,max]=fields[k];
    if(max)return `<label class="field">${esc(label)}<input type="number" name="${k}" min="${rule}" max="${max}" step="1" placeholder="未记录"></label>`;
    return typeof rule==='string'?codeField(k,label,rule,k==='arbitrator'):select(k,label,rule,'',k==='ruling');
  }).join('')}</div>`;
}
function feedbackForm(d,t){
  const f=t.feedback;
  return `<div class="ptv-inputs">${Object.entries(d.feedback).map(([k,[label,items]])=>select(k,label,items,f?.[k]||'unknown')).join('')}</div>
    <p>无需产品方陪同的使用周次（相邻两周计连续使用）</p>
    <div class="actions">${[1,2,3,4].map(w=>`<label class="check"><input type="checkbox" name="w${w}" ${f?.weeks?.includes(w)?'checked':''}>第 ${w} 周</label>`).join('')}
    <label class="check"><input type="checkbox" name="none" ${f?.weeks?.length===0?'checked':''}>已核实未使用</label></div>
    <small>全部留空表示未核实。请根据访谈事实登记，不用预约代替实付。</small>`;
}
function dialogContent(action,d,t,row){
  switch(action){
    case 'authorize':return ['登记独立团队授权',`<p>仅在获得明确授权后保存。代号不可重复，原始授权凭证由试点方线下保管。</p>
      <div class="ptv-inputs">${codeField('code','独立团队代号','T[0-9]{3}')}${codeField('grant','授权凭据代号','G[0-9]{5}')}
      ${select('method','分配方法',d.methods)}<label class="field">授权截止（本地时间）<input type="datetime-local" name="expires" required></label></div>
      ${check('allow_export','另已获准下载本团队脱敏原始记录与汇总',false)}`,
      '已核实团队独立、授权有效，仅限本地分析脱敏真实记录，不连接或回写生产','登记授权'];
    case 'import':return ['分批导入 · '+t.code,`<p>本地读取 JSON，核对模板后仅提交脱敏字段。每批 1–100 条，一条不合规整批拒绝。相同样本同组不可重复。</p>
      <label class="field">选择脱敏模板文件<input type="file" name="file" accept=".json,application/json" required></label>
      <div class="ptv-preview" role="status">请先在本机脱敏，勿上传原始工单或演练数据。</div>`,
      '已核实来源、授权与分组，全部为本团队脱敏真实样本','确认导入'];
    case 'record':return ['逐条录入 · '+t.code,editRow(d.fields),'已独立复核并核实授权，仅录入脱敏真实样本','保存记录'];
    case 'feedback':return ['团队访谈 · '+t.code,feedbackForm(d,t),'已核对本团队的访谈与使用记录','保存访谈'];
    case 'observe':{
      const states=['unknown','pending','missing','unclear','clear','confirmed'];
      const list=states.slice(states.indexOf(row.observation)+1);
      return ['补充观察 · '+t.code,`<p>${esc(row.case)} · ${esc(d.fields.arm[1][row.arm])} · ${esc(d.fields.observation[1][row.observation])}</p>
        ${select('observation','最新观察',Object.fromEntries(list.map(k=>[k,d.fields.observation[1][k]])))}`,
        '已核对约定观察期与证据，复发结论提交后不可覆盖','保存观察'];
    }
    case 'revoke':return ['撤销授权 · '+t.code,'<p>撤权会清除此团队在试点台账中的样本和访谈，仅保留代号与撤权标记。原有下载文件需由持有人按授权约定处理。</p>',
      '确认撤销授权并停止该团队统计与导出','确认撤权'];
    case 'export':return ['导出脱敏报告 · '+t.code,`<p>将下载当前团队的 ${t.n} 条脱敏记录、分层对照、访谈、阈值与限制。仅限授权接收人使用，不含账号、来源地址与授权凭据。</p>`,
      '已核实导出授权仍有效，下载仅用于本次试点评审','下载 JSON'];
    case 'detail':return ['记录明细 · '+t.code,`<dl class="ptv-dict">${Object.entries(d.fields).map(([k,[label,values]])=>
      `<dt>${esc(label)}</dt><dd>${esc(row[k]===null?'—':typeof values==='object'?values[row[k]]:row[k])}</dd>`).join('')}</dl>`];
  }
}
function download(data,name){
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)+'\n'],{type:'application/json;charset=utf-8'}));
  const a=document.createElement('a');
  a.href=url;a.download='TraceLens-试点-'+name+'.json';
  document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}

async function parseBatch(file,d,t){
  if(!file||!file.size||file.size>256*1024)throw Error('请选择不超过 256 KiB 的脱敏 JSON 文件。');
  let batch;
  try{batch=JSON.parse(await file.text())}catch{throw Error('文件不是有效的 UTF-8 JSON。')}
  if(batch?.format!==d.format||batch.team!==t.code||Object.keys(batch).length!==3||!Array.isArray(batch.rows)||
      !batch.rows.length||batch.rows.length>100)throw Error('请使用当前团队的正式脱敏模板，每批 1–100 条。');
  for(const [i,r] of batch.rows.entries()){
    if(!r||Object.keys(r).length!==Object.keys(d.fields).length)throw Error(`第 ${i+1} 条模板字段不完整。`);
    for(const [k,[label,rule,max]] of Object.entries(d.fields)){
      const v=r[k];
      if(v===null&&(max||['arbitrator','ruling'].includes(k)))continue;
      const valid=max?Number.isInteger(v)&&v>=rule&&v<=max:
        typeof v==='string'&&(typeof rule==='string'?new RegExp('^'+rule+'$').test(v):Object.hasOwn(rule,v));
      if(!valid)throw Error(`第 ${i+1} 条“${label}”不符合脱敏模板。`);
    }
  }
  return batch;
}


export function createPilots({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,root,form,board,team,selectedRow,expiryTimer,batch=0,group=0;
  const active=()=>form?.isConnected&&form.closest('dialog')?.open;
  const can=right=>!state.account||(!state.identity.roles.includes('auditor')&&state.permissions.includes(right));
  const write=()=>board?.can_write===true&&can('investigate')&&!board.synthetic&&!board.demo;
  const exportable=()=>write()&&board.can_export===true&&can('export')&&team?.allow_export===true;
  const snapshot=()=>({scope:board.scope,actor:board.actor,workspace:board.workspace,revision:board.revision});
  function dismiss(){
    if(active())closeModal();
    form?.remove();form=selectedRow=null;
  }
  function destroy(){
    epoch++;clearTimeout(expiryTimer);dismiss();root?.remove();
    root=board=team=null;
  }
  function current(n){
    if(epoch!==n||state.routeVersion!==version||location.hash!=='#pilots')return false;
    if(context!==workspace(state)){
      destroy();toast('工作区已切换，请重新进入。',true);return false;
    }
    return true;
  }
  function fail(error,n){
    if(!current(n))return;
    if(error.status===400&&active()){
      form.querySelector('[role=alert]').textContent=error.message;return;
    }
    destroy();
    root=document.createElement('div');
    root.className='panel panel-body';
    root.innerHTML=`<p role="alert">${esc(error.message)}</p>${btn('refresh','重新加载')}`;
    document.getElementById('main').replaceChildren(root);
  }
  function choose(t){
    team=t;batch=Math.max(0,(t?.batches?.length||0)-1);group=0;
  }
  function render(){
    const d=board,t=team;
    const activeTeams=d.teams.filter(v=>v.status==='active');
    const closed=d.teams.filter(v=>v.status!=='active');
    const source=d.demo?'演练工作区':d.scope==='local://offline'?'本机离线库':'当前来源';
    const groupName=g=>['sample','stage','source','task','risk'].map(k=>k==='source'?g.source:d.fields[k][1][g[k]]).join(' · ');
    const menu=`<div class="actions">${!d.synthetic?btn('refresh',icon('refresh')+' 刷新'):''}
      ${d.synthetic?btn('refresh','返回正式试点','primary'):btn('exercise',icon('evaluation')+' 合成演练')}
      ${!d.synthetic?btn('template',icon('download')+' 脱敏模板'):''}
      ${write()?btn('authorize',icon('plus')+' 登记团队授权','primary'):''}</div>`;
    root.innerHTML=`<div class="page-heading"><div><div class="actions"><h1>试点对照与验收</h1>
      ${badge(d.synthetic?'隔离合成演练':'正式试点',d.synthetic?'orange':'blue')}${write()?'':badge('只读','outline')}</div>
      <p class="subtitle">${source} · 仅本人可见 · 不接入生产、不外发或回写 · ${stamp(d.now)}</p></div>${menu}</div>
      ${verdict(d)}
      ${!t?guide(d):''}
      <section class="panel">
        <div class="panel-header"><h2>${icon('users')} ${d.synthetic?'模拟团队':'授权团队'}</h2>
        ${t?`<select id="ptv-team" aria-label="选择团队">${activeTeams.map(v=>option(v.code,
          v.code+' · '+v.cases+(d.synthetic?' 张模拟样本':' 张现场样本')+(v.unsafe?' · 误放行 '+v.unsafe:v.gaps?' · 缺证 '+v.gaps:''),v===t)).join('')}</select>`:''}</div>
        ${t?`<div class="ptv-section"><div class="ptv-bar">
          <strong>${esc(t.code)}　${esc(d.methods[t.method])} · ${t.n} 条记录</strong>
          <span>${d.synthetic?'仅供演练':`授权至 ${stamp(t.expires)} · ${t.allow_export?'已授权导出':'未授权导出'}`}</span></div>
          ${t.limits.length?`<p>${esc(t.limits.join(' · '))}</p>`:''}
          <div class="actions">${write()?btn('import','分批导入','primary')+btn('record','逐条录入')+btn('feedback','登记访谈'):''}
            ${exportable()?btn('export',icon('download')+' 导出本团队'):''}
            ${write()?btn('revoke','撤销授权','small'):''}</div></div>`:
          `<div class="ptv-empty">${icon('columns')}<div><strong>暂无有效授权团队</strong>
          <p>${d.demo?'演练工作区禁用正式录入。可查看隔离演练。':write()?'先登记团队及授权期限，再下载本队模板，逐条录入或分批导入。':'当前账号仅查看已授权汇总。'}</p></div></div>`}
        ${closed.length?`<div class="ptv-retired">${closed.map(v=>badge(v.code+(v.status==='revoked'?' 已撤权':' 已过期'),'outline')).join('')} 不再统计或导出</div>`:''}</section>
      ${t?`<section class="panel"><div class="panel-header"><h2>${icon('columns')} 同类任务对照</h2>
        ${t.groups.length?`<select id="ptv-group" aria-label="选择对照分层">${t.groups.map((g,i)=>option(i,groupName(g)+' · '+(g.baseline.n+g.new.n)+' 条',i===group)).join('')}</select>`:''}</div>
        ${t.groups.length?comparison(d,t.groups[group]):'<p class="ptv-section">尚无可比较记录。基线与新版使用相同口径，缺少的一组不补零。</p>'}</section>
        ${t.batches?.length?raw(d,t,batch,write()):''}${adoption(d,t,write())}${guide(d)}`:''}
      <p class="ptv-foot">未见误放行不代表风险为零。缺证、误放行或授权范围变化时暂停扩大使用。仅报告已登记样本。</p>
      ${dictionary(d)}`;
  }

  function install(d,code){
    board=d;
    choose(d.teams.find(t=>t.code===code&&t.status==='active')||d.teams.find(t=>t.status==='active'));
    clearTimeout(expiryTimer);
    if(!d.synthetic&&team){
      const deadline=Math.min(...d.teams.filter(t=>t.status==='active').map(t=>t.expires));
      const n=epoch;
      const check=()=>{
        if(!current(n))return;
        const remaining=deadline*1000-Date.now();
        if(remaining<=0)fail(invalid(),n);
        else expiryTimer=setTimeout(check,Math.min(remaining,86400000));
      };
      expiryTimer=setTimeout(check,Math.min(86400000,Math.max(0,deadline*1000-Date.now())));
    }
    render();
  }
  async function show(page,section,id){
    destroy();
    if(page!=='pilots'||section||id||location.hash!=='#pilots')throw Error('请从导航重新进入试点。');
    const n=epoch;context=workspace(state);version=state.routeVersion;
    try{
      const data=await api('/api/pilots');
      if(!current(n))return;
      const d=validate(state,data,false);
      root=document.createElement('div');root.id='ptv-board';
      root.onchange=e=>{
        if(!current(epoch)||root.hasAttribute('aria-busy'))return;
        const {id,value}=e.target;
        if(id==='ptv-team')choose(board.teams.find(t=>t.code===value&&t.status==='active'));
        else if(id==='ptv-group')group=Number(value);
        else if(id==='ptv-batch')batch=Number(value);
        else return;
        render();root.querySelector('#'+id)?.focus({preventScroll:true});
      };
      install(d);document.getElementById('main').replaceChildren(root);
    }catch(error){fail(error,n)}
  }
  function open(action,key){
    const row=team?.batches?.[batch]?.rows[key];
    const [title,body,confirm,save]=dialogContent(action,board,team,row);
    dismiss();
    modal(title,`<form class="ptv-form" id="ptv-${action}">${body}
      ${confirm?check('confirm',confirm):''}<p role="alert" class="danger"></p><div class="actions">
      ${btn('cancel',save?'取消':'关闭')}${save?`<button type="submit" class="button primary">${save}</button>`:''}</div></form>`);
    selectedRow=row;form=document.getElementById('ptv-'+action);
    if(action==='import'){
      const target=form,preview=form.querySelector('[role=status]');
      form.elements.file.onchange=async e=>{
        const file=e.target.files[0];
        target.elements.confirm.checked=false;
        try{
          const data=await parseBatch(file,board,team);
          if(form!==target||target.elements.file.files[0]!==file)return;
          const base=data.rows.filter(r=>r.arm==='baseline').length;
          preview.textContent=`已在本地核对 · 基线 ${base} 条 · 新版 ${data.rows.length-base} 条 · 特选 ${data.rows.filter(r=>r.sample==='selected').length} 条`;
        }catch(error){if(form===target&&target.elements.file.files[0]===file)preview.textContent=error.message}
      };
    }
  }
  async function click(button){
    const n=epoch;
    if(!current(n))return;
    const {action,key}=button.dataset;
    if(action==='ptv-cancel'&&active()&&form.contains(button))return dismiss();
    if(!root?.contains(button))return;
    if(action==='ptv-refresh')return route();
    if(root.hasAttribute('aria-busy'))return;
    if(action==='ptv-template'&&!board.synthetic){
      const fields=Object.fromEntries(Object.entries(board.fields).map(([k,[,rule,max]])=>[k,
        max||['ruling','arbitrator'].includes(k)?null:'']));
      return download({format:board.format,team:team?.code||'',rows:[fields]},(team?.code||'空白')+'-脱敏模板');
    }
    if(action==='ptv-exercise'&&!board.synthetic){
      root.setAttribute('aria-busy','true');
      try{
        const data=await api('/api/pilots/exercise',snapshot());
        if(!current(n))return;
        if(data.revision===board.revision)throw invalid();
        install(validate(state,data,true,board));
      }catch(error){fail(error,n)}finally{if(current(n))root.removeAttribute('aria-busy')}
      return;
    }
    if(action==='ptv-detail'||write()&&['ptv-authorize','ptv-import','ptv-record','ptv-feedback','ptv-revoke','ptv-observe'].includes(action)||
       action==='ptv-export'&&exportable())open(action.slice(4),key);
  }
  async function submit(target,v){
    const n=epoch;
    if(!current(n)||!active()||form!==target||!write()||root.hasAttribute('aria-busy'))return;
    let action=form.id.slice(4);
    const body={...snapshot(),code:team?.code,confirm:v.confirm==='on'};
    if(!body.confirm||action==='detail'||action==='export'&&!exportable())return;
    root.setAttribute('aria-busy','true');
    try{
      if(action==='authorize')Object.assign(body,{code:v.code,grant:v.grant,method:v.method,
        expires:new Date(v.expires).getTime()/1000,allow_export:v.allow_export==='on'});
      if(action==='feedback'){
        const weeks=[1,2,3,4].filter(w=>v['w'+w]==='on');
        if(weeks.length&&v.none)throw Object.assign(Error('请核对使用周次。'),{status:400});
        body.answers=Object.fromEntries(Object.keys(board.feedback).map(k=>[k,v[k]]));
        body.answers.weeks=weeks.length||v.none?weeks:null;
      }
      if(action==='observe')Object.assign(body,{case:selectedRow.case,arm:selectedRow.arm,observation:v.observation});
      if(action==='import'){
        try{body.batch=await parseBatch(v.file,board,team)}catch(error){throw Object.assign(error,{status:400})}
        if(!current(n)||!active()||form!==target||!target.elements.confirm.checked||target.elements.file.files[0]!==v.file)return;
      }
      if(action==='record'){
        const row=Object.fromEntries(Object.entries(board.fields).map(([k,[,,max]])=>[k,v[k]===''?null:max?Number(v[k]):v[k]]));
        body.batch={format:board.format,team:team.code,rows:[row]};action='import';
      }
      const result=await api('/api/pilots/'+action,body);
      if(!current(n))return;
      if(result.workspace!==board.workspace||result.scope!==board.scope||result.actor!==board.actor||result.synthetic!==false)throw invalid();
      if(action==='export'){
        if(!active()||form!==target||!exportable())return;
        const fresh=await api('/api/pilots');
        if(!current(n)||!active()||form!==target||!exportable())return;
        const latest=validate(state,fresh,false,board).teams.find(t=>t.code===body.code);
        const doc=result.export;
        if(fresh.revision!==board.revision||result.revision!==board.revision||!fresh.can_export||!latest?.allow_export||
           latest.status!=='active'||latest.expires*1000<=Date.now()||doc?.kind!=='pilots-report'||doc.synthetic!==false||
           doc.production_approved!==false||JSON.stringify(doc.report)!==JSON.stringify(latest))throw invalid();
        download(doc,body.code+'-脱敏对照');dismiss();return;
      }
      if(result.revision===board.revision)throw invalid();
      dismiss();install(validate(state,result,false,board),body.code);toast('试点记录已更新');
    }catch(error){
      if(error.status!==400||form===target&&active())fail(error,n);
    }finally{if(current(n))root.removeAttribute('aria-busy')}
  }
  return {show,destroy,click,submit};
}
