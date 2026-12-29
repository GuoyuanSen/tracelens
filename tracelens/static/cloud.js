import {badge,esc,icon,localInput,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const kinds={cloud:'云资源',container:'容器'};
const levels={high:'高风险',medium:'中风险',low:'低风险',pending:'待核实'};
const policies={pass:'通过',fail:'未通过',unknown:'未知'};
const reviews={pending:'待复核',stale:'需重新复核',reviewed:'已复核'};
const actions={import:'导入快照',demo:'载入演练数据',update:'更新快照',assign:'安排复核',review:'记录复核意见'};
const tones={high:'red',medium:'orange',low:'green',pending:'outline',stale:'orange',reviewed:'green'};
const pageSize=10;
const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
const validId=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const count=n=>Number.isSafeInteger(n)&&n>=0;
const time=n=>count(n)&&n>0&&n<1e10;
const date=n=>time(n)?stamp(n):'未设置';
const yesNo=v=>v===true?'是':v===false?'否':'未知';
const nameOf=r=>r.name||r.resource_id;
const overdue=(r,now)=>r.due>0&&r.due<=now&&r.review_state!=='reviewed';
const risk=r=>badge(levels[r.rating.level],tones[r.rating.level]);
const status=r=>badge(reviews[r.review_state],tones[r.review_state]);
const clip=v=>`<span class="cgv-clip" title="${esc(v)}">${esc(v||'—')}</span>`;
const btn=(action,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="cgv-${action}" ${attrs}>${text}</button>`;
const submitButton=t=>`<button type="submit" class="button primary">${t}</button>`;
const select=(name,title,options)=>`<select name="${name}" aria-label="${title}">${Object.entries(options)
  .map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select>`;
const card=(title,body,tools='')=>`<section class="panel cgv-card"><div class="cgv-line"><h2>${title}</h2>${tools}</div>${body}</section>`;
const facts=rows=>`<dl class="cgv-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v||'未知')}</dd></div>`).join('')}</dl>`;
const errorSlot='<div class="cgv-error" role="alert"></div>';
const refresh=btn('refresh',icon('refresh'),'','aria-label="刷新清单" title="刷新清单"');
const back='<a class="button small" href="#cloud">返回资源清单</a>';
const cancel=btn('dismiss','取消');
const mismatch='工作区已切换，请刷新后重新进入。';

function validSnapshot(r){
  return r&&validId(r.id)&&digest(r.basis)&&time(r.observed)&&Object.hasOwn(kinds,r.kind)&&Object.hasOwn(policies,r.policy)&&
    [r.resource_id,r.provider,r.account,r.region].every(v=>typeof v==='string'&&v)&&
    [r.name,r.owner,r.cluster,r.namespace].every(v=>typeof v==='string')&&
    [r.public,r.encrypted,r.privileged].every(v=>v===null||typeof v==='boolean');
}
function validItem(r,actor){
  return validSnapshot(r)&&count(r.rev)&&r.rev>0&&typeof r.responsible==='string'&&(r.due===0||time(r.due))&&
    Object.hasOwn(reviews,r.review_state)&&Array.isArray(r.history)&&r.history.every(e=>e?.actor===actor&&time(e.at))&&
    r.rating&&typeof r.rating.stale==='boolean'&&Object.hasOwn(levels,r.rating.level)&&
    [r.rating.reasons,r.rating.gaps,r.rating.actions].every(Array.isArray);
}
function overview({metrics:m}){
  const split=m.total?m.cloud*100/m.total:0;
  const kind=(k,value)=>`<button type="button" data-action="cgv-kind" data-key="${k}" aria-pressed="false">
    <i></i>${kinds[k]} <b>${value}</b></button>`;
  const shortcuts=[['high','高风险','alert'],['unknown','待核实','help'],['overdue','复核逾期','clock'],['reviewed','已复核','check']];
  return `<section class="cgv-metrics" aria-label="全部资源统计">
    <div class="panel cgv-total"><div class="cgv-line"><h2>资源总数</h2><strong>${m.total}</strong></div>
      <svg class="cgv-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">${m.total?
        `<rect width="${split}" height="6"/><rect x="${split}" width="${100-split}" height="6"/>`:''}</svg>
      <div class="cgv-line">${kind('cloud',m.cloud)}${kind('container',m.containers)}</div></div>
    ${shortcuts.map(([key,title,symbol])=>`<button type="button" class="panel cgv-metric" data-action="cgv-metric" data-key="${key}" aria-pressed="false">
      <span class="cgv-line">${title}${icon(symbol)}</span><strong>${m[key]}</strong></button>`).join('')}
  </section>`;
}
function row(r,now){
  const href='#cloud/detail/'+r.id,late=overdue(r,now);
  const place=r.kind==='container'?[r.cluster,r.namespace]:[r.account,r.region];
  const due=r.due?localInput(r.due).replace('T',' '):'未设期限';
  return `<tr><td><a class="cgv-title" href="${href}">${clip(nameOf(r))}</a><small>${clip(r.resource_id)}</small></td>
    <td>${clip(kinds[r.kind]+' · '+r.provider)}<small>${clip(place.filter(Boolean).join(' / '))}</small></td>
    <td>${risk(r)}</td>
    <td><span class="cgv-policy" data-policy="${r.policy}">${policies[r.policy]}</span>
      <small title="${esc(date(r.observed))}" class="${r.rating.stale?'cgv-warn':''}">${r.rating.stale?'已过时 · ':''}${localInput(r.observed).slice(0,10)}</small></td>
    <td>${clip(r.responsible||'未分配')}<small>${clip('归属 · '+(r.owner||'未知'))}</small></td>
    <td>${status(r)}<small class="${late?'cgv-late':''}" title="${esc(date(r.due))}">${late?'逾期 · '+due.slice(0,10):due}</small></td>
    <td><a href="${href}" aria-label="查看 ${esc(nameOf(r))} 的资源详情">详情${icon('chevron')}</a></td></tr>`;
}
function profile(r){
  const fields=[['资源标识',r.resource_id],['快照归属人',r.owner],['云服务商',r.provider],['账号',r.account],['区域',r.region],['观测时间',date(r.observed)]];
  if(r.kind==='container')fields.push(['集群',r.cluster],['命名空间',r.namespace]);
  const flags=[['已有策略',policies[r.policy]],['公开访问',yesNo(r.public)],['已加密',yesNo(r.encrypted)],['特权标记',yesNo(r.privileged)]];
  return `<section class="panel cgv-card cgv-profile" aria-label="资源快照">
    <div class="cgv-line"><h2>${icon(r.kind==='cloud'?'globe':'box')}${esc(nameOf(r))}</h2>
      <div class="actions">${badge(kinds[r.kind],'blue')}${risk(r)}</div></div>
    ${facts(fields)}<div class="cgv-flags">${facts(flags)}</div></section>`;
}
function assessment({rating:r}){
  const bullets=list=>`<ul>${list.map(t=>`<li>${esc(t)}</li>`).join('')}</ul>`;
  const gaps=r.gaps.length?`<div class="cgv-notice"><h3>证据缺口</h3>${bullets(r.gaps)}</div>`:'';
  const advice=r.actions.length?`<div class="cgv-advice"><h3>复核建议</h3>${bullets(r.actions)}</div>`:'';
  return card('风险依据',(r.reasons.length?bullets(r.reasons):'<p>请核实已有记录，缺失信息不能视为通过。</p>')+gaps+advice,
    r.stale?badge('观测已过时','orange'):'');
}
function governance(r,manage,now){
  const late=overdue(r,now)?badge('复核逾期','red'):'';
  const stale=r.review_state==='stale'?'<p class="cgv-notice">此前复核已失效，请按当前快照重新核对。</p>':'';
  if(!manage)return card('复核安排',stale+facts([['治理责任人',r.responsible||'未分配'],['复核期限',date(r.due)]]),status(r)+late);
  const assign=`<form id="cgv-assign" class="cgv-stack" autocomplete="off">
    <label class="field">治理责任人<input name="responsible" maxlength="128" required value="${esc(r.responsible)}" placeholder="填写负责复核的人员"></label>
    <label class="field">复核期限（${esc(zone)}）<input type="datetime-local" name="due" required value="${r.due?localInput(r.due):''}"></label>
    <label class="field">分派说明（选填）<textarea name="note" maxlength="1000" rows="2" placeholder="记录分工和核对范围"></textarea></label>
    ${errorSlot}<div class="actions">${submitButton('保存复核安排')}</div></form>`;
  const review=`${stale}<form id="cgv-review" class="cgv-stack" autocomplete="off">
    <label class="field">复核意见<textarea name="note" maxlength="1000" rows="3" required placeholder="记录核对依据、结论和后续事项"></textarea></label>
    <small>仅记录本次人工复核，不会改变已有策略结果或风险等级。</small>
    ${errorSlot}<div class="actions">${submitButton('提交复核')}</div></form>`;
  return card('复核安排',assign,late)+card('人工复核',review,status(r));
}
function history(r){
  const entries=[...r.history].reverse().map(e=>`<li><div class="cgv-line">
    <b>${esc(Object.hasOwn(actions,e.action)?actions[e.action]:e.action)}</b><small>${esc(date(e.at))}</small></div>
    <small>${esc(e.actor)}</small><p>${esc(e.note)}</p></li>`).join('');
  return card('复核记录',entries?`<ol class="cgv-log">${entries}</ol>`:'<small>暂无复核记录</small>',`<small>版本 ${r.rev}</small>`);
}
async function snapshot(form,scope){
  const file=form.elements.file.files[0],text=form.elements.content.value;
  if(file&&text.trim())throw Error('请选择文件或粘贴内容，不能同时提供两份快照。');
  const large='请求超过 1 MiB，请拆分后分批导入。';
  if((file?.size??text.length)>1048576)throw Error(large);
  let content=text;
  if(file){
    try{content=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer())}
    catch{throw Error('无法读取快照，请检查文件是否为 UTF-8 编码。')}
  }
  if(!content.trim())throw Error('请选择非空文件或粘贴快照。');
  // Include the confirmation envelope so a successful preview can still be imported.
  if(new Blob([JSON.stringify({scope,content,digest:'0'.repeat(64),confirm:true})]).size>1048576)throw Error(large);
  return content;
}
function preview(result){
  const {created,updated,unchanged,items}=result,total=created+updated+unchanged;
  if(!digest(result.digest)||![created,updated,unchanged].every(count)||!total||!Array.isArray(items)||
      items.length!==Math.min(total,10)||!items.every(validSnapshot)||new Set(items.map(r=>r.id)).size!==items.length)
    throw Error('预览结果不完整，请重新核对快照。');
  return `<div class="cgv-line"><strong>共 ${total} 条</strong>
    <div class="actions">${badge('新增 '+created,'green')}${badge('更新 '+updated,'blue')}${badge('未变 '+unchanged,'outline')}</div></div>
    <small>${total>items.length?'仅展示前 '+items.length+' 条。':''}确认后将导入整份快照，依据有变化的记录需要重新复核。</small>
    <div class="table-wrap"><table class="cgv-preview" aria-label="导入预览">
      <thead><tr><th>资源 / 标识</th><th>类别 / 位置</th><th>已有策略</th><th>快照归属人</th></tr></thead>
      <tbody>${items.map(r=>`<tr><td>${clip(nameOf(r))}<small>${clip(r.resource_id)}</small></td>
        <td>${clip(kinds[r.kind]+' · '+r.provider)}<small>${clip([r.account,r.region,r.cluster,r.namespace].filter(Boolean).join(' / '))}</small></td>
        <td>${policies[r.policy]}</td><td>${clip(r.owner||'未知')}</td></tr>`).join('')}</tbody>
    </table></div>
    ${errorSlot}<div class="cgv-line">${btn('back','返回修改')}<div class="actions">${cancel}${submitButton('确认导入')}</div></div>`;
}
function download(markdown){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('未收到脱敏摘要，请刷新后重试。');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  a.download='TraceLens-cloud.md';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createCloud({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,hash,board,item,page,loadedAt,saving,popup;
  const workspace=()=>JSON.stringify([state.tenant,state.org_id,state.org,state.session,state.account,state.identity.actor,
    state.identity.roles,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
  const can=right=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(right));
  const manage=()=>board.can_manage===true&&can('investigate');
  const canExport=()=>board.can_export===true&&can('export');
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  function current(n){
    if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
    if(context!==workspace()){destroy();toast(mismatch,true);return false}
    return true;
  }
  function active(source){
    return source.isConnected&&($('cgv-board')?.contains(source)||
      (popup?.form.contains(source)&&popup.dialog.open));
  }
  function heading(detail){
    const tools=(canExport()&&board.items.length?btn('export',icon('download')+' 导出脱敏摘要','',
      'title="导出当前清单全部资源的脱敏统计，不受筛选影响"'):'')+
      (!manage()||detail?'':board.demo?btn('demo',icon('box')+' 载入演练数据','primary'):btn('import',icon('plus')+' 导入快照','primary'));
    return `<div class="cgv-line cgv-head"><div><div class="actions"><h1>${detail?'资源详情':'云与容器治理'}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>${detail?'复核安排仅保存在当前账号，不发送通知，不更改资源配置。':'仅核对已有离线快照中的策略结果与责任归属，不连接云账号或集群。'}</p></div>
      <div class="actions">${detail?back:''}${refresh}${tools}</div></div>`;
  }
  function empty(){
    const hint=!manage()?'当前账号仅可查看已有快照。':board.demo?
      '选择「载入演练数据」，用合成的云资源和容器记录练习分派与复核。':
      '选择「导入快照」，粘贴或选择 UTF-8 JSON 数组或 CSV 文件，预览后再确认导入。';
    return `<section class="panel cgv-empty">${icon('box')}<h2>暂无资源快照</h2><p>${hint}</p></section>`;
  }
  function list(){
    const table=`<section class="panel cgv-list"><div class="cgv-line cgv-toolbar"><h2>资源清单</h2>
      <form id="cgv-filter" class="actions" autocomplete="off">
        <label class="cgv-search">${icon('search')}<input type="search" name="q" aria-label="搜索资源、账号、集群或责任人" maxlength="160" placeholder="资源、账号、集群或责任人"></label>
        ${select('kind','资源类别',{'':'全部类别',...kinds})}
        ${select('level','风险等级',{'':'全部风险',...levels})}
        ${select('status','复核状态',{'':'全部状态',...reviews,overdue:'复核逾期',unassigned:'未分配'})}
        ${btn('reset','重置','ghost')}</form></div><div id="cgv-rows"></div></section>`;
    $('cgv-board').innerHTML=heading(false)+overview(board)+(board.items.length?table:empty());
    if(!board.items.length){
      for(const b of $('cgv-board').querySelectorAll('.cgv-metrics button'))b.disabled=true;
      return;
    }
    const n=epoch;
    $('cgv-filter').addEventListener('input',()=>{if(current(n))rows(1)});
    rows(1);
  }
  function rows(number){
    const {q,kind,level,status}=Object.fromEntries(new FormData($('cgv-filter'))),query=q.trim().toLowerCase();
    const selected=[kind,level==='pending'?'unknown':level,status];
    for(const b of $('cgv-board').querySelectorAll('[data-key]'))b.setAttribute('aria-pressed',String(selected.includes(b.dataset.key)));
    const list=board.items.filter(r=>{
      if(kind&&r.kind!==kind||level&&r.rating.level!==level)return false;
      if(status==='overdue'){if(!overdue(r,board.now))return false}
      else if(status==='unassigned'){if(r.responsible)return false}
      else if(status&&r.review_state!==status)return false;
      return !query||[r.name,r.resource_id,r.provider,r.account,r.region,r.cluster,r.namespace,r.owner,r.responsible]
        .some(v=>v?.toLowerCase().includes(query));
    });
    const pages=Math.ceil(list.length/pageSize);
    page=Math.max(1,Math.min(pages,number));
    $('cgv-rows').innerHTML=list.length?`<div class="table-wrap"><table class="cgv-table" aria-label="云资源与容器清单">
      <thead><tr><th>资源 / 标识</th><th>类别 / 位置</th><th>风险等级</th><th>策略 / 观测日期</th>
        <th>责任人 / 归属</th><th>复核状态 / 期限</th><th>操作</th></tr></thead>
      <tbody>${list.slice((page-1)*pageSize,page*pageSize).map(r=>row(r,board.now)).join('')}</tbody></table></div>
      <div class="cgv-line cgv-pager"><span role="status">共 ${list.length} 项资源</span><div class="actions">
        ${btn('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${btn('next','下一页','',page===pages?'disabled':'')}</div></div>`:
      `<div class="cgv-empty" role="status"><p>没有匹配的资源，请调整筛选条件。</p>${btn('reset','清除筛选')}</div>`;
  }
  function detail(){
    $('cgv-board').innerHTML=heading(true)+(item?`<div class="cgv-columns">
      <div class="cgv-stack">${profile(item)}${assessment(item)}${history(item)}</div>
      <div class="cgv-stack">${governance(item,manage(),now())}</div></div>`:
      '<section class="panel cgv-empty"><h2>未找到此资源</h2><p>请返回资源清单，核对当前来源和资源标识。</p></section>');
  }
  function releasePopup(){
    if(!popup)return;
    popup.dialog.removeEventListener('close',onClose);
    popup.form.remove();
    popup=null;
  }
  function onClose(){
    if(!popup?.dialog.open)releasePopup();
  }
  function openForm(action,title,html,pending){
    releasePopup();
    modal(title,`<form id="cgv-${action}" class="cgv-modal cgv-stack" autocomplete="off">${html}</form>`);
    const form=$('cgv-'+action),dialog=form.closest('dialog');
    popup={action,form,dialog,pending};
    dialog.addEventListener('close',onClose);
    (form.elements.content||form.querySelector('button'))?.focus();
  }
  function importForm(content=''){
    openForm('preview','导入离线快照',`<p>仅导入本组织已有记录。请先移除凭据和连接地址，每次最多 2,000 条，请求不超过 1 MiB。</p>
      <label class="field">粘贴 JSON 数组或 CSV
        <textarea name="content" rows="5" maxlength="1048576" spellcheck="false" placeholder="在此粘贴内容，或在下方选择一份 UTF-8 文件"></textarea></label>
      <label class="field">选择文件<input name="file" type="file" accept=".json,.csv,application/json,text/csv"></label>
      <details><summary>查看快照字段与示例</summary>
        <p>kind 为 cloud 或 container。必填 provider、account、region、resource_id 和 observed（Unix 秒）。容器另需 cluster 和 namespace。</p>
        <p>可补充 name、owner、policy（pass、fail 或 unknown），以及 public、encrypted、privileged（布尔值，未知可省略）。</p>
        <pre>[{"kind":"cloud","provider":"sample","account":"sample-team","region":"east","resource_id":"sample-01","observed":1700000000,"policy":"unknown"}]</pre></details>
      ${errorSlot}<div class="actions">${cancel}${submitButton('预览导入')}</div>`);
    popup.form.elements.content.value=content;
  }
  function click(button){
    if(!board||!current(epoch)||!active(button))return;
    const action=button.dataset.action.slice(4),key=button.dataset.key;
    if(action==='dismiss')return closeModal();
    if(saving)return;
    if(action==='refresh')return route();
    if(action==='export'&&canExport()&&board.items.length)return send('export',button);
    if(manage()&&item===null){
      if(action==='demo'&&board.demo)return openForm('demo','载入演练数据',`
        <p>将五条合成的云资源与容器快照载入当前演练工作区。不会访问云账号、集群或正式数据。</p>
        ${errorSlot}<div class="actions">${cancel}${submitButton('确认载入')}</div>`);
      if(action==='import'&&!board.demo)return importForm();
      if(action==='back'&&popup?.action==='import')return importForm(popup.pending.content);
    }
    const filters=$('cgv-filter');
    if(!filters)return;
    if(action==='prev'||action==='next'){
      rows(page+(action==='next'?1:-1));filters.scrollIntoView({block:'nearest'});return;
    }
    if(action==='reset')filters.reset();
    else if(action==='kind'||action==='metric'){
      const field=filters.elements[action==='kind'?'kind':['high','unknown'].includes(key)?'level':'status'];
      const value=key==='unknown'?'pending':key;
      field.value=field.value===value?'':value;
    }else return;
    rows(1);
  }
  function submit(form,values){
    if(!board||!current(epoch)||saving||!active(form))return;
    if(form===$('cgv-filter'))return rows(1);
    if(!manage())return;
    if(item){
      if(form===$('cgv-assign'))return send('assign',form,values);
      if(form===$('cgv-review'))return send('review',form,values);
    }else if(form===popup?.form&&board.demo===(popup.action==='demo'))return send(popup.action,form);
  }
  function reviewBody(action,v){
    const note=v.note.trim(),body={scope:board.scope,id:item.id,rev:item.rev,basis:item.basis,note};
    if(action==='review'&&!note)throw Error('请填写复核意见。');
    if(note.length>1000)throw Error('说明或意见不能超过 1000 字。');
    if(action==='assign'){
      const responsible=v.responsible.trim();
      if(!responsible||responsible.length>128)throw Error('请填写 128 字以内的治理责任人。');
      // A minute-resolution picker should not silently discard stored seconds.
      const due=item.due&&localInput(item.due)===v.due?item.due:Date.parse(v.due)/1000;
      if(!time(due)||localInput(due)!==v.due||due<=now())throw Error('请选择晚于当前时间的有效复核期限。');
      Object.assign(body,{responsible,due});
    }
    return body;
  }
  function saved(action,body,result){
    if(!validItem(result,board.actor)||result.id!==body.id||result.rev!==body.rev+1||result.basis!==body.basis||
        result.history.at(-1)?.action!==action||(action==='review'?result.review_state!=='reviewed':
          result.responsible!==body.responsible||result.due!==body.due))
      throw Error('资源或复核依据已变化，请刷新后核对保存结果。');
    // Only keep the other draft when both the resource and its evidence still match.
    const sibling=action==='assign'?'cgv-review':'cgv-assign';
    const draft=new FormData($(sibling));
    item=result;detail();
    for(const [key,value] of draft)$(sibling).elements[key].value=value;
    toast(action==='assign'?'已保存复核安排':'已记录复核意见');
  }
  async function send(action,source,values){
    const n=epoch,slot=source.querySelector('.cgv-error'),scope=board.scope;
    if(slot)slot.textContent='';
    saving=true;source.inert=true;
    try{
      checkWorkspace(state,scope,board.actor);
      let body={scope};
      if(action==='preview'){
        body.content=await snapshot(source,scope);
        if(!current(n)||!active(source))return;
      }else if(action==='import'){
        const {content,digest}=popup.pending;
        body={scope,content,digest,confirm:true};
      }else if(action==='demo')body.confirm=true;
      else if(action!=='export')body=reviewBody(action,values);
      const result=await api('/api/cloud/'+action,body);
      if(!current(n)||!active(source))return;
      checkWorkspace(state,scope,board.actor);
      if(action==='export')return download(result.markdown);
      if(action==='preview')return openForm('import','核对导入预览',preview(result),
        {content:body.content,digest:result.digest,counts:result});
      if(action==='import'||action==='demo'){
        if(action==='import'&&['created','updated','unchanged'].some(k=>result[k]!==popup.pending.counts[k]))
          throw Error('导入结果与预览不一致，请刷新后核对。');
        closeModal();releasePopup();
        const previous=context,refreshing=route(),expected=state.routeVersion;
        await refreshing;
        if(expected===state.routeVersion&&previous===workspace()&&board?.scope===scope&&current(epoch)&&item===null)
          toast(action==='demo'?'已载入演练数据':
          `导入完成，新增 ${result.created}，更新 ${result.updated}，未变 ${result.unchanged}。`);
        return;
      }
      saved(action,body,result);
    }catch(error){
      if(!current(n)||!active(source))return;
      if(!slot)return toast(error.message,true);
      // Never retry a failed confirmation with the old snapshot digest.
      if(action==='import'){
        importForm(popup.pending.content);
        popup.form.querySelector('.cgv-error').textContent=error.message+' 请核对后重新预览。';
        return;
      }
      slot.textContent=error.message;
      if(error.status===409)slot.insertAdjacentHTML('beforeend',btn('refresh','刷新清单','ghost'));
      slot.scrollIntoView({block:'nearest'});
    }finally{
      if(n===epoch){source.inert=false;saving=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    if(popup?.form.isConnected&&popup.dialog.open)closeModal();
    releasePopup();
    $('cgv-board')?.remove();
    board=item=context=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace();hash=location.hash;
    if(name!=='cloud'||(section==='detail'?!validId(id):section||id))throw Error('请从资源清单重新选择记录。');
    let data;
    try{data=await api('/api/cloud')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    checkWorkspace(state,data.scope,data.actor);
    if(data.team!==!!state.account||data.demo!==(state.config.mode==='demo'))throw Error(mismatch);
    const m=data.metrics;
    if(!time(data.now)||!Array.isArray(data.items)||!data.items.every(r=>validItem(r,data.actor))||
        new Set(data.items.map(r=>r.id)).size!==data.items.length||!m||m.total!==data.items.length||
        !['total','cloud','containers','high','unknown','overdue','reviewed'].every(k=>count(m[k])&&m[k]<=m.total)||
        m.cloud+m.containers!==m.total)throw Error('资源清单不完整或标识重复，请刷新后核对。');
    board=data;loadedAt=performance.now();
    $('main').innerHTML='<div id="cgv-board"></div>';
    if(section==='detail'){
      item=board.items.find(r=>r.id===id);
      return detail();
    }
    list();
  }
  return {show,click,submit,destroy};
}
