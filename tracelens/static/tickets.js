import {esc,stamp,badge,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const states={assigned:'待办理回执',submitted:'待复测',failed:'复测未通过',inconclusive:'待补证',verified:'待复核',closed:'已关闭',cancelled:'已撤销'};
const results={pending:'待处理',running:'处理中',succeeded:'外部完成',failed:'办理失败',cancelled:'外部取消',unknown:'状态未知'};
const tones={pending:'outline',running:'blue',succeeded:'green',failed:'red',cancelled:'orange',unknown:'orange'};
const stages={normal:'时限内',warning:'即将到期',overdue:'已逾期',met:'按期关闭',missed:'逾期关闭',excluded:'已撤销'};
const channels={jira:'Jira',servicenow:'ServiceNow',webhook:'通用回执'};
const actions={link:'关联工单',remind:'催办',escalate:'升级',export:'导出交付包',import:'导入回执',collect:'回收集成结果',revoke:'解除关联'};
const metrics={
  all:['全部工单','desk',()=>true],
  unlinked:['待关联','exchange',r=>!r.linked&&!r.blocked],
  warning:['即将到期','clock',r=>r.sla.state==='warning'],
  overdue:['已逾期','alert',r=>r.sla.state==='overdue'],
  received:['已回收','archive',r=>!!r.receipt]
};
const pageSize=10;
const context=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity.actor,s.identity.roles,
  s.identity.lead,s.identity.admin,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const opt=(key,name)=>`<option value="${esc(key)}">${esc(name)}</option>`;
const btn=(name,title,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="tkv-${name}" ${attrs}>${title}</button>`;
const clip=value=>`<span class="tkv-clip" title="${esc(value)}">${esc(value)}</span>`;
const line=(left,right)=>`<div class="tkv-line">${left}${right}</div>`;
const card=(title,content,tools='')=>`<section class="panel tkv-card">${line('<h2>'+title+'</h2>',tools)}${content}</section>`;
const result=r=>badge(results[r.state],tones[r.state]);
const order=r=>`<a href="#repairs/detail/${r.id}" title="${r.id}">#${r.id.slice(0,8)}</a>`;
const binding=r=>r.bindings.find(b=>b.id===r.binding);
const due=r=>badge(stages[r.sla.state],({overdue:'red',warning:'orange',normal:'blue'})[r.sla.state]||'outline');
const channel=r=>r.binding?(channels[binding(r)?.kind]||'绑定不可用'):'人工交付';
const info=content=>`<p class="tkv-info">${content}</p>`;
const link=(href,label)=>`<a class="button small" href="#${href}">${label}</a>`;
const timing=r=>{
  if(['closed','cancelled'].includes(r.state))return stages[r.sla.state];
  const n=Math.abs(r.sla.remaining),m=Math.ceil(n/60);
  const duration=m>=1440?Math.floor(m/1440)+' 天 '+Math.floor(m%1440/60)+' 小时':m>=60?Math.floor(m/60)+' 小时 '+m%60+' 分钟':m+' 分钟';
  return (r.sla.state==='overdue'?'逾期 ':'剩余 ')+duration;
};

function validate(r){
  if(!validId(r?.id)||!validId(r.job)||!positive(r.order_rev)||!positive(r.round)||!positive(r.due)||
      !Number.isSafeInteger(r.rev)||r.rev<0||!Object.hasOwn(states,r.state)||!Object.hasOwn(stages,r.sla?.state)||
      !Number.isSafeInteger(r.sla.remaining)||!positive(r.sla.warning_at)||typeof r.linked!=='boolean'||
      typeof r.blocked!=='string'||typeof r.goal!=='string'||typeof r.assignee!=='string'||
      !Array.isArray(r.bindings)||!Array.isArray(r.history)||r.history.length!==r.rev||
      r.bindings.some(b=>!validId(b.id)||!positive(b.rev)||!Object.hasOwn(channels,b.kind)||typeof b.ref!=='string'||
        (b.available&&!b.failed&&(!Object.hasOwn(results,b.state)||!positive(b.observed))))||
      (r.linked&&(!r.ref||!Array.isArray(r.escalate)||(r.binding!==null&&!validId(r.binding))))||
      (r.receipt&&(!Object.hasOwn(results,r.receipt.state)||!positive(r.receipt.observed)))||
      (r.delivery&&(!positive(r.delivery.expires)||!positive(r.delivery.issued))))
    throw Error('工单数据不完整，无法核对协同状态。');
}

function download(packet,row,data){
  const template=packet?.receipt;
  if(packet?.format!=='tracelens.ticket/1'||packet.demo!==data.demo||packet.ref!==row.ref||packet.due!==row.due||
     packet.priority!==row.priority||packet.round!==row.round||packet.task!==data.tasks[row.task]||
     !positive(packet.issued)||!positive(packet.expires)||packet.expires<=packet.issued||
     template?.format!=='tracelens.ticket-result/1'||!validId(template.delivery)||template.ref!==row.ref||
     template.observed!==null||template.state!==null||template.version!==''||
     typeof packet.instructions!=='string'||!packet.instructions.includes('receipt')||
     Object.keys(packet).length!==11||Object.keys(template).length!==6)
    throw Error('交付包与当前工单不符，已停止下载。');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(packet,null,2)],{type:'application/json'}));
  a.download='ticket-'+template.delivery.slice(0,10)+'.json';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createTickets({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,workspace,hash,board,item,metric,page,saving,loaded;
  const current=n=>epoch===n&&state.routeVersion===version&&location.hash===hash&&workspace===context(state);
  const manage=()=>board.can_manage===true&&!state.identity.roles?.includes('auditor')&&
    (!state.account||['investigate','automate'].every(p=>state.permissions?.includes(p)));
  const canExport=()=>manage()&&board.can_export===true&&(!state.account||state.permissions?.includes('export'));
  function check(data){
    if(!data||typeof data.scope!=='string'||typeof data.actor!=='string'||!(/^[a-f0-9]{64}$/).test(data.workspace)||
       data.demo!==(state.config.mode==='demo')||data.team!==!!state.account||
       data.tenant!==(state.tenant??null)||data.org_id!==(state.org_id??null))
      throw Error('工作区已变化，请刷新。');
    checkWorkspace(state,data.scope,data.actor);
  }
  function heading(title,tools){
    return `<header class="tkv-line tkv-head"><div><div class="actions"><h1>${title}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>外部办理结果仅供核对。请在整改工单独立复测、人工复核后关单。</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+'刷新')}${tools}</div></header>`;
  }
  function list(){
    const tiles=Object.entries(metrics).map(([key,[label,symbol,test]])=>`<button type="button" data-action="tkv-filter"
      data-key="${key}" aria-pressed="${key===metric}">${icon(symbol)}<span>${label}</span>
      <strong>${board.items.filter(test).length}</strong></button>`).join('');
    const toolbar=`<div class="tkv-line tkv-toolbar"><h2>我发起的整改工单</h2>
      <form class="actions" id="tkv-search" autocomplete="off">
        <input type="search" name="query" aria-label="搜索工单" placeholder="外部编号、整改目标或办理人" maxlength="140">
        <select name="status" aria-label="回收状态">${opt('','全部结果')}${opt('waiting','未回收')}
          ${Object.entries(results).map(([k,v])=>opt(k,v)).join('')}</select>
        <button type="submit" class="button small">筛选</button>${btn('reset','重置','ghost')}
      </form></div>`;
    $('tkv-board').innerHTML=heading('企业工单协同',link('integrations','集成中心')+link('repairs','整改工单'))+
      `<section class="panel tkv-metrics" aria-label="工单概览">${tiles}</section>
      <section class="panel tkv-list">${toolbar}<div id="tkv-rows"></div></section>
      <div class="tkv-line tkv-foot"><span>按整改期限排序 · 截至 ${stamp(board.now)}</span>
      <span>仅站内催办与升级 · 可使用脱敏 JSON 人工交付</span></div>`;
    $('tkv-search').addEventListener('input',()=>{page=1;rows()});
    rows();
  }
  function tableRow(r){
    const href='#tickets/detail/'+r.id;
    const external=r.linked?`<b>${clip(r.ref)}</b><small>${channel(r)}</small>`:
      `${badge('未关联','outline')}<small>${r.bindings.length?'已有 '+r.bindings.length+' 条绑定':'可人工关联'}</small>`;
    const receipt=r.receipt?result(r.receipt):badge(r.delivery?.valid?'待回收':'未回收','outline');
    const hint=r.blocked?r.blocked==='整改工单已结束'?'已结束':'需核对':r.collectable?'有新集成记录':r.delivery&&!r.delivery.valid?'交付包已失效':
      r.receipt?stamp(r.receipt.observed):r.remind?'可站内催办':'';
    const action=r.linked||r.blocked||!manage()?'详情':'关联';
    return `<tr><td><a class="tkv-title" href="${href}">${clip(r.goal)}</a>
        <small>${esc(r.priority)} · ${order(r)} · 第 ${r.round} 轮</small></td>
      <td>${external}</td><td>${clip(r.assignee)}<small>${states[r.state]}</small></td>
      <td>${due(r)}<small>${stamp(r.due)}</small></td><td>${receipt}<small class="${r.blocked?'tkv-warn':''}">${hint}</small></td>
      <td><a href="${href}" aria-label="${action}工单 ${r.id.slice(0,8)}">${action} ${icon('chevron')}</a></td></tr>`;
  }
  function rows(){
    const f=$('tkv-search').elements,q=f.query.value.trim().toLowerCase(),status=f.status.value;
    const matched=board.items.filter(r=>metrics[metric][2](r)&&(!status||(r.receipt?.state||'waiting')===status)&&
      (!q||['#'+r.id,r.goal,r.ref,r.assignee,...r.bindings.map(b=>b.ref)].some(v=>v?.toLowerCase().includes(q))));
    const pages=Math.max(1,Math.ceil(matched.length/pageSize));
    page=Math.max(1,Math.min(page,pages));
    for(const tile of $('tkv-board').querySelectorAll('[data-key]'))tile.setAttribute('aria-pressed',String(tile.dataset.key===metric));
    const empty=board.items.length?'没有匹配的工单，请调整筛选条件。':
      `暂无本人发起的整改工单。${manage()?'请先到<a href="#vulns">漏洞管理中心</a>'+(board.demo?'载入演练数据，':'')+'从已确认的记录发起整改。':''}`;
    $('tkv-rows').innerHTML=matched.length?`<div class="table-wrap"><table class="tkv-table" aria-label="工单协同列表">
      <thead><tr><th>整改目标 / 工单</th><th>外部编号</th><th>办理人 / 整改状态</th><th>整改期限</th><th>外部结果</th><th>操作</th></tr></thead>
      <tbody>${matched.slice((page-1)*pageSize,page*pageSize).map(tableRow).join('')}</tbody></table></div>
      <div class="tkv-line tkv-pager"><span role="status">共 ${matched.length} 张工单</span><div class="actions">
      ${btn('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${btn('next','下一页','',page===pages?'disabled':'')}</div></div>`:
      `<div class="tkv-empty">${icon('desk')}<p>${empty}</p></div>`;
  }
  function timeline(r){
    const logs=[...r.history].reverse().map(e=>{
      const details=[e.ref,board.tasks[e.task],e.recipient?'站内通知 '+e.recipient:'',
        e.state?results[e.state]:'',e.version?'版本 '+e.version:'',e.observed?'观测于 '+stamp(e.observed):'',
        e.expires?'有效至 '+stamp(e.expires):''].filter(Boolean);
      return `<li>${line('<b>'+esc(actions[e.action])+'</b>','<small>'+esc(stamp(e.at))+'</small>')}
        <p>${esc(details.join(' · '))}</p><small>${esc(e.actor)} · 第 ${esc(e.round)} 轮 · 协同版本 ${esc(e.rev)}</small></li>`;
    }).join('');
    return card('协同记录',logs?`<ol class="tkv-log">${logs}</ol>`:info('关联后可在此核对操作人、时间、原编号及回收结果。'),
                `<small>共 ${r.history.length} 条</small>`);
  }
  function source(r){
    if(!r.linked){
      const choices=r.bindings.filter(b=>b.available);
      const text=choices.length?`可从 ${choices.length} 条已授权绑定中选择，也可按企业工单编号人工交付。`:
        '可按已有编号人工关联，或到集成中心绑定 Jira、ServiceNow 和通用回执。';
      return card('关联企业工单',info(text)+(manage()&&!r.blocked?`<div class="actions">
        ${btn('link',icon('plus')+actions.link,'primary')}${link('integrations/new/'+r.id,'前往新建绑定')}</div>`:''));
    }
    const b=binding(r),enabled=manage()&&!r.blocked;
    const summary=`<div class="actions">${badge(channel(r),'blue')}<strong class="tkv-ref">${esc(r.ref)}</strong>
      <span>${esc(board.tasks[r.task])}</span></div>`;
    const saved=r.receipt?`<div class="tkv-result">${result(r.receipt)}<div><b>${r.receipt.via==='import'?'人工回执':'集成回执'}</b>
      <small>观测于 ${stamp(r.receipt.observed)} · ${r.receipt.version?'版本 '+esc(r.receipt.version):'未提供版本'}</small></div></div>`:'';
    const observed=!b?'':!b.available?'集成不可用':b.failed?'最近同步失败，未采用历史状态。':
      `${results[b.state]} · ${stamp(b.observed)}${r.collectable?'':' · 暂无可回收的新观测'}`;
    const integration=b?`<div class="tkv-block"><b>集成中心 · ${esc(b.profile)}</b><p>${observed}</p>
      <div class="actions">${enabled&&r.collectable?btn('collect',actions.collect,'primary'):''}
        ${link('integrations/detail/'+b.id,'查看绑定与同步')}</div></div>`:'';
    const delivery=r.delivery?r.delivery.valid?'待回收 · 有效至 '+stamp(r.delivery.expires):'交付包已失效，请重新导出。':
      '交付包有效期 7 天。请通过已批准的渠道人工交付。';
    const manual=`<div class="tkv-block"><b>脱敏交付</b><p>${delivery}</p>
      ${enabled?`<div class="actions">${canExport()?btn('export',icon('download')+actions.export):'<small>导出需要数据导出权限。</small>'}
        ${r.delivery?.valid?btn('import',actions.import,'primary'):''}</div>`:''}</div>`;
    return card('企业工单',summary+saved+integration+manual,manage()?btn('revoke',actions.revoke,'ghost'):'');
  }
  function detail(){
    const r=item,active=manage()&&r.linked&&!r.blocked;
    const tools=`<div class="actions">${active&&r.remind?btn('remind','站内催办'):''}
      ${active&&r.escalate.length?btn('escalate','逾期升级','primary'):''}</div>`;
    const notices=r.history.filter(e=>['remind','escalate'].includes(e.action)&&e.round===r.round&&
      e.assignee===r.assignee&&e.stage===r.sla.state);
    const stage=notices.length?notices.map(e=>(e.action==='remind'?'已催办 ':'已升级至 ')+esc(e.recipient)).join(' · '):
      r.state==='assigned'?`催办窗口自 ${stamp(r.sla.warning_at)} 开始，逾期后可升级。`:'请在整改工单查看办理和复测进度。';
    const details=`<h3>${esc(r.goal)}</h3><div class="actions">${badge(r.priority,'outline')}${badge(states[r.state],'blue')}
      <span>第 ${r.round} 轮 · 办理人 ${esc(r.assignee)}</span></div>
      <div class="tkv-deadline" data-stage="${r.sla.state}">${line(`<div class="actions">${due(r)}<b>${timing(r)}</b></div>`,
        '<span>期限 '+stamp(r.due)+'</span>')}<p>${stage}</p></div>
      ${line(`<div class="actions">${link('desk/task/'+r.job,'协作任务')} ${link('repairs/detail/'+r.id,'整改与复测')} ${r.linked?link('handover/detail/'+r.id,'交接与回写'):''}</div>`,tools)}`;
    $('tkv-board').innerHTML=heading('工单协同详情',link('tickets','返回列表'))+
      (r.blocked?`<p class="tkv-alert">${esc(r.blocked)}</p>`:'')+
      `<div class="tkv-columns"><div class="tkv-stack">${card('整改工单',details,order(r))}${source(r)}</div>${timeline(r)}</div>`;
  }

  function fields(action,r){
    if(action==='link'){
      const choices=r.bindings.filter(b=>b.available);
      return `<label class="field">关联方式<select name="binding">${opt('','人工交付')}
        ${choices.map(b=>opt(b.id,channels[b.kind]+' · '+b.profile+' · '+b.ref)).join('')}</select></label>
        <label class="field">企业工单编号<input required name="ref" maxlength="64" placeholder="OPS-42 或 INC00042" spellcheck="false"></label>
        <label class="field">交付任务<select name="task">${Object.entries(board.tasks).map(([k,v])=>opt(k,v)).join('')}</select></label>
        ${info('仅填写已核对的外部编号，不要输入地址或凭据。此操作不会创建外部工单。')}`;
    }
    if(action==='escalate')return `<label class="field">升级给<select name="recipient">
      ${r.escalate.map(name=>opt(name,name===board.actor?'本人（发起人）':name)).join('')}</select></label>
      ${info('仅发送站内通知，不改变办理人。私有任务或没有其他可见负责人时，由发起人跟进。')}`;
    if(action==='remind')return info(`将通过站内通知提醒办理人 ${esc(r.assignee)}。同一轮每个到期阶段仅可催办一次。`);
    if(action==='revoke')return info('当前交付包立即失效，保留协同历史。集成中心的绑定及同步策略不变。');
    if(action==='export')return info(`仅下载原编号、任务类别、优先级、期限、轮次和一次性回执模板。不会包含整改目标、资产、账号或报告。${r.delivery?.valid?'重新导出会使上一份交付包失效。':''}`);
    if(action==='collect'){
      const b=binding(r);
      return info(`回收集成中心已保存的观测 · ${results[b.state]} · ${stamp(b.observed)}。不会连接外部平台。当前交付包将失效。`);
    }
    return `<label class="field">回执 JSON<textarea name="receipt" rows="6" maxlength="4096" spellcheck="false"
      placeholder="粘贴填好的 receipt 对象，或选择文件"></textarea></label>
      <input type="file" name="file" accept=".json,application/json" aria-label="选择回执文件">
      <small>只提交交付包中的 receipt 对象，保留原编号和交付标识。observed 填写观测时间（Unix 秒），version 可留空。限 4 KiB。</small>
      <small>state 支持 ${Object.entries(results).map(([k,v])=>k+'（'+v+'）').join('、')}。</small>
      ${board.demo?btn('sample','填入合成回执'):''}`;
  }
  function allowed(action){
    if(!item||!manage())return false;
    if(action==='revoke')return item.linked;
    if(item.blocked)return false;
    if(!item.linked)return action==='link';
    return ({remind:item.remind,escalate:!!item.escalate.length,export:canExport(),import:item.delivery?.valid,
      collect:item.collectable})[action]===true;
  }
  function ask(action){
    const r=item;
    modal(actions[action],`<form id="tkv-${action}" data-id="${r.id}" autocomplete="off" class="tkv-modal">
      <div class="actions"><b>#${r.id.slice(0,8)}</b>${r.linked?badge(r.ref,'blue'):''}${due(r)}</div>
      <p>${esc(r.goal)}</p>${fields(action,r)}
      <label class="check"><input type="checkbox" name="confirm" required>我已核对编号和内容，确认${actions[action]}。本次操作不会关单。</label>
      <p class="tkv-error" role="alert"></p><div class="actions">${btn('dismiss','取消')}
        <button type="submit" class="button primary">确认${actions[action]}</button></div></form>`);
    const form=$('tkv-'+action);
    form.addEventListener('input',e=>{
      if(e.target.name==='confirm')return;
      form.elements.confirm.checked=false;
      if(e.target.name==='binding'){
        const b=r.bindings.find(link=>link.id===e.target.value);
        form.elements.ref.value=b?.ref||'';
        form.elements.ref.readOnly=!!b;
      }
    });
    if(action==='import')form.elements.receipt.focus();
  }
  function click(button){
    if(!board||!current(epoch)||!button.isConnected)return;
    const action=button.dataset.action.slice(4);
    if(action==='dismiss')return closeModal();
    if(saving)return;
    if(action==='refresh')return route();
    check(board);
    if(!item){
      if(action==='filter')metric=button.dataset.key;
      if(action==='reset'){metric='all';$('tkv-search').reset()}
      page=action==='prev'?page-1:action==='next'?page+1:1;
      return rows();
    }
    if(action==='sample'&&board.demo&&allowed('import')){
      const f=$('tkv-import').elements;
      f.file.value='';f.confirm.checked=false;
      f.receipt.value=JSON.stringify({format:'tracelens.ticket-result/1',delivery:item.delivery.sample_key,ref:item.ref,
        state:'succeeded',observed:board.now+Math.floor((performance.now()-loaded)/1000),version:'2.4.3'},null,2);
      return;
    }
    if(allowed(action))ask(action);
  }
  async function payload(action,form,v){
    const r=item;
    if(!form.elements.confirm.checked||form.dataset.id!==r.id)throw Error('请核对工单并确认操作。');
    const body={id:r.id,order_rev:r.order_rev,rev:r.rev,actor:board.actor,workspace:board.workspace,scope:board.scope,confirm:true};
    if(action==='link'){
      const b=r.bindings.find(b=>b.id===v.binding&&b.available);
      if(v.binding&&(!b||b.ref!==v.ref))throw Error('请重新选择可用绑定。');
      Object.assign(body,{binding:b?.id??null,binding_rev:b?.rev??null,ref:v.ref.trim(),task:v.task});
    }
    if(action==='collect')body.binding_rev=binding(r).rev;
    if(action==='remind')body.stage=r.sla.state;
    if(action==='escalate')body.recipient=v.recipient;
    if(action==='import'){
      const file=form.elements.file.files[0],text=v.receipt.trim();
      if(!!file===!!text)throw Error('请选择文件或粘贴一条回执，二选一。');
      if((file?.size??new Blob([text]).size)>4096)throw Error('回执不能超过 4 KiB。');
      body.receipt=file?await file.text():text;
    }
    return body;
  }
  async function submit(form,values){
    const n=epoch,action=form.id.slice(4),visible=()=>form.isConnected&&!!form.closest('dialog')?.open;
    if(!board||!current(n)||saving||!form.isConnected)return;
    if(action==='search'){page=1;return rows()}
    if(!allowed(action)||!visible())return;
    const slot=form.querySelector('.tkv-error');
    slot.textContent='';saving=true;form.inert=true;
    try{
      check(board);
      const body=await payload(action,form,values);
      if(!current(n)||!visible())return;
      const response=await api('/api/tickets/'+action,body);
      if(!current(n))return;
      check(response);
      if(response.workspace!==board.workspace||response.scope!==board.scope||response.id!==item.id||
          response.rev!==body.rev+1||response.order_rev!==body.order_rev||response.action!==action)
        throw Error('返回记录与本次操作不符，请刷新后核对。');
      if(action==='export'&&visible())download(response.packet,item,board);
      if(visible())closeModal();
      const previous=workspace,address=hash;
      await route();
      if(previous===workspace&&address===hash&&item?.id===response.id)toast(actions[action]+'已记录，整改状态不变。');
    }catch(error){
      if(!current(n))return;
      if(error.status===403||error.status===409||!visible()){
        const previous=workspace,address=hash;
        if(visible())closeModal();
        await route();
        if(previous===workspace&&address===hash)toast(error.message,true);
      }else slot.textContent=error.message;
    }finally{
      if(current(n)){saving=false;form.inert=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    const form=$('dialog')?.querySelector('.tkv-modal');
    if(form?.closest('dialog')?.open)closeModal();
    form?.remove();$('tkv-board')?.remove();
    board=item=workspace=hash=null;
  }
  async function show(name,section,id){
    destroy();
    if(name!=='tickets'||(section?section!=='detail'||!validId(id):!!id))throw Error('请从工单协同列表重新选择。');
    const n=epoch;
    workspace=context(state);version=state.routeVersion;hash=location.hash;
    const data=await api('/api/tickets');
    if(!current(n))return;
    check(data);
    if(!Array.isArray(data.items)||!positive(data.now)||!data.tasks||typeof data.can_manage!=='boolean'||typeof data.can_export!=='boolean')
      throw Error('缺少协同数据，请刷新后重试。');
    data.items.forEach(validate);
    board=data;loaded=performance.now();
    if(id){
      item=board.items.find(r=>r.id===id);
      if(!item)throw Error('未找到本人发起的工单，请返回协同列表。');
    }
    $('main').innerHTML='<div id="tkv-board"></div>';
    if(item)return detail();
    board.items.sort((a,b)=>Number(!!a.blocked)-Number(!!b.blocked)||a.due-b.due);
    metric='all';page=1;
    list();
  }
  return {show,destroy,click,submit};
}
