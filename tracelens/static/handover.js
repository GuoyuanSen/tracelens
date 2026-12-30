import {esc,stamp,badge,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=s=>typeof s==='string'&&/^[0-9a-f]{32}$/.test(s);
const hash=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const nonempty=s=>typeof s==='string'&&s.length>0;
const kinds={comment:'脱敏评论',evidence:'补证请求'};
const stages={offered:'待接收',accepted:'已接手',proposed:'已交回建议'};
const statuses={preview:'待确认',queued:'待领取',unknown:'结果未知',applied:'已写入',rejected:'已拒绝'};
const tones={preview:'outline',queued:'blue',unknown:'orange',applied:'green',rejected:'red'};
const channels={unavailable:'绑定不可用',manual:'人工关联',jira:'Jira',servicenow:'ServiceNow',webhook:'通用回执'};
const actions={offer:'交接责任',accept:'接手跟进',return:'退回责任',recall:'收回责任',propose:'提交建议',
  authorize:'授权回写',revoke:'撤销授权',preview:'生成预览',confirm:'确认入队',claim:'领取写入包',
  validate:'交付前核验',lookup:'下载核验包',simulate:'本地接收',import:'导入回执'};
const filters={
  all:['全部工单','desk',()=>true],
  offered:['待接收','users',r=>!r.blocked&&r.handoff?.stage==='offered'],
  pending:['待确认或领取','exchange',r=>r.outbox?.some(e=>e.usable&&['preview','queued'].includes(e.state))],
  unknown:['结果未知','alert',r=>r.outbox?.some(e=>e.state==='unknown')],
  blocked:['已失效','stop',r=>!!r.blocked]
};
const context=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity,s.permissions,
  s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const link=(path,title)=>`<a class="button small" href="#${path}">${title}</a>`;
const btn=(name,title=actions[name],cls='',key='')=>`<button type="button" class="button small ${cls}"
  data-action="hov-${name}" data-key="${key}">${title}</button>`;
const options=values=>Object.entries(values).map(([k,v])=>`<option value="${esc(k)}">${esc(v)}</option>`).join('');
const line=(a,b)=>`<div class="hov-line">${a}${b}</div>`;
const card=(title,text,tools='')=>`<section class="panel hov-card">${line('<h2>'+title+'</h2>',tools)}${text}</section>`;
const note=text=>`<p class="hov-note">${text}</p>`;
const subject=r=>r.incoming?'交接单 #'+r.id.slice(0,8):r.ref;
const channel=r=>esc([channels[r.channel],r.profile].filter(Boolean).join(' · '));
const stage=r=>r.blocked?badge('已失效','orange'):r.handoff?badge(stages[r.handoff.stage],'blue'):badge('本人跟进','outline');
const grant=r=>r.incoming?badge('仅站内','outline'):r.grant?.active?badge(kinds[r.grant.kind]+'已授权','green'):badge('只读','outline');
const status=e=>!e.usable&&['preview','queued'].includes(e.state)?badge('不可投递','outline'):badge(statuses[e.state],tones[e.state]);
const clipped=s=>`<span class="hov-clip" title="${esc(s)}">${esc(s)}</span>`;
const requireData=value=>{if(!value)throw Error('交接数据不完整或与当前操作不符，请刷新核对。')};

function validateRow(r,data){
  requireData(validId(r?.id)&&validId(r.job)&&hash(r.version)&&typeof r.incoming==='boolean'&&
    Number.isSafeInteger(r.rev)&&r.rev>=0&&positive(r.round)&&positive(r.due)&&nonempty(r.priority)&&nonempty(r.owner));
  const h=r.handoff;
  requireData(h===null||h&&Object.hasOwn(stages,h.stage)&&nonempty(h.recipient)&&typeof h.unit==='string'&&
    (h.stage==='proposed'?Object.hasOwn(data.messages,h.message):h.message===null));
  if(r.incoming){
    requireData(h?.recipient===data.actor&&r.owner!==data.actor&&data.can_manage&&!r.ref&&!r.history&&!r.outbox);
    return;
  }
  requireData(r.owner===data.actor&&nonempty(r.ref)&&hash(r.target)&&Object.hasOwn(channels,r.channel)&&positive(r.order_rev)&&
    positive(r.ticket_rev)&&(r.binding_rev===null||positive(r.binding_rev))&&typeof r.blocked==='string'&&nonempty(r.assignee)&&
    typeof r.linked==='boolean'&&(r.linked||r.blocked)&&r.candidates&&typeof r.candidates==='object'&&
    Object.values(r.candidates).every(c=>hash(c.candidate)&&typeof c.unit==='string')&&
    (r.grant===null||Object.hasOwn(kinds,r.grant?.kind)&&positive(r.grant.expires)&&typeof r.grant.active==='boolean')&&
    Array.isArray(r.history)&&r.rev===r.history.length&&r.history.every((x,i)=>x.rev===i+1&&positive(x.at)&&
      Object.hasOwn(actions,x.action)&&positive(x.order_rev)&&positive(x.ticket_rev)&&nonempty(x.actor))&&
    Array.isArray(r.outbox)&&r.outbox.every(e=>validId(e.key)&&hash(e.digest)&&hash(e.version)&&hash(e.target)&&nonempty(e.ref)&&
      data.messages[e.message]?.kind===e.kind&&Object.hasOwn(kinds,e.kind)&&Object.hasOwn(channels,e.channel)&&
      nonempty(e.text)&&positive(e.expires)&&positive(e.round)&&positive(e.created)&&Object.hasOwn(statuses,e.state)&&typeof e.usable==='boolean'&&
      (!e.usable||e.version===r.version&&e.target===r.target&&e.ref===r.ref&&e.round===r.round&&r.grant?.active)&&
      (!['applied','rejected'].includes(e.state)||validId(e.receipt?.receipt)&&e.receipt.state===e.state&&positive(e.receipt.observed))));
}

function download(action,file,e,data){
  requireData(file?.key===e.key&&file.digest===e.digest&&file.ref===e.ref);
  if(action==='simulate'){
    requireData(data.demo&&file.format==='tracelens.correspondence-result/1'&&positive(file.observed)&&
      (file.state==='unknown'?file.receipt===null&&file.delivery===null:
      ['applied','rejected'].includes(file.state)&&validId(file.receipt)&&validId(file.delivery))&&
      Object.keys(file).length===8);
  }else{
    requireData(file.format==='tracelens.correspondence/1'&&file.demo===data.demo&&file.version===e.version&&
      file.channel===e.channel&&file.target===e.target&&(action==='lookup'?file.mode==='lookup'&&Object.keys(file).length===9:
      file.mode==='deliver'&&file.text===e.text&&file.kind===e.kind&&file.expires===e.expires&&
      validId(file.delivery)&&Object.keys(file).length===13));
  }
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(file,null,2)],{type:'application/json'}));
  a.download='handover-'+(file.mode||'receipt')+'-'+e.key.slice(0,10)+'.json';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createHandover({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,workspace,address,board,item,saving,metric,page;
  const current=n=>epoch===n&&version===state.routeVersion&&workspace===context(state)&&address===location.hash;
  const permits=(...caps)=>!state.account||caps.every(p=>state.permissions?.includes(p));
  const manage=()=>board.can_manage&&!state.identity.roles?.includes('auditor')&&permits('investigate','automate');
  const write=()=>manage()&&board.can_write&&permits('configure');
  const entry=key=>item.outbox?.find(e=>e.key===key);
  function check(d){
    requireData(nonempty(d?.scope)&&nonempty(d.actor)&&hash(d.workspace)&&d.demo===(state.config.mode==='demo')&&
      d.team===!!state.account&&d.tenant===(state.tenant??null)&&d.org_id===(state.org_id??null));
    checkWorkspace(state,d.scope,d.actor);
    if(board)requireData(board.workspace===d.workspace&&board.scope===d.scope);
  }
  function validate(d){
    check(d);
    requireData(positive(d.now)&&typeof d.can_manage==='boolean'&&typeof d.can_write==='boolean'&&typeof d.can_export==='boolean'&&
      Array.isArray(d.items)&&d.messages&&Object.keys(d.messages).length&&
      Object.values(d.messages).every(m=>nonempty(m.text)&&Object.hasOwn(kinds,m.kind)));
    d.items.forEach(r=>validateRow(r,d));
  }
  function header(title,tools){
    return `<header class="hov-line hov-head"><div><div class="actions"><h1>${esc(title)}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('账号只读','outline')}</div>
      <p>站内交接跟进责任。回写仅通过离线包交付，整改、审批与关单仍在原流程办理。</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+'刷新')}${tools}</div></header>`;
  }
  function list(){
    const tiles=Object.entries(filters).map(([key,[name,symbol,test]])=>`<button type="button" data-action="hov-filter"
      data-key="${key}" aria-pressed="${key===metric}">${icon(symbol)}${name}<strong>${board.items.filter(test).length}</strong></button>`).join('');
    $('hov-board').innerHTML=header('交接与回写',link('tickets','企业工单协同'))+
      `<section class="panel hov-filters" aria-label="按工单筛选">${tiles}</section>
      <section class="panel"><div class="hov-line hov-toolbar"><h2>责任工单</h2>
        <form id="hov-search" class="actions" autocomplete="off">
        <input type="search" name="query" aria-label="搜索工单" placeholder="编号、跟进人或幂等键" maxlength="80">
        <select name="source" aria-label="责任范围">${options({all:'全部范围',incoming:'交给我的',own:'我发起的'})}</select>
        ${btn('reset','重置','ghost')}</form></div><div id="hov-rows"></div></section>
      <small>截至 ${stamp(board.now)} · 仅显示已关联的企业工单、交接邀请与历史记录。</small>`;
    $('hov-search').addEventListener('input',()=>{page=1;rows()});
    rows();
  }
  function tableRow(r){
    const href='#handover/detail/'+r.id,h=r.handoff;
    const e=r.outbox?.findLast(x=>x.state==='unknown')||r.outbox?.at(-1);
    return `<tr><td><a href="${href}">${clipped(subject(r))}</a><small>${r.incoming?'交给我的':channels[r.channel]} · 第 ${r.round} 轮</small></td>
      <td>${stage(r)}<small>${clipped([r.owner,h?.recipient].filter(Boolean).join(' → '))}</small></td>
      <td>${grant(r)}</td><td>${e?status(e)+'<small>'+e.key.slice(0,10)+'</small>':r.incoming?'仅建议':'尚无记录'}</td>
      <td>${esc(r.priority)}<small>${stamp(r.due)}</small></td>
      <td><a href="${href}" aria-label="查看 ${esc(subject(r))}">查看 ${icon('chevron')}</a></td></tr>`;
  }
  function rows(){
    const f=$('hov-search').elements,q=f.query.value.trim().toLowerCase(),range=f.source.value;
    const matched=board.items.filter(r=>filters[metric][2](r)&&(range==='all'||r.incoming===(range==='incoming'))&&
      (!q||[subject(r),r.id,r.owner,r.handoff?.recipient,r.handoff?.unit,...(r.outbox||[]).map(e=>e.key)].some(s=>s?.toLowerCase().includes(q))));
    const pages=Math.max(1,Math.ceil(matched.length/10));
    page=Math.max(1,Math.min(pages,page));
    for(const tile of document.querySelectorAll('.hov-filters button'))tile.setAttribute('aria-pressed',String(tile.dataset.key===metric));
    $('hov-rows').innerHTML=matched.length?`<div class="table-wrap"><table class="hov-table">
      <thead><tr><th>工单</th><th>交接状态</th><th>回写授权</th><th>投递结果</th><th>整改期限</th><th>操作</th></tr></thead>
      <tbody>${matched.slice((page-1)*10,page*10).map(tableRow).join('')}</tbody></table></div>
      <div class="hov-line hov-toolbar"><small>共 ${matched.length} 张工单</small><div class="actions">
      ${btn('prev','上一页')}${page} / ${pages}${btn('next','下一页')}</div></div>`:
      `<div class="hov-empty">${icon('desk')}<h3>${board.items.length?'没有匹配的工单':'暂无交接记录'}</h3>
      ${board.items.length?btn('reset','清除筛选'):'请在企业工单协同关联已有整改工单，或等待有权查看的交接邀请。'+link('tickets','查看企业工单')}</div>`;
    if(matched.length){
      document.querySelector('[data-action=hov-prev]').disabled=page===1;
      document.querySelector('[data-action=hov-next]').disabled=page===pages;
    }
  }
  function allowed(op,e){
    if(!item||!manage())return false;
    const r=item,h=r.handoff;
    if(r.incoming)return ({accept:h.stage==='offered',propose:h.stage==='accepted',return:true})[op]===true;
    if(op==='recall')return !!h;
    if(op==='revoke')return !!r.grant;
    if(r.blocked)return false;
    if(op==='offer')return Object.keys(r.candidates).some(name=>name!==h?.recipient);
    if(!write())return false;
    if(op==='authorize')return !r.grant?.active;
    if(!r.grant?.active)return false;
    if(op==='preview')return true;
    if(!e?.usable)return false;
    if(['claim','lookup','simulate'].includes(op)&&(!board.can_export||!permits('export')))return false;
    return ({confirm:e.state==='preview',claim:e.state==='queued',lookup:e.state==='unknown',
      import:e.state==='unknown',simulate:board.demo&&e.state==='unknown'})[op]===true;
  }
  const control=(op,e,primary=false,title=actions[op])=>allowed(op,e)?btn(op,title,primary?'primary':'',e?.key):'';
  function responsibility(r){
    const h=r.handoff;
    const person=(who,role)=>`<div><small>${esc(role)}</small><b>${esc(who)}</b></div>`;
    const path=`<div class="hov-people">${person(r.owner,'发起人')}${icon('arrow')}
      ${person(h?.recipient||r.owner,h?('接收人'+(h.unit?' · '+h.unit:'')):'当前跟进人')}</div>`;
    const advice=h?.message?note('站内建议 · '+esc(board.messages[h.message].text)):'';
    const info=r.incoming?'仅可接手、退回或建议脱敏内容。回写由发起人另行确认。':
      !board.team?'跨团队交接需在 Team 共享的整改任务中办理。':r.blocked?'':h?'交接变化会使原授权和待领取内容失效。':
      '可交接给有权查看该共享任务的办理人或负责人。';
    const controls=r.incoming?control('accept',null,true)+control('propose',null,true)+control('return'):
      control('offer',null,true,h?'变更接收人':'交接责任')+control('recall');
    return card('跟进责任',path+advice+`<p>${info}</p><div class="actions">${controls}
      ${link('desk/task/'+r.job,'协作任务')}</div>`,stage(r));
  }
  function log(r){
    const events=[...r.history].reverse().map(x=>`<li>${line('<b>'+actions[x.action]+'</b>','<small>'+stamp(x.at)+'</small>')}
      <p>${esc([x.actor,x.recipient&&'→ '+x.recipient,x.unit,x.ref,kinds[x.kind],statuses[x.state],x.key?.slice(0,10)].filter(Boolean).join(' · '))}</p>
      <small>第 ${x.round} 轮 · 整改 v${x.order_rev} · 协同 v${x.ticket_rev}${x.binding_rev?' · 绑定 v'+x.binding_rev:''}</small></li>`).join('');
    return card('操作记录',events?`<ol class="hov-log">${events}</ol>`:note('交接、授权、领取及回执将在此留痕。'),'<small>共 '+r.rev+' 条</small>');
  }
  function outbox(r){
    const entries=[...r.outbox].reverse().map(e=>{
      const detail=`<details><summary>幂等键 ${e.key.slice(0,10)} · 查看核验信息</summary>
        <dl><dt>幂等键</dt><dd>${e.key}</dd><dt>目标标识</dt><dd>${e.target}</dd><dt>内容摘要</dt><dd>${e.digest}</dd><dt>来源版本</dt><dd>${e.version}</dd>
        <dt>预览时间</dt><dd>${stamp(e.created)}</dd><dt>领取截止</dt><dd>${stamp(e.expires)}</dd>
        ${e.receipt?`<dt>回执编号</dt><dd>${esc(e.receipt.receipt||'未确认')}</dd><dt>观测时间</dt><dd>${stamp(e.receipt.observed)}</dd>`:''}</dl></details>`;
      const warning=e.version!==r.version?'本轮责任或来源已变化，旧包已失效。请在接收端按原幂等键核实，禁止重发。':
        e.usable?'禁止重发。请使用原幂等键核验接收端记录。':'禁止重发。请核对权限及本单的'+kinds[e.kind]+'授权，再核验原记录。';
      const tools=['confirm','claim','import','lookup','simulate'].map(op=>control(op,e,['confirm','claim','import'].includes(op))).join('');
      return `<article class="hov-entry">${line('<b>'+esc(e.ref)+' · '+kinds[e.kind]+' · 第 '+e.round+' 轮</b>',status(e))}
        <p>${esc(e.text)}</p>${detail}
        ${e.state==='unknown'?'<p class="hov-warning">'+warning+'</p>':''}
        ${tools?'<div class="actions">'+tools+'</div>':''}</article>`;
    }).join('');
    const hint=!write()?'回写需具备配置和工单办理权限。':r.grant?.active?
      kinds[r.grant.kind]+'授权至 '+stamp(r.grant.expires)+'。预览后请在 5 分钟内逐项确认并领取。':
      '默认只读。按本单、当前责任与内容类别单独授权，有效期 1 小时。';
    return card('受控回写',`<p>${hint}</p><div class="actions">${write()&&!board.can_export?'<small>下载离线包需导出权限。</small>':''}${control('authorize',null,true)}${control('preview',null,true)}${control('revoke')}</div>`,grant(r))+
      card('发件箱与回执',entries||note('确认后的内容可领取为 JSON 文件。结果未知时，只能核验原记录。'),'<small>共 '+r.outbox.length+' 项</small>');
  }
  function detail(){
    const r=item;
    const info=`<div class="hov-line hov-meta"><div class="actions">${badge(r.priority,'outline')}第 ${r.round} 轮 · 整改期限 ${stamp(r.due)}
      ${r.incoming?'':' · 办理人 '+esc(r.assignee)+' · '+channel(r)}</div>
      ${r.incoming?'':`<div class="actions">${link('tickets/detail/'+r.id,'企业工单')}${link('repairs/detail/'+r.id,'整改工单')}</div>`}</div>`;
    $('hov-board').innerHTML=header(subject(r),link('handover','返回列表'))+info+
      (r.blocked?`<p class="hov-warning">${esc(r.blocked)}，历史记录仅供核对。</p>`:'')+
      (r.incoming?responsibility(r):`<div class="hov-columns"><div class="hov-stack">${responsibility(r)}${outbox(r)}</div>${log(r)}</div>`);
  }

  function fields(op,e){
    const r=item,h=r.handoff;
    if(op==='offer'){
      const choices=Object.entries(r.candidates).filter(([name])=>name!==h?.recipient);
      return `<label class="field">接收人<select name="recipient">${options(Object.fromEntries(choices.map(([name,c])=>
        [name,[name,c.unit].filter(Boolean).join(' · ')])))}</select></label>`+
        note('只共享跟进责任与协作任务。原交接和回写授权立即失效。');
    }
    if(op==='authorize')return `<label class="field">仅授权本单的一类内容<select name="kind">${options(kinds)}</select></label>`+
      note('有效期 1 小时。每条内容仍须预览并确认。领取后的文件需通过已批准的内部渠道交付。');
    if(op==='preview'||op==='propose'){
      const choices=Object.entries(board.messages).filter(([,m])=>op==='propose'||m.kind===r.grant.kind);
      return `<fieldset class="hov-options"><legend>${op==='preview'?'选择一条脱敏内容':'仅向发起人建议，不会投递'}</legend>${choices.map(([key,m])=>
        `<label><input type="radio" required name="message" value="${esc(key)}"><span><b>${kinds[m.kind]}${h?.message===key?' · 接收人建议':''}</b>
        ${esc(m.text)}</span></label>`).join('')}</fieldset>`;
    }
    if(op==='import'||op==='simulate'){
      const local=op==='simulate';
      return (local?`<label class="field">演练方式<select name="outcome">${options({applied:'写入合成记录',rejected:'明确拒绝',lost:'已接收但响应丢失',lookup:'按核验包查询原记录'})}</select></label>`:'')+
        `<label class="field">${local?'写入包或核验包':'回执'} JSON · 4 KiB 以内<textarea rows="5" name="text" spellcheck="false" maxlength="4096"
          placeholder="粘贴一条 JSON，或在下方选择文件"></textarea></label>
          <input type="file" name="file" aria-label="选择 JSON 文件" accept=".json,application/json">`+
        note(local?'仅使用本机合成接收端。下载的回执需回到本条记录单独导入。':'请先核实来源和接收端记录。导入回执不会修改原工单状态。');
    }
    return note(({accept:'接手本轮站内跟进。整改办理人和期限保持不变。',return:'退回发起人，当前接续权限及回写授权随即失效。',
      recall:'立即收回跟进责任，原接收人无法继续办理。已领取文件无法远程收回。',
      revoke:'未领取的内容立即失效。对已领取的内容，请通知接收端停止处理并核对原幂等键。',
      confirm:'只将上方这一条内容加入发件箱。入队后仍需单独领取。',claim:'写入包只能领取一次。领取后结果未知，须另行导入回执。请妥善保管文件。',
      lookup:'核验包仅供接收端按原键查询，不含评论或补证正文。'})[op]);
  }
  function ask(op,e){
    const preview=e?`<div class="hov-preview"><b>${kinds[e.kind]} · ${channel(item)} · 第 ${e.round} 轮</b>
      <p>${esc(e.text)}</p><small>目标标识 ${e.target}</small><small>幂等键 ${e.key}</small>
      ${['confirm','claim'].includes(op)?'<small>领取截止 '+stamp(e.expires)+'</small>':''}</div>`:'';
    modal(actions[op],`<form class="hov-modal" id="hov-${op}" data-id="${item.id}" data-key="${e?.key||''}" autocomplete="off">
      <div class="actions">${badge(subject(item),'blue')}${stage(item)}${!item.incoming&&!e?channel(item):''}</div>${preview}${fields(op,e)}
      <label class="check"><input name="confirm" type="checkbox" required>我已核对本单、接收范围与本次内容，确认${actions[op]}。</label>
      <p class="hov-error" role="alert"></p><div class="actions">${btn('dismiss','取消')}<button class="button primary" type="submit">${actions[op]}</button></div></form>`);
    const form=$('hov-'+op);
    form.addEventListener('input',event=>{if(event.target.name!=='confirm')form.elements.confirm.checked=false});
  }
  function click(button){
    if(!board||!button.isConnected||!current(epoch)||saving)return;
    const op=button.dataset.action.slice(4);
    if(op==='dismiss')return closeModal();
    if(op==='refresh')return route();
    check(board);
    if(!item){
      if(op==='filter')metric=button.dataset.key;
      if(op==='reset'){metric='all';$('hov-search').reset()}
      page=op==='next'?page+1:op==='prev'?page-1:1;
      return rows();
    }
    const e=entry(button.dataset.key);
    if(allowed(op,e))ask(op,e);
  }
  async function payload(op,e,form,v){
    if(form.dataset.id!==item.id||!form.elements.confirm.checked)throw Error('请核对本次操作并确认。');
    const body={scope:board.scope,actor:board.actor,workspace:board.workspace,id:item.id,rev:item.rev,version:item.version,confirm:true};
    if(op==='offer')Object.assign(body,{recipient:v.recipient,candidate:item.candidates[v.recipient].candidate});
    if(op==='authorize')body.kind=v.kind;
    if(['preview','propose'].includes(op))body.message=v.message;
    if(e&&op!=='simulate')Object.assign(body,{key:e.key,digest:e.digest});
    if(op==='import'||op==='simulate'){
      const file=form.elements.file.files[0],text=v.text.trim();
      if(!!file===!!text)throw Error('请选择文件或粘贴 JSON，二选一。');
      if((file?.size??new Blob([text]).size)>4096)throw Error('文件不能超过 4 KiB。');
      const raw=file?new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer()):text;
      if(op==='simulate'){
        let packet;
        try{packet=JSON.parse(raw)}catch{throw Error('请核对演练包的 JSON 格式。')}
        if(packet?.key!==e.key||packet.digest!==e.digest)throw Error('演练包与本条记录不符。');
        Object.assign(body,{packet:raw,outcome:v.outcome});
      }else body.receipt=raw;
    }
    return body;
  }
  async function submit(form,values){
    const n=epoch,op=form.id.slice(4),visible=()=>form.isConnected&&form.closest('dialog')?.open;
    if(!board||saving||!current(n)||!form.isConnected)return;
    if(op==='search'){page=1;return rows()}
    const e=entry(form.dataset.key);
    if(!allowed(op,e)||!visible())return;
    const slot=form.querySelector('.hov-error');
    let sent=false;
    slot.textContent='';saving=true;form.inert=true;
    try{
      check(board);
      const body=await payload(op,e,form,values);
      if(!current(n)||!visible())return;
      sent=true;
      const response=await api('/api/handover/'+op,body);
      if(!current(n))return;
      check(response);
      requireData(response.action===op&&response.id===item.id&&response.version===item.version&&
        (response.duplicate===true?response.rev>=body.rev:response.rev===body.rev+1)&&
        (!e||response.key===e.key&&response.digest===e.digest));
      if(['claim','lookup','simulate'].includes(op)&&visible()){
        // A permission or assignment may have changed while the response was in flight.
        const latest=await api('/api/handover');
        if(!current(n))return;
        validate(latest);
        const row=latest.items.find(r=>r.id===item.id);
        requireData(latest.can_export&&latest.can_write&&latest.can_manage&&row?.version===item.version&&row.rev===response.rev&&
          row.outbox?.some(x=>x.key===e.key&&x.digest===e.digest&&x.usable&&x.state==='unknown'));
        if(visible())download(op,op==='simulate'?response.receipt:response.packet,e,latest);
      }
      if(visible())closeModal();
      const before=workspace,path=address;
      if(op==='return'){location.hash='handover';return}
      await route();
      if(before===workspace&&path===address&&item?.id===response.id)toast(response.duplicate?'已核对原记录，无重复写入。':actions[op]+'已记录。');
    }catch(error){
      if(!current(n))return;
      if((sent&&error.status!==400)||!visible()){
        if(visible())closeModal();
        const before=workspace,path=address;
        await route();
        if(before===workspace&&path===address)toast(error.message,true);
      }else slot.textContent=error.message;
    }finally{
      if(current(n)){saving=false;form.inert=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    const form=$('dialog')?.querySelector('.hov-modal');
    if(form?.closest('dialog')?.open)closeModal();
    form?.remove();$('hov-board')?.remove();
    board=item=workspace=address=null;
  }
  async function show(name,section,id){
    destroy();
    if(name!=='handover'||(section?section!=='detail'||!validId(id):!!id))throw Error('请从交接列表重新选择。');
    const n=epoch;
    workspace=context(state);version=state.routeVersion;address=location.hash;
    const data=await api('/api/handover');
    if(!current(n))return;
    validate(data);
    board=data;
    if(id){
      item=board.items.find(r=>r.id===id);
      if(!item)throw Error('交接已失效或无权查看，请返回交接列表。');
    }
    $('main').innerHTML='<div id="hov-board"></div>';
    if(item)return detail();
    board.items.sort((a,b)=>Number(!!a.blocked)-Number(!!b.blocked)||Number(b.incoming)-Number(a.incoming)||a.due-b.due);
    metric='all';page=1;
    list();
  }
  return {show,destroy,click,submit};
}
