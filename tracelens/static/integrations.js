import {esc,stamp,badge,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const adapters={
  jira:{name:'Jira Cloud',symbol:'desk',label:'工单键',example:'OPS-42',pattern:/^[A-Z][A-Z0-9_]{1,19}-[1-9]\d{0,17}$/},
  servicenow:{name:'ServiceNow',symbol:'cases',label:'工单 sys_id',example:'a'.repeat(32),pattern:/^[0-9a-f]{32}$/},
  gitlab:{name:'GitLab CI',symbol:'playbooks',label:'流水线 ID',example:'42',pattern:/^[1-9]\d{0,18}$/},
  jenkins:{name:'Jenkins',symbol:'activity',label:'构建编号',example:'42',pattern:/^[1-9]\d{0,18}$/},
  webhook:{name:'Webhook',symbol:'exchange',label:'通用回执编号',example:'EV-42',receipt:true},
  patch:{name:'补丁管理',symbol:'box',label:'补丁回执编号',example:'PATCH-42',receipt:true}
};
const states={pending:'待处理',running:'进行中',succeeded:'成功',failed:'失败',cancelled:'已取消',unknown:'未知'};
const tones={pending:'blue',running:'blue',succeeded:'green',failed:'red',cancelled:'outline',unknown:'orange'};
const orderStates={assigned:'待回执',submitted:'待复测',inconclusive:'待补证',failed:'未通过',verified:'待复核',closed:'已关闭',cancelled:'已撤销'};
const actions={bind:'绑定记录',sync:'同步回执',pause:'暂停同步',resume:'恢复同步',failed:'同步失败'};
const metrics={
  all:['全部绑定','collab',()=>true],
  review:['需核对','alert',r=>r.failed||['failed','cancelled','unknown'].includes(r.state)],
  automatic:['已启用定时同步','clock',r=>r.automatic&&!r.paused],
  paused:['已暂停','stop',r=>r.paused]
};
const limit=10,orderLimit=6;
const label=(map,key,other='未知')=>Object.hasOwn(map,key)?map[key]:other;
const status=r=>badge(label(states,r.state),r.failed?'outline':label(tones,r.state,'orange'))+(r.failed?'<small>上次回执</small>':'');
const mode=r=>r.paused?'已暂停':adapters[r.kind].receipt?'手动导入':r.automatic?'每 15 分钟':'手动同步';
const date=t=>positive(t)?stamp(t):'—';
const clip=text=>`<span class="ix-clip" title="${esc(text)}">${esc(text)}</span>`;
const option=(value,name)=>`<option value="${esc(value)}">${esc(name)}</option>`;
const button=(name,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="ix-${name}" ${attrs}>${text}</button>`;
const submitButton=text=>`<button class="button primary" type="submit">${text}</button>`;
const card=(title,body,tools='')=>`<section class="panel ix-card"><div class="ix-line"><h2>${title}</h2>${tools}</div>${body}</section>`;
const facts=rows=>`<dl class="ix-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v||'—')}</dd></div>`).join('')}</dl>`;
const errorSlot='<div class="ix-error" role="alert"></div>';
const back='<a class="button small" href="#integrations">返回集成中心</a>';
const refresh=button('refresh',icon('refresh'),'','aria-label="刷新记录" title="刷新记录"');
const matches=(q,fields)=>!q||fields.some(v=>v?.toLowerCase().includes(q));
const workspace=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity.actor,s.identity.roles,s.permissions,
  s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);

function checkItem(r,actor){
  if(!r||!validId(r.id)||!validId(r.order_id)||!positive(r.rev)||!Object.hasOwn(adapters,r.kind)||
      typeof r.ref!=='string'||typeof r.profile!=='string'||!Array.isArray(r.history)||typeof r.automatic!=='boolean'||
      typeof r.paused!=='boolean'||(r.owner!==undefined&&r.owner!==actor))
    throw Error('无法核对绑定记录，请刷新后重试。');
}
function checkRef(adapter,value){
  const ref=value.trim();
  if(!(adapter.pattern||/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/).test(ref))
    throw Error(`请核对${adapter.label}，格式示例为 ${adapter.example}。`);
  return ref;
}
function receiptFields(demo,adapter){
  return `<div class="ix-stack ix-receipt">
    <label class="field">回执 JSON${demo?'（留空使用合成示例）':''}
      <textarea name="payload" rows="4" spellcheck="false" maxlength="16384"
        placeholder="粘贴一条已有回执，或选择 JSON 文件"></textarea></label>
    <input aria-label="选择回执文件" type="file" name="file" accept=".json,application/json">
    <small>仅接收 ref、state、observed 和可选的 version。编号须一致，时间为 Unix 秒。请移除凭据和地址，内容限 16 KiB。</small>
    <details><summary>查看回执格式</summary>
      <pre>{"ref":"${adapter.example}","state":"running","observed":1700000000,"version":"1.2"}</pre>
      <small>state 可用值为 ${Object.keys(states).join('、')}。</small></details>
  </div>`;
}
async function readReceipt(form,ref,demo,now){
  const file=form.elements.file.files[0],text=form.elements.payload.value.trim();
  if(!file&&!text){
    if(demo)return;
    throw Error('请提供一条已有回执。');
  }
  if(file&&text)throw Error('粘贴内容和文件只能选择一种。');
  if((file?.size??new Blob([text]).size)>16384)throw Error('回执不能超过 16 KiB。');
  let data;
  try{data=JSON.parse(file?await file.text():text)}catch{throw Error('无法读取回执，请检查 JSON 格式。')}
  if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).some(k=>!['ref','state','observed','version'].includes(k)))
    throw Error('请仅保留回执所需字段，移除其他内容。');
  if(data.ref!==ref)throw Error('回执中的 ref 与绑定编号不一致。');
  if(typeof data.state!=='string'||!Object.hasOwn(states,data.state))throw Error('请核对回执状态 state。');
  if(!positive(data.observed)||data.observed>now)throw Error('observed 应为不晚于当前时间的 Unix 秒。');
  if('version' in data&&(typeof data.version!=='string'||(data.version&&!/^v?\d{1,6}(?:\.\d{1,6}){1,3}$/.test(data.version))))
    throw Error('version 应为两至四段数字组成的版本号，例如 2.4.3，也可省略。');
  return data;
}

export function createIntegrations({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,board,loadedAt,profiles,orders,item,saving,metric,kind,page;
  const current=n=>epoch===n&&version===state.routeVersion;
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  const manage=()=>board.can_manage===true&&!state.identity.roles?.includes('auditor')&&
    (!state.account||['investigate','automate'].every(p=>state.permissions?.includes(p)));
  const offline=()=>!board.demo&&(state.config.offline||board.scope==='local://offline');
  const available=p=>p.enabled===true&&!offline();
  const enabled=()=>profiles.filter(available);
  const profileFor=r=>profiles.find(p=>p.id===r.profile&&p.kind===r.kind);
  const profileName=r=>profileFor(r)?.name||r.profile;
  const mount=html=>{$('ix-board').innerHTML=html};
  function guide(){
    const enter=board.demo?'':!state.account||state.permissions?.includes('configure')?
      '在<a href="#settings">连接设置</a>选择「进入案例演练」。':'请先进入合成演练。';
    return enter+`在<a href="#vulns">漏洞管理中心</a>载入演练数据，从已确认的记录发起整改，再回到集成中心绑定 Jira 示例 OPS-42。`;
  }
  const unavailable=()=>offline()?'当前来源离线，无法新增绑定或同步。':'没有可用配置，请联系管理员为当前账号和来源启用适配器。';
  function check(data){
    checkWorkspace(state,data.scope,data.actor);
    if(context!==workspace(state)||data.team!==!!state.account||data.demo!==(state.config.mode==='demo'))
      throw Error('工作区已切换，请刷新后重试。');
  }
  function heading(title,tools){
    return `<div class="ix-line ix-head"><div><div class="actions"><h1>${title}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>外部回执仅供复核，不自动执行修复，不直接关闭整改工单。</p></div>
      <div class="actions">${tools}</div></div>`;
  }
  function empty(title,hint){
    return `<div class="ix-empty">${icon('collab')}<h3>${title}</h3><p>${hint}</p></div>`;
  }
  function overview(){
    const totals=Object.entries(metrics).map(([key,[title,symbol,test]])=>
      `<button type="button" class="panel ix-metric" data-action="ix-metric" data-key="${key}" aria-pressed="${key===metric}"
        title="${key==='review'?'外部状态为失败、已取消或未知，或最近同步失败':'筛选'+title}">
        ${icon(symbol)}<span>${title}</span><strong>${board.items.filter(test).length}</strong></button>`);
    const tiles=Object.entries(adapters).map(([key,a])=>{
      const choices=profiles.filter(p=>p.kind===key),count=choices.filter(available).length;
      const hint=count?`${count} 可用`:!choices.length?'未配置':offline()?'已离线':'已禁用';
      return `<button type="button" class="ix-adapter" data-action="ix-adapter" data-key="${key}" aria-pressed="false"
          aria-label="筛选 ${a.name}，${hint}">${icon(a.symbol)}<b>${a.name}</b>
          <small>${a.receipt?'导入':'只读'} · <span class="${count?'ix-on':''}">${hint}</span></small></button>`;
    });
    const help=manage()&&board.items.length&&enabled().length;
    return `<section class="ix-metrics" aria-label="绑定概览">${totals.join('')}</section>
      <section class="panel ix-catalog"><div class="ix-line"><div class="actions"><h2>适配器</h2>
        ${help?button('guide',icon('help')+'演练指引','ghost','aria-controls="ix-guide" aria-expanded="false"'):''}</div>
        <small>选择适配器筛选记录 · ${enabled().length} 个可用配置</small></div>
        ${help?`<p class="ix-info" id="ix-guide" hidden>${guide()}</p>`:''}
        <div class="ix-tiles">${tiles.join('')}</div></section>`;
  }
  function list(){
    const tools=refresh+'<a class="button small" href="#repairs">整改工单</a>'+
      (manage()&&enabled().length?`<a class="button primary" href="#integrations/new">${icon('plus')} 新建绑定</a>`:'');
    const filters=`<form id="ix-filter" class="actions" autocomplete="off">
      <input type="search" name="q" maxlength="160" aria-label="搜索绑定" placeholder="外部编号、配置或工单 ID">
      <select name="status" aria-label="外部状态"><option value="">全部状态</option>
        ${Object.entries(states).map(([key,name])=>option(key,name)).join('')}</select>
      ${submitButton('筛选')}${button('reset','重置','ghost')}</form>`;
    mount(heading('集成中心',tools)+overview()+
      (manage()&&!enabled().length?`<p class="ix-notice">${unavailable()}${guide()}</p>`:'')+
      `<section class="panel ix-list"><div class="ix-line ix-toolbar"><h2>我的绑定</h2>${filters}</div>
        <div id="ix-rows"></div></section>`);
    listRows();
  }
  function row(r){
    const href='#integrations/detail/'+r.id;
    return `<tr><td><a class="ix-title" href="${href}">${clip(r.ref)}</a><small>${clip(adapters[r.kind].name+' · '+profileName(r))}</small></td>
      <td>${status(r)}</td><td>${clip(r.summary||'—')}<small>${clip(r.version?'版本 '+r.version:'')}</small></td>
      <td><a href="#repairs/detail/${r.order_id}" title="${r.order_id}">#${r.order_id.slice(0,8)}</a></td>
      <td>${r.paused?badge('已暂停','orange'):mode(r)}${r.failed?badge('同步失败','red'):''}<small>${esc(date(r.checked))}</small></td>
      <td><a href="${href}" aria-label="查看 ${esc(r.ref)} 的详情与日志">详情</a></td></tr>`;
  }
  function listRows(){
    const f=$('ix-filter').elements,q=f.q.value.trim().toLowerCase();
    const rows=board.items.filter(r=>metrics[metric][2](r)&&(!kind||r.kind===kind)&&(!f.status.value||f.status.value===r.state)&&
      matches(q,[r.ref,profileName(r),r.profile,adapters[r.kind].name,'#'+r.order_id,r.version]));
    const pages=Math.max(1,Math.ceil(rows.length/limit));
    page=Math.max(1,Math.min(page,pages));
    for(const b of $('ix-board').querySelectorAll('[data-key]'))
      b.setAttribute('aria-pressed',String(b.dataset.key===(b.dataset.action==='ix-metric'?metric:kind)));
    $('ix-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="ix-table" aria-label="外部记录与整改工单">
      <thead><tr><th>外部编号 / 配置</th><th>外部状态</th><th>回执摘要</th><th>整改工单</th><th>方式 / 最近同步</th><th>操作</th></tr></thead>
      <tbody>${rows.slice((page-1)*limit,page*limit).map(row).join('')}</tbody></table></div>
      <div class="ix-line ix-pager"><span role="status">共 ${rows.length} 条</span><div class="actions">
        ${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${button('next','下一页','',page===pages?'disabled':'')}</div></div>`:
      board.items.length?empty('没有匹配的记录','请调整筛选条件，或重置后查看全部记录。'):
        empty('暂无绑定记录',!manage()?'当前账号只能查看已有记录。':enabled().length?'新建绑定即可关联已有整改工单。'+guide():'启用配置后，可将外部记录与已有整改工单关联。');
  }

  function create(id){
    const head=heading('新建绑定',back+'<a class="button small" href="#repairs">整改工单</a>');
    if(!manage())return mount(head+empty('当前账号只读','新建绑定需要调查和自动化权限。'));
    if(!enabled().length)return mount(head+empty('暂无可用配置',unavailable()+guide()));
    if(!orders.length)return mount(head+empty('暂无整改工单','请先从已确认的漏洞记录发起整改。'+guide()));
    const choose=`<input type="search" id="ix-query" placeholder="工单 ID、组件、漏洞编号或整改目标" aria-label="搜索已有整改工单">
      <div id="ix-orders"></div>`;
    const setup=`<label class="field">集成配置<select name="profile" required>
      ${enabled().map(p=>option(p.id,adapters[p.kind].name+' · '+p.name+' ('+p.id+')')).join('')}</select></label>
      <div id="ix-source" class="ix-stack"></div>
      <label class="check"><input type="checkbox" name="confirm" required>我已核对工单、配置及编号，确认将回执作为复核依据。</label>
      ${errorSlot}<div class="ix-line"><a href="#integrations">取消</a>${submitButton('确认绑定')}</div>`;
    mount(head+`<form id="ix-bind" class="ix-columns" autocomplete="off">
      ${card('1　选择我的整改工单',choose,'<small id="ix-count" role="status"></small>')}
      ${card('2　关联已有记录',setup,board.demo?badge('仅用合成数据','blue'):'')}</form>`);
    page=id?1+Math.floor(orders.findIndex(o=>o.id===id)/orderLimit):1;
    orderRows(id);sourceFields();
  }
  function orderRows(id){
    const q=$('ix-query').value.trim().toLowerCase();
    const rows=orders.filter(o=>matches(q,['#'+o.id,o.goal,o.baseline.component,o.baseline.cve,o.baseline.asset_id]));
    const pages=Math.max(1,Math.ceil(rows.length/orderLimit));
    page=Math.max(1,Math.min(page,pages));
    $('ix-count').textContent=`共 ${rows.length} 单`;
    $('ix-orders').innerHTML=rows.length?rows.slice((page-1)*orderLimit,page*orderLimit).map(o=>{
      const title=[o.baseline.component,o.baseline.cve,o.baseline.asset_id].filter(Boolean).join(' · ')||'整改工单';
      return `<label class="ix-order"><input type="radio" name="order_id" value="${o.id}" ${id===o.id?'checked':''}>
        <span><b>${clip(title)}</b><small>${clip(o.goal)}</small></span>
        <span>${badge(label(orderStates,o.state),'outline')}<small title="${o.id}">#${o.id.slice(0,8)}</small></span></label>`;
    }).join('')+`<div class="ix-line ix-pager">${button('prev','上一页','',page===1?'disabled':'')}
      ${page} / ${pages}${button('next','下一页','',page===pages?'disabled':'')}</div>`:
      '<p class="ix-notice">没有匹配的工单，请调整搜索条件。</p>';
    selection();
  }
  function selection(){
    const id=$('ix-orders').querySelector('[name=order_id]:checked')?.value;
    $('ix-selection')?.remove();
    const order=orders.find(o=>o.id===id);
    if(order)$('ix-orders').insertAdjacentHTML('beforeend',`<div id="ix-selection">
      <a href="#repairs/detail/${order.id}">查看工单 #${order.id.slice(0,8)} ${icon('arrow')}</a>
      <p>${esc([order.baseline.asset_id,order.goal].filter(Boolean).join(' · '))}</p></div>`);
  }
  function sourceFields(){
    const profile=enabled().find(p=>p.id===$('ix-bind').elements.profile.value);
    const a=adapters[profile.kind];
    $('ix-source').innerHTML=`<label class="field">${a.label}
      <input name="ref" required maxlength="64" spellcheck="false" placeholder="例如 ${a.example}" value="${board.demo?a.example:''}"></label>
      ${a.receipt?receiptFields(board.demo,a):`<p class="ix-info">${icon('shield')}${board.demo?'使用示例编号演练，不连接真实平台。':
        '只读查询已有记录。请仅填写编号，勿输入地址或凭据。'}</p>
        <label class="check"><input type="checkbox" name="automatic">授权每 15 分钟只读同步，可在详情中暂停。</label>`}`;
  }
  function edit({target}){
    if(target.closest('#ix-filter')){page=1;return listRows()}
    const form=target.closest('#ix-bind');
    if(!form||target.name==='confirm')return;
    form.elements.confirm.checked=false;
    form.querySelector('.ix-error').textContent='';
    if(target.id==='ix-query'){page=1;orderRows()}
    if(target.name==='profile')sourceFields();
    if(target.name==='order_id')selection();
  }

  function allowed(action){
    if(!manage()||!item)return false;
    if(action==='pause')return !item.paused;
    const p=profileFor(item);
    return p&&available(p)&&(item.paused?action==='resume':action==='sync');
  }
  const syncLabel=()=>adapters[item.kind].receipt?'导入回执':'手动同步';
  function detail(){
    const r=item,a=adapters[r.kind],profile=profileFor(r);
    const tools=(allowed('pause')?button('pause','暂停同步'):'')+(allowed('resume')?button('resume','恢复同步','primary'):'')+
      (allowed('sync')?button('sync',icon(a.receipt?'archive':'refresh')+syncLabel(),'primary'):'');
    const summary=`<div class="ix-line"><div class="actions">${badge(a.name,'blue')}<b class="ix-ref">${esc(r.ref)}</b>
        ${status(r)}</div>${r.failed?badge('最近同步失败','red'):''}</div>
      ${r.failed?'<p class="ix-notice">当前显示上一次取得的回执，请在同步日志中核对失败原因。</p>':''}
      <p>${esc(r.summary)}</p>
      ${facts([['集成配置',profileName(r)],['回执版本',r.version],['外部观测时间',date(r.observed)],['最近同步时间',date(r.checked)],
        ['同步方式',mode(r)],['下次定时同步',r.automatic&&!r.paused?date(r.next_at):'—']])}
      ${!profile||!available(profile)?'<p class="ix-notice">配置不可用，暂不能同步或恢复。请联系管理员核对授权。</p>':''}
      <div class="ix-line ix-tools"><small>时间按本机时区显示</small><div class="actions">${tools}</div></div>`;
    const order=`<a href="#repairs/detail/${r.order_id}">查看整改工单 #${r.order_id.slice(0,8)} ${icon('arrow')}</a>
      <p>外部状态为成功也不能判定已修复。请回到整改工单核对复测依据并人工复核。</p>`;
    const history=`<ol class="ix-log">${[...r.history].reverse().map(e=>
      `<li><div class="ix-line"><b>${esc(label(actions,e.action,'记录更新'))}</b><small>${esc(date(e.at))}</small></div>
        <p>${esc(e.note)}</p></li>`).join('')||'<li>暂无日志</li>'}</ol>`;
    mount(heading('绑定详情',back+refresh)+`<div class="ix-columns">
      <div class="ix-stack">${card('外部回执',summary)}${card('关联工单',order)}</div>
      ${card('同步日志',history,`<small>最近 ${r.history.length} 条</small>`)}</div>`);
  }
  function ask(action){
    const r=item,a=adapters[r.kind],title=action==='sync'?syncLabel():actions[action];
    const hint={sync:a.receipt?'仅导入该编号的已有回执，不向外部平台写入。':
      board.demo?'仅读取合成记录，不连接真实平台。':'只读查询这一条已有记录，不触发外部操作。',
      pause:'暂停后停止定时和手动同步，已有回执与日志保留。',
      resume:r.automatic?'恢复每 15 分钟一次的只读同步。':'恢复后仍需手动同步或导入回执。'};
    modal(title,`<form class="ix-stack ix-modal" id="ix-${action}" autocomplete="off" data-key="${r.id}">
      <div class="actions">${badge(a.name,'blue')}<b>${esc(r.ref)}</b>${status(r)}</div>
      <p>${esc(profileName(r))} · 整改工单 #${r.order_id.slice(0,8)}</p>
      <p>${hint[action]}不会改变整改工单状态。</p>
      ${action==='sync'&&a.receipt?receiptFields(board.demo,a):''}${errorSlot}
      <div class="actions">${button('dismiss','取消')}${submitButton('确认'+title)}</div></form>`);
    const form=$('ix-'+action);
    form.closest('dialog').addEventListener('close',()=>form.remove(),{once:true});
    form.elements.payload?.focus();
  }

  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected)return;
    const name=btn.dataset.action.slice(3),key=btn.dataset.key;
    if(name==='dismiss')return closeModal();
    if(saving)return;
    if(name==='refresh')return route();
    check(board);
    if(name==='guide'){
      const guide=$('ix-guide');
      guide.hidden=!guide.hidden;
      btn.setAttribute('aria-expanded',String(!guide.hidden));
      return;
    }
    if(name==='prev'||name==='next'){
      page+=name==='next'?1:-1;
      if(orders){
        $('ix-bind').elements.confirm.checked=false;
        orderRows();
      }else{
        listRows();$('ix-filter').scrollIntoView({block:'nearest'});
      }
      return;
    }
    if(name==='reset'||name==='metric'||name==='adapter'){
      if(name==='reset'){$('ix-filter').reset();metric='all';kind=''}
      if(name==='metric')metric=key===metric?'all':key;
      if(name==='adapter')kind=key===kind?'':key;
      page=1;return listRows();
    }
    if(allowed(name))ask(name);
  }
  async function payload(action,form,v){
    const body={scope:board.scope,confirm:true};
    let adapter;
    if(action==='bind'){
      if(!orders?.some(o=>o.id===v.order_id))throw Error('请选择已有整改工单。');
      const profile=enabled().find(p=>p.id===v.profile);
      if(!profile||!form.elements.confirm.checked)throw Error('请核对并确认绑定内容。');
      adapter=adapters[profile.kind];
      Object.assign(body,{profile:profile.id,order_id:v.order_id,ref:checkRef(adapter,v.ref),
        automatic:!adapter.receipt&&form.elements.automatic.checked});
    }else{
      if(!allowed(action)||form.dataset.key!==item.id)throw Error('绑定记录已变化，请刷新后重试。');
      Object.assign(body,{id:item.id,rev:item.rev});
      if(action==='sync')adapter=adapters[item.kind];
    }
    if(adapter?.receipt){
      const receipt=await readReceipt(form,body.ref||item.ref,board.demo,now());
      if(receipt)body.payload=receipt;
    }
    return body;
  }
  function validateResult(result,action,body){
    checkItem(result,board.actor);
    const bind=action==='bind',target=bind?body:item;
    if(result.profile!==target.profile||result.ref!==target.ref||result.order_id!==target.order_id||result.automatic!==target.automatic||
        (bind?profileFor(result)?.id!==body.profile:result.id!==item.id||result.kind!==item.kind||
          result.rev<=body.rev||result.paused!==(action==='pause')))
      throw Error('返回记录与本次操作不符，请刷新后核对。');
  }
  async function submit(form,values){
    const n=epoch,action=form.id.slice(3),dialog=form.closest('dialog');
    const visible=()=>form.isConnected&&(!dialog||dialog.open);
    if(!board||!current(n)||saving||!visible())return;
    if(action==='filter'){page=1;return listRows()}
    if(!manage())return;
    const slot=form.querySelector('.ix-error');
    slot.textContent='';saving=true;form.inert=true;
    let sent=false;
    try{
      check(board);
      const body=await payload(action,form,values);
      if(!current(n)||!visible())return;
      check(board);
      sent=true;
      const result=await api('/api/integrations/'+action,body);
      if(!current(n))return;
      check(board);
      validateResult(result,action,body);
      if(action==='bind'){location.hash='integrations/detail/'+result.id;return}
      if(visible())closeModal();
      item=result;detail();
      toast(action==='sync'?'已更新回执，工单状态不变。':action==='pause'?'已暂停同步。':'已恢复同步。');
    }catch(error){
      if(!current(n))return;
      if(context!==workspace(state)){destroy();return toast('工作区已切换，请刷新后重试。',true)}
      // A failed sync can still advance the revision and append a failure to the log.
      if(sent&&dialog){
        if(visible())closeModal();
        await route();
        if(context===workspace(state)&&$('ix-board')&&item?.id===form.dataset.key)toast(error.message,true);
        return;
      }
      if(!visible())return toast(error.message,true);
      slot.textContent=error.message;slot.scrollIntoView({block:'nearest'});
    }finally{
      if(current(n)){form.inert=false;saving=false}
    }
  }
  function destroy(){
    epoch++;saving=false;
    const dialog=$('dialog'),form=dialog?.querySelector('.ix-modal');
    if(form&&dialog.open)closeModal();
    form?.remove();$('ix-board')?.remove();
    board=profiles=orders=item=context=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace(state);
    if(name!=='integrations'||(section&&!['detail','new'].includes(section))||(!section&&id)||
        ((section==='detail'||id)&&!validId(id)))
      throw Error('请从集成中心重新选择记录。');
    const data=await api('/api/integrations');
    if(!current(n))return;
    check(data);
    board=data;loadedAt=performance.now();
    profiles=board.profiles.filter(p=>Object.hasOwn(adapters,p.kind));
    for(const r of board.items)checkItem(r,board.actor);
    if(section==='detail'){
      item=board.items.find(r=>r.id===id);
      if(!item)throw Error('未找到绑定记录，请返回集成中心。');
    }else if(section==='new'&&manage()&&enabled().length){
      const source=await api('/api/repairs');
      if(!current(n))return;
      check(board);
      if(source.scope!==board.scope||source.actor!==board.actor||source.team!==board.team||
          source.items.some(o=>!validId(o.id)||o.owner!==board.actor))
        throw Error('工单工作区已切换，请刷新后重新选择。');
      orders=source.items;
      if(id&&!orders.some(o=>o.id===id))throw Error('未找到本人发起的整改工单，请重新选择。');
    }
    $('main').innerHTML='<div id="ix-board"></div>';
    const root=$('ix-board');
    root.addEventListener('input',edit);
    if(section==='new')return create(id);
    if(item)return detail();
    page=1;metric='all';kind='';
    list();
  }
  return {show,click,submit,destroy};
}
