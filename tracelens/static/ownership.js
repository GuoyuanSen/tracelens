import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const states={ambiguous:'待消歧',pending:'待确认',stale:'待复核',blocked:'身份待核实',unmatched:'无候选',confirmed:'已确认'};
const matches={matched:'已匹配',weak:'标识不足',conflict:'身份冲突',mismatch:'依据不符',missing:'未找到资产',directory:'仅人员'};
const changes={added:'新增',removed:'移除',kept:'保留'};
const actions={import:'导入快照',confirm:'确认负责人',revoke:'撤销确认'};
const tones={added:'green',removed:'red',confirmed:'green',matched:'green',confirm:'green',ambiguous:'orange',pending:'blue',import:'blue',stale:'red',
  conflict:'red',mismatch:'orange',weak:'orange',revoke:'orange'};
const tabs={assets:'资产责任',directory:'组织与人员',audit:'操作审计'};
const fields={org_id:'组织编号',org_name:'组织名称',person_id:'人员编号',person_name:'人员姓名',
  asset_id:'资产 ID',trace_id:'TraceLens 记录 ID',node:'采集节点',ip:'IP 地址'};
const sample=`部门编号,部门,工号,姓名,资产ID,采集节点,IP地址
D01,财务系统组,E01,周宁,synthetic-192.0.2.10,演练节点,192.0.2.10
D02,基础平台组,E02,周宁,synthetic-192.0.2.10,演练节点,192.0.2.10
D02,基础平台组,E03,许清,synthetic-192.0.2.20,演练节点,192.0.2.20
D03,终端组,E04,林远,,,192.0.2.30`;
const validId=id=>typeof id==='string'&&/^[0-9a-f]{32}$/.test(id);
const digest=t=>typeof t==='string'&&/^[0-9a-f]{64}$/.test(t);
const count=n=>Number.isSafeInteger(n)&&n>=0;
const defined=(map,key)=>Object.hasOwn(map,key);
const chip=(dict,key)=>badge(dict[key],defined(tones,key)?tones[key]:'outline');
const label=item=>item.name||item.asset_id||'未命名资产';
const button=(name,text,style='',extra='')=>`<button type="button" class="button small ${style}" data-action="owv-${name}" ${extra}>${text}</button>`;
const submit=(text,style='primary')=>`<button type="submit" class="button ${style}">${text}</button>`;
const link=(href,text,style='')=>`<a class="button small ${style}" href="#${href}">${text}</a>`;
const original=(id,text='原始依据')=>`<a class="owv-source" href="#assets/detail/${id}">${text} ${icon('arrow')}</a>`;
const cell=(a,b)=>`<b>${esc(a||'—')}</b><small>${esc(b||'—')}</small>`;
const person=p=>`${esc(p.person_name)} · ${esc(p.person_id)}<small>${esc(p.org_name)} · ${esc(p.org_id)}</small>`;
const choices=(dict,selected)=>Object.entries(dict).map(([k,v])=>`<option value="${esc(k)}" ${selected===k?'selected':''}>${esc(v)}</option>`).join('');
const alertBox='<div class="owv-alert" role="alert"></div>';
const note=text=>`<p class="owv-note">${text}</p>`;
const refresh=button('refresh',icon('refresh'),'','aria-label="刷新" title="刷新"');
const back=link('ownership','返回责任映射');
const pageSize=10;
const statsKeys=['added','removed','duplicates','matched','ambiguous','stale'];
const validStats=s=>s&&statsKeys.every(k=>count(s[k]));
const validPerson=p=>p&&['org_id','org_name','person_id','person_name'].every(k=>typeof p[k]==='string'&&p[k].trim());
const validRows=rows=>Array.isArray(rows)&&rows.every(r=>validPerson(r)&&defined(matches,r.match)&&
  (r.match==='matched'?validId(r.id):r.id===null));
const validDecision=d=>d&&validPerson(d.person)&&validId(d.id)&&digest(d.basis)&&count(d.confirmed_version);
function validBoard(b){
  return count(b.rev)&&count(b.version)&&typeof b.can_manage==='boolean'&&validRows(b.rows)&&
    Array.isArray(b.history)&&b.history.length===b.rev&&b.history.every((e,i)=>e.rev===i+1&&defined(actions,e.action)&&
      count(e.version)&&e.actor===b.actor&&(e.action==='import'?validStats(e.stats):validDecision(e)))&&
    Array.isArray(b.items)&&new Set(b.items.map(i=>i.id)).size===b.items.length&&
    b.items.every(i=>validId(i.id)&&digest(i.basis)&&defined(states,i.state)&&Array.isArray(i.candidates)&&
      i.candidates.every(validPerson)&&(['confirmed','stale'].includes(i.state)?validDecision(i.decision)&&i.decision.id===i.id:i.decision===null));
}

function metrics({items,rows}){
  const total=items.filter(i=>!i.missing).length;
  const amount=k=>items.filter(i=>i.state===k).length;
  const confirmed=amount('confirmed'),pending=amount('pending'),ambiguous=amount('ambiguous');
  const rate=total?Math.round(1000*confirmed/total)/10+'%':'—';
  const orgs=new Set(rows.map(r=>r.org_id)).size,people=new Set(rows.map(r=>r.person_id)).size;
  const cards=[['monitor','现有资产',total,`${amount('unmatched')} 项无候选 · ${amount('blocked')} 项身份待核实`],
    ['users','目录人员',people,`${orgs} 个组织 · ${rows.length} 条目录记录`],
    ['clock','待人工确认',pending+ambiguous,`${ambiguous} 项待消歧 · ${amount('stale')} 项另需复核`],
    ['shield','责任覆盖率',rate,`已确认 ${confirmed} 项资产`]];
  return `<section class="owv-metrics" aria-label="责任概览">${cards.map(([key,title,n,hint])=>
    `<div class="panel"><div class="owv-line">${title}${icon(key)}</div><strong>${n}</strong><small>${hint}</small></div>`).join('')}</section>`;
}
function assetRow(item){
  const href='#ownership/detail/'+item.id;
  const candidates=item.candidates;
  const names=candidates.length>1?cell(candidates.length+' 位候选人',candidates.slice(0,2).map(p=>p.person_name+' · '+p.person_id).join('、')+(candidates.length>2?'…':'')):
    candidates.length?person(candidates[0]):'—';
  return `<tr><td><a href="${href}">${cell(label(item),item.asset_id||'稳定标识缺失')}</a></td>
    <td>${cell(item.ip,item.node)}</td><td>${names}</td>
    <td>${item.state==='confirmed'?person(item.decision.person):item.decision?'原确认已失效':'未确认'}</td>
    <td>${chip(states,item.state)}</td><td><a href="${href}">核对 ${icon('chevron')}</a></td></tr>`;
}
function diffRows(previous,snapshot){
  const key=r=>JSON.stringify(Object.keys(fields).map(k=>r[k]));
  const before=new Set(previous.map(key)),after=new Set(snapshot.rows.map(key));
  const rows=snapshot.rows.map(r=>({...r,change:before.has(key(r))?'kept':'added'}));
  const removed=previous.filter(r=>!after.has(key(r))).map(r=>({...r,change:'removed'}));
  if(removed.length!==snapshot.stats.removed||rows.filter(r=>r.change==='added').length!==snapshot.stats.added)
    throw Error('目录变化与服务端预览不一致，请刷新后重新核对。');
  return rows.concat(removed);
}
function directoryRow(r){
  return `<tr><td>${cell(r.org_name,r.org_id)}</td><td>${cell(r.person_name,r.person_id)}</td>
    <td>${cell(r.asset_id||r.trace_id,[r.node,r.ip].filter(Boolean).join(' · '))}${r.asset_id&&r.trace_id?`<small>${esc(r.trace_id)}</small>`:''}</td>
    <td>${chip(matches,r.match)}${defined(changes,r.change)?`<small>${chip(changes,r.change)}</small>`:''}</td><td>${r.id?original(r.id):'—'}</td></tr>`;
}
function auditEvent(e){
  const summary=e.action==='import'?`新增 ${e.stats.added} 条，移除 ${e.stats.removed} 条，跳过重复 ${e.stats.duplicates} 条。匹配 ${e.stats.matched} 条，${e.stats.ambiguous} 项待消歧，${e.stats.stale} 项待复核。`:
    `<b>${esc(label(e))} · ${esc(e.asset_id)}</b><div>${person(e.person)}</div><p>${esc(e.note)}</p>`;
  return `<li><div class="owv-line"><div class="actions">${chip(actions,e.action)}<b>${esc(e.actor)}</b>
    <small>快照 v${e.version} · 修订 ${e.rev}</small></div><small>${esc(stamp(e.at))}</small></div>
    <div>${summary}</div></li>`;
}
function results(view,records,page,empty){
  if(!records.length)return `<div class="owv-empty" role="status">${empty}</div>`;
  const slice=records.slice((page-1)*pageSize,page*pageSize),pages=Math.ceil(records.length/pageSize);
  const assets=view==='assets';
  const columns=assets?['资产 / 标识','地址 / 节点','候选负责人','已确认负责人','状态','操作']:['组织 / 编号','人员 / 工号','资产标识 / 节点与地址','匹配结果','依据'];
  const body=view==='audit'?`<ol class="owv-log">${slice.map(auditEvent).join('')}</ol>`:
    `<div class="table-wrap"><table class="owv-table owv-${view}" aria-label="${tabs[view]}"><thead><tr>
      ${columns.map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${slice.map(assets?assetRow:directoryRow).join('')}</tbody></table></div>`;
  return body+`<div class="owv-line owv-pager"><span role="status">共 ${records.length} 条</span><div class="actions">
    ${button('prev','上一页','',page===1?'disabled':'')} ${page} / ${pages} ${button('next','下一页','',page===pages?'disabled':'')}</div></div>`;
}

function detail(item,manage,history){
  if(!item)return '<section class="panel owv-empty">当前工作区未找到这项资产，请返回列表核对。</section>';
  const {decision,candidates,state}=item;
  const help={ambiguous:'存在多位候选人。请按工号、组织和原始依据逐一核实后选择。',
    pending:'候选人来自稳定资产标识匹配。请核对原始依据后再确认。',confirmed:'撤销后可重新选择负责人，原确认仍保留在操作审计中。',
    stale:'资产依据或候选人已变化，原确认不计入覆盖率。请先撤销，再按最新依据确认。',
    blocked:'资产缺少稳定标识或存在身份冲突，请先核对原台账。相同 IP 无法确定资产身份。',
    unmatched:'暂无匹配的负责人。请在目录中核对资产 ID、采集节点和 IP。'};
  const facts=[['资产 ID',item.asset_id],['采集节点',item.node],['IP 地址',item.ip],['台账责任人',item.owner],['TraceLens 记录 ID',item.id]];
  const info=`<section class="panel owv-card"><div class="owv-line"><h2>${icon('monitor')} ${esc(label(item))}</h2>${chip(states,state)}</div>
    <dl>${facts.map(([key,value])=>`<div><dt>${key}</dt><dd>${esc(value||'未知')}</dd></div>`).join('')}</dl>
    ${item.missing?note('该记录已不在当前资产清单中。'):original(item.id,'查看资产原始依据')}</section>`;
  const people=candidates.map(p=>{
    const text=`<span>${person(p)}</span>`;
    return manage&&!decision?`<label class="owv-option"><input type="radio" name="person_id" value="${esc(p.person_id)}" required>${text}</label>`:
      `<div class="owv-option">${text}</div>`;
  }).join('');
  const previous=decision?`<div class="owv-current"><small>${state==='stale'?'原':'已'}确认负责人 · 快照 v${decision.confirmed_version}</small>
    <div>${person(decision.person)}</div></div>`:'';
  const inputs=manage&&(decision||people)?`<label class="field">${decision?'撤销原因':'核对依据'}<textarea name="note" rows="2" maxlength="500"
    required placeholder="填写简短说明，勿包含凭据或原始日志"></textarea></label>
    ${alertBox}<div class="owv-line"><small>只记录责任归属，不会授予角色或发送通知。</small>
    ${decision?submit('撤销确认','stop'):submit('确认负责人')}</div>`:'';
  const options=people?`<h3>候选负责人 · ${candidates.length}</h3><div class="owv-options">${people}</div>`:'';
  const form=`<section class="panel owv-card"><h2>责任核对</h2>${previous}${note(help[state])}
    ${inputs?`<form id="owv-${decision?'revoke':'confirm'}" class="owv-stack" autocomplete="off">${options}${inputs}</form>`:options}</section>`;
  const events=history.filter(e=>e.id===item.id).reverse();
  return `<div class="owv-grid"><div class="owv-stack">${info}${events.length?`<section class="panel owv-card"><h2>责任变更记录</h2>
    <ol class="owv-log">${events.map(auditEvent).join('')}</ol></section>`:''}</div>${form}</div>`;
}

function importStep(board,draft){
  const step=draft.preview?3:draft.columns?2:1;
  const steps=`<ol class="owv-steps">${['读取文件','映射字段','核对快照'].map((title,i)=>
    `<li ${i+1===step?'aria-current="step"':''}><b>${i+1}</b>${title}</li>`).join('')}</ol>`;
  if(step===1)return steps+`<div class="owv-grid"><form id="owv-columns" class="panel owv-card" autocomplete="off">
    <div class="owv-line"><h2>选择本地文件</h2>${board.demo?button('sample','填入合成示例','ghost'):''}</div>
    <label class="field">UTF-8 CSV 或 JSON 数组<input type="file" accept=".csv,.json" id="owv-file"></label>
    <label class="field">文件内容，也可直接粘贴<textarea name="content" rows="7" required spellcheck="false"
      placeholder="org_id,org_name,person_id,person_name,asset_id,node,ip">${esc(draft.content)}</textarea></label>
    ${alertBox}<div class="owv-line"><small>最多 2,000 行、64 列、768 KiB</small>${submit('识别字段')}</div>
    </form><section class="panel owv-card"><h2>准备完整目录</h2>
    <p>每行填写组织编号、组织名称、人员编号和姓名。一个人负责多项资产时，每项单独一行。多人负责同一资产时，分别填写工号。</p>
    <p>提供台账资产 ID 或 TraceLens 记录 ID。仅有 IP 或名称时不会建立关联。可填写采集节点和 IP 用于交叉核对。</p>
    <p>文件在当前工作区解析。请先删除凭据和无关数据，未映射列不会写入目录。确认导入后将替换当前目录。</p>
    ${note(board.demo?'请仅使用合成数据。可先到漏洞管理中心载入演练数据，再用合成示例核对匹配结果。':'导入只产生候选人，不会创建账号、分配角色或通知人员。')}
    </section></div>`;
  if(step===2){
    const inputs=Object.entries(fields).map(([key,title],index)=>{
      const required=index<4;
      return `<label class="field">${title}${required?' *':''}<select name="${key}" ${required?'required':''}>
        <option value="">${required?'请选择来源列':'不映射'}</option>
        ${draft.columns.map(col=>`<option value="${esc(col)}" ${draft.mapping[key]===col?'selected':''}>${esc(col)}</option>`).join('')}</select></label>`;
    }).join('');
    return steps+`<form id="owv-preview" class="panel owv-card" autocomplete="off"><div class="owv-line">
      <h2>来源列映射</h2><small>已读取 ${draft.total} 行 · ${draft.columns.length} 列</small></div>
      <p>带 * 的字段必填。每列只能使用一次。资产标识留空时仅保存人员目录，不会仅凭 IP 关联。</p>
      <div class="owv-fields">${inputs}</div>
      <label class="field owv-version">快照版本<input type="number" required name="version" min="1" max="9007199254740991" step="1" value="${draft.version}"></label>
      <small>${board.version?'当前版本 v'+board.version+'。':''}内容变化时请使用更高版本。相同目录不会重复写入。</small>
      ${alertBox}<div class="owv-line">${button('edit','返回文件')}${submit('预览匹配')}</div></form>`;
  }
  const p=draft.preview,s=p.stats;
  return steps+`<section class="panel owv-card"><div class="owv-line"><h2>快照 v${p.version} · 导入预览</h2>
    ${badge(p.unchanged?'与当前目录相同':'尚未写入',p.unchanged?'outline':'blue')}</div>
    <div class="owv-summary">${[['新增记录',s.added],['移除记录',s.removed],['重复行',s.duplicates],['匹配记录',s.matched],
      ['待消歧资产',s.ambiguous],['待复核资产',s.stale]].map(([k,n])=>`<span>${k}<b>${n}</b></span>`).join('')}</div>
    ${p.unchanged?note('目录内容未变化，保留当前版本和确认记录。'):note('导入将替换当前目录。未匹配行仅存入目录，候选人变更的资产须重新核实。请逐项确认负责人。')}
    <form id="owv-import">${alertBox}<div class="owv-line">${button('remap','调整映射')}
      ${p.unchanged?back:`<div class="actions"><label class="check"><input type="checkbox" name="confirm" required>已核对变化，同意替换目录</label>${submit('确认导入')}</div>`}</div></form>
    </section><section class="panel"><div class="owv-line owv-toolbar">
      <h2>目录变化</h2><select id="owv-change" aria-label="筛选目录变化">${choices({'':'全部记录',...changes})}</select>
    </div><div id="owv-result"></div></section>`;
}

export function createOwnership({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,board,item,view,draft,page,busy;
  const workspace=()=>JSON.stringify([state.tenant,state.org_id,state.session,state.account,state.identity.actor,
    state.identity.roles,state.identity.admin,state.identity.lead,state.permissions,state.config.mode,state.config.tdp_url,
    state.config.instance,state.config.offline]);
  const manage=()=>board.can_manage&&!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes('investigate'));
  function destroy(){
    epoch++;busy=false;board=item=draft=context=null;
    $('owv-board')?.remove();
  }
  function current(n){
    if(n!==epoch||version!==state.routeVersion)return false;
    if(context!==workspace()){destroy();toast('工作区已切换，请刷新后重新进入。',true);return false}
    return true;
  }
  function check(data){
    checkWorkspace(state,data.scope,data.actor);
    if(data.team!==!!state.account||data.tenant!==(state.tenant||'')||data.demo!==(state.config.mode==='demo')||
       !digest(data.workspace)||(board&&data.workspace!==board.workspace))throw Error('工作区已切换，请刷新后重新进入。');
  }
  function heading(inner){
    const title=view==='import'?'导入 CMDB':view==='detail'?'核对资产责任':'CMDB 与责任映射';
    const info=board.version?`目录快照 v${board.version}`:'尚未导入目录';
    return `<header class="owv-line owv-head"><div><div class="actions"><h1>${title}</h1>
      ${board.demo?badge('合成演练','orange'):''}${manage()?'':badge('只读','outline')}</div>
      <p>${esc(board.actor)} · ${info} · 修订 ${board.rev}　仅当前账号和来源可见</p></div>
      <div class="actions">${inner?back:link('assets','资产治理')}${refresh}
      ${manage()&&!inner?link('ownership/import',icon('plus')+' 导入 CMDB','primary'):''}</div></header>`;
  }
  function list(){
    const dict=view==='assets'?states:view==='audit'?actions:matches;
    const tools=`<div class="owv-line owv-toolbar"><nav class="actions" aria-label="责任映射视图">${Object.entries(tabs).map(([key,title])=>
      `<a href="#ownership${key==='assets'?'':'/'+key}" ${view===key?'aria-current="page"':''}>${title}</a>`).join('')}</nav>
      <form id="owv-filter" class="actions" autocomplete="off"><label>${icon('search')}<input type="search" name="q" maxlength="160" aria-label="搜索记录"
        placeholder="${view==='audit'?'人员、资产或说明':'资产、组织、工号或姓名'}"></label>
        <select name="status" aria-label="筛选记录">${choices({'':view==='audit'?'全部操作':'全部状态',...dict})}</select>
        ${button('reset','重置','ghost')}</form></div>`;
    $('owv-board').innerHTML=heading(false)+metrics(board)+`<section class="panel">${tools}<div id="owv-result"></div></section>`;
    $('owv-filter').addEventListener('input',()=>{if(current(epoch))table(1)});
    table(1);
  }
  function table(number){
    const source=view==='import'?'directory':view;
    let rows,empty='没有匹配的记录，请调整筛选条件。';
    if(view==='import'){
      const change=$('owv-change').value;
      rows=draft.diff.filter(r=>!change||r.change===change);
    }else{
      const {q,status}=Object.fromEntries(new FormData($('owv-filter')));
      const search=q.trim().toLowerCase();
      const match=values=>!search||values.some(v=>typeof v==='string'&&v.toLowerCase().includes(search));
      const profile=p=>p?[p.person_id,p.person_name,p.org_id,p.org_name]:[];
      if(view==='assets'){
        const order=Object.keys(states);
        rows=board.items.filter(i=>(!status||i.state===status)&&match([i.name,i.asset_id,i.id,i.ip,i.node,i.owner,
          ...i.candidates.flatMap(profile),...profile(i.decision?.person)])).sort((a,b)=>order.indexOf(a.state)-order.indexOf(b.state));
        if(!board.items.length)empty=`<h2>当前来源暂无资产</h2><p>${board.demo?'到漏洞管理中心载入演练数据，再导入合成目录。':'请先在漏洞管理中心导入资产台账或已有报告。'}</p>${link('vulns','前往漏洞管理中心')}`;
      }else if(view==='directory'){
        rows=board.rows.filter(r=>(!status||r.match===status)&&match([...profile(r),r.asset_id,r.trace_id,r.ip,r.node]));
        if(!board.rows.length)empty='当前来源尚未导入组织与人员目录。';
      }else{
        rows=board.history.filter(e=>(!status||e.action===status)&&match([e.actor,e.note,e.name,e.asset_id,...profile(e.person)])).reverse();
        if(!board.history.length)empty='尚无导入、确认或撤销记录。';
      }
    }
    page=Math.max(1,Math.min(number,Math.ceil(rows.length/pageSize)));
    $('owv-result').innerHTML=results(source,rows,page,empty);
  }
  function wizard(){
    $('owv-board').innerHTML=heading(true)+importStep(board,draft);
    if(draft.preview){
      $('owv-change').addEventListener('input',()=>{if(current(epoch))table(1)});
      table(1);
    }
    $('owv-file')?.addEventListener('change',readFile);
  }
  function error(form,err){
    const slot=form.querySelector('.owv-alert');
    slot.textContent=err.message;
    if(err.status===409)slot.insertAdjacentHTML('beforeend',button('refresh','刷新后核对','ghost'));
    slot.scrollIntoView({block:'nearest'});
  }
  async function readFile(event){
    const input=event.target,file=input.files[0],form=input.form,n=epoch;
    if(!file||busy||!current(n)||!manage())return;
    busy=true;
    const area=form.elements.content;
    input.disabled=area.disabled=true;
    area.value='';form.querySelector('.owv-alert').textContent='';
    try{
      if(file.size>768*1024)throw Error('文件不能超过 768 KiB。');
      const bytes=await file.arrayBuffer();
      if(!current(n)||!form.isConnected)return;
      area.value=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    }catch(err){
      if(current(n)&&form.isConnected)error(form,err instanceof TypeError?Error('文件编码无效，请另存为 UTF-8。'):err);
    }finally{
      input.value='';input.disabled=area.disabled=false;
      if(n===epoch)busy=false;
    }
  }
  function click(button){
    if(!board||busy||!current(epoch)||!button.isConnected||!$('owv-board')?.contains(button))return;
    const key=button.dataset.action;
    if(key==='owv-refresh')return route();
    if(key==='owv-reset'&&$('owv-filter')){$('owv-filter').reset();return table(1)}
    if((key==='owv-prev'||key==='owv-next')&&$('owv-result')){
      table(page+(key==='owv-prev'?-1:1));$('owv-result').scrollIntoView({block:'start'});return;
    }
    if(!manage()||view!=='import')return;
    if(key==='owv-sample'&&board.demo&&$('owv-columns'))$('owv-columns').elements.content.value=sample;
    if(key==='owv-edit'){draft.columns=null;wizard()}
    if(key==='owv-remap'){draft.preview=null;wizard()}
  }
  function payload(action,values){
    const base={scope:board.scope,workspace:board.workspace,rev:board.rev};
    if(action==='columns')return {...base,content:values.content};
    if(action==='preview'){
      const {version,...rest}=values;
      const mapping=Object.fromEntries(Object.entries(rest).filter(([,col])=>col));
      if(new Set(Object.values(mapping)).size!==Object.keys(mapping).length)throw Error('请为每个字段选择不同的来源列。');
      return {...base,content:draft.content,mapping,version:Number(version)};
    }
    if(action==='import'){
      if(!draft.preview||draft.preview.unchanged||!values.confirm)throw Error('请预览并确认导入。');
      return {...base,content:draft.content,version:draft.version,mapping:draft.mapping,digest:draft.preview.digest,confirm:true};
    }
    if(!values.note?.trim())throw Error('请填写核对依据或撤销原因。');
    return {...base,id:item.id,basis:item.basis,note:values.note.trim(),...(action==='confirm'?{person_id:values.person_id}:{})};
  }
  async function submitForm(form,values){
    if(!board||busy||!current(epoch)||!form.isConnected||!$('owv-board')?.contains(form))return;
    if(form===$('owv-filter'))return table(1);
    if(!manage())return;
    const action=form.id.slice(4);
    if(view==='import'?!['columns','preview','import'].includes(action):!item||action!==(item.decision?'revoke':'confirm'))return;
    const n=epoch,fields=form.querySelectorAll('input,select,textarea');
    busy=true;
    form.querySelector('.owv-alert').textContent='';
    try{
      check(board);
      const body=payload(action,values);
      if(new TextEncoder().encode(JSON.stringify(body)).length>1048576)throw Error('请求超过 1 MiB，请精简文件后重试。');
      for(const f of fields)f.disabled=true;
      const result=await api('/api/ownership/'+action,body);
      if(!current(n)||!form.isConnected)return;
      check(result);
      const invalid=()=>{throw Error('响应不完整或已过期，请刷新核对结果。')};
      if(action==='columns'){
        if(result.rev!==board.rev||!Array.isArray(result.columns)||!result.columns.length||!result.mapping||!count(result.total))invalid();
        Object.assign(draft,{content:body.content,columns:result.columns,total:result.total,mapping:result.mapping});
        return wizard();
      }
      if(action==='preview'){
        if(result.rev!==board.rev||result.version!==body.version||!digest(result.digest)||!validRows(result.rows)||!result.rows.length||
            typeof result.unchanged!=='boolean'||!validStats(result.stats))invalid();
        Object.assign(draft,{mapping:body.mapping,version:body.version,preview:result,diff:diffRows(board.rows,result)});
        return wizard();
      }
      if(result.rev!==board.rev+1||result.version!==(item?board.version:body.version)||
          (item?result.id!==item.id:result.unchanged!==false))invalid();
      if(action==='import')location.hash='ownership';
      else return route();
    }catch(err){
      if(!current(n)||!form.isConnected)return;
      if(err.status===403){destroy();toast(err.message,true);return route()}
      error(form,err);
    }finally{
      if(n===epoch)busy=false;
      for(const f of fields)f.disabled=false;
    }
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace();
    view=section||'assets';
    if(name!=='ownership'||(view==='detail'?!validId(id):id||(!defined(tabs,view)&&view!=='import')))throw Error('请从责任映射列表重新选择。');
    const data=await api('/api/ownership');
    if(!current(n))return;
    check(data);
    if(!validBoard(data))throw Error('责任记录不完整，请刷新后核对来源。');
    board=data;
    $('main').innerHTML='<div id="owv-board"></div>';
    if(view==='detail'){
      item=board.items.find(i=>i.id===id);
      $('owv-board').innerHTML=heading(true)+detail(item,manage(),board.history);return;
    }
    if(view==='import'){
      if(!manage())throw Error('当前账号只可查看责任映射。');
      draft={content:'',version:board.version+1};
      return wizard();
    }
    list();
  }
  return {show,destroy,click,submit:submitForm};
}
