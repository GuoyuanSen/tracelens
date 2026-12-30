import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const kinds={
  cmdb:{name:'CMDB 资产目录',icon:'sources',target:'ownership',label:'责任映射',
    hint:'匹配已有资产，增量更新负责人候选。',fields:'org_id · org_name · person_id · person_name',
    guide:'每个外部键对应一条资产与人员的关系。可补充 ip、node 核对身份。原有人工确认发生变化时，须在责任映射中重新核实。'},
  ticket:{name:'工单状态',icon:'desk',target:'tickets',label:'企业工单协同',
    hint:'回收已关联工单的外部办理进度。',fields:'order_id · round · state',
    guide:'先在企业工单协同中人工关联已有编号，key 填该编号。state 可用 pending、running、succeeded、failed、cancelled、unknown。version 可选。'},
  retest:{name:'独立复测',icon:'shield',target:'repairs',label:'整改工单',
    hint:'对照本轮回执核验证据，保留人工关单。',fields:'order_id · round · cve · component · version · result',
    guide:'先在整改工单同步办理回执。每批每单只接入一份新报告。key 填独立报告编号，result 可用 clear、affected、unknown。可补充 ip、node。观测须晚于处置完成时间。'}
};
const grants={new:'未授权',active:'已授权',revoked:'已撤权',expired:'需重新授权'};
const actions={grant:'授权来源',revoke:'撤销授权',ingest:'接入增量',retry:'修复续传'};
const labels={applied:'写入',duplicate:'重复',historical:'仅留历史',isolated:'隔离',late:'迟到'};
const tones={active:'green',revoked:'red',expired:'orange',applied:'green',duplicate:'outline',historical:'blue',isolated:'red'};
const tabs={records:'接入记录',issues:'异常隔离',audit:'操作审计'};
const context=s=>JSON.stringify([s.routeVersion,s.tenant,s.org_id,s.session,s.account,s.identity.actor,s.identity.scope,s.identity.roles,
  s.identity.admin,s.identity.lead,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const has=(map,k)=>typeof k==='string'&&Object.hasOwn(map,k);
const count=n=>Number.isSafeInteger(n)&&n>=0;
const positive=n=>count(n)&&n>0;
const id=s=>typeof s==='string'&&/^[0-9a-f]{32}$/.test(s);
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const code=s=>typeof s==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(s);
const time=t=>t===null?'未建立':esc(stamp(t));
const missing='接入数据不完整或工作区已变化，请刷新后重试。';
const guard=ok=>{if(!ok)throw Error(missing)};
const btn=(action,label,style='',attrs='')=>`<button type="button" data-action="fdv-${action}" class="button small ${style}" ${attrs}>${label}</button>`;
const submit=label=>`<button type="submit" class="button primary">${label}</button>`;
const link=(target,label)=>`<a href="#${target}">${label}${icon('arrow')}</a>`;
const line=(left,right)=>`<div class="fdv-line">${left}${right}</div>`;
const alert='<div role="alert" class="fdv-error" id="fdv-error"></div>';
const itemStats=s=>Object.keys(labels).every(k=>count(s?.[k]));
const stats=s=>Object.entries(labels).map(([key,label])=>`<span>${label} <b>${s[key]}</b></span>`).join('');
const validRow=r=>r&&positive(r.line)&&digest(r.issue)&&digest(r.digest)&&has(tones,r.status)&&has(labels,r.status)&&
  (r.key===null||code(r.key))&&(r.observed===null||positive(r.observed))&&typeof r.late==='boolean'&&typeof r.note==='string'&&
  (r.status==='isolated'||(r.key&&r.observed&&id(r.asset)&&typeof r.asset_id==='string'&&(r.kind==='cmdb'||id(r.order))));
function validListing(list,actor){
  return list&&has(tabs,list.view)&&positive(list.page)&&positive(list.size)&&count(list.total)&&
    (list.filter===''||has(kinds,list.filter))&&Array.isArray(list.items)&&
    list.items.length===Math.min(list.size,Math.max(0,list.total-(list.page-1)*list.size))&&
    list.items.every(r=>r&&has(kinds,r.kind)&&code(r.source)&&positive(r.rev)&&positive(r.at)&&
      (list.view==='audit'?has(actions,r.op)&&r.actor===actor&&itemStats(r.stats)&&digest(r.digest)&&code(r.reference)&&
        (r.watermark===null||positive(r.watermark)):validRow(r)));
}
function validateBoard(data){
  guard(positive(data.now)&&Array.isArray(data.channels)&&data.channels.length===3&&
    data.channels.every((c,i)=>c&&c.kind===Object.keys(kinds)[i]&&has(grants,c.state)&&count(c.applied)&&count(c.pending)&&
      (c.state==='new'||(code(c.source)&&code(c.reference)))&&(c.watermark===null||positive(c.watermark)))&&
    validListing(data.listing,data.actor));
}
function business(r){
  if(r.status==='isolated')return '';
  const asset=link('assets/detail/'+r.asset,'资产');
  const target=r.kind==='cmdb'?link('ownership/detail/'+r.asset,'责任映射'):
    (r.kind==='ticket'?link('tickets/detail/'+r.order,'协同记录'):'')+link('repairs/detail/'+r.order,'整改工单');
  return `<div class="fdv-links">${asset}${target}</div>`;
}
function record(r,repair=''){
  const status=badge(labels[r.status],tones[r.status])+(r.late?badge('迟到','orange'):'');
  const material=[r.cve,r.component,r.version?'版本 '+r.version:''].filter(Boolean).map(esc).join(' · ');
  const trace=`<details><summary>来源摘要</summary>${r.order&&id(r.order)?'工单 <code>'+r.order+'</code><br>':''}
    ${r.observed?'观测秒 '+r.observed+'<br>':''}SHA-256 <code>${r.digest}</code>
    ${r.proof?'<br>复测摘要 <code>'+esc(r.proof)+'</code>':''}${r.retry?'<br>原隔离编号 <code>'+esc(r.retry)+'</code>':''}
    ${r.status==='isolated'?'<br>隔离编号 <code>'+r.issue+'</code>':''}</details>`;
  return `<li><div><strong>${esc(r.key||'键缺失或无效')}</strong><small>${kinds[r.kind].name} · ${esc(r.source)}</small>
      <small>${r.rev?'批次 '+r.rev+' · ':''}第 ${r.line} 行</small></div>
    <div><div class="actions">${status}</div><small>${r.observed?time(r.observed):'观测时间无效'}</small></div>
    <div><p>${esc(r.note)}</p>${r.status!=='isolated'?'<small>'+esc(r.asset_id)+(r.round?' · 第 '+esc(r.round)+' 轮':'')+'</small>':''}
      ${material?'<small>'+material+'</small>':''}${r.gaps?.length?'<small>'+esc(r.gaps.join(' '))+'</small>':''}${trace}</div><div>${business(r)}${repair}</div></li>`;
}
function audit(r){
  return `<li><div><strong>${actions[r.op]}</strong> · 修订 ${r.rev}<small>${esc(r.actor)} · ${time(r.at)}</small></div>
    <div>${kinds[r.kind].name}<small>${esc(r.source)} · 凭单 ${esc(r.reference)}</small></div>
    <div>${['ingest','retry'].includes(r.op)?'<div class="fdv-counts">'+stats(r.stats)+'</div>':''}
      <small>水位 ${time(r.watermark)}</small><details><summary>确认摘要</summary><code>${r.digest}</code></details></div></li>`;
}

export function createFeeds({state,api,toast,route}){
  let epoch=0,access,board,list,draft,preview,saving=false;
  const live=n=>n===epoch&&location.hash==='#feeds'&&access===context(state);
  const manage=()=>board?.can_manage===true&&!state.identity.roles.includes('auditor')&&
    (!state.account||['automate','investigate'].every(p=>state.permissions.includes(p)));
  const channel=kind=>board.channels.find(c=>c.kind===kind);
  const common=()=>({scope:board.scope,workspace:board.workspace,actor:board.actor,rev:board.rev});
  function check(data){
    guard(data&&typeof data.scope==='string'&&data.team===!!state.account&&data.demo===(state.config.mode==='demo')&&
      data.tenant===(state.tenant??null)&&data.org_id===(state.org_id??null)&&count(data.rev)&&digest(data.workspace)&&
      typeof data.can_manage==='boolean'&&(!board||(board.scope===data.scope&&board.workspace===data.workspace&&
        board.actor===data.actor&&board.can_manage===data.can_manage)));
    checkWorkspace(state,data.scope,data.actor);
  }
  function header(inner=false){
    return `<header class="fdv-line"><div><div class="actions"><h1>企业数据接入</h1>
      ${board.demo?badge('合成演练','blue'):badge('离线文件','outline')}${manage()?'':badge('只读','outline')}</div>
      <p>${esc(board.actor)} · 修订 ${board.rev}　仅在本地核对授权数据，不访问外部系统。</p></div>
      <div class="actions">${inner?btn('back','返回接入记录'):btn('refresh',icon('refresh')+'刷新')}</div></header>`;
  }
  function card(c){
    const info=kinds[c.kind],active=c.state==='active';
    const open=op=>btn(op,actions[op],op==='revoke'?'ghost':'primary',`data-kind="${c.kind}"`);
    const controls=manage()?`<div class="actions">${active||c.state==='expired'?open('revoke'):''}${open(active?'ingest':'grant')}</div>`:'';
    return `<section class="panel fdv-channel fdv-${c.kind}">
      ${line(`<div class="actions"><i>${icon(info.icon)}</i><h2>${info.name}</h2></div>`,badge(grants[c.state],tones[c.state]||'outline'))}
      <p>${info.hint}</p>
      <div class="fdv-totals"><span>累计写入 <b>${c.applied}</b></span><span>待修复 <b class="${c.pending?'fdv-warn':''}">${c.pending}</b></span></div>
      <dl><dt>来源</dt><dd>${esc(c.source||'尚未指定')}</dd><dt>观测水位</dt><dd>${time(c.watermark)}</dd></dl>
      ${line(link(info.target,info.label),controls)}</section>`;
  }
  function table(){
    const {view,page,filter,total,size,items}=list;
    const pending=board.channels.reduce((n,c)=>n+c.pending,0);
    const nav=Object.entries(tabs).map(([v,label])=>btn('view',label+(v==='issues'&&pending?' · '+pending:''),'ghost',
      `data-view="${v}" aria-pressed="${view===v}"`)).join('');
    const select=`<select id="fdv-filter" aria-label="筛选接入类型"><option value="">全部类型</option>${Object.entries(kinds).map(([k,v])=>
      `<option value="${k}" ${filter===k?'selected':''}>${v.name}</option>`).join('')}</select>`;
    const rows=items.map((r,i)=>{
      if(view==='audit')return audit(r);
      const c=channel(r.kind);
      const fix=manage()&&view==='issues'?(c.state==='active'&&c.source===r.source?
        btn('retry','修复续传','',`data-index="${i}"`):'<small>需恢复原来源授权</small>'):'';
      return record(r,fix);
    }).join('');
    const empty=view==='issues'?'没有待修复的异常':view==='audit'?'暂无授权或接入操作':'暂无接入记录';
    const hint=view==='issues'?'失败行不推进水位。修正原文件中的对应行，再单独预览续传。':
      view==='audit'?'授权、撤权和批次确认后，操作人和摘要会保留在这里。':'选择上方来源，先授权，再预览文件。已有记录可从这里回到业务对象复核。';
    const pager=btn('prev','上一页','',page===1?'disabled':'')+btn('next','下一页','',page*size>=total?'disabled':'');
    $('fdv-list').innerHTML=`<div class="fdv-line fdv-tools"><div class="actions">${nav}</div>${select}</div>
      ${rows?`<ol class="fdv-rows ${view==='audit'?'fdv-audit':''}">${rows}</ol>`:
        `<div class="fdv-empty">${icon(view==='issues'?'shield':'archive')}<b>${empty}</b><p>${hint}</p></div>`}
      ${rows?`<div class="fdv-line fdv-pager"><span>共 ${total} 条 · 第 ${page} 页</span><div class="actions">${pager}</div></div>`:''}`;
    $('fdv-filter').onchange=e=>load(view,1,e.target.value);
  }
  function home(){
    draft=preview=null;
    $('fdv-board').innerHTML=header()+alert+`<div class="fdv-grid">${board.channels.map(card).join('')}</div>
      <section id="fdv-list" class="panel" aria-label="接入明细"></section>`;
    table();
  }
  function edit(){
    const {kind,op,issue}=draft,c=channel(kind),info=kinds[kind];
    const auth=op==='grant'||op==='revoke';
    const tip=op==='grant'?'仅允许已获准的离线文件。授权与当前账号、工作区权限和数据来源绑定。工单和独立复测须使用不同的来源代号。':
      op==='revoke'?'撤销后立即禁止该来源继续接入和续传。保留已写入的业务记录、水位及审计。':info.guide;
    const source=op==='grant'?`<label class="field">来源代号<input name="source" maxlength="32" required pattern="[A-Za-z0-9][A-Za-z0-9_\\-]{0,31}"
      value="${esc(draft.source)}" placeholder="如 lab-cmdb"><small>1 至 32 位字母、数字、下划线或连字符，以字母或数字开头。</small></label>`:
      `<p>来源 <b>${esc(c.source)}</b> · 当前水位 ${time(c.watermark)}</p>`;
    const help=auth?'<p>请先核实内部审批范围。仅填写脱敏凭单号，不要提供密钥或连接地址。</p>':
      `<div class="fdv-contract"><b>JSON 文件契约</b><code>${esc(JSON.stringify({format:'tracelens.feeds/1',demo:board.demo,source:c.source,kind,records:[]},null,2))}</code>
      <p>records 填入 ${issue?'1':'1 至 100'} 条对象。每行须有外部键 key、观测时间 observed（Unix 秒）、稳定标识 asset_id 和以下字段。</p>
      <b>${info.fields}</b><p>仅提交授权字段。文件不得超过 256 KiB。</p></div>`;
    const example=board.demo&&!issue&&c.sample?btn('sample','填入合成示例'):'';
    const upload=`<div class="fdv-line"><input type="file" id="fdv-file" aria-label="选择 JSON 文件" accept=".json,application/json">${example}</div>
      ${board.demo&&!issue&&!example?'<small>当前没有可生成示例的工单，请先按右侧说明准备演练记录。</small>':''}
      <label class="field">UTF-8 JSON<textarea id="fdv-content" required name="content" rows="12" spellcheck="false" placeholder="选择本地文件，或粘贴完整 JSON 对象">${esc(draft.content)}</textarea></label>`;
    const reference=`<label class="field">${op==='grant'?'授权':'撤销'}凭单号<input name="reference" required maxlength="64" value="${esc(draft.reference)}" placeholder="如 AUTH-101"></label>`;
    $('fdv-board').innerHTML=header(true)+`<div class="fdv-columns"><form id="fdv-input" class="panel fdv-stack" autocomplete="off">
      <h2>${actions[op]} · ${info.name}</h2>${issue?`<div class="fdv-notice">批次 ${issue.rev} · 第 ${issue.line} 行 · ${esc(issue.key||'外部键缺失')}<br>${esc(issue.note)} 请仅提交这一行的修正记录。</div>`:''}
      ${source}${auth?reference:upload}${alert}<div class="actions">${submit('预览操作')}${btn('back','取消','ghost')}</div></form>
      <aside class="panel fdv-stack"><h2>${info.name}</h2><p>${tip}</p>${help}${link(info.target,info.label)}</aside></div>`;
    if(!auth)$('fdv-file').onchange=event=>readFile(event.target);
  }
  async function readFile(input){
    const file=input.files[0],n=epoch;
    if(!file||saving)return;
    $('fdv-content').value='';$('fdv-error').textContent='';
    const form=input.form;
    form.inert=true;
    try{
      if(file.size>256*1024)throw Error('文件不得超过 256 KiB。');
      const value=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
      if(live(n)&&input.isConnected)$('fdv-content').value=value;
    }catch(e){
      if(live(n)&&input.isConnected)$('fdv-error').textContent=e instanceof TypeError?'请选择 UTF-8 文件。':e.message;
    }finally{form.inert=false}
  }
  function review(){
    const p=preview,op=p.op,info=kinds[p.kind];
    const directory=p.directory?.stats;
    const change=directory?`<p>责任候选新增 ${directory.added} 条，移除 ${directory.removed} 条。合并后有 ${directory.stale} 项确认待复核。</p>`:'';
    const hint=op==='grant'?'授权当前账号从此来源手动接入。不会建立网络连接。':op==='revoke'?'停止后续接入和续传，保留历史记录。':
      p.changed?'按下表处理每一行。隔离行不会写入业务对象，复测通过后仍需人工关单。':'本批没有新增变化，确认后不会重复写入。';
    const detail=p.rows.length?`<div class="fdv-counts">${stats(p.stats)}</div>${change}<p>水位　${time(p.before)} → ${time(p.watermark)}</p>
      <ol class="fdv-rows fdv-preview">${p.rows.map(r=>record({...r,source:p.source,kind:p.kind})).join('')}</ol>`:'';
    $('fdv-board').innerHTML=header(true)+`<section class="panel fdv-stack">
      ${line('<h2>确认'+actions[op]+' · '+info.name+'</h2>',btn('edit','返回修改'))}
      <p>来源 <b>${esc(p.source)}</b>　凭单 ${esc(p.reference)}　操作人 ${esc(p.actor)}</p>${detail}
      <div class="fdv-notice">${hint}</div><form id="fdv-confirm" class="fdv-stack">
      <label class="check"><input type="checkbox" required name="confirm">我已核对授权范围、来源和本次操作影响。</label>${alert}
      <div class="actions">${submit('确认'+actions[op])}${btn('back','取消','ghost')}</div></form></section>`;
  }
  function fail(e){
    if(e.status===403||e.status===409||e.message===missing){
      board=draft=preview=list=null;
      $('fdv-board').innerHTML=`<section class="panel fdv-stack"><div role="alert">${esc(e.message)}</div><div>${btn('refresh','重新加载')}</div></section>`;
    }else $('fdv-error').textContent=e.message;
  }
  async function run(fn){
    const n=epoch,root=$('fdv-board');
    if(!live(n)||saving||!root)return;
    root.inert=saving=true;
    $('fdv-error').textContent='';
    try{await fn(n)}catch(e){if(live(n))fail(e)}
    finally{if(live(n))root.inert=saving=false}
  }
  function load(view,page,kind){
    return run(async n=>{
      const data=await api('/api/feeds/page',{...common(),view,page,kind});
      if(!live(n))return;
      check(data);
      guard(data.rev===board.rev&&validListing(data.listing,board.actor)&&data.listing.view===view&&
        data.listing.page===page&&data.listing.filter===kind);
      list=data.listing;table();
    });
  }
  function click(button){
    if(!live(epoch)||saving||!button.closest('#fdv-board'))return;
    const {action,kind,view,index}=button.dataset,key=action.slice(4);
    if(key==='refresh')return route();
    if(key==='back')return home();
    if(key==='view')return load(view,1,list.filter);
    if(key==='prev'||key==='next')return load(list.view,list.page+(key==='prev'?-1:1),list.filter);
    if(!manage())return;
    if(key==='edit'){preview=null;return edit()}
    if(key==='sample'){
      $('fdv-content').value=JSON.stringify(channel(draft.kind).sample,null,2);
      $('fdv-file').value='';return;
    }
    if(!has(actions,key))return;
    const issue=key==='retry'?list.items[Number(index)]:null;
    const c=channel(issue?.kind||kind);
    if(!c||issue&&issue.source!==c.source)return;
    draft={kind:c.kind,op:key,issue,source:c.source,content:'',reference:''};
    edit();
  }
  function submitForm(form,values){
    if(!live(epoch)||!form.closest('#fdv-board')||!manage()||!draft)return;
    return run(async n=>{
      const {op,kind,issue}=draft;
      if(form.id==='fdv-input'){
        Object.assign(draft,values);
        const {source,content,reference}=draft;
        draft.body={...common(),op,kind,source,...(['grant','revoke'].includes(op)?{reference}:{content}),...(issue?{issue:issue.issue}:{})};
        const p=await api('/api/feeds/preview',draft.body);
        if(!live(n))return;
        check(p);
        guard(p.op===op&&p.kind===kind&&p.source===source&&code(p.reference)&&p.rev===board.rev&&digest(p.digest)&&
          typeof p.changed==='boolean'&&itemStats(p.stats)&&Array.isArray(p.rows)&&p.rows.every(r=>validRow({...r,kind}))&&
          [p.before,p.watermark].every(t=>t===null||positive(t))&&
          Object.keys(labels).every(k=>p.stats[k]===p.rows.filter(r=>k==='late'?r.late:r.status===k).length)&&
          (op==='grant'||op==='revoke'?p.reference===reference&&p.rows.length===0:p.rows.length>0)&&
          (!p.directory||['added','removed','stale'].every(k=>count(p.directory.stats?.[k]))));
        preview=p;review();
      }else if(form.id==='fdv-confirm'&&preview&&values.confirm){
        const result=await api('/api/feeds/commit',{...draft.body,digest:preview.digest,confirm:true});
        if(!live(n))return;
        check(result);
        guard(result.digest===preview.digest&&result.changed===preview.changed&&result.rev===board.rev+Number(preview.changed)&&
          itemStats(result.stats)&&Object.keys(labels).every(k=>result.stats[k]===preview.stats[k]));
        const message=preview.rows.length?`写入 ${result.stats.applied} 条，隔离 ${result.stats.isolated} 条，重复 ${result.stats.duplicate} 条。`:actions[op]+'已记录。';
        await route();
        if(board&&board.workspace===result.workspace&&board.rev===result.rev&&live(epoch))toast(message);
      }
    });
  }
  function destroy(){
    epoch++;saving=false;
    board=list=draft=preview=access=null;
    $('fdv-board')?.remove();
  }
  async function show(page,section,id){
    destroy();
    if(page!=='feeds'||section||id||location.hash!=='#feeds')throw Error('请从企业数据接入首页进入。');
    access=context(state);
    const n=epoch,data=await api('/api/feeds');
    if(!live(n))return;
    check(data);validateBoard(data);
    board=data;list=data.listing;
    $('main').innerHTML='<div id="fdv-board"></div>';
    home();
  }
  return {show,destroy,click,submit:submitForm};
}
