import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const fields={case_id:'调查档案',run_id:'剧本执行',order_id:'整改工单'};
const steps={case:'调查证据',work:'协作核查',approval:'调查审批',order:'整改分派',receipt:'本轮回执',
  verify:'独立复测',close:'人工关闭',follow:'复发追踪'};
const sources={case:'调查档案',run:'剧本执行',order:'工单与报告',run_tasks:'执行任务或授权',order_tasks:'整改任务或授权',invalid:'原始依据'};
const statuses={active:['已确认','green'],stale:['待复核','orange'],revoked:['已撤销','outline']};
const progress={pending:'待接手',working:'跟进中',reviewed:'已核对摘要',return:'已请求补证'};
const actions={confirm:'确认关联',revoke:'撤销关联',share:'授权交接',unshare:'撤回交接'};
const record=k=>typeof k==='string'&&/^[0-9a-f]{32}$/.test(k);
const digest=k=>typeof k==='string'&&/^[0-9a-f]{64}$/.test(k);
const validTime=t=>Number.isSafeInteger(t)&&t>0&&t<1e10;
const date=t=>validTime(t)?stamp(t):'时间缺失';
const round=n=>Number.isSafeInteger(n)&&n>0?`第 ${n} 轮`:'轮次缺失';
const short=id=>record(id)?id.slice(0,8):'编号缺失';
const workspace=s=>JSON.stringify([s.routeVersion,s.token,s.account,s.session,s.tenant,s.org_id,s.identity.actor,
  s.identity.scope,s.identity.roles,s.identity.lead,s.identity.admin,s.permissions,s.config.mode,s.config.instance,
  s.config.tdp_url,s.config.offline]);
const invalid='工作区、授权或依据已变化，请刷新后重新核对。';
const ensure=ok=>{if(!ok)throw Error(invalid)};
const btn=(name,title,data='',style='small')=>`<button class="button ${style}" type="button" data-action="rlv-${name}" ${data}>${title}</button>`;
const title=(ico,text,extra='')=>`<header class="rlv-head"><h2>${icon(ico)}${text}</h2>${extra}</header>`;
const gapText=gap=>gap===''?'验收环节齐全，仍需核对风险状态':'待核对 · '+(steps[gap]||'依据缺失');

function check(state,data,board){
  ensure(data&&data.team===Boolean(state.account)&&data.tenant===(state.tenant||state.org_id||'')&&
    data.demo===(state.config.mode==='demo')&&(!data.demo||data.scope==='demo://tracelens/training-v1')&&
    typeof data.scope==='string'&&typeof data.can_write==='boolean'&&digest(data.access)&&
    (!data.can_write||!state.account||state.permissions.includes('investigate')&&!state.identity.roles.includes('auditor'))&&
    (!board||['actor','access','scope','can_write'].every(k=>data[k]===board[k])));
  checkWorkspace(state,data.scope,data.actor);
}

function validate(ids){
  ensure(ids&&Object.keys(ids).length&&Object.entries(ids).every(([k,v])=>Object.hasOwn(fields,k)&&record(v)));
}
function links(ids,facts){
  validate(ids);
  const paths={case_id:'case/'+ids.case_id+'/timeline/'+facts.snapshot,run_id:'playbooks/run/'+ids.run_id,
    order_id:'repairs/detail/'+ids.order_id};
  return `<div class="rlv-links">${Object.keys(fields).filter(k=>ids[k]&&(k!=='case_id'||record(facts.snapshot)))
    .map(k=>`<a href="#${paths[k]}" title="${ids[k]}">${fields[k]} · ${short(ids[k])} ${icon('arrow')}</a>`).join('')}</div>`;
}

function picker(board){
  const hints=['默认使用执行起点','从快照发起的执行','核对当前轮次'];
  return `<div class="page-heading"><div><div class="actions"><h1>证据关联与交接</h1>
      ${badge(board.demo?'合成演练':board.scope==='local://offline'?'本机离线库':'授权工作区',board.demo?'orange':'blue')}
      ${board.can_write?'':badge('只读','outline')}</div>
      <p class="subtitle">核对同一资产的调查、执行和整改依据。确认关联不会批准任务或关闭工单。</p></div>
    ${btn('refresh',icon('refresh')+' 刷新记录','','')}</div>
    <section class="panel rlv-picker">
      ${title('search','选择原始记录','<small>从最近 20 条中选择，或粘贴完整编号</small>')}
      <form id="rlv-query">${Object.entries(fields).map(([key,label],i)=>{
        const rows=board.recent[key];
        ensure(Array.isArray(rows)&&rows.every(r=>record(r.id)&&validTime(r.at)));
        return `<label>${label}<input name="${key}" id="rlv-${key}" list="rlv-pick-${key}" autocomplete="off"
            spellcheck="false" maxlength="32" pattern="[0-9a-f]{32}" placeholder="${hints[i]}">
          <datalist id="rlv-pick-${key}">${rows.map(r=>`<option value="${r.id}">${date(r.at)}${r.case_id?' · 档案 '+short(r.case_id):''}</option>`).join('')}</datalist></label>`;
      }).join('')}
      <button type="submit" class="button primary">${icon('fusion')} 查找关联</button></form>
      <div class="rlv-hint"><small>任选一条查找候选，或指定多条逐项核对。仅凭 IP 无法确认关联。</small>${btn('clear','清空选择')}</div>
    </section>
    <div class="rlv-grid"><div id="rlv-work" aria-live="polite"></div><aside id="rlv-ledger"></aside></div>`;
}

function guide(board){
  return `<section class="panel rlv-guide">${title('fusion','从一条记录开始')}
    ${[['调查快照','检查原始告警、稳定资产和传感器。','cases','调查档案'],
       ['剧本执行','选择对应快照的执行，核对输入版本与证据引用。','playbooks/runs','执行中心'],
       ['整改工单','比对组件基线、观测时间与本轮任务。','repairs','整改工单']]
      .map(([t,p,path,label],i)=>`<div class="rlv-step"><span>0${i+1}</span><div><strong>${t}</strong><p>${p}</p></div>
        <a href="#${path}">${label} ${icon('arrow')}</a></div>`).join('')}
    <p class="rlv-note">${board.team?'默认仅本人可见。负责人可将脱敏摘要交给一位有办理权限的分析员。':'Local 记录只保存在本机个人库，无跨账号交接。'}</p></section>`;
}

function sourceFacts(f){
  const rows=[];
  if(f.snapshot){
    rows.push(['调查资产',f.asset||'未核实'],['节点 / 传感器摘要',[f.node,f.sensor].filter(Boolean).join(' · ')||'未核实'],
      ['快照采集',date(f.collected)],['告警引用',f.refs?.join('、')||'缺失']);
  }
  if(f.book)rows.push(['剧本版本','v'+f.book],['执行开始',date(f.started)]);
  if('order_rev' in f){
    rows.push(['工单资产',f.order_asset||'缺失'],['工单节点',f.order_node||'缺失'],
      ['组件基线',(f.component||'缺失')+' · '+(f.release||'版本缺失')],['工单版本',round(f.round)+' · v'+(f.order_rev||'未知')],
      ['报告观测',date(f.first)+' 至 '+date(f.last)],['工单创建',date(f.created)]);
  }
  return `<dl class="rlv-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>`;
}

function checks(rows){
  return `<ul class="rlv-checks">${rows.map(c=>`<li class="${c.ok?'':'rlv-gap'}">${icon(c.ok?'check':'alert')}
    <strong>${esc(c.label)}</strong><span>${esc(c.text)}</span></li>`).join('')}</ul>`;
}

function candidates(rows){
  if(!rows.length)return '';
  return `<section class="panel">${title('collab','可选记录','<small>匹配项优先 · 选择后重新核对</small>')}
    <div class="rlv-options">${rows.map((c,i)=>{
      ensure(Object.hasOwn(fields,c.field)&&record(c.id));
      return `<article>${c.saved?badge('已保存','blue'):badge(c.ok?'候选':'冲突或缺失',c.ok?'green':'orange')}
        <div><strong>${fields[c.field]} · ${short(c.id)}</strong><small>${date(c.at)} · ${esc(c.component?c.component+' · '+round(c.round):c.node||'节点缺失')}</small>
        <p>${esc(c.text)}</p></div>${btn('pick',c.ok?'选用':'查看',`data-index="${i}"`)}</article>`;
    }).join('')}</div></section>`;
}

function reason(action,label,hint){
  return `<form id="rlv-${action}" class="rlv-line">
    <label>${hint}<input name="reason" required minlength="2" maxlength="240" autocomplete="off" placeholder="仅本人可见，2 至 240 字"></label>
    <button type="submit" class="button ${action==='confirm'?'primary':''}">${label}</button></form>`;
}

function preview(p,board){
  ensure(record(p.id)&&digest(p.basis)&&Number.isInteger(p.rev)&&typeof p.eligible==='boolean');
  const can=p.eligible&&board.can_write;
  const options=candidates(p.candidates);
  return `${p.eligible?'':options}<section class="panel">${title('shield','关联核对',p.eligible?badge('待人工确认','blue'):badge('暂不可确认','orange'))}
      ${links(p.selection,p.facts)}${sourceFacts(p.facts)}${checks(p.checks)}
      ${p.rev?`<div class="rlv-hint">${btn('open','查看已有记录',`data-id="${p.id}"`)}
        ${can?'<small>确认新版本将结束原交接，保留旧依据。</small>':''}</div>`:''}
      ${can?reason('confirm',p.rev?'确认新版本':'确认关联','关联原因'):''}
      ${!board.can_write?'<p class="rlv-note">当前账号仅可查看和比对。</p>':''}
      ${!p.candidates.length&&Object.keys(p.selection).length<3?'<p class="rlv-note">近期没有其他候选，可粘贴原始编号继续核对。</p>':''}
    </section>${p.eligible?options:''}`;
}

function assignment(d,board){
  if(!board.team)return '';
  const grant=d.delivery;
  if(grant){
    const status=!grant.authorized?'授权已失效':d.status==='stale'?'暂停，待复核':progress[grant.state];
    return `<section class="panel">${title('users','指定交接',badge(status,'blue'))}
      <p>接收人 · ${esc(grant.recipient)}　交接编号 · ${short(d.id)}</p>${tracking(grant.history)}
      ${board.can_write?reason('unshare','撤回交接','撤回原因'):''}</section>`;
  }
  if(!board.can_write||d.status!=='active')return '';
  return `<section class="panel">${title('users','指定交接',badge('仅本人可见','outline'))}
    ${board.members.length?`<p>共享脱敏交接编号、环节缺口、剧本版本与整改轮次。接收人不能查看原始材料、原始编号或私人说明。</p>
    <form id="rlv-share" class="rlv-line"><label>指定分析员<select name="recipient" required>
      <option value="">请选择接收人</option>${board.members.map(m=>`<option value="${esc(m)}">${esc(m)}</option>`).join('')}</select></label>
      <button type="submit" class="button primary">授权并交接</button></form>`:
      '<p>负责人可交接给有调查权限的分析员。当前无可选成员。</p>'}</section>`;
}

function tracking(events){
  return events.map(e=>`<small>${date(e.at)} · ${esc(progress[e.state])}</small>`).join('');
}
function detail(d,board){
  ensure(record(d.id)&&Object.hasOwn(statuses,d.status)&&d.version===d.versions.length);
  const changes=d.history.slice().reverse().map(e=>{
    const v=e.action==='confirm'?d.versions[e.version-1]:null;
    return `<li><strong>${esc(actions[e.action])} · v${esc(e.version)}</strong> <small>${date(e.at)}</small>
      ${e.recipient?`<p>交接成员 · ${esc(e.recipient)}</p>`:''}${tracking(e.progress||[])}
      ${e.reason?`<p>${esc(e.reason)}</p>`:''}
      ${v?`<details><summary>查看当时依据 · ${esc(v.basis.slice(0,12))}</summary>
        ${sourceFacts(v.facts)}${checks(v.checks)}
        <small>快照 · ${esc(v.facts.snapshot)}</small>
        ${Object.entries(v.sources).map(([k,hash])=>`<small>${esc(sources[k])} · ${esc(hash)}</small>`).join('')}
      </details>`:''}</li>`;
  }).join('');
  const active=d.status==='active';
  const changed=d.changes.map(k=>sources[k]||'原始依据').join('、');
  return `<section class="panel">${title('fusion','已保存关联 · v'+d.version,badge(...statuses[d.status]))}
    <div class="rlv-banner"><strong>${active?esc(gapText(d.facts.gap)):d.status==='stale'?esc(changed)+'已变化，请重新核对。':'关联已撤销，保留历史依据。'}</strong>
      ${active?`<a href="#journey/relation/${d.id}" class="button primary small">运营验收 ${icon('arrow')}</a>`:
        btn('recheck','重新核对')}</div>
    ${links(d.selection,d.facts)}
    ${active?'':'<small>以下为确认时保留的依据</small>'}
    ${sourceFacts(d.facts)}
    ${board.can_write&&d.status!=='revoked'?`<details class="rlv-withdraw"><summary>撤销关联</summary>
      ${reason('revoke','撤销关联并结束交接','撤销原因')}</details>`:''}</section>
    ${assignment(d,board)}
    <section class="panel">${title('clock','版本与操作记录')}<ol class="rlv-history">${changes}</ol></section>`;
}

function queue(list,inbox){
  const buttons=['上一页','下一页'].map((t,i)=>(i?list.more:list.page>0)?
    btn('page',t,`data-list="${inbox?'incoming':'mine'}" data-page="${list.page+(i?1:-1)}"`):'').join('');
  const items=list.items.map((d,i)=>{
    ensure(record(d.id)&&Object.hasOwn(statuses,d.status)&&Number.isSafeInteger(d.version));
    if(inbox){
      ensure(record(d.ticket)&&Object.hasOwn(progress,d.state));
      const options=d.status!=='active'?[]:d.state==='pending'?[['working','接手跟进'],['return','请求补证']]:
        d.state==='working'?[['reviewed','已核对摘要'],['return','请求补证']]:[];
      return `<article><div class="rlv-head"><strong>${esc(d.owner)} · v${d.version}</strong>
          ${d.status==='active'?badge(progress[d.state],'blue'):badge('待发起人复核','orange')}</div>
        <small>${date(d.at)} · 脱敏交接 ${short(d.id)}</small>
        <p>${esc([d.book?'剧本 v'+d.book:'',d.round?round(d.round):''].filter(Boolean).join(' · '))}</p>
        ${d.status==='active'?`<p>${esc(gapText(d.gap))}</p>`:''}
        <div class="actions">${options.map(([key,t])=>btn('respond',t,`data-index="${i}" data-decision="${key}"`)).join('')}</div>
      </article>`;
    }
    const f=d.facts;
    return `<button type="button" data-action="rlv-open" data-id="${d.id}">
        <span class="rlv-head"><strong>${esc(f.component||'调查与执行')} · v${d.version}</strong>${badge(...statuses[d.status])}</span>
        <small>${esc(f.asset)} · ${esc(f.round?round(f.round):'剧本 v'+f.book)}</small>
        <small>${date(d.at)}${d.delivery?' · '+esc(d.delivery.authorized?progress[d.delivery.state]:'授权失效'):''}</small>
      </button>`;
  }).join('');
  return `<section class="panel rlv-queue">${title(inbox?'users':'archive',inbox?'交接给我':'我的关联')}
    ${items||`<p>${inbox?'没有可读取的交接摘要。':'暂无已保存关联。选择记录并确认后，可在这里继续核对。'}</p>`}
    ${buttons?`<div class="actions">${buttons}</div>`:''}</section>`;
}

export function createRelations({state,api,toast,route}){
  let root,board,form,work,ledger,pending,opened,hash,context,epoch=0;
  function destroy(){
    epoch++;
    root?.remove();
    root=board=form=work=ledger=pending=opened=null;
  }
  function current(token){
    if(epoch!==token||hash!==location.hash)return false;
    if(context!==workspace(state)){
      destroy();
      toast(invalid,true);
      return false;
    }
    return true;
  }
  function fill(ids){
    for(const key of Object.keys(fields))form.elements[key].value=ids[key]||'';
  }
  function reset(){
    epoch++;
    pending=opened=null;
    work.innerHTML=guide(board);
  }
  function lists(){
    ledger.innerHTML=(board.team?queue(board.incoming,true):'')+queue(board.mine,false);
  }
  async function show(page,section,id){
    destroy();
    hash=location.hash;
    context=workspace(state);
    const token=epoch;
    ensure(page==='relations'&&(hash==='#relations'||(['run','order','detail'].includes(section)&&
      record(id)&&hash==='#relations/'+section+'/'+id)));
    let data;
    try{data=await api('/api/relations')}catch(error){if(current(token))throw error;return}
    if(!current(token))return;
    check(state,data);
    board=data;
    root=document.createElement('div');
    root.id='rlv-board';
    root.innerHTML=picker(board);
    form=root.querySelector('form');
    work=root.querySelector('#rlv-work');
    ledger=root.querySelector('#rlv-ledger');
    form.oninput=reset;
    root.onclick=e=>{if(e.target.closest('a')&&!current(epoch))e.preventDefault()};
    lists();
    reset();
    document.getElementById('main').replaceChildren(root);
    if(section==='detail')return request('detail',{id});
    if(section)return compare({[section+'_id']:id});
  }

  function compare(selection){
    validate(selection);
    fill(selection);
    return request('preview',{selection});
  }
  function open(id){
    ensure(record(id));
    const path='#relations/detail/'+id;
    if(location.hash===path)return route();
    location.hash=path;
  }
  async function request(action,payload){
    const token=++epoch;
    const {actor,scope,access}=board;
    const write=Object.hasOwn(actions,action)||action==='respond';
    if(write&&!board.can_write)return;
    const expected=action==='confirm'?pending?.id:payload.id;
    if(write){
      ledger.inert=true;
      form.inert=true;
    }
    if(action!=='list'){
      pending=opened=null;
      work.innerHTML=`<div class="panel" role="status">${write?'正在保存…':'正在核对原始记录…'}</div>`;
    }
    try{
      const data=await api('/api/relations/'+action,{actor,scope,access,...payload,...(write?{confirm:true}:{})});
      if(!current(token))return;
      check(state,data,board);
      if(action==='list'){
        ensure(payload.page===data.page);
        board[payload.inbox?'incoming':'mine']=data;
        lists();
      }else if(action==='preview'){
        validate(data.selection);
        ensure(Object.entries(payload.selection).every(([k,v])=>data.selection[k]===v));
        work.innerHTML=preview(data,board);
        pending=data;
      }else if(action==='detail'){
        ensure(data.id===payload.id);
        work.innerHTML=detail(data,board);
        opened=data;
        fill(data.selection);
      }else{
        ensure(record(expected)&&data.id===expected);
        if(action==='respond')return route();
        return open(data.id);
      }
    }catch(error){
      if(!current(token))return;
      pending=opened=null;
      work.innerHTML=`<div role="alert" class="callout error">${esc(error.message)} ${btn('refresh','刷新记录')}</div>`;
      if(write||error.status===403||error.message===invalid)ledger.replaceChildren();
    }finally{
      if(write&&current(token)){
        ledger.inert=false;
        form.inert=false;
      }
    }
  }
  function click(button){
    if(!root?.contains(button)||!current(epoch))return;
    const {action,id,index,decision,page,list}=button.dataset;
    switch(action){
      case 'rlv-refresh':return route();
      case 'rlv-clear':
        if(hash!=='#relations'){location.hash='#relations';return}
        fill({});
        return reset();
      case 'rlv-open':return open(id);
      case 'rlv-recheck':if(opened)return compare(opened.selection);break;
      case 'rlv-pick':{
        const candidate=pending?.candidates[index];
        if(candidate)return compare({...pending.selection,[candidate.field]:candidate.id});
        break;
      }
      case 'rlv-page':return request('list',{page:Number(page),inbox:list==='incoming'});
      case 'rlv-respond':{
        const item=board.incoming.items[index];
        if(item&&item.status==='active')return request('respond',{id:item.id,rev:item.rev,ticket:item.ticket,decision});
        break;
      }
    }
  }
  function submit(el,values){
    if(!root?.contains(el)||!current(epoch))return;
    if(el===form){
      const ids=Object.fromEntries(Object.entries(values).filter(([,v])=>v));
      if(Object.keys(ids).length)return compare(ids);
      reset();
      form.elements.case_id.focus();
      toast('请先选择一条记录。',true);
      return;
    }
    if(!board.can_write)return;
    const action=el.id.slice(4);
    if(action==='confirm'&&pending?.eligible){
      const {selection,basis,rev}=pending;
      return request(action,{selection,basis,rev,reason:values.reason});
    }
    if(opened&&['share','unshare','revoke'].includes(action)){
      const {id,rev}=opened;
      return request(action,{id,rev,...(action==='share'?{recipient:values.recipient}:{reason:values.reason})});
    }
  }
  return {show,destroy,click,submit};
}
