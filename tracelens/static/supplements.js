import {esc, stamp, localInput} from './ui.js';
import {checkWorkspace} from './desk.js';
import {briefing,inboxSelection} from './inbox.js';

const byId=id=>document.getElementById(id);
const key=s=>typeof s==='string'&&/^[a-f0-9]{32}$/.test(s);
const labels={accept:'确认接单',respond:'提交补证编号',verify:'核收编号',cancel:'撤回请求'};
const status={open:'已发起',accepted:'已接单',submitted:'已提交编号',received:'已核收编号',cancelled:'已撤回',ended:'原工单已更新'};
const tips={accept:'接单后请核对补证原因，再提交独立报告编号。',
  respond:'只填写脱敏的报告编号。原件请通过组织批准的渠道传递。',
  verify:'核收仅结束补证任务。请回到原工单，核对报告并独立复测。',
  cancel:'撤回后接收人不能继续提交，本次办理记录会保留。'};
const options=values=>Object.entries(values).map(([id,text])=>`<option value="${esc(id)}">${esc(text)}</option>`).join('');
const context=state=>state.config.mode==='demo'?'demo://tracelens/training-v1':
  (state.config.tdp_url||'').replace(/\/+$/,'')||'local://offline';
const routeOf=id=>'#inbox/item/'+id;
const summary=r=>`<div class="hand-line"><strong>${esc(r.reason_text)}</strong><span>${esc(r.status)}</span></div>
  <div class="hand-line"><span>${esc(r.owner)} → ${esc(r.assignee)}</span><span>补证期限　${esc(stamp(r.due))}</span></div>
  ${r.reference?`<div>报告编号　<strong>${esc(r.reference)}</strong></div>`:''}`;

// Only retain routable object IDs and fixed list names. Never use link text,
// query parameters, search results or an externally supplied return address.
const modules={repairs:'整改工单',vulns:'漏洞',assets:'资产',ownership:'资产责任',access:'身份风险',cloud:'云资源',
  exceptions:'风险例外',recurrences:'复发记录',changes:'变更观察',integrations:'集成记录',tickets:'企业工单协同',handover:'交接与回写',
  correlations:'跨平台关联',runbooks:'运营知识',orchestration:'Agent 编排',rollouts:'模拟计划'};
const lists={incidents:'事件列表',cases:'调查档案',desk:'协作中心',chain:'资产画像',remedy:'处置验证',
  autonomy:'自主运营策略',copilot:'调查助手','playbooks/runs':'执行中心',
  'repairs/active':'进行中工单','repairs/overdue':'逾期工单','vulns/triage':'漏洞研判','vulns/plans':'修复中心',
  'desk/mine':'我的协作任务','desk/issued':'我发起的','desk/board':'任务看板','desk/review':'审批中心',
  'desk/notices':'站内通知','desk/audit':'操作审计'};
const inbox=/^#inbox(?:\/(?:all|mine|review|overdue|soon|evidence|repairs|team|item\/[a-f0-9]{32}))?$/;
const canonical=hash=>hash.replace(/\/full$/,'');
function objectName(hash){
  if(/^#policies\/order\/[a-f0-9]{32}$/.test(hash))return '整改验收';
  if(/^#relations\/(?:order|run|detail)\/[a-f0-9]{32}$/.test(hash))return '证据关联';
  if(/^#journey\/(?:order|run|relation)\/[a-f0-9]{32}$/.test(hash))return '运营验收';
  const detail=/^#([a-z]+)\/detail\/[a-f0-9]{32}$/.exec(hash);
  if(detail&&Object.hasOwn(modules,detail[1]))return modules[detail[1]];
  if(/^#incidents\/[a-f0-9]{32}(?:\/full)?$/.test(hash))return '安全事件';
  if(/^#vulns\/detail\/[a-f0-9]{32}\/full$/.test(hash))return '漏洞';
  if(/^#vulns\/(?:event\/[a-f0-9]{32}|asset\/[a-f0-9]{64})$/.test(hash))return '关联漏洞';
  if(/^#desk\/task\/[a-f0-9]{32}$/.test(hash))return '协作任务';
  if(/^#case\/[a-f0-9]{32}(?:\/(?:overview|work|memory|agent|groups|timeline|network|related|notes|remediation|ai)(?:\/[a-f0-9]{32})?)?$/.test(hash))return '调查详情';
  if(/^#playbooks\/run\/[a-f0-9]{32}$/.test(hash))return '剧本执行';
  if(/^#remedy\/[a-f0-9]{32}$/.test(hash))return '处置验证';
  if(/^#copilot\/[a-f0-9]{32}$/.test(hash))return '调查助手';
  if(/^#chain\/(?:[a-f0-9]{32}|(?:[a-f0-9]{32})?\/[a-f0-9]{64}\/[1-9]\d{0,5})$/.test(hash))return '资产画像';
  if(/^#(?:repairs|exceptions|integrations|rollouts)\/new\/[a-f0-9]{32}$/.test(hash))return '申请页面';
}
function routeName(hash){
  const path=hash.slice(1);
  if(inbox.test(hash))return '统一待办';
  if(Object.hasOwn(lists,path))return lists[path];
  if(Object.hasOwn(modules,path))return modules[path]+'列表';
  return objectName(hash);
}
function append(path,hash){
  // Revisiting an ancestor, including a different view of it, unwinds the trail.
  const at=path.findIndex(item=>canonical(item)===canonical(hash));
  const next=at<0?path.slice():path.slice(0,at);
  // Bound long investigations while keeping the original queue reachable.
  if(next.length>=12)next.splice(1,1);
  next.push(hash);
  return next;
}

function createTrail(identity){
  const trail=byId('tl-trail'),main=byId('main'),visits=new Map();
  const navigation=window.navigation;
  const entry=()=>navigation?.currentEntry?.key??history.state?.tlVisit;
  let actor,serial=0,path=[],drawerHash='';
  trail.setAttribute('role','navigation');
  trail.setAttribute('aria-label','返回路径');

  function remember(next){
    let id=entry();
    // Browsers without Navigation API need only an opaque history marker.
    if(!id){
      id=performance.timeOrigin+'-'+(++serial);
      history.replaceState({...history.state,tlVisit:id},'');
    }
    visits.set(id,next);
    if(visits.size>64)visits.delete(visits.keys().next().value);
  }
  function reset(){
    observer.disconnect();
    visits.clear();actor=null;path=[];drawerHash='';
    trail.replaceChildren();trail.hidden=true;
    if(trail.nextElementSibling!==main)main.before(trail);
  }
  function valid(){
    if(actor===identity())return true;
    reset();return false;
  }
  function activePath(){
    if(drawerHash&&byId('vl-drawer')?.open)return append(path,drawerHash);
    return path;
  }
  function paint(){
    const drawer=byId('vl-drawer');
    // A modal makes links outside it inert. Reuse the single navigation node
    // even when the drawer rebuilds its contents after a tab switch.
    if(drawer?.open){
      if(!drawer.contains(trail))drawer.prepend(trail);
    }else{
      drawerHash='';
      if(trail.nextElementSibling!==main)main.before(trail);
    }
    const current=activePath(),parent=current.at(-2);
    const targets=parent?[parent]:[];
    if(current.length>2&&inbox.test(current[0]))targets.unshift(current[0]);
    trail.replaceChildren(...targets.map(hash=>{
      const a=document.createElement('a');
      a.href=hash;a.textContent='← 返回'+routeName(hash);
      return a;
    }));
    trail.hidden=!parent;
  }
  const observer=new MutationObserver(()=>{
    const drawer=byId('vl-drawer');
    if(!drawer||!valid())return;
    observer.observe(drawer,{childList:true,attributes:true,attributeFilter:['open']});
    if(!navigation)replace();
    paint();
  });
  function sync(){
    observer.disconnect();
    if(!valid())actor=identity();
    if(!navigation)replace();
    const hash=location.hash,saved=visits.get(entry());
    path=saved?.at(-1)===hash?saved:routeName(hash)?[hash]:[];
    drawerHash='';
    paint();
    if(hash.startsWith('#vulns'))observer.observe(main,{childList:true});
  }
  // replaceState does not fire hashchange. Preserve view changes and the
  // existing Desk receipt flow, which replaces the task with its source order.
  function replace(){
    const hash=location.hash,previous=path.at(-1);
    if(!previous||previous===hash)return;
    const known=path.some(item=>canonical(item)===canonical(hash));
    const same=previous.split('/')[0]===hash.split('/')[0];
    path=routeName(hash)&&(same||known)?append(path.slice(0,-1),hash):[];
    if(path.length>1)remember(path);
    else visits.delete(entry());
  }
  if(navigation){
    navigation.addEventListener('currententrychange',event=>{
      if(event.navigationType!=='replace'||!valid())return;
      replace();paint();
    });
  }else{
    // Without currententrychange, reconcile silent replacements at the next
    // render or click. Never infer a replacement across a real navigation.
    window.addEventListener('hashchange',()=>{path=[];drawerHash=''});
  }
  function follow(a,event){
    const returning=trail.contains(a);
    if(returning)event.preventDefault();
    if(!valid()||!a.isConnected)return;
    if(!navigation)replace();
    if(path.at(-1)!==location.hash)return;
    const to=a.getAttribute('href');
    if(!to||to!==a.hash||!routeName(to)||a.href!==new URL(to,location.href).href||
        a.hasAttribute('download')||a.target&&a.target.toLowerCase()!=='_self')return;
    let current=activePath();
    if(returning){
      if(!current.slice(0,-1).includes(to))return;
      if(to===location.hash){
        byId('vl-drawer')?.querySelector('[data-action="vl-close"]')?.click();
        return;
      }
    }else{
      if(!main.contains(a)||!objectName(to))return;
      if(inbox.test(location.hash)){
        const id=a.dataset.inboxOrigin;
        if(!key(id)||!a.closest('#ibx-detail')||id!==main.querySelector('.ibx-row[aria-pressed=true]')?.dataset.id)return;
        current=[routeOf(id)];
      }
    }
    if(to===location.hash)return;
    // Commit to the newly created history entry only. An unrelated visit to
    // the same hash (bookmark, global search, another tab) starts afresh.
    event?.preventDefault();
    location.hash=to;
    if(location.hash===to)remember(append(current,to));
  }
  window.addEventListener('click',event=>{
    if(!event.isTrusted||event.defaultPrevented||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey)return;
    const a=event.target.closest('a[href]');
    if(a)return follow(a,event);
    const nodes=event.composedPath();
    const button=nodes.find(node=>node.matches?.('button'));
    if(!button||!nodes.includes(main)||!valid())return;
    // A module may switch the current object to full view in its click handler.
    const current=activePath(),hash=location.hash;
    if(current.length&&hash!==path.at(-1)&&objectName(hash)&&canonical(current.at(-1))===canonical(hash)){
      remember(append(current,hash));
      return;
    }
    // List drawers may open without changing the address bar.
    if(/^vl-(detail|events|related|retry)$/.test(button.dataset.action)&&key(button.dataset.key)&&byId('vl-drawer')?.open){
      drawerHash='#vulns/detail/'+button.dataset.key;
      paint();
    }
  });
  return {reset,sync,follow};
}

export function createHandoffs({state,api,modal,closeModal,toast,route,accessKey}){
  const identity=()=>JSON.stringify([accessKey(),state.org,state.identity?.scope,state.identity?.roles,
    state.identity?.admin,state.identity?.lead,state.identity?.team]);
  const trail=createTrail(identity);
  let editing=null,serial=0;
  function clearEditor(){
    serial++;editing=null;
    if(byId('tl-supplement')&&byId('dialog').open)closeModal();
  }
  function reset(){clearEditor();trail.reset()}
  function sync(){clearEditor();trail.sync()}
  async function open(button){
    const id=button.dataset.order;
    if(!key(id)||byId('dialog').open)return;
    const creating=button.dataset.action==='request-supplement';
    const item=inboxSelection(button);
    if(button.closest('#ibx-board')&&(!item||item.source_id!==id))return;
    const selected=()=>button.isConnected&&(!item||inboxSelection(button)===item);
    const n=++serial,actor=identity(),scope=context(state);
    if(!scope||state.config.mode==='demo'&&!scope.startsWith('demo:'))throw Error('工作区已变更，请刷新后重试。');
    const data=await api('/api/supplements/'+(creating?'options':'detail'),
      creating?{scope,order_id:id}:{scope,id});
    if(n!==serial||actor!==identity()||!selected()||byId('dialog').open)return;
    checkWorkspace(state,data.scope,data.actor);
    const previous=creating?data.records:[];
    const task=creating?previous.find(row=>row.actions.length):data;
    // A pending request or a newer operation must not silently replace the
    // action the user chose on an earlier queue snapshot.
    const changed='办理对象或轮次已变化，请刷新后重新选择。';
    if(creating?data.order_id!==id:!task||task.id!==id||!task.actions.length)throw Error(changed);
    const brief=item&&briefing(item,false);
    if(item&&(data.due!==item.due||data.assignee!==item.assignee||(creating?
      task||brief.round!=='第 '+data.round+' 轮':data.rev!==item.rev||data.actions[0]!==item.response_action)))throw Error(changed);
    if(task&&!key(task.id))throw Error(changed);
    const audit=previous.length?`<details><summary>历史请求 · ${previous.length} 次</summary>
      ${previous.map(r=>`<div class="hand-audit">${summary(r)}</div>`).join('')}</details>`:'';
    const subject=creating?'整改工单':'补证单';
    const round=creating?'第 '+data.round+' 轮':brief?.round;
    const common=`<div class="hand-subject"><div class="hand-line"><strong>${subject} ${esc(data.ticket||'')} · #${id.slice(0,8)}</strong>
       <span>${esc([round,!creating&&'版本 '+data.rev].filter(Boolean).join(' · '))}</span></div>
       ${creating?`<span>经办人　${esc(data.assignee)}　·　原工单截止　${esc(stamp(data.due))}</span>`:''}
       ${brief?`<span>${esc(brief.judgment)}</span>`:''}</div>
       <small>${state.account?'Team · 站内办理':'Local · 本人办理'}　补证单独计时，原工单期限不变。核收编号后仍需独立复测。</small>`;
    const fields=task?`<div class="hand-audit">${summary(task)}</div>
       <label class="field">办理动作<select name="operation">${task.actions.map(k=>`<option value="${esc(k)}">${esc(labels[k])}</option>`).join('')}</select></label>
       <label class="field" id="hand-ref" hidden>脱敏报告编号<input name="reference" placeholder="如 QA-321" maxlength="48" pattern="[A-Za-z0-9_\\-]{2,48}"></label>
       <small id="hand-hint"></small>
       <details><summary>处理记录</summary>${task.history.map(h=>`<div class="hand-line"><span>${esc(stamp(h.at))} · ${esc(h.actor)}</span><b>${esc(status[h.state])}</b></div>`).join('')}</details>`:
      `<label class="field">需要补充的依据<select name="reason">${options(data.reasons)}</select></label>
       <div class="hand-pair"><label class="field">接收人<select name="assignee" required>${data.members.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join('')}</select></label>
       <label class="field">补证期限（本地时间）<input type="datetime-local" name="due" value="${localInput(data.now+86400)}" required></label></div>
       <small>接收人可在统一待办中查看补证原因、账号、期限和可共享的工单号，并接单办理。</small>${audit}`;
    modal(task?'办理补证':'发起补证',`<form id="tl-supplement" autocomplete="off">${common}${fields}
      <div role="alert" class="hand-error"></div>
      <div class="actions"><button type="button" class="button ghost" data-action="close">取消</button>
        <button type="submit" class="button primary">确认派发</button></div></form>`);
    const form=byId('tl-supplement');
    const source=button.closest('#ibx-detail')?.querySelector('a[data-inbox-origin][href^="#repairs/detail/"]');
    editing={form,n,actor,scope,id,task,rev:data.rev,source,selected};
    byId('dialog').addEventListener('close',()=>{
      if(editing?.form===form)editing=null;
      if(!byId('dialog').open&&selected())button.focus({preventScroll:true});
    },{once:true});
    if(task){
      const change=()=>{
        const op=form.elements.operation.value;
        byId('hand-hint').textContent=tips[op];
        byId('hand-ref').hidden=op!=='respond';
        form.elements.reference.disabled=op!=='respond';
        form.elements.reference.required=op==='respond';
        const submit=form.querySelector('[type=submit]');
        submit.textContent=labels[op];submit.className='button '+(op==='cancel'?'stop':'primary');
      };
      form.elements.operation.onchange=change;
      change();
    }
  }
  async function save(form,values){
    if(!editing||form!==editing.form||!form.isConnected||!byId('dialog').open||editing.busy)return;
    const pending=editing,{scope,n,actor,task,id,rev}=pending;
    const valid=()=>n===serial&&actor===identity()&&editing===pending&&form.isConnected&&byId('dialog').open;
    if(!valid()||!pending.selected()){clearEditor();return}
    const slot=form.querySelector('.hand-error');
    pending.busy=true;
    try{
      const body=task?{id:task.id,rev:task.rev,action:values.operation}:
        {order_id:id,rev,assignee:values.assignee,reason:values.reason,due:Date.parse(values.due)/1000};
      if(task&&body.action==='respond')body.reference=values.reference.trim();
      const reply=await api('/api/supplements/'+(task?'act':'create'),{scope,...body,confirm:true});
      if(!valid()||!pending.selected())return;
      checkWorkspace(state,reply.scope,reply.actor);
      if(!key(reply.id)||task&&reply.id!==task.id)throw Error('返回的补证记录不一致，请刷新后核对。');
      closeModal();editing=null;
      if(reply.state==='received'&&pending.source?.isConnected)trail.follow(pending.source);
      else if(reply.state==='submitted'&&reply.owner!==reply.actor)location.hash='inbox/mine';
      else if(['received','cancelled'].includes(reply.state)||location.hash===routeOf(reply.id))await route();
      else location.hash=routeOf(reply.id);
      toast(task?reply.status:'补证任务已派发，可在统一待办跟进。');
    }catch(e){
      if(valid())slot.textContent=e.message;
    }finally{pending.busy=false}
  }
  return {open,save,reset,sync};
}
