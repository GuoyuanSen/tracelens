import {esc, stamp, localInput} from './ui.js';
import {checkWorkspace} from './desk.js';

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

export function createHandoffs({state,api,modal,closeModal,toast,route,accessKey}){
  const identity=()=>JSON.stringify([accessKey(),state.identity?.roles,state.identity?.admin]);
  let returning=null,editing=null,serial=0;
  // Navigation originates in this tab. Never trust a free-form return URL.
  document.addEventListener('click',event=>{
    const a=event.target.closest('a[data-inbox-origin]');
    if(!a||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey||
      !location.hash.startsWith('#inbox')||!key(a.dataset.inboxOrigin))return;
    returning={from:routeOf(a.dataset.inboxOrigin),to:a.hash,actor:identity()};
  },true);
  function reset(){
    returning=editing=null;
    serial++;
    const trail=byId('tl-trail');
    if(trail){trail.hidden=true;trail.replaceChildren()}
    if(byId('tl-supplement')&&byId('dialog').open)closeModal();
  }
  function sync(){
    serial++;editing=null;
    if(byId('tl-supplement')&&byId('dialog').open)closeModal();
    const trail=byId('tl-trail');
    if(!trail)return;
    if(!returning||returning.actor!==identity()||location.hash!==returning.to){
      returning=null;
      trail.hidden=true;trail.replaceChildren();return;
    }
    trail.hidden=false;
    const link=document.createElement('a');
    link.href=returning.from;
    link.textContent='← 返回统一待办';
    trail.replaceChildren(link);
  }
  async function open(button){
    const id=button.dataset.order;
    if(!key(id)||byId('dialog').open)return;
    const creating=button.dataset.action==='request-supplement';
    const n=++serial,actor=identity(),scope=context(state);
    if(!scope||state.config.mode==='demo'&&!scope.startsWith('demo:'))throw Error('工作区已变更，请刷新后重试。');
    const data=await api('/api/supplements/'+(creating?'options':'detail'),
      creating?{scope,order_id:id}:{scope,id});
    if(n!==serial||actor!==identity()||!button.isConnected||byId('dialog').open)return;
    checkWorkspace(state,data.scope,data.actor);
    const previous=creating?data.records:[];
    const task=creating?previous.find(row=>row.actions.length):data;
    if(task&&!key(task.id))throw Error('补证记录已变化，请刷新。');
    const audit=previous.length?`<details><summary>历史请求 · ${previous.length} 次</summary>
      ${previous.map(r=>`<div class="hand-audit">${summary(r)}</div>`).join('')}</details>`:'';
    const common=`<div class="hand-line"><strong>补证协作 ${esc(data.ticket||'')}</strong><span>${esc(state.account?'Team · 站内办理':'Local · 本人办理')}</span></div>
       <small>补证请求和原工单分别计时，补证不会延长原工单期限或直接关闭漏洞。</small>`;
    const fields=task?`<div class="hand-audit">${summary(task)}</div>
       <label class="field">办理动作<select name="operation">${task.actions.map(k=>`<option value="${esc(k)}">${esc(labels[k])}</option>`).join('')}</select></label>
       <label class="field" id="hand-ref" hidden>脱敏报告编号<input name="reference" placeholder="如 QA-321" maxlength="48" pattern="[A-Za-z0-9_\\-]{2,48}"></label>
       <small id="hand-hint"></small>
       <details><summary>处理记录</summary>${task.history.map(h=>`<div class="hand-line"><span>${esc(stamp(h.at))} · ${esc(h.actor)}</span><b>${esc(status[h.state])}</b></div>`).join('')}</details>`:
      `<div class="hand-order">原工单截止　${esc(stamp(data.due))}</div>
       <label class="field">需要补充的依据<select name="reason">${options(data.reasons)}</select></label>
       <div class="hand-pair"><label class="field">接收人<select name="assignee" required>${data.members.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join('')}</select></label>
       <label class="field">补证期限（本地时间）<input type="datetime-local" name="due" value="${localInput(data.now+86400)}" required></label></div>
       <small>仅共享原因、账号、期限与上方业务编号。接收人可在统一待办中接单。</small>${audit}`;
    modal(task?'办理补证':'发起补证',`<form id="tl-supplement" autocomplete="off">${common}${fields}
      <div role="alert" class="hand-error"></div>
      <div class="actions"><button type="button" class="button ghost" data-action="close">取消</button>
        <button type="submit" class="button primary">确认派发</button></div></form>`);
    const form=byId('tl-supplement');
    const source=button.closest('#ibx-detail')?.querySelector('a[data-inbox-origin][href^="#repairs/detail/"]');
    editing={form,n,actor,scope,id,task,rev:data.rev,source};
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
    if(!valid())return;
    const slot=form.querySelector('.hand-error');
    pending.busy=true;
    try{
      const body=task?{id:task.id,rev:task.rev,action:values.operation}:
        {order_id:id,rev,assignee:values.assignee,reason:values.reason,due:Date.parse(values.due)/1000};
      if(task&&body.action==='respond')body.reference=values.reference.trim();
      const reply=await api('/api/supplements/'+(task?'act':'create'),{scope,...body,confirm:true});
      if(!valid())return;
      checkWorkspace(state,reply.scope,reply.actor);
      closeModal();editing=null;
      if(reply.state==='received'&&pending.source?.isConnected)pending.source.click();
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
