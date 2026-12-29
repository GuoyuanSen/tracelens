import {esc,stamp,badge} from './ui.js';

export function createCopilot({state,api,modal,closeModal,accessKey}){
  // Only one authenticated workspace lives in this tab. Tickets and raw records never enter history.
  const history=new Map(),maxEvents=8,maxTurns=12;
  let owner,lastId,active;
  const can=k=>!state.account||state.permissions.includes(k);
  const canPreview=t=>t?.answer.prompt&&can('model')&&can('investigate')&&state.config.ai_ready&&!state.config.offline&&state.config.mode!=='demo';
  const current=(view,seq)=>view===active&&view.version===state.routeVersion&&view.seq===seq&&view.target.isConnected&&view.access===accessKey();
  function clear(){
    history.clear();lastId=owner=active=null;
  }
  function forget(id){
    history.delete(id);
    if(lastId===id)lastId=null;
  }
  function observe(scope,events){
    const key=JSON.stringify([accessKey(),scope]);
    if(owner!==key){history.clear();lastId=null;owner=key}
    for(const {id,rev} of events){
      if(history.has(id)&&history.get(id).rev!==rev)forget(id);
    }
  }
  function select(view,event){
    observe(view.scope,[event]);
    const {id,rev,title,assets}=event;
    view.context={id,rev,title,assets};
    const saved=history.get(id);
    view.turns=saved?.turns||[];
    if(saved){history.delete(id);history.set(id,saved)}
    if(!view.embedded)lastId=id;
  }
  const sample=q=>`<button class="button small" type="button" data-action="copilot-example" data-question="${esc(q)}">${q}</button>`;
  function card(t,i,embedded){
    const d=t.answer;
    return `<article class="sec-card panel" data-turn="${i}"><h3>${esc(t.body.question)}</h3>
      <div class="ic-answer-summary">${badge('本地核查','blue')} ${embedded?'':`<a href="#incidents/${d.id}">${esc(d.title)} ↗</a>　${esc(d.assets.join('、'))}`}
      <small>${d.candidates>1?'匹配 '+d.candidates+' 起事件，本次只回答所选的一起。':''} 共 ${d.total} 条告警，引用 ${d.refs.length} 条。${d.partial?'覆盖不完整。':''}</small></div>
      <div>${esc(d.answer)}</div>
      ${d.refs.map(r=>`<div class="sec-line"><button type="button" class="button small" data-action="copilot-proof" data-turn="${i}" data-ref="${r.ref}">${r.ref} · ${esc(r.name)}</button>
        <a href="#case/${r.origin.case}/timeline/${r.origin.snapshot}">${stamp(r.at)} · 来源 ${esc(r.origin.ref)} ↗</a></div>`).join('')}
      <div class="actions">${embedded?'<button class="button ghost small" type="button" data-action="ic-tool" data-key="chain">资产画像</button>':`<a href="#chain/${d.id}">攻击链</a>`}<a href="#remedy/${d.id}">处置依据</a>
        ${canPreview(t)?`<button class="button small" type="button" data-action="copilot-preview" data-turn="${i}">预览模型补充分析</button>`:''}</div>
      ${t.claims?`<h3 class="ic-advice" tabindex="-1">模型建议 · 语义待复核</h3>${t.claims.map(c=>`<div>${esc(c.conclusion)}
        <p>支持 ${esc(c.support.join('、')||'无')}　反向 ${esc(c.against.join('、')||'无')}　缺口 ${esc(c.gaps.join('、'))}</p></div>`).join('')}`:''}</article>`;
  }
  function draw(view,focus=false){
    const {context,embedded,target,turns}=view;
    const reset=`<button type="button" class="button small" data-action="copilot-reset">${embedded?'清空本事件对话':'清空上下文'}</button>`;
    target.innerHTML=`${embedded?'':`<div class="page-heading"><div><h1>AI Security Copilot</h1>
      <p class="subtitle">仅查当前平台已索引的事件。输入 IP 或域名可切换目标，追问沿用选中事件。</p></div>${reset}</div>`}
      <div class="sec-stack"><section class="sec-card panel">
      <div class="op-row"><p>${context?`${embedded?'仅核查本事件':'当前事件 · '+esc(context.title)} · ${esc(context.assets.join('、'))}`:'未指定目标时按事件队列选择第一起。可从事件详情指定上下文。'}</p>${embedded?reset:''}</div>
      <form class="sec-form" id="copilot-ask" autocomplete="off"><label class="field">${turns.length?'继续追问':'调查问题'}<input name="question" maxlength="300" required placeholder="${context?'有哪些外连具备连接证据？':'192.0.2.10 有哪些外连？'}" autocomplete="off" spellcheck="false"></label><button class="button primary" type="submit">只读提问</button></form>
      <div class="actions">${['为什么值得关注？','行为先后顺序？','有反证吗？','哪些覆盖缺口？','处置进展？'].map(sample).join('')}</div>
      <small>对话仅在本标签页保留，最近 ${maxEvents} 起事件各 ${maxTurns} 轮。模型补充分析需单独预览和授权。</small></section>
      ${turns.map((t,i)=>card(t,i,embedded)).reverse().join('')}</div>`;
    if(embedded)target.scrollTop=0;
    if(focus)target.querySelector('[name=question]').focus({preventScroll:embedded});
  }
  async function open(target,id,event){
    const view=active={target,embedded:!!event,turns:[],seq:0,version:state.routeVersion,access:accessKey()};
    const board=event||await api('/api/incidents');
    if(!current(view,0))return;
    view.scope=board.scope;
    observe(board.scope,board.items||[event]);
    const selected=id||lastId;
    if(selected){
      // Revalidate even when reopening the same drawer. A teammate may have changed the event.
      let d;
      try{d=await api('/api/incidents/detail',{scope:board.scope,id:selected})}
      catch(e){
        if(!current(view,0))return;
        if(e.status!==404)throw e;
        forget(selected);
        if(id)throw e;
      }
      if(!current(view,0))return;
      if(d){
        if(d.scope!==board.scope||d.id!==selected)throw new Error('事件来源已变化，请刷新后重试。');
        select(view,d);
        if(event&&d.rev!==event.rev)throw new Error('事件已更新，请刷新事件后重新打开调查助手。');
      }
    }
    draw(view,!!event);
  }
  async function run(action,btn,question){
    const view=active;
    if(!view||!current(view,view.seq))return;
    const {context,scope,embedded,target}=view,seq=++view.seq;
    const valid=()=>current(view,seq);
    const call=(name,body)=>api('/api/copilot/'+name,{...body,scope});
    if(action==='reset'){
      forget(context?.id);view.turns=[];
      if(!embedded)view.context=null;
      return draw(view,true);
    }
    try{
      if(action==='ask'||action==='example'){
        const d=await call('ask',{question,id:context?.id,rev:context?.rev});
        if(!valid())return;
        if(embedded&&d.id!==context.id)throw new Error('该目标对应其他事件。请在独立页查询，当前事件保持不变。');
        if(d.id===context?.id&&d.rev!==context.rev)throw Object.assign(new Error('事件已更新，请刷新后重新核查。'),{status:409});
        select(view,d);
        view.turns.push({body:{question,id:d.id,rev:d.rev},answer:d});
        if(view.turns.length>maxTurns)view.turns.shift();
        history.set(d.id,{rev:d.rev,turns:view.turns});
        if(history.size>maxEvents)forget(history.keys().next().value);
        return draw(view,true);
      }
      const t=view.turns[Number(btn.dataset.turn)];
      if(action==='proof'){
        const r=t.answer.refs.find(x=>x.ref===btn.dataset.ref);
        const d=await api('/api/incidents/evidence',{...r.origin,scope,id:t.answer.id,alert:r.id});
        if(valid())modal('证据核对 · '+r.ref,`<pre class="code">${esc(JSON.stringify(d.record.raw,null,2))}</pre>`,btn);
      }
      if(action==='preview'&&canPreview(t)){
        const p=await call('preview',t.body);
        if(!valid())return;
        if(!modal('一次性模型授权',`<p>接收方 ${esc(p.endpoint)} · ${esc(p.model)}。仅发送下列摘要与标准问题，隐藏提问原文。</p><pre class="code">${esc(JSON.stringify(p.packet,null,2))}</pre>
          <button type="button" class="button primary" data-action="copilot-send">同意发送一次</button>`,btn))return;
        const dialog=document.getElementById('dialog');
        const send=dialog.querySelector('[data-action=copilot-send]');
        view.preview={t,p,send};
        dialog.addEventListener('close',()=>{if(!dialog.open&&view.preview?.send===send)view.preview=null},{once:true});
      }
      if(action==='send'){
        const approval=view.preview;
        if(approval?.send!==btn||!btn.closest('dialog[open]')||!canPreview(approval.t))return;
        view.preview=null;
        const {t,p}=approval;
        const result=await call('ai',{...t.body,approval:{ticket:p.ticket,digest:p.digest,consent:true}});
        if(!valid()||!btn.closest('dialog[open]'))return;
        t.claims=result.claims;closeModal();draw(view);
        const heading=target.querySelector(`article[data-turn="${view.turns.indexOf(t)}"] .ic-advice`);
        heading.focus({preventScroll:true});heading.scrollIntoView({block:'center'});
      }
    }catch(e){
      if(!valid()||(action==='send'&&!btn.closest('dialog[open]')))return;
      if(action==='send')closeModal();
      if(e.status===409){
        forget(context?.id);active=null;
        target.innerHTML=`<p role="alert" class="ic-banner">${esc(e.message)}</p><button class="button" data-action="refresh">刷新事件</button>`;
        return;
      }
      throw e;
    }
  }
  return {show:id=>open(document.getElementById('main'),id),embed:(target,event)=>open(target,event.id,event),
    click:b=>run(b.dataset.action.slice(8),b,b.dataset.question),submit:(f,v)=>run('ask',f,v.question),
    destroy:()=>{active=null},observe,clear,forget};
}
