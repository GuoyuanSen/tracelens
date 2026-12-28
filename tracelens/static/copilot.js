import {esc,stamp,badge} from './ui.js';

export function createCopilot({state,api,modal,closeModal}){
  let scope,context,turns=[],preview,version;
  const can=k=>!state.account||state.permissions.includes(k);
  const call=(action,body)=>api('/api/copilot/'+action,{...body,scope});
  const sample=q=>`<button class="button small" type="button" data-action="copilot-example" data-question="${esc(q)}">${q}</button>`;
  function card(t,i){
    const d=t.answer;
    return `<article class="sec-card panel"><h3>${esc(t.body.question)}</h3>
      <div>${badge('本地核查','blue')} <a href="#incidents/${d.id}">${esc(d.title)} ↗</a>　${esc(d.assets.join('、'))}
      <small>${d.candidates>1?'匹配 '+d.candidates+' 起事件，本次只回答所选的一起。':''} 共 ${d.total} 条告警，引用 ${d.refs.length} 条。${d.partial?'覆盖不完整。':''}</small></div>
      <div>${esc(d.answer)}</div>
      ${d.refs.map(r=>`<div class="sec-line"><button type="button" class="button small" data-action="copilot-proof" data-turn="${i}" data-ref="${r.ref}">${r.ref} · ${esc(r.name)}</button>
        <a href="#case/${r.origin.case}/timeline/${r.origin.snapshot}">${stamp(r.at)} · 来源 ${esc(r.origin.ref)} ↗</a></div>`).join('')}
      <div class="actions"><a href="#chain/${d.id}">攻击链</a><a href="#remedy/${d.id}">处置依据</a>
        ${d.prompt&&can('model')&&can('investigate')&&state.config.ai_ready?`<button class="button small" type="button" data-action="copilot-preview" data-turn="${i}">预览模型补充分析</button>`:''}</div>
      ${t.claims?`<h3>模型建议 · 语义待复核</h3>${t.claims.map(c=>`<div>${esc(c.conclusion)}
        <p>支持 ${esc(c.support.join('、')||'无')}　反向 ${esc(c.against.join('、')||'无')}　缺口 ${esc(c.gaps.join('、'))}</p></div>`).join('')}`:''}</article>`;
  }
  function draw(){
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>AI Security Copilot</h1>
      <p class="subtitle">仅查当前平台的已索引事件。首问可写 IP 或域名，追问沿用选中事件。对话仅在当前页面保留。</p></div>
      <button type="button" class="button" data-action="copilot-reset">清空上下文</button></div>
      <div class="sec-stack"><section class="sec-card panel">
      <p>${context?`当前事件 · ${esc(context.title)} · ${esc(context.assets.join('、'))}`:'未指定目标时按事件队列选择第一起。可从事件详情指定上下文。'}</p>
      <form class="sec-form" id="copilot-ask"><label class="field">调查问题<input name="question" maxlength="300" required placeholder="192.0.2.10 有哪些外连？"></label><button class="button primary" type="submit">只读提问</button></form>
      <div class="actions">${['为什么值得关注？','行为先后顺序？','有反证吗？','哪些覆盖缺口？','处置进展？'].map(sample).join('')}</div>
      <small>本地模式支持事件研判、时间线、连接、反证、缺口和处置。其他问法按研判摘要回答。模型需单独预览和授权。</small></section>
      ${turns.map(card).reverse().join('')}</div>`;
  }
  async function show(id){
    version=state.routeVersion;
    const v=version;
    const board=await api('/api/incidents');
    const d=id?await api('/api/incidents/detail',{scope:board.scope,id}):null;
    if(v!==state.routeVersion)return;
    context=d;scope=board.scope;turns=[];preview=null;draw();
  }
  async function ask(question){
    const v=version;
    const body={question,id:context?.id,rev:context?.rev};
    const d=await call('ask',body);
    if(v!==state.routeVersion)return;
    context=d;turns.push({body:{question,id:d.id,rev:d.rev},answer:d});
    turns=turns.slice(-12);draw();
  }
  async function click(btn){
    const action=btn.dataset.action.slice(8),t=turns[Number(btn.dataset.turn)];
    if(action==='reset'){context=null;turns=[];preview=null;return draw()}
    if(action==='example')return ask(btn.dataset.question);
    if(action==='proof'){
      const r=t.answer.refs.find(x=>x.ref===btn.dataset.ref);
      const d=await api('/api/incidents/evidence',{...r.origin,scope,id:t.answer.id,alert:r.id});
      return modal('证据核对 · '+r.ref,`<pre>${esc(JSON.stringify(d.record.raw,null,2))}</pre>`);
    }
    if(action==='preview'){
      const p=await call('preview',t.body);
      preview={t,p};
      return modal('一次性模型授权',`<p>接收方 ${esc(p.endpoint)} · ${esc(p.model)}。仅发送下列摘要与标准问题，隐藏提问原文。</p><pre>${esc(JSON.stringify(p.packet,null,2))}</pre>
      <button type="button" class="button primary" data-action="copilot-send">同意发送一次</button>`);
    }
    if(action==='send'){
      const {t,p}=preview;
      const result=await call('ai',{...t.body,approval:{ticket:p.ticket,digest:p.digest,consent:true}});
      t.claims=result.claims;closeModal();draw();
    }
  }
  return {show,click,submit:(f,v)=>ask(v.question)};
}
