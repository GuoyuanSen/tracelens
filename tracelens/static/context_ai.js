import {esc,icon,stamp,badge} from './ui.js';
import {checkWorkspace} from './desk.js';

const kinds={incident:'安全事件',repair:'整改工单',vuln:'漏洞',inbox:'统一待办',desk:'协作任务',recurrence:'复发记录'};
const topics={incident:'为什么值得关注？',repair:'这张工单为什么不能关闭？',vuln:'如何判断修复优先级？',
  inbox:'这条待办为什么需要处理？',desk:'这项任务进展如何？',recurrence:'复发前后有哪些线索？'};
const valid=id=>typeof id==='string'&&/^[0-9a-f]{32}$/.test(id);
const target=(kind,id)=>valid(id)?{kind,id}:null;
const jump=/^(?:outcomes|(?:incidents|(?:repairs|vulns|assets|access|cloud|changes|integrations|exceptions|recurrences)\/detail|desk\/task|inbox\/item)\/[a-f0-9]{32}|case\/[a-f0-9]{32}\/timeline\/[a-f0-9]{32})$/;
const source=state=>state.config.mode==='demo'?'demo://tracelens/training-v1':
  (state.config.tdp_url||'').replace(/\/+$/,'')||'local://offline';
const byId=id=>document.getElementById(id);
const linked=(el,selector)=>el?.querySelector(selector)?.getAttribute('href')?.split('/');

// A list can keep its original URL while a row or a different preview is selected.
// Use only IDs from the record's own navigation controls. The server resolves every ID.
const drawers=[
  ['#rp-drawer[open]','.rp-peek-foot','repair','a[href^="#repairs/detail/"]',2],
  ['#vl-drawer[open]','.vl-drawer-top .tl-record-actions','vuln','a.vl-expand',2],
  ['#ic-peek[open]','.ic-peek-body .tl-record-actions','incident','a.ic-expand',1],
  ['#ic-tools[open]','.ic-tool-head .tl-record-actions','incident','a.ic-link',1],
  ['#dialog[open] #dk-preview','.dk-head .tl-record-actions','desk','a[href^="#desk/task/"]',2]
];
function preview(){
  if(!document.querySelector('dialog[open]:not(#cai-dialog)'))return;
  for(const [selector,actions,kind,link,index] of drawers){
    const panel=document.querySelector(selector);
    if(panel)return {slot:panel.querySelector(actions),item:target(kind,linked(panel,link)?.[index])};
  }
}
function currentItem(){
  const peek=preview();
  if(peek)return peek.item;
  const [page,section,id]=location.hash.slice(1).split('/');
  if(page==='inbox'){
    const active=document.querySelector('#ibx-list .ibx-row[aria-pressed=true]');
    return target('inbox',active?.dataset.id||(section==='item'?id:null));
  }
  if(page==='incidents'){
    const link=linked(byId('ic-detail'),'.ic-actions a[href^="#remedy/"]');
    return target('incident',link?.[1]||section);
  }
  if(['copilot','chain','remedy'].includes(page))return target('incident',section);
  if(page==='recurrences'&&section==='detail')return target('recurrence',id);
  if(page==='repairs'&&section==='detail')return target('repair',id);
  if(page==='vulns'&&section==='detail')return target('vuln',id);
  if(page==='desk'&&section==='task')return target('desk',id);
  return null;
}

function citations(refs){
  return refs.map(r=>`<a class="cai-ref" data-ref="${esc(r.ref)}" href="#${esc(r.path)}">
      <b>${esc(r.ref)}</b><span>${esc(r.label)}</span>${r.at?`<small>${stamp(r.at)}</small>`:''}${icon('arrow')}</a>`).join('');
}
const claimKeys=['stage','risk','evidence','human','draft','clue'];
function validSources(data){
  const refs=new Set(data.refs.map(r=>r.ref));
  if(!refs.size||refs.size!==data.refs.length||data.refs.some(r=>!jump.test(r.path)||!/^[A-Z]\d+$/.test(r.ref)))return false;
  const b=data.brief;
  if(!b)return true;
  const cited=c=>Array.isArray(c?.refs)&&c.refs.length&&c.refs.every(ref=>refs.has(ref));
  return claimKeys.every(k=>cited(b[k])&&b[k].text)&&b.comparison.length&&[...b.comparison,...b.followup].every(cited);
}
function tags(data,claim){
  return `<span class="cai-tags">${claim.refs.map(code=>{
    const ref=data.refs.find(r=>r.ref===code);
    return `<a href="#${esc(ref.path)}" data-ref="${code}" title="${esc(ref.label)}" aria-label="${esc(code+' '+ref.label)}">${code}</a>`;
  }).join('')}</span>`;
}
function comparison(d,follow){
  const rows=follow?d.brief.followup:d.brief.comparison;
  const value=v=>esc(typeof v==='number'?(v?stamp(v):'未提供'):v);
  const expand=follow?d.intent==='cause':d.intent==='compare';
  return `<details class="cai-fields" ${expand?'open':''}>
    <summary>${follow?'关闭复测与后续观测':'原报告与本轮复测'}<small>${rows.length} 项对照</small></summary>
    <div class="cai-grid cai-legend"><b>原始记录</b><b>${follow?'关闭复测':'分派时快照'}</b><b>${follow?'后续观测':'本轮复测'}</b></div>
    ${rows.map(r=>`<div class="cai-grid" data-field="${esc(r.field)}">
      <div><strong>${esc(r.label)}</strong>${tags(d,r)}</div>
      <span>${value(r.before)}</span><span>${value(r.after)}
      <small class="${['一致','顺序有效','可查','匹配'].includes(r.status)?'':'cai-mark'}">${esc(r.status)}</small></span>
    </div>`).join('')}
    <small>编号与原文请打开引用核实。时间行按行内标注的先后顺序对照。</small>
  </details>`;
}
function copyButton(action,label){
  return `<button type="button" class="button small" data-cai="${action}">${label}</button>`;
}
function briefCard(d,latest){
  const b=d.brief;
  if(!b)return '';
  const facts=[['risk','风险判断'],['stage','办理阶段'],['evidence','证据状态'],['human','人工确认']];
  if(b.followup.length||d.intent==='cause')facts.push(['clue','成因线索']);
  return `<section class="cai-brief">
    <div class="cai-line"><h4>${icon('columns')} 差异研判</h4>${badge(b.abstained?'暂不判断':'规则结论',b.abstained?'orange':'blue')}</div>
    <dl>${facts.map(([key,title])=>`<div class="cai-fact" data-fact="${key}">
      <dt>${title}</dt><dd>${esc(b[key].text)} ${tags(d,b[key])}</dd></div>`).join('')}</dl>
    ${b.followup.length?comparison(d,true):''}${comparison(d,false)}
  </section>
  <section class="cai-draft">
    <div class="cai-line"><h4>${esc(b.draft.title)}</h4>${latest&&d.can_copy?copyButton('draft','复制草稿'):''}</div>
    <p>${esc(b.draft.text)} ${tags(d,b.draft)}</p>
    <small>本地生成，未提交。请核对原件后自行决定是否采用。</small>
  </section>`;
}
function copyText(d,action){
  const b=d.brief;
  const cited=c=>c.text+' ['+c.refs.join('、')+']';
  const header=kinds[d.kind]+' #'+d.id.slice(0,8);
  if(action==='draft')return b.draft.title+' · '+header+'（未提交）\n'+cited(b.draft);
  const lines=['只读核查 · '+header,'当前状态 · '+d.status];
  if(b){
    for(const [key,label] of [['risk','风险判断'],['stage','办理阶段'],['evidence','证据状态'],['human','人工确认']])
      lines.push(label+' · '+cited(b[key]));
    if(b.followup.length)lines.push('成因线索 · '+cited(b.clue));
  }
  lines.push('核查依据',...d.refs.map(r=>r.ref+'  #'+r.path));
  return lines.join('\n');
}
function answerCard(turn,latest=false){
  const {answer:d,question,suggestion}=turn;
  const showOwner=d.owner!==d.answer&&!d.answer.includes(d.owner);
  return `<article class="cai-answer">
    <div class="cai-line"><h3>${esc(question)}</h3>${badge('本地核查','outline')}</div>
    <p class="cai-conclusion">${esc(d.answer)}</p>
    ${showOwner?`<p class="cai-owner">${icon('users')}${esc(d.owner)}</p>`:''}
    ${briefCard(d,latest)}
    <section class="cai-refs"><div class="cai-line"><h4>核查依据 <small>点击引用，打开原记录</small></h4>
      ${latest&&d.can_copy?copyButton('copy','复制上下文'):''}</div>${citations(d.refs)}
      ${latest?`<small>${d.can_copy?'仅复制核查摘要与本地引用，不含问题、报告原文和模型建议。':'当前账号没有导出权限，仅可在此核对。'}</small>`:''}</section>
    <dl class="cai-checks">
      ${d.intent==='counter'?'':`<div><dt>反证与限制</dt><dd>${esc(d.counter)}</dd></div>`}
      ${d.intent==='gap'?'':`<div><dt>证据缺口</dt><dd>${d.gaps.map(g=>esc(g)).join(' ')}</dd></div>`}
    </dl>
    <section class="cai-step"><h4>${icon('arrow')}下一步动作预览</h4><p>${esc(d.next_step)}</p>
      <small>仅供人工核对，未执行任何操作。</small></section>
    ${suggestion?`<section class="cai-suggestion"><h4>模型复核建议 · ${esc(turn.model)}</h4>
      <p>${esc(suggestion.text)}</p>${citations(suggestion.refs.map(ref=>d.refs.find(r=>r.ref===ref)))}
      <small>引用已校验，建议仍需人工复核。</small></section>`:''}
  </article>`;
}

function modelPanel(d){
  if(!d.profiles.length)return `<p class="cai-notice">${icon('shield')}${esc(d.notice)}</p>`;
  return `<section class="cai-model"><div class="cai-line">
      <label>复核方式<select id="cai-model"><option value="">仅本地规则</option>
        ${d.profiles.map(p=>`<option value="${esc(p.id)}">${esc(p.name)} · ${esc(p.model)}</option>`).join('')}
      </select></label><button type="button" class="button small" data-cai="preview" disabled>预览发送字段</button>
    </div><small>可选模型只对本轮脱敏事实建议复核重点。确认前不会发送。</small></section>`;
}

function confirmation(p){
  return `<section class="cai-confirm">
    <h3>确认本次模型复核</h3>
    <p>接收方 <strong>${esc(p.endpoint)}/chat/completions</strong></p>
    <p>模型 ${esc(p.model)} · 非流式 · 超时 ${esc(p.timeout)} 秒 · 不重试</p>
    <p>只发送下列指令、分类事实和复核选项。问题原文、对话历史、经办人、业务编号、地址及原始证据均留在本地。</p>
    <h4>模型参数</h4><pre>${esc(JSON.stringify(p.parameters,null,2))}</pre>
    <h4>系统指令</h4><p>${esc(p.instructions)}</p>
    <h4>脱敏字段</h4><pre id="cai-packet">${esc(JSON.stringify(p.packet,null,2))}</pre>
    <label class="check"><input type="checkbox" id="cai-consent">我确认仅本次发送上述内容至该模型服务</label>
    <div class="actions"><button type="button" class="button" data-cai="back">取消</button>
      <button type="button" class="button primary" data-cai="send" disabled>确认并发送一次</button></div>
  </section>`;
}

export function createContextAI({state,api,modal,closeModal,toast,route,accessKey}){
  let active;
  function reset(){
    const view=active;
    if(!view)return;
    active=null;
    view.request?.abort();
    view.dialog.close();
    view.dialog.remove();
    if(view.trigger?.isConnected)view.trigger.focus({preventScroll:true});
  }
  function validView(view){
    if(active!==view||!view.dialog.open)return false;
    if(view.access!==accessKey()||view.version!==state.routeVersion||view.hash!==location.hash||
        view.origin!==JSON.stringify(currentItem())){
      reset();
      return false;
    }
    return true;
  }
  async function checkSession(view){
    if(!state.account)return true;
    const latest=await api('/api/bootstrap');
    if(!validView(view))return false;
    if(view.access===accessKey(latest))return true;
    reset();
    toast('账号、权限或数据源已变化，请刷新工作区。',true);
    return false;
  }
  window.addEventListener('focus',()=>{
    const view=active;
    if(view&&state.account)checkSession(view).catch(error=>{
      if(active===view){reset();toast(error.message,true)}
    });
  });
  // Buttons are inserted only after the underlying drawer has mounted its record.
  // Replacing its footer (e.g. next repair) discards the old entry automatically.
  function mount(){
    if(active)validView(active);
    const peek=preview();
    if(!peek?.item||!peek.slot||peek.slot.querySelector('.cai-open'))return;
    const btn=document.createElement('button');
    btn.type='button';
    btn.className='button small cai-open';
    btn.setAttribute('aria-haspopup','dialog');
    btn.innerHTML=icon('agent')+'AI 调查助手';
    btn.onclick=()=>open(btn);
    peek.slot.append(btn);
  }
  const observer=new MutationObserver(mount);
  for(const root of [byId('main'),byId('dialog')]){
    if(root)observer.observe(root,{childList:true,subtree:true,attributes:true,attributeFilter:['open','aria-pressed','href']});
  }
  mount();

  function render(view,focus){
    const {dialog,item,turns,pending,kind}=view;
    const last=turns[0];
    const board=dialog.querySelector('.cai-body');
    const footer=dialog.querySelector('.cai-footer');
    const head=dialog.querySelector('.cai-context');
    const d=last?.answer;
    head.innerHTML=item&&d?`<div class="cai-line"><div class="cai-label">${esc(kinds[item.kind])} · #${item.id.slice(0,8)} ${badge(esc(d.status),'blue')}</div>
        <button type="button" class="button small ghost" data-cai="switch">切换对象</button></div>
      <h3>${esc(d.title||kinds[item.kind])}</h3>`:'<h3>选择当前来源的授权对象</h3>';
    head.querySelector('[data-cai=switch]')?.toggleAttribute('disabled',!!pending);
    footer.replaceChildren();
    footer.hidden=true;
    if(pending){
      board.innerHTML=confirmation(pending);
    }else if(!item){
      board.innerHTML=`<form id="cai-picker" autocomplete="off">
        <select aria-label="对象类型" name="kind">${Object.entries(kinds).map(([k,v])=>
          `<option value="${k}" ${kind===k?'selected':''}>${v}</option>`).join('')}</select>
        <input type="search" name="q" aria-label="搜索对象" maxlength="120" placeholder="搜索标题或编号" value="${esc(view.q)}">
        <button type="submit" class="button small">搜索</button></form>
        <div class="cai-results"></div>`;
      const data=view.list;
      if(data)board.querySelector('.cai-results').innerHTML=`
        <small>${data.truncated?'结果已截取，请细化搜索。':''}${data.gaps.map(esc).join(' ')}</small>
        ${data.items.map((o,i)=>`<button type="button" class="cai-pick" data-pick="${i}">
          <span><strong>${esc(o.title)}</strong><small>${esc(o.subtitle)}</small></span>${icon('chevron')}</button>`).join('')||
        '<p class="cai-empty">暂无匹配的授权对象，请切换类型或调整搜索词。</p>'}`;
    }else if(d){
      board.innerHTML=answerCard(last,true)+modelPanel(d)+(turns.length>1?`<details class="cai-history">
        <summary>此前追问 · ${turns.length-1} 轮</summary>${turns.slice(1).map(turn=>answerCard(turn)).join('')}</details>`:'');
      const questions=[item.kind==='incident'?'有哪些外连？':'谁在经办？','有哪些反证？','还缺什么证据？','下一步怎么做？'];
      if(item.kind==='repair'&&last.question!==topics.repair)questions.unshift(topics.repair);
      if(d.brief)questions.unshift('对照复测差异','起草复核意见','复发原因线索');
      footer.hidden=false;
      footer.innerHTML=`<div class="cai-chips">${questions.map(q=>`<button type="button" data-question="${q}">${q}</button>`).join('')}</div>
        <form id="cai-ask" autocomplete="off"><input name="question" required maxlength="300" spellcheck="false" aria-label="追问当前对象" placeholder="继续追问当前对象…">
          <button class="button primary" type="submit">只读提问</button></form>`;
    }else board.replaceChildren();
    board.scrollTop=0;
    view.focus=focus;
  }

  async function run(view,action,body){
    if(view.busy||!validView(view))return;
    const {dialog}=view;
    const error=dialog.querySelector('.cai-error'),status=dialog.querySelector('.cai-progress');
    const inputs=dialog.querySelector('fieldset');
    view.busy=true;
    inputs.disabled=true;
    dialog.setAttribute('aria-busy','true');
    error.textContent='';
    status.textContent=action==='ai'?'正在进行单次模型复核…':action==='preview'?'正在核对发送范围…':'正在核对当前授权与来源…';
    const stop=dialog.querySelector('[data-cai=stop]');
    const request=view.request=action==='ai'?new AbortController():null;
    stop.hidden=!request;
    const post=(name,values)=>api('/api/context_ai/'+name,{scope:view.scope,...values},request?.signal);
    const last=view.turns[0];
    try{
      if(!await checkSession(view)||!validView(view))return;
      if(request?.signal.aborted)throw Error('已终止请求。');
      if(action==='list'){
        const data=await post('list',{kind:view.kind,q:view.q});
        if(!validView(view))return;
        checkWorkspace(state,data.scope,data.actor);
        if(data.scope!==view.scope||data.items.some(i=>i.kind!==view.kind||!valid(i.id)))throw Error('对象列表已变化，请重新选择。');
        view.list=data;
        render(view,'[name=q]');
      }else if(['ask','jump','draft','copy'].includes(action)){
        const data=await post('ask',body);
        if(!validView(view))return;
        checkWorkspace(state,data.scope,data.actor);
        if(data.scope!==view.scope||data.id!==body.id||data.kind!==body.kind||!validSources(data)||
            body.basis&&body.basis!==data.basis)
          throw Object.assign(Error('对象或引用已变化，请重新选择。'),{status:409});
        if(action==='copy'||action==='draft'){
          if(!data.can_copy||!last.answer.can_copy||action==='draft'&&!data.brief||
              JSON.stringify(data.brief)!==JSON.stringify(last.answer.brief))
            throw Object.assign(Error('复制权限或依据已变化，请重新核查。'),{status:409});
          try{
            await navigator.clipboard.writeText(copyText(data,action));
          }catch{
            throw Error('无法写入剪贴板，请检查浏览器权限或手动选择文字。');
          }
          if(validView(view))dialog.querySelector('[data-cai='+action+']').textContent=action==='draft'?'草稿已复制':'上下文已复制';
          return;
        }
        if(action==='jump'){
          const path=data.refs.find(r=>r.ref===view.jump.ref)?.path;
          if(!path||path!==view.jump.path)throw Error('引用不可用，请重新核对。');
          reset();
          if(byId('dialog')?.open)closeModal();
          if(location.hash==='#'+path)await route();
          else location.hash=path;
          return;
        }
        view.list=null;
        view.item={kind:data.kind,id:data.id};
        view.turns.unshift({answer:data,question:body.question,body:{...body,basis:data.basis}});
        view.turns.length=Math.min(view.turns.length,8);
        render(view,'[name=question]');
      }else if(action==='preview'){
        const profile=dialog.querySelector('#cai-model').value;
        if(!profile||!last.answer.profiles.some(p=>p.id===profile))throw Error('请先选择可用模型。');
        const result=await post('preview',{...last.body,profile});
        if(!validView(view))return;
        if(!result.masked||result.model_id!==profile||!result.ticket||!result.digest)throw Error('预览无效，请重试。');
        view.pending=result;
        render(view,'[data-cai=back]');
      }else if(action==='ai'){
        const p=view.pending;
        if(!p||!dialog.querySelector('#cai-consent').checked)throw Error('请核对并确认本次发送内容。');
        view.pending=null;
        delete last.suggestion;
        delete last.model;
        const result=await post('ai',{...last.body,profile:p.model_id,approval:{ticket:p.ticket,digest:p.digest,consent:true}});
        if(!validView(view))return;
        if(request.signal.aborted)throw Error('已终止请求。');
        if(!result.references_valid||result.model!==p.model||!result.suggestion?.refs?.length||
            !result.suggestion.refs.every(ref=>last.answer.refs.some(r=>r.ref===ref))||!p.packet.options.some(o=>o.code===result.suggestion?.code&&o.text===result.suggestion.text&&
            JSON.stringify(o.refs)===JSON.stringify(result.suggestion.refs)))throw Error('模型引用无效，已保留本地核查。');
        Object.assign(last,{suggestion:result.suggestion,model:result.model});
        render(view,'[name=question]');
        dialog.querySelector('.cai-suggestion').scrollIntoView({block:'nearest'});
      }
    }catch(e){
      if(!validView(view))return;
      if([401,403,404,409].includes(e.status)||!last){
        view.pending=view.item=view.list=null;
        view.turns=[];
        render(view,'[name=q]');
      }else if(action==='ai'){
        view.pending=null;
        render(view,'[name=question]');
      }
      error.textContent=request?.signal.aborted?'已终止等待，保留本地核查。已发送的内容无法撤回。':e.message;
    }finally{
      if(validView(view)){
        view.request=null;
        stop.hidden=true;
        view.busy=false;
        status.textContent='';
        inputs.disabled=false;
        dialog.removeAttribute('aria-busy');
        if(view.focus)dialog.querySelector(view.focus)?.focus({preventScroll:true});
        view.focus=null;
      }
    }
  }

  function open(trigger){
    reset();
    const item=currentItem(),dialog=document.createElement('dialog');
    const kind=item?.kind||({repairs:'repair',vulns:'vuln',desk:'desk',inbox:'inbox',recurrences:'recurrence'}[location.hash.slice(1).split('/')[0]]||'incident');
    const view=active={dialog,trigger,item,kind,turns:[],scope:source(state),version:state.routeVersion,hash:location.hash,
      origin:JSON.stringify(item),access:accessKey(),q:''};
    dialog.id='cai-dialog';
    dialog.setAttribute('aria-labelledby','cai-title');
    dialog.innerHTML=`<header class="cai-line"><h2 id="cai-title">${icon('agent')} AI 调查助手</h2>
        <span>只读 · 本次对话</span><button type="button" class="button small" data-cai="stop" hidden>终止请求</button><button type="button" class="close-button" aria-label="关闭调查助手" data-cai="close" autofocus>×</button>
      </header><fieldset><section class="cai-context"></section><p class="cai-error" role="alert"></p>
        <p class="cai-progress" role="status"></p><div class="cai-body"></div><div class="cai-footer" hidden></div></fieldset>`;
    dialog.oncancel=e=>{e.preventDefault();reset()};
    dialog.onclose=()=>{if(active===view)reset()};
    dialog.onkeydown=e=>e.stopPropagation();
    dialog.onsubmit=e=>{
      e.preventDefault();e.stopPropagation();
      if(view.busy||!validView(view))return;
      if(e.target.id==='cai-picker'){
        view.q=e.target.elements.q.value.trim();
        run(view,'list');
      }else if(e.target.id==='cai-ask'){
        run(view,'ask',{...view.turns[0].body,question:e.target.elements.question.value.trim()});
      }
    };
    dialog.onchange=e=>{
      if(view.busy||!validView(view))return;
      if(e.target.name==='kind'){
        view.kind=e.target.value;view.q='';view.list=null;
        render(view);run(view,'list');
      }
      if(e.target.id==='cai-model')dialog.querySelector('[data-cai=preview]').disabled=!e.target.value;
      if(e.target.id==='cai-consent')dialog.querySelector('[data-cai=send]').disabled=!e.target.checked;
    };
    dialog.onclick=e=>{
      const button=e.target.closest('button,a');
      if(!button)return;
      const {cai,pick,question,ref}=button.dataset;
      if(ref)e.preventDefault();
      if(cai==='close')return reset();
      if(cai==='stop')return view.request?.abort();
      if(view.busy||!validView(view))return;
      if(pick!=null){
        const {id,kind}=view.list.items[Number(pick)];
        return run(view,'ask',{kind,id,question:topics[kind]});
      }
      if(ref){
        const record=view.turns[0].answer.refs.find(r=>r.ref===ref&&'#'+r.path===button.getAttribute('href'));
        if(record){view.jump=record;run(view,'jump',view.turns[0].body)}
      }
      if(cai==='copy'||cai==='draft')return run(view,cai,view.turns[0].body);
      if(cai==='switch'){
        view.kind=view.item.kind;view.item=null;view.turns=[];view.q='';
        render(view);run(view,'list');
      }
      if(question)run(view,'ask',{...view.turns[0].body,question});
      if(cai==='preview'||cai==='send')run(view,cai==='send'?'ai':'preview');
      if(cai==='back'){
        view.pending=null;
        render(view);
        dialog.querySelector('#cai-model').focus({preventScroll:true});
      }
    };
    document.body.append(dialog);
    dialog.showModal();
    render(view);
    if(state.identity?.roles?.includes('auditor')||(state.account&&!state.permissions?.includes('investigate'))){
      dialog.querySelector('fieldset').innerHTML='<p class="cai-error" role="alert">当前账号没有调查权限，无法读取调查上下文。</p>';
      return;
    }
    if(item)run(view,'ask',{...item,question:topics[item.kind]});
    else run(view,'list');
  }
  return {open,reset};
}
