import {badge,esc,icon,localInput,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const strings=a=>Array.isArray(a)&&a.every(t=>typeof t==='string');
const workspace=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity?.actor,s.identity?.roles,
  s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const labels={total:'全部条目',draft:'草稿',pending:'待复核',rejected:'已驳回',published:'已发布',expired:'已过期',retired:'已停用'};
const tones={draft:'outline',pending:'orange',rejected:'red',published:'green',expired:'red',retired:'outline'};
const actions={create:'新建条目',revise:'修订条目',submit:'提交复核',approve:'通过并发布',reject:'驳回',retire:'停用条目'};
const after={create:'draft',revise:'draft',submit:'pending',approve:'published',reject:'rejected',retire:'retired'};
const operations={draft:['revise','submit'],pending:['reject','approve'],rejected:['revise'],published:['retire','revise'],retired:[]};
const reasons={title:'标题',category:'分类',tags:'标签',tag:'标签',situation:'适用场景',steps:'核对步骤',references:'来源编号'};
const limit=10;
const date=t=>positive(t)?esc(stamp(t)):'—';
const version=r=>r.version?(['published','retired'].includes(r.state)?'v':'上版 v')+r.version:'未发布';
const validContent=r=>positive(r?.expires)&&r.expires<1e10&&strings([r.title,r.category,r.situation])&&
  [r.tags,r.steps,r.references].every(strings);
const clip=text=>`<span class="kbv-clip" title="${esc(text)}">${esc(text)}</span>`;
const button=(action,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="kbv-${action}" ${attrs}>${text}</button>`;
const submitButton=text=>`<button type="submit" class="button primary">${text}</button>`;
const errorSlot='<div class="kbv-error" role="alert"></div>';
const cancel=button('dismiss','取消');
const refresh=button('refresh',icon('refresh'),'','aria-label="刷新条目" title="刷新条目"');
const back='<a class="button small" href="#runbooks">返回条目库</a>';
const memory='<a class="button small" href="#memory">案例知识库</a>';
const empty=(title,body)=>`<div class="kbv-empty">${icon('memory')}<h3>${title}</h3><p>${body}</p></div>`;
const chips=values=>`<div class="actions kbv-tags">${values.map(s=>badge(s,'outline')).join('')}</div>`;

function checkCard(r,actor){
  if(!validId(r?.id)||r.owner!==actor||!positive(r.rev)||!Number.isSafeInteger(r.version)||r.version<0||
      typeof r.state!=='string'||!Object.hasOwn(operations,r.state)||!validContent(r)||
      !Array.isArray(r.history)||r.history.some(e=>e?.actor!==actor||!positive(e.at)||!strings([e.action,e.note]))||
      !Array.isArray(r.versions)||r.versions.some(v=>!positive(v?.version)||!validContent(v)||
        (v.owner!==undefined&&v.owner!==actor)))
    throw Error('无法核对个人知识条目，请刷新后重试。');
}
function download(markdown,r){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('没有可导出的内容。');
  const link=document.createElement('a');
  link.download=`TraceLens-runbook-${r.id.slice(0,8)}-v${r.version}.md`;
  link.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

export function createRunbooks({state,api,modal,closeModal,toast,route}){
  let epoch=0,routeVersion,context,board,item,loadedAt,timer,saving,dialogForm;
  let filter,page,hits,query,searchId=0;
  const current=n=>n===epoch&&routeVersion===state.routeVersion;
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  const expired=r=>r.expires<=now();
  const stateOf=r=>r.state==='published'&&expired(r)?'expired':r.state;
  const status=r=>{const key=stateOf(r);return badge(labels[key],tones[key])};
  const can=p=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(p));
  const manage=()=>board.can_manage===true&&can('investigate');
  const canExport=()=>item&&stateOf(item)==='published'&&board.can_export===true&&can('export');
  const allowed=action=>manage()&&(action==='create'?!item:item&&operations[item.state].includes(action)&&
    (!['approve','submit'].includes(action)||!expired(item)));
  const mount=html=>{$('kbv-board').innerHTML=html};
  function check(data){
    if(context!==workspace(state)||typeof data?.scope!=='string'||!data.actor||data.team!==!!state.account||
        data.demo!==(state.config.mode==='demo'))throw Error('工作区已切换，请刷新后重试。');
    checkWorkspace(state,data.scope,data.actor);
  }
  function active(n){
    if(!current(n)||!board)return false;
    try{check(board);return true}
    catch(error){destroy();toast(error.message,true);return false}
  }
  function heading(title,tools){
    return `<div class="kbv-line kbv-head"><div><div class="actions"><h1>${title}</h1>
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>由本人复核，发布后仅在当前个人工作区可用，不会共享给其他成员。</p></div>
      <div class="actions"><a class="button small" href="#curation">团队知识共享</a>${tools}</div></div>`;
  }
  // Use server time. Expiry changes availability, never the saved workflow state.
  function watchExpiry(){
    clearTimeout(timer);
    const n=epoch,t=now(),rows=item?[item]:board.items;
    let next=Infinity;
    for(const r of rows)if(r.expires>t&&r.state!=='retired')next=Math.min(next,r.expires);
    if(!Number.isFinite(next))return;
    timer=setTimeout(()=>{
      if(!active(n))return;
      if(item)detail();else listRows();
      watchExpiry();
    },Math.min(2147483647,(next-t)*1000));
  }

  function list(){
    const tools=refresh+memory+(manage()?button('create',icon('plus')+'新建条目','primary'):'');
    const search=manage()?`<form id="kbv-search" class="panel" autocomplete="off">
      <div class="kbv-search-main"><div><h2>查找可用知识</h2><small>仅查找已发布且未过期的版本</small></div>
        <label>${icon('search')}<input type="search" name="q" aria-label="查找可用知识" maxlength="256"
          placeholder="输入关键词或 #标签，留空查看全部有效条目"></label>
        ${submitButton('查找')}${button('reset','重置','ghost')}</div>${errorSlot}</form>`:'';
    const categories=[...new Set(board.items.map(r=>r.category))].sort((a,b)=>a.localeCompare(b,'zh-CN'));
    mount(heading('知识条目库',tools)+search+`
      <section class="panel kbv-list">
        <div class="kbv-line kbv-tools"><h2 id="kbv-heading" aria-live="polite"></h2>
          <select id="kbv-category" aria-label="筛选分类"><option value="">全部分类</option>
            ${categories.map(c=>`<option value="${esc(c)}">${esc(c)}</option>`).join('')}</select></div>
        <div id="kbv-states" role="group" aria-label="按条目状态筛选"></div>
        <div id="kbv-rows"></div></section>`);
    $('kbv-category').addEventListener('change',()=>{if(active(epoch)){page=1;listRows()}});
    $('kbv-search')?.elements.q.addEventListener('input',()=>{
      if(!active(epoch))return;
      searchId++;
      $('kbv-search').querySelector('.kbv-error').textContent='';
      if(hits){hits=null;page=1;listRows()}
    });
    listRows();
  }
  function row(r,hit){
    const href='#runbooks/detail/'+r.id;
    const match=hit?`<div class="kbv-match">命中依据　${esc(hit.matched.map(m=>Object.hasOwn(reasons,m)?reasons[m]:m).join('、')||'全部有效条目')}
        <span>得分 ${hit.score}</span></div>`:'';
    return `<tr><td><a class="kbv-title" href="${href}">${clip(r.title)}</a><small>${clip(hit?hit.summary:r.situation)}</small>${match}</td>
      <td>${clip(r.category)}<small>${clip(r.tags.join(' · ')||'无标签')}</small></td>
      <td>${status(r)}<small>${version(r)}</small></td>
      <td>${date(r.expires)}<small>${clip(r.references.join('、')||'无编号')}</small></td>
      <td><a href="${href}" aria-label="查看 ${esc(r.title)} 的详情">详情 ${icon('chevron')}</a></td></tr>`;
  }
  function listRows(){
    const category=$('kbv-category').value;
    const counts=Object.fromEntries(Object.keys(labels).map(k=>[k,0]));
    const rows=(hits||board.items.map(card=>({card}))).filter(({card})=>{
      const key=stateOf(card);
      counts.total++;counts[key]++;
      return (hits?key==='published':filter==='total'||key===filter)&&(!category||category===card.category);
    });
    $('kbv-heading').textContent=hits?(query?`“${query}” 的查找结果`:'全部有效条目'):'我的条目';
    $('kbv-states').innerHTML=hits?button('reset','返回全部条目','ghost'):
      Object.entries(labels).map(([key,name])=>`<button type="button" data-action="kbv-filter" data-key="${key}"
        aria-pressed="${key===filter}">${name}<b>${counts[key]}</b></button>`).join('');
    const pages=Math.max(1,Math.ceil(rows.length/limit));
    page=Math.min(pages,Math.max(1,page));
    $('kbv-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="kbv-table" aria-label="个人知识条目">
      <thead><tr><th>条目 / ${hits?'命中摘要':'适用场景'}</th><th>分类 / 标签</th><th>状态 / 版本</th><th>有效期至 / 来源编号</th><th>操作</th></tr></thead>
      <tbody>${rows.slice((page-1)*limit,page*limit).map(({card,hit})=>row(card,hit)).join('')}</tbody></table></div>
      <div class="kbv-line kbv-pager"><span role="status">共 ${rows.length} 条</span><div class="actions">
        ${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}${button('next','下一页','',page===pages?'disabled':'')}</div></div>`:
      hits?empty('未找到可用知识','请调整关键词或分类。过期、未发布和已停用的版本不参与查找。'):
      board.items.length?empty('没有符合条件的条目','请切换状态或分类筛选。'):
      empty('还没有知识条目',manage()?'新建条目，整理脱敏的经验和依据编号，再提交给本人复核。'+
        (board.demo?'可在新建时填入演练示例。':''):'当前账号只能查看已有条目。');
  }
  async function search(form,q){
    const n=epoch,seq=++searchId,slot=form.querySelector('.kbv-error');
    const relevant=()=>active(n)&&seq===searchId&&form.isConnected;
    slot.textContent='';
    try{
      const result=await api('/api/runbooks/search',{scope:board.scope,q});
      if(!relevant())return;
      const known=new Map(board.items.map(r=>[r.id,r]));
      hits=result.items.map(hit=>{
        const card=known.get(hit.id);
        if(!card||card.state!=='published'||hit.version!==card.version||hit.title!==card.title||
            hit.category!==card.category||!strings(hit.matched)||!Number.isSafeInteger(hit.score)||typeof hit.summary!=='string')
          throw Error('条目已变化，请刷新后重新查找。');
        known.delete(hit.id);
        return {card,hit};
      });
      query=q;page=1;listRows();
    }catch(error){if(relevant())slot.textContent=error.message}
  }

  function content(r){
    return `<div class="actions"><b>${esc(r.category)}</b>${chips(r.tags)}</div>
      <section><h3>适用场景</h3><p>${esc(r.situation)}</p></section>
      <section><h3>核对步骤</h3><ol class="kbv-steps">${r.steps.map(s=>`<li>${esc(s)}</li>`).join('')}</ol></section>
      <section><h3>来源编号</h3>${chips(r.references)}</section>`;
  }
  function detail(){
    const r=item;
    const tools=back+refresh+(canExport()?button('export',icon('download')+'导出 Markdown'):'');
    const controls=operations[r.state].filter(allowed).map(a=>button(a,a==='revise'&&r.state==='draft'?'编辑草稿':actions[a],
      ['submit','approve'].includes(a)||a==='revise'&&r.state!=='draft'?'primary':'')).join('');
    const hint=r.state==='retired'?'已停用，仅保留记录供追溯。':expired(r)?
      (r.state==='pending'?'有效期已过，请先驳回，再修订期限并重新提交。':'有效期已过，请修订并重新复核。'):{
        draft:'草稿不会出现在查找结果中。核对内容和来源后，提交给本人复核。',
        pending:'请本人确认场景、步骤和来源仍然适用，再决定是否发布。',
        rejected:'请根据复核记录中的驳回意见修订，再次提交复核。',
        published:'当前版本可用于查找。修订后须重新复核。'
      }[r.state];
    const versions=[...r.versions].reverse().map(v=>`<details><summary>v${v.version} · ${esc(v.title)}</summary>
      <div class="kbv-content"><small>历史版本，仅供追溯 · 发布于 ${date(v.published)} · 原有效期至 ${date(v.expires)}</small>${content(v)}</div></details>`).join('');
    const log=[...r.history].reverse().map(e=>`<li>
      <div class="kbv-line"><b>${Object.hasOwn(actions,e.action)?actions[e.action]:'记录更新'}</b><small>${date(e.at)}</small></div>
      <small>${esc(e.actor)}</small>${e.note?`<p>${esc(e.note)}</p>`:''}</li>`).join('');
    mount(heading('知识条目详情',tools)+`<div class="kbv-columns">
      <div class="kbv-stack">
        <article class="panel kbv-card">
          <div class="actions">${status(r)}<h2>${esc(r.title)}</h2>${badge(version(r))}</div>
          <div class="kbv-line kbv-meta"><small title="${r.id}">#${r.id.slice(0,8)} · ${esc(r.owner)}</small>
            <span>${icon('clock')} 有效期至 ${date(r.expires)}（本机时间）</span></div>
          <div class="kbv-content">${content(r)}</div>
        </article>
        <section class="panel kbv-card kbv-versions"><h2>历史版本</h2>${versions||'<small>暂无历史发布版本</small>'}</section>
      </div>
      <div class="kbv-stack">
        <section class="panel kbv-card"><h2>本人复核</h2>
          <p class="${expired(r)&&r.state!=='retired'?'kbv-warning':''}">${hint}</p>
          ${controls?`<div class="actions">${controls}</div>`:''}</section>
        <section class="panel kbv-card"><h2>操作记录</h2><ol class="kbv-log">${log}</ol></section>
      </div></div>`);
  }
  function editor(){
    const r=item;
    const categories=[...new Set(board.items.map(r=>r.category))];
    return `<div class="kbv-line full"><p>仅填写脱敏要点和内部编号。请勿输入链接、凭据、命令或代码。</p>
        ${board.demo&&!r?button('demo','填入演练示例'):''}</div>
      <label class="field full">标题<input name="title" required maxlength="120" value="${esc(r?.title)}" placeholder="简要描述可复用的判断方法"></label>
      <label class="field">分类<input name="category" required maxlength="40" list="kbv-categories" value="${esc(r?.category)}" placeholder="例如 记录核对"></label>
      <datalist id="kbv-categories">${categories.map(c=>`<option value="${esc(c)}"></option>`).join('')}</datalist>
      <label class="field">标签（选填，逗号分隔，最多 12 个）<input name="tags" maxlength="420" value="${esc(r?.tags.join('，'))}" placeholder="例如 交接，复核"></label>
      <label class="field full">适用场景<textarea name="situation" rows="2" required maxlength="1000" placeholder="在什么情况下使用，有哪些前提">${esc(r?.situation)}</textarea></label>
      <label class="field full">核对步骤（每行一步，最多 20 步）<textarea name="steps" rows="3" required maxlength="10020" placeholder="记录人工核对的顺序和判断依据">${esc(r?.steps.join('\n'))}</textarea></label>
      <label class="field">来源编号（逗号分隔，最多 20 个）<input name="references" required maxlength="1320" value="${esc(r?.references.join('，'))}" placeholder="例如 CASE-042，OPS-103"></label>
      <label class="field">有效期至（本机时间）<input type="datetime-local" name="expires" required
        value="${localInput(r?.expires??now()+30*86400)}" min="${localInput(now())}"></label>
      ${r?`<label class="field full">修订说明<input name="note" required maxlength="500" placeholder="概括修订内容及原因"></label>
        ${r.state==='published'?'<p class="kbv-warning full">保存后将转为草稿。原发布版本保留在历史版本中，重新发布前不可查找或导出。</p>':''}`:''}`;
  }
  function review(action){
    const hints={submit:'提交后进入本人复核，尚未发布。',approve:'发布后仅本人可查找此版本，超过有效期需重新复核。',
      reject:'驳回后可修订条目，重新提交复核。',retire:'停用后无法再查找或导出，仍可查看历史记录。'};
    return `<div class="actions">${status(item)}<b>${esc(item.title)}</b></div>
      <p>${hints[action]}</p>
      <label class="field">${action==='reject'?'驳回原因':'操作说明'}
        <textarea name="note" required maxlength="500" rows="3" placeholder="简要记录本次判断的依据"></textarea></label>
      <label class="check"><input type="checkbox" required name="confirm">我已核对条目和来源，确认${actions[action]}。</label>`;
  }
  function ask(action){
    const editing=action==='create'||action==='revise';
    const title=action==='revise'&&item.state==='draft'?'编辑草稿':actions[action];
    modal(title,`<form class="kbv-modal ${editing?'kbv-editor':''}" autocomplete="off" id="kbv-${action}" data-id="${item?.id||''}" data-rev="${item?.rev||''}">
      ${editing?editor():review(action)}${errorSlot}
      <div class="actions full">${cancel}${submitButton(editing?'保存草稿':'确认'+title)}</div></form>`);
    const form=dialogForm=$('kbv-'+action);
    form.closest('dialog').addEventListener('close',()=>{
      form.remove();
      if(dialogForm===form)dialogForm=null;
    },{once:true});
    (form.elements.namedItem('title')||form.elements.note).focus();
  }
  function fillDemo(){
    const fields=dialogForm.elements;
    if(['title','category','tags','situation','steps','references'].some(k=>fields.namedItem(k).value.trim())){
      dialogForm.querySelector('.kbv-error').textContent='请先清空已填写的内容，再填入演练示例。';
      return;
    }
    const sample={title:'值班交接记录核对',category:'记录核对',tags:'交接，复核',
      situation:'交接摘要和原始记录的结论不一致时，核对已有的脱敏记录。',
      steps:'对照两份记录的时间范围和来源编号。\n标记结论差异，记录需要补充的依据。\n复核一致后注明判断依据。',
      references:'CASE-042，OPS-103',expires:localInput(now()+30*86400)};
    for(const [k,v] of Object.entries(sample))fields.namedItem(k).value=v;
    dialogForm.querySelector('.kbv-error').textContent='';
    fields.namedItem('title').focus();
  }
  function payload(action,v,form){
    const body={scope:board.scope};
    if(item){
      if(form.dataset.id!==item.id||Number(form.dataset.rev)!==item.rev)throw Error('条目已变化，请刷新后重试。');
      if(!v.note.trim()||/[\r\n]/.test(v.note.trim()))throw Error('请用一行文字填写操作说明。');
      Object.assign(body,{id:item.id,rev:item.rev,note:v.note.trim()});
    }
    if(action==='create'||action==='revise'){
      const split=(s,re=/[,，、\n]/)=>s.split(re).map(x=>x.trim()).filter(Boolean);
      const expires=item&&v.expires===localInput(item.expires)?item.expires:Date.parse(v.expires)/1000;
      if(!positive(expires)||expires<=now())throw Error('请设置晚于当前时间的有效期。');
      if(expires>=1e10)throw Error('有效期超出支持范围，请调整日期。');
      const tags=item&&v.tags===item.tags.join('，')?item.tags:split(v.tags);
      Object.assign(body,{title:v.title.trim(),category:v.category.trim(),tags,situation:v.situation.trim(),
        steps:split(v.steps,/\n/),references:split(v.references),expires});
      if(!body.title||!body.category||!body.situation||!body.steps.length||!body.references.length)
        throw Error('请补全标题、分类、场景、核对步骤和来源编号。');
      if(/[\r\n]/.test(body.situation))throw Error('请将适用场景写成一段，不要换行。');
      if(body.tags.length>12||body.tags.some(s=>s.length>32))throw Error('最多填写 12 个标签，每个不超过 32 字。');
      if(body.steps.length>20||body.steps.some(s=>s.length>500))throw Error('最多填写 20 步，每步不超过 500 字。');
      if(body.references.length>20||body.references.some(s=>!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(s)))
        throw Error('请填写最多 20 个内部编号。每个编号以字母或数字开头，只含字母、数字、短横线和下划线，最长 64 字。');
    }else{
      if(!form.elements.confirm.checked)throw Error('请核对并确认本次操作。');
      body.confirm=true;
    }
    return body;
  }

  async function exportCard(){
    const n=epoch,r=item;
    saving=true;
    try{
      const result=await api('/api/runbooks/export',{scope:board.scope,id:r.id,rev:r.rev});
      if(!active(n))return;
      if(!canExport())throw Error('条目已过期，请重新复核。');
      download(result.markdown,r);
    }catch(error){if(active(n))toast(error.message,true)}
    finally{if(current(n))saving=false}
  }
  function click(btn){
    if(!btn.isConnected||!active(epoch)||saving)return;
    const name=btn.dataset.action.slice(4);
    if(dialogForm?.contains(btn)){
      if(name==='dismiss')return closeModal();
      if(name==='demo'&&board.demo&&allowed('create'))fillDemo();
      return;
    }
    if(!btn.closest('#kbv-board'))return;
    if(name==='refresh')return route();
    if(name==='export'&&canExport())return exportCard();
    if(allowed(name))return ask(name);
    if(item)return;
    if(name==='prev'||name==='next'){
      page+=name==='next'?1:-1;
      listRows();$('kbv-heading').scrollIntoView({block:'nearest'});
    }
    if(name==='reset'||name==='filter'&&Object.hasOwn(labels,btn.dataset.key)){
      searchId++;hits=null;page=1;
      filter=name==='reset'?'total':btn.dataset.key;
      const form=$('kbv-search');
      if(form){form.reset();form.querySelector('.kbv-error').textContent=''}
      if(name==='reset')$('kbv-category').value='';
      listRows();
    }
  }
  async function submit(form,values){
    const n=epoch,action=form.id.slice(4);
    if(!form.isConnected||!active(n)||saving||!manage())return;
    if(action==='search'&&form===$('kbv-search'))return search(form,values.q.trim());
    if(form!==dialogForm||!form.closest('dialog')?.open)return;
    const slot=form.querySelector('.kbv-error');
    slot.textContent='';saving=true;form.inert=true;
    try{
      if(!allowed(action))throw Error('条目已变化或已过期，请重新核对。');
      const body=payload(action,values,form);
      const result=await api('/api/runbooks/'+action,body);
      if(!active(n))return;
      checkCard(result,board.actor);
      if(result.state!==after[action]||result.rev!==(body.rev||0)+1||
          (item?result.id!==item.id:board.items.some(r=>r.id===result.id))||
          result.version!==(item?.version||0)+(action==='approve'?1:0))
        throw Error('返回的条目与本次操作不符，请刷新后核对。');
      if(form===dialogForm&&form.closest('dialog')?.open)closeModal();
      if(action==='create'){location.hash='runbooks/detail/'+result.id;return}
      item=result;detail();watchExpiry();
      toast(action==='revise'?'已保存草稿。':action==='approve'?'已发布到本人的知识条目库。':actions[action]+'成功。');
    }catch(error){
      if(!active(n))return;
      if(!form.isConnected||!form.closest('dialog')?.open)return toast(error.message,true);
      slot.textContent=error.message;slot.scrollIntoView({block:'nearest'});
    }finally{
      if(current(n)){saving=false;form.inert=false}
    }
  }
  function destroy(){
    epoch++;searchId++;clearTimeout(timer);
    if(dialogForm?.closest('dialog')?.open)closeModal();
    dialogForm?.remove();$('kbv-board')?.remove();
    board=item=dialogForm=context=hits=query=null;
    saving=false;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    routeVersion=state.routeVersion;context=workspace(state);
    if(name!=='runbooks'||(section?section!=='detail'||!validId(id):!!id))
      throw Error('请从知识条目库重新选择条目。');
    let data;
    try{data=await api('/api/runbooks')}
    catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    check(data);
    if(!positive(data.now)||data.now>=1e10||!Array.isArray(data.items))throw Error('无法读取个人知识条目，请刷新后重试。');
    const ids=new Set();
    for(const r of data.items){
      checkCard(r,data.actor);
      if(ids.has(r.id))throw Error('条目版本不一致，请刷新后重试。');
      ids.add(r.id);
    }
    if(section==='detail'){
      item=data.items.find(r=>r.id===id);
      if(!item)throw Error('未找到个人知识条目，请返回知识条目库。');
    }
    board=data;loadedAt=performance.now();filter='total';page=1;
    $('main').innerHTML='<div id="kbv-board"></div>';
    if(item)detail();else list();
    watchExpiry();
  }
  return {show,click,submit,destroy};
}
