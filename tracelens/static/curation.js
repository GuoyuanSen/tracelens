import {badge,esc,icon,localInput,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const names={mine:'我的版本',review:'待我评审',library:'可用知识',audit:'操作审计'};
const kinds={runbook:'运营知识',evidence:'调查证据卡'};
const audiences={team:'授权团队成员',leads:'仅负责人及管理员'};
const actions={draft:'保存草稿',submit:'提交评审',approve:'通过并发布',reject:'驳回',withdraw:'撤回'};
const after={draft:'draft',submit:'pending',approve:'published',reject:'rejected',withdraw:'withdrawn'};
const states={draft:['草稿','outline'],pending:['待评审','orange'],published:['已发布','green'],rejected:['已驳回','red'],
  withdrawn:['已撤回','outline'],expired:['已过期','red'],revoked:['授权已变更','red'],stale:['来源已变化','red']};
const text=s=>typeof s==='string'&&!!s.trim();
const id=s=>typeof s==='string'&&/^[0-9a-f]{32}$/.test(s);
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const date=n=>positive(n)?esc(stamp(n)):'时间未知';
const validKey=r=>id(r?.id)&&positive(r.rev)&&positive(r.version);
const validText=c=>text(c?.title)&&text(c.situation)&&positive(c.expires)&&Object.hasOwn(audiences,c.audience);
const validCard=r=>validKey(r)&&Object.hasOwn(kinds,r.kind)&&validText(r.content)&&text(r.content.steps);
const key=({id,rev,version})=>({id,rev,version});
const workspace=s=>JSON.stringify([s.account,s.tenant,s.org_id,s.session,s.permissions,s.identity?.actor,
  s.identity?.roles,s.identity?.admin,s.identity?.lead,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);
const button=(name,label,cls='',attr='')=>`<button type="button" class="button small ${cls}" data-action="cuv-${name}" ${attr}>${label}</button>`;
const send=label=>`<button type="submit" class="button primary">${label}</button>`;
const option=(value,label,selected)=>`<option value="${esc(value)}" ${selected?'selected':''}>${esc(label)}</option>`;
const errorSlot='<div role="alert" class="cuv-error"></div>';
const empty=(title,hint)=>`<div class="cuv-empty">${icon('memory')}<h3>${title}</h3><p>${hint}</p></div>`;
const cancel=button('cancel','取消');
const invalid='数据不完整或工作区已变化，请刷新后重试。';

function validate(data){
  if(!['can_draft','can_search','can_review','can_audit','truncated','incomplete'].every(k=>typeof data[k]==='boolean')||
    !['mine','pending','sources','reviewers','audit'].every(k=>Array.isArray(data[k]))||
    data.mine.some(r=>!validCard(r)||!digest(r.source?.stamp)||!Object.hasOwn(states,r.state)||
      (['draft','pending','published'].includes(r.state)&&!['active','stale','revoked','expired'].includes(r.availability)))||
    data.pending.some(r=>!validCard(r)||!text(r.owner)||r.owner===data.actor)||
    data.sources.some(({source:s,label,version,expires})=>!id(s?.id)||!text(label)||!digest(s.stamp)||
      !(s.kind==='runbook'?positive(version)&&positive(expires):s.kind==='evidence'&&id(s.snapshot)&&/^E\d{3}$/.test(s.ref)))||
    data.reviewers.some(s=>!text(s)||s===data.actor)||
    data.audit.some(e=>!validKey(e)||!positive(e.at)||!text(e.actor)||!Object.hasOwn(actions,e.action)||!Object.hasOwn(kinds,e.kind))||
    !data.team&&(data.can_search||data.can_review||data.can_audit||data.pending.length||data.audit.length||
      data.reviewers.length||data.mine.some(r=>r.state!=='draft')))throw Error(invalid);
}

function preview(r){
  const c=r.content;
  return `<article class="cuv-preview">
    <div class="actions">${badge('v'+r.version,'blue')}${badge(kinds[r.kind],'outline')}<b>${esc(c.title)}</b></div>
    <div><h3>适用范围</h3><p>${esc(c.situation)}</p></div>
    <div><h3>核对方法</h3><p>${esc(c.steps)}</p></div>
    <div class="cuv-line"><span>${icon('users')}${audiences[c.audience]}</span><span>${icon('clock')}至 ${date(c.expires)}</span></div>
  </article>`;
}

export function createCuration({state,api,modal,closeModal,toast,route}){
  let epoch=0,sequence=0,routeVersion,context,board,loaded,tab,rows,page,dialog,selected,busy,timer,poll;
  const current=n=>epoch===n&&state.routeVersion===routeVersion;
  const now=()=>board.now+Math.floor((performance.now()-loaded)/1000);
  const payload=()=>({scope:board.scope,actor:board.actor,workspace:board.workspace});
  const investigator=()=>!state.account||(state.permissions?.includes('investigate')&&!state.identity.roles?.includes('auditor'));
  const can=k=>board['can_'+k]&&investigator()&&(k==='draft'||board.team);
  const visible=d=>d?.closest('dialog')?.open&&dialog===d;
  function check(data){
    if(context!==workspace(state)||!positive(data?.now)||!digest(data.workspace)||typeof data.scope!=='string'||
       data.tenant!==(state.tenant??null)||data.org_id!==(state.org_id??null)||data.team!==!!state.account||
       board&&(data.workspace!==board.workspace||board.scope!==data.scope))throw Error(invalid);
    checkWorkspace(state,data.scope,data.actor);
  }
  function active(n){
    if(!current(n)||!board)return false;
    if(context===workspace(state))return true;
    fail(invalid);return false;
  }
  function fail(message){
    destroy();
    $('main').innerHTML=`<div id="cuv-board"><div class="cuv-error" role="alert">${esc(message)}</div>
      <div class="actions">${button('refresh','重新加载','primary')}<a class="button small" href="#home">返回工作台</a></div></div>`;
  }
  function status(r){
    if(['rejected','withdrawn'].includes(r.state))return r.state;
    if(r.content.expires<=now())return 'expired';
    return r.availability==='active'?r.state:r.availability;
  }
  function expire(){
    clearTimeout(timer);
    const n=epoch,at=now();
    let next=Infinity;
    for(const r of [...board.mine,...board.pending,...rows]){
      const t=r.content?.expires??r.expires;
      if(t>at)next=Math.min(next,t);
    }
    if(next===Infinity)return;
    timer=setTimeout(()=>{
      if(!active(n))return;
      if(visible(dialog)&&selected?.content?.expires<=now()&&!dialog.querySelector('#cuv-draft'))closeModal();
      renderRows();expire();
    },Math.min(2147483647,(next-at)*1000));
  }
  function sourceName(s){
    return s.source.kind==='runbook'?`运营知识 · v${s.version} · ${s.label}`:
      `证据卡 · ${s.source.ref} · ${s.label} · ${stamp(s.at)}`;
  }
  function frame(tabs){
    const readOnly=!can('draft')&&!can('review')&&!can('search');
    const note=board.team?'共享稿经独立评审后，在当前组织与数据源内按权限使用。':'Local 仅保存和预览个人草稿。团队评审与发布需在 Team 工作区办理。';
    const tabsBar=tabs.map(t=>`<a href="#curation/${t}" ${tab===t?'aria-current="page"':''}>${names[t]}${
      t==='mine'?`<b>${board.mine.length}</b>`:t==='review'?`<b>${board.pending.filter(r=>r.content.expires>now()).length}</b>`:''}</a>`).join('');
    const sources=board.sources.filter(s=>s.source.kind==='runbook').length;
    const side=can('draft')?`<section class="panel cuv-panel"><h2>${icon('archive')}我的可选来源</h2>
      <a class="cuv-line" href="#runbooks">已发布的运营知识 <b>${sources} ${icon('chevron')}</b></a>
      <a class="cuv-line" href="#cases">调查证据卡 <b>${board.incomplete?'部分可用':board.sources.length-sources} ${icon('chevron')}</b></a>
      ${board.incomplete?'<small>部分证据无法核对来源，已从选项排除。</small>':''}
      <small>${board.truncated?'仅列出最近 20 份档案中的前 200 张证据卡。':'来源选择和原文仅本人可见。'}</small></section>`:'';
    const boundary=readOnly?(board.can_audit?'仅可查看版本、操作人和流转时间。':'请联系组织管理员核对调查权限与协作角色。'):
      '原始记录、内部编号和个人复核意见保留在作者工作区。';
    const search=tab==='library'?`<form id="cuv-search" autocomplete="off">
      <label>${icon('search')}<input type="search" aria-label="检索团队知识" name="q" maxlength="256" placeholder="搜索标题、适用范围或核对方法"></label>
      ${send('检索')}${button('reset','重置','ghost')}${errorSlot}</form>`:'';
    $('main').innerHTML=`<div id="cuv-board">
      <header class="cuv-line"><div><div class="actions"><h1>团队知识共享</h1>
        ${board.demo?badge('合成演练','blue'):''}${!board.team?badge('Local · 草稿预览','outline'):readOnly?badge('只读','outline'):''}</div>
        <p>${note}</p></div><div class="actions">${button('refresh',icon('refresh')+'刷新')}
        ${can('draft')&&board.sources.length?button('new',icon('plus')+'新建脱敏稿','primary'):''}</div></header>
      <div class="cuv-grid"><section class="panel cuv-list">
        ${tabs.length?`<nav aria-label="知识共享视图">${tabsBar}</nav>`:''}${search}
        <div id="cuv-rows" aria-live="polite"></div></section>
        <aside>${side}<section class="panel cuv-panel"><h2>${icon('shield')}共享边界</h2>
          <p>${boundary}</p>${readOnly?'':`<p>只提交改写后的要点，移除地址、账号、凭据和命令。</p>
          <p>${board.team?'撤回、到期、来源或评审授权变化后停止引用。':'草稿留在本机，不会自动提交或同步。'}</p>`}</section></aside>
      </div></div>`;
    $('cuv-search')?.elements.q.addEventListener('input',()=>{
      sequence++;rows=[];clearTimeout(timer);
      $('cuv-search').querySelector('.cuv-error').textContent='';
      $('cuv-rows').innerHTML=empty('等待检索','输入关键词后按回车，留空查找全部可用版本。');
    });
  }
  function row(r){
    if(tab==='audit')return `<li class="cuv-event">${icon('clock')}<span>${date(r.at)}</span>
      <b>${esc(r.actor)} · ${actions[r.action]}</b><small>${kinds[r.kind]} · #${r.id.slice(0,8)} · v${r.version} · 修订 ${r.rev}</small></li>`;
    const mine=tab==='mine',review=tab==='review',c=r.content||r;
    const flag=mine?status(r):review?'pending':'published';
    const extra=review?'发起人 '+esc(r.owner):mine&&r.reviewer?'评审人 '+esc(r.reviewer):audiences[c.audience];
    const note=mine&&r.history?.at(-1)?.note;
    const action=mine?'preview':review?'review':'cite';
    return `<li class="cuv-entry"><div class="cuv-stack">
      <div class="actions"><h3>${esc(c.title)}</h3>${badge('v'+r.version,'outline')}${badge(...states[flag])}</div>
      <p>${esc(c.situation)}</p>
      <small>${kinds[r.kind]}　·　${extra}　·　有效至 ${date(c.expires)}</small>
      ${note?`<div class="cuv-note">${actions[r.history.at(-1).action]}说明　${esc(note)}</div>`:''}
      ${r.matched?.length?`<small class="cuv-match">${esc(r.matched.join(' · '))}</small>`:''}</div>
      <div class="actions">${button(action,mine?'预览版本':review?'评审':'核对引用','',`data-id="${r.id}"`)}</div></li>`;
  }
  function renderRows(){
    const data=tab==='review'?board.pending.filter(r=>r.content.expires>now()):tab==='mine'?board.mine:
      tab==='audit'?board.audit:rows.filter(r=>r.expires>now());
    const count=$('cuv-board').querySelector('[href="#curation/review"] b');
    if(count)count.textContent=board.pending.filter(r=>r.content.expires>now()).length;
    const pages=Math.max(1,Math.ceil(data.length/10));
    page=Math.max(1,Math.min(page,pages));
    const missing={mine:board.incomplete&&!board.sources.length?['来源核对不完整','请重新核对证据或选择有效的运营知识。']:
        board.sources.length?['还没有共享稿','新建脱敏稿，选择一条个人依据，再填写团队可见的内容。']:
        ['还没有可选来源','先到运营知识库发布个人条目，或在调查档案中保留证据快照。'],
      review:['暂无待评审版本','仅列出指定本人评审且仍有效的共享稿。'],
      library:['没有可引用的版本','可调整关键词。仅展示已通过评审并且在授权有效期内的知识。'],
      audit:['暂无操作记录','提交后可按时间核对每个版本的评审与撤回记录。'],
      locked:['当前账号仅可查看共享说明','共享知识需要调查权限和相应协作角色。']};
    $('cuv-rows').innerHTML=data.length?`<ul>${data.slice((page-1)*10,page*10).map(row).join('')}</ul>
      <div class="cuv-line cuv-pager"><span>${tab==='library'&&rows.truncated?'仅显示前 100 条，请缩小检索范围':'共 '+data.length+' 条'}</span>
      ${pages>1?`<div class="actions">${button('prev','上一页','',page===1?'disabled':'')}${page} / ${pages}
        ${button('next','下一页','',page===pages?'disabled':'')}</div>`:''}</div>`:empty(...missing[tab]);
  }
  async function search(q){
    const n=epoch,seq=++sequence,form=$('cuv-search');
    rows=[];form.querySelector('.cuv-error').textContent='';
    $('cuv-rows').textContent='正在核对授权和有效期…';
    try{
      const data=await api('/api/curation/search',{...payload(),q});
      if(!active(n)||sequence!==seq)return;
      check(data);
      if(!Array.isArray(data.items)||typeof data.truncated!=='boolean'||data.items.some(r=>!validKey(r)||!validText(r)||
          !Object.hasOwn(kinds,r.kind)||!Array.isArray(r.matched)||!r.matched.every(text)))throw Error(invalid);
      rows=data.items;rows.truncated=data.truncated;page=1;
      renderRows();expire();
    }catch(e){
      if(!active(n)||sequence!==seq)return;
      if(e.status===400){$('cuv-rows').replaceChildren();form.querySelector('.cuv-error').textContent=e.message}
      else fail(e.message);
    }
  }

  function closed(){
    // A queued close event from the editor may arrive after preview opens.
    if($('dialog').open)return;
    $('dialog').removeEventListener('close',closed);
    dialog?.remove();dialog=selected=null;clearTimeout(poll);
  }
  function open(title,html,item){
    clearTimeout(poll);
    modal(title,`<div class="cuv-modal">${html}</div>`);
    dialog=$('dialog').querySelector('.cuv-modal');
    selected=item;
    $('dialog').addEventListener('close',closed);
  }
  function editor(item){
    const c=item?.content,sources=board.sources;
    const options=sources.map(s=>option(s.source.stamp,sourceName(s),s.source.stamp===item?.source.stamp)).join('');
    open(item?'修订脱敏稿':'新建脱敏稿',`<form id="cuv-draft" autocomplete="off">
      <label class="field">个人来源 · 仅本人可见<select required name="source">
        <option value="">选择本人已发布的知识或调查证据卡</option>${options}</select></label>
      <div id="cuv-origin"></div>
      <div class="cuv-hint">${icon('shield')}以下内容将用于拟发布版本。请改写为通用经验，移除编号、地址、账号与凭据。</div>
      <label class="field">共享标题<input name="title" required maxlength="80" value="${esc(c?.title)}" placeholder="简要说明可复用的方法"></label>
      <label class="field">适用范围<input name="situation" required maxlength="240" value="${esc(c?.situation)}" placeholder="写明适用条件与例外"></label>
      <label class="field">核对方法<textarea name="steps" rows="3" maxlength="600" required placeholder="用一段脱敏文字说明核查顺序与判断依据">${esc(c?.steps)}</textarea></label>
      <div class="cuv-fields"><label class="field">可见成员<select name="audience" required>
        <option value="">选择可见范围</option>${Object.entries(audiences).map(([k,v])=>option(k,v,c?.audience===k)).join('')}</select></label>
        <label class="field">有效至（本机时间）<input type="datetime-local" required name="expires" value="${c?localInput(c.expires):''}"></label></div>
      ${errorSlot}<div class="actions">${cancel}${send('保存并预览')}</div></form>`,item);
    const select=$('cuv-draft').elements.source;
    function update(){
      const entry=sources.find(s=>s.source.stamp===select.value);
      if(!entry){$('cuv-origin').replaceChildren();return}
      const s=entry.source,book=s.kind==='runbook';
      const link=book?'runbooks/detail/'+s.id:'case/'+s.id+'/timeline/'+s.snapshot;
      $('cuv-origin').innerHTML=`<small>${book?'来源有效至 '+date(entry.expires):'快照 #'+s.snapshot.slice(0,8)+' · '+s.ref}</small>
        <a href="#${link}">查看本人来源 ${icon('chevron')}</a>`;
    }
    select.onchange=update;update();select.focus();
  }
  function inspect(item,review=false){
    const draft=item.state==='draft',ready=draft&&status(item)==='draft';
    let tools='';
    if(review)tools=button('reject','驳回')+button('approve','通过并发布','primary');
    else if(draft||['rejected','withdrawn'].includes(item.state)){
      if(board.sources.length)tools=button('edit',draft?'编辑草稿':'修订为新版');
      if(ready&&board.team&&board.reviewers.length)tools+=button('submit','提交评审','primary');
    }else tools=button('withdraw','撤回');
    const hint=review?'请核对脱敏程度、适用边界与有效期。通过后该版本立即开放给指定成员。':
      !board.team?'仅保存到本机，未发起团队评审。':ready&&!board.reviewers.length?'当前没有可用的独立审批人，请联系管理员。':
      draft&&!ready?'来源或期限已失效，请重新编辑。':'成员可见的正文仅包含上方内容。';
    open(review?'评审共享稿':'脱敏版本预览',`${review?`<small>发起人　${esc(item.owner)}</small>`:badge(...states[status(item)])}
      ${preview(item)}<p>${hint}</p><div class="actions">${button('cancel','关闭')}${tools}</div>`,item);
  }
  function decision(action){
    const choosing=action==='submit',label=actions[action];
    const field=choosing?`<label class="field">独立审批人<select name="reviewer" required>
      <option value="">请选择其他成员</option>${board.reviewers.map(v=>option(v,v)).join('')}</select></label>`:
      `<label class="field">${action==='reject'?'驳回原因':'操作说明'}<input required name="note" maxlength="180" placeholder="填写脱敏说明，供作者核对"></label>`;
    const hints={submit:'已逐项核对脱敏稿，同意交给所选审批人评审。',approve:'已独立复核，确认发布此版本。',
      reject:'确认驳回，要求作者修订后再提交。',withdraw:'确认撤回，停止评审和引用此版本。'};
    open(label,`<form id="cuv-${action}">${preview(selected)}${field}
      <label class="check"><input name="confirm" type="checkbox" required>${hints[action]}</label>
      ${errorSlot}<div class="actions">${cancel}${send('确认'+label)}</div></form>`,selected);
  }
  async function cite(item){
    const n=epoch,seq=++sequence;
    const valid=()=>active(n)&&sequence===seq;
    async function verify(){
      const data=await api('/api/curation/cite',{...payload(),...key(item)});
      if(!valid())return;
      check(data);
      if(!validCard(data)||data.id!==item.id||data.version!==item.version||data.rev!==item.rev||
          data.kind!==item.kind||['expires','title','situation','audience'].some(k=>data.content[k]!==item[k])||
          item.expires<=Math.max(now(),data.now))throw Error(invalid);
      return data;
    }
    async function recheck(el){
      if(!valid()||!visible(el))return;
      try{
        const result=await verify();
        if(!result||!visible(el))return;
        if(result.content.steps!==selected.content.steps)throw Error(invalid);
        poll=setTimeout(()=>recheck(el),5000);
      }catch(e){if(valid()&&visible(el))fail(e.message)}
    }
    try{
      const data=await verify();
      if(!data||$('dialog').open)return;
      open('有效引用',`${preview(data)}<small>团队知识 #${data.id.slice(0,8)} · v${data.version} · 本次核对于 ${date(data.now)}</small>
        <p>仅供人工核对。再次使用时请重新检索并确认有效性。</p><div class="actions">${button('cancel','关闭')}</div>`,data);
      const el=dialog;
      poll=setTimeout(()=>recheck(el),5000);
    }catch(e){if(valid())fail(e.message)}
  }
  function click(btn){
    if(!btn.isConnected||busy)return;
    if(btn.dataset.action==='cuv-refresh'&&btn.closest('#cuv-board'))return route();
    if(!active(epoch))return;
    const name=btn.dataset.action.slice(4);
    if(dialog?.contains(btn)&&visible(dialog)){
      if(name==='cancel')return closeModal();
      if(name==='edit'&&can('draft'))return editor(selected);
      if(['approve','reject'].includes(name)&&can('review')||['submit','withdraw'].includes(name)&&can('draft')&&board.team)
        return decision(name);
      return;
    }
    if(!btn.closest('#cuv-board'))return;
    if(name==='new'&&can('draft'))return editor();
    if(name==='next'||name==='prev'){page+=name==='next'?1:-1;renderRows();return}
    if(name==='reset'&&can('search')){$('cuv-search').reset();return search('')}
    const item=(tab==='mine'?board.mine:tab==='review'?board.pending:rows).find(r=>r.id===btn.dataset.id);
    if(!item)return;
    if(name==='preview'&&can('draft'))return inspect(item);
    if(name==='review'&&can('review')&&item.content.expires>now())return inspect(item,true);
    if(name==='cite'&&can('search')&&item.expires>now())return cite(item);
  }
  async function submit(form,v){
    const n=epoch,el=dialog,item=selected,action=form.id.slice(4);
    if(!form.isConnected||!active(n)||busy)return;
    if(form===$('cuv-search')&&can('search'))return search(v.q.trim());
    if(!visible(el)||!el.contains(form)||!Object.hasOwn(after,action))return;
    if(!can(['approve','reject'].includes(action)?'review':'draft'))return;
    const slot=form.querySelector('.cuv-error');
    busy=true;form.inert=true;slot.textContent='';
    try{
      const body={...payload(),...(item?key(item):{})};
      if(action==='draft'){
        const source=board.sources.find(s=>s.source.stamp===v.source)?.source;
        const expires=Date.parse(v.expires)/1000;
        if(!source||!positive(expires)||expires<=now())throw Error('请选择个人来源和将来的有效期。');
        body.source=source;
        body.content={title:v.title.trim(),situation:v.situation.trim(),steps:v.steps.trim(),audience:v.audience,expires};
      }else{
        if(!board.team||!form.elements.confirm.checked)throw Error('请明确确认本次操作。');
        body.confirm=true;
        if(action==='submit')body.reviewer=v.reviewer;else body.note=v.note.trim();
      }
      const data=await api('/api/curation/'+action,body);
      if(!active(n))return;
      check(data);
      const advance=action==='draft'&&item&&item.state!=='draft';
      if(!validKey(data)||data.state!==after[action]||item&&item.id!==data.id||
         data.rev!==(item?.rev||0)+1||data.version!==(item?.version||1)+(advance?1:0))return fail(invalid);
      const previewId=action==='draft'&&visible(el)?data.id:null;
      if(visible(el))closeModal();
      if(previewId){
        if(tab!=='mine')history.replaceState(null,'','#curation/mine');
        return show('curation','mine',null,previewId);
      }
      toast(actions[action]+'成功。');
      return show('curation',tab);
    }catch(e){
      if(!active(n))return;
      if(e.status&&e.status!==400||e.message===invalid)return fail(e.message);
      if(visible(el)){slot.textContent=e.message;slot.scrollIntoView({block:'nearest'})}
      else toast(e.message,true);
    }finally{if(current(n)){busy=false;form.inert=false}}
  }
  function destroy(){
    epoch++;sequence++;clearTimeout(timer);clearTimeout(poll);
    $('dialog').removeEventListener('close',closed);
    if(visible(dialog))closeModal();
    dialog?.remove();$('cuv-board')?.remove();
    dialog=board=context=selected=null;busy=false;rows=[];
  }
  async function show(name,section,recordId,previewId){
    destroy();
    const n=epoch;
    routeVersion=state.routeVersion;context=workspace(state);
    try{
      if(name!=='curation'||recordId||section&&!Object.hasOwn(names,section))throw Error('请从团队知识共享重新进入。');
      const data=await api('/api/curation');
      if(!current(n))return;
      check(data);validate(data);
      board=data;loaded=performance.now();page=1;
      const tabs=[can('search')&&'library',can('draft')&&'mine',can('review')&&'review',
        board.team&&(board.can_audit||can('draft')||can('review'))&&'audit'].filter(Boolean);
      tab=tabs.includes(section)?section:tabs[0]||'locked';
      frame(tabs);
      if(tab==='library')return search('');
      renderRows();expire();
      if(previewId){
        const item=board.mine.find(r=>r.id===previewId);
        if(!item)throw Error(invalid);
        inspect(item);
      }
    }catch(e){if(current(n))fail(e.message)}
  }
  return {show,destroy,click,submit};
}
