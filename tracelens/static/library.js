import {esc,stamp,badge,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const status={investigating:'调查中',monitoring:'持续观察',closed:'已归档'};
const methods={solo:'单次',collab:'协同',agent:'自主',book:'剧本'};
const columns={object:'调查对象',source:'来源',method:'调查方式',status:'状态',coverage:'覆盖',events:'证据',created:'创建时间',updated:'最后更新'};
const initial=()=>({keyword:'',status:'',coverage:'',method:'',days:0,sort:'updated',desc:true,size:20,
  columns:['method','status','coverage','events','updated'],pin:'object',actions:false,view:''});
const options=(items,value)=>Object.entries(items).map(([k,label])=>`<option value="${esc(k)}" ${String(value)===k?'selected':''}>${esc(label)}</option>`).join('');
const sel=(key,label,items,value)=>`<select id="lib-${key}" aria-label="${label}">${options(items,value)}</select>`;
const btn=(k,label,cls='small',attr='')=>`<button type="button" data-action="lib-${k}" class="button ${cls}" ${attr}>${label}</button>`;
const submit=label=>`<div class="form-footer"><span class="inline-error" role="alert"></span><button class="button primary" type="submit">${label}</button></div></form>`;
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const changed='工作区或权限已变化，请刷新后重新进入。';

export function checkViews(state,d){
  checkWorkspace(state,d.scope,d.actor);
  const roles=values=>JSON.stringify([...values].sort());
  if(roles(d.roles)!==roles(state.identity.roles)||
      state.config.mode==='demo'&&state.identity.scope?.startsWith('demo:')&&d.scope!==state.identity.scope)
    throw Error(changed);
}

// Both lists keep search strings, member names, selection and paging position in memory only.
export function savedViews({table,labels,primary,data,settings,apply,current,api,modal,closeModal,toast}){
  const prefix=table==='library'?'lib':'rp';
  const id=kind=>prefix+'-'+kind;
  const control=(kind,title,style='')=>`<button type="button" class="button small ${style}" data-action="${id(kind)}">${title}</button>`;
  let busy=false;
  function toolbar(){
    const active=settings().view;
    return `<div class="actions sv-controls">
      <select id="${id('view')}" aria-label="已保存视图"><option value="">默认视图</option>
        ${(data.views||[]).map(v=>`<option ${v.name===active?'selected':''} value="${esc(v.name)}">${esc(v.name)}</option>`).join('')}</select>
      ${control('save','保存视图')}${active?control('remove','删除视图','ghost'):''}${control('columns',icon('columns')+' 配置列')}</div>`;
  }
  function bind(){
    $(id('view')).onchange=e=>{
      if(!current())return;
      const v=data.views?.find(v=>v.name===e.target.value);
      apply(v?{...v.settings,view:v.name}:{},true);
    };
  }
  function configure(){
    const f=settings(),keys=[...new Set([...f.columns,...Object.keys(labels)])].filter(k=>k!==primary);
    modal('配置表格列',`<form id="${id('columns')}" class="pb-form sv-form ${prefix==='rp'?'rp-modal':''}">
      <div class="form-grid"><label class="field">左侧固定列<select name="pin">${options({'':'不固定',...labels},f.pin)}</select></label>
      <label class="check"><input type="checkbox" name="actions" ${f.actions?'checked':''}>右侧固定操作列</label></div>
      <small>${labels[primary]}始终显示。固定列会移到最左侧，窄屏优先保留左侧固定列。</small>
      <div class="sv-columns">${keys.map(k=>`<div><label class="check"><input type="checkbox" name="columns" value="${k}" ${f.columns.includes(k)?'checked':''}>${labels[k]}</label>
        ${['上移','下移'].map((way,i)=>`<button type="button" class="button small ghost" data-move="${i}" aria-label="${way+labels[k]}">${i?'↓':'↑'}</button>`).join('')}</div>`).join('')}</div>
      ${submit('应用配置')}`);
    const form=$(id('columns'));
    form.onclick=e=>{
      const b=e.target.closest('[data-move]');
      if(!b)return;
      const row=b.parentElement,down=b.dataset.move==='1',sibling=down?row.nextElementSibling:row.previousElementSibling;
      if(sibling){down?sibling.after(row):sibling.before(row);b.focus()}
    };
    form.onchange=e=>{
      const {pin}=form.elements,target=e.target;
      if(target===pin){
        for(const input of form.querySelectorAll('[name=columns]'))if(input.value===pin.value)input.checked=true;
      }else if(target.name==='columns'&&!target.checked&&target.value===pin.value)pin.value='';
    };
  }
  async function update(action,name,values){
    if(busy)return;
    busy=true;
    try{
      const response=await api('/api/workspace/'+action,{table,name,scope:data.scope,view_key:data.view_key,settings:values});
      if(!current())return;
      if(response.view_key!==data.view_key)throw Error(changed);
      data.views=response.views;
      return true;
    }finally{busy=false}
  }
  async function click(kind){
    if(busy)return;
    const f=settings();
    if(kind==='columns')return configure();
    if(kind==='save')return modal('保存个人视图',`<form id="${id('save')}" class="pb-form sv-form ${prefix==='rp'?'rp-modal':''}" autocomplete="off">
      <label class="field">视图名称<input required name="name" maxlength="36" placeholder="例如，近期需关注" value="${esc(f.view)}"></label>
      <small>保存列、排序、每页条数和分类条件，仅当前账号、来源和角色可见。搜索词与办理人不保存，请勿在名称中填写敏感信息。</small>${submit('保存')}`);
    if(kind==='remove'&&f.view&&confirm('删除视图「'+f.view+'」？列表记录会保留。')){
      if(await update('delete-view',f.view))apply({view:''});
    }
  }
  async function save(form,v){
    if(busy||!current()||!form.isConnected||!$('dialog').open)return;
    try{
      const f=settings();
      let patch;
      if(form.id===id('columns')){
        const keys=new FormData(form).getAll('columns');
        if(!keys.length)throw Error('请至少选择一列。');
        patch={columns:keys,pin:v.pin,actions:v.actions==='on'};
        if(f.sort!==primary&&!keys.includes(f.sort))Object.assign(patch,{sort:primary,desc:false});
      }else{
        const name=v.name.trim();
        if(!name)throw Error('请填写视图名称。');
        if(data.views?.some(x=>x.name===name)&&!confirm('该视图已存在，确认覆盖？'))return;
        const {view,keyword,q,assignee,...values}=f;
        if(!await update('save-view',name,values)||!form.isConnected||!$('dialog').open)return;
        patch={view:name};
        toast('视图已保存');
      }
      closeModal();apply(patch);
    }catch(e){if(current())form.querySelector('.inline-error').textContent=e.message}
  }
  function layout(){
    const f=settings();
    const keys=[primary,...f.columns];
    if(f.pin&&keys.includes(f.pin))keys.unshift(...keys.splice(keys.indexOf(f.pin),1));
    const attr=k=>`data-col="${k}"${k===f.pin?' class="sv-left"':k==='actions'&&f.actions?' class="sv-right"':''}`;
    const header=keys.map(k=>`<th scope="col" ${attr(k)} ${f.sort===k?`aria-sort="${f.desc?'descending':'ascending'}"`:''}>
      <button type="button" data-action="${id('sort')}" data-key="${k}" class="tl-sort">${labels[k]} ${f.sort===k?f.desc?'↓':'↑':'↕'}</button></th>`).join('');
    return {header:header+`<th ${attr('actions')}>操作</th>`,
      cells:render=>[...keys,'actions'].map(k=>`<td ${attr(k)}>${render(k)}</td>`).join('')};
  }
  return {toolbar,bind,click,submit:save,layout};
}

const link=c=>`#case/${c.id}/overview/${c.snapshot}`;
function cell(c,k){
  if(k==='object')return `<a href="${link(c)}" class="ip">${esc(c.ip)}</a><small class="block">TL-${c.id.slice(0,8)}</small>`;
  if(k==='actions')return `<div class="actions"><a href="${link(c)}">打开 ↗</a>
    ${validId(c.collab_run)?`<a href="#collab/${c.collab_run}">协同</a>`:''}
    ${validId(c.agent_snapshot)?`<a href="#case/${c.id}/agent/${c.agent_snapshot}">自主</a>`:''}
    ${validId(c.book_run)?`<a href="#playbooks/run/${c.book_run}">剧本</a>`:''}</div>`;
  if(k==='source')return esc(c.source.startsWith('demo:')?'合成演练':c.source);
  if(k==='status')return badge(status[c.status],c.status==='closed'?'green':c.status==='monitoring'?'blue':'orange');
  if(k==='coverage')return badge(c.partial?'待核实':'未见截断',c.partial?'orange':'outline');
  if(k==='method')return c.methods.map(m=>methods[m]).join(' / ');
  if(k==='events')return esc(c.events);
  return stamp(c[k+'_at']);
}
const sortValue=(c,k)=>k==='object'?c.ip:k==='coverage'?Number(c.partial):k==='method'?cell(c,k):c[k+'_at']??c[k];
const resultLabels={ready:'可更新',skipped:'跳过',updated:'成功',failed:'失败',review:'待复核'};
function results(plan,target){
  const counts=Object.keys(resultLabels).map(k=>[k,plan.filter(r=>r.result===k).length]);
  const tones={ready:'blue',updated:'green',failed:'red',review:'orange'};
  return `<div class="actions sv-counts" role="status">${counts.filter(([,n])=>n).map(([k,n])=>badge(resultLabels[k]+' '+n,tones[k]||'outline')).join('')}</div>
    <div class="sv-results" tabindex="0" aria-label="逐项核对">${plan.map(({item:c,result,reason})=>`<div data-result="${result}">
      <div><b>${esc(c.ip)}</b><small>TL-${c.id.slice(0,8)} · ${status[c.status]} → ${status[target]}</small></div>
      <div>${badge(resultLabels[result],tones[result]||'outline')}<small>${esc(reason)}</small></div></div>`).join('')}</div>`;
}
function preview(items,latest,target){
  const map=new Map(latest.map(c=>[c.id,c]));
  return items.map(item=>{
    const c=map.get(item.id);
    const reason=!c?'档案已不可见':c.revision!==item.revision?'档案已变化，请刷新重选':c.status===target?'已是目标状态':'';
    return {item,result:reason?'skipped':'ready',reason};
  });
}
function reconcile(plan,reply,latest,target,error){
  const rows=new Map(latest?.cases.map(c=>[c.id,c])),receipts=reply?.results;
  const certain=error?.status>=400&&error.status<500&&error.status!==408;
  return plan.map(r=>{
    if(r.result!=='ready')return r;
    if(certain&&!reply)return {...r,result:'failed',reason:error.message};
    const after=rows.get(r.item.id);
    const matches=Array.isArray(receipts)?receipts.filter(x=>x?.id===r.item.id):[];
    const entry=matches.length===1?matches[0]:null;
    if(['skipped','failed','review'].includes(entry?.result))return {...r,result:entry.result,reason:entry.reason};
    if(entry?.result==='updated'&&after?.status===target&&after.revision===entry.revision)
      return {...r,result:'updated',reason:'已回读核对'};
    return {...r,result:'review',reason:error?.message||'回执缺失或档案已变化，请刷新核对'};
  });
}

export function createLibrary({api,state,modal,closeModal,toast,route}){
  let board,filter=initial(),page=1,slice=[],views,readOnly,owner,version,busy=false,report,selection=new Set();
  const context=()=>JSON.stringify([state.account,state.session,state.tenant,state.org_id,state.identity.actor,
    state.identity.roles,state.identity.admin,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance]);
  const current=()=>state.routeVersion===version&&owner===context()&&location.hash==='#cases';
  const chosen=()=>board.cases.filter(c=>selection.has(c.id));
  async function load(){
    const d=await api('/api/workspace/library');
    checkViews(state,d);
    if(!d.view_key||d.cases.some(c=>!validId(c.id)||!validId(c.snapshot)||c.source!==d.scope||!c.revision))
      throw Error(changed);
    return d;
  }
  function render(){
    const f=filter,scope=board.scope;
    $('main').innerHTML=`<div class="page-heading"><div><h1>调查档案</h1><p class="subtitle">${esc(scope.startsWith('demo:')?'合成演练':scope.startsWith('local:')?'离线档案':scope)} · 个人工作区</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+' 刷新')}${readOnly?'':'<button class="button primary" data-action="tl-launch">＋ 发起调查</button>'}</div></div>
      <section class="panel tl-library">
       <div class="toolbar tl-views">${views.toolbar()}</div>
       <div class="toolbar tl-library-filters"><input id="case-filter" type="search" autocomplete="off" maxlength="160" placeholder="查找 IP、域名或标题" aria-label="搜索档案" value="${esc(f.keyword)}">
       ${sel('status','调查状态',{'':'全部状态',...status},f.status)}
       ${sel('method','调查方式',{'':'全部方式',...methods},f.method)}
       ${sel('coverage','证据覆盖',{'':'全部覆盖',partial:'覆盖待核实',complete:'未见截断'},f.coverage)}
       ${sel('days','更新时间',{0:'全部时间',1:'最近 24 小时',7:'最近 7 天',30:'最近 30 天',90:'最近 90 天'},f.days)}
       ${btn('reset','重置','ghost small')}</div><div id="lib-grid"></div>
       </section>`;
    $('case-filter').oninput=e=>{f.keyword=e.target.value;reset()};
    for(const key of ['status','method','coverage','days'])$('lib-'+key).onchange=e=>{f[key]=key==='days'?+e.target.value:e.target.value;reset()};
    views.bind();draw();
  }
  function reset(){page=1;selection.clear();draw()}
  function draw(){
    const f=filter,term=f.keyword.trim().toLowerCase(),cut=Date.now()/1000-f.days*86400;
    const sorted=board.cases.filter(c=>(c.ip+' '+c.title).toLowerCase().includes(term)&&(!f.status||f.status===c.status)
      &&(!f.method||c.methods.includes(f.method))&&(!f.days||c.updated_at>=cut)
      &&(!f.coverage||c.partial===(f.coverage==='partial')));
    const collator=new Intl.Collator('zh-CN',{numeric:true});
    sorted.sort((a,b)=>collator.compare(sortValue(a,f.sort),sortValue(b,f.sort))*(f.desc?-1:1));
    const pages=Math.max(1,Math.ceil(sorted.length/f.size));
    page=Math.min(page,pages);slice=sorted.slice((page-1)*f.size,page*f.size);
    const layout=views.layout(),exportable=!state.account||state.permissions.includes('export'),pick=exportable||!readOnly;
    const table=`<div class="table-wrap"><table class="sv-table" aria-label="调查档案"><thead><tr>
      ${pick?'<th><input type="checkbox" aria-label="选择本页" id="lib-all"></th>':''}${layout.header}</tr></thead>
      <tbody>${slice.map(c=>`<tr>${pick?`<td><input type="checkbox" data-pick="${c.id}" aria-label="选择 ${esc(c.ip)}" ${selection.has(c.id)?'checked':''}></td>`:''}
        ${layout.cells(k=>cell(c,k))}</tr>`).join('')}</tbody></table></div>`;
    $('lib-grid').innerHTML=`<div class="toolbar tl-batch"><small>共 ${sorted.length} 份档案</small><span class="spacer"></span><span id="lib-selected"></span>
      ${report?btn('report','上次结果','small ghost'):''}${exportable?btn('csv','导出摘要 CSV'):''}${readOnly?'':btn('batch',busy?'正在核对…':'批量改状态')}</div>
      ${sorted.length?table:'<div class="empty">暂无符合条件的档案。可调整筛选条件或发起调查。</div>'}
      <div class="pagination">${sel('size','每页条数',{10:'10 条 / 页',20:'20 条 / 页',50:'50 条 / 页'},f.size)}
        <small>第 ${page} / ${pages} 页</small><div class="actions">${btn('prev','上一页','small',page===1?'disabled':'')}${btn('next','下一页','small',page>=pages?'disabled':'')}</div></div>`;
    $('lib-size').onchange=e=>{filter.size=+e.target.value;reset()};
    function mark(){
      const n=slice.filter(c=>selection.has(c.id)).length;
      if($('lib-all')){$('lib-all').checked=n===slice.length;$('lib-all').indeterminate=n>0&&n<slice.length}
      $('lib-selected').textContent=pick?'已选 '+selection.size+' 份':'';
      document.querySelectorAll('[data-action="lib-batch"],[data-action="lib-csv"]').forEach(b=>b.disabled=busy||!selection.size);
    }
    $('lib-grid').onchange=e=>{
      const t=e.target;
      if(t.id==='lib-all'){
        $('lib-grid').querySelectorAll('[data-pick]').forEach(x=>{x.checked=t.checked;t.checked?selection.add(x.dataset.pick):selection.delete(x.dataset.pick)});
      }
      if(t.dataset.pick)t.checked?selection.add(t.dataset.pick):selection.delete(t.dataset.pick);
      mark();
    };
    mark();
  }
  async function show(){
    const serial=state.routeVersion,access=context(),d=await load();
    if(serial!==state.routeVersion||access!==context())return;
    if(access!==owner||board?.view_key!==d.view_key){page=1;filter=initial();report=null}
    batch=null;
    if(!d.views.some(v=>v.name===filter.view))filter.view='';
    board=d;owner=access;version=serial;
    readOnly=d.roles.includes('auditor')||(state.account&&!state.permissions.includes('investigate'));
    views=savedViews({table:'library',labels:columns,primary:'object',data:d,settings:()=>filter,
      current:()=>serial===version&&current(),api,modal,closeModal,toast,apply:(values,replace)=>{
        if(replace){page=1;selection.clear()}
        filter={...(replace?initial():filter),...values};render();
      }});
    selection.clear();render();
  }
  let batch;
  async function startBatch(selected){
    if(readOnly||busy||!selected.length)return;
    if(selected.length>100)throw Error('单次最多修改 100 份档案。');
    const prior=board;
    busy=true;
    let d;
    try{d=await load()}finally{busy=false}
    if(prior!==board||!current()||$('dialog').open)return;
    if(selected.length!==selection.size||selected.some(c=>!selection.has(c.id)))throw Error('勾选项已变化，请重新预览。');
    if(d.view_key!==board.view_key){await route();throw Error(changed)}
    modal('批量改状态 · '+selected.length+' 份档案',`<form class="pb-form" id="lib-batch">
      <label class="field">目标状态<select name="status" required><option value="">请选择</option>${options(status,'')}</select></label>
      <div id="lib-preview" aria-live="polite">选择目标状态后可逐项核对。</div>
      <label class="check"><input type="checkbox" required name="confirm">已核对以上变更范围，仅记录档案状态，不执行设备处置。</label>${submit('确认更新')}`);
    const form=$('lib-batch'),button=form.querySelector('[type=submit]');
    button.disabled=true;
    form.elements.status.onchange=e=>{
      const target=e.target.value;
      const plan=preview(selected,d.cases,target);
      batch={form,plan,target};
      form.elements.confirm.checked=false;
      button.disabled=!target||!plan.some(r=>r.result==='ready');
      $('lib-preview').innerHTML=target?results(plan,target):'选择目标状态后可逐项核对。';
    };
  }
  function showReport(){
    modal('批量更新结果 · '+status[report.target],results(report.plan,report.target)+
      '<p class="subtitle">待复核的档案请刷新并打开记录核对，避免重复提交。</p>');
  }
  async function commitBatch(form,v){
    if(readOnly||busy||batch?.form!==form||!current()||!form.isConnected||!$('dialog').open||
        v.confirm!=='on'||v.status!==batch.target)return;
    const {plan,target}=batch,prior=board;
    const items=plan.filter(r=>r.result==='ready').map(({item:{id,status,snapshot,updated_at,revision}})=>
      ({id,status,snapshot,updated_at,revision}));
    if(!items.length)return;
    batch=null;busy=true;
    form.querySelectorAll('select,input').forEach(el=>el.disabled=true);
    selection.clear();draw();
    let reply,latest,error;
    try{
      reply=await api('/api/workspace/status',{scope:prior.scope,view_key:prior.view_key,items,status:target,individual:true,confirm:true});
    }catch(e){error=e}
    // A transport failure can occur after commit. Refresh the list, but never
    // claim success from the current state alone or automatically retry a write.
    if(current()&&prior===board&&error?.status!==403){
      try{latest=await load()}catch(e){error=e}
    }
    busy=false;
    if(prior!==board||!current()){
      if(current()&&$('lib-grid'))draw();
      return;
    }
    if((latest&&latest.view_key!==board.view_key)||error?.status===403||error?.message===changed){
      closeModal();await route();toast(changed,true);return;
    }
    if(latest)Object.assign(board,latest);
    report={plan:reconcile(plan,reply,latest,target,error),target};
    selection.clear();render();
    if(form.isConnected&&$('dialog').open)showReport();
    else toast('请查看本次批量更新结果。');
  }
  async function click(b){
    if(!current()||!b.isConnected)return;
    const k=b.dataset.action.slice(4);
    if(k==='refresh')return route();
    if(k==='reset'){filter=initial();selection.clear();page=1;return render()}
    if(k==='prev'||k==='next'){page+=k==='prev'?-1:1;return draw()}
    if(k==='sort'){filter.desc=filter.sort===b.dataset.key?!filter.desc:false;filter.sort=b.dataset.key;page=1;return draw()}
    if(['save','columns','remove'].includes(k))return views.click(k);
    if(k==='report'&&report)return showReport();
    const selected=chosen();
    if(k==='batch')return startBatch(selected);
    if(k==='csv'&&selected.length&&(!state.account||state.permissions.includes('export'))){
      const matrix=[['档案 ID','对象','状态','最后更新','证据数','覆盖'],...selected.map(c=>[c.id,c.ip,status[c.status],stamp(c.updated_at),c.events,c.partial?'待核实':'未发现截断'])];
      const encode=v=>'"'+(/^[=+@-]/.test(String(v))?"'":'')+String(v).replaceAll('"','""')+'"';
      const a=document.createElement('a');
      a.href=URL.createObjectURL(new Blob(['\uFEFF',matrix.map(r=>r.map(encode).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'}));
      a.download='TraceLens-cases.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
      toast('已导出 '+selected.length+' 份档案摘要，请妥善保管。');
    }
  }
  function save(form,v){
    if(!current())return;
    return form.id==='lib-batch'?commitBatch(form,v):views.submit(form,v);
  }
  function clear(){
    const form=$('dialog').querySelector('[id^="lib-"],.sv-results');
    if(form){
      if($('dialog').open)closeModal();
      $('dialog-content').replaceChildren();
    }
    if($('lib-grid'))$('main').replaceChildren();
    filter=initial();board=version=owner=report=batch=views=null;
    selection.clear();slice=[];page=1;
  }
  return {show,click,submit:save,clear};
}
