import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const stages=['case','work','approval','order','receipt','verify','close','follow'];
const labels={ok:['已核对','green'],gap:['有缺口','orange'],blocked:['待串联','outline']};
const samples={recurrence:'确认复发',missing:'复测缺证'};
const record=/^[a-f0-9]{32}$/;
const digest=/^[a-f0-9]{64}$/;
const path=/^(?:cases|repairs|desk(?:\/(?:mine|review))?|recurrences|case\/[a-f0-9]{32}\/timeline\/[a-f0-9]{32}|(?:playbooks\/run|desk\/task|(?:vulns|repairs|recurrences)\/detail)\/[a-f0-9]{32})$/;
const time=t=>Number.isSafeInteger(t)&&t>0&&t<1e10;
const validPath=p=>p===''||typeof p==='string'&&path.test(p);
const context=s=>JSON.stringify([s.token,s.account,s.session,s.org_id,s.tenant,s.identity.actor,s.identity.scope,
  s.identity.lead,s.identity.admin,s.identity.roles,s.permissions,s.config.mode,s.config.instance,s.config.tdp_url,s.config.offline]);
const invalid='工作区或验收依据已变化，请刷新后重新核对。';

function check(state,data,board){
  if(!data||typeof data.scope!=='string'||!data.scope||data.demo&&data.scope!=='demo://tracelens/training-v1'||data.team!==Boolean(state.account)||
      data.tenant!==(state.tenant||state.org_id||'')||data.demo!==(state.config.mode==='demo')||
      (data.can_export&&state.account&&(!state.permissions.includes('export')||state.identity.roles.includes('auditor')))||
      typeof data.can_export!=='boolean'||!digest.test(data.access)||!time(data.now)||
      (board&&['actor','tenant','scope','access','can_export'].some(k=>board[k]!==data[k])))throw Error(invalid);
  checkWorkspace(state,data.scope,data.actor);
}

function checkResult(data,mode){
  const {steps,timeline}=data;
  if(data.mode!==mode||!digest.test(data.basis)||!Array.isArray(steps)||steps.length!==stages.length||
      !Array.isArray(timeline)||!validPath(data.follow_up)||mode!=='records'&&data.follow_up||!['confirmed','dismissed','unknown','clear'].includes(data.outcome)||
      !steps.every((s,i)=>s?.key===stages[i]&&Object.hasOwn(labels,s.state)&&validPath(s.path)&&
        [s.title,s.reason,s.next].every(k=>typeof k==='string')&&s.title&&s.reason&&
        Array.isArray(s.links)&&s.links.every(l=>l.path&&validPath(l.path))&&
        (mode==='records'||!s.links.length&&!s.path))||
      (!data.complete&&!steps.some(s=>s.state==='gap'))||data.complete!==steps.every(s=>s.state==='ok')||
      timeline.some(e=>!time(e.at)||!validPath(e.path)||!e.title||(mode!=='records'&&e.path)))throw Error(invalid);
}

const shortStamp=new Intl.DateTimeFormat('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false});
const pickLabels={run_id:'剧本执行',order_id:'整改工单',case_id:'调查档案'};
function picker(key,items){
  const title=pickLabels[key];
  return `<label class="jrv-field"><span>${title}</span>
    <select data-pick="${key}" id="jrv-pick-${key}">
      <option value="">${items.length?'选择'+title:'暂无近期'+title}</option>
      ${items.map(o=>`<option value="${o.id}">${shortStamp.format(new Date(o.at*1000))} · #${o.id.slice(0,8)}</option>`).join('')}
    </select></label>`;
}
function field(key,title){
  return `<label class="jrv-field"><span>${title}</span><input id="jrv-${key}" name="${key}"
    autocomplete="off" spellcheck="false" maxlength="32" pattern="[a-f0-9]{32}" placeholder="32 位小写记录编号"></label>`;
}

function entry(board){
  for(const key of ['case_id','run_id','order_id']){
    if(!Array.isArray(board.recent?.[key])||board.recent[key].some(o=>!record.test(o.id)||!time(o.at)||
        (o.case_id!==undefined&&!record.test(o.case_id))))throw Error(invalid);
  }
  const {recent}=board;
  return `<div class="page-heading"><div><div class="actions"><h1>运营验收</h1>
      ${badge(board.demo?'合成演练台账':board.scope==='local://offline'?'本机离线库':'授权工作区',board.demo?'orange':'blue')}</div>
      <p class="subtitle">按当前账号和来源核对已有记录。可使用已确认的证据关系或临时选择记录。直接整改和风险例外请按场景验收。</p></div>
    <div class="actions"><a class="button" href="#policies">按场景验收</a><a class="button" href="#relations">证据关联与交接</a>
    <button type="button" class="button" data-action="jrv-refresh">${icon('refresh')} 刷新来源</button></div></div>
    <section class="panel jrv-entry" aria-labelledby="jrv-title">
      <header><h2 id="jrv-title">${icon('search')} 选择验收对象</h2>
        <small>按时间与短编号选择最近记录，单项也可核对</small></header>
      <form id="jrv-query">
        ${Object.keys(pickLabels).map(k=>picker(k,recent[k])).join('')}
        <button type="submit" class="button primary">${icon('shield')} 只读核对</button>
        <details><summary>使用完整编号或复发记录</summary>
          <div class="jrv-manual">${Object.entries({...pickLabels,recurrence_id:'复发记录'}).map(([k,t])=>field(k,t)).join('')}</div></details>
      </form>
      <div class="jrv-demo">${icon('playbooks')} <strong>独立演练</strong>
        ${Object.entries(samples).map(([k,v])=>`<button class="button small" type="button" data-action="jrv-sample" data-sample="${k}">${v} ${icon('arrow')}</button>`).join('')}
        <small>使用内置合成数据，不读取所填编号</small></div>
    </section>
    <div id="jrv-output" aria-live="polite"></div>`;
}

function guide(){
  return `<section class="panel jrv-guide"><h2>${icon('cases')} 从原始证据开始</h2>
    <p>选取同一主机的剧本执行和整改工单，可追溯八个环节。只填一个编号也能查看已有依据和缺口。</p>
    <ol>${[
      ['调查与协作','选择从主机快照发起的剧本。核查人需引用原始告警，审批人需复核同一份意见。','cases','调查档案'],
      ['整改与复测','再选择审批之后发起的工单。核对稳定资产标识、采集节点、本轮回执和复测原件。','repairs','整改工单'],
      ['关闭与复发','核对人工关闭后最新的同源观测。若报告显示仍受影响，需保留人工复核结论。','recurrences','复发检测']
    ].map(([title,copy,p,label],i)=>`<li><span>0${i+1}</span><strong>${title}</strong><p>${copy}</p>
      ${link(p,label)}</li>`).join('')}</ol></section>`;
}

function link(p,title){
  return p?`<a href="#${p}" target="_blank" rel="noopener">${esc(title)} ↗</a>`:'';
}

function row(s,i){
  return `<li data-state="${s.state}"><span class="jrv-index">${s.state==='ok'?icon('check'):i+1}</span>
    <div><div class="actions"><h3>${esc(s.title)}</h3>${badge(...labels[s.state])}</div>
    <p>${esc(s.reason)}</p>
    ${s.links.length?`<div class="jrv-links">${s.links.map(l=>link(l.path,l.label)).join('')}</div>`:''}
    ${s.next?`<div class="jrv-next">下一步　${link(s.path,s.next)||esc(s.next)}</div>`:''}</div></li>`;
}

function report(data){
  const {steps,timeline,mode,complete}=data;
  const gap=steps.find(s=>s.state==='gap');
  const done=steps.filter(s=>s.state==='ok').length;
  const confirmed=data.outcome==='confirmed';
  const next=gap?gap.next:confirmed?'为重新打开的漏洞跟进整改':'保留报告原件，继续跟进后续观测';
  const [risk,tone]=confirmed?['已确认复发 · 需重新整改','danger']:
    gap?[gap.key==='follow'?'后续风险待核实':'风险待核实 · 暂不能验收','pending']:
    data.outcome==='dismissed'?['本次复发已排除 · 继续观察','clear']:
    data.outcome==='clear'?['最新报告未见受影响 · 继续观察','clear']:['风险待核实','pending'];
  return `<section class="panel jrv-summary" data-risk="${tone}">
    <div class="jrv-verdict">
      <div class="actions"><h2>${risk}</h2>${badge(data.source,mode!=='records'||data.demo?'orange':'blue')}</div>
      <p>${esc((confirmed?steps.at(-1):gap||steps.at(-1)).reason)}</p>
      <div class="jrv-next-action">${mode==='records'?link(gap?.path||data.follow_up,next)||esc(next):'模拟下一步 · '+esc(next)}</div>
    </div>
    <div class="jrv-coverage">
      <strong>${gap?'首个断点 · '+esc(gap.title):'上轮流程已核对'}</strong>
      <span>证据已核对 ${done} / 8</span>
      <div class="jrv-meter">${steps.map(s=>`<i data-state="${s.state}"></i>`).join('')}</div>
    </div>
    <div class="jrv-tools">
    ${data.can_export?`<button class="button small" type="button" data-action="jrv-export">${icon('download')} 下载脱敏清单</button>`:
      '<small>当前账号无导出权限</small>'}</div>
    <small class="jrv-boundary">${mode==='records'?'仅核对记录，不能证明原件真实或风险已消除。':'合成情景，不产生真实整改或审批。'} · ${stamp(data.now)}</small>
    </section>
    <div class="jrv-grid"><section class="panel"><div class="panel-header">
        <h2>${icon('desk')} 验收依据</h2>
        ${gap?'<button class="button small" type="button" data-action="jrv-filter" aria-pressed="false">只看缺口</button>':''}
      </div><ol class="jrv-steps">${steps.map(row).join('')}</ol></section>
      <section class="panel"><div class="panel-header"><h2>${icon('clock')} ${mode==='records'?'记录':'模拟'}时间线</h2>
        <small>本地时间</small></div>
        ${timeline.length?`<ol class="jrv-timeline">${timeline.map(e=>`<li><time>${stamp(e.at)}</time>
          <div>${link(e.path,e.title)||esc(e.title)}</div></li>`).join('')}</ol>`:'<p class="jrv-empty">暂无可核实的时间记录</p>'}
      </section></div>`;
}

function download(data,result){
  const file=data.checklist;
  if(data.basis!==result.basis||data.mode!==result.mode||file?.source!==result.source||
      !Array.isArray(file.steps)||file.steps.length!==stages.length||!Array.isArray(file.timeline)||
      file.timeline.length!==result.timeline.length||file.generated_at!==data.now)throw Error(invalid);
  // Reconstruct a closed export schema. Never serialize a workspace response or evidence URL.
  const clean={title:file.title,source:file.source,generated_at:file.generated_at,conclusion:file.conclusion,
    boundary:file.boundary,steps:file.steps.map(({title,status,reason,next})=>({title,status,reason,next})),
    timeline:file.timeline.map(({at,title})=>({at,title}))};
  const url=URL.createObjectURL(new Blob([JSON.stringify(clean,null,2)],{type:'application/json;charset=utf-8'}));
  const anchor=document.createElement('a');
  anchor.href=url;anchor.download='TraceLens-运营验收-'+(data.demo||data.mode!=='records'?'合成-':'')+data.now+'.json';
  anchor.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

export function createJourney({state,api,toast,route}){
  let root,board,version,workspace,output,selection,result,hash,epoch=0;
  function destroy(){
    epoch++;
    root?.remove();
    root=board=output=selection=result=null;
  }
  function current(token){
    if(token!==epoch||location.hash!==hash||version!==state.routeVersion)return false;
    if(workspace!==context(state)){
      destroy();
      toast(invalid,true);
      return false;
    }
    return true;
  }
  function reset(){
    epoch++;
    selection=result=null;
    output.innerHTML=guide();
  }
  async function show(page,section,id){
    destroy();
    hash=location.hash;
    const field=section==='order'?'order_id':section==='run'?'run_id':'';
    const relation=section==='relation'&&record.test(id)&&hash==='#journey/relation/'+id;
    const linked=field&&record.test(id)&&hash==='#journey/'+section+'/'+id;
    if(page!=='journey'||(hash!=='#journey'&&!linked&&!relation))throw Error('请从运营分析重新打开运营验收。');
    const token=epoch;
    version=state.routeVersion;
    workspace=context(state);
    let data;
    try{data=await api('/api/journey')}catch(error){if(current(token))throw error;return}
    if(!current(token))return;
    check(state,data);
    board=data;
    root=document.createElement('div');
    root.id='jrv-board';
    root.innerHTML=entry(board);
    output=root.querySelector('#jrv-output');
    const form=root.querySelector('form');
    function syncPicker(key){
      const select=form.querySelector('[data-pick="'+key+'"]');
      const value=form.elements[key].value;
      if(!select)return;
      select.querySelector('[data-extra]')?.remove();
      if(record.test(value)&&!board.recent[key].some(o=>o.id===value)){
        const extra=new Option('指定记录 · #'+value.slice(0,8),value);
        extra.dataset.extra='true';select.add(extra);
      }
      select.value=record.test(value)?value:'';
    }
    function detach(){
      if(hash.startsWith('#journey/relation/')){
        hash='#journey';
        history.replaceState(history.state,'',hash);
        root.querySelector('.jrv-bound')?.remove();
      }
    }
    form.detachRelation=detach;
    form.applyRelation=link=>{
      if(!Number.isSafeInteger(link?.version)||link.version<1||!link.selection||!Object.keys(link.selection).length)throw Error(invalid);
      for(const [key,value] of Object.entries(link.selection)){
        if(!Object.hasOwn(pickLabels,key)||!record.test(value))throw Error(invalid);
        form.elements[key].value=value;
        syncPicker(key);
      }
      const label=document.createElement('p');
      label.className='jrv-bound';
      label.textContent='已重新核验本人保存的关联 · 版本 '+link.version+'　修改选项后仅作临时核对';
      root.querySelector('.jrv-bound')?.remove();
      form.before(label);
    };
    form.oninput=e=>{
      if(!current(epoch))return;
      detach();
      const key=e.target.dataset.pick;
      if(key)form.elements[key].value=e.target.value;
      if(e.target.name)syncPicker(e.target.name);
      reset();
    };
    form.querySelector('details').ontoggle=e=>{
      if(!root?.contains(form)||e.target.open)return;
      const hidden=[...form.querySelectorAll('input')].some(input=>input.value&&
        (input.name==='recurrence_id'||!record.test(input.value)));
      if(hidden)e.target.open=true;
    };
    root.onclick=e=>{if(e.target.closest('a')&&!current(epoch))e.preventDefault()};
    reset();
    document.getElementById('main').replaceChildren(root);
    if(relation)return request({relation_id:id});
    if(linked){
      form.elements[field].value=id;syncPicker(field);
      await request({[field]:id});
    }
  }
  async function request(ids,exporting=false){
    const token=++epoch;
    const {actor,scope,access}=board;
    const mode=ids.sample||'records';
    const payload={actor,scope,access,selection:ids};
    if(exporting)payload.basis=result.basis;
    else{
      result=selection=null;
      output.innerHTML='<p class="jrv-empty" role="status">正在核对原始依据…</p>';
    }
    try{
      const data=await api('/api/journey/'+(exporting?'export':'query'),payload);
      if(!current(token))return;
      check(state,data,board);
      if(exporting){
        if(!data.can_export||!result)throw Error(invalid);
        download(data,result);
        return;
      }
      checkResult(data,mode);
      if(ids.relation_id)root.querySelector('form').applyRelation(data.linked);
      selection=ids;result=data;
      output.innerHTML=report(data);
    }catch(error){
      if(!current(token))return;
      selection=result=null;
      output.innerHTML=`<div class="callout error" role="alert">${esc(error.message)}</div>`;
    }
  }
  async function click(button){
    if(!root?.contains(button)||!current(epoch))return;
    switch(button.dataset.action){
      case 'jrv-refresh':return route();
      case 'jrv-sample':
        if(Object.hasOwn(samples,button.dataset.sample)){
          root.querySelector('form').detachRelation();
          root.querySelector('form').reset();
          root.querySelectorAll('option[data-extra]').forEach(o=>o.remove());
          return request({sample:button.dataset.sample});
        }
        break;
      case 'jrv-export':
        if(board.can_export&&result&&selection)return request(selection,true);
        break;
      case 'jrv-filter':{
        const active=button.getAttribute('aria-pressed')!=='true';
        button.setAttribute('aria-pressed',String(active));
        button.textContent=active?'查看全部':'只看缺口';
        for(const item of output.querySelectorAll('.jrv-steps li'))item.hidden=active&&item.dataset.state!=='gap';
        break;
      }
    }
  }
  async function submit(form,values){
    if(form.id!=='jrv-query'||!root?.contains(form)||!current(epoch))return;
    if(hash.startsWith('#journey/relation/'))return request({relation_id:hash.split('/')[2]});
    const ids=Object.fromEntries(Object.entries(values).filter(([,v])=>v));
    if(!Object.keys(ids).length){
      reset();
      form.querySelector('[data-pick=run_id]').focus();
      toast('请至少选择一条记录，或在下方运行独立演练。',true);
      return;
    }
    return request(ids);
  }
  return {show,destroy,click,submit};
}
