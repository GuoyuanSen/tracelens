import {esc,stamp,icon,badge} from './ui.js';

const $=id=>document.getElementById(id);
const priority=['','低','中','高','紧急'];
const tones=['','outline','blue','orange','red'];
const names={active:'待处理',urgent:'高优先级',working:'调查中',muted:'已静默',done:'已研判',all:'全部'};
const roles={victim:'受害者',attacker:'攻击者',conflict:'字段冲突',unknown:'未确认'};
const result={failed:'失败',success:'成功',unknown:'未知'};
const btn=(k,t,id='',cls='small')=>`<button type="button" class="button ${cls}" data-action="ic-${k}" data-key="${esc(id)}">${t}</button>`;
const status=t=>badge(priority[t.priority],tones[t.priority]);
const anchor=(origin,title)=>`<a class="ic-link" href="#case/${esc(origin.case)}/timeline/${esc(origin.snapshot)}">${esc(title)} ↗</a>`;
const row=(a,b)=>`<div class="ic-kv"><span>${esc(a)}</span><b>${esc(b)}</b></div>`;
const formEnd=text=>`<footer class="form-footer"><span role="alert" class="inline-error"></span><button type="submit" class="button primary">${text}</button></footer></form>`;
const note=`<label class="field">判断依据或操作原因<textarea name="note" maxlength="320" rows="3" required placeholder="记录核对结果，便于下一班复核"></textarea></label>`;
const concise=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false});
const recent=t=>new Date(t*1000).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false});

export function createIncidents({state,api,modal,toolModal,closeModal,toast,route,setConfig,chain,copilot,verifyAccess}){
  let board,detail,segment='active',q='',page=1,tab='summary',ticket,selection,seq=0,windowData;
  let position,drawer,opener,rendered=false,popup=0;
  const can=k=>!state.account||state.permissions.includes(k);
  const call=(k,b={})=>api('/api/incidents/'+k,{...b,scope:board.scope});
  const linkTo=id=>'#incidents/'+id;
  function describe(){
    const s=board.stats;
    return `<div class="ic-pipeline panel">
      ${[['输入记录',s.input,'保留告警及完全重复行'],['独立告警',s.alerts,'去重 '+s.repeated+' 条'],
         ['有效信号组',s.bursts,'折叠 '+s.folded+' 条重复行为'],['聚合事件',s.events,s.input?'记录压缩 '+(100*(1-s.events/s.input)).toFixed(1)+'%':'暂无已归并告警'],
         ['高优先级待办',s.urgent,'待处理 '+s.active+' 起']].map(([label,n,hint],i)=>`<div class="ic-count">
         <span>${label}</span><strong>${n.toLocaleString('zh-CN')}</strong><small>${hint}</small></div>`).join('')}
      </div>`;
  }
  function list(){
    return `<section class="panel ic-list">
      <div class="ic-filter"><div class="op-row"><h2>事件队列 <small>${board.total}</small></h2>
        <select id="ic-segment" aria-label="筛选事件状态">${Object.entries(names).map(([k,v])=>`<option value="${k}" ${segment===k?'selected':''}>${v}</option>`).join('')}</select>
      </div>
      <form id="ic-search"><input name="q" type="search" maxlength="120" value="${esc(q)}" placeholder="搜索 IP、域名、规则或事件" aria-label="搜索事件"><button type="submit" class="button small">搜索</button></form></div>
      <div class="ic-scroll">${board.items.map(t=>`<a href="${linkTo(t.id)}" class="ic-ticket ${detail?.id===t.id?'chosen':''}" data-priority="${t.priority}" ${detail?.id===t.id?'aria-current="page"':''}>
        <div class="op-row"><div class="actions">${status(t)}<small>${t.muted?'已静默':board.states[t.state]}${t.partial?' · 覆盖不全':''}</small></div><time>${recent(t.last)}</time></div>
        <strong>${esc(t.title)}</strong><div class="op-row"><span>${esc(t.assets[0])}${t.assets.length>1?' 等 '+t.assets.length+' 台':''}</span>
        <small>${t.count} 条告警 · ${t.bursts} 组</small></div></a>`).join('')||'<div class="empty">没有匹配的事件</div>'}</div>
      ${board.total>50?`<div class="ic-page">${page>1?btn('prev','上一页'):''}<span>${page} / ${Math.ceil(board.total/50)}</span>${board.total>page*50?btn('next','下一页'):''}</div>`:''}
    </section>`;
  }
  const citation=ref=>btn('citation',esc(ref),ref,'small ghost');
  function summary(t){
    const a=t.assessment,refs=ids=>ids.map(k=>citation(t.alerts.find(x=>x.id===k).ref)).join('');
    const warning=a.gaps.length?`<div class="ic-warnings">${a.gaps.map(g=>`<p>${esc(g)}</p>`).join('')}</div>`:'';
    const model=t.model;
    return `<section class="ic-inference"><div class="op-row"><h3>${icon('agent')} AI 自动初判</h3>
      <div class="actions">${badge('本地 KNN','outline')}${badge('置信度 '+a.confidence,a.confidence==='低'?'orange':'blue')}</div></div>
      <p>${esc(a.reason)}</p>
      <div class="ic-cites"><span>判断依据</span>${refs(a.support)}</div>
      ${a.against.length?`<div class="ic-cites"><span>反向线索</span>${refs(a.against)}</div>`:''}
      ${warning}
      ${t.intelligence.matches.length?`<p><b>本地情报　</b>${t.intelligence.matches.slice(0,5).map(r=>esc(r.indicator)+' · '+esc(r.verdict)).join('，')}。请核对来源和有效期。</p>`:''}
      ${Object.keys(t.observations).length?`<p><b>关联日志　</b>${Object.values(t.observations).flat().map(x=>esc(x.source)+' · '+esc(x.ref)).slice(0,8).join('，')}。仅为时间和对象关联，需人工核对。</p>`:''}
      <p><b>建议下一步　</b>${esc(a.next_step)}</p>
      <details><summary>查看优先级依据与局限</summary><p>本地分类器 ${a.model} 以合成样例为参照，最接近的 5 个样例中有 ${a.votes} 个投票为「${priority[a.prediction]}」。关键字段设置的优先级下限为「${priority[a.floor]}」。置信度综合投票、资产标识与证据完整性，不代表失陷概率。</p>
      <p>仅对已保留证据进行初判，最终处置需人工核实。未发现反向线索不能证明判断成立。</p></details></section>
      <details class="ic-method"><summary>聚合依据与降噪说明</summary>
        <p>${t.manual?'当前为人工分组，原始依据见操作记录。新告警不会自动并入。':
          '同一平台按告警主机、资产标识、采集节点及安全角色隔离。相同域名或一致的对端与规则线索在一小时内聚合，特征一致的连续记录按五分钟窗口折叠。'}</p>
        <p>本事件共 ${a.count} 条独立告警。${t.alerts[0].asset?'已获取稳定资产标识。':'缺少稳定资产标识，请核对地址分配和设备归属。'}${t.muted?'静默至 '+stamp(t.until)+'。':''}</p>
      </details>
      <div class="ic-pairs">
        ${row('涉及资产',a.assets.join('、'))}
        ${row('告警类型',a.stages.join(' / '))}
        ${row('首次出现',stamp(a.first))}${row('最后出现',stamp(a.last))}
      </div>
      <div class="ic-group-head"><h3>主要信号</h3>${btn('tab','展开全部 '+a.count+' 条告警','timeline','ghost small')}</div>
      ${t.groups.slice(0,5).map(g=>signal(t,g)).join('')}
      ${model?`<section class="ic-model"><h3>模型复核 · ${esc(model.name)}</h3><small>${stamp(model.at)} · 发送 ${model.sent} 条脱敏摘要 · 引用已检查，语义待确认</small>
        ${model.claims.map(c=>`<article><b>${esc(c.conclusion)}</b><p>${esc(({supported:'有支持证据',uncertain:'不确定',conflicted:'存在冲突'})[c.status])}</p>
          <div class="ic-cites">支持　${c.support.map(citation).join('')||'无'}</div><div class="ic-cites">反对　${c.against.map(citation).join('')||'无'}</div>
          <p>缺口　${esc(c.gaps.join('、'))}</p><p>建议　${esc(c.next_steps.join('、'))}</p></article>`).join('')}</section>`:''}`;
  }
  function signal(t,g){
    const first=t.alerts.find(r=>r.id===g.ids[0]);
    return `<div class="ic-signal"><time>${concise(g.start)}</time><div><b>${esc(g.name)}</b><small>${esc(first.src)} → ${esc(first.dst)}　${esc(first.indicator)}</small></div>
        <span class="ic-times">× ${g.ids.length}</span>${citation(first.ref)}</div>`;
  }
  function timeline(t){
    return `<p class="ic-hint">每个事件独立编号。展开记录可查看原始告警、来源档案和对应的快照引用。所有时间按浏览器本地时间显示。</p>
      ${t.groups.map(g=>`<details class="ic-burst"><summary>${esc(g.name)}　${g.ids.length} 条　·　${stamp(g.start)}</summary>
      ${g.ids.map(id=>{
        const r=t.alerts.find(x=>x.id===id);
        return `<article id="ic-${r.ref}" class="ic-evidence">
          <div class="actions"><b>${r.ref}</b><time>${stamp(r.at)}</time>${badge(['信息','低','中','高','严重'][r.severity],tones[r.severity])}</div>
          <p>${esc(r.src||'未知')} → ${esc(r.dst||'未知')}　${esc(r.indicator)}</p>
          <small>${esc(r.node)}　/　${esc(r.rule)}　/　${esc(result[r.result]||r.result||'未知')}　/　${r.connected?'已连接':'无明确连接'}　/　角色${roles[r.actor]}</small>
          ${r.origins.map((o,i)=>`<div class="actions">${btn('raw','原始记录',r.id+'-'+i)}${anchor(o,'档案 '+o.case.slice(0,8)+' · '+o.ref)}</div>`).join('')}
          </article>`;
      }).join('')}</details>`).join('')}`;
  }
  function similar(t){
    return `<p class="ic-hint">以最早一份来源快照中属于本事件的证据，检索当前工作区历史案例。相似分只用于排序。</p>
      ${t.similar.map(x=>`<div class="ic-row"><div><strong>${esc(x.target)}</strong><small>相似分 ${x.score} · ${esc(x.verdict||'未有有效结论')} ${x.conflict?' · 资产身份冲突':''}</small></div>${anchor(x,'查看快照')}</div>`).join('')||'<div class="empty">暂无其他相似档案</div>'}`;
  }
  function log(t){
    return t.history.map(e=>`<div class="ic-row"><div><strong>${esc(e.action)}　·　${esc(e.actor)}</strong>
        <small>${esc(e.note)}${e.other?' · 关联事件 '+esc(e.other.slice(0,10)):''}</small></div><time>${stamp(e.at)}</time></div>`).join('');
  }
  function actions(t,first){
    const open=['open','working'].includes(t.state),write=can('investigate');
    return `<div class="actions ic-actions">
      <a class="button primary small" href="#remedy/${t.id}">${icon('shield')}处置验证</a>
      ${write?btn('review','人工研判'):''}
      <button type="button" class="button small" data-action="ic-tool" data-key="copilot" aria-haspopup="dialog">${icon('agent')}调查助手</button>
      <button type="button" class="button small" data-action="ic-tool" data-key="chain" aria-haspopup="dialog">${icon('monitor')}资产画像</button>
      <details class="tl-extra ic-more"><summary class="button ghost small">更多 ▾</summary><div class="panel">
        ${anchor(first,'来源档案')}
        <a class="ic-link" href="#vulns/event/${esc(t.id)}">关联漏洞 ↗</a>
        ${write?`<a class="ic-link" href="#collab/new/${esc(first.case)}/${esc(first.snapshot)}">协同调查 ↗</a>
          ${can('model')&&state.config.ai_ready&&!state.config.offline&&state.config.mode!=='demo'?btn('preview','模型复核','','ghost small'):''}
          ${open?btn('merge','合并','','ghost small')+(t.count>1?btn('split','拆分','','ghost small'):''):''}
          ${!t.protected&&t.state==='open'&&t.assessment.signals.length===1&&!t.muted?btn('mute','设置静默','','ghost small'):''}`:''}
      </div></details></div>`;
  }
  function panel(){
    const t=detail;
    if(!t)return '<div class="ic-blank"><h2>当前筛选下没有事件</h2><p>可以在全部事件中查找已静默或已处理的记录。</p>'+btn('all','查看全部')+'</div>';
    return `<div class="ic-head"><div class="op-row"><div class="actions">
       ${status(t)}<code>INC-${t.id.slice(0,10).toUpperCase()}</code>${badge(t.muted?'静默中':board.states[t.state],'outline')}
       ${t.manual?badge('人工分组','blue'):''}</div><p>${t.count} 条独立告警　/　${t.bursts} 组信号　/　${t.assets.length} 个资产标识</p></div>
       <h2>${esc(t.title)}</h2>${actions(t,t.alerts[0].origins[0])}</div>
       <div class="ic-tabs">${Object.entries({summary:'研判摘要',timeline:'证据时间线',similar:'相似案例',log:'操作记录'}).map(([k,name])=>`<button type="button" class="${k===tab?'selected':''}" data-action="ic-tab" data-key="${k}" aria-pressed="${tab===k}">${name}</button>`).join('')}</div>
       <div class="ic-content">${({summary,timeline,similar,log})[tab](t)}</div>`;
  }
  function render(){
    const s=board.stats,demo=state.config.mode==='demo';
    $('main').innerHTML=`<div class="page-heading"><div><h1>智能事件中心</h1><p class="subtitle">${demo?'合成演练':esc(state.config.instance||'当前平台')}　/　当前工作区 · 已索引 ${s.snapshots} 份调查与值守快照</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+' 刷新') }${btn('rules','静默规则 '+board.rules.length)}
      ${can('investigate')&&state.config.ready&&!state.config.offline?btn('collect',icon('plus')+' 同步告警','','primary small'):''}</div></div>
      ${describe()}
      ${board.index_warning?`<div class="ic-banner">${esc(board.index_warning)}</div>`:''}
      ${board.remaining?`<div class="ic-banner">还有 ${board.remaining} 份快照等待索引。${btn('refresh','继续处理')}</div>`:''}
      ${s.partial?`<div class="ic-banner">有 ${s.partial} 份快照覆盖不完整。统计仅反映已保留的证据，无法据此排除风险。</div>`:''}
      ${s.events||q?`<div class="ic-layout">${list()}<section id="ic-detail" class="panel ic-detail">${panel()}</section></div>`:
        `<div class="ic-blank panel"><div class="ic-mark">${icon('alert')}</div><h2>将告警整理成可复核的事件</h2>
        <p>从本地快照识别重复记录，按资产、节点和时间关联相同线索，再自动给出复核优先级。每条判断都能追溯到原始记录。</p>
        ${can('investigate')?`<div class="actions">${btn('demo','体验合成事件','','primary')}
         <a class="button" href="#${state.config.ready?'overview':'settings'}">${state.config.ready?'查看告警主机':'配置连接'}</a></div>`:''}</div>`}`;
    rendered=true;
    if($('ic-segment'))$('ic-segment').onchange=event=>{segment=event.target.value;page=1;reset()};
  }
  function dismiss(){
    if(!drawer)return;
    chain.destroy();copilot.destroy();
    drawer.close();drawer.remove();drawer=null;
    opener?.focus({preventScroll:true});opener=null;
  }
  function createDrawer(trigger){
    opener=trigger;
    drawer=document.createElement('dialog');
    drawer.id='ic-tools';
    drawer.setAttribute('aria-labelledby','ic-tool-title');
    drawer.innerHTML=`<div class="ic-tool-head"><div class="op-row">
      <span>INC-${detail.id.slice(0,10).toUpperCase()}</span><div class="actions">
      <a class="ic-link">在独立页打开 ↗</a><button class="close-button" type="button" aria-label="关闭事件工具" data-action="ic-dismiss">×</button></div></div>
      <h2 id="ic-tool-title">${esc(detail.title)}</h2>
      <div class="ic-tabs">${btn('tool',icon('agent')+' 调查助手','copilot')}${btn('tool',icon('monitor')+' 资产画像','chain')}</div></div>
      <div role="alert" class="ic-tool-error"></div><div class="ic-tool-body"></div>`;
    drawer.oncancel=e=>{e.preventDefault();dismiss()};
    drawer.onclick=e=>{if(e.target===drawer&&e.clientX<drawer.getBoundingClientRect().left)dismiss()};
    $('main').append(drawer);
    drawer.showModal();
  }
  async function openTool(trigger,key){
    if(!drawer)createDrawer(trigger);
    chain.destroy();copilot.destroy();
    drawer.querySelector('a').href=`#${key}/${detail.id}`;
    for(const b of drawer.querySelectorAll('.ic-tool-head [data-action=ic-tool]')){
      b.setAttribute('aria-pressed',b.dataset.key===key);
      b.classList.toggle('selected',b.dataset.key===key);
      if(b.dataset.key===key)b.focus({preventScroll:true});
    }
    // A fresh mount point also invalidates callbacks from a previous visit to this tool.
    const target=document.createElement('div');
    target.className='ic-tool-body';
    target.innerHTML='<div class="loading" role="status">正在加载…</div>';
    drawer.querySelector('.ic-tool-body').replaceWith(target);
    try{
      if(!await verifyAccess()||!target.isConnected)return;
      await (key==='chain'?chain:copilot).embed(target,detail);
    }catch(e){
      if(target.isConnected)target.innerHTML=`<p class="ic-banner" role="alert">${esc(e.message)}</p>${btn('refresh','刷新事件')}`;
    }
  }
  function leave(){
    if(rendered){
      const list=document.querySelector('.ic-list .ic-scroll');
      const expanded=[...document.querySelectorAll('#ic-detail .ic-content details')].map(d=>d.open);
      position={id:detail?.id,rev:detail?.rev,tab,expanded,y:window.scrollY,top:list?.scrollTop||0};
    }
    rendered=false;dismiss();ticket=selection=detail=null;popup++;
  }
  function clear(){
    rendered=false;leave();
    board=position=null;segment='active';page=1;q='';seq++;
  }
  async function show(id){
    const request=++seq,v=state.routeVersion;
    const stale=()=>request!==seq||v!==state.routeVersion;
    let next=await api('/api/incidents');
    if(stale())return;
    if(board?.scope!==next.scope){position=null;segment='active';page=1;q=''}
    copilot.observe(next.scope,next.items);
    if(segment!=='active'||q||page!==1){
      next=await api('/api/incidents/query',{scope:next.scope,view:segment,q,page});
      if(stale())return;
      copilot.observe(next.scope,next.items);
    }
    board=next;
    const selected=id||position?.id||board.items[0]?.id;
    let item=null;
    if(selected){
      try{item=await call('detail',{id:selected})}
      catch(e){
        if(stale())return;
        if(e.status!==404)throw e;
        copilot.forget(selected);position=null;
        if(id||selected===board.items[0]?.id)throw e;
        if(board.items.length)item=await call('detail',{id:board.items[0].id});
      }
    }
    if(stale())return;
    if(item)copilot.observe(board.scope,[item]);
    const prior=position,same=item&&prior?.id===item.id&&prior.rev===item.rev;
    detail=item;tab=same?prior.tab:'summary';render();
    if(same)document.querySelectorAll('#ic-detail .ic-content details').forEach((d,i)=>d.open=!!prior.expanded[i]);
    const list=document.querySelector('.ic-list .ic-scroll');
    if(list&&prior)list.scrollTop=prior.top;
    requestAnimationFrame(()=>{
      if(stale())return;
      if(!same&&id&&matchMedia('(max-width:810px)').matches)$('ic-detail')?.scrollIntoView({block:'start'});
      else window.scrollTo(0,same?prior.y:Math.min(prior?.y||0,$('ic-detail')?.offsetTop||0));
    });
  }
  async function reset(id=''){
    rendered=false;position=null;
    const hash='#incidents'+(id?'/'+id:'');
    if(location.hash===hash)await route();else location.hash=hash;
  }
  function form(action,title,body,save){
    selection={id:detail?.id,rev:detail?.rev};
    modal(title,`<form class="ic-form" id="ic-${action}">${body}${formEnd(save)}`);
  }
  async function hosts(hours,pageNo=1,keyword=''){
    const end=Math.floor(Date.now()/1000);
    windowData={time_from:end-hours*3600,time_to:end};
    const items=await api('/api/hosts',{...windowData,page:pageNo,keyword});
    const html=items.items.map(h=>`<label class="ic-check"><input type="checkbox" name="targets" value="${esc(h.machine)}"><span>${esc(h.machine)}　${esc(h.asset_name||'')}<small>${esc(h.threat_name||'')}</small></span></label>`).join('');
    const header=`<p>只读查询选中主机并保存为调查档案。最多同时选择 5 台，按套餐占用新增档案额度。不会调用外部模型。</p>
        <div class="actions"><select aria-label="查询范围" id="ic-hours">${[24,72,168].map(v=>`<option value="${v}" ${hours===v?'selected':''}>过去 ${v} 小时</option>`).join('')}</select></div>
        <div class="ic-host-search"><input type="search" id="ic-host-term" placeholder="筛选告警主机" value="${esc(keyword)}">${btn('host-search','查询')}</div>`;
    const pages=Math.max(1,Math.ceil((items.page?.total_num||items.items.length)/20));
    const pager=`<div class="actions">${pageNo>1?btn('host-page','上一页',pageNo-1):''}第 ${pageNo} / ${pages} 页${pageNo<pages?btn('host-page','下一页',pageNo+1):''}</div>`;
    form('collect','同步当前平台告警',header+`<div class="ic-checks">${html||'当前窗口没有匹配的告警主机'}</div>`+pager,'查询并保存');
    $('ic-hours').onchange=e=>hosts(Number(e.target.value),1,$('ic-host-term').value).catch(err=>toast(err.message,true));
  }
  async function saveHosts(targets){
    if(!targets.length||targets.length>5)throw new Error('请选择 1–5 台主机。');
    const report=await call('collect',{targets,...windowData,confirm:true});
    closeModal();segment='active';q='';page=1;await reset();
    const failed=report.results.filter(r=>r.error);
    if(failed.length)modal('同步结果',`<p>已保存 ${report.results.length-failed.length} 份档案，${failed.length} 台失败，${targets.length-report.results.length} 台未查询。</p>
      ${failed.map(r=>`<p>${esc(r.ip)}　${esc(r.error)}</p>`).join('')}`);
    else toast('已同步 '+report.results.length+' 份调查快照，已保留每条来源。');
  }
  async function click(b){
    const name=b.dataset.action.slice(3),key=b.dataset.key,t=detail,request=++popup;
    const canOpen=()=>request===popup&&b.isConnected&&detail===t&&!$('dialog').open&&!drawer;
    b.closest('.ic-more')?.querySelector('summary').focus({preventScroll:true});
    if(name==='tool')return openTool(b,key);
    if(name==='dismiss')return dismiss();
    if(name==='refresh')return route();
    if(name==='all'){page=1;q='';segment='all';return reset()}
    if(name==='prev'||name==='next'){page+=name==='prev'?-1:1;return reset()}
    if(name==='tab'||name==='citation'){
      tab=name==='citation'?'timeline':key;
      $('ic-detail').innerHTML=panel();
      if(name==='citation'){
        const target=$('ic-'+key);
        if(target){target.closest('details').open=true;target.classList.add('highlight');target.scrollIntoView({block:'center'})}
      }
      return;
    }
    if(name==='demo'){
      if(!confirm('进入演练将切换到合成平台，暂停真实平台调度。将查询并保存 4 份演练档案，计入套餐额度。确认继续？'))return;
      if(state.config.mode!=='demo')setConfig(await api('/api/mode',{mode:'demo'}));
      board=await api('/api/incidents');
      const end=Math.floor(Date.now()/1000);
      windowData={time_from:end-86400,time_to:end};
      return saveHosts(['192.0.2.10','192.0.2.20','192.0.2.30','192.0.2.40']);
    }
    if(name==='collect')return hosts(24);
    if(name==='host-search'||name==='host-page')return hosts(Number($('ic-hours').value),Number(key)||1,$('ic-host-term').value.trim());
    if(name==='rules'){
      modal('静默规则',`<p>仅同一设备、资产、规则、通信与失败结果均匹配的低风险告警可静默。事件和原始证据仍可在“已静默”中查看。</p>
        ${board.rules.map(r=>`<div class="ic-row"><div><strong>${esc(r.note)}</strong><small>至 ${stamp(r.expires)} · INC-${r.event.slice(0,10)}</small></div>${can('investigate')?btn('restore','解除',r.signal):''}</div>`).join('')||'<div class="empty">暂无有效静默规则</div>'}`);
      return;
    }
    if(name==='restore'){
      const r=board.rules.find(x=>x.signal===key),target=await call('detail',{id:r.event});
      form('restore','解除静默',`<p>${esc(r.note)} · ${stamp(r.expires)}</p>${note}`,'解除并记录');
      selection={id:target.id,rev:target.rev,signal:key};return;
    }
    if(name==='raw'){
      const [id,i]=key.split('-'),item=t.alerts.find(r=>r.id===id),o=item.origins[Number(i)];
      const data=await call('evidence',{id:t.id,alert:id,snapshot:o.snapshot,ref:o.ref});
      if(!canOpen())return;
      toolModal('原始告警 · '+item.ref,`<p>${anchor(o,'快照引用 '+o.ref)} · ${stamp(item.at)}</p>
        <p class="ic-hint">记录摘要 SHA-256　${id}</p>
        <pre class="ic-raw">${esc(JSON.stringify(data.record.raw,null,2))}</pre>`,b);return;
    }
    if(name==='review'){
      form('review','记录人工研判',`<p>${esc(t.title)}　/　当前为${board.states[t.state]}。只记录事件状态，不改写设备策略或来源档案。</p>
        <label class="field">新状态<select name="state">${Object.entries(board.states).filter(([k])=>k!==t.state).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select></label>${note}`,'确认研判');return;
    }
    if(name==='merge'){
      const choices=board.items.filter(x=>x.id!==t.id&&['open','working'].includes(x.state));
      if(!choices.length)throw new Error('当前页没有其他待办事件，请先调整筛选条件。');
      form('merge','合并事件',`<p>所选事件将合入「${esc(t.title)}」。请确认资产与时间相关性。合并后重新初判，旧模型建议失效，结果保持人工分组。</p>
        <label class="field">待合入事件<select name="other" required><option value="">请选择</option>${choices.map(c=>`<option value="${c.id}">${esc(c.title)} · ${esc(c.assets[0])} · ${recent(c.first)}</option>`).join('')}</select></label>${note}`,'确认合并');return;
    }
    if(name==='split'){
      form('split','拆分事件',`<p>选择移入新事件的原始告警，原事件至少保留一条。两份事件将分别重新初判，并保持人工分组。</p>
        <div class="ic-checks">${t.alerts.map(r=>`<label class="ic-check"><input type="checkbox" name="alerts" value="${r.id}"><span>${r.ref} · ${esc(r.name)}<small>${stamp(r.at)} · ${esc(r.machine)}</small></span></label>`).join('')}</div>${note}`,'拆为新事件');return;
    }
    if(name==='mute'){
      form('mute','设置限时静默',`<p>适用于当前平台和工作区内，匹配相同资产、节点和通信特征的低风险失败记录。高危、已连接、不同结果和覆盖不完整的事件仍会展示。</p>
        <label class="field">静默期限（1–30 天）<input type="number" name="days" required min="1" max="30" value="1"></label>${note}`,'启用静默');return;
    }
    if(name==='preview'){
      const preview=await call('preview',{id:t.id,rev:t.rev});
      if(!canOpen())return;
      ticket=preview;
      form('ai','复核待发送内容',`<p>接收地址　${esc(ticket.endpoint)}　/　${esc(ticket.model)}</p><p>仅发送下方脱敏摘要，最多 100 条。按模型额度计量，输出需人工核实。</p>
        <pre class="ic-raw">${esc(JSON.stringify(ticket.packet,null,2))}</pre>
        <label class="ic-check"><input type="checkbox" name="consent" required>已核对接收方和数据范围，同意本次发送</label>`,'调用一次模型');
      $('dialog').addEventListener('close',()=>{if(ticket===preview)ticket=null},{once:true});
    }
  }
  async function submit(form,v){
    const name=form.id.slice(3),fields=new FormData(form);
    try{
      if(name==='search'){q=v.q.trim();page=1;return await reset()}
      if(name==='collect')return await saveHosts(fields.getAll('targets'));
      const body={...selection,note:v.note};
      if(name==='review')body.state=v.state;
      if(name==='mute')body.days=Number(v.days);
      if(name==='merge'){body.other=v.other;body.other_rev=board.items.find(x=>x.id===v.other)?.rev}
      if(name==='split')body.alerts=fields.getAll('alerts');
      if(name==='ai')body.approval={consent:v.consent==='on',digest:ticket.digest,ticket:ticket.ticket};
      const saved=await call(name,body);
      if(!form.isConnected||!$('dialog').open)return;
      copilot.forget(body.id);
      if(body.other)copilot.forget(body.other);
      closeModal();segment=name==='mute'?'muted':'all';page=1;q='';
      await reset(saved.id);toast('事件已更新。');
    }catch(e){
      const hint=form.querySelector('.inline-error');
      if(hint)hint.textContent=e.message;else toast(e.message,true);
    }
  }
  document.addEventListener('click',e=>{
    const more=document.querySelector('.ic-more[open]');
    if(more&&!more.contains(e.target))more.open=false;
  });
  document.addEventListener('keydown',e=>{
    if(e.key!=='Escape')return;
    const more=document.querySelector('.ic-more[open]');
    if(more&&!drawer&&!$('dialog').open){
      e.preventDefault();more.open=false;more.querySelector('summary').focus({preventScroll:true});
    }
  });
  return {show,click,submit,leave,clear};
}
