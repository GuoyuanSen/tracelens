const $=id=>document.getElementById(id);
const kinds={agent:'自主调查',collab:'协同调查',playbook:'调查剧本',watch:'持续值守',triggers:'剧本调度',taxii:'情报订阅',notify:'协作通知',evaluation:'模型评测'};
const states={queued:'等待领取',running:'执行中',parked:'等待审批',done:'已完成',retry:'退避重试',failed:'执行失败',review:'待核实',cancelled:'已取消',partial:'部分完成'};
const changes={online:'节点上线',drain:'进入维护',resume:'恢复服务',claimed:'任务领取',takeover:'故障接管',priority:'优先级调整',cancel:'取消任务',confirm:'人工核实',capacity:'并发调整',settings:'策略变更'};
const stamp=at=>at?new Date(at*1000).toLocaleString('zh-CN',{hour12:false}):'—';
const repeating=kind=>['watch','notify','taxii','triggers'].includes(kind);

export function mount({api,node,say,refresh}){
  const view=$('cluster-view'),area=$('cluster-page');
  let model,tab,serial=0,filter='all',busy=false;
  $('platform-nav').hidden=false;
  const link=(label,target)=>{
    const a=node('a',label,'jump');a.href='#cluster/'+target;return a;
  };
  const button=(label,fn,warning=false)=>{
    const b=node('button',label,warning?'warn':'');b.type='button';b.onclick=fn;return b;
  };
  const box=(title,child,action)=>{
    const el=node('section','','box'),head=node('div','','tools');
    head.append(node('h2',title));if(action)head.append(action);
    el.append(head,child);return el;
  };
  const state=(label,tone='')=>node('span',label,'state '+tone);
  const status=s=>state(states[s]||s,['review','failed'].includes(s)?'paused':s==='running'?'running':['queued','parked','retry'].includes(s)?'pending':'');
  function grid(headers,rows,empty='暂无记录'){
    const block=node('div','','cluster-grid');
    if(!rows.length){block.append(node('div',empty,'empty'));return block}
    for(const [index,entry] of [headers,...rows].entries()){
      const row=node('div','',index?'c-row':'c-row labels');
      row.style.setProperty('--cells',String(headers.length));
      entry.forEach((value,n)=>{
        const cell=node('div');cell.dataset.label=headers[n];
        if(value instanceof Node)cell.append(value);else cell.textContent=value??'—';
        row.append(cell);
      });
      block.append(row);
    }
    return block;
  }
  function modal(title,description,operation,params,inputs=[],submit='确认'){
    const dialog=$('cluster-modal'),fields=$('cluster-fields');
    $('cluster-caption').textContent=title;$('cluster-help').textContent=description;
    fields.replaceChildren();$('cluster-error').textContent='';
    for(const [name,label,value,min,max] of inputs){
      const group=node('label',label),input=node('input');
      Object.assign(input,{name,type:'number',min,max,value,required:true});group.append(input);fields.append(group);
    }
    const confirm=$('cluster-confirm');confirm.textContent=submit;
    $('cluster-action').onsubmit=async e=>{
      e.preventDefault();confirm.disabled=true;
      const values=Object.fromEntries([...new FormData(e.target)].map(([k,v])=>[k,Number(v)]));
      try{
        await api('/api/cluster/'+operation,{...params,...values});
        dialog.close();say('已提交操作');await load();
      }catch(err){$('cluster-error').textContent=err.message}
      finally{confirm.disabled=false}
    };
    dialog.showModal();
  }
  const slotButton=n=>button('调整并发',()=>modal('调整执行并发 · '+n.name,'下次心跳生效。降低上限时，正在执行的任务会继续完成。','capacity',{id:n.name},[['slots','并发槽位',n.slots,1,8]]));
  function instances(){
    return box('节点管理',grid(['节点','角色','状态','版本','最近心跳','执行槽位','操作'],model.nodes.map(n=>{
      const actions=node('div','','actions');
      actions.append(button(n.draining?'恢复服务':'进入维护',()=>modal((n.draining?'恢复服务':'进入维护')+' · '+n.name,
        n.draining?'恢复接收新请求或新任务。':n.role==='worker'?'停止领取新任务，已领取任务继续运行。':'网关将停止向此节点分发新请求。请保留另一台可用 Web 节点。',
        'drain',{id:n.name,draining:!n.draining}),!n.draining));
      if(n.role==='worker')actions.append(slotButton(n));
      return [n.name,n.role==='worker'?'执行节点':'Web 服务',nodeState(n),n.version,stamp(n.heartbeat),n.slots?n.busy+' / '+n.slots:'—',actions];
    })),node('span','心跳间隔 5 秒'));
  }
  function nodeState(n){
    return !n.online?state('离线','paused'):n.draining?state(n.busy?'排空中':'维护中','pending'):state('在线');
  }
  function jobActions(t){
    const actions=node('div','','actions'),params={id:t.id,generation:t.generation,state:t.state};
    if(['queued','retry'].includes(t.state))actions.append(button('优先级',()=>modal('调整优先级',kinds[t.kind]+' · '+t.tenant_id,'priority',params,[['priority','调度优先级（越大越优先）',t.priority,1,100]])));
    if(['queued','running','retry'].includes(t.state))actions.append(button('取消',()=>modal('取消任务',repeating(t.kind)?'暂停该工作区的此类轮询，可从恢复页重新启用。':'终止任务的执行权。已发出的外部请求无法撤回。','cancel',params,[],'确认取消'),true));
    if(['failed','cancelled'].includes(t.state)&&repeating(t.kind))actions.append(button('重新启用',()=>modal('恢复轮询','按当前授权和配额重新检查到期任务。','retry',params)));
    if(t.state==='retry')actions.append(button('立即重试',()=>modal('提前重试','唤醒等待重试的任务，仍需重新检查授权和配额。','retry',params)));
    if(t.state==='review')actions.append(button('核实结果',()=>modal('确认已核实','请先核对外部服务记录。本操作只关闭待核实状态，不会补发外部请求。周期任务将恢复后续轮询。','confirm',{...params,confirmed:true},[],'已核实，不补发'),true));
    if(t.state==='failed'&&!repeating(t.kind))actions.append(node('span','由租户复核'));
    return actions.childElementCount?actions:'—';
  }
  function tasks(list,title){
    return box(title,grid(['任务 / 编号','租户','状态','执行节点','尝试 / 优先级','更新时间','操作'],list.map(t=>{
      const id=node('div',kinds[t.kind]||t.kind);id.append(node('code',t.id.slice(0,10)));
      const statusCell=node('div');statusCell.append(status(t.state));
      if(t.detail)statusCell.append(node('div',t.detail,'caption'));
      return [id,t.tenant_id,statusCell,t.owner,t.attempts+' / '+t.priority,stamp(t.updated),jobActions(t)];
    }), '暂无匹配任务'),node('span','最近 200 条 · '+list.length+' 条匹配'));
  }
  function history(max=120){
    return box('调度与恢复记录',grid(['时间','操作方','事件','对象','说明'],model.events.slice(0,max).map(e=>[
      stamp(e.at),e.actor,changes[e.action]||states[e.action]||e.action,e.ref.slice(0,12),kinds[e.detail]||e.detail||'—'
    ])),max<120?link('查看全部 ↗','recovery'):null);
  }
  function overview(){
    const nodes=model.nodes,summary=model.summary;
    const active=nodes.filter(n=>n.online&&!n.draining);
    const stats=node('section','','summary');
    const alerts=nodes.filter(n=>!n.online).length+(summary.review||0)+(summary.failed||0);
    for(const [label,n,tail] of [['可用节点',active.length,'/ '+nodes.length],['等待领取',(summary.queued||0)+(summary.retry||0),'项'],['近一小时完成',model.last_hour.completed,'项'],['近一小时接管',model.last_hour.takeovers,'次']]){
      const el=node('div','','item'),number=node('strong',n);number.append(node('em',tail));el.append(node('span',label),number);stats.append(el);
    }
    view.append(stats);
    if(alerts){
      const alert=node('div','','cluster-alert');alert.append(node('span',nodes.filter(n=>!n.online).length+' 个节点离线　'+(summary.review||0)+' 项待核实　'+(summary.failed||0)+' 项执行失败'),link('查看故障 ↗','recovery'));view.append(alert);
    }
    const topology=node('div','','topology');
    for(const role of ['web','worker']){
      const col=node('div','','node-group');
      col.append(node('h3',role==='web'?'Web 接入层':'调查执行层'));
      for(const n of nodes.filter(n=>n.role===role)){
        const r=node('div','','node-line'),id=node('div',n.name);
        id.append(node('code',n.role==='web'?'v'+n.version:n.busy+' / '+n.slots+' 槽位'));
        r.append(id,nodeState(n));col.append(r);
      }
      if(!nodes.some(n=>n.role===role))col.append(node('p','未发现节点'));
      topology.append(col);
    }
    const db=node('div','','db-lane');db.append(node('strong','PostgreSQL'),node('span','共享会话　 /　 任务队列　 /　 运行检查点'),state('已连接'));
    topology.append(db);
    view.append(box('集群拓扑',topology,link('管理节点 ↗','nodes')),history(6));
  }
  function resources(){
    const s=model.settings;
    const adjust=button('修改策略',()=>modal('跨节点调度策略','租约与超时按数据库时钟计算。重试次数适用于新建的调查任务。','settings',{revision:s.revision},[
      ['lease','执行租约（秒）',s.lease,20,300],['retries','最多自动重试次数',s.retries,0,8],['timeout','单次执行超时（秒）',s.timeout,60,86400]
    ]));
    const row=node('div','','policy-line');
    row.append(node('span','租约　'+s.lease+' 秒'),node('span','自动重试　'+s.retries+' 次'),node('span','执行超时　'+s.timeout+' 秒'));
    view.append(box('调度策略',row,adjust),
      box('租户资源',grid(['租户','标识','状态','并行调查上限','业务存储用量'],model.tenants.map(t=>[
        t.label,t.slug,state(t.enabled?'已启用':'已停用',t.enabled?'':'paused'),t.agents,(t.used_bytes/1048576).toFixed(2)+' / '+(t.max_bytes/1048576)+' MiB'
      ])),linkToTenants()));
  }
  function linkToTenants(){const a=node('a','管理租户配额 ↗','jump');a.href='#tenants';return a}
  function monitoring(){
    const health=model.health,diag=model.diagnostics;
    const total=health.nodes.worker[2];
    const stats=node('section','','summary');
    for(const [label,n,unit] of [
      ['到期任务最久等待',health.oldest,'秒'],['过期执行租约',health.expired,'项'],
      ['待核实外发',health.jobs.review,'项'],['可用节点并发上限',total,'个槽位']
    ]){
      const entry=node('div','','item'),value=node('strong',n);
      value.append(node('em',unit));entry.append(node('span',label),value);stats.append(entry);
    }
    const panel=node('div','','monitor-layout'),figure=node('div','','trend');
    const chart=node('div','','trend-chart'),legend=node('div','','trend-key');
    const series=[['queued','新入队'],['done','已完成'],['issues','失败或待核实']];
    for(const [key,label] of series)legend.append(node('span',label,'trend-'+key));
    const current=Math.floor(model.at/300)*300;
    const max=Math.max(1,...model.hourly.flatMap(x=>series.map(([key])=>x[key])));
    for(let i=11;i>=0;i--){
      const bucket=current-300*i,values=model.hourly.find(x=>x.bucket===bucket);
      const label=new Date(bucket*1000).toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit',hour12:false});
      const bar=node('div','','trend-group'),bars=node('div','','trend-bars');
      const detail=series.map(([key,title])=>title+' '+(values?.[key]||0)).join('，');
      bar.title=label+'　'+detail;bar.setAttribute('role','img');bar.setAttribute('aria-label',bar.title);
      for(const [key] of series){
        const count=values?.[key]||0,track=node('div','','trend-track trend-'+key);
        if(count>0){
          const value=node('span',count);
          track.style.height=(Math.max(4,Math.round(count/max*100)))+'%';track.append(value);
        }
        bars.append(track);
      }
      bar.append(bars,node('time',label));chart.append(bar);
    }
    figure.append(legend,chart,node('p','每组 5 分钟，最后一组仍在统计。仅统计已保留的调度事件。'));
    const source=node('div','','monitor-source');
    const seen=diag.last?model.at-diag.last:null;
    const label=!diag.enabled?'未启用':seen===null?'等待首次抓取':seen>120?'近期未抓取':'已收到抓取请求';
    source.append(state(label,diag.enabled&&seen!==null&&seen<=120?'':'pending'));
    for(const [key,value] of [['接入节点',model.current],['最近抓取',stamp(diag.last)],['本进程请求',diag.requests],['其中 5xx',diag.errors]]){
      const row=node('div','','monitor-detail');row.append(node('span',key),node('b',value));source.append(row);
    }
    const guide=node('a','查看监控部署指南 ↗','jump');
    guide.href='https://github.com/GuoyuanSen/tracelens-tdp/blob/v1.4.0/docs/kubernetes.md';
    guide.target='_blank';guide.rel='noreferrer';source.append(guide);
    panel.append(box('近一小时调度趋势',figure),box('Prometheus 采集',source));
    const checks=[
      ['Web 副本',health.nodes.web[0],health.nodes.web[0]>=2?'具备冗余':'检查副本和维护状态','nodes'],
      ['Worker 副本',health.nodes.worker[0],health.nodes.worker[0]>=2?'具备冗余':'检查调度和并发配置','nodes'],
      ['等待领取',health.jobs.queued+health.jobs.retry,health.oldest>120?'等待超过 120 秒':'未超过等待阈值','tasks'],
      ['需人工核实',health.jobs.review,health.jobs.review?'先核实外部回执':'暂无待核实记录','recovery']
    ];
    view.append(stats,panel,box('运行检查',grid(['检查项','当前值','判定','查看'],checks.map(([key,n,message,page],i)=>[
      key,n,state(message,(i<2?n<2:i===2?health.oldest>120:n>0)?'paused':''),link('查看详情 ↗',page)
    ]))));
  }
  function render(){
    view.replaceChildren();
    $('cluster-info').textContent='当前接入　'+model.current+'　 /　 最近更新　'+stamp(model.at);
    if(tab==='monitoring')monitoring();
    else if(tab==='nodes')view.append(instances());
    else if(tab==='tasks'){
      const tools=node('div','','task-filters');
      for(const [key,label] of Object.entries({all:'全部',queued:'排队',running:'执行中',parked:'等审批',exception:'异常'})){
        const b=button(label,()=>{filter=key;render()});b.setAttribute('aria-pressed',String(filter===key));tools.append(b);
      }
      view.append(tools,tasks(model.tasks.filter(t=>filter==='all'||t.state===filter||
        (filter==='exception'&&['review','failed','retry'].includes(t.state))||(filter==='queued'&&t.state==='retry')),'任务队列'));
    }else if(tab==='recovery'){
      const down=model.nodes.filter(n=>!n.online);
      if(down.length)view.append(box('失联节点',grid(['节点','角色','最后心跳'],down.map(n=>[n.name,n.role,stamp(n.heartbeat)])),link('查看节点 ↗','nodes')));
      view.append(tasks(model.tasks.filter(t=>['failed','review','retry','cancelled'].includes(t.state)),'异常与待核实任务'),history());
    }else if(tab==='resources')resources();
    else overview();
  }
  async function load(){
    const current=++serial;
    const hash=location.hash;
    area.hidden=!hash.startsWith('#cluster/');
    if(!area.hidden)$('saas-page').hidden=true;
    $('tenant-page').hidden=!area.hidden;
    for(const a of document.querySelectorAll('#platform-nav a,#cluster-page .cluster-tabs a')){
      if((a.closest('.cluster-tabs')?hash:area.hidden?'#tenants':'#cluster/overview')===a.hash)a.setAttribute('aria-current','page');
      else a.removeAttribute('aria-current');
    }
    document.title=(area.hidden?'租户':'集群')+'管理中心 · TraceLens';
    if(area.hidden)return refresh();
    tab=hash.split('/')[1];
    try{
      const result=await api('/api/cluster');
      if(current===serial){model=result;render()}
    }catch(e){
      if(current===serial)$('cluster-info').textContent='刷新失败 · 当前显示上次成功获取的数据';
      throw e;
    }
  }
  const safe=()=>load().catch(e=>say(e.message));
  $('cluster-refresh').onclick=safe;
  $('cluster-cancel').onclick=()=>$('cluster-modal').close();
  window.addEventListener('hashchange',safe);
  setInterval(async()=>{
    if(!busy&&!document.hidden&&!area.hidden&&!$('cluster-modal').open&&!view.contains(document.activeElement)){
      busy=true;try{await safe()}finally{busy=false}
    }
  },10000);
  safe();
}
