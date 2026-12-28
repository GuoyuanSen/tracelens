const labels={plan:'发布套餐',list_plan:'上架套餐',unlist_plan:'下架套餐',subscribe:'开通套餐',renew:'更新订阅',
  change_plan:'变更套餐',manual:'切换手动配额',suspend:'停用租户',enable:'恢复租户',expire:'订阅到期',export_usage:'导出用量'};
export const eventName=k=>labels[k]||k;
const $=id=>document.getElementById(id);
const statusNames={trial:'试用中',active:'正式订阅',paused:'已停用',expired:'已到期',manual:'手动配额'};
const meters={cases:'新增档案',live_cases:'真实档案',demo_cases:'演练档案',playbooks:'启动剧本',models:'模型请求',tokens:'已报 Token',unreported:'用量未报',mcp:'MCP 成功',watch:'值守记录'};
const quotaKeys=['cases','playbooks','models'];
const money=cents=>'¥'+(cents/100).toLocaleString('zh-CN',{minimumFractionDigits:2,maximumFractionDigits:2});
const format=n=>Number(n).toLocaleString('zh-CN');
const stamp=n=>new Date(n*1000).toLocaleString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai'});
const cap=n=>n==null?'不限':format(n);
const label=t=>t.code?t.plan+' · v'+t.version:'手动配额';
const presets=[
  {label:'小组版',seats:5,storage:5120,agents:2,limits:{cases:1000,playbooks:300,models:200}},
  {label:'专业版',seats:30,storage:51200,agents:6,limits:{cases:10000,playbooks:5000,models:3000}},
  {label:'企业版',seats:100,storage:204800,agents:16,limits:{cases:null,playbooks:null,models:null}}
];
function csvCell(value){
  let text=String(value);
  if(/^[\s]*[=+@\-]/.test(text))text="'"+text;
  return '"'+text.replaceAll('"','""')+'"';
}
export function mountSaas({api,node,say}){
  let current,tab,month='',tenant='',measure='cases',audience='',status='',serial=0,onSubmit;
  const area=$('saas-view'),dialog=$('saas-dialog'),inputs=$('saas-inputs');
  const button=(text,fn,cls='')=>{
    const el=node('button',text,cls);el.type='button';el.onclick=fn;return el;
  };
  const link=(title,to)=>{
    const a=node('a',title,'jump');a.href='#saas/'+to;return a;
  };
  const panel=(title,body,actions=[])=>{
    const block=node('section','','box'),top=node('div','','tools');
    top.append(node('h2',title),...actions);block.append(top,body);return block;
  };
  const line=(name,value)=>{
    const row=node('div','','monitor-detail');
    row.append(node('span',name),node('b',value));return row;
  };
  const select=(name,values,value,handler)=>{
    const el=node('select');el.setAttribute('aria-label',name);
    for(const [key,title] of values)el.add(new Option(title,key));
    el.value=value;el.onchange=()=>handler(el.value);return el;
  };
  function table(headers,rows,empty='暂无记录'){
    if(!rows.length)return node('div',empty,'empty');
    const wrap=node('div','','saas-table'),t=node('table');
    const header=t.createTHead().insertRow();
    for(const key of headers)header.append(node('th',key));
    const body=t.createTBody();
    for(const row of rows){
      const tr=body.insertRow();
      row.forEach((value,i)=>{
        const cell=tr.insertCell();cell.dataset.label=headers[i];
        if(value instanceof Node)cell.append(value);else cell.textContent=value??'—';
      });
    }
    wrap.append(t);return wrap;
  }
  function stats(groups){
    const strip=node('section','','summary');
    for(const [name,value,tail] of groups){
      const entry=node('div','','item'),main=node('strong',value);
      if(tail)main.append(node('em',tail));entry.append(node('span',name),main);strip.append(entry);
    }
    return strip;
  }
  function identity(t){
    const box=node('div');box.append(node('b',t.label),node('code',t.slug));return box;
  }
  function phase(t){
    return node('span',statusNames[t.status],'state '+(({paused:'paused',expired:'paused',trial:'running',manual:'pending'})[t.status]||''));
  }
  function near(t){return t.enabled&&t.until&&t.until-current.now<=7*86400}
  function alerts(t){
    return quotaKeys.filter(k=>t.limits[k]>0&&t.usage[k]>=t.limits[k]*.8)
      .map(k=>meters[k]+' '+Math.round(t.usage[k]/t.limits[k]*100)+'%');
  }
  function trend(tenants){
    const graph=node('div','','saas-graph'),bars=node('div','','saas-bars');
    const count=current.month===current.current?Number(current.today.slice(-2)):current.days;
    const points=Array.from({length:count},(_,i)=>{
      const day=current.month+'-'+String(i+1).padStart(2,'0');
      return {day,amount:tenants.reduce((sum,t)=>sum+(t.days[day]?.[measure]||0),0)};
    });
    const highest=Math.max(1,...points.map(x=>x.amount));
    const info=node('div','','saas-total');
    info.append(node('strong',format(points.reduce((s,x)=>s+x.amount,0))),node('span',meters[measure]+' · '+current.month));
    const note=node('span','','saas-hint');info.append(note);
    for(const [i,p] of points.entries()){
      const entry=button('',()=>{note.textContent=detail},'saas-bar');
      const before=p.day<new Date((current.started+28800)*1000).toISOString().slice(0,10);
      const detail=p.day+'　'+(before?'尚未开始计量':format(p.amount));
      entry.title=detail;entry.setAttribute('aria-label',detail);
      const signal=node('span');signal.style.height=(p.amount?Math.max(2,100*p.amount/highest):0)+'%';
      const tick=node('small',i%5===0?String(i+1):'');entry.append(signal,tick);
      entry.onfocus=entry.onmouseenter=()=>{note.textContent=detail};
      bars.append(entry);
    }
    note.textContent=points.at(-1).day+'　'+format(points.at(-1).amount);
    graph.append(info,bars,node('p','按 UTC+8 自然日累计。计量起点为 '+stamp(current.started)+'，更早的用量未回填。'));
    return panel('每日用量',graph,[select('指标',Object.entries(meters),measure,v=>{measure=v;render()})]);
  }
  function overview(){
    const all=current.tenants,active=all.filter(t=>t.status==='active'),trial=all.filter(t=>t.status==='trial');
    const due=all.filter(near),warning=all.filter(t=>t.enabled&&alerts(t).length);
    area.append(stats([['运行中租户',all.filter(t=>t.enabled).length,'/ '+all.length],
      ['正式订阅',active.length,'试用 '+trial.length],['7 天内到期',due.length,'户'],
      ['生效套餐月标价合计',money(active.reduce((s,t)=>s+t.price,0)),'']]));
    const real=all.filter(t=>t.enabled&&t.usage.live_cases>0);
    const demo=all.filter(t=>t.enabled&&t.usage.demo_cases>0&&!t.usage.live_cases);
    const idle=all.filter(t=>t.enabled&&!t.usage.cases);
    const adoption=node('section','','saas-adoption');
    const title=node('div');title.append(node('h2','本月调查使用情况'),node('p','按启用租户的新增档案来源统计'));
    adoption.append(title);
    for(const [name,items,key] of [['已开展真实调查',real,'live_cases'],['仅有演练',demo,'demo_cases'],['暂无新增档案',idle,'cases']]){
      const group=button('',()=>{
        measure=key;tenant=items.length===1?items[0].slug:'';audience=key;location.hash='saas/usage';
      });
      group.disabled=!items.length;
      group.append(node('strong',items.length),node('span',name),node('span','↗','jump'));adoption.append(group);
    }
    area.append(adoption);
    const split=node('div','','monitor-layout'),mix=node('section','','plan-mix');
    const counts=new Map();
    for(const t of all)counts.set(label(t),(counts.get(label(t))||0)+1);
    for(const [key,n] of [...counts].sort((a,b)=>b[1]-a[1])){
      const bar=node('progress');bar.max=all.length;bar.value=n;bar.setAttribute('aria-label',key);
      mix.append(line(key,n+' 户'),bar);
    }
    if(!all.length)mix.append(node('p','新建租户后可在此查看分布。'));
    split.append(trend(all),panel('套餐分布',mix,[link('套餐管理 ↗','plans')]));
    const concerns=all.filter(t=>near(t)||t.status==='expired'||warning.includes(t)).sort((a,b)=>(a.until||Infinity)-(b.until||Infinity));
    area.append(split,panel('到期与用量提醒',table(['租户','当前套餐','状态','服务截止','提醒','操作'],concerns.map(t=>[
      identity(t),label(t),phase(t),t.through||'长期',[near(t)?'即将到期':t.expired?'已到期':'',...alerts(t)].filter(Boolean).join(' · '),
      link('管理订阅 ↗','subscriptions/'+t.slug)]),'暂无临近到期或达到 80% 月额度的租户'),[link('查看全部 ↗','subscriptions')]));
    if(!current.plans.length){
      const start=node('div','','saas-start');
      start.append(node('h2','开始配置订阅'),node('p','现有租户仍沿用原来的手动配额。可从模板创建首个套餐，再选择试用或正式开通。'),
        button('查看套餐模板',()=>{location.hash='saas/plans'}));
      area.prepend(start);
    }
  }
  function plans(){
    const start=node('div','','saas-start');
    start.append(node('h2','从模板创建'),node('p','模板额度可修改，保存后才能分配给租户。'));
    for(const item of presets)start.append(button(item.label,()=>planForm(item)));
    area.append(start);
    const pack=node('div','','saas-plans');
    for(const p of current.plans){
      const card=node('section','','box'),top=node('div','','tools'),body=node('div','','saas-plan-body');
      top.append(node('h2',p.label),node('span',p.available?'已上架':'已下架',p.available?'state':'state paused'));
      const price=node('div','','plan-price');
      price.append(node('strong',money(p.price)),node('span',' / 月'));
      body.append(node('code',p.code+'　·　v'+p.version),price,line('启用成员',format(p.seats)),
        line('存储容量',format(p.storage)+' MiB'),line('并行调查',format(p.agents)));
      for(const key of quotaKeys)body.append(line(meters[key]+' / 月',cap(p.limits[key])));
      const n=current.tenants.filter(t=>t.code===p.code);
      body.append(line('已分配（含历史版本）',n.length+' 户'));
      const controls=node('div','','saas-tools');
      controls.append(button('发布新版',()=>planForm(p)),button(p.available?'下架':'上架',()=>{
        open(p.available?'下架套餐':'重新上架',p.label+' · 已有订阅保留原版本和配额。',()=>save('availability',
          {code:p.code,revision:p.revision,available:!p.available}));
      }));
      if(p.available)controls.append(button('分配',()=>assignment(null,p.code),'primary'));
      body.append(controls);card.append(top,body);pack.append(card);
    }
    area.append(pack);
  }
  function subscriptions(){
    const controls=node('div','','saas-tools');
    const filter=select('订阅状态',[['','全部状态'],...Object.entries(statusNames)],status,v=>{status=v;render()});
    const find=node('input');find.type='search';find.placeholder='按租户名称或标识搜索';find.setAttribute('aria-label','搜索租户');
    controls.append(find,filter);
    const target=node('div');
    function paint(){
      const q=find.value.trim().toLowerCase();
      const rows=current.tenants.filter(t=>(!status||t.status===status)&&(t.label+' '+t.slug).toLowerCase().includes(q)).map(t=>{
        const actions=node('div','','actions');
        actions.append(button(t.expired?'续期':'变更订阅',()=>assignment(t)),button('查看用量',()=>{
          tenant=t.slug;location.hash='saas/usage';
        }));
        if(t.code)actions.append(button('转手动',()=>open('转为手动配额',t.label+' · 保留成员、存储、并发和当前启停状态，移除套餐月额度及到期日。',
          ()=>save('subscribe',{slug:t.slug,revision:t.revision,manual:true}))));
        return [identity(t),label(t),phase(t),t.price==null?'—':money(t.price),t.through||'长期',actions];
      });
      target.replaceChildren(table(['租户','套餐版本','服务状态','月标价','服务截止','操作'],rows,'暂无匹配的租户'));
    }
    find.oninput=paint;paint();area.append(panel('租户订阅',target,[controls]));
  }
  function usage(){
    const filter=select('调查使用情况',[['','全部状态'],['live_cases','已开展真实调查'],['demo_cases','仅有演练'],['cases','暂无新增档案']],audience,v=>{tenant='';audience=v;render()});
    const group=current.tenants.filter(t=>!audience||t.enabled&&(audience==='live_cases'?t.usage.live_cases>0:
        audience==='demo_cases'?t.usage.demo_cases>0&&!t.usage.live_cases:!t.usage.cases));
    if(!group.some(t=>t.slug===tenant))tenant='';
    const chooser=select('选择租户',[['','全部租户'],...group.map(t=>[t.slug,t.label+' · '+t.slug])],tenant,v=>{tenant=v;render()});
    const pick=node('input');pick.type='month';pick.value=current.month;pick.max=current.current;
    pick.min=new Date((current.started+28800)*1000).toISOString().slice(0,7);pick.setAttribute('aria-label','统计月份');
    pick.onchange=()=>{if(pick.value){month=pick.value;load().catch(e=>say(e.message))}};
    const selected=group.filter(t=>!tenant||t.slug===tenant);
    const ctrl=node('div','','saas-tools');ctrl.append(pick,filter,chooser,button('导出所选月全部 CSV',exportRows));
    const summary=node('div','','saas-usage-tools');summary.append(node('h2','用量统计'),ctrl);
    area.append(summary,trend(selected));
    const totals=Object.keys(meters).map(k=>format(selected.reduce((sum,t)=>sum+t.usage[k],0)));
    const rows=selected.map(t=>[identity(t),...Object.keys(meters).map(k=>{
      const value=t.usage[k],limit=t.limits[k];
      if(limit==null||current.month!==current.current)return format(value);
      return node('span',format(value)+' / '+cap(limit),limit===0||value>=limit*.8?'limit-warn':'');
    })]);
    if(rows.length)rows.push(['选定范围合计',...totals]);
    area.append(panel('月度用量明细',table(['租户',...Object.values(meters)],rows)),node('p',
      '本月显示用量与当前上限，历史月份仅显示用量。真实和演练均为新增档案的子集。Token 以供应方回报为准，“用量未报”统计缺少 Token 信息的模型回执。'));
  }
  async function exportRows(){
    try{
      const result=await api('/api/saas/export',{month:current.month});
      const text=[['月份','租户标识','名称',...Object.values(meters)],...result.rows.map(r=>[result.month,...r])]
        .map(row=>row.map(csvCell).join(',')).join('\r\n');
      const url=URL.createObjectURL(new Blob(['\ufeff',text],{type:'text/csv;charset=utf-8'}));
      const a=node('a');a.href=url;a.download='TraceLens-usage-'+result.month+'.csv';a.click();
      setTimeout(()=>URL.revokeObjectURL(url),2000);
    }catch(e){say(e.message)}
  }
  function events(){
    area.append(panel('运营操作 · 最近 100 条',table(['时间（UTC+8）','操作人','动作','租户 / 套餐','详情'],
      current.events.map(([at,actor,key,target,detail])=>[stamp(at),actor,eventName(key),target,detail]))));
  }
  function open(title,hint,submit,build=()=>{}){
    $('saas-title').textContent=title;$('saas-error').textContent='';
    inputs.replaceChildren(node('p',hint));onSubmit=submit;
    build();dialog.showModal();
  }
  function input(text,name,value,type='text',max=64,min=0,optional=false){
    const group=node('label',text),field=node('input');
    field.name=name;field.type=type;field.required=!optional;
    if(type==='number'){field.min=min;field.max=max}else field.maxLength=max;
    if(type==='date')field.min=current.today;
    field.value=value??'';group.append(field);inputs.append(group);return field;
  }
  function choice(title,name,values,value){
    const group=node('label',title),field=select(title,values,value,()=>{});
    field.name=name;field.required=true;group.append(field);inputs.append(group);return field;
  }
  function planForm(p={}){
    open(p.code?'发布 '+p.label+' 的新版本':'创建套餐',p.code?'已有订阅继续使用原版本，管理员确认变更后才会应用新版额度。':
      '新套餐保存后上架，可随时下架。月标价仅供运营参考，不发起收款。',f=>{
        const limits=Object.fromEntries(quotaKeys.map(k=>[k,f[k]===''?null:Number(f[k])]));
        return save(p.code?'publish':'create',{code:p.code||f.code,label:f.label,price:Math.round(Number(f.price)*100),
          revision:p.revision,seats:Number(f.seats),storage:Number(f.storage),agents:Number(f.agents),limits});
      },()=>{
        if(!p.code)input('套餐编号','code','','text',32).pattern='[a-z][a-z0-9\\-]{1,31}';
        input('显示名称','label',p.label,'text',40);
        input('月标价（元）','price',(p.price??0)/100,'number',100000000).step='0.01';
        input('启用成员上限','seats',p.seats??10,'number',100000,1);
        input('存储容量（MiB）','storage',p.storage??10240,'number',10485760,1);
        input('并行调查上限','agents',p.agents??2,'number',1024,1);
        inputs.append(node('p','以下为自然月额度。留空表示不限，填写 0 将禁止对应新增操作。'));
        for(const key of quotaKeys)input(meters[key]+' / 月',key,p.limits?.[key],'number',1000000000,0,true);
      });
  }
  function assignment(t,code=''){
    const plans=current.plans.filter(p=>p.available);
    if(!plans.length){say('请先创建并上架套餐。');location.hash='saas/plans';return}
    if(!current.tenants.length){say('请先前往租户管理创建租户。');location.hash='tenants';return}
    open(t?'管理订阅 · '+t.label:'分配套餐','即时生效，保留本月已用量。额度不能低于当前用量。',f=>{
      const target=current.tenants.find(x=>x.slug===f.slug),p=plans.find(x=>x.code===f.code);
      return save('subscribe',{slug:target.slug,revision:target.revision,code:p.code,version:p.version,
        mode:f.mode,through:f.through,resume:f.resume==='on'});
    },()=>{
      const who=choice('租户','slug',(t?[t]:current.tenants).map(x=>[x.slug,x.label+' · '+x.slug]),t?.slug||current.tenants[0].slug);
      const options=plans.map(x=>[x.code,x.label+' · v'+x.version+' · '+money(x.price)]);
      const plan=choice('套餐','code',[['','请选择上架套餐'],...options],
        code||plans.find(x=>x.code===t?.code)?.code||'');
      const mode=choice('服务类型','mode',[['trial','试用'],['active','正式订阅']],t?.mode==='trial'?'trial':'active');
      const until=input('服务截止日（含当日，正式留空为长期）','through',t?.expired?'':t?.through,'date',64,0,true);
      const restore=node('label','到期后续订并恢复访问','saas-restore'),box=node('input');
      box.type='checkbox';box.name='resume';restore.prepend(box);inputs.append(restore);
      const detail=node('div','','saas-plan-preview');inputs.append(detail);
      function sync(){
        const target=current.tenants.find(x=>x.slug===who.value),p=plans.find(x=>x.code===plan.value);
        restore.hidden=!target.expired;if(restore.hidden)box.checked=false;
        until.required=mode.value==='trial';
        if(!p){detail.replaceChildren(line('原套餐',label(target)));return}
        detail.replaceChildren(line('原套餐',label(target)),line('新配额',p.seats+' 席 · '+p.storage+' MiB · '+p.agents+' 并行'));
        for(const k of quotaKeys)detail.append(line(meters[k]+' · 本月用量 / 新上限',target.usage[k]+' / '+cap(p.limits[k])));
        if(!target.enabled)detail.append(node('p',target.expired?'未勾选恢复访问时，续期后仍为停用。':'当前租户已停用，调整订阅后仍保持停用。'));
      }
      who.onchange=()=>{until.value='';box.checked=false;sync()};plan.onchange=mode.onchange=sync;sync();
    });
  }
  async function save(action,body){
    await api('/api/saas/'+action,body);dialog.close();say('运营配置已更新');await load();
  }
  $('saas-form').onsubmit=async e=>{
    e.preventDefault();$('saas-submit').disabled=true;$('saas-error').textContent='';
    try{await onSubmit(Object.fromEntries(new FormData(e.target)))}
    catch(err){if(dialog.open)$('saas-error').textContent=err.message;else say(err.message)}
    finally{$('saas-submit').disabled=false}
  };
  $('saas-close').onclick=$('saas-cancel').onclick=()=>dialog.close();
  $('saas-new').onclick=()=>planForm();
  $('saas-reload').onclick=()=>load().catch(e=>say(e.message));
  function render(){
    area.replaceChildren();
    const renderTab={plans,subscriptions,usage,audit:events,overview};
    renderTab[tab]();
  }
  async function load(){
    if(dialog.open)dialog.close();
    const v=++serial;
    const [,key,slug]=location.hash.split('/');
    tab=['overview','plans','subscriptions','usage','audit'].includes(key)?key:'overview';
    if(tab!=='usage'){month='';audience='';tenant=''}
    area.replaceChildren(node('div','正在读取运营数据…','empty'));
    $('saas-new').disabled=true;
    let data;
    try{data=await api('/api/saas'+(month?'?month='+encodeURIComponent(month):''))}
    catch(e){
      if(v===serial){area.replaceChildren(node('div','运营数据暂不可用，请刷新。','empty'));month=''}
      throw e;
    }
    if(v!==serial||$('saas-page').hidden)return;
    current=data; $('saas-new').disabled=false;
    $('saas-context').textContent='订阅与用量　 /　 '+current.month+'　 /　 更新于 '+stamp(current.now);
    for(const a of $('saas-tabs').children){
      if(a.hash==='#saas/'+tab)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');
    }
    if(tenant&&!current.tenants.some(t=>t.slug===tenant))tenant='';
    render();
    if(slug&&tab==='subscriptions'){
      const target=current.tenants.find(x=>x.slug===slug);
      history.replaceState(null,'','#saas/subscriptions');
      if(target)assignment(target);
    }
  }
  return load;
}
