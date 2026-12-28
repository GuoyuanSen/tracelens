import {mountSaas,eventName} from './saas.js';
const $=id=>document.getElementById(id);
const labels={create:'新建租户',edit:'编辑配额',suspend:'停用租户',enable:'恢复租户',admin:'移交管理',import:'迁移工作区'};
const titles=['租户 / 管理员','状态','成员','存储 · MiB','并行调查','操作'];
let token='',data,action,selection,timer,lastInput=Date.now();
for(const event of ['pointerdown','keydown','wheel','touchstart'])document.addEventListener(event,()=>{lastInput=Date.now()},{passive:true});
function node(kind,content='',cls=''){
  const el=document.createElement(kind);
  el.className=cls;el.textContent=content;return el;
}
function say(message){
  clearTimeout(timer);$('notice').textContent=message;$('notice').hidden=false;
  timer=setTimeout(()=>{$('notice').hidden=true},4500);
}
async function api(path,body){
  const response=await fetch(path,{method:body?'POST':'GET',cache:'no-store',
    headers:{'X-TraceLens-Token':token,'Content-Type':'application/json','X-TraceLens-Activity':Date.now()-lastInput<15000?'1':'0'},body:JSON.stringify(body)});
  if(response.status===401){location.replace('/login?error=session');throw new Error('会话已失效')}
  const result=await response.json();if(!response.ok)throw new Error(result.error||'操作失败');return result;
}
function formatMiB(bytes){
  return bytes>0&&bytes<104858?'< 0.1':(bytes/1048576).toFixed(1);
}
function usage(value,max,unit){
  const area=node('div');
  const label=value==null?'暂停':(unit==='存储'?formatMiB(value*1048576):value)+' / '+max;
  area.append(node('span',label,'usage'));
  if(value!=null){
    const bar=node('progress');bar.max=max;bar.value=value;bar.setAttribute('aria-label',unit+' '+label);area.append(bar);
  }
  return area;
}
function list(){
  const q=$('filter').value.trim().toLowerCase();
  const tenants=data.tenants.filter(x=>[x.slug,x.label,...x.admins].join(' ').toLowerCase().includes(q));
  const rows=$('rows');rows.replaceChildren();
  if(!tenants.length){
    rows.append(node('div',q?'未找到匹配的租户':'暂无租户。新建租户并指定第一位管理员后即可接入。','empty'));return;
  }
  const head=node('div','','row labels');head.append(...titles.map(t=>node('span',t)));rows.append(head);
  for(const t of tenants){
    const row=node('div','','row'),name=node('div'),state=node('div'),actions=node('div','','actions');
    name.append(node('b',t.label),node('span',t.slug+'　/　'+t.admins.join('、'),'caption'));
    const sub=t.contract;
    name.append(node('span',sub.plan+(sub.mode==='trial'?' · 试用':''),'plan-tag'));
    state.append(node('span',t.enabled?'运行中':sub.expired?'已到期':'已停用',t.enabled?'state':'state paused'));
    const subscribe=node('a',sub.expired?'续期':'订阅','jump');
    subscribe.href='#saas/subscriptions/'+t.slug;actions.append(subscribe);
    for(const kind of (t.enabled?['edit','admin','suspend']:sub.expired?[]:['enable'])){
      const b=node('button',({edit:'编辑',admin:'移交',suspend:'停用',enable:'恢复'})[kind],kind==='suspend'?'warn':'');
      b.onclick=()=>openForm(kind,t);actions.append(b);
    }
    const cells=[name,state,usage(t.members,t.seats,'成员'),usage(t.used/1048576,t.storage,'存储'),usage(t.running,t.agents,'并行调查'),actions];
    cells.forEach((cell,i)=>{cell.dataset.key=titles[i];row.append(cell)});rows.append(row);
  }
}
async function refresh(){
  data=await api('/api/tenants');
  const all=data.tenants,active=all.filter(t=>t.enabled);
  const total=(key,items=active)=>items.reduce((n,t)=>n+t[key],0);
  $('numbers').replaceChildren(...[
    ['已启用租户',active.length,'/ '+all.length],['已启用成员',total('members'),'人次'],
    ['存储用量',formatMiB(total('used',all)),'MiB'],['并行调查',total('running'),'/ '+total('agents')]
  ].map(([label,n,unit])=>{const el=node('div','','item'),v=node('strong',n);v.append(node('em',unit));el.append(node('span',label),v);return el}));
  list();
  const events=$('events');events.replaceChildren();
  for(const [at,actor,key,slug,detail] of data.events){
    const row=node('div','','event');
    row.append(node('time',new Date(at*1000).toLocaleString('zh-CN',{hour12:false})),...[
      actor,labels[key]||eventName(key),slug,detail||'—'].map(v=>node('span',v)));events.append(row);
  }
  if(!data.events.length)events.append(node('div','暂无操作记录','empty'));
}
function openForm(kind,item={}){
  action=kind;selection=item;
  $('caption').textContent=labels[kind]+(item.label?' · '+item.label:'');
  $('failure').textContent='';$('submit').textContent=kind==='edit'?'保存变更':labels[kind];
  const fields=$('fields');fields.replaceChildren();
  function field(name,label,placeholder,value='',max){
    const group=node('label',label),input=node('input');
    input.name=name;input.placeholder=placeholder;input.required=true;input.value=value;
    if(max){input.type='number';input.min=1;input.max=max}
    else input.maxLength=name==='label'?64:32;
    if(name==='slug')input.pattern='[a-z][a-z0-9\\-]{1,31}';
    group.append(input);fields.append(group);
  }
  if(kind==='create'||kind==='edit'){
    field('label','租户名称','例如，华东安全运营中心',item.label);
    if(kind==='create'){
      field('slug','租户标识 · 创建后固定','例如，east');
      field('admin','首位租户管理员','已创建的网关账号');
    }
    if(kind==='create'){
      const select=node('select');select.name='code';
      select.add(new Option('手动设置配额',''));
      for(const p of data.plans.filter(x=>x.available))select.add(new Option(p.label+' · v'+p.version,p.code));
      const name=node('label','订阅套餐');name.append(select);fields.append(name);
      const mode=node('select');mode.name='mode';
      mode.add(new Option('正式','active'));mode.add(new Option('试用','trial'));
      const status=node('label','服务类型');status.append(mode);fields.append(status);
      const date=node('input');date.type='date';date.name='through';
      const until=node('label','服务截止日（正式留空为长期）');until.append(date);fields.append(until);
      const sync=()=>{
        status.hidden=until.hidden=!select.value;
        date.required=Boolean(select.value)&&mode.value==='trial';
        const plan=data.plans.find(x=>x.code===select.value);
        for(const key of ['seats','storage','agents']){
          const input=fields.querySelector('[name='+key+']');
          if(input){input.readOnly=Boolean(plan);if(plan)input.value=plan[key]}
        }
      };
      select.onchange=mode.onchange=sync;sync();
    }
    field('seats','启用成员上限','',item.seats??50,100000);
    field('storage','存储配额（MiB）','',item.storage??10240,10485760);
    field('agents','并行调查上限','',item.agents??4,1024);
    if(item.contract?.code){
      for(const key of ['seats','storage','agents'])fields.querySelector('[name='+key+']').readOnly=true;
      fields.append(node('p','套餐已锁定资源上限，需变更额度请前往运营中心。'));
    }
  }else if(kind==='admin'){
    field('admin','新管理员','已加入本租户的网关账号');
    fields.append(node('p','移交后原管理员成为普通成员，本租户成员需重新登录并重新签发 MCP 令牌。'));
  }else fields.append(node('p',kind==='suspend'?'停用会结束该租户所有登录，旧 MCP 令牌失效，暂停领取新任务。已有数据保留。':'恢复成员访问资格和后台调度。旧会话与 MCP 令牌保持失效。'));
  $('drawer').showModal();
}
$('filter').oninput=list;
$('refresh').onclick=()=>refresh().catch(e=>say(e.message));
$('create').onclick=()=>openForm('create');
$('cancel').onclick=$('close').onclick=()=>$('drawer').close();
$('logout').onclick=async()=>{
  try{await api('/auth/logout',{});location.replace('/login?error=logout')}catch(e){say(e.message)}
};
$('change').onsubmit=async event=>{
  event.preventDefault();$('submit').disabled=true;$('failure').textContent='';
  const b={slug:selection.slug,revision:selection.revision,...Object.fromEntries(new FormData(event.target))};
  for(const key of ['seats','storage','agents'])if(key in b)b[key]=Number(b[key]);
  if(b.code)b.version=data.plans.find(p=>p.code===b.code)?.version;
  if(['enable','suspend'].includes(action))b.enabled=action==='enable';
  try{
    await api('/api/tenants/'+('enabled' in b?'enabled':action),b);
    $('drawer').close();$('filter').value='';await refresh();say(labels[action]+'成功');
  }catch(e){if($('drawer').open)$('failure').textContent=e.message;else say(e.message)}
  finally{$('submit').disabled=false}
};
try{
  const boot=await api('/api/bootstrap');
  if(!boot.platform)location.replace('/');
  else{
    token=boot.token;$('account').textContent=boot.account;
    const saas=mountSaas({api,say,node});
    const route=async()=>{
      const active=location.hash.startsWith('#saas/');
      $('saas-page').hidden=!active;
      $('tenant-page').hidden=active;
      document.title=(active?'运营':'租户')+'管理中心 · TraceLens';
      const target=active?'#saas/overview':'#tenants';
      for(const a of $('platform-nav').querySelectorAll('a')){
        if(a.hash===target)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');
      }
      if(active)await saas();else await refresh();
    };
    if(boot.cluster){
      $('cluster-nav').hidden=false;
      const panel=await import('/cluster.js');
      panel.mount({api,say,refresh:route,node});
    }else{
      window.addEventListener('hashchange',()=>route().catch(e=>say(e.message)));
      await route();
    };
  }
}catch(e){say(e.message)}
