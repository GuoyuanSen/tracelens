import {esc,icon,stamp,badge} from './ui.js';

const $=id=>document.getElementById(id);
const methods={oidc:'企业单点登录',local:'本地账号',emergency:'应急管理员'};
const modeNames={oidc:'企业登录',local:'本地登录',hybrid:'企业与本地登录'};
const btn=(k,t,id='',cls='small')=>`<button type="button" class="button ${cls}" data-action="iam-${k}" data-key="${esc(id)}">${t}</button>`;
const formEnd=t=>`<div class="form-footer"><span class="inline-error" role="alert"></span><button class="button primary" type="submit">${t}</button></div></form>`;
const checks=(name,map,selected)=>`<div class="iam-checks">${Object.entries(map).map(([k,v])=>`<label class="check"><input type="checkbox" name="${name}" value="${esc(k)}" ${selected.includes(k)?'checked':''}>${esc(v)}</label>`).join('')}</div>`;
const panel=(title,content,control='')=>`<section class="panel"><div class="panel-header"><h2>${title}</h2>${control}</div>${content}</section>`;
const table=(heads,rows)=>rows.length?`<div class="table-wrap"><table><thead><tr>${heads.map(x=>`<th>${x}</th>`).join('')}</tr></thead>
  <tbody>${rows.map(row=>`<tr>${row.map(x=>`<td>${x}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:'<div class="empty">暂无记录</div>';
const pair=(a,b)=>`<div class="tl-kv"><span>${esc(a)}</span><b>${esc(b)}</b></div>`;
const role=(data,p)=>[p.admin?'组织管理员':'',...p.roles.map(x=>data.roles[x])].filter(Boolean).join('、')||'个人权限';
const chips=(map,items)=>items.map(k=>badge(map[k]||k,'outline')).join(' ')||badge('只读','outline');

export function createIdentity({api,state,route,modal,closeModal,toast}){
  let data,tab,editing;
  const call=(k,p)=>api('/api/identity/'+k,p);
  const signout=()=>location.replace('/login?error=logout');
  function memberRows(){
    const keyword=$('iam-filter').value.trim().toLowerCase();
    const unit=$('iam-unit').value;
    const people=data.members.filter(m=>(m.name+' '+m.display+' '+m.unit+' '+role(data,m)).toLowerCase().includes(keyword)&&(!unit||unit===m.unit));
    $('iam-count').textContent=people.length+' 位成员';
    $('iam-people').innerHTML=table(['成员','组织分组','身份','协作角色','功能权限','状态','操作'],people.map(m=>[
      `<strong>${esc(m.display||m.name)}</strong><small class="block">${esc(m.display?m.name:m.uid.slice(0,8))}</small>`,esc(m.unit||'未分组'),
      m.oidc?badge(m.automatic?'企业组映射':'企业绑定','blue'):'本地账号',esc(role(data,m)),
      esc(m.admin?'管理员':data.profiles[m.profile]?.label||'无'),!m.enabled?badge('已停用','red'):m.available?badge('已启用','green'):badge('待重新认证','orange'),
      m.admin?(state.tenant?'<small>平台管理</small>':'<small>部署端管理</small>'):`<div class="actions">${m.automatic?'':btn('edit','编辑',m.name)}
        ${m.enabled?btn('disconnect','全部下线',m.name):''}
        ${btn('enable',m.enabled?'停用':'恢复',m.name,m.enabled?'stop small':'small')}</div>`]));
  }
  function people(){
    const units=[...new Set(data.members.map(m=>m.unit).filter(Boolean))];
    return panel('组织与成员',`${state.tenant?'<div class="toolbar"><button type="button" class="button primary small" data-action="iam-invite">＋ 添加成员</button><small>新成员默认为只读，可在下方调整职责与权限。</small></div>':''}<div class="toolbar"><input type="search" placeholder="搜索账号、组或角色" id="iam-filter" aria-label="筛选成员">
      <select id="iam-unit" aria-label="按分组筛选"><option value="">全部分组</option>${units.map(u=>`<option value="${esc(u)}">${esc(u)}</option>`).join('')}</select>
      <small id="iam-count"></small></div><div id="iam-people"></div>
      <div class="op-hint">分组用于任务分派。成员的个人档案仍按账号隔离。企业组映射由部署策略维护，登录时同步。</div>`);
  }
  function profiles(){
    return panel('功能权限角色',table(['角色','权限','维护方式','操作'],Object.entries(data.profiles).map(([k,p])=>[
      esc(p.label),`<div class="actions">${chips(data.permissions,p.caps)}</div>`,
      p.builtin?'内置':'自定义 · r'+p.rev,p.builtin?btn('copy','复制',k):btn('profile','编辑',k)])),
      btn('profile','＋ 新建角色','','primary small'))+
      panel('协作职责',`<div class="panel-body">${Object.entries(data.roles).map(([k,label])=>pair(label,({lead:'分派、改派和队列跟进',reviewer:'签署本人获授权的审批任务',analyst:'领取与提交核查',auditor:'只读审计，不能兼任其他协作角色'})[k])).join('')}</div>`);
  }
  function sessions(){
    return panel('登录会话',table(['账号','登录方式','浏览器','登录时间','最近活动','最迟到期','操作'],data.sessions.map(s=>[
      esc(s.user)+(s.current?' '+badge('当前','green'):''),methods[s.method],esc(s.device),stamp(s.created),stamp(s.seen),stamp(s.end),
      btn(s.current?'logout':'revoke',s.current?'退出登录':'强制下线',s.id)])),badge(data.sessions.length+' 个会话','blue'))+
      `<p class="op-hint">空闲 ${data.idle/60} 分钟或达到 ${data.ttl/3600} 小时上限后会话失效。企业登录还受令牌到期时间限制。退出只结束 TraceLens 会话。</p>`;
  }
  function source(){
    const s=data.sso;
    const summary=pair('组织',data.organization)+pair('组织 ID',data.org_id)+pair('登录策略',modeNames[data.mode])+
          pair('身份源',s?data.kind.toUpperCase():'未启用')+(s?pair('签发方',s.issuer)+pair('回调地址',s.callback)+
          pair('多因素认证',s.mfa?'校验已配置的 MFA 声明':'由身份源策略管理')+pair('已配置绑定',s.bindings)+'<div id="iam-check" role="status"></div>':'');
    return panel('身份源配置',`<div class="panel-body">${summary}</div>`,s?btn('check','检查连接','','primary small'):'')+
      (s?panel('用户组映射 · '+esc(s.group_claim),table(['外部组','分组','职责','功能权限'],Object.entries(s.groups).map(([key,r])=>[
          esc(key),esc(r.unit||'未分组'),chips(data.roles,r.roles||[]),esc(data.profiles[r.profile||'operator'].label)]))):'')+
      '<div class="op-hint">身份源、应急账号和组映射由部署管理员配置。<a href="https://github.com/GuoyuanSen/tracelens-tdp/blob/v1.3.0/docs/identity.md" target="_blank" rel="noreferrer">查看接入手册 ↗</a></div>';
  }
  function auditRows(){
    const q=$('iam-events-filter').value.toLowerCase().trim();
    const events=data.events.filter(e=>[e.actor,e.target,e.detail,data.labels[e.action]].join(' ').toLowerCase().includes(q));
    $('iam-events').innerHTML=table(['时间','账号','事件','对象','说明','客户端'],events.map(e=>[stamp(e.at),
      esc(e.actor),badge(data.labels[e.action]||e.action,['invalid','forbidden','unmapped','block'].includes(e.action)?'orange':'outline'),
      esc(e.target||'—'),esc(methods[e.detail]||e.detail||'—'),esc(e.client||'—')]));
  }
  async function show(id){
    if(!state.account)throw new Error('身份与会话管理仅适用于 Team。');
    const v=state.routeVersion,d=await api('/api/identity');
    if(v!==state.routeVersion)return;
    data=d;
    const tabs={sessions:'登录会话',...(d.me.admin&&state.tenant?{subscription:'套餐与用量'}:{}),...(d.me.admin?{members:'组织与成员',roles:'角色权限',source:'身份源'}:{}),...(d.audit?{audit:'安全审计'}:{})};
    tab=Object.hasOwn(tabs,id)?id:'sessions';
    let subscription;
    if(tab==='subscription'){
      const report=await api('/api/saas/current');
      if(v!==state.routeVersion)return;
      const service=report.tenant;
      const phases={active:'正式订阅',manual:'手动配额',trial:'试用中'};
      const amount=n=>Number(n).toLocaleString('zh-CN');
      const limits={cases:'新增档案',live_cases:'其中真实档案',demo_cases:'其中演练档案',playbooks:'启动剧本',models:'模型请求',tokens:'已报 Token',unreported:'用量未报',mcp:'MCP 成功',watch:'值守记录'};
      const details=pair('当前套餐',service.code?service.plan+' · v'+service.version:'手动配额')+
        pair('服务状态',phases[service.status]||'暂停')+pair('服务截止日',service.through||'长期')+
        pair('启用成员上限',service.seats)+pair('存储（MiB）',(service.used/1048576).toFixed(1)+' / '+amount(service.storage))+
        pair('并行调查上限',service.agents);
      subscription=()=>panel('本租户订阅',`<div class="panel-body">${details}</div>`)+
        panel(report.current+' 用量',table(['指标','累计','月上限','剩余'],Object.entries(limits).map(([k,title])=>{
          const used=service.usage[k],limit=service.limits[k];
          return [title,amount(used),limit==null?'—':amount(limit),limit==null?'—':amount(Math.max(0,limit-used))];
        })))+'<p class="op-hint">按 UTC+8 自然月统计，含演练操作。上限为 0 的功能不能继续新增。套餐变更请联系平台管理员。</p>';
    }
    const audit=()=>panel('登录与授权事件 · 最近 300 条','<div class="toolbar"><input type="search" id="iam-events-filter" aria-label="搜索审计记录" placeholder="查找人员、事件或说明"></div><div id="iam-events"></div>',
        '<a href="#desk/audit">协作审计 ↗</a>');
    $('main').innerHTML=`<div class="page-heading"><div><h1>${d.me.admin?'企业管理中心':'账号与安全'}</h1>
      <p class="subtitle">${esc(d.organization)}　/　${esc(d.me.name)}　·　${esc(role(d,d.me))}</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+' 刷新')}${btn('logout','退出登录','','small stop')}</div></div>
      <div class="tabs">${Object.entries(tabs).map(([k,title])=>`<a class="tab ${tab===k?'active':''}" href="#identity/${k}">${title}</a>`).join('')}</div>
      <div class="iam-screen">${{members:people,roles:profiles,sessions,source,audit,subscription}[tab]()}</div>`;
    if(tab==='members'){
      $('iam-filter').oninput=memberRows;$('iam-unit').onchange=memberRows;memberRows();
    }
    if(tab==='audit'){$('iam-events-filter').oninput=auditRows;auditRows()}
  }
  async function click(b){
    const key=b.dataset.key,action=b.dataset.action.slice(4);
    if(action==='refresh')return route();
    if(action==='switch'&&state.tenant){
      const list=state.tenants.map(x=>`<div class="tl-kv"><span>${esc(x.label)} · ${esc(x.slug)}</span>${x.slug===state.tenant?badge('当前租户','green'):btn('choose',state.loginMethod==='oidc'?'企业登录':'进入',x.slug)}</div>`).join('');
      return modal('切换租户',`<div class="panel-body"><p>当前租户　${esc(state.org)} · ${esc(state.tenant)}</p>${list}
        <p class="op-hint">切换后将重新加载工作区。请先保存未提交的内容。</p>
        <a href="/login" class="button small">使用其他身份登录</a></div>`);
    }
    if(action==='choose'&&state.tenant){
      const next=await api('/api/tenants/switch',{slug:key});
      if(next.url&&new URL(next.url).protocol==='https:'){location.assign(next.url);return}
      try{localStorage.setItem('tracelens.tenant.changed',String(Date.now()))}catch{toast('请刷新其他标签页。')}
      location.replace('/');return;
    }
    if(action==='invite'&&state.tenant){
      return modal('添加租户成员',`<form id="iam-invite" class="pb-form"><label class="field">网关账号<input name="account" required maxlength="32" placeholder="输入已有的登录账号"></label>
        <small>成员加入 ${esc(state.org)} 后默认只读，个人档案按租户隔离。</small>${formEnd('添加成员')}`);
    }
    if(action==='logout'){
      if(!confirm('退出本次 TraceLens 登录？身份提供方的会话会保留。'))return;
      await api('/auth/logout',{});signout();return;
    }
    if(action==='check'){
      await call('check',{});if($('iam-check'))$('iam-check').textContent='发现文档与签名密钥读取成功。请再用测试成员核对登录和组映射。';return;
    }
    if(action==='revoke'){
      if(!confirm('确认结束这条登录会话？'))return;
      const result=await call('revoke',{id:key});
      return result.current?signout():route();
    }
    if(action==='profile'||action==='copy'){
      const p=data.profiles[key];
      editing=action==='profile'&&p?{id:key,rev:p.rev}:{};
      return modal(editing.id?'编辑功能权限':'创建功能权限角色',`<form id="iam-profile" class="pb-form">
        <label class="field">角色名称<input required maxlength="36" name="label" value="${esc(p?.label||'')}"></label>
        ${checks('caps',data.permissions,p?.caps||[])}<small>编辑后，使用该角色的成员需要重新登录，旧 MCP 令牌失效。</small>${formEnd('保存角色')}`);
    }
    const member=data.members.find(m=>m.name===key);
    if(!member)return;
    editing={member:key,rev:member.rev,revision:member.revision};
    if(action==='edit'){
      return modal('调整成员 · '+member.name,`<form id="iam-member" class="pb-form">
        <label class="field">组织分组<input name="unit" maxlength="32" value="${esc(member.unit)}" placeholder="例如，华东 / 终端组"></label>
        <div>协作职责${checks('roles',data.roles,member.roles)}</div>
        <label class="field">功能权限<select name="profile">${Object.entries(data.profiles).map(([k,p])=>`<option value="${esc(k)}" ${member.profile===k?'selected':''}>${esc(p.label)}</option>`).join('')}</select></label>
        <small>审计员只读且不可兼任。保存会结束该成员的全部登录并撤销旧 MCP 令牌。</small>${formEnd('确认变更')}`);
    }
    if(!confirm(action==='disconnect'?'结束此成员全部会话并撤销旧 MCP 令牌？':member.enabled?'停用后撤销会话和旧 MCP 令牌，暂停后台任务。继续？':'恢复访问资格？旧会话和令牌仍然失效。'))return;
    await call(action==='enable'?'enabled':'disconnect',{...editing,enabled:!member.enabled});await route();
  }
  async function submit(form,v){
    const fields=new FormData(form);
    try{
      if(form.id==='iam-invite')await api('/api/tenants/invite',{member:v.account.trim()});
      else if(form.id==='iam-profile')await call('profile',{...editing,label:v.label,caps:fields.getAll('caps')});
      else await call('member',{...editing,unit:v.unit,roles:fields.getAll('roles'),profile:v.profile});
      closeModal();await route();toast('已更新授权。');
    }catch(e){form.querySelector('.inline-error').textContent=e.message}
  }
  return {show,click,submit};
}
