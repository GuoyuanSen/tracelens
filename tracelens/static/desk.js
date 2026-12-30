import {esc,icon,badge,stamp} from './ui.js';

const $=id=>document.getElementById(id);
const names={queued:'待领取',working:'办理中',review:'待审批',returned:'补证中',overdue:'已超时',
  submitted:'已提交',approved:'已通过',cancelled:'已撤销',rejected:'已驳回'};
const priority={high:'高优先级',normal:'普通',low:'低优先级'};
const repairPriority={P1:'P1',P2:'P2',P3:'P3',P4:'P4'};
const buttons={take:'领取任务',move:'重新分派',replace:'重选审批人',cancel:'撤销任务',approve:'同意',
  reject:'驳回',submit:'提交核查',return:'退回补证',revise:'补证后重新提交'};
const stages=[['queued','待领取'],['working','办理中'],['review','待审批'],['done','已结束']];
const standalone=j=>j.repair||j.exception||j.rollout;
const pending=j=>['queued','working','review','returned','overdue'].includes(j.status);
const mine=j=>j.actions.some(a=>['take','submit','approve','revise'].includes(a))||
  (j.status==='overdue'&&j.actions.length);
const tone=status=>({approved:'green',submitted:'green',overdue:'red',rejected:'red',review:'orange',
  returned:'orange',working:'blue',queued:'blue'})[status]||'outline';
const status=j=>badge(j.rollout&&j.status==='approved'?'已批准模拟':names[j.status],tone(j.status));
const btn=(action,title,id='',cls='small')=>`<button class="button ${cls}" type="button" data-action="dk-${action}" data-id="${esc(id)}">${title}</button>`;
const choice=(name,label,values,selected)=>`<label class="field">${label}<select name="${name}">${Object.entries(values)
  .map(([k,v])=>`<option value="${esc(k)}" ${String(selected)===k?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`;
const checkbox=(name,label,key,checked)=>`<label class="check"><input name="${name}" type="checkbox" value="${esc(key)}" ${checked?'checked':''}>${esc(label)}</label>`;
const formEnd=label=>`<div class="form-footer"><span role="alert" class="inline-error"></span><button class="button primary" type="submit">${label}</button></div></form>`;
const people=(d,role)=>Object.keys(d.members).filter(k=>!role||d.members[k].roles.includes(role)||role==='lead'&&d.members[k].admin);
function recipients(d,role,group=false){
  return {'':'本人',...Object.fromEntries(people(d,role).filter(k=>k!==d.actor).map(k=>['u:'+k,k])),
    ...Object.fromEntries((group?d.groups:[]).map(k=>['g:'+k,k+' · 组内领取']))};
}
function signers(d,list){
  const rows=people(d,'reviewer');
  return `<div class="field">会签人<div class="actions">${rows.map(k=>checkbox('reviewers',k,k,list.includes(k))).join('')||
    '<small>请先在 Team 成员管理中配置审批人。</small>'}</div></div>`;
}
export function humanFields(d,type,c){
  const work=['assign','supply'].includes(type),vote=['approve','cosign'].includes(type);
  const role=work?'analyst':vote?'reviewer':type==='escalate'?'lead':null;
  const target=c.unit?'g:'+c.unit:c.user?'u:'+c.user:'';
  const choices=recipients(d,role,work);
  if(target&&!Object.hasOwn(choices,target))choices[target]='原成员不可用，请重新选择';
  const help={escalate:'连接到下一项人工任务。超时后同时通知负责人并等待改派。',
    notify:'通知只含状态提醒。外部渠道由接收人单独订阅，演练不外发。',
    cosign:'Team 专用。每人每轮一票，退回补证后重新计票。',approve:'通过后继续，退回后由提交人补证，驳回会停止后续执行。'};
  const count=(c.reviewers||[]).length;
  return (type==='cosign'?signers(d,c.reviewers||[])+choice('quorum','通过票数',
    {'':'全员同意',...Object.fromEntries(Array.from({length:count},(_,i)=>[i+1,i+1+' 票']))},c.quorum||''):
    choice('recipient',work?'执行人 / 分组':vote?'审批人':type==='escalate'?'超时通知对象':'接收人',choices,target))+
    (work||vote?`<label class="field">办理时限（分钟）<input type="number" name="minutes" min="1" max="43200" value="${c.minutes??60}"></label>`+
       choice('priority','优先级',priority,c.priority||'normal'):'')+
    (vote?checkbox('independent','禁止发起人和提交人审批','on',c.independent):'')+
    `<small>${help[type]||'显示名称为任务标题，避免填写敏感信息。'}${d.team&&!d.lead?' 跨账号分派需要负责人权限。':''}</small>`;
}

const locationLabel=d=>d.scope.startsWith('demo:')?'合成演练':d.scope.startsWith('local:')?'本机离线库':d.scope;
const jobLink=j=>'#desk/task/'+j.id;
const key=id=>/^[a-f0-9]{32}$/.test(id);
const sorted=values=>[...(values||[])].sort();
const context=state=>JSON.stringify([state.tenant,state.org??state.organization,state.org_id,state.session,state.account,state.identity.actor,
  state.identity.team,state.identity.admin,state.identity.lead,sorted(state.identity.roles),sorted(state.permissions),
  state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
export function checkWorkspace(state,scope,actor){
  const current=state.config.mode==='demo'?scope.startsWith('demo:'):
    scope===(state.config.tdp_url.replace(/\/+$/,'')||'local://offline');
  if(!current||actor!==state.identity.actor||(state.account&&actor!==state.account))
    throw new Error('工作区已切换，请刷新后重新进入。');
}
// Only links rendered from this workspace start a return trip. A copied href
// opens an ordinary desk task and carries neither a return URL nor account data.
const sources=new WeakMap();
export function bindTasks(state,scope,actor,records){
  const byJob=new Map(records.map(r=>[r.job,r]));
  for(const link of $('main').querySelectorAll('.sec-stack a[href^="#desk/task/"]')){
    const record=byJob.get(link.hash.split('/')[2]);
    if(record)sources.set(link,{...record,scope,actor,context:context(state)});
  }
}
function destination(origin){
  if(origin.repair)return '#repairs/detail/'+origin.run;
  if(origin.policy)return '#autonomy';
  if(origin.remedy)return origin.event?'#remedy/'+origin.event:'#remedy';
  return '#playbooks/run/'+origin.run;
}
function matches(origin,state,d,j){
  if(!origin||!j||j.exception||j.rollout||origin.context!==context(state)||origin.actor!==d.actor||d.actor!==j.owner||
     d.team!==!!state.account||!key(j.id)||origin.job!==j.id||!key(j.run)||origin.run!==j.run||
     location.hash!==jobLink(j))return false;
  if(origin.scope&&origin.scope!==d.scope)return false;
  if(origin.repair||j.repair)return !!origin.repair&&!!j.repair;
  if(j.policy)return key(j.policy)&&origin.policy===j.policy;
  if(j.remedy)return origin.remedy&&(!origin.event||key(origin.event));
  return !origin.policy&&!origin.remedy;
}
const roleText=(d,k)=>[d.members[k]?.admin?'管理员':'',...(d.members[k]?.roles||[]).map(x=>d.role_names[x])].filter(Boolean).join(' · ')||'个人权限';
function whom(j){
  // A receipt does not need a ballot. Older projections omit vote fields.
  if(j.repair||j.remedy)return j.assignee||j.owner;
  const voters=Array.isArray(j.votes)?j.votes:[];
  const reviewers=Array.isArray(j.reviewers)?j.reviewers:[];
  if((j.exception||j.rollout)&&!pending(j))return reviewers.join('、')||'待核对';
  if(j.status==='queued')return (j.unit?j.unit+' · ':'')+'待领取';
  if(j.status==='review')return reviewers.filter(u=>!voters.includes(u)).join('、')||'待核对';
  if(j.status==='overdue')return j.backup||'待核对';
  return voters.length?voters.join('、'):j.assignee||j.owner;
}
const duration=n=>n==null?'—':n<60?n+' 秒':n<3600?Math.round(n/60)+' 分':(n/3600).toFixed(1)+' 小时';
const late=j=>pending(j)&&j.due<=Date.now()/1000;
const due=j=>j.repair?(late(j)?'已逾期 · ':'')+'截止 '+stamp(j.due):
  j.ended?stamp(j.ended)+' 结束':late(j)?'已过期':stamp(j.due)+' 前';
const caption=(d,j)=>`<div class="actions"><span class="dk-serial">TL-${j.id.slice(0,7).toUpperCase()}</span>
  ${j.trial&&!j.rollout?badge('演练','outline'):''}${badge(j.rollout?'整改模拟审批':j.exception?'例外审批':j.repair?'整改工单':
    j.remedy?'处置回执':j.policy?'只读调查审批':d.labels[j.kind],'blue')}
  ${standalone(j)?badge(j.priority==='pending'?'待核实':j.priority,j.priority==='P1'?'orange':'outline'):j.priority==='high'?badge('高优先级','orange'):''}</div>`;
const peekButton=j=>`<button class="button small" type="button" data-action="dk-peek" data-id="${esc(j.id)}"
  aria-label="快速查看 · ${esc(j.label)}" aria-haspopup="dialog">快速查看</button>`;
const summary=(d,j)=>`<article class="dk-row"><a class="dk-item" href="${jobLink(j)}">
  <div>${caption(d,j)}<strong>${esc(j.label)} ${icon('arrow')}</strong><small>${esc(j.owner)} 发起 · ${j.evidence.length?j.evidence.length+' 条引用 · ':''}第 ${j.round} 轮</small></div>
  <div>${status(j)}<small>${esc(whom(j))}</small></div><div><small>${esc(due(j))}</small>${j.quorum?`<b>${j.votes.length} / ${j.quorum} 票</b>`:esc(priority[j.priority])}</div>
  </a>${peekButton(j)}</article>`;
function timeline(data,events,links=true){
  return `<div class="dk-audit">${events.map(e=>`<div><i></i><div><strong>${esc(e.actor)} · ${esc(data.actions[e.action]||e.action)}</strong>
    ${links&&e.job?`<a class="dk-serial" href="#desk/task/${e.job}"> TL-${e.job.slice(0,7).toUpperCase()}</a>`:''}
    ${e.note?`<p>${esc(e.note)}</p>`:''}${e.refs?.length?`<small>${e.refs.map(esc).join(' · ')}</small>`:''}
    </div><small>${stamp(e.at)}</small></div>`).join('')||'<div>暂无操作记录</div>'}</div>`;
}
function board(d,jobs){
  return `<div class="dk-board">${stages.map(([key,label])=>{
    const items=jobs.filter(j=>(pending(j)?j.status==='returned'||j.status==='overdue'?'working':j.status:'done')===key);
    return `<section><div class="dk-lane"><strong>${label}</strong>${badge(items.length,'outline')}</div>${items.map(j=>`<article class="dk-card panel"><a class="dk-tile" href="${jobLink(j)}">
      ${caption(d,j)}<strong>${esc(j.label)}</strong><div class="actions">${status(j)}<small>${esc(whom(j))}</small></div>
      <small>${esc(due(j))}</small></a>${peekButton(j)}</article>`).join('')||'<small>暂无任务</small>'}</section>`;
  }).join('')}</div>`;
}
function members(d){
  if(d.team)return '<section class="panel panel-body"><h2>组织与成员</h2><p>分组、协作职责和功能权限已统一到企业管理。</p><a class="button primary" href="#identity/members">管理组织与成员 ↗</a></section>';
  return `<div class="panel"><div class="panel-header"><h2>成员与分组</h2><small>登录账号由部署端管理</small></div>
    ${Object.entries(d.members).map(([name,p])=>`<div class="dk-member"><b>${esc(name)}</b><span>${esc(p.unit||'未分组')}</span>
      <span>${esc(roleText(d,name))}</span>${btn('roles','编辑权限',name)}</div>`).join('')}</div>`;
}
const delivery={internal:'站内',pending:'待发送',attempted:'已尝试',delivered:'已送达',failed:'发送失败'};
const unreadCount=d=>d.notices.filter(n=>!n.seen).length;
const noticeType=(d,n)=>Object.hasOwn(d.actions,n.action)?d.actions[n.action]:'协作提醒';
function notices(d,subscribe){
  const enabled=subscribe&&d.channel?.configured&&!d.scope.startsWith('demo:');
  return `<section class="panel dk-notices">
    <div class="panel-header"><div class="actions"><h2>站内通知</h2><small>当前来源 · 最近 100 条</small></div>
      <div class="actions">${enabled?btn('subscribe',d.subscribed?'关闭外部提醒':'订阅外部提醒'):''}
        <span id="dk-read-control"></span></div></div>
    <div class="dk-notice-filters">
      <input type="search" id="dk-search" maxlength="160" autocomplete="off" aria-label="搜索通知" placeholder="搜索任务、编号或通知类型">
      <select id="dk-seen" aria-label="阅读状态"><option value="">全部状态</option><option value="unread">未读</option><option value="read">已读</option></select>
      <select id="dk-kind" aria-label="通知类型"></select>${btn('reset-notices','重置','','small ghost')}
      <small role="status" id="dk-matches"></small>
    </div><div id="dk-notice-list"></div></section>`;
}
function noticeRow(d,n,j){
  const title=noticeType(d,n);
  const main=j?`<a href="${jobLink(j)}"><strong>${esc(j.label)}</strong> ${icon('arrow')}</a>`:
    '<span>暂无可定位的任务</span>';
  return `<article class="dk-notice" data-seq="${esc(n.seq)}" data-seen="${!!n.seen}">
    <span>${n.seen?badge('已读','outline'):badge('未读','blue')}</span>
    <div><div class="actions"><b>${esc(title)}</b>${j?`<span class="dk-serial">TL-${j.id.slice(0,7).toUpperCase()}</span>${status(j)}`:''}</div>
      ${main}</div>
    <small>${esc(stamp(n.at))} · ${esc(delivery[n.delivery]||'站内')}</small>
    ${btn('toggle-seen',n.seen?'标为未读':'标为已读',n.seq,'small ghost')}</article>`;
}
function metrics(d){
  const s=d.stats,rate=v=>s.total?(v*100/s.total).toFixed(1)+'%':'—';
  const rows=[['平均响应',duration(s.response)],['平均处理',duration(s.duration)],['超时率',rate(s.expired)],['退回率',rate(s.returned)]];
  return `<div class="dk-stats">${rows.map(([k,v])=>`<article class="panel"><small>${k}</small><strong>${v}</strong></article>`).join('')}</div>
    <div class="panel panel-body"><h2>当前可见任务 · ${s.total} 项</h2>
    ${Object.entries(names).map(([key,label])=>{
      const n=d.jobs.filter(j=>j.status===key).length;
      return `<div class="dk-stat"><span>${label}</span><progress value="${n}" max="${s.total||1}"></progress><b>${n}</b></div>`;
    }).join('')}<small>按当前平台可见任务统计，含演练。响应统计首次领取或办理，处理时长仅统计已提交、通过或驳回的任务。超时、退回按发生过的任务计数。</small></div>`;
}
function taskHint(d,j){
  if(j.repair)return j.status==='cancelled'?'工单已撤销，保留本轮办理记录。':
    j.status==='submitted'?'回执已提交，发起人需核对复测依据并手动复核。':
    j.actions.includes('submit')?'请按实际完成时间填写回执。逾期仍可提交。':'等待当前办理人提交回执。';
  if(j.exception||j.rollout)return approvalHint(d,j);
  return j.status==='overdue'?'任务已超时或授权有变，等待负责人重新分派。':pending(j)?'此节点正在等待人工处理，其他调查可继续运行。':
    j.status==='rejected'||j.status==='cancelled'?'后续执行已停止。':j.remedy?'回执已提交，由发起人复查处置结果。':
    j.policy?'已批准单次只读调查，执行进度请以发起人的策略记录为准。':'办理结果已保存，原工作区将在可用时继续执行。';
}
const metadata=(fields,cls='')=>`<div class="dk-kv ${cls}">${fields.map(([k,v])=>
  `<div><small>${k}</small><strong>${esc(v||'—')}</strong></div>`).join('')}</div>`;
function taskHead(d,j,events,links){
  const reviewer=j.quorum&&!pending(j),person=j.repair?j.assignee:reviewer?j.reviewers.join('、'):whom(j);
  const fields=[['发起人',j.owner],['责任人',person],[j.exception?'有效期至':'截止时间',stamp(j.due)],
    [j.repair?'整改轮次':j.quorum?'审批轮次':'办理轮次','第 '+j.round+' 轮']];
  const rejected=events.find(e=>e.action==='reject')?.actor;
  const marker=user=>j.votes.includes(user)?'已同意':user===rejected?'已驳回':j.status==='review'?'待签':pending(j)?'暂停':'已结束';
  return `<header class="tl-record-head dk-head">
    <div class="actions">${caption(d,j)}${status(j)}${late(j)?badge('已逾期','red'):''}</div>
    <div class="tl-record-actions actions">${links}</div>
    <h2>${esc(j.label)}</h2><p class="subtitle">${taskHint(d,j)}</p>
    ${metadata(fields,'tl-record-meta')}
    ${j.quorum?`<div class="actions">${badge(j.votes.length+' / '+j.quorum+' 票','blue')}
      ${j.reviewers.map(u=>`<span class="dk-user">${esc(u)} · ${marker(u)}</span>`).join('')}${j.independent?badge('独立审批','outline'):''}</div>`:''}
  </header>`;
}
function exceptionSummary(j,inRecord=false){
  const ex=j.exception;
  const items=[['申请理由',ex.reason],[ex.kind==='false_positive'?'误报依据':'补偿措施',ex.controls],
    [ex.kind==='false_positive'?'误报依据编号':'依据编号',ex.reference],['AI 风险提示 · 仅供参考',ex.advice]];
  const facts=inRecord?`<small>计划复核　${stamp(ex.review_at)}</small>`:
    metadata([['发起人',j.owner],['风险优先级',j.priority==='pending'?'待核实':j.priority],
      ['计划复核',stamp(ex.review_at)],['有效期至',stamp(ex.until)]]);
  return facts+items.filter(([,v])=>v).map(([k,v])=>`<div class="dk-opinion"><b>${k}</b><p>${esc(v).replace(/\r\n?|\n/g,'<br>')}</p></div>`).join('');
}
function rolloutSummary(j,inRecord=false){
  const r=j.rollout;
  const facts=inRecord?`<small>模拟范围　${esc(r.count)} 项 · ${r.batches.length} 批</small>`:
    metadata([['发起人',j.owner],['模拟范围',r.count+' 项'],['优先级',j.priority==='pending'?'待核实':j.priority],
      ['模拟批次',r.batches.length+' 批']]);
  return `${facts}<div class="dk-opinion"><b>模拟窗口</b><p>${stamp(r.starts)} 至 ${stamp(r.ends)}</p>
      <p>首批试点 ${esc(r.batches[0])} 项${r.batches.length>1?'，后续各批依次为 '+esc(r.batches.slice(1).join('、'))+' 项':''}。</p>
      <p>计划摘要前缀　<code>${esc(r.digest)}</code></p></div>`;
}
const simulationNotice='仅批准本次离线模拟。不会修改真实系统、漏洞状态或工单，也不代表实际复测通过。';
export function approvalSummary(j){
  return j.rollout?rolloutSummary(j):exceptionSummary(j);
}
function approvalHint(d,j){
  const simulation=!!j.rollout;
  const approved=simulation?'审批已通过。发起人手动推进每批模拟前，系统会再次核对计划、权限和窗口。':'审批已通过，生效状态请以发起人的例外台账为准。';
  return j.status==='cancelled'?(simulation&&j.expired?'审批已过期，需重新申请。':'审批已撤销，本轮投票失效。'):j.status==='rejected'?'本次申请已驳回。':
    j.status==='approved'?approved:late(j)?'审批已过期，需重新申请。':
    j.votes.includes(d.actor)?'你已同意，正在等待其他审批人。':
    simulation&&j.reviewers.includes(d.actor)&&!j.actions.length?'审批授权已变化，当前无法投票。请联系发起人重新核对。':
    simulation&&j.independent&&j.priority==='P1'?'P1 计划至少需要两名独立审批人，发起人不能自审。须全员同意，任一人驳回即结束审批。':
    j.independent?'发起人不能自审。所有指定审批人同意后方可通过，任一人驳回即结束本次审批。':'Local 模式需要本人明确复核。';
}
function evidence(j,brief){
  if(j.exception||j.rollout)return `<div class="panel-body">${j.rollout?rolloutSummary(j,true):exceptionSummary(j,true)}
    ${brief?`<p class="dk-note">${j.rollout?simulationNotice:'批准例外不代表漏洞已修复。'}</p>`:''}</div>`;
  if(j.remedy||j.repair){
    const title=j.repair?'整改回执':'处置回执';
    const note=j.repair?'原始时限 '+j.minutes+' 分钟':'请核对工单依据与实际完成时间';
    return `<div class="panel-body"><div class="dk-opinion"><b>${title}</b>
      ${j.performed?`<p>${esc(j.opinion).replace(/\r\n?|\n/g,'<br>')}</p><small>${esc(j.writer)} 提交 · 实际完成时间　${stamp(j.performed)}</small>`:
        `<p>暂无回执</p>`}</div><p class="subtitle">${esc(note)}</p></div>`;
  }
  if(j.policy)return '<p class="dk-hint">请核对任务标题中的快照摘要前缀、剧本和授权范围。仅允许单次本地只读调查。</p>';
  const ordered=[...j.evidence].sort((a,b)=>(a.time||0)-(b.time||0));
  const marks={onedns:'OneDNS',edr:'EDR',onesec:'OneSEC',tdp:'TDP',intel:'情报',memory:'历史',knowledge:'知识'};
  const records=(brief?ordered.slice(0,3):ordered).map((r,index)=>{
    const previous=ordered[index-1];
    const delta=r.time&&previous?.time?r.time-previous.time:null;
    const label=r.blocked===true?'DNS 拦截':r.blocked===false?'DNS 解析':r.connected===true?'已连接':r.type==='network'?'进程外连':r.source==='edr'?'终端活动':'关联记录';
    return `<div class="dk-proof"><b>${esc(r.ref)}</b><span>${esc(marks[r.source]||'其他')} · ${label}</span>
       <small>${r.time?stamp(r.time):'时间未知'}</small><em>${delta!==null?'+'+duration(delta):'—'}</em></div>`;
  }).join('');
  const opinions=[...j.prior,...(j.opinion?[j]:[])].filter(x=>x.opinion);
  const facts=brief?j.basis.slice(0,2):j.basis;
  return `${(brief?opinions.slice(-1):opinions).map(x=>`<div class="dk-opinion"><b>${esc(x.writer)} · 核查意见</b><p>${esc(x.opinion)}</p><small>${x.refs.map(esc).join(' · ')}</small></div>`).join('')}
    ${records||`<div class="dk-hint">${j.status==='queued'?'暂无可见引用，领取后可查看分配给你的摘要。':'暂无可见引用。'}</div>`}
    ${facts.length?`<div class="dk-basis">${facts.map(f=>`<div>${badge(({supported:'有支持',suspicious:'可疑',insufficient:'待补证',conflicted:'冲突'})[f.status]||'待复核',f.status==='supported'?'green':'orange')}
      <span>${esc(f.title||f.code)}</span><small>${f.support.map(esc).join(' · ')} ${f.against.length?'反证 '+f.against.map(esc).join(' · '):''}</small></div>`).join('')}</div>`:''}`;
}
const submitLabel=j=>j.repair?'提交整改回执':j.remedy?'提交处置回执':buttons.submit;
function taskActions(d,j,origin){
  const owner=j.owner===d.actor&&key(j.run);
  if(j.repair)return `<div class="tl-record-actions actions">
    ${j.actions.includes('submit')?btn('submit','提交整改回执',j.id,'primary'):''}
    ${owner?`<a href="#repairs/detail/${j.run}">${origin?'返回':'查看'}整改工单 ↗</a>`:''}</div>
    <p class="dk-note">仅显示脱敏目标与办理记录。改派、撤销和复核由发起人在工单中心办理。</p>`;
  if(j.exception||j.rollout)return `<strong>${j.rollout?simulationNotice:'批准例外不代表漏洞已修复。'}</strong>
    <p class="dk-note">${j.rollout?'仅共享脱敏摘要。请核对范围、批次、窗口和摘要前缀。':'仅共享脱敏摘要。请核对期限、依据与剩余风险，审批意见请勿填写资产标识、报告原文或凭据。'}</p>
    <div class="tl-record-actions actions">${j.actions.includes('approve')?btn('approve',j.rollout?'仅批准模拟':'同意',j.id,'primary')+btn('reject','驳回',j.id,'stop small'):''}
      ${owner?`<a href="#${j.rollout?'rollouts':'exceptions'}/detail/${j.run}">查看${j.rollout?'模拟计划':'例外申请'} ↗</a>`:''}</div>`;
  const back=origin?destination(origin):j.policy?'#autonomy':j.remedy?'#remedy':'#playbooks/run/'+j.run;
  return `<div class="tl-record-actions actions">${['take','submit','revise','approve','return','reject','move','replace','cancel'].filter(k=>j.actions.includes(k)&&(d.team||!['move','replace'].includes(k)||j.status==='overdue')).map(k=>
    btn(k,!d.team&&['move','replace'].includes(k)?'重新计时':k==='submit'?submitLabel(j):buttons[k],j.id,['take','submit','revise','approve'].includes(k)?'primary':['reject','cancel'].includes(k)?'stop small':'small')).join('')||'<small>当前无可用操作</small>'}</div>
    <p class="dk-note">${j.policy?'审批只允许单次本地调查。请核对快照摘要、剧本和授权范围。':j.remedy?'请确认实际完成时间和工单依据。回执将交由发起人在处置验证中复查。':j.quorum?'同意仅对本轮意见有效。退回补证将清空当前票数。驳回会终止本次剧本。':'提交核查时请附上可验证的依据及引用，意见将随剧本传给下游复核人。'}</p>
    ${owner?`<a href="${back}">${j.policy?'返回自主运营策略':j.remedy?'返回处置验证':'返回原调查'} ↗</a>`:''}`;
}
function detail(d,j,origin,back,brief=false){
  const events=d.events.filter(e=>e.job===j.id);
  const links=brief?`<a class="button small primary" href="${jobLink(j)}">完整详情 ${icon('arrow')}</a>`:
    `<a class="button small" href="${back}">返回${back==='#desk/review'?'审批中心':back==='#desk/mine'?'我的待办':back==='#desk/notices'?'通知中心':'列表'}</a>`;
  const label=j.exception||j.rollout?j.independent?(j.quorum>1?'独立会签':'独立审批'):'本人复核':'办理任务';
  const info=j.repair||j.remedy?{...d,actions:{...d.actions,submit:submitLabel(j)}}:d;
  const count=j.evidence.length;
  return `<div class="${brief?'dk-stack dk-peek':'dk-detail'}">
    <div class="dk-stack"><section class="panel panel-body">${taskHead(d,j,events,links)}</section>
      <section class="panel"><div class="panel-header"><h2>证据摘要</h2>
        <small>${count?(brief&&count>3?'前 3 条 · ':'')+'共 '+count+' 条引用':'仅限当前任务'}</small></div>${evidence(j,brief)}</section></div>
    <aside class="dk-stack">
      ${brief?'':`<section class="panel"><div class="panel-header"><h2>${label}</h2>${standalone(j)?'':badge(priority[j.priority],j.priority==='high'?'orange':'outline')}</div>
        <div class="panel-body">${taskActions(d,j,origin)}</div></section>`}
      <section class="panel"><div class="panel-header"><h2>执行记录</h2><small>${brief&&events.length>2?'最近 2 条':'最新在前'}</small></div>
        ${timeline(info,brief?events.slice(0,2):events,false)}</section>
    </aside></div>`;
}

export function createDesk({state,api,modal,closeModal,toast,route}){
  let data,page,timer,operation,origin,boardMode=true,trip,preview,access;
  let noticeQuery,noticeMatches=[],marking=false,noticeVersion=0;
  function drawNotices(){
    const d=data,query=noticeQuery;
    const jobs=new Map(d.jobs.filter(j=>key(j.id)).map(j=>[j.id,j]));
    const kinds=new Map(d.notices.map(n=>[n.action,noticeType(d,n)]));
    if(!kinds.has(query.kind))query.kind='';
    $('dk-kind').innerHTML='<option value="">全部类型</option>'+[...kinds].map(([k,v])=>
      `<option value="${esc(k)}" ${query.kind===k?'selected':''}>${esc(v)}</option>`).join('');
    const term=query.q.trim().toLowerCase();
    noticeMatches=d.notices.filter(n=>{
      const j=jobs.get(n.job);
      return (!query.seen||n.seen===(query.seen==='read'))&&(!query.kind||query.kind===n.action)&&
        (!term||[noticeType(d,n),j?.label,j&&'TL-'+j.id].join(' ').toLowerCase().includes(term));
    });
    const unread=unreadCount(d);
    $('dk-matches').textContent='匹配 '+noticeMatches.length+' 条 · 共 '+unread+' 条未读';
    document.querySelector('#main .tab[href="#desk/notices"]').textContent='通知 '+unread;
    const count=noticeMatches.filter(n=>!n.seen).length;
    $('dk-read-control').innerHTML=`<button type="button" class="button small" data-action="dk-read" ${marking||!count?'disabled':''}>
      标记筛选结果已读${count?' ('+count+')':''}</button>`;
    $('dk-notice-list').innerHTML=noticeMatches.map(n=>noticeRow(d,n,jobs.get(n.job))).join('')||
      `<div class="empty">${d.notices.length?'暂无匹配通知，请调整筛选条件。':'暂无站内通知。'}</div>`;
  }
  function bindNotices(saved){
    const q=noticeQuery=saved?.notice||{q:'',kind:'',seen:''};
    $('dk-search').value=q.q;
    $('dk-seen').value=q.seen;
    $('dk-search').oninput=e=>{q.q=e.target.value;drawNotices()};
    $('dk-seen').onchange=e=>{q.seen=e.target.value;drawNotices()};
    $('dk-kind').onchange=e=>{q.kind=e.target.value;drawNotices()};
    drawNotices();
    if(saved)requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(noticeQuery!==q||page!=='notices'||access!==context(state))return;
      window.scrollTo(0,saved.y);
      const link=$('dk-notice-list').querySelector(`[data-seq="${saved.seq}"] a`);
      (link||$('dk-search')).focus({preventScroll:true});
    }));
  }
  async function markNotices(id){
    if(page!=='notices'||marking)return;
    const rows=id?noticeMatches.filter(n=>String(n.seq)===id):noticeMatches.filter(n=>!n.seen);
    if(!rows.length||rows.some(n=>!Number.isSafeInteger(n.seq)))return;
    const seqs=rows.map(n=>n.seq),seen=!id||!rows[0].seen,previous=data;
    if(!id&&seqs.length>1&&!confirm('将筛选结果中的 '+seqs.length+' 条未读通知标为已读？'))return;
    marking=true;noticeVersion++;
    try{
      const result=await send('seen',{seqs,seen});
      if(previous!==data||access!==context(state))return;
      if(!result.ok||result.count!==seqs.length)throw Error('未能核对通知状态，请刷新。');
      for(const n of rows)n.seen=seen;
      toast('已将 '+rows.length+' 条通知标为'+(seen?'已读':'未读'));
    }catch(error){
      if(previous!==data)return;
      if(stale(error))return unavailable(changed);
      throw error;
    }finally{
      if(previous===data){
        marking=false;noticeVersion++;
        drawNotices();
        if(id)($('dk-notice-list').querySelector(`[data-id="${id}"]`)||$('dk-seen')).focus({preventScroll:true});
      }
    }
  }
  const plainClick=e=>!e.defaultPrevented&&!e.button&&!e.metaKey&&!e.ctrlKey&&!e.shiftKey&&!e.altKey;
  const changed='工作区已切换或权限已变化，请刷新后重新进入。';
  const stale=err=>[401,403,404].includes(err.status);
  // Only keep the return position for a real link in this view. Never persist
  // a member filter, a job or the source of an approval in browser storage.
  function remember(id,opener){
    const filters=document.querySelector('.dk-filters');
    if(!filters||!key(id)||!opener.closest('#dk-results')||!/^#desk(?:\/(?:mine|review|issued|board))?$/.test(location.hash))return;
    const fields=Object.fromEntries([...filters.querySelectorAll('select')].map(s=>[s.name,s.value]));
    trip={id,hash:location.hash,fields,boardMode,access,scope:data.scope,y:scrollY,
      peek:opener.dataset.action==='dk-peek',index:[...$('dk-results').querySelectorAll('article')].indexOf(opener.closest('article'))};
  }
  function restore(saved){
    const filters=document.querySelector('.dk-filters');
    for(const field of filters.querySelectorAll('select')){
      if([...field.options].some(o=>o.value===saved.fields[field.name]))field.value=saved.fields[field.name];
    }
    redraw();
    const rows=$('dk-results').querySelectorAll('article');
    const row=$('dk-results').querySelector(`[href="#desk/task/${saved.id}"]`)?.closest('article')||rows[Math.min(saved.index,rows.length-1)];
    const target=row?.querySelector(saved.peek?'button':'a')||filters.querySelector('select');
    // The shell restores window scroll in its first frame.
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(!target.isConnected||$('dialog').open||saved.access!==context(state))return;
      window.scrollTo(0,saved.y);
      target.focus({preventScroll:true});
      const rect=target.getBoundingClientRect();
      if(rect.bottom<=0||rect.top>=innerHeight)target.scrollIntoView({block:'nearest'});
    }));
  }
  document.addEventListener('keydown',e=>{
    if(page!=='task'||!trip||e.key!=='Escape'||e.defaultPrevented||e.isComposing||$('dialog').open)return;
    if(location.hash==='#desk/task/'+trip.id&&trip.access===context(state))location.hash=trip.hash;
  });
  $('main').addEventListener('click',e=>{
    const link=e.target.closest('a[href^="#desk/task/"]');
    if(!link||!plainClick(e)||link.target)return;
    if(page==='notices'&&link.closest('#dk-notice-list')){
      trip={id:link.hash.split('/')[2],hash:'#desk/notices',scope:data.scope,access,y:scrollY,boardMode,
        notice:{...noticeQuery},seq:link.closest('[data-seq]').dataset.seq};
    }
    if(link.closest('#dk-results'))remember(link.hash.split('/')[2],link);
    const run=location.hash.match(/^#playbooks\/run\/([a-f0-9]{32})$/);
    const order=location.hash.match(/^#repairs\/detail\/([a-f0-9]{32})$/);
    origin=sources.get(link);
    if(order&&link.matches('.rp-receipt')&&/^#desk\/task\/[a-f0-9]{32}$/.test(link.hash)){
      origin={repair:true,run:order[1],job:link.hash.split('/')[2],actor:state.identity.actor,context:context(state)};
    }
    if(run&&link.closest('#pb-exec,#pb-side')){
      origin={run:run[1],job:link.hash.split('/')[2],actor:state.identity.actor,context:context(state)};
    }
    if(origin&&location.hash!==destination(origin))origin=null;
  });
  const send=(kind,body={})=>api('/api/desk/'+kind,{scope:data.scope,...body});
  const task=id=>data?.jobs.find(j=>j.id===id);
  function clear(){
    if(page)$('main').replaceChildren();
    destroy();
    trip=origin=access=null;boardMode=true;
  }
  function unavailable(message){
    clear();
    $('main').innerHTML=`<div class="callout error">${esc(message)}</div>`;
  }
  async function readDesk(verifySession){
    const owner=context(state);
    const [d,session]=await Promise.all([api('/api/desk'),state.account&&verifySession?api('/api/bootstrap'):null]);
    const me=state.identity;
    if(owner!==context(state)||(session&&owner!==context(session))||d.team!==!!state.account||
       ['admin','lead'].some(k=>me[k]!==undefined&&!!me[k]!==!!d[k])||
       JSON.stringify(sorted(me.roles))!==JSON.stringify(sorted(d.roles))||
       (state.config.mode==='demo'&&me.scope?.startsWith('demo:')&&d.scope!==me.scope))
      throw Object.assign(Error(changed),{status:403});
    try{checkWorkspace(state,d.scope,d.actor)}
    catch(err){throw Object.assign(err,{status:403})}
    return d;
  }
  function peek(opener,id){
    const dialog=$('dialog');
    if(dialog.open||!opener.closest('#dk-results')||!task(id))return;
    const version=state.routeVersion;
    modal('快速查看',`<div class="tl-peek" id="dk-preview"><p class="dk-hint" role="status">正在核对任务…</p></div>`);
    dialog.classList.add('evidence-drawer');
    dialog.scrollTop=0;
    const root=$('dk-preview');
    preview={id,root};
    root.onclick=e=>{
      if(plainClick(e)&&e.target.closest('a[href^="#desk/task/"]'))remember(id,opener);
    };
    dialog.addEventListener('close',()=>{
      if(preview?.root!==root)return;
      preview=null;
      if(!dialog.open&&version===state.routeVersion&&opener.isConnected)opener.focus({preventScroll:true});
    },{once:true});
    refresh(true);
  }
  // Refresh on open and on return to the tab. A late reply must not reopen a
  // dismissed preview, replace another task or interrupt a valid edit.
  async function refresh(verifySession=false){
    const previous=data,view=preview,version=state.routeVersion,reads=noticeVersion;
    const active=()=>previous===data&&view===preview&&version===state.routeVersion&&(!view||view.root.isConnected&&$('dialog').open);
    try{
      const fresh=await readDesk(verifySession);
      if(!active())return;
      if(access!==context(state)||fresh.scope!==data.scope)return unavailable(changed);
      if(page==='notices'){
        if(!marking&&reads===noticeVersion&&(JSON.stringify(data.notices)!==JSON.stringify(fresh.notices)||
            data.jobs.length!==fresh.jobs.length||fresh.jobs.some((j,i)=>j.id!==data.jobs[i].id||j.rev!==data.jobs[i].rev))){
          data.jobs=fresh.jobs;data.notices=fresh.notices;drawNotices();
        }
        return;
      }
      const id=view?.id||location.hash.split('/')[2],j=task(id),next=fresh.jobs.find(x=>x.id===id);
      if(j&&!next)return unavailable('当前平台未找到该任务或已无权限。');
      if(j&&JSON.stringify(next.actions)!==JSON.stringify(j.actions)){
        if(j.rev===next.rev)trip=null;
        return route();
      }
      if(j&&j.rev!==next.rev){
        if(!$('dialog').open||view)return route();
        return;
      }
      if(view&&next&&!view.root.querySelector('.dk-peek'))view.root.innerHTML=detail(fresh,next,null,null,true);
      if(!view&&data.team&&page!=='task'){
        const visible=new Set(fresh.jobs.map(x=>x.id));
        if(data.jobs.some(job=>!visible.has(job.id)))return route();
      }
    }catch(err){
      if(!active())return;
      if(stale(err))return unavailable(err.message);
      if(view)view.root.textContent=err.message;
      else toast(err.message,true);
    }
  }
  window.addEventListener('focus',()=>{if(page&&data)refresh(true)});
  function inTab(d,j){
    if(page==='mine')return mine(j);
    if(page==='issued')return j.owner===d.actor;
    if(page==='review')return j.quorum>0&&(j.reviewers.includes(d.actor)||j.owner===d.actor||d.lead);
    return true;
  }
  function list(d){
    const rows=d.jobs.filter(j=>inTab(d,j));
    return `<div class="dk-filters">
      ${choice('owner','办理人',{'':'全部成员',...Object.fromEntries([...new Set(rows.map(whom))].map(k=>[k,k]))},'')}
      ${choice('status','状态',{'':'全部状态',...names},'')}
      ${choice('priority','优先级',{'':'全部优先级',...priority,...(rows.some(standalone)?repairPriority:{}),...(rows.some(j=>j.exception||j.rollout)?{pending:'待核实'}:{})},'')}
      <div class="actions">${page==='board'?btn('switch',boardMode?'列表视图':'看板视图'):''}<small id="dk-count"></small></div>
      </div><div id="dk-results"></div>`;
  }
  function redraw(){
    const filters=document.querySelector('.dk-filters');if(!filters)return;
    const val=name=>filters.querySelector('[name="'+name+'"]').value;
    const d=data,rows=d.jobs.filter(j=>inTab(d,j)&&
      (!val('owner')||whom(j)===val('owner'))&&(!val('priority')||j.priority===val('priority'))&&(!val('status')||j.status===val('status')));
    $('dk-count').textContent=rows.length+' 项';
    $('dk-results').innerHTML=rows.length?page==='board'&&boardMode?board(d,rows):
      `<div class="panel">${rows.map(j=>summary(d,j)).join('')}</div>`:
      `<section class="panel dk-empty">${icon('desk')}<h2>${page==='mine'?'暂无需要你办理的任务':'没有匹配的任务'}</h2>
        <p>可以用合成案例演练分派、补证和审批，或在剧本中添加人工协作节点。</p>
        <a href="#playbooks/review" class="button small">查看人工复核模板 ↗</a></section>`;
    filters.onchange=redraw;
  }
  async function show(tab,id){
    const v=state.routeVersion,hash=location.hash;
    let d;
    try{d=await readDesk(true)}catch(err){
      if(v!==state.routeVersion||hash!==location.hash)return;
      clear();
      throw err;
    }
    if(v!==state.routeVersion||hash!==location.hash)return;
    data=d;
    const current=context(state);
    if(access!==current||trip&&trip.scope!==d.scope){trip=null;boardMode=true}
    access=current;
    const unread=unreadCount(d);
    const tabs={mine:'我的待办 '+d.jobs.filter(mine).length,board:'团队看板',review:'审批中心',issued:'我发起的',
                 notices:'通知 '+unread,audit:'操作审计',metrics:'协作统计',...(d.admin?{members:'成员管理'}:{})};
    if(!d.team)tabs.board='任务看板';
    page=tab==='task'?'task':Object.hasOwn(tabs,tab)?tab:'mine';
    const j=task(id);
    if(page==='task'&&!j)trip=null;
    const saved=trip&&trip.hash===hash?trip:null;
    if(saved){boardMode=saved.boardMode;trip=null}
    const back=trip?.hash||(j?.exception||j?.rollout?'#desk/review':'#desk/mine');
    if(!matches(origin,state,d,j))origin=null;
    else if(origin.repair)origin.scope=d.scope;
    const readOnly=d.roles.includes('auditor')||(d.team&&!state.permissions.includes('automate'));
    $('main').innerHTML=`<div class="page-heading"><div><h1>${page==='notices'?'通知中心':'协作中心'}</h1><p class="subtitle">${esc(locationLabel(d))} ·
      ${d.team?esc(d.actor)+' · '+esc(roleText(d,d.actor)):'Local · 个人审批'}</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+' 刷新')}
      ${readOnly||page==='notices'?'':`<a href="#playbooks/review" class="button small">编排人工任务</a>${btn('example','发起协作演练','','primary')}`}</div></div>
      <div class="tabs mg-tabs">${Object.entries(tabs).map(([k,t])=>`<a href="${d.team&&k==='members'?'#identity/members':'#desk/'+k}" class="tab ${k===page?'active':''}">${esc(t)}</a>`).join('')}
      ${page==='task'?'<span class="tab active">任务详情</span>':''}</div>
      ${page==='task'?j?detail(d,j,origin,back):'<div class="empty">当前平台未找到该任务或已无权限。</div>':
      page==='notices'?notices(d,!readOnly&&(!d.team||state.permissions.includes('investigate'))):page==='metrics'?metrics(d):page==='members'?members(d):
      page==='audit'?`<section class="panel"><div class="panel-header"><h2>操作审计</h2><small>当前可见范围 · 最近 500 条</small></div>${timeline(d,d.events)}</section>`:list(d)}
      <div class="dk-note">仅显示当前平台授权范围内的任务。演练不会发送外部通知。${d.team&&!d.lead?' 分派给其他账号需要值班负责人权限。':''}</div>`;
    if(page==='notices')bindNotices(saved);
    else if(saved)restore(saved);
    else redraw();
    const poll=async()=>{
      if(v!==state.routeVersion||data!==d)return;
      if(!document.hidden&&(preview||j||d.team||page==='notices'))await refresh(page==='notices');
      if(v===state.routeVersion&&data===d)timer=setTimeout(poll,10000);
    };
    timer=setTimeout(poll,10000);
  }
  function destroy(){
    clearTimeout(timer);
    if($('dialog').open&&$('dialog').querySelector('#dk-preview,#dk-act,#dk-demo,#dk-member'))closeModal();
    $('dk-preview')?.remove();
    preview=data=page=operation=noticeQuery=null;noticeMatches=[];marking=false;noticeVersion++;
    if(trip&&location.hash!==trip.hash&&location.hash!=='#desk/task/'+trip.id)trip=null;
    if(origin&&location.hash!=='#desk/task/'+origin.job)origin=null;
  }
  function demo(){
    modal('新建协作演练',`<form class="pb-form" id="dk-demo">
      <div class="dk-opinion"><b>外连核查与人工复核</b><p>合成案例 · 进程外连早于 DNS 拦截 36 秒。先核实终端归属，再复核时序结论。</p></div>
      ${choice('assignee','核查人 / 组队列',recipients(data,'analyst',true),'')}
      ${choice('reviewer','审批人',recipients(data,'reviewer'),'')}
      ${checkbox('independent','禁止发起人和核查人审批','on',false)}
      <small>本次演练会创建站内待办。接收人可以看到任务名称、脱敏证据和人工意见。不会查询外部服务。</small>${formEnd('开始演练')}`);
  }
  async function click(b){
    const action=b.dataset.action.slice(3),id=b.dataset.id;
    if(action==='refresh')return route();
    if(!data||access!==context(state))return unavailable(changed);
    if(action==='peek')return peek(b,id);
    if(action==='switch'){boardMode=!boardMode;b.textContent=boardMode?'列表视图':'看板视图';return redraw()}
    if(action==='example')return demo();
    if(action==='read')return markNotices();
    if(action==='toggle-seen'&&id)return markNotices(id);
    if(action==='reset-notices'&&page==='notices'){bindNotices();$('dk-search').focus();return}
    if(action==='subscribe'){
      const enabled=!data.subscribed;
      if(!confirm(enabled?'确认向 '+data.channel.host+' 发送协作状态提醒？不包含人员、任务内容和证据。':'关闭当前平台的协作提醒？'))return;
      await send('subscribe',{enabled,consent:true});return route();
    }
    if(action==='roles'){
      const p=data.members[id];
      operation={member:id,revision:p.rev};
      return modal('配置成员 · '+id,`<form id="dk-member" class="pb-form">
       <label class="field">分组<input name="unit" maxlength="32" placeholder="例如，终端组" value="${esc(p.unit)}"></label>
       <div class="actions">${Object.entries(data.role_names).map(([k,v])=>checkbox('roles',v,k,p.roles.includes(k))).join('')}</div>
       <small>协作角色在本部署所有平台生效。负责人能查看共享任务并分派，分析员可办理，审批人可投票。审计员只读且不能兼任。管理员由部署配置指定。</small>
       ${formEnd('保存权限')}`);
    }
    const j=task(id);
    if(!j?.actions.includes(action))return;
    operation={action,id,revision:j.rev};
    if(action==='take'){
      const request=operation;
      await send('act',request);
      if(operation!==request||!b.isConnected||access!==context(state))return;
      await route();toast('已领取，只有当前办理人可提交。');return;
    }
    const subject=`<div class="dk-confirm-subject">
      <strong>${esc(j.label)}</strong>
      <span>TL-${j.id.slice(0,7).toUpperCase()} · 第 ${esc(j.round)} 轮 · 经办人 ${esc(whom(j)||'待核对')}</span>
      <span>截止 ${esc(stamp(j.due))} · 本次操作人 ${esc(data.actor)}</span></div>`;
    if(j.rollout){
      const approve=action==='approve';
      return modal(approve?'仅批准本次模拟':'驳回本次模拟',`<form class="pb-form" id="dk-act">
        ${subject}${rolloutSummary(j)}
        <p>${approve?simulationNotice:'驳回将结束本次审批，该计划不能继续模拟。'}</p>
        <small>每人只能投票一次。仅记录审批选择，不收集自由文本。</small>
        ${formEnd(approve?'确认仅批准模拟':'确认驳回')}`);
    }
    const needRefs=['submit','revise'].includes(action);
    const risk={return:'已投的票将全部失效，补证后重新审批。',reject:'驳回后停止后续执行。',cancel:'撤销后本轮剧本停止，保留审计记录。',
      approve:'仅确认当前版本的意见和证据。达到要求票数后继续执行。',
      replace:'重新计时并作废旧票。请保持原审批人数。',move:'改派会重新计时。'};
    if(j.exception){
      risk.approve='仅同意本次例外申请。批准例外不代表漏洞已修复。';
      risk.reject='驳回将结束本次例外审批。';
    }
    if(j.policy){
      risk.approve='仅批准本次快照的本地只读调查。策略检查时会再次核对输入和权限，不执行处置。';
      risk.reject='本次调查不会执行。策略下次检查时将停止派发。';
    }
    const receipt=needRefs&&(j.remedy||j.repair),title=receipt?submitLabel(j):buttons[action];
    if(needRefs)risk[action]=receipt?'仅提交本轮回执，后续仍需发起人复核。':'提交后将按当前剧本进入下一步，核查意见与引用会留在本轮记录中。';
    modal(title,`<form class="pb-form" id="dk-act">${subject}
     ${j.exception?exceptionSummary(j):''}
     ${risk[action]?`<p>${risk[action]}</p>`:''}
     ${action==='move'?choice('member','办理人',Object.fromEntries([...new Set([data.actor,...people(data,'analyst')])].map(k=>[k,k])),j.assignee):''}
     ${action==='replace'?`<div class="actions">${[...new Set([data.actor,...people(data,'reviewer')])].map(k=>checkbox('reviewers',k,k,j.reviewers.includes(k))).join('')}</div>`:''}
     ${needRefs&&j.evidence.length?`<div class="field">引用证据 · 至少选择一条<div class="actions">${j.evidence.map(e=>checkbox('refs',e.ref,e.ref,false)).join('')}</div></div>`:''}
     ${receipt?'<label class="field">实际完成时间<input type="datetime-local" step="1" name="performed" required></label>':''}
     <label class="field">${j.exception?'脱敏审批意见':j.repair?'整改回执':receipt?'处置回执':needRefs?'核查意见':'办理理由'}<textarea name="note" maxlength="500" required rows="3" placeholder="请说明依据和仍需核实的内容"></textarea></label>
     <small>${j.exception?'审批意见会共享，请勿填写资产标识、原始报告、日志或凭据。':j.repair?'回执将供发起人复核，请勿填写资产标识、原始日志或密钥。':'意见会留在审批和审计记录里。请勿填写密钥、原始日志或敏感身份信息。'}</small>${formEnd('确认'+title)}`);
  }
  async function returnTo(source,result){
    const hash=destination(source),version=state.routeVersion+1;
    history.replaceState(null,'',hash);
    await route();
    if(version!==state.routeVersion||location.hash!==hash||source.context!==context(state))return;
    if(source.repair)return toast('整改回执已提交，请核对复测依据后再复核。');
    const link=$('main').querySelector(`.sec-stack a[href="#desk/task/${source.job}"]`);
    const record=sources.get(link);
    const title=source.remedy?'处置回执已提交':source.policy?
      (result.status==='approved'?'单次调查已批准':'单次调查已驳回'):'协作任务 · '+names[result.status];
    let target,next;
    if(source.policy||source.remedy){
      if(!record||source.scope!==record.scope||source.actor!==record.actor||source.run!==record.run||
         source.policy!==record.policy||source.event!==record.event){
        toast(title+'，当前列表未找到原任务，请在协作中心核对。');return;
      }
      target=link.closest(source.policy?'.sec-line':'.sec-card');
      next=record.next;
    }else{
      target=$('pb-exec');
      next=result.status==='rejected'?'后续执行已停止，请核对执行日志。':'请核对节点状态，按提示继续办理。';
    }
    if(!target){toast(title+'，请在协作中心核对进度。');return}
    target.classList.add('dk-located');
    target.insertAdjacentHTML(source.policy||source.remedy?'afterbegin':'beforebegin',
      `<div class="dk-result" role="status" tabindex="-1">${badge(title,result.status==='rejected'?'orange':'green')}
      <span class="dk-serial">TL-${source.job.slice(0,7).toUpperCase()}</span><span>${esc(next)}</span></div>`);
    const note=document.querySelector('.dk-result');
    // The shell restores the old page position on the next frame.
    requestAnimationFrame(()=>{
      if(note.isConnected&&version===state.routeVersion){
        note.focus({preventScroll:true});
        note.scrollIntoView({block:'center'});
      }
    });
  }
  async function submit(form,v){
    const values=name=>new FormData(form).getAll(name);
    const version=state.routeVersion,hash=location.hash;
    try{
      if(!data||access!==context(state))return unavailable(changed);
      if(form.id==='dk-demo'){
        const book=await send('example');
        const a=book.nodes.find(n=>n.type==='assign'),r=book.nodes.find(n=>n.type==='approve');
        if(v.assignee)a.config[v.assignee.startsWith('g:')?'unit':'user']=v.assignee.slice(2);
        r.config.user=v.reviewer.slice(2);r.config.independent=!!v.independent;
        if(r.config.independent&&(!v.reviewer||v.assignee===v.reviewer))throw new Error('请选择独立的审批人。');
        const result=await api('/api/playbooks/debug',{scope:data.scope,book,sample:'timing',interactive:true});
        if(version!==state.routeVersion)return;
        closeModal();location.hash='playbooks/run/'+result.id;return;
      }
      const op=operation,repair=op&&task(op.id)?.repair;
      let result;
      if(form.id==='dk-member')await send('configure',{...op,unit:v.unit,roles:values('roles')});
      else if(task(op.id)?.rollout)result=await send('act',op);
      else result=await send('act',{...op,performed:v.performed?Math.floor(Date.parse(v.performed)/1000):undefined,note:v.note,refs:values('refs'),reviewers:values('reviewers'),member:v.member});
      if(version!==state.routeVersion||hash!==location.hash||operation!==op||!form.isConnected)return;
      closeModal();
      if(result&&task(op.id)?.rollout){
        await route();
        return toast(result.status==='review'?'已记录模拟同意票，等待其他审批人。':
          result.status==='approved'?'已批准本次离线模拟，等待发起人手动推进。':'本次模拟申请已驳回。');
      }
      if(result&&task(op.id)?.exception){
        await route();
        return toast(result.status==='review'?'已记录同意票，等待其他审批人。':
          result.status==='approved'?'审批已通过，生效状态请以例外台账为准。':'本次例外申请已驳回。');
      }
      if(result&&matches(origin,state,data,task(op.id))&&result.id===op.id&&result.run_id===origin.run&&
          (repair?op.action==='submit'&&result.status==='submitted':
            ['submit','revise','return','approve','reject'].includes(op.action)))return returnTo(origin,result);
      if(form.id==='dk-act'&&['','#home'].includes(location.hash.split('/')[0])){
        await route();
      }else if(form.id==='dk-act'&&['submit','revise','return','approve'].includes(op.action)){
        const target=trip?.hash||'#desk/mine';
        if(location.hash!==target)history.pushState(null,'',target);
        await route();
      }else await route();
      if(repair&&result?.status==='submitted')toast('整改回执已提交，等待发起人复核。');
      else if(result?.status==='submitted'&&op.action==='submit'&&v.performed)toast('回执已提交，由发起人在处置验证中复查。');
      else toast('已保存，任务进度可在协作中心查看。');
    }catch(err){
      if(version!==state.routeVersion||!form.isConnected)return;
      if(stale(err)&&page)return unavailable(err.message);
      form.querySelector('.inline-error').textContent=err.message;
    }
  }
  function attach(d){
    // The workspace treats every run link as a playbook.
    for(const j of d.jobs)if(standalone(j))delete j.run;
    data=d;access=context(state);
  }
  return {show,destroy,clear,click,submit,attach};
}
export {mine,pending,buttons,status,whom};
