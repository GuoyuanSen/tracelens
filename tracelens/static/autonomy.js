import {esc,stamp,badge} from './ui.js';
import {bindTasks,checkWorkspace} from './desk.js';

const btn=(key,text,id='')=>`<button type="button" class="button small" data-action="autonomy-${key}" data-id="${id}">${text}</button>`;
const select=(label,key,items)=>`<label class="field">${label}<select name="${key}">${Object.entries(items).map(([k,v])=>`<option value="${esc(k)}">${esc(v)}</option>`).join('')}</select></label>`;

export function createAutonomy({state,api,modal,closeModal,route}){
  let scope,data,decisions;
  const allowed=k=>!state.identity.roles.includes('auditor')&&(!state.account||state.permissions.includes(k));
  const can=()=>allowed('investigate')&&allowed('automate');
  const send=(k,v)=>api('/api/autonomy/'+k,{...v,scope});
  function guide(index){
    const {snapshots,events,urgent}=index.stats,demo=scope.startsWith('demo:');
    const start=!events?(snapshots?'已有快照，尚未归并出事件。请核对告警和索引进度。':
      '匹配需要带告警的调查快照。可在事件中心选择「体验合成事件」，确认后保存财务终端等演练档案。'):
      urgent?'先核对高优先级事件，再选「未结高优先级事件」和「异常外连调查」，首次可将总调查次数设为 1。':
      '当前没有未结高优先级事件。请核对事件优先级和静默状态，也可按来源覆盖不全或处置后疑似复发匹配。';
    return `<section class="panel sec-card sec-guide"><div class="sec-line"><h2>暂无策略</h2>
      ${badge(demo?'合成演练':'当前工作区','outline')}</div>
      <div class="actions">${badge(snapshots+' 份快照','blue')}${badge(events+' 起事件','blue')}${badge(urgent+' 起高优先级待办',urgent?'orange':'outline')}</div>
      <p>${!allowed('investigate')?'当前仅可查看已有事件和策略。':start}</p>
      <p>${!can()?'新建和管理策略需要调查与自动化权限，请联系团队管理员。':
        '新建策略后会持续匹配，未命中时等待新事件。命中后请核对审批快照，在协作中心逐次确认或驳回。'}</p>
      <div class="actions"><a class="button small" href="#incidents">${events?'核对事件':'前往事件中心'} ↗</a>
      ${snapshots?'<a href="#cases">查看调查档案 ↗</a>':''}
      ${state.account&&!can()?'<a href="#identity">查看账号权限 ↗</a>':''}</div></section>`;
  }
  function nextStep(p,j){
    if(j.run_state)return '请打开剧本执行或回放，核对调查步骤与证据。';
    if(p.status==='tripped')return '策略已停止派发，请查看策略记录并核对原因。';
    if(!can())return '请联系有调查和自动化权限的成员核对策略进度。';
    if(p.status==='paused')return '策略已暂停。恢复策略后才能继续检查审批结果。';
    if(j.state==='starting')return '已预留一次调查预算，请刷新查看执行进度。';
    return decisions.get(j.approval)==='rejected'?'本次不会执行调查。可点「立即检查」更新策略状态，核对驳回记录。':
      '可点「立即检查」或等待调度。系统将再次核对快照和权限，仅执行本地只读调查。';
  }
  function job(j){
    const decision=decisions.get(j.approval);
    const label=({approved:'已批准 · 待检查',rejected:'已驳回 · 待检查',cancelled:'已撤销',overdue:'审批超时'})[decision];
    return `<div class="sec-line"><div><strong>${badge(data.states[j.run_state]||label||data.states[j.state],decision==='rejected'?'orange':'blue')} · P${j.priority} · ${j.count} 条快照证据</strong>
      <small>${stamp(j.at)} · 输入摘要 ${j.signature.slice(0,12)}</small></div>
      <div class="actions"><a href="#incidents/${j.eid}">事件</a><a href="#chain/${j.eid}">画像</a>
      <a href="#copilot/${j.eid}">追问</a><a href="#case/${j.case}/timeline/${j.snapshot}">审批快照</a>
      <a href="#desk/task/${j.approval}">审批记录</a><a href="#remedy/${j.eid}">处置验证</a>
      ${j.run_state?`<a href="#playbooks/run/${j.id}">剧本执行</a><a href="#evaluation/replay/${j.id}">回放</a>`:''}</div></div>`;
  }
  function card(p){
    return `<article class="panel sec-card">
      <div class="sec-line"><div><h2>${data.books[p.book]}　${badge(data.states[p.status],p.status==='tripped'?'red':'blue')}</h2>
      <p>${data.rules[p.rule]} · P${p.priority} 及以上 · 审批人 ${esc(p.reviewer)} · 已用 ${p.used} / ${p.limit} 次</p></div>
      <div class="actions">${can()&&p.status==='active'?btn('step','立即检查',p.id)+btn('pause','暂停策略',p.id):can()&&p.status==='paused'?btn('resume','恢复策略',p.id):''}</div></div>
      ${p.jobs.slice().reverse().map(job).join('')||'<p>等待匹配事件</p>'}
      <details><summary>策略记录 · ${p.history.length} 条</summary>${p.history.map(r=>`<p>${stamp(r.at)} · ${esc(r.message)}</p>`).join('')}</details></article>`;
  }
  async function show(){
    const v=state.routeVersion,index=await api('/api/incidents');
    const next=await api('/api/autonomy/query',{scope:index.scope});
    if(v!==state.routeVersion)return;
    checkWorkspace(state,index.scope,next.actor);
    // A policy remains in review until the next scheduler check, even after a decision.
    const waiting=next.items.flatMap(p=>p.jobs.filter(j=>j.state==='review').map(j=>[j.approval,j.id]));
    const desk=waiting.length?await api('/api/desk'):null;
    if(v!==state.routeVersion)return;
    if(desk&&(desk.actor!==next.actor||desk.scope!==index.scope))
      throw new Error('工作区已切换，请刷新后重新进入。');
    const runs=new Map(waiting);
    decisions=new Map((desk?.jobs||[]).filter(j=>j.policy&&j.run&&runs.get(j.id)===j.run).map(j=>[j.id,j.status]));
    scope=index.scope;data=next;
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>自主安全运营</h1>
      <p class="subtitle">仅在当前个人工作区运行。切换客户后按目标客户授权重新加载。</p></div>
      <div class="actions"><a href="#mssp">客户运营</a><a href="#value">运营指标</a>${btn('refresh','刷新')}${can()?btn('create','新建策略'):''}</div></div>
      <div class="sec-stack"><section class="panel sec-card"><h2>事件匹配 → 人工审批 → 只读调查 → 回放复核</h2>
      <p>每次仅调查一份已保存快照及关联的本地证据。网络和模型预算均为零。审批一小时有效，失败后停止派发。可在下一个剧本检查点暂停。</p></section>
      ${data.items.map(card).join('')||guide(index)}</div>`;
    bindTasks(state,scope,data.actor,data.items.flatMap(p=>p.jobs.map(j=>({
      job:j.approval,policy:p.id,run:j.id,next:nextStep(p,j)}))));
  }
  async function click(b){
    const a=b.dataset.action.slice(9);
    if(a==='refresh')return route();
    if(!can())throw new Error('当前账号没有管理策略的权限。');
    if(a==='create')return modal('新建自主运营策略',`<form class="ic-form" id="autonomy-create">
      ${select('匹配条件','rule',data.rules)}${select('最低优先级（高优先级规则至少为高）','priority',{3:'高',4:'紧急',1:'低',2:'中'}).replace('value="3"','value="3" selected')}
      ${select('只读剧本 · 固定版本 1','book',data.books)}
      ${select('单次审批人','reviewer',Object.fromEntries(data.reviewers.map(u=>[u,u])))}
      <label class="field">总调查次数<input type="number" name="limit" min="1" max="20" value="1" required></label>
      <label><input type="checkbox" name="consent" required> 授权持续匹配本平台事件，每次人工批准后只分析本地证据，不执行处置。</label>
      <footer class="form-footer"><span class="inline-error"></span><button class="button primary" type="submit">启用策略</button></footer></form>`);
    const p=data.items.find(x=>x.id===b.dataset.id);
    await send(a,{id:p.id,rev:p.rev});return route();
  }
  async function submit(f,v){
    await send('create',{...v,consent:!!v.consent,priority:Number(v.priority),limit:Number(v.limit)});
    closeModal();return route();
  }
  return {show,click,submit};
}
