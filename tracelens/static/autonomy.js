import {esc,stamp,badge} from './ui.js';

const btn=(key,text,id='')=>`<button type="button" class="button small" data-action="autonomy-${key}" data-id="${id}">${text}</button>`;
const select=(label,key,items)=>`<label class="field">${label}<select name="${key}">${Object.entries(items).map(([k,v])=>`<option value="${esc(k)}">${esc(v)}</option>`).join('')}</select></label>`;

export function createAutonomy({state,api,modal,closeModal,route}){
  let scope,data;
  const can=()=>!state.account||['investigate','automate'].every(k=>state.permissions.includes(k));
  const send=(k,v)=>api('/api/autonomy/'+k,{...v,scope});
  function job(j){
    return `<div class="sec-line"><div><strong>${badge(data.states[j.run_state]||data.states[j.state],'blue')} · P${j.priority} · ${j.count} 条快照证据</strong>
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
    scope=index.scope;data=next;
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>自主安全运营</h1>
      <p class="subtitle">仅在当前个人工作区运行。切换客户后按目标客户授权重新加载。</p></div>
      <div class="actions"><a href="#mssp">客户运营</a><a href="#value">运营指标</a>${btn('refresh','刷新')}${can()?btn('create','新建策略'):''}</div></div>
      <div class="sec-stack"><section class="panel sec-card"><h2>事件匹配 → 人工审批 → 只读调查 → 回放复核</h2>
      <p>每次仅调查一份已保存快照及关联的本地证据。网络和模型预算均为零。审批一小时有效，失败后停止派发。可在下一个剧本检查点暂停。</p></section>
      ${data.items.map(card).join('')||'<div class="panel empty">暂无策略。先从事件中心体验财务终端演练，再选择只读剧本。</div>'}</div>`;
  }
  async function click(b){
    const a=b.dataset.action.slice(9);
    if(a==='refresh')return route();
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
