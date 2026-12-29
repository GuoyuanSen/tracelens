import {esc,stamp,badge} from './ui.js';
import {bindTasks,checkWorkspace} from './desk.js';

const button=(action,title,id='')=>`<button type="button" class="button small" data-action="remedy-${action}" data-id="${id}">${title}</button>`;
const history=(c,labels)=>`<div class="sec-line"><div><b>${labels[c.state]}</b> · ${c.auto?'定时':'手动'} · 命中 ${c.count} 条
    <p>${stamp(c.start)} 至 ${stamp(c.end)} · 返回 ${c.coverage?.returned??'未知'} 条</p>
    ${c.hits.map(x=>`<small>${stamp(x.at)} · ${esc(x.name)} · ${x.case?`<a href="#case/${x.case}/timeline/${x.snapshot}">来源 ${esc(x.source_ref)} ↗</a>`:esc(x.ref||'已索引 '+x.id.slice(0,10))}</small>`).join('')}
    ${c.gaps.map(x=>`<p class="ic-banner">${esc(x)}</p>`).join('')}</div>
    ${c.case?`<a href="#case/${c.case}/timeline/${c.snapshot}">复查快照 ↗</a>`:''}</div>`;

export function createRemedy({api,state,modal,closeModal,route,toast}){
  let scope,eid,data,target;
  const can=k=>!state.account||state.permissions.includes(k);
  const call=(key,b)=>api('/api/remedy/'+key,{...b,scope});
  function task(t){
    const act=(name,label)=>button(name,label,t.id);
    const active=!['assigned','cancelled','persistent','recurrent'].includes(t.state);
    return `<article class="panel sec-card">
      <div class="sec-line"><div><h2>${esc(t.asset.ip)}　${badge(data.labels[t.state],['persistent','recurrent','gap'].includes(t.state)?'orange':'blue')}</h2>
      <p>${esc(t.goal)} · ${esc(t.owner)} · 截止 ${stamp(t.deadline)} ${t.state==='assigned'&&t.deadline*1000<Date.now()?'（逾期）':''}</p></div>
      <div class="actions"><a href="#incidents/${t.eid}">处置前 ${t.asset.before.length} 条 ↗</a><a href="#desk/task/${t.job}">${t.state==='assigned'&&t.owner===data.actor&&!data.readonly?'办理回执':'协作审计'} ↗</a></div></div>
      ${t.receipt?`<p>实际完成 ${stamp(t.performed)}　回执 · ${esc(t.receipt)}</p>`:''}
      ${t.review?`<p>复核意见 · ${esc(t.review)}　验证截至 ${stamp(t.verified_until)}</p>`:''}
      ${t.due?`<p>每 ${t.interval/3600} 小时复查 · 下次 ${stamp(t.due)}</p>`:''}
      ${!data.readonly&&can('investigate')?`<div class="actions">
      ${active?act('verify','只读复查'):''}
      ${(active||t.state==='assigned')&&can('automate')?act('schedule','设置定时验证'):''}
      ${t.state==='quiet'?act('close','人工验证关闭'):''}
      ${['persistent','gap','recurrent'].includes(t.state)?act('reopen','重开并分派'):''}
      ${t.state==='verified'&&t.asset.ip==='192.0.2.10'&&state.config.mode==='demo'?act('simulate','模拟远控复发'):''}</div>`:''}
      ${t.checks.slice().reverse().map(c=>history(c,data.labels)).join('')}
      ${t.rounds.map((r,i)=>`<details><summary>第 ${i+1} 轮 · ${esc(r.owner)} · ${data.labels[r.state]}</summary>
      <p>${esc(r.goal)} · ${esc(r.receipt)} · ${stamp(r.performed)} · ${esc(r.review)}</p>${r.checks.map(c=>history(c,data.labels)).join('')}</details>`).join('')}
      </article>`;
  }
  async function show(event){
    const version=state.routeVersion;
    const board=await api('/api/incidents');
    const next=await api('/api/remedy/query',{scope:board.scope,eid:event});
    if(version!==state.routeVersion)return;
    checkWorkspace(state,board.scope,next.actor);
    scope=board.scope;eid=event;data=next;
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>处置验证</h1>
      <p class="subtitle">仅查询告警。验证结论受可见范围和采集质量限制，关闭后可继续观察。</p></div>
      <div class="actions"><a class="button" href="#${eid?'remedy':'incidents'}">${eid?'全部处置':'从事件发起'}</a>
      ${eid&&can('investigate')&&!data.readonly&&data.assets.length?button('assign','按资产分派'):''}</div></div>
      <div class="sec-stack">${data.items.map(task).join('')||`<div class="panel empty">${eid&&!data.assets.length?'无可识别资产，请核对采集节点和通信角色。':'暂无处置任务。请从事件详情选择资产，并指定责任人。'}</div>`}</div>`;
    bindTasks(state,scope,data.actor,data.items.map(t=>({job:t.job,run:t.id,remedy:true,event:eid&&t.eid,
      next:t.state==='ready'&&can('investigate')&&!data.readonly?'核对实际完成时间和回执，确认后可发起只读复查。':'请核对本轮处置状态和复查记录。'})));
  }
  async function click(btn){
    const k=btn.dataset.action.slice(7),t=data.items.find(x=>x.id===btn.dataset.id);
    target=t?{id:t.id,rev:t.rev}:{eid,rev:data.rev};
    if(['verify','simulate'].includes(k)){
      if(k==='verify'&&!confirm('将只读查询该主机完成后的告警并保存快照，继续吗？'))return;
      await call(k,target);await route();toast(k==='simulate'?'已新增合成记录，请再次复查':'复查完成');return;
    }
    const fields=k==='close'?'<label class="field">人工复核依据<input name="note" required maxlength="300"></label>':
      k==='schedule'?`<label class="field">间隔小时（0 暂停，最大 168）<input type="number" name="hours" required value="${t.interval/3600||24}" min="0" max="168"></label><p>授权值守按此周期只读复查并保存快照。人工关闭后仍执行。</p>`:
      `${k==='assign'?`<label class="field">选择资产<select name="asset">${data.assets.map(a=>`<option value="${a.key}">${esc(a.ip)} · ${esc(a.stable||'身份待补')} · ${esc(a.node)} · ${a.sensor.slice(0,8)}</option>`).join('')}</select></label>`:''}
      <label class="field">责任人<select name="owner">${data.members.map(u=>`<option ${u===(t?.owner||data.actor)?'selected':''}>${esc(u)}</option>`).join('')}</select></label>
      <label class="field">办理期限（分钟）<input name="minutes" type="number" value="1440" min="1" max="43200" required></label>
      <label class="field">处置目标（协作可见）<input name="goal" maxlength="120" value="${esc(t?.goal)}" placeholder="填写脱敏工单号及预期结果" required></label>
      <small>仅创建站内任务。请通过已授权的内部工单传递具体身份，不填写密钥或原始日志。</small>`;
    modal(({assign:"按资产分派",reopen:"重开并分派",schedule:"定时验证",close:"人工验证关闭"})[k],`<form class="ic-form" id="remedy-${k}">${fields}<footer class="form-footer"><span class="inline-error"></span><button class="button primary" type="submit">确认</button></footer></form>`);
  }
  async function submit(f,v){
    const key=f.id.slice(7);
    await call(key,{...target,...v,minutes:Number(v.minutes),hours:Number(v.hours)});
    closeModal();await route();
  }
  return {show,click,submit};
}
