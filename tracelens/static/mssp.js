import {esc,badge} from './ui.js';

export function createMssp({api,state}){
  function card(x){
    const m=x.metrics;
    const btn=(k,label)=>`<button type="button" class="button small" data-action="mssp-${k}" data-slug="${esc(x.slug)}">${label}</button>`;
    return `<article class="panel sec-card">
      <div class="sec-line"><h2>${esc(x.label)}</h2>${badge(x.empty?'未开通工作区':x.demo?'演练':'工作区','outline')}</div>
      <small>${esc(x.slug)} ${x.current?' · 当前客户':''}</small>
      <div class="sec-metrics">${['events','verified','recurrent','gaps'].map(k=>`<div><small>${m[k].name}</small><strong>${m[k].display}</strong></div>`).join('')}</div>
      ${x.tasks!=null?`<p>可办理任务 ${x.tasks} 项 · 其中逾期 ${x.late} 项</p>`:''}
      <div class="actions">${x.current?`<a class="button small" href="#value">本地报告</a>
        ${x.rights.includes('tasks')?'<a class="button small" href="#desk/mine">办理任务</a>':''}`:
        x.rights.includes('open')?btn('open','切换到该客户'):''}
      ${x.rights.includes('report')?btn('report','导出汇总报告'):''}</div></article>`;
  }
  async function show(){
    const v=state.routeVersion,d=await api('/api/mssp/query',{});
    if(v!==state.routeVersion)return;
    const total=demo=>d.items.filter(x=>x.demo===demo).reduce((n,x)=>n+x.metrics.events.a,0);
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>客户运营</h1>
      <p class="subtitle">${d.single?'当前为单工作区模式。多客户汇总需部署多租户 Team。':'仅汇总逐户授权的个人工作区。切换客户后，按目标租户权限查看明细。'}</p></div>
      <button class="button" type="button" data-action="mssp-refresh">刷新授权</button></div>
      <div class="sec-stack"><section class="sec-metrics">${[['工作区',d.items.length],['近 30 天事件',total(false)],['近 30 天演练事件',total(true)]].map(([k,n])=>`<div class="panel sec-card"><small>${k}</small><strong>${n}</strong></div>`).join('')}</section>
      <div class="sec-grid">${d.items.map(card).join('')||'<div class="panel empty">暂无有效客户授权。请核对成员身份、授权期限和汇总权限。</div>'}</div>
      <small>事件口径与价值驾驶舱一致，仅统计客户当前来源已索引的事件。任务数为当前可办理的全部未结协作任务。</small></div>`;
  }
  async function click(btn){
    const action=btn.dataset.action.slice(5),slug=btn.dataset.slug;
    if(action==='refresh')return show();
    if(action==='open'&&!confirm('切换后将重载工作区，继续吗？'))return;
    const d=await api('/api/mssp/'+action,{slug});
    if(action==='open'){
      if(d.url&&new URL(d.url).protocol==='https:')return location.assign(d.url);
      try{localStorage.setItem('tracelens.tenant.changed',String(Date.now()))}catch{}
      location.replace('/#mssp');location.reload();return;
    }
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([d.markdown],{type:'text/markdown;charset=utf-8'}));
    a.download='TraceLens-Customer.md';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  }
  return {show,click};
}
