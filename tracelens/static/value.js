import {esc,stamp,localInput,badge} from './ui.js';

export function createValue({state,api}){
  let scope,data,metric='events',seq=0;
  async function show(filters={}){
    const v=state.routeVersion,n=++seq;
    const index=await api('/api/incidents');
    const next=await api('/api/value/query',{...filters,scope:index.scope});
    if(v!==state.routeVersion||n!==seq)return;
    scope=index.scope;data=next;
    const f=data.filters;
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>安全运营价值驾驶舱</h1>
      <p class="subtitle">${data.demo?'合成演练':'个人工作区'} · 按事件最后告警筛选，核对入选事件全部历史和处置轮次。${index.remaining?'索引尚未完成。':''}</p></div>
      <div class="actions"><a class="button" href="#outcomes">风险趋势与治理成效</a>${!state.account||state.permissions.includes('export')?'<button type="button" class="button primary" data-action="value-export">导出脱敏管理报告</button>':''}</div></div>
      <div class="sec-stack"><form class="panel sec-card sec-form" id="value-query">
      <label>起始日期<input type="date" name="start" value="${localInput(f.start).slice(0,10)}" required></label>
      <label>结束日期<input type="date" name="end" value="${localInput(f.end).slice(0,10)}" required></label>
      <label>最低优先级<select name="priority">${['低','中','高','紧急'].map((x,i)=>`<option value="${i+1}" ${f.priority===i+1?'selected':''}>${x}</option>`).join('')}</select></label>
      <label>资产 IP<input name="asset" placeholder="全部" value="${esc(f.asset)}"></label><button class="button" type="submit">筛选</button></form>
      <div class="sec-metrics">${Object.entries(data.metrics).map(([k,m])=>`<button class="panel sec-card" type="button" data-action="value-choose" data-key="${k}">
      ${m.name}<strong>${m.display}</strong><small>${k==='events'?'查看全部事件':m.a+' / '+m.b+' · 查看明细'}</small></button>`).join('')}</div>
      <section class="sec-card panel" id="value-detail"></section></div>`;
    draw();
  }
  function draw(){
    const m=data.metrics[metric];
    const rows=data.rows.filter(r=>metric==='gaps'?r.gaps[0]:r[metric][1]);
    document.getElementById('value-detail').innerHTML=`<h2>${m.name} · ${rows.length} 起关联事件</h2>
      <p>${m.method}。无分母显示 —。统计范围 ${stamp(data.filters.start)} 至 ${stamp(data.filters.end)}。</p>
      ${rows.map(r=>`<div class="sec-line"><div>${badge('P'+r.priority,'blue')} <b>${esc(r.title)}</b> · ${esc(r.assets.join('、'))}
      <small>${stamp(r.at)} · ${r.rounds} 轮处置 · ${metric==='events'?r.noise[1]+' 条告警':'贡献 '+r[metric].join(' / ')}</small></div>
      <div class="actions"><a href="#incidents/${r.id}">核对事件 ↗</a>${r.rounds?`<a href="#remedy/${r.id}">核对处置 ↗</a>`:''}</div></div>`).join('')||'<div class="empty">该筛选暂无关联事件</div>'}`;
  }
  async function submit(f,v){
    return show({start:Date.parse(v.start+'T00:00:00')/1000,end:Math.min(Math.floor(Date.now()/1000),Date.parse(v.end+'T23:59:59')/1000),priority:Number(v.priority),asset:v.asset});
  }
  async function click(btn){
    if(btn.dataset.key){metric=btn.dataset.key;return draw()}
    const r=await api('/api/value/export',{scope,...data.filters,digest:data.digest});
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([r.markdown],{type:'text/markdown;charset=utf-8'}));
    a.download='TraceLens-Management.md';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  }
  return {show:()=>show(),click,submit};
}
