import {esc,badge,stamp} from './ui.js';

export function createChain({state,api,modal}){
  let scope,board,eid,q='';
  function fact(r){
    return `<div class="sec-line"><div>
      ${r.inference?`<small>${badge('推断','orange')} ${esc(r.inference.stage)} → ${esc(r.stage)} · ${esc(r.inference.reason)}，因果待核实</small>`:''}
      ${badge('记录事实','blue')} <b>${stamp(r.at)}　${esc(r.stage)}</b> · ${esc(r.name)}
      <p>${esc(r.src)} → ${esc(r.dst)}　${esc(r.indicator)} · ${esc(r.result)} ${r.connected?' · 已连接':''}</p>
      <small>${esc(r.node)} · ${esc(r.rule)} · ${r.id.slice(0,12)}</small></div>
      <div class="actions"><button type="button" class="button small" data-action="chain-proof" data-id="${r.id}">${esc(r.ref)} 原文</button>
      <a href="#incidents/${r.eid}">事件 ↗</a><a href="#case/${r.case}/timeline/${r.snapshot}">来源快照 ↗</a></div></div>`;
  }
  async function show(event,asset,page=1){
    const v=state.routeVersion;
    const index=await api('/api/incidents');
    const filter=scope===index.scope&&!asset&&!event?q:'';
    const d=await api('/api/chain/query',{scope:index.scope,eid:event||undefined,asset,page:Number(page),q:filter});
    if(v!==state.routeVersion)return;
    scope=index.scope;eid=event||'';board=d;q=filter;
    const x=d.items.find(i=>i.key===d.asset);
    const url=(key,p=1)=>`#chain/${eid}/${key}/${p}`;
    document.getElementById('main').innerHTML=`<div class="page-heading"><div><h1>攻击链与资产画像</h1>
      <p class="subtitle">按当前工作区已索引的告警还原行为。相邻时间无法证明攻击成功或因果关系。</p></div>
      <div class="actions">${eid?'<a class="button" href="#chain">全部资产</a>':''}<a class="button" href="#incidents">事件中心</a></div></div>
      <div class="ic-layout"><section class="sec-stack"><div class="panel sec-card"><h2>资产 · ${d.total}</h2>
      <form id="chain-search" class="sec-form"><input aria-label="查找资产" name="q" value="${esc(q)}" placeholder="IP、资产标识、节点"><button type="submit" class="button small">查找</button></form>
      <div class="ic-scroll">${d.items.map(i=>`<a class="ic-ticket ${i===x?'chosen':''}" href="${url(i.key)}">
      <div class="sec-line"><b>${esc(i.ip)}</b>${badge(i.score+' 分',i.score>=60?'orange':'blue')}</div>
      <small>${esc(i.stable||'身份待核')} · ${esc(i.node)} · ${i.events} 起事件</small></a>`).join('')||'暂无匹配资产'}</div></div>
      ${x?`<div class="panel sec-card"><h2>告警趋势 · UTC</h2><small>最近 14 个有记录的日期</small>
      ${d.trend.map(([date,n])=>`<div class="sec-line">${date}<meter min="0" max="${Math.max(...d.trend.map(t=>t[1]))}" value="${n}"></meter> ${n} 条</div>`).join('')}</div>`:''}</section>
      ${x?`<section class="sec-stack"><div class="panel sec-card"><h2>${esc(x.ip)}　风险关注分 ${x.score} / 100</h2>
      <div class="sec-metrics">${Object.entries(x.parts).map(([k,n])=>`<div><small>${esc(k)}</small><strong>+${n}</strong></div>`).join('')}</div>
      <p>全部历史独立告警的关注顺序，分值不代表失陷概率。${x.partial?'部分来源覆盖不全。':''}${x.isolated?'身份不足，单条展示。':''}</p></div>
      <div class="panel sec-card"><h2>处置历史</h2>${d.tasks.map(t=>`<div class="sec-line"><div>${esc(t.goal)} · ${esc(t.owner)}
      <small>${stamp(t.created)} · 共 ${1+t.rounds.length} 轮 · ${esc(t.review||t.receipt||'等待办理')}</small></div><a href="#remedy/${t.eid}">查看回执与验证 ↗</a></div>`).join('')||'<p>暂无关联处置</p>'}</div>
      <div class="panel sec-card"><h2>行为时间线 · ${x.count} 条</h2>
      ${d.observations.length?`<p>同地址关联日志（身份待核） · ${d.observations.map(r=>esc(r.source+' '+r.ref)).join('、')}</p>`:''}
      ${d.facts.map(fact).join('')}<div class="actions">${d.page>1?`<a href="${url(x.key,d.page-1)}">上一页</a>`:''}
      ${d.page*50<x.count?`<a href="${url(x.key,d.page+1)}">下一页</a>`:''}</div></div></section>`:'<div class="panel empty">请先在事件中心同步或体验演练。</div>'}</div>`;
  }
  async function click(btn){
    const r=board.facts.find(x=>x.id===btn.dataset.id);
    const proof=await api('/api/incidents/evidence',{scope,id:r.eid,alert:r.id,snapshot:r.snapshot,ref:r.ref});
    modal('原始证据 · '+r.ref,`<pre>${esc(JSON.stringify(proof.record.raw,null,2))}</pre>`);
  }
  async function submit(f,v){
    q=v.q;
    if(location.hash==='#chain')return show();
    location.hash='chain';
  }
  return {show,click,submit};
}
