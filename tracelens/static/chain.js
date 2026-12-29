import {esc,badge,stamp} from './ui.js';

export function createChain({state,api,modal}){
  let active,searchScope,q='';
  const outcomes={failed:'失败',success:'成功',unknown:'结果未知'};
  function fact(r,current){
    return `<div class="sec-line"><div>
      ${r.inference?`<small>${badge('推断','orange')} ${esc(r.inference.stage)} → ${esc(r.stage)} · ${esc(r.inference.reason)}，因果待核实</small>`:''}
      ${badge('记录事实','blue')} <b>${stamp(r.at)}　${esc(r.stage)}</b> · ${esc(r.name)}
      <p>${esc(r.src)} → ${esc(r.dst)}　${esc(r.indicator)} · ${esc(current?outcomes[r.result]||r.result:r.result)} ${r.connected?' · 已连接':''}</p>
      <small>${esc(r.node)} · ${esc(r.rule)} · ${esc(r.id.slice(0,12))}</small></div>
      <div class="actions"><button type="button" class="button small" data-action="chain-proof" data-id="${r.id}">${esc(r.ref)} 原文</button>
      ${current===r.eid?badge('当前事件','outline'):`<a href="#incidents/${r.eid}">${current?'关联事件':'事件'} ↗</a>`}<a href="#case/${r.case}/timeline/${r.snapshot}">来源快照 ↗</a></div></div>`;
  }
  function profile(d,x,link,current){
    return `<section class="sec-stack"><div class="panel sec-card"><h2 tabindex="-1">${esc(x.ip)}　风险关注分 ${x.score} / 100</h2>
      ${current?`<small>${esc(x.stable||'身份待核')} · ${esc(x.node)} · 关联 ${x.events} 起事件</small>`:''}
      <div class="sec-metrics">${Object.entries(x.parts).map(([k,n])=>`<div><small>${esc(k)}</small><strong>+${n}</strong></div>`).join('')}</div>
      <p>关注分基于资产的全部历史告警，用于排序，不代表失陷概率。${x.partial?'部分来源覆盖不全。':''}${x.isolated?'身份不足，单条展示。':''}</p>
      ${x.stable&&!x.isolated?`<a class="ic-link" href="#vulns/asset/${esc(x.key)}">查看关联漏洞 ↗</a>`:''}</div>
      <div class="panel sec-card"><h2>处置历史</h2>${d.tasks.map(t=>`<div class="sec-line"><div>${esc(t.goal)} · ${esc(t.owner)}
      <small>${stamp(t.created)} · 共 ${t.cycles} 轮 · ${esc(t.review||t.receipt||'等待办理')}</small></div><a href="#remedy/${t.eid}">查看回执与验证 ↗</a></div>`).join('')||'<p>暂无关联处置</p>'}</div>
      <div class="panel sec-card"><h2 class="ic-facts" tabindex="-1">行为时间线 · ${x.count} 条</h2>
      ${current?'<small>包含此资产的关联事件。时间相邻不能证明因果关系。</small>':''}
      ${d.observations.length?`<p>同地址关联日志（身份待核） · ${d.observations.map(r=>esc(r.source+' '+r.ref)).join('、')}</p>`:''}
      ${d.facts.map(r=>fact(r,current)).join('')}<div class="actions">${d.page>1?link(d.page-1,'上一页'):''}
      ${d.page*50<x.count?link(d.page+1,'下一页'):''}</div></div></section>`;
  }
  function draw(view){
    const {target,board:d,eid,embedded}=view,x=d.items.find(i=>i.key===d.asset);
    const url=(key,p=1)=>`#chain/${eid}/${key}/${p}`;
    const link=(p,label)=>embedded?`<button type="button" class="button small" data-action="chain-page" data-page="${p}">${label}</button>`:
      `<a href="${url(x.key,p)}">${label}</a>`;
    const body=x?profile(d,x,link,embedded?eid:null):'<div class="panel empty">暂无匹配的资产记录</div>';
    if(embedded){
      target.innerHTML=`<div class="sec-stack">${x&&d.total>1?`<label class="ic-asset-select">事件涉及资产 · ${d.total}
        <select>${d.items.map(i=>`<option value="${esc(i.key)}" ${i===x?'selected':''}>${esc(i.ip)} · ${esc(i.stable||'身份待核')} · ${esc(i.node)} · ${esc(i.key.slice(0,8))}</option>`).join('')}</select></label>`:''}
        ${body}</div>`;
      const select=target.querySelector('select');
      if(select)select.onchange=()=>query(view,select.value,1);
      target.scrollTop=0;
      if(d.page>1){
        const heading=target.querySelector('.ic-facts');
        heading?.focus({preventScroll:true});
        heading?.scrollIntoView({block:'start'});
      }else (select||target.querySelector('.sec-card h2'))?.focus({preventScroll:true});
      return;
    }
    target.innerHTML=`<div class="page-heading"><div><h1>资产画像与攻击链</h1>
      <p class="subtitle">按当前工作区已索引的告警还原行为。相邻时间无法证明攻击成功或因果关系。</p></div>
      <div class="actions">${eid?'<a class="button" href="#chain">全部资产</a>':''}<a class="button" href="#incidents">事件中心</a></div></div>
      <div class="ic-layout"><section class="sec-stack"><div class="panel sec-card"><h2>资产 · ${d.total}</h2>
      <form id="chain-search" class="sec-form"><input aria-label="查找资产" name="q" value="${esc(q)}" placeholder="IP、资产标识、节点"><button type="submit" class="button small">查找</button></form>
      <div class="ic-scroll">${d.items.map(i=>`<a class="ic-ticket ${i===x?'chosen':''}" href="${url(i.key)}">
      <div class="sec-line"><b>${esc(i.ip)}</b>${badge(i.score+' 分',i.score>=60?'orange':'blue')}</div>
      <small>${esc(i.stable||'身份待核')} · ${esc(i.node)} · ${i.events} 起事件</small></a>`).join('')||'暂无匹配资产'}</div></div>
      ${x?`<div class="panel sec-card"><h2>告警趋势 · UTC</h2><small>最近 14 个有记录的日期</small>
      ${d.trend.map(([date,n])=>`<div class="sec-line">${date}<meter min="0" max="${Math.max(...d.trend.map(t=>t[1]))}" value="${n}"></meter> ${n} 条</div>`).join('')}</div>`:''}</section>
      ${body}</div>`;
  }
  const current=(view,seq)=>active===view&&view.version===state.routeVersion&&view.seq===seq&&view.target.isConnected;
  async function query(view,asset,page){
    const seq=++view.seq,{scope,eid,target}=view;
    if(view.embedded)target.innerHTML='<div class="loading" role="status">正在查询资产画像…</div>';
    try{
      const board=await api('/api/chain/query',{scope,eid:eid||undefined,asset,page:Number(page),q:view.filter});
      if(!current(view,seq))return;
      view.board=board;
      draw(view);
    }catch(e){
      if(!current(view,seq))return;
      if(!view.embedded)throw e;
      target.innerHTML=`<p class="ic-banner" role="alert">${esc(e.message)}</p><button type="button" class="button small" data-action="chain-retry">重新加载</button>`;
    }
  }
  async function show(event,asset,page=1){
    const view=active={version:state.routeVersion,seq:0,eid:event||'',target:document.getElementById('main')};
    const index=await api('/api/incidents');
    if(!current(view,0))return;
    q=searchScope===index.scope&&!asset&&!event?q:'';
    searchScope=index.scope;
    view.scope=index.scope;view.filter=q;
    return query(view,asset,page);
  }
  function embed(target,{scope,id}){
    active={version:state.routeVersion,seq:0,eid:id,scope,target,embedded:true,filter:''};
    return query(active,undefined,1);
  }
  async function click(btn){
    const view=active;
    if(!view||!view.target.contains(btn))return;
    if(btn.dataset.action==='chain-retry')return query(view,undefined,1);
    if(btn.dataset.action==='chain-page')return query(view,view.board.asset,btn.dataset.page);
    const seq=++view.seq,r=view.board.facts.find(x=>x.id===btn.dataset.id);
    try{
      const proof=await api('/api/incidents/evidence',{scope:view.scope,id:r.eid,alert:r.id,snapshot:r.snapshot,ref:r.ref});
      if(current(view,seq))modal('原始证据 · '+r.ref,`<pre class="code">${esc(JSON.stringify(proof.record.raw,null,2))}</pre>`,btn);
    }catch(e){if(current(view,seq))throw e}
  }
  async function submit(f,v){
    q=v.q;
    if(location.hash==='#chain')return show();
    location.hash='chain';
  }
  return {show,embed,click,submit,destroy:()=>{active=null}};
}
