import {esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const states={
  total:['全部检查','activity'],attention:['需关注','alert'],unknown:['未知','help'],ok:['正常','check']
};
// Only these local destinations are part of the diagnostic report.
const destinations=new Map([
  ['system','系统检查'],['watch','持续值守'],['assets','资产治理'],['exceptions','风险接受与例外'],
  ['repairs','整改工单'],['integrations','集成中心'],['vulns','漏洞管理中心']
]);
const workspace=s=>JSON.stringify([s.tenant,s.org_id,s.org,s.session,s.account,s.identity.actor,s.identity.scope,
  s.identity.admin,s.identity.roles,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);

function validate(state,data){
  if(typeof data?.scope!=='string'||data.team!==!!state.account||data.demo!==(state.config.mode==='demo')||
      (data.demo&&state.identity.scope?.startsWith('demo:')&&data.scope!==state.identity.scope))
    throw Error('工作区已切换，请刷新后重新进入。');
  checkWorkspace(state,data.scope,data.actor);
  const counts={ok:0,attention:0,unknown:0},ids=new Set();
  const invalid='无法核对运行诊断结果，请重新检查。';
  if(!Number.isSafeInteger(data.now)||data.now<=0||typeof data.version!=='string'||
     !Array.isArray(data.items)||data.metrics?.total!==data.items.length)throw Error(invalid);
  for(const item of data.items){
    if(!item||typeof item.state!=='string'||!Object.hasOwn(counts,item.state)||ids.has(item.id)||
       ![item.id,item.title,item.detail,item.hint].every(v=>typeof v==='string'&&v.trim()))throw Error(invalid);
    ids.add(item.id);counts[item.state]++;
  }
  if(Object.keys(counts).some(key=>data.metrics[key]!==counts[key]))throw Error(invalid);
}

function download(markdown){
  if(typeof markdown!=='string'||!markdown.trim())throw Error('未收到脱敏报告，请重新检查。');
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  link.download='TraceLens-readiness.md';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

export function createReadiness({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,board,root,exporting;
  function destroy(){
    epoch++;
    root?.remove();
    root=board=context=null;
    exporting=false;
  }
  function current(n){
    if(epoch!==n||version!==state.routeVersion||location.hash!=='#readiness')return false;
    if(context!==workspace(state)){
      destroy();toast('工作区已切换，请刷新后重新进入。',true);return false;
    }
    return !root||root.isConnected;
  }
  const can=right=>!state.identity.roles.includes('auditor')&&(!state.account||state.permissions.includes(right));
  const canExport=()=>board.can_export===true&&can('export');
  function destination(item){
    const name=destinations.get(item.route);
    if(!name||(item.route==='watch'&&!(can('investigate')&&can('automate'))))return '—';
    return `<a href="#${item.route}">${name}${icon('arrow')}</a>`;
  }
  function details(filter){
    const rows=board.items.filter(item=>filter==='total'||filter===item.state);
    rows.sort((a,b)=>Number(b.state==='attention')-Number(a.state==='attention'));
    root.querySelector('#rdy-count').textContent=states[filter][0]+' · '+rows.length+' 项';
    root.querySelector('tbody').innerHTML=rows.map(item=>`<tr>
      <th scope="row">${esc(item.title)}</th>
      <td><span class="rdy-state" data-state="${item.state}">${states[item.state][0]}</span></td>
      <td>${esc(item.detail)}</td><td class="rdy-hint">${esc(item.hint)}</td>
      <td>${destination(item)}</td></tr>`).join('');
    root.querySelector('table').hidden=!rows.length;
    root.querySelector('.rdy-empty').hidden=!!rows.length;
  }
  function render(){
    const source=board.demo?'合成演练':board.scope==='local://offline'?'本机离线库':'当前数据源';
    root.innerHTML=`<div class="page-heading">
      <div><h1>运行诊断</h1><p class="subtitle">${source} · v${esc(board.version)} · ${stamp(board.now)} 检查</p></div>
      <div class="actions"><a class="button" href="#system">系统检查</a>
        <button type="button" class="button" data-action="rdy-refresh">${icon('refresh')} 重新检查</button>
        ${canExport()?`<button type="button" class="button primary" data-action="rdy-export" title="导出全部检查项的脱敏 Markdown 报告">${icon('download')} 导出脱敏报告</button>`:''}
      </div>
    </div>
    <form id="rdy-filter" aria-label="按诊断状态筛选">
      ${Object.entries(states).map(([key,[name,symbol]])=>`<label class="panel" data-state="${key}">
        <input type="radio" name="status" value="${key}" ${key==='total'?'checked':''} aria-controls="rdy-details">
        <span>${icon(symbol)}</span>${name}<strong>${board.metrics[key]}</strong></label>`).join('')}
    </form>
    <section id="rdy-details" class="panel" aria-labelledby="rdy-title">
      <div class="panel-header"><div><h2 id="rdy-title">检查明细</h2>
        <p>仅核对当前工作区的已有记录，不请求外部服务。缺少记录或无法核实的项目标为未知。</p></div>
        <small id="rdy-count" role="status"></small></div>
      <table aria-labelledby="rdy-title"><thead><tr>
        <th scope="col">检查项</th><th scope="col">状态</th><th scope="col">检查结果</th>
        <th scope="col">核对建议</th><th scope="col">相关功能</th>
      </tr></thead><tbody></tbody></table>
      <p class="rdy-empty" hidden>当前范围内没有检查项</p>
    </section>`;
    const form=root.querySelector('#rdy-filter');
    form.onchange=()=>form.requestSubmit();
    details('total');
  }
  function submit(form,values){
    if(form.id==='rdy-filter'&&root?.contains(form)&&current(epoch)&&Object.hasOwn(states,values.status))details(values.status);
  }
  async function refresh(message){
    const owner=context;
    const reload=route(),expected=state.routeVersion;
    await reload;
    if(expected!==state.routeVersion||context!==owner||!root||!current(epoch))return;
    if(message)toast(message,true);
    if(document.activeElement===document.body)root.querySelector('[data-action="rdy-refresh"]').focus({preventScroll:true});
  }
  async function click(button){
    const n=epoch;
    if(!root?.contains(button)||!current(n))return;
    if(button.dataset.action==='rdy-refresh')return refresh();
    if(button.dataset.action!=='rdy-export'||!canExport()||exporting)return;
    exporting=true;
    try{
      const result=await api('/api/readiness/export',{scope:board.scope});
      if(current(n)&&root.contains(button)&&canExport())download(result?.markdown);
    }catch(error){
      if(!current(n))return;
      if([403,409].includes(error.status))return refresh(error.message);
      toast(error.message,true);
    }finally{if(epoch===n)exporting=false}
  }
  async function show(page,section,id){
    destroy();
    if(page!=='readiness'||section||id||location.hash!=='#readiness')throw Error('请从系统管理重新打开运行诊断。');
    const n=epoch;
    version=state.routeVersion;context=workspace(state);
    let data;
    try{data=await api('/api/readiness')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    validate(state,data);
    board=data;
    root=document.createElement('div');root.id='rdy-board';
    render();
    document.getElementById('main').replaceChildren(root);
  }
  return {show,click,submit,destroy};
}
