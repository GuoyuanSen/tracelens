import {badge,esc,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const views={team:'团队共享',mine:'本人发起',exercise:'合成演练'};
const proof={waiting:'待回执',hidden:'无有效授权',verified:'复测通过',failed:'仍受影响',
  missing:'待复测',inconclusive:'证据不足',invalid:'依据失效'};
const follow={confirmed:'确认复发',negative:'已排除或明确不受影响',suspected:'疑似复发',
  unresolved:'未核实',unseen:'无后续观测',na:'—'};
const filters={all:'全部原工单',overdue:'已知逾期',unreported:'到期缺报',assessable:'复测分母',
  gaps:'缺证',closed:'关闭后跟踪',...proof,...Object.fromEntries(Object.entries(follow).filter(([k])=>k!=='na'))};
const gaps=['missing','inconclusive','invalid'];
const pageSize=10;
const count=n=>Number.isSafeInteger(n)&&n>=0;
const time=n=>count(n)&&n>0&&n<1e10;
const utc=n=>new Date(n*1000).toISOString().slice(0,19).replace('T',' ');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const id=s=>typeof s==='string'&&/^[a-f0-9]{32}$/.test(s);
const ratio=(a,b)=>b?a+' / '+b:'—';
const percent=(a,b)=>b?Math.round(a*1000/b)/10+'%':'—';
const option=(k,name,current)=>`<option value="${esc(k)}" ${current===k?'selected':''}>${esc(name)}</option>`;
const button=(action,label,key='',cls='button small',attr='')=>
  `<button type="button" data-action="pfv-${action}" data-key="${esc(key)}" class="${cls}" ${attr}>${label}</button>`;
const context=s=>JSON.stringify([s.account,s.session,s.org_id,s.tenant,s.identity.actor,s.identity.scope,
  s.identity.admin,s.identity.lead,s.identity.roles,s.permissions,s.config.mode,s.config.tdp_url,s.config.instance,s.config.offline]);

function validStats(s){
  return s&&['sample','known','open','closed','due','missing_receipt','overdue','assessable','covered','gaps','decisive',
    ...Object.keys(proof),'confirmed','negative','suspected','unresolved','unseen'].every(k=>count(s[k]))&&
    s.sample===s.known+s.hidden&&s.known===s.open+s.closed&&s.known===s.assessable+s.waiting&&
    s.assessable===s.covered+s.gaps&&s.covered===s.verified+s.failed&&s.gaps===s.missing+s.invalid+s.inconclusive&&
    s.decisive===s.confirmed+s.negative&&s.closed===s.decisive+s.suspected+s.unresolved+s.unseen&&
    s.overdue<=s.open&&s.missing_receipt<=s.due&&s.due<=s.sample;
}

function validate(state,d,view,days){
  if(!d?.scope||typeof d.scope!=='string'||d.team!==!!state.account||d.tenant!==(state.tenant||'')||
      d.org_id!==(state.org_id||'')||d.demo!==(state.config.mode==='demo'||view==='exercise')||
      (state.identity.scope?.startsWith('demo:')&&state.identity.scope!==d.scope))throw Error('工作区已切换，请重新进入。');
  checkWorkspace(state,d.scope,d.actor);
  const invalid='报告数据不完整，请刷新核对原始记录。';
  if(!digest(d.workspace)||!digest(d.revision)||!time(d.now)||d.days!==days||d.start!==d.now-days*86400||
      d.view!==view||typeof d.can_export!=='boolean'||typeof d.can_share!=='boolean'||
      !Array.isArray(d.notes)||!d.notes.every(t=>typeof t==='string')||!validStats(d.stats)||
      !Array.isArray(d.rows)||d.stats.sample!==d.rows.length||!Array.isArray(d.groups)||
      !count(d.stats.groups_due)||!count(d.stats.groups_missing)||d.stats.groups_missing>d.stats.groups_due||
      !d.groups.every((g,i)=>g.code==='G'+String(i+1).padStart(2,'0')&&typeof g.label==='string'&&validStats(g.stats)))
    throw Error(invalid);
  const ids=new Set(),left=new Map(d.groups.map(g=>[g.code,g.stats.sample]));
  for(const r of d.rows){
    if(!id(r.id)||ids.has(r.id)||!left.get(r.group)||!count(r.round)||!r.round||!time(r.due)||
        !Object.hasOwn(proof,r.proof)||!Object.hasOwn(follow,r.follow)||!(r.closed===0||time(r.closed)&&r.closed<=d.now)||
        ![r.due_now,r.unreported,r.overdue,r.eligible].every(x=>typeof x==='boolean')||
        !(r.issued===0||time(r.issued)&&r.issued<=d.now)||!(r.registered===0||time(r.registered)&&r.registered<=d.now)||
        !(r.observation===''||view==='mine'&&id(r.observation))||r.eligible&&(view!=='mine'||!d.can_share))
      throw Error(invalid);
    ids.add(r.id);left.set(r.group,left.get(r.group)-1);
  }
  if([...left.values()].some(Boolean))throw Error(invalid);
}

function metrics(s){
  const card=(symbol,name,a,b,hint,key,tone,rate=false)=>button('filter',
    `<span>${icon(symbol)} ${name}</span><strong>${rate?percent(a,b):b?a:'—'}</strong>
     <small>${b?ratio(a,b)+' · '+hint:'暂无'+hint+'样本'}</small>`,key,'pfv-card pfv-'+tone);
  return `<section class="panel pfv-metrics" aria-label="风险与整改概况">
    ${card('clock','已知逾期',s.overdue,s.open,'未结','overdue','warn')}
    ${card('shield','复测证据覆盖',s.covered,s.assessable,'可核实回执','assessable','teal',true)}
    ${card('activity','关闭后有结论',s.decisive,s.closed,'复核关闭','closed','blue',true)}
    ${card('users','到期缺报',s.missing_receipt,s.due,'已到期','unreported','warn')}
  </section>`;
}

function responsibility(d,group){
  const s=d.stats;
  return `<section class="panel pfv-groups"><div class="panel-header">
    <h2>${icon('users')} 责任组对照</h2><small>缺报组 / 有到期任务的组　${ratio(s.groups_missing,s.groups_due)}</small></div>
    <div class="pfv-grid pfv-titles"><span>责任组 · 原工单</span><span>逾期 / 未结</span><span>缺报 / 到期</span><span>复测覆盖</span></div>
    <div class="pfv-units">${d.groups.map(({code,label,stats:m})=>button('group',
      `<span><b>${esc(label)}</b><small>${code} · ${m.sample?m.sample+' 张':'无可见样本'}</small></span>
       <span class="${m.overdue?'pfv-risk':''}">${ratio(m.overdue,m.open)}</span>
       <span class="${m.missing_receipt?'pfv-risk':''}">${ratio(m.missing_receipt,m.due)}</span>
       <span>${ratio(m.covered,m.assessable)}${m.assessable?`<progress aria-label="复测覆盖" value="${m.covered}" max="${m.assessable}"></progress>`:''}</span>`,
      code,'pfv-grid pfv-unit',`aria-pressed="${group===code}"`)).join('')||'<p class="pfv-blank">暂无可见责任组</p>'}</div>
    <p class="pfv-note">选择责任组可筛选指标、来源明细和导出范围。再次选择恢复全部。</p>
  </section>`;
}

function quality(s,team){
  const chip=(key,title,n,base)=>button('filter',
    `<span>${title}</span><b>${base?n:'—'}</b>`,key,'pfv-chip');
  return `<section class="panel pfv-quality"><div class="panel-header">
      <h2>${icon('shield')} 证据与跟踪</h2><small>原工单 ${s.sample} 张</small></div>
    <div class="pfv-body"><div class="pfv-line"><strong>${team?'有效快照 / 已回执':'结案状态可核实'}</strong>
      <b>${team?ratio(s.assessable,s.sample-s.waiting):ratio(s.known,s.sample)}</b></div>
    <div class="pfv-chips">${chip('waiting','待回执',s.waiting,s.sample)}${chip('hidden','无有效授权',s.hidden,s.sample)}
    ${chip('verified','复测通过',s.verified,s.assessable)}${chip('failed','仍受影响',s.failed,s.assessable)}</div>
    ${button('filter',`缺证 ${s.assessable?s.gaps:'—'} 张　<small>${s.assessable?'待复测 '+s.missing+' · 证据不足 '+s.inconclusive+' · 失效 '+s.invalid:'暂无可核实回执'}</small>`,'gaps','pfv-gap')}
    <div class="pfv-line"><strong>确认复发 / 有结论</strong><b>${ratio(s.confirmed,s.decisive)}</b></div>
    <div class="pfv-chips">${chip('confirmed','确认复发',s.confirmed,s.decisive)}${chip('suspected','疑似复发',s.suspected,s.closed)}
    ${chip('unresolved','未核实',s.unresolved,s.closed)}${chip('unseen','无观测',s.unseen,s.closed)}</div></div>
  </section>`;
}

function matches(row,key){
  if(key==='gaps')return gaps.includes(row.proof);
  if(key==='assessable')return !['waiting','hidden'].includes(row.proof);
  return key==='all'||row.proof===key||row.follow===key||(['overdue','unreported','closed'].includes(key)&&row[key]);
}

function record(r,view,label,canShare){
  const mine=view==='mine',sample=view==='exercise';
  const origin=sample?'演练样本 '+parseInt(r.id,16):mine?'工单 '+r.id.slice(0,8).toUpperCase():'任务 TL-'+r.id.slice(0,7).toUpperCase();
  const link=sample?origin:`<a href="#${mine?'repairs/detail':'desk/task'}/${r.id}">${origin} ↗</a>`;
  const status=r.closed?'已关闭':r.proof==='hidden'?'结案未知':r.overdue?'已逾期':'未结';
  const evidence=r.issued?(mine?'已授权 ':'授权快照 ')+utc(r.issued):sample?'合成记录':mine?'个人台账':'协作任务';
  const actions=r.eligible&&canShare?button('share',r.issued?'更新快照':'授权快照',r.id)+
    (r.issued?button('revoke','撤销',r.id,'button ghost small'):''):'';
  return `<article><div><strong>${link}</strong><small>${esc(label)} · 第 ${r.round} 轮</small></div>
    <div><b class="${r.overdue?'pfv-risk':''}">${status}${r.unreported?' · 缺报':''}</b><small>期限 ${utc(r.due)}</small></div>
    <div><b>${proof[r.proof]}</b><small>${evidence}</small></div>
    <div>${r.observation?`<a href="#recurrences/detail/${r.observation}">${follow[r.follow]} ↗</a>`:follow[r.follow]}
      ${r.closed?`<small>关闭 ${utc(r.closed)}</small>`:''}${r.registered?`<small>最近登记 ${utc(r.registered)}</small>`:''}</div>
    ${actions?`<div class="actions">${actions}</div>`:''}</article>`;
}

function download(report,d,group){
  const url=URL.createObjectURL(new Blob([report],{type:'text/markdown;charset=utf-8'}));
  const link=document.createElement('a');
  link.href=url;
  link.download=`TraceLens-${d.demo?'演练-':''}治理报告-${group||'全部'}-${utc(d.now).slice(0,10)}.md`;
  document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}

export function createPortfolio({state,api,modal,closeModal,toast,route}){
  let root,board,retry,version,access,form,pending,epoch=0,group='',filter='all',page=0;
  const active=()=>form?.isConnected&&form.closest('dialog')?.open;
  const can=right=>!state.account||(!state.identity.roles.includes('auditor')&&state.permissions.includes(right));
  const sharing=()=>board.view==='mine'&&board.can_share&&can('investigate');
  const exporting=()=>board.can_export&&can('export');
  const base=()=>({scope:board.scope,actor:board.actor,workspace:board.workspace,days:board.days,view:board.view});
  const snapshot=()=>({...base(),now:board.now,revision:board.revision});
  function destroy(){
    epoch++;
    if(active())closeModal();
    root?.remove();retry?.remove();
    root=board=retry=form=pending=null;
  }
  function current(n){
    if(n!==epoch||state.routeVersion!==version||location.hash!=='#portfolio')return false;
    if(context(state)!==access){
      destroy();
      toast('工作区已切换，请重新进入。',true);
      return false;
    }
    return true;
  }
  function failure(error,n){
    if(!current(n))return;
    destroy();
    retry=document.createElement('div');
    retry.className='panel panel-body';
    retry.innerHTML=`<p role="alert" class="danger">${esc(error.message)}</p>${button('retry','重新加载')}`;
    document.getElementById('main').replaceChildren(retry);
  }
  function records(){
    const labels=new Map(board.groups.map(g=>[g.code,g.label]));
    const items=board.rows.filter(r=>(!group||r.group===group)&&matches(r,filter));
    const start=page*pageSize;
    const src=board.view==='team'?'协作任务与授权快照':board.view==='mine'?'整改工单与复发记录':'独立合成记录';
    root.querySelector('#pfv-records').innerHTML=`
      <div class="panel-header"><h2>${icon('desk')} 来源明细 · ${items.length}</h2>
        <div class="actions"><small>${src} · UTC</small>
        <select id="pfv-filter" aria-label="筛选来源明细">${Object.entries(filters).map(([k,v])=>option(k,v,filter)).join('')}</select></div></div>
      ${items.slice(start,start+pageSize).map(r=>record(r,board.view,labels.get(r.group),sharing())).join('')||
        '<p class="pfv-blank">该范围没有匹配记录</p>'}
      ${items.length>pageSize?`<div class="pagination">${page?button('page','上一页',page-1):'<span></span>'}
        第 ${page+1} / ${Math.ceil(items.length/pageSize)} 页
        ${start+pageSize<items.length?button('page','下一页',page+1):'<span></span>'}</div>`:''}`;
  }
  function render(){
    const d=board,selected=d.groups.find(g=>g.code===group),s=selected?.stats||d.stats;
    const source=d.view==='exercise'?'独立演练 · 不读取工单':d.demo?'演练数据源':d.scope==='local://offline'?'本机离线库':d.scope;
    const workspace=d.view==='exercise'?'合成工作区':d.tenant||state.organization||(d.team?'当前组织':'个人工作区');
    const explanation=d.view==='team'?'仅统计可见的共享整改任务。已回执工单的复测和复发结论来自发起人授权的七日快照。':
      d.view==='mine'?'仅本人发起的整改工单。与团队已有重叠，同一工单多轮回执只计一次。':
        '独立合成样本用于练习核对缺报、缺证和复发，不写入工作区。';
    root.innerHTML=`<div class="page-heading"><div><div class="actions"><h1>组织治理与客户报告</h1>
      ${badge(d.demo?'合成演练':views[d.view],d.demo?'orange':'blue')}${!exporting()&&!can('investigate')?badge('只读','outline'):''}</div>
      <p class="subtitle">${esc(workspace)} · ${esc(source)} · ${selected?esc(selected.label):'全部责任组'}
        ${d.tenant&&d.view!=='exercise'?'<a href="#mssp">切换客户 ↗</a>':''}</p></div>
      <div class="actions"><a class="button" href="#pilots">试点对照</a>${button('refresh',icon('refresh')+' 刷新','','button')}
        ${exporting()?button('export',icon('download')+' 下载脱敏报告'+(group?' · '+group:''),'','button primary'):''}</div></div>
      <div class="pfv-toolbar"><div class="pfv-tabs">${Object.entries(views).filter(([k])=>k!=='team'||d.team)
        .map(([k,title])=>button('view',title,k,'pfv-tab',`aria-pressed="${d.view===k}"`)).join('')}</div>
      <div class="actions"><label>责任组 <select id="pfv-group">${option('','全部责任组',group)}
        ${d.groups.map(g=>option(g.code,g.code+' · '+g.label,group)).join('')}</select></label>
      <label>统计窗口 <select id="pfv-days">${[7,30,90].map(n=>option(n,n+' 天',d.days)).join('')}</select></label></div></div>
      <div class="pfv-context"><span>${explanation}</span><span>${utc(d.start)} 至 ${utc(d.now)} UTC</span></div>
      ${!d.rows.length?`<div class="panel pfv-empty">暂无可见工单，无法评价风险。请核对
        <a href="${d.view==='team'?'#desk/board':'#repairs'}">${d.view==='team'?'团队任务':'本人整改工单'} ↗</a>
        或${button('view','查看合成演练','exercise','button ghost small')}</div>`:''}
      ${metrics(s)}<div class="pfv-pair">${responsibility(d,group)}${quality(s,d.view==='team')}</div>
      <section id="pfv-records" class="panel" tabindex="-1"></section>
      <details class="panel pfv-notes"><summary>统计口径、证据来源与导出范围</summary><ul>
        ${d.notes.map(note=>`<li>${esc(note)}</li>`).join('')}
        <li>明细筛选只用于核对。报告按当前视图、责任组和窗口导出汇总，组名替换成报告内代号。</li>
      </ul></details>`;
    records();
  }
  function busy(){
    root.setAttribute('aria-busy','true');
    root.inert=true;
    return ++epoch;
  }
  async function reload(view,days){
    const n=busy();
    try{
      const response=await api('/api/portfolio/report',{...base(),view,days});
      if(!current(n))return;
      validate(state,response,view,days);
      if(response.workspace!==board.workspace)throw Error('授权已变化，请重新进入。');
      board=response;
      group='';filter='all';page=0;
      render();
    }catch(error){failure(error,n)}
    finally{if(current(n)&&root){root.removeAttribute('aria-busy');root.inert=false}}
  }
  function confirm(action,key){
    const r=board.rows.find(row=>row.id===key);
    if(!sharing()||!r?.eligible||action==='revoke'&&!r.issued)return;
    const title=action==='revoke'?'撤销快照授权':r.issued?'更新授权快照':'授权团队查看快照';
    modal(title,`<form id="pfv-consent"><strong>工单 ${key.slice(0,8).toUpperCase()} · 第 ${r.round} 轮</strong>
      ${action==='share'?`<p>向当前客户工作区内可查看此共享任务的成员提供以下摘要，有效期 7 天。更新会替换旧快照。</p>
        <p>${proof[r.proof]} · ${r.closed?'关闭于 '+utc(r.closed)+' UTC':'未结'} · ${follow[r.follow]}
        ${r.registered?' · 最近登记 '+utc(r.registered)+' UTC':''}</p>
        <p>不共享资产、报告原文或备注。摘要可计入脱敏报告，你可随时撤销授权。</p>`:
      '<p>撤销后团队报告将不再使用该快照。已下载的脱敏报告无法收回。</p>'}
      <label class="check"><input type="checkbox" name="confirm" required> 我确认${title}</label>
      <div class="actions">${button('cancel','取消')}<button class="button primary" type="submit">${title}</button></div></form>`);
    form=document.getElementById('pfv-consent');
    pending={action,key};
  }
  async function submit(target,values){
    if(!current(epoch)||target!==form||!active()||!sharing()||!pending||values.confirm!=='on')return;
    const {action,key}=pending,n=busy();
    pending=null;
    try{
      const data=await api('/api/portfolio/'+action,{...snapshot(),id:key,confirm:true});
      if(!current(n))return;
      if(data.workspace!==board.workspace||data.id!==key||data.action!==action)throw Error('授权结果已变化，请刷新。');
      if(active())closeModal();
      form=null;
      await reload(board.view,board.days);
      if(root&&current(epoch))toast(action==='share'?'已授权本轮快照':'已撤销快照授权');
    }catch(error){failure(error,n)}
  }
  function chooseGroup(key){
    if(key&&!board.groups.some(g=>g.code===key))return;
    group=key;filter='all';page=0;
    render();
    root.querySelector('#pfv-group').focus({preventScroll:true});
  }
  async function click(target){
    if(!current(epoch))return;
    const {action,key}=target.dataset;
    if(action==='pfv-retry'&&retry?.contains(target))return route();
    if(action==='pfv-cancel'&&active()&&form.contains(target))return closeModal();
    if(!root?.contains(target)||root.hasAttribute('aria-busy'))return;
    if(action==='pfv-view'&&Object.hasOwn(views,key))return reload(key,board.days);
    if(action==='pfv-refresh')return reload(board.view,board.days);
    if(action==='pfv-group')return chooseGroup(key===group?'':key);
    if(action==='pfv-share'||action==='pfv-revoke')return confirm(action.slice(4),key);
    if(action==='pfv-filter'||action==='pfv-page'){
      if(action==='pfv-filter'&&Object.hasOwn(filters,key)){filter=key;page=0}
      else if(action==='pfv-page'&&count(Number(key)))page=Number(key);
      records();
      root.querySelector('#pfv-records').focus();
    }
    if(action==='pfv-export'&&exporting()){
      const n=busy();
      try{
        const result=await api('/api/portfolio/export',{...snapshot(),group});
        if(!current(n))return;
        if(!exporting()||result.workspace!==board.workspace||result.revision!==board.revision||result.group!==group||
            typeof result.markdown!=='string'||!result.markdown.startsWith('# TraceLens · 组织治理与客户报告'))
          throw Error('报告与当前工作区或版本不一致。');
        download(result.markdown,board,group);
      }catch(error){failure(error,n)}
      finally{if(current(n)&&root){root.removeAttribute('aria-busy');root.inert=false}}
    }
  }
  async function show(screen,section,detail){
    destroy();
    if(screen!=='portfolio'||section||detail||location.hash!=='#portfolio')throw Error('请重新打开组织治理。');
    version=state.routeVersion;access=context(state);
    const n=epoch;
    let data;
    try{data=await api('/api/portfolio')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    validate(state,data,state.account?'team':'mine',30);
    board=data;group='';filter='all';page=0;
    root=document.createElement('div');
    root.id='pfv-board';
    root.onchange=e=>{
      const input=e.target;
      if(!current(epoch)||!root?.contains(input)||root.hasAttribute('aria-busy'))return;
      if(input.id==='pfv-days')return reload(board.view,Number(input.value));
      if(input.id==='pfv-group')return chooseGroup(input.value);
      if(input.id==='pfv-filter'&&Object.hasOwn(filters,input.value)){
        filter=input.value;page=0;records();root.querySelector('#pfv-filter').focus({preventScroll:true});
      }
    };
    root.onclick=e=>{if(e.target.closest('a')&&!current(epoch))e.preventDefault()};
    render();
    document.getElementById('main').replaceChildren(root);
  }
  return {show,destroy,click,submit};
}
