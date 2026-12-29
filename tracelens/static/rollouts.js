import {esc,stamp,badge,icon,localInput} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const states={pending:'待审批',ready:'待试点',running:'模拟中',paused:'已暂停',completed:'模拟完成',failed:'模拟失败',
  cancelled:'已撤销',rejected:'已驳回',invalidated:'已失效',expired:'已过期'};
const waveStates={waiting:'待模拟',passed:'模拟通过',failed:'模拟失败',unknown:'结果未知',missing:'缺少证据'};
const scenarios={pass:'模拟通过',health_failed:'业务健康异常',affected:'复测仍受影响',timeout:'回执超时',missing:'证据缺失'};
const tones={P1:'red',P2:'orange',P3:'blue',P4:'green',pending:'blue',ready:'blue',running:'blue',paused:'orange',
  failed:'red',rejected:'red',invalidated:'orange',completed:'green',passed:'green',unknown:'orange',missing:'orange',
  timeout:'orange',health_failed:'red',affected:'red'};
const actions={create:'发起模拟审批',submit:'提交模拟审批',approved:'审批通过',approve:'审批通过',reject:'驳回审批',step:'推进一批',
  reconcile:'模拟补证',pause:'暂停模拟',resume:'恢复模拟',cancel:'撤销计划',invalidate:'审批失效',expire:'窗口结束'};
const requirements={precheck:'预检要求',rollback:'回退要求',acceptance:'验收要求'};
const initial={name:'标准分批演练',batch_size:3,precheck:'核对资产标识、组件版本和依赖关系，确认业务窗口。',
  rollback:'核对备份与回退条件，健康检查异常时停止后续批次。',acceptance:'逐项核对目标版本、业务健康和复测依据。'};
const active=r=>['pending','ready','running','paused'].includes(r.state);
const unresolved=w=>['unknown','missing'].includes(w.state);
const label=(map,k,other='未知')=>Object.hasOwn(map,k)?map[k]:other;
const mark=(map,k)=>badge(label(map,k),label(tones,k,'outline'));
const priority=k=>/^P[1-4]$/.test(k)?badge(k,tones[k]):badge('待核实','outline');
const waveTitle=n=>n===1?'试点':`第 ${esc(n)} 批`;
const clip=v=>`<span class="ro-clip" title="${esc(v)}">${esc(v||'—')}</span>`;
const button=(action,text,style='',attrs='')=>`<button type="button" data-action="ro-${action}" class="button small ${style}" ${attrs}>${text}</button>`;
const submitButton=(text,style='primary',disabled=false)=>`<button type="submit" class="button ${style}" ${disabled?'disabled':''}>${text}</button>`;
const option=(k,text,selected)=>`<option value="${esc(k)}" ${k===selected?'selected':''}>${esc(text)}</option>`;
const card=(title,html,tools='')=>`<section class="ro-card panel"><div class="ro-line"><h2>${title}</h2>${tools}</div>${html}</section>`;
const notice=text=>`<p class="ro-notice">${esc(text)}</p>`;
const errorSlot='<div class="ro-error" role="alert"></div>';
const facts=rows=>`<dl class="ro-facts">${rows.map(([label,v])=>`<div><dt>${label}</dt><dd>${esc(v||'—')}</dd></div>`).join('')}</dl>`;
const link=(path,id,text)=>validId(id)?`<a href="#${path}/${id}">${text} ${icon('arrow')}</a>`:'';
const back='<a class="button small" href="#rollouts">返回计划列表</a>';
const localZone=Intl.DateTimeFormat().resolvedOptions().timeZone;
const matches=(q,fields)=>!q||fields.some(v=>v?.toLowerCase().includes(q));
function pager(page,count,size){
  const pages=Math.max(1,Math.ceil(count/size));
  return `<div class="ro-line ro-pager"><span>共 ${count} 条</span><div class="actions">
    ${button('prev','上一页','',page<=1?'disabled':'')}${page} / ${pages}${button('next','下一页','',page>=pages?'disabled':'')}</div></div>`;
}
function overview(m){
  const cells=[
    ['total','模拟计划','desk',`已完成 ${m.completed} 个`],
    ['attempted','已尝试项目','activity',`通过 ${m.passed} 项 · 失败 ${m.failed} 项`],
    ['pass_rate','模拟通过率','check','按已尝试项目统计','%'],
    ['unresolved','待核实项目','alert','结果未知或缺少证据'],
    ['mean_minutes','平均用时','clock','仅统计已完成计划','分钟']
  ];
  return `<section class="ro-metrics" aria-label="模拟指标">${cells.map(([key,name,symbol,info,unit])=>{
    const value=m[key],known=Number.isFinite(value);
    return `<div class="panel ro-metric" data-key="${key}"><div class="ro-line">${name}${icon(symbol)}</div>
      <strong>${known?unit?value.toFixed(unit==='%'?1:2):value:'—'}${known&&unit?`<span>${unit}</span>`:''}</strong><small>${esc(info)}</small></div>`;
  }).join('')}</section>${m.failures?.length?`<div class="actions ro-failures">模拟失败原因
    ${m.failures.map(f=>badge(`${f.label} · ${f.count}`,'red')).join('')}</div>`:''}`;
}
function runRow(r){
  const href='#rollouts/detail/'+r.id,passed=r.waves.filter(w=>w.state==='passed').length,total=r.waves.length;
  return `<tr><td><a class="ro-title" href="${href}">${clip(r.name)}</a><small>${clip('#'+r.id.slice(0,8)+' · '+r.plan.template.name)}</small></td>
    <td>${priority(r.priority)}</td><td>${mark(states,r.state)}</td><td>${r.plan.eligible.length} 项 · ${passed} / ${total} 批通过
      <progress aria-label="模拟通过批次" value="${passed}" max="${total}"></progress></td>
    <td>${esc(stamp(r.starts))}<small>至 ${esc(stamp(r.ends))}</small></td>
    <td>${clip(r.reviewers.join('、'))}</td><td><a href="${href}" aria-label="查看计划 ${esc(r.name)}">详情</a></td></tr>`;
}
function itemDetail(item){
  const plan=item.plan;
  const fields={goal:'目标',action:'建议',mitigation:'缓解措施',impact:'业务影响',preparation:'准备',rollback:'回退',verification:'验证'};
  const notes=[['依赖核实',item.dependencies],['注意事项',item.warnings],['参考依据',plan.references]];
  return `<div class="ro-guidance">
    <div class="ro-line">${priority(item.priority)}${link('vulns/detail',item.vid,'查看原记录')}</div>
    ${facts([['资产 ID',item.asset_id],['IP',item.ip],['组件版本',item.version],['报告目标版本',item.target],
      ['窗口建议',item.window_hint],...Object.entries(fields).map(([k,t])=>[t,plan[k]])])}
    ${notes.map(([title,rows])=>rows?.length?`<div><b>${title}</b><ul>${rows.map(v=>`<li>${esc(v)}</li>`).join('')}</ul></div>`:'').join('')}
  </div>`;
}
function itemLine(item){
  return `<details class="ro-item"><summary>${esc(item.cve||'编号待核实')} · ${esc(item.asset_id||item.ip||'资产待核实')}
    <span>${esc(item.component||'组件待核实')} ${esc(item.version||'—')} → ${esc(item.target||'目标待核实')}</span></summary>
    ${itemDetail(item)}</details>${item.blockers?.length?notice(item.blockers.join('；')):''}`;
}
function blocked(plan){
  const rows=plan.items.filter(i=>!i.eligible);
  return rows.length?`<div class="ro-blocked"><h3>未进入批次 · ${rows.length} 项</h3>${rows.map(itemLine).join('')}</div>`:'';
}
// Keep the planner's order. The service fixes the pilot at one item.
function groupPreview(plan){
  const waves=[],size=plan.template.batch_size;
  for(const [i,vid] of plan.eligible.entries()){
    const index=i===0?0:1+Math.floor((i-1)/size);
    (waves[index]??=[]).push(plan.items.find(item=>item.vid===vid));
  }
  return waves;
}
function readTime(value){
  const seconds=Date.parse(value)/1000;
  if(Number.isSafeInteger(seconds)&&localInput(seconds)===value)return seconds;
  throw Error('请核对本地日期和时间。');
}
function download(markdown,id){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([markdown],{type:'text/markdown;charset=utf-8'}));
  a.download=`TraceLens-rollout-${id.slice(0,8)}.md`;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function createRollouts({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,board,loadedAt,run,records,selected,preview,page,saving,timer;
  const current=n=>n===epoch&&version===state.routeVersion;
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  const can=right=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions.includes(right));
  const manage=()=>board.can_manage===true&&can('investigate')&&can('automate');
  const canExport=()=>board.can_export===true&&can('export');
  const reviewers=()=>[...new Set(board.reviewers)].filter(k=>board.team?k!==board.actor:k===board.actor);
  const minimum=()=>board.team&&preview.plan.priority==='P1'?2:1;
  const mount=html=>{$('ro-board').innerHTML=html};
  const post=(name,body)=>api('/api/rollouts/'+name,{scope:board.scope,...body});
  const refresh=button('refresh',icon('refresh'),'','aria-label="刷新计划" title="刷新计划"');
  function heading(title,tools){
    return `<div class="ro-line ro-head"><div><div class="actions"><h1>${title}</h1>${badge('仅模拟','orange')}
      ${board.demo?badge('合成演练','blue'):''}${manage()?'':badge('只读','outline')}</div>
      <p>离线模拟，不连接资产、不执行修复，不改变漏洞或工单状态。</p></div><div class="actions">${tools}</div></div>`;
  }
  function empty(title,message){
    return `<div class="ro-empty">${icon('playbooks')}<h3>${title}</h3><p>${message}</p>
      <a href="#vulns">前往漏洞管理中心${manage()?'载入合成数据':''} ${icon('arrow')}</a></div>`;
  }
  function list(){
    const tools=refresh+'<a class="button small" href="#vulns/plans">AI 修复中心</a>'+
      (manage()?`<a class="button primary" href="#rollouts/new">${icon('plus')} 新建模拟计划</a>`:'');
    mount(heading('自动化整改',tools)+overview(board.metrics)+`<section class="panel ro-list">
      <div class="ro-line ro-toolbar"><h2>我的模拟计划</h2>
        <form id="ro-filter" class="actions" autocomplete="off">
          <input type="search" name="q" placeholder="计划名称、编号或模板" aria-label="搜索模拟计划" maxlength="160">
          <select name="status" aria-label="计划状态"><option value="">全部状态</option>
            ${Object.entries(states).map(([k,name])=>option(k,name)).join('')}</select>
          ${submitButton('筛选','primary small')}${button('reset','重置','ghost')}
        </form></div><div id="ro-rows"></div></section>`);
    listRows();
  }
  function listRows(){
    const f=$('ro-filter').elements,q=f.q.value.trim().toLowerCase();
    const rows=board.runs.filter(r=>(!f.status.value||f.status.value===r.state)&&matches(q,[r.name,'#'+r.id,r.plan.template.name]))
      .sort((a,b)=>Number(active(b))-Number(active(a))||b.created-a.created);
    const from=(page-1)*10;
    $('ro-rows').innerHTML=rows.length?`<div class="table-wrap"><table class="ro-table" aria-label="模拟计划">
      <thead><tr><th>计划 / 模板</th><th>优先级</th><th>状态</th><th>模拟进度</th><th>计划窗口（本地时间）</th><th>审批人</th><th>操作</th></tr></thead>
      <tbody>${rows.slice(from,from+10).map(runRow).join('')}</tbody></table></div>${pager(page,rows.length,10)}`:
      board.runs.length?'<div class="ro-empty">没有匹配的计划，请调整筛选条件。</div>':
        empty('暂无模拟计划',manage()?'从已有报告中选择记录，预检通过后提交模拟审批。':'当前账号只能查看已有的模拟记录。');
  }

  function create(){
    const title=heading('新建模拟计划',back+'<a class="button small" href="#vulns/plans">AI 修复中心</a>');
    if(!manage())return mount(title+notice('当前账号无权新建模拟计划，请联系有调查和自动化权限的负责人。'));
    if(!records.length)return mount(title+`<section class="panel">${empty('暂无可选报告','可在漏洞管理中心导入已有报告，或进入合成演练后载入样例。')}</section>`);
    const source=`<div class="ro-search">${icon('search')}<input id="ro-query" type="search" autocomplete="off"
      placeholder="漏洞编号、资产、组件或报告来源" aria-label="搜索已有报告"></div>
      <div class="ro-line"><div class="actions"><label class="check"><input id="ro-all" type="checkbox">本页全选</label>
        <label class="check"><input id="ro-only" type="checkbox">只看已选</label></div>${button('clear','清空选择','ghost')}</div>
      <div id="ro-records"></div>`;
    const template=`<form class="ro-stack" autocomplete="off" id="ro-preview">
      <div class="ro-line ro-presets"><select id="ro-template" aria-label="套用模板"></select>${button('remove','移除模板','ghost')}</div>
      <div class="ro-pair"><label class="field">模板名称<input name="name" required maxlength="80"></label>
        <label class="field">后续每批项数<input type="number" name="batch_size" required min="1" max="10" step="1"></label></div>
      ${Object.entries(requirements).map(([key,name])=>`<label class="field">${name}
        <textarea name="${key}" rows="2" maxlength="500" required></textarea></label>`).join('')}
      <small>首批仅试点 1 项，后续每批 1–10 项。模板只保存核对要求和每批项数，不授予操作权限。</small>
      ${errorSlot}<div class="ro-line">${button('save','另存为模板')}${submitButton('预检并预览批次 '+icon('arrow'))}</div></form>`;
    mount(title+`<div class="ro-columns">
      ${card('1　选择报告记录',source,'<b id="ro-count" role="status"></b>')}
      ${card('2　配置核对模板',template)}</div><div id="ro-result" tabindex="-1"></div>`);
    templates('');fillTemplate(initial);
    if(selected.size)$('ro-only').checked=true;
    recordRows();
  }
  function templates(id){
    $('ro-template').innerHTML=option('','默认核对要求',id)+board.templates.map(t=>option(t.id,t.name,id)).join('');
    document.querySelector('[data-action=ro-remove]').hidden=!id;
  }
  function fillTemplate(t){
    const fields=$('ro-preview').elements;
    for(const key of Object.keys(initial))fields[key].value=t[key];
    document.querySelector('[data-action=ro-remove]').hidden=!$('ro-template').value;
    invalidate();
  }
  function recordRows(){
    const q=$('ro-query').value.trim().toLowerCase(),only=$('ro-only').checked;
    const rows=records.filter(r=>(!only||selected.has(r.id))&&matches(q,[r.cve,r.title,r.asset_id,r.asset_name,r.ip,r.component,r.version,r.source]));
    page=Math.min(page,Math.max(1,Math.ceil(rows.length/6)));
    const visible=rows.slice((page-1)*6,page*6);
    $('ro-records').innerHTML=(visible.map(r=>`<label class="ro-record">
      <input type="checkbox" name="vid" value="${r.id}" ${selected.has(r.id)?'checked':''}>
      ${priority(r.risk?.priority)}<span>${clip(r.cve||r.title)}<small>${clip(r.asset_id||r.ip||'资产待核实')}</small></span>
      <span>${clip([r.component,r.version].filter(Boolean).join(' ')||r.title)}<small>${clip(r.source||'来源待核实')}</small></span>
      <small>${r.confirmed?'已确认':'待确认'}</small></label>`).join('')||
      '<p class="ro-empty">没有匹配的报告，请调整搜索条件或取消「只看已选」。</p>')+pager(page,rows.length,6);
    const count=visible.filter(r=>selected.has(r.id)).length;
    $('ro-all').checked=!!count&&count===visible.length;
    $('ro-all').indeterminate=count>0&&count<visible.length;
    $('ro-all').disabled=!visible.length;
    $('ro-count').textContent=`已选 ${selected.size} / 50`;
  }
  function choose(field){
    const all=field.id==='ro-all',keys=all?[...$('ro-records').querySelectorAll('[name=vid]')].map(i=>i.value):[field.value];
    const next=new Set(selected);
    for(const k of keys)field.checked?next.add(k):next.delete(k);
    if(next.size>50)toast('每个模拟计划最多选择 50 条记录。',true);
    else {selected=next;invalidate()}
    recordRows();
    if(!all)$('ro-records').querySelector(`[value="${field.value}"]`)?.focus({preventScroll:true});
  }
  function invalidate(){
    if(preview){
      preview=null;
      $('ro-result').innerHTML=notice('报告或模板已变更，请重新预检。');
    }
    $('ro-preview').querySelector('.ro-error').textContent='';
  }
  function spec(){
    const fields=$('ro-preview').elements,t={};
    for(const key of Object.keys(initial)){
      const raw=fields[key].value.trim();
      if(!raw||raw.length>(key==='name'?80:500))throw Error('请完整填写模板名称和三项核对要求。');
      t[key]=key==='batch_size'?Number(raw):raw;
    }
    if(!Number.isInteger(t.batch_size)||t.batch_size<1||t.batch_size>10)throw Error('试点后每批须为 1–10 项。');
    return t;
  }
  function selection(){
    if(!selected.size||selected.size>50)throw Error('请选择 1–50 条报告记录。');
    return {vids:[...selected],template:spec()};
  }

  function approval(){
    const {plan}=preview,people=reviewers(),needed=minimum(),time=now();
    const rule=board.team?`Team 需至少 ${needed} 名独立审批人，发起人不能自审。所选人员须全员同意。`:
      'Local 由本人审批。提交后仍需打开审批任务，单独确认本次模拟。';
    const form=`<form id="ro-create" class="ro-stack" autocomplete="off">
      <label class="field">计划名称<input name="name" maxlength="80" placeholder="填写便于识别的模拟计划名" required></label>
      <div class="ro-pair"><label class="field">开始时间<input name="starts" type="datetime-local" required value="${localInput(time-60)}"></label>
        <label class="field">结束时间<input name="ends" type="datetime-local" required value="${localInput(time+86400)}"></label></div>
      <small>${esc(localZone)} 本地时间，结束时间须在未来 30 天内。</small>
      <fieldset class="ro-people"><legend>模拟审批人</legend><p>${rule}</p>
        <div class="actions">${people.map(name=>`<label class="check"><input type="checkbox" name="reviewers" value="${esc(name)}">
          ${esc(name)}${board.team?'':'（本人）'}</label>`).join('')}</div></fieldset>
      ${people.length<needed?notice('可选审批人不足，请先核对成员和权限。'):''}
      <label class="check"><input type="checkbox" name="confirm" required>已核对 ${plan.eligible.length} 项模拟范围、批次与窗口，仅申请离线模拟。</label>
      ${errorSlot}${submitButton('提交模拟审批','primary',people.length<needed)}</form>`;
    return card('4　提交审批',form,priority(plan.priority));
  }
  function displayPreview(plan,body){
    const keys=plan.items.map(i=>i.vid),eligible=plan.items.filter(i=>i.eligible&&!i.blockers.length).map(i=>i.vid);
    if(!/^[a-f0-9]{64}$/.test(plan.digest)||keys.length!==body.vids.length||!body.vids.every(id=>keys.includes(id))||
        plan.eligible.length!==eligible.length||new Set(plan.eligible).size!==eligible.length||!eligible.every(id=>plan.eligible.includes(id))||
        Object.keys(initial).some(k=>plan.template[k]!==body.template[k]))throw Error('预检结果与选择不一致，请重新核对。');
    preview={plan,body};
    const waves=groupPreview(plan),count=eligible.length;
    const content=`<div class="ro-line"><b>${count} 项可模拟 · ${waves.length} 批</b>
      <small>计划摘要 <code title="${plan.digest}">${plan.digest.slice(0,12)}</code></small></div>
      <p>${count?'首批仅模拟 1 项，试点通过后可逐批或连续模拟。展开记录可查看建议与依据。':'没有通过预检的记录。请核对以下原因，再调整选择。'}</p>
      ${waves.map((items,i)=>`<div class="ro-group"><h3>${waveTitle(i+1)} <small>· ${items.length} 项</small></h3>
        ${items.map(itemLine).join('')}</div>`).join('')}${blocked(plan)}`;
    $('ro-result').innerHTML=`<div class="${count?'ro-columns':'ro-stack'}">${card('3　预检与批次预览',content,
      count<keys.length?badge(`${keys.length-count} 项受阻`,'orange'):badge('预检通过','green'))}${count?approval():''}</div>`;
    $('ro-result').focus({preventScroll:true});
    $('ro-result').scrollIntoView({block:'start'});
  }
  function application(form,v){
    if(!preview?.plan.eligible.length||JSON.stringify(selection())!==JSON.stringify(preview.body))throw Error('请先重新预检并核对批次。');
    const name=v.name.trim(),starts=readTime(v.starts),ends=readTime(v.ends),time=now();
    if(!name||name.length>80)throw Error('请填写 80 字以内的计划名称。');
    if(starts<time-86400)throw Error('开始时间不能早于当前时间 24 小时以上。');
    if(ends<=Math.max(starts,time)||ends>time+30*86400)throw Error('结束时间须晚于开始时间和当前时间，且在未来 30 天内。');
    const people=new FormData(form).getAll('reviewers'),available=reviewers();
    if(people.length<minimum()||new Set(people).size!==people.length||people.some(k=>!available.includes(k)))throw Error(`请至少选择 ${minimum()} 名有效审批人。`);
    if(!v.confirm)throw Error('请确认仅申请离线模拟。');
    return {...preview.body,digest:preview.plan.digest,name,starts,ends,reviewers:people,confirm:true};
  }

  const nextWave=()=>run.waves.find(w=>w.state!=='passed');
  function allowed(action){
    if(!run||!manage()||!active(run)||now()>=run.ends)return false;
    if(action==='cancel')return true;
    const wave=nextWave();
    if(!wave||run.state==='pending')return false;
    if(unresolved(wave))return run.state==='paused'&&action==='reconcile'&&now()>=run.starts;
    if(wave.state!=='waiting')return false;
    if(run.state==='paused')return action==='resume';
    return action==='pause'||(action==='step'&&now()>=run.starts);
  }
  function controls(){
    const wave=nextWave(),time=now(),waiting=wave&&unresolved(wave);
    const prompts={
      pending:board.team?'等待指定审批人全员通过。审批后请刷新计划。':'请打开审批任务，由本人复核本次模拟，再刷新计划。',
      ready:'先模拟 1 项，核对试点结果后再手动推进。',
      running:'上一批已通过。每批开始前都会重新核对审批和变更依据。',
      paused:waiting?'请在原批次模拟补证。保留此前记录，不重复派发或跳过本批。':'已手动暂停。恢复后仍需手动推进。',
      completed:'本次模拟已完成。真实结果仍需依据独立复测报告核实。',
      failed:'本次模拟已停批。请查看失败项目，复核回退条件与验收要求。',
      cancelled:'计划已撤销，历史模拟记录保留。',rejected:'审批已驳回，请核对原计划和审批意见。',
      invalidated:'审批或计划依据已失效，请重新预检和申请。',expired:'模拟窗口已结束，无法继续推进。'
    };
    let hint=label(prompts,run.state);
    if(active(run)&&time>=run.ends)hint='模拟窗口已结束，请刷新计划。';
    else if(active(run)&&run.state!=='pending'&&time<run.starts)hint=`模拟窗口尚未开始，${stamp(run.starts)} 后可推进。`;
    const scenario=allowed('reconcile')?'reconcile':allowed('step')?'step':'';
    const options=Object.entries(scenarios).filter(([k])=>scenario==='step'||!['timeout','missing'].includes(k));
    const sequential=scenario==='step'&&run.state==='running'&&wave.number<run.waves.length;
    const form=scenario?`<form id="ro-${scenario}" class="ro-stack" autocomplete="off">
      <label class="field">${scenario==='step'?'预设模拟场景':'补证模拟场景'}<select name="scenario" required>
        ${options.map(([k,v])=>option(k,v)).join('')}</select></label>
      ${sequential?`<label class="check"><input type="checkbox" name="sequence">按所选场景连续模拟剩余 ${run.waves.length-wave.number+1} 批，遇异常或缺证停止</label>`:''}
      ${scenario==='reconcile'?noteField():''}${errorSlot}
      ${submitButton(scenario==='step'?`模拟${waveTitle(wave.number)} · ${wave.vids.length} 项`:'在原批次模拟补证')}</form>`:'';
    const tools=['pause','resume','cancel'].filter(allowed).map(key=>button(key,actions[key],key==='cancel'?'ghost':'')).join('');
    const latest=run.waves.some(w=>w.started)?button('latest','查看最近一批','ghost'):'';
    if(!manage()&&active(run))hint='当前账号仅可查看计划，无法推进模拟或更改状态。';
    return card('模拟控制',`<p>${esc(hint)}</p>${form}${tools||latest?`<div class="actions">${tools}${latest}</div>`:''}`,
      link('desk/task',run.job,'审批任务'));
  }
  function result(check,supplement){
    const rows=check.checks.map(c=>`<li>${c.ok===true?badge('通过','green'):c.ok===false?badge('未通过','red'):badge('待核实','orange')}
      <div><b>${esc(c.label)}</b><p>${esc(c.detail)}</p></div></li>`).join('');
    return `<details class="ro-outcome"><summary>${supplement?'模拟补证':'首次模拟'} · ${esc(label(scenarios,check.scenario))}
      <small>${esc(stamp(check.at))}</small></summary>
      <p>${esc(check.summary)}</p><ul>${rows}</ul><p class="ro-review">${esc(check.rollback)}</p></details>`;
  }
  function waveBlock(w,items,latest,next){
    const content=w.vids.map(id=>`<div class="ro-target">${itemLine(items.get(id))}
      ${manage()&&run.state==='completed'?link('repairs/new',id,'另行发起整改工单 ↗'):''}
      ${w.checks.filter(c=>c.vid===id).map((check,i)=>result(check,i>0)).join('')}</div>`).join('');
    return `<details class="ro-wave" ${w===latest?'id="ro-latest"':''} ${w===latest||w===next?'open':''}><summary>
      <b>${waveTitle(w.number)}</b> · ${w.vids.length} 项 ${mark(waveStates,w.state)}
      <small>${w.started?esc(stamp(w.started)):'尚未模拟'}</small></summary>${content}</details>`;
  }
  function history(){
    return `<ol class="ro-log">${[...run.history].reverse().map(h=>`<li>
      <div class="ro-line"><b>${esc(label(actions,h.action,h.action))}</b><small>${esc(stamp(h.at))}</small></div>
      <small>${esc(h.actor==='system'?'系统':h.actor)}</small><p>${esc(h.note)}</p></li>`).join('')}</ol>`;
  }
  function detail(){
    const {plan,waves}=run,t=plan.template,items=new Map(plan.items.map(i=>[i.vid,i]));
    const buttons=back+refresh+(canExport()?button('export',icon('download')+' 下载脱敏报告'):'');
    const overview=`<div class="panel ro-card">
      <div class="ro-line"><div class="actions">${priority(run.priority)}${mark(states,run.state)}<h2>${esc(run.name)}</h2></div>
        <small>计划摘要 <code title="${esc(plan.digest)}">${esc(plan.digest.slice(0,12))}</code></small></div>
      ${facts([['发起人',run.owner],['审批人',run.reviewers.join('、')],['窗口开始',stamp(run.starts)],['窗口结束',stamp(run.ends)]])}</div>`;
    const latest=[...waves].reverse().find(w=>w.started),next=active(run)&&nextWave();
    const timeline=waves.map(w=>waveBlock(w,items,latest,next)).join('');
    const template=facts([['模板名称',t.name],['试点后每批',t.batch_size+' 项'],
      ...Object.entries(requirements).map(([key,title])=>[title,t[key]])]);
    const passed=waves.filter(w=>w.state==='passed').length;
    mount(heading('模拟计划详情',buttons)+overview+`<div class="ro-columns">
      <div class="ro-stack">${card('批次与模拟结果',`<div>${timeline}</div>${blocked(plan)}`,
        `<small>共 ${plan.eligible.length} 项 · ${passed} / ${waves.length} 批模拟通过</small>`)}
        ${card('核对要求',template)}</div>
      <div class="ro-stack"><div id="ro-controls">${controls()}</div>${card('历史回放',history())}</div></div>`);
    scheduleWindow();
  }
  function scheduleWindow(){
    clearTimeout(timer);
    const time=now(),at=time<run.starts?run.starts:run.ends;
    if(!active(run)||time>=at)return;
    timer=setTimeout(()=>{
      $('ro-controls').innerHTML=controls();
      scheduleWindow();
    },Math.min(2147483647,(at-time)*1000));
  }

  function noteField(){
    return '<label class="field">操作说明<textarea name="note" rows="3" maxlength="500" required placeholder="填写脱敏说明，最多 500 字"></textarea></label>';
  }
  function ask(action){
    const remove=action==='remove_template',t=remove&&board.templates.find(t=>t.id===$('ro-template').value);
    if(remove&&!t)return;
    const title=remove?'移除模板':actions[action];
    const hints={remove_template:'移除后不能再套用此模板，已有模拟计划不受影响。',
      pause:'暂停后需手动恢复，原模拟窗口保持不变。',resume:'恢复后仍需手动推进下一批。',
      cancel:'撤销后不可恢复，待审批任务也将取消。已有模拟记录保留。'};
    modal(title,`<form class="ro-stack ro-modal" autocomplete="off" id="ro-${action}" data-key="${esc(remove?t.id:run.id)}">
      <div class="actions">${badge('仅模拟','orange')}<b>${esc(remove?t.name:run.name)}</b></div>
      <p>${hints[action]}</p>${remove?'':noteField()}${errorSlot}
      <div class="actions">${button('dismiss','返回')}${submitButton('确认'+title,['cancel','remove_template'].includes(action)?'stop':'primary')}</div></form>`);
    document.querySelector('.ro-modal textarea')?.focus();
  }
  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected)return;
    const name=btn.dataset.action.slice(3);
    if(name==='dismiss')return closeModal();
    if(saving)return;
    if(name==='refresh')return route();
    if(name==='latest'){
      const wave=$('ro-latest');
      wave.open=true;wave.querySelector('summary').focus({preventScroll:true});
      return wave.scrollIntoView({block:'start'});
    }
    if(name==='prev'||name==='next'){
      page+=name==='next'?1:-1;
      if(records)recordRows();else listRows();
      return;
    }
    if(name==='reset'){$('ro-filter').reset();page=1;return listRows()}
    if(name==='export'&&run&&canExport())return send(name,btn);
    if(!manage())return;
    if(name==='clear'){
      selected.clear();$('ro-only').checked=false;page=1;
      invalidate();return recordRows();
    }
    if(name==='save'&&$('ro-preview').reportValidity())return send('save_template',$('ro-preview'));
    if(name==='remove')return ask('remove_template');
    if(['pause','resume','cancel'].includes(name)&&allowed(name))return ask(name);
  }
  function submit(form,values){
    if(!board||!current(epoch)||saving||!form.isConnected)return;
    const name=form.id.slice(3);
    if(name==='filter'){page=1;return listRows()}
    if(manage())return send(name,form,values);
  }
  function payload(action,form,v){
    if(action==='preview'){invalidate();return selection()}
    if(action==='save_template')return {template:spec()};
    if(action==='remove_template'&&board.templates.some(t=>t.id===form.dataset.key))return {id:form.dataset.key};
    if(action==='create')return application(form,v);
    const stale='当前计划不支持此操作，请刷新后核对。';
    if(!run||!validId(run.id))throw Error(stale);
    const body={id:run.id,rev:run.rev};
    if(action==='export'&&canExport())return body;
    if(!allowed(action)||(form.dataset.key&&form.dataset.key!==run.id))throw Error(stale);
    if(action==='step'||action==='reconcile'){
      if(!Object.hasOwn(scenarios,v.scenario)||(action==='reconcile'&&['missing','timeout'].includes(v.scenario)))
        throw Error('请重新选择有效的模拟场景。');
      body.scenario=v.scenario;
    }
    if(action!=='step'){
      body.note=v.note.trim();
      if(!body.note||body.note.length>500)throw Error('请填写 500 字以内的操作说明。');
    }
    return body;
  }
  function validateRun(r,id){
    if(!validId(r.id)||r.id!==id||r.owner!==board.actor||!Number.isSafeInteger(r.rev)||r.rev<1)
      throw Error('模拟计划身份不匹配，请刷新后重试。');
  }
  async function send(action,form,v){
    const n=epoch,dialog=form.closest('dialog'),slot=form.querySelector('.ro-error');
    const visible=()=>form.isConnected&&(!dialog||dialog.open);
    if(!visible())return;
    if(slot)slot.textContent='';
    saving=true;
    try{
      checkWorkspace(state,board.scope,board.actor);
      const body=payload(action,form,v);
      // The pilot always ends at a manual checkpoint. Only a new, explicit choice
      // can continue the remaining waves, each with its own authorization check.
      const sequence=action==='step'&&run.state==='running'&&!!form.elements.sequence?.checked;
      const result=await post(action,body);
      if(!current(n))return;
      checkWorkspace(state,board.scope,board.actor);
      if(dialog&&visible())closeModal();
      if(action==='preview'){
        if(JSON.stringify(body)!==JSON.stringify(selection()))throw Error('报告或模板已变更，请重新预检。');
        return displayPreview(result,body);
      }
      if(action==='save_template'){
        if(!validId(result.id))throw Error('未能确认模板，请刷新后核对。');
        board.templates.unshift(result);
        templates(result.id);return toast('已保存核对模板');
      }
      if(action==='remove_template'){
        board.templates=board.templates.filter(t=>t.id!==body.id);
        templates('');fillTemplate(initial);return toast('已移除模板');
      }
      if(action==='export'){
        if(typeof result.markdown!=='string'||!result.markdown)throw Error('没有可下载的模拟报告。');
        return download(result.markdown,body.id);
      }
      validateRun(result,action==='create'?result.id:body.id);
      if(action==='create'){
        if(result.plan.digest!==body.digest)throw Error('计划摘要已变更，请返回列表核对。');
        location.hash='rollouts/detail/'+result.id;return;
      }
      if(result.rev<=body.rev||result.plan.digest!==run.plan.digest)throw Error('模拟计划已变化，请刷新后核对。');
      run=result;detail();
      if(sequence){
        let remaining=run.waves.filter(w=>w.state==='waiting').length;
        while(remaining-- > 0&&current(n)&&run.state==='running'&&allowed('step')){
          const wave=nextWave(),version=run.rev;
          checkWorkspace(state,board.scope,board.actor);
          $('ro-controls').innerHTML=card('连续模拟',`<p>核对第 ${wave.number} 批，离开本页将停止后续批次。</p>`);
          const item=await post('step',{id:run.id,rev:version,scenario:body.scenario});
          if(!current(n))return;
          checkWorkspace(state,board.scope,board.actor);
          validateRun(item,run.id);
          if(item.rev!==version+1||item.plan.digest!==run.plan.digest||
              item.waves[wave.number-1]?.state==='waiting')throw Error('批次状态已变化，请刷新后核实。');
          run=item;detail();
        }
      }
      $('ro-controls').scrollIntoView({block:'nearest'});
      toast(`${actions[action]}已记录 · ${label(states,run.state)}`);
    }catch(error){
      if(!current(n))return;
      if(action==='create'&&error.status===409){
        invalidate();
        $('ro-result').textContent='';
        const alert=$('ro-preview').querySelector('.ro-error');
        alert.textContent=error.message+' 请重新预检。';alert.scrollIntoView({block:'nearest'});return;
      }
      if(action==='step'&&!visible()&&run){
        detail();
        return toast('连续模拟已停止，请刷新核对原批次。'+error.message,true);
      }
      if(!slot||!visible())return toast(error.message,true);
      slot.textContent=error.message;slot.scrollIntoView({block:'nearest'});
    }finally{if(current(n))saving=false}
  }
  function input({target}){
    if(target.id==='ro-query'){page=1;return recordRows()}
    if(target.closest('#ro-filter')){page=1;return listRows()}
    if(target.closest('#ro-preview'))invalidate();
  }
  function change({target}){
    if(target.id==='ro-template')return fillTemplate(board.templates.find(t=>t.id===target.value)||initial);
    if(target.id==='ro-only'){page=1;return recordRows()}
    if(target.id==='ro-all'||target.name==='vid')choose(target);
  }
  function destroy(){
    epoch++;saving=false;clearTimeout(timer);
    const dialog=$('dialog'),form=dialog?.querySelector('.ro-modal');
    if(form&&dialog.open)closeModal();
    form?.remove();$('ro-board')?.remove();
    board=records=selected=preview=run=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;page=1;
    const ids=section==='new'&&id?id.split(','):[];
    if(name!=='rollouts'||(section&&!['new','detail'].includes(section))||(section==='detail'&&!validId(id))||
        ids.length>50||new Set(ids).size!==ids.length||!ids.every(validId))throw Error('请从模拟计划列表或漏洞管理中心重新选择，最多 50 条。');
    const data=await api('/api/rollouts');
    if(!current(n))return;
    checkWorkspace(state,data.scope,data.actor);
    if(data.team!==!!state.account||data.demo!==(state.config.mode==='demo'))throw Error('工作区已切换，请刷新后重试。');
    board=data;loadedAt=performance.now();
    for(const r of board.runs)validateRun(r,r.id);
    if(section==='detail'){
      run=board.runs.find(r=>r.id===id);
      if(!run)throw Error('未找到此模拟计划，请返回计划列表。');
    }else if(section==='new'&&manage()){
      const source=await api('/api/vulns');
      if(!current(n))return;
      checkWorkspace(state,data.scope,data.actor);
      if(source.scope!==board.scope)throw Error('报告来源已切换，请刷新后重试。');
      records=source.items;
      if(records.some(r=>!validId(r.id))||ids.some(id=>!records.some(r=>r.id===id)))throw Error('报告记录已变化，请重新选择。');
      selected=new Set(ids);
    }
    $('main').innerHTML='<div id="ro-board"></div>';
    $('ro-board').addEventListener('input',input);
    $('ro-board').addEventListener('change',change);
    if(section==='new')return create();
    if(run)return detail();
    list();
  }
  return {show,click,submit,destroy};
}
