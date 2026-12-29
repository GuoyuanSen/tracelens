import {esc,stamp,badge,icon} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const kinds={accept:'风险接受',pause:'暂缓整改',false_positive:'误报',extension:'延期整改'};
const exStates={pending:'待审批',active:'生效中',rejected:'已驳回',revoked:'已撤销',expired:'已到期',invalidated:'已失效',superseded:'已被续期'};
const recStates={suspected:'疑似复发',confirmed:'已确认复发',dismissed:'已排除',inconclusive:'证据不足',historical:'历史观测',stale:'依据已变更',clear:'未受影响'};
const tones={suspected:'orange',confirmed:'red',dismissed:'blue',clear:'green',inconclusive:'orange',stale:'orange',
  active:'green',pending:'blue',rejected:'red',invalidated:'orange',P1:'red',P2:'orange',P3:'blue',P4:'green'};
const actions={apply:'申请例外',renew:'申请续期',approve:'批准',reject:'驳回',revoke:'撤销例外',expire:'到期',invalidate:'依据失效',
  supersede:'续期生效',review:'到期复核',confirm:'确认复发',dismiss:'排除复发',observe:'报告观测',conflict:'证据冲突',...exStates,...recStates};
const suggestions={
  suspected:'请核对关闭时的复测报告与本次观测，确认资产、组件和漏洞编号一致，再判断是否复发。',
  confirmed:'请查看当前漏洞状态与整改安排。如需再次整改，可另行发起新工单。',
  dismissed:'本次观测已人工排除。后续仍需依据新的授权报告判断。',
  inconclusive:'请核对报告来源、稳定资产标识、版本和实际观测时间。仅凭 IP 或缺少记录无法排除风险。',
  historical:'该观测无法证明关闭后的状态。请核对关闭后形成的授权报告。',
  stale:'原依据已变化，请查看当前漏洞和最新工单，重新核对后续报告。',
  clear:'本次报告明确记录未受影响，结论只适用于该次观测。'
};
const reliable=r=>['suspected','confirmed','dismissed','clear'].includes(r.state);
const running=e=>['pending','active'].includes(e.state);
const label=(map,key,other='未知')=>Object.hasOwn(map,key)?map[key]:other;
const states={...recStates,...exStates};
const status=r=>badge(label(states,r.state),label(tones,r.state,'outline'));
const priority=p=>/^P[1-4]$/.test(p)?badge(p,tones[p]):badge('待核实','outline');
const when=t=>t?stamp(t):'未提供';
const clip=t=>`<span class="gv-clip" title="${esc(t)}">${esc(t||'—')}</span>`;
const option=(k,text,selected)=>`<option value="${esc(k)}" ${k===selected?'selected':''}>${esc(text)}</option>`;
const options=(map,selected)=>Object.entries(map).map(([k,t])=>option(k,t,selected)).join('');
const button=(action,text,style='',attrs='')=>`<button type="button" class="button small ${style}" data-action="gv-${action}" ${attrs}>${text}</button>`;
const send=(text,style='primary')=>`<button type="submit" class="button ${style}">${text}</button>`;
const link=(path,id,text,style='')=>validId(id)?`<a href="#${path}/${id}" class="${style}">${text}</a>`:'';
const card=(title,content,tools='')=>`<section class="panel gv-card"><div class="gv-line"><h2>${title}</h2>${tools}</div>${content}</section>`;
const facts=rows=>`<dl class="gv-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v||'—')}</dd></div>`).join('')}</dl>`;
const notice=t=>`<p class="gv-notice">${esc(t)}</p>`;
const errorSlot='<div role="alert" class="gv-error"></div>';
const check=(name,text)=>`<label class="check"><input type="checkbox" name="${name}" required>${text}</label>`;
const day=86400;
function readTime(value){
  const t=Date.parse(value)/1000;
  if(Number.isSafeInteger(t)){
    const local=new Date((t-new Date(t*1000).getTimezoneOffset()*60)*1000).toISOString().slice(0,19);
    if(local===(value.length===16?value+':00':value))return t;
  }
  throw Error('请核对当前时区的日期和时间。');
}
function history(rows){
  if(!rows?.length)return '<small>暂无历史记录</small>';
  return `<ol class="gv-log">${[...rows].reverse().map(h=>`<li>
    <div class="gv-line"><b>${esc(label(actions,h.action,h.action))}</b><small>${esc(when(h.at))}</small></div>
    <small>${esc(h.actor)}</small>${h.note?`<p>${esc(h.note)}</p>`:''}</li>`).join('')}</ol>`;
}
function advice(review){
  if(!review)return '<small>暂无建议，请人工核对材料。</small>';
  return `<p class="gv-advice">${esc(review.advice)}</p>`+
    [['gaps','材料缺口'],['reasons','判断依据'],['recommendations','复核建议']].map(([k,name])=>
      review[k]?.length?`<div><h3>${name}</h3><ul>${review[k].map(s=>`<li>${esc(s)}</li>`).join('')}</ul></div>`:'').join('');
}

function overview(ex,m){
  const ratio=(a,b,hint)=>Number.isFinite(m[a])&&Number.isFinite(m[b])?`${m[a]} / ${m[b]} · ${hint}`:hint;
  const items=ex?[
    ['accepted','风险接受','生效中的风险接受','shield'],
    ['expiring','临期例外','已到复核时间，仍在生效','clock'],
    ['extensions','延期整改','累计获批次数，含续期','desk'],
    ['approval_hours','平均审批耗时','从申请到批准或驳回','activity','小时'],
    ['control_rate','补偿措施覆盖率',ratio('controlled','control_total','生效例外，除误报'),'check','%']
  ]:[
    ['recurrence_rate','确认复发率',ratio('confirmed','observed','有可靠观测的工单'),'activity','%'],
    ['mean_recurrence_days','平均复发间隔','关闭至首次确认的观测','clock','天'],
    ['first_pass_rate','一次通过率',ratio('first_pass','first_pass_total','有轮次的关闭单'),'check','%'],
    ['observed','已有观测','窗口内有可靠后续观测','watch'],
    ['observing','观察中','窗口内暂无可靠观测','refresh'],
    ['unobserved','缺少观测','窗口结束仍无可靠观测','alert']
  ];
  return `<section class="gv-metrics ${ex?'gv-ex':''}" aria-label="${ex?'例外':'复发'}指标">${items.map(([key,title,hint,symbol,unit])=>{
    const v=m[key],value=Number.isFinite(v)?(unit?v.toFixed(unit==='%'?1:2):v):'—';
    return `<div class="panel gv-metric" data-key="${key}"><div class="gv-line">${title}${icon(symbol)}</div>
      <strong>${value}${unit&&value!=='—'?`<span>${unit}</span>`:''}</strong><small>${esc(hint)}</small></div>`;
  }).join('')}</section>`;
}

export function createGovernance({state,api,modal,closeModal,toast,route}){
  let board,record,vuln,page,filters,index,size,version,loadedAt,epoch=0,saving=false;
  const current=n=>epoch===n&&version===state.routeVersion;
  const now=()=>board.now+Math.floor((performance.now()-loadedAt)/1000);
  const exceptions=()=>page==='exceptions';
  const demo=()=>board.demo===true&&state.config.mode==='demo'&&board.scope.startsWith('demo:');
  const editable=()=>!state.identity.roles.includes('auditor')&&(!state.account||state.permissions.includes('investigate'));
  const canApply=()=>editable()&&board.can_apply===true;
  const post=(action,body)=>api('/api/governance/'+action,{...body,scope:board.scope});
  const related=vid=>board.exceptions.filter(e=>e.vid===vid&&e.id!==record?.id);
  const mount=html=>{$('gv-board').innerHTML=html};
  function heading(title,description,tools=''){
    return `<div class="gv-line gv-head"><div><div class="actions"><h1>${title}</h1>
      ${demo()?badge('合成演练','orange'):''}${!editable()?badge('只读','outline'):''}</div>
      <p>${description}</p></div><div class="actions">
      ${record||vuln?`<a class="button small" href="#${page}">返回${exceptions()?'例外':'复发'}台账</a>`:''}
      ${button('refresh',icon('refresh'),'','title="刷新" aria-label="刷新"')}${tools}</div></div>`;
  }
  function row(r){
    const href='#'+page+'/detail/'+r.id;
    const issue=`<td><a class="gv-issue" href="${href}">${clip(r.cve||'未提供编号')}</a>${clip(r.component)}</td>
      <td>${clip(r.asset_id)}<small>${clip(r.ip)}</small></td>`;
    const info=exceptions()?`<td>${priority(r.priority)}</td>${issue}
      <td>${label(kinds,r.kind)}<small>${clip(r.responsible)}</small></td><td>${status(r)}</td>
      <td>${esc(when(r.until))}<small class="${r.state==='active'&&r.review_at<=board.now?'gv-warn':''}">复核 ${esc(when(r.review_at))}</small></td>`:
      `${issue}<td>${status(r)}</td><td>${esc(when(r.closed))}<small>观测 ${esc(when(r.observed))}</small></td>
      <td>${clip(r.version)}<small>${clip(r.source)}</small></td><td>${clip(r.reason)}</td>`;
    return `<tr>${info}<td><a href="${href}" aria-label="查看详情 ${esc(r.cve||r.id)}">详情</a></td></tr>`;
  }
  function toolbar(count){
    const ex=exceptions(),f=filters;
    const select=(k,title,map)=>`<select name="${k}" aria-label="${title}">${option('',title)}${options(map,f[k])}</select>`;
    return `<div class="gv-line gv-title"><div class="actions"><h2>${ex?'例外':'复发'}台账</h2><small role="status">共 ${count} 条</small></div>
      <small>${ex?'待审批和生效中优先':'疑似复发优先'}　·　全量统计时间 ${esc(when(board.now))}</small></div>
      <form id="gv-filter" autocomplete="off">
        <label class="gv-search">${icon('search')}<input type="search" name="q" maxlength="160" value="${esc(f.q)}"
          placeholder="漏洞、组件、资产或${ex?'责任人':'来源'}" aria-label="搜索台账"></label>
        ${ex?select('kind','全部类型',kinds):select('sample','全部观测',{reliable:'可靠观测',other:'其他观测'})}
        ${select('state','全部状态',ex?exStates:recStates)}
        ${send('筛选','small primary')}${button('reset','重置','ghost')}
      </form>`;
  }
  function list(focus){
    const ex=exceptions(),f=filters,q=f.q?.trim().toLowerCase();
    const rank=r=>ex?(r.state==='pending'?0:r.state==='active'?1:2):Number(r.state!=='suspected');
    const rows=board[page].filter(r=>
      (!f.state||f.state===r.state)&&(!f.kind||f.kind===r.kind)&&(!f.sample||reliable(r)===(f.sample==='reliable'))&&
      (!q||[r.id,r.cve,r.asset_id,r.ip,r.component,r.responsible,r.reference,r.source,r.order_id].some(t=>t?.toLowerCase().includes(q)))
    ).sort((a,b)=>rank(a)-rank(b)||(ex?(running(a)?a.until-b.until:b.created-a.created):b.observed-a.observed));
    const total=rows.length,pages=Math.max(1,Math.ceil(total/size));
    index=Math.min(index,pages);
    const start=(index-1)*size;
    const columns=ex?['优先级','漏洞 / 组件','资产 ID / IP','类型 / 责任人','状态','到期 / 复核时间','操作']:
      ['漏洞 / 组件','资产 ID / IP','状态','关闭 / 观测时间','版本 / 来源','判定原因','操作'];
    const tools=`${!ex&&demo()&&editable()?button('demo','载入演练样例'):''}
      ${ex?'<a class="button small" href="#desk/review">待我审批</a>':'<a class="button small" href="#repairs">整改工单</a>'}
      <a class="button small ${ex&&canApply()?'primary':''}" href="#vulns">${ex&&canApply()?icon('plus')+' 从漏洞申请':'查看漏洞'}</a>`;
    const empty=board[page].length?`<h3>没有匹配的记录</h3>${button('reset','清空筛选')}`:
      `${icon(ex?'shield':'watch')}<h3>暂无${ex?'例外申请':'复发观测'}</h3>
        <p>${ex?(canApply()?'请从漏洞管理中心选择一条记录，核对后发起申请。':'当前账号无法发起申请，可查看关联漏洞或前往审批中心。'):'工单经复测和人工复核关闭后，导入后续授权报告即可核对复发情况。'}</p>
        <a href="#vulns">前往漏洞管理中心 ${icon('arrow')}</a>`;
    const desc=ex?'仅展示当前账号在本来源的申请。审批通过不代表已修复，到期后仍需核对处置状态。':
      `统计当前账号已验证关闭的工单。复发率按工单去重，仅计入关闭后 ${esc(board.metrics.window_days||30)} 天内有可靠观测的工单。`;
    mount(heading(ex?'风险接受与例外':'复发分析',desc,tools)+overview(ex,board.metrics)+
      `<section class="panel gv-list" tabindex="-1">${toolbar(total)}
        ${total?`<div class="table-wrap"><table class="gv-table ${ex?'gv-ex':''}" aria-label="${ex?'例外':'复发'}台账">
          <thead><tr>${columns.map(c=>`<th scope="col">${c}</th>`).join('')}</tr></thead><tbody>${rows.slice(start,start+size).map(row).join('')}</tbody></table></div>
          <div class="gv-line gv-pager"><small>${start+1} – ${Math.min(start+size,total)} / ${total} 条</small><div class="actions">
            <select id="gv-size" aria-label="每页条数">${[10,20,50].map(n=>option(n,n+' 条 / 页',size)).join('')}</select>
            ${button('prev','上一页','',index===1?'disabled':'')}${index} / ${pages}${button('next','下一页','',index===pages?'disabled':'')}
          </div></div>`:`<div class="gv-empty">${empty}</div>`}</section>`);
    if(focus)$('gv-board').querySelector(focus)?.focus({preventScroll:true});
  }

  function decisionBlock(){
    const r=record;
    if(!['suspected','confirmed'].includes(r.state))return '';
    if(related(r.vid).some(running))return '该漏洞有待审批或生效中的例外，请先核对例外记录。';
    if(r.state==='confirmed')return '';
    if(!editable())return '当前账号仅可查看，请由有权限的人员判定。';
    if(!(r.observed>r.closed&&r.closed>0&&r.version&&r.asset_id&&r.component&&r.cve&&r.source&&validId(r.order_id)))
      return '无法核对关闭基线或观测信息，请先补齐报告依据。';
    return '';
  }
  function recurrence(){
    const r=record,block=decisionBlock(),exception=related(r.vid).find(running);
    const tools=r.state==='suspected'&&!block?button('dismiss','排除复发')+button('confirm','确认复发','primary'):
      r.state==='confirmed'&&!block&&editable()?link('repairs/new',r.vid,'发起新工单 '+icon('arrow'),'button small primary'):
      exception?link('exceptions/detail',exception.id,'查看关联例外 '+icon('arrow'),'button small'):'';
    const compare=`<div class="gv-comparison">
      <div><small>历史工单 · 复核关闭</small><strong>${esc(when(r.closed))}</strong>
        ${facts([['原资产 ID',r.baseline_asset_id],['原 IP',r.baseline_ip],['原版本',r.baseline_version],['修复版本',r.fixed_version]])}
        <small>原来源　${esc(r.baseline_source||'未提供')}</small>
        ${link('repairs/detail',r.order_id,'查看历史工单 '+icon('arrow'))}</div>
      ${icon('arrow')}<div><small>新报告 · 实际观测</small><strong>${esc(when(r.observed))}</strong>
        ${facts([['资产 ID',r.asset_id],['IP',r.ip],['观测版本',r.version],['节点',r.node]])}
        <small>报告来源　${esc(r.source||'未提供')}</small>
        ${r.reference?`<small>复测编号　${esc(r.reference)}</small>`:''}</div></div>`;
    mount(heading('复发详情','请对照已有报告和历史工单。确认复发将重新打开漏洞，保留原工单，不自动建单。',tools)+
      `<div class="gv-columns"><div class="gv-stack">
        ${card('观测依据',facts([['漏洞编号',r.cve],['组件',r.component]])+compare+
          (r.evidence&&typeof r.evidence==='string'?`<details><summary>报告证据</summary><p>${esc(r.evidence)}</p></details>`:''),
          link('vulns/detail',r.vid,'查看漏洞 '+icon('arrow')))}
      </div><div class="gv-stack">
        ${card('判定原因与建议',`<p>${esc(r.reason||'暂无原因说明')}</p>
          <p class="gv-advice">${esc(label(suggestions,r.state,'请人工核对报告。'))}</p>`+(block?notice(block):''),status(r))}
        ${card('观测与复核记录',history(r.history))}
      </div></div>`);
  }

  function reviewers(){
    return [...new Set(board.reviewers)].filter(name=>board.team?name!==board.actor:name===board.actor);
  }
  const minimum=p=>board.team&&p==='P1'?2:1;
  function policy(p){
    if(!board.team)return 'Local 本机自审。请明确选择本人，提交后仍需在审批任务中单独复核。';
    return `Team 发起人不能自审，跨账号发起须有负责人权限。${p==='P1'?'P1 至少选择 2 名独立审批人。':'至少选择 1 名独立审批人。'}所选人员全部通过后方可生效。`;
  }
  function applyBlock(){
    if(!canApply())return '当前账号无权发起例外申请，请联系有权限的负责人。';
    if(record){
      if(record.state!=='active'||record.until<=now())return '只可续期仍在生效的例外。';
      if(related(record.vid).some(e=>e.state==='pending'))return '已有待审批的续期申请，请先查看审批进度。';
    }else{
      if(vuln.exception_id||related(vuln.id).some(running))return '已有待审批或生效中的例外，请从已有记录办理。';
      if(!['pending','open','reviewing'].includes(vuln.status))return '请从待核实、待修复或研判中的漏洞发起申请。';
    }
    const p=record?record.priority:vuln.risk?.priority;
    if(reviewers().length<minimum(p))return policy(p)+' 当前可选审批人数不足。';
    return '';
  }
  function application(){
    const e=record,p=e?e.priority:vuln.risk?.priority;
    const kind=e?.kind||(vuln.repair_id?'extension':'accept');
    const choices=kind==='extension'?{extension:kinds.extension}:{accept:kinds.accept,pause:kinds.pause,false_positive:kinds.false_positive};
    const people=reviewers().map(name=>`<label class="check"><input type="checkbox" name="reviewers" value="${esc(name)}">
      ${esc(name)}${board.team?'':'（本人自审）'}</label>`).join('');
    return `<form class="gv-form" id="gv-${e?'renew':'apply'}" autocomplete="off">
      ${e?`<p>${label(kinds,kind)} · 原到期时间 ${esc(when(e.until))}。续期需重新审批，审批期间原期限不变。</p>`:''}
      ${notice('审批人可见申请摘要和风险提示。请只填脱敏内容，勿填写资产标识、IP、凭据或原始报告。')}
      <div class="${e?'gv-owner':'gv-pair'}">
        ${e?'':`<label class="field">例外类型<select name="kind">${options(choices,kind)}</select></label>`}
        <label class="field">业务责任人<input name="responsible" required maxlength="128" value="${esc(e?.responsible)}" placeholder="业务责任人或内部代号"></label>
      </div>
      <label class="field"><span data-field="reference"></span><input name="reference" maxlength="256" placeholder="可追溯的脱敏编号"></label>
      <label class="field">申请理由<textarea name="reason" required rows="2" maxlength="1000" placeholder="说明业务影响、剩余风险和申请期限的依据"></textarea></label>
      <label class="field"><span data-field="controls"></span><textarea name="controls" rows="2" maxlength="1000"></textarea></label>
      <div class="gv-pair">
        <label class="field">复核时间<input type="datetime-local" name="review_at" step="1" required></label>
        <label class="field">到期时间<input type="datetime-local" name="until" step="1" required></label>
      </div>
      <small>当前时区 ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}。请在到期前安排复核，申请期限最长 365 天。${kind==='extension'?'延期须晚于工单原截止时间，不重置 SLA。':''}</small>
      <fieldset><legend>审批人</legend><p>${policy(p)}</p><div class="gv-people">${people}</div></fieldset>
      ${errorSlot}<div class="actions">${e?button('cancel','取消'):''}${send(e?'提交续期申请':'提交审批')}</div></form>`;
  }
  function bindMaterials(form){
    const kind=form.elements.kind;
    function update(){
      const fp=(record?.kind||kind?.value)==='false_positive';
      form.elements.reference.required=fp;
      form.elements.controls.required=!fp;
      form.elements.controls.placeholder=fp?'可补充说明不适用的依据和重新研判的条件':'说明控制措施、验证方式和失效后的处置计划';
      form.querySelector('[data-field=reference]').textContent=fp?'误报依据编号':'依据编号（选填）';
      form.querySelector('[data-field=controls]').textContent=fp?'误报依据补充（选填）':'补偿措施';
    }
    kind?.addEventListener('change',update);update();
  }
  function create(){
    const v=vuln,block=applyBlock(),existing=related(v.id).find(running)?.id||v.exception_id;
    const summary=facts([['漏洞编号',v.cve],['组件',v.component],['资产 ID',v.asset_id],['IP',v.ip],['版本',v.version],['来源',v.source]]);
    mount(heading('申请例外','审批期间保留原状态。批准仅在指定期限内有效，依据变化后需重新核实。')+
      `<div class="gv-columns">${card('申请材料',block?notice(block)+link('exceptions/detail',existing,'查看已有例外 '+icon('arrow')):application(),priority(v.risk?.priority))}
        <div class="gv-stack">${card('关联漏洞',`<h3>${esc(v.title||v.cve)}</h3>`+summary+
          (v.repair_id?notice('已有未结工单，仅可申请延期整改。请先核对原截止时间。')+link('repairs/detail',v.repair_id,'查看未结工单 '+icon('arrow')):''),
          link('vulns/detail',v.id,'查看漏洞 '+icon('arrow')))}
          ${card('审批边界',`<p>${v.repair_id?'延期获批后同步调整工单和协作任务的截止时间，原期限保留。期满仍未完成的工单按逾期处理。':'风险接受和暂缓整改在有效期内标记为已接受。申请误报时，请提供可追溯的反证编号。'}</p>
            <p>审批通过不代表已修复。若报告或风险依据变化，请重新核对。</p>
            <a href="#desk/review">待我审批 ${icon('arrow')}</a>`)}</div></div>`);
    if(!block)bindMaterials($('gv-apply'));
  }

  function modelBlock(){
    if(demo())return '合成演练不调用外部模型。';
    if(record?.state!=='pending')return '仅待审批的申请支持单次模型补充。';
    if(state.config.offline)return '离线模式下已停用模型请求。';
    if(!editable()||(board.team&&!state.permissions.includes('model')))return '当前账号无模型补充权限。';
    if(!board.profiles.length&&!state.config.ai_ready)return '当前没有可用的模型配置。';
    return '';
  }
  function profiles(){
    const list=board.profiles.slice();
    if(state.config.ai_ready&&!list.some(p=>p.id==='default'))list.unshift({id:'default',name:'默认配置'});
    return list;
  }
  function modelForm(){
    const block=modelBlock();
    return block?`<small>${block}</small>`:`<form id="gv-preview_model" class="gv-form" autocomplete="off">
      <small>预览脱敏内容并授权后才会发送。结果只在当前详情展示，不能代替审批。</small>
      <label class="field">模型配置<select name="profile">${profiles().map(p=>option(p.id,p.name,'default')).join('')}</select></label>
      ${errorSlot}<div class="actions">${send('预览外发内容','small')}</div></form>`;
  }
  function exception(){
    const e=record,active=e.state==='active',block=applyBlock();
    const tools=(editable()&&running(e)?button('revoke',active?'撤销例外':'撤销申请','ghost'):'')+
      (!block?button('renew','申请续期'):'')+link('desk/task',e.job,e.state==='pending'?'前往审批任务':'查看审批任务','button small primary');
    const prior=related(e.vid).sort((a,b)=>b.created-a.created);
    const materials=[['业务责任人',e.responsible],[e.kind==='false_positive'?'误报依据编号':'依据编号',e.reference],['申请时间',when(e.created)],['决定时间',e.decided?when(e.decided):'—'],
      ['复核时间',when(e.review_at)],['到期时间',when(e.until)],['发起人',e.owner],['审批人',e.reviewers.join('、')]];
    if(e.kind==='extension')materials.push(['原工单截止时间',when(e.original_due)],['本次申请前截止时间',when(e.prior_due)]);
    const summary=`<div class="actions">${priority(e.priority)}${status(e)}<h3>${esc(e.cve||'未提供编号')}</h3></div>`+
      facts([['组件',e.component],['版本',e.version],['资产 ID',e.asset_id],['IP',e.ip]])+
      (e.kind==='extension'?link('repairs/detail',e.order_id,'查看关联工单 '+icon('arrow')):'');
    const pending=board.team?'由独立审批人全部通过后生效，发起人不能自审。':'Local 本机自审，须在审批任务中明确批准。';
    mount(heading(label(kinds,e.kind)+'详情','审批通过不代表已修复。复核和到期提醒请查看站内通知。',tools)+
      `<div class="gv-columns"><div class="gv-stack">
        ${card('关联漏洞',summary,link('vulns/detail',e.vid,'查看漏洞 '+icon('arrow')))}
        ${card('申请材料',facts(materials)+
          `<div><h3>申请理由</h3><p>${esc(e.reason)}</p></div>${e.controls?`<div><h3>${e.kind==='false_positive'?'误报依据补充':'补偿措施'}</h3><p>${esc(e.controls)}</p></div>`:''}`+
          (e.state==='pending'?notice(pending):'')+(active&&block?notice(block):'')+
          (active&&e.review_at<=board.now?notice('已到复核时间，请核对剩余风险和措施有效性。'):''),
          '<a href="#desk/review">待我审批 '+icon('arrow')+'</a>')}
        ${card('审批与复核记录',history(e.history))}
        ${prior.length?card('同一漏洞的其他申请',prior.map(x=>`<div class="gv-line">
          ${link('exceptions/detail',x.id,label(kinds,x.kind)+' · '+esc(when(x.created)))}${status(x)}</div>`).join('')):''}
      </div><div class="gv-stack">
        ${card('AI 本地建议',advice(e.review),badge('仅供复核','blue'))}
        <div id="gv-supplement" class="gv-stack" role="status"></div>
        ${card('单次模型补充',modelForm())}
      </div></div>`);
  }

  const tickets=new WeakMap();
  function popup(title,body){
    modal(title,`<div class="gv-modal">${body}</div>`);
    $('dialog').scrollTop=0;
    $('dialog').querySelector('.gv-modal :is(pre,textarea,input,select)')?.focus({preventScroll:true});
  }
  function ask(action){
    const demoMode=action==='demo',revoke=action==='revoke',confirm=action==='confirm';
    const title=demoMode?'载入演练样例':label(actions,action);
    const text=demoMode?'向当前合成演练库添加治理样例，只用于演练。':
      revoke?(record.state==='pending'?'撤回本次申请，待审批任务将取消。':
        record.kind==='extension'?'撤销将恢复原工单期限，工单可能已逾期。':'撤销后例外将终止，请核对漏洞状态并跟进整改。'):
        confirm?'确认后将重新打开原漏洞，历史工单保持关闭。':'仅排除本次观测，不改变原漏洞状态。';
    popup(title,`<form class="gv-form" id="gv-${action}" autocomplete="off">
      ${demoMode?'':`<b>${esc(record.cve)} · ${esc(record.component)} · ${esc(record.asset_id)}</b>`}
      <p>${text}</p>${revoke&&record.state==='active'&&related(record.vid).some(e=>e.state==='pending')?notice('待审批的续期申请也会失效。'):''}
      ${demoMode?'':`<label class="field">${revoke?'撤销原因':'复核意见'}<textarea name="note" required rows="3" maxlength="500" placeholder="请填写脱敏说明"></textarea></label>`}
      ${confirm?check('confirmed','已核对历史工单和新报告，确认同一资产的同一组件再次受影响。'):''}
      ${errorSlot}<div class="actions">${button('cancel','取消')}${send(title,revoke?'stop':'primary')}</div></form>`);
  }
  function preview(data,body){
    const {endpoint,model,instructions,packet,ticket,digest}=data;
    if(!endpoint||!model||!ticket||!digest||!instructions||!packet||data.masked!==true)throw Error('模型预览不完整，请重新预览。');
    const content=[instructions,typeof packet==='string'?packet:JSON.stringify(packet,null,2)].filter(Boolean).join('\n\n');
    popup('核对本次模型请求',`<form class="gv-form" id="gv-ai" autocomplete="off">
      ${facts([['模型',model],['服务地址',endpoint]])}
      <h3>本次外发内容</h3><pre tabindex="0">${esc(content)}</pre>
      ${check('consent','我已核对脱敏内容和目标地址，仅授权本次模型调用。')}
      ${errorSlot}<div class="actions">${button('cancel','取消')}${send('仅授权本次')}</div></form>`);
    tickets.set($('gv-ai'),{...body,approval:{ticket,digest,consent:true}});
  }

  function click(btn){
    if(!board||!current(epoch)||!btn.isConnected)return;
    const name=btn.dataset.action.slice(3);
    if(name==='cancel')return closeModal();
    if(saving)return;
    if(name==='refresh')return route();
    if(name==='reset'){filters={};index=1;return list('#gv-filter input')}
    if(name==='prev'||name==='next'){
      index+=name==='next'?1:-1;
      list('.gv-list');$('gv-filter').scrollIntoView({block:'nearest'});return;
    }
    if(!editable())return;
    checkWorkspace(state,board.scope,board.actor);
    if(name==='demo'&&demo())return ask(name);
    if(!record)return;
    if(!exceptions()){
      if(['confirm','dismiss'].includes(name)&&record.state==='suspected'&&!decisionBlock())ask(name);
      return;
    }
    if(name==='revoke'&&running(record))return ask(name);
    if(name==='renew'){
      const block=applyBlock();
      if(block)return toast(block,true);
      popup('申请续期',application());bindMaterials($('gv-renew'));
    }
  }
  function applicationBody(form,v){
    const reason=applyBlock();
    if(reason)throw Error(reason);
    const body=record?{id:record.id,rev:record.rev}:{vid:vuln.id,rev:vuln.rev,kind:v.kind};
    if(!record&&(!Object.hasOwn(kinds,v.kind)||!!vuln.repair_id!==(v.kind==='extension')))throw Error('请重新核对工单及例外类型。');
    for(const key of ['responsible','reason','controls','reference']){
      body[key]=v[key]?.trim();
      if(form.elements[key].required&&!body[key])throw Error('请填写业务责任人、申请理由以及相应的补偿措施或误报依据编号。');
    }
    body.until=readTime(v.until);
    body.review_at=readTime(v.review_at);
    if(body.review_at<=now()||body.review_at>=body.until)throw Error('复核时间须晚于当前时间且早于到期时间。');
    if(body.until>now()+365*day)throw Error('申请期限最长 365 天。');
    if(record&&body.until<=record.until)throw Error('续期须晚于原到期时间。');
    // The shell flattens duplicate field names, so read every selected reviewer here.
    body.reviewers=[...new Set(new FormData(form).getAll('reviewers'))];
    const p=record?record.priority:vuln.risk?.priority;
    if(body.reviewers.length<minimum(p)||body.reviewers.some(name=>!reviewers().includes(name)))throw Error(policy(p));
    return body;
  }
  function request(action,form,v){
    if(action==='demo'&&demo())return ['demo',{confirm:true}];
    if((action==='apply'&&vuln)||(action==='renew'&&record&&exceptions()))return [action,applicationBody(form,v)];
    if(!record)throw Error('请重新选择记录。');
    const body={id:record.id,rev:record.rev};
    if(exceptions()&&action==='preview_model'&&!modelBlock()&&profiles().some(p=>p.id===v.profile))
      return [action,{...body,profile:v.profile}];
    if(exceptions()&&action==='ai'&&!modelBlock()&&v.consent&&tickets.has(form)){
      const data=tickets.get(form);
      tickets.delete(form);
      return [action,data];
    }
    const note=v.note?.trim();
    if(!note)throw Error('请填写操作说明。');
    if(exceptions()&&action==='revoke'&&running(record))return [action,{...body,note}];
    if(!exceptions()&&record.state==='suspected'&&!decisionBlock()&&['confirm','dismiss'].includes(action)){
      if(action==='confirm'&&!v.confirmed)throw Error('请先核对新旧依据。');
      return ['decide',{...body,decision:action,note}];
    }
    throw Error('当前状态不支持此操作，请刷新后重试。');
  }
  function checkRow(r,ex){
    if(!validId(r?.id)||!validId(r.vid)||((ex||r.owner!==undefined)&&r.owner!==board.actor))
      throw Error('记录与当前账号不匹配，请刷新后重试。');
  }
  async function submit(form,values){
    const n=epoch,action=form.id.slice(3),dialog=form.closest('dialog');
    const visible=()=>current(n)&&form.isConnected&&(!dialog||dialog.open);
    if(!board||saving||!visible())return;
    if(action==='filter'){filters=values;index=1;return list('#gv-filter input')}
    if(!editable())return;
    const slot=form.querySelector('.gv-error');
    slot.textContent='';
    saving=true;
    try{
      checkWorkspace(state,board.scope,board.actor);
      const [path,body]=request(action,form,values);
      const result=await post(path,body);
      if(!current(n))return;
      checkWorkspace(state,board.scope,board.actor);
      if(path==='preview_model'){
        if(visible()&&!$('dialog').open)preview(result,body);
        return;
      }
      if(path==='ai'){
        if(!visible())return;
        closeModal();
        $('gv-supplement').innerHTML=card('模型补充 · 仅供复核',advice(result));
        $('gv-supplement').scrollIntoView({block:'nearest'});
        return;
      }
      if(path!=='demo'){
        checkRow(result,exceptions());
        if(result.vid!==(vuln?.id||record.vid)||(['decide','revoke'].includes(path)&&result.id!==body.id))
          throw Error('关联记录已变更，请刷新并核对。');
      }
      if(dialog&&visible())closeModal();
      if(['apply','renew'].includes(path)){
        location.hash='exceptions/detail/'+result.id;
      }else if(path==='decide'){
        record=result;recurrence();toast(label(actions,action)+'已记录');
      }else return route();
    }catch(error){
      if(!current(n))return;
      if(action==='ai'&&visible()&&!tickets.has(form))closeModal();
      if(!visible())return toast(error.message,true);
      slot.textContent=error.message;slot.scrollIntoView({block:'nearest'});
    }finally{if(current(n))saving=false}
  }

  function destroy(){
    epoch++;saving=false;
    const dialog=$('dialog'),content=dialog?.querySelector('.gv-modal');
    if(content&&dialog.open)closeModal();
    content?.remove();$('gv-board')?.remove();
    board=record=vuln=filters=null;
  }
  async function show(name,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;
    page=name;
    const detail=section==='detail'||(section==='new'&&exceptions());
    if(!['recurrences','exceptions'].includes(page)||(section&&(!detail||!validId(id))))
      throw Error('请从台账或漏洞详情重新进入。');
    const data=await api('/api/governance');
    if(!current(n))return;
    checkWorkspace(state,data.scope,data.actor);
    if(data.team!==!!state.account||data.demo!==(state.config.mode==='demo'))throw Error('工作区已切换，请刷新后重试。');
    board=data;loadedAt=performance.now();
    for(const r of board.recurrences)checkRow(r,false);
    for(const e of board.exceptions)checkRow(e,true);
    if(section==='new'){
      const {item}=await api('/api/vulns/detail',{scope:board.scope,id});
      if(!current(n))return;
      if(item.id!==id)throw Error('漏洞记录已变更，请重新选择。');
      vuln=item;
    }else if(section==='detail'){
      record=board[page].find(r=>r.id===id);
      if(!record)throw Error('当前工作区没有这条记录，请从台账重新选择。');
    }
    checkWorkspace(state,board.scope,board.actor);
    $('main').innerHTML='<div id="gv-board"></div>';
    if(vuln)return create();
    if(record)return exceptions()?exception():recurrence();
    size=10;index=1;filters={};list();
    $('gv-board').addEventListener('change',e=>{
      const el=e.target;
      if(el.matches('#gv-filter select')){
        filters=Object.fromEntries(new FormData(el.form));index=1;list(`[name="${el.name}"]`);
      }
      if(el.id==='gv-size'){size=Number(el.value);index=1;list('#gv-size')}
    });
  }
  return {show,click,submit,destroy};
}
