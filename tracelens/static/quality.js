import {badge,esc,icon,stamp} from './ui.js';
import {checkWorkspace} from './desk.js';

const $=id=>document.getElementById(id);
const feeds={onedns:'OneDNS',onesec:'OneSEC',edr:'通用 EDR'};
const inputs={tdp:'当前 TDP',onedns:'OneDNS 网关',onesec:'OneSEC 网关',edr:'EDR 网关'};
const symbols={onedns:'globe',onesec:'shield',edr:'monitor'};
const statuses={ok:['已完成','green'],empty:['空结果','blue'],failed:['失败待重试','red'],discarded:['已放弃断点','outline']};
const ages={recent:['24 小时内','green'],stale:['数据陈旧','orange'],future:['时间异常','red'],unknown:['时效未知','outline']};
const config={denied:['权限拒绝','orange'],unbound:['未绑定','outline'],missing:['待配置','orange'],
  disabled:['已停用','outline'],configured:['已配置','blue']};
const actions={import:'导入',retry:'重试',discard:'放弃断点'};
const mismatch='工作区或权限已变化，请刷新后重新进入。';
const invalid='未收到完整同步记录，请刷新后核对。';
const token=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const count=v=>Number.isSafeInteger(v)&&v>=0;
const time=v=>count(v)&&v>0&&v<1e10;
const fmt=v=>v===null?'—':esc(stamp(v));
const btn=(action,title,style='',key='')=>`<button type="button" class="button small ${style}" data-action="sqv-${action}" data-source="${key}">${title}</button>`;
const submitButton=t=>`<button class="button primary" type="submit">${t}</button>`;
const issue='<div class="sqv-error" role="alert"></div>';
const options=(map,selected)=>Object.entries(map).map(([k,v])=>`<option value="${k}" ${k===selected?'selected':''}>${v}</option>`).join('');
const scopeLabel=d=>d.demo?'合成演练':d.scope==='local://offline'?'本机离线库':d.scope;
const hint=(message,warn=false)=>`<div class="sqv-hint${warn?' sqv-warn':''}">${message}</div>`;

function validPlan(p){
  if(!p||!Object.hasOwn(statuses,p.status)||![p.start,p.done,p.total].every(count)||
    p.start>p.done||p.done>p.total||p.total>1000||!(p.watermark===null||time(p.watermark)))return false;
  if(p.status==='discarded')return p.action==='discard'&&p.done===p.start&&p.done<p.total;
  return ['import','retry'].includes(p.action)&&[p.created,p.duplicates,p.late].every(count)&&p.created+p.duplicates===p.done-p.start&&
    p.late<=p.created&&(p.status==='failed'?p.done<p.total&&typeof p.error==='string'&&!!p.error:
      p.done===p.total&&p.error===null&&(p.total===0)===(p.status==='empty'));
}
function validItem(r,d){
  if(!r||!Object.hasOwn(feeds,r.source)||!count(r.rev)||!Array.isArray(r.history)||r.history.length!==Math.min(12,r.rev)||
    !r.history.every((e,i)=>validPlan(e)&&time(e.at)&&e.rev===r.rev-r.history.length+i+1))return false;
  const last=r.history.at(-1);
  return r.pending===(last?.status==='failed')&&r.watermark===(last?.watermark??null)&&
    (r.pending&&!d.demo?['json','csv'].includes(r.format):r.format===null)&&Object.hasOwn(ages,r.freshness)&&
    (r.records===null?r.latest===null&&r.freshness==='unknown':count(r.records)&&r.records>0&&time(r.latest)&&r.freshness!=='unknown');
}
function history(d){
  const list=d.items.flatMap(r=>r.history.map(e=>({...e,source:r.source}))).sort((a,b)=>b.at-a.at||b.rev-a.rev);
  return `<section class="panel sqv-log"><div class="sqv-line"><h2>同步记录</h2><small>每个来源保留最近 12 次操作</small></div>
    ${list.length?`<ol>${list.map(e=>`<li><div class="sqv-line">
      <strong>${feeds[e.source]} · ${actions[e.action]} <small>#${e.rev}</small></strong>${e.status==='failed'?badge('同步中断','red'):badge(...statuses[e.status])}</div>
      <p>${e.action==='discard'?'保留已写入的事件，停止续传。':
        `新增 ${e.created} · 重复 ${e.duplicates} · 迟到新增 ${e.late} · 进度 ${e.done}/${e.total}`}</p>
      ${e.error?`<p class="sqv-fail">第 ${e.done+1} 条 · ${esc(e.error)}</p>`:''}<small>${fmt(e.at)}</small></li>`).join('')}</ol>`:
      `<div class="sqv-empty">${icon('activity')}<strong>暂无同步记录</strong>
        <p>${d.can_manage?'在上方选择来源，预览后再确认导入。':'仅可查看当前账号的本地记录。'}</p></div>`}</section>`;
}
function guide(d){
  if(d.demo)return `<section class="panel sqv-checks"><h2>断点演练</h2>
    <ol><li>任选一个新来源，预览 4 条合成事件。第 2 条缺少时间。</li>
    <li>保留断点后，检查第 1 条事件的陈旧提示。</li>
    <li>选择「断点重试」，检查修正、去重与迟到事件。再次导入可验证整批去重。</li></ol>
    ${hint('仅写入演练空间，真实连接与文件导入已隔离。')}</section>`;
  return `<section class="panel sqv-checks"><div class="sqv-line"><h2>连接配置检查</h2>${badge('连通性未知','outline')}</div>
    <p>仅核对当前平台的配置，未向数据源发送请求。</p>
    ${Object.entries(inputs).map(([key,title])=>`<div class="sqv-check sqv-line"><span>${title}</span>
      <div class="actions">${badge(...config[d.checks[key]])}${d.can_configure?btn('check','查看指引','ghost',key):''}</div></div>`).join('')}
    ${!d.can_configure?hint('当前账号没有配置权限，请联系管理员。',true):d.offline?hint('离线模式下外部请求已暂停。'):''}</section>`;
}
function feedRow(r,manage,demo){
  const last=r.history.at(-1);
  const state=last?badge(...statuses[last.status]):badge('尚未同步','outline');
  const next=r.pending?'断点重试':demo?'预览演练':'批量导入';
  return `<tr data-feed="${r.source}">
    <td><div class="sqv-name"><span>${icon(symbols[r.source])}</span><strong>${feeds[r.source]}</strong></div></td>
    <td>${r.records===null?'暂无记录':`<strong>${r.records.toLocaleString()}</strong> 条`}</td>
    <td>${badge(...ages[r.freshness])}<small>${fmt(r.latest)}</small></td>
    <td>${state}<small>${!last?'—':r.pending?`第 ${last.done+1} / ${last.total} 条失败`:fmt(last.at)}</small></td>
    <td>${fmt(r.watermark)}<small>${r.pending?`已处理 ${last.done} / ${last.total} 条`:r.watermark&&(!r.latest||r.latest<r.watermark)?'请核对证据留存':r.watermark?'事件时间':'尚无水位'}</small></td>
    ${manage?`<td><div class="actions">${btn('begin',next,r.pending?'primary':'',r.source)}
      ${r.pending?btn('drop','放弃断点','ghost',r.source):''}</div></td>`:''}</tr>`;
}
function layout(d){
  const manage=d.can_manage,waiting=d.items.filter(r=>r.pending).length;
  return `<header class="sqv-line"><div><div class="actions"><h1>数据源与同步质量</h1>
      ${d.demo?badge('合成演练','blue'):d.offline?badge('离线模式','outline'):''}${manage?'':badge('只读','outline')}</div>
    <p>${d.demo?'合成证据库':esc(scopeLabel(d))} · ${esc(d.actor)} · 更新于 ${fmt(d.now)}</p></div>
    <div class="actions"><a href="#feeds" class="button">企业增量接入</a>${btn('refresh',icon('refresh')+' 刷新')}${manage||d.can_configure&&!d.demo?btn('wizard',icon('plus')+' 接入数据源','primary'):''}</div></header>
    ${manage?'':hint('当前账号没有本地导入权限，只可查看同步结果。',true)}
    <section class="panel sqv-table"><div class="sqv-line"><div class="actions"><h2>本地日志</h2>
      ${waiting?badge(waiting+' 个断点待处理','orange'):''}</div><a href="#fusion">查看证据关联 ↗</a></div>
      <div class="table-wrap"><table aria-label="本地同步质量"><thead><tr>
      <th>来源</th><th>留存事件</th><th>最新事件</th><th>最近操作</th><th>同步水位</th>${manage?'<th>操作</th>':''}
      </tr></thead><tbody>${d.items.map(r=>feedRow(r,manage,d.demo)).join('')}</tbody></table></div>
      <p>留存包含证据关联页的导入。最新事件距今满 24 小时标为陈旧。水位记录本向导已处理的最晚事件时间，迟到的新事件仍会写入。</p>
    </section><div class="sqv-panels">${history(d)}${guide(d)}</div>`;
}
function steps(step){
  return `<ol class="sqv-steps">${['选择来源','检查输入','确认同步'].map((label,i)=>
    `<li ${step===i?'aria-current="step"':''}><b>${i+1}</b>${label}</li>`).join('')}</ol>`;
}
function configHelp(d,key){
  const status=d.checks[key],tdp=key==='tdp';
  const explain={
    unbound:'请管理员在网关映射中绑定当前 TDP，确认网关拥有只读授权。',
    missing:tdp?'在连接设置中核对 HTTPS 根地址，填写专用 Key 和 Secret。':'在数据源中选择已绑定的网关，配置 API Key。',
    disabled:'请在数据源中核对实例和访问策略，确认授权后再启用。',
    configured:'已有配置。请核对当前实例和访问范围，连通性仍未知。'
  };
  return `<div class="sqv-line"><strong>${inputs[key]}</strong>${badge(...config[status])}</div>
    <ol><li>${explain[status]}</li><li>${d.offline?'当前已离线。外部查询暂停，本地导入仍可使用。':
      '如需验证，请先核对目标与授权范围，再由有权限的人员单独确认。'}</li>
      <li>返回本页刷新配置状态。日志可通过本地批量导入进行质量检查。</li></ol>
    ${hint('本向导不发起测试请求，不回显已保存的密钥。')}
    <div class="sqv-line">${btn('wizard','返回选择')}<a class="button primary" href="${tdp&&status==='missing'?'#settings':'#sources'}">前往配置 ↗</a></div>`;
}
function inputHelp(d,r){
  const dns=r.source==='onedns',sample=dns?`time,client_ip,domain\n${d.now-60},192.0.2.10,demo.example.com`:
    `time,type,device_id,process\n${d.now-60},process,WS-042,example.exe`;
  return `<details><summary>查看字段要求和合成 CSV 示例</summary>
    <p>time 使用 Unix 秒、毫秒或带时区的 ISO 8601，不能晚于当前时间。${dns?
      '必填 client_ip 和 domain。可填 answers 和 blocked，缺失拦截状态记为未知。':
      '必填 device_id 或 client_ip。type 支持 asset、process、file、network、login、alert、action。进程需要进程名或 PID，文件需要路径或哈希，外连需要目的 IP 或域名。'}</p>
    <pre>${esc(sample)}</pre><p>支持证据关联的标准列和别名。请移除凭据、无关列和敏感信息。</p></details>`;
}
function summary(p){
  return `<div class="sqv-line"><strong>${feeds[p.source]} · 共 ${p.total} 条</strong>${p.total?badge('从第 '+(p.start+1)+' 条开始','outline'):''}</div>
    <div class="sqv-counts">${[['预计新增',p.created],['重复跳过',p.duplicates],['其中迟到新增',p.late]].map(([k,v])=>
      `<div><small>${k}</small><strong>${v}</strong></div>`).join('')}</div>
    ${p.error?hint(`<b>第 ${p.done+1} 条失败</b> · ${esc(p.error)}<br>本次仅处理前方 ${p.done-p.start} 条。失败行及其后 ${p.total-p.done-1} 条不会写入，确认后保留断点。`,true):
      p.status==='empty'?hint('空结果。仅记录本次空批次，不推进水位。'):
        hint(`预计同步水位 · ${fmt(p.watermark)}。相同来源和标准化内容只保留一份。`)}`;
}
async function readInput(form,body){
  const {file,content,format}=form.elements;
  const selected=file.files[0],pasted=content.value;
  if(!!selected===!!pasted.trim())throw Error('请选择一份文件或粘贴一份内容。');
  const large='文件上限 512 KiB，请求上限 1 MiB，请拆分后导入。';
  let data=pasted;
  if(selected){
    if(selected.size>524288)throw Error(large);
    try{data=new TextDecoder('utf-8',{fatal:true}).decode(await selected.arrayBuffer())}
    catch{throw Error('无法读取 UTF-8 文件，请检查编码。')}
  }
  Object.assign(body,{format:format.value,data});
  if(new Blob([data]).size>524288||new Blob([JSON.stringify({...body,ticket:'0'.repeat(64),confirm:true})]).size>1048576)
    throw Error(large);
}

export function createQuality({state,api,modal,closeModal,toast,route}){
  let epoch=0,version,context,hash,board,popup,busy=false;
  const workspace=()=>JSON.stringify([state.tenant,state.org_id,state.org,state.session,state.account,state.identity.actor,
    state.identity.scope,state.identity.roles,state.permissions,state.config.mode,state.config.tdp_url,state.config.instance,state.config.offline]);
  const can=right=>!state.identity.roles?.includes('auditor')&&(!state.account||state.permissions?.includes(right));
  const item=key=>board.items.find(r=>r.source===key);
  function current(n){
    if(n!==epoch||version!==state.routeVersion||hash!==location.hash)return false;
    if(context!==workspace()){destroy();toast(mismatch,true);return false}
    return true;
  }
  function release(){
    if(!popup)return;
    popup.dialog.removeEventListener('close',closed);
    popup.form.remove();
    popup=null;
  }
  function closed(){
    if(!popup?.dialog.open)release();
  }
  function destroy(){
    epoch++;busy=false;board=null;context=null;
    if(popup?.dialog.open&&popup.form.isConnected)closeModal();
    release();$('sqv-board')?.remove();
  }
  function open(action,title,html,details={}){
    release();
    modal(title,`<form id="sqv-${action}" class="sqv-form" autocomplete="off">${html}</form>`);
    const form=$('sqv-'+action),dialog=form.closest('dialog');
    popup={form,dialog,action,...details};
    dialog.addEventListener('close',closed);
    (form.querySelector('select:not(:disabled),textarea,button[type=submit],a')||form.querySelector('button'))?.focus();
  }
  function wizard(key){
    const local=board.can_manage?`<optgroup label="${board.demo?'合成演练':'本地批量导入'}">${options(feeds,key)}</optgroup>`:'';
    const remote=board.can_configure&&!board.demo?`<optgroup label="已有连接 · 本地检查">${options(Object.fromEntries(
      Object.entries(inputs).map(([k,v])=>['check-'+k,v])),key)}</optgroup>`:'';
    if(!local&&!remote)return;
    open('choose','数据源接入向导',`${steps(0)}<p>当前工作区 · ${esc(scopeLabel(board))}</p>
      <label class="field">选择接入方式和来源<select name="choice">${local}${remote}</select></label>
      ${hint(board.demo?'仅使用合成记录，演练失败重试和增量去重。':'本地日志将写入当前账号的证据库。已有连接只检查配置，连通性未知。')}
      ${!board.demo&&board.can_manage?'<p>想先练习断点重试？可在 <a href="#fusion">证据关联</a> 中进入合成演练，再返回同步质量。</p>':''}
      <div class="sqv-line">${btn('cancel','取消')}${submitButton('下一步')}</div>`);
  }
  function check(key){
    if(!board.demo&&board.can_configure&&Object.hasOwn(inputs,key))open('config','已有连接 · 接入指引',configHelp(board,key));
  }
  function begin(r,draft={}){
    const last=r.history.at(-1),resume=r.pending,source=r.source;
    const notice=resume?hint(`断点 · 第 ${last.done+1} 条 / 共 ${last.total} 条 · ${esc(last.error)}<br>`+
      (board.demo?'将补齐合成记录的时间，从断点继续。':'请修正后重新提交整批文件，保持格式、总条数和断点之前的记录不变。'),true):'';
    const input=board.demo?hint(r.rev?'重新播放同一批合成事件，已留存的记录会自动去重。':'本次使用 4 条合成事件。第 2 条故意缺少事件时间，用于演练失败重试。'):
      `<div class="sqv-fields"><label class="field">格式<select name="format" ${resume?'disabled':''}>${options({csv:'CSV',json:'JSON 数组'},r.format||draft.format)}</select></label>
       <label class="field">选择文件<input type="file" name="file" accept=".csv,.json,text/csv,application/json"></label></div>
       <label class="field">或粘贴内容<textarea rows="4" name="content" spellcheck="false" maxlength="524288" placeholder="请先移除凭据和无关敏感信息"></textarea></label>
       <small>UTF-8 · 每批最多 1,000 条、512 KiB，预览不写入事件。</small>${inputHelp(board,r)}`;
    open('preview',resume?'断点重试':'数据源接入向导',`${steps(1)}<strong>${feeds[source]} · ${esc(scopeLabel(board))}</strong>
      ${notice}${input}${issue}<div class="sqv-line">${btn('wizard','返回选择','',source)}${submitButton('预览同步')}</div>`,{r});
    if(board.demo)return;
    const {content,file,format}=popup.form.elements;
    content.value=draft.data||'';
    file.addEventListener('change',()=>{
      if(!resume&&file.files.length)format.value=/\.json$/i.test(file.files[0].name)?'json':'csv';
    });
  }
  function review(r,body,p){
    if(p.rev!==r.rev||!token(p.ticket)||!validPlan(p)||p.action!==(r.pending?'retry':'import')||p.start!==(r.pending?r.history.at(-1).done:0))
      throw Error(invalid);
    const title=p.error?'确认并保留断点':p.status==='empty'?'确认记录空结果':r.pending?'确认重试':'确认导入';
    open(p.action,'核对同步预览',`${steps(2)}${summary(p)}<p>写入范围 · ${esc(scopeLabel(board))} / ${esc(board.actor)} · 预览 5 分钟内有效</p>
      ${issue}<div class="sqv-line">${btn('edit','返回修改')}${submitButton(title)}</div>`,{r,body,plan:p});
  }
  function click(button){
    if(!board||!current(epoch)||!button.isConnected||busy||
      !($('sqv-board')?.contains(button)||popup?.dialog.open&&popup.form.contains(button)))return;
    const {action,source}=button.dataset;
    if(action==='sqv-refresh')return route();
    if(action==='sqv-cancel')return closeModal();
    if(action==='sqv-wizard')return wizard(source);
    if(action==='sqv-check')return check(source);
    if(!board.can_manage)return;
    if(action==='sqv-edit'&&popup?.plan)return begin(popup.r,popup.body);
    const r=item(source);
    if(action==='sqv-begin'&&r)return begin(r);
    if(action==='sqv-drop'&&r?.pending)open('discard','放弃当前断点',`
      <p>${feeds[source]} · 已处理 ${r.history.at(-1).done} / ${r.history.at(-1).total} 条。</p>
      ${hint('之前写入的事件将保留。未处理记录不会自动补齐，之后可重新导入整批文件。',true)}
      ${issue}<div class="sqv-line">${btn('cancel','取消')}${submitButton('确认放弃断点')}</div>`,{r});
  }
  async function submit(form,values){
    if(!board||!current(epoch)||busy||!form.isConnected||form!==popup?.form||!popup.dialog.open)return;
    const {action,r,plan}=popup;
    if(action==='choose'){
      if(values.choice.startsWith('check-'))return check(values.choice.slice(6));
      if(board.can_manage&&item(values.choice))return begin(item(values.choice));
      return;
    }
    if(!board.can_manage||!r)return;
    const n=epoch,prior=context;
    const active=()=>current(n)&&popup?.form===form&&form.isConnected&&popup.dialog.open;
    const body={scope:board.scope,context:board.context,source:r.source,rev:r.rev};
    busy=true;form.inert=true;
    try{
      checkWorkspace(state,body.scope,board.actor);
      if(action==='preview'){
        if(!board.demo)await readInput(form,body);
        if(!active())return;
      }else if(action==='discard')body.confirm=true;
      else Object.assign(body,popup.body,{ticket:plan.ticket,confirm:true});
      const result=await api('/api/quality/'+action,body);
      if(!active())return;
      if(result?.scope!==body.scope||result.actor!==board.actor||result.context!==body.context||result.source!==r.source)throw Error(mismatch);
      if(action==='preview')return review(r,body,result);
      if(!validPlan(result)||result.action!==action||result.rev!==r.rev+1||!time(result.at)||
          (plan&&['created','duplicates','late','watermark','status','done','start','total','error'].some(k=>plan[k]!==result[k])))
        throw Error(invalid);
      closeModal();release();
      const refresh=route(),expected=state.routeVersion;
      await refresh;
      if(expected!==state.routeVersion||prior!==workspace()||!board||!current(epoch)||board.context!==body.context||
        item(r.source)?.rev!==result.rev)return;
      toast(result.error?`第 ${result.done+1} 条失败，已保存断点。`:action==='discard'?'已放弃断点，已导入事件保留。':
        result.status==='empty'?'已记录空结果，水位不变。':`同步完成，新增 ${result.created}，重复 ${result.duplicates}。`,!!result.error);
    }catch(error){
      if(!active())return;
      if(error.status===403||error.status===409||error.message===mismatch){
        destroy();
        $('main').innerHTML=`<section id="sqv-board" class="panel sqv-empty" role="alert"><h2>${error.status===403?'权限拒绝':'同步状态已变化'}</h2>
          <p>${esc(error.message)}</p><a class="button" href="#quality">重新加载</a></section>`;
        $('sqv-board').querySelector('a').addEventListener('click',e=>{e.preventDefault();route()});
        return;
      }
      if(plan)begin(r,body);
      popup.form.querySelector('.sqv-error').textContent=error.message+(action==='preview'?'':' 请先刷新记录核实结果。');
    }finally{
      if(n===epoch){form.inert=false;busy=false}
    }
  }
  async function show(page,section,id){
    destroy();
    const n=epoch;
    version=state.routeVersion;context=workspace();hash=location.hash;
    if(page!=='quality'||section||id)throw Error('请从同步质量页面进入。');
    let d;
    try{d=await api('/api/quality')}catch(error){if(current(n))throw error;return}
    if(!current(n))return;
    if(typeof d?.scope!=='string'||d.team!==!!state.account||d.tenant!==(state.tenant||state.org_id||'')||
        d.demo!==(state.config.mode==='demo')||d.offline!==state.config.offline)throw Error(mismatch);
    checkWorkspace(state,d.scope,d.actor);
    if(!time(d.now)||!token(d.context)||typeof d.can_manage!=='boolean'||typeof d.can_configure!=='boolean'||
      !Array.isArray(d.items)||d.items.length!==3||new Set(d.items.map(r=>r?.source)).size!==3||
      !d.items.every(r=>validItem(r,d))||!d.demo&&!Object.keys(inputs).every(k=>Object.hasOwn(config,d.checks?.[k])))
      throw Error(invalid);
    board={...d,can_manage:d.can_manage&&can('investigate'),can_configure:d.can_configure&&can('configure')};
    $('main').innerHTML=`<div id="sqv-board">${layout(board)}</div>`;
  }
  return {show,destroy,click,submit};
}
