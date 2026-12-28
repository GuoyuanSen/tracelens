const $=id=>document.getElementById(id);
const fields=$('password'),sso=$('sso'),notice=$('login-status');
const errors={identity:'身份验证未通过，请重新登录或联系管理员。',access:'尚未获得工作区授权，请联系管理员。',
  session:'会话已结束，请重新登录。',logout:'已安全退出本工作区。'};
const reason=new URLSearchParams(location.search).get('error');
const message=Object.hasOwn(errors,reason)?errors[reason]:'';
async function sign(method,extra={}){
  if(sso.disabled)return;
  sso.disabled=$('enter').disabled=true;
  notice.textContent='正在验证…';
  try{
    const tenant=$('tl-tenant-login').value.trim();
    if(tenant&&!/^[a-z][a-z0-9-]{1,31}$/.test(tenant)){notice.textContent='租户标识格式无效。';return}
    if(tenant)extra['X-TraceLens-Tenant']=tenant;
    const response=await fetch('/auth/'+method,{method:'POST',headers:{'X-TraceLens-Login':'1',...extra},cache:'no-store',redirect:'error'});
    if(!response.ok){
      notice.textContent=response.status===429?'请求过于频繁，请稍后重试。':method==='local'?'登录失败，请核对账号、密码和访问权限。':'无法连接身份提供方，请联系管理员。';
      return;
    }
    const data=await response.json();
    if(method==='start'&&new URL(data.url).protocol==='https:')location.assign(data.url);
    else if(method==='local'&&data.ok){
      if(!$('tl-tenant-field').hidden){
        try{localStorage.setItem('tracelens.tenant.changed',String(Date.now()))}catch{notice.textContent='请刷新其他标签页。'}
      }
      location.replace('/'+location.hash);
    }
    else notice.textContent='登录未完成，请重试。';
  }catch{notice.textContent='登录服务暂不可用，请检查网络连接。'}
  finally{sso.disabled=$('enter').disabled=false}
}
fields.onsubmit=e=>{
  e.preventDefault();
  const user=fields.elements.account.value.trim(),password=fields.elements.password;
  if(!/^[a-z][a-z0-9_-]{0,31}$/.test(user)){notice.textContent='账号应以小写字母开头。';return}
  const bytes=new TextEncoder().encode(password.value);
  if(bytes.length>72){notice.textContent='本地密码不能超过 72 字节。';return}
  password.value='';
  sign('local',{Authorization:'Basic '+btoa(user+':'+String.fromCharCode(...bytes))});
};
sso.onclick=()=>sign('start');
try{
  const config=await (await fetch('/auth/options',{cache:'no-store'})).json();
  $('org').textContent=config.name;
  $('tl-tenant-field').hidden=!config.multitenant;
  if(config.multitenant){
    $('tl-tenant-login').value=new URLSearchParams(location.search).get('tenant')||'';
    $('hint').textContent='使用企业登录时请填写租户标识，留空进入默认租户。';
  }
  $('version').textContent='v'+config.version;
  sso.hidden=config.mode==='local';
  fields.hidden=config.mode==='oidc'&&!config.emergency;
  const divider=document.querySelector('.iam-divider');
  divider.hidden=fields.hidden||sso.hidden;
  if(config.mode==='oidc')divider.textContent='仅供应急管理员使用';
  if(config.provider==='entra')sso.textContent='使用 Microsoft Entra ID 登录';
  if(config.provider==='keycloak')sso.textContent='使用 Keycloak 登录';
  notice.textContent=message;
  if(sso.hidden)fields.elements.account.focus();
}catch{notice.textContent='无法读取登录配置，请刷新页面。'}
