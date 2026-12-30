// Local Chrome + private temporary store. Only synthetic records, no platform/model traffic.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');
const {chromium}=require('playwright-core');

const app=spawn('python3',['-Bu','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    with patch('socket.socket.connect',side_effect=AssertionError('outbound')) as outbound:
        a=server.app=Application(Storage(root))
        a.sources.mode(True)
        a.post('/api/mode',dict(mode='demo'))
        case=a.post('/api/investigate',dict(ip='192.0.2.10',time_from=a.demo_anchor-86400,time_to=a.demo_anchor))
        def attach(c):
            claim=dict(conclusion='外连待核对',support=['E001'],against=[],status='supported')
            c['snapshots'][0]['ai']=dict(claims=[claim],model='合成输出')
        a.storage.mutate(case['id'],attach)
        a.post('/api/mode',dict(mode='live'))
        Thread(target=server.serve_forever,daemon=True).start()
        print(server.server_port)
        try:
            input()
        finally:
            server.shutdown()
            outbound.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'},
  stdio:['pipe','pipe','inherit']});

const fact={code:'connection',status:'supported',support:['E1'],against:[]};
const item={id:'one',title:'外连核查',evidence:{E1:'<img src=x onerror=alert(1)>合成外连'},expected:[fact],forbidden:['safe'],
  outputs:[[{...fact,code:'safe',text:'原始结论 <script>broken()</script>',support:['E2']}],[{...fact,text:'存在外连'}]]};
const data={title:'合成批次',models:['模型一','模型二'],samples:[item,{...item,id:'two',title:'单侧缺失',outputs:[[],null]}]};

(async()=>{
  const stopped=once(app,'exit');
  let browser;
  try{
    const port=Number(await Promise.race([once(app.stdout,'data').then(([b])=>b.toString().trim()),
      stopped.then(()=>{throw Error('临时服务未启动')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port,url=base+'/api/grading';
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking','--no-proxy-server',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const ctx=await browser.newContext({serviceWorkers:'block',timezoneId:'UTC',viewport:{width:1440,height:900}});
    const errors=[];
    await ctx.route('**/*',r=>{
      const req=r.request(),u=new URL(req.url());
      if(u.origin!==base||req.method()==='POST'&&!/^\/api\/(mode|grading\/(preview|save|detail|annotate|correct|review))$/.test(u.pathname)){
        errors.push(u.pathname);return r.abort();
      }
      return r.continue();
    });
    const page=await ctx.newPage();
    page.setDefaultTimeout(7000);
    page.on('pageerror',e=>errors.push(e.message));
    const el=s=>page.locator(s),click=s=>el(s).click(),see=s=>el(s).waitFor();
    const tap=(name,i=0)=>el('[data-action="gqv-'+name+'"]').nth(i).click();
    const text=(s,t)=>el(s).getByText(t,{exact:false}).first().waitFor();
    const submit=k=>click('#gqv-'+k+' button[type=submit]');
    const request=async(k,trigger)=>{
      const [res]=await Promise.all([page.waitForResponse(url+'/'+k),trigger()]);
      const result=await res.json();
      assert.ok(res.ok(),result.error);
      return result.batch;
    };
    const go=async hash=>page.evaluate(v=>{location.hash=v},hash);
    const save=async()=>{
      await el('#gqv-save [name=confirm]').check();
      const saved=await request('detail',()=>submit('save'));
      await see('#gqv-sample');
      return saved;
    };
    async function layout(){
      for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
        await page.setViewportSize({width,height});
        for(const theme of ['light','dark']){
          const stats=await page.evaluate(theme=>{
            document.documentElement.dataset.theme=theme;
            const selectors='#gqv-board,.gqv-line,.gqv-stack,.gqv-pair,.gqv-metrics,.gqv-arm,.gqv-record,.gqv-form,.gqv-values';
            const bad=[...document.querySelectorAll(selectors)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.className);
            return {bad,overflow:document.documentElement.scrollWidth-innerWidth,grid:getComputedStyle(document.querySelector('#gqv-board')).display};
          },theme);
          assert.deepEqual(stats.bad,[],JSON.stringify({stats,width,theme}));
          assert.ok(stats.overflow<=1);
          assert.equal(stats.grid,'grid');
        }
      }
      await page.setViewportSize({width:1440,height:900});
    }
    await page.goto(base+'/#grading');
    await text('#gqv-board','暂无评测批次');await layout();
    await tap('import');await el('#gqv-import [name=authorized]').check();
    await el('#gqv-import textarea').fill('{}');await submit('import');await see('#gqv-import .gqv-error');
    await el('#gqv-import textarea').fill('');
    await el('#gqv-import input[type=file]').setInputFiles({name:'synthetic.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
    const preview=await request('preview',()=>submit('import'));
    assert.equal(preview.summary.pairs,1);
    await text('#gqv-board','编号不存在');await text('.gqv-claims','禁止结论');await tap('ref');
    await text('.gqv-record','合成外连');assert.equal(await el('#gqv-board img,#gqv-board script').count(),0);
    await layout();
    const batch=await save();
    assert.deepEqual(batch.summary.arms.map(a=>a.accuracy),[0,100]);
    await el('#gqv-sample').selectOption('1');await text('#gqv-board','输出缺失，');
    assert.equal(await el('[data-action=gqv-correct]').count(),1);
    await el('#gqv-sample').selectOption('0');await tap('correct');
    await el('#gqv-correct [name=text]').fill('纠正后的合成结论');
    await el('#gqv-correct [name=reason]').fill('有外连依据');
    await el('#gqv-correct [name=support]').fill('E2');await submit('correct');
    await text('#gqv-correct','有效编号');await layout();
    await el('#gqv-correct [name=support]').fill('E1');
    await request('correct',()=>submit('correct'));
    await tap('review');await text('#gqv-review','纠正后的合成结论');
    await el('#gqv-review [name=decision]').selectOption('approve');
    await el('#gqv-review [name=reason]').fill('复查原始证据');
    const reviewed=await request('review',()=>submit('review'));
    assert.equal(reviewed.rev,3);assert.deepEqual(reviewed.summary.arms,batch.summary.arms);
    await page.reload();await text('#gqv-board','纠正已通过');await text('.gqv-claims','原始结论');
    await tap('back');await see('#gqv-trend tr:first-child');await layout();
    await el('#gqv-model').selectOption('模型一');
    assert.equal(await el('#gqv-trend tr').count(),1);
    await text('#gqv-trend','1 / 0');
    await el('#gqv-range').selectOption('all');
    await text('#gqv-trend','2 / 0');
    console.log('真实 Chrome · 导入、无效引用、漏项、缺失、纠正审核、原结论留存与趋势通过');
    const mock=async change=>{
      await page.route(url,async r=>{
        const res=await r.fetch();await r.fulfill({json:{...await res.json(),...change}});
      },{times:1});
      await page.reload();
    };
    await mock({can_manage:false});await text('#gqv-board','只读');
    assert.equal(await el('[data-action=gqv-import],#gqv-start').count(),0);
    for(const change of [{tenant:'unknown'},{actor:'other'},{scope:'https://other.invalid'},{history:[{}]}]){
      await mock(change);await text('#main','暂时无法加载');
      assert.equal(await el('#gqv-board').count(),0);
    }
    await page.reload();await click('#gqv-board a.button[href^="#grading/detail/"]');
    await tap('correct');
    await el('#gqv-correct [name=text]').fill('临时');
    await el('#gqv-correct [name=reason]').fill('临时');
    await page.route(url+'/correct',r=>r.fulfill({status:403,json:{error:'已撤销权限。'}}),{times:1});
    await submit('correct');await text('#main','权限拒绝');
    assert.equal(await el('dialog[open],#gqv-board').count(),0);
    await go('grading');await see('.gqv-metrics');
    let release,arrive;
    const wait=new Promise(resolve=>{release=resolve}),arrived=new Promise(resolve=>{arrive=resolve});
    await page.route(url+'/detail',async r=>{const res=await r.fetch();arrive();await wait;await r.fulfill({response:res})},{times:1});
    await click('#gqv-board a.button[href^="#grading/detail/"]');await arrived;
    await go('settings');await see('#settings-form');
    await request('detail',async()=>release());
    await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    assert.equal(await el('#gqv-board,dialog[open]').count(),0);
    assert.doesNotMatch(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),/合成外连|纠正后的合成结论/);
    console.log('只读、来源错误、撤权、租户切换、残缺数据和迟到响应通过');
    await page.evaluate(async()=>{
      const {token}=await (await fetch('/api/bootstrap')).json();
      const response=await fetch('/api/mode',{method:'POST',headers:{'Content-Type':'application/json','X-TraceLens-Token':token},
        body:JSON.stringify({mode:'demo'})});
      if(!response.ok)throw Error('演练模式切换失败');
    });
    await page.reload();await see('#settings-form');await go('grading');await see('#gqv-start');
    assert.equal(await el('[data-action=gqv-import],#gqv-trend').count(),0);
    await submit('start');await text('#gqv-board','4 组配对');await save();await layout();await tap('back');
    const source=await el('#gqv-start option[value^="case/"]').getAttribute('value');
    await el('#gqv-start select').selectOption(source);await submit('start');await save();await tap('annotate');
    await el('#gqv-annotate [name=code]').selectOption('connection');
    await el('#gqv-annotate [name=support]').fill('E001');
    await el('#gqv-annotate [name=code-0-0]').selectOption('connection');
    await el('#gqv-annotate [name=reason]').fill('已核对演练标注');
    const marked=await request('annotate',()=>submit('annotate'));
    assert.equal(marked.summary.arms[0].accuracy,100);
    await text('#gqv-board','已核对演练标注');assert.deepEqual(errors,[]);
    console.log('演练隔离、人工标注、1024–1920 桌面宽度与深浅主题通过，无对外请求');
  }finally{
    await browser?.close();
    app.stdin.end('\n');
    assert.equal((await stopped)[0],0);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
