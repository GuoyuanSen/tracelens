// Real Chrome, synthetic SQLite workspaces. Only the authenticated browser bootstrap is simulated.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const server=spawn('python3',['-Bsu','-c',`
import json, sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.team import Team
from tracelens.demo import DEMO_SOURCE
sys.path.insert(0, 'tests')
from test_portfolio import create, submit, verify

class Visitor:
    def __init__(self, app):
        self.app, self.token, self.post = app, app.token, app.post

    def get(self, path):
        data = self.app.get(path)
        if path == '/api/bootstrap' and self.app.desk.team:
            who, ids = self.app.desk.actor, self.app.desk.team.identity
            data.update(account=who, session=who, org_id=ids.org_id, organization='演练组织',
                        permissions=ids.capabilities(who))
        return data

with TemporaryDirectory() as tmp, ExitStack() as stack, patch('tracelens.watch.Watch.start'), \\
     patch('socket.socket.connect', side_effect=AssertionError('unexpected network')) as outbound:
    root = Path(tmp)
    roster = root/'roster'
    roster.write_text('alice\\nbob\\naudit\\n')
    team = Team(root/'team', 'https://synthetic.invalid', roster=roster, review_admins=['alice'])
    stack.callback(team.stop)
    with team.identity.connect(True) as db:
        for name, role in [('bob','analyst'),('audit','auditor')]:
            db.execute("INSERT INTO members VALUES(?,?,?,1)", (name,json.dumps([role]),'BLUE-OPS'))
    local = Application(Storage(root/'local'))
    apps = {'local':local, **{k:team.workspace(k) for k in ('alice','bob','audit')}}
    for app in apps.values():
        app.post('/api/mode',dict(mode='demo'))
    local.post('/api/governance/demo',dict(scope=DEMO_SOURCE,confirm=True))
    order = create(apps['alice'],who='bob')
    submit(apps['bob'],order)
    verify(apps['alice'],order,'affected')
    create(apps['alice'],'PRIVATE-local')
    ports = {}
    for user, app in apps.items():
        http = stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Handler))
        http.app = Visitor(app)
        Thread(target=http.serve_forever,daemon=True).start()
        stack.callback(http.shutdown)
        ports[user] = http.server_port
    print(json.dumps(ports))
    for line in sys.stdin:
        if line.strip() == 'revoke':
            with team.identity.connect(True) as db:
                db.execute("UPDATE iam_users SET profile='read',rev=rev+1 WHERE name='bob'")
            print('done')
    outbound.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  const exited=once(server,'exit');
  const line=()=>Promise.race([once(server.stdout,'data').then(([b])=>b.toString().trim()),
    exited.then(()=>{throw Error('Temporary test server stopped')})]);
  let browser,page;
  try{
    const ports=JSON.parse(await line()),base=user=>'http://127.0.0.1:'+ports[user];
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:[
      '--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const ctx=await browser.newContext({timezoneId:'UTC',locale:'zh-CN',viewport:{width:1440,height:900},
      acceptDownloads:true,serviceWorkers:'block'});
    const errors=[],downloads=[];
    let mode='',hold,release;
    await ctx.route('**/*',async route=>{
      const req=route.request(),url=new URL(req.url());
      if(!Object.keys(ports).some(who=>url.origin===base(who))||req.method()==='POST'&&
          !/^\/api\/(portfolio\/(share|revoke|report|export)|repairs\/detail)$/.test(url.pathname)){
        errors.push('unexpected request '+url.pathname);return route.abort();
      }
      if(mode==='late'&&url.pathname==='/api/portfolio/export'){
        const response=await route.fetch();
        await new Promise(resolve=>{release=resolve;hold()});
        return route.fulfill({response});
      }
      if(mode&&url.pathname==='/api/portfolio'){
        const response=await route.fetch(),json=await response.json();
        if(mode==='actor')json.actor='other';
        if(mode==='tenant')json.tenant='other';
        if(mode==='invalid')delete json.stats.covered;
        return route.fulfill({response,json});
      }
      return route.continue();
    });
    page=await ctx.newPage();
    page.setDefaultTimeout(9000);
    page.on('pageerror',e=>errors.push(e.message));
    page.on('download',d=>downloads.push(d));
    const el=s=>page.locator(s),click=s=>el(s).first().click(),show=s=>el(s).first().waitFor();
    const act=k=>'[data-action="pfv-'+k+'"]',board=()=>show('#pfv-board:not([aria-busy])');
    const open=async who=>{await page.goto(base(who)+'/#portfolio');await board()};
    const records=()=>el('#pfv-records').innerText();
    const switchTo=async key=>{
      const response=page.waitForResponse(r=>r.url().endsWith('/api/portfolio/report'));
      await click(act('view')+'[data-key="'+key+'"]');
      assert.equal((await (await response).json()).view,key);
      await board();
    };
    const consent=async action=>{
      await click(act(action));await show('#pfv-consent');
      assert.equal(await el('#pfv-consent input').isChecked(),false);
      await el('#pfv-consent input').check();
      const response=page.waitForResponse(r=>r.url().endsWith('/api/portfolio/'+action));
      await click('#pfv-consent [type=submit]');
      assert.equal((await response).status(),200);
      await el('#pfv-consent').waitFor({state:'detached'});await board();
    };
    await open('local');
    assert.match(await records(),/疑似复发/);
    assert.equal(await el('#pfv-records a[href^="#recurrences/detail/"]').count(),1);
    await click('#pfv-records a[href^="#repairs/detail/"]');
    await page.waitForURL(/#repairs\/detail/);await show('#main h1');
    await page.goBack();await board();
    await switchTo('exercise');
    assert.equal(await el('#pfv-records a').count(),0);
    assert.equal(await el('.pfv-unit').count(),4);
    assert.match(await el('#main').innerText(),/合成演练/);
    for(const [width,height] of [[1440,900],[1280,800],[1024,768],[1920,1080]]){
      await page.setViewportSize({width,height});
      const colors=new Set();
      for(const theme of ['light','dark']){
        if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
        await show('html[data-theme='+theme+']');
        const layout=await page.evaluate(async()=>{
          await document.fonts.ready;await new Promise(requestAnimationFrame);
          return {overflow:['html','#main','#pfv-board','.pfv-metrics','.pfv-groups','.pfv-quality','#pfv-records']
            .filter(s=>{const e=document.querySelector(s);return e.scrollWidth>e.clientWidth+1}),
            bars:[...document.querySelectorAll('.pfv-unit progress')].every(bar=>{
              const box=bar.getBoundingClientRect(),row=bar.closest('button').getBoundingClientRect();
              return box.width>0&&box.top>=row.top&&box.bottom<=row.bottom;
            }),color:getComputedStyle(document.querySelector('.pfv-metrics')).backgroundColor};
        });
        assert.deepEqual(layout.overflow,[],width+' '+theme);assert.ok(layout.bars);
        colors.add(layout.color);
        if(process.env.TL_SHOTS&&width===1440)
          await page.screenshot({path:path.join(process.env.TL_SHOTS,'portfolio-'+theme+'.png'),animations:'disabled'});
      }
      assert.equal(colors.size,2);
    }
    await click(act('filter')+'[data-key=gaps]');
    assert.equal(await el('#pfv-records article').count(),2);
    await click('.pfv-unit');
    assert.equal(await el('#pfv-group').inputValue(),'G01');
    const [file]=await Promise.all([page.waitForEvent('download'),click(act('export'))]);
    const report=await fs.readFile(await file.path(),'utf8');
    assert.match(file.suggestedFilename(),/演练.*G01.*\.md$/);
    assert.match(report,/合成演练/);
    assert.match(report,/G01/);
    assert.doesNotMatch(report,/G02|PRIVATE|终端组|应用组|边界防护组|基础设施组|local:|CVE-|[a-f0-9]{32}/);
    await file.delete();
    for(const days of ['7','90']){
      const response=page.waitForResponse(r=>r.url().endsWith('/api/portfolio/report'));
      await el('#pfv-days').selectOption(days);
      assert.equal((await (await response).json()).days,Number(days));await board();
    }
    await open('alice');
    assert.match(await records(),/无有效授权/);
    assert.equal(await el('#pfv-records article').count(),1);
    await switchTo('mine');
    assert.equal(await el('#pfv-records article').count(),2);
    await consent('share');
    await open('bob');
    assert.match(await records(),/仍受影响/);
    assert.doesNotMatch(await records(),/PRIVATE|alice|合成任务目标/);
    assert.equal(await el('#pfv-records a[href^="#desk/task/"]').count(),1);
    await open('audit');
    assert.equal(await el(act('export')+','+act('share')).count(),0);
    assert.match(await el('#main').innerText(),/只读/);
    await open('alice');await switchTo('mine');await consent('revoke');
    await open('bob');assert.match(await records(),/无有效授权/);
    const changed=line();server.stdin.write('revoke\n');assert.equal(await changed,'done');
    const forbidden=page.waitForResponse(r=>r.url().endsWith('/api/portfolio/export'));
    await click(act('export'));assert.equal((await forbidden).status(),403);
    await el(act('export')).waitFor({state:'detached'});
    await open('local');
    for(mode of ['actor','tenant','invalid']){
      await page.reload();await show('#main .callout.error');
      assert.equal(await el('#pfv-board').count(),0);
    }
    mode='late';await page.reload();await board();
    const held=new Promise(resolve=>{hold=resolve});
    await click(act('export'));await held;
    await page.goto(base('local')+'/#hub');await show('#hub-board');
    const returned=page.waitForResponse(base('local')+'/api/portfolio/export');
    release();await returned;await page.evaluate(()=>new Promise(requestAnimationFrame));
    assert.equal(downloads.length,1);assert.equal(await el('#pfv-board').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Portfolio Chrome OK · 4 widths × 2 themes · group export, consent, withdrawal, isolation, read-only, late response');
  }catch(error){
    if(page&&!page.isClosed())console.error((await page.locator('#main').innerText().catch(()=>'')).slice(0,600));
    throw error;
  }finally{
    await browser?.close();server.stdin.end();assert.equal((await exited)[0],0);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
