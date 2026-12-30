// Real Chrome and synthetic ledgers on isolated loopback ports. Only the signed-in session is simulated.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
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
sys.path.insert(0, 'tests')
from test_relations import assign, fixture, edit_case

class Visitor:
    def __init__(self, app):
        self.app, self.token, self.post = app, app.token, app.post

    def get(self, path):
        result = self.app.get(path)
        if path == '/api/bootstrap' and self.app.desk.team:
            who, ids = self.app.desk.actor, self.app.desk.team.identity
            result.update(account=who, session=who, org_id=ids.org_id, organization='合成演练',
                          permissions=ids.capabilities(who))
        return result

with TemporaryDirectory() as tmp, ExitStack() as stack:
    stack.enter_context(patch('tracelens.watch.Watch.start'))
    outbound = stack.enter_context(patch('socket.socket.connect',side_effect=AssertionError))
    lookup = stack.enter_context(patch('socket.getaddrinfo',side_effect=AssertionError))
    model = stack.enter_context(patch('tracelens.adviser.request_json',side_effect=AssertionError))
    root = Path(tmp)
    roster = root/'roster'
    roster.write_text('alice\\nbob\\n')
    team = Team(root/'team', 'https://example.invalid', roster=roster, review_admins=['alice'])
    stack.callback(team.stop)
    assign(team)
    ports, ids, apps = {}, {}, {}
    for user in ('local', 'alice', 'bob'):
        app = apps[user] = Application(Storage(root/user)) if user == 'local' else team.workspace(user)
        app.post('/api/mode', dict(mode='demo'))
        if user != 'bob':
            ids[user] = fixture(app)
        http = stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Handler))
        http.app = Visitor(app)
        Thread(target=http.serve_forever,daemon=True).start()
        stack.callback(http.shutdown)
        ports[user] = http.server_port
    print(json.dumps(dict(ports=ports, ids=ids)))
    for line in sys.stdin:
        if line.strip() == 'revoke':
            assign(team, roles=('auditor',), profile='read')
        if line.strip() == 'edit':
            edit_case(apps['local'], lambda c: c.update(title='同秒版本变化'))
        print('ok')
    outbound.assert_not_called()
    lookup.assert_not_called()
    model.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});
const stopped=once(server,'exit');
const line=()=>Promise.race([once(server.stdout,'data').then(([chunk])=>chunk.toString().trim()),
  stopped.then(()=>{throw Error('Temporary server stopped')})]);
const command=async name=>{const reply=line();server.stdin.write(name+'\n');assert.equal(await reply,'ok')};

(async()=>{
  let browser;
  try{
    const {ports,ids}=JSON.parse(await line());
    const base=who=>'http://127.0.0.1:'+ports[who];
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const ctx=await browser.newContext({viewport:{width:1440,height:900},deviceScaleFactor:1,locale:'zh-CN',
      timezoneId:'UTC',serviceWorkers:'block'});
    const errors=[];
    let held,release,corrupt=false;
    await ctx.route('**/*',async route=>{
      const req=route.request(),url=new URL(req.url());
      if(!Object.keys(ports).some(who=>base(who)===url.origin)||
          !(req.method()==='GET'||req.method()==='POST'&&(url.pathname.startsWith('/api/relations/')||url.pathname==='/api/journey/query')&&
            req.postDataJSON().scope.startsWith('demo:'))){
        errors.push(req.method()+' '+url.pathname);
        return route.abort();
      }
      if(held&&url.pathname==='/api/relations/preview'){
        const response=await route.fetch(),ready=held;
        held=null;
        await new Promise(resolve=>{release=resolve;ready()});
        return route.fulfill({response});
      }
      if(corrupt&&url.pathname==='/api/relations'){
        const response=await route.fetch();
        return route.fulfill({response,json:{...await response.json(),tenant:'other'}});
      }
      return route.continue();
    });
    const page=await ctx.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror',err=>errors.push(err.message));
    const el=s=>page.locator(s).first();
    const click=s=>el(s).click();
    const wait=s=>el(s).waitFor();
    const visit=async(who,hash='relations')=>{
      await page.goto(base(who)+'/#'+hash);
      await wait('#rlv-query');
    };
    const preview=async who=>{
      for(const k of ['run_id','order_id'])await el('#rlv-'+k).fill(ids[who][k]);
      await click('#rlv-query button');
      await wait('#rlv-confirm');
    };
    const save=async()=>{
      await el('#rlv-confirm input').fill('私人备注 <原始对照>');
      await click('#rlv-confirm button');
      await wait('.rlv-history');
    };
    await visit('local','relations/order/'+ids.local.order_id);
    await wait('.rlv-options');
    assert.equal(await el('#rlv-order_id').inputValue(),ids.local.order_id);
    assert.equal(await page.locator('#rlv-confirm').count(),0);
    await click('.rlv-options article:has-text("剧本执行") button');
    await wait('#rlv-confirm');
    assert.equal(await el('#rlv-run_id').inputValue(),ids.local.run_id);
    assert.equal(await page.locator('.rlv-checks li').count(),6);
    for(const [width,height] of [[1440,900],[1280,720],[1024,768]]){
      await page.setViewportSize({width,height});
      const colors=new Set();
      for(const theme of ['dark','light']){
        if(await el('html').getAttribute('data-theme')!==theme)await click('#tl-theme');
        await wait('html[data-theme='+theme+']');
        await wait('#rlv-query');
        if(!await page.locator('#rlv-confirm').count())await preview('local');
        const layout=await page.evaluate(async()=>{
          await document.fonts.ready;
          await new Promise(requestAnimationFrame);
          const boxes=document.querySelectorAll('html,#main,#rlv-board,.rlv-picker,.rlv-grid,#rlv-work,.rlv-facts,.rlv-line,#rlv-ledger');
          return {overflow:[...boxes].filter(b=>b.scrollWidth>b.clientWidth+1||
            b.getBoundingClientRect().right>innerWidth+1).map(b=>b.id||b.className),
            color:getComputedStyle(document.querySelector('.rlv-picker')).backgroundColor};
        });
        colors.add(layout.color);
        assert.deepEqual(layout.overflow,[]);
        if(process.env.TL_RELATIONS_SHOT&&theme==='dark'&&width===1440)
          await page.screenshot({path:process.env.TL_RELATIONS_SHOT,animations:'disabled',fullPage:true});
        console.log(width+' × '+height,theme,'OK');
      }
      assert.equal(colors.size,2);
    }
    await save();
    const detail=page.url();
    assert.match(detail,/#relations\/detail\/[a-f0-9]{32}$/);
    const key=detail.split('/').pop();
    assert.equal(await page.locator('a[href="#journey/relation/'+key+'"]').count(),1);
    assert.equal(await page.locator('a[href="#repairs/detail/'+ids.local.order_id+'"]').count(),1);
    assert.equal(await page.locator('#rlv-share').count(),0);
    await click('a[href="#journey/relation/'+key+'"]');
    await wait('.jrv-bound');
    await wait('.jrv-summary');
    assert.equal(await el('#jrv-pick-order_id').inputValue(),ids.local.order_id);
    assert.equal(await el('#jrv-pick-run_id').inputValue(),ids.local.run_id);
    await click('#tl-trail a[href="#relations/detail/'+key+'"]');
    await wait('a[href="#journey/relation/'+key+'"]');
    await command('edit');
    await page.reload();
    await wait('[data-action=rlv-recheck]');
    assert.equal(await page.locator('a[href^="#journey/relation/"]').count(),0);
    await click('[data-action=rlv-recheck]');
    await wait('#rlv-confirm');
    await save();
    await wait('.rlv-history>li:nth-child(2)');
    await click('.rlv-withdraw summary');
    await el('#rlv-revoke input').fill('重新选择依据');
    await click('#rlv-revoke button');
    await wait('.rlv-history :text("重新选择依据")');
    await visit('local','relations/run/'+ids.local.run_id);
    await wait('.rlv-options');
    assert.equal(await el('#rlv-run_id').inputValue(),ids.local.run_id);
    await el('#rlv-order_id').fill('f'.repeat(32));
    await click('#rlv-query button');
    await wait('#rlv-work [role=alert]');
    assert.equal(await page.locator('#rlv-confirm').count(),0);
    await el('#rlv-order_id').fill('');
    const waiting=new Promise(resolve=>{held=resolve});
    await click('#rlv-query button');
    await waiting;
    await el('#rlv-run_id').fill('');
    const response=page.waitForResponse(r=>r.url().endsWith('/api/relations/preview'));
    release();
    await (await response).finished();
    await page.evaluate(()=>new Promise(requestAnimationFrame));
    await wait('.rlv-guide');
    assert.equal(await page.locator('#rlv-confirm').count(),0);
    corrupt=true;
    await page.reload();
    await wait('#main .callout.error');
    assert.equal(await page.locator('#rlv-board').count(),0);
    corrupt=false;
    await visit('alice');
    await preview('alice');
    await save();
    const alice=page.url();
    const share=async()=>{
      await el('#rlv-share select').selectOption('bob');
      await click('#rlv-share button');
      await wait('#rlv-unshare');
    };
    await share();
    await visit('bob');
    await wait('[data-decision=working]');
    const visible=await el('#rlv-board').innerHTML();
    for(const secret of [...Object.values(ids.alice),'私人备注','报表组件','192.0.2.','#journey/relation/'])
      assert.ok(!visible.includes(secret));
    await click('[data-decision=working]');
    await wait('[data-decision=reviewed]');
    await page.goto(alice);
    await wait('#rlv-work :text("跟进中")');
    await el('#rlv-unshare input').fill('调整交接对象');
    await click('#rlv-unshare button');
    await wait('#rlv-share');
    await visit('bob');
    assert.equal(await page.locator('[data-action=rlv-respond]').count(),0);
    await page.goto(alice);
    await share();
    await visit('bob');
    await wait('[data-decision=working]');
    await command('revoke');
    await click('[data-decision=working]');
    await wait('#rlv-board :text("只读")');
    assert.equal(await page.locator('[data-action=rlv-respond],#rlv-confirm,#rlv-share').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Selection, confirmation, stale version, withdrawal, late response, handoff and revocation OK');
  }finally{
    await browser?.close();
    server.stdin.end();
    assert.equal((await stopped)[0],0);
  }
})().catch(err=>{console.error(err);process.exitCode=1});
