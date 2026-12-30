// Real Chrome, application handlers and disposable SQLite accounts. Only browser login is simulated.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const path=require('node:path');

const server=spawn('python3',['-Bu','-c',`
import json, sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.team import Team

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

with TemporaryDirectory() as tmp, ExitStack() as stack, patch('tracelens.watch.Watch.start'), patch('socket.socket.connect', side_effect=AssertionError('external call')) as outbound:
    root = Path(tmp)
    roster = root/'roster'
    roster.write_text('alice\\nbob\\ndave\\n')
    team = Team(root/'team', 'https://example.invalid', roster=roster, review_admins=['alice'])
    stack.callback(team.stop)
    def grant(user, roles, profile):
        ids = team.identity
        with ids.connect() as db:
            member = ids.member(db,user)
        ids.manage(dict(user='alice'),'member',dict(member=user,roles=roles,profile=profile,rev=member['rev'],revision=member['revision']))
    grant('bob',['reviewer'],'operator')
    grant('dave',['analyst'],'read')
    ports = {}
    for user in ('local','alice','bob','dave'):
        app = Application(Storage(root/user)) if user=='local' else team.workspace(user)
        app.post('/api/mode',dict(mode='demo'))
        if user in ('local','alice'):
            app.post('/api/investigate',dict(ip='192.0.2.10',time_from=app.demo_anchor-86400,time_to=app.demo_anchor))
            scope = app.intel.scope()
            item = app.runbooks.dispatch('create',dict(scope=scope,title='个人依据原文',category='值守',tags=[],
                situation='个人记录核对',steps=['私人核对流程'],references=['OPS-459'],expires=app.demo_anchor+604800))
            for action in ('submit','approve'):
                item=app.runbooks.dispatch(action,dict(scope=scope,id=item['id'],rev=item['rev'],confirm=True,note='私人评语'))
        http = stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Handler))
        http.app = Visitor(app)
        Thread(target=http.serve_forever,daemon=True).start()
        stack.callback(http.shutdown)
        ports[user] = http.server_port
    print(json.dumps(ports))
    for command in sys.stdin:
        if command.strip() == 'revoke':
            grant('bob',['reviewer'],'read')
            print('revoked')
    outbound.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'},
  stdio:['pipe','pipe','inherit']});

(async()=>{
  const stopped=once(server,'exit');
  const line=()=>Promise.race([once(server.stdout,'data').then(([buf])=>buf.toString().trim()),
    stopped.then(()=>{throw Error('Server stopped unexpectedly')})]);
  let browser;
  try{
    const ports=JSON.parse(await line());
    const base=user=>'http://127.0.0.1:'+ports[user];
    browser=await chromium.launch({channel:'chrome',headless:true,env:{PATH:process.env.PATH},
      args:['--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    const ctx=await browser.newContext({timezoneId:'UTC',viewport:{width:1440,height:900},serviceWorkers:'block'});
    const errors=[],posts=[];
    let mode='',arrive,release;
    await ctx.route('**/*',async route=>{
      const request=route.request(),url=new URL(request.url());
      if(!Object.keys(ports).some(who=>base(who)===url.origin)){
        errors.push('Unexpected origin');return route.abort();
      }
      if(request.method()==='POST'){
        posts.push(url.pathname);
        if(!url.pathname.startsWith('/api/curation/'))errors.push(url.pathname);
      }
      if(mode==='late'&&url.pathname==='/api/curation/cite'){
        const response=await route.fetch();mode='';
        await new Promise(resolve=>{release=resolve;arrive()});
        return route.fulfill({response});
      }
      if(mode&&url.pathname==='/api/curation'){
        const response=await route.fetch(),data=await response.json();
        if(mode==='missing')delete data.mine;
        if(mode==='tenant')data.tenant='wrong';
        if(mode==='actor')data.actor='other';
        return route.fulfill({response,json:data});
      }
      return route.continue();
    });
    const page=await ctx.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror',e=>errors.push(e.message));
    const el=s=>page.locator(s).first();
    const show=s=>el(s).waitFor({state:'visible'});
    const click=s=>el(s).click();
    const act=name=>click('[data-action=cuv-'+name+']');
    const hidden=async s=>assert.equal(await page.locator(s).count(),0,s);
    const main=()=>page.locator('#main').innerText();
    const visit=async(user,section='')=>{
      await page.goto(base(user)+'/#curation'+(section?'/'+section:''));
      await show('#cuv-rows');
    };
    const field=name=>el('dialog [name='+name+']');
    const submit=async(name,status=200)=>{
      const [response]=await Promise.all([
        page.waitForResponse(r=>new URL(r.url()).pathname==='/api/curation/'+name),
        click('#cuv-'+name+' button[type=submit]')]);
      assert.equal(response.status(),status,JSON.stringify(await response.json()));
      return response.json();
    };
    async function layouts(surface){
      for(const [width,height] of [[1024,720],[1280,800],[1440,900],[1920,1080]]){
        await page.setViewportSize({width,height});
        for(const theme of ['light','dark']){
          if(await page.evaluate(()=>document.documentElement.dataset.theme)!==theme)await click('#tl-theme');
          const details=await page.evaluate(()=>{
            const checks=['html','#main','#cuv-board','.cuv-list','.cuv-entry','.cuv-panel'];
            return {theme:document.documentElement.dataset.theme,overflow:checks.filter(s=>
              Array.from(document.querySelectorAll(s)).some(x=>x.scrollWidth>x.clientWidth+2))};
          });
          assert.deepEqual(details,{theme,overflow:[]},surface+' at '+width);
          if(process.env.TL_SHOTS&&width===1440){
            await page.evaluate(()=>Promise.all(document.getAnimations().filter(a=>a instanceof CSSTransition).map(a=>a.finished.catch(()=>{}))));
            await page.screenshot({path:path.join(process.env.TL_SHOTS,'curation-'+surface+'-'+theme+'.png')});
          }
        }
      }
      await page.setViewportSize({width:1280,height:800});
    }
    const title='交接期间差异检查';
    async function draft(kind){
      await act('new');
      await field('source').selectOption({index:kind==='evidence'?2:1});
      await show('#cuv-origin a');
      await field('title').fill(title);
      await field('situation').fill('仅限值班交接时段');
      await field('steps').fill('核实来源记录和时间范围');
      await field('audience').selectOption('team');
      await field('expires').fill(new Date(Date.now()+86400000).toISOString().slice(0,16));
      await field('title').fill('主机 192.0.2.20');
      await submit('draft',400);
      await show('dialog .cuv-error');
      await field('title').fill(title);
      await submit('draft');
      await show('dialog .cuv-preview');
      const preview=await el('dialog .cuv-preview').innerText();
      assert.match(preview,/交接期间差异检查/);
      assert.doesNotMatch(preview,/原文|OPS-459|私人|192\.0\.2\.|E001/);
      assert.match(preview,kind==='evidence'?/调查证据卡/:/运营知识/);
    }
    async function decide(name){
      await act(name);
      if(name==='submit')await field('reviewer').selectOption('bob');
      else await field('note').fill(name==='reject'?'请补充适用条件':'已核对脱敏版本');
      await field('confirm').check();
      const result=await submit(name);
      await page.locator('dialog[open]').waitFor({state:'detached'});
      await show('#cuv-rows');
      return result;
    }

    await visit('local');
    assert.match(await main(),/Local/);
    await layouts('local');
    await draft('evidence');
    await hidden('[data-action=cuv-submit], [data-action=cuv-approve], #cuv-search');
    await act('cancel');
    await page.reload();await show('.cuv-entry');
    await visit('dave');
    assert.match(await main(),/只读/);
    await hidden('[data-action=cuv-new], #cuv-search, .cuv-entry');
    await visit('alice','mine');
    await draft('runbook');
    await decide('submit');
    await show('.cuv-entry');
    assert.match(await main(),/待评审/);
    await visit('bob','review');
    assert.doesNotMatch(await main(),/个人依据原文|OPS-459|私人/);
    await show('.cuv-entry');
    await layouts('review');
    await act('review');await decide('reject');
    await visit('alice','mine');
    assert.match(await main(),/请补充适用条件/);
    await act('preview');await act('edit');
    await field('situation').fill('两个班次记录存在差异时适用');
    await submit('draft');await show('dialog .cuv-preview');
    assert.equal((await decide('submit')).version,2);
    await visit('bob','review');
    await act('review');
    assert.equal((await decide('approve')).state,'published');
    await click('#cuv-board a[href="#curation/library"]');
    await show('[data-action=cuv-cite]');
    await el('#cuv-search input').fill('差异 时间范围');
    await submit('search');await show('.cuv-match');
    await layouts('library');
    await act('cite');await show('dialog .cuv-preview');
    assert.match(await el('dialog').innerText(),/核实来源记录和时间范围/);
    await act('cancel');
    mode='late';
    const pending=new Promise(resolve=>{arrive=resolve});
    await act('cite');await pending;
    await page.evaluate(()=>{location.hash='runbooks'});
    await show('#kbv-board');
    release();await page.waitForLoadState('networkidle');
    await hidden('#cuv-board, .cuv-preview');
    const reader=await ctx.newPage();
    reader.on('pageerror',e=>errors.push(e.message));
    reader.setDefaultTimeout(10000);
    await reader.goto(base('bob')+'/#curation/library');
    await reader.locator('[data-action=cuv-cite]').click();
    await reader.locator('dialog .cuv-preview').waitFor({state:'visible'});
    await visit('alice','mine');
    await act('preview');
    assert.equal((await decide('withdraw')).state,'withdrawn');
    await reader.locator('#cuv-board .cuv-error').waitFor({state:'visible'});
    assert.equal(await reader.locator('.cuv-preview').count(),0);
    await reader.close();
    await click('#cuv-board a[href="#curation/audit"]');
    await show('.cuv-event');
    assert.equal(await page.locator('.cuv-event').count(),5);
    await visit('bob','library');await show('.cuv-empty');
    await hidden('[data-action=cuv-cite]');
    const revoked=line();server.stdin.write('revoke\n');assert.equal(await revoked,'revoked');
    await submit('search',403);
    await page.waitForFunction(()=>!document.getElementById('cuv-search'));
    await show('#cuv-rows');
    assert.match(await main(),/只读/);
    for(const failure of ['missing','tenant','actor']){
      mode=failure;
      await page.reload();
      await show('#cuv-board .cuv-error');
      await hidden('#cuv-rows, [data-action=cuv-new]');
    }
    assert.deepEqual(errors,[]);
    assert.ok(posts.includes('/api/curation/withdraw'));
    console.log('Chrome curation OK · Local, Team, approval, revocation, stale responses, four widths, both themes');
  }finally{
    try{await browser?.close()}finally{
      server.stdin.end();
      const [code]=await stopped;
      assert.equal(code,0);
    }
  }
})().catch(e=>{console.error(e);process.exitCode=1});
