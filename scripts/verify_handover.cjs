// Two synthetic Team workspaces, isolated loopback listeners, real Chrome.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('TRACELENS_')&&!k.startsWith('TEAM_')));
const app=spawn('python3',['-B','-u','-c',`
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import json
import sys
sys.path.insert(0,'tests')
from test_tickets import create, manual, envelope
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Handler, ThreadingHTTPServer
from tracelens.team import Team

def start(stack,app):
    # Supply the authenticated bootstrap normally provided by Team's WSGI layer.
    get=app.get
    def read(path):
        d=get(path)
        if path=='/api/bootstrap':
            ids=app.desk.team.identity
            who=app.desk.actor
            d.update(account=who,org_id=ids.org_id,permissions=ids.capabilities(who),organization='演练团队',session=who)
        return d
    app.get=read
    server=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Handler))
    server.app=app
    Thread(target=server.serve_forever,daemon=True).start()
    stack.callback(server.shutdown)
    return 'http://127.0.0.1:'+str(server.server_port)

with TemporaryDirectory() as root, ExitStack() as stack, patch('tracelens.watch.Watch.start'), patch('socket.create_connection',side_effect=AssertionError('unexpected network')):
    roster=Path(root)/'roster'
    roster.write_text('alice\\nbob\\n')
    org=Team(Path(root)/'team','https://synthetic.invalid',roster=roster,review_admins=['alice'])
    stack.callback(org.stop)
    with org.identity.connect(True) as db:
        db.execute("INSERT INTO members VALUES(?,?,?,1)", ('bob',json.dumps(['analyst']),'平台研发'))
    a,b=org.workspace('alice'),org.workspace('bob')
    b.post('/api/mode',dict(mode='demo'))
    first=create(a,'bob')
    for order,ref in [(first,'OPS-42'),(create(a),'INC000043'),(create(a),'a'*32)]:
        body=envelope(a.tickets.dashboard(),order)
        fields=manual(ref)
        if ref=='OPS-42':
            link=a.integrations.dispatch('bind', dict(scope=DEMO_SOURCE,order_id=order['id'],confirm=True,ref=ref,profile='demo-jira'))
            fields.update(binding=link['id'],binding_rev=link['rev'])
        a.tickets.dispatch('link',dict(body,**fields))
    a.get('/api/handover')
    print(json.dumps(dict(owner=start(stack,a),recipient=start(stack,b),oid=first['id'])))
    try:
        input()
    except EOFError:
        pass
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  try{
    const {owner,recipient,oid}=await Promise.race([
      once(app.stdout,'data').then(([buf])=>JSON.parse(buf.toString())),
      once(app,'exit').then(()=>{throw Error('Temporary server stopped')})
    ]);
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    page=await browser.newPage({viewport:{width:1440,height:900},acceptDownloads:true});
    page.setDefaultTimeout(7000);
    const errors=[],downloads=[],posts=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('download',d=>downloads.push(d));
    let mode='',release,arrive;
    await page.route('**/*',async route=>{
      const req=route.request(),url=req.url();
      if(![owner+'/',recipient+'/','blob:'].some(prefix=>url.startsWith(prefix))){
        errors.push('external request');
        return route.abort();
      }
      const pathname=new URL(url).pathname;
      if(req.method()==='POST'){
        if(!pathname.startsWith('/api/handover/'))errors.push('unexpected write '+pathname);
        posts.push(pathname.split('/').pop());
      }
      if(mode==='denied'&&pathname==='/api/handover/authorize'){
        mode='readonly';
        return route.fulfill({status:403,json:{error:'账号授权已撤销'}});
      }
      if(mode==='late-claim'&&pathname==='/api/handover/claim'){
        const response=await route.fetch();
        mode='';
        await new Promise(resolve=>{release=resolve;arrive()});
        return route.fulfill({response});
      }
      if(mode&&pathname==='/api/handover'){
        const response=await route.fetch(),data=await response.json();
        if(mode==='missing')delete data.items;
        if(mode==='actor')data.actor='carol';
        if(mode==='tenant')data.tenant='south';
        if(mode==='incomplete')delete data.items[0].outbox;
        if(mode==='readonly')Object.assign(data,{can_manage:false,can_write:false});
        if(mode==='late'){
          mode='';
          await new Promise(resolve=>{release=resolve;arrive()});
        }
        return route.fulfill({response,json:data});
      }
      await route.continue();
    });
    const el=s=>page.locator(s).first();
    const click=s=>el(s).click();
    const show=s=>el(s).waitFor({state:'visible'});
    const act=op=>click('[data-action=hov-'+op+']');
    const go=(base,hash='handover')=>page.goto(base+'/#'+hash);
    const details='handover/detail/'+oid;
    const file=(name,json)=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(json))});
    const input=(op,json)=>el('#hov-'+op+' [name=file]').setInputFiles(file('item.json',json));
    async function save(op,status=200){
      const form='#hov-'+op;
      await el(form+' [name=confirm]').check();
      const [response]=await Promise.all([page.waitForResponse(r=>r.url().endsWith('/api/handover/'+op)),
        click(form+' button[type=submit]')]);
      const data=await response.json();
      assert.equal(response.status(),status,data.error);
      if(status!==400){
        await el(form).waitFor({state:'detached'});
        await show('#hov-board');
      }
      return data;
    }
    async function download(op){
      const [item,data]=await Promise.all([page.waitForEvent('download'),save(op)]);
      const raw=JSON.parse(await fs.readFile(await item.path(),'utf8'));
      assert.deepEqual(raw,data.packet||data.receipt);
      return raw;
    }
    async function inspect(view){
      for(const width of [1024,1280,1440,1920]){
        await page.setViewportSize({width,height:width<=1280?720:900});
        for(const theme of ['light','dark']){
          if(await page.evaluate(()=>document.documentElement.dataset.theme)!==theme)await click('#tl-theme');
          const layout=await page.evaluate(()=>{
            const root=document.getElementById('hov-board');
            const nodes=[root,...root.querySelectorAll('.hov-card,.hov-filters,.table-wrap,.hov-line,.hov-columns,.hov-entry,.hov-modal')];
            return {theme:document.documentElement.dataset.theme,body:document.documentElement.scrollWidth,
              overflow:nodes.filter(e=>e.scrollWidth>e.clientWidth+2).map(e=>[e.className,e.scrollWidth,e.clientWidth])};
          });
          assert.equal(layout.theme,theme);
          assert.ok(layout.body<=width+1,JSON.stringify({view,width,layout}));
          assert.deepEqual(layout.overflow,[],JSON.stringify({view,width,layout}));
        }
      }
    }
    await go(owner);
    await show('.hov-table');
    assert.equal(await page.locator('.hov-table tbody tr').count(),3);
    await inspect('list');
    await el('#hov-search [name=query]').fill('OPS-42');
    assert.equal(await page.locator('.hov-table tbody tr').count(),1);
    await click('.hov-table a');
    await show('[data-action=hov-authorize]');
    assert.equal(await page.locator('[data-action=hov-preview]').count(),0);
    await act('offer');
    await save('offer');
    await show('[data-action=hov-recall]');
    await go(recipient);
    await show('.hov-table');
    await click('.hov-table a');
    await show('[data-action=hov-accept]');
    assert.doesNotMatch(await el('#hov-board').innerText(),/OPS-42|内部的演练整改目标|领取写入包/);
    await act('accept');
    await save('accept');
    await act('propose');
    await el('#hov-propose [value=report]').check();
    await save('propose');
    await inspect('incoming');
    await go(owner,details);
    await show('[data-action=hov-authorize]');
    assert.match(await el('#hov-board').innerText(),/站内建议/);
    await act('authorize');
    await el('#hov-authorize select').selectOption('evidence');
    await save('authorize');
    await act('preview');
    await el('#hov-preview [value=report]').check();
    const preview=await save('preview');
    await act('confirm');
    assert.match(await el('.hov-preview').innerText(),/补充独立复测报告编号/);
    assert.equal(await el('#hov-confirm [name=confirm]').isChecked(),false);
    await save('confirm');
    await act('claim');
    const packet=await download('claim');
    assert.equal(packet.key,preview.key);
    assert.equal(packet.kind,'evidence');
    assert.ok(!JSON.stringify(packet).includes(oid));
    assert.equal(await page.locator('[data-action=hov-claim]').count(),0);
    await show('.hov-warning');
    await inspect('unknown');
    await act('simulate');
    await input('simulate',packet);
    await el('#hov-simulate select').selectOption('lost');
    const unknown=await download('simulate');
    assert.equal(unknown.state,'unknown');
    await act('import');
    await el('#hov-import textarea').fill('{"wrong":true}');
    await save('import',400);
    await show('.hov-error');
    await el('#hov-import textarea').fill(JSON.stringify(unknown));
    await save('import');
    await act('lookup');
    const query=await download('lookup');
    assert.equal(query.mode,'lookup');
    assert.ok(!query.text);
    await act('simulate');
    await input('simulate',query);
    await el('#hov-simulate select').selectOption('lookup');
    const receipt=await download('simulate');
    assert.equal(receipt.state,'applied');
    await act('import');
    await input('import',receipt);
    await save('import');
    await click('.hov-entry summary');
    assert.match(await el('.hov-entry').innerText(),new RegExp(receipt.receipt));
    await inspect('receipt');
    await act('revoke');
    await save('revoke');
    await act('recall');
    await save('recall');
    await go(recipient);
    await show('.hov-empty');
    await go(owner,details);
    await show('.hov-entry');
    for(const bad of ['missing','actor','tenant','incomplete']){
      mode=bad;
      await act('refresh');
      await show('#main .callout.error');
      assert.equal(await page.locator('#hov-board').count(),0);
      mode='';
      await click('#main [data-action=refresh]');
      await show('.hov-entry');
    }
    mode='denied';
    await act('authorize');
    await save('authorize',403);
    assert.match(await el('#hov-board').innerText(),/账号只读/);
    assert.equal(await page.locator('[data-action=hov-authorize]').count(),0);
    mode='';
    await act('refresh');
    await act('authorize');
    await save('authorize');
    await act('preview');
    await el('#hov-preview [value=progress]').check();
    await save('preview');
    await act('confirm');
    await save('confirm');
    mode='late-claim';
    const started=new Promise(resolve=>{arrive=resolve});
    await act('claim');
    await el('#hov-claim [name=confirm]').check();
    await click('#hov-claim button[type=submit]');
    await started;
    await go(owner);
    await show('.hov-table');
    const done=page.waitForResponse(r=>r.url().endsWith('/api/handover/claim'));
    release();
    await done;
    await click('[data-key=unknown]');
    await show('.hov-table');
    assert.equal(await page.locator('.hov-table tbody tr').count(),1);
    mode='late';
    const pending=new Promise(resolve=>{arrive=resolve});
    await Promise.all([pending,act('refresh')]);
    await go(owner,'tickets');
    release();
    await show('.tkv-table');
    assert.equal(await page.locator('#hov-board').count(),0);
    assert.equal(downloads.length,4);
    assert.equal(posts.filter(op=>op==='claim').length,2);
    assert.deepEqual(errors,[]);
    console.log('Handover OK: Team transfer, permission loss, late replies, offline JSON, unknown and verified receipt. Chrome 1024–1920 light/dark.');
  }catch(error){
    if(page)console.error(page.url(),(await page.locator('body').innerText().catch(()=>'')).slice(-1000));
    console.error(error);process.exitCode=1;
  }finally{
    await browser?.close();
    app.stdin.end();
  }
})();
