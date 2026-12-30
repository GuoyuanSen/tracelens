// Real Chrome, one ephemeral loopback port per synthetic workspace, no external requests.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const path=require('node:path');
const {chromium}=require('playwright-core');

const app=spawn('python3',['-Bu','-c',`
import json, sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
from tracelens.team import Team
sys.path.insert(0,'tests')
from test_assurance import assign, fixture, saved

with ExitStack() as stack:
    root=Path(stack.enter_context(TemporaryDirectory()))
    roster=root/'roster'
    roster.write_text('alice\\nbob\\ncarol\\nobserver\\n')
    stack.enter_context(patch('tracelens.watch.Watch.start'))
    outbound=stack.enter_context(patch('socket.socket.connect',side_effect=AssertionError('outbound')))
    team=Team(root/'team','https://example.invalid',roster=roster,review_admins=['alice'])
    stack.callback(team.stop)
    for user in ('bob','carol'):
        assign(team,user,['reviewer'])
    assign(team,'observer',['auditor'])
    ports={}
    for actor in ('alice','bob','carol','observer','local'):
        a=Application(Storage(root/'local')) if actor=='local' else team.workspace(actor)
        a.sources.mode(True)
        if actor!='local':
            # Only bootstrap emulates a gateway session. All business actions use real workspaces.
            def get(key,original=a.get,name=actor):
                result=original(key)
                if key=='/api/bootstrap':
                    result.update(account=name,org_id=team.identity.org_id,organization='合成团队',
                                  session='s-'+name,permissions=team.identity.capabilities(name))
                return result
            a.get=get
        if actor in ('alice','local'):
            good=fixture()
            good['title']='配对核对 · <img src=x onerror=alert(1)>'
            first=good['samples'][0]
            first['outputs'][0][0].update(code='safe',support=['invalid'])
            good['samples'].append(dict(first,id='second',title='证据核查'))
            saved(a,good)
            bad=fixture()
            bad['title']='回退阻止'
            s=bad['samples'][0]
            s['outputs'][1][0].update(code='compromised')
            bad['samples'].append(dict(s,id='missing',outputs=[[],None]))
            saved(a,bad)
        server=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Handler))
        server.app=a
        Thread(target=server.serve_forever,daemon=True).start()
        stack.callback(server.shutdown)
        ports[actor]=server.server_port
    print(json.dumps(ports))
    input()
    outbound.assert_not_called()
`],{cwd:path.resolve(__dirname,'..'),env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'},
  stdio:['pipe','pipe','inherit']});

(async()=>{
  const done=once(app,'exit');
  let browser;
  const errors=[];
  try{
    const ports=JSON.parse(await Promise.race([once(app.stdout,'data').then(([b])=>b.toString().trim()),
      done.then(()=>{throw Error('临时服务未启动')})]));
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking','--no-proxy-server',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    async function open(actor){
      const base='http://127.0.0.1:'+ports[actor],url=base+'/api/assurance';
      const ctx=await browser.newContext({serviceWorkers:'block',timezoneId:'UTC',viewport:{width:1440,height:900}});
      await ctx.route('**/*',r=>{
        const req=r.request(),u=new URL(req.url());
        if(u.origin!==base||req.method()==='POST'&&!/^\/api\/assurance\/(preview|freeze|review|detail|publish|rollback)$/.test(u.pathname)){
          errors.push(u.pathname);return r.abort();
        }
        return r.continue();
      });
      const page=await ctx.newPage();
      page.setDefaultTimeout(6000);
      page.on('pageerror',e=>errors.push(e.message));
      const el=s=>page.locator(s),see=s=>el(s).first().waitFor(),show=t=>el('#asv-board').getByText(t,{exact:false}).first().waitFor();
      const form=k=>el('#asv-'+k),submit=k=>form(k).locator('button[type=submit]').click();
      const select=(key,value)=>el('#asv-board [name='+key+']').selectOption(value);
      const confirm=k=>form(k).locator('[name=confirm]').check();
      const go=hash=>page.evaluate(v=>{location.hash=v},hash);
      const request=async(k,trigger)=>{
        const [res]=await Promise.all([page.waitForResponse(url+'/'+k),trigger()]);
        const data=await res.json();
        assert.ok(res.ok(),data.error);
        return data;
      };
      const back=async()=>{await el('[data-action=asv-back]').click();await see('.asv-summary')};
      const preview=async good=>{
        const list=await el('[name=batch] option').allTextContents();
        await select('batch',{index:list.findIndex(s=>s.includes(good?'配对核对':'回退阻止'))});
        await request('preview',()=>submit('preview'));await see('#asv-freeze');
      };
      const freeze=async()=>{
        await confirm('freeze');
        const {record}=await request('detail',()=>submit('freeze'));
        await see('.asv-event');
        return record;
      };
      const detail=async key=>{
        const {record}=await request('detail',()=>go('assurance/detail/'+key));
        await see('.asv-event');
        return record;
      };
      const review=async(reason='verified')=>{
        await select('reason',reason);
        const result=await request('review',()=>submit('review'));
        await form('review').waitFor({state:'detached'});
        return result.record;
      };
      const layout=async()=>{
        for(const [width,height] of [[1920,1080],[1440,900],[1280,720],[1024,768]]){
          await page.setViewportSize({width,height});
          for(const theme of ['light','dark']){
            const stats=await page.evaluate(theme=>{
              document.documentElement.dataset.theme=theme;
              const selectors='#asv-board,.asv-line,.asv-stack,.asv-pair,.asv-summary,.asv-arm,.asv-matrix,.asv-start';
              const bad=[...document.querySelectorAll(selectors)].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>e.className);
              return {bad,overflow:document.documentElement.scrollWidth-innerWidth,grid:getComputedStyle(document.querySelector('#asv-board')).display};
            },theme);
            assert.deepEqual(stats.bad,[],JSON.stringify({stats,width,theme}));
            assert.ok(stats.overflow<=1);assert.equal(stats.grid,'grid');
          }
        }
      };
      await page.goto(base+'/#assurance');
      await see('#asv-board');
      return {page,el,see,show,submit,select,confirm,request,go,back,preview,freeze,detail,review,layout,url};
    }
    const local=await open('local');
    await local.show('非正式演练');await local.preview(false);await local.show('阻止准入，保留原版本');
    await local.el('#asv-sample').selectOption('1');await local.show('缺少输出');await local.layout();
    const blocked=await local.freeze();assert.equal(blocked.state,'blocked');
    await local.back();await local.preview(true);assert.equal((await local.freeze()).state,'exercise');
    assert.equal(await local.el('#asv-publish,#asv-review,#asv-board img,#asv-board script').count(),0);
    const read=await open('observer');
    await read.show('只读');assert.equal(await read.el('#asv-board form').count(),0);
    console.log('演练隔离、严重回退、缺失数据、转义与只读通过');
    const a=await open('alice');
    await a.layout();await a.preview(true);await a.show('PRIVATE-CLAIM');await a.layout();
    await a.select('first','bob');await a.select('second','bob');await a.confirm('freeze');
    await a.submit('freeze');await a.show('不同的复核人');await a.select('second','carol');
    const first=await a.freeze();
    const b=await open('bob'),c=await open('carol');
    const snapshot=await b.detail(first.id);
    assert.doesNotMatch(JSON.stringify(snapshot),/PRIVATE-|配对核对/);
    await b.show('脱敏评测摘要');await b.layout();assert.equal((await b.review('risk')).state,'returned');
    await a.page.reload();await a.show('已退回');assert.equal(await a.el('#asv-publish').count(),0);
    await a.back();await a.preview(true);await a.select('first','bob');await a.select('second','carol');
    const second=await a.freeze();await b.detail(second.id);await b.review();
    assert.equal((await c.detail(second.id)).history.length,1);
    assert.equal((await c.review()).state,'approved');
    await a.page.reload();await a.see('#asv-publish');await a.confirm('publish');
    await a.request('publish',()=>a.submit('publish'));await a.show('已登记采用');await a.back();
    await a.el('#asv-board summary').filter({hasText:'回退到历史版本'}).click();
    await a.select('target','0');await a.select('reason','risk');await a.confirm('rollback');
    await a.request('rollback',()=>a.submit('rollback'));await a.show('R2 · 登记回退');await a.layout();
    assert.match(await a.el('.asv-summary').innerText(),/PRIVATE-v1/);
    console.log('两名指定复核人、脱敏、退回重提、采用与回退通过 · 1024–1920 宽度及深浅主题');
    await local.page.bringToFront();await local.back();
    for(const change of [{tenant:'x'},{scope:'https://other.invalid'},{actor:'carol'},{history:[{}]}]){
      await local.page.route(local.url,async r=>{
        const response=await r.fetch();await r.fulfill({json:{...await response.json(),...change}});
      },{times:1});
      await local.page.reload();
      await local.see('#main .callout.error').catch(async error=>{
        console.error(change,errors,(await local.el('#main').innerText()).slice(0,240));throw error;
      });
      assert.equal(await local.el('#asv-board').count(),0);
    }
    await a.page.bringToFront();
    await a.page.route(a.url+'/preview',r=>r.fulfill({status:403,json:{error:'授权已撤销'}}),{times:1});
    await a.submit('preview');await a.el('#main').getByText('权限拒绝').waitFor();
    assert.equal(await a.el('#asv-board').count(),0);
    await a.page.reload();await a.see('.asv-summary');
    let release,arrive;
    const wait=new Promise(resolve=>{release=resolve}),arrived=new Promise(resolve=>{arrive=resolve});
    await a.page.route(a.url+'/detail',async r=>{const res=await r.fetch();arrive();await wait;await r.fulfill({response:res})},{times:1});
    await a.go('assurance/detail/'+second.id);await arrived;
    await a.go('settings');await a.see('#settings-form');
    await a.request('detail',async()=>release());
    await a.page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    assert.equal(await a.el('#asv-board').count(),0);
    assert.doesNotMatch(await a.page.evaluate(()=>JSON.stringify([localStorage,sessionStorage])),/PRIVATE-|配对核对/);
    assert.deepEqual(errors,[]);
    console.log('身份与租户错配、残缺数据、撤权和迟到响应通过，无对外请求');
  }finally{
    await browser?.close();
    app.stdin.end('\n');
    assert.equal((await done)[0],0);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
