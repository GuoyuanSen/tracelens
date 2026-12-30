const dateTimeInput=require('./browser_datetime.cjs');
// Run with playwright-core on NODE_PATH and Chrome installed. All data is temporary.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const app=spawn('python3',['-B','-u','-c',`
from tempfile import TemporaryDirectory
from threading import Thread
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage
with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    server.app=Application(Storage(root,managed=dict(tdp_url='',ai_url='')))
    Thread(target=server.serve_forever,daemon=True).start()
    print(server.server_port)
    try:
        input()
    except EOFError:
        pass
    finally:
        server.shutdown()
`],{stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page;
  try{
    const port=Number(await Promise.race([once(app.stdout,'data').then(([chunk])=>chunk.toString().trim()),
      once(app,'exit').then(()=>{throw Error('local server exited')})]));
    assert.ok(Number.isInteger(port)&&port>0);
    const base='http://127.0.0.1:'+port;
    browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
    page=await browser.newPage({viewport:{width:1280,height:720}});
    page.setDefaultTimeout(8000);
    const errors=[],paths=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400)errors.push([r.url(),r.status()])});
    await page.route('**/*',r=>{
      if(!r.request().url().startsWith(base+'/')){
        errors.push('blocked '+r.request().url());return r.abort();
      }
      paths.push(new URL(r.request().url()).pathname);
      return r.continue();
    });
    const count=path=>paths.filter(k=>k==='/api/'+path).length;
    const el=s=>page.locator(s);
    const click=s=>el(s).first().click();
    const fill=(name,value)=>el('dialog[open] [name="'+name+'"]').fill(value);
    const submit=()=>click('dialog[open] button[type=submit]');
    const go=hash=>page.goto(base+'/'+hash);
    const hash=()=>new URL(page.url()).hash;
    const see=async(s,text)=>{
      await el(s).first().waitFor();
      if(text)assert.ok((await el(s).first().innerText()).includes(text),s+' missing '+text);
    };
    const taskLink='a[href^="#desk/task/"]';
    const inspect=async name=>{
      for(const [width,height] of [[1280,720],[1440,900],[1920,1080]]){
        await page.setViewportSize({width,height});
        for(const theme of ['dark','light']){
          if(await el('html').getAttribute('data-theme')!==theme)await el('#tl-theme').evaluate(b=>b.click());
          const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
          assert.equal(overflow,0,`${name} ${width} ${theme} overflow`);
          if(process.env.TL_SHOTS&&width===1280)await page.screenshot({animations:'disabled',path:`${process.env.TL_SHOTS}/${name}-${theme}.png`});
        }
      }
      await page.setViewportSize({width:1280,height:720});
    };
    const located=async(url,href,title)=>{
      await see('.dk-result',title);
      assert.equal(hash(),url);
      assert.equal(await el('.dk-located '+taskLink).getAttribute('href'),href);
      assert.ok((await el('.dk-result').innerText()).includes(href.split('/')[2].slice(0,7).toUpperCase()));
      await page.waitForFunction(()=>{
        const box=document.querySelector('.dk-result')?.getBoundingClientRect();
        return box&&box.top>=0&&box.bottom<=innerHeight;
      });
    };
    const decide=async action=>{
      await click('[data-action=dk-'+action+']');
      await fill('note',action==='approve'?'已核对单次快照和权限':'证据不足，停止调查');
      await submit();
    };

    await go('#autonomy');
    await see('.sec-guide','体验合成事件');
    await inspect('guide');
    await go('#graph');
    await see('.gr-start','合成演练');
    await see('h1','关系图谱');
    assert.equal(hash(),'#graph');
    assert.equal(count('graph'),0);
    await inspect('graph');
    page.once('dialog',d=>d.dismiss());
    await click('[data-action=fx-demo]');
    assert.equal(count('mode')+count('telemetry/example'),0);
    const query=()=>click('#gr-query button[type=submit]');
    const input=name=>el('#gr-query [name='+name+']');
    await input('target').fill('bad / target');
    await query();
    await see('#toast','单个 IP');
    await input('target').fill('192.0.2.10');
    const end=await input('end').inputValue();
    await input('start').fill(end);
    await query();
    await see('#toast','31 天');
    assert.equal(count('graph'),0);
    const start=new Date(Date.parse(end)-7200000);
    start.setMinutes(start.getMinutes()-start.getTimezoneOffset());
    await input('start').fill(dateTimeInput(start));
    const request=page.waitForRequest(base+'/api/graph');
    await query();
    const body=(await request).postDataJSON();
    assert.deepEqual(body,{scope:'local://offline',target:'192.0.2.10',time_from:Date.parse(end)/1000-7200,time_to:Date.parse(end)/1000,hops:1});
    await see('#gr-count','1 个节点');
    await go('#graph');
    page.once('dialog',d=>d.accept());
    await click('[data-action=fx-demo]');
    await see('#gr-plane canvas');
    assert.equal(hash(),'#graph/c2-demo.example.com');
    assert.equal(count('telemetry/example'),1);
    assert.equal(count('telemetry/fetch'),0);
    await inspect('nodes');
    await el('#gr-depth').selectOption('2');
    await page.waitForURL(/#graph\/.+\/2$/);
    await see('#gr-count');
    const windowPath=hash().slice('#graph'.length,-2);
    await click('#main a[href^="#fusion/"]');
    await see('#fx-list');
    assert.equal(hash(),'#fusion'+windowPath);
    await click('#main a[href^="#graph/"]');
    await see('#gr-count');
    assert.equal(hash(),'#graph'+windowPath);
    console.log('graph input, window, isolated demo and legacy routes OK');

    await go('#autonomy');
    await see('.sec-guide','1 份快照');
    await click('.sec-guide a[href="#incidents"]');
    await click('#ic-detail a[href^="#remedy/"]');
    await click('[data-action=remedy-assign]');
    await fill('goal','合成工单 17');
    await submit();
    await see('.sec-card','合成工单 17');
    const event=hash(),receipt=await el('.sec-card '+taskLink).getAttribute('href');
    await click('.sec-card '+taskLink);
    await click('[data-action=dk-submit]');
    assert.equal(await el('.dk-detail a[href="'+event+'"]').count(),1);
    const done=new Date(Date.now()-1800000);
    done.setMinutes(done.getMinutes()-done.getTimezoneOffset(),0,0);
    await fill('performed',dateTimeInput(done));
    await fill('note','记录已核对');
    // A failed write must leave the same form open for correction.
    await page.route('**/api/desk/act',r=>r.fulfill({status:409,json:{error:'请核对回执'}}),{times:1});
    await submit();
    await see('#dk-act .inline-error','请核对回执');
    assert.equal(hash(),receipt);
    assert.deepEqual(errors.splice(0),[[base+'/api/desk/act',409]]);
    await submit();
    await located(event,receipt,'处置回执已提交');
    await see('.dk-located','记录已核对');
    await inspect('receipt');
    page.once('dialog',d=>d.dismiss());
    await click('[data-action=remedy-verify]');
    assert.equal(count('remedy/verify'),0);
    console.log('receipt retry, event context and verification consent OK');

    await go('#autonomy');
    await see('.sec-guide','未结高优先级事件');
    const approvals='.sec-stack '+taskLink;
    const create=async()=>{
      const old=await el(approvals).count();
      await click('[data-action=autonomy-create]');
      const consent=el('#autonomy-create [name=consent]');
      assert.ok(!await consent.isChecked());
      await submit();
      assert.equal(count('autonomy/create'),old);
      await consent.check();
      await submit();
      await el(approvals).nth(old).waitFor();
      return el(approvals).first().getAttribute('href');
    };
    const approved=await create(),rejected=await create(),direct=await create();
    assert.notEqual(approved,rejected);
    const link=href=>'#main a[href="'+href+'"]';
    await click(link(approved));
    await click('[data-action=dk-approve]');
    await see('#dk-act','只读调查');
    await page.keyboard.press('Escape');
    assert.equal(count('desk/act'),1);
    await decide('approve');
    await located('#autonomy',approved,'单次调查已批准');
    await see('.dk-located','已批准 · 待检查');
    await inspect('approved');
    await click(link(rejected));
    await decide('reject');
    await located('#autonomy',rejected,'单次调查已驳回');
    await see('.dk-located','已驳回 · 待检查');
    assert.equal(count('autonomy/step'),0);
    assert.equal(await el('#main a[href^="#playbooks/run/"]').count(),0);
    const card=href=>el('article.sec-card').filter({has:el('a[href="'+href+'"]')});
    await card(rejected).locator('[data-action=autonomy-step]').click();
    await card(rejected).getByText('失败保护').waitFor();
    assert.equal(await card(rejected).getByText('剧本执行').count(),0);
    await card(approved).locator('[data-action=autonomy-step]').click();
    await card(approved).getByText('剧本执行').waitFor();
    console.log('distinct policy approvals, rejection and explicit checks OK');

    // Opening the same task independently cannot reuse an earlier return trip.
    for(const change of [{actor:'other'},{scope:'local://offline'}]){
      await page.route('**/api/desk',async r=>{
        const response=await r.fetch();
        await r.fulfill({response,json:{...await response.json(),...change}});
      },{times:1});
      await click(link(direct));
      await see('#main .callout.error','工作区已切换');
      assert.equal(await el('.dk-detail').count(),0);
      assert.equal(count('desk/act'),3);
      await go('#autonomy');
      await see(link(direct));
    }
    await click(link(direct));
    await see('.dk-detail');
    await go('#desk/mine');
    await see('.dk-filters');
    await go(direct+'/https%3A%2F%2Fexample.invalid');
    await decide('approve');
    await see('.dk-filters');
    assert.equal(hash(),'#desk/mine');
    assert.equal(await el('.dk-result').count(),0);
    await click('[data-action=dk-example]');
    await submit();
    await see('#pb-exec '+taskLink);
    const run=hash();
    await click('#pb-exec '+taskLink);
    await click('[data-action=dk-submit]');
    await el('#dk-act [name=refs]').first().check();
    await fill('note','已核对合成证据');
    await submit();
    await see('.dk-result','已提交');
    assert.equal(hash(),run);
    await see('#pb-exec '+taskLink);
    await click('#pb-exec '+taskLink);
    await decide('reject');
    await see('.dk-result','已驳回');
    assert.equal(hash(),run);
    console.log('actor and scope changes, standalone task, untrusted suffix and original investigation OK');

    // A read-only Team projection, using only synthetic API responses.
    await page.route('**/api/bootstrap',async r=>{
      const response=await r.fetch(),data=await response.json();
      await r.fulfill({response,json:{...data,account:'audit',tenant:'sample',organization:'演练租户',permissions:[],
        identity:{...data.identity,team:true,actor:'audit',roles:['auditor']}}});
    });
    await page.route('**/api/autonomy/query',r=>r.fulfill({json:{actor:'audit',items:[]}}));
    await page.route('**/api/desk',async r=>{
      const response=await r.fetch(),data=await response.json();
      await r.fulfill({response,json:{...data,team:true,actor:'audit',roles:['auditor'],
        members:{audit:{roles:['auditor']}},jobs:data.jobs.map(j=>({...j,actions:[],run:undefined}))}});
    });
    await page.reload();
    await see('#pb-exec');
    await go('#autonomy');
    await see('.sec-guide','当前仅可查看');
    assert.equal(await el('[data-action=autonomy-create]').count(),0);
    await go(approved);
    await see('.dk-detail');
    assert.equal(await el('.dk-detail :is(button,a[href="#autonomy"])').count(),0);
    await go('#graph');
    await see('.gr-start','需要调查权限');
    assert.equal(await el('[data-action=fx-demo]').count(),0);
    assert.deepEqual(errors,[]);
    console.log('read-only Team view and desktop themes OK');
  }catch(e){
    console.error(e,page?.url(),await page?.locator('body').innerText().catch(()=>''));
    process.exitCode=1;
  }finally{
    await browser?.close();
    app.stdin.end();
  }
})();
