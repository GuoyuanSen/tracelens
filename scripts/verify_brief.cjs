// Disposable HTTP backend, trained-in demo ledger and in-process test double. No live services or clipboard.
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createInterface}=require('node:readline');
const path=require('node:path');
const assert=require('node:assert/strict');
const env={PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,PYTHONUTF8:'1'};
const server=spawn('python3',['-Bsu','-c',`
import json, time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application, Handler, ThreadingHTTPServer
from tracelens.storage import Storage

live='https://synthetic.invalid'
def model(url, body, headers, timeout):
    assert url=='https://model.invalid/v1/chat/completions' and body['model']=='fixture'
    assert not headers and body['stream'] is False
    message=body['messages'][1]['content']
    assert all(token not in message for token in ('PRIVATE','192.0.2.', 'CVE-', 'box-demo','local',
        '演练组件', '1.0.1', '1.0.2', '合成复测', '单次核对', order['id'], row['id']))
    packet=json.loads(message)
    focus=next(o for o in packet['options'] if o['code']=='retest')
    content=json.dumps(dict(focus=focus['code'],refs=focus['refs']))
    return dict(choices=[dict(finish_reason='stop',message=dict(content=content))])

with TemporaryDirectory() as root, ThreadingHTTPServer(('127.0.0.1',0),Handler) as http, \\
        patch('socket.socket.connect',side_effect=AssertionError('external connection')) as network, \\
        patch('tracelens.watch.Watch.start'), patch('tracelens.context_ai.request_json',side_effect=model) as calls:
    app=http.app=Application(Storage(root))
    app.post('/api/config',dict(tdp_url=live,ai_url='https://model.invalid/v1',ai_model='fixture'))
    app.post('/api/mode',dict(mode='live'))
    now=int(time.time())
    base=dict(cve='CVE-2099-8910',asset_id='box-demo',ip='192.0.2.7',node='演练节点',component='演练组件',
        confirmed=True,version='1.0.1',fixed_version='1.0.2',evidence='PRIVATE；修复版本：1.0.2',
        severity='high',source='演练报告',first_seen=now-3000,last_seen=now-2600)
    def load(record):
        report=dict(kind='report',content=json.dumps([record]))
        preview=app.vulns.store.preview(live,report)
        assert not preview['errors']
        app.vulns.store.commit(live,dict(report,digest=preview['digest'],confirm=True))
    load(base)
    row=app.vulns.store.list(live)[0]
    with patch('time.time',return_value=now-120):
        order=app.repairs.dispatch('create',dict(scope=live,vid=row['id'],rev=row['rev'],assignee='local',goal='单次核对'))
    app.desk.dispatch('act',dict(scope=live,id=order['job'],revision=1,action='submit',performed=now-60,note='PRIVATE'))
    stored=app.repairs.dispatch('detail',dict(scope=live,id=order['id']))
    report=dict(component=base['component'],cve=base['cve'],asset_id=base['asset_id'],version=base['fixed_version'],
        source='合成复测',observed_at=now-15,reference='PRIVATE-01',result='clear')
    proof=app.repairs.dispatch('verify',dict(scope=live,id=order['id'],rev=stored['rev'],evidence=report))
    assert proof['state']=='verified'
    app.post('/api/mode',dict(mode='demo'))
    demo=app.governance.dispatch('demo',dict(scope=DEMO_SOURCE,confirm=True))
    item=app.recurrences.dashboard(DEMO_SOURCE)[0]
    Thread(target=http.serve_forever,daemon=True).start()
    print(json.dumps(dict(port=http.server_port,order=order['id'],demo=demo['id'],follow=item['id'])))
    try:
        while True:
            command=input()
            if command=='change':
                load(dict(base,version='1.0.0',last_seen=now-5))
                print('changed')
            else:
                if command=='ok':
                    assert calls.call_count==2, calls.call_count
                    network.assert_not_called()
                break
    except EOFError:
        pass
    finally:
        http.shutdown()
`],{cwd:path.resolve(__dirname,'..'),env,stdio:['pipe','pipe','inherit']});

(async()=>{
  let browser,page,done=false;
  const ended=once(server,'exit');
  const lines=createInterface({input:server.stdout});
  const read=()=>Promise.race([once(lines,'line').then(([text])=>text),ended.then(()=>{throw Error('Server stopped')})]);
  try{
    const data=JSON.parse(await read()),base='http://127.0.0.1:'+data.port;
    browser=await chromium.launch({channel:'chrome',headless:true,env,args:['--disable-background-networking',
      '--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
    page=await browser.newPage({viewport:{width:1360,height:860},locale:'zh-CN',serviceWorkers:'block'});
    page.setDefaultTimeout(7500);
    const errors=[],calls=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('request',r=>{
      const pathname=new URL(r.url()).pathname;
      if(pathname.startsWith('/api/context_ai/'))calls.push(pathname.split('/').pop());
      if(r.method()==='POST'&&/^\/api\/(repairs|governance|vulns|desk|outcomes|supplements)\//.test(pathname)&&
          !/\/(query|detail)$/.test(pathname))errors.push('Unexpected write '+pathname);
    });
    await page.route('**/*',r=>{
      if(new URL(r.request().url()).origin===base)return r.continue();
      errors.push('Unexpected external request');
      return r.abort();
    });
    await page.addInitScript(()=>{
      window.copies=[];
      Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>window.copies.push(text)}});
      const fetchLocal=window.fetch;
      window.fetch=(url,options)=>{
        if(url==='/api/context_ai/ai')options.signal.addEventListener('abort',()=>window.stopped=true);
        return fetchLocal(url,options);
      };
    });
    const el=s=>page.locator(s).first(),tap=s=>el(s).click(),see=s=>el(s).waitFor({state:'visible'});
    const text=s=>el(s).innerText();
    const copy=async name=>{
      await tap('[data-cai='+name+']');
      await page.waitForFunction(n=>document.querySelector('[data-cai='+n+']')?.innerText.includes('已复制'),name);
      return page.evaluate(()=>window.copies.at(-1));
    };
    const open=async()=>{await tap('#tl-advisor');await see('.cai-brief')};
    const fits=async()=>assert.ok(await el('#cai-dialog').evaluate(dialog=>
      ['.cai-body','.cai-brief','.cai-draft','.cai-fields[open]'].every(s=>{
        const e=dialog.querySelector(s);
        return !e||e.scrollWidth<=e.clientWidth+1;
      })&&dialog.scrollHeight<=dialog.clientHeight+1&&dialog.scrollWidth<=dialog.clientWidth+1));
    await page.goto(base+'/#recurrences/detail/'+data.follow);
    await see('.gv-comparison');await open();
    assert.match(await text('.cai-label'),/复发记录.*疑似复发/);
    assert.match(await text('[data-fact=clue]'),/旧镜像.*无法确定根因/);
    assert.match(await text('[data-fact=human]'),/等待人工/);
    assert.match(await text('.cai-fields[open] [data-field=version]'),/1\.2\.1[\s\S]+1\.2\.0/);
    assert.equal(await page.locator('#cai-model').count(),0);
    assert.ok(await el('.cai-brief').evaluate(b=>[...b.querySelectorAll('.cai-fact,[data-field]')].every(
      r=>r.querySelectorAll('a[data-ref]').length>0)));
    assert.match(await copy('draft'),/复核意见草稿.*未提交[\s\S]+F1/);
    assert.match(await copy('copy'),new RegExp('#recurrences/detail/'+data.follow));
    await fits();
    await page.setViewportSize({width:360,height:690});await fits();
    await tap('[data-question="对照复测差异"]');
    await see('.cai-fields[open] [data-field=fixed_version]');await fits();
    await tap('.cai-fields[open] [data-field=fixed_version] [data-ref=R4]');
    await see('.rp-summary');
    assert.ok(page.url().endsWith('#repairs/detail/'+data.demo));
    assert.equal(calls.filter(c=>c==='preview'||c==='ai').length,0);
    console.log('Synthetic recurrence, field sources, draft, copy and 360px layout OK');

    await page.evaluate(async()=>{
      const {token}=await (await fetch('/api/bootstrap')).json();
      const result=await fetch('/api/mode',{method:'POST',headers:{'Content-Type':'application/json','X-TraceLens-Token':token},
        body:JSON.stringify({mode:'live'})});
      if(!result.ok)throw Error('Fixture mode switch failed');
    });
    await page.setViewportSize({width:1280,height:820});
    await page.goto(base+'/?fixture=brief#repairs/detail/'+data.order);
    await see('.rp-summary');await open();
    assert.match(await text('[data-fact=risk]'),/仍待人工复核/);
    assert.match(await text('[data-fact=evidence]'),/复测比对通过/);
    const draft=await text('.cai-draft p');
    const preview=async()=>{
      await el('#cai-model').selectOption('default');
      await tap('[data-cai=preview]');await see('#cai-packet');
      assert.doesNotMatch(await text('#cai-packet'),/PRIVATE|演练组件|合成复测|192\.0\.2|1\.0\.[12]|local/);
      assert.equal(await el('[data-cai=send]').isDisabled(),true);
    };
    await preview();await tap('[data-cai=back]');
    assert.equal(calls.filter(c=>c==='ai').length,0);
    await preview();
    let release,ready;
    const delayed=new Promise(resolve=>release=resolve),response=new Promise(resolve=>ready=resolve);
    await page.route(base+'/api/context_ai/ai',async route=>{
      const result=await route.fetch();
      ready(result.status());
      await delayed;
      await route.fulfill({response:result});
    },{times:1});
    await el('#cai-consent').check();
    await tap('[data-cai=send]');await see('[data-cai=stop]');
    assert.equal(await response,200);
    await tap('[data-cai=stop]');await page.waitForFunction(()=>window.stopped);
    release();
    await see('.cai-draft');
    assert.match(await text('.cai-error'),/已终止等待/);
    assert.equal(await text('.cai-draft p'),draft);
    assert.equal(await page.locator('.cai-suggestion').count(),0);
    assert.equal(await page.locator('#cai-consent').count(),0);
    await preview();await el('#cai-consent').check();await tap('[data-cai=send]');await see('.cai-suggestion');
    assert.equal(calls.filter(c=>c==='ai').length,2);
    assert.equal(await text('.cai-draft p'),draft);
    assert.match(await text('.cai-suggestion'),/引用已校验/);
    assert.doesNotMatch(await copy('draft'),/模型|PRIVATE|192\.0\.2|演练组件|单次核对/);
    console.log('Exact consent, aborted model fetch, fresh confirmation and separate local draft OK');

    const changed=read();
    server.stdin.write('change\n');
    assert.equal(await changed,'changed');
    await tap('[data-cai=copy]');await see('#cai-picker');
    assert.match(await text('.cai-error'),/依据已变化/);
    assert.equal(await page.locator('.cai-draft,.cai-suggestion').count(),0);
    assert.equal(await page.evaluate(()=>window.copies.length),1);
    await page.keyboard.press('Escape');await open();
    assert.match(await text('.cai-draft'),/补证请求草稿[\s\S]+原报告.*变化/);
    assert.doesNotMatch(await text('.cai-draft'),/未发现阻断项|填写关闭说明/);
    assert.deepEqual(errors,[]);
    done=true;
    console.log('Evidence recheck rejects stale copy, drops stale results and explains missing proof OK');
  }catch(error){
    if(page&&!page.isClosed())console.error(await page.evaluate(()=>({page:location.hash,
      status:document.querySelector('#cai-dialog')?.innerText.slice(0,480)})));
    throw error;
  }finally{
    if(server.exitCode===null)server.stdin.end(done?'ok\n':'stop\n');
    if(browser)await browser.close();
    const [code]=await ended;
    assert.equal(code,0);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
