// Integrated attached-mode browser with actual local TLS-native mock and telemetry.
const assert=require("node:assert/strict"),path=require("node:path"),{spawn}=require("node:child_process"),readline=require("node:readline");
let chromium;
if(process.env.WDTT_PLAYWRIGHT_MODULE) ({chromium}=require(process.env.WDTT_PLAYWRIGHT_MODULE));
else { try{({chromium}=require("playwright"))}catch{({chromium}=require("playwright-core"))} }
async function fixture(){
 const python=process.env.WDTT_PYTHON||(process.platform==="win32"?"py":"python3");
 const args=(!process.env.WDTT_PYTHON&&process.platform==="win32"?["-3"]:[]).concat(["-I","-B",path.join(__dirname,"integrated_bulk_browser_fixture.py")]);
 const env=Object.fromEntries(["PATH","SystemRoot","WINDIR","COMSPEC","PATHEXT","LOCALAPPDATA","TEMP","TMP","USERPROFILE","HOME","PROGRAMFILES"].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
 const child=spawn(python,args,{cwd:__dirname,env,windowsHide:true,stdio:["pipe","pipe","pipe"]});child.stderr.resume();
 const lines=readline.createInterface({input:child.stdout}),queued=[],waiting=[];let ended=false;
 lines.on("line",line=>{let entry;try{entry=JSON.parse(line)}catch{entry={invalid:true}}if(waiting.length)waiting.shift()(entry);else queued.push(entry)});
 child.on("exit",()=>{ended=true;while(waiting.length)waiting.shift()({ended:true})});
 child.on("error",()=>{ended=true;while(waiting.length)waiting.shift()({ended:true})});
 async function next(){
  if(queued.length)return queued.shift();
  if(ended)throw Error("integrated fixture stopped");
  const reply=await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error("integrated fixture timeout")),15000);waiting.push(value=>{clearTimeout(timer);resolve(value)})});
  if(reply.ended||reply.invalid)throw Error("integrated fixture invalid");return reply;
 }
 async function stop(){if(!ended){child.stdin.end("stop\n");await Promise.race([new Promise(resolve=>child.once("exit",resolve)),new Promise(resolve=>setTimeout(resolve,3000))]);if(!ended)child.kill()}lines.close()}
 try{const first=await next();assert(Number.isInteger(first.port));return {origin:"http://127.0.0.1:"+first.port,async counts(){child.stdin.write("counts\n");const result=await next();assert.equal(result.ack,"counts");return result},stop}}
 catch(e){await stop();throw e}
}
async function run(){
 const service=await fixture();let browser;
 try{
  const launch={headless:true,args:["--disable-background-networking","--no-first-run","--disable-default-apps"]};if(process.env.WDTT_BROWSER_PATH)launch.executablePath=process.env.WDTT_BROWSER_PATH;
  browser=await chromium.launch(launch);
  const c=await browser.newContext({viewport:{width:390,height:844},locale:"ru-RU"}),p=await c.newPage(),errors=[],posts=[],external=[];
  p.setDefaultTimeout(15000);p.on("pageerror",e=>errors.push(e.name));p.on("request",r=>{if(r.method()==="POST"&&r.url().includes("/api/attached/users/"))posts.push(new URL(r.url()).pathname)});
  await p.route("**/*",route=>{if(new URL(route.request().url()).origin===service.origin)return route.continue();external.push("blocked");return route.abort()});
  p.on("dialog",d=>d.accept());
  await p.goto(service.origin+"/private/");await p.fill("[name=username]","admin");await p.fill("[name=password]","Panel-password-12345");await Promise.all([p.waitForNavigation(),p.click("button[type=submit]")]);
  await p.waitForFunction(()=>document.querySelector("#q-count")?.textContent?.trim()==="3");
  await p.waitForSelector("#q-telemetry:visible");assert.deepEqual(await p.locator("#q-telemetry-resources b").allTextContents(),["25%","50%","75%"]);
  // Actual WSGI attached capability groups, no fabricated host controls.
  assert.equal(await p.locator(".q-main-nav a").count(),5);
  for(const width of [1440,1024,768,390,360]){
    await p.setViewportSize({width,height:900});
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    if(process.env.WDTT_SCREENSHOT_DIR && [1440,390].includes(width)) await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"attached-overview-"+width+".png"),fullPage:true,animations:"disabled"});
    await p.locator('.q-quick-links a[href="#network"]').click();await p.waitForSelector("#q-network-page");
    assert(await p.isVisible("#q-route-plan"));assert(!await p.isVisible("#q-create"));
    assert.equal(await p.locator(".q-main-nav [aria-current=page]").getAttribute("href"),"#network");
    if(process.env.WDTT_SCREENSHOT_DIR && [1440,390].includes(width)) await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"attached-network-"+width+".png"),fullPage:true,animations:"disabled"});
    await p.locator('.q-main-nav a[href="#diagnostics"]').click();await p.waitForSelector("#q-telemetry:visible");
    assert(!await p.isVisible(".q-metrics"));assert(!await p.isVisible("#q-diagnostics-notice"));
    await p.locator('.q-main-nav a[href="#system"]').click();await p.waitForSelector("#q-system-page");
    assert.equal(await p.locator("#q-system-page button").count(),0);
    await p.locator("#q-theme").click();assert.equal(await p.locator("#q-theme").getAttribute("aria-pressed"),"true");
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    if(process.env.WDTT_SCREENSHOT_DIR && [1440,390].includes(width)) await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"attached-system-light-"+width+".png"),fullPage:true,animations:"disabled"});
    await p.locator("#q-theme").click();
    await p.locator('.q-main-nav a[href="#overview"]').click();await p.waitForSelector(".q-metrics");
  }
  assert.equal((await service.counts()).operations.length,0);
  await p.setViewportSize({width:390,height:844});
  // The actual attached preview stays visible alongside real telemetry and never calls the native admin.
  assert(await p.isVisible("#q-route-plan"));const nativeBefore=await service.counts();
  await p.click("#q-route-plan");await p.click("#q-route-check");await p.waitForFunction(()=>document.querySelector("#q-route-result").textContent.includes('"apply_available": false'));
  const draft=JSON.parse(await p.textContent("#q-route-result"));assert.equal(draft.mutates_host,false);assert.equal(draft.normalized.mode,"standalone");assert.equal(draft.config.inbounds[0].listen,"127.0.0.1");
  assert.deepEqual(await service.counts(),nativeBefore);assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  // Visual draft: actual strict WSGI endpoint, synthetic egress definitions only.
  const previewPosts=[],previewBytes=[];
  p.on("request",r=>{if(r.method()==="POST" && r.url().endsWith("/api/attached/sidecar/preview")){previewPosts.push(r.postDataJSON());previewBytes.push(Buffer.byteLength(r.postData(),"utf8"))}});
  const manifest=async()=>JSON.parse(await p.locator("#q-route-draft").inputValue());
  assert(await p.locator('[data-plan-preset="1"]').isDisabled());assert(await p.locator('[data-plan-preset="2"]').isDisabled());
  assert.equal(await p.locator('.q-route-editor button').filter({hasText:/Применить/}).count(),0);
  await p.locator('.q-route-new-egress').locator('..').locator('summary').click();
  async function addOutput(tag,kind,port){await p.fill("#q-route-egress-name",tag);await p.selectOption("#q-route-egress-kind",kind);await p.fill("#q-route-egress-port",String(port));await p.click("#q-route-add-egress")}
  await addOutput("temporary","socks",21082);await p.click('[data-plan-delete-egress="0"]');
  assert.equal(await p.evaluate(()=>document.activeElement.id),"q-route-default");
  await p.click('#q-route-add-rule');await p.click('[data-plan-rule="0"] [data-plan-delete-rule]');
  assert.equal(await p.evaluate(()=>document.activeElement.id),"q-route-add-rule");
  await addOutput("fi","socks",21080);await addOutput("us","http",21081);await addOutput("invalid-port","socks",21081);
  const feedback=p.locator('#q-route-egress-status');assert(await feedback.isVisible());assert((await feedback.textContent()).includes('Порты'));
  const feedbackBox=await feedback.boundingBox(),portBox=await p.locator('#q-route-egress-port').boundingBox();
  assert(feedbackBox && portBox && feedbackBox.y>=0 && feedbackBox.y+feedbackBox.height<=844 && feedbackBox.y>=portBox.y+portBox.height && feedbackBox.y-(portBox.y+portBox.height)<40);
  assert(!await p.locator('#q-route-validation').evaluate(n=>n.classList.contains('q-route-invalid')));
  if(process.env.WDTT_SCREENSHOT_DIR)await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,'routing-ux-egress-feedback-mobile.png'),animations:'disabled'});
  await addOutput("spare","socks",21082);assert(!await feedback.isVisible());await p.click('[data-plan-delete-egress="2"]');
  assert.equal(await p.evaluate(()=>document.activeElement.dataset.planDeleteEgress),"1");
  assert.deepEqual((await manifest()).egress,[{name:"fi",kind:"socks",port:21080},{name:"us",kind:"http",port:21081}]);
  await p.locator('.q-route-new-egress').locator('..').locator('summary').click();
  for(const i of [0,1,2])await p.click(`[data-plan-preset="${i}"]`);
  assert.deepEqual((await manifest()).rules.map(r=>r.egress),["direct","fi","us"]);
  await p.click('[data-plan-rule="2"] [data-plan-move="-1"]');await p.click('[data-plan-rule="1"] [data-plan-move="-1"]');
  assert.deepEqual((await manifest()).rules.map(r=>r.egress),["us","direct","fi"]);
  await p.click('[data-plan-delete-egress="0"]');assert.equal((await manifest()).egress.length,2);assert(await p.isVisible('#q-route-output-status'));
  await p.click('#q-route-check');await p.waitForSelector('#q-route-review:visible');
  assert(!await p.locator('#q-route-validation').evaluate(n=>n.classList.contains('q-route-invalid')));assert(!await p.isVisible('#q-route-output-status'));
  const previewBaseline=previewPosts.length;
  await p.click('#q-route-add-rule');assert(await p.isDisabled('#q-route-check'));
  const last=p.locator('[data-plan-rule="3"]');await last.locator('[data-plan-field="egress"]').selectOption("block");
  await last.locator('[data-plan-field="domains"]').fill("example.org");
  await last.locator('[data-plan-field="cidrs"]').fill("203.0.113.7/24");assert(await p.isDisabled('#q-route-check'));
  await p.evaluate(()=>document.querySelector('#q-route-check').dispatchEvent(new Event('click')));assert.equal(previewPosts.length,previewBaseline);
  await last.locator('[data-plan-field="cidrs"]').fill("203.0.113.7\n2001:db8::/32");
  assert.deepEqual((await manifest()).rules[3].cidrs,["203.0.113.7/32","2001:db8::/32"]);assert(!await p.isDisabled('#q-route-check'));
  await last.locator('[data-plan-field="domains"]').fill("gemini.google.com");assert(await p.isDisabled('#q-route-check'));
  await last.locator('[data-plan-field="domains"]').fill("example.org");
  await p.click('[data-plan-rule="3"] [data-plan-move="-1"]');assert.deepEqual((await manifest()).rules.map(r=>r.egress),["us","direct","block","fi"]);
  await p.click('#q-route-add-rule');await p.click('[data-plan-rule="4"] [data-plan-delete-rule]');assert.equal((await manifest()).rules.length,4);assert.equal(await p.evaluate(()=>document.activeElement.closest("[data-plan-rule]")?.dataset.planRule),"3");assert(await p.evaluate(()=>document.activeElement.hasAttribute("data-plan-delete-rule")));
  // Expert JSON import rejects duplicates, unknown keys and undefined exits, preserves optional fields and order.
  const beforeImport=await manifest();
  await p.locator('#q-route-import').locator('..').locator('..').locator('summary').click();
  for(const bad of [JSON.stringify({...beforeImport,unknown:"reject"}),JSON.stringify({...beforeImport,default:"missing"}),JSON.stringify(beforeImport).replace('"version":1','"version":1,"version":1'),JSON.stringify({...beforeImport,rules:[{egress:"direct",geoip:["ru\n"]}]}),JSON.stringify({...beforeImport,rules:[{egress:"direct",domains:["example.org\n"]}]})]) {
    await p.fill('#q-route-import',bad);await p.click('#q-route-import-button');assert.deepEqual(await manifest(),beforeImport);assert((await p.textContent('#q-route-import-status')).length>8);
  }
  await p.fill('#q-route-import',JSON.stringify(beforeImport));await p.click('#q-route-import-button');assert.deepEqual(await manifest(),beforeImport);
  await p.locator('#q-route-import').locator('..').locator('..').locator('summary').click();
  // The actual preview call serializes the form and returns exact compiler parity.
  await p.click('#q-route-check');await p.waitForSelector('#q-route-review:visible');
  const result=JSON.parse(await p.textContent('#q-route-result'));assert.deepEqual(previewPosts.slice(previewBaseline),[beforeImport]);
  const independent=await p.evaluate(async body=>{const base=document.querySelector('meta[name=base-path]').content,csrf=document.querySelector('meta[name=csrf-token]').content;return (await (await fetch(base+'api/attached/sidecar/preview',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)})).json()).result},beforeImport);
  assert.deepEqual(result,independent);assert.match(result.hash,/^[a-f0-9]{64}$/);
  assert.deepEqual(result.config.routing.rules.map(r=>r.outboundTag),["us","direct","block","block","fi","direct"]);
  assert.equal(result.config.routing.domainStrategy,"AsIs");assert.equal(result.apply_available,false);assert.equal(result.mutates_host,false);
  assert.deepEqual(await service.counts(),nativeBefore);assert.deepEqual(previewPosts.slice(previewBaseline),[beforeImport,beforeImport]);
  for(const width of [1440,1024,768,390,360]) {
    await p.setViewportSize({width,height:width===1440?1000:844});
    const dimensions=await p.locator('#q-modal').evaluate(dialog=>({overflow:dialog.scrollWidth>dialog.clientWidth+1,visible:dialog.getBoundingClientRect().width<=innerWidth}));
    assert.deepEqual(dimensions,{overflow:false,visible:true});
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    if(process.env.WDTT_SCREENSHOT_DIR&&width===1440) {
      await p.locator('#q-modal').evaluate(d=>d.scrollTop=0);await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,'routing-editor-overview-desktop.png'),animations:'disabled'});
      await p.locator('[data-plan-rule="2"] summary').click();await p.locator('[data-plan-rule="2"]').evaluate(d=>d.scrollIntoView({block:'start'}));
      await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,'routing-editor-desktop.png'),animations:'disabled'});
      await p.locator('[data-plan-rule="2"] summary').click();
    }
    if(process.env.WDTT_SCREENSHOT_DIR&&width===390) {await p.locator('#q-route-rules').evaluate(d=>d.scrollIntoView({block:'start'}));await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,'routing-editor-mobile.png'),animations:'disabled'});}
  }
  await p.setViewportSize({width:390,height:844});
  // Editing invalidates prior result; the draft survives closing, never touches any native records.
  await p.click('[data-plan-rule="0"] summary');await p.locator('[data-plan-rule="0"] [data-plan-field="domains"]').fill('gemini.google.com');
  assert.equal(await p.isVisible('#q-route-result-details'),false);assert.equal(await p.isVisible('#q-route-review'),false);
  assert.deepEqual(await service.counts(),nativeBefore);
  await p.click('#q-close');await p.click('#q-route-plan');assert.equal((await manifest()).rules.length,4);
  // An old response cannot repopulate the result after editing in flight.
  await p.click('[data-plan-rule="0"] summary');
  await p.route('**/api/attached/sidecar/preview',async route=>{
    const result=await route.fetch();await p.locator('[data-plan-rule="0"] [data-plan-field="domains"]').fill('gemini.google.com\nexample.net');await route.fulfill({response:result});
  },{times:1});
  await p.click('#q-route-check');await p.waitForSelector('#q-route-check:enabled');assert(!await p.isVisible('#q-route-review'));
  // Actual compact attached HTTP limit; pretty exported valid JSON must round-trip.
  const domainOfLength=(length,index)=>{
    const suffix=`.i${String(index).padStart(3,"0")}.test`,parts=[];let remaining=length-suffix.length;
    while(remaining>63){parts.push("a".repeat(62));remaining-=63;}
    return [...parts,"a".repeat(remaining)].join(".")+suffix;
  };
  function boundaryPlan(bytes){
    const domains=Array.from({length:64},(_,i)=>domainOfLength(250,i));
    const plan={version:1,mode:"standalone",listen_port:17890,default:"direct",egress:[],rules:[{egress:"direct",domains}]};
    domains.push(domainOfLength(bytes-Buffer.byteLength(JSON.stringify(plan),"utf8")-3,64));
    assert.equal(Buffer.byteLength(JSON.stringify(plan),"utf8"),bytes);return plan;
  }
  const limit=boundaryPlan(16384),overLimit=boundaryPlan(16385),draftBeforeBoundary=await manifest();
  const expertSummary=()=>p.locator('#q-route-import').locator('..').locator('..').locator('summary');
  async function importText(text){await p.fill('#q-route-import',text);await p.click('#q-route-import-button')}
  await expertSummary().click();
  for(const raw of [JSON.stringify(overLimit),JSON.stringify(draftBeforeBoundary).replace('"listen_port":17890','"listen_port":17890.0'),JSON.stringify(draftBeforeBoundary).replace('"listen_port":17890','"listen_port":1.789e4')]){
    await importText(raw);assert.deepEqual(await manifest(),draftBeforeBoundary);assert((await p.textContent('#q-route-import-status')).length>8);
  }
  const beforeBoundaryPosts=previewPosts.length;
  await importText(JSON.stringify(limit));assert.deepEqual(await manifest(),limit);
  const pretty=await p.locator('#q-route-draft').inputValue();assert(Buffer.byteLength(pretty,"utf8")>16384);
  await importText(pretty);assert.deepEqual(await manifest(),limit);assert(!await p.isDisabled('#q-route-check'));
  // Oversized manual draft validation disables preview and refuses even dispatched clicks.
  await p.click('[data-plan-rule="0"] summary');await p.locator('[data-plan-rule="0"] [data-plan-field="domains"]').fill(overLimit.rules[0].domains.join('\n'));
  assert(await p.isDisabled('#q-route-check'));await p.evaluate(()=>document.querySelector('#q-route-check').dispatchEvent(new Event('click')));assert.equal(previewPosts.length,beforeBoundaryPosts);
  await importText(pretty);await expertSummary().click();
  await p.click('#q-route-check');await p.waitForSelector('#q-route-review:visible');assert.equal(previewBytes.at(-1),16384);assert.deepEqual(previewPosts.at(-1),limit);
  const oversizedHTTP=await p.evaluate(async body=>{const base=document.querySelector('meta[name=base-path]').content,csrf=document.querySelector('meta[name=csrf-token]').content;return (await fetch(base+'api/attached/sidecar/preview',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)})).status},overLimit);
  assert.equal(oversizedHTTP,400);assert.equal(previewBytes.at(-1),16385);
  await expertSummary().click();await importText(JSON.stringify(draftBeforeBoundary));await expertSummary().click();
  // A previously successful preview ceases to be confirmation when management TTL expires.
  const expireClock=()=>p.evaluate(()=>{window.__routeClock=Date.now.bind(Date);Date.now=()=>window.__routeClock()+120001;document.dispatchEvent(new Event('visibilitychange'))});
  const restoreClock=()=>p.evaluate(()=>{Date.now=window.__routeClock;delete window.__routeClock});
  const assertExpired=async expected=>{
    await p.waitForSelector('#q-error:visible');assert(await p.isDisabled('#q-route-check'));
    assert(!await p.isVisible('#q-route-review'));assert(!await p.isVisible('#q-route-result-details'));assert.equal(await p.textContent('#q-route-result'),"");assert.equal(await p.textContent('#q-route-review'),"");
    assert((await p.textContent('#q-route-validation')).includes('повторно'));assert.deepEqual(await manifest(),expected);
    assert(await p.isVisible('#q-route-stale'));assert((await p.textContent('#q-route-stale')).includes('заблокировано'));
    assert(await p.locator('.q-route-editor').evaluate(editor=>[...editor.querySelectorAll('input,select,button')].every(control=>control.disabled)&&[...editor.querySelectorAll('textarea')].every(control=>control.readOnly)));
    assert(!await p.locator('#q-route-port').isEditable());assert(!await p.isDisabled('#q-close'));assert(!await p.isDisabled('#q-route-draft'));
  };
  async function refreshRouteDraft(expected){await restoreClock();await p.click('#q-close');await p.click('#q-refresh');await p.waitForSelector('#q-route-plan:visible');await p.click('#q-route-plan');assert.deepEqual(await manifest(),expected);assert(!await p.isVisible('#q-route-review'));assert(!await p.isVisible('#q-route-stale'));assert(await p.locator('#q-route-port').isEditable());assert.equal(await p.locator('#q-route-port').inputValue(),String(expected.listen_port))}
  await p.fill('#q-route-port','19123');const ttlDraft=await manifest();assert.equal(ttlDraft.listen_port,19123);
  await p.click('#q-route-check');await p.waitForSelector('#q-route-review:visible');await p.click('#q-route-result-details summary');
  // Input arrives after rights expire but before the timer callback: no phantom edit.
  await p.evaluate(()=>{window.__routeClock=Date.now.bind(Date);Date.now=()=>window.__routeClock()+120001;const port=document.querySelector('#q-route-port');port.value='19234';port.dispatchEvent(new Event('input',{bubbles:true}))});
  await assertExpired(ttlDraft);assert.equal(await p.locator('#q-route-port').inputValue(),"19123");const expiredPosts=previewPosts.length;
  if(process.env.WDTT_SCREENSHOT_DIR){await p.locator('#q-route-stale').evaluate(n=>n.scrollIntoView({block:'start'}));await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,'routing-ux-stale-mobile.png'),animations:'disabled'});}
  await p.evaluate(()=>document.querySelector('#q-route-check').dispatchEvent(new Event('click')));assert.equal(previewPosts.length,expiredPosts);
  await refreshRouteDraft(ttlDraft);await p.click('#q-route-check');await p.waitForSelector('#q-route-review:visible');
  await p.route('**/api/attached/sidecar/preview',async route=>{const upstream=await route.fetch();await expireClock();await route.fulfill({response:upstream})},{times:1});
  const expiredReceipt=p.waitForResponse(response=>response.url().endsWith('/api/attached/sidecar/preview'));
  await p.click('#q-route-check');await expiredReceipt;await assertExpired(ttlDraft);await refreshRouteDraft(ttlDraft);
  // Capability denial from a current overview also blocks programmatic clicks.
  await p.click('#q-close');
  await p.route('**/api/attached/overview',async route=>{const res=await route.fetch(),body=await res.json();body.result.deployment.capabilities.routing.preview=false;await route.fulfill({response:res,json:body})},{times:1});
  await p.click('#q-refresh');await p.waitForSelector('#q-refresh:enabled');assert(!await p.isVisible('#q-route-plan'));
  const blockedPreviewCount=previewPosts.length;
  await p.evaluate(()=>document.querySelector('#q-route-plan').dispatchEvent(new Event('click')));assert(!await p.locator('#q-modal').evaluate(d=>d.open));assert.equal(previewPosts.length,blockedPreviewCount);
  await p.click('#q-refresh');await p.waitForSelector('#q-route-plan:visible');await p.click('#q-route-plan');
  console.log('Visual Attached routing editor PASS: real compiler parity; all four selectors; rule add/delete/reorder; connector absence/referenced delete; invalid CIDR/duplicate/import; exact 16384/16385 HTTP boundary, integer import, pretty roundtrip, stale receipt/TTL/capability denial; 5 viewport widths; locked stale fields preserve draft, mobile inline errors, successful preview style, keyboard focus after both deletions; no native operations or Apply.');
  if(process.argv.includes("--routing-only")) {assert.deepEqual(errors,[]);assert.deepEqual(external,[]);assert.deepEqual(await service.counts(),nativeBefore);await c.close();return;}
  await p.click("#q-close");
  await p.click("a[href='#users']");await p.waitForSelector("#q-sort");
  await p.selectOption("#q-sort","total");await p.selectOption("#q-order","desc");assert((await p.locator(".q-row").first().textContent()).includes("Android"));
  const waitBatch=async n=>{await p.waitForFunction(n=>document.querySelector("#q-bulk-result").textContent.includes("подтверждено "+n+" из "+n),n);await p.waitForSelector("#q-refresh:enabled")};
  await p.check("#q-select-all");await p.selectOption("#q-bulk-action","unbind_device");await p.click("#q-bulk-apply");await waitBatch(2);
  assert.equal(await p.locator(".q-row .q-device-data").count(),3);
  for(const value of await p.locator(".q-row .q-device-data").allTextContents())assert(value.includes("0 /"));
  await p.click("#q-bulk-create");assert.equal(await p.getAttribute("[name=quantity]","max"),"7");await p.fill("[name=prefix]","Synthetic group");await p.fill("[name=quantity]","2");await p.fill("[name=days]","7");await p.fill("[name=max_devices]","2");await p.click("#q-content form button");await waitBatch(2);
  await p.waitForFunction(()=>document.querySelector("#q-count").textContent==="5");await p.fill("#q-search","Synthetic group");assert.equal(await p.locator(".q-row").count(),2);
  await p.check("#q-select-all");await p.selectOption("#q-bulk-action","deactivate");await p.click("#q-bulk-apply");await waitBatch(2);assert.deepEqual(await p.locator(".q-row .q-tag").allTextContents(),["Отключён","Отключён"]);
  await p.check("#q-select-all");await p.selectOption("#q-bulk-action","activate");await p.click("#q-bulk-apply");await waitBatch(2);assert.deepEqual(await p.locator(".q-row .q-tag").allTextContents(),["Включён","Включён"]);
  await p.check("#q-select-all");await p.selectOption("#q-bulk-action","delete");await p.click("#q-bulk-apply");await waitBatch(2);
  await p.waitForFunction(()=>document.querySelector("#q-count").textContent==="3");assert.equal(await p.locator(".q-row").count(),0);
  await p.fill("#q-search","");assert.equal(await p.locator(".q-row").count(),3);
  assert.deepEqual(posts.map(s=>s.split("/").at(-1)),["unbind-device","unbind-device","create","create","deactivate","deactivate","activate","activate","delete","delete"]);
  const native=await service.counts();
  assert.equal(native.users,3);assert.deepEqual(native.operations,["unbind-device","unbind-device","passwords","passwords","deactivate","deactivate","activate","activate","delete","delete"]);
  // A forward browser wall-clock jump must not widen a 30-day receipt into 31 days.
  // The actual WSGI/native fixture receives one synthetic create; we alter only its
  // receipt and advance the browser clock while that response is in transit.
  await p.route("**/api/attached/users/create",async route=>{
    const upstream=await route.fetch();const body=await upstream.json();
    body.result.expires_at+=86400;
    await p.evaluate(()=>{const original=Date.now.bind(Date);Date.now=()=>original()+86400000});
    await route.fulfill({response:upstream,json:body});
  });
  await p.click("#q-bulk-create");await p.fill("[name=prefix]","Clock jump");await p.fill("[name=quantity]","2");await p.fill("[name=days]","30");await p.fill("[name=max_devices]","2");await p.click("#q-content form button");
  await p.waitForFunction(()=>document.querySelector("#q-bulk-result").textContent.includes("0 из 2"));
  const afterClock=await service.counts();assert.equal(afterClock.users,4);assert.equal(afterClock.operations.length,native.operations.length+1);
  assert.equal(posts.filter(s=>s.endsWith("/create")).length,3);assert.equal(afterClock.operations.at(-1),"passwords");
  await p.reload();await p.waitForFunction(()=>document.querySelector("#q-count")?.textContent?.trim()==="4");
  await p.unroute("**/api/attached/users/create");
  // A correct expiry still needs an authoritative server Date. The synthetic
  // response intentionally omits it; the second write must not be sent.
  await p.route("**/api/attached/users/create",async route=>{
    const upstream=await route.fetch();const body=await upstream.json();
    await route.fulfill({status:200,contentType:"application/json",body:JSON.stringify(body),headers:{"cache-control":"no-store"}});
  });
  await p.click("#q-bulk-create");await p.fill("[name=prefix]","No server date");await p.fill("[name=quantity]","2");await p.fill("[name=days]","30");await p.fill("[name=max_devices]","2");await p.click("#q-content form button");
  await p.waitForFunction(()=>document.querySelector("#q-bulk-result").textContent.includes("0 из 2"));
  const afterNoDate=await service.counts();assert.equal(afterNoDate.users,5);assert.equal(afterNoDate.operations.length,afterClock.operations.length+1);
  await p.unroute("**/api/attached/users/create");await p.reload();await p.waitForFunction(()=>document.querySelector("#q-count")?.textContent?.trim()==="5");
  // An HTTP redirect after one write cannot certify the expiry and must never
  // follow/replay the operation. Only the local TLS-native mock is contacted.
  await p.route("**/api/attached/users/create",async route=>{
    const upstream=await route.fetch();await upstream.json();
    await route.fulfill({status:302,headers:{location:"/private/api/attached/users",date:new Date().toUTCString()}});
  });
  await p.click("#q-bulk-create");await p.fill("[name=prefix]","Redirect receipt");await p.fill("[name=quantity]","2");await p.fill("[name=days]","30");await p.fill("[name=max_devices]","2");await p.click("#q-content form button");
  await p.waitForFunction(()=>document.querySelector("#q-bulk-result").textContent.includes("0 из 2"));
  const afterRedirect=await service.counts();assert.equal(afterRedirect.users,6);assert.equal(afterRedirect.operations.length,afterNoDate.operations.length+1);
  await p.unroute("**/api/attached/users/create");await p.reload();await p.waitForFunction(()=>document.querySelector("#q-count")?.textContent?.trim()==="6");
  // Simulate a remote plain-HTTP origin by forwarding every synthetic browser
  // request to the same loopback WSGI fixture. No network request reaches the
  // fake host. The insecure browser must stop before even the first mutation.
  const insecure=await browser.newContext({viewport:{width:390,height:844},locale:"ru-RU"});const remote=await insecure.newPage();
  const fakeOrigin="http://192.0.2.1"; const remoteApiRequests=[]; // TEST-NET-1; all requests intercepted, no actual connection
  // Transplant only the synthetic local fixture's already established session;
  // no external login or credentials are used.
  for(const cookie of await c.cookies()) await insecure.addCookies([{name:cookie.name,value:cookie.value,url:fakeOrigin+"/private/",httpOnly:cookie.httpOnly,secure:false,sameSite:cookie.sameSite}]);
  await remote.route("**/*",async route=>{
    const incoming=new URL(route.request().url());
    if(incoming.origin!==fakeOrigin)return route.abort();
    if(incoming.pathname.includes("/api/attached/")){remoteApiRequests.push(incoming.pathname);return route.abort()}
    const upstream=await route.fetch({url:service.origin+incoming.pathname+incoming.search,maxRedirects:0,headers:{...route.request().headers(),host:new URL(service.origin).host}});
    if(incoming.pathname.endsWith("/static/app.js")){
      // Test-only exposure of the actual request function, never in shipped JS.
      const js=await upstream.text();const marker="  function attachedPanel(config) {";assert(js.includes(marker));
      await route.fulfill({response:upstream,body:js.replace(marker,"  window.__testAttachedRequest = attachedRequest;\n"+marker)});
    } else await route.fulfill({response:upstream});
  });
  remote.on("dialog",d=>d.accept());
  await remote.goto(fakeOrigin+"/private/");
  await remote.waitForFunction(()=>typeof window.__testAttachedRequest==="function");assert.equal(await remote.evaluate(()=>window.isSecureContext),false);
  await remote.waitForFunction(()=>document.querySelector("#mode-pending p").textContent.includes("HTTPS"));
  const blocked=await remote.evaluate(async()=>{
    const calls=[["capabilities"],["overview"],["users"],["telemetry"],["users/profile",{id:"a".repeat(64)}],["sidecar/preview",{mode:"standalone"}],["users/create",{days:30},{startMono:performance.now()}],["managed/capabilities",undefined,null,12000],["managed/current",undefined,null,12000],["managed/preview",{plan:{default:"direct",rules:[]}},null,12000],["managed/rollback-preview",undefined,null,12000],["managed/apply",{approve:true},null,45000],["managed/rollback",{approve:true},null,45000]];
    return Promise.all(calls.map(async args=>{try{await window.__testAttachedRequest(...args);return false}catch(e){return e.message==="Untrusted attached origin"}}));
  });
  assert(blocked.every(Boolean));assert.deepEqual(remoteApiRequests,[]);assert.deepEqual(await service.counts(),afterRedirect);await insecure.close();
  await p.click("a[href='#overview']");await p.waitForSelector("#q-telemetry:visible");assert.deepEqual(await p.locator("#q-telemetry-resources b").allTextContents(),["25%","50%","75%"]);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);assert(!(await p.content()).includes("SYNTHETIC-DEMO")&&!(await p.content()).includes("SYNTHETIC-diag-shared"));
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log("Integrated WSGI+TLS-native bulk and optional telemetry PASS: 10 confirmed synthetic writes, false expiry, missing Date and redirect each pause after one request; remote HTTP blocks all authenticated GET/preview/profile/mutation + managed controller requests before fetch; no overflow/external/page errors.");
  await c.close();
 }finally{if(browser)await browser.close();await service.stop()}
}
run().catch(e=>{console.error(e.message);process.exitCode=1});
