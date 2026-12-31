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
  for(const width of [1440,768,390,360]){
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
