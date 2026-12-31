// Real browser + actual WSGI auth; synthetic local native/status fixture.
// Run with Node >=18, playwright or playwright-core, and a local Chromium.
// Optional WDTT_PLAYWRIGHT_MODULE and WDTT_BROWSER_PATH are local test paths.
const assert=require("node:assert/strict");
const path=require("node:path");
const {spawn}=require("node:child_process");
const readline=require("node:readline");
let chromium;
if(process.env.WDTT_PLAYWRIGHT_MODULE) ({chromium}=require(process.env.WDTT_PLAYWRIGHT_MODULE));
else { try{({chromium}=require("playwright"))}catch{({chromium}=require("playwright-core"))} }

async function fixture(stock=false){
  const python=process.env.WDTT_PYTHON || (process.platform==="win32"?"py":"python3");
  const args=(!process.env.WDTT_PYTHON && process.platform==="win32"?["-3"]:[])
     .concat(["-I","-B",path.join(__dirname,"telemetry_browser_fixture.py")],stock?["--stock"]:[]);
  const env=Object.fromEntries(["PATH","SystemRoot","WINDIR","COMSPEC","PATHEXT","LOCALAPPDATA","TEMP","TMP","USERPROFILE","HOME","PROGRAMFILES"]
     .filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
  const child=spawn(python,args,{cwd:__dirname,env,windowsHide:true,stdio:["pipe","pipe","pipe"]});
  const line=readline.createInterface({input:child.stdout});
  const queued=[],waiting=[];
  let ended=false;
  line.on("line",value=>{let entry;try{entry=JSON.parse(value)}catch{entry={invalid:true}}
    if(waiting.length)waiting.shift()(entry);else queued.push(entry)});
  child.stderr.resume(); // No raw fixture/request contents printed.
  child.on("exit",()=>{ended=true;while(waiting.length)waiting.shift()({ended:true})});
  child.on("error",()=>{ended=true;while(waiting.length)waiting.shift()({ended:true})});
  async function next(){
    if(queued.length)return queued.shift();
    if(ended)throw Error("fixture exited");
    const result=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(Error("fixture timeout")),12000);
      waiting.push(value=>{clearTimeout(timer);resolve(value)});
    });
    if(result.ended||result.invalid)throw Error("fixture stopped or invalid");
    return result;
  }
  const startup=await next();
  assert(Number.isInteger(startup.port));
  return {origin:"http://127.0.0.1:"+startup.port,
          async command(cmd){child.stdin.write(cmd+"\n");const r=await next();assert.equal(r.ack,cmd);return r;},
          async stop(){
            if(!ended){child.stdin.end("stop\n");
              await Promise.race([new Promise(resolve=>child.once("exit",resolve)),new Promise(resolve=>setTimeout(resolve,3000))]);
              if(!ended)child.kill();
            }
            line.close();
          }};
}

async function startPage(browser,service){
  const context=await browser.newContext({locale:"ru-RU",viewport:{width:1440,height:960}});
  const page=await context.newPage(); page.setDefaultTimeout(9000);
  const routes=[],errors=[],external=[];
  page.on("pageerror",error=>errors.push(error.name));
  page.on("request",r=>{const u=new URL(r.url());if(u.origin===service.origin)
    routes.push({path:u.pathname,method:r.method()})});
  await page.route("**/*",route=>{
    const u=new URL(route.request().url());
    if(u.origin===service.origin)return route.continue();
    external.push("blocked");return route.abort();
  });
  await page.goto(service.origin+"/qa/");
  await page.fill("[name=username]","qa");
  await page.fill("[name=password]","Browser-telemetry-qa-password");
  await page.click("button[type=submit]");
  await page.waitForSelector("#q-api.q-ok");
  return {context,page,routes,errors,external};
}

async function run(){
  const launch={headless:true,args:["--disable-background-networking","--no-first-run","--disable-sync","--disable-default-apps"]};
  if(process.env.WDTT_BROWSER_PATH) launch.executablePath=process.env.WDTT_BROWSER_PATH;
  const browser=await chromium.launch(launch);
  let service;
  try{
    service=await fixture(true);
    let {context,page,routes,errors,external}=await startPage(browser,service);
    assert(await page.locator("#q-telemetry").isHidden(),"stock telemetry must remain hidden");
    assert(await page.locator("#q-network-placeholder").isVisible(),"stock scheme unchanged");
    assert(!routes.some(r=>r.path.endsWith("/telemetry")),"no stock telemetry polling");
    assert.equal(errors.length,0); assert.equal(external.length,0);
    await context.close(); await service.stop(); service=undefined;

    service=await fixture(false);
    ({context,page,routes,errors,external}=await startPage(browser,service));
    await page.waitForSelector("#q-telemetry");
    assert.equal(await page.locator("#q-telemetry-state").textContent(),"Снимок получен");
    assert(await page.locator("#q-network-placeholder").isHidden(),"observed view replaces hypothetical scheme");
    assert.equal(await page.locator("#q-telemetry-scope").textContent(),"Ресурсы хоста");
    assert.deepEqual(await page.locator("#q-telemetry-resources b").allTextContents(),["25%","50%","75%"]);
    assert.equal(await page.locator("#q-telemetry-resources progress").count(),3);
    const egressDetails=page.locator("#q-telemetry-egress"), routeDetails=page.locator("#q-telemetry-routes");
    assert(!(await egressDetails.evaluate(e=>e.open)) && !(await routeDetails.evaluate(e=>e.open)));
    assert(await page.locator("#q-telemetry-egress-list").isHidden());
    assert(await page.locator("#q-telemetry-route-list").isHidden());
    assert.equal(await page.textContent("#q-telemetry-egress-summary"),"Всего 3 · Успешно 1 · Ошибки 1 · Нет данных 1");
    assert.equal(await page.textContent("#q-telemetry-route-summary"),"Всего 1 · Основной 0 · Резерв 1 · Нет выхода 0 · Нет данных 0");
    for(const width of [1440,390]){
      await page.setViewportSize({width,height:900});
      const collapsedHeight=await egressDetails.evaluate(e=>e.getBoundingClientRect().height);
      await egressDetails.locator("summary").click();
      assert(await egressDetails.evaluate(e=>e.open));assert(await page.locator("#q-telemetry-egress-list").isVisible());
      assert((await egressDetails.evaluate(e=>e.getBoundingClientRect().height))>collapsedHeight);
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
      await egressDetails.locator("summary").click();
    }
    await egressDetails.locator("summary").click();
    const pollBefore=routes.filter(r=>r.path.includes("/attached/overview")).length;
    await page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
    await page.waitForFunction(()=>!document.querySelector("#q-refresh").disabled);
    await page.waitForLoadState("networkidle");
    assert(routes.filter(r=>r.path.includes("/attached/overview")).length>pollBefore);
    assert(await egressDetails.evaluate(e=>e.open));assert(!(await routeDetails.evaluate(e=>e.open)));
    await egressDetails.locator("summary").click();
    await routeDetails.locator("summary").focus();
    await page.keyboard.press("Enter");
    assert(await routeDetails.evaluate(e=>e.open));assert(await page.locator("#q-telemetry-route-list").isVisible());
    await routeDetails.locator("summary").click();
    const egress=await page.locator("#q-telemetry-egress-list").textContent();
    assert(egress.includes("34,5 мс") && egress.includes("Только соединитель") && egress.includes("Нет данных"));
    const route=await page.locator("#q-telemetry-route-list b").textContent();
    assert.equal(route,"Резерв — Fixture backup");
    assert((await page.locator("#q-telemetry-time").textContent()).startsWith("Снимок:"));
    assert.equal(await page.locator("#q-telemetry button,#q-telemetry input,#q-telemetry a").count(),0);
    assert(!(await page.content()).includes("QA_BROWSER_PROFILE_SECRET_NEVER_IN_TELEMETRY"));
    for(const width of [1440,390,360]){
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,"horizontal overflow "+width);
    }
    // A malformed current deployment cannot report confirmed observations or retain polling rights.
    await page.route("**/attached/overview",async route=>{
      const response=await route.fetch(), data=await response.json();
      data.result.deployment.mode="legacy";
      await route.fulfill({response,json:data});
    },{times:1});
    await page.click("#q-refresh");
    await page.waitForSelector("#q-error");
    assert.equal(await page.locator("#q-telemetry-state").textContent(),"Нет данных");
    assert.deepEqual(await page.locator("#q-telemetry-resources b").allTextContents(),["Нет данных","Нет данных","Нет данных"]);
    assert(!await page.locator("#q-create").isVisible());
    const blockedReads=routes.filter(r=>r.path.includes("/api/")).length;
    await page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
    await page.waitForLoadState("networkidle");
    assert.equal(routes.filter(r=>r.path.includes("/api/")).length,blockedReads,"malformed envelope pauses independent polling");
    await page.click("#q-refresh");
    await page.waitForSelector("#q-api.q-ok");
    assert.equal(await page.locator("#q-telemetry-state").textContent(),"Снимок получен");

    // Per-observation remaining age is only five seconds, below the
    // normal 30s polling interval. The local deadline must clear values
    // without an additional server call, while the top-level bundle is fresh.
    await service.command("near-expiry");
    await page.click("#q-refresh");
    await page.waitForSelector("#q-refresh:enabled");
    assert.equal(await page.locator("#q-telemetry-state").textContent(),"Снимок получен");
    assert.equal(await page.locator("#q-telemetry-resources progress").count(),3);
    const deadlineRequests=routes.length;
    await page.waitForFunction(()=>document.querySelectorAll("#q-telemetry-resources progress").length===0,{},{timeout:7000});
    assert.equal(await page.locator("#q-telemetry-state").textContent(),"Снимок получен");
    assert.equal(await page.locator("#q-telemetry-route-list b").textContent(),"Устарело");
    assert(!(await page.locator("#q-telemetry-egress-list").textContent()).includes("34,5 мс"));
    assert.equal(routes.length,deadlineRequests,"expiry must not wait for/prompt network polling");
    assert((await page.textContent("#q-telemetry-egress-summary")).includes("Успешно 0"));
    assert((await page.textContent("#q-telemetry-egress-summary")).includes("Ошибки 0"));
    assert((await page.textContent("#q-telemetry-egress-summary")).includes("Устарело"));
    assert(await page.locator("#q-telemetry-egress-list").isHidden());

    await service.command("stale");
    await page.click("#q-refresh");
    await page.waitForFunction(()=>document.querySelector("#q-telemetry-state").textContent==="Снимок устарел");
    assert.deepEqual(await page.locator("#q-telemetry-resources b").allTextContents(),["Нет данных","Нет данных","Нет данных"]);
    assert.equal(await page.locator("#q-telemetry-resources progress").count(),0);
    assert(!(await page.locator("#q-telemetry-egress-list").textContent()).includes("34,5 мс"));
    assert.equal(await page.locator("#q-telemetry-route-list b").textContent(),"Устарело");

    await service.command("fresh");
    await service.command("native-down");
    await page.click("#q-refresh");
    await page.waitForSelector("#q-error");
    assert.equal(await page.locator("#q-telemetry-state").textContent(),"Снимок получен");
    assert.deepEqual(await page.locator("#q-telemetry-resources b").allTextContents(),["25%","50%","75%"]);
    const before=await service.command("stale");
    // Simulate return to visible page: native is paused, only local telemetry GET.
    await page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
    await page.waitForFunction(()=>document.querySelector("#q-telemetry-state").textContent==="Снимок устарел");
    assert(routes.some(r=>r.path.endsWith("/attached/telemetry") && r.method==="GET"));
    const after=await service.command("fresh");
    assert.equal(after.native_reads,before.native_reads,"independent telemetry must not request native API");
    assert.equal(routes.filter(r=>r.method==="POST"&&r.path.includes("/api/")).length,0,"no API mutations");
    assert.equal(routes.filter(r=>r.path.includes("/api/")&&!r.path.includes("/api/attached/")).length,0);
    assert.equal(external.length,0);assert.equal(errors.length,0);
    await context.close();
    console.log(JSON.stringify({passed:true,stock_unchanged:true,real_wsgi_fixture:true,
      viewports:[1440,390,360],disclosure_default_closed:true,disclosure_poll_preserved:true,summary_expiry:true,host_metrics:true,selector_fallback:true,stale_nulls:true,local_deadline_without_poll:true,
      native_failure_independent_poll:true,malformed_envelope_fail_closed:true,api_mutations:0,external_requests:0,page_errors:0}));
  }finally{if(service)await service.stop();await browser.close()}
}
run().catch(error=>{console.error(error.message);process.exitCode=1});
