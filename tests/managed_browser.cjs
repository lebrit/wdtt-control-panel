// Real local browser + legacy WSGI route-plan preview, synthetic admin only.
const assert=require("node:assert/strict"), path=require("node:path"), {spawn}=require("node:child_process"), readline=require("node:readline");
let chromium;
if(process.env.WDTT_PLAYWRIGHT_MODULE) ({chromium}=require(process.env.WDTT_PLAYWRIGHT_MODULE));
else { try{({chromium}=require("playwright"))}catch{({chromium}=require("playwright-core"))} }

async function fixture(){
  const python=process.env.WDTT_PYTHON||(process.platform==="win32"?"py":"python3");
  const args=(!process.env.WDTT_PYTHON&&process.platform==="win32"?["-3"]:[]).concat(["-I","-B",path.join(__dirname,"managed_browser_fixture.py")]);
  const env=Object.fromEntries(["PATH","SystemRoot","WINDIR","COMSPEC","PATHEXT","LOCALAPPDATA","TEMP","TMP","USERPROFILE","HOME","PROGRAMFILES"].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
  const child=spawn(python,args,{cwd:__dirname,env,windowsHide:true,stdio:["pipe","pipe","pipe"]});
  child.stderr.resume();
  const lines=readline.createInterface({input:child.stdout});
  let ended=false;child.once("exit",()=>{ended=true});
  async function stop(){
    if(!ended){child.stdin.end("stop\n");await Promise.race([new Promise(resolve=>child.once("exit",resolve)),new Promise(resolve=>setTimeout(resolve,3000))]);if(!ended)child.kill()}
    lines.close();
  }
  try{
    const reply=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(Error("managed fixture timeout")),12000);
      lines.once("line",line=>{clearTimeout(timer);try{resolve(JSON.parse(line))}catch{reject(Error("managed fixture output invalid"))}});
      child.once("error",()=>{clearTimeout(timer);reject(Error("managed fixture failed"))});
      child.once("exit",()=>{clearTimeout(timer);reject(Error("managed fixture exited"))});
    });
    assert(Number.isInteger(reply.port));
    return {origin:"http://127.0.0.1:"+reply.port,stop};
  }catch(error){await stop();throw error}
}

async function settle(page){
  await page.evaluate(async()=>{await document.fonts.ready;await Promise.allSettled(document.getAnimations().filter(a=>a instanceof CSSTransition).map(a=>a.finished));});
}

async function run(){
 const launch={headless:true,args:["--disable-background-networking","--no-first-run","--disable-default-apps"]};
 if(process.env.WDTT_BROWSER_PATH)launch.executablePath=process.env.WDTT_BROWSER_PATH;
 const service=await fixture();let browser;
 try{
  browser=await chromium.launch(launch);
  for(const width of [1440,768,390,360]){
   const context=await browser.newContext({viewport:{width,height:900}}),page=await context.newPage(),apiPosts=[],errors=[],external=[];
   page.setDefaultTimeout(15000);page.on("pageerror",error=>errors.push(error.name));
   page.on("request",r=>{if(r.method()==="POST"&&new URL(r.url()).pathname.includes("/api/"))apiPosts.push(new URL(r.url()).pathname)});
   await page.route("**/*",route=>{if(new URL(route.request().url()).origin===service.origin)return route.continue();external.push("blocked");return route.abort()});
   await page.goto(service.origin+"/private-panel-path/");
   await page.fill("[name=username]","admin");await page.fill("[name=password]","Panel-password-12345");
   await Promise.all([page.waitForNavigation(),page.click("button[type=submit]")]);
   await page.waitForSelector("#service-dot.ok");
   assert.equal(await page.locator(".legacy-main-nav .nav-item").count(),5);
   assert.equal(await page.locator(".legacy-main-nav [aria-current=page]").getAttribute("data-tab"),"dashboard");
   await page.waitForLoadState("networkidle");
   if(process.env.WDTT_SCREENSHOT_DIR && [1440,390].includes(width)) await page.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"standalone-overview-"+width+".png"),fullPage:true,animations:"disabled"});
   await page.locator('.legacy-quick-links a[href="#network/routing"]').click();await page.waitForSelector("#tab-xray.active");
   assert.equal(await page.locator(".legacy-main-nav [aria-current=page]").getAttribute("data-tab"),"xray");
   assert.equal(await page.locator(".section-jumps [aria-current=location]").getAttribute("href"),"#network/routing");
   await settle(page);
   const preview=page.locator("#managed-plan-preview");
   const plan={version:1,mode:"standalone",listen_port:17890,default:"direct",egress:[{name:"edge-a",kind:"socks",port:18001},{name:"cloud",kind:"warp",port:40000}],rules:[{egress:"edge-a",domains:["example.org"],cidrs:["203.0.113.0/24"]},{egress:"cloud",domains:["example.net"]}]};
   await page.fill("#managed-plan-json",JSON.stringify(plan));await preview.scrollIntoViewIfNeeded();
   const [valid]=await Promise.all([page.waitForResponse(r=>r.url().endsWith("/api/xray/route-plan")),preview.click()]);
   assert.equal(valid.status(),200);
   await page.waitForFunction(()=>document.querySelector("#managed-plan-result").value.length>0);
   const result=JSON.parse(await page.inputValue("#managed-plan-result"));
   assert.equal(result.mutates_host,false);assert.equal(result.normalized.mode,"standalone");assert.equal(result.xray_preview.inbounds[0].listen,"127.0.0.1");
   assert.deepEqual(result.xray_preview.routing.rules.map(r=>r.outboundTag),["edge-a","edge-a","cloud","direct"]);
   await page.fill("#managed-plan-json",'{"version":1,"mode":"attached"}');await preview.scrollIntoViewIfNeeded();
   const [invalid]=await Promise.all([page.waitForResponse(r=>r.url().endsWith("/api/xray/route-plan")),preview.click()]);
   assert.equal(invalid.status(),400);
   await page.waitForFunction(()=>document.querySelector("#managed-plan-status").textContent.includes("отклонён"));
   assert.equal(await page.inputValue("#managed-plan-result"),"");
   assert.equal(apiPosts.length,2);assert(apiPosts.every(x=>x.endsWith("/api/xray/route-plan")));
   // Actual WSGI routes, synthetic helper: review -> explicit confirmation -> apply.
   assert(await page.isDisabled("#apply-xray-rules"));
   await page.click("#add-xray-friendly-rule");await page.fill("#xray-rule-name","Synthetic rule");
   await page.fill("#xray-rule-domains","example.org");await page.locator("#xray-rule-form button[type=submit]").click();
   const beforeReview=apiPosts.length;
   const [review]=await Promise.all([page.waitForResponse(r=>r.url().endsWith("/api/xray/routes/preview")),page.click("#preview-xray-rules")]);
   assert.equal(review.status(),200);await page.waitForSelector("#apply-xray-rules:enabled");console.log("route review rendered",width);
   assert((await page.textContent("#xray-route-review")).includes("Synthetic rule"));assert.equal(apiPosts.length,beforeReview+1);
   // Cancelling never applies. Then confirm only the reviewed draft.
   page.once("dialog",d=>d.dismiss());await page.click("#apply-xray-rules");assert.equal(apiPosts.length,beforeReview+1);
   page.once("dialog",d=>d.accept());
   let releaseApply, signalApply;const holdApply=new Promise(r=>releaseApply=r),enteredApply=new Promise(r=>signalApply=r);
   await page.route("**/api/xray/save",async route=>{signalApply();await holdApply;await route.continue()},{times:1});
   const applyResponse=page.waitForResponse(r=>r.url().endsWith("/api/xray/save"));
   await page.click("#apply-xray-rules");await enteredApply;
   assert(await page.isDisabled("#apply-xray-rules"));assert(await page.isDisabled("#preview-xray-rules"));assert(await page.isDisabled("#save-xray-geo"));
   await page.evaluate(()=>document.querySelector("#preview-xray-rules").dispatchEvent(new Event("click")));
   assert.equal(apiPosts.length,beforeReview+2);
   releaseApply();const apply=await applyResponse;
   assert.equal(apply.status(),200);await page.waitForSelector("#preview-xray-rules:enabled");await page.waitForLoadState("networkidle");console.log("route apply confirmation",width);
   const [rollbackReview]=await Promise.all([page.waitForResponse(r=>r.url().endsWith("/api/xray/routes/preview")),page.click("#preview-xray-rollback")]);
   assert.equal(rollbackReview.status(),200);await page.waitForSelector("#apply-xray-rules:enabled");console.log("rollback review rendered",width);
   await page.selectOption("#xray-geo-source","community");await page.selectOption("#xray-geofile-interval","1d");await page.check("#xray-geo-auto");
   const beforeGeo=apiPosts.length;
   page.once("dialog",d=>d.dismiss());await page.click("#save-xray-geo");assert.equal(apiPosts.length,beforeGeo);
   page.once("dialog",d=>d.accept());const [geo]=await Promise.all([page.waitForResponse(r=>r.url().endsWith("/api/xray/geofiles/settings")),page.click("#save-xray-geo")]);
   assert.equal(geo.status(),200);
   assert.deepEqual(apiPosts.slice(2).map(p=>p.split("/api/").at(-1)),["xray/routes/preview","xray/save","xray/routes/preview","xray/geofiles/settings"]);
   await settle(page);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,"horizontal overflow "+width);
   if(process.env.WDTT_SCREENSHOT_DIR && [1440,390].includes(width)) await page.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"standalone-network-"+width+".png"),fullPage:true,animations:"disabled"});
   const beforeNav=apiPosts.length;
   await page.locator(".legacy-main-nav [data-tab=logs]").focus();await page.keyboard.press("Enter");
   await page.waitForSelector("#tab-logs.active");assert.equal(await page.textContent("#diagnostic-cpu"),"18.4%");
   await page.locator('a[href="#diagnostics/events"]').click();await page.waitForSelector("#diagnostics-events");
   assert.equal(await page.locator(".legacy-main-nav [aria-current=page]").getAttribute("data-tab"),"logs");
   await page.locator(".legacy-main-nav [data-tab=system]").click();await page.waitForSelector("#tab-system.active");
   await page.locator('#tab-system a[href="#system/backups"]').click();await page.waitForSelector("#system-backups");
   assert(await page.isVisible("#create-full-backup"));
   await page.locator("#theme-toggle").click();assert(await page.locator("body").evaluate(b=>b.classList.contains("light-theme")));
   await settle(page);assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,"light overflow "+width);
   await page.evaluate(()=>location.hash="network/geo");await page.waitForSelector("#tab-xray.active");
   assert(await page.isVisible("#network-geo"));await page.waitForLoadState("networkidle");
   assert.equal(apiPosts.length,beforeNav,"navigation cannot dispatch host mutations");
   if(process.env.WDTT_SCREENSHOT_DIR && [1440,390].includes(width)) await page.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"standalone-network-light-"+width+".png"),fullPage:true,animations:"disabled"});
   assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
   console.log("Integrated legacy WSGI route-plan and grouped navigation PASS",width,"no host/helper mutations");
   await context.close();
  }
 }finally{if(browser)await browser.close();await service.stop()}
}
run().catch(error=>{console.error(error.stack);process.exitCode=1});
