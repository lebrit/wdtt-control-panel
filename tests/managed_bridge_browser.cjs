// Actual local WSGI+TLS-native API, synthetic managed controller only.
const assert=require("node:assert/strict"),path=require("node:path"),{spawn}=require("node:child_process"),readline=require("node:readline");
let chromium;if(process.env.WDTT_PLAYWRIGHT_MODULE)({chromium}=require(process.env.WDTT_PLAYWRIGHT_MODULE));else{try{({chromium}=require("playwright"))}catch{({chromium}=require("playwright-core"))}}
const PLAN_B={default:"block",rules:[{egress:"direct",domains:["example.org"],cidrs:[]}]};
async function fixture(){
 const python=process.env.WDTT_PYTHON||(process.platform==="win32"?"py":"python3");
 const args=(!process.env.WDTT_PYTHON&&process.platform==="win32"?["-3"]:[]).concat(["-I","-B",path.join(__dirname,"managed_bridge_browser_fixture.py")]);
 const env=Object.fromEntries(["PATH","SystemRoot","WINDIR","COMSPEC","PATHEXT","LOCALAPPDATA","TEMP","TMP","USERPROFILE","HOME","PROGRAMFILES"].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
 const child=spawn(python,args,{cwd:__dirname,env,windowsHide:true,stdio:["pipe","pipe","pipe"]});child.stderr.resume();
 const lines=readline.createInterface({input:child.stdout}),queued=[],waiting=[];let ended=false;
 lines.on("line",line=>{let entry;try{entry=JSON.parse(line)}catch{entry={invalid:true}}if(waiting.length)waiting.shift()(entry);else queued.push(entry)});
 child.on("exit",()=>{ended=true;while(waiting.length)waiting.shift()({ended:true})});
 async function next(){if(queued.length)return queued.shift();if(ended)throw Error("fixture stopped");const result=await new Promise((resolve,reject)=>{const t=setTimeout(()=>reject(Error("fixture timeout")),15000);waiting.push(v=>{clearTimeout(t);resolve(v)})});if(result.ended||result.invalid)throw Error("invalid fixture");return result}
 async function stop(){if(!ended){child.stdin.end("stop\n");await Promise.race([new Promise(r=>child.once("exit",r)),new Promise(r=>setTimeout(r,3000))]);if(!ended)child.kill()}lines.close()}
 try{const first=await next();assert(Number.isInteger(first.port));return {origin:"http://127.0.0.1:"+first.port,async command(cmd){child.stdin.write(cmd+"\n");const result=await next();assert.equal(result.ack,cmd);return result},stop}}catch(e){await stop();throw e}
}
async function run(){
 const service=await fixture();let browser;
 try{
  const opts={headless:true,args:["--disable-background-networking","--no-first-run"]};if(process.env.WDTT_BROWSER_PATH)opts.executablePath=process.env.WDTT_BROWSER_PATH;
  browser=await chromium.launch(opts);const p=await browser.newPage({viewport:{width:390,height:844},locale:"ru-RU"}),errors=[],external=[];
  p.setDefaultTimeout(15000);p.on("pageerror",e=>errors.push(e.name));
  await p.route("**/*",route=>{if(new URL(route.request().url()).origin===service.origin)return route.continue();external.push("blocked");return route.abort()});
  await p.goto(service.origin+"/private/");await p.fill("[name=username]","admin");await p.fill("[name=password]","Panel-password-12345");await Promise.all([p.waitForNavigation(),p.click("button[type=submit]")]);
  await p.waitForSelector("#q-api.q-ok");await p.click('.q-main-nav a[href="#network"]');await p.waitForSelector("#q-managed-preview:enabled");
  assert(!await p.isVisible("#q-route-plan"),"no duplicate planner with live managed workspace");
  assert.equal(await p.textContent("#q-managed-revision"),"1");assert((await p.textContent("#q-managed-message")).includes("не подтверждена"));
  for(const w of [1440,768,390,360]){
   await p.setViewportSize({width:w,height:900});assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  }
  await p.setViewportSize({width:390,height:844});
  const preview=async()=>{await p.fill("#q-managed-draft",JSON.stringify(PLAN_B));await p.click("#q-managed-preview");await p.waitForSelector("#q-managed-review");assert((await p.textContent("#q-managed-review-id")).includes("Ревизия"));assert((await p.textContent("#q-managed-diff")).includes("example.org"));};
  await service.command("contradictory");await p.click("#q-managed-refresh");
  await p.waitForFunction(()=>document.querySelector("#q-managed-message").textContent.includes("не прошла"));
  assert(!await p.isVisible("#q-managed-workspace"));assert(!await p.isVisible("#q-managed-apply"));
  assert.equal((await service.command("counts")).mutations.length,0);
  await service.command("clear-contradiction");await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-preview:enabled");
  await service.command("wrong-preview");await p.fill("#q-managed-draft",JSON.stringify(PLAN_B));await p.click("#q-managed-preview");
  await p.waitForFunction(()=>document.querySelector("#q-managed-message").textContent.includes("не подтверждена"));
  assert(!await p.isVisible("#q-managed-review"));assert(!await p.isVisible("#q-managed-apply"));
  await service.command("correct-preview");await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-preview:enabled");
  await preview();assert(!await p.isVisible("#q-managed-apply"));
  await p.evaluate(()=>document.querySelector("#q-managed-apply").dispatchEvent(new Event("click")));
  assert.equal((await service.command("counts")).mutations.length,0);
  if(process.env.WDTT_SCREENSHOT_DIR)await p.screenshot({path:path.join(process.env.WDTT_SCREENSHOT_DIR,"managed-readonly-preview-390.png"),fullPage:true,animations:"disabled"});
  await p.click("#q-managed-cancel");assert(!await p.isVisible("#q-managed-review"));
  await service.command("verified");await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-preview:enabled");
  await preview();await p.waitForSelector("#q-managed-apply:visible");
  p.once("dialog",d=>d.dismiss());await p.click("#q-managed-apply");assert.equal((await service.command("counts")).mutations.length,0);
  p.once("dialog",d=>d.accept());await p.click("#q-managed-apply");
  await p.waitForFunction(()=>document.querySelector("#q-managed-revision").textContent==="2");
  let c=await service.command("counts");assert.equal(c.mutations.length,1);assert.deepEqual(c.mutations[0],["apply",{plan:PLAN_B,revision:1,state_hash:"1".padStart(64,"0"),candidate_hash:"b".repeat(64),approve:true}]);
  await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-rollback-preview:enabled");await p.click("#q-managed-rollback-preview");await p.waitForSelector("#q-managed-apply:visible");
  p.once("dialog",d=>d.accept());await p.click("#q-managed-apply");await p.waitForFunction(()=>document.querySelector("#q-managed-revision").textContent==="3");
  c=await service.command("counts");assert.equal(c.mutations.length,2);assert.equal(c.mutations[1][0],"rollback");
  await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-preview:enabled");await preview();await service.command("fail");
  p.once("dialog",d=>d.accept());await p.click("#q-managed-apply");
  await p.waitForFunction(()=>document.querySelector("#q-managed-message").textContent.includes("неизвестен"));
  assert(!await p.isVisible("#q-managed-apply"));assert(await p.isDisabled("#q-managed-preview"));
  c=await service.command("counts");assert.equal(c.mutations.length,3);assert.equal(c.revision,3);
  await p.waitForTimeout(500);assert.equal((await service.command("counts")).mutations.length,3);
  await service.command("recover");await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-preview:enabled");
  await preview();await service.command("external-change");
  p.once("dialog",d=>d.accept());await p.click("#q-managed-apply");await p.waitForFunction(()=>document.querySelector("#q-managed-message").textContent.includes("Ревизия изменилась"));
  assert(await p.isDisabled("#q-managed-preview"));assert(!await p.isVisible("#q-managed-apply"));
  assert.equal((await service.command("counts")).mutations.length,4);
  await service.command("unverified");await p.click("#q-managed-refresh");await p.waitForSelector("#q-managed-preview:enabled");
  await preview();assert(!await p.isVisible("#q-managed-apply"));
  await p.click('.q-main-nav a[href="#overview"]');await p.waitForSelector("#q-dashboard:visible");
  await p.click('.q-main-nav a[href="#network"]');await p.waitForSelector("#q-network-page:visible");assert(!await p.isVisible("#q-managed-review"));
  c=await service.command("counts");assert.equal(c.native_mutations,0);assert.equal(c.mutations.length,4);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log("Managed WSGI/browser PASS: 4 widths, preview-only P0, synthetic explicit apply/rollback, cancelled confirmation, uncertain/stale stop, no replay/native mutations");
 }finally{if(browser)await browser.close();await service.stop()}
}
run().catch(e=>{console.error(e.stack);process.exitCode=1});
