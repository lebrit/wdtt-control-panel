// Local browser smoke test. Run with Node >= 18, Playwright and its Chromium installed.
const { chromium } = require("playwright");
const { createServer } = require("node:http");
const { readFileSync, mkdirSync } = require("node:fs");
const { execFileSync } = require("node:child_process");
const assert = require("node:assert/strict");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const base = "/test-console/";
const baseline = process.argv.includes("--baseline");
const out = path.join(root, ".tools", "browser-qa");
mkdirSync(out, { recursive: true });
process.chdir(out);
function read(file) {
  const relative = "wdtt_panel/" + file;
  return baseline ? execFileSync("git", ["-c", "safe.directory=" + root.replaceAll("\\", "/"), "show", "20ac69d:" + relative], {cwd: root, encoding:"utf8"}) :
    readFileSync(path.join(root, relative), "utf8");
}

const assets = { "static/app.css": read("static/app.css"), "static/app.js": read("static/app.js") };
const html = read("templates/index.html").replaceAll("{{BASE}}", base).replaceAll("{{PUBLIC_HOST}}", "panel.example.test")
  .replaceAll("{{VERSION}}", baseline ? "0.13.0" : "0.14.0").replaceAll("{{USER}}", "demo").replaceAll("{{CSRF}}", "test-token");
const login = read("templates/login.html").replaceAll("{{BASE}}", base).replaceAll("{{ERROR}}", "");
const caps = {
  users: {list:true, create:true, update:true, deactivate:true, activate:true, delete:true, unbind_device:true, export_profile:true},
  metrics: {traffic_counters:true, host:false, speed:false, quotas:false, route_health:false}, system_actions:false, routing:{preview:true,apply:false}
};
const deployment = {mode:"attached", capabilities:caps, metrics_available:false};
const fixtures = [["Demo phone A", 18642, 3281], ["Demo laptop", 10120, 4581], ["Demo phone B", 7351, 2879],
  ["Demo tablet", 5427, 1160], ["Demo desktop", 2478, 1770], ["Demo archive", 0, 0]];
const users = fixtures.map(([label, down, up], i) => ({
  id: String(i).repeat(64), label, vk_hash:null, ports:null, raw_port:56003, direct_port:null, max_devices:3,
  device_ids: i === 5 ? [] : i < 3 ? ["a".repeat(64), "b".repeat(64)] : ["c".repeat(64)], expires_at:i%2 ? 0 : 1956528000,
  is_deactivated:i===5, down_bytes:down*1048576, up_bytes:up*1048576, active_devices:i<3 ? 1 : 0
}));
const initialUsers = structuredClone(users);
let fixtureLimit=10, nextId=100;
const resetUsers = () => { users.splice(0,users.length,...structuredClone(initialUsers)); fixtureLimit=10; };
const extraUser = (label="Mock extra", fields={}) => ({...structuredClone(initialUsers[0]),
  id:(nextId++).toString(16).padStart(64,"0"), label, is_deactivated:false, device_ids:[], active_devices:0,
  down_bytes:0, up_bytes:0, max_devices:1, expires_at:Math.floor(Date.now()/1000)+86400*30,...fields});
const legacy = {
  overview: {service:{exists:true,active:true,ip_forward:"1",binary:true},stats:{active:2,total:5,up_gb:"0.10",down_gb:"0.20"},
    users:6,devices:8,system:{cpu_percent:18.4,memory:{total:2147483648,used:805306368,percent:37.5},load_average:[0.25]},
    disk:{total:21474836480,used:5368709120,percent:25},certificate:{exists:true,local_tls_ok:true,listening:true}},
  history: {points:[2,1,1,2,2,3,4,3,3,4,5,4,3,2,1,2].map((n,i)=>[1700000000+i*30,n])},
  users:{users:[],admins:[],limit:10}, "vk-hashes":{hashes:[]}, "panel/version":{current:"0.13.0"}
};
let mode = baseline ? "legacy" : "attached";
const requests = [], errors = [];
const profile = "qwdtt://config?peer=t.test%3A56000&pass=mock-export-only&raw=56003";
const server = createServer(async (req,res)=>{
  const url = new URL(req.url,"http://127.0.0.1");
  const route = url.pathname.slice(base.length);
  const respond = (type,body,status=200)=>{
    res.writeHead(status,{"Content-Type":type+"; charset=utf-8","Cache-Control":"no-store",
      "Content-Security-Policy":"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"});
    res.end(body);
  };
  if(url.pathname==="/favicon.ico") return respond("image/png","",204);
  if (Object.hasOwn(assets,route)) return respond(route.endsWith("css")?"text/css":"application/javascript",assets[route]+(route.endsWith("css")?"\n#fixture-label{font:600 12px system-ui;color:#885000;background:#ffedc9;border-radius:6px;padding:4px 8px;white-space:nowrap;letter-spacing:0}@media(max-width:600px){#fixture-label{font-size:10px;padding:4px}}":""));
  if(route==="login" && req.method==="POST"){
    res.writeHead(303,{"Set-Cookie":"fixture=1; HttpOnly; SameSite=Strict; Path="+base,"Location":base});return res.end();
  }
  if(!route) return respond("text/html",req.headers.cookie==="fixture=1"?html.replaceAll("{{MODE}}",mode==="legacy"?"legacy":"attached"):login);
  let body="";
  for await (const chunk of req) body+=chunk;
  const post=req.method==="POST";
  if (req.headers.cookie!=="fixture=1" || (post && req.headers["x-csrf-token"]!=="test-token")) errors.push("Session/CSRF missing");
  const name=route.replace(/^api\//,"");
  requests.push({name,post,body:body?JSON.parse(body):{}});
  const result=(data)=>respond("application/json",JSON.stringify({ok:true,result:data}));
  if(mode==="conflict" && name==="attached/capabilities") return respond("application/json",'{"ok":false,"code":"conflict"}',409);
  if(mode==="legacy" && Object.hasOwn(legacy,name)) return result(legacy[name]);
  if(mode==="unknown") return result({});
  if(mode!=="legacy" && name==="attached/capabilities") return result(deployment);
  if(mode!=="legacy" && name==="attached/overview") return result({deployment,admin_api_reachable:true,
    users:users.length,devices:users.reduce((n,u)=>n+u.device_ids.length,0),active_devices:users.reduce((n,u)=>n+(u.active_devices||0),0),generated_password_limit:fixtureLimit,stats:null,host_metrics:null,tunnel_health:null,quota:null});
  if(mode!=="legacy" && name==="attached/users") return result({mode:"attached",users,password_limit:fixtureLimit,limit_source:"stock v1.5.1"});
  if(post && name==="attached/sidecar/preview") return result({normalized:requests.at(-1).body,mutates_host:false,apply_available:false});
  if(post && name==="attached/users/profile") return result({id:requests.at(-1).body.id,qwdtt_url:profile,rawPort:56003,directPort:null});
  if(post && /^attached\/users\/(create|update|delete|deactivate|activate|unbind-device)$/.test(name)) {
    const action=name.split("/").at(-1), payload=requests.at(-1).body;
    if(action==="create"){
      if(users.length>=Math.min(10,fixtureLimit)) return respond("application/json",JSON.stringify({ok:false,code:"native_conflict"}),409);
      const fresh=extraUser(payload.label,{max_devices:payload.max_devices??1,expires_at:Math.floor(Date.now()/1000)+86400*(payload.days??30),vk_hash_present:Boolean(payload.vk_hash)});
      users.push(fresh); return result(fresh);
    }
    const row=users.find(u=>u.id===payload.id);
    if(!row) return respond("application/json",JSON.stringify({ok:false,code:"user_not_found"}),404);
    if(action==="update"){
      if("label" in payload)row.label=payload.label;
      if("max_devices" in payload)row.max_devices=payload.max_devices;
      if("days" in payload)row.expires_at=Math.floor(Date.now()/1000)+86400*payload.days;
      if("vk_hash" in payload)row.vk_hash_present=Boolean(payload.vk_hash);
    } else if(action==="delete"){
      users.splice(users.indexOf(row),1);return result({id:payload.id,deleted:true});
    } else if(action==="activate"||action==="deactivate") row.is_deactivated=action==="deactivate";
    else if(action==="unbind-device"){
      row.device_ids=row.device_ids.filter(id=>id!==payload.device_id);row.active_devices=0;
    }
    return result(row);
  }
  errors.push("Unexpected request "+name);
  respond("application/json","{}",404);
});

// Decode the fixture's single data block (QR version 4-L, byte mode) from rendered pixels.
function readFixtureCode(canvas) {
  const size = 33;
  const scale = canvas.width / (size+8);
  const ctx = canvas.getContext("2d");
  const pixels=ctx.getImageData(0,0,canvas.width,canvas.height).data;
  const pixel = (x,y)=>Number(pixels[4*((y+4.5)*scale*canvas.width+(x+4.5)*scale)]===0);
  const mask = ((pixel(2,8)*4 + pixel(3,8)*2 + pixel(4,8)) ^ 5);
  let bits="";
  for(let x=size-1,up=true;x>0;x-=2,up=!up){
    if(x===6) x--;
    for(let i=0;i<size;i++){
      const r=up ? size-i-1 : i;
      for(const c of [x,x-1]){
        if(r===6 || c===6 || (r<9 && (c<9 || c>=25)) || (r>=25 && c<9) ||
           (Math.abs(c-26)<=2 && Math.abs(r-26)<=2)) continue;
        const p=r*c, sum=p%2+p%3;
        const flip=[(r+c)%2,r%2,c%3,(r+c)%3,(Math.floor(r/2)+Math.floor(c/3))%2,
          sum,sum%2,(p%3+(r+c)%2)%2][mask]===0;
        bits+=String(pixel(c,r)^flip);
      }
    }
  }
  if(bits.slice(0,4)!=="0100") return null;
  const length=parseInt(bits.slice(4,12),2);
  return bits.slice(12,12+length*8).match(/.{8}/g).map(b=>String.fromCharCode(parseInt(b,2))).join("");
}

async function run(){
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  const origin="http://127.0.0.1:"+server.address().port;
  const browser=await chromium.launch();
  try {
    const page=await browser.newPage({locale:"ru-RU",timezoneId:"UTC",viewport:{width:1440,height:1000}});
    page.setDefaultTimeout(4500);
    // Test long-lived forms/batches without waiting two minutes in real time.
    await page.addInitScript(()=>{
      let advance=0; const now=performance.now.bind(performance);
      Object.defineProperty(performance,"now",{value:()=>now()+advance});
      window.advanceManagementClock=ms=>{advance+=ms};
    });
    page.on("pageerror", e=>errors.push(e.message));
    let expectedBulkFailure=false, expectedSingleFailure=false;
    page.on("console",m=>{
      if(expectedSingleFailure && m.location().url.endsWith("/attached/users/create") && (m.text().includes("400") || m.text().includes("409"))) return;
      if(expectedBulkFailure && m.location().url.endsWith("/attached/users/delete") && m.text().includes("502")) return;
      if(mode==="conflict" && m.location().url.endsWith("/attached/capabilities") && m.text().includes("409")) {
        console.log("Expected simulated 409, verify no legacy bootstrap");return;
      }
      if(["error","warning"].includes(m.type())) errors.push(m.text())
    });
    await page.route("**/*",route=>{
      if(new URL(route.request().url()).origin===origin) return route.continue();
      errors.push("External request");return route.abort();
    });
    const check=async width=>{
      await page.setViewportSize({width,height:width>900?1000:844});
      await page.evaluate(async ()=>{
        await document.fonts.ready;
        await Promise.allSettled(document.getAnimations().filter(a=>a instanceof CSSTransition).map(a=>a.finished));
      });
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,"Horizontal overflow at "+width);
    };
    const shot=async (name,width)=>{
      await check(width);
      await page.evaluate(()=>{
        const tag=document.createElement("span");tag.id="fixture-label";tag.textContent="Тестовые данные";
        const target=document.querySelector(".q-brand")||document.querySelector(".top-actions");
        target.append(tag);
      });
      await page.screenshot({path:path.join(out,name+"-"+width+".png"),fullPage:true,animations:"disabled"});
      await page.evaluate(()=>document.querySelector("#fixture-label").remove());
    };
    const androidReleases="https://github.com/lebrit/wdtt-control-panel-android/releases";
    const verifyAndroidLink=async({popup=false}={})=>{
      const a=page.locator("a[data-android-release]");
      assert.equal(await a.count(),1);
      assert(await a.isVisible(),"Android release link is visible");
      assert.equal(await a.getAttribute("href"),androidReleases);
      assert.equal(await a.getAttribute("target"),"_blank");
      assert.deepEqual((await a.getAttribute("rel")).split(/\s+/).sort(),["noopener","noreferrer"]);
      if(popup){
        let referrer, intercepted=false;
        await page.context().route(androidReleases, async route=>{
          intercepted=true; referrer=route.request().headers().referer;
          await route.fulfill({contentType:"text/html",body:"<title>Test Android release</title>"});
        });
        const [opened]=await Promise.all([page.waitForEvent("popup"),a.click()]);
        await opened.waitForLoadState("domcontentloaded");
        assert(intercepted); assert.equal(referrer,undefined);
        assert.equal(await opened.evaluate(()=>window.opener),null);
        await opened.close();
        await page.context().unroute(androidReleases);
      }
    };
    await page.goto(origin+base);
    if(!baseline) await verifyAndroidLink();
    await page.fill("[name=username]","demo");
    await page.fill("[name=password]","fixture");
    await page.click("button[type=submit]");
    if(baseline){
      await page.waitForSelector("#service-dot.ok");
      await page.waitForLoadState("networkidle");
      await shot("before",1440);
      await shot("before",390);
    } else {
      await page.waitForSelector("#q-api.q-ok");
      await verifyAndroidLink({popup:true});
      assert.equal(await page.locator("#tab-system, #tab-xray, #logout-form").count(),0);
      assert.equal(await page.locator("#q-count").textContent(),"6");
      assert.equal(await page.locator(".q-line").count(),5);
      assert(!requests.some(r=>r.name.endsWith("/profile")));
      for(const width of [1440,768,390,360]) await shot("overview",width);
      assert.equal(await page.locator(".q-main-nav a").count(),5);
      assert.equal(await page.locator(".q-main-nav [aria-current=page]").getAttribute("href"),"#overview");
      const actionCountAtNav=requests.filter(r=>r.post).length;
      // Every group maps to a real view or honest capability context, not a host action.
      for(const width of [1440,768,390,360]){
        await page.setViewportSize({width,height:900});
        for(const [key,selector] of [["users","#q-directory"],["network","#q-network-page"],["diagnostics","#q-diagnostics-context"],["system","#q-system-page"],["overview","#q-dashboard"]]){
          await page.locator('.q-main-nav a[href="#'+key+'"]').click();
          await page.waitForSelector(selector);await check(width);
          assert.equal(await page.locator(".q-main-nav [aria-current=page]").getAttribute("href"),"#"+key);
        }
      }
      await page.locator('.q-metrics .nav-card-link[href="#users"]').first().click();await page.waitForSelector("#q-filters");
      await page.locator('.q-main-nav a[href="#network"]').focus();await page.keyboard.press("Enter");
      await page.waitForSelector("#q-network-page");
      assert(await page.isVisible("#q-route-plan"));assert(!await page.isVisible("#q-create"));
      assert(!await page.isVisible("#q-directory"));
      await page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
      await page.waitForSelector("#q-refresh:enabled");await page.waitForLoadState("networkidle");
      assert(await page.isVisible("#q-network-page"));
      await page.evaluate(()=>location.hash="profiles");await page.waitForSelector("#q-filters");
      await page.evaluate(()=>location.hash="diagnostics/metrics");await page.waitForSelector("#q-diagnostics-context");
      assert(await page.isVisible("#q-diagnostics-notice"));
      await page.locator('.q-main-nav a[href="#system"]').click();await page.waitForSelector("#q-system-page");
      assert.equal(await page.locator("#q-system-page button").count(),0);
      assert.equal(requests.filter(r=>r.post).length,actionCountAtNav);
      await page.locator('.q-main-nav a[href="#overview"]').click();await page.waitForSelector(".q-metrics");
      await page.click("#q-theme");
      await shot("light",1440);
      await page.click("a[href='#users']");
      await page.waitForSelector("#q-search");
      for(const width of [1440,768,390,360]) await shot("users",width);
      // Sort only known telemetry: missing data is always last, never coerced to 0.
      assert(await page.locator('#q-sort option[disabled]').textContent().then(x=>x.includes("Последний онлайн")));
      await page.selectOption("#q-sort","rx");
      await page.selectOption("#q-order","asc");
      assert((await page.locator(".q-row").first().textContent()).includes("Demo archive"));
      await page.selectOption("#q-order","desc");
      assert((await page.locator(".q-row").first().textContent()).includes("Demo phone A"));
      const priorDown=users[0].down_bytes;
      users[0].down_bytes=null;
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      assert((await page.locator(".q-row").last().textContent()).includes("Demo phone A"));
      await page.selectOption("#q-order","asc");
      assert((await page.locator(".q-row").last().textContent()).includes("Demo phone A"));
      users[0].down_bytes=priorDown;
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      await page.selectOption("#q-sort","name");
      await page.selectOption("#q-order","asc");
      const confirmedPosts=()=>requests.filter(r=>r.post);
      const waitBatch=async n=>{
        await page.waitForFunction(n=>document.querySelector("#q-bulk-result").textContent.includes("подтверждено "+n+" из "+n),n);
        await page.waitForSelector("#q-refresh:enabled");
      };
      await page.fill("#q-search","demo phone");
      await page.check("#q-select-all");
      assert.equal(await page.textContent("#q-selected"),"Выбрано 2");
      await page.selectOption("#q-bulk-action","deactivate");
      const deactivateBefore=confirmedPosts().length;
      page.once("dialog",d=>d.accept());
      await page.click("#q-bulk-apply");
      await waitBatch(2);
      assert.deepEqual(confirmedPosts().slice(deactivateBefore).map(r=>r.name),["attached/users/deactivate","attached/users/deactivate"]);
      assert.deepEqual(new Set(confirmedPosts().slice(deactivateBefore).map(r=>r.body.id)),new Set([users[0].id,users[2].id]));
      // Bulk unbind enumerates the exact opaque device IDs; no wildcard or bind action.
      await page.check("#q-select-all");
      await page.selectOption("#q-bulk-action","unbind_device");
      const unbindBefore=confirmedPosts().length;
      const expectedUnbound=new Set([users[0],users[2]].flatMap(u=>u.device_ids.map(id=>[u.id,id].join(":"))));
      page.once("dialog",d=>d.accept());
      await page.click("#q-bulk-apply");
      await waitBatch(4);
      assert.deepEqual(confirmedPosts().slice(unbindBefore).map(r=>r.name),Array(4).fill("attached/users/unbind-device"));
      const unbound=confirmedPosts().slice(unbindBefore).map(r=>[r.body.id,r.body.device_id].join(":"));
      assert.deepEqual(new Set(unbound),expectedUnbound);
      assert.equal(users[0].device_ids.length+users[2].device_ids.length,0);
      // Filtering hides selected rows and clears their selection.
      await page.check("#q-select-all");
      await page.fill("#q-search","demo archive");
      assert.equal(await page.textContent("#q-selected"),"Выбрано 0");
      await page.check("#q-select-all");
      await page.selectOption("#q-bulk-action","activate");
      const activateBefore=confirmedPosts().length;
      page.once("dialog",d=>d.accept());
      await page.click("#q-bulk-apply");
      await waitBatch(1);
      assert.deepEqual(confirmedPosts().slice(activateBefore),[{name:"attached/users/activate",post:true,body:{id:users[5].id}}]);
      // Bulk creation has exact stock capacity and per-user settings; no hidden retry.
      await page.fill("#q-search","");
      await page.click("#q-bulk-create");
      assert.equal(await page.getAttribute("[name=quantity]","max"),"4");
      await page.fill("[name=prefix]","Demo batch");
      await page.fill("[name=quantity]","2");
      await page.fill("[name=days]","7");
      await page.fill("[name=max_devices]","2");
      const createBefore=confirmedPosts().length;
      page.once("dialog",d=>d.accept());
      await page.click("#q-content form button");
      await waitBatch(2);
      assert.deepEqual(confirmedPosts().slice(createBefore),[1,2].map(n=>({name:"attached/users/create",post:true,body:{label:"Demo batch #"+n,days:7,max_devices:2}})));
      assert.equal(users.length,8);
      assert.equal(new Set(users.map(u=>u.id)).size,8);
      // Unknown outcome after one committed write: stop the remaining batch, pause, do not replay.
      await page.check("#q-select-all");
      await page.selectOption("#q-bulk-action","delete");
      const deleteBefore=confirmedPosts().length;
      let attempts=0;
      expectedBulkFailure=true;
      await page.route("**/attached/users/delete",async route=>{
        attempts++;
        if(attempts===2) await route.fulfill({status:502,json:{ok:false,code:"native_outcome_unknown"}});
        else await route.continue();
      },{times:2});
      page.once("dialog",d=>d.accept());
      await page.click("#q-bulk-apply");
      await page.waitForFunction(()=>document.querySelector("#q-bulk-result").textContent.includes("остановлена: подтверждено 1 из 8"));
      await page.waitForLoadState("networkidle");
      assert.equal(attempts,2);
      expectedBulkFailure=false;
      assert.equal(confirmedPosts().length-deleteBefore,1);
      assert(!await page.isVisible("#q-create"));
      assert(await page.isDisabled("#q-bulk-apply"));
      await page.click("#q-refresh");
      await page.waitForSelector("#q-api.q-ok",{state:"attached"});
      await page.waitForSelector("#q-refresh:enabled");
      assert.equal(confirmedPosts().length-deleteBefore,1);
      assert.equal(await page.textContent("#q-selected"),"Выбрано 0");
      assert.equal(users.length,7);
      // Restore synthetic seed data only on test fixture (never a production workflow).
      resetUsers();
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      // A malformed list with duplicate opaque IDs is not actionable at all.
      users.push(structuredClone(users[0]));
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      assert(!await page.isVisible("#q-create"));
      assert(await page.isDisabled("#q-bulk-apply"));
      users.pop();
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      // Even if a server reports an impossible expanded limit, stock capacity is capped at ten.
      fixtureLimit=20;
      users.push(extraUser("Extra A"),extraUser("Extra B"),extraUser("Extra C"));
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      await page.click("#q-bulk-create");assert.equal(await page.getAttribute("[name=quantity]","max"),"1");await page.click("#q-close");
      users.push(extraUser("Extra D"));
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      assert(!await page.isVisible("#q-create"));assert(await page.isDisabled("#q-bulk-create"));
      resetUsers();
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      // Malformed/wrong target confirmations cannot advance a batch, even with ok:true.
      const rejectReceipt=async(action,routeName,receipt,filter="demo phone",expectedN=2)=>{
        await page.fill("#q-search",filter);await page.check("#q-select-all");await page.selectOption("#q-bulk-action",action);
        const start=confirmedPosts().length;let seen=0;
        await page.route("**/attached/users/"+routeName,async route=>{seen++;await route.fulfill({json:{ok:true,result:receipt}})},{times:1});
        page.once("dialog",d=>d.accept());await page.click("#q-bulk-apply");
        await page.waitForFunction(n=>document.querySelector("#q-bulk-result").textContent.includes("остановлена: подтверждено 0 из "+n),expectedN);
        assert.equal(seen,1);assert.equal(confirmedPosts().length,start);assert(await page.isDisabled("#q-bulk-apply"));
        await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");assert.equal(confirmedPosts().length,start);
      };
      await rejectReceipt("delete","delete",{});
      await rejectReceipt("delete","delete",{id:users[0].id,deleted:false});
      await rejectReceipt("deactivate","deactivate",{id:users[1].id,is_deactivated:true});
      await rejectReceipt("deactivate","deactivate",{id:users[0].id,is_deactivated:false});
      await rejectReceipt("unbind_device","unbind-device",{id:users[0].id,device_ids:users[0].device_ids},"phone a",2);
      await page.click("#q-bulk-create");
      await page.fill("[name=prefix]","Duplicate receipt");await page.fill("[name=quantity]","2");
      const duplicateStart=confirmedPosts().length;
      await page.route("**/attached/users/create",route=>route.fulfill({json:{ok:true,result:{id:users[0].id,label:"Duplicate receipt #1",max_devices:1,is_deactivated:false}}}),{times:1});
      page.once("dialog",d=>d.accept());await page.click("#q-content form button");
      await page.waitForFunction(()=>document.querySelector("#q-bulk-result").textContent.includes("остановлена: подтверждено 0 из 2"));
      assert.equal(confirmedPosts().length,duplicateStart);await page.click("#q-close");
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");assert.equal(confirmedPosts().length,duplicateStart);
      // Preview has its own confirmed current capability, no host mutations, and no stale POST.
      await page.evaluate(()=>location.hash="overview");await page.waitForSelector("#q-route-plan");
      const previewStart=confirmedPosts().length;
      await page.click("#q-route-plan");await page.click("#q-route-check");
      await page.waitForFunction(()=>document.querySelector("#q-route-result").textContent.includes('"apply_available": false'));
      assert.deepEqual(confirmedPosts().slice(previewStart).map(r=>r.name),["attached/sidecar/preview"]);
      await page.evaluate(()=>{window.advanceManagementClock(120001);document.dispatchEvent(new Event("visibilitychange"))});
      await page.waitForSelector("#q-error");assert(await page.isDisabled("#q-route-check"));
      await page.evaluate(()=>document.querySelector("#q-route-check").dispatchEvent(new Event("click")));
      assert.equal(confirmedPosts().length,previewStart+1);
      await page.click("#q-close");await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      caps.routing.preview=false;await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      assert(!await page.isVisible("#q-route-plan"));
      caps.routing.preview=true;await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      await page.evaluate(()=>location.hash="users");await page.waitForSelector("#q-bulk-create");
      // A stale modal cannot dispatch any write even if submit is triggered after the button is disabled.
      await page.click("#q-bulk-create");
      await page.fill("[name=prefix]","Expired draft");
      const staleModalStart=confirmedPosts().length;
      await page.evaluate(()=>{window.advanceManagementClock(120001);document.dispatchEvent(new Event("visibilitychange"))});
      await page.waitForSelector("#q-error");
      assert((await page.textContent("#q-error")).includes("устарели"));
      assert(await page.isDisabled("#q-content form button"));
      await page.evaluate(()=>document.querySelector("#q-content form").dispatchEvent(new Event("submit",{bubbles:true,cancelable:true})));
      assert.equal(confirmedPosts().length,staleModalStart);
      await page.click("#q-close");await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      assert.equal(confirmedPosts().length,staleModalStart);
      // The stamp is anchored at the beginning of both GETs, not when the list response arrives.
      await page.route("**/attached/users",async route=>{
        const response=await route.fetch();await page.evaluate(()=>window.advanceManagementClock(120001));await route.fulfill({response});
      },{times:1});
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      assert((await page.textContent("#q-error")).includes("устарели"));assert(!await page.isVisible("#q-create"));
      assert.equal(confirmedPosts().length,staleModalStart);
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      // Expiry after the first real receipt stops the second planned write, without replay.
      await page.fill("#q-search","demo phone");await page.check("#q-select-all");await page.selectOption("#q-bulk-action","deactivate");
      const staleBatchStart=confirmedPosts().length;
      await page.route("**/attached/users/deactivate",async route=>{
        const response=await route.fetch();await page.evaluate(()=>window.advanceManagementClock(120001));await route.fulfill({response});
      },{times:1});
      page.once("dialog",d=>d.accept());await page.click("#q-bulk-apply");
      await page.waitForFunction(()=>document.querySelector("#q-bulk-result").textContent.includes("остановлена: подтверждено 1 из 2"));
      assert((await page.textContent("#q-bulk-result")).includes("устарели"));
      assert.equal(confirmedPosts().length,staleBatchStart+1);
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      assert.equal(confirmedPosts().length,staleBatchStart+1);
      resetUsers();await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      // Wrong expiry or VK-present receipt is unknown, even with correct ID and label.
      for(const field of ["days","vk_hash"]){
        await page.click("#q-create");
        await page.fill("[name=label]","Receipt check");
        const payload=field==="days"?"7":"QA-fixture-hash";
        await page.fill("[name="+field+"]",payload);
        const before=confirmedPosts().length;
        const wrong={...extraUser("Receipt check"),expires_at:Math.floor(Date.now()/1000)+60,vk_hash_present:false};
        await page.route("**/attached/users/create",route=>route.fulfill({json:{ok:true,result:wrong}}),{times:1});
        await page.click("#q-content form button");await page.waitForSelector("#q-error");
        assert(await page.isDisabled("#q-content form button"));assert.equal(confirmedPosts().length,before);
        await page.click("#q-close");await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
        assert.equal(confirmedPosts().length,before);
      }
      await page.fill("#q-search","phone a");
      assert.equal(await page.locator(".q-row").count(),1);
      await page.click("[data-export]");
      await page.waitForSelector("#q-content canvas");
      assert.equal(await page.locator("#q-content canvas").evaluate(readFixtureCode),profile);
      assert.deepEqual(requests.at(-1),{name:"attached/users/profile",post:true,body:{id:users[0].id}});
      assert(!((await page.content()).includes(profile)));
      await page.evaluate(()=>Object.defineProperty(navigator,"clipboard",{value:{writeText:async text=>{window.copied=text}}}));
      await page.click("#q-content button");
      assert.equal(await page.evaluate(()=>window.copied),profile);
      await page.click("#q-content summary");
      assert.equal(await page.inputValue("#q-content textarea"),profile);
      await page.keyboard.press("Escape");
      assert.equal(await page.locator("#q-content *").count(),0);
      assert.equal(await page.evaluate(()=>JSON.stringify(localStorage).includes("mock-export-only")),false);
      let release;
      const hold=new Promise(resolve=>{release=resolve});
      await page.route("**/attached/users/profile",async route=>{await hold;await route.continue()},{times:1});
      await page.click("[data-export]");
      await page.click("#q-close");
      const received=page.waitForResponse("**/attached/users/profile");
      release();
      await received;
      await page.waitForLoadState("networkidle");
      assert.equal(await page.locator("#q-content *").count(),0);
      const posted = async (action,body) => {
        await page.waitForSelector("#q-modal",{state:"hidden"});
        await page.waitForSelector("#q-refresh:enabled");
        assert.deepEqual(requests.filter(r=>r.post).at(-1),{name:"attached/users/"+action,post:true,body});
      };
      const originalId=users[0].id, archiveId=users[5].id;
      await page.click("[data-details]");
      await page.fill("[name=label]","Новая метка");
      await page.fill("[name=days]","7");
      await page.click("#q-content form button");
      await posted("update",{id:originalId,label:"Новая метка",days:7});
      await page.fill("#q-search","Новая метка");
      await page.click("#q-create");
      assert.equal(await page.locator("[name=ports]").count(),0);
      assert.equal(await page.getAttribute("[name=days]","max"),"365");
      await page.fill("[name=label]","Демо");
      await page.click("#q-content form button");
      await posted("create",{label:"Демо"});
      page.on("dialog", dialog=>dialog.accept());
      for (const [title,key,extra] of [["Отвязать устройство …aaaaaa","unbind-device",{device_id:"a".repeat(64)}],
        ["Отключить доступ","deactivate",{}],["Удалить пользователя","delete",{}]]) {
        await page.click("[data-details]");
        await page.locator("#q-content").getByRole("button",{name:title,exact:true}).click();
        await posted(key,{id:originalId,...extra});
      }
      await page.fill("#q-search","");
      await page.selectOption("#q-filter",{label:"Отключён"});
      await page.click("[data-details]");
      await page.locator("#q-content").getByRole("button",{name:"Включить доступ",exact:true}).click();
      await posted("activate",{id:archiveId});
      resetUsers();await page.selectOption("#q-filter","");
      await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
      // Current overview must advertise fresh attached capabilities, not reuse initial permissions.
      for(const deployment of [undefined,{mode:"legacy",capabilities:caps},{mode:"attached",capabilities:null}]){
        const before=requests.length;
        await page.route("**/attached/overview",route=>route.fulfill({json:{ok:true,result:{admin_api_reachable:true,deployment}}}),{times:1});
        await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");
        assert(!await page.isVisible("#q-create"));assert(await page.isDisabled("#q-bulk-apply"));
        assert.equal(requests.length,before,"malformed current capabilities must not request stale users list");
        await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");assert(await page.isVisible("#q-create"));
      }
      // Local invalid_input can be corrected; native rejection/conflict always reconciles first.
      for(const [status,code] of [[400,"invalid_input"],[400,"native_rejected"],[409,"native_conflict"]]){
        const before=confirmedPosts().length;expectedSingleFailure=true;
        await page.route("**/attached/users/create",route=>route.fulfill({status,json:{ok:false,code}}),{times:1});
        await page.click("#q-create");await page.fill("[name=label]","Test rejection");await page.click("#q-content form button");
        if(code==="invalid_input"){
          await page.getByText("Проверьте значения полей.",{exact:true}).waitFor();assert(await page.isEnabled("#q-content form button"));
        }else{
          await page.waitForSelector("#q-error");assert(await page.isDisabled("#q-content form button"));assert(!await page.isVisible("#q-create"));
        }
        await page.waitForLoadState("networkidle");expectedSingleFailure=false;assert.equal(confirmedPosts().length,before);
        await page.click("#q-close");await page.click("#q-refresh");await page.waitForSelector("#q-refresh:enabled");assert.equal(confirmedPosts().length,before);
      }
      // Ambiguous create must be reconciled, including after closing the dialog.
      const simulate = async (path,json) => page.route("**/attached/"+path,route=>route.fulfill({json}),{times:1});
      await simulate("users/create",{ok:false,code:"native_outcome_unknown"});
      await page.click("#q-create");
      await page.fill("[name=label]","Test");
      await page.click("#q-content form button");
      await page.waitForSelector("#q-error");
      assert(await page.isDisabled("#q-content form button"));
      await page.keyboard.press("Escape");
      assert(!await page.isVisible("#q-create"));
      for(const code of ["native_auth_failed","native_tls_failed","native_tls_pin_mismatch",null]){
        await simulate("overview",{ok:true,result:{deployment,admin_api_reachable:code ? false : null,admin_api_error_code:code}});
        const count=requests.length;
        await page.click("#q-refresh");
        await page.waitForSelector("#q-refresh:enabled");
        assert(!await page.isVisible("#q-create"));
        assert.equal(await page.textContent("#q-api"),code ? "API недоступен" : "Нет данных");
        await page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
        await page.waitForLoadState("networkidle");
        assert.equal(requests.length,count,"no user-list request or background retry after failed overview");
      }
      await page.click("#q-refresh");
      await page.waitForSelector("#q-api.q-ok",{state:"attached"});
      assert(await page.isVisible("#q-create"));
      await page.selectOption("#q-filter","");
      await page.fill("#q-search","phone a");
      for(const response of [
        {id:users[1].id,qwdtt_url:profile,rawPort:56003},
        {id:users[0].id,qwdtt_url:profile,rawPort:null},
        {id:users[0].id,qwdtt_url:profile+"&dk=private",rawPort:56003}
      ]){
        await simulate("users/profile",{ok:true,result:response});
        await page.locator("[data-export]").first().click();
        await page.getByText("Не удалось получить профиль.").waitFor();
        assert.equal(await page.locator("#q-content canvas").count(),0);
        await page.click("#q-close");
      }
      // Only a full counter pair contributes. A masked device ID cannot be submitted.
      users[0].device_ids=["•••"];
      users[0].down_bytes=null;
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      assert.equal(await page.textContent("#q-volume"),"");
      await page.selectOption("#q-filter","");
      await page.locator("[data-details]").first().click();
      assert.equal(await page.locator("#q-content").getByText(/Отвязать устройство/).count(),0);
      await page.keyboard.press("Escape");
      await page.fill("#q-search","");
      caps.users={list:true};
      caps.metrics={};
      users[0].label="<>"+ "a".repeat(90);
      await page.click("#q-refresh");
      await page.waitForSelector("#q-refresh:enabled");
      await page.selectOption("#q-filter","");
      await check(360);
      assert.equal(await page.locator("[data-export],#q-create:visible,.q-line").count(),0);
      assert.equal(await page.textContent("#q-chart"),"Счётчики недоступны");
      await page.locator("[data-details]").first().click();
      assert.equal(await page.locator("#q-content button").count(),0);
      await page.keyboard.press("Escape");
      assert(requests.every(r=>r.name.startsWith("attached/")));
      await page.route("**/attached/overview",route=>route.fulfill({json:{ok:false,error:"private hint"}}),{times:1});
      await page.click("#q-refresh");
      await page.waitForSelector("#q-error");
      assert.equal(await page.textContent("#q-api"),"Нет данных");
      assert(!((await page.content()).includes("private hint")));
      mode="unknown";
      await page.reload();
      await page.waitForSelector("#mode-pending a");
      assert.equal(await page.locator("#tab-system, #q-dashboard").count(),0);
      mode="conflict";
      await page.reload();
      await page.waitForSelector("#mode-pending a");
      assert.equal(await page.locator("#tab-system, #q-dashboard").count(),0);
      assert(requests.every(r=>r.name.startsWith("attached/")));
      mode="legacy";
      await page.reload();
      // A shared #users URL deliberately remains valid when switching the fixture mode.
      await page.waitForSelector("#tab-users.active");
      await page.click("[data-tab=dashboard]");
      await page.waitForSelector("#service-dot.ok");
      await verifyAndroidLink();
      await page.click("[data-tab=users]");
      await page.waitForSelector("#tab-users.active");
      await page.click("[data-tab=dashboard]");
      await page.waitForSelector("#tab-dashboard.active");
      await page.waitForLoadState("networkidle");
    }
    assert.deepEqual(errors,[]);
    console.log("PASS",baseline ? "baseline" : "attached + legacy",requests.length,"requests, no unexpected requests, JS or console errors");
  } finally {await browser.close()}
}
run().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{server.close();server.closeAllConnections()});
