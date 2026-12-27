import { checkViews, selectTheme } from "./theme.mjs";
// Read-only checks against the seeded localhost demo.
import {chromium,firefox,webkit} from "playwright";
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
const origin="http://127.0.0.1:8080";
const creds=JSON.parse(readFileSync(new URL("../../.omnitrix-local/credentials.json",import.meta.url)));
const engine=process.env.OMNITRIX_BROWSER??"chromium";
const browser=engine==="chrome" ? await chromium.launch({channel:"chrome"}) : await ({chromium,firefox,webkit})[engine].launch();
try{
 const p=await browser.newPage({httpCredentials:{username:"analyst",password:creds.users.analyst,origin}});
 p.setDefaultTimeout(6000);
 const errors=[];
 p.on("pageerror",e=>errors.push(e.message));
 let firstChallenge=true;
 p.on("response",r=>{
   const path=new URL(r.url()).pathname;
   if(firstChallenge&&path==="/"&&r.status()===401&&r.headers()["www-authenticate"]?.toLowerCase().startsWith("basic")){firstChallenge=false;return;}
   if(r.status()>=400)errors.push(r.status()+" "+path);
 });
 const button=name=>p.getByRole("button",{name,exact:true});
 const click=name=>button(name).click();
 for(const theme of ["dark","light"]) for(const width of [1440,320]){
   await p.setViewportSize({width,height:890});
   for(const [section,selector] of Object.entries({
     dashboard:".dashboard-toolbar",assets:".asset-inventory",vulnerabilities:".finding-space",behavior:".risk-workspace",intel:".intel-studio",operations:".source-center",compliance:".compliance"
   })){
     await p.goto(origin+"/?tenant=local&page="+section);
     await selectTheme(p,theme);
     await p.locator(selector).first().waitFor();
     await p.waitForLoadState("networkidle");
     if(section==="operations"){
       await checkViews(p,"Operations view");
       await click("Source health");
     }
     if(section==="behavior" && await p.locator(".assessment-views").count()) await checkViews(p,"Assessment views");
     if(section==="vulnerabilities") await checkViews(p,"Remediation views");
     if(section==="dashboard"){
       const keys = await p.evaluate(async () => {
         const response = await fetch("/api/v1/tenants/local/dashboard?catalog=omit");
         if(!response.ok) throw new Error("Dashboard request failed");
         return Object.keys(await response.json());
       });
       assert(!keys.includes("attack_matrix"));
       await click("Coverage");
       await p.locator(".attack-heatmap svg").first().waitFor();
       await click("Overview");
       await click("Heatmap");
       const intervals=p.getByRole("group",{name:"Alert severity by interval"}).getByRole("button");
       assert(await intervals.count()>0);
       assert(await intervals.evaluateAll(nodes=>nodes.every(n=>[...n.querySelectorAll("span")].every(cell=>cell.clientWidth>=16 && cell.clientHeight>0))));
       await intervals.last().press("Enter");
       await p.getByRole("region",{name:"Selected interval"}).waitFor();
       assert.equal(await intervals.last().getAttribute("aria-pressed"),"true");
       const peak=p.getByRole("button",{name:/^Peak alerts/});
       if(await peak.count()){
         await peak.click();
         await p.locator(".heat-scroll button[aria-pressed=true]:focus").waitFor();
       }
       if(process.env.OMNITRIX_SCREEN_DIR)await p.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-heat-"+width+".png"});
       await click("Cases first");
       await p.locator(".cc-grid > .cc-incidents:first-child").waitFor();
       await p.getByRole("region",{name:"Selected interval"}).waitFor();
       if(process.env.OMNITRIX_SCREEN_DIR)await p.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-cases-first-"+width+".png"});
       await p.reload();
       await p.locator(".cc-grid > .cc-incidents:first-child").waitFor();
       assert.equal(await button("Cases first").getAttribute("aria-pressed"),"true");
       await click("Cases first");
       await p.locator(".cc-grid > .cc-activity:first-child").waitFor();
       await click("Trend graph");
       await p.locator(".cc-bars button").last().click();
       await p.getByRole("region",{name:"Selected interval"}).waitFor();
       await click("All intervals");
       if(await button("Customize dashboard").count())await click("Customize dashboard");
     }
     if(section==="assets"&&await p.locator(".host-rows button").count())await p.locator(".host-rows button").first().click();
     if(section==="vulnerabilities")await click("Tenable sync");
     if(section==="operations")await p.getByRole("button",{name:/Health history for/}).first().click();
     if(section==="intel"&&await p.locator(".indicator-value").count())await p.locator(".indicator-value").first().click();
     if(section==="compliance"){await click("Schedules");await click("New schedule");}
     await p.waitForLoadState("networkidle");
     const pane=p.locator(".record-pane:visible").first();
     const opened=await pane.count();
     if(process.env.OMNITRIX_SCREEN_DIR)await p.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-"+section+width+".png"});
     const over=await p.evaluate(()=>[...document.querySelectorAll("html,.record-layout,.record-pane,.dashboard-editor,.schedule-editor,.risk-detail,.studio-content")].filter(n=>n.clientWidth&&n.scrollWidth>n.clientWidth+2).map(n=>n.className||"page"));
     if(over.length)errors.push([section,width,over]);
     if(opened){
       if(width>1100){await click("Expand details");await click("Show list");}
       await pane.press("Escape");
       await pane.waitFor({state:"detached"});
     }
     console.log(section,width,opened?"panel":"landing",over);
   }
 }
 assert.deepEqual(errors,[]);
}finally{await browser.close()}
