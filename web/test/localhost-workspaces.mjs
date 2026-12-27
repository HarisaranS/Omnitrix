import { checkViews, selectTheme } from "./theme.mjs";
// Read-only checks against the seeded localhost demo.
import {chromium,firefox,webkit} from "playwright";
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
const origin="http://127.0.0.1:8080";
const creds=JSON.parse(readFileSync(new URL("../../.omnitrix-local/credentials.json",import.meta.url)));
const engine=process.env.OMNITRIX_BROWSER??"chromium";
const browser=await ({chromium,firefox,webkit})[engine].launch();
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
   await p.setViewportSize({width,height:900});
   for(const [section,open] of [["cases","Kanban"],["alerts","Highest priority"],["events","Hide query"],["rules","New rule"],["automation","New playbook"],["connectors","Event sources"]]){
     await p.goto(origin+"/?tenant=local&page="+section);
     await selectTheme(p,theme);
     await button(open).waitFor();
     if(section==="cases"){
       await click("Kanban");
       await p.locator('[aria-label="Case layout"] button[aria-pressed=true]').filter({hasText:"Kanban"}).waitFor();
       await checkViews(p, "Case layout");
       await click("List");
       await p.locator(".queue-row").first().click();
       await checkViews(p, "Investigation views", true);
     }else if(section==="alerts"){
       await checkViews(p,"Alert views");
       await click(open);
       await p.locator(".queue-row").first().click();
       await p.locator(".alert-status").waitFor();
       await checkViews(p,"Investigation views",true);
     }else if(section==="events"){
       await checkViews(p,"Search results view");
       await click("Event records");
       await click(open);await click("Show query");
       await p.locator(".hunt-fields").waitFor();
     }else if(section==="connectors"){
       await checkViews(p,"Connector type");
       await click("Event sources");
       await p.locator(".connection-row").first().click();
       await p.getByText("Health history",{exact:true}).waitFor();
     }else await click(open);
     await p.waitForLoadState("networkidle");
     if(process.env.OMNITRIX_SCREEN_DIR) await p.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-"+section+width+".png"});
     const over=await p.evaluate(()=>[...document.querySelectorAll("html,.studio-layout,.record-pane,.hunt-output,.hunt-sidebar,.detail")].filter(n=>n.clientWidth&&n.scrollWidth>n.clientWidth+2).map(n=>n.className||"page"));
     assert.deepEqual(over,[],section+" "+width+" overflow "+over);
     if(["rules","automation","connectors"].includes(section)){
       if(width>1100){await click("Expand details");await click("Show list");}
       await p.locator(".record-pane").press("Escape");
       await p.locator(".record-pane").waitFor({state:"detached"});
       const trigger=section==="connectors"?p.locator(".connection-row").first():button(open);
       await p.waitForFunction(b=>document.activeElement===b,await trigger.elementHandle());
     }
     console.log(section,width,"passed");
   }
 }
 assert.deepEqual(errors,[]);
}finally{await browser.close()}
