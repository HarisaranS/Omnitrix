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
   await p.setViewportSize({width,height:900});
   for(const [section,open] of [["cases","Kanban"],["alerts","Highest priority"],["events","Show query"],["rules","New rule"],["automation","New playbook"],["connectors","Event sources"]]){
     await p.goto(origin+"/?tenant=local&page="+section);
     await selectTheme(p,theme);
     await button(open).waitFor();
     if(section==="cases"){
       assert.equal(await button("Kanban").getAttribute("aria-pressed"),"true");
       if(width>1100){
         const card = p.locator('.case-lane[data-stage="open"] .lane-card[draggable="true"]').first();
         await card.click();
         const detail=p.getByRole("region",{name:"Investigation details"});
         await detail.waitFor();
         await card.click();
         await detail.waitFor({state:"hidden"});
         await p.route("**/api/v1/tenants/local/cases/*",async route=>{
           if(route.request().method()!=="PATCH") {await route.continue();return;}
           const data=route.request().postDataJSON();
           assert.equal(data.status,"investigating");
           assert(Number.isInteger(data.revision));
           assert(!Object.hasOwn(data,"note"));
           await route.fulfill({status:200,json:{}});
         });
         await card.dragTo(p.locator('.case-lane[data-stage="investigating"] h3'));
         await p.getByText("Moved to Investigating.",{exact:true}).waitFor();
         await p.unroute("**/api/v1/tenants/local/cases/*");
         await card.dragTo(p.locator('.case-lane[data-stage="confirmed"] h3'));
         assert.equal(await detail.getByLabel("Disposition",{exact:true}).inputValue(),"confirmed");
         await detail.getByRole("button",{name:"Close",exact:true}).click();
       }
       await p.locator('[aria-label="Case layout"] button[aria-pressed=true]').filter({hasText:"Kanban"}).waitFor();
       await checkViews(p, "Case layout");
       if(width<=700){
         const lane=p.getByLabel("Board lane");
         await lane.selectOption("benign");
         const visibleLanes=p.locator(".case-lane:visible");
         assert.equal(await visibleLanes.count(),1);
         assert.equal(await visibleLanes.getAttribute("data-stage"),"benign");
       }
       await click("List");
       const caseSearch=p.getByRole("search",{name:"Search case queue"});
       const title=await p.locator(".queue-row .queue-title-row strong").first().textContent();
       await caseSearch.getByLabel("Find cases").fill(title);
       await Promise.all([
         p.waitForResponse(r=>r.ok() && new URL(r.url()).pathname.endsWith("/cases") && new URL(r.url()).searchParams.get("q")===title),
         click("Search cases"),
       ]);
       await p.locator(".queue-row").first().waitFor();
       assert((await p.locator(".queue-row .queue-title-row strong").allTextContents()).every(label=>label===title));
       await click("Kanban");
       assert.equal(await caseSearch.getByLabel("Find cases").inputValue(),title);
       await click("List");
       await click("Clear search");
       await p.locator(".queue-row").first().click();
       await p.locator(".case-detail-tiles").waitFor();
       assert(await p.locator(".case-detail-tiles").evaluate(el=>{
         const group=el.parentElement;
         const bounds=el.getBoundingClientRect();
         const toolbar=group.getBoundingClientRect();
         const priority=el.previousElementSibling?.getBoundingClientRect();
         return bounds.right<=toolbar.right && (!priority || priority.right<=bounds.left || priority.bottom<=bounds.top);
       }));
       if(process.env.OMNITRIX_SCREEN_DIR) await p.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-case-detail-"+width+".png"});
       await checkViews(p, "Investigation views", true);
       await p.getByRole("tab", {name:"Attack graph",exact:true}).click();
       const map=p.locator(".evidence-map:visible");
       if(!await map.count()) {
         const disclosure=p.locator("summary:visible").filter({hasText:/^Investigation graph$/});
         if(await disclosure.count()) await disclosure.click();
       }
       await map.waitFor();
       const node=map.locator(".evidence-map-node").first();
       const kind=await node.getAttribute("data-kind");
       await map.getByLabel("Record type").selectOption(kind);
       assert(await map.locator(".evidence-map-node").evaluateAll((nodes)=>nodes.every(node=>node.dataset.kind===nodes[0].dataset.kind)));
       await map.getByLabel("Zoom").press("ArrowRight");
       assert.equal(await map.getByLabel("Zoom").inputValue(),"105");
       const canvas=map.getByRole("region",{name:"Graph canvas"});
       await canvas.scrollIntoViewIfNeeded();
       const bounds=await canvas.boundingBox();
       const plot=map.locator(".evidence-map-plot");
       await p.mouse.move(bounds.x+12,bounds.y+20);
       await p.mouse.down();
       await p.mouse.move(bounds.x+35,bounds.y+41);
       await p.mouse.up();
       assert.match(await plot.getAttribute("style"),/translate\(23px, 21px\)/);
       const wheelCanceled=await canvas.evaluate(node=>!node.dispatchEvent(new WheelEvent("wheel",{deltaY:50,cancelable:true})));
       assert.equal(wheelCanceled,false);
       await p.keyboard.down("Control");
       try { await p.mouse.wheel(0,-100); }
       finally { await p.keyboard.up("Control"); }
       await p.waitForFunction(()=>document.querySelector('.evidence-map input[type=range]')?.value==="115");
       await button("Reset graph view").click();
       await node.scrollIntoViewIfNeeded();
       const start=await node.boundingBox();
       const previousPosition=await node.getAttribute("style");
       await p.mouse.move(start.x+start.width/2,start.y+start.height/2);
       await p.mouse.down();
       await p.mouse.move(start.x+start.width/2+20,start.y+start.height/2+25,{steps:4});
       await p.mouse.up();
       await node.locator("xpath=self::*[@data-pinned='true']").waitFor();
       const pinnedPosition=await node.getAttribute("style");
       assert.notEqual(pinnedPosition,previousPosition);
       assert.match(await plot.getAttribute("style"),/translate\(0px, 0px\)/);
       await button("Expand connections").click();
       await node.click();
       await map.getByText(/additional records/).waitFor();
       assert.equal(await node.getAttribute("style"),pinnedPosition);
       await node.click();
       assert.equal(await map.getByText(/additional records/).count(),0);
       assert.equal(await node.getAttribute("style"),pinnedPosition);
       await button("Unpin record").click();
       assert.equal(await node.getAttribute("data-pinned"),"false");
       assert.equal(await node.getAttribute("style"),previousPosition);
       await button("Pin record").press("Enter");
       assert.equal(await node.getAttribute("data-pinned"),"true");
       await button("Unpin record").click();
       await button("Expand connections").click();
       await node.click();
       const panel=map.getByRole("complementary",{name:"Selected graph record"});
       const selectedLabel=await panel.getByRole("heading",{level:4}).textContent();
       await panel.getByRole("link",{name:"View alert evidence"}).waitFor();
       await map.getByRole("button",{name:"Fit to view",exact:true}).click();
       assert(await canvas.evaluate(element=>{
         const clip=element.getBoundingClientRect();
         return Array.from(element.querySelectorAll(".evidence-map-node,.evidence-map-center")).every(node=>{
           const rect=node.getBoundingClientRect();
           return rect.left>=clip.left-1 && rect.right<=clip.right+1 &&
             rect.top>=clip.top-1 && rect.bottom<=clip.bottom+1;
         });
       }));
       const search=map.getByLabel("Find a record");
       await search.fill("no-matching-graph-record");
       await map.getByText("0 matching records",{exact:true}).waitFor();
       await search.fill(selectedLabel);
       const matches=map.getByRole("region",{name:"Graph search results"});
       await matches.getByRole("button").filter({hasText:selectedLabel}).first().click();
       assert.equal(await panel.getByRole("heading",{level:4}).textContent(),selectedLabel);
       await panel.getByRole("button",{name:"Center graph on record"}).click();
       await button("Back one pivot").click();
       await map.waitFor();
       assert.equal(await map.getByLabel("Zoom").inputValue(),"100");
       if(process.env.OMNITRIX_SCREEN_DIR) await map.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-graph-"+width+".png"});
     }else if(section==="alerts"){
       const searchAction=button("Search alerts");
       const radius=await searchAction.evaluate(el=>getComputedStyle(el).borderTopLeftRadius);
       assert.equal(radius,"999px");
       if(width>1100) {
         const searchField=await p.getByLabel("Find alerts").boundingBox();
         const searchButton=await searchAction.boundingBox();
         assert(Math.abs(searchField.y-searchButton.y)<=1);
         assert.equal(searchField.height,searchButton.height);
       }
       await checkViews(p,"Alert views");
       await click(open);
       await p.locator(".queue-row").first().click();
       await p.locator(".alert-status").waitFor();
       await p.locator(".alert-evidence-facts").waitFor();
       const rawDisclosure=p.locator("summary").filter({hasText:/^Raw evidence$/});
       const [rawResponse]=await Promise.all([
         p.waitForResponse(r=>new URL(r.url()).pathname.endsWith("/raw") && r.ok()),
         rawDisclosure.click(),
       ]);
       assert.equal(typeof (await rawResponse.json()).raw,"string");
       await rawDisclosure.click();
       if(process.env.OMNITRIX_SCREEN_DIR) await p.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-alert-evidence-"+width+".png"});
       await checkViews(p,"Investigation views",true);
       if(width<1101) await p.getByRole("region",{name:"Investigation details"}).getByRole("button",{name:"Close",exact:true}).click();
       const title=await p.locator(".queue-row").first().locator(".queue-title-row strong").textContent();
       const search=p.getByRole("search",{name:"Search alert queue"});
       await search.getByLabel("Find alerts").fill(title);
       await Promise.all([
         p.waitForResponse(r=>r.url().includes("/alerts?") && new URL(r.url()).searchParams.get("q")===title && r.ok()),
         click("Search alerts"),
       ]);
       await p.locator(".queue-row").first().waitFor();
       assert((await p.locator(".queue-title-row strong").allTextContents()).every(label=>label.includes(title)));
       await click("All alerts");
       assert.equal(await search.getByLabel("Find alerts").inputValue(),title);
       await search.getByLabel("Find alerts").fill("zz-no-demo-alert-matches-this");
       await click("Search alerts");
       await p.getByText("No records match these filters.").waitFor();
       await click("Clear search");
       await p.locator(".queue-row").first().waitFor();
     }else if(section==="events"){
       await checkViews(p,"Search results view");
       await click("Event records");
       assert.equal(await p.getByRole("form",{name:"Hunt filters"}).count(),0);
       await click("Show query");
       await p.locator(".hunt-fields").waitFor();
       await p.getByLabel("Received during").selectOption("7d");
       await click("Run hunt");
       await p.locator('dl[aria-label="Current results page"]').waitFor();
       const [detailResponse]=await Promise.all([
         p.waitForResponse(r=>r.ok() && /\/events\/[^/]+$/.test(new URL(r.url()).pathname) && new URL(r.url()).searchParams.get("view")==="summary"),
         p.locator(".hunt-rows .queue-row").first().click(),
       ]);
       assert.equal((await detailResponse.json()).raw,undefined);
       const eventDetail=p.getByRole("region",{name:"Investigation details"});
       await eventDetail.locator(".event-detail-facts").waitFor();
       const [evidenceResponse]=await Promise.all([
         p.waitForResponse(r=>r.ok() && new URL(r.url()).searchParams.get("view")==="raw"),
         eventDetail.getByText("Raw evidence",{exact:true}).click(),
       ]);
       assert.equal(typeof (await evidenceResponse.json()).raw,"string");
       if(width>1100){
         const row=p.locator(".hunt-rows .queue-row").first();
         await row.click();
         await eventDetail.waitFor({state:"hidden"});
         assert.equal(await row.getAttribute("aria-pressed"),"false");
         assert(await row.evaluate(node=>node===document.activeElement));
       }else await eventDetail.getByRole("button",{name:"Close",exact:true}).click();
       await click("Event archive");
       await p.locator('ul[aria-label="Archived events"]').waitFor({state:"attached"});
       await click("Return to live events");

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
