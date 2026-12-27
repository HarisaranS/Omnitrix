// Opt-in localhost check. Requires the isolated multi24 sampler.
import {chromium} from "playwright";
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
const creds=JSON.parse(readFileSync(new URL("../../.omnitrix-local/credentials.json",import.meta.url)));
const origin="http://127.0.0.1:8080";
const browser=await chromium.launch();
try{
  const page=await browser.newPage({httpCredentials:{username:"analyst",password:creds.users.analyst,origin}});
  const errors=[];
  page.on("pageerror",err=>errors.push(err.message));
  const snapshot=()=>page.waitForResponse(r=>r.url().endsWith("/operations/live"),{timeout:22000});
  const initial=snapshot();
  await page.goto(origin+"/?tenant=local&page=operations#operations=Live+pipeline");
  const response=await initial;
  assert.equal(response.status(),200);
  const data=await response.json();
  const panel=page.locator(".load-board");
  await panel.waitFor();
  assert.equal(await panel.locator(".load-source").count(),5);
  assert.equal(await panel.getByText("Sleep protection",{exact:false}).first().locator("b").innerText(),data.protected?"Active":"Inactive");
  assert.equal(await panel.getByText("Resource gaps",{exact:false}).locator("b").innerText(),String(data.resourceGaps));
  assert.ok(data.resourceTime && data.intakeTime);
  assert.equal(Object.keys(data.workflow).length,4);
  for(const value of Object.values(data.workflow)){
    assert.ok(await panel.getByText(value,{exact:true}).count()>0);
  }
  if(data.battery!=null)await panel.getByText(new RegExp(data.battery+"% remaining")).waitFor();
  for(const item of data.sources){
    const row=panel.locator(".load-source").filter({hasText:item.source});
    assert.ok((await row.innerText()).includes(item.stored+" / "+item.expected));
  }
  for(const width of [1366,320]){
    await page.setViewportSize({width,height:860});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  }
  assert.equal((await snapshot()).status(),200);
  await page.route("**/operations/live",route=>route.fulfill({json:{...data,resourceGaps:1,updated:1,sources:data.sources.map((s,i)=>({...s,missing:i===0?7:0,duplicates:i===0?3:0}))}}));
  await panel.getByText("Refresh snapshot").click();
  await panel.getByText(/STALE/).waitFor();
  await panel.getByText(/Continuous 24-hour coverage unverified/).waitFor();
  await panel.getByText(/7 missing · 3 duplicate alerts/).waitFor();
  assert.equal(await panel.getByText("Healthy").count(),0);
  assert.deepEqual(errors,[]);
  console.log("Live source measurements, narrow and desktop layouts, automatic polling, stale data and mismatch warnings passed");
}finally{await browser.close();}
