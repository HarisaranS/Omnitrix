// Opt-in localhost check. The benchmark may be running or completed.
import { chromium } from "playwright";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const creds=JSON.parse(readFileSync(new URL("../../.omnitrix-local/credentials.json",import.meta.url)));
const origin="http://127.0.0.1:8080";
const browser=await chromium.launch({channel:"chrome"});
try {
  const page=await browser.newPage({httpCredentials:{username:"analyst",password:creds.users.analyst,origin}});
  const errors=[];
  page.on("pageerror",err=>errors.push(err.message));
  const snapshot=()=>page.waitForResponse(r=>r.url().endsWith("/operations/live"),{timeout:22000});
  const initial=snapshot();
  await page.goto(origin+"/?tenant=local&page=operations#operations=Live+pipeline");
  const response=await initial;
  assert.equal(response.status(),200);
  const data=await response.json();
  const panel=page.getByRole("region",{name:"Live pipeline",exact:true});
  const button=name=>panel.getByRole("button",{name,exact:true});
  await panel.getByRole("heading",{name:"Local benchmark"}).waitFor();
  assert.equal((await snapshot()).status(),200);
  await button("Pause updates").click();
  await button("Host and workers").click();
  const host=panel.getByRole("region",{name:"Benchmark host and workers"});
  await host.getByText("Resource gaps",{exact:false}).waitFor();
  assert.equal(await host.getByText("Resource gaps",{exact:false}).locator("b").innerText(),String(data.resourceGaps));

  const sources=[
    {source:"entra",expected:100,stored:100,alerts:10,duplicates:0,missing:0,pending:0,mismatches:0,lag:24},
    {source:"okta",expected:100,stored:93,alerts:10,duplicates:3,missing:7,pending:0,mismatches:0,lag:35},
  ];
  let simulated={...data,status:"RUNNING",updated:Date.now()/1000,protected:true,battery:27,resourceGaps:1,rates:[50,null,75],sources};
  await page.route("**/operations/live",route=>route.fulfill({json:simulated}));
  await button("Refresh snapshot").click();
  await host.getByText("1",{exact:true}).first().waitFor();
  await panel.getByText(/27% remaining/).waitFor();
  await button("Connector delivery").click();
  const delivery=panel.getByRole("region",{name:"Benchmark connector delivery"});
  await delivery.getByText(/7 missing · 3 duplicate alerts/).waitFor();
  await delivery.getByText("Healthy",{exact:true}).waitFor();
  await button("Overview").click();
  await panel.getByRole("button",{name:"Interval 2 · Sampling gap"}).click();
  await panel.getByRole("status").filter({hasText:"Interval 2 · Sampling gap"}).waitFor();
  assert.equal(await panel.getByText(/Continuous 24-hour coverage unverified/).count(),1);
  simulated={...simulated,updated:1};
  const resumed=snapshot();
  await button("Resume updates").click();
  await resumed;
  await panel.getByRole("status").filter({hasText:"STALE"}).waitFor();
  await button("Connector delivery").click();
  assert.equal(await delivery.getByText("Healthy",{exact:true}).count(),0);

  for(const width of [1440,1280,320]){
    await page.setViewportSize({width,height:680});
    for(const view of ["Overview","Connector delivery","Host and workers"]){
      await button(view).click();
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    }
  }
  assert.deepEqual(errors,[]);
  console.log("Live benchmark passed: real snapshot, polling, pause and resume, chart gaps, stale status, source integrity and responsive views");
} finally {
  await browser.close();
}
