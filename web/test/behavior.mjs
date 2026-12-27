import assert from "node:assert/strict";

export async function seedBehavior({url, token, defenderToken, providerTenant}) {
  const hour = Math.floor(Date.now() / 3600000) * 3600000 - 3600000;
  for (const device of [false,true]) {
    const records = Array.from({length:12}, (_,i) => {
      const recent = i >= 6;
      const time = recent ? hour + i*60000 : hour - (i+2)*86400000 + 14400000;
      const id = "demo-ueba-" + (device ? "device-" : "user-") + hour + "-" + i;
      const event = { schema_version:"1.3.0", time, class_uid:device ? 2004 : 3002,
        activity_id:1, status_id:!device && recent ? 2 : 1, message:"Synthetic behavior demo" };
      if (device) event.endpoint = {
        alert_id:id, provider_tenant_id:providerTenant, title:"Synthetic endpoint observation",
        severity:recent ? "high" : "low", status:"new", updated_at:new Date(time).toISOString(),
        devices:[{id:"demo-ueba-laptop",name:"demo-laptop.example",platform:"Windows"}],
      };
      else event.actor = "demo-ueba@example.test";
      return {id,event};
    });
    for (let attempt=0; attempt<2; attempt++) {
      const response = await fetch(url + "/api/v1/ingest/events", {
        method:"POST", headers:{Authorization:"Bearer " + (device ? defenderToken : token),"Content-Type":"application/json"},
        body:JSON.stringify({records}),
      });
      assert.equal(response.status,200);
      const body = await response.json();
      assert.equal(body.length,12);
      assert(body.every(item=>item.status === (attempt ? "duplicate" : "accepted")), JSON.stringify(body[0]));
    }
  }
}

export async function testBehavior({page,url,tenant,otherTenant,secret,...credentials}) {
  await seedBehavior({url,...credentials});
  const read = async workspace => {
    const response = await fetch(url+"/api/v1/tenants/"+workspace+"/behavior?state=alerted",{
      headers:{"X-Omnitrix-Subject":"browser-analyst","X-Omnitrix-Proxy-Secret":secret},
    });
    assert.equal(response.status,200);
    return (await response.json()).items.filter(row=>row.entity.startsWith("demo-ueba"));
  };
  let rows = [];
  for (let i=0;i<60 && rows.length<2;i++) {
    await new Promise(resolve=>setTimeout(resolve,500));
    rows = await read(tenant);
  }
  assert.equal(rows.length,2);
  for (const row of rows) {
    assert.equal(row.score,90);
    assert.equal(row.assessment.history,6);
    assert.equal(row.assessment.reasons.reduce((sum,r)=>sum+r.points,0),row.score);
    assert.equal(row.evidence.length,row.assessment.observed);
  }
  assert.deepEqual(await read(otherTenant),[]);
  const route = url+"/?tenant="+tenant+"&page=behavior";
  await page.goto(route);
  await page.getByRole("combobox",{name:"Entity type",exact:true}).selectOption("device");
  await page.getByRole("region",{name:"Risk ranking"}).getByRole("button",{name:/demo-ueba-laptop/}).first().click();
  const detail = page.getByRole("article",{name:"Behavior assessment"});
  await detail.getByText("demo-ueba-laptop",{exact:true}).waitFor();
  await detail.getByRole("button",{name:"Risk factors",exact:true}).click();
  await detail.locator(".entity-factor").first().waitFor();
  assert.equal(await detail.locator(".entity-factor").count(),5);
  await detail.locator(".entity-factor").first().getByText("36/40",{exact:true}).waitFor();
  await detail.locator(".entity-factor").first().getByRole("link",{name:"Event"}).waitFor();
  await page.setViewportSize({width:320,height:820});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await detail.getByRole("button",{name:"Overview"}).click();
  await detail.locator(".risk-reason").first().waitFor();
  assert(await detail.locator(".risk-reason > strong").evaluateAll(nodes=>nodes.every(n=>n.getClientRects().length===1 && n.scrollWidth<=n.clientWidth+1 && n.clientHeight<=parseFloat(getComputedStyle(n).lineHeight)+1)));
  await detail.getByRole("button",{name:"Baseline"}).click();
  await detail.getByRole("img").waitFor();
  await detail.getByRole("button",{name:"Evidence",exact:true}).click();
  await detail.locator(".risk-event").first().click();
  await page.getByText("Permanent event link").waitFor();
  await page.setViewportSize({width:1440,height:900});
  await page.goto(route);
  await page.getByLabel("Exact user or device ID").fill("demo-ueba@example.test");
  await page.locator(".risk-filters button[type=submit]").click();
  await page.getByRole("region",{name:"Risk ranking"}).getByRole("button",{name:/demo-ueba@example\.test/}).first().click();
  await detail.getByText("demo-ueba@example.test",{exact:true}).waitFor();
  await detail.getByText("Investigate alert",{exact:false}).click();
  await page.getByRole("region",{name:"Behavior risk"}).getByText("Activity surge").waitFor();
  await page.getByRole("button",{name:"Open case",exact:true}).click();
  await page.getByText("Permanent case link").waitFor();
  await page.goto(route);
  await page.getByRole("combobox",{name:"Entity type",exact:true}).selectOption("user");
  await page.getByRole("region",{name:"Risk ranking"}).getByRole("button",{name:/demo-ueba@example\.test/}).first().click();
  await detail.getByRole("button",{name:"Risk factors",exact:true}).click();
  await detail.locator(".entity-factor").filter({hasText:"Case history"}).getByRole("link",{name:"Case"}).waitFor();
  await detail.getByText("View linked case",{exact:false}).click();
  await page.getByText("Permanent case link").waitFor();
  console.log("UEBA passed for users, devices, replay, workspace isolation, evidence and case pivots");
}
