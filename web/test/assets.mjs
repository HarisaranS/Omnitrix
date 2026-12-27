import assert from "node:assert/strict";

export async function testAssets({ page, secret, url, tenant, otherTenant }) {
  const owner = "browser-analyst";
  function call(workspace, suffix, subject = owner, method = "GET", payload) {
    return fetch(url + "/api/v1/tenants/" + workspace + suffix, {
      method,
      headers: {
        "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
        "Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console",
      },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
  }
  async function findEvent(workspace, sourceID) {
    const response = await call(workspace, "/events");
    assert.equal(response.status, 200);
    const item = (await response.json()).items.find((event) => event.source_event_id === sourceID);
    assert(item, "Expected retained fixture event " + sourceID);
    return item.id;
  }

  const event = await findEvent(tenant, "browser-event");
  const foreignEvent = await findEvent(otherTenant, "other-entra");
  await page.getByLabel("Workspace", { exact: true }).selectOption(tenant);
  await page.getByRole("button", { name: "Assets", exact: true }).click();
  await page.getByRole("button", { name: "New asset", exact: true }).click();
  await page.getByLabel("Hostname", { exact: true }).fill("finance-workstation");
  await page.getByLabel("IP address (optional)").fill("2001:db8::25");
  await page.getByLabel("Owner", { exact: true }).fill("Finance IT");
  await page.getByRole("combobox",{name:"Criticality",exact:true}).selectOption("high");
  await page.getByRole("button", { name: "Save asset", exact: true }).click();

  const detail = page.getByRole("region", { name: "Asset details" });
  await detail.getByRole("heading", { name: "finance-workstation", exact: true }).waitFor();
  await detail.getByText("2001:db8::25", { exact: true }).waitFor();
  const list = await call(tenant, "/assets");
  assert.equal(list.status, 200);
  const [asset] = (await list.json()).items;
  assert.equal(asset.owner, "Finance IT");
  assert.equal(asset.criticality, "high");
  const path = "/assets/" + asset.id;
  assert.equal((await call(otherTenant, path)).status, 404);
  assert.equal((await call(otherTenant, path, "foreign-only", "PATCH", {
    hostname: asset.hostname, owner: asset.owner, ip: asset.ip, criticality: asset.criticality, revision: 1,
  })).status, 404);
  assert.equal((await call(tenant, path, "browser-delegate")).status, 403);
  assert.equal((await call(tenant, path, "browser-reviewer", "PATCH", {})).status, 403);
  assert.equal((await call(tenant, path + "/events/" + foreignEvent, owner, "PUT")).status, 404);

  await detail.getByRole("button", { name: "Edit asset", exact: true }).click();
  await detail.getByLabel("Owner", { exact: true }).fill("Endpoint Operations");
  await detail.getByRole("combobox",{name:"Criticality",exact:true}).selectOption("critical");
  await detail.getByRole("button", { name: "Save asset", exact: true }).click();
  await detail.getByText("Endpoint Operations", { exact: true }).waitFor();
  assert.equal((await call(tenant, path, owner, "PATCH", {
    hostname: asset.hostname, owner: asset.owner, ip: asset.ip, criticality: asset.criticality, revision: 1,
  })).status, 409);

  await detail.getByRole("button", { name: "Evidence", exact: true }).click();
  await detail.getByRole("button", { name: "Add event link", exact: true }).click();
  await detail.getByLabel("Event ID", { exact: true }).fill(event);
  await detail.getByRole("button", { name: "Link event", exact: true }).click();
  assert.equal((await call(tenant, path + "/events/" + event, owner, "PUT")).status, 200);

  const eventLink = detail.getByRole("link", { name: "browser-event", exact: true });
  const alertLink = detail.getByRole("link", { name: "Failed sign-in", exact: true });
  const caseLink = detail.getByRole("link", { name: "Open related case", exact: true });
  await eventLink.waitFor();
  assert.equal(await eventLink.count(), 1);
  const evidencePage = await page.context().newPage();
  try {
    for (const [link, expected, title] of [
      [eventLink, "event", "browser-event"], [alertLink, "alert", "Failed sign-in"], [caseLink, "case", "Failed sign-in"],
    ]) {
      const href = new URL(await link.getAttribute("href"), url);
      assert.equal(href.searchParams.get("evidence"), expected);
      assert.equal(href.searchParams.get("tenant"), tenant);
      await evidencePage.goto(href.href);
      await evidencePage.getByRole("heading", { name: title, exact: true }).waitFor();
    }
  } finally {
    await evidencePage.close();
  }

  await detail.getByRole("button", { name: "Unlink event", exact: true }).click();
  await detail.getByRole("button", { name: "Confirm unlink", exact: true }).click();
  await detail.getByText("No linked events on this page.", { exact: true }).waitFor();
  await page.getByLabel("Workspace", { exact: true }).selectOption(otherTenant);
  await page.getByRole("button", { name: "Assets", exact: true }).click();
  await page.getByText("No managed assets.", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "finance-workstation", exact: true }).count(), 0);
  const ownAsset = await call(otherTenant, "/assets", "foreign-only", "POST", {
    hostname: "finance-workstation", owner: "Other workspace owner", ip: "", criticality: "low",
  });
  assert.equal(ownAsset.status, 201);
  const other = await ownAsset.json();
  assert.equal((await call(tenant, "/assets/" + other.id)).status, 404);
  const retained = await findEvent(tenant, "related-browser-event");
  assert.equal((await call(tenant, path + "/events/" + retained, owner, "PUT")).status, 200);
  await page.getByLabel("Workspace", { exact: true }).selectOption(tenant);
  const button = name => page.getByRole("button",{name,exact:true});
  await button("Vulnerabilities").click();
  await button("Add finding").click();
  await page.waitForURL(url => url.searchParams.get("remediation") === "new");
  assert.equal(await page.getByRole("region",{name:"Findings queue"}).count(),0);
  await page.getByLabel("Affected asset").selectOption(asset.id);
  assert.equal(await page.getByLabel("Remediation owner").inputValue(),"Endpoint Operations");
  await page.getByLabel("Finding title").fill("Outdated package");
  await page.getByLabel("Reference",{exact:true}).fill("TEST-42");
  await page.getByLabel("Affected component").fill("Agent");
  await page.getByLabel("CVSS score").fill("9.5");
  await page.getByLabel("Known exploitation").check();
  await page.getByLabel("Due date (UTC)").fill("2025-01-01");
  await page.getByLabel("Evidence and recommended fix").fill("Inventory report recommends an update");
  await button("Save finding").click();
  await page.getByText("Risk 97/100",{exact:true}).waitFor();
  const result=await call(tenant,"/findings?state=overdue");
  assert.equal(result.status,200);
  const [finding]=(await result.json()).items;
  const findingPath="/findings/"+finding.id;
  assert.equal((await call(otherTenant,findingPath,"foreign-only")).status,404);
  assert.equal((await call(tenant,findingPath,"browser-viewer","PATCH",{})).status,403);
  const proposal={owner:"IT",note:"Fix",due:"2026-01-01",revision:1,state:"verified"};
  assert.equal((await call(tenant,findingPath,owner,"PATCH",proposal)).status,400);
  for (const state of ["working","review","verified","open"]) {
    await button(state==="open"?"Reopen finding":"Update remediation").click();
    await page.waitForURL(url => url.searchParams.get("remediation") === finding.id);
    if (state==="working") await page.reload();
    await page.getByLabel("Remediation status").selectOption(state);
    await page.getByLabel("Remediation owner").fill("IT");
    await page.getByLabel("Progress or verification evidence").fill("Evidence for "+state);
    await button("Save update").click();
    await page.getByText("Evidence for "+state,{exact:true}).waitFor();
    assert.equal(new URL(page.url()).searchParams.has("remediation"),false);
  }
  assert.equal((await call(tenant,findingPath,owner,"PATCH",proposal)).status,409);
  assert.equal((await (await call(tenant,findingPath)).json()).history.length,5);
  await button("← Findings queue").click();
  await page.getByLabel("Queue filter").selectOption("overdue");
  const row=page.locator(".finding-row").filter({hasText:"TEST-42"});
  await row.click();
  const pane=page.getByRole("region",{name:"Vulnerability workspace"});
  const history=pane.getByRole("region",{name:"Remediation history"});
  const overview=pane.getByRole("region",{name:"Finding overview"});
  await history.waitFor();
  const stages=history.getByRole("list",{name:"Remediation pipeline"});
  assert.deepEqual(await stages.getByRole("listitem").count(),4);
  assert.match(await stages.locator("[aria-current=step]").innerText(),/^Open/);
  const updates=history.getByRole("list",{name:"Updates, newest first"});
  await updates.getByText("Verified → Open",{exact:true}).waitFor();
  await updates.getByText("In progress → Awaiting verification",{exact:true}).waitFor();
  await pane.getByRole("button",{name:"Overview",exact:true}).click();
  await overview.waitFor();
  assert.equal(await history.isVisible(),false);
  await pane.getByRole("button",{name:"Remediation history",exact:true}).click();
  await history.waitFor();
  assert.equal(await overview.isVisible(),false);
  if(await pane.getByRole("button",{name:"Expand details"}).isVisible()){
    await button("Expand details").click();
    assert.equal(await row.isVisible(),false);
    await button("Show list").click();
  }
  await pane.press("Escape");
  await page.waitForFunction(()=>document.activeElement?.matches(".finding-row"));
  await row.click();
  await button("View asset · finance-workstation").click();
  await detail.getByText("Endpoint Operations",{exact:true}).waitFor();
  console.log("Vulnerability remediation passed including ownership, verification, reopening and isolation");
  console.log("Asset inventory passed: create, edit, stale revision, event/alert/case drill-down, duplicate linking, unlink, and workspace isolation");
}
