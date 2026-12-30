import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testConnectorLifecycle({ url, tenant, otherTenant, secret, page }) {
  const microsoftTenant = "a7745edf-47a6-4351-b241-d88962269cf8";
  const providers = {
    entra: "entra_access",
    cloudtrail: "aws_access",
    defender: "defender_access",
  };
  const request = (path, subject, body, token) => fetch(url + "/api/v1/" + path, {
    method: body ? "POST" : "GET",
    headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject,
      "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json",
      ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: body && JSON.stringify(body),
  });
  async function setup(workspace, subject) {
    const response = await request("tenants/" + workspace + "/setup", subject);
    assert.equal(response.status, 200);
    return (await response.json()).connectors;
  }

  const results = new Map();
  for (const [workspace, subject] of [[tenant, "browser-analyst"], [otherTenant, "foreign-only"]]) {
    for (const [provider, errorCode] of Object.entries(providers)) {
      const source = "lifecycle-" + provider;
      const isDefender = provider === "defender";
      const register = await request("tenants/" + workspace + "/setup/connectors", subject, {
        action: "register", provider, source, secret_ref: "secret://fixture/" + provider,
        stale_after_minutes: 60, ...(isDefender ? { defender_tenant_id: microsoftTenant } : {}),
      });
      assert.equal(register.status, 200);
      const { token } = await register.json();
      let row = (await setup(workspace, subject)).find((item) => item.source === source);
      assert.equal(row.poll_state, undefined);
      assert.equal(row.first_event_id, undefined);
      assert.equal((await request("ingest/status", subject, { state: "error", error_code: errorCode, attempt: 1 }, token)).status, 204);
      row = (await setup(workspace, subject)).find((item) => item.source === source);
      assert.equal(row.poll_error, errorCode);
      assert.equal(row.first_event_id, undefined);
      assert.equal((await request("ingest/status", subject, { state: "healthy", attempt: 1 }, token)).status, 204);
      row = (await setup(workspace, subject)).find((item) => item.source === source);
      assert.equal(row.poll_state, "healthy");
      assert.equal(row.first_event_id, undefined);
      const time = Date.now();
      const event = { schema_version: "1.3.0", time, class_uid: isDefender ? 2004 : 3002,
        activity_id: 1, status_id: isDefender ? 1 : 2, message: "Connector lifecycle fixture" };
      if (isDefender) event.endpoint = {
        alert_id: "lifecycle-alert", provider_tenant_id: microsoftTenant,
        title: "Connector lifecycle fixture", severity: "high", status: "new", updated_at: new Date(time).toISOString(),
      };
      const submit = await request("ingest/events", subject, { records: [{ id: "same-provider-id", event }] }, token);
      assert.equal(submit.status, 200);
      assert.equal((await submit.json())[0].status, "accepted");
      for (let attempt = 0; attempt < 40; attempt++) {
        row = (await setup(workspace, subject)).find((item) => item.source === source);
        if (row.first_event_alert_id) break;
        await setTimeout(150);
      }
      assert(row.first_event_id);
      assert(row.first_event_alert_id);
      assert.equal((await request("tenants/" + workspace + "/events/" + row.first_event_id, subject)).status, 200);
      assert.equal((await request("tenants/" + workspace + "/alerts/" + row.first_event_alert_id, subject)).status, 200);
      const foreignWorkspace = workspace === tenant ? otherTenant : tenant;
      const foreignSubject = workspace === tenant ? "foreign-only" : "browser-analyst";
      assert.equal((await request("tenants/" + foreignWorkspace + "/events/" + row.first_event_id, foreignSubject)).status, 404);
      assert.equal((await request("tenants/" + foreignWorkspace + "/alerts/" + row.first_event_alert_id, foreignSubject)).status, 404);
      assert(!results.has(row.first_event_id));
      results.set(row.first_event_id, row.first_event_alert_id);
      if (workspace === tenant && provider === "entra") {
        for (let i = 0; i < 8; i++) {
          assert.equal((await request("ingest/status", subject, {state:"error",error_code:errorCode,attempt:1}, token)).status,204);
          assert.equal((await request("ingest/status", subject, {state:"healthy",attempt:1}, token)).status,204);
        }
      }
    }
  }
  const click = name => page.getByRole("button", {name,exact:true}).click();
  await click("Connectors");
  await click("Connector catalog");
  const catalog=page.getByRole("region",{name:"Connector catalog",exact:true});
  await catalog.getByText("ServiceNow Security Incident Response",{exact:true}).waitFor();
  await catalog.getByLabel("Search connectors").fill("crowdstrike");
  assert.equal(await catalog.getByRole("listitem").count(),2);
  await catalog.getByLabel("Category").selectOption("Network and email");
  await catalog.getByText("No matching connector options.").waitFor();
  await click("Clear filters");
  const tenable=catalog.getByRole("listitem").filter({hasText:"Tenable Vulnerability Management"});
  await tenable.locator("summary").press("Enter");
  await tenable.getByText("deploy/TENABLE.md",{exact:true}).waitFor();
  await click("Event sources");
  await page.getByLabel("Source or provider").fill("lifecycle-entra");
  await click("Search");
  const sourceRow=page.locator(".connection-row").filter({hasText:"lifecycle-entra"});
  await sourceRow.getByText(/Poll succeeded/).waitFor();
  await sourceRow.getByText("Recent events",{exact:true}).waitFor();
  await click("Pause updates");
  await sourceRow.click();
  const pane=page.getByRole("region",{name:"Connection details"});
  await pane.getByRole("button",{name:"Health history",exact:true}).click();
  const samples=pane.locator(".health-strip a");
  await samples.first().click();
  assert.equal(await pane.locator("li:focus").count(),1);
  const viewport=page.viewportSize();
  await page.setViewportSize({width:1440,height:640});
  const scroller=pane.getByRole("region",{name:"Scrollable details"});
  await scroller.evaluate(node=>node.scrollTop=0);
  await scroller.hover();
  await page.mouse.wheel(0,400);
  await page.waitForFunction(()=>document.querySelector('[aria-label="Connection details"] .record-pane-content')?.scrollTop>0);
  await page.setViewportSize({width:390,height:640});
  assert.equal(await scroller.evaluate(node=>node.scrollHeight<=node.clientHeight+1),true);
  await pane.locator("li[id^=health-]").last().scrollIntoViewIfNeeded();
  assert(await pane.locator("li[id^=health-]").last().evaluate(node=>node.getBoundingClientRect().bottom<=window.innerHeight+1));
  if (viewport) await page.setViewportSize(viewport);
  await pane.getByRole("button",{name:"Refresh history",exact:true}).click();
  await pane.getByRole("button",{name:"Manage source",exact:true}).click();
  await page.getByRole("region",{name:"Connector management"}).getByText("secret://fixture/entra",{exact:true}).waitFor();
  await click("← Live connections");
  await pane.getByRole("button",{name:"Search events",exact:true}).click();
  await page.getByRole("heading",{name:"Event search",exact:true}).waitFor();
  await click("Connectors");
  await page.getByLabel("Source or provider").fill("lifecycle-entra");
  await click("Search");
  await sourceRow.click();
  await click("← Connections");
  if(await page.getByRole("button",{name:"Resume updates",exact:true}).count())await click("Resume updates");
  await click("Manage connectors");
  const manager=page.getByRole("region",{name:"Connector management"});
  await manager.getByLabel("Source name").fill("ui-connector");
  const reference="secret://fixture/ui-connector";
  await manager.getByLabel("Secret reference").fill(reference);
  await manager.getByRole("button",{name:"Register connector",exact:true}).click();
  const tokenField=manager.getByRole("textbox",{name:"Collector token",exact:true});
  await tokenField.waitFor();
  const original=await tokenField.inputValue();
  await manager.getByRole("button",{name:"Hide token",exact:true}).click();
  assert.equal(await tokenField.count(),0);
  const setupPath="tenants/"+tenant+"/setup/connectors";
  const overview=await request(setupPath,"browser-analyst");
  assert.equal(overview.status,200);
  assert.match(overview.headers.get("cache-control"),/no-store/);
  const overviewText=await overview.text();
  assert(!overviewText.includes(reference)&&!overviewText.includes(original));
  assert.equal((await request(setupPath,"browser-reviewer")).status,403);
  assert.equal((await request("tenants/"+otherTenant+"/setup/connectors?source=ui-connector","browser-analyst")).status,403);
  assert.deepEqual((await (await request("tenants/"+otherTenant+"/setup/connectors?source=ui-connector","foreign-only")).json()).connectors,[]);
  await click("Source inventory");
  await manager.getByLabel("Find a registered source").fill("ui-connector");
  await manager.getByRole("button",{name:/^ui-connector/}).click();
  await manager.getByText(reference,{exact:true}).waitFor();
  await click("Edit ui-connector");
  await manager.getByLabel("Stale after minutes").fill("45");
  await click("Save connector settings");
  await manager.getByText("Connector settings saved.",{exact:true}).waitFor();
  await manager.getByText("Credential active · Stale after 45 minutes",{exact:true}).waitFor();
  await click("Rotate ui-connector token");
  await manager.getByRole("region",{name:"Confirm credential change"}).getByRole("button",{name:"Cancel",exact:true}).click();
  assert.equal(await tokenField.count(),0);
  await click("Rotate ui-connector token");
  await click("Confirm rotation");
  await tokenField.waitFor();
  const rotated=await tokenField.inputValue();
  assert.notEqual(original,rotated);
  assert.equal((await request("ingest/status","browser-analyst",{state:"healthy",attempt:1},original)).status,401);
  assert.equal((await request("ingest/status","browser-analyst",{state:"healthy",attempt:1},rotated)).status,204);
  await click("Hide token");
  await click("Revoke ui-connector token");
  await click("Confirm revocation");
  await manager.getByText("Collector token revoked.",{exact:true}).waitFor();
  assert.equal((await request("ingest/status","browser-analyst",{state:"healthy",attempt:1},rotated)).status,401);
  await click("← Live connections");
  await click("Tenable");
  await page.getByRole("region",{name:"Tenable synchronization"}).waitFor();
  await click("Event sources");
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Connector setup", exact: true }).click();
  await click("Source inventory");
  await page.getByLabel("Find a registered source").fill("lifecycle-entra");
  const connector = page.getByRole("listitem").filter({ hasText: "lifecycle-entra" });
  await connector.getByRole("button",{name:/^lifecycle-entra/}).click();
  await connector.getByText(/Last provider poll · Poll succeeded/).waitFor();
  await connector.getByRole("link", { name: "Alert from first event" }).click();
  await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
  console.log("Connector onboarding passed: provider failure and recovery, history, credential registration, editing, rotation, revocation, first-event links and workspace isolation");
}
