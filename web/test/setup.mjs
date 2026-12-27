import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testSetup({ page, reviewer, url, tenant, otherTenant, secret }) {
  const subject = "onboarding-viewer";
  const setup = "tenants/" + tenant + "/setup";
  async function request(path, { identity = "browser-analyst", method = "GET", body, token } = {}) {
    return fetch(url + "/api/v1/" + path, {
      method,
      headers: {
        "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": identity,
        "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }
  await page.getByLabel("Workspace").selectOption(tenant);
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("heading", { name: "Workspace setup" }).waitFor();
  assert.equal((await request("tenants/" + otherTenant + "/setup")).status, 403);
  assert.equal((await request(setup, { identity: "browser-reviewer" })).status, 403);
  assert.equal((await request(setup + "/team", { method: "PUT", body: { subject: "browser-analyst", role: "remove" } })).status, 409);
  await page.getByLabel("Identity subject").fill(subject);
  await page.getByLabel("Workspace role").selectOption("viewer");
  await page.getByRole("button", { name: "Save team role" }).click();
  await page.getByText(subject + " · viewer", { exact: true }).waitFor();
  const viewerSession = await request("session", { identity: subject });
  assert.equal(viewerSession.status, 200);
  const viewer = (await viewerSession.json())[0];
  assert.equal(viewer.tenant, tenant);
  assert(!viewer.scopes.includes("cases:write"));
  assert.equal((await request("tenants/" + otherTenant + "/events", { identity: subject })).status, 403);
  assert.equal((await request(setup + "/test", { identity: subject, method: "POST", body: {} })).status, 403);

  await page.getByRole("button", { name: "Edit " + subject }).click();
  await page.getByLabel("Workspace role").selectOption("analyst");
  await page.getByRole("button", { name: "Save team role" }).click();
  await page.getByText(subject + " · analyst", { exact: true }).waitFor();
  const roster = await request("tenants/" + tenant + "/case-assignees?q=onboarding");
  assert((await roster.json()).items.includes(subject));
  await page.getByRole("button", { name: "Continue to connectors" }).click();
  await page.getByLabel("Source name").fill("setup-webhook");
  await page.getByLabel("Secret reference").fill("secret://fixture/setup-webhook");
  await page.getByRole("button", { name: "Register connector" }).click();
  const tokenBox = page.getByRole("textbox", { name: "Collector token", exact: true });
  await tokenBox.waitFor();
  const original = await tokenBox.inputValue();
  assert(original.startsWith("omx~" + tenant + "~"));
  const listing = await request(setup);
  const listingText = await listing.text();
  assert(listingText.includes("secret://fixture/setup-webhook"));
  assert(!listingText.includes(original));

  await page.getByRole("button",{name:"Source inventory",exact:true}).click();
  await page.getByRole("button",{name:/^setup-webhook/}).click();
  await page.getByRole("button", { name: "Rotate setup-webhook token" }).click();
  await page.getByRole("button",{name:"Confirm rotation",exact:true}).click();
  const rotated = await tokenBox.inputValue();
  assert.notEqual(rotated, original);
  const body = { records: [{ id: "setup-provider-event", event: {
    schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 1,
    message: "Managed collector verification",
  } }] };
  assert.equal((await request("ingest/events", { method: "POST", body, token: original })).status, 401);
  const ingress = await request("ingest/events", { method: "POST", body, token: rotated });
  assert.equal(ingress.status, 200);
  assert.equal((await ingress.json())[0].status, "accepted");
  const operations = await request("tenants/" + tenant + "/operations");
  const latestLiveIntake = (await operations.json()).sources.find((row) => row.source === "setup-webhook");
  assert.equal(latestLiveIntake?.status, "recent");

  const connectorReport = (body) => request("ingest/status", { method: "POST", token: rotated, body });
  assert.equal((await connectorReport({ state: "retrying", error_code: "intake_unavailable", attempt: 1 })).status, 204);
  assert.equal((await connectorReport({ state: "retrying", error_code: "intake_unavailable", attempt: 1 })).status, 204);
  assert.equal((await connectorReport({ state: "healthy", attempt: 2 })).status, 204);
  const corrected = { id: "repair-fixture", event: { ...body.records[0].event, status_id: 2, message: "Replayed fixture event" } };
  const invalid = { ...corrected, event: { ...corrected.event, schema_version: "bad-schema" } };
  const failed = async (record) => {
    const response = await request("ingest/events", { method: "POST", body: { records: [record] }, token: rotated });
    assert.equal(response.status, 200);
    return (await response.json())[0];
  };
  const quarantine = await failed(invalid);
  assert.equal(quarantine.status, "invalid");
  assert(quarantine.quarantine_id);
  assert.equal((await failed(invalid)).quarantine_id, quarantine.quarantine_id);
  const conflict = await failed({ ...body.records[0], event: { ...body.records[0].event, status_id: 2 } });
  assert.equal(conflict.status, "conflict");
  const queue = "tenants/" + tenant + "/operations/failed-records";
  const unbound = await failed({ ...invalid, id: "", raw: { message: "a".repeat(33 * 1024) } });
  assert.equal(unbound.status, "invalid");
  assert(unbound.quarantine_id);
  const unsafe = await request(queue + "/" + unbound.quarantine_id);
  assert.equal((await unsafe.json()).replayable, false);
  assert.equal((await request(queue + "/" + unbound.quarantine_id + "/replay", {
    method: "POST", body: { record: corrected },
  })).status, 409);
  assert.equal((await request(queue + "/" + quarantine.quarantine_id, { identity: "browser-reviewer" })).status, 403);
  assert.equal((await request("tenants/" + otherTenant + "/operations/failed-records/" + quarantine.quarantine_id, { identity: "foreign-only" })).status, 404);
  assert.equal((await request(queue + "/" + conflict.quarantine_id + "/replay", { method: "POST", body: { record: corrected } })).status, 409);
  assert.equal((await request(queue + "/" + quarantine.quarantine_id + "/replay", { method: "POST",
    body: { record: { ...corrected, id: "wrong-id" } } })).status, 400);

  await page.getByRole("button", { name: "Operations", exact: true }).click();
  const managedSource = page.getByRole("listitem").filter({ hasText: "setup-webhook" });
  await managedSource.getByText(/Latest ingestion lag/).waitFor();
  await managedSource.getByRole("button", { name: "Health history for setup-webhook" }).click();
  await page.getByRole("region", { name: "Source health history" }).getByText("Omnitrix intake unavailable", { exact: true }).waitFor();
  const history = await request("tenants/" + tenant + "/operations/health-history?source=setup-webhook");
  assert.deepEqual((await history.json()).items.map((item) => item.state), ["healthy", "retrying"]);

  await page.getByText("Failed records", { exact: true }).click();
  const failureView=page.getByRole("search",{name:"Search failed records"});
  await failureView.getByLabel("Record status").selectOption("conflict");
  await page.getByRole("list",{name:"Failed record queue"}).getByText("Event ID conflict",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Review repair-fixture",exact:true}).count(),0);
  await failureView.getByLabel("Record status").selectOption("invalid");
  await failureView.getByLabel("Source or event ID").fill("repair-fixture");
  await failureView.getByRole("button",{name:"Search",exact:true}).click();
  await page.getByRole("button", { name: "Review repair-fixture", exact: true }).click();
  await page.getByLabel("Corrected intake record").fill("{broken");
  await page.getByRole("button",{name:"Replay record",exact:true}).click();
  await page.getByRole("alert").filter({hasText:"Enter a valid JSON intake record."}).waitFor();
  await page.getByLabel("Corrected intake record").fill(JSON.stringify(corrected));
  await page.getByRole("button", { name: "Replay record", exact: true }).click();
  await page.getByRole("status").filter({hasText:"Record replayed."}).waitFor();
  await failureView.getByLabel("Record status").selectOption("replayed");
  const replayLink = page.getByRole("link", { name: "Open replayed event", exact: true });
  await replayLink.waitFor();
  const replayHref = await replayLink.getAttribute("href");
  const replayID = new URL(replayHref, url).searchParams.get("id");
  const retryReplay = await request(queue + "/" + quarantine.quarantine_id + "/replay", { method: "POST", body: { record: corrected } });
  assert.equal(retryReplay.status, 200);
  assert.equal((await retryReplay.json()).event_id, replayID);
  let replayed;
  for (let attempt = 0; attempt < 25; attempt++) {
    const evidence = await request("tenants/" + tenant + "/events/" + replayID);
    assert.equal(evidence.status, 200);
    replayed = await evidence.json();
    if (replayed.alert_id) break;
    await setTimeout(100);
  }
  assert(replayed.alert_id);
  const afterReplay = await (await request("tenants/" + tenant + "/operations")).json();
  assert.equal(afterReplay.sources.find((row) => row.source === "setup-webhook")?.last_received_at, latestLiveIntake.last_received_at);
  await page.goto(url + replayHref);
  await page.getByRole("heading", { name: "repair-fixture", exact: true }).waitFor();
  await page.getByRole("button", { name: "View alert", exact: true }).waitFor();

  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Continue to connectors" }).click();
  await page.getByRole("button",{name:"Source inventory",exact:true}).click();
  await page.getByRole("button",{name:/^setup-webhook/}).click();
  await page.getByRole("button", { name: "Revoke setup-webhook token" }).click();
  await page.getByRole("button",{name:"Confirm revocation",exact:true}).click();
  await page.getByText(/Credential revoked/).waitFor();
  assert.equal((await request("ingest/events", { method: "POST", body, token: rotated })).status, 401);
  await page.getByRole("button", { name: "Continue to verification" }).click();
  await page.getByRole("button", { name: "Send pipeline test" }).click();
  const eventLink = page.getByRole("link", { name: "Open test event" });
  const alertLink = page.getByRole("link", { name: "Open test alert" });
  await eventLink.waitFor();
  await alertLink.waitFor();
  const eventHref = await eventLink.getAttribute("href");
  const alertHref = await alertLink.getAttribute("href");
  const testID = new URL(eventHref, url).searchParams.get("id");
  const testResult = await request(setup + "?test=" + testID);
  assert.equal((await testResult.json()).test.event_id, testID);
  const focusedTest=await (await request(setup+"?view=test&test="+testID)).json();
  assert.deepEqual(focusedTest.team,[]);
  assert.deepEqual(focusedTest.connectors,[]);
  assert.equal(focusedTest.test.event_id,testID);
  const wrongSource = await request(setup + "?test=" + replayID);
  assert.equal((await wrongSource.json()).test, undefined);
  await page.goto(url + eventHref);
  await page.getByRole("heading", { name: /^setup-\d+$/ }).waitFor();
  await page.getByRole("button", { name: "Show query", exact: true }).click();
  await page.getByLabel("Actor or message").fill("Omnitrix onboarding test");
  await page.getByRole("button", { name: "Search last 24 hours" }).click();
  await page.getByRole("button", { name: /Omnitrix onboarding test/ }).waitFor();
  await page.goto(url + alertHref);
  await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();

  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button",{name:"Data policy",exact:true}).click();
  const dataSettings=page.getByRole("form",{name:"Data policy settings",exact:true});
  const initial=await (await request(setup+"/data-policy")).json();
  await dataSettings.getByLabel("Daily event quota").fill("25000");
  await dataSettings.getByLabel("Daily byte quota").fill("12500000");
  await dataSettings.getByLabel("Retention days").fill("7");
  await dataSettings.getByRole("button",{name:"Save data policy",exact:true}).click();
  await page.getByText("Data policy saved.",{exact:true}).waitFor();
  await page.reload();
  await dataSettings.waitFor();
  assert.equal(await dataSettings.getByLabel("Daily event quota").inputValue(),"25000");
  assert.equal(await dataSettings.getByLabel("Retention days").inputValue(),"7");
  assert.equal((await request(setup+"/data-policy",{method:"PUT",body:initial.policy})).status,200);
  await page.getByRole("button",{name:"Team roles",exact:true}).click();
  await page.getByLabel("Filter team by role").selectOption("analyst");
  await page.getByRole("button", { name: "Edit " + subject }).click();
  await page.getByLabel("Workspace role").selectOption("remove");
  await page.getByRole("button", { name: "Save team role" }).click();
  await page.getByText(subject + " · analyst", { exact: true }).waitFor({ state: "detached" });
  assert.equal((await request("session", { identity: subject })).status, 403);
  assert.equal(await reviewer.getByRole("button", { name: "Setup", exact: true }).count(), 0);
  console.log("Workspace setup passed: protected roles, one-time collector credentials, rotation, revocation, search, alert evidence and tenant isolation");
}
