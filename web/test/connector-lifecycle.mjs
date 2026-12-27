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
    }
  }
  const click = name => page.getByRole("button", {name,exact:true}).click();
  await click("Connectors");
  await page.getByLabel("Source or provider").fill("lifecycle-entra");
  await click("Search");
  const sourceRow=page.locator(".connection-row").filter({hasText:"lifecycle-entra"});
  await sourceRow.getByText(/Poll succeeded/).waitFor();
  await sourceRow.getByText("Recent events",{exact:true}).waitFor();
  await click("Pause updates");
  await sourceRow.click();
  const pane=page.getByRole("region",{name:"Connection details"});
  await pane.getByText("Health history",{exact:true}).waitFor();
  await click("← Connections");
  await click("Resume updates");
  await click("Manage connectors");
  await page.getByRole("button",{name:"Register connector",exact:true}).waitFor();
  await click("← Live connections");
  await click("Tenable");
  await page.getByRole("region",{name:"Tenable synchronization"}).waitFor();
  await click("Event sources");
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Connector setup", exact: true }).click();
  await page.getByLabel("Find a registered source").fill("lifecycle-entra");
  const connector = page.getByRole("listitem").filter({ hasText: "lifecycle-entra" });
  await connector.getByText(/Last provider poll · Poll succeeded/).waitFor();
  await connector.getByRole("link", { name: "Alert from first event" }).click();
  await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
  console.log("Connector onboarding passed: three providers, permission failure and recovery, first-event links, and six isolated alerts across two workspaces");
}
