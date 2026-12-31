import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { setTimeout } from "node:timers/promises";

export async function testCaseSLASettings({ page, url, tenant, otherTenant, secret, token, otherToken }) {
  const local = "tenants/" + tenant;
  const foreign = "tenants/" + otherTenant;
  const settings = "/setup/case-sla";
  const actor = "browser-analyst";
  const otherActor = "foreign-only";
  async function request(path, { expected = 200, user = actor, method = "GET", body, credential } = {}) {
    const response = await fetch(url + "/api/v1/" + path, {
      method,
      headers: {
        "X-Omnitrix-Subject": user, "X-Omnitrix-Proxy-Secret": secret,
        "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json",
        ...(credential ? { Authorization: "Bearer " + credential } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }
  async function openCase(workspace, user, credential) {
    const key = "case-sla-" + randomUUID();
    const accepted = await request("ingest/events", {method: "POST", credential, body: {records: [{
      id: key, event: {schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 2, actor: key},
    }]}});
    assert.equal(accepted[0].status, "accepted");
    for (let attempt = 0; attempt < 60; attempt++) {
      const events = await request(workspace + "/events?actor=" + key, {user});
      const alert = events.items.find(event => event.alert_id)?.alert_id;
      if (alert) return request(workspace + "/alerts/" + alert + "/case", {method: "POST", user, body: {}, expected: 201});
      await setTimeout(200);
    }
    assert.fail("The case deadline fixture did not produce an alert");
  }
  const initial = await request(local + settings);
  const otherInitial = await request(foreign + settings, {user: otherActor});
  const first = await openCase(local, actor, token);
  const deadlineMinutes = item => Math.round((Date.parse(item.sla_deadline) - Date.parse(item.updated_at)) / 60_000);
  assert.equal(deadlineMinutes(first), initial.minutes_by_severity.medium);
  const before = {...initial, minutes_by_severity: {...initial.minutes_by_severity, medium: 37}};
  await request(foreign + settings, {method: "PUT", body: before, expected: 403});
  await request(local + settings, {method: "PUT", body: before, user: "browser-reviewer", expected: 403});
  await request(local + settings, {method: "PUT", body: {...before, minutes_by_severity: {medium: 37}}, expected: 400});

  await page.goto(url + "/?tenant=" + tenant + "&page=setup");
  await page.getByRole("button", {name:"Case deadlines",exact:true}).click();
  const form = page.getByRole("form", {name:"Case deadline settings",exact:true});
  await form.getByLabel("Medium", {exact:true}).fill("37");
  await form.getByRole("button", {name:"Save deadlines",exact:true}).click();
  await page.getByText("Case deadlines saved.", {exact:true}).waitFor();
  await page.reload();
  assert.equal(await form.getByLabel("Medium", {exact:true}).inputValue(), "37");
  const current = await request(local + settings);
  assert.equal(current.revision, initial.revision + 1);
  await request(local + settings, {method:"PUT", body:before, expected:409});
  assert.deepEqual(await request(foreign + settings, {user:otherActor}), otherInitial);
  const second = await openCase(local, actor, token);
  assert.equal(deadlineMinutes(second), 37);
  const outside = await openCase(foreign, otherActor, otherToken);
  assert.equal(deadlineMinutes(outside), otherInitial.minutes_by_severity.medium);
  const unchanged = await request(local + "/cases/" + first.id);
  assert.equal(unchanged.sla_deadline, first.sla_deadline);
  const audit = await request(local + "/compliance/audit?action=case.sla_policy_updated");
  assert(audit.items.some(item => item.actor === "user:" + actor && item.resource === tenant));
  await request(local + settings, {method:"PUT", body:{...initial,revision:current.revision}});
  console.log("Case deadlines passed: admin controls, reload, revision conflicts, audit, case creation, and workspace isolation");
}
