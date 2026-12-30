import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testAlertGroups({ page, tenant, otherTenant, secret, url, token }) {
  const actor = "triage-group-browser";
  const base = url + "/api/v1/tenants/";
  function api(workspace, path, input, subject = "browser-analyst") {
    return fetch(base + workspace + path, {
      method: input === undefined ? "GET" : "POST",
      headers: {
        "Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console",
        "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
      },
      body: input === undefined ? undefined : JSON.stringify(input),
    });
  }
  async function intake(records) {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
      body: JSON.stringify({ records: records.map(([id, eventActor]) => ({ id, event: {
        schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 2, actor: eventActor,
      } })) }),
    });
    assert.equal(response.status, 200);
    assert((await response.json()).every((item) => item.status === "accepted"));
  }
  async function queueByActor(value, count) {
    for (let i = 0; i < 40; i++) {
      const response = await api(tenant, "/alerts");
      assert.equal(response.status, 200);
      const alerts = (await response.json()).items.filter((item) => item.group_actor === value);
      if (alerts.length === count) return alerts;
      await setTimeout(150);
    }
    assert.fail("Alerts did not arrive in the triage queue");
  }

  const existingActor = actor + "-existing";
  await intake([
    ["triage-a", actor], ["triage-b", actor], ["triage-unrelated", actor + "-other"],
    ["triage-existing-a", existingActor], ["triage-existing-b", existingActor],
  ]);
  const alerts = await queueByActor(actor, 2);
  const [other] = await queueByActor(actor + "-other", 1);
  const existingAlerts = await queueByActor(existingActor, 2);
  const opened = await api(tenant, "/alerts/" + existingAlerts[0].id + "/case", {});
  assert.equal(opened.status, 201);
  const originalCase = (await opened.json()).id;
  assert.equal(alerts[0].group_key, alerts[1].group_key);
  assert.notEqual(alerts[0].group_key, other.group_key);
  const openPath = "/alerts/" + alerts[0].id + "/case";
  const groupRequest = { alert_ids: [alerts[1].id] };
  assert.equal((await api(tenant, openPath, { alert_ids: [other.id] })).status, 409);
  assert.equal((await api(otherTenant, openPath, groupRequest, "foreign-only")).status, 404);

  await page.getByLabel("Workspace", { exact: true }).selectOption(tenant);
  await page.getByRole("button", { name: "Events", exact: true }).click();
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  const filters = page.getByRole("form", { name: "Queue filters" });
  const queue = page.getByRole("region", { name: "Alert queue", exact: true });
  await filters.getByRole("button", { name: "Filters", exact: true }).click();
  await filters.getByLabel("Severity").selectOption(alerts[0].severity);
  await filters.getByRole("button", { name: "Apply filters" }).click();
  assert.equal(await filters.getByRole("button", { name: "Filters", exact: true }).getAttribute("aria-expanded"), "false");
  await filters.getByText(alerts[0].severity, { exact: true }).waitFor();
  await queue.getByText("Clear filters to link an alert group to a case.").waitFor();
  const match = queue.getByRole("button", { name: /Failed sign-in/ }).first();
  await match.focus();
  await match.press("Enter");
  const detail = page.getByRole("region", { name: "Investigation details" });
  assert(await detail.evaluate((element) => element === document.activeElement));
  await detail.press("Escape");
  await detail.waitFor({ state: "hidden" });
  assert(await match.evaluate((element) => element === document.activeElement));
  await filters.getByRole("button", { name: "Clear filters" }).click();
  const group = page.locator("details").filter({ has: page.getByText("2 related alerts · " + actor, { exact: true }) });
  await group.getByText("2 related alerts · " + actor, { exact: true }).click();
  await group.getByRole("button", { name: /Failed sign-in/ }).click();
  await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
  await page.getByRole("button", { name: "Open source event", exact: true }).click();
  await page.getByRole("heading", { name: /^triage-[ab]$/ }).waitFor();
  await group.getByRole("button", { name: "Open case for group", exact: true }).click();
  const href = await page.getByRole("link", { name: "Permanent case link", exact: true }).getAttribute("href");
  const caseID = new URL(href, url).searchParams.get("id");

  const retries = await Promise.all([
    api(tenant, openPath, groupRequest),
    api(tenant, "/alerts/" + alerts[1].id + "/case", {}),
  ]);
  for (const response of retries) {
    assert.equal(response.status, 200);
    assert.equal((await response.json()).id, caseID);
  }
  for (const { id } of alerts) {
    const response = await api(tenant, "/alerts/" + id);
    assert.equal((await response.json()).case_id, caseID);
  }

  const graphResponse = await api(tenant, "/cases/" + caseID + "/graph");
  assert.equal(graphResponse.status, 200);
  const graph = await graphResponse.json();
  for (const { id } of alerts) {
    assert(graph.edges.some(({ from, to, label }) => from === "alert:" + id && to === "case:" + caseID &&
      (label === "Opened case" || label === "Grouped into case")));
  }

  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  const activity = page.getByRole("region", { name: "Case activity timeline" });
  await activity.getByText("Alert group linked", { exact: true }).waitFor();
  await activity.getByText("Alert linked", { exact: true }).waitFor();
  assert.equal(await activity.getByText("Alert linked", { exact: true }).count(), 1);
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByLabel("Disposition", { exact: true }).selectOption("confirmed");
  await page.getByLabel("Analyst notes", { exact: true }).fill("Reviewed both related alerts.");
  await page.getByRole("button", { name: "Save disposition", exact: true }).click();
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await activity.getByText("Disposition updated", { exact: true }).first().waitFor();

  await filters.getByRole("button", { name: "Filters", exact: true }).click();
  await filters.getByLabel("Case status").selectOption("confirmed");
  await filters.getByLabel("Assignment").selectOption("unassigned");
  await filters.getByRole("button", { name: "Apply filters" }).click();
  await page.getByRole("group", { name: "Case layout" }).getByRole("button", { name: "List", exact: true }).click();
  const caseQueue = page.getByRole("region", { name: "Case queue", exact: true });
  await caseQueue.getByRole("button", { name: /Failed sign-in.*Confirmed/ }).first().waitFor();
  await filters.getByRole("button", { name: "Filters", exact: true }).click();
  await filters.getByLabel("Assignment").selectOption("mine");
  await filters.getByRole("button", { name: "Apply filters" }).click();
  const own = await api(tenant, "/cases?status=confirmed&assignee=mine");
  assert.equal(own.status, 200);
  assert(!(await own.json()).items.some(({ id }) => id === caseID));
  assert.equal((await api(tenant, "/alerts?severity=unknown")).status, 400);
  const foreign = await api(otherTenant, "/cases?status=confirmed");
  assert.equal(foreign.status, 200);
  assert(!(await foreign.json()).items.some(({ id }) => id === caseID));

  const result = await api(tenant, "/cases/" + caseID);
  assert.equal((await result.json()).status, "confirmed");
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  const existingGroup = page.locator("details").filter({ has: page.getByText("2 related alerts · " + existingActor, { exact: true }) });
  await existingGroup.getByText("2 related alerts · " + existingActor, { exact: true }).click();
  await existingGroup.getByRole("button", { name: "Link alerts to case", exact: true }).click();
  const reused = await page.getByRole("link", { name: "Permanent case link", exact: true }).getAttribute("href");
  assert.equal(new URL(reused, url).searchParams.get("id"), originalCase);
  console.log("Grouped alert triage passed: investigation, atomic case creation, idempotent retries, audit, disposition, workspace isolation, server-side filters, and keyboard focus");
}
