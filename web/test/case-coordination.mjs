import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testCaseCoordination({ page, reviewer, tenant, otherTenant, secret, url }) {
  const owner = "browser-analyst";
  const next = "browser-reviewer";
  const title = "Unexpected cloud API activity";
  const workspace = "tenants/" + tenant;
  const note = "Cloud review is complete. Confirm the account with the service owner.";

  function api(path, subject = owner, method = "GET", body) {
    return fetch(url + "/api/v1/" + path, {
      method,
      headers: {
        "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
        "Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }
  const queue = await api(workspace + "/cases");
  assert.equal(queue.status, 200);
  const item = (await queue.json()).items.find((entry) => entry.title === title);
  assert(item);
  assert.equal(item.sla_status, "within_sla");
  assert(Math.abs(Date.parse(item.sla_deadline) - Date.parse(item.updated_at) - 60_000) < 1000);
  const casePath = workspace + "/cases/" + item.id;
  const assignment = casePath + "/assignment";
  const caseURL = url + "/?" + new URLSearchParams({ tenant, evidence: "case", id: item.id });

  assert.equal((await api(assignment, owner, "PATCH",
    { assignee: "foreign-only", note: "", revision: item.revision })).status, 400);
  assert.equal((await api("tenants/" + otherTenant + "/cases/" + item.id + "/assignment", owner, "PATCH",
    { assignee: owner, note: "", revision: item.revision })).status, 404);
  const inboxBefore = await api(workspace + "/notifications", next);
  assert.equal(inboxBefore.status, 200);
  assert.equal((await inboxBefore.json()).items.filter((entry) => entry.case_id === item.id).length, 0);

  await page.goto(caseURL);
  await page.getByRole("heading", { name: title, exact: true }).waitFor();
  await page.getByText("Assignment and handoffs", { exact: true }).click();
  const select = page.getByLabel("Case assignee");
  await select.locator("option", { hasText: owner }).waitFor({ state: "attached" });
  assert(!((await select.locator("option").allTextContents()).includes("foreign-only")));
  await select.selectOption(owner);
  await page.getByRole("button", { name: "Save assignment", exact: true }).click();
  await page.getByText("Unassigned → " + owner, { exact: true }).waitFor();

  const assignedInbox = await api(workspace + "/notifications");
  const assigned = (await assignedInbox.json()).items.find((entry) => entry.case_id === item.id && entry.kind === "assigned");
  assert(assigned);
  assert.equal((await api(workspace + "/notifications/" + assigned.id + "/read", next, "POST", {})).status, 404);
  assert.equal((await api(assignment, owner, "PATCH",
    { assignee: next, note, revision: item.revision })).status, 409);
  assert.equal((await api(assignment, owner, "PATCH",
    { assignee: next, note: "", revision: item.revision + 1 })).status, 400);

  await select.selectOption(next);
  await page.getByLabel("Handoff note").fill(note);
  await page.getByRole("button", { name: "Save assignment", exact: true }).click();
  await page.getByText(owner + " → " + next, { exact: true }).waitFor();
  await page.getByText(note, { exact: true }).waitFor();

  await reviewer.getByRole("button", { name: /^Notifications/ }).click();
  const handoff = reviewer.getByRole("listitem").filter({ hasText: "Case handed off" }).filter({ hasText: title });
  await handoff.waitFor();
  await handoff.getByRole("button", { name: "Mark as read", exact: true }).click();
  await handoff.getByText(/· Read$/).waitFor();
  await handoff.getByRole("button", { name: title, exact: true }).click();
  await reviewer.getByRole("heading", { name: title, exact: true }).waitFor();
  await reviewer.getByText("Assignment and handoffs", { exact: true }).click();
  await reviewer.getByText(note, { exact: true }).waitFor();

  const expires = Date.parse(item.sla_deadline) + 20_000;
  let escalations;
  do {
    const response = await api(workspace + "/notifications", next);
    assert.equal(response.status, 200);
    escalations = (await response.json()).items.filter((entry) => entry.case_id === item.id && entry.kind === "sla_breached");
    if (escalations.length) break;
    await setTimeout(500);
  } while (Date.now() < expires);
  assert.equal(escalations.length, 1);
  const lead = (await (await api(workspace + "/notifications")).json()).items;
  assert.equal(lead.filter((entry) => entry.case_id === item.id && entry.kind === "sla_breached").length, 1);
  await reviewer.getByRole("button", { name: /^Notifications/ }).click();
  const breach = reviewer.getByRole("listitem").filter({ hasText: "SLA deadline missed" }).filter({ hasText: title });
  await breach.waitFor();
  await breach.getByRole("button", { name: title, exact: true }).click();
  await reviewer.getByText(/· SLA overdue$/).waitFor();
  await reviewer.getByLabel("Disposition").selectOption("benign");
  await reviewer.getByLabel("Analyst notes").fill("Reviewed after the handoff.");
  await reviewer.getByRole("button", { name: "Save disposition", exact: true }).click();
  await reviewer.getByText(/· SLA missed$/).waitFor();

  const exported = await api(workspace + "/compliance/reports", owner, "POST", { framework: "soc2", days: 1 });
  assert.equal(exported.status, 200);
  const report = await exported.json();
  for (const action of ["case.assigned", "case.handed_off", "case.sla_escalated"]) {
    const records = report.sections.flatMap((section) => section.evidence).filter((entry) => entry.label === action);
    assert.equal(records.length, 1);
    const audit = await api(workspace + "/compliance/audit/" + records[0].id);
    assert.equal(audit.status, 200);
    assert.equal((await audit.json()).resource, item.id);
  }
  await page.getByLabel("Workspace").selectOption(otherTenant);
  await page.getByRole("button", { name: /^Notifications/ }).click();
  await page.getByText("No case notifications.").waitFor();
  console.log("Case coordination passed: tenant-scoped assignment, handoff history, personal inbox, SLA escalation, case disposition and audit evidence");
}
