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
  assert.equal(item.triage_priority.score, 70);
  assert.deepEqual(item.triage_priority.factors, [
    { label: "High severity", points: 60 }, { label: "SLA due within one hour", points: 10 },
  ]);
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

  await page.goto(url + "/?" + new URLSearchParams({tenant,page:"cases"}));
  await page.getByRole("button",{name:"Kanban",exact:true}).click();
  const card=page.locator(".lane-card").filter({hasText:title}).first();
  await card.click();
  await page.getByRole("heading",{name:title,exact:true}).waitFor();
  await page.locator(".detail-toolbar").getByText("Close",{exact:true}).click();
  await card.waitFor();
  await page.getByRole("button",{name:"List",exact:true}).click();
  await page.goto(caseURL);
  await page.getByRole("button",{name:"List",exact:true}).click();
  await page.getByRole("heading", { name: title, exact: true }).waitFor();
  const row = page.getByRole("region", { name: "Case queue", exact: true }).getByRole("listitem")
    .filter({ has: page.getByRole("button", { name: /Unexpected cloud API activity/ }) }).first();
  await row.getByText("Owner: Unassigned", { exact: true }).waitFor();
  await row.getByText("Next: Assign an owner", { exact: true }).waitFor();
  assert.equal(await row.locator("time.queue-deadline").getAttribute("datetime"), item.sla_deadline);
  await row.getByText("Priority 70/100", { exact: true }).click();
  await row.getByText("SLA due within one hour · +10", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByRole("button", { name: "Assign an owner", exact: true }).click();
  const select = page.getByLabel("Case assignee");
  await select.locator("option", { hasText: owner }).waitFor({ state: "attached" });
  assert.equal(await select.locator("option").filter({ hasText: /^foreign-only$/ }).count(), 0);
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
  await handoff.getByText("Read", { exact: true }).waitFor();
  assert.equal(await reviewer.getByRole("region",{name:"Investigation details"}).count(),0);
  await handoff.getByRole("button", { name: title, exact: true }).click();
  await reviewer.getByRole("heading", { name: title, exact: true }).waitFor();
  await reviewer.getByRole("tab", { name: "Response actions", exact: true }).click();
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
  await reviewer.getByRole("region", { name: "Investigation details" }).getByRole("button", { name: "Close", exact: true }).click();
  await reviewer.getByRole("button", { name: "Refresh", exact: true }).click();
  const breach = reviewer.getByRole("listitem").filter({ hasText: "SLA deadline missed" }).filter({ hasText: title });
  await breach.waitFor();
  await breach.getByRole("button", { name: title, exact: true }).click();
  const preview=reviewer.getByRole("region",{name:"Case preview",exact:true});
  const previewControls=[
    preview.getByRole("button",{name:"View alert evidence",exact:true}),
    preview.getByRole("button",{name:"Review disposition",exact:true}),
    preview.getByRole("tab",{name:"Timeline",exact:true}),
  ];
  for(const control of previewControls){
    await control.waitFor();
    assert(await control.evaluate(node=>parseFloat(getComputedStyle(node).borderTopLeftRadius)>=18));
  }
  await reviewer.getByRole("tab", { name: "Response actions", exact: true }).click();
  await reviewer.getByText(/· SLA overdue$/).waitFor();
  const detail = reviewer.getByRole("region", { name: "Investigation details" });
  await detail.getByText("Priority 75/100", { exact: true }).click();
  await detail.getByText("SLA overdue · +15", { exact: true }).waitFor();
  await detail.getByRole("button", { name: "Review disposition" }).click();
  assert(await reviewer.getByLabel("Disposition", { exact: true }).evaluate((field) => field === document.activeElement));
  await reviewer.getByLabel("Disposition", { exact: true }).selectOption("benign");
  await reviewer.getByLabel("Analyst notes").fill("Reviewed after the handoff.");
  await reviewer.getByLabel("File a closure report").check();
  await reviewer.getByLabel("Findings", { exact: true }).fill("The service owner confirmed this was authorized activity.");
  await reviewer.getByLabel("Actions taken", { exact: true }).fill("Reviewed the cloud events and documented the handoff.");
  await reviewer.getByRole("button", { name: "Save disposition", exact: true }).click();
  await reviewer.getByText(/· SLA missed$/).waitFor();
  await page.getByRole("button", { name: "Cases", exact: true }).click();
  const filters = page.getByRole("form", { name: "Queue filters" });
  await page.getByRole("button", { name: "Dashboards", exact: true }).click();
  await page.getByRole("button", { name: /^Active cases / }).click();
  if (await filters.getByRole("button", { name: "Filters", exact: true }).getAttribute("aria-expanded") === "false") await filters.getByRole("button", { name: "Filters", exact: true }).click();
  assert.equal(await filters.getByLabel("Case status").inputValue(), "active");
  assert.equal(await filters.getByLabel("Sort by").inputValue(), "priority");
  await page.getByRole("group", { name: "Case layout" }).getByRole("button", { name: "List", exact: true }).click();
  const activeQueue = page.getByRole("region", { name: "Case queue", exact: true });
  await activeQueue.waitFor();
  assert.equal(await activeQueue.getByRole("button", { name: /Unexpected cloud API activity.*Benign/ }).count(), 0);
  await page.getByRole("button", { name: /^Needs an owner / }).click();
  assert.equal(await filters.count(), 1, "Switching workload filters must replace the previous controls");
  if (await filters.getByRole("button", { name: "Filters", exact: true }).getAttribute("aria-expanded") === "false") await filters.getByRole("button", { name: "Filters", exact: true }).click();
  assert.equal(await filters.getByLabel("Assignment").inputValue(), "unassigned");
  await filters.getByRole("button", { name: "Clear filters" }).click();
  assert.equal(await filters.getByLabel("Case status").inputValue(), "");
  await filters.getByLabel("Sort by").selectOption("priority");
  await filters.getByLabel("SLA filter").selectOption("missed");
  const [filtered] = await Promise.all([
    page.waitForResponse((response) => {
      const request = new URL(response.url());
      return request.pathname === "/api/v1/" + workspace + "/cases" &&
        request.searchParams.get("sort") === "priority" && request.searchParams.get("sla") === "missed";
    }),
    filters.getByRole("button", { name: "Apply filters" }).click(),
  ]);
  assert.equal(filtered.status(), 200);
  await page.getByRole("region", { name: "Case queue", exact: true }).getByRole("button", { name: /Unexpected cloud API activity.*Benign/ }).waitFor();

  await detail.getByText("Priority 60/100", { exact: true }).waitFor();
  await reviewer.getByRole("tab", { name: "Evidence", exact: true }).click();
  await reviewer.getByText("Closure reports", { exact: true }).click();
  await reviewer.getByText("The service owner confirmed this was authorized activity.", { exact: true }).waitFor();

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
