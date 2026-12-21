import assert from "node:assert/strict";

export async function testCaseTasks({ page, api, url, tenant, otherTenant, caseID }) {
  const casePath = "/cases/" + caseID;
  const tasksPath = casePath + "/tasks";
  const title = "Validate the matching sign-in records";
  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "case", id: caseID }));
  await page.getByText("Investigation tasks", { exact: true }).click();
  const checklist = page.getByRole("region", { name: "Case investigation tasks", exact: true });
  await checklist.getByRole("button", { name: "Add task", exact: true }).click();
  const editor = checklist.getByRole("form", { name: "Investigation task editor" });
  await editor.getByLabel("Task title", { exact: true }).fill(title);
  await editor.getByRole("option", { name: "browser-reviewer", exact: true }).waitFor({ state: "attached" });
  await editor.getByRole("combobox", { name: /^Task assignee/ }).selectOption("browser-reviewer");
  await editor.getByRole("button", { name: "Save task", exact: true }).click();
  const task = checklist.getByRole("listitem", { name: title, exact: true });
  await task.getByText("Open · browser-reviewer", { exact: true }).waitFor();
  const list = await api(tasksPath);
  assert.equal(list.status, 200);
  const [created] = (await list.json()).items;
  const foreign = await api(tasksPath, undefined, "foreign-only", otherTenant);
  assert.equal(foreign.status, 404);

  await task.getByRole("button", { name: "Complete task", exact: true }).click();
  await task.getByText("Completed · browser-reviewer", { exact: true }).waitFor();
  const stale = await api(tasksPath + "/" + created.id, {
    title, owner: created.owner, completed: false, revision: created.revision,
  }, "browser-analyst", tenant, "PATCH");
  assert.equal(stale.status, 409);
  await task.getByRole("button", { name: "Reopen task", exact: true }).click();
  await task.getByText("Open · browser-reviewer", { exact: true }).waitFor();
  await task.getByRole("button", { name: "Edit task", exact: true }).click();
  const revised = "Verify the case evidence and disposition";
  await editor.getByLabel("Task title", { exact: true }).fill(revised);
  await editor.getByRole("combobox", { name: /^Task assignee/ }).selectOption("browser-analyst");
  await editor.getByRole("button", { name: "Save task", exact: true }).click();
  const updated = checklist.getByRole("listitem", { name: revised, exact: true });
  await updated.getByText("Open · browser-analyst", { exact: true }).waitFor();
  await updated.getByRole("button", { name: "Complete task", exact: true }).click();
  await updated.getByText("Completed · browser-analyst", { exact: true }).waitFor();

  const caseBefore = await api(casePath);
  const before = await caseBefore.json();
  const fields = { findings: "The original sign-ins match a verified maintenance window.",
    actions_taken: "Reviewed the linked events and completed the investigation checklist.",
    impact: "No customer impact observed.", root_cause: "Scheduled maintenance.", follow_up: "Confirm the next maintenance window." };
  const invalid = await api(casePath, { status: "investigating", note: "Still reviewing", revision: before.revision,
    closure_report: fields }, "browser-analyst", tenant, "PATCH");
  assert.equal(invalid.status, 400);
  const incomplete = await api(casePath, { status: "benign", note: "Reviewed", revision: before.revision,
    closure_report: { findings: fields.findings } }, "browser-analyst", tenant, "PATCH");
  assert.equal(incomplete.status, 400);

  await page.getByLabel("Disposition", { exact: true }).selectOption("benign");
  await page.getByLabel("Analyst notes", { exact: true }).fill("Completed investigation checklist and reviewed the linked events.");
  await page.getByLabel("File a closure report", { exact: true }).check();
  for (const [label, field] of [["Findings", "findings"], ["Actions taken", "actions_taken"], ["Impact", "impact"],
    ["Root cause", "root_cause"], ["Follow-up", "follow_up"]]) {
    await page.getByLabel(label, { exact: true }).fill(fields[field]);
  }
  await page.getByRole("button", { name: "Save disposition", exact: true }).click();
  await page.getByText("Closure reports", { exact: true }).click();
  const history = page.getByRole("region", { name: "Case closure reports", exact: true });
  await history.getByText(fields.findings, { exact: true }).waitFor();
  const links = history.getByRole("list", { name: "Closure evidence", exact: true });
  await links.getByRole("link", { name: "reopened-live-identity-start", exact: true }).waitFor();
  await links.getByRole("link", { name: "reopened-live-identity-trigger", exact: true }).waitFor();
  const saved = (await (await api(casePath + "/closure-reports")).json()).items[0];
  assert.equal(saved.disposition, "benign");
  assert.deepEqual(saved.report, fields);
  assert.equal(saved.evidence.filter(({ kind }) => kind === "alert").length, 1);
  assert.equal((await api(casePath + "/closure-reports", undefined, "foreign-only", otherTenant)).status, 404);
  const staleClosure = await api(casePath, { status: "benign", note: "Stale closure", revision: before.revision,
    closure_report: fields }, "browser-analyst", tenant, "PATCH");
  assert.equal(staleClosure.status, 409);
  await page.getByText("Activity timeline", { exact: true }).click();
  const timeline = page.getByRole("region", { name: "Case activity timeline", exact: true });
  for (const label of ["Task added", "Task completed", "Task reopened", "Task updated", "Closure report filed", "Disposition updated"]) {
    await timeline.getByText(label, { exact: true }).first().waitFor();
  }
  await links.getByRole("link", { name: "reopened-live-identity-start", exact: true }).click();
  await page.getByRole("heading", { name: "reopened-live-identity-start", exact: true }).waitFor();

  const reopened = await api(casePath, { status: "investigating", note: "Reviewing follow-up",
    revision: saved.case_revision }, "browser-analyst", tenant, "PATCH");
  assert.equal(reopened.status, 200);
  const reopenedCase = await reopened.json();
  const second = await api(casePath, { status: "benign", note: "Follow-up reviewed",
    revision: reopenedCase.revision, closure_report: { ...fields, findings: "Follow-up confirmed the maintenance schedule." } },
    "browser-analyst", tenant, "PATCH");
  assert.equal(second.status, 200);
  const historyCheck = (await (await api(casePath + "/closure-reports")).json()).items;
  assert.equal(historyCheck.length, 2);
  assert.deepEqual(historyCheck[1], saved);
  const report = await api("/compliance/reports", { framework: "soc2", days: 1 });
  assert.equal(report.status, 200);
  const audit = (await report.json()).sections.flatMap((section) => section.evidence);
  assert(audit.some(({ label }) => label === "case.task_completed"));
  assert(audit.some(({ label }) => label === "case.closure_report_saved"));
  console.log("Case tasks passed: assignment and handoff, completion and reopening, structured closure, retained evidence, workspace access, and compliance audit");
}
