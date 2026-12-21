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

  await page.getByLabel("Disposition", { exact: true }).selectOption("benign");
  await page.getByLabel("Analyst notes", { exact: true }).fill("Completed investigation checklist and reviewed the linked events.");
  await page.getByRole("button", { name: "Save disposition", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  const timeline = page.getByRole("region", { name: "Case activity timeline", exact: true });
  for (const label of ["Task added", "Task completed", "Task reopened", "Task updated", "Disposition updated"]) {
    await timeline.getByText(label, { exact: true }).first().waitFor();
  }
  const report = await api("/compliance/reports", { framework: "soc2", days: 1 });
  assert.equal(report.status, 200);
  const audit = (await report.json()).sections.flatMap((section) => section.evidence);
  assert(audit.some(({ label }) => label === "case.task_completed"));
  console.log("Case tasks passed: assignment and handoff, completion and reopening, audited disposition, workspace access, and compliance evidence");
}
