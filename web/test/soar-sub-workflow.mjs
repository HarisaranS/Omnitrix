// Run against a disposable local compose workspace. This creates cases and playbooks.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { setTimeout } from "node:timers/promises";
import { chromium } from "playwright";

const origin = process.env.OMNITRIX_TEST_ORIGIN;
const config = process.env.OMNITRIX_TEST_CREDENTIALS;
assert(origin && config && /^http:\/\/127\.0\.0\.1:\d+$/.test(origin), "Set the disposable loopback origin and credentials");
const credentials = JSON.parse(await readFile(config, "utf8"));
const id = randomUUID();
const base = "/tenants/local";
const view = origin + "/?tenant=local&page=automation";

async function api(path, { body, user = "analyst", status = 200, method = body === undefined ? "GET" : "POST" } = {}) {
  const headers = {
    Authorization: path === "/ingest/events" ? "Bearer " + credentials.collector_token
      : "Basic " + Buffer.from(user + ":" + credentials.users[user]).toString("base64"),
    "Content-Type": "application/json",
    "X-Omnitrix-Request": "analyst-console",
  };
  const response = await fetch(origin + "/api/v1" + path, {
    method, headers, body: JSON.stringify(body),
  });
  const data = await response.json();
  assert.equal(response.status, status, JSON.stringify(data));
  return data;
}

async function waitFor(check) {
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline) {
    const result = await check();
    if (result) return result;
    await setTimeout(200);
  }
  assert.fail("Timed out waiting for the workflow");
}

const button = (node, name) => node.getByRole("button", { name, exact: true });
const grandchild = await api(base + "/playbooks", {
  body: { title: "Grandchild response " + id, wait_seconds: 2, steps: [
    { action: "priority_review", duration_minutes: 5 },
  ] }, status: 201,
});
const child = await api(base + "/playbooks", {
  body: { title: "Child response " + id, steps: [
    { action: "handoff_review", duration_minutes: 5 },
    { action: "sub_workflow", duration_minutes: 0, sub_workflow_id: grandchild.id },
  ] }, status: 201,
});
const reusable = { action: "sub_workflow", duration_minutes: 0, sub_workflow_id: child.id };
await api("/tenants/other/playbooks", { body: { title: "Cross-workspace attempt", steps: [reusable] }, status: 400 });
await api(base + "/playbooks", { body: {
  title: "Forged snapshot", steps: [{ ...reusable, sub_workflow: { title: "Forged" } }],
}, status: 400 });
await api(base + "/playbooks", { body: {
  title: "Duplicate effect", steps: [reusable, { action: "priority_review", duration_minutes: 5 }],
}, status: 400 });
await api("/ingest/events", { body: { records: [{
  id, event: { schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 2, actor: id },
}] } });
const alert = await waitFor(async () => {
  const events = await api(base + "/events?actor=" + id);
  return events.items.find(item => item.alert_id)?.alert_id;
});
const created = await api(base + "/alerts/" + alert + "/case", { body: {}, status: 201 });
const casePath = base + "/cases/" + created.id;
const responsePath = casePath + "/responses";

const browser = await chromium.launch({ channel: "chrome" });
try {
  async function as(user) {
    const page = await browser.newPage({ httpCredentials: { username: user, password: credentials.users[user], origin } });
    await page.goto(view);
    return page;
  }
  const author = await as("analyst");
  await author.getByText(child.title, { exact: true }).first().waitFor();
  await button(author, "New playbook").click();
  const form = author.getByRole("form", { name: "New playbook" });
  const title = "Parent response " + id;
  await form.getByLabel("Playbook name").fill(title);
  await button(form, "Add sub-workflow").click();
  await form.getByLabel("Reusable playbook").selectOption(child.id);
  const childNode = form.locator('[data-kind="sub-workflow"] button');
  assert.match(await childNode.textContent(), /Child response/);
  const [saved] = await Promise.all([
    author.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(form, "Save playbook").click(),
  ]);
  assert.equal(saved.status(), 201, await saved.text());
  const parent = await saved.json();
  assert.equal(parent.steps[1].sub_workflow_id, child.id);

  await button(author.getByRole("article").filter({ has: author.getByRole("heading", { name: title, exact: true }) }), "Test on case").click();
  await author.getByLabel("Target case").selectOption(created.id);
  const [preview] = await Promise.all([
    author.waitForResponse(response => response.url().endsWith(responsePath + "/preview")),
    button(author, "Dry run").click(),
  ]);
  assert.equal(preview.status(), 200);
  const plan = await preview.json();
  assert.deepEqual(plan.steps.map(step => [step.action, step.matches, (step.child_playbook_path ?? []).map(entry => entry.id)]), [
    ["hold_disposition", true, []], ["handoff_review", true, [child.id]],
    ["wait", true, [child.id, grandchild.id]], ["priority_review", true, [child.id, grandchild.id]],
  ]);
  assert.equal(plan.steps[3].child_playbook_id, grandchild.id);
  const previewNode = author.locator(".response-preview .soar-node").filter({ hasText: "Priority review" });
  await previewNode.click();
  await author.getByText("From " + child.title + " → " + grandchild.title + " · 5 min", { exact: true }).waitFor();
  await author.getByLabel("Response reason").fill("Exercise approved parent and child execution");
  await button(author, "Request approval").click();
  await author.getByText(title + " · Pending approval", { exact: true }).waitFor();
  assert(!(await api(casePath)).disposition_held);
  assert(!(await api(casePath)).priority_review);
  assert(!(await api(casePath)).handoff_review);
  await api(responsePath + "/" + plan.id + "/approve", { body: {}, status: 403 });

  const reviewer = await as("reviewer");
  const openRun = (name) => reviewer.locator(".soar-run-row").filter({ hasText: name }).first().click();
  await openRun(title);
  await button(reviewer, "Approve and execute").click();
  const run = await waitFor(async () => {
    const found = (await api(responsePath)).find(item => item.id === plan.id);
    return found?.state === "active" && found;
  });
  assert.deepEqual(run.steps.map(step => step.result), ["applied", "applied", "waited", "applied"]);
  const affected = await api(casePath);
  assert.equal(affected.disposition_held, true);
  assert.equal(affected.priority_review, true);
  assert.equal(affected.handoff_review, true);

  await reviewer.getByText(title + " · Active", { exact: true }).waitFor();
  await button(reviewer, "Rollback").click();
  await reviewer.getByText(title + " · Rolled back", { exact: true }).waitFor();
  const rolledBack = (await api(responsePath)).find(item => item.id === plan.id);
  assert.deepEqual(rolledBack.steps.map(step => step.result), ["rolled_back", "rolled_back", "waited", "rolled_back"]);
  assert(!(await api(casePath)).disposition_held);
  assert(!(await api(casePath)).priority_review);
  assert(!(await api(casePath)).handoff_review);

  // A separate, approved run owns this action. A child conflict must preserve it.
  const { effect, steps, ...standalone } = await api(responsePath + "/preview", {
    body: { playbook: "priority_review", duration_minutes: 5 },
  });
  await api(responsePath, { body: { ...standalone, reason: "Existing independent review" }, status: 201 });
  await api(responsePath + "/" + standalone.id + "/approve", { body: {}, user: "reviewer" });
  const { effect: parentEffect, steps: parentSteps, ...retry } = await api(responsePath + "/preview", {
    body: { authored_playbook_id: parent.id },
  });
  await api(responsePath, { body: { ...retry, reason: "Verify rollback after child conflict" }, status: 201 });

  await reviewer.reload();
  await openRun(title);
  await button(reviewer, "Approve and execute").click();
  await reviewer.getByText(title + " · Failed · changes rolled back", { exact: true }).waitFor();
  const failed = (await api(responsePath)).find(item => item.id === retry.id);
  assert.deepEqual(failed.steps.map(step => step.result), ["rolled_back", "rolled_back", "waited", "conflict"]);
  const afterConflict = await api(casePath);
  assert(!afterConflict.disposition_held);
  assert(!afterConflict.handoff_review);
  assert.equal(afterConflict.priority_review, true);
  async function rollBackRun(title, runID) {
    await reviewer.getByText(title + " · Active · error path applied", { exact: true }).waitFor();
    await button(reviewer, "Rollback").click();
    await reviewer.getByText(title + " · Rolled back", { exact: true }).waitFor();
    return (await api(responsePath)).find(item => item.id === runID);
  }
  async function approveRecovery(playbook, whileWaiting, terminal = "active", browserPreview) {
    const { effect, steps, ...recovery } = browserPreview ??
      await api(responsePath + "/preview", { body: { authored_playbook_id: playbook.id } });
    assert(steps.filter(step => step.on_error || step.error_calls?.length || step.branch === "error").every(step => !step.matches));
    const before = await api(casePath);
    if (!browserPreview) {
      await api(responsePath, { body: { ...recovery, reason: "Verify scoped Error paths" }, status: 201 });
    }
    await api(responsePath + "/" + recovery.id + "/approve", { body: {}, status: 403 });
    const pending = await api(casePath);
    assert.deepEqual([pending.disposition_held, pending.handoff_review, pending.priority_review],
      [before.disposition_held, before.handoff_review, before.priority_review]);
    await reviewer.reload();
    await openRun(playbook.title);
    await reviewer.locator("[data-error-action] .soar-node").first().waitFor();
    await button(reviewer, "Approve and execute").click();
    const getRun = async () => (await api(responsePath)).find(item => item.id === recovery.id);
    if (whileWaiting) await whileWaiting(getRun);
    return waitFor(async () => {
      const item = await getRun();
      return item?.state === terminal && item;
    });
  }
  function errorRetry(getRun, index, attempts) {
    return waitFor(async () => {
      const item = await getRun();
      return item?.state === "waiting" && item.steps[index].on_error &&
        item.steps[index].result === "retrying" && item.steps[index].attempts === attempts && item;
    });
  }
  const action = (name, error = false) => ({ action: name, duration_minutes: 5, ...(error ? { branch: "error" } : {}) });
  const call = playbook => ({ action: "sub_workflow", duration_minutes: 0, sub_workflow_id: playbook.id });
  const savePlaybook = (title, steps) => api(base + "/playbooks", { body: { title: title + " " + id, steps }, status: 201 });

  // The leaf applies a flag before pausing. Its handler replaces that flag after scoped rollback.
  const handledLeaf = await savePlaybook("Leaf recovers", [
    action("handoff_review"), { action: "wait", duration_minutes: 0, delay_seconds: 2 },
    { ...action("priority_review"), retries: 1, backoff_seconds: 1 }, action("handoff_review", true),
  ]);
  const middle = await savePlaybook("Caller continues", [call(handledLeaf)]);
  const builder = await as("analyst");
  await builder.getByText(middle.title, { exact: true }).first().waitFor();
  await button(builder, "New playbook").click();
  const recoveryForm = builder.getByRole("form", { name: "New playbook" });
  await recoveryForm.getByLabel("Playbook name").fill("Root continues " + id);
  await button(recoveryForm, "Add sub-workflow").click();
  await recoveryForm.getByLabel("Reusable playbook").selectOption(middle.id);
  await button(recoveryForm, "Add wait after this action").click();
  await recoveryForm.getByLabel("Delay (seconds)", { exact: true }).fill("1");
  const [recoverySaved] = await Promise.all([
    builder.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(recoveryForm, "Save playbook").click(),
  ]);
  assert.equal(recoverySaved.status(), 201, await recoverySaved.text());
  const locallyHandled = await recoverySaved.json();
  const localRun = await approveRecovery(locallyHandled);
  assert.deepEqual(localRun.steps.map(step => step.result),
    ["applied", "rolled_back", "waited", "conflict", "applied", "waited"]);
  assert.equal(localRun.steps[3].attempts, 2);
  assert(localRun.steps[4].on_error);
  assert.deepEqual(localRun.steps[4].child_playbook_path.map(item => item.id), [middle.id, handledLeaf.id]);
  assert.notEqual(localRun.steps[1].effect_id, localRun.steps[4].effect_id);
  const afterLocal = await api(casePath);
  assert(afterLocal.handoff_review && afterLocal.disposition_held && afterLocal.priority_review);
  const localRollback = await rollBackRun(locallyHandled.title, localRun.id);
  assert.deepEqual(localRollback.steps.map(step => step.result),
    ["rolled_back", "rolled_back", "waited", "conflict", "rolled_back", "waited"]);
  const afterLocalRollback = await api(casePath);
  assert(!afterLocalRollback.handoff_review && !afterLocalRollback.disposition_held && afterLocalRollback.priority_review);

  // The leaf handler also conflicts. Its caller has no handler, so the root handles it.
  const failedLeaf = await savePlaybook("Leaf handler conflicts", [
    action("handoff_review"), { action: "wait", duration_minutes: 0, delay_seconds: 2 },
    action("priority_review"), action("handoff_review", true),
    { ...action("priority_review", true), retries: 2, backoff_seconds: 3 }, action("hold_disposition", true),
  ]);
  const unhandledMiddle = await savePlaybook("Pass error to root", [call(failedLeaf)]);
  const rootHandler = await savePlaybook("Root recovers", [
    action("hold_disposition"), call(unhandledMiddle), action("hold_disposition", true),
  ]);
  let priorHandlerEffect;
  const rootRun = await approveRecovery(rootHandler, async getRun => {
    const first = await errorRetry(getRun, 5, 1);
    priorHandlerEffect = first.steps[4].effect_id;
    assert(priorHandlerEffect && first.steps[4].result === "applied");
    const second = await errorRetry(getRun, 5, 2);
    assert.equal(second.steps[4].effect_id, priorHandlerEffect);
    assert(Date.parse(second.resume_at) - Date.parse(first.resume_at) >= 5900);
    await reviewer.getByText(rootHandler.title + " · Waiting to retry", { exact: true }).waitFor();
  });
  assert.equal(rootRun.steps[5].attempts, 3);
  assert.equal(rootRun.steps[4].effect_id, priorHandlerEffect);
  assert.deepEqual(rootRun.steps.map(step => step.result),
    ["rolled_back", "rolled_back", "waited", "conflict", "rolled_back", "conflict", "not_run", "applied"]);
  const afterRootRecovery = await api(casePath);
  assert(!afterRootRecovery.handoff_review && afterRootRecovery.disposition_held && afterRootRecovery.priority_review);
  await rollBackRun(rootHandler.title, rootRun.id);
  const caseAfterRetry = await api(casePath);
  assert(!caseAfterRetry.handoff_review && !caseAfterRetry.disposition_held && caseAfterRetry.priority_review);

  const errorAuthor = await as("analyst");
  await button(errorAuthor, "New playbook").click();
  const errorForm = errorAuthor.getByRole("form", { name: "New playbook" });
  await errorForm.getByLabel("Playbook name").fill("Ordered Error actions " + id);
  await errorForm.getByRole("combobox", { name: "Defensive action", exact: true }).selectOption("priority_review");
  await button(errorForm, "Add error path").click();
  await button(errorForm, "Add error action").click();
  await errorForm.getByRole("combobox", { name: "Retries", exact: true }).selectOption("1");
  await errorForm.getByRole("spinbutton", { name: /^First retry delay/ }).fill("3");
  const errorNodes = errorForm.locator('[data-branch="error"]');
  const displayOrder = () => errorNodes.locator(".soar-node strong").allTextContents();
  assert.deepEqual(await displayOrder(), ["Handoff review", "Hold disposition"]);
  const dragHandle = errorNodes.nth(1).locator(".soar-drag-handle");
  const dropTarget = errorNodes.nth(0).locator(".soar-node");
  await dragHandle.scrollIntoViewIfNeeded();
  await dropTarget.scrollIntoViewIfNeeded();
  const from = await dragHandle.boundingBox();
  const to = await dropTarget.boundingBox();
  assert(from && to);
  await errorAuthor.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
  await errorAuthor.mouse.down();
  const dropX = to.x + to.width / 2;
  const dropY = to.y + to.height / 2;
  await errorAuthor.mouse.move(dropX, dropY, { steps: 12 });
  await errorAuthor.mouse.move(dropX + 2, dropY);
  await errorAuthor.mouse.up();
  assert.deepEqual(await displayOrder(), ["Hold disposition", "Handoff review"]);
  await button(errorForm, "Move later").click();
  assert.deepEqual(await displayOrder(), ["Handoff review", "Hold disposition"]);
  await button(errorForm, "Move earlier").click();
  assert.deepEqual(await displayOrder(), ["Hold disposition", "Handoff review"]);
  const [orderedSaved] = await Promise.all([
    errorAuthor.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(errorForm, "Save playbook").click(),
  ]);
  assert.equal(orderedSaved.status(), 201, await orderedSaved.text());
  const orderedChild = await orderedSaved.json();
  assert.deepEqual(orderedChild.steps.filter(step => step.branch === "error").map(step => step.action),
    ["hold_disposition", "handoff_review"]);
  const configured = orderedChild.steps.find(step => step.branch === "error" && step.action === "hold_disposition");
  assert.equal(configured.retries, 1);
  assert.equal(configured.backoff_seconds, 3);
  const orderedParent = await savePlaybook("Run ordered child recovery", [call(orderedChild)]);
  const orderedRun = await approveRecovery(orderedParent);
  assert.deepEqual(orderedRun.steps.map(step => [step.action, step.result]), [
    ["priority_review", "conflict"], ["hold_disposition", "applied"], ["handoff_review", "applied"],
  ]);
  const orderedRollback = await rollBackRun(orderedParent.title, orderedRun.id);
  assert.deepEqual(orderedRollback.steps.map(step => step.result), ["conflict", "rolled_back", "rolled_back"]);
  const afterOrdered = await api(casePath);
  assert(!afterOrdered.handoff_review && !afterOrdered.disposition_held && afterOrdered.priority_review);

  const { effect: holdEffect, steps: holdSteps, ...holdBlocker } = await api(responsePath + "/preview", {
    body: { playbook: "hold_disposition", duration_minutes: 5 },
  });
  await api(responsePath, { body: { ...holdBlocker, reason: "Block the first Error action temporarily" }, status: 201 });
  await api(responsePath + "/" + holdBlocker.id + "/approve", { body: {}, user: "reviewer" });
  const retrySucceeded = await approveRecovery(orderedParent, async getRun => {
    const paused = await errorRetry(getRun, 1, 1);
    assert.equal(paused.steps[2].result, undefined);
    await api(responsePath + "/" + holdBlocker.id + "/rollback", { body: {}, user: "reviewer" });
  });
  assert.deepEqual(retrySucceeded.steps.map(step => step.result), ["conflict", "applied", "applied"]);
  assert.equal(retrySucceeded.steps[1].attempts, 2);
  await rollBackRun(orderedParent.title, retrySucceeded.id);

  const waitAuthor = await as("analyst");
  await button(waitAuthor, "New playbook").click();
  const waitForm = waitAuthor.getByRole("form", { name: "New playbook" });
  await waitForm.getByLabel("Playbook name").fill("Nested Error wait " + id);
  await waitForm.getByRole("combobox", { name: "Defensive action", exact: true }).selectOption("priority_review");
  await button(waitForm, "Add error path").click();
  await button(waitForm, "Add error action").click();
  await button(waitForm, "Add error action").click();
  await button(waitForm, "Move earlier").click();
  await button(waitForm, "Move earlier").click();
  await button(waitForm, "Add Error wait").click();
  const restart = process.env.OMNITRIX_TEST_RESTART_SCRIPT;
  const seconds = restart ? 16 : 5;
  await waitForm.getByRole("spinbutton", { name: "Delay (seconds)", exact: true }).fill(String(seconds));
  await button(waitForm, "Move later").click();
  const waitNodes = waitForm.locator('[data-branch="error"]');
  assert.deepEqual(await waitNodes.locator(".soar-node strong").allTextContents(),
    ["Priority review", "Handoff review", "Wait", "Hold disposition"]);
  await waitNodes.first().getByRole("button", { name: /Priority review/ }).click();
  await button(waitForm, "Remove error action").click();
  const [waitSaved] = await Promise.all([
    waitAuthor.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(waitForm, "Save playbook").click(),
  ]);
  assert.equal(waitSaved.status(), 201, await waitSaved.text());
  const waitLeaf = await waitSaved.json();
  assert.deepEqual(waitLeaf.steps.filter(step => step.branch === "error").map(step => step.action),
    ["handoff_review", "wait", "hold_disposition"]);
  const waitMiddle = await savePlaybook("Invoke nested Error wait", [call(waitLeaf)]);
  const waitParent = await savePlaybook("Root runs nested Error wait", [call(waitMiddle)]);
  const pausedErrorWait = getRun => waitFor(async () => {
    const item = await getRun();
    return item?.state === "waiting" && item.steps[2].on_error && item.steps[2].result === "waiting" && item;
  });
  let retainedEffect;
  const completed = await approveRecovery(waitParent, async getRun => {
    const paused = await pausedErrorWait(getRun);
    retainedEffect = paused.steps[1].effect_id;
    assert(retainedEffect && paused.steps[3].result === undefined);
    assert.deepEqual(paused.steps[2].child_playbook_path.map(item => item.id), [waitMiddle.id, waitLeaf.id]);
    assert.equal(paused.steps[2].matches, false);
    assert((await api(casePath)).handoff_review);
    assert(!(await api(casePath)).disposition_held);
    await reviewer.getByText(waitParent.title + " · Waiting to resume", { exact: true }).waitFor();
    if (restart) {
      execFileSync("bash", [restart], { stdio: "inherit", timeout: 20000 });
      const restored = await getRun();
      assert.equal(restored.resume_at, paused.resume_at);
      assert.equal(restored.steps[1].effect_id, retainedEffect);
    }
  });
  assert.deepEqual(completed.steps.map(item => item.result), ["conflict", "applied", "waited", "applied"]);
  assert.equal(completed.steps[1].effect_id, retainedEffect);
  const afterWait = await api(casePath);
  assert(afterWait.disposition_held && afterWait.handoff_review && afterWait.priority_review);
  const rolledBackWait = await rollBackRun(waitParent.title, completed.id);
  assert.deepEqual(rolledBackWait.steps.map(item => item.result), ["conflict", "rolled_back", "waited", "rolled_back"]);

  let abortedDeadline;
  const aborted = await approveRecovery(waitParent, async getRun => {
    const paused = await pausedErrorWait(getRun);
    abortedDeadline = Date.parse(paused.resume_at);
    await button(reviewer, "Roll back waiting run").click();
  }, "rolled_back");
  assert.deepEqual(aborted.steps.map(item => item.result), ["conflict", "rolled_back", "cancelled", "not_run"]);
  await setTimeout(Math.max(0, abortedDeadline - Date.now()) + 300);
  const afterAbort = await api(casePath);
  assert(!afterAbort.disposition_held && !afterAbort.handoff_review && afterAbort.priority_review);
  assert.equal((await api(responsePath)).find(item => item.id === aborted.id).state, "rolled_back");
  if (restart) console.log("Chrome verified Error Wait ordering, restart recovery at the original deadline, and rollback while paused and after completion.");

  const errorCall = playbook => ({ ...call(playbook), branch: "error" });
  const recoveryGrandchild = await savePlaybook("Nested Error call succeeds", [
    { action: "wait", duration_minutes: 0, delay_seconds: 3 }, action("handoff_review"),
  ]);
  const recoveryChild = await savePlaybook("Error call recovers through another Error call", [
    action("priority_review"), errorCall(recoveryGrandchild),
  ]);
  const errorCallAuthor = await as("analyst");
  await button(errorCallAuthor, "New playbook").click();
  const callForm = errorCallAuthor.getByRole("form", { name: "New playbook" });
  await callForm.getByLabel("Playbook name").fill("Error calls saved workflow " + id);
  await callForm.getByRole("combobox", { name: "Defensive action", exact: true }).selectOption("priority_review");
  await button(callForm, "Add Error sub-workflow").click();
  await callForm.getByLabel("Reusable playbook").selectOption(recoveryChild.id);
  await button(callForm, "Add error action").click();
  await callForm.getByRole("combobox", { name: "Error path action" }).selectOption("hold_disposition");
  const [callSaved] = await Promise.all([
    errorCallAuthor.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(callForm, "Save playbook").click(),
  ]);
  assert.equal(callSaved.status(), 201, await callSaved.text());
  const caller = await callSaved.json();
  const recovered = await approveRecovery(caller, async getRun => {
    const waiting = await waitFor(async () => {
      const item = await getRun();
      return item?.state === "waiting" && item.steps[2].result === "waiting" && item;
    });
    assert.deepEqual(waiting.steps[2].error_calls, [1, 2]);
    assert.equal(waiting.steps[2].matches, false);
    assert.equal(waiting.steps[4].result, undefined);
    assert(!(await api(casePath)).disposition_held);
  });
  assert.deepEqual(recovered.steps.map(item=>item.result), ["conflict", "conflict", "waited", "applied", "applied"]);
  const afterCall = await api(casePath);
  assert(afterCall.handoff_review && afterCall.disposition_held && afterCall.priority_review);
  const undone = await rollBackRun(caller.title, recovered.id);
  assert.deepEqual(undone.steps.map(item=>item.result), ["conflict", "conflict", "waited", "rolled_back", "rolled_back"]);

  const failingCallee = await savePlaybook("Error callee also fails", [
    action("handoff_review"), action("priority_review"), action("priority_review", true),
  ]);
  const failingCaller = await savePlaybook("Error call fails", [
    action("priority_review"), action("hold_disposition", true), errorCall(failingCallee),
  ]);
  const catchingRoot = await savePlaybook("Ancestor handles Error call failure", [
    call(failingCaller), action("handoff_review", true),
  ]);
  const propagated = await approveRecovery(catchingRoot);
  assert.deepEqual(propagated.steps.map(item=>item.result),
    ["conflict", "rolled_back", "rolled_back", "conflict", "conflict", "applied"]);
  assert.deepEqual(propagated.steps[3].error_calls, [2]);
  assert(propagated.steps[4].on_error);
  const afterPropagation = await api(casePath);
  assert(afterPropagation.handoff_review && !afterPropagation.disposition_held && afterPropagation.priority_review);
  await rollBackRun(catchingRoot.title, propagated.id);
  const afterPropagationRollback = await api(casePath);
  assert(!afterPropagationRollback.handoff_review && !afterPropagationRollback.disposition_held && afterPropagationRollback.priority_review);
  const skippedCallee = await savePlaybook("Recovery conditions do not match", [
    { ...action("handoff_review"), case_status: "benign" },
  ]);
  const skippedParent = await savePlaybook("Skipped recovery cannot resolve failure", [
    action("priority_review"), errorCall(skippedCallee),
  ]);
  const unresolved = await approveRecovery(skippedParent, undefined, "failed");
  assert.deepEqual(unresolved.steps.map(item=>item.result), ["conflict", "skipped"]);
  await reviewer.getByText(skippedParent.title + " · Failed · changes rolled back", { exact: true }).waitFor();
  console.log("Chrome verified Error Sub-workflow authoring, approval, paused child recovery, failure propagation to the ancestor, and rollback.");

  const branchAuthor = await as("analyst");
  await button(branchAuthor, "New playbook").click();
  const branchForm = branchAuthor.getByRole("form", { name: "New playbook" });
  await branchForm.getByLabel("Playbook name").fill("Choose nested recovery " + id);
  await branchForm.getByLabel("Defensive action").selectOption("priority_review");
  await button(branchForm, "Add Error If / Else").click();
  await branchForm.getByRole("group", { name: "Error match condition" }).getByLabel("Case status").selectOption("open");
  const ifLane = branchForm.getByRole("list", { name: "Error If match actions" });
  const elseLane = branchForm.getByRole("list", { name: "Error Else actions" });
  await ifLane.getByRole("button").click();
  await branchForm.getByLabel("Error path action").selectOption("handoff_review");
  await elseLane.getByRole("button").click();
  await branchForm.getByLabel("Error path action").selectOption("handoff_review");
  await branchForm.getByLabel("Error action duration (minutes)").fill("10");
  await button(branchForm, "Add Error Merge").click();
  await branchForm.getByRole("group", { name: "Error Merge", exact: true }).waitFor();
  await branchForm.locator('[data-error-branch="merge"]').getByRole("button").click();
  await branchForm.getByLabel("Error path action").selectOption("hold_disposition");
  const [branchSaved] = await Promise.all([
    branchAuthor.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(branchForm, "Save playbook").click(),
  ]);
  assert.equal(branchSaved.status(), 201, await branchSaved.text());
  const recoveryLeaf = await branchSaved.json();
  assert.deepEqual(recoveryLeaf.steps.slice(1).map(step => [step.error_branch, step.case_status]),
    [["if", "open"], ["else", undefined], ["merge", undefined]]);
  const recoveryMiddle = await savePlaybook("Call conditional recovery leaf", [call(recoveryLeaf)]);
  const branchRoot = await savePlaybook("Nested Error If Else", [call(recoveryMiddle)]);
  async function requestRecoveryInChrome(playbook) {
    const original = await api(casePath);
    await branchAuthor.goto(view);
    await button(branchAuthor, "Manual run").click();
    await branchAuthor.getByLabel("Target case").selectOption(created.id);
    await branchAuthor.locator("#response-playbook").selectOption(playbook.id);
    const [previewResponse] = await Promise.all([
      branchAuthor.waitForResponse(response => response.url().endsWith(responsePath + "/preview")),
      button(branchAuthor, "Dry run").click(),
    ]);
    assert.equal(previewResponse.status(), 200);
    const dryRun = await previewResponse.json();
    await branchAuthor.locator(".response-preview .soar-node").getByText("Condition excluded", { exact: true }).first().waitFor();
    await branchAuthor.getByLabel("Response reason").fill("Verify nested conditional recovery");
    await button(branchAuthor, "Request approval").click();
    await branchAuthor.getByText(playbook.title + " · Pending approval", { exact: true }).waitFor();
    const beforeApproval = await api(casePath);
    assert.deepEqual([beforeApproval.handoff_review, beforeApproval.disposition_held, beforeApproval.priority_review],
      [original.handoff_review, original.disposition_held, original.priority_review]);
    return dryRun;
  }
  for (const matches of [true, false]) {
    if (!matches) {
      const current = await api(casePath);
      await api(casePath, { method: "PATCH", body: { status: "investigating", revision: current.revision } });
    }
    const dryRun = await requestRecoveryInChrome(branchRoot);
    assert.deepEqual(dryRun.steps.slice(1).map(step => [step.error_branch, !!step.skip_recovery]),
      [["if", !matches], ["else", matches], ["merge", false]]);
    const branchRun = await approveRecovery(branchRoot, undefined, "active", dryRun);
    assert.deepEqual(branchRun.steps.map(step => step.result),
      ["conflict", matches ? "applied" : "skipped", matches ? "skipped" : "applied", "applied"]);
    assert.equal(branchRun.steps[matches ? 1 : 2].duration_minutes, matches ? 15 : 10);
    const caseState = await api(casePath);
    assert(caseState.handoff_review && caseState.disposition_held);
    const rolledBack = await rollBackRun(branchRoot.title, branchRun.id);
    assert.deepEqual(rolledBack.steps.map(step => step.result),
      ["conflict", matches ? "rolled_back" : "skipped", matches ? "skipped" : "rolled_back", "rolled_back"]);
    const restored = await api(casePath);
    assert(!restored.handoff_review && !restored.disposition_held && restored.priority_review);
    const timeline = await api(casePath + "/timeline");
    const runAudit = timeline.items.filter(item => item.detail?.run_id === branchRun.id);
    for (const kind of ["response.step_applied", "response.step_skipped", "response.error_path_executed", "response.rolled_back"]) {
      assert(runAudit.some(item => item.kind === kind), "Missing run audit entry: " + kind);
    }
    assert.equal(runAudit.filter(item => item.kind === "response.step_applied").length, 2);
  }

  async function blockAction(actionName) {
    const { effect, steps, ...plan } = await api(responsePath + "/preview", {
      body: { playbook: actionName, duration_minutes: 5 },
    });
    await api(responsePath, { body: { ...plan, reason: "Exercise isolated SOAR action conflicts" }, status: 201 });
    await api(responsePath + "/" + plan.id + "/approve", { body: {}, user: "reviewer" });
    return plan.id;
  }
  const branchBlocker = await blockAction("handoff_review");
  const branchFailure = await approveRecovery(branchRoot, undefined, "failed");
  assert.deepEqual(branchFailure.steps.map(step => step.result), ["conflict", "skipped", "conflict", "not_run"]);
  assert(!(await api(casePath)).disposition_held);
  await api(responsePath + "/" + branchBlocker + "/rollback", { body: {}, user: "reviewer" });
  const mergeBlocker = await blockAction("hold_disposition");
  const mergeFailure = await approveRecovery(branchRoot, undefined, "failed");
  assert.deepEqual(mergeFailure.steps.map(step => step.result), ["conflict", "skipped", "rolled_back", "conflict"]);
  assert(!(await api(casePath)).handoff_review);
  assert((await api(casePath)).disposition_held);
  await api(responsePath + "/" + mergeBlocker + "/rollback", { body: {}, user: "reviewer" });
  console.log("Chrome verified both nested Error paths through Merge, independent approval, single execution of the follow-up, and rollback on branch or follow-up conflicts.");

  await branchAuthor.goto(view);
  await button(branchAuthor, "New playbook").click();
  const switchForm = branchAuthor.getByRole("form", { name: "New playbook" });
  await switchForm.getByLabel("Playbook name").fill("Switch nested recovery " + id);
  await switchForm.getByLabel("Defensive action").selectOption("priority_review");
  await button(switchForm, "Add Error Switch").click();
  await button(switchForm, "Add Error condition 3").click();
  const switchLanes = [
    ["case1", "Condition 1", "open"],
    ["case2", "Condition 2", "investigating"],
    ["case3", "Condition 3", "confirmed"],
    ["default", "Default", "benign"],
  ];
  const pauseSeconds = restart ? 12 : 3;
  const lanesWithWaits = new Set(["case1", "default"]);
  async function configureSwitchRetries() {
    await switchForm.getByRole("combobox", { name: "Retries", exact: true }).selectOption("2");
    await switchForm.getByLabel("First retry delay (seconds)", { exact: true }).fill("2");
    await switchForm.getByRole("region", { name: "Node settings" }).getByText("Retry delays: 2 s → 4 s", { exact: true }).waitFor();
  }
  for (const [index, [, label, status]] of switchLanes.entries()) {
    if (index < 3) await switchForm.getByRole("group", { name: label, exact: true }).getByLabel("Case status").selectOption(status);
  }
  for (const [index, [lane, label]] of switchLanes.entries()) {
    await switchForm.getByRole("list", { name: "Error " + label + " actions", exact: true }).getByRole("button").click();
    await switchForm.getByLabel("Error path action").selectOption("handoff_review");
    await switchForm.getByLabel("Error action duration (minutes)").fill(String(index + 5));
    if (lane === "case2") await configureSwitchRetries();
    if (lanesWithWaits.has(lane)) {
      await button(switchForm, "Add wait before this Error action").click();
      await switchForm.getByLabel("Delay (seconds)", { exact: true }).fill(String(lane === "case1" ? pauseSeconds : 3));
    }
  }
  await button(switchForm, "Add Error Merge").click();
  await switchForm.getByRole("group", { name: "Error Merge", exact: true }).waitFor();
  await switchForm.locator('[data-error-branch="merge"]').getByRole("button").click();
  await switchForm.getByLabel("Error path action").selectOption("hold_disposition");
  await configureSwitchRetries();
  await switchForm.getByRole("button", { name: "Error path Error Merge", exact: true }).click();
  await button(switchForm, "Add wait after Error Merge").click();
  await switchForm.getByLabel("Delay (seconds)", { exact: true }).fill(String(pauseSeconds));
  const [switchSaved] = await Promise.all([
    branchAuthor.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(switchForm, "Save playbook").click(),
  ]);
  assert.equal(switchSaved.status(), 201, await switchSaved.text());
  const switchLeaf = await switchSaved.json();
  assert.deepEqual(switchLeaf.steps.slice(1).map(step => [step.error_branch, step.action]), [
    ["case1", "wait"], ["case1", "handoff_review"], ["case2", "handoff_review"], ["case3", "handoff_review"],
    ["default", "wait"], ["default", "handoff_review"], ["merge", "wait"], ["merge", "hold_disposition"],
  ]);
  assert.deepEqual(switchLeaf.steps.filter(step => step.retries).map(step => [step.error_branch, step.retries, step.backoff_seconds]),
    [["case2", 2, 2], ["merge", 2, 2]]);
  const switchMiddle = await savePlaybook("Call nested Error Switch", [call(switchLeaf)]);
  const switchRoot = await savePlaybook("Root invokes nested Error Switch", [call(switchMiddle)]);
  const pausedAt = (getRun, lane) => waitFor(async () => {
    const run = await getRun();
    return run?.state === "waiting" && run.steps.some(step =>
      step.error_branch === lane && step.action === "wait" && step.result === "waiting") && run;
  });
  async function restartResponseWorker(snapshot, getRun, lane) {
    execFileSync("bash", [restart], { stdio: "inherit", timeout: 25000 });
    const restored = await pausedAt(getRun, lane);
    assert.equal(restored.resume_at, snapshot.resume_at);
    assert.deepEqual(restored.steps.map(step => [step.result, step.effect_id]),
      snapshot.steps.map(step => [step.result, step.effect_id]));
  }
  for (const [index, [selected, , status]] of switchLanes.entries()) {
    const current = await api(casePath);
    await api(casePath, { method: "PATCH", body: { status, note: "Verify Switch path " + selected, revision: current.revision } });
    const preview = await requestRecoveryInChrome(switchRoot);
    const recoverySteps = switchLeaf.steps.slice(1);
    const followsSelected = step => step.error_branch === selected || step.error_branch === "merge";
    assert.deepEqual(preview.steps.slice(1).map(step => [step.error_branch, !!step.skip_recovery]),
      recoverySteps.map(step => [step.error_branch, !followsSelected(step)]));
    let effectBeforeMerge;
    const run = await approveRecovery(switchRoot, async getRun => {
      if (lanesWithWaits.has(selected)) {
        const paused = await pausedAt(getRun, selected);
        assert.equal(paused.steps.find(step => step.error_branch === selected && step.action !== "wait").result, undefined);
        if (selected === "case1" && restart) await restartResponseWorker(paused, getRun, selected);
      }
      const mergePause = await pausedAt(getRun, "merge");
      effectBeforeMerge = mergePause.steps.find(step => step.error_branch === selected && step.action !== "wait").effect_id;
      assert(effectBeforeMerge);
      const waitingCase = await api(casePath);
      assert(waitingCase.handoff_review && !waitingCase.disposition_held);
      if (selected === "case1" && restart) await restartResponseWorker(mergePause, getRun, "merge");
    }, "active", preview);
    const expected = outcome => ["conflict", ...recoverySteps.map(step =>
      followsSelected(step) ? (step.action === "wait" ? "waited" : outcome) : "skipped")];
    assert.deepEqual(run.steps.map(step => step.result),
      expected("applied"));
    const selectedAction = run.steps.find(step => step.error_branch === selected && step.action !== "wait");
    assert.equal(selectedAction.duration_minutes, index + 5);
    assert.equal(selectedAction.effect_id, effectBeforeMerge);
    const timeline = await api(casePath + "/timeline");
    assert.equal(timeline.items.filter(item => item.detail?.run_id === run.id && item.kind === "response.step_applied").length, 2);
    const caseState = await api(casePath);
    assert(caseState.handoff_review && caseState.disposition_held && caseState.priority_review);
    const undone = await rollBackRun(switchRoot.title, run.id);
    assert.deepEqual(undone.steps.map(step => step.result), expected("rolled_back"));
    const restored = await api(casePath);
    assert(!restored.handoff_review && !restored.disposition_held && restored.priority_review);
  }
  let cancelledDeadline;
  const cancelled = await approveRecovery(switchRoot, async getRun => {
    const paused = await pausedAt(getRun, "merge");
    cancelledDeadline = Date.parse(paused.resume_at);
    await button(reviewer, "Roll back waiting run").click();
  }, "rolled_back");
  assert.deepEqual(cancelled.steps.map(step => step.result),
    ["conflict", "skipped", "skipped", "skipped", "skipped", "waited", "rolled_back", "cancelled", "not_run"]);
  await setTimeout(Math.max(0, cancelledDeadline - Date.now()) + 300);
  const afterCancellation = await api(casePath);
  assert(!afterCancellation.handoff_review && !afterCancellation.disposition_held && afterCancellation.priority_review);
  assert.equal((await api(responsePath)).find(item => item.id === cancelled.id).state, "rolled_back");
  console.log("Chrome verified branch and Merge waits, all Error Switch lanes, and rollback during a wait and after completion.");
  if (restart) console.log("Chrome verified restart recovery inside the Switch and after Merge without replaying completed actions.");

  const beforeRetryCase = await api(casePath);
  await api(casePath, { method: "PATCH", body: { status: "investigating", note: "Test branch and Merge retries", revision: beforeRetryCase.revision } });
  const retryBranchIndex = switchLeaf.steps.findIndex(step => step.error_branch === "case2");
  const retryMergeIndex = switchLeaf.steps.findIndex(step => step.error_branch === "merge" && step.action !== "wait");
  const releaseBlocker = blocker => api(responsePath + "/" + blocker + "/rollback", { body: {}, user: "reviewer" });

  const recoverBranchBlocker = await blockAction("handoff_review");
  const recoverMergeBlocker = await blockAction("hold_disposition");
  const retryPreview = await requestRecoveryInChrome(switchRoot);
  assert.equal(retryPreview.steps[retryBranchIndex].retries, 2);
  assert.equal(retryPreview.steps[retryMergeIndex].backoff_seconds, 2);
  let branchEffect;
  const recoveredRetries = await approveRecovery(switchRoot, async getRun => {
    const waitingBranch = await errorRetry(getRun, retryBranchIndex, 1);
    assert.equal(waitingBranch.steps[retryMergeIndex].result, undefined);
    await releaseBlocker(recoverBranchBlocker);
    const waitingMerge = await errorRetry(getRun, retryMergeIndex, 1);
    branchEffect = waitingMerge.steps[retryBranchIndex].effect_id;
    assert(branchEffect);
    assert.equal(waitingMerge.steps[retryBranchIndex].attempts, 2);
    await releaseBlocker(recoverMergeBlocker);
  }, "active", retryPreview);
  assert.equal(recoveredRetries.steps[retryBranchIndex].effect_id, branchEffect);
  assert.deepEqual([retryBranchIndex, retryMergeIndex].map(index =>
    [recoveredRetries.steps[index].result, recoveredRetries.steps[index].attempts]), [["applied", 2], ["applied", 2]]);
  const retryAudit = await api(casePath + "/timeline");
  assert.equal(retryAudit.items.filter(item => item.detail?.run_id === recoveredRetries.id && item.kind === "response.step_applied").length, 2);
  const recoveredRollback = await rollBackRun(switchRoot.title, recoveredRetries.id);
  assert.deepEqual([retryBranchIndex, retryMergeIndex].map(index => recoveredRollback.steps[index].result), ["rolled_back", "rolled_back"]);

  for (const [blockedAction, index] of [["handoff_review", retryBranchIndex], ["hold_disposition", retryMergeIndex]]) {
    const blocker = await blockAction(blockedAction);
    const failedRetry = await approveRecovery(switchRoot, async getRun => {
      const first = await errorRetry(getRun, index, 1);
      const second = await errorRetry(getRun, index, 2);
      assert(Date.parse(second.resume_at) - Date.parse(first.resume_at) >= 4_000, "Second backoff should be at least four seconds");
      if (index === retryMergeIndex) assert.equal(first.steps[retryBranchIndex].effect_id, second.steps[retryBranchIndex].effect_id);
    }, "failed");
    assert.equal(failedRetry.steps[index].attempts, 3);
    assert.equal(failedRetry.steps[index].result, "conflict");
    if (index === retryBranchIndex) {
      assert.equal(failedRetry.steps[retryMergeIndex].result, "not_run");
      assert((await api(casePath)).handoff_review);
    } else {
      assert.equal(failedRetry.steps[retryBranchIndex].result, "rolled_back");
      const failedCase = await api(casePath);
      assert(!failedCase.handoff_review && failedCase.disposition_held);
    }
    await releaseBlocker(blocker);
  }

  const cancelBlocker = await blockAction("hold_disposition");
  let retryDeadline;
  const interruptedRetry = await approveRecovery(switchRoot, async getRun => {
    await errorRetry(getRun, retryMergeIndex, 1);
    const pendingRetry = await errorRetry(getRun, retryMergeIndex, 2);
    retryDeadline = Date.parse(pendingRetry.resume_at);
    await button(reviewer, "Roll back waiting run").click();
  }, "rolled_back");
  assert.equal(interruptedRetry.steps[retryBranchIndex].result, "rolled_back");
  assert.equal(interruptedRetry.steps[retryMergeIndex].result, "cancelled");
  await releaseBlocker(cancelBlocker);
  await setTimeout(Math.max(0, retryDeadline - Date.now()) + 300);
  const afterRetryCancellation = (await api(responsePath)).find(run => run.id === interruptedRetry.id);
  assert.equal(afterRetryCancellation.state, "rolled_back");
  assert.equal(afterRetryCancellation.steps[retryMergeIndex].attempts, 2);
  const finalCase = await api(casePath);
  assert(!finalCase.handoff_review && !finalCase.disposition_held && finalCase.priority_review);
  console.log("Chrome verified nested Error Switch and Merge backoff, conflict recovery, exhaustion, and rollback during and after retries.");

  const laneCallee = await savePlaybook("Error Switch lane handoff", [action("handoff_review")]);
  const mergeCallee = await savePlaybook("Error Switch Merge hold", [action("hold_disposition")]);
  await branchAuthor.goto(view);
  await button(branchAuthor, "New playbook").click();
  const nestedForm = branchAuthor.getByRole("form", { name: "New playbook" });
  await nestedForm.getByLabel("Playbook name").fill("Switch and Merge call saved playbooks " + id);
  await nestedForm.getByLabel("Defensive action").selectOption("priority_review");
  await button(nestedForm, "Add Error Switch").click();
  await button(nestedForm, "Add Error Merge").click();
  for (const label of ["Condition 1", "Condition 2", "Default"]) {
    const lane = nestedForm.getByRole("list", { name: "Error " + label + " actions", exact: true });
    await lane.getByRole("button").click();
    await nestedForm.getByRole("combobox", { name: "Error path action", exact: true }).selectOption("sub_workflow");
    await nestedForm.getByRole("combobox", { name: "Reusable playbook", exact: true }).selectOption(laneCallee.id);
    await lane.getByRole("button", { name: /Sub-workflow/ }).waitFor();
  }
  const mergeAction = nestedForm.locator('[data-error-branch="merge"]').getByRole("button");
  await mergeAction.click();
  await nestedForm.getByRole("combobox", { name: "Error path action", exact: true }).selectOption("sub_workflow");
  const mergeCatalog = nestedForm.getByRole("combobox", { name: "Reusable playbook", exact: true });
  assert(await mergeCatalog.getByRole("option", { name: laneCallee.title, exact: true }).isDisabled());
  await mergeCatalog.selectOption(mergeCallee.id);
  const [nestedSaved] = await Promise.all([
    branchAuthor.waitForResponse(response => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    button(nestedForm, "Save playbook").click(),
  ]);
  assert.equal(nestedSaved.status(), 201, await nestedSaved.text());
  const nestedLeaf = await nestedSaved.json();
  assert.deepEqual(nestedLeaf.steps.slice(1).map(step => [step.error_branch, step.sub_workflow_id]),
    [["case1", laneCallee.id], ["case2", laneCallee.id], ["default", laneCallee.id], ["merge", mergeCallee.id]]);
  const nestedCaller = await savePlaybook("Call Switch with saved recovery workflows", [call(nestedLeaf)]);
  const rootWithMergeRecovery = await savePlaybook("Ancestor handles failed Switch Merge", [call(nestedCaller), action("handoff_review", true)]);
  const rootWithBranchRecovery = await savePlaybook("Ancestor handles failed Switch branch", [call(nestedCaller), action("hold_disposition", true)]);
  const nestedPreview = await requestRecoveryInChrome(rootWithMergeRecovery);
  assert.deepEqual(nestedPreview.steps.slice(1, 5).map(step => [step.error_branch, step.skip_recovery ?? false]),
    [["case1", true], ["case2", false], ["default", true], ["merge", false]]);
  for (const [stepIndex, callee] of [[2, laneCallee], [4, mergeCallee]]) {
    assert.deepEqual(nestedPreview.steps[stepIndex].child_playbook_path.map(item => item.id), [nestedCaller.id, nestedLeaf.id, callee.id]);
  }
  const childSuccess = await approveRecovery(rootWithMergeRecovery, undefined, "active", nestedPreview);
  assert.deepEqual(childSuccess.steps.map(step => step.result), ["conflict", "skipped", "applied", "skipped", "applied", "not_run"]);
  const successfulChildRollback = await rollBackRun(rootWithMergeRecovery.title, childSuccess.id);
  assert.deepEqual(successfulChildRollback.steps.map(step => step.result),
    ["conflict", "skipped", "rolled_back", "skipped", "rolled_back", "not_run"]);

  const blockedMergeCall = await blockAction("hold_disposition");
  const failedMergeCall = await approveRecovery(rootWithMergeRecovery);
  assert.deepEqual(failedMergeCall.steps.map(step => step.result), ["conflict", "skipped", "rolled_back", "skipped", "conflict", "applied"]);
  assert.notEqual(failedMergeCall.steps[2].effect_id, failedMergeCall.steps[5].effect_id);
  await rollBackRun(rootWithMergeRecovery.title, failedMergeCall.id);
  const mergeCase = await api(casePath);
  assert(!mergeCase.handoff_review && mergeCase.disposition_held);
  await releaseBlocker(blockedMergeCall);

  const blockedLaneCall = await blockAction("handoff_review");
  const failedLaneCall = await approveRecovery(rootWithBranchRecovery);
  assert.deepEqual(failedLaneCall.steps.map(step => step.result), ["conflict", "skipped", "conflict", "not_run", "not_run", "applied"]);
  await rollBackRun(rootWithBranchRecovery.title, failedLaneCall.id);
  const laneCase = await api(casePath);
  assert(laneCase.handoff_review && !laneCase.disposition_held);
  await releaseBlocker(blockedLaneCall);
  console.log("Chrome verified approved saved Sub-workflows on Error Switch branches and Merge, nested failure propagation, and scoped rollback.");

  const switchAction = (name, lane, status) => ({...action(name, true), error_branch: lane, ...(status ? {case_status: status} : {})});
  const recoveringLane = await savePlaybook("Lane call with its own Error Switch", [
    action("priority_review"),
    switchAction("handoff_review", "case1", "investigating"),
    switchAction("hold_disposition", "case2", "open"),
    switchAction("hold_disposition", "default"),
  ]);
  const recoveringMerge = await savePlaybook("Merge call with its own Error Switch", [
    action("priority_review"),
    switchAction("handoff_review", "case1", "open"),
    switchAction("handoff_review", "case2", "confirmed"),
    switchAction("hold_disposition", "default"),
  ]);
  const nestedSwitchParent = await savePlaybook("Parent routes to child Error Switches", [
    action("priority_review"),
    switchAction("handoff_review", "case1", "open"),
    {...errorCall(recoveringLane), error_branch: "case2", case_status: "investigating"},
    switchAction("handoff_review", "default"),
    {...errorCall(recoveringMerge), error_branch: "merge"},
  ]);
  const childSwitchRoot = await savePlaybook("Root recovers unhandled child Merge failures", [
    call(nestedSwitchParent), action("handoff_review", true),
  ]);
  const childLaneFailureRoot = await savePlaybook("Root recovers unhandled child lane failures", [
    call(nestedSwitchParent), action("hold_disposition", true),
  ]);
  const childSwitchPreview = await requestRecoveryInChrome(childSwitchRoot);
  const childRecoveryNode = (run, callee, parentLane, childLane) => {
    const step = run.steps.find(item => item.child_playbook_id === callee.id &&
      item.error_branch_path?.join("/") === parentLane + "/" + childLane);
    assert(step, "Expected an approved nested recovery path for " + callee.title);
    return step;
  };
  const laneRecoveryNode = run => childRecoveryNode(run, recoveringLane, "case2", "case1");
  const mergeRecoveryNode = run => childRecoveryNode(run, recoveringMerge, "merge", "default");
  assert(!laneRecoveryNode(childSwitchPreview).skip_recovery && !mergeRecoveryNode(childSwitchPreview).skip_recovery);
  assert(childRecoveryNode(childSwitchPreview, recoveringLane, "case2", "default").skip_recovery);
  assert(childRecoveryNode(childSwitchPreview, recoveringMerge, "merge", "case1").skip_recovery);
  const recoveredSwitches = await approveRecovery(childSwitchRoot, undefined, "active", childSwitchPreview);
  assert.equal(laneRecoveryNode(recoveredSwitches).result, "applied");
  assert.equal(mergeRecoveryNode(recoveredSwitches).result, "applied");
  assert.equal(childRecoveryNode(recoveredSwitches, recoveringMerge, "merge", "case1").result, "skipped");
  await reviewer.getByText("Error Condition 2 → Condition 1", {exact: true}).waitFor();
  await reviewer.getByText("Error Merge → Default", {exact: true}).waitFor();
  const recoveredCase = await api(casePath);
  assert(recoveredCase.handoff_review && recoveredCase.disposition_held && recoveredCase.priority_review);
  const rolledBackSwitches = await rollBackRun(childSwitchRoot.title, recoveredSwitches.id);
  assert.equal(laneRecoveryNode(rolledBackSwitches).result, "rolled_back");
  assert.equal(mergeRecoveryNode(rolledBackSwitches).result, "rolled_back");

  const childMergeBlocker = await blockAction("hold_disposition");
  const unhandledMerge = await approveRecovery(childSwitchRoot);
  assert.equal(laneRecoveryNode(unhandledMerge).result, "rolled_back");
  assert.equal(mergeRecoveryNode(unhandledMerge).result, "conflict");
  assert.equal(unhandledMerge.steps.at(-1).result, "applied");
  assert.notEqual(unhandledMerge.steps.at(-1).effect_id, laneRecoveryNode(unhandledMerge).effect_id);
  await rollBackRun(childSwitchRoot.title, unhandledMerge.id);
  assert((await api(casePath)).disposition_held, "Rollback must preserve the independent hold");
  await releaseBlocker(childMergeBlocker);

  const childLaneBlocker = await blockAction("handoff_review");
  const unhandledLane = await approveRecovery(childLaneFailureRoot);
  assert.equal(laneRecoveryNode(unhandledLane).result, "conflict");
  assert.equal(mergeRecoveryNode(unhandledLane).result, "not_run");
  assert.equal(unhandledLane.steps.at(-1).result, "applied");
  await rollBackRun(childLaneFailureRoot.title, unhandledLane.id);
  assert((await api(casePath)).handoff_review, "Rollback must preserve the independent handoff");
  await releaseBlocker(childLaneBlocker);
  const afterNestedSwitches = await api(casePath);
  assert(!afterNestedSwitches.handoff_review && !afterNestedSwitches.disposition_held && afterNestedSwitches.priority_review);
  console.log("Chrome verified a child Error Switch in both a parent branch and Merge, including independent approval, unhandled failure propagation, and rollback.");

  console.log("Chrome verified independent approval, nested Error action retries with backoff, recovery on retry, exhaustion with failure propagation, and rollback.");
} finally {
  await browser.close();
}
