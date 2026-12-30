import assert from "node:assert/strict";
import { testCaseTasks } from "./case-tasks.mjs";
import { setTimeout } from "node:timers/promises";

export async function testAliasSuggestions({ page, url, tenant, otherTenant, otherToken,
  secret, providerTenant, suggestionCollectors, sendEndpoint, evidenceVerification }) {
  const setup = "/setup/alias-suggestions";
  const [identityA, identityB, deviceA, deviceB, identityC] = suggestionCollectors;
  const observedActor = "observed-alias@example.test";
  const observedDevice = "observed-alias-device";
  const rejectedActor = "rejected-alias@example.test";
  const rejectedDevice = "rejected-alias-device";
  const now = Date.now() - 5000;
  function api(path, body, subject = "browser-analyst", workspace = tenant, method = body === undefined ? "GET" : "POST") {
    return fetch(url + "/api/v1/tenants/" + workspace + path, {
      method,
      headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject,
        "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }
  async function identity(credential, id, offset, status_id, actor = observedActor) {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records: [{ id, event: { schema_version: "1.3.0", time: now + offset,
        class_uid: 3002, activity_id: 1, status_id, actor } }] }),
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json())[0].status, "accepted");
  }
  async function device(credential, id, offset, deviceID = observedDevice) {
    const result = await sendEndpoint(id, providerTenant, id, now + offset, {
      token: credential, finding: id, deviceIDs: [deviceID], title: id,
    });
    assert.equal(result.status, "accepted");
  }
  async function draft(title, key, classUID, sources, statuses) {
    const result = await api("/rules", { title, severity: "high", enabled: true, suppression_minutes: 0,
      sequence: { correlation_key: key, window_minutes: 2, steps: sources.map((source, index) => ({
        class_uid: classUID, source, count: 1, status_id: statuses?.[index],
      })) } });
    assert.equal(result.status, 201);
    return (await result.json()).id;
  }
  async function drain() {
    for (let i = 0; i < 60; i++) {
      const response = await api("/operations");
      assert.equal(response.status, 200);
      if (!(await response.json()).pending) return;
      await setTimeout(100);
    }
    assert.fail("Detection queue did not drain");
  }

  await identity(identityA.token, "suggest-identity-start", 100, 2);
  await identity(identityB.token, "suggest-identity-trigger", 200, 1);
  await identity(identityA.token, "suggest-foreign-one-side", 250, 2, "suggest-foreign-only");
  await identity(otherToken, "suggest-foreign-other-side", 260, 1, "suggest-foreign-only");
  await device(deviceA.token, "suggest-device-start", 300);
  await device(deviceB.token, "suggest-device-trigger", 400);
  await identity(identityA.token, "reject-identity-start", 100, 2, rejectedActor);
  await identity(identityB.token, "reject-identity-trigger", 200, 1, rejectedActor);
  await device(deviceA.token, "reject-device-start", 300, rejectedDevice);
  await device(deviceB.token, "reject-device-trigger", 400, rejectedDevice);
  await drain();

  const identityRule = await draft("Approved observed identity sequence", "identity", 3002, [identityA.source, identityB.source], [2, 1]);
  const deviceRule = await draft("Approved observed device sequence", "device", 2004, [deviceA.source, deviceB.source]);
  const identityPath = "/rules/" + identityRule + "/versions/1";
  const devicePath = "/rules/" + deviceRule + "/versions/1";
  for (const path of [identityPath, devicePath]) {
    const result = await api(path + "/dry-run", { hours: 1 });
    assert.equal(result.status, 200);
    assert.equal((await result.json()).matched, 0);
  }
  const before = await api(setup);
  assert.equal(before.status, 200);
  const suggestions = (await before.json()).items;
  assert(!suggestions.some(({ evidence }) => evidence.some(({ alias }) => alias.actor === "suggest-foreign-only")));
  const observed = suggestions.find(({ evidence }) => evidence[0].alias.actor === observedActor);
  assert(observed);
  const request = { entity_id: "observed-identity", evidence: observed.evidence.map(({ event_id, alias }) => ({ event_id, alias })) };
  assert.equal((await api(setup, undefined, "browser-reviewer")).status, 403);
  assert.equal((await api(setup + "/approve", request, "browser-reviewer")).status, 403);
  assert.equal((await api(setup + "/preview", request, "browser-reviewer")).status, 403);
  assert.equal((await api(setup + "/preview", request, "foreign-only", otherTenant)).status, 409);
  assert.equal((await api(setup + "/approve", request, "foreign-only", otherTenant)).status, 409);
  const forged = structuredClone(request);
  for (const observation of forged.evidence) observation.alias.actor = "unobserved@example.test";
  assert.equal((await api(setup + "/approve", forged)).status, 409);

  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Entity aliases", exact: true }).click();
  await page.getByText("Review alias suggestions", { exact: true }).click();
  const rejectionReasons = [
    [rejectedActor, "The connectors represent separate identity realms.", "reject-identity-start"],
    [rejectedDevice, "The device observations belong to separate inventories.", "reject-device-start"],
  ];
  for (const [value, reason] of rejectionReasons) {
    const suggestion = page.getByRole("listitem", { name: "Suggestion for " + value, exact: true });
    await suggestion.getByRole("button", { name: "Review suggestion", exact: true }).click();
    await suggestion.getByRole("button", { name: "Reject alias suggestion", exact: true }).click();
    assert(await suggestion.getByRole("button", { name: "Confirm rejection", exact: true }).isDisabled());
    await suggestion.getByLabel("Rejection reason", { exact: true }).fill(reason);
    await suggestion.getByRole("button", { name: "Confirm rejection", exact: true }).click();
    await suggestion.waitFor({ state: "hidden" });
  }
  const historical = await api(setup + "/history");
  assert.equal(historical.status, 200);
  const decisions = (await historical.json()).items;
  assert.equal(decisions.length, 2);
  for (const [value, reason] of rejectionReasons) {
    const item = decisions.find(({ evidence }) => (evidence[0].alias.actor ?? evidence[0].alias.device_id) === value);
    assert.equal(item.decision, "rejected");
    assert.equal(item.reason, reason);
    assert.equal(item.actor, "user:browser-analyst");
  }
  const staleEvidence = decisions[0].evidence.map(({ event_id, alias }) => ({ event_id, alias })).reverse();
  assert.equal((await api(setup + "/approve", { entity_id: "stale-rejected", evidence: staleEvidence })).status, 409);
  assert.equal((await api(setup + "/reject", { reason: "Repeated rejection", evidence: staleEvidence })).status, 409);
  assert.equal((await api(setup + "/reject", { reason: "  ", evidence: staleEvidence })).status, 400);
  assert.equal((await api(setup + "/history", undefined, "browser-reviewer")).status, 403);
  const foreignHistory = await api(setup + "/history", undefined, "foreign-only", otherTenant);
  assert.equal(foreignHistory.status, 200);
  assert.deepEqual((await foreignHistory.json()).items, []);

  await identity(identityA.token, "reject-new-identity-start", 900, 2, rejectedActor);
  await identity(identityB.token, "reject-new-identity-trigger", 1000, 1, rejectedActor);
  await device(deviceA.token, "reject-new-device-start", 1100, rejectedDevice);
  await device(deviceB.token, "reject-new-device-trigger", 1200, rejectedDevice);
  await page.reload();
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Entity aliases", exact: true }).click();
  await page.getByText("Review alias suggestions", { exact: true }).click();
  await page.getByRole("listitem", { name: "Suggestion for " + observedActor, exact: true }).waitFor();
  for (const [value] of rejectionReasons) {
    assert.equal(await page.getByRole("listitem", { name: "Suggestion for " + value, exact: true }).count(), 0);
  }
  await page.getByText("Alias decision history", { exact: true }).click();
  const history = page.getByRole("region", { name: "Alias decision history", exact: true });
  for (const [, reason, link] of rejectionReasons) {
    await history.getByText(reason, { exact: true }).waitFor();
    await history.getByRole("link", { name: link, exact: true }).waitFor();
  }
  for (const path of [identityPath, devicePath]) {
    const result = await api(path + "/dry-run", { hours: 1 });
    assert.equal(result.status, 200);
    assert.equal((await result.json()).matched, 0);
  }

  for (const [value, id, eventNames] of [
    [observedActor, "observed-identity", ["suggest-identity-start", "suggest-identity-trigger"]],
    [observedDevice, "observed-device", ["suggest-device-start", "suggest-device-trigger"]],
  ]) {
    const suggestion = page.getByRole("listitem", { name: "Suggestion for " + value, exact: true });
    for (const name of eventNames) {
      const link = suggestion.getByRole("link", { name, exact: true });
      await link.waitFor();
      const evidenceURL = new URL(await link.getAttribute("href"), url);
      assert.equal(evidenceURL.searchParams.get("tenant"), tenant);
      assert.equal(evidenceURL.searchParams.get("evidence"), "event");
      const record = await api("/events/" + evidenceURL.searchParams.get("id"));
      assert.equal(record.status, 200);
      assert.equal((await record.json()).source_event_id, name);
    }
    await suggestion.getByRole("button", { name: "Review suggestion", exact: true }).click();
    await suggestion.getByLabel("Entity ID").fill(id);
    const approve = suggestion.getByRole("button", { name: "Approve alias suggestion", exact: true });
    assert(await approve.isDisabled());
    await suggestion.getByRole("button", { name: "Preview impact", exact: true }).click();
    const impact = suggestion.getByRole("region", { name: "Alias impact preview" });
    await impact.getByText("1 gained · 0 lost", { exact: true }).waitFor();
    await impact.getByRole("link", { name: eventNames[1], exact: true }).waitFor();
    await impact.getByRole("link", { name: eventNames[0], exact: true }).waitFor();
    const pendingPath = id === "observed-identity" ? identityPath : devicePath;
    const pending = await api(pendingPath + "/dry-run", { hours: 1 });
    assert.equal((await pending.json()).matched, 0);
    await approve.click();
    await page.getByText("Alias suggestion approved.", { exact: true }).waitFor();
    await suggestion.waitFor({ state: "hidden" });
    await page.getByRole("button", { name: "Edit " + id, exact: true }).waitFor();
  }
  assert.equal((await api(setup + "/approve", request)).status, 409);

  for (const [path, trigger, earlier] of [
    [identityPath, "suggest-identity-trigger", "suggest-identity-start"],
    [devicePath, "suggest-device-trigger", "suggest-device-start"],
  ]) {
    const result = await api(path + "/dry-run", { hours: 1 });
    assert.equal(result.status, 200);
    const run = await result.json();
    assert.equal(run.matched, 1);
    assert.equal(run.examples[0].source_event_id, trigger);
    assert.equal(run.examples[0].evidence[0].source_event_id, earlier);
    assert.equal((await api(path + "/decision", { decision: "publish" }, "browser-reviewer")).status, 200);
  }
  await identity(identityA.token, "suggest-live-identity-start", 500, 2);
  await identity(identityB.token, "suggest-live-identity-trigger", 600, 1);
  await device(deviceA.token, "suggest-live-device-start", 700);
  await device(deviceB.token, "suggest-live-device-trigger", 800);
  await drain();

  const list = await api("/alerts");
  const alerts = (await list.json()).items;
  for (const [rule, earlier, trigger] of [
    [identityRule, "suggest-live-identity-start", "suggest-live-identity-trigger"],
    [deviceRule, "suggest-live-device-start", "suggest-live-device-trigger"],
  ]) {
    const matches = alerts.filter((alert) => alert.rule_id === rule);
    assert.equal(matches.length, 1);
    await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: matches[0].id }));
    const evidence = page.getByRole("region", { name: "Matching event sequence", exact: true });
    await evidence.getByRole("link", { name: trigger, exact: true }).waitFor();
    assert.deepEqual(await evidence.getByRole("link").allTextContents(), [earlier, trigger]);
    await page.getByRole("button", { name: "Open case", exact: true }).click();
    await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
    await page.getByRole("tab", { name: "Timeline", exact: true }).click();
    await page.getByText("Activity timeline", { exact: true }).click();
    await page.getByRole("region", { name: "Case activity timeline" }).getByRole("link", { name: earlier, exact: true }).click();
    await page.getByRole("heading", { name: earlier, exact: true }).waitFor();
  }
  const originalRejection = decisions.find(({ evidence }) => evidence[0].alias.actor === rejectedActor);
  const reopenPath = setup + "/history/" + originalRejection.id + "/reopen";
  const reopeningReason = "New identity records confirm the two collectors share the same account.";
  assert.equal((await api(reopenPath, { reason: "" })).status, 400);
  assert.equal((await api(reopenPath, { reason: reopeningReason }, "browser-reviewer")).status, 403);
  assert.equal((await api(reopenPath, { reason: reopeningReason }, "foreign-only", otherTenant)).status, 404);

  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Entity aliases", exact: true }).click();
  await page.getByText("Review alias suggestions", { exact: true }).click();
  await page.getByText("Alias decision history", { exact: true }).click();
  const rejectedRow = history.getByText("Rejected · " + rejectedActor, { exact: true }).locator("..");
  await rejectedRow.getByRole("button", { name: "Reopen alias suggestion", exact: true }).click();
  assert(await rejectedRow.getByRole("button", { name: "Confirm reopening", exact: true }).isDisabled());
  await rejectedRow.getByLabel("Reopening reason").fill(reopeningReason);
  await rejectedRow.getByRole("button", { name: "Confirm reopening", exact: true }).click();
  await history.getByText(reopeningReason, { exact: true }).waitFor();
  await rejectedRow.getByText(rejectionReasons[0][1], { exact: true }).waitFor();
  await rejectedRow.getByRole("button", { name: "Reopen alias suggestion", exact: true }).waitFor({ state: "hidden" });
  const reopenedSuggestion = page.getByRole("listitem", { name: "Suggestion for " + rejectedActor, exact: true });
  await reopenedSuggestion.getByRole("link", { name: "reject-new-identity-trigger", exact: true }).waitFor();
  assert.equal(await page.getByRole("listitem", { name: "Suggestion for " + rejectedDevice, exact: true }).count(), 0);
  assert.equal((await api(reopenPath, { reason: reopeningReason })).status, 409);
  const preview = await api(identityPath + "/dry-run", { hours: 1 });
  assert.equal(preview.status, 200);
  const beforeReapproval = await preview.json();
  assert.deepEqual(beforeReapproval.examples.map(({ source_event_id }) => source_event_id).sort(),
    ["suggest-identity-trigger", "suggest-live-identity-trigger"]);

  await reopenedSuggestion.getByRole("button", { name: "Review suggestion", exact: true }).click();
  await reopenedSuggestion.getByLabel("Entity ID").fill("reopened-identity");
  await reopenedSuggestion.getByRole("button", { name: "Preview impact", exact: true }).click();
  await reopenedSuggestion.getByRole("region", { name: "Alias impact preview" })
    .getByText("2 gained · 0 lost", { exact: true }).waitFor();
  await reopenedSuggestion.getByRole("button", { name: "Approve alias suggestion", exact: true }).click();
  await page.getByText("Alias suggestion approved.", { exact: true }).waitFor();
  await reopenedSuggestion.waitFor({ state: "hidden" });
  const afterApproval = await api(identityPath + "/dry-run", { hours: 1 });
  assert.equal(afterApproval.status, 200);
  const afterReapproval = await afterApproval.json();
  assert.equal(afterReapproval.matched, 4);
  const reopenedMatch = afterReapproval.examples.find(({ source_event_id }) => source_event_id === "reject-new-identity-trigger");
  assert.equal(reopenedMatch.evidence[0].source_event_id, "reject-new-identity-start");

  await identity(identityA.token, "reopened-live-identity-start", 1300, 2, rejectedActor);
  await identity(identityB.token, "reopened-live-identity-trigger", 1400, 1, rejectedActor);
  await drain();
  const alertList = await api("/alerts");
  const newAlerts = (await alertList.json()).items.filter((alert) => alert.rule_id === identityRule &&
    !alerts.some(({ id }) => id === alert.id));
  assert.equal(newAlerts.length, 1);
  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: newAlerts[0].id }));
  await page.getByRole("region", { name: "Matching event sequence", exact: true })
    .getByRole("link", { name: "reopened-live-identity-start", exact: true }).waitFor();
  await page.getByRole("button", { name: "Open case", exact: true }).click();
  await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  await page.getByRole("region", { name: "Case activity timeline", exact: true })
    .getByRole("link", { name: "reopened-live-identity-start", exact: true }).click();
  await page.getByRole("heading", { name: "reopened-live-identity-start", exact: true }).waitFor();

  const report = await api("/compliance/reports", { framework: "iso27001", days: 1 });
  assert.equal(report.status, 200);
  const audited = (await report.clone().json()).sections.flatMap((section) => section.evidence)
    .filter((item) => item.label === "entity.alias_suggestion_approved");
  assert.equal(audited.length, 3);
  const finalHistory = await api(setup + "/history");
  assert.equal(finalHistory.status, 200);
  const historyItems = (await finalHistory.json()).items;
  assert.equal(historyItems.filter((item) => item.decision === "approved").length, 3);
  assert.equal(historyItems.filter((item) => item.decision === "rejected").length, 2);
  const reopenedRows = historyItems.filter((item) => item.decision === "reopened");
  assert.equal(reopenedRows.length, 1);
  assert.equal(reopenedRows[0].rejection_id, originalRejection.id);
  assert.equal(reopenedRows[0].actor, "user:browser-analyst");
  assert.equal(reopenedRows[0].reason, reopeningReason);
  assert((await report.clone().json()).sections.flatMap((section) => section.evidence)
    .some((item) => item.label === "entity.alias_suggestion_reopened"));
  const rejectedAudits = (await (await api("/compliance/reports", { framework: "iso27001", days: 1 })).json())
    .sections.flatMap((section) => section.evidence).filter((item) => item.label === "entity.alias_suggestion_rejected");
  assert.equal(rejectedAudits.length, 2);
  const approval = historyItems.find((item) => item.decision === "approved" && item.entity_id === "reopened-identity");
  const rollbackPath = setup + "/history/" + approval.id + "/rollback";
  const rollbackReason = "The identity mapping was approved in error.";
  assert.equal(approval.can_rollback, true);
  assert.equal((await api(rollbackPath, { reason: " " })).status, 400);
  assert.equal((await api(rollbackPath, { reason: rollbackReason }, "browser-reviewer")).status, 403);
  assert.equal((await api(rollbackPath, { reason: rollbackReason }, "foreign-only", otherTenant)).status, 404);

  const alertDetail = await api("/alerts/" + newAlerts[0].id);
  assert.equal(alertDetail.status, 200);
  const { case_id: caseID } = await alertDetail.json();
  assert(caseID);

  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Entity aliases", exact: true }).click();
  await page.getByText("Review alias suggestions", { exact: true }).click();
  await page.getByText("Alias decision history", { exact: true }).click();
  const approvalRow = history.getByText("Approved · " + rejectedActor, { exact: true }).locator("..");
  await approvalRow.getByRole("button", { name: "Roll back alias approval", exact: true }).click();
  assert(await approvalRow.getByRole("button", { name: "Confirm rollback", exact: true }).isDisabled());
  await approvalRow.getByLabel("Rollback reason", { exact: true }).fill(rollbackReason);
  assert(await approvalRow.getByRole("button", { name: "Confirm rollback", exact: true }).isDisabled());
  await approvalRow.getByRole("button", { name: "Preview impact", exact: true }).click();
  const rollbackImpact = approvalRow.getByRole("region", { name: "Alias impact preview" });
  await rollbackImpact.getByText("0 gained · 3 lost", { exact: true }).waitFor();
  await rollbackImpact.getByRole("link", { name: "reopened-live-identity-start", exact: true }).waitFor();
  await rollbackImpact.getByRole("link", { name: "reopened-live-identity-trigger", exact: true }).waitFor();
  const stillApproved = await api(identityPath + "/dry-run", { hours: 1 });
  assert.equal((await stillApproved.json()).matched, 5);
  await approvalRow.getByRole("button", { name: "Confirm rollback", exact: true }).click();
  await history.getByText(rollbackReason, { exact: true }).waitFor();
  await approvalRow.getByRole("button", { name: "Roll back alias approval", exact: true }).waitFor({ state: "hidden" });
  assert.equal((await api(rollbackPath, { reason: rollbackReason })).status, 409);

  const rolledPreview = await api(identityPath + "/dry-run", { hours: 1 });
  assert.equal(rolledPreview.status, 200);
  const rolledRun = await rolledPreview.json();
  assert.equal(rolledRun.matched, 2);
  assert.deepEqual(rolledRun.examples.map(({ source_event_id }) => source_event_id).sort(),
    ["suggest-identity-trigger", "suggest-live-identity-trigger"]);

  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "case", id: caseID }));
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  const persistedLink = page.getByRole("region", { name: "Case activity timeline", exact: true })
    .getByRole("link", { name: "reopened-live-identity-start", exact: true });
  await persistedLink.click();
  await page.getByRole("heading", { name: "reopened-live-identity-start", exact: true }).waitFor();

  // An approval extending an existing entity only owns the alias it adds.
  const baseApproval = historyItems.find((item) => item.decision === "approved" && item.entity_id === "observed-identity");
  await identity(identityC.token, "extend-existing-identity", 1600, 2);
  const current = await api(setup);
  const extension = (await current.json()).items.find((item) => item.entity_id === "observed-identity");
  assert(extension);
  const extended = await api(setup + "/approve", { entity_id: extension.entity_id, revision: extension.revision,
    evidence: extension.evidence.map(({ event_id, alias }) => ({ event_id, alias })) });
  assert.equal(extended.status, 200);
  assert.equal((await extended.json()).aliases.length, 3);
  assert.equal((await api(setup + "/history/" + baseApproval.id + "/rollback", { reason: "Stale attempt" })).status, 409);
  const extendedHistory = (await (await api(setup + "/history")).json()).items;
  const extendedApproval = extendedHistory.find((item) => item.decision === "approved" &&
    item.entity_id === "observed-identity" && item.id !== baseApproval.id);
  const undoExtension = await api(setup + "/history/" + extendedApproval.id + "/rollback", { reason: "Revert test extension" });
  assert.equal(undoExtension.status, 201);
  const entityList = (await (await api("/setup/aliases")).json()).items;
  assert(!entityList.some((item) => item.id === "reopened-identity"));
  assert.deepEqual(entityList.find((item) => item.id === "observed-identity").aliases.map(({ source }) => source).sort(),
    [identityA.source, identityB.source].sort());

  const rollbackHistory = (await (await api(setup + "/history")).json()).items.filter((item) => item.decision === "rolled_back");
  assert.equal(rollbackHistory.length, 2);
  const rolledBack = rollbackHistory.find((item) => item.approval_id === approval.id);
  assert.equal(rolledBack.reason, rollbackReason);
  assert.equal(rolledBack.actor, "user:browser-analyst");
  assert.deepEqual(rolledBack.evidence, approval.evidence);
  const rollbackReport = await api("/compliance/reports", { framework: "iso27001", days: 1 });
  const rollbackAudits = (await rollbackReport.json()).sections.flatMap((section) => section.evidence)
    .filter((item) => item.label === "entity.alias_suggestion_rolled_back");
  assert.equal(rollbackAudits.length, 2);
  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "case", id: caseID }));
  await page.getByText("Investigation graph", { exact: true }).click();
  const graph = page.getByRole("region", { name: "Investigation graph", exact: true });
  await graph.getByRole("button", { name: "Event reopened-live-identity-start", exact: true }).waitFor();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("SOC Copilot", { exact: true }).click();
  await page.getByRole("button", { name: "Generate summary", exact: true }).click();
  await page.getByText(/matched a detection sequence linked to this case/).waitFor();
  await page.getByRole("button", { name: "reopened-live-identity-start", exact: true }).waitFor();

  await testCaseTasks({ page, api, url, tenant, otherTenant, caseID, secret, evidenceVerification });
  console.log("Alias suggestions passed: observed identity and device pairs, tenant isolation, evidence validation, durable rejection, audited reopening, impact preview gains and losses, approval-gated dry runs, rollback, and retained case evidence");
}
