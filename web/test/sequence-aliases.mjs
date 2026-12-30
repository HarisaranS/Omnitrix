import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testSequenceAliases({ page, reviewer, url, tenant, otherTenant, token, entraToken, secret,
  otherToken, defenderToken, secondDefenderToken, sendEndpoint, providerTenant }) {
  const base = url + "/api/v1/tenants/";
  function call(workspace, path, body, subject = "browser-analyst") {
    return fetch(base + workspace + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject,
        "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }
  async function drain() {
    for (let i = 0; i < 60; i++) {
      const response = await call(tenant, "/operations");
      assert.equal(response.status, 200);
      if (!(await response.json()).pending) return;
      await setTimeout(100);
    }
    assert.fail("Detection queue did not drain");
  }
  async function identity(credential, id, actor, offset, status_id) {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records: [{ id, event: {
        schema_version: "1.3.0", time: now + offset, class_uid: 3002, activity_id: 1, status_id, actor,
      } }] }),
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json())[0].status, "accepted");
  }
  async function device(id, offset, deviceIDs, credential = defenderToken) {
    const result = await sendEndpoint(id, providerTenant, id, now + offset, {
      token: credential, finding: id, deviceIDs, title: id,
    });
    assert.equal(result.status, "accepted");
  }
  async function draft(key, title, classUID, source, count, terminalStatus) {
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    await page.getByRole("button", { name: "New rule", exact: true }).click();
    await page.getByLabel("Rule title").fill(title);
    await page.getByLabel("Rule type").selectOption("sequence");
    await page.getByLabel("Correlation key").selectOption(key);
    const first = page.getByRole("group", { name: "Step 1", exact: true });
    const last = page.getByRole("group", { name: "Step 2", exact: true });
    for (const step of [first, last]) await step.getByLabel("OCSF class ID").fill(String(classUID));
    await first.getByLabel("Required events").fill(String(count));
    await last.getByLabel("Exact source (optional)").fill(source);
    if (terminalStatus) {
      await first.getByLabel("Status ID").fill("2");
      await last.getByLabel("Status ID").fill("1");
    } else {
      await first.getByLabel("Exact source (optional)").fill("defender-browser");
    }
    await page.getByRole("button", { name: "Save draft", exact: true }).click();
    await page.getByRole("button", { name: title + " · v1 draft", exact: true }).waitFor();
    const catalog = await call(tenant, "/rules");
    const rule = (await catalog.json()).items.find((item) => item.definition.title === title);
    assert.equal(rule.definition.sequence.correlation_key, key);
    return rule;
  }
  async function preview(expected, ids) {
    const historicalTest = page.getByRole("region", { name: "Historical test", exact: true });
    await historicalTest.getByRole("button", { name: "Run historical dry run", exact: true }).click();
    await historicalTest.getByRole("status").filter({ hasText: new RegExp("^" + expected + " match(?:es)? in ") }).waitFor();
    const links = historicalTest.getByRole("list", { name: "Dry-run evidence", exact: true }).getByRole("link");
    for (const id of ids) await links.filter({ hasText: id }).waitFor();
    assert.deepEqual((await links.allTextContents()).sort(), [...ids].sort());
  }
  async function publish(rule) {
    const path = "/rules/" + rule.id + "/versions/1/decision";
    assert.equal((await call(tenant, path, { decision: "publish" })).status, 409);
    await reviewer.goto(url);
    await reviewer.getByRole("button", { name: "Rules", exact: true }).click();
    await reviewer.getByRole("button", { name: rule.definition.title + " · v1 draft", exact: true }).click();
    await reviewer.getByRole("button", { name: "Approve and publish", exact: true }).click();
    await reviewer.getByRole("button", { name: rule.definition.title + " · v1 published", exact: true }).waitFor();
  }
  async function caseEvidence(rule, ids) {
    await drain();
    const list = await call(tenant, "/alerts");
    const alerts = (await list.json()).items.filter((alert) => alert.rule_id === rule.id);
    assert.equal(alerts.length, 1);
    await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: alerts[0].id }));
    const evidence = page.getByRole("region", { name: "Matching event sequence", exact: true });
    await evidence.getByRole("link", { name: ids.at(-1), exact: true }).waitFor();
    assert.deepEqual(await evidence.getByRole("link").allTextContents(), ids);
    await page.getByRole("button", { name: "Open case", exact: true }).click();
    await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
    await page.getByRole("tab", { name: "Timeline", exact: true }).click();
    await page.getByText("Activity timeline", { exact: true }).click();
    const timeline = page.getByRole("region", { name: "Case activity timeline", exact: true });
    await timeline.getByRole("link", { name: "Original event", exact: true }).waitFor();
    const link = timeline.getByRole("link", { name: ids[0], exact: true });
    await link.click();
    await page.getByRole("heading", { name: ids[0], exact: true }).waitFor();
  }

  const now = Date.now() - 5000;
  const person = await draft("identity", "Mapped identity sequence", 3002, "entra", 1, true);
  assert.equal((await call(tenant, "/rules/" + person.id + "/versions/1/decision",
    { decision: "publish" }, "browser-reviewer")).status, 409);
  assert.equal((await call(otherTenant, "/rules/" + person.id + "/versions/1/dry-run", { hours: 1 })).status, 404);
  await identity(otherToken, "alias-foreign-identity", "sequence-local-user", 100, 2);
  await identity(token, "alias-wrong-source", "sequence-entra-user", 200, 2);
  await identity(entraToken, "alias-history-identity-success", "sequence-entra-user", 400, 1);
  await preview(0, []);
  await identity(token, "alias-history-identity-failure", "sequence-local-user", 300, 2);
  await preview(1, ["alias-history-identity-success", "alias-history-identity-failure"]);
  await drain();
  await publish(person);
  await identity(token, "alias-live-identity-failure", "sequence-local-user", 500, 2);
  await identity(entraToken, "alias-live-identity-success", "sequence-entra-user", 600, 1);
  await caseEvidence(person, ["alias-live-identity-failure", "alias-live-identity-success"]);

  const machine = await draft("device", "Mapped device sequence", 2004, "defender-secondary", 2, false);
  const paired = ["sequence-device-1", "sequence-device-duplicate"];
  await device("alias-history-device-1", 100, paired);
  await device("alias-history-unrelated-device", 150, ["sequence-device-foreign-key"]);
  await device("alias-history-device-3", 300, ["sequence-device-2"], secondDefenderToken);
  await preview(0, []);
  await device("alias-history-device-2", 200, ["sequence-device-1"]);
  await device("alias-history-device-wrong-provider", 350, ["sequence-device-wrong-provider"], secondDefenderToken);
  await preview(1, ["alias-history-device-1", "alias-history-device-2", "alias-history-device-3"]);
  await drain();
  await publish(machine);
  await device("alias-live-device-1", 700, paired);
  await device("alias-live-device-2", 800, ["sequence-device-1"]);
  await device("alias-live-device-3", 900, ["sequence-device-2"], secondDefenderToken);
  await caseEvidence(machine, ["alias-live-device-1", "alias-live-device-2", "alias-live-device-3"]);
  console.log("Sequence alias keys passed: source-qualified identity aliases, provider-qualified device aliases, distinct threshold evidence, historical previews, separated approval, and case links");
}
