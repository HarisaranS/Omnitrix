import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testManagedSequence({ page, reviewer, url, tenant, otherTenant, token, entraToken, otherToken, secret }) {
  const title = "Repeated authentication failures then API activity";
  const start = Date.now() - 20_000;
  const api = (workspace, path, input, subject = "browser-analyst") => fetch(url + "/api/v1/tenants/" + workspace + path, {
    method: input === undefined ? "GET" : "POST",
    headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject,
      "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
    body: input === undefined ? undefined : JSON.stringify(input),
  });
  const event = (id, offset, class_uid, status_id, actor) => ({ id, event: {
    schema_version: "1.3.0", time: start + offset, class_uid, activity_id: 1, status_id, actor,
  } });
  async function intake(credential, records, expected = "accepted") {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records }),
    });
    assert.equal(response.status, 200);
    assert.deepEqual((await response.json()).map((item) => item.status), records.map(() => expected));
  }
  async function drain() {
    for (let i = 0; i < 50; i++) {
      const response = await api(tenant, "/operations");
      assert.equal(response.status, 200);
      if (!(await response.json()).pending) return;
      await setTimeout(100);
    }
    assert.fail("Detection queue did not drain");
  }
  await page.getByLabel("Workspace").selectOption(tenant);
  await page.getByRole("button", { name: "Rules", exact: true }).click();
  await page.getByRole("button", { name: "New rule", exact: true }).click();
  await page.getByLabel("Rule title").fill(title);
  await page.getByLabel("Rule type").selectOption("sequence");
  await page.getByLabel("Window minutes").fill("2");
  await page.getByRole("button", { name: "Add step" }).click();
  const first = page.getByRole("group", { name: "Step 1", exact: true });
  const middle = page.getByRole("group", { name: "Step 2", exact: true });
  const final = page.getByRole("group", { name: "Step 3", exact: true });
  await first.getByLabel("Required events").fill("2");
  await first.getByLabel("Status ID").fill("2");
  await middle.getByLabel("Status ID").fill("1");
  await final.getByLabel("OCSF class ID").fill("6003");
  await final.getByLabel("Exact source (optional)").fill("browser-fixture");
  await page.getByRole("button", { name: "Save draft", exact: true }).click();
  await page.getByRole("button", { name: title + " · v1 draft", exact: true }).waitFor();

  const response = await api(tenant, "/rules");
  const rule = (await response.json()).items.find((item) => item.definition.title === title);
  const version = "/rules/" + rule.id + "/versions/1";
  const decision = { decision: "publish" };
  assert.equal((await api(tenant, version + "/decision", decision, "browser-reviewer")).status, 409);
  assert.equal((await api(otherTenant, version + "/dry-run", { hours: 1 })).status, 404);
  const invalid = structuredClone(rule.definition);
  invalid.sequence.steps[2].count = 2;
  assert.equal((await api(tenant, "/rules", invalid)).status, 400);
  async function alerts() {
    return (await (await api(tenant, "/alerts")).json()).items.filter((item) => item.rule_id === rule.id);
  }
  const history = "managed-history@example.test";
  await intake(token, [event("managed-history-1", 100, 3002, 2, history), event("managed-history-2", 200, 3002, 2, history),
    event("managed-history-3", 300, 3002, 1, history), event("managed-history-4", 400, 6003, 1, history)]);
  await drain();
  assert.deepEqual(await alerts(), []);
  await page.getByRole("button", { name: "Run historical dry run", exact: true }).click();
  await page.getByText(/1 match in \d+ events before suppression/).waitFor();
  await page.getByRole("link", { name: "managed-history-1", exact: true }).waitFor();
  assert.equal((await api(tenant, version + "/decision", decision)).status, 409);
  await reviewer.getByRole("button", { name: "Rules", exact: true }).click();
  await reviewer.getByRole("button", { name: "Refresh rules", exact: true }).click();
  await reviewer.getByRole("button", { name: title + " · v1 draft", exact: true }).click();
  await reviewer.getByRole("button", { name: "Approve and publish", exact: true }).click();
  await reviewer.getByRole("button", { name: title + " · v1 published", exact: true }).waitFor();

  const actor = "managed-live@example.test";
  const late = event("managed-live-2", 1100, 3002, 2, actor);
  const terminal = event("managed-live-4", 1400, 6003, 1, actor);
  await intake(otherToken, [late]);
  await intake(token, [event("managed-live-1", 1000, 3002, 2, actor), terminal,
    event("managed-expired", -130_000, 3002, 2, actor)]);
  await intake(entraToken, [event("managed-live-3", 1200, 3002, 1, actor)]);
  await drain();
  assert.deepEqual(await alerts(), []);
  await intake(token, [late]);
  await drain();
  await intake(token, [terminal, late], "duplicate");
  const matched = await alerts();
  assert.equal(matched.length, 1);
  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: matched[0].id }));
  const evidence = page.getByRole("region", { name: "Matching event sequence", exact: true });
  await evidence.getByRole("link", { name: terminal.id, exact: true }).waitFor();
  assert.deepEqual(await evidence.getByRole("link").allTextContents(),
    ["managed-live-1", "managed-live-2", "managed-live-3", "managed-live-4"]);
  await page.getByRole("button", { name: "Open case", exact: true }).click();
  await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  await page.getByRole("region", { name: "Case activity timeline" }).getByRole("link", { name: late.id, exact: true }).click();
  await page.getByRole("heading", { name: late.id, exact: true }).waitFor();
  console.log("Managed sequences passed: three ordered steps, threshold, window, dry-run evidence, reviewer approval, cross-source late intake, workspace isolation, duplication, and case evidence");
}
