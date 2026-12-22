import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

const title = "Repeated failed sign-ins followed by success";

export async function testSigninSequence({ page, url, tenant, token, secret, otherToken }) {
  const start = Date.now() - 60_000;
  const headers = { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": "browser-analyst" };
  const api = url + "/api/v1/tenants/" + tenant;
  const event = (id, offset, status_id, actor = "sequence@example.test") => ({
    id, event: { schema_version: "1.3.0", time: start + offset, class_uid: 3002, activity_id: 1, status_id, actor },
  });
  async function ingest(records, expected = "accepted", credential = token) {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records }),
    });
    assert.equal(response.status, 200);
    assert.deepEqual((await response.json()).map((item) => item.status), records.map(() => expected));
  }
  async function alerts() {
    const response = await fetch(api + "/alerts", { headers });
    assert.equal(response.status, 200);
    return (await response.json()).items.filter((item) => item.title === title);
  }
  async function waitForDetection() {
    for (let i = 0; i < 40; i++) {
      const result = await alerts();
      if (result.length) return result;
      await setTimeout(150);
    }
    assert.fail("Sign-in sequence did not produce an alert");
  }
  async function drain() {
    for (let i = 0; i < 40; i++) {
      const response = await fetch(api + "/operations", { headers });
      assert.equal(response.status, 200);
      if ((await response.json()).pending === 0) return;
      await setTimeout(150);
    }
    assert.fail("Ingestion did not drain");
  }

  const failures = [1, 2, 3, 4, 5].map((n) => event("sequence-fail-" + n, n * 1000, 2));
  const success = event("sequence-success", 6000, 1);
  await ingest([failures[4]], "accepted", otherToken);
  await ingest([...failures.slice(0, 4), success,
    event("sequence-other-actor", 4500, 2, "different@example.test"),
    event("sequence-expired", -600_000, 2)]);
  await drain();
  assert.deepEqual(await alerts(), []);

  await ingest([failures[4]]);
  const [alert] = await waitForDetection();
  const response = await fetch(api + "/alerts/" + alert.id, { headers });
  assert.equal(response.status, 200);
  const detail = await response.json();
  assert.equal(detail.source_event_id, success.id);
  assert.deepEqual(detail.sequence_events.map((item) => item.source_event_id), failures.map((item) => item.id));

  await ingest([failures[4], success], "duplicate");
  await ingest([event("sequence-next-success", 7000, 1)]);
  await drain();
  assert.deepEqual((await alerts()).map((item) => item.id), [alert.id]);

  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: alert.id }));
  const sequence = page.getByRole("region", { name: "Matching sign-in sequence" });
  await sequence.getByRole("link", { name: success.id, exact: true }).waitFor();
  const labels = [...failures, success].map((item) => item.id);
  assert.deepEqual(await sequence.getByRole("link").allTextContents(), labels);
  await page.getByRole("button", { name: "Open case", exact: true }).click();
  await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  const timeline = page.getByRole("region", { name: "Case activity timeline" });
  await timeline.getByRole("link", { name: "Original event", exact: true }).waitFor();
  assert.equal(new URL(await timeline.getByRole("link", { name: "Original event", exact: true }).getAttribute("href"), url)
    .searchParams.get("id"), detail.event_id);
  for (const failure of detail.sequence_events) {
    const link = timeline.getByRole("link", { name: failure.source_event_id, exact: true });
    await link.waitFor();
    assert.equal(new URL(await link.getAttribute("href"), url).searchParams.get("id"), failure.id);
  }
  await timeline.getByRole("link", { name: failures[0].id, exact: true }).click();
  await page.getByRole("heading", { name: failures[0].id, exact: true }).waitFor();
  console.log("Sign-in sequence passed: late ingestion, workspace and actor isolation, time window, replay, success reset, alert and case evidence");
}
