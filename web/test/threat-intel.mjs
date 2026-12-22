import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testThreatIntelligence({ page, url, tenant, otherTenant, secret, token, otherToken, defenderToken, providerTenant }) {
  const base = url + "/api/v1/tenants/";
  const indicators = [
    { kind: "domain", value: "IOC.EXAMPLE.", confidence: 94 },
    { kind: "ipv4", value: "203.0.113.77", confidence: 82 },
    { kind: "ipv6", value: "2001:0db8::66", confidence: 75 },
    { kind: "sha256", value: "A".repeat(64), confidence: 88 },
    { kind: "domain", value: "expired.example", expires_at: "2000-01-01T00:00:00Z" },
  ];
  function call(workspace, path, subject = "browser-analyst", body) {
    return fetch(base + workspace + path, {
      method: body ? "POST" : "GET",
      headers: {
        "Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console",
        "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
      },
      body: body && JSON.stringify(body),
    });
  }
  function record(id, body) {
    return { id, event: { schema_version: "1.3.0", time: Date.now(), ...body } };
  }
  function dns(id, domain) {
    return record(id, { class_uid: 4003, activity_id: 1, status_id: 2, message: "DNS policy fixture",
      dns: { vendor: "bind9", query: domain, query_type: "A", client_ip: "192.0.2.199", client_port: 42000,
        policy_action: "NXDOMAIN", policy_rule: domain, matched_name: domain } });
  }
  function network(id, address) {
    return record(id, { class_uid: 4001, activity_id: 6, status_id: 1, message: "Accepted network connection",
      firewall: { vendor: "fortigate", subtype: "forward", action: "accept", src_ip: "192.0.2.101", dst_ip: address, protocol: 6 } });
  }
  async function ingest(credential, records, expect = "accepted") {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records }),
    });
    assert.equal(response.status, 200);
    assert.deepEqual((await response.json()).map(({ status }) => status), records.map(() => expect));
  }
  async function drain(workspace, subject) {
    for (let n = 0; n < 50; n++) {
      const response = await call(workspace, "/operations", subject);
      assert.equal(response.status, 200);
      if ((await response.json()).pending === 0) return;
      await setTimeout(100);
    }
    assert.fail("Threat intelligence fixtures did not finish processing");
  }
  async function matchedAlerts(workspace, subject) {
    const response = await call(workspace, "/alerts", subject);
    assert.equal(response.status, 200);
    const found = (await response.json()).items.filter((item) => item.title === "Threat intelligence match");
    return Promise.all(found.map(async ({ id }) => {
      const alert = await call(workspace, "/alerts/" + id, subject);
      assert.equal(alert.status, 200);
      return alert.json();
    }));
  }

  await page.getByLabel("Workspace", { exact: true }).selectOption(tenant);
  await page.getByRole("button", { name: "Threat intel", exact: true }).click();
  await page.getByText("Import indicator feed", { exact: true }).click();
  await page.getByLabel("Feed name", { exact: true }).fill("fixture-intel");
  await page.getByLabel("Indicator JSON", { exact: true }).fill(JSON.stringify(indicators));
  await page.getByRole("button", { name: "Import indicators", exact: true }).click();
  await page.getByText("Imported 5 indicators from fixture-intel.", { exact: true }).waitFor();
  const catalog = page.getByRole("region", { name: "Indicator catalog", exact: true });
  await catalog.getByRole("rowheader", { name: "ioc.example", exact: true }).waitFor();
  await catalog.getByText("Expired", { exact: true }).waitFor();

  const overlapping = { feed: "fixture-second", indicators: [indicators[1]] };
  assert.equal((await call(tenant, "/threat-intel", "browser-reviewer", overlapping)).status, 403);
  assert.equal((await call(tenant, "/threat-intel", "browser-analyst", overlapping)).status, 200);
  assert.equal((await call(tenant, "/threat-intel", "browser-analyst", overlapping)).status, 200);
  const invalid = await call(tenant, "/threat-intel", "browser-analyst", { feed: "invalid-fixture", indicators: [
    { kind: "domain", value: "partial.example" }, { kind: "domain", value: "*.example" },
  ] });
  assert.equal(invalid.status, 400);
  const partial = await call(tenant, "/threat-intel?feed=invalid-fixture");
  assert.equal((await partial.json()).items.length, 0);
  const foreignCatalog = await call(otherTenant, "/threat-intel", "foreign-only");
  assert.equal((await foreignCatalog.json()).items.length, 0);

  const traffic = [
    dns("intel-dns", "ioc.example"),
    dns("intel-subdomain", "child.ioc.example"),
    dns("intel-expired", "expired.example"),
    network("intel-ipv4", "203.0.113.77"),
    network("intel-ipv6", "2001:db8::66"),
  ];
  await ingest(token, traffic);
  await ingest(token, traffic, "duplicate");
  const stamp = Date.now();
  const file = record("intel-sha256", { class_uid: 2004, activity_id: 1, status_id: 0, message: "Endpoint file fixture",
    endpoint: { alert_id: "intel-file-finding", provider_tenant_id: providerTenant, title: "Endpoint file fixture",
      severity: "high", updated_at: new Date(stamp).toISOString(), files: [{ name: "fixture.bin", sha256: "a".repeat(64) }] } });
  file.event.time = stamp;
  await ingest(defenderToken, [file]);
  await ingest(otherToken, [network("intel-foreign", "203.0.113.77")]);

  await drain(tenant, "browser-analyst");
  await drain(otherTenant, "foreign-only");
  assert.deepEqual(await matchedAlerts(otherTenant, "foreign-only"), []);
  const alerts = await matchedAlerts(tenant, "browser-analyst");
  assert.deepEqual(alerts.map((alert) => alert.source_event_id).sort(),
    ["intel-dns", "intel-ipv4", "intel-ipv6", "intel-sha256"]);
  const domain = alerts.find((alert) => alert.source_event_id === "intel-dns");
  const ip = alerts.find((alert) => alert.source_event_id === "intel-ipv4");
  assert.equal(domain.severity, "high");
  assert.deepEqual(domain.ioc_matches[0].fields, ["dns.query"]);
  assert.deepEqual(ip.ioc_matches.map(({ feed }) => feed), ["fixture-intel", "fixture-second"]);
  assert.equal(alerts.find((alert) => alert.source_event_id === "intel-sha256").ioc_matches[0].value, "a".repeat(64));

  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: domain.id }));
  const observed = page.getByRole("region", { name: "Matched indicators", exact: true });
  await observed.getByText("ioc.example", { exact: true }).waitFor();
  await observed.getByText(/fixture-intel · Confidence 94/).waitFor();
  await page.getByRole("tab", { name: "Attack graph", exact: true }).click();
  const graph = page.getByRole("region", { name: "Investigation graph", exact: true });
  await graph.getByRole("button", { name: "Indicator ioc.example", exact: true }).click();
  await graph.getByRole("heading", { name: "ioc.example", exact: true }).waitFor();
  await graph.getByRole("button", { name: "Event DNS policy fixture", exact: true }).waitFor();

  const withdrawn = await call(tenant, "/threat-intel", "browser-analyst", {
    feed: "fixture-intel", indicators: [{ ...indicators[0], active: false }],
  });
  assert.equal(withdrawn.status, 200);
  await ingest(token, [dns("intel-withdrawn", "ioc.example")]);
  await drain(tenant, "browser-analyst");
  const after = await matchedAlerts(tenant, "browser-analyst");
  assert.equal(after.length, 4);
  assert.equal(after.find(({ id }) => id === domain.id).ioc_matches[0].confidence, 94);
  console.log("Threat intelligence passed: feed import, normalized exact matches, deduplication, expiry, withdrawal, alert and graph evidence, and workspace isolation");
}
