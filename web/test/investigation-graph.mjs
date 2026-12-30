import assert from "node:assert/strict";

export async function testInvestigationGraph({ page, url, tenant, otherTenant, secret, entraActor }) {
  const caseLink = await page.getByRole("link", { name: "Permanent case link", exact: true }).getAttribute("href");
  const caseID = new URL(caseLink, url).searchParams.get("id");
  const graph = page.getByRole("region", { name: "Investigation graph", exact: true });
  await page.getByRole("tab", { name: "Attack graph", exact: true }).click();
  await page.getByText("Investigation graph", { exact: true }).click();

  const pivot = (name) => graph.getByRole("button", { name, exact: true }).click();
  await pivot("Alert Defender endpoint alert");
  await pivot("Event Defender browser fixture");
  await pivot("Device endpoint-01");
  await pivot("Entity pilot-analyst");
  await pivot("Identity " + entraActor);
  await pivot("Event Entra sign-in");
  await graph.getByRole("heading", { name: "Entra sign-in", exact: true, level: 3 }).waitFor();

  const eventHref = await graph.getByRole("link", { name: "Open event evidence", exact: true }).getAttribute("href");
  const eventID = new URL(eventHref, url).searchParams.get("id");
  const evidence = await page.context().newPage();
  try {
    await evidence.goto(url + eventHref);
    await evidence.getByRole("heading", { name: "entra-sign-in", exact: true }).waitFor();
    await evidence.getByText("Raw evidence", { exact: true }).click();
    await evidence.getByText(new RegExp(entraActor)).last().waitFor();
  } finally {
    await evidence.close();
  }

  await pivot("Back one pivot");
  await graph.getByRole("heading", { name: entraActor, exact: true, level: 3 }).waitFor();
  await pivot("Return to starting record");
  await graph.getByRole("link", { name: "Open case evidence", exact: true }).waitFor();

  function request(workspace, path, subject = "browser-analyst") {
    return fetch(url + "/api/v1/tenants/" + workspace + path + "/graph", {
      headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject },
    });
  }
  const response = await request(tenant, "/cases/" + caseID);
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.root, "case:" + caseID);
  assert.equal(new Set(data.nodes.map(({ key }) => key)).size, data.nodes.length);
  for (const kind of ["identity", "device", "event", "alert", "case"]) {
    assert(data.nodes.some((node) => node.kind === kind));
  }
  assert(!data.nodes.some(({ label }) =>
    ["Unrelated same-name device", "Outside correlation window", "Foreign Defender observation", "endpoint-other"].includes(label)));
  assert.equal((await request(otherTenant, "/cases/" + caseID)).status, 404);
  assert.equal((await request(tenant, "/cases/" + caseID, "browser-delegate")).status, 403);

  const limited = await request(tenant, "/events/" + eventID, "browser-delegate");
  assert.equal(limited.status, 200);
  const projection = await limited.json();
  assert.equal(projection.root, "event:" + eventID);
  assert(projection.nodes.some(({ kind }) => kind === "identity"));
  assert(!projection.nodes.some(({ kind }) => kind === "alert" || kind === "case"));
  await page.getByText("Investigation graph", { exact: true }).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("SOC Copilot", { exact: true }).click();
  await page.getByRole("button", { name: "Generate summary", exact: true }).click();
  await page.getByText(/was correlated through configured identity or device aliases/).first().waitFor();
  await page.getByText(/shared a Defender device ID/).first().waitFor();
  assert.equal(await page.getByText(/same normalized actor/).count(), 0);
  console.log("Investigation graph passed: case, alert, event, device and identity pivots, raw evidence, and scoped evidence access");
}
