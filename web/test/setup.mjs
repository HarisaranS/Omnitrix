import assert from "node:assert/strict";

export async function testSetup({ page, reviewer, url, tenant, otherTenant, secret }) {
  const subject = "onboarding-viewer";
  const setup = "tenants/" + tenant + "/setup";
  async function request(path, { identity = "browser-analyst", method = "GET", body, token } = {}) {
    return fetch(url + "/api/v1/" + path, {
      method,
      headers: {
        "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": identity,
        "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }
  await page.getByLabel("Workspace").selectOption(tenant);
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("heading", { name: "Workspace setup" }).waitFor();
  assert.equal((await request("tenants/" + otherTenant + "/setup")).status, 403);
  assert.equal((await request(setup, { identity: "browser-reviewer" })).status, 403);
  assert.equal((await request(setup + "/team", { method: "PUT", body: { subject: "browser-analyst", role: "remove" } })).status, 409);
  await page.getByLabel("Identity subject").fill(subject);
  await page.getByLabel("Workspace role").selectOption("viewer");
  await page.getByRole("button", { name: "Save team role" }).click();
  await page.getByText(subject + " · viewer", { exact: true }).waitFor();
  const viewerSession = await request("session", { identity: subject });
  assert.equal(viewerSession.status, 200);
  const viewer = (await viewerSession.json())[0];
  assert.equal(viewer.tenant, tenant);
  assert(!viewer.scopes.includes("cases:write"));
  assert.equal((await request("tenants/" + otherTenant + "/events", { identity: subject })).status, 403);
  assert.equal((await request(setup + "/test", { identity: subject, method: "POST", body: {} })).status, 403);

  await page.getByRole("button", { name: "Edit " + subject }).click();
  await page.getByLabel("Workspace role").selectOption("analyst");
  await page.getByRole("button", { name: "Save team role" }).click();
  await page.getByText(subject + " · analyst", { exact: true }).waitFor();
  const roster = await request("tenants/" + tenant + "/case-assignees?q=onboarding");
  assert((await roster.json()).items.includes(subject));
  await page.getByRole("button", { name: "Continue to connectors" }).click();
  await page.getByLabel("Source name").fill("setup-webhook");
  await page.getByLabel("Secret reference").fill("secret://fixture/setup-webhook");
  await page.getByRole("button", { name: "Register connector" }).click();
  const tokenBox = page.getByRole("textbox", { name: "Collector token", exact: true });
  await tokenBox.waitFor();
  const original = await tokenBox.inputValue();
  assert(original.startsWith("omx~" + tenant + "~"));
  const listing = await request(setup);
  const listingText = await listing.text();
  assert(listingText.includes("secret://fixture/setup-webhook"));
  assert(!listingText.includes(original));

  await page.getByRole("button", { name: "Rotate setup-webhook token" }).click();
  const rotated = await tokenBox.inputValue();
  assert.notEqual(rotated, original);
  const body = { records: [{ id: "setup-provider-event", event: {
    schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 1,
    message: "Managed collector verification",
  } }] };
  assert.equal((await request("ingest/events", { method: "POST", body, token: original })).status, 401);
  const ingress = await request("ingest/events", { method: "POST", body, token: rotated });
  assert.equal(ingress.status, 200);
  assert.equal((await ingress.json())[0].status, "accepted");
  const operations = await request("tenants/" + tenant + "/operations");
  assert.equal((await operations.json()).sources.find((row) => row.source === "setup-webhook")?.status, "recent");

  await page.getByRole("button", { name: "Revoke setup-webhook token" }).click();
  await page.getByText(/Credential revoked/).waitFor();
  assert.equal((await request("ingest/events", { method: "POST", body, token: rotated })).status, 401);
  await page.getByRole("button", { name: "Continue to verification" }).click();
  await page.getByRole("button", { name: "Send pipeline test" }).click();
  const eventLink = page.getByRole("link", { name: "Open test event" });
  const alertLink = page.getByRole("link", { name: "Open test alert" });
  await eventLink.waitFor();
  await alertLink.waitFor();
  const eventHref = await eventLink.getAttribute("href");
  const alertHref = await alertLink.getAttribute("href");
  await page.goto(url + eventHref);
  await page.getByRole("heading", { name: /^setup-\d+$/ }).waitFor();
  await page.getByLabel("Actor or message").fill("Omnitrix onboarding test");
  await page.getByRole("button", { name: "Search last 24 hours" }).click();
  await page.getByRole("button", { name: /Omnitrix onboarding test/ }).waitFor();
  await page.goto(url + alertHref);
  await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();

  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Edit " + subject }).click();
  await page.getByLabel("Workspace role").selectOption("remove");
  await page.getByRole("button", { name: "Save team role" }).click();
  await page.getByText(subject + " · analyst", { exact: true }).waitFor({ state: "detached" });
  assert.equal((await request("session", { identity: subject })).status, 403);
  assert.equal(await reviewer.getByRole("button", { name: "Setup", exact: true }).count(), 0);
  console.log("Workspace setup passed: protected roles, one-time collector credentials, rotation, revocation, search, alert evidence and tenant isolation");
}
