import assert from "node:assert/strict";

export async function testDashboardLayout({ page, url, secret, tenant, otherTenant }) {
  async function request(workspace, subject, input, query = "") {
    return fetch(url + "/api/v1/tenants/" + workspace + "/dashboard" + (input ? "/layout" : query), {
      method: input ? "PUT" : "GET",
      headers: { "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
        "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
      body: input ? JSON.stringify(input) : undefined,
    });
  }
  async function openDashboard(workspace) {
    await page.getByLabel("Workspace", { exact: true }).selectOption(workspace);
    await page.getByRole("button", { name: "Dashboards", exact: true }).click();
    await page.getByRole("button", { name: "Analytics", exact: true }).click();
    await page.locator(".dashboard-widget").first().waitFor();
  }
  const owner = "browser-analyst";
  const response = await request(tenant, owner);
  assert.equal(response.status, 200);
  const defaults = (await response.json()).layout;
  assert.equal(defaults.revision, 0);
  await openDashboard(tenant);
  await page.getByRole("button", { name: "Customize dashboard" }).click();
  const editor = page.getByRole("form", { name: "Customize dashboard" });
  await editor.getByLabel("Default dashboard period", { exact: true }).selectOption("7d");
  await editor.getByRole("checkbox", { name: "Ingestion", exact: true }).uncheck();
  await editor.getByLabel("Detection width", { exact: true }).selectOption("full");
  await editor.getByRole("button", { name: "Move Rule activity up", exact: true }).click();
  await editor.getByRole("button", { name: "Move Rule activity up", exact: true }).click();
  await editor.getByRole("button", { name: "Save layout", exact: true }).click();
  await page.getByText("Dashboard layout saved.", { exact: true }).waitFor();

  const storedResponse = await request(tenant, owner);
  assert.equal(storedResponse.status, 200);
  const stored = await storedResponse.json();
  assert.equal(stored.range, "7d");
  assert.equal(stored.buckets.length, 7);
  assert.equal(stored.layout.revision, 1);
  assert.equal(stored.layout.widgets.find(({ id }) => id === "ingestion").visible, false);
  assert.equal(stored.layout.widgets.find(({ id }) => id === "detection").width, "full");

  async function checkSaved() {
    assert.equal(await page.getByLabel("Dashboard period", { exact: true }).inputValue(), "7d");
    assert.deepEqual(await page.locator(".dashboard-widget").evaluateAll((nodes) => nodes.map((node) => node.dataset.widget)),
      ["rule-activity", "detection", "attack-coverage", "bucket-details"]);
    assert.equal(await page.locator(".dashboard-widget-full[data-widget=detection]").count(), 1);
  }
  await page.reload();
  await openDashboard(tenant);
  await checkSaved();

  await openDashboard(otherTenant);
  assert.equal(await page.getByLabel("Dashboard period", { exact: true }).inputValue(), "24h");
  assert.deepEqual(await page.locator(".dashboard-widget").evaluateAll((nodes) => nodes.map((node) => node.dataset.widget)),
    defaults.widgets.map(({ id }) => id));
  assert.equal(await page.getByRole("button", { name: "Customize dashboard" }).count(), 0);
  const { revision, ...definition } = defaults;
  const otherLayout = {
    ...definition,
    widgets: definition.widgets.map((widget) => ({ ...widget, visible: widget.id !== "detection" })),
  };
  assert.equal((await request(otherTenant, owner, { revision, layout: otherLayout })).status, 403);
  assert.equal((await request(tenant, "foreign-only")).status, 403);
  assert.equal((await request(otherTenant, "foreign-only", { revision, layout: otherLayout })).status, 200);
  await page.reload();
  await openDashboard(otherTenant);
  assert.equal(await page.locator(".dashboard-widget[data-widget=detection]").count(), 0);
  assert.equal(await page.locator(".dashboard-widget[data-widget=ingestion]").count(), 1);

  await openDashboard(tenant);
  await checkSaved();
  const invalid = { ...definition, widgets: definition.widgets.map((widget) => ({ ...widget, visible: false })) };
  assert.equal((await request(tenant, owner, { revision: 1, layout: invalid })).status, 400);
  assert.equal((await request(tenant, owner, { revision: 0, reset: true })).status, 409);
  const override = await request(tenant, owner, undefined, "?range=24h");
  assert.equal((await override.json()).buckets.length, 24);
  await checkSaved();

  await page.getByRole("button", { name: "Customize dashboard" }).click();
  await editor.getByRole("button", { name: "Restore default layout", exact: true }).click();
  await page.getByText("Default dashboard restored.", { exact: true }).waitFor();
  const restored = (await (await request(tenant, owner)).json()).layout;
  assert.deepEqual(restored, { ...defaults, revision: 2 });
  console.log("Dashboard layouts passed: widget visibility, order, width, default period, reload persistence, workspace isolation, authorization, stale writes, and reset");
}
