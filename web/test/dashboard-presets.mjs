import assert from "node:assert/strict";

export async function testDashboardPresets({ page, url, secret, tenant, otherTenant }) {
  const subject = "preset-analyst";
  const headers = { "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret };
  const context = await page.context().browser().newContext({ extraHTTPHeaders: headers });
  const dashboard = await context.newPage();
  const presets = (workspace, team, actor = subject, body) => fetch(
    url + "/api/v1/tenants/" + workspace + "/dashboard/teams/" + team + "/presets", {
      method: body ? "PUT" : "GET",
      headers: { ...headers, "X-Omnitrix-Subject": actor, "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
  async function open(workspace) {
    await dashboard.getByLabel("Workspace", { exact: true }).selectOption(workspace);
    await dashboard.getByRole("button", { name: "Dashboards", exact: true }).click();
    await dashboard.getByLabel("Dashboard preset", { exact: true }).waitFor();
  }
  const select = dashboard.getByLabel("Dashboard preset", { exact: true });
  async function save(name, hide) {
    await dashboard.getByRole("button", { name: "Customize dashboard", exact: true }).click();
    const editor = dashboard.getByRole("form", { name: "Customize dashboard" });
    await editor.getByLabel("Preset name", { exact: true }).fill(name);
    if (hide) await editor.getByRole("checkbox", { name: hide, exact: true }).uncheck();
    await editor.getByRole("button", { name: "Save team preset", exact: true }).click();
    await dashboard.getByText("Team preset saved.", { exact: true }).waitFor();
  }
  try {
    await dashboard.goto(url);
    await open(tenant);
    await save("Triage", "Ingestion");
    await dashboard.getByRole("button", { name: "Set as team default", exact: true }).click();
    await dashboard.getByText("Team default saved.", { exact: true }).waitFor();
    await select.selectOption("");
    await save("Investigation", "Detection");
    await dashboard.reload();
    await open(tenant);
    assert.equal(await select.inputValue(), "Investigation");
    await dashboard.locator('[data-widget="detection"]').waitFor({ state: "detached" });

    await dashboard.evaluate(() => localStorage.clear());
    await dashboard.reload();
    await open(tenant);
    assert.equal(await select.inputValue(), "Triage");
    await dashboard.locator('[data-widget="ingestion"]').waitFor({ state: "detached" });
    await select.selectOption("Investigation");
    await dashboard.locator('[data-widget="ingestion"]').waitFor();

    const stored = await (await presets(tenant, "blue")).json();
    assert.equal(stored.default, "Triage");
    assert.equal(stored.presets.length, 2);
    assert.equal((await presets(tenant, "red", "preset-blue-only")).status, 403);
    assert.equal((await presets(tenant, "red", "preset-blue-only", { revision: 0, ...stored.presets[0] })).status, 403);
    assert.equal((await presets(otherTenant, "blue", "preset-blue-only")).status, 403);
    assert.equal((await presets(tenant, "blue", subject, { revision: 0, ...stored.presets[0] })).status, 409);

    await dashboard.getByLabel("Dashboard team", { exact: true }).selectOption("red");
    await select.waitFor();
    assert.deepEqual(await select.locator("option").allTextContents(), ["Workspace layout"]);
    await save("Escalations");
    await open(otherTenant);
    assert.deepEqual(await select.locator("option").allTextContents(), ["Workspace layout"]);
    await save("Other workspace");
    await open(tenant);
    await dashboard.getByLabel("Dashboard team", { exact: true }).selectOption("blue");
    await select.waitFor();
    assert.deepEqual(await select.locator("option").allTextContents(), ["Workspace layout", "Triage (team default)", "Investigation"]);
    console.log("Dashboard presets passed: named saves, switching, defaults, reload, stale writes, and team and workspace isolation");
  } finally {
    await context.close();
  }
}
