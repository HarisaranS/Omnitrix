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
    await select.selectOption("Triage");
    assert.equal(await dashboard.getByRole("button", { name: "Delete preset", exact: true }).isDisabled(), true);
    await dashboard.getByRole("button", { name: "Rename preset", exact: true }).click();
    const rename = dashboard.getByRole("form", { name: "Rename preset", exact: true });
    await rename.getByLabel("New preset name", { exact: true }).fill("Shift triage");
    await rename.getByRole("button", { name: "Rename preset", exact: true }).click();
    await dashboard.getByText("Preset renamed.", { exact: true }).waitFor();
    await dashboard.reload();
    await open(tenant);
    assert.equal(await select.inputValue(), "Shift triage");
    assert.equal(await select.locator("option:checked").textContent(), "Shift triage (team default)");

    await dashboard.getByRole("button", { name: "Duplicate preset", exact: true }).click();
    const duplicate = dashboard.getByRole("form", { name: "Duplicate preset", exact: true });
    await duplicate.getByLabel("New preset name", { exact: true }).fill("Investigation");
    await duplicate.getByRole("button", { name: "Duplicate preset", exact: true }).click();
    await dashboard.getByRole("alert").getByText("A preset with that name already exists.", { exact: true }).waitFor();
    await duplicate.getByRole("button", { name: "Cancel", exact: true }).click();
    await dashboard.getByRole("button", { name: "Duplicate preset", exact: true }).click();
    await duplicate.getByLabel("New preset name", { exact: true }).fill("Shift backup");
    await duplicate.getByRole("button", { name: "Duplicate preset", exact: true }).click();
    await dashboard.getByText("Preset duplicated.", { exact: true }).waitFor();

    const copied = await (await presets(tenant, "blue")).json();
    assert.equal(copied.default, "Shift triage");
    assert.deepEqual(copied.presets.find(({ name }) => name === "Shift backup").layout,
      copied.presets.find(({ name }) => name === "Shift triage").layout);
    const deletingDefault = { revision: copied.revision, name: "Shift triage", action: "delete" };
    assert.equal((await presets(tenant, "blue", subject, deletingDefault)).status, 409);
    for (const [workspace, team] of [[tenant, "red"], [otherTenant, "blue"]]) {
      assert.equal((await presets(workspace, team, "preset-blue-only", deletingDefault)).status, 403);
      assert.equal((await presets(workspace, team, "preset-blue-only", { ...deletingDefault, action: "rename", new_name: "Changed" })).status, 403);
      assert.equal((await presets(workspace, team, "preset-blue-only", { ...deletingDefault, action: "duplicate", new_name: "Copy" })).status, 403);
    }

    await dashboard.getByRole("button", { name: "Set as team default", exact: true }).click();
    await dashboard.getByText("Team default saved.", { exact: true }).waitFor();
    await select.selectOption("Shift triage");
    await dashboard.getByRole("button", { name: "Delete preset", exact: true }).click();
    await dashboard.getByRole("form", { name: "Delete preset", exact: true })
      .getByRole("button", { name: "Confirm deletion", exact: true }).click();
    await dashboard.getByText("Preset deleted.", { exact: true }).waitFor();
    await dashboard.reload();
    await open(tenant);
    assert.equal(await select.inputValue(), "Shift backup");
    assert.deepEqual(await select.locator("option").allTextContents(), ["Workspace layout", "Investigation", "Shift backup (team default)"]);
    assert.deepEqual((await (await presets(tenant, "red")).json()).presets.map(({ name }) => name), ["Escalations"]);
    assert.deepEqual((await (await presets(otherTenant, "blue")).json()).presets.map(({ name }) => name), ["Other workspace"]);
    console.log("Dashboard presets passed: named saves, switching, rename, duplicate, delete, default protection, reload, stale writes, and team and workspace isolation");
  } finally {
    await context.close();
  }
}
