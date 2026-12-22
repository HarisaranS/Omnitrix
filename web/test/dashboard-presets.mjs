import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

export async function testDashboardPresets({ page, url, secret, tenant, otherTenant }) {
  const subject = "preset-analyst";
  const headers = { "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret };
  const context = await page.context().browser().newContext({ extraHTTPHeaders: headers });
  const dashboard = await context.newPage();
  const presets = (workspace, team, actor = subject, body, query = "") => fetch(
    url + "/api/v1/tenants/" + workspace + "/dashboard/teams/" + team + "/presets" + query, {
      method: body ? "PUT" : "GET",
      headers: { ...headers, "X-Omnitrix-Subject": actor, "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
  async function open(workspace) {
    await dashboard.getByLabel("Workspace", { exact: true }).selectOption(workspace);
    await dashboard.getByRole("button", { name: "Dashboards", exact: true }).click();
    await dashboard.getByRole("button", { name: "Analytics", exact: true }).click();
    await picker.waitFor();
  }
  const picker = dashboard.locator("summary").filter({ hasText: /^Dashboard preset · / });
  const group = dashboard.getByRole("group", { name: "Dashboard presets" });
  async function choose(name) {
    await picker.press("Enter");
    await group.getByRole("button", { name, exact: true }).press("Enter");
    await group.waitFor({ state: "hidden" });
  }
  async function choices() {
    await picker.press("Enter");
    await group.waitFor();
    const values = (await group.getByRole("button").allTextContents()).map((value) => value.trim());
    await picker.press("Enter");
    await group.waitFor({ state: "hidden" });
    return values;
  }
  async function checkSelected(name) {
    assert.equal(await picker.textContent(), "Dashboard preset · " + name);
  }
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
    await choose("Workspace layout");
    await save("Investigation", "Detection");
    await dashboard.reload();
    await open(tenant);
    await checkSelected("Investigation");
    await dashboard.locator('[data-widget="detection"]').waitFor({ state: "detached" });

    await dashboard.evaluate(() => localStorage.clear());
    await dashboard.reload();
    await open(tenant);
    await checkSelected("Triage (team default)");
    await dashboard.locator('[data-widget="ingestion"]').waitFor({ state: "detached" });
    await choose("Investigation");
    await dashboard.locator('[data-widget="ingestion"]').waitFor();

    const stored = await (await presets(tenant, "blue")).json();
    assert.equal(stored.default, "Triage");
    assert.equal(stored.presets.length, 2);
    assert.equal((await presets(tenant, "red", "preset-blue-only")).status, 403);
    assert.equal((await presets(tenant, "red", "preset-blue-only", { revision: 0, ...stored.presets[0] })).status, 403);
    assert.equal((await presets(otherTenant, "blue", "preset-blue-only")).status, 403);
    assert.equal((await presets(tenant, "blue", subject, { revision: 0, ...stored.presets[0] })).status, 409);

    await dashboard.getByRole("group", { name: "Dashboard team" }).getByRole("button", { name: "red", exact: true }).press("Enter");
    await picker.waitFor();
    assert.deepEqual(await choices(), ["Workspace layout"]);
    await save("Escalations");
    await open(otherTenant);
    assert.deepEqual(await choices(), ["Workspace layout"]);
    await save("Other workspace");
    await open(tenant);
    await dashboard.getByRole("group", { name: "Dashboard team" }).getByRole("button", { name: "blue", exact: true }).press("Enter");
    await picker.waitFor();
    assert.deepEqual(await choices(), ["Workspace layout", "Triage (team default)", "Investigation"]);
    await choose("Triage (team default)");
    assert.equal(await dashboard.getByRole("button", { name: "Delete preset", exact: true }).isDisabled(), true);
    await dashboard.getByRole("button", { name: "Rename preset", exact: true }).click();
    const rename = dashboard.getByRole("form", { name: "Rename preset", exact: true });
    await rename.getByLabel("New preset name", { exact: true }).fill("Shift triage");
    await rename.getByRole("button", { name: "Rename preset", exact: true }).click();
    await dashboard.getByText("Preset renamed.", { exact: true }).waitFor();
    await dashboard.reload();
    await open(tenant);
    await checkSelected("Shift triage (team default)");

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
    await choose("Shift triage");
    await dashboard.getByRole("button", { name: "Delete preset", exact: true }).click();
    await dashboard.getByRole("form", { name: "Delete preset", exact: true })
      .getByRole("button", { name: "Confirm deletion", exact: true }).click();
    await dashboard.getByText("Preset deleted.", { exact: true }).waitFor();
    await dashboard.reload();
    await open(tenant);
    await checkSelected("Shift backup (team default)");
    assert.deepEqual(await choices(), ["Workspace layout", "Investigation", "Shift backup (team default)"]);
    assert.deepEqual((await (await presets(tenant, "red")).json()).presets.map(({ name }) => name), ["Escalations"]);
    assert.deepEqual((await (await presets(otherTenant, "blue")).json()).presets.map(({ name }) => name), ["Other workspace"]);
    const exportedDownload = dashboard.waitForEvent("download");
    await dashboard.getByRole("link", { name: "Export preset JSON", exact: true }).click();
    const exportedFile = await exportedDownload;
    assert.equal(exportedFile.suggestedFilename(), "omnitrix-dashboard-preset.json");
    const transfer = JSON.parse(await readFile(await exportedFile.path()));
    assert.deepEqual(Object.keys(transfer).sort(), ["preset", "version"]);
    assert.deepEqual(transfer, { version: 1, preset: copied.presets.find(({ name }) => name === "Shift backup") });
    const exportQuery = "?export=" + encodeURIComponent(transfer.preset.name);
    const importChange = (revision, file = transfer) => ({ action: "import", revision, transfer: file });
    for (const [workspace, team] of [[tenant, "red"], [otherTenant, "blue"]]) {
      assert.equal((await presets(workspace, team, "preset-blue-only", undefined, exportQuery)).status, 403);
      assert.equal((await presets(workspace, team, "preset-blue-only", importChange(1))).status, 403);
      assert.equal((await presets(workspace, team, subject, undefined, exportQuery)).status, 404);
    }
    const red = await (await presets(tenant, "red")).json();
    for (const invalid of [
      { ...transfer, version: 2 },
      { ...transfer, workspace: otherTenant },
      { ...transfer, preset: { ...transfer.preset, layout: { ...transfer.preset.layout, default_range: "30d" } } },
      { ...transfer, preset: { ...transfer.preset, layout: { ...transfer.preset.layout, widgets: transfer.preset.layout.widgets.map((widget) => ({ ...widget, visible: false })) } } },
      { ...transfer, preset: { ...transfer.preset, layout: { ...transfer.preset.layout, widgets: transfer.preset.layout.widgets.map((widget, index) => index === 0 ? { ...widget, width: "wide" } : widget) } } },
    ]) {
      assert.equal((await presets(tenant, "red", subject, importChange(red.revision, invalid))).status, 400);
    }
    assert.deepEqual(await (await presets(tenant, "red")).json(), red);

    await dashboard.getByRole("group", { name: "Dashboard team" }).getByRole("button", { name: "red", exact: true }).press("Enter");
    await picker.waitFor();
    async function importFile(file) {
      await dashboard.getByRole("button", { name: "Import preset JSON", exact: true }).click();
      const form = dashboard.getByRole("form", { name: "Import dashboard preset", exact: true });
      await form.getByLabel("Preset JSON file", { exact: true }).setInputFiles({
        name: "preset.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(file)),
      });
      await form.getByRole("button", { name: "Import team preset", exact: true }).click();
      return form;
    }
    await importFile(transfer);
    await dashboard.getByText("Team preset imported.", { exact: true }).waitFor();
    await dashboard.reload();
    await open(tenant);
    await checkSelected("Shift backup");
    const redAfter = await (await presets(tenant, "red")).json();
    assert.equal(redAfter.default, red.default);
    assert.deepEqual(redAfter.presets.find(({ name }) => name === "Shift backup"), transfer.preset);
    const duplicateImport = { ...transfer, preset: { ...transfer.preset, name: " shift BACKUP " } };
    await importFile(duplicateImport);
    await dashboard.getByRole("alert").getByText("A preset with that name already exists.", { exact: true }).waitFor();
    assert.deepEqual(await (await presets(tenant, "red")).json(), redAfter);
    const roundTripDownload = dashboard.waitForEvent("download");
    await dashboard.getByRole("form", { name: "Import dashboard preset", exact: true })
      .getByRole("button", { name: "Cancel", exact: true }).click();
    await dashboard.getByRole("link", { name: "Export preset JSON", exact: true }).click();
    assert.deepEqual(JSON.parse(await readFile(await (await roundTripDownload).path())), transfer);
    assert.equal((await (await presets(tenant, "blue")).json()).default, "Shift backup");
    assert.equal((await presets(otherTenant, "blue", subject, undefined, exportQuery)).status, 404);
    console.log("Dashboard presets passed: named saves, switching, rename, duplicate, delete, default protection, reload, JSON round trip, invalid and duplicate imports, stale writes, and team and workspace isolation");
  } finally {
    await context.close();
  }
}
