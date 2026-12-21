import assert from "node:assert/strict";

function request(ctx, path, { workspace = ctx.tenant, subject = "browser-analyst", method = "GET", body } = {}) {
  return fetch(ctx.url + "/api/v1/tenants/" + workspace + path, {
    method,
    headers: { "X-Omnitrix-Proxy-Secret": ctx.secret, "X-Omnitrix-Subject": subject,
      "X-Omnitrix-Request": "analyst-console", "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

const path = "/setup/aliases";

async function openAliases(page) {
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Entity aliases", exact: true }).click();
}

export async function createWorkspaceAliasFixtures(ctx) {
  const { page, tenant, otherTenant, providerTenant } = ctx;
  const identity = [{ source: "browser-fixture", actor: "sequence-local-user" },
    { source: "entra", actor: "sequence-entra-user" }];
  const devices = [
    { source: "defender-browser", device_id: "sequence-device-1", provider_tenant_id: providerTenant },
    { source: "defender-browser", device_id: "sequence-device-duplicate", provider_tenant_id: providerTenant },
    { source: "defender-secondary", device_id: "sequence-device-2", provider_tenant_id: providerTenant.toUpperCase() },
    { source: "defender-secondary", device_id: "sequence-device-wrong-provider",
      provider_tenant_id: "287cb288-c8d8-47e4-b4d9-15cd16471111" },
  ];
  await page.getByLabel("Workspace").selectOption(tenant);
  await openAliases(page);
  await page.getByText("pilot-analyst", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Edit pilot-analyst", exact: true }).count(), 0);
  async function fill(id, aliases) {
    await page.getByRole("button", { name: "New entity", exact: true }).click();
    await page.getByLabel("Entity ID", { exact: true }).fill(id);
    for (let i = 0; i < aliases.length; i++) {
      const alias = aliases[i];
      if (i >= 2) await page.getByRole("button", { name: "Add alias", exact: true }).click();
      const row = page.getByRole("group", { name: "Alias " + (i + 1), exact: true });
      await row.getByLabel("Collector source").fill(alias.source);
      if (alias.device_id) {
        await row.getByLabel("Alias type").selectOption("device");
        await row.getByLabel("Defender device ID").fill(alias.device_id);
        await row.getByLabel("Microsoft tenant ID").fill(alias.provider_tenant_id);
      } else {
        await row.getByLabel("Normalized actor").fill(alias.actor);
      }
    }
    await page.getByRole("button", { name: "Save entity", exact: true }).click();
  }
  await fill("sequence-identity", identity);
  await page.getByRole("button", { name: "Edit sequence-identity", exact: true }).waitFor();
  await fill("sequence-device", devices);
  await page.getByRole("button", { name: "Edit sequence-device", exact: true }).waitFor();
  await fill("conflicting-entity", identity);
  await page.getByRole("alert").filter({ hasText: "already assigned" }).waitFor();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();

  const catalog = await request(ctx, path);
  const items = (await catalog.json()).items;
  const deviceEntity = items.find((entity) => entity.id === "sequence-device");
  assert.equal(deviceEntity.aliases[2].provider_tenant_id, providerTenant);
  const staticGroup = items.find((entity) => entity.id === "pilot-analyst");
  assert.equal((await request(ctx, path + "/static-conflict", { method: "PUT", body: { aliases: staticGroup.aliases } })).status, 409);
  assert.equal((await request(ctx, path + "/sequence-identity", { subject: "browser-reviewer",
    method: "PUT", body: { aliases: identity } })).status, 403);
  const foreign = await request(ctx, path, { workspace: otherTenant, subject: "foreign-only" });
  assert.equal(foreign.status, 200);
  assert.deepEqual((await foreign.json()).items, []);
}

export async function verifyWorkspaceAliasEdits(ctx) {
  const { page } = ctx;
  await openAliases(page);
  const before = await request(ctx, path);
  const original = (await before.json()).items.find((item) => item.id === "sequence-identity");
  await page.getByRole("button", { name: "Edit sequence-identity", exact: true }).click();
  await page.getByRole("button", { name: "Add alias", exact: true }).click();
  const third = page.getByRole("group", { name: "Alias 3", exact: true });
  await third.getByLabel("Collector source").fill("entra");
  await third.getByLabel("Normalized actor").fill("sequence-additional-user");
  await page.getByRole("button", { name: "Save entity", exact: true }).click();
  await page.getByText("Entity saved.", { exact: true }).waitFor();
  assert.equal((await request(ctx, path + "/sequence-identity", { method: "PUT",
    body: { aliases: original.aliases, revision: original.revision } })).status, 409);
  await page.getByRole("button", { name: "Edit sequence-device", exact: true }).click();
  await page.getByRole("button", { name: "Delete entity", exact: true }).click();
  await page.getByRole("button", { name: "Confirm delete", exact: true }).click();
  await page.getByText("Entity deleted.", { exact: true }).waitFor();
  const after = await request(ctx, path);
  assert(!(await after.json()).items.some((entity) => entity.id === "sequence-device"));
  const report = await request(ctx, "/compliance/reports", { method: "POST", body: { framework: "iso27001", days: 1 } });
  assert.equal(report.status, 200);
  const audit = (await report.json()).sections.flatMap((section) => section.evidence)
    .filter((item) => item.label.startsWith("entity.aliases_"));
  assert.deepEqual(audit.map((item) => item.label).sort(),
    ["entity.aliases_created", "entity.aliases_created", "entity.aliases_deleted", "entity.aliases_updated"]);
  for (const item of audit) {
    const evidence = await request(ctx, "/compliance/audit/" + item.id);
    assert.equal(evidence.status, 200);
    const record = await evidence.json();
    assert.equal(record.actor, "user:browser-analyst");
    assert(["sequence-device", "sequence-identity"].includes(record.resource));
  }
  console.log("Workspace alias management passed: identity and device forms, normalized provider IDs, static and managed conflicts, stale edits, deletion, workspace authorization, and audit evidence");
}
