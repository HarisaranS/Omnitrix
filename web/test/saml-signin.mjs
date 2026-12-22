import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";

export async function testSAMLSignInConsole(browser, origin, workspace) {
  const context = await browser.newContext();
  const idp = createServer((req, res) => {
    if (req.url === "/redirect") {
      res.writeHead(303, { location: "http://127.0.0.1:" + idp.address().port + "/sso" });
      res.end();
      return;
    }
    res.end("Local identity provider");
  });
  idp.listen(0, "127.0.0.1");
  try {
    await once(idp, "listening");
    const page = await context.newPage();
    const evidence = "/?tenant=" + workspace + "&evidence=event&id=00000000-0000-4000-8000-000000000001";
    const sso = "http://127.0.0.1:" + idp.address().port + "/sso";
    await page.route(origin + "/api/v1/session", (route) => route.fulfill({
      status: 401,
      json: { error: "Sign in to Omnitrix.", saml_enabled: true },
    }));
    await page.route(origin + "/auth/saml/login?**", (route) => {
      const query = new URL(route.request().url()).searchParams;
      assert.equal(query.get("workspace"), workspace);
      assert.equal(query.get("return_to"), evidence);
      return route.continue({ url: new URL("/redirect", sso).href });
    });
    await page.goto(origin + evidence);
    assert.equal(await page.getByLabel("Workspace ID").inputValue(), workspace);
    await Promise.all([
      page.waitForURL(sso),
      page.getByRole("button", { name: "Sign in with SAML" }).click(),
    ]);
    await page.goto(origin + evidence + "&saml_error=membership");
    await page.getByRole("alert").filter({ hasText: "no active SCIM membership" }).waitFor();

    await page.unroute(origin + "/api/v1/session");
    await page.route(origin + "/api/v1/session", (route) => route.fulfill({
      json: [{ tenant: workspace, subject: "local-user", role: "viewer", scopes: [], native_saml: true }],
    }));
    await page.route(origin + "/auth/logout", async (route) => {
      assert.equal(route.request().method(), "POST");
      assert.equal(route.request().headers()["x-omnitrix-request"], "analyst-console");
      await route.fulfill({ json: { status: "signed out" } });
    });
    await page.goto(origin + "/?tenant=unavailable&evidence=event&id=00000000-0000-4000-8000-000000000001");
    await page.getByRole("link", { name: "Open your workspace" }).waitFor();
    await Promise.all([
      page.waitForURL(origin + "/"),
      page.getByRole("button", { name: "Sign out" }).click(),
    ]);
  } finally {
    await context.close();
    await new Promise((resolve) => idp.close(resolve));
  }
}
