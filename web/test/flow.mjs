import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout } from "node:timers/promises";
import { chromium } from "playwright";

const database = process.env.OMNITRIX_TEST_DATABASE;
const binary = process.env.OMNITRIX_BINARY;
assert(database && binary, "Set OMNITRIX_TEST_DATABASE and OMNITRIX_BINARY before running the browser flow.");

const temp = await mkdtemp(join(tmpdir(), "omnitrix-browser-"));
const suffix = randomBytes(6).toString("hex");
const tenant = "blue-" + suffix;
const otherTenant = "green-" + suffix;
const token = randomBytes(32).toString("hex");
const secret = randomBytes(32).toString("hex");
const config = join(temp, "config.json");

let browser, app;
try {
  await writeFile(config, JSON.stringify({
    tenants: [tenant, otherTenant],
    collectors: [{ tenant, source: "browser-fixture", sha256: createHash("sha256").update(token).digest("hex") }],
    memberships: [
      { subject: "browser-analyst", tenant, role: "analyst" },
      { subject: "browser-analyst", tenant: otherTenant, role: "analyst" },
    ],
  }), { mode: 0o600 });
  const socket = createServer();
  socket.listen(0, "127.0.0.1");
  await once(socket, "listening");
  const listen = "127.0.0.1:" + socket.address().port;
  await new Promise((ok, fail) => socket.close((error) => error ? fail(error) : ok()));
  const url = "http://" + listen;

  app = spawn(resolve(binary), [], {
    cwd: resolve(".."),
    env: { ...process.env, DATABASE_URL: database, OMNITRIX_CONFIG: config,
      OMNITRIX_LISTEN: listen, OMNITRIX_PROXY_SECRET: secret },
    stdio: ["ignore", "ignore", "inherit"],
  });
  const readyBy = Date.now() + 10000;
  for (;;) {
    const health = await fetch(url + "/readyz").catch(() => undefined);
    if (health?.ok) break;
    assert(app.exitCode === null && Date.now() < readyBy, "Omnitrix failed to become ready");
    await setTimeout(100);
  }

  const submitted = await fetch(url + "/api/v1/ingest/events", {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ records: [{
      id: "browser-event",
      event: { schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 2 },
      raw: { telemetry: "<button>Untrusted markup</button>" },
    }] }),
  });
  assert.equal(submitted.status, 200);
  assert.equal((await submitted.json())[0].status, "accepted");

  browser = await chromium.launch({ executablePath: process.env.OMNITRIX_CHROME || undefined });
  const page = await browser.newPage({
    // In a deployed environment these headers are injected by the authenticated gateway.
    extraHTTPHeaders: { "X-Omnitrix-Subject": "browser-analyst", "X-Omnitrix-Proxy-Secret": secret },
    viewport: { width: 1280, height: 800 },
  });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(url);
  const alert = page.getByRole("button", { name: /Failed sign-in/ });
  for (let attempts = 0; attempts < 20 && !(await alert.isVisible()); attempts++) {
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await setTimeout(200);
  }
  await alert.click();
  await page.getByText("browser-fixture", { exact: true }).waitFor();
  await page.getByText("Raw evidence", { exact: true }).click();
  await page.getByText(/<button>Untrusted markup/).waitFor();
  assert.equal(await page.getByRole("button", { name: "Untrusted markup" }).count(), 0);
  await page.getByRole("button", { name: "Open case" }).click();
  await page.getByLabel("Disposition").selectOption("benign");
  await page.getByLabel("Analyst notes").fill("Reviewed the source event in the browser flow.");
  await page.getByRole("button", { name: "Save disposition" }).click();
  await page.getByRole("button", { name: /Failed sign-in Benign/i }).waitFor();
  await page.reload();
  await page.getByRole("button", { name: "Cases", exact: true }).click();
  await page.getByRole("button", { name: /Failed sign-in Benign/i }).click();
  assert.equal(await page.getByLabel("Analyst notes").inputValue(), "Reviewed the source event in the browser flow.");

  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    assert(scrollWidth <= width, `Console content is ${scrollWidth}px wide on a ${width}px viewport`);
  }
  await page.getByLabel("Workspace").selectOption(otherTenant);
  await page.getByText("No alerts yet.").waitFor();
  assert.equal(await alert.count(), 0);
  assert.deepEqual(errors, []);
  console.log("Browser flow passed: evidence, safe rendering, case disposition, reload, mobile layout, tenant switch");
} finally {
  try {
    await browser?.close();
  } finally {
    if (app?.pid && app.exitCode === null && app.signalCode === null) {
      const exited = once(app, "exit");
      app.kill("SIGTERM");
      await exited;
    }
    await rm(temp, { force: true, recursive: true });
  }
}
