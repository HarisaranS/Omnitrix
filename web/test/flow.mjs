import { testPipeline } from "./performance.mjs";
import { testBehavior } from "./behavior.mjs";
import { testHunts } from "./hunts.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout } from "node:timers/promises";
import { chromium, firefox, webkit } from "playwright";
import { testMISP } from "./misp.mjs";
import { testSigninSequence } from "./signin-sequence.mjs";
import { testComplianceSchedules } from "./compliance-schedules.mjs";
import { testSAMLSignInConsole } from "./saml-signin.mjs";
import { testInternalViews } from "./internal-views.mjs";
import { testConsolePages } from "./console-pages.mjs";
import { createWorkspaceAliasFixtures, verifyWorkspaceAliasEdits } from "./workspace-aliases.mjs";
import { testSequenceAliases } from "./sequence-aliases.mjs";
import { testAliasSuggestions } from "./alias-suggestions.mjs";
import { testManagedSequence } from "./managed-sequence.mjs";
import { testThreatIntelligence } from "./threat-intel.mjs";
import { testInvestigationGraph } from "./investigation-graph.mjs";
import { testAlertGroups } from "./alert-groups.mjs";
import { testAssets } from "./assets.mjs";
import { testSetup } from "./setup.mjs";
import { testConnectorLifecycle } from "./connector-lifecycle.mjs";
import { testCaseCoordination } from "./case-coordination.mjs";
import { testCaseSLASettings } from "./case-sla-settings.mjs";
import { testDashboardPresets } from "./dashboard-presets.mjs";
import { testDashboardLayout } from "./dashboard-layout.mjs";
import { testDetections } from "./detections.mjs";
import { awsActor, entraActor, testCloudTrail } from "./cloudtrail.mjs";

const database = process.env.OMNITRIX_TEST_DATABASE;
const binary = process.env.OMNITRIX_BINARY;
const cloudTrailBinary = process.env.OMNITRIX_CLOUDTRAIL_BINARY;
const mispBinary = process.env.OMNITRIX_MISP_BINARY;
const verifierBinary = process.env.OMNITRIX_EVIDENCE_VERIFIER_BINARY;
assert(database && binary && cloudTrailBinary && mispBinary && verifierBinary,
  "Set OMNITRIX_TEST_DATABASE, OMNITRIX_BINARY, OMNITRIX_CLOUDTRAIL_BINARY, OMNITRIX_MISP_BINARY, and OMNITRIX_EVIDENCE_VERIFIER_BINARY.");

const temp = await mkdtemp(join(tmpdir(), "omnitrix-browser-"));
const suffix = randomBytes(6).toString("hex");
const tenant = "blue-" + suffix;
const otherTenant = "green-" + suffix;
const token = randomBytes(32).toString("hex");
const entraToken = randomBytes(32).toString("hex");
const otherBrowserToken = randomBytes(32).toString("hex");
const otherEntraToken = randomBytes(32).toString("hex");
const secret = randomBytes(32).toString("hex");
const secondDefenderToken = randomBytes(32).toString("hex");
const foreignDefenderToken = randomBytes(32).toString("hex");
const providerTenant = "7ae06694-2d9f-4e85-9a77-56306ac1111d";
const suggestionCollectors = ["suggest-identity-a", "suggest-identity-b", "suggest-device-a", "suggest-device-b", "suggest-identity-c"].map((source) => ({
  source, token: randomBytes(32).toString("hex"),
}));
const config = join(temp, "config.json");

async function listenAddress() {
  const socket = createServer();
  socket.listen(0, "127.0.0.1");
  await once(socket, "listening");
  const address = "127.0.0.1:" + socket.address().port;
  await new Promise((ok, fail) => socket.close((error) => error ? fail(error) : ok()));
  return address;
}

async function caseListRow(page, name) {
  await page.getByRole("group", { name: "Case layout", exact: true })
    .getByRole("button", { name: "List", exact: true }).click();
  return page.getByRole("region", { name: "Case queue", exact: true }).getByRole("button", { name });
}

async function waitForAPI(instance, url) {
  const readyBy = Date.now() + 10000;
  for (;;) {
    const health = await fetch(url + "/readyz").catch(() => undefined);
    if (health?.ok) return;
    assert(instance.exitCode === null && Date.now() < readyBy, "Omnitrix failed to become ready");
    await setTimeout(100);
  }
}

let browser;
const apps = [];
try {
  const signing = generateKeyPairSync("ed25519");
  const trust = generateKeyPairSync("ed25519");
  const trustSigningKey = join(temp, "trust-signing.pem");
  const trustPublicKey = join(temp, "trust-public.pem");
  await writeFile(trustSigningKey, trust.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  await writeFile(trustPublicKey, trust.publicKey.export({ type: "spki", format: "pem" }));
  const signingKeyFile = join(temp, "evidence-signing.pem");
  const publicKey = join(temp, "evidence-public.pem");
  const untrustedKey = join(temp, "untrusted-public.pem");
  await writeFile(signingKeyFile, signing.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  await writeFile(publicKey, signing.publicKey.export({ type: "spki", format: "pem" }));
  await writeFile(untrustedKey, generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }));
  const evidenceVerification = { issuer: "browser-" + suffix + ".omnitrix.test", publicKey, untrustedKey, trustPublicKey, trustPrivateKey: trust.privateKey, binary: resolve(verifierBinary), temp };
  await writeFile(config, JSON.stringify({
    tenants: [tenant, otherTenant],
    collectors: [
      ...suggestionCollectors.map(({ source, token: credential }) => ({
        tenant, source, sha256: createHash("sha256").update(credential).digest("hex"),
        ...(source.startsWith("suggest-device-") ? { defender_tenant_id: providerTenant } : {}),
      })),
      { tenant, source: "browser-fixture", sha256: createHash("sha256").update(token).digest("hex") },
      { tenant, source: "entra", sha256: createHash("sha256").update(entraToken).digest("hex") },
      { tenant: otherTenant, source: "browser-fixture", sha256: createHash("sha256").update(otherBrowserToken).digest("hex") },
      { tenant: otherTenant, source: "entra", sha256: createHash("sha256").update(otherEntraToken).digest("hex") },
      { tenant, source: "defender-secondary", defender_tenant_id: providerTenant,
        sha256: createHash("sha256").update(secondDefenderToken).digest("hex") },
      { tenant: otherTenant, source: "defender-browser", defender_tenant_id: providerTenant,
        sha256: createHash("sha256").update(foreignDefenderToken).digest("hex") },
    ],
    entities: [{ tenant, id: "pilot-analyst", aliases: [
      { source: "entra", actor: entraActor }, { source: "aws-cloudtrail", actor: awsActor },
      { source: "defender-browser", device_id: "endpoint-01", provider_tenant_id: providerTenant },
      { source: "defender-browser", device_id: "endpoint-02", provider_tenant_id: providerTenant },
    ] }, { tenant, id: "sequence-other-device", aliases: [
      { source: "defender-browser", device_id: "sequence-device-foreign-key", provider_tenant_id: providerTenant },
      { source: "defender-secondary", device_id: "sequence-device-foreign-key", provider_tenant_id: providerTenant },
    ] }],
    case_integrations: { case_origin: "https://soc.example.invalid", tenants: [{ tenant, jira: {
      site: "https://example.atlassian.net", cloud_id: "2a4485a8-02bf-44d7-b4ef-af330e9911c5",
      project_key: "SOC", issue_type_id: "10001", token_file: join(temp, "unprovisioned-jira-token"),
    } }] },
    case_slas: [{ tenant, minutes_by_severity: { high: 1 }, escalation_recipients: ["browser-analyst"] }],
    dashboard_teams: [
      { tenant, id: "blue", members: ["preset-analyst", "preset-blue-only"] },
      { tenant, id: "red", members: ["preset-analyst"] },
      { tenant: otherTenant, id: "blue", members: ["preset-analyst"] },
    ],
    memberships: [
      { tenant, subject: "preset-analyst", role: "analyst" },
      { tenant: otherTenant, subject: "preset-analyst", role: "analyst" },
      { tenant, subject: "preset-blue-only", role: "analyst" },
      { subject: "browser-analyst", tenant, role: "analyst", compliance_exports: true, tenant_admin: true, jira_ticket_creation: true, detection_scopes: ["rules:author", "rules:review"], response_scopes: ["response:request", "response:review"] },
      { subject: "browser-viewer", tenant, role: "viewer" },
      { subject: "browser-reviewer", tenant, role: "analyst", detection_scopes: ["rules:review"], response_scopes: ["response:review"] },
      { subject: "foreign-only", tenant: otherTenant, role: "analyst", tenant_admin: true, compliance_exports: true },
      { subject: "browser-analyst", tenant: otherTenant, role: "analyst", response_scopes: ["response:request"], detection_scopes: ["rules:author"] },
    ],
    delegations: [{
      provider: "browser-mssp", subject: "browser-delegate", tenant,
      scopes: ["events:read"], expires_at: new Date(Date.now() + 3600000).toISOString(),
    }],
  }), { mode: 0o600 });
  const listen = await listenAddress();
  const url = "http://" + listen;
  const eventArchive = await mkdtemp(join(temp, "event-archive-"));
  function startAPI(address, keyFile, rotation = {}) {
    const instance = spawn(resolve(binary), [], {
      cwd: resolve(".."),
      env: { ...process.env, DATABASE_URL: database, OMNITRIX_CONFIG: config,
        OMNITRIX_LISTEN: address, OMNITRIX_PROXY_SECRET: secret, OMNITRIX_EVENT_ARCHIVE_DIR: eventArchive,
        OMNITRIX_EVIDENCE_ISSUER: evidenceVerification.issuer, OMNITRIX_EVIDENCE_SIGNING_KEY_FILE: keyFile,
        OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE: trustSigningKey, ...rotation },
      stdio: ["ignore", "ignore", "inherit"],
    });
    apps.push(instance);
    return instance;
  }
  await waitForAPI(startAPI(listen, signingKeyFile), url);
  const nextKey = join(temp, "next-signing.pem");
  evidenceVerification.rotate = async (previousKeyID) => {
    const replacement = generateKeyPairSync("ed25519");
    await writeFile(nextKey, replacement.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    const address = await listenAddress();
    const rejected = startAPI(address, nextKey);
    assert.equal((await once(rejected, "exit"))[0], 1, "A different key needs explicit rotation");
    const rotated = startAPI(address, nextKey, {
      OMNITRIX_EVIDENCE_PREVIOUS_KEY_ID: previousKeyID,
      OMNITRIX_EVIDENCE_ROTATION_REASON: "Scheduled browser drill",
    });
    const replacementURL = "http://" + address;
    await waitForAPI(rotated, replacementURL);
    return replacementURL;
  };

  evidenceVerification.revoke = async (retiredKeyID, activeKeyID) => {
    const address = await listenAddress();
    const settings = {
      OMNITRIX_MODE: "server",
      OMNITRIX_EVIDENCE_REVOCATION_REASON: "Scheduled revocation drill",
    };
    const rejected = startAPI(address, nextKey, { ...settings, OMNITRIX_EVIDENCE_REVOKE_KEY_ID: activeKeyID });
    assert.equal((await once(rejected, "exit"))[0], 1, "The active key cannot be revoked");
    const started = startAPI(address, nextKey, { ...settings, OMNITRIX_EVIDENCE_REVOKE_KEY_ID: retiredKeyID });
    await waitForAPI(started, "http://" + address);
  };

  evidenceVerification.rotateTrust = async (previousKeyID) => {
    const replacement = generateKeyPairSync("ed25519");
    const replacementKey = join(temp, "new-trust-signing.pem");
    const replacementPublic = join(temp, "new-trust-public.pem");
    await writeFile(replacementKey, replacement.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    await writeFile(replacementPublic, replacement.publicKey.export({ type: "spki", format: "pem" }));
    const address = await listenAddress();
    const settings = { OMNITRIX_MODE: "server", OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE: replacementKey };
    const rejected = startAPI(address, nextKey, settings);
    assert.equal((await once(rejected, "exit"))[0], 1, "A new trust key needs explicit rotation");
    const rotated = startAPI(address, nextKey, { ...settings,
      OMNITRIX_EVIDENCE_TRUST_PREVIOUS_KEY_ID: previousKeyID,
      OMNITRIX_EVIDENCE_TRUST_ROTATION_REASON: "Scheduled trust anchor rollover",
    });
    const replacementURL = "http://" + address;
    await waitForAPI(rotated, replacementURL);
    const newKeyID = createHash("sha256").update(replacement.publicKey.export({ type: "spki", format: "der" })).digest("hex");
    const retired = startAPI(await listenAddress(), nextKey, {
      OMNITRIX_MODE: "server",
      OMNITRIX_EVIDENCE_TRUST_PREVIOUS_KEY_ID: newKeyID,
      OMNITRIX_EVIDENCE_TRUST_ROTATION_REASON: "Attempt to reuse retired anchor",
    });
    assert.equal((await once(retired, "exit"))[0], 1, "A retired trust key cannot be reactivated");
    return { replacementURL, replacementPublic, newKeyID };
  };

  evidenceVerification.revokeTrust = async (retiredKeyID, activeKeyID) => {
    const address = await listenAddress();
    const settings = {
      OMNITRIX_MODE: "server",
      OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE: join(temp, "new-trust-signing.pem"),
      OMNITRIX_EVIDENCE_TRUST_REVOCATION_REASON: "Scheduled trust revocation drill",
    };
    const rejected = startAPI(address, nextKey, { ...settings, OMNITRIX_EVIDENCE_TRUST_REVOKE_KEY_ID: activeKeyID });
    assert.equal((await once(rejected, "exit"))[0], 1, "The active trust key cannot be revoked");
    const revocation = { ...settings, OMNITRIX_EVIDENCE_TRUST_REVOKE_KEY_ID: retiredKeyID };
    await waitForAPI(startAPI(address, nextKey, revocation), "http://" + address);
    const replayAddress = await listenAddress();
    await waitForAPI(startAPI(replayAddress, nextKey, revocation), "http://" + replayAddress);
  };

  const now = Date.now();
  const submitted = await fetch(url + "/api/v1/ingest/events", {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ records: [{
      id: "browser-event",
      event: { schema_version: "1.3.0", time: now, class_uid: 3002, activity_id: 1, status_id: 2, actor: "browser-actor", message: "Sign-in fixture" },
      raw: { telemetry: "<button>Untrusted markup</button>" },
    }, {
      id: "related-browser-event",
      event: { schema_version: "1.3.0", time: now - 1000, class_uid: 3002, activity_id: 1,
        status_id: 1, actor: "browser-actor", message: "Earlier sign-in" },
    }] }),
  });
  assert.equal(submitted.status, 200);
  assert.deepEqual((await submitted.json()).map((result) => result.status), ["accepted", "accepted"]);

  const browserName = process.env.OMNITRIX_BROWSER ?? "chromium";
  const engine = new Map([["chromium", chromium], ["firefox", firefox], ["webkit", webkit]]).get(browserName);
  assert(engine, "OMNITRIX_BROWSER must be chromium, firefox, or webkit.");
  const launch = () => engine.launch(browserName === "chromium" && process.env.OMNITRIX_CHROME
    ? { executablePath: process.env.OMNITRIX_CHROME }
    : {});
  browser = await launch();
  await testSAMLSignInConsole(browser, url, tenant);
  await testConsolePages({ browser, origin: url, tenant, secret });
  const adminPage=await browser.newPage({extraHTTPHeaders:{"X-Omnitrix-Subject":"browser-analyst","X-Omnitrix-Proxy-Secret":secret}});
  await adminPage.goto(url);
  await (await import("./admin-panels.mjs")).testAdminPanels(adminPage);
  await adminPage.goto(url);
  await (await import("./clear-layout.mjs")).testClearLayout(adminPage);
  await adminPage.close();
  // Release the responsive sweep and its screenshots before the multi-user flow.
  await browser.close();
  browser = await launch();
  // In a deployed environment these headers are injected by the authenticated gateway.
  const analystOptions = {
    extraHTTPHeaders: { "X-Omnitrix-Subject": "browser-analyst", "X-Omnitrix-Proxy-Secret": secret },
    viewport: { width: 1280, height: 800 },
  };
  const analystContext = await browser.newContext(analystOptions);
  const page = await analystContext.newPage();
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(url);
  await page.getByRole("heading",{name:"Command center",exact:true}).waitFor();
  const chart = page.getByRole("region",{name:"Security activity"});
  await chart.locator("path[data-trend]").first().waitFor({state:"attached"});
  assert.equal(await chart.locator("path[data-trend]").count(),2);
  for (const line of await chart.locator("path[data-trend]").all()) {
    const d = await line.getAttribute("d");
    assert.match(d, /^M[0-9. ]+(C[0-9. ]+){23}$/);
  }
  const severity = page.locator(".severity-ring");
  const low = severity.getByRole("button", { name:/low/i });
  await low.click();
  assert.equal(await low.getAttribute("aria-pressed"), "true");
  assert.equal(await severity.locator("svg text").last().textContent(), "LOW");
  await low.click();
  assert.equal(await severity.locator("svg text").last().textContent(), "Alerts");
  await chart.getByRole("button",{name:"Expand",exact:true}).click();
  await chart.getByRole("button",{name:"Compact",exact:true}).click();
  await chart.getByRole("button",{name:"Event volume"}).click();
  assert.equal(await chart.locator("path[data-trend]").count(),1);
  await chart.getByRole("button",{name:"Trend graph"}).click();
  await chart.getByRole("button",{name:"Heatmap"}).press("Enter");
  await chart.getByRole("group",{name:"Alert severity by interval"}).getByRole("button").last().press("Enter");
  await page.getByRole("region",{name:"Selected interval"}).waitFor();
  await chart.getByRole("button",{name:"All intervals"}).click();
  await chart.getByRole("button",{name:"Trend graph"}).click();
  assert.equal(await chart.locator(".cc-bars button").count(),24);
  await chart.locator(".cc-bars button").last().click();
  await chart.getByRole("button",{name:/Explore receipts/}).click();
  await page.getByRole("button",{name:"Show query",exact:true}).click();
  assert.equal(await page.getByLabel("Received during").inputValue(),"custom");
  await page.getByRole("button",{name:"Dashboards",exact:true}).click();
  await page.getByRole("region", { name: "Connector health" }).getByRole("button", { name: /View sources/ }).click();
  await page.getByRole("region", { name: "Alerts by source" }).getByRole("button", { name: /browser-fixture/ }).first().click();
  await page.getByRole("button",{name:"Show query",exact:true}).click();
  assert.equal(await page.getByLabel("Source", { exact: true }).inputValue(), "browser-fixture");
  assert.equal(await page.getByLabel("Received during").inputValue(), "custom");
  await page.getByRole("button",{name:"Dashboards",exact:true}).click();
  await page.getByRole("button", { name: "Sources", exact: true }).click();
  await page.getByRole("region",{name:"Connector health"}).getByRole("button",{name:/Open operations/}).click();
  await page.getByRole("heading",{name:"Ingestion operations"}).waitFor();
  await page.getByRole("button",{name:"Alerts",exact:true}).click();
  const alert = page.getByRole("button", { name: /Failed sign-in/ });
  for (let attempts = 0; attempts < 20 && !(await alert.isVisible()); attempts++) {
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await setTimeout(200);
  }
  const alertQueue = page.getByRole("region", { name: "Alert queue", exact: true });
  await alertQueue.getByText("Next: Investigate and open a case", { exact: true }).first().waitFor();
  await alertQueue.getByText("Priority 40/100", { exact: true }).first().click();
  await alertQueue.getByText("Medium severity · +40", { exact: true }).first().waitFor();
  await alert.click();
  await page.getByText("browser-fixture", { exact: true }).waitFor();
  await page.getByText("Raw evidence", { exact: true }).click();
  await page.getByText(/<button>Untrusted markup/).waitFor();
  assert.equal(await page.getByRole("button", { name: "Untrusted markup" }).count(), 0);
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByRole("link", { name: /Earlier sign-in/ }).click();
  await page.getByRole("heading", { name: "related-browser-event" }).waitFor();
  const linkedEventURL = await page.getByRole("link", { name: "Permanent event link", exact: true }).getAttribute("href");
  await page.getByRole("button", { name: "Events", exact: true }).click();
  await page.getByRole("button", { name: "Show query", exact: true }).click();
  await page.getByLabel("Actor or message").fill("Earlier");
  await page.getByRole("button", { name: "Search last 24 hours" }).click();
  await page.getByRole("button", { name: /Earlier sign-in/ }).waitFor();
  assert.equal(await page.getByRole("button", { name: /Sign-in fixture/ }).count(), 0);
  await testHunts({page,url,tenant,otherTenant,secret});
  await page.getByRole("button", { name: "Operations", exact: true }).click();
  await page.getByRole("heading", { name: "Ingestion operations" }).waitFor();
  await page.getByText("browser-fixture", { exact: true }).waitFor();
  await page.getByRole("listitem").filter({ hasText: "browser-fixture" }).filter({ hasText: "Recent" }).waitFor();
  await page.getByText("0 pending of", { exact: false }).waitFor();
  await testPipeline(page);
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await alert.click();
  await page.getByRole("button", { name: "Open case" }).click();
  await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
  await testInternalViews({ browser, origin: url, secret, caseURL: new URL(await page.getByText("Permanent case link").getAttribute("href"), url).href });
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByLabel("Disposition",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Dashboards",exact:true}).click();
  await page.keyboard.press("Control+k");
  const toolsDialog=page.getByRole("dialog",{name:"Find a tool"});
  await toolsDialog.getByLabel("Search tools").fill("hunting");
  await toolsDialog.getByRole("button",{name:/Events/}).waitFor();
  await page.keyboard.press("Escape");
  await page.getByRole("button",{name:/Shift handover/}).click();
  await page.getByRole("dialog",{name:"Shift handover"}).getByRole("button",{name:/Failed sign-in/}).click();
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByLabel("Disposition",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Dashboards",exact:true}).click();
  await page.getByRole("region",{name:"Priority incidents"}).getByRole("button",{name:/Failed sign-in/}).click();
  const board = page.getByRole("region", {name:"Incident investigation"});
  await board.getByRole("link",{name:"Inspect event ↗"}).waitFor();
  const rows = board.locator("ol li");
  const graphTab = page.getByRole("tab", { name: "Attack graph", exact: true });
  await graphTab.press("ArrowRight");
  await page.getByRole("tabpanel", { name: "Timeline", exact: true }).waitFor();
  assert.equal(await rows.count(), 2);
  assert.match(await rows.first().innerText(), /Earlier sign-in/);
  await board.getByLabel("Linked only").check();
  assert.equal(await rows.count(),1);
  assert.equal(await rows.locator("a").getAttribute("href"), await board.locator(".incident-focus a").getAttribute("href"));
  await board.getByLabel("Linked only").uncheck();
  await rows.filter({hasText:"related-browser-event"}).getByRole("button").click();
  await board.locator(".incident-focus").filter({hasText:"related-browser-event"}).waitFor();
  await board.getByRole("button",{name:"Case links"}).click();
  await board.locator(".incident-branches button").filter({hasText:"Opened case"}).first().click();
  await board.getByRole("link",{name:"Inspect alert ↗"}).waitFor();
  await board.getByRole("button",{name:"Previous node"}).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("SOC Copilot", { exact: true }).click();
  await page.getByRole("button", { name: "Generate summary" }).click();
  await page.getByText("Failed sign-in triggered the alert associated with this case.").waitFor();
  await page.getByRole("button", { name: "related-browser-event", exact: true }).click();
  await page.getByRole("heading", { name: "related-browser-event" }).waitFor();
  await page.getByRole("button", { name: "Back to previous evidence" }).click();
  await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
  const evidencePane = page.getByRole("region", { name: "Investigation details" });
  assert(await evidencePane.evaluate((pane) => pane === document.activeElement));
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("SOC Copilot", { exact: true }).click();
  await page.getByLabel("Summary rating").selectOption("helpful");
  await page.getByLabel("Feedback note").fill("Source events corroborate the chronology.");
  await page.getByRole("button", { name: "Submit feedback" }).click();
  await page.getByText("Feedback recorded · Helpful", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByText("Response playbooks", { exact: true }).click();
  await page.getByRole("button", { name: "New playbook", exact: true }).click();
  const authoring = page.getByRole("form", { name: "New playbook", exact: true });
  await authoring.getByLabel("Playbook name").fill("Preserve investigation");
  await authoring.getByLabel("Defensive action").selectOption("hold_disposition");
  await authoring.getByLabel("Action duration (minutes)").fill("12");
  const [createdPlaybook] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/playbooks") && response.request().method() === "POST"),
    authoring.getByRole("button", { name: "Save playbook" }).click(),
  ]);
  assert.equal(createdPlaybook.status(), 201);
  const playbook = await createdPlaybook.json();
  const caseLink = await page.getByRole("link", { name: "Permanent case link" }).getAttribute("href");
  const responseCase = new URL(caseLink, url).searchParams.get("id");
  const requestHeaders = { "Content-Type": "application/json", "X-Omnitrix-Subject": "browser-analyst",
    "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Request": "analyst-console" };
  const catalogRoot = url + "/api/v1/tenants/";
  const otherCatalog = await fetch(catalogRoot + otherTenant + "/playbooks", { headers: requestHeaders });
  assert.equal(otherCatalog.status, 200);
  assert.deepEqual(await otherCatalog.json(), []);
  const memberCatalog = await fetch(catalogRoot + tenant + "/playbooks", { headers: requestHeaders });
  assert((await memberCatalog.json()).some(({ id }) => id === playbook.id));
  const duplicate = await fetch(catalogRoot + tenant + "/playbooks", { method: "POST", headers: requestHeaders,
    body: JSON.stringify({ title: "preserve investigation", action: "priority_review", duration_minutes: 12 }) });
  assert.equal(duplicate.status, 409);

  const responsePath = catalogRoot + tenant + "/cases/" + responseCase + "/responses";
  const [dryRun] = await Promise.all([
    page.waitForResponse((response) => response.url() === responsePath + "/preview"),
    page.getByRole("button", { name: "Dry run", exact: true }).click(),
  ]);
  assert.equal(dryRun.status(), 200);
  const { effect, steps, ...plan } = await dryRun.json();
  assert.equal(steps[0].matches, true);
  assert.equal(plan.authored_playbook_id, playbook.id);
  assert.equal(plan.duration_minutes, 12);
  await page.getByRole("region", { name: "Workflow canvas" }).getByText("Hold disposition", { exact: true }).waitFor();
  assert.equal(await page.getByText("Disposition hold active", { exact: true }).count(), 0);
  const altered = await fetch(responsePath, { method: "POST", headers: requestHeaders,
    body: JSON.stringify({ ...plan, duration_minutes: 60, reason: "Preserve the evidence." }) });
  assert.equal(altered.status, 409);

  await page.getByLabel("Response reason").fill("Preserve case disposition during review.");
  await page.getByRole("button", { name: "Request approval" }).click();
  await page.getByText("Preserve investigation · Pending approval").waitFor();
  const selfApproval = await fetch(responsePath + "/" + plan.id + "/approve", {
    method: "POST", headers: requestHeaders, body: "{}",
  });
  assert.equal(selfApproval.status, 403);
  assert.equal(await page.getByRole("button", { name: "Approve and execute" }).count(), 0);
  const reviewer = await browser.newPage({
    extraHTTPHeaders: { "X-Omnitrix-Subject": "browser-reviewer", "X-Omnitrix-Proxy-Secret": secret },
  });
  await reviewer.goto(url);
  await reviewer.getByRole("button", { name: "Cases", exact: true }).click();
  await (await caseListRow(reviewer, /Failed sign-in Open/i)).click();
  await reviewer.getByRole("tab", { name: "Response actions", exact: true }).click();
  await reviewer.getByText("Response playbooks", { exact: true }).click();
  await reviewer.getByRole("button", { name: "Approve and execute" }).click();
  await reviewer.getByText("Disposition hold active", { exact: true }).waitFor();
  await page.getByRole("button", { name: "New playbook", exact: true }).click();
  await authoring.getByLabel("Playbook name").fill("Prioritize and preserve");
  await authoring.getByRole("group", { name: "Step 1" }).getByLabel("Defensive action").selectOption("priority_review");
  await authoring.getByRole("button", { name: "Add step", exact: true }).click();
  const secondStep = authoring.getByRole("group", { name: "Step 2" });
  await secondStep.getByLabel("Defensive action").selectOption("hold_disposition");
  await secondStep.getByLabel("Case status").selectOption("open");
  await authoring.getByRole("button", { name: "Save playbook" }).click();
  await authoring.waitFor({ state: "hidden" });
  async function submitSequence() {
    await page.getByRole("button", { name: "Dry run", exact: true }).click();
    const preview = page.locator("form").filter({ has: page.getByRole("button", { name: "Request approval" }) })
      .getByRole("region", { name: "Workflow canvas" });
    await preview.getByText("Priority review", { exact: true }).waitFor();
    assert.equal(await preview.getByText(/Condition matched/).count(), 2);
    await page.getByLabel("Response reason").fill("Prioritize the investigation and preserve its disposition.");
    const [submitted] = await Promise.all([
      page.waitForResponse((response) => response.url() === responsePath && response.request().method() === "POST"),
      page.getByRole("button", { name: "Request approval" }).click(),
    ]);
    assert.equal(submitted.status(), 201, await submitted.text());
    await page.getByText("Prioritize and preserve · Pending approval", { exact: true }).waitFor();
  }
  async function approveSequence() {
    await reviewer.getByRole("button", { name: "Refresh", exact: true }).click();
    const [decision] = await Promise.all([
      reviewer.waitForResponse(response => response.url().startsWith(responsePath + "/") &&
        response.url().endsWith("/approve") && response.request().method() === "POST"),
      reviewer.getByRole("article").filter({ hasText: "Prioritize and preserve · Pending approval" })
        .getByRole("button", { name: "Approve and execute", exact: true }).click(),
    ]);
    assert.equal(decision.status(), 200, await decision.text());
    assert.equal((await decision.json()).state, "queued");
  }
  await submitSequence();
  await approveSequence();
  await reviewer.getByText("Prioritize and preserve · Failed · changes rolled back", { exact: true }).waitFor();
  const currentCase = await fetch(catalogRoot + tenant + "/cases/" + responseCase, { headers: requestHeaders });
  const afterFailure = await currentCase.json();
  assert.equal(afterFailure.disposition_held, true);
  assert.notEqual(afterFailure.priority_review, true);
  const timelineResponse = await fetch(catalogRoot + tenant + "/cases/" + responseCase + "/timeline", { headers: requestHeaders });
  assert.equal(timelineResponse.status, 200);
  const events = (await timelineResponse.json()).items;
  assert(events.some(({ kind, detail }) => kind === "response.step_rolled_back"));
  assert(events.some(({ kind, detail }) => kind === "response.step_conflict"));
  assert(events.some(({ kind }) => kind === "response.failed"));
  const history = await fetch(responsePath, { headers: requestHeaders });
  const failed = (await history.json()).find(({ state }) => state === "failed");
  assert.deepEqual(failed.steps.map(({ result }) => result), ["rolled_back", "conflict"]);

  await reviewer.getByRole("article").filter({ hasText: "Preserve investigation · Active" })
    .getByRole("button", { name: "Rollback", exact: true }).click();
  await reviewer.getByText("Preserve investigation · Rolled back").waitFor();
  await submitSequence();
  await approveSequence();
  const activeSequence = reviewer.getByRole("article").filter({ hasText: "Prioritize and preserve · Active" });
  await activeSequence.waitFor();
  await reviewer.locator(".flag-banner").filter({hasText:/^Priority review active$/}).waitFor();
  await reviewer.getByText("Disposition hold active", { exact: true }).waitFor();
  await activeSequence.getByRole("button", { name: "Rollback", exact: true }).click();
  await reviewer.getByText("Prioritize and preserve · Rolled back", { exact: true }).waitFor();
  await reviewer.locator(".flag-banner").filter({hasText:/^Priority review active$/}).waitFor({ state: "hidden" });
  await reviewer.getByText("Disposition hold active", { exact: true }).waitFor({ state: "hidden" });
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByText("Preserve investigation · Rolled back").waitFor();
  await page.getByLabel("Disposition", { exact: true }).selectOption("benign");
  await page.getByLabel("Analyst notes").fill("Reviewed the source event in the browser flow.");
  await page.getByRole("button", { name: "Save disposition" }).click();
  await (await caseListRow(page, /Failed sign-in Benign/i)).waitFor();
  const savedCatalog = await fetch(catalogRoot + tenant + "/playbooks", { headers: requestHeaders });
  const sequence = (await savedCatalog.json()).find(({ title }) => title === "Prioritize and preserve");
  const skipPreview = await fetch(responsePath + "/preview", { method: "POST", headers: requestHeaders,
    body: JSON.stringify({ authored_playbook_id: sequence.id }) });
  assert.equal(skipPreview.status, 200);
  assert.deepEqual((await skipPreview.json()).steps.map(({ matches }) => matches), [true, false]);
  await page.reload();
  await page.getByRole("button", { name: "Cases", exact: true }).click();
  await (await caseListRow(page, /Failed sign-in Benign/i)).click();
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  assert.equal(await page.getByLabel("Analyst notes").inputValue(), "Reviewed the source event in the browser flow.");

  await page.getByRole("tab", { name: "Notes", exact: true }).click();
  const activity = page.getByRole("region", { name: "Case activity timeline" });
  for (const title of ["Case opened", "Playbook executed", "Playbook rolled back", "Disposition note"]) {
    await activity.getByText(title, { exact: true }).first().waitFor();
  }
  await activity.getByRole("link", { name: "Opening alert" }).waitFor();
  await activity.getByRole("link", { name: "Original event" }).waitFor();
  await activity.getByLabel("Activity note", { exact: true }).fill("Timeline observation from the analyst.");
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByRole("tab", { name: "Notes", exact: true }).click();
  assert.equal(await activity.getByRole("textbox", { name: "Activity note", exact: true }).inputValue(), "Timeline observation from the analyst.");
  await activity.getByRole("button", { name: "Add note", exact: true }).click();
  await activity.getByText("Note saved.", { exact: true }).waitFor();
  await activity.getByRole("list", { name: "Case activity, newest first" })
    .getByText("Timeline observation from the analyst.", { exact: true }).waitFor();
  await page.getByRole("button",{name:"Case discussion"}).click();
  const chat=page.getByRole("dialog",{name:"Case discussion"});
  await chat.getByText("Timeline observation from the analyst.",{exact:true}).waitFor();
  await chat.getByLabel("Message",{exact:true}).fill("Please review the linked evidence before handover.");
  await chat.getByLabel("Message",{exact:true}).press("Control+Enter");
  await chat.getByText("Please review the linked evidence before handover.").waitFor();
  await chat.getByRole("button",{name:"Close"}).click();
  await activity.getByText("Please review the linked evidence before handover.").waitFor();
  await activity.getByLabel("Activity type").selectOption("event");
  await activity.getByLabel("Evidence link or UUID").fill(linkedEventURL);
  const [linkedResponse] = await Promise.all([
    page.waitForResponse((response) => response.request().method() === "POST" &&
      new URL(response.url()).pathname.endsWith("/timeline") && response.request().postDataJSON()?.kind === "event"),
    activity.getByRole("button", { name: "Link evidence", exact: true }).click(),
  ]);
  assert.equal(linkedResponse.status(), 201, "The fixture should create a new case evidence link: " + await linkedResponse.text());
  await activity.getByText("Evidence linked.", { exact: true }).waitFor();
  const linkedEvent = activity.getByRole("link", { name: "related-browser-event", exact: true });
  await linkedEvent.waitFor();
  assert.equal(await linkedEvent.getAttribute("href"), linkedEventURL);
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await board.getByLabel("Linked only").check();
  await rows.filter({hasText:"related-browser-event"}).waitFor();
  assert.equal(await rows.count(),2);

  await page.getByRole("button", { name: "Compliance", exact: true }).click();
  await page.getByRole("button", { name: "Generate report" }).click();
  await page.getByRole("heading", { name: "SOC 2 evidence report" }).waitFor();
  const links = [];
  for (const kind of ["case", "event", "audit"]) {
    const evidence = kind === "audit"
      ? page.getByRole("region", { name: "Control evidence" }).getByRole("link", { name: "case.opened", exact: true })
      : page.locator('a[href*="evidence=' + kind + '"]').first();
    await evidence.waitFor();
    links.push(await evidence.getAttribute("href"));
  }
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download HTML report" }).click();
  const download = await downloadPromise;
  assert.equal(download.suggestedFilename(), "omnitrix-soc2-evidence.html");
  const html = await readFile(await download.path(), "utf8");
  assert(html.includes("CC7.2") && html.includes(url + "/?evidence=audit"));
  await page.getByRole("button", { name: "Generate", exact: true }).click();
  await page.getByLabel("Framework").selectOption("iso27001");
  await page.getByRole("button", { name: "Generate report" }).click();
  await page.getByRole("heading", { name: "ISO 27001 evidence report" }).waitFor();
  const [isoDownload] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download HTML report" }).click(),
  ]);
  assert.equal(isoDownload.suggestedFilename(), "omnitrix-iso27001-evidence.html");
  const isoHTML = await readFile(await isoDownload.path(), "utf8");
  assert(isoHTML.includes("A.8.16") && isoHTML.includes(url + "/?evidence=audit"));

  for (const [index, label] of ["Case details", "Event details", "Audit record"].entries()) {
    const target = await page.context().newPage();
    await target.goto(url + links[index]);
    await target.getByText(label, { exact: true }).waitFor();
    if (index === 0) await target.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
    if (index === 1) await target.getByRole("heading", { name: "browser-event", exact: true }).waitFor();
    if (index === 2) {
      await target.getByRole("heading", { name: "case.opened", exact: true }).waitFor();
      await target.locator(".audit-record-facts dd").getByText("user:browser-analyst", { exact: true }).waitFor();
    }
    await target.close();
  }
  await testComplianceSchedules({ page, url, tenant, otherTenant, secret });
  await page.getByRole("button", { name: "Cases", exact: true }).click();
  await (await caseListRow(page, /Failed sign-in Benign/i)).click();
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    assert(scrollWidth <= width, `Console content is ${scrollWidth}px wide on a ${width}px viewport`);
  }
  await page.getByLabel("Workspace").selectOption(otherTenant);
  await page.getByRole("button",{name:"Alerts",exact:true}).click();
  await page.getByText("No alerts yet.").waitFor();
  assert.equal(await alert.count(), 0);
  const delegated = await browser.newPage({
    extraHTTPHeaders: { "X-Omnitrix-Subject": "browser-delegate", "X-Omnitrix-Proxy-Secret": secret },
  });
  await delegated.goto(url);
  await delegated.getByRole("heading", { name: "Event search" }).waitFor();
  assert.equal(await delegated.getByRole("button", { name: "Alerts", exact: true }).count(), 0);
  assert.equal(await delegated.getByRole("button", { name: "Cases", exact: true }).count(), 0);
  assert.equal(await delegated.getByRole("button", { name: "Compliance", exact: true }).count(), 0);
  assert.equal(await delegated.getByLabel("Workspace").locator("option").count(), 1);
  await delegated.getByRole("button", { name: /Sign-in fixture/ }).click();
  await delegated.getByRole("heading", { name: "browser-event" }).waitFor();
  assert.equal(await delegated.getByRole("button", { name: "View alert" }).count(), 0);
  await page.getByLabel("Workspace").selectOption(tenant);
  const analystHeaders = { "X-Omnitrix-Subject": "browser-analyst", "X-Omnitrix-Proxy-Secret": secret };
  const fixture = (id, stamp, message) => ({
    id, event: { schema_version: "1.3.0", time: stamp, class_uid: 3002, activity_id: 1,
      status_id: 1, actor: entraActor, message }, raw: { id, userId: entraActor },
  });
  for (const [credential, records] of [
    [entraToken, [fixture("entra-sign-in", now - 7 * 60_000, "Entra sign-in"),
      fixture("entra-old", now - 60 * 60_000, "Outside correlation window")]],
    [otherEntraToken, [fixture("other-entra", now - 7 * 60_000, "Other tenant Entra sign-in")]],
    [token, [fixture("unmapped-source", now - 7 * 60_000, "Unmapped source with matching actor")]],
  ]) {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records }),
    });
    assert.equal(response.status, 200);
    assert((await response.json()).every((item) => item.status === "accepted"));
  }
  await testCloudTrail({ binary: cloudTrailBinary, temp, url, page, tenant, otherTenant, analystHeaders });
  await testAssets({ page, secret, url, tenant, otherTenant });
  await testDetections({ page, reviewer, secret, url, tenant, otherTenant, token, otherToken: otherBrowserToken });
  await testCaseCoordination({ page, reviewer, tenant, otherTenant, secret, url });
  await page.getByLabel("Workspace").selectOption(tenant);
  await page.getByRole("button", { name: "Cases", exact: true }).click();
  await page.getByRole("button", { name: /Unexpected cloud API activity/ }).click();
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByText("Slack and Jira", { exact: true }).click();
  await page.getByRole("button", { name: "Create Jira ticket", exact: true }).click();
  await page.getByText("Jira · Delivery failed", { exact: true }).waitFor({ timeout: 15000 });
  await page.getByText("Integration credential needs attention", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  const deliveryActivity = page.getByRole("region", { name: "Case activity timeline" });
  await deliveryActivity.getByText("Jira ticket queued", { exact: true }).waitFor();
  await deliveryActivity.getByText("Jira ticket creation failed", { exact: true }).waitFor();
  await deliveryActivity.getByText("SLA escalated", { exact: true }).waitFor();
  await deliveryActivity.getByText("Analyst handoff", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  assert.equal(await page.getByRole("button", { name: "Create Jira ticket", exact: true }).count(), 0);
  const jiraCommentRequests = [];
  await page.route("**/cases/*/integrations", (route) => route.fulfill({ json: {
    jira_enabled: true, jira_sync: { checked_at: new Date().toISOString() },
    items: [{ kind: "jira", state: "delivered", attempt: 1, issue_key: "SOC-41", issue_url: "https://example.atlassian.net/browse/SOC-41" }],
  } }));
  await page.route("**/integrations/jira/comments", (route) => {
    jiraCommentRequests.push(route.request().postDataJSON());
    return jiraCommentRequests.length === 1
      ? route.fulfill({ status: 503, json: { error: "Try again." } })
      : route.fulfill({ status: 202, json: { id: jiraCommentRequests[1].request_id } });
  });
  await page.getByText("Jira sync · Connected", { exact: true }).waitFor({ timeout: 15000 });
  await page.getByLabel("Comment to share with Jira").fill("Browser Jira comment fixture");
  await page.getByRole("button", { name: "Send Jira comment", exact: true }).click();
  await page.getByText("Try again.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Send Jira comment", exact: true }).click();
  await page.getByText("Jira comment queued.", { exact: true }).waitFor();
  assert.equal(jiraCommentRequests.length, 2);
  assert.deepEqual(jiraCommentRequests[0], jiraCommentRequests[1]);
  await page.unroute("**/cases/*/integrations");
  await page.unroute("**/integrations/jira/comments");
  await testSetup({ page, reviewer, url, tenant, otherTenant, secret });
  await page.getByRole("button", { name: "Dashboards", exact: true }).click();
  await page.getByRole("heading", { name: "Command center", exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Overview", exact: true }).getAttribute("aria-pressed"), "true");
  assert.equal(await page.locator(".dashboard-widget").count(), 0);
  await page.getByRole("button", { name: "Analytics", exact: true }).click();
  await page.getByRole("heading", { name: "Detection", exact: true }).waitFor();
  await page.getByLabel("Dashboard period").selectOption("7d");
  await page.getByRole("heading", { name: "Ingestion", exact: true }).waitFor();
  const liveColumns = page.locator(".dashboard-ingested .analytics-column");
  await liveColumns.nth(6).waitFor();
  const columns = page.locator(".dashboard-alerts .dashboard-track");
  await columns.nth(6).waitFor();
  assert.equal(await columns.locator(".analytics-column i").count(), 28);
  await columns.last().click();
  assert.equal(await columns.last().getAttribute("aria-pressed"), "true");
  await columns.last().click();
  assert.equal(await columns.last().getAttribute("aria-pressed"), "false");
  await page.getByText("Bucket counts and delays", { exact: true }).click();
  assert.equal(await page.getByRole("region", { name: "Dashboard table" }).locator("tbody tr").count(), 7);
  await page.getByText("Rule activity by source", { exact: true }).click();
  const ruleActivity = page.getByRole("region", { name: "Rule activity by source" });
  await ruleActivity.getByRole("cell", { name: "browser-fixture", exact: true }).first().waitFor();
  assert.equal(await delegated.getByRole("button", { name: "Dashboards", exact: true }).count(), 0);
  await delegated.close();
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Continue to connectors" }).click();
  await page.getByLabel("Source name").fill("defender-browser");
  await page.getByLabel("Connector type").selectOption("defender");
  await page.getByLabel("Microsoft Entra tenant ID").fill(providerTenant);
  await page.getByLabel("Secret reference").fill("secret://fixture/defender");
  await page.getByRole("button", { name: "Register connector" }).click();
  const defenderToken = await page.getByRole("textbox", { name: "Collector token", exact: true }).inputValue();
  const sendEndpoint = async (id, providerTenantID, name, time, {
    token: endpointToken = defenderToken, finding = "mde-browser-alert", deviceIDs = ["endpoint-01", "endpoint-02"],
    title = "Defender browser fixture",
  } = {}) => {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST",
      headers: { Authorization: "Bearer " + endpointToken, "Content-Type": "application/json" },
      body: JSON.stringify({ records: [{ id, event: {
        schema_version: "1.3.0", time, class_uid: 2004, activity_id: 1, status_id: 1,
        message: title, endpoint: {
          alert_id: finding, provider_tenant_id: providerTenantID, title,
          severity: "high", status: "new", updated_at: new Date(time).toISOString(),
          devices: deviceIDs.map((id, index) => ({ id, name: index === 0 ? name : name + "-secondary", platform: "Windows" })),
        },
      } }] }),
    });
    assert.equal(response.status, 200);
    return (await response.json())[0];
  };
  const endpointTime = Date.now() - 1000;
  const mismatch = await sendEndpoint("wrong-tenant", "287cb288-c8d8-47e4-b4d9-15cd16471111", "foreign-endpoint", endpointTime);
  assert.equal(mismatch.status, "tenant_mismatch");
  assert(!mismatch.quarantine_id);
  assert.equal((await sendEndpoint("mde-first", providerTenant, "endpoint-original", endpointTime)).status, "accepted");
  assert.equal((await sendEndpoint("mde-first", providerTenant, "endpoint-original", endpointTime)).status, "duplicate");
  assert.equal((await sendEndpoint("mde-latest", providerTenant, "endpoint-latest", endpointTime + 100)).status, "accepted");
  await page.getByRole("button", { name: "Assets", exact: true }).click();
  await page.getByRole("button", { name: "Discover devices" }).click();
  await page.getByRole("button", { name: "Review endpoint-latest", exact: true }).click();
  assert(await page.getByLabel("Hostname", { exact: true }).evaluate(input => input.readOnly));
  await page.getByLabel("Owner", { exact: true }).fill("Endpoint operations");
  await page.getByRole("combobox", { name: "Criticality" }).selectOption("high");
  await page.getByRole("button", { name: "Save asset" }).click();
  const deviceDetail = page.getByRole("region", { name: "Asset details" });
  const assetView = deviceDetail.getByRole("group", { name: "Asset view", exact: true });
  await assetView.getByRole("button", { name: "Evidence", exact: true }).click();
  await deviceDetail.getByRole("link", { name: "mde-latest", exact: true }).waitFor();
  await assetView.getByRole("button", { name: "Device profile", exact: true }).click();
  await deviceDetail.getByText("endpoint-01", { exact: true }).waitFor();
  await deviceDetail.getByText("Endpoint operations", { exact: true }).waitFor();
  await deviceDetail.getByText("high", { exact: true }).waitFor();
  await deviceDetail.getByRole("link", { name: "View latest event" }).waitFor();
  assert.equal(await deviceDetail.locator(".device-profile dd").last().innerText(), "2");
  await page.getByRole("button", { name: "Discover devices" }).click();
  await page.getByRole("button", { name: "Review endpoint-latest-secondary", exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Review endpoint-latest", exact: true }).count(), 0);
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  const defenderAlert = page.getByRole("button", { name: /Defender endpoint alert/i });
  for (let attempt = 0; attempt < 30 && !(await defenderAlert.isVisible()); attempt++) {
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await setTimeout(200);
  }
  await defenderAlert.waitFor();
  assert.equal(await defenderAlert.count(), 1);
  await defenderAlert.click();
  await page.getByText("Endpoint evidence", { exact: true }).click();
  await page.getByText("endpoint-latest", { exact: true }).waitFor();
  assert.equal(await page.getByRole("region", { name: "Defender observations" }).getByRole("link").count(), 2);
  await page.getByRole("button", { name: "Open case" }).click();
  await page.getByRole("link", { name: "Permanent case link", exact: true }).waitFor();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("Endpoint evidence", { exact: true }).click();
  await page.getByText("endpoint-latest", { exact: true }).waitFor();
  await page.getByRole("region", { name: "Defender observations" }).getByRole("link").first().click();
  await page.getByRole("heading", { name: "mde-latest", exact: true }).waitFor();
  await page.getByRole("button", { name: "Cases", exact: true }).click();
  await (await caseListRow(page, /Defender endpoint alert Open/i)).click();
  assert.equal((await sendEndpoint("mde-foreign", providerTenant, "endpoint-latest", endpointTime, {
    token: foreignDefenderToken, title: "Foreign Defender observation",
  })).status, "accepted");
  assert.equal((await sendEndpoint("mde-name-only", providerTenant, "endpoint-latest", endpointTime, {
    finding: "mde-unrelated", deviceIDs: ["endpoint-other"], title: "Unrelated same-name device",
  })).status, "accepted");
  assert.equal((await sendEndpoint("mde-old", providerTenant, "old-endpoint", endpointTime - 32 * 60000, {
    finding: "mde-old-finding", title: "Outside correlation window",
  })).status, "accepted");
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Entity timeline", { exact: true }).click();
  const unified = page.getByRole("list", { name: "Entity events, newest first" });
  await unified.getByRole("link", { name: "Entra sign-in", exact: true }).waitFor();
  const timelineLinks = await unified.getByRole("link").allTextContents();
  assert.deepEqual(timelineLinks, ["Defender browser fixture", "Defender browser fixture", "signin.amazonaws.com ConsoleLogin", "Entra sign-in"]);
  await unified.getByText(/endpoint-latest · endpoint-01/).waitFor();
  await testInvestigationGraph({ page, url, tenant, otherTenant, secret, entraActor });
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  const cloudLink = unified.getByRole("link", { name: "signin.amazonaws.com ConsoleLogin", exact: true });
  const cloudID = new URL(await cloudLink.getAttribute("href"), url).searchParams.get("id");
  const headers = { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": "browser-analyst" };
  const cloud = await fetch(url + "/api/v1/tenants/" + tenant + "/events/" + cloudID, { headers });
  assert.equal(cloud.status, 200);
  const cloudAlert = (await cloud.json()).alert_id;
  assert(cloudAlert);
  const cloudTimeline = await fetch(url + "/api/v1/tenants/" + tenant + "/alerts/" + cloudAlert + "/investigation", { headers });
  assert.equal(cloudTimeline.status, 200);
  const cloudRelated = (await cloudTimeline.json()).related.map((item) => item.source_event_id);
  assert.deepEqual(cloudRelated, ["mde-latest", "mde-first", "entra-sign-in"]);
  const denied = await fetch(url + "/api/v1/tenants/" + otherTenant + "/alerts/" + cloudAlert + "/investigation", { headers });
  assert.equal(denied.status, 404);
  await cloudLink.click();
  await page.getByRole("button", { name: "View alert", exact: true }).waitFor();
  await testConnectorLifecycle({ url, tenant, otherTenant, secret, page });
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Data policy", exact: true }).click();
  await page.getByRole("heading", { name: "Ingestion quotas and retention" }).waitFor();
  const usage = page.getByRole("region", { name: "Ingestion usage", exact: true });
  await usage.getByText("Daily events", { exact: true }).waitFor();
  await usage.getByText("Daily bytes", { exact: true }).waitFor();
  await page.getByLabel("Daily event quota").fill("1000");
  await page.getByLabel("Daily byte quota").fill("2000000");
  await page.getByLabel("Retention days").fill("14");
  await page.getByRole("button", { name: "Save data policy" }).click();
  await page.getByText("Data policy saved.", { exact: true }).waitFor();
  await page.reload();
  await page.getByRole("button", { name: "Setup", exact: true }).click();
  await page.getByRole("button", { name: "Data policy", exact: true }).click();
  assert.equal(await page.getByLabel("Retention days").inputValue(), "14");
  assert.equal(await page.getByLabel("Daily event quota").inputValue(), "1000");
  await page.getByRole("button", { name: "Events", exact: true }).click();
  await page.getByRole("button", { name: "Event archive", exact: true }).click();
  await page.getByText("No archived events in this workspace.", { exact: true }).waitFor();
  const firewallIntake = await fetch(url + "/api/v1/ingest/events", {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ records: [{ id: "firewall-browser-event",
      event: { schema_version: "1.3.0", time: Date.now(), class_uid: 4001, activity_id: 6, status_id: 2,
        message: "FortiGate traffic deny", firewall: { vendor: "fortigate", action: "deny", subtype: "forward",
          src_ip: "192.0.2.10", dst_ip: "2001:db8::20", src_port: 41234, dst_port: 443, protocol: 6, policy_id: 0 } },
      raw: { syslog: "firewall browser fixture" },
    }] }),
  });
  assert.equal(firewallIntake.status, 200);
  assert.equal((await firewallIntake.json())[0].status, "accepted");
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  const firewallAlert = page.getByRole("button", { name: /Firewall traffic denied/ });
  for (let attempt = 0; attempt < 30 && !(await firewallAlert.isVisible()); attempt++) {
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await setTimeout(200);
  }
  await firewallAlert.click();
  const firewallEvidence = page.getByRole("region", { name: "Firewall traffic" });
  await firewallEvidence.getByText("[2001:db8::20]:443", { exact: true }).waitFor();
  await firewallEvidence.getByText("0", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Open firewall event", exact: true }).click();
  await page.getByRole("heading", { name: "firewall-browser-event", exact: true }).waitFor();
  await testAlertGroups({ page, tenant, otherTenant, secret, url, token });
  await testThreatIntelligence({ page, url, tenant, otherTenant, secret, token, otherToken: otherBrowserToken,
    defenderToken, providerTenant });
  await testMISP({ page, url, tenant, otherTenant, token, secret, temp, binary: mispBinary });
  await testSigninSequence({ page, url, tenant, token, secret, otherToken: otherBrowserToken });
  await testManagedSequence({ page, reviewer, url, tenant, otherTenant, token, entraToken, otherToken: otherBrowserToken, secret });
  const workspaceAliases = { page, url, tenant, otherTenant, secret, providerTenant };
  await createWorkspaceAliasFixtures(workspaceAliases);
  await testSequenceAliases({ page, reviewer, url, tenant, otherTenant, token, entraToken, secret,
    otherToken: otherBrowserToken, defenderToken, secondDefenderToken, sendEndpoint, providerTenant });
  await reviewer.close();
  await verifyWorkspaceAliasEdits(workspaceAliases);
  // Release the investigation pages before loading the verifier and its WASM runtime.
  await browser.close();
  browser = await launch();
  const evidencePage = await browser.newPage(analystOptions);
  evidencePage.on("pageerror", (error) => errors.push(error.message));
  await evidencePage.goto(url);
  await testAliasSuggestions({ page: evidencePage, url, tenant, otherTenant, otherToken: otherBrowserToken,
    secret, providerTenant, suggestionCollectors, sendEndpoint, evidenceVerification });
  // Start the dashboard persistence checks in a fresh browser process after
  // the workflow that opens multiple offline and signed-download contexts.
  await browser.close();
  browser = await launch();
  const dashboardContext = await browser.newContext(analystOptions);
  const dashboardPage = await dashboardContext.newPage();
  dashboardPage.on("pageerror", (error) => errors.push(error.message));
  await dashboardPage.goto(url);
  await testDashboardLayout({ page: dashboardPage, url, secret, tenant, otherTenant });
  await testDashboardPresets({ page: dashboardPage, url, secret, tenant, otherTenant });
  await testBehavior({ page:dashboardPage, url, tenant, otherTenant, secret, token, defenderToken, providerTenant });
  await dashboardPage.goto(url + "/?" + new URLSearchParams({tenant,page:"dashboard"}));
  const { testWorkspaceInspectors } = await import("./workspace-inspectors.mjs");
  await testWorkspaceInspectors(dashboardPage);
  if (process.env.OMNITRIX_TEST_REPEATED_SOURCES === "1") {
    const { testRepeatedSources } = await import("./repeated-sources.mjs");
    await dashboardPage.goto(url + "/?" + new URLSearchParams({tenant,page:"dashboard"}));
    await testRepeatedSources(dashboardPage);
  }
  if (process.env.OMNITRIX_TEST_TENABLE === "1") {
    const { testTenable } = await import("./tenable.mjs");
    await testTenable({browser,tenant,url,secret});
  }
  await testCaseSLASettings({ page: dashboardPage, url, tenant, otherTenant, secret, token, otherToken: otherBrowserToken });
  assert.deepEqual(errors, []);
  console.log(browserName + " browser flow passed: evidence, correlation, search, cases, Copilot citations and feedback, response approval and rollback, compliance reports and evidence links, tenant switching, scoped delegation, and the unified Defender, Entra, and CloudTrail timeline");
} finally {
  try {
    await browser?.close();
  } finally {
    await Promise.all(apps.map(async (app) => {
      if (app.pid && app.exitCode === null && app.signalCode === null) {
        const exited = once(app, "exit");
        app.kill("SIGTERM");
        await exited;
      }
    }));
    await rm(temp, { force: true, recursive: true });
  }
}
