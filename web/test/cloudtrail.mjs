import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { createServer } from "node:https";
import { join, resolve } from "node:path";
import { setTimeout } from "node:timers/promises";

export const entraActor = "c436b1fe-74f8-443f-b3d6-b255dc38095c";
export const awsActor = "arn:aws:iam::123456789012:user/analyst";

export async function testCloudTrail({ binary, temp, url, page, tenant, otherTenant, analystHeaders }) {
  const checkpoint = join(temp, "cloudtrail-checkpoint");
  const bin = join(temp, "bin");
  const tokenFile = join(temp,"cloudtrail-token");
  const key = join(temp, "key.pem");
  const cert = join(temp, "certificate.pem");
  await mkdir(bin, { mode: 0o700 });
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert,
  ], { stdio: "ignore" });

  const id = "43c6fca6-4293-4191-b4c5-d5c1012c0001";
  const eventTime = new Date(Date.now() - 6 * 60_000).toISOString();
  const event = {
    eventID: id, eventTime, eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com",
    awsRegion: "us-east-1", recipientAccountId: "123456789012",
    userIdentity: { type: "IAMUser", arn: awsActor },
    responseElements: { ConsoleLogin: "Failure" },
    requestParameters: { omitted: "fixture-sensitive-field" },
  };
  // Stand in for the AWS CLI boundary while exercising the production connector binary and HTTPS intake.
  await writeFile(join(bin, "aws"), `#!/usr/bin/env node
const assert = require("node:assert/strict");
const fs = require("node:fs");
const args = process.argv.slice(2);
assert.equal(args[args.indexOf("--region") + 1], "us-east-1");
if (args[0] === "sts") {
  assert.equal(args[1], "get-caller-identity");
  console.log(JSON.stringify({ Account: "123456789012" }));
} else {
  assert.deepEqual(args.slice(0, 3), ["cloudtrail", "lookup-events", "--no-paginate"]);
  const input = JSON.parse(args[args.indexOf("--cli-input-json") + 1]);
  const event = ${JSON.stringify(event)};
  assert(input.StartTime < event.eventTime && Date.parse(event.eventTime) <= Date.parse(input.EndTime));
  assert.equal(input.MaxResults, 50);
  if (process.env.CLOUDTRAIL_FIXTURE === "denied") {
    console.error("AccessDeniedException: fixture-sensitive-message");
    process.exit(1);
  }
  if (process.env.CLOUDTRAIL_FIXTURE === "recover" && !fs.existsSync(process.env.CLOUDTRAIL_THROTTLE_MARKER)) {
    fs.writeFileSync(process.env.CLOUDTRAIL_THROTTLE_MARKER, "1");
    console.error("ThrottlingException");
    process.exit(1);
  }
  if (!input.NextToken) {
    console.log(JSON.stringify({ Events: [], NextToken: "fixture-page-two" }));
  } else {
    assert.equal(input.NextToken, "fixture-page-two");
    console.log(JSON.stringify({ Events: [{ EventId: event.eventID, CloudTrailEvent: JSON.stringify(event) }] }));
  }
}
`, { mode: 0o700 });

  const proxy = createServer({ key: await readFile(key), cert: await readFile(cert) }, (incoming, outgoing) => {
    const upstream = request(url + incoming.url, { method: incoming.method, headers: incoming.headers }, (response) => {
      outgoing.writeHead(response.statusCode, response.headers);
      response.pipe(outgoing);
    });
    upstream.on("error", () => outgoing.end());
    incoming.pipe(upstream);
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");

  let child;
  function poll(mode) {
    child = spawn(resolve(binary), [], {
      env: { ...process.env, PATH: bin + ":" + process.env.PATH, SSL_CERT_FILE: cert,
        OMNITRIX_INGEST_URL: `https://127.0.0.1:${proxy.address().port}/api/v1/ingest/events`,
        OMNITRIX_COLLECTOR_TOKEN: "", OMNITRIX_COLLECTOR_TOKEN_FILE: tokenFile, CLOUDTRAIL_CHECKPOINT_FILE: checkpoint,
        CLOUDTRAIL_ACCOUNT_ID: "123456789012", AWS_REGION: "us-east-1", CLOUDTRAIL_FIXTURE: mode,
        CLOUDTRAIL_THROTTLE_MARKER: join(temp, "throttled") },
      stdio: ["ignore", "ignore", "inherit"],
    });
    return once(child, "exit").then(([code]) => code);
  }

  async function waitForStatus(label) {
    const source = page.getByRole("listitem").filter({ hasText: "aws-cloudtrail" });
    const match = source.getByText(label, { exact: true });
    for (let i = 0; i < 20 && !(await match.isVisible()); i++) {
      await page.getByRole("button", { name: "Refresh", exact: true }).click();
      await setTimeout(100);
    }
    await match.waitFor();
    return source;
  }

  try {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByLabel("Workspace", { exact: true }).selectOption(tenant);
    await page.getByRole("button", { name: "Setup", exact: true }).click();
    await page.getByRole("button", { name: "Continue to connectors", exact: true }).click();
    await page.getByLabel("Source name", { exact: true }).fill("aws-cloudtrail");
    await page.getByLabel("Connector type").selectOption("cloudtrail");
    await page.getByLabel("Secret reference", { exact: true }).fill("secret://fixture/cloudtrail");
    await page.getByRole("button", { name: "Register connector", exact: true }).click();
    const token = await page.getByRole("textbox", { name: "Collector token", exact: true }).inputValue();
    await writeFile(tokenFile, token + "\n", { mode: 0o600 });
    await page.getByRole("button", { name: "Hide token", exact: true }).click();
    await page.getByRole("button",{name:"Source inventory",exact:true}).click();
    const connector = page.getByRole("list", { name: "Workspace connectors" }).getByRole("listitem").filter({ hasText: "aws-cloudtrail" });
    await connector.getByRole("button",{name:/^aws-cloudtrail/}).click();
    await connector.getByText("Waiting for first event", { exact: true }).waitFor();

    // A benign first event should verify intake without hiding later detection.
    const seed = await fetch(url + "/api/v1/ingest/events", { method: "POST",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ records: [{ id: "cloudtrail-benign-first", event: {
        schema_version: "1.3.0", time: Date.now(), class_uid: 3002, activity_id: 1, status_id: 1,
      } }] }),
    });
    assert.equal(seed.status, 200);
    const first = (await seed.json())[0];
    assert.equal(first.status, "accepted");
    await page.getByRole("button", { name: "Operations", exact: true }).click();
    assert.equal(await poll("denied"), 1);
    await assert.rejects(readFile(checkpoint), { code: "ENOENT" });
    const failed = await waitForStatus("Poll failed");
    assert.match(await failed.innerText(), /AWS credentials, account, or permissions need attention/);
    assert.doesNotMatch(await failed.innerText(), /fixture-sensitive-message/);

    const recovered = poll("recover");
    const retry = await waitForStatus("Retrying");
    assert.match(await retry.innerText(), /AWS rate limit reached/);
    assert.equal(await recovered, 0);
    const healthy = await waitForStatus("Poll succeeded");
    assert.match(await healthy.innerText(), /Attempt 2/);
    await healthy.getByRole("button", { name: "Health history for aws-cloudtrail", exact: true }).click();
    const history = page.getByRole("region", { name: "Source health history", exact: true });
    const lastPoll = history.locator(".connector-facts > div").filter({ hasText: "Last successful poll" });
    await lastPoll.waitFor();
    assert.doesNotMatch(await lastPoll.innerText(), /None reported/);
    assert.equal(await poll("replay"), 0);
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    const drained = page.getByText(/^0 pending of /);
    for (let i = 0; i < 20 && !(await drained.isVisible()); i++) {
      await setTimeout(100);
      await page.getByRole("button", { name: "Refresh", exact: true }).click();
    }
    await drained.waitFor();

    const deniedWrite = await fetch(url + "/api/v1/ingest/status", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state: "healthy", attempt: 1 }),
    });
    assert.equal(deniedWrite.status, 401);

    await page.getByRole("button", { name: "Events", exact: true }).click();
    await page.getByRole("button", { name: "Show query", exact: true }).click();
    await page.getByLabel("Actor or message").fill("ConsoleLogin");
    await page.getByRole("button", { name: "Search last 24 hours" }).click();
    const eventButton = page.getByRole("button", { name: /signin.amazonaws.com ConsoleLogin/ });
    await eventButton.click();
    assert.equal(await eventButton.count(), 1);
    await page.getByRole("heading", { name: id, exact: true }).waitFor();
    await page.getByText("Raw evidence", { exact: true }).click();
    assert.equal(await page.getByText(/fixture-sensitive-field/).count(), 0);
    await page.getByRole("button", { name: "Setup", exact: true }).click();
    await page.getByRole("button", { name: "Continue to connectors", exact: true }).click();
    await page.getByRole("button",{name:"Source inventory",exact:true}).click();
    await connector.getByRole("button",{name:/^aws-cloudtrail/}).click();
    const retained = connector.getByRole("link", { name: "First retained event", exact: true });
    const retainedID = new URL(await retained.getAttribute("href"), url).searchParams.get("id");
    const retainedEvent = await fetch(url + "/api/v1/tenants/" + tenant + "/events/" + retainedID,
      { headers: analystHeaders });
    assert.equal(retainedEvent.status, 200);
    assert.equal((await retainedEvent.json()).source_event_id, first.id);
    assert.equal(await connector.getByRole("link", { name: "Alert from first event", exact: true }).count(), 0);
    await connector.getByRole("link", { name: "Alert from recent events", exact: true }).click();
    await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
    await page.getByRole("button", { name: "Open source event", exact: true }).click();
    await page.getByRole("heading", { name: id, exact: true }).waitFor();
    await page.getByRole("button", { name: "View alert", exact: true }).click();
    await page.getByRole("button", { name: "Open case", exact: true }).click();
    await page.getByText("Case details", { exact: true }).waitFor();
    await page.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
    await page.getByRole("button", { name: "View alert evidence" }).waitFor();
    const caseHref = await page.getByRole("link", { name: "Permanent case link", exact: true }).getAttribute("href");

    await page.getByRole("tab", { name: "Timeline", exact: true }).click();
    await page.getByText("Entity timeline", { exact: true }).click();
    const timeline = page.getByRole("list", { name: "Entity events, newest first" });
    await page.getByText("pilot-analyst", { exact: true }).waitFor();
    await timeline.getByRole("link", { name: "Entra sign-in", exact: true }).waitFor();
    const links = timeline.getByRole("link");
    assert.deepEqual(await links.allTextContents(), ["signin.amazonaws.com ConsoleLogin", "Entra sign-in"]);
    const entraLink = new URL(await links.nth(1).getAttribute("href"), url);
    assert.equal(entraLink.searchParams.get("tenant"), tenant);
    const evidenceID = entraLink.searchParams.get("id");
    const foreign = await fetch(url + "/api/v1/tenants/" + otherTenant + "/events/" + evidenceID,
      { headers: analystHeaders });
    assert.equal(foreign.status, 404);
    await links.nth(1).click();
    await page.getByRole("heading", { name: "entra-sign-in", exact: true }).waitFor();
    await page.getByText("Raw evidence", { exact: true }).click();
    await page.getByText(new RegExp(entraActor)).last().waitFor();
    await page.goto(url + caseHref);
    const note = "Confirmed after reviewing the CloudTrail event and related Entra sign-in.";
    await page.getByRole("tab", { name: "Response actions", exact: true }).click();
    await page.getByLabel("Disposition", { exact: true }).selectOption("confirmed");
    await page.getByLabel("Analyst notes", { exact: true }).fill(note);
    await page.getByRole("button", { name: "Save disposition", exact: true }).click();
    await page.getByRole("region", { name: "Case content", exact: true })
      .locator(".case-stage-pill").getByText("Confirmed", { exact: true }).waitFor();
    await page.reload();
    await page.getByRole("tab", { name: "Timeline", exact: true }).click();
    await page.getByText("Activity timeline", { exact: true }).click();
    const activity = page.getByRole("region", { name: "Case activity timeline" });
    await activity.getByText("Disposition updated", { exact: true }).waitFor();
    await page.getByRole("tab", { name: "Response actions", exact: true }).click();
    assert.equal(await page.getByLabel("Disposition", { exact: true }).inputValue(), "confirmed");
    assert.equal(await page.getByLabel("Analyst notes", { exact: true }).inputValue(), note);

    await page.getByLabel("Workspace").selectOption(otherTenant);
    await page.getByRole("button", { name: "Operations", exact: true }).click();
    await page.getByRole("heading", { name: "Ingestion sources" }).waitFor();
    assert.equal(await page.getByText("aws-cloudtrail", { exact: true }).count(), 0);
    console.log("Single-workspace CloudTrail flow passed: guided registration, denied poll, retry and replay, search, detection after benign intake, investigation, and audited case disposition");
  } finally {
    if (child && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
    await new Promise((done) => proxy.close(done));
  }
}
