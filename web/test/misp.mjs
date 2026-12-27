import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { createServer } from "node:https";
import { join, resolve } from "node:path";
import { setTimeout } from "node:timers/promises";

export async function testMISP({ page, url, tenant, otherTenant, token, secret, temp, binary }) {
  const source = "misp-browser";
  const tag = "omnitrix-approved";
  const feed = "misp/" + source;
  const key = join(temp, "misp-key.pem");
  const cert = join(temp, "misp-cert.pem");
  const state = join(temp, "misp-state");
  const apiKeyFile = join(temp, "misp-api-key");
  const collectorTokenFile = join(temp, "misp-token");
  const fakeKey = "fixture-misp-read-only-key";
  const tenantAPI = url + "/api/v1/tenants/";
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert,
  ], { stdio: "ignore" });
  await mkdir(state, { mode: 0o700 });
  await writeFile(apiKeyFile, fakeKey + "\n", { mode: 0o600 });
  const call = (workspace, path, subject = "browser-analyst") => fetch(tenantAPI + workspace + path, {
    headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject },
  });

  let mode = "denied";
  let burst = true;
  let replayPublish = true;
  let committed = 0;
  let snapshotPosts = 0;
  const pages = [];
  let snapshotBody;
  const proxy = createServer({ key: await readFile(key), cert: await readFile(cert) }, async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      if (req.url === "/misp/attributes/restSearch") {
        assert.equal(req.method, "POST");
        assert.equal(req.headers.authorization, fakeKey);
        const query = JSON.parse(body);
        assert.deepEqual(query.tags, [tag]);
        assert.equal(query.published, true);
        assert.equal(query.to_ids, true);
        assert.equal(query.deleted, false);
        assert.equal(query.enforceWarninglist, true);
        assert.equal(query.withAttachments, false);
        assert(query.limit > 2);
        pages.push(query.page);
        if (mode === "denied") {
          res.writeHead(403).end("private provider response");
          return;
        }
        if (burst) {
          burst = false;
          res.writeHead(429, { "Retry-After": "1" }).end();
          return;
        }
        if (mode === "partial" && query.page === 2) {
          res.writeHead(200, { "Content-Type": "application/json" }).end('{"response":{}}');
          return;
        }
        const attrs = query.page === 1 ? [
          { id: "100", type: "domain", value: "SYNCED.EXAMPLE.", to_ids: true, deleted: false },
        ] : [
          { id: 101, type: "ip-dst", value: "2001:0db8::55", to_ids: "1", deleted: "0" },
          { id: 102, type: "hostname", value: "synced.example", to_ids: true, deleted: false },
        ];
        res.writeHead(200, {
          "Content-Type": "application/json", "X-Result-Page-Limit": "2",
          "X-Skipped-Elements-Count": query.page === 1 ? "1" : "0",
        }).end(JSON.stringify({ response: { Attribute: query.page > 2 ? [] : attrs } }));
        return;
      }
      assert.notEqual(req.headers.authorization, fakeKey);
      if (req.url === "/api/v1/ingest/misp/snapshot") {
        snapshotPosts++;
        const snapshot = JSON.parse(body);
        assert.deepEqual(snapshot.indicators, [
          { kind: "domain", value: "synced.example" }, { kind: "ipv6", value: "2001:db8::55" },
        ]);
        if (snapshotPosts === 1) snapshotBody = body.toString();
        if (snapshotPosts === 2) assert.equal(body.toString(), snapshotBody);
      }
      const upstream = request(url + req.url, { method: req.method, headers: req.headers }, (response) => {
        if (req.url === "/api/v1/ingest/misp/snapshot" && response.statusCode === 204) {
          committed++;
          if (replayPublish) {
            replayPublish = false;
            response.resume();
            res.writeHead(503).end();
            return;
          }
        }
        res.writeHead(response.statusCode, response.headers);
        response.pipe(res);
      });
      upstream.on("error", () => res.writeHead(502).end());
      upstream.end(body);
    } catch (error) {
      res.writeHead(500).end();
      proxy.emit("fixture-error", error);
    }
  });
  const fixtureErrors = [];
  proxy.on("fixture-error", (error) => fixtureErrors.push(error));
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  function run() {
    const origin = "https://127.0.0.1:" + proxy.address().port;
    const job = spawn(resolve(binary), [], { env: {
      ...process.env, SSL_CERT_FILE: cert, MISP_URL: origin + "/misp", MISP_TAG: tag, MISP_STATE_DIR: state,
      MISP_API_KEY: "", MISP_API_KEY_FILE: apiKeyFile, OMNITRIX_COLLECTOR_TOKEN: "",
      OMNITRIX_COLLECTOR_TOKEN_FILE: collectorTokenFile, OMNITRIX_MISP_URL: origin + "/api/v1/ingest/misp/snapshot",
    }, stdio: ["ignore", "ignore", "pipe"] });
    let log = "";
    job.stderr.on("data", (chunk) => { log += chunk; });
    return once(job, "close").then(([code]) => {
      assert(!log.includes(fakeKey));
      assert(!log.includes("private provider response"));
      return code;
    });
  }
  try {
    await page.getByRole("button", { name: "Setup", exact: true }).click();
    await page.getByRole("button", { name: "Continue to connectors", exact: true }).click();
    await page.getByLabel("Source name", { exact: true }).fill(source);
    await page.getByLabel("Connector type").selectOption("misp");
    await page.getByLabel("Secret reference", { exact: true }).fill("secret://fixture/misp");
    await page.getByRole("button", { name: "Register connector", exact: true }).click();
    const credential = await page.getByRole("textbox", { name: "Collector token", exact: true }).inputValue();
    await writeFile(collectorTokenFile, credential + "\n", { mode: 0o600 });
    const ingestion = await fetch(url + "/api/v1/ingest/events", { method: "POST",
      headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" }, body: "{}" });
    assert.equal(ingestion.status, 403);
    const deniedSync = await fetch(url + "/api/v1/ingest/misp/snapshot", { method: "POST",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: "{}" });
    assert.equal(deniedSync.status, 403);
    assert.equal(await run(), 1);
    assert.equal(snapshotPosts, 0);
    await page.getByRole("button", { name: "Threat intel", exact: true }).click();
    await page.getByRole("button", { name: "Feed health", exact: true }).click();
    const status = page.getByRole("list", { name: "MISP feed status" });
    await status.getByText("MISP key or permissions need attention", { exact: true }).waitFor();
    mode = "partial";
    assert.equal(await run(), 1);
    assert.equal(snapshotPosts, 0);
    mode = "ready";
    assert.equal(await run(), 0);
    assert.deepEqual(pages, [1, 1, 1, 2, 1, 2, 3]);
    assert.equal(snapshotPosts, 2);
    assert.equal(committed, 2);
    const expected = await call(tenant, "/threat-intel?feed=" + encodeURIComponent(feed));
    assert.equal((await expected.json()).items.length, 2);
    assert.equal(await run(), 0);
    const repeat = await call(tenant, "/threat-intel?feed=" + encodeURIComponent(feed));
    assert.equal((await repeat.json()).items.length, 2);
    assert.deepEqual(fixtureErrors, []);

    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await status.getByText("Poll succeeded", { exact: true }).waitFor();
    await status.getByText(/Last successful sync.*2 indicators/).waitFor();
    await status.getByRole("button", { name: "Health history for " + source }).click();
    await status.getByText("MISP rate limit reached", { exact: true }).waitFor();
    await status.getByRole("button", { name: "View indicators for " + source }).click();
    await page.getByRole("button", { name: "synced.example", exact: true }).waitFor();
    await page.getByRole("button", { name: "Connectors", exact: true }).click();
    await page.getByRole("button", { name: "MISP feeds", exact: true }).click();
    await page.getByRole("region",{name:"MISP feed inventory"}).getByRole("button",{name:new RegExp(source)}).click();
    const feedDetails=page.getByRole("region",{name:"MISP feed details"});
    await feedDetails.getByText("MISP rate limit reached",{exact:true}).waitFor();
    await feedDetails.getByRole("button",{name:"View indicators for "+source,exact:true}).click();
    await page.getByRole("button", { name: "synced.example", exact: true }).waitFor();
    const foreign = await call(otherTenant, "/threat-intel/feeds", "foreign-only");
    assert.deepEqual((await foreign.json()).items, []);

    const event = { id: "misp-browser-event", event: {
      schema_version: "1.3.0", time: Date.now(), class_uid: 4003, activity_id: 1, status_id: 2,
      message: "MISP DNS fixture", dns: { vendor: "bind9", query: "synced.example", query_type: "A",
        client_ip: "192.0.2.50", client_port: 40000, policy_action: "NXDOMAIN",
        policy_rule: "synced.example", matched_name: "synced.example" },
    } };
    const intake = await fetch(url + "/api/v1/ingest/events", { method: "POST",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ records: [event] }) });
    assert.equal((await intake.json())[0].status, "accepted");
    let alert;
    for (let i = 0; i < 30 && !alert; i++) {
      const list = await call(tenant, "/alerts");
      for (const candidate of (await list.json()).items.filter((item) => item.title === "Threat intelligence match")) {
        const detail = await call(tenant, "/alerts/" + candidate.id);
        const evidence = await detail.json();
        if (evidence.source_event_id === event.id) alert = evidence;
      }
      if (!alert) await setTimeout(150);
    }
    assert(alert);
    assert.deepEqual(alert.ioc_matches.map(({ value, feed }) => [value, feed]), [["synced.example", feed]]);
    await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "alert", id: alert.id }));
    await page.getByRole("region", { name: "Matched indicators" }).getByText("synced.example", { exact: true }).waitFor();
    await page.getByRole("tab", { name: "Attack graph", exact: true }).click();
    const graph = page.getByRole("region", { name: "Investigation graph", exact: true });
    await graph.getByRole("button", { name: "Indicator synced.example", exact: true }).click();
    await graph.getByRole("button", { name: "Event MISP DNS fixture", exact: true }).waitFor();
    console.log("MISP sync passed: read-only native pull, bounded pagination, throttling, failed snapshots, retry-safe publication, feed health, alert and graph evidence");
  } finally {
    await new Promise((done) => proxy.close(done));
  }
}
