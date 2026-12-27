import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash, randomUUID, sign } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const run = promisify(execFile);

export async function testCaseTasks({ page, api, url, tenant, otherTenant, caseID, secret, evidenceVerification }) {
  const casePath = "/cases/" + caseID;
  const tasksPath = casePath + "/tasks";
  const title = "Validate the matching sign-in records";
  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "case", id: caseID }));
  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByText("Investigation tasks", { exact: true }).click();
  const checklist = page.getByRole("region", { name: "Case investigation tasks", exact: true });
  await checklist.getByRole("button", { name: "Add task", exact: true }).click();
  const editor = checklist.getByRole("form", { name: "Investigation task editor" });
  await editor.getByLabel("Task title", { exact: true }).fill(title);
  await editor.getByRole("option", { name: "browser-reviewer", exact: true }).waitFor({ state: "attached" });
  await editor.getByRole("combobox", { name: /^Task assignee/ }).selectOption("browser-reviewer");
  await editor.getByRole("button", { name: "Save task", exact: true }).click();
  const task = checklist.getByRole("listitem", { name: title, exact: true });
  await task.getByText("Open · browser-reviewer", { exact: true }).waitFor();
  const list = await api(tasksPath);
  assert.equal(list.status, 200);
  const [created] = (await list.json()).items;
  const foreign = await api(tasksPath, undefined, "foreign-only", otherTenant);
  assert.equal(foreign.status, 404);

  await task.getByRole("button", { name: "Complete task", exact: true }).click();
  await task.getByText("Completed · browser-reviewer", { exact: true }).waitFor();
  const stale = await api(tasksPath + "/" + created.id, {
    title, owner: created.owner, completed: false, revision: created.revision,
  }, "browser-analyst", tenant, "PATCH");
  assert.equal(stale.status, 409);
  await task.getByRole("button", { name: "Reopen task", exact: true }).click();
  await task.getByText("Open · browser-reviewer", { exact: true }).waitFor();
  await task.getByRole("button", { name: "Edit task", exact: true }).click();
  const revised = "Verify the case evidence and disposition";
  await editor.getByLabel("Task title", { exact: true }).fill(revised);
  await editor.getByRole("combobox", { name: /^Task assignee/ }).selectOption("browser-analyst");
  await editor.getByRole("button", { name: "Save task", exact: true }).click();
  const updated = checklist.getByRole("listitem", { name: revised, exact: true });
  await updated.getByText("Open · browser-analyst", { exact: true }).waitFor();
  await updated.getByRole("button", { name: "Complete task", exact: true }).click();
  await updated.getByText("Completed · browser-analyst", { exact: true }).waitFor();

  const filename = "authentication evidence.json";
  const content = Buffer.from('{"sample":"forensic fixture"}\n');
  const digest = createHash("sha256").update(content).digest("hex");
  const uploadHeaders = {
    "Content-Type": "application/octet-stream", "X-Omnitrix-Request": "analyst-console",
    "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": "browser-analyst",
    "X-Omnitrix-Evidence-Name": encodeURIComponent(filename),
  };
  const caseAPI = url + "/api/v1/tenants/" + tenant + casePath;
  const mismatch = await fetch(caseAPI + "/artifacts/" + randomUUID(), { method: "PUT", body: content,
    headers: { ...uploadHeaders, "X-Omnitrix-Evidence-SHA256": "0".repeat(64) } });
  assert.equal(mismatch.status, 400);

  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("Forensic evidence", { exact: true }).click();
  const artifacts = page.getByRole("region", { name: "Case forensic evidence", exact: true });
  await artifacts.getByLabel("Evidence file", { exact: true }).setInputFiles({ name: filename, mimeType: "application/json", buffer: content });
  await artifacts.getByLabel("Acquisition note", { exact: true }).fill("Collected from the test identity gateway.");
  await artifacts.getByRole("button", { name: "Upload evidence", exact: true }).click();
  await artifacts.getByText("Evidence uploaded and verified.", { exact: true }).waitFor();
  await artifacts.getByText("SHA-256 " + digest, { exact: true }).waitFor();
  const listed = await api(casePath + "/artifacts");
  const [artifact] = (await listed.json()).items;
  assert.equal(artifact.sha256, digest);
  assert.equal(artifact.bytes, content.length);
  const artifactPath = casePath + "/artifacts/" + artifact.id;
  const replay = await fetch(caseAPI + "/artifacts/" + artifact.id, { method: "PUT", body: content,
    headers: { ...uploadHeaders, "X-Omnitrix-Evidence-SHA256": digest,
      "X-Omnitrix-Evidence-Note": encodeURIComponent(artifact.acquisition_note) } });
  assert.equal(replay.status, 200);
  assert.equal((await api(artifactPath + "/download", undefined, "foreign-only", otherTenant)).status, 404);
  const verified = await api(artifactPath + "/download");
  assert.equal(verified.status, 200);
  assert.match(verified.headers.get("content-disposition"), /^attachment/);
  assert.equal(verified.headers.get("content-type"), "application/octet-stream");
  assert.equal(verified.headers.get("x-omnitrix-evidence-sha256"), digest);
  assert.deepEqual(Buffer.from(await verified.arrayBuffer()), content);
  await artifacts.getByRole("button", { name: "Custody history for " + filename, exact: true }).click();
  const custody = artifacts.getByRole("region", { name: "Forensic chain of custody", exact: true });
  await custody.getByText(/Forensic evidence uploaded.*user:browser-analyst/).waitFor();
  await custody.getByText(/Verified evidence released.*user:browser-analyst/).waitFor();
  const initialCustody = (await (await api(artifactPath + "/custody")).json()).items;
  assert.equal(initialCustody.filter(({ action }) => action === "evidence.artifact_uploaded").length, 1);

  const caseBefore = await api(casePath);
  const before = await caseBefore.json();
  const fields = { findings: "The original sign-ins match a verified maintenance window.",
    actions_taken: "Reviewed the linked events and completed the investigation checklist.",
    impact: "No customer impact observed.", root_cause: "Scheduled maintenance.", follow_up: "Confirm the next maintenance window." };
  const exportPath = casePath + "/evidence-export";
  assert.equal((await api(exportPath)).status, 409);
  assert.equal((await api(exportPath, undefined, "foreign-only", otherTenant)).status, 404);
  const invalid = await api(casePath, { status: "investigating", note: "Still reviewing", revision: before.revision,
    closure_report: fields }, "browser-analyst", tenant, "PATCH");
  assert.equal(invalid.status, 400);
  const incomplete = await api(casePath, { status: "benign", note: "Reviewed", revision: before.revision,
    closure_report: { findings: fields.findings } }, "browser-analyst", tenant, "PATCH");
  assert.equal(incomplete.status, 400);

  await page.getByRole("tab", { name: "Response actions", exact: true }).click();
  await page.getByLabel("Disposition", { exact: true }).selectOption("benign");
  await page.getByLabel("Analyst notes", { exact: true }).fill("Completed investigation checklist and reviewed the linked events.");
  await page.getByLabel("File a closure report", { exact: true }).check();
  for (const [label, field] of [["Findings", "findings"], ["Actions taken", "actions_taken"], ["Impact", "impact"],
    ["Root cause", "root_cause"], ["Follow-up", "follow_up"]]) {
    await page.getByLabel(label, { exact: true }).fill(fields[field]);
  }
  await page.getByRole("button", { name: "Save disposition", exact: true }).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("Closure reports", { exact: true }).click();
  const history = page.getByRole("region", { name: "Case closure reports", exact: true });
  await history.getByText(fields.findings, { exact: true }).waitFor();
  const closed = await (await api(casePath)).json();
  const noChange = await api(casePath, { status: closed.status, note: closed.note, revision: closed.revision },
    "browser-analyst", tenant, "PATCH");
  assert.equal(noChange.status, 200);
  assert.equal((await noChange.json()).revision, closed.revision);
  const links = history.getByRole("list", { name: "Closure evidence", exact: true });
  await links.getByRole("link", { name: "reopened-live-identity-start", exact: true }).waitFor();
  await links.getByRole("link", { name: "reopened-live-identity-trigger", exact: true }).waitFor();
  const fromClosure = page.waitForEvent("download");
  await links.getByRole("link", { name: filename, exact: true }).click();
  const downloaded = await fromClosure;
  if (page.context().browser().browserType().name() === "webkit") {
    assert.equal(verified.headers.get("content-disposition"), 'attachment; filename="' + filename + '"');
    // WebKit can normalize spaces in suggested download filenames.
    assert([filename, filename.replaceAll(" ", "_")].includes(downloaded.suggestedFilename()));
  } else {
    assert.equal(downloaded.suggestedFilename(), filename);
  }
  assert.deepEqual(await readFile(await downloaded.path()), content);
  const saved = (await (await api(casePath + "/closure-reports")).json()).items[0];
  assert.equal(saved.disposition, "benign");
  assert.deepEqual(saved.report, fields);
  assert.equal(saved.evidence.filter(({ kind }) => kind === "alert").length, 1);
  assert(saved.evidence.some(({ kind, id }) => kind === "artifact" && id === artifact.id));
  assert.equal((await api(casePath + "/closure-reports", undefined, "foreign-only", otherTenant)).status, 404);
  const staleClosure = await api(casePath, { status: "benign", note: "Stale closure", revision: before.revision,
    closure_report: fields }, "browser-analyst", tenant, "PATCH");
  assert.equal(staleClosure.status, 409);
  await page.getByRole("tab", { name: "Timeline", exact: true }).click();
  await page.getByText("Activity timeline", { exact: true }).click();
  const timeline = page.getByRole("region", { name: "Case activity timeline", exact: true });
  for (const label of ["Task added", "Task completed", "Task reopened", "Task updated", "Closure report filed", "Disposition updated"]) {
    await timeline.getByText(label, { exact: true }).first().waitFor();
  }
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await links.getByRole("link", { name: "reopened-live-identity-start", exact: true }).click();
  await page.getByRole("heading", { name: "reopened-live-identity-start", exact: true }).waitFor();

  const reopened = await api(casePath, { status: "investigating", note: "Reviewing follow-up",
    revision: saved.case_revision }, "browser-analyst", tenant, "PATCH");
  assert.equal(reopened.status, 200);
  const reopenedCase = await reopened.json();
  const second = await api(casePath, { status: "benign", note: "Follow-up reviewed",
    revision: reopenedCase.revision, closure_report: { ...fields, findings: "Follow-up confirmed the maintenance schedule." } },
    "browser-analyst", tenant, "PATCH");
  assert.equal(second.status, 200);
  const historyCheck = (await (await api(casePath + "/closure-reports")).json()).items;
  assert.equal(historyCheck.length, 2);
  assert.deepEqual(historyCheck[1], saved);
  await page.goto(url + "/?" + new URLSearchParams({ tenant, evidence: "case", id: caseID }));
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByText("Closure reports", { exact: true }).click();
  const exportDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download case evidence ZIP", exact: true }).click();
  const bundle = await exportDownload;
  assert.equal(bundle.suggestedFilename(), "omnitrix-case-" + caseID + ".zip");
  const zipFile = await bundle.path();
  const readZIP = async (entry) => (await run("unzip", ["-p", zipFile, entry], { encoding: "buffer" })).stdout;
  const manifest = JSON.parse(await readZIP("manifest.json"));
  const [bundled] = manifest.artifacts;
  assert.equal(manifest.case_id, caseID);
  assert.equal(manifest.workspace, tenant);
  assert.equal(manifest.closure_revision, historyCheck[0].case_revision);
  assert.equal(bundled.filename, filename);
  assert.equal(bundled.sha256, digest);
  assert.equal(bundled.path, "artifacts/" + artifact.id + ".bin");
  assert.deepEqual(await readZIP(bundled.path), content);

  const releasedClosure = JSON.parse(await readZIP("closure-report.json"));
  assert.equal(releasedClosure.report.findings, historyCheck[0].report.findings);
  assert.equal(releasedClosure.evidence.find(({ kind }) => kind === "artifact").href, bundled.path);
  const custodyExport = JSON.parse(await readZIP("custody.json"));
  assert(custodyExport.some(({ action, artifact_id }) => action === "evidence.artifact_uploaded" && artifact_id === artifact.id));
  assert(custodyExport.some(({ action }) => action === "evidence.artifact_released"));
  const checksums = (await readZIP("SHA256SUMS")).toString("utf8").trim().split("\n");
  assert.equal(checksums.length, 4);
  for (const line of checksums) {
    const [checksum, entry] = line.split("  ");
    assert.equal(createHash("sha256").update(await readZIP(entry)).digest("hex"), checksum);
  }
  const verify = (file, publicKey = evidenceVerification.publicKey, issuer = evidenceVerification.issuer) =>
    run(evidenceVerification.binary, ["--public-key", publicKey, "--issuer", issuer, file]);
  const verifiedManifest = JSON.parse((await verify(zipFile)).stdout);
  assert.equal(verifiedManifest.issuer, evidenceVerification.issuer);
  assert.equal(verifiedManifest.exported_by, "user:browser-analyst");
  assert.equal(verifiedManifest.export_id, manifest.export_id);
  assert.match(verifiedManifest.signing_key_id, /^[a-f0-9]{64}$/);
  await assert.rejects(verify(zipFile, evidenceVerification.untrustedKey), /signature does not match/);
  await assert.rejects(verify(zipFile, evidenceVerification.publicKey, "different.issuer"), /issuer/);

  const tampered = join(evidenceVerification.temp, "tampered-evidence.zip");
  const rewrite = `
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as source, zipfile.ZipFile(sys.argv[2], "w") as target:
    for entry in source.infolist():
        data = source.read(entry)
        if entry.filename == "custody.json":
            assert b"user:" in data
            data = data.replace(b"user:", b"User:", 1)
        target.writestr(entry, data)
`;
  await run("python3", ["-c", rewrite, zipFile, tampered]);
  await assert.rejects(verify(tampered), /member SHA-256.*does not match/);
  const exportedCustody = (await (await api(artifactPath + "/custody")).json()).items;
  assert.equal(exportedCustody[0].action, "evidence.artifact_exported");
  const packageDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download auditor package", exact: true }).click();
  const firstPackage = await packageDownload;
  assert.equal(firstPackage.suggestedFilename(), "omnitrix-auditor-package.json");
  const trustPath = "/evidence-signing-keys";
  await page.getByText("Individual trust files", { exact: true }).click();
  const oldTrustDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download evidence verification keys", exact: true }).click();
  const oldTrustFile = await (await oldTrustDownload).path();
  const fingerprint = (data) => createHash("sha256").update(data).digest("hex");
  const revocationPath = "/trust-signing-revocations";
  const initialRevocations = await api(revocationPath);
  assert.equal(initialRevocations.status, 200);
  const revocationFile = join(evidenceVerification.temp, "trust-revocations.json");
  await writeFile(revocationFile, Buffer.from(await initialRevocations.arrayBuffer()));
  const initialListDigest = initialRevocations.headers.get("X-Omnitrix-Trust-Revocations-SHA256");
  assert.equal(initialListDigest, fingerprint(await readFile(revocationFile)));
  const verifyTrusted = async (file, trustFile, currentDigest, root = evidenceVerification.trustPublicKey,
    list = { file: revocationFile, digest: initialListDigest, signer: evidenceVerification.trustPublicKey }) => run(evidenceVerification.binary,
    ["--key-bundle", trustFile, "--bundle-signing-key", root,
      "--current-bundle-sha256", currentDigest ?? fingerprint(await readFile(trustFile)),
      "--bundle-revocations", list.file, "--current-revocations-sha256", list.digest,
      "--revocation-signing-key", list.signer, "--issuer", evidenceVerification.issuer, file]);
  const payloadOf = (data) => JSON.parse(Buffer.from(JSON.parse(data).payload, "base64"));

  const verifyPackage = (file, packageFile, digest, pinnedKey, ...options) => run(evidenceVerification.binary,
    ["--auditor-package", packageFile, "--bundle-signing-key", pinnedKey,
      "--current-package-sha256", digest, "--issuer", evidenceVerification.issuer, ...options, file]);
  const handoff = page.getByRole("region", { name: "Audit handoff", exact: true });
  const verifierName = "omnitrix-offline-verifier.html";
  const verifierLinks = [
    ["Download offline verifier", verifierName],
    ["Download verifier SHA-256", verifierName + ".sha256"],
    ["Download verifier signature", verifierName + ".sha256.sig"],
  ];
  const releaseDir = join(evidenceVerification.temp, "signed-verifier");
  await mkdir(releaseDir);
  await handoff.getByText("Download and verify the offline verifier", { exact: true }).click();
  for (const [label, filename] of verifierLinks) {
    const downloaded = page.waitForEvent("download");
    await handoff.getByRole("link", { name: label, exact: true }).click();
    const file = await downloaded;
    assert.equal(file.suggestedFilename(), filename);
    await file.saveAs(join(releaseDir, filename));
  }
  const verifyReleaseSignature = (publicKey) => run("openssl", [
    "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", publicKey,
    "-in", verifierName + ".sha256", "-sigfile", verifierName + ".sha256.sig",
  ], { cwd: releaseDir });
  const verifyReleaseChecksum = () => run("sha256sum", ["--check", "--strict", verifierName + ".sha256"], { cwd: releaseDir });
  await verifyReleaseSignature(evidenceVerification.trustPublicKey);
  await verifyReleaseChecksum();
  const firstReleaseSHA = fingerprint(await readFile(join(releaseDir, verifierName)));
  await handoff.getByText(firstReleaseSHA, { exact: true }).waitFor();
  const initialPackagePath = await firstPackage.path();
  const downloadedFingerprint = fingerprint(await readFile(initialPackagePath));
  const initialReceipt = (await verifyPackage(zipFile, initialPackagePath,
    downloadedFingerprint, evidenceVerification.trustPublicKey, "--receipt")).stdout;
  const receiptInput = handoff.getByLabel("Choose verification receipt", { exact: true });
  const verificationCommand = handoff.locator('pre[aria-label="Offline verification command"]');
  await verificationCommand.getByText(new RegExp("--current-package-sha256 " + downloadedFingerprint)).waitFor();
  assert((await verificationCommand.textContent()).includes("--receipt omnitrix-case-" + caseID));
  await receiptInput.setInputFiles({ name: "invalid.json", mimeType: "application/json", buffer: Buffer.from("{") });
  await handoff.getByRole("alert").getByText("The receipt is not valid JSON.", { exact: true }).waitFor();
  await receiptInput.setInputFiles({ name: "verification-receipt.json", mimeType: "application/json", buffer: Buffer.from(initialReceipt) });
  const receiptPreview = handoff.getByRole("region", { name: "Receipt preview", exact: true });
  await receiptPreview.getByText("Receipt reports verified", { exact: true }).waitFor();
  await receiptPreview.getByText("Receipt fingerprint matches this download.", { exact: true }).waitFor();
  await receiptPreview.getByText(verifiedManifest.export_id, { exact: true }).waitFor();

  const desktopViewport = page.viewportSize();
  if (desktopViewport) {
    await page.setViewportSize({ width: 390, height: 844 });
    assert(await handoff.evaluate((element) => element.scrollWidth <= element.clientWidth),
      "Audit handoff should fit a narrow viewport");
    await page.setViewportSize(desktopViewport);
  }
  console.log("Audit frontend passed: package download, offline command, local receipt preview, validation, and mobile layout");
  await verifyTrusted(zipFile, oldTrustFile);

  const replacementURL = await evidenceVerification.rotate(verifiedManifest.signing_key_id);
  const fromReplacement = (path, subject = "browser-analyst") =>
    fetch(replacementURL + "/api/v1/tenants/" + tenant + path, {
      headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": subject },
    });
  assert.equal((await api(casePath + "/evidence-export")).status, 503, "The old replica cannot sign");
  assert.equal((await fromReplacement(trustPath, "foreign-only")).status, 403);
  const newTrust = await fromReplacement(trustPath);
  assert.equal(newTrust.status, 200);
  const trust = Buffer.from(await newTrust.arrayBuffer());
  assert.equal(newTrust.headers.get("X-Omnitrix-Trust-Bundle-SHA256"), fingerprint(trust));
  assert.equal(payloadOf(trust).keys.length, 2);
  const trustFile = join(evidenceVerification.temp, "trusted-keys.json");
  await writeFile(trustFile, trust);
  const newExport = await fromReplacement(casePath + "/evidence-export");
  assert.equal(newExport.status, 200);
  const newZIP = join(evidenceVerification.temp, "rotated-evidence.zip");
  await writeFile(newZIP, Buffer.from(await newExport.arrayBuffer()));
  const previous = JSON.parse((await verifyTrusted(zipFile, trustFile)).stdout);
  const rotated = JSON.parse((await verifyTrusted(newZIP, trustFile)).stdout);
  assert.equal(previous.signing_key_id, verifiedManifest.signing_key_id);
  assert.notEqual(rotated.signing_key_id, previous.signing_key_id);
  await assert.rejects(verifyTrusted(newZIP, oldTrustFile), /absent from the trusted key bundle/);
  await assert.rejects(verifyTrusted(tampered, trustFile), /member SHA-256.*does not match/);
  await evidenceVerification.revoke(previous.signing_key_id, rotated.signing_key_id);
  const refreshedTrust = await fromReplacement(trustPath);
  assert.equal(refreshedTrust.status, 200);
  const refreshed = Buffer.from(await refreshedTrust.arrayBuffer());
  assert.deepEqual(payloadOf(refreshed).keys.map(({ id }) => id), [rotated.signing_key_id]);
  const refreshedTrustFile = join(evidenceVerification.temp, "trusted-keys-after-revocation.json");
  await writeFile(refreshedTrustFile, refreshed);
  await assert.rejects(verifyTrusted(zipFile, refreshedTrustFile), /absent from the trusted key bundle/);
  await verifyTrusted(newZIP, refreshedTrustFile);
  const currentDigest = refreshedTrust.headers.get("X-Omnitrix-Trust-Bundle-SHA256");
  assert.equal(currentDigest, fingerprint(refreshed));
  await assert.rejects(verifyTrusted(zipFile, trustFile, currentDigest), /superseded/);
  await verifyTrusted(newZIP, refreshedTrustFile, currentDigest);

  const modifiedEnvelope = JSON.parse(refreshed);
  const modifiedPayload = { ...payloadOf(refreshed), issuer: "changed.example" };
  modifiedEnvelope.payload = Buffer.from(JSON.stringify(modifiedPayload)).toString("base64");
  const tamperedTrustFile = join(evidenceVerification.temp, "tampered-trust.json");
  await writeFile(tamperedTrustFile, JSON.stringify(modifiedEnvelope));
  await assert.rejects(verifyTrusted(newZIP, tamperedTrustFile), /trust bundle signature does not match/);

  const expiredPayload = Buffer.from(JSON.stringify({ ...payloadOf(refreshed),
    issued_at: new Date(Date.now() - 48 * 3600000).toISOString(),
    expires_at: new Date(Date.now() - 24 * 3600000).toISOString(),
  }));
  const expiredEnvelope = { payload: expiredPayload.toString("base64"),
    signature: sign(null, Buffer.concat([Buffer.from("Omnitrix auditor trust bundle v2\0"), expiredPayload]),
      evidenceVerification.trustPrivateKey).toString("base64") };
  const expiredTrustFile = join(evidenceVerification.temp, "expired-trust.json");
  await writeFile(expiredTrustFile, JSON.stringify(expiredEnvelope));
  await assert.rejects(verifyTrusted(newZIP, expiredTrustFile), /trust bundle is expired/);
  console.log("Trust bundle verification passed offline: current accepted; tampered, expired and superseded rejected");
  const priorTrustKeyID = refreshedTrust.headers.get("X-Omnitrix-Trust-Signing-Key-ID");
  assert.match(priorTrustKeyID, /^[a-f0-9]{64}$/);
  const newRoot = await evidenceVerification.rotateTrust(priorTrustKeyID);
  assert.equal((await fromReplacement(trustPath)).status, 503, "A stale replica cannot issue trust bundles");
  assert.equal((await fromReplacement(casePath + "/evidence-export")).status, 200, "Evidence signing is independent");
  assert.equal((await api(revocationPath)).status, 503, "A stale replica cannot sign revocation lists");
  const fromNewRoot = (path) => fetch(newRoot.replacementURL + "/api/v1/tenants/" + tenant + path, {
    headers: { "X-Omnitrix-Proxy-Secret": secret, "X-Omnitrix-Subject": "browser-analyst" },
  });
  const reissued = await fromNewRoot(trustPath);
  assert.equal(reissued.status, 200);
  assert.equal(reissued.headers.get("X-Omnitrix-Trust-Signing-Key-ID"), newRoot.newKeyID);
  const reissuedFile = join(evidenceVerification.temp, "new-root-trust.json");
  await writeFile(reissuedFile, Buffer.from(await reissued.arrayBuffer()));
  const reissuedDigest = reissued.headers.get("X-Omnitrix-Trust-Bundle-SHA256");
  await verifyTrusted(newZIP, reissuedFile, reissuedDigest, newRoot.replacementPublic);
  await assert.rejects(verifyTrusted(newZIP, refreshedTrustFile, currentDigest, newRoot.replacementPublic),
    /trust bundle signature does not match/);
  await assert.rejects(verifyTrusted(newZIP, reissuedFile, reissuedDigest), /trust bundle signature does not match/);
  console.log("Trust key rotation passed: new auditor pin verifies the existing export and rejects the retired signing key");
  async function downloadList(filename) {
    const response = await fromNewRoot(revocationPath);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("X-Omnitrix-Trust-Signing-Key-ID"), newRoot.newKeyID);
    const bytes = Buffer.from(await response.arrayBuffer());
    const digest = response.headers.get("X-Omnitrix-Trust-Revocations-SHA256");
    assert.equal(digest, fingerprint(bytes));
    const file = join(evidenceVerification.temp, filename);
    await writeFile(file, bytes);
    return { file, digest, signer: newRoot.replacementPublic, bytes };
  }
  const packagePath = "/auditor-package";
  assert.equal((await api(packagePath, undefined, "foreign-only")).status, 403);
  assert.equal((await api(packagePath)).status, 503, "A stale replica cannot issue auditor packages");
  const priorPackageResponse = await fromNewRoot(packagePath);
  assert.equal(priorPackageResponse.status, 200);
  const beforeRevocationPackage = join(evidenceVerification.temp, "auditor-package-before-revocation.json");
  await writeFile(beforeRevocationPackage, Buffer.from(await priorPackageResponse.arrayBuffer()));
  const priorList = await downloadList("trust-revocations-before-update.json");
  await verifyTrusted(newZIP, reissuedFile, reissuedDigest, newRoot.replacementPublic, priorList);
  await evidenceVerification.revokeTrust(priorTrustKeyID, newRoot.newKeyID);
  const currentList = await downloadList("trust-revocations-after-update.json");
  assert.deepEqual(payloadOf(currentList.bytes).revoked_key_ids, [priorTrustKeyID]);
  await assert.rejects(
    verifyTrusted(newZIP, refreshedTrustFile, currentDigest, evidenceVerification.trustPublicKey, currentList),
    /trust-bundle signing key is revoked/);
  await verifyTrusted(newZIP, reissuedFile, reissuedDigest, newRoot.replacementPublic, currentList);
  await assert.rejects(
    verifyTrusted(newZIP, reissuedFile, reissuedDigest, newRoot.replacementPublic, { ...priorList, digest: currentList.digest }),
    /trust revocation list.*superseded/);

  const tamperedList = JSON.parse(currentList.bytes);
  tamperedList.payload = Buffer.from(JSON.stringify({ ...payloadOf(currentList.bytes), revoked_key_ids: [] })).toString("base64");
  const badListFile = join(evidenceVerification.temp, "tampered-revocations.json");
  const badListBytes = JSON.stringify(tamperedList);
  await writeFile(badListFile, badListBytes);
  await assert.rejects(verifyTrusted(newZIP, reissuedFile, reissuedDigest, newRoot.replacementPublic,
    { ...currentList, file: badListFile, digest: fingerprint(badListBytes) }), /trust revocation list signature/);

  const now = Date.now();
  const expiredListPayload = Buffer.from(JSON.stringify({ ...payloadOf(await readFile(revocationFile)),
    issued_at: new Date(now - 48 * 3600000).toISOString(),
    expires_at: new Date(now - 24 * 3600000).toISOString(),
  }));
  const expiredList = JSON.stringify({
    payload: expiredListPayload.toString("base64"),
    signature: sign(null, Buffer.concat([Buffer.from("Omnitrix trust key revocation list v2\0"), expiredListPayload]),
      evidenceVerification.trustPrivateKey).toString("base64"),
  });
  const expiredListFile = join(evidenceVerification.temp, "expired-revocations.json");
  await writeFile(expiredListFile, expiredList);
  await assert.rejects(verifyTrusted(newZIP, refreshedTrustFile, currentDigest, evidenceVerification.trustPublicKey,
    { file: expiredListFile, digest: fingerprint(expiredList), signer: evidenceVerification.trustPublicKey }),
  /trust revocation list is expired/);
  console.log("Signed revocation lists passed offline: current accepted; tampered, expired and superseded rejected");
  const packageResponse = await fromNewRoot(packagePath);
  assert.equal(packageResponse.status, 200);
  const packageBytes = Buffer.from(await packageResponse.arrayBuffer());
  const packageFingerprint = packageResponse.headers.get("X-Omnitrix-Auditor-Package-SHA256");
  assert.equal(packageFingerprint, fingerprint(packageBytes));
  const currentPackageFile = join(evidenceVerification.temp, "auditor-package-current.json");
  await writeFile(currentPackageFile, packageBytes);
  const included = JSON.parse(packageBytes);
  const includedBundle = Buffer.from(included.trust_bundle, "base64");
  const includedList = Buffer.from(included.revocation_list, "base64");
  assert.equal(included.trust_bundle_sha256, fingerprint(includedBundle));
  assert.equal(included.revocation_list_sha256, fingerprint(includedList));
  assert.deepEqual(payloadOf(includedList).revoked_key_ids, [priorTrustKeyID]);
  assert.equal(payloadOf(includedBundle).issued_at, payloadOf(includedList).issued_at);
  const packagedManifest = JSON.parse((await verifyPackage(newZIP, currentPackageFile, packageFingerprint, newRoot.replacementPublic)).stdout);
  assert.equal(packagedManifest.export_id, rotated.export_id);
  const receipt = JSON.parse((await verifyPackage(newZIP, currentPackageFile, packageFingerprint, newRoot.replacementPublic, "--receipt")).stdout);
  assert.deepEqual(receipt, {
    export_id: rotated.export_id,
    auditor_package_sha256: packageFingerprint,
    signing_key_id: rotated.signing_key_id,
    result: "verified",
  });
  const staleDigest = fingerprint(await readFile(beforeRevocationPackage));
  const expectFailureReceipt = (digest, message) => (err) => {
    assert.equal(err.code, 1);
    assert.match(err.stderr, message);
    assert.deepEqual(JSON.parse(err.stdout), {
      export_id: null, auditor_package_sha256: digest, signing_key_id: null, result: "failed",
    });
    return true;
  };
  await assert.rejects(verifyPackage(newZIP, beforeRevocationPackage, packageFingerprint, newRoot.replacementPublic, "--receipt"),
    expectFailureReceipt(staleDigest, /package.*superseded/));
  await assert.rejects(verifyPackage(zipFile, currentPackageFile, packageFingerprint, newRoot.replacementPublic, "--receipt"),
    expectFailureReceipt(packageFingerprint, /absent from the trusted key bundle/));
  console.log("Offline verification receipts passed: successful and rejected exports emitted JSON with the expected exit status");

  await assert.rejects(verifyPackage(newZIP, beforeRevocationPackage, packageFingerprint, newRoot.replacementPublic), /package.*superseded/);
  await assert.rejects(verifyPackage(newZIP, currentPackageFile, packageFingerprint, evidenceVerification.trustPublicKey), /revocation list signature/);
  await assert.rejects(verifyPackage(zipFile, currentPackageFile, packageFingerprint, newRoot.replacementPublic), /absent from the trusted key bundle/);
  const damagedPackage = Buffer.from(JSON.stringify({ ...included, trust_bundle_sha256: "0".repeat(64) }));
  const damagedPackageFile = join(evidenceVerification.temp, "auditor-package-damaged.json");
  await writeFile(damagedPackageFile, damagedPackage);
  await assert.rejects(verifyPackage(newZIP, damagedPackageFile, fingerprint(damagedPackage), newRoot.replacementPublic), /trust bundle.*fingerprint/);
  console.log("Auditor package passed: downloaded both signed files, verified a case export offline with one command, and rejected stale or inconsistent inputs");
  const tamperedCurrentZIP = join(evidenceVerification.temp, "tampered-current-evidence.zip");
  await run("python3", ["-c", rewrite, newZIP, tamperedCurrentZIP]);
  // Observe both failures so cleanup cannot mask a failed link click.
  const [offline] = await Promise.all([
    page.context().waitForEvent("page", { timeout: 30000 }),
    handoff.getByRole("link", { name: "Open offline verifier", exact: true }).click({ timeout: 30000 }),
  ]);
  const browserContext = page.context();
  try {
    await offline.getByText("Ready for offline verification", { exact: true }).waitFor();
    await browserContext.setOffline(true);
    const requests = [];
    offline.on("request", (request) => {
      if (/^(https?|wss?):/.test(request.url())) requests.push(request.url());
    });
    await offline.getByLabel(/Case evidence ZIP/).setInputFiles(newZIP);
    await offline.getByLabel(/Auditor package/).setInputFiles(currentPackageFile);
    await offline.getByLabel(/Trusted public key/).setInputFiles(newRoot.replacementPublic);
    await offline.getByLabel("Expected issuer", { exact: true }).fill(evidenceVerification.issuer);
    await offline.getByLabel("Current auditor package SHA-256", { exact: true }).fill(packageFingerprint);
    await offline.getByRole("button", { name: "Verify case evidence", exact: true }).click();
    await offline.getByRole("heading", { name: "Case evidence verified", exact: true }).waitFor();
    const receiptDownload = offline.waitForEvent("download");
    await offline.getByRole("button", { name: "Download JSON receipt", exact: true }).click();
    const browserReceipt = await receiptDownload;
    assert.equal(browserReceipt.suggestedFilename(), "verification-receipt.json");
    assert.deepEqual(JSON.parse(await readFile(await browserReceipt.path())), receipt);

    await offline.getByLabel(/Case evidence ZIP/).setInputFiles(tamperedCurrentZIP);
    await offline.getByRole("button", { name: "Verify case evidence", exact: true }).click();
    await offline.getByRole("alert").getByText(/member SHA-256 or byte count does not match/).waitFor();
    const failedDownload = offline.waitForEvent("download");
    await offline.getByRole("button", { name: "Download JSON receipt", exact: true }).click();
    assert.deepEqual(JSON.parse(await readFile(await (await failedDownload).path())), {
      export_id: null, auditor_package_sha256: packageFingerprint, signing_key_id: null, result: "failed",
    });

    await offline.getByLabel(/Case evidence ZIP/).setInputFiles(newZIP);
    await offline.getByLabel(/Auditor package/).setInputFiles(beforeRevocationPackage);
    await offline.getByRole("button", { name: "Verify case evidence", exact: true }).click();
    await offline.getByRole("alert").getByText(/package.*superseded/).waitFor();
    assert.deepEqual(requests, [], "Local verification must not make network requests");
  } finally {
    await browserContext.setOffline(false);
    await offline.close();
  }
  console.log("Browser offline verifier passed: no network, valid ZIP and matching CLI receipt, tampered ZIP, and stale trust package");
  const verifierEndpoint = "/offline-verifier/" + verifierName;
  assert.equal((await fetch(url + verifierEndpoint + ".sha256.sig")).status, 503,
    "A replica using a retired trust signing key cannot distribute the old signature");
  for (const [, filename] of verifierLinks) {
    const response = await fetch(newRoot.replacementURL + "/offline-verifier/" + filename);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("X-Omnitrix-Trust-Signing-Key-ID"), newRoot.newKeyID);
    await writeFile(join(releaseDir, filename), Buffer.from(await response.arrayBuffer()));
  }
  await verifyReleaseSignature(newRoot.replacementPublic);
  const signatureRejected = (err) => err.code === 1 && /Signature Verification Failure/i.test(err.stdout + err.stderr);
  await assert.rejects(verifyReleaseSignature(evidenceVerification.trustPublicKey), signatureRejected);
  await verifyReleaseChecksum();
  const downloadedPath = join(releaseDir, verifierName);
  const releaseHTML = await readFile(downloadedPath);
  await writeFile(downloadedPath, Buffer.concat([releaseHTML, Buffer.from("\n")]));
  await assert.rejects(verifyReleaseChecksum(), (err) => err.code === 1 && /FAILED/.test(err.stdout));
  await writeFile(downloadedPath, releaseHTML);
  const checksumPath = join(releaseDir, verifierName + ".sha256");
  const releaseChecksum = await readFile(checksumPath);
  const changedChecksum = Buffer.from(releaseChecksum);
  changedChecksum[0] = changedChecksum[0] === 48 ? 49 : 48;
  await writeFile(checksumPath, changedChecksum);
  await assert.rejects(verifyReleaseSignature(newRoot.replacementPublic), signatureRejected);
  await writeFile(checksumPath, releaseChecksum);
  await verifyReleaseSignature(newRoot.replacementPublic);
  await verifyReleaseChecksum();
  console.log("Verifier authenticity passed: signed download accepted, modified HTML and modified checksum rejected");

  const disconnected = await browserContext.browser().newContext({ offline: true });
  try {
    const attempts = [];
    disconnected.on("request", (request) => {
      if (/^(https?|wss?):/.test(request.url())) attempts.push(request.url());
    });
    const standalone = await disconnected.newPage();
    await standalone.goto(pathToFileURL(downloadedPath).href);
    await standalone.getByText("Ready for offline verification", { exact: true }).waitFor();
    assert(standalone.url().startsWith("file:"));
    await standalone.getByLabel(/Case evidence ZIP/).setInputFiles(newZIP);
    await standalone.getByLabel(/Auditor package/).setInputFiles(currentPackageFile);
    await standalone.getByLabel(/Trusted public key/).setInputFiles(newRoot.replacementPublic);
    await standalone.getByLabel("Expected issuer", { exact: true }).fill(evidenceVerification.issuer);
    await standalone.getByLabel("Current auditor package SHA-256", { exact: true }).fill(packageFingerprint);
    await standalone.getByRole("button", { name: "Verify case evidence", exact: true }).click();
    await standalone.getByRole("heading", { name: "Case evidence verified", exact: true }).waitFor();
    const localReceiptDownload = standalone.waitForEvent("download");
    await standalone.getByRole("button", { name: "Download JSON receipt", exact: true }).click();
    const localReceipt = await localReceiptDownload;
    assert.equal(localReceipt.suggestedFilename(), "verification-receipt.json");
    assert.deepEqual(JSON.parse(await readFile(await localReceipt.path())), receipt);

    await standalone.getByLabel(/Case evidence ZIP/).setInputFiles(tamperedCurrentZIP);
    await standalone.getByRole("button", { name: "Verify case evidence", exact: true }).click();
    await standalone.getByRole("alert").getByText(/member SHA-256 or byte count does not match/).waitFor();
    assert.deepEqual(attempts, [], "A cold standalone verifier must not attempt network requests");
  } finally {
    await disconnected.close();
  }
  console.log("Downloadable verifier passed: opened local HTML in a fresh offline browser, verified a case ZIP, downloaded the matching JSON receipt, and rejected tampering");
  const report = await api("/compliance/reports", { framework: "soc2", days: 1 });
  assert.equal(report.status, 200);
  const audit = (await report.json()).sections.flatMap((section) => section.evidence);
  assert(audit.some(({ label }) => label === "case.task_completed"));
  assert(audit.some(({ label }) => label === "case.closure_report_saved"));
  assert(audit.some(({ label }) => label === "evidence.artifact_released"));
  assert(audit.some(({ label }) => label === "case.evidence_export_released"));
  const rotation = audit.find(({ label }) => label === "evidence.signing_key_rotated");
  assert(rotation);
  assert.equal(audit.filter(({ label }) => label === "evidence.trust_key_rotated").length, 1);
  assert.equal(audit.filter(({ label }) => label === "evidence.trust_key_revoked").length, 1);
  assert.equal(audit.filter(({ label }) => label === "evidence.signing_key_revoked").length, 1);
  console.log("Evidence revocation passed: the refreshed trust bundle rejected the revoked key offline and accepted the active key");
  console.log("Evidence signing rotation passed: old and new exports validated offline, stale replica blocked, and workspace audit recorded");
  console.log("Case tasks passed: assignment and handoff, completion and reopening, verified forensic upload and download, custody history, structured closure, retained evidence, and signed offline verification");
}
