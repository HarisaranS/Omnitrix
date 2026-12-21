# Case activity timeline

Apply [016_case_activity.sql](../db/016_case_activity.sql) and [017_case_activity_audit_index.sql](../db/017_case_activity_audit_index.sql) before upgrading the application. Run migration 017 outside an enclosing transaction so PostgreSQL can build the audit index concurrently.

Open a case and expand **Activity timeline**. The feed shows newest activity first, with older entries available by pagination. It brings together the opening alert and event, analyst and disposition notes, assignments and handoffs, SLA escalation, playbook lifecycle changes, and Slack and Jira delivery transitions. A successful Jira delivery includes the issue link. Playbook entries include the run reference, so repeated runs can be distinguished.

Analysts with case write access can append notes and link existing evidence using a workspace link or record UUID. Use **Permanent alert link** or **Permanent event link** in the corresponding detail view. Links are checked in the case's tenant. The opening alert and event are linked automatically, and supplemental links are deduplicated. Existing case disposition and approval workflows still control case state. Notes and links are append-only case evidence, including on a closed case.

The timeline requires case read access. Event and alert references also require the permissions to read those records. External delivery activity is visible to direct analysts with case coordination access. The feed uses the existing case, handoff, playbook, and audit records so earlier activity appears where recorded. Existing cases with an older disposition note show its latest stored text. Changes made after this migration preserve note snapshots.

## Investigation tasks

Apply [migration 034](../db/034_case_tasks.sql) to add the **Investigation tasks** checklist. Analysts can create and edit tasks, complete them, and reopen them. Analysts with case coordination access can assign tasks to direct workspace analysts. Revision checks protect changes made by other analysts. Task actions record the actor and a task snapshot in the timeline and appear as audit evidence in compliance exports. Teams can maintain up to 64 tasks per case.

The checklist tracks investigative work independently of disposition. The case timeline, graph, and Copilot summary use persisted detection-sequence evidence even after identity or device alias mappings change.

## Structured closure reports

Apply [migration 035](../db/035_case_closure_reports.sql). Select a resolved disposition and enable **File a closure report**. Enter findings and actions taken, with optional impact, root cause, and follow-up. The disposition and report save together. Omnitrix snapshots up to 100 existing case evidence links, including the opening alert, triggering event, explicit links, and sequence events. Readers see only links permitted by their workspace scopes.

Open **Closure reports** to review the filed revisions. Reopening or closing a case again preserves previous reports and their event links. Each filing also appears in the case timeline and compliance audit evidence. Existing case disposition clients and Jira sync can continue to update state through their current workflows.

## Forensic evidence

Apply [migration 036](../db/036_case_artifacts.sql). From **Forensic evidence** on a case, upload a file and optionally record where and how it was acquired. The browser sends a SHA-256 checksum and the server checks it before committing the file. The file, checksum, size, uploader, timestamp, and acquisition note are retained in PostgreSQL with tenant row isolation. The application database role can insert and read artifacts. Files are immutable through the application.

Case and event read scopes are required to access evidence. Uploads also require case write access. Each file is limited to 4 MiB, each case to 32 files, and the workspace to 64 MiB of artifacts. The API accepts raw bytes with a filename and checksum in the evidence headers. Use a stable upload UUID when retrying. Store PostgreSQL on encrypted volumes and use the encrypted backup workflow for artifact contents as well as case records.

Downloads are verified against the stored digest and served as attachments. **Custody history** records uploads, verified releases, and failed integrity checks with the actor and time. A release records that the server verified the bytes before sending them. The audit archive can retain those records externally when configured. New closure reports include evidence uploaded before filing. Existing report revisions preserve their original links.

## Case evidence export

From **Closure reports**, select **Download case evidence ZIP**. The bundle contains the latest filed closure report, all forensic uploads associated with the case at export time, their custody history, a manifest, and `SHA256SUMS`. The manifest identifies the current case status, the report revision, and the snapshot time. The closure report preserves its original links. Forensic links resolve to paths in the ZIP, and alert and event links are relative to the Omnitrix origin. Original filenames and acquisition notes are in the manifest, while ZIP entry names use artifact IDs.

The server checks every file against its stored SHA-256 before releasing any bytes, and records the export in case and artifact custody history. ZIPs are staged with owner-only permissions in the server temp directory and removed after the request. The enclosed history describes the snapshot before that release. A file that fails validation blocks the entire bundle and generates an integrity audit entry. Case, alert, and event read scopes are required. The export supports up to 10,000 custody entries and reports an error if history exceeds that limit.

### Signing configuration and offline verification

New exports use an Ed25519 signature over the exact `manifest.json` bytes. The manifest records the deployment issuer, a signing key fingerprint, the authenticated export actor, and the SHA-256 digest and byte count of every payload and report. The server records the issuer, key fingerprint and manifest digest with the export audit entry.

Set `OMNITRIX_EVIDENCE_ISSUER` to a stable deployment identifier and `OMNITRIX_EVIDENCE_SIGNING_KEY_FILE` to an owner-only Ed25519 PKCS #8 PEM file readable by the API process. Mount the file read-only on each API node using the same issuer and key. Provision keys outside the repository and keep the private key on the issuing deployment. For a deployment that uses OpenSSL:

```sh
umask 077
openssl genpkey -algorithm ED25519 -out evidence-signing.pem
openssl pkey -in evidence-signing.pem -pubout -out evidence-public.pem
```

For the production Compose profile, pass those settings through a site-specific override and mount the private key into the API services. Workers do not need the key. Signed export availability requires both settings. Apply [migration 037](../db/037_evidence_signing_rotation.sql) and start the upgraded API with the existing private key to register it before the first rotation. Keep the issuer stable across rotations.

1. Generate a new owner-only private key and mount it at the configured key path on the replacement API instances.
2. Set `OMNITRIX_EVIDENCE_PREVIOUS_KEY_ID` to the current key fingerprint from a verified export and `OMNITRIX_EVIDENCE_ROTATION_REASON` to the change record or reason. Roll out the replacement API instances with these settings. The first one to activate the key commits the public key and audit records atomically. Other instances with the same new key can start without recording another rotation.
3. Drain any instances with the retired key and remove the rotation settings from the deployment configuration. Retired instances reject new evidence exports. For uninterrupted downloads during rollout, route export traffic to the replacement instances as they become ready. Upgrade all API nodes to this release before rotating so they all enforce the active-key check.
4. Publish a fresh auditor trust bundle and its fingerprint after each rotation. The archive's signature identifies which trusted key to use.

PostgreSQL retains the issuer, previous and new fingerprints, activation time and reason in append-only `omnitrix.evidence_signing_history`. Workspace audit entries also record the rotation. Back up the registry alongside case data. Keys retired before deploying this feature can still be verified with their separately retained public PEM. Routine rotation preserves trust in the prior key.

### Revoke a retired signing key

Apply [migration 038](../db/038_evidence_signing_revocation.sql) and upgrade every API instance that serves trust bundles before revoking a key. If the affected key is active, rotate to a new key first so evidence exports remain available. Configure one or more API instances with `OMNITRIX_EVIDENCE_REVOKE_KEY_ID` set to the retired fingerprint and `OMNITRIX_EVIDENCE_REVOCATION_REASON` set to the reason or incident reference. Start those instances, confirm `evidence.signing_key_revoked` in the workspace audit history, and remove the one-time settings. Idempotent restarts preserve the first reason and timestamp. The deployment registry retains revocations in `omnitrix.evidence_signing_revocations`.

Download and distribute a fresh trust bundle. It omits the revoked key, so the offline verifier rejects any export signed by it regardless of when it was created. Auditors must replace older copies and stop using standalone PEM files for revoked keys. Offline verification relies on the trust material supplied to it. If a database restore predates a revocation, reapply the revocation from the incident record before serving trust bundles.

### Issue and verify a signed auditor trust bundle

Generate a dedicated Ed25519 key pair for signing trust bundles. Mount the owner-only private key read-only on each bundle-serving API node, using `OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE`. Use the same key on each replica and keep it separate from all evidence export signing keys. Pin its public PEM and the expected issuer through a trusted channel.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out trust-bundle-signing.pem
openssl pkey -in trust-bundle-signing.pem -pubout -out trust-bundle-public.pem
```

Download **Download evidence verification keys** from a case's closure reports. The authenticated response supplies the exact file's SHA-256 in `X-Omnitrix-Trust-Bundle-SHA256`. An operator can also run `sha256sum` on their authenticated download. Publish the fingerprint as the current approved value through a trusted channel, separately from submitted evidence and trust bundle files. Publish a new fingerprint after rotation, revocation, or renewal. Auditors must source the current fingerprint from the issuer and use a correct system clock. A verifier without network access learns that a bundle was superseded only when provided the updated fingerprint.

The bundle expires 24 hours after the start of its UTC issue hour. Renew it before expiry. The verifier requires a signed bundle and the current fingerprint. Keep downloaded bytes intact because the fingerprint covers the entire file.

```sh
go build -o omnitrix-verify-evidence ./cmd/omnitrix-verify-evidence
./omnitrix-verify-evidence --key-bundle omnitrix-evidence-keys.json \
  --bundle-signing-key trust-bundle-public.pem \
  --current-bundle-sha256 "$EXPECTED_TRUST_BUNDLE_SHA256" \
  --bundle-revocations omnitrix-trust-revocations.json \
  --current-revocations-sha256 "$EXPECTED_TRUST_REVOCATIONS_SHA256" \
  --issuer soc.example.com omnitrix-case.zip
```

### Verify with one auditor package

Expand the case’s **Closure reports** and select **Download auditor package** in **Audit handoff**. The JSON download contains both signed trust inputs and their SHA-256 fingerprints. It preserves the signed bytes of each input. The authenticated response also provides the whole package fingerprint in `X-Omnitrix-Auditor-Package-SHA256`. An operator can compute the same value with `sha256sum` on their authenticated download.

Publish the current package fingerprint with the expected issuer and pinned public PEM through the trusted issuer channel. Supply the published fingerprint, rather than calculating it from an untrusted copy. Refresh the package and fingerprint after rotation, revocation, or renewal. Run the following command offline with the downloaded JSON, the independently trusted public PEM, and the case evidence ZIP:

```sh
./omnitrix-verify-evidence --auditor-package omnitrix-auditor-package.json \
  --bundle-signing-key trust-bundle-public.pem \
  --current-package-sha256 "$EXPECTED_AUDITOR_PACKAGE_SHA256" \
  --issuer soc.example.com omnitrix-case.zip
```

The command checks the package fingerprint, both inner fingerprints and signatures, both expiration windows, and revocation before verifying the case export. A successful run prints the authenticated case manifest without extracting files.

For a machine-readable receipt, add `--receipt` to the auditor package command and redirect stdout to a JSON file. A successful receipt has `result: "verified"` and records the authenticated `export_id`, `signing_key_id`, and the SHA-256 of the auditor package actually read. A verification failure emits `result: "failed"`, reports its reason on stderr, and exits nonzero. A failed receipt leaves the export and signing key IDs null, and leaves the package fingerprint null if verification did not read the package. The receipt records the local verifier’s result and carries no separate signature. In **Audit handoff**, preview that JSON with **Choose verification receipt**. The preview stays in the browser and displays the receipt’s reported result.

### Verify in a browser

In **Audit handoff**, expand **Download and verify the offline verifier**. Save the HTML, SHA-256 checksum, and detached signature in the same directory. The checksum is signed with the active trust signing key and covers the exact downloaded HTML. Obtain the current public PEM through your trusted issuer channel. Run both checks from that directory before opening the file:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey trust-bundle-public.pem \
  -in omnitrix-offline-verifier.html.sha256 \
  -sigfile omnitrix-offline-verifier.html.sha256.sig &&
sha256sum --check --strict omnitrix-offline-verifier.html.sha256
```

Open the HTML after both checks pass. The download embeds its WebAssembly runtime, so it starts without a connection or a prior visit to Omnitrix. Wait for **Ready for offline verification**. Select the case evidence ZIP, auditor package, and separately trusted public key PEM. Enter the expected issuer and the current package SHA-256 from the trusted issuer channel.

The download requires a configured deployment trust signing key. During a rolling upgrade or trust key rotation, obtain all three files from the same active release. A hash or signature mismatch requires a fresh download and a check of the currently pinned public key.

Select **Verify case evidence**, then **Download JSON receipt**. The browser runs the same evidence verifier as the command line and keeps the inputs in memory. It makes no network requests during verification and never extracts the ZIP. The browser needs WebAssembly and Web Worker support. **Open offline verifier** remains available for use in the console. Load that hosted page and wait for the ready status before disconnecting.

### Rotate the trust-bundle signing key

1. Apply [migration 039](../db/039_trust_signing_rotation.sql) and upgrade every bundle-serving API replica with the existing trust signing key mounted. The first upgraded instance registers that key in PostgreSQL. Keep the case evidence signing key in place during this rollout.
2. Generate a new dedicated key pair. Obtain the active fingerprint from `X-Omnitrix-Trust-Signing-Key-ID` on an authenticated bundle download. Mount the new private key and set `OMNITRIX_EVIDENCE_TRUST_PREVIOUS_KEY_ID` to that fingerprint and `OMNITRIX_EVIDENCE_TRUST_ROTATION_REASON` to the change record or reason. Roll out the replacement instances with these settings.
3. Confirm `evidence.trust_key_rotated` in the workspace audit history and verify the response header identifies the new key. Route bundle downloads to updated replicas, drain the stale ones, and remove the one-time settings. Stale upgraded replicas refuse bundle downloads, and startup rejects a retired key even when given the active fingerprint.
4. Publish the new public PEM and the current fingerprints for the signed bundle and revocation list through the trusted issuer channel. Auditors replace the pinned PEM and both current fingerprints together. With the new pin, the verifier rejects any bundle signed by the retired key. Existing evidence ZIPs remain verifiable when their evidence key is still trusted in the new bundle.

PostgreSQL retains the public key, previous fingerprint, reason, and activation time in append-only `omnitrix.trust_signing_history`. Back up this history with the evidence registry. After restoring an older database, reconcile the active trust key with the current deployment change record before serving bundles. Offline auditors must obtain the new pin through the trusted channel to enforce the rollover.

### Revoke a trust-bundle signing key

Apply [migration 040](../db/040_trust_signing_revocation.sql). Rotate the key first if it is active so bundle issuance stays available. Start an API replica with the active key and set `OMNITRIX_EVIDENCE_TRUST_REVOKE_KEY_ID` to the retired fingerprint and `OMNITRIX_EVIDENCE_TRUST_REVOCATION_REASON` to the reason or incident reference. Confirm `evidence.trust_key_revoked` in workspace audit history and remove the one-time settings. Repeated activation with the same revocation request preserves the first reason and timestamp.

Use **Download trust key revocations** in a case's closure reports to retrieve the current signed list. The authenticated response supplies its SHA-256 in `X-Omnitrix-Trust-Revocations-SHA256` and identifies its signer in `X-Omnitrix-Trust-Signing-Key-ID`. Distribute the exact list bytes and publish its current fingerprint alongside the pinned public key and current bundle fingerprint through the trusted issuer channel. Publish a fresh list and fingerprint after trust-key rotation, revocation, or renewal.

The list expires 24 hours after the start of its UTC issue hour. Bundle verification requires a signed, unexpired list with the current fingerprint even when the list is empty. Acquire the current fingerprints from the issuer before going offline. The verifier defaults to using the pinned bundle key for the list signature. When inspecting a bundle that used a previous pin, provide the independently trusted **current** public key with `--revocation-signing-key` so the current list governs whether that earlier signer is revoked. Unsigned lists from older releases must be replaced. Keep trusted fingerprints and pins separate from submitted evidence.

Back up `omnitrix.trust_signing_revocations` with the trust signing history. Reapply recorded revocations if a restore predates them before distributing trust material.

The legacy `--public-key evidence-public.pem` mode pins an individual evidence key and does not apply bundle expiration or revocation. Use signed bundle mode for auditor verification.

The offline tool verifies the signature and every member without extracting files. Success prints authenticated manifest metadata. Failure exits nonzero for a signature, issuer, inventory, or checksum mismatch. It expects a version 2 signed export. Earlier unsigned exports require a new export for signed verification. `SHA256SUMS` also supports `sha256sum -c SHA256SUMS` after extraction. The signature attests to the issuing deployment and its recorded export actor.
