import { useEffect, useRef, useState } from "react";
import type { ChangeEvent, MouseEvent } from "react";

const packageFilename = "omnitrix-auditor-package.json";
const fingerprintPattern = /^[a-f0-9]{64}$/;
const issuerPattern = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const idPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

type DownloadedPackage = { issuer: string; fingerprint: string };
type Receipt = {
  export_id: string | null;
  auditor_package_sha256: string | null;
  signing_key_id: string | null;
  result: "verified" | "failed";
};

function parseReceipt(input: unknown): Receipt {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Select a JSON receipt from the Omnitrix verifier.");
  }
  const { export_id, auditor_package_sha256, signing_key_id, result } = input as Record<string, unknown>;
  const fingerprint = typeof auditor_package_sha256 === "string" && fingerprintPattern.test(auditor_package_sha256)
    ? auditor_package_sha256 : null;
  if (result === "verified" && fingerprint && typeof export_id === "string" && idPattern.test(export_id) &&
      typeof signing_key_id === "string" && fingerprintPattern.test(signing_key_id)) {
    return { result, export_id, auditor_package_sha256: fingerprint, signing_key_id };
  }
  if (result === "failed" && export_id === null && signing_key_id === null &&
      (fingerprint || auditor_package_sha256 === null)) {
    return { result, export_id, auditor_package_sha256: fingerprint, signing_key_id };
  }
  throw new Error("The file does not match the Omnitrix verification receipt format.");
}

const verifierFile = "omnitrix-offline-verifier.html";
const verifierURL = "/offline-verifier/" + verifierFile;

function VerifierDownloads() {
  const [open, setOpen] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [release, setRelease] = useState<{ checksum: string; signer: string }>();
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setRelease(undefined);
    setError("");
    async function loadRelease() {
      try {
        const response = await fetch(verifierURL + ".sha256", { signal: controller.signal, cache: "no-store" });
        if (!response.ok) throw new Error("The signed verifier is unavailable on this replica.");
        const checksum = response.headers.get("X-Omnitrix-Verifier-SHA256") ?? "";
        const signer = response.headers.get("X-Omnitrix-Trust-Signing-Key-ID") ?? "";
        if (!fingerprintPattern.test(checksum) || !fingerprintPattern.test(signer)) {
          throw new Error("The verifier release metadata is invalid.");
        }
        if (!controller.signal.aborted) setRelease({ checksum, signer });
      } catch (failure) {
        if (!controller.signal.aborted) {
          setError(failure instanceof TypeError ? "Could not load the signed verifier. Check your connection." :
            failure instanceof Error ? failure.message : "Could not load the signed verifier.");
        }
      }
    }
    void loadRelease();
    return () => controller.abort();
  }, [open, attempt]);

  return <details className="audit-standalone" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Download and verify the offline verifier</summary>
    <div className="audit-verifier-release">
      {open && !release && !error && <p role="status">Loading signed verifier details…</p>}
      {error && <div>
        <p role="alert">{error}</p>
        <button type="button" onClick={() => setAttempt((count) => count + 1)}>Retry verifier details</button>
      </div>}
      {release && <dl className="audit-fields">
        <div><dt>Verifier SHA-256</dt><dd><code>{release.checksum}</code></dd></div>
        <div><dt>Trust signing key ID</dt><dd><code>{release.signer}</code></dd></div>
      </dl>}
      <div className="audit-links">
        <a href={verifierURL} download>Download offline verifier</a>
        <a href={verifierURL + ".sha256"} download>Download verifier SHA-256</a>
        <a href={verifierURL + ".sha256.sig"} download>Download verifier signature</a>
      </div>
      <p className="muted">Save all three files together. Use the current trust signing public key from the trusted issuer channel. Open the HTML after both checks pass.</p>
      <pre aria-label="Check verifier authenticity"><code>{[
        "openssl pkeyutl -verify -rawin -pubin -inkey trust-bundle-public.pem",
        "  -in omnitrix-offline-verifier.html.sha256 -sigfile omnitrix-offline-verifier.html.sha256.sig",
      ].join(" \\\n") + " &&\nsha256sum --check omnitrix-offline-verifier.html.sha256"}</code></pre>
    </div>
  </details>;
}

function useAuditorPackage(tenant:string) {
  const packageURL="/api/v1/tenants/"+encodeURIComponent(tenant)+"/auditor-package";
  const [download,setDownload]=useState<DownloadedPackage>();
  const [busy,setBusy]=useState(false);
  const [downloadError,setDownloadError]=useState("");
  const packageRequest=useRef<AbortController|null>(null);
  useEffect(()=>()=>packageRequest.current?.abort(),[]);
  async function downloadPackage(event: MouseEvent<HTMLAnchorElement>) {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (busy) return;
    const controller = new AbortController();
    packageRequest.current = controller;
    setBusy(true);
    setDownloadError("");
    try {
      const response = await fetch(packageURL, { signal: controller.signal, cache: "no-store" });
      if (!response.ok) {
        throw new Error(response.status === 503
          ? "The auditor package is unavailable. Retry after the signing service is ready."
          : "The auditor package could not be downloaded. Check your access and retry.");
      }
      const fingerprint = response.headers.get("X-Omnitrix-Auditor-Package-SHA256") ?? "";
      const bytes = await response.blob();
      if (bytes.size > 3 * 1024 * 1024 || !fingerprintPattern.test(fingerprint)) {
        throw new Error("The download did not include a valid package fingerprint.");
      }
      const data: unknown = JSON.parse(await bytes.text());
      const issuer = data && typeof data === "object" && "issuer" in data ? data.issuer : null;
      if (typeof issuer !== "string" || !issuerPattern.test(issuer)) {
        throw new Error("The download did not include a valid issuer.");
      }
      if (controller.signal.aborted) return;
      const blobURL = URL.createObjectURL(bytes);
      const link = document.createElement("a");
      link.href = blobURL;
      link.download = packageFilename;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(blobURL), 1000);
      setDownload({ issuer, fingerprint });
    } catch (failure) {
      if (!controller.signal.aborted) {
        setDownloadError(failure instanceof SyntaxError ? "The auditor package response was invalid." :
          failure instanceof Error && failure.message !== "Failed to fetch" ? failure.message :
            "Network error while downloading the auditor package. Retry when connected.");
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return {packageURL,download,busy,downloadError,downloadPackage};
}

function ReceiptPreview({fingerprint}:{fingerprint?:string}) {
  const [receipt,setReceipt]=useState<Receipt>();
  const [receiptError,setReceiptError]=useState("");
  const receiptVersion=useRef(0);
  useEffect(()=>()=>{receiptVersion.current++;},[]);
  async function previewReceipt(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    const version = ++receiptVersion.current;
    setReceipt(undefined);
    setReceiptError("");
    if (!file) return;
    try {
      if (file.size > 16 * 1024) throw new Error("Select a receipt smaller than 16 KiB.");
      const result = parseReceipt(JSON.parse(await file.text()));
      if (version === receiptVersion.current) setReceipt(result);
    } catch (failure) {
      if (version === receiptVersion.current) {
        setReceiptError(failure instanceof SyntaxError ? "The receipt is not valid JSON." :
          failure instanceof Error ? failure.message : "The receipt could not be read.");
      }
    }
  }

  return <div className="audit-receipt">
      <h4>Verification receipt</h4>
      <p className="muted">Preview the verifier’s JSON receipt locally. The file stays in your browser.</p>
      <label className="audit-file">
        <span>Choose verification receipt</span>
        <input type="file" accept=".json,application/json" onChange={previewReceipt} />
      </label>
      {receiptError && <p role="alert">{receiptError}</p>}
      {receipt && <div className="audit-receipt-preview" aria-label="Receipt preview" role="region">
        <p><span className={"audit-result audit-result-" + receipt.result}>
          {receipt.result === "verified" ? "Receipt reports verified" : "Receipt reports failed"}
        </span></p>
        {fingerprint && receipt.auditor_package_sha256 && <p className="muted">
          {fingerprint === receipt.auditor_package_sha256
            ? "Receipt fingerprint matches this download."
            : "Receipt fingerprint differs from this download."}
        </p>}
        <dl className="audit-fields">
          <div><dt>Export ID</dt><dd>{receipt.export_id ?? "Unavailable"}</dd></div>
          <div><dt>Auditor package SHA-256</dt><dd><code>{receipt.auditor_package_sha256 ?? "Unavailable"}</code></dd></div>
          <div><dt>Evidence signing key ID</dt><dd><code>{receipt.signing_key_id ?? "Unavailable"}</code></dd></div>
        </dl>
      </div>}
    </div>;
}

export function ComplianceVerification({tenant}:{tenant:string}) {
  const {packageURL,download,busy,downloadError,downloadPackage}=useAuditorPackage(tenant);
  return <section className="compliance-verify audit-handoff" aria-label="Evidence verification">
    <div className="audit-downloads">
      <article>
        <h2>Auditor package</h2>
        <p>Get the current signed trust bundle and revocation list for case evidence verification.</p>
        <a className="audit-action audit-primary" href={packageURL} aria-disabled={busy||undefined}
          onClick={downloadPackage}>Download auditor package</a>
        {busy&&<p role="status">Preparing auditor package…</p>}
        {downloadError&&<p role="alert">{downloadError}</p>}
        {download&&<dl className="audit-fields">
          <div><dt>Issuer</dt><dd>{download.issuer}</dd></div>
          <div><dt>Auditor package SHA-256</dt><dd><code>{download.fingerprint}</code></dd></div>
        </dl>}
      </article>
      <article>
        <h2>Offline verifier</h2>
        <p>Open a case evidence ZIP with the auditor package and trusted public key. Files are processed in the browser.</p>
        <a className="audit-action" href="/verify.html" target="_blank" rel="noopener noreferrer">Open offline verifier</a>
        <VerifierDownloads/>
      </article>
    </div>
    <ReceiptPreview fingerprint={download?.fingerprint}/>
  </section>;
}

export function AuditHandoff({ casePath, tenant }: { casePath: string; tenant: string }) {
  const workspaceAPI = "/api/v1/tenants/" + encodeURIComponent(tenant);
  const caseID=casePath.split("/").at(-1)??"";
  const evidenceFilename="omnitrix-case-"+caseID+".zip";
  const {packageURL,download,busy,downloadError,downloadPackage}=useAuditorPackage(tenant);
  const [copyStatus,setCopyStatus]=useState("");
  const command = download && idPattern.test(caseID) ? [
    "omnitrix-verify-evidence --auditor-package " + packageFilename,
    "  --bundle-signing-key trust-bundle-public.pem",
    "  --current-package-sha256 " + download.fingerprint,
    "  --issuer " + download.issuer + " --receipt " + evidenceFilename + " > verification-receipt.json",
  ].join(" \\\n") : "";

  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(command);
      setCopyStatus("Verification command copied.");
    } catch {
      setCopyStatus("Select and copy the command below.");
    }
  }

  return <section className="audit-handoff" aria-label="Audit handoff">
    <header>
      <h3>Audit handoff</h3>
      <p className="muted">Download the case evidence and current trust materials, then verify the export offline.</p>
    </header>
    <div className="audit-downloads">
      <article>
        <h4>Case evidence</h4>
        <p>Signed export with the closure report, forensic files, and custody history.</p>
        <a className="audit-action" href={"/api/v1/" + casePath + "/evidence-export"}>Download case evidence ZIP</a>
      </article>
      <article>
        <h4>Auditor package</h4>
        <p>Current signed trust bundle, signed revocation list, and their fingerprints.</p>
        <a className="audit-action audit-primary" href={packageURL} aria-disabled={busy || undefined}
          onClick={downloadPackage}>Download auditor package</a>
        {busy && <p role="status">Preparing auditor package…</p>}
        {downloadError && <p role="alert">{downloadError}</p>}
      </article>
    </div>
    <details className="audit-standalone">
      <summary>Individual trust files</summary>
      <div className="audit-links">
        <a href={workspaceAPI + "/evidence-signing-keys"}>Download evidence verification keys</a>
        <a href={workspaceAPI + "/trust-signing-revocations"}>Download trust key revocations</a>
      </div>
    </details>
    <div className="audit-verification">
      <h4>Offline verification</h4>
      <div className="audit-command">
        <a className="audit-action" href="/verify.html" target="_blank" rel="noopener noreferrer">Open offline verifier</a>
      </div>
      <VerifierDownloads />
      <p className="muted">{download
        ? "Share the current fingerprint and trust signing public key with the auditor through your trusted issuer channel."
        : "Download the auditor package to prepare a verification command for this case."}</p>
      {download && <>
        <dl className="audit-fields">
          <div><dt>Issuer</dt><dd>{download.issuer}</dd></div>
          <div><dt>Auditor package SHA-256</dt><dd><code>{download.fingerprint}</code></dd></div>
        </dl>
        <div className="audit-command">
          <button type="button" onClick={copyCommand}>Copy verification command</button>
          {copyStatus && <span role="status">{copyStatus}</span>}
        </div>
        <pre aria-label="Offline verification command"><code>{command}</code></pre>
      </>}
    </div>
    <ReceiptPreview fingerprint={download?.fingerprint}/>
  </section>;
}
