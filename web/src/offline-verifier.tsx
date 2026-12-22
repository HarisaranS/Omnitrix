import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import "./offline-verifier.css";

type Receipt = {
  export_id: string | null;
  auditor_package_sha256: string | null;
  signing_key_id: string | null;
  result: "verified" | "failed";
};
type Completion = { receipt: Receipt; error?: string };

const fileFields = [
  { name: "evidence", title: "Case evidence ZIP", accept: ".zip,application/zip", limit: 80 * 1024 * 1024, size: "80 MiB" },
  { name: "auditor", title: "Auditor package", accept: ".json,application/json", limit: 3 * 1024 * 1024, size: "3 MiB" },
  { name: "key", title: "Trusted public key", accept: ".pem", limit: 8192, size: "8 KiB" },
];

function downloadReceipt(receipt: Receipt) {
  const file = new Blob([JSON.stringify(receipt, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = "verification-receipt.json";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const embeddedWorker = document.getElementById("embedded-verifier-worker");
const embeddedWasm = document.getElementById("embedded-verifier-wasm");
const standalone = embeddedWorker !== null && embeddedWasm !== null;

function startVerifier(): Worker {
  if (!embeddedWorker || !embeddedWasm) return new Worker("/offline-verifier/worker.js");

  const decoded = atob(embeddedWasm.textContent ?? "");
  const wasm = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) wasm[i] = decoded.charCodeAt(i);
  const source = atob(embeddedWorker.textContent ?? "");
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  try {
    const instance = new Worker(url);
    instance.postMessage(wasm.buffer, [wasm.buffer]);
    return instance;
  } finally {
    URL.revokeObjectURL(url);
  }
}

function OfflineVerifier() {
  const worker = useRef<Worker | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "unavailable">("loading");
  const [busy, setBusy] = useState(false);
  const [completion, setCompletion] = useState<Completion>();
  const [inputError, setInputError] = useState("");

  useEffect(() => {
    let instance: Worker;
    try {
      instance = startVerifier();
    } catch {
      setStatus("unavailable");
      return;
    }
    worker.current = instance;
    function unavailable() {
      setStatus("unavailable");
      setBusy(false);
    }
    instance.onerror = unavailable;
    instance.onmessage = ({ data }) => {
      if (data.type === "ready") setStatus("ready");
      if (data.type === "unavailable") unavailable();
      if (data.type === "result") {
        setCompletion({ receipt: data.receipt, error: data.error });
        setBusy(false);
      }
    };
    return () => {
      instance.terminate();
      worker.current = null;
    };
  }, []);

  function clearResult() {
    setCompletion(undefined);
    setInputError("");
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const instance = worker.current;
    if (status !== "ready" || busy || !instance) return;
    clearResult();
    const data = new FormData(event.currentTarget);
    const files = [];
    for (const field of fileFields) {
      const file = data.get(field.name);
      if (!(file instanceof File) || file.size === 0 || file.size > field.limit) {
        setInputError(field.title + " must be a non-empty file of at most " + field.size + ".");
        return;
      }
      files.push(file);
    }
    const issuer = String(data.get("issuer") ?? "").trim();
    const fingerprint = String(data.get("fingerprint") ?? "").trim();
    if (!issuer || !/^[a-f0-9]{64}$/i.test(fingerprint)) {
      setInputError("Enter the issuer and its 64-character current package fingerprint.");
      return;
    }
    setBusy(true);
    try {
      // Keep file reads in the document that owns the input. A worker under
      // a file: page cannot read cloned File objects in WebKit.
      const buffers = await Promise.all(files.map((file) => file.arrayBuffer()));
      if (worker.current === instance) instance.postMessage({ buffers, issuer, fingerprint }, buffers);
    } catch {
      setInputError("The verifier could not read the selected local files.");
      setBusy(false);
    }
  }

  return <>
    <header className="topbar">{standalone ? <span className="brand">Omnitrix</span> : <a className="brand" href="/">Omnitrix</a>}</header>
    <main className="offline-verifier">
      <header className="offline-intro">
        <h1>Offline evidence verifier</h1>
        <p className="muted">Verify a signed case export and save a JSON receipt. The selected files stay in this browser.</p>
        {status === "loading" && <p role="status">Loading local verifier…</p>}
        {status === "ready" && <p role="status" className="offline-ready">Ready for offline verification</p>}
        {status === "unavailable" && <p role="alert">The verifier could not start. {standalone ? "Open the downloaded HTML in a browser with WebAssembly and Worker support." : "Open this page while connected in a browser with WebAssembly support."}</p>}
      </header>
      <form className="panel offline-form" onSubmit={verify} onChange={clearResult}>
        <fieldset disabled={busy}>
          <legend>Evidence and trust files</legend>
          {fileFields.map((field) => <label className="offline-file" key={field.name}>
            <span>{field.title} <small>Up to {field.size}</small></span>
            <input type="file" name={field.name} accept={field.accept} required />
          </label>)}
        </fieldset>
        <fieldset disabled={busy} className="offline-trust">
          <legend>Trusted issuer details</legend>
          <p className="muted">Obtain the public key and current package fingerprint through your trusted issuer channel.</p>
          <label>Expected issuer<input name="issuer" required maxLength={128} placeholder="soc.example.com" autoComplete="off" /></label>
          <label>Current auditor package SHA-256<input name="fingerprint" required maxLength={64} autoComplete="off" spellCheck={false} /></label>
        </fieldset>
        <div className="offline-actions">
          <button type="submit" className="primary" disabled={status !== "ready" || busy}>Verify case evidence</button>
          {busy && <span role="status">Checking signatures and evidence…</span>}
        </div>
        {inputError && <p role="alert">{inputError}</p>}
      </form>
      {completion && <section className="panel offline-result" aria-label="Verification result">
        <h2 className={completion.receipt.result === "verified" ? "offline-ready" : undefined}>
          {completion.receipt.result === "verified" ? "Case evidence verified" : "Verification failed"}
        </h2>
        {completion.error && <p role="alert">{completion.error}</p>}
        <dl className="audit-fields">
          <div><dt>Export ID</dt><dd>{completion.receipt.export_id ?? "Unavailable"}</dd></div>
          <div><dt>Auditor package SHA-256</dt><dd><code>{completion.receipt.auditor_package_sha256 ?? "Unavailable"}</code></dd></div>
          <div><dt>Evidence signing key ID</dt><dd><code>{completion.receipt.signing_key_id ?? "Unavailable"}</code></dd></div>
        </dl>
        <button type="button" onClick={() => downloadReceipt(completion.receipt)}>Download JSON receipt</button>
      </section>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<OfflineVerifier />);
