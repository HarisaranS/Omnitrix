"use strict";

async function loadRuntime() {
  if (typeof Go === "function") {
    // The downloadable page embeds wasm_exec.js before this worker and
    // transfers the embedded WASM as the first message.
    return new Promise((resolve) => {
      self.addEventListener("message", ({ data }) => resolve(data), { once: true });
    });
  }
  importScripts("/offline-verifier/generated/wasm_exec.js");
  const response = await fetch("/offline-verifier/generated/verify.wasm", { credentials: "omit" });
  if (!response.ok) throw new Error("Verifier runtime is unavailable.");
  return response.arrayBuffer();
}

async function prepare() {
  const wasm = await loadRuntime();
  const go = new Go();
  const { instance } = await WebAssembly.instantiate(wasm, go.importObject);
  go.run(instance).catch(reportUnavailable);
  if (typeof self.omnitrixVerifyEvidence !== "function") throw new Error("Verifier did not initialize.");
  self.addEventListener("message", async ({ data }) => {
    let result;
    try {
      const [archive, pack, pem] = await Promise.all(data.files.map((file) => file.arrayBuffer()));
      result = JSON.parse(self.omnitrixVerifyEvidence(
        new Uint8Array(archive), new Uint8Array(pack), new Uint8Array(pem), data.issuer, data.fingerprint,
      ));
    } catch {
      result = {
        receipt: { export_id: null, auditor_package_sha256: null, signing_key_id: null, result: "failed" },
        error: "The verifier could not read the selected local files.",
      };
    }
    self.postMessage({ type: "result", ...result });
  });
  self.postMessage({ type: "ready" });
}

function reportUnavailable() {
  self.postMessage({ type: "unavailable" });
}

prepare().catch(reportUnavailable);
