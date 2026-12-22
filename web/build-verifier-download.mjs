import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { build } from "vite";

const entry = fileURLToPath(new URL("./src/offline-verifier.tsx", import.meta.url));
const result = await build({
  configFile: false,
  publicDir: false,
  esbuild: { jsx: "automatic" },
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  build: {
    write: false,
    lib: { entry, name: "OmnitrixOfflineVerifier", formats: ["iife"] },
  },
});
const outputs = Array.isArray(result) ? result.flatMap(({ output }) => output) : result.output;
const chunks = outputs.filter((item) => item.type === "chunk");
const styles = outputs.filter((item) => item.type === "asset" && item.fileName.endsWith(".css"));
if (chunks.length !== 1 || styles.length !== 1 || outputs.length !== 2 ||
    chunks[0].imports.length || chunks[0].dynamicImports.length) {
  throw new Error("Offline verifier must build to one self-contained script and one stylesheet.");
}

const script = chunks[0].code.replace(/<\/script/gi, "<\\/script");
const css = String(styles[0].source).replace(/<\/style/gi, "<\\/style");
const hash = (content) => "'sha256-" + createHash("sha256").update(content).digest("base64") + "'";
const asset = (path) => readFile(new URL("./public/offline-verifier/" + path, import.meta.url));
const [runtime, worker, wasm] = await Promise.all([
  asset("generated/wasm_exec.js"), asset("worker.js"), asset("generated/verify.wasm"),
]);
const workerSource = Buffer.concat([runtime, Buffer.from("\n"), worker]);
const policy = [
  "default-src 'none'",
  "script-src " + hash(script) + " 'wasm-unsafe-eval'",
  "style-src " + hash(css),
  "worker-src blob:",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "object-src 'none'",
].join("; ");

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#efedf3">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<title>Offline evidence verifier · Omnitrix</title>
<style>${css}</style>
</head>
<body>
<div id="root"></div>
<script type="application/octet-stream" id="embedded-verifier-worker">${workerSource.toString("base64")}</script>
<script type="application/octet-stream" id="embedded-verifier-wasm">${wasm.toString("base64")}</script>
<script>${script}</script>
</body>
</html>
`;
const out = new URL("./dist/offline-verifier/", import.meta.url);
await mkdir(out, { recursive: true });
await writeFile(new URL("omnitrix-offline-verifier.html", out), html);
