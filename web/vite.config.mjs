import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

export default defineConfig({
  build: {
    rollupOptions: {
      input: {
        console: fileURLToPath(new URL("./index.html", import.meta.url)),
        verifier: fileURLToPath(new URL("./verify.html", import.meta.url)),
      },
    },
  },
});
