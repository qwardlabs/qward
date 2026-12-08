import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

export default defineConfig({
  server: {
    // Bind explicitly to IPv4 loopback so http://localhost and http://127.0.0.1 both work on Windows.
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // the scanner imports the engine from ../engine
    fs: { allow: [".."] },
    // the admin API (deploy/admin/server.mjs) when run locally
    proxy: { "/api/admin": "http://127.0.0.1:8797" },
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    proxy: { "/api/admin": "http://127.0.0.1:8797" },
  },
  build: {
    rollupOptions: {
      input: {
        main: fileURLToPath(new URL("index.html", import.meta.url)),
        app: fileURLToPath(new URL("app/index.html", import.meta.url)),
        admin: fileURLToPath(new URL("admin/index.html", import.meta.url)),
        scan: fileURLToPath(new URL("scan/index.html", import.meta.url)),
      },
    },
  },
  test: {
    // The anvil flow test runs only from scripts/web-e2e-anvil.sh (it needs a node and a deployed vault).
    exclude: ["**/node_modules/**", "**/dist/**"],
  },
});
