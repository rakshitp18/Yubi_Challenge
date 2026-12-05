import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The production build lands inside the Python package so FastAPI serves it
// without Node at runtime: src/ui/dashboard.html + src/ui/assets/*.
// `npm run dev` proxies the API to a local `make serve` on :8000.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "../src/ui",
    emptyOutDir: false,
    assetsDir: "assets",
    rollupOptions: { input: "dashboard.html" },
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5173,
    proxy: { "/v1": "http://localhost:8000", "/healthz": "http://localhost:8000" },
  },
});
