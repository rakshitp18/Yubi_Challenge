import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The production build lands inside Spring Boot static resources so the server
// runs without Node at runtime: src/main/resources/static/dashboard.html + assets/*.
// `npm run dev` proxies the API to a local `make serve` on :8000.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "../src/main/resources/static",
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
