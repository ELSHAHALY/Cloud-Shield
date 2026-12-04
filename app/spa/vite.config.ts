import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The edge CSP is default-src 'self' (no inline script or style): no
// modulepreload polyfill (an inline script), compiled CSS only.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    target: "es2022",
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
  server: {
    port: 5173,
    proxy: {
      // The local stack's nginx (127.0.0.1:3000) strips /api itself and serves the local IdP.
      "/api": { target: "http://localhost:3000" },
      "/local-idp": { target: "http://localhost:3000" },
    },
  },
});
