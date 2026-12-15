import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

// Dev proxy mirrors the production nginx shape: the UI is same-origin with the
// router admin API, so no CORS and no router changes are required.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The bundle carries third-party code (React, lucide-react): ship their license texts with it.
  build: { license: { fileName: "THIRD_PARTY_LICENSES.md" } },
  server: {
    proxy: {
      "/admin": "http://127.0.0.1:8899",
      "/auth/console": "http://127.0.0.1:8899",
      "/auth/human": "http://127.0.0.1:8899",
      "/v1/owner": "http://127.0.0.1:8899",
      "/health": "http://127.0.0.1:8899",
      "/version": "http://127.0.0.1:8899",
    },
  },
});
