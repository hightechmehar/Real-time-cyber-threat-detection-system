import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The frontend runs on port 5173. All /api requests are proxied to the
// Flask backend running on port 5000, so the React code can simply call
// fetch("/api/...") without worrying about CORS or absolute URLs.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:5000",
        changeOrigin: true,
      },
    },
  },
});
