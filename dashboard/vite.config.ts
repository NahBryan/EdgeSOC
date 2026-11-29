import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

// `npm run dev`: Vite serves the UI and proxies /api to a local `wrangler dev` Worker,
// signing in as VITE_DEV_USER through the Worker's local-only dev login.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const devUser = env.VITE_DEV_USER || "admin@example.com";
  const workerUrl = env.VITE_WORKER_URL || "http://127.0.0.1:8787";
  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/api": {
          target: workerUrl,
          rewrite: (p) => p.replace(/^\/api/, ""),
          headers: { Authorization: `Bearer dev:${devUser}` },
        },
      },
    },
  };
});
