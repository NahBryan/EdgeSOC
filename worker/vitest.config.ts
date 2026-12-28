import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const stub = (name: string) => fileURLToPath(new URL(`./test/support/${name}`, import.meta.url));

export default defineConfig({
  // Wrangler bundles .txt files as text modules; do the same here.
  plugins: [
    {
      name: "text-modules",
      enforce: "pre",
      load: (id: string) =>
        id.endsWith(".txt") ? `export default ${JSON.stringify(readFileSync(id, "utf8"))};` : undefined,
    },
  ],
  // Modules that only exist inside the Workers runtime.
  resolve: { alias: { "cloudflare:workers": stub("cloudflare-workers.ts"), agents: stub("agents.ts") } },
  test: { include: ["test/**/*.test.ts"], restoreMocks: true },
});
