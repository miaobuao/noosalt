import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import solidPlugin from "vite-plugin-solid";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveAppVersion(): string {
  const fromEnv = (process.env.APP_VERSION ?? "").trim();
  if (fromEnv.length > 0) return fromEnv;
  try {
    const conf = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, "src-tauri/tauri.conf.json"), "utf8"),
    ) as { version?: unknown };
    if (typeof conf.version === "string" && conf.version.trim().length > 0) {
      return conf.version.trim();
    }
  } catch {
    // Fallback when building outside standard workspace layout.
  }
  return "0.1.0";
}

export default defineConfig({
  root: __dirname,
  base: "/",
  plugins: [tailwindcss(), solidPlugin()],
  define: {
    __APP_VERSION__: JSON.stringify(resolveAppVersion()),
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "src"),
      "@spacekernel/sdk": path.resolve(__dirname, "../../packages/sdk/src/index.ts"),
    },
  },
  build: {
    outDir: path.resolve(__dirname, "dist"),
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    rollupOptions: {
      input: {
        main: path.resolve(__dirname, "index.html"),
      },
    },
  },
  server: {
    port: 1420,
    strictPort: true,
  },
});
