import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import solidPlugin from "vite-plugin-solid";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const workspaceRoot = path.resolve(__dirname, "..", "..");

function collectFilesRecursively(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursively(full, out);
    } else {
      out.push(full);
    }
  }
  return out;
}

function defaultWorkspaceAliases() {
  const packagesDir = path.join(workspaceRoot, "packages");
  if (!fs.existsSync(packagesDir)) return {};
  return {
    "@noosalt/board/board.css": path.join(packagesDir, "board/src/board.css"),
    "@noosalt/board/adapters/noosalt": path.join(
      packagesDir,
      "board/src/adapters/noosalt.ts",
    ),
    "@noosalt/board/solid": path.join(packagesDir, "board/src/solid/index.ts"),
    "@noosalt/board": path.join(packagesDir, "board/src/index.ts"),
    "@noosalt/editor-core": path.join(packagesDir, "editor-core/src/index.ts"),
    "@noosalt/sdk": path.join(packagesDir, "sdk/src/index.ts"),
    "@noosalt/sdk-solid": path.join(packagesDir, "sdk-solid/src/index.ts"),
    "@noosalt/ui/tailwind.css": path.join(packagesDir, "ui/src/tailwind.css"),
    "@noosalt/ui": path.join(packagesDir, "ui/src/index.ts"),
  };
}

export function noosaltAppBundlePlugin({ appRoot, outDir, rawPkg }) {
  return {
    name: "noosalt-app-bundle",
    closeBundle() {
      const appId = String(rawPkg.name || "").trim();
      if (!rawPkg.noosalt || rawPkg.noosalt.schemaVersion !== 1) {
        throw new Error(
          `${appId || appRoot}: package.json missing noosalt.schemaVersion === 1`,
        );
      }
      const distPkg = {
        name: rawPkg.name,
        version: rawPkg.version,
        noosalt: rawPkg.noosalt,
      };
      fs.writeFileSync(
        path.join(outDir, "package.json"),
        `${JSON.stringify(distPkg, null, 2)}\n`,
      );

      const assetsOutDir = path.join(outDir, "assets");
      fs.mkdirSync(assetsOutDir, { recursive: true });
      fs.copyFileSync(
        path.join(appRoot, "assets/icon.svg"),
        path.join(assetsOutDir, "icon.svg"),
      );

      const builtFiles = collectFilesRecursively(outDir).map((p) =>
        path.relative(outDir, p).split(path.sep).join("/"),
      );
      if (!builtFiles.includes("package.json")) {
        throw new Error(`${appId}: missing package.json in dist`);
      }
      if (builtFiles.includes("manifest.json")) {
        throw new Error(
          `${appId}: legacy manifest.json must not exist in dist`,
        );
      }
      if (!builtFiles.includes("index.html")) {
        throw new Error(`${appId}: missing index.html in dist`);
      }
      if (!builtFiles.includes("assets/icon.svg")) {
        throw new Error(`${appId}: missing assets/icon.svg in dist`);
      }
      if (!builtFiles.some((f) => f.endsWith(".js"))) {
        throw new Error(`${appId}: missing compiled .js output in dist`);
      }
      if (!builtFiles.some((f) => f.endsWith(".css"))) {
        throw new Error(`${appId}: missing compiled .css output in dist`);
      }
    },
  };
}

export function defineNoosaltAppConfig(options = {}) {
  const appRoot = options.root ? path.resolve(options.root) : process.cwd();
  const rawPkg = JSON.parse(
    fs.readFileSync(path.join(appRoot, "package.json"), "utf8"),
  );
  const appId = String(rawPkg.name || "").trim();
  if (!appId) {
    throw new Error(`${appRoot}: package.json missing non-empty name`);
  }

  const sysAppsCrate = path.join(workspaceRoot, "crates", "sys-apps");
  const isBuiltinApp =
    appRoot.startsWith(`${path.join(workspaceRoot, "apps", "builtin")}${path.sep}`) &&
    fs.existsSync(sysAppsCrate);

  const outDir = options.outDir
    ? path.resolve(appRoot, options.outDir)
    : isBuiltinApp
      ? path.join(sysAppsCrate, "dist", "apps", appId)
      : path.join(appRoot, "dist");

  return {
    root: appRoot,
    base: "./",
    logLevel: "warn",
    plugins: [
      tailwindcss(),
      solidPlugin(),
      noosaltAppBundlePlugin({ appRoot, outDir, rawPkg }),
      ...(options.plugins ?? []),
    ],
    resolve: {
      alias: {
        ...defaultWorkspaceAliases(),
        ...options.alias,
      },
    },
    build: {
      outDir,
      emptyOutDir: true,
      target: "es2022",
      modulePreload: false,
      cssCodeSplit: false,
      assetsInlineLimit: 0,
      sourcemap: false,
      rollupOptions: {
        output: {
          entryFileNames: "assets/main.js",
          chunkFileNames: "assets/[name]-[hash].js",
          assetFileNames: "assets/[name][extname]",
        },
      },
    },
  };
}
