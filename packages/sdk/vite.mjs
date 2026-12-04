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
    "@spacekernel/board/board.css": path.join(packagesDir, "board/src/board.css"),
    "@spacekernel/board/adapters/spacekernel": path.join(
      packagesDir,
      "board/src/adapters/spacekernel.ts",
    ),
    "@spacekernel/board/solid": path.join(packagesDir, "board/src/solid/index.ts"),
    "@spacekernel/board": path.join(packagesDir, "board/src/index.ts"),
    "@spacekernel/editor-core/diff": path.join(packagesDir, "editor-core/src/diff.ts"),
    "@spacekernel/editor-core": path.join(packagesDir, "editor-core/src/index.ts"),
    "@spacekernel/media-viewer/solid": path.join(packagesDir, "media-viewer/src/solid/index.ts"),
    "@spacekernel/media-viewer": path.join(packagesDir, "media-viewer/src/index.ts"),
    "@spacekernel/sdk/runtime-core": path.join(packagesDir, "sdk/src/runtimeCore.ts"),
    "@spacekernel/sdk": path.join(packagesDir, "sdk/src/index.ts"),
    "@spacekernel/sdk-solid": path.join(packagesDir, "sdk-solid/src/index.ts"),
    "@spacekernel/ui/mermaid/solid": path.join(packagesDir, "ui/src/MermaidDiagram.tsx"),
    "@spacekernel/ui/mermaid": path.join(packagesDir, "ui/src/mermaid.ts"),
    "@spacekernel/ui/tailwind.css": path.join(packagesDir, "ui/src/tailwind.css"),
    "@spacekernel/ui": path.join(packagesDir, "ui/src/index.ts"),
  };
}

export function spaceAppBundlePlugin({ appRoot, outDir, rawPkg }) {
  return {
    name: "spacekernel-app-bundle",
    closeBundle() {
      const appId = String(rawPkg.name || "").trim();
      if (!rawPkg.spaceApp || rawPkg.spaceApp.schemaVersion !== 1) {
        throw new Error(
          `${appId || appRoot}: package.json missing spaceApp.schemaVersion === 1`,
        );
      }
      const distPkg = {
        name: rawPkg.name,
        version: rawPkg.version,
        spaceApp: rawPkg.spaceApp,
      };
      fs.writeFileSync(
        path.join(outDir, "package.json"),
        `${JSON.stringify(distPkg, null, 2)}\n`,
      );

      const iconRel = String(rawPkg.spaceApp.icon || "assets/icon.svg").trim();
      const iconSrc = path.join(appRoot, iconRel);
      const iconOut = path.join(outDir, iconRel);
      fs.mkdirSync(path.dirname(iconOut), { recursive: true });
      fs.copyFileSync(iconSrc, iconOut);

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
      if (!builtFiles.includes(iconRel)) {
        throw new Error(`${appId}: missing ${iconRel} in dist`);
      }
      if (!builtFiles.some((f) => f.endsWith(".js"))) {
        throw new Error(`${appId}: missing compiled .js output in dist`);
      }
      if (!builtFiles.some((f) => f.endsWith(".css"))) {
        throw new Error(`${appId}: missing compiled .css output in dist`);
      }
      if (Array.isArray(rawPkg.spaceApp.units)) {
        for (const unit of rawPkg.spaceApp.units) {
          const entry = String(unit?.entry || "").trim().replace(/^\/+/, "");
          if (entry && !builtFiles.includes(entry)) {
            throw new Error(
              `${appId}: missing declared unit entry '${entry}' in dist`,
            );
          }
        }
      }
    },
  };
}

export function defineSpaceAppConfig(options = {}) {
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

  const workerEntries = options.workerEntries ?? {};
  const workerInputs = {};
  const workerOutFileByName = new Map();
  for (const [entryKey, srcRel] of Object.entries(workerEntries)) {
    const normalizedOut = entryKey.endsWith(".js") ? entryKey : `${entryKey}.js`;
    const rollupName = `worker_${entryKey.replace(/[^a-zA-Z0-9_]/g, "_")}`;
    workerInputs[rollupName] = path.resolve(appRoot, srcRel);
    workerOutFileByName.set(rollupName, normalizedOut);
  }
  const hasWorkers = workerOutFileByName.size > 0;

  return {
    root: appRoot,
    base: "./",
    logLevel: "warn",
    plugins: [
      tailwindcss(),
      solidPlugin(),
      spaceAppBundlePlugin({ appRoot, outDir, rawPkg }),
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
        ...(hasWorkers
          ? {
              input: {
                main: path.join(appRoot, "index.html"),
                ...workerInputs,
              },
            }
          : {}),
        output: {
          entryFileNames: (chunkInfo) =>
            workerOutFileByName.get(chunkInfo.name) ?? "assets/main.js",
          chunkFileNames: "assets/[name]-[hash].js",
          assetFileNames: "assets/[name][extname]",
        },
      },
    },
  };
}
