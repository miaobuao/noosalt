import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import tailwindcss from "@tailwindcss/vite";
import solidPlugin from "vite-plugin-solid";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const builtinRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(builtinRoot, "..", "..");
const distRoot = path.join(repoRoot, "crates", "sys-apps", "dist");

const SYSTEM_APPS = [
  "com.noosalt.workbench",
  "com.noosalt.files",
  "com.noosalt.chat",
  "com.noosalt.markdown",
  "com.noosalt.text-editor",
  "com.noosalt.members",
  "com.noosalt.app-store",
  "com.noosalt.terminal",
  "com.noosalt.agent",
  "com.noosalt.settings",
];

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

async function buildSdk() {
  const sdkOutDir = path.join(distRoot, "sdk");
  fs.mkdirSync(sdkOutDir, { recursive: true });

  await build({
    configFile: false,
    logLevel: "warn",
    build: {
      outDir: sdkOutDir,
      emptyOutDir: false,
      sourcemap: false,
      minify: true,
      lib: {
        entry: path.join(repoRoot, "packages/sdk/src/runtime.ts"),
        name: "NoosaltSdk",
        formats: ["iife"],
        fileName: () => "noosalt.js",
      },
    },
  });

  await build({
    configFile: false,
    logLevel: "warn",
    build: {
      outDir: sdkOutDir,
      emptyOutDir: false,
      sourcemap: false,
      minify: true,
      lib: {
        entry: path.join(repoRoot, "packages/sdk/src/loader.ts"),
        name: "NoosaltBundleLoader",
        formats: ["iife"],
        fileName: () => "loader.js",
      },
    },
  });

  fs.copyFileSync(
    path.join(repoRoot, "packages/sdk/src/ui.css"),
    path.join(sdkOutDir, "ui.css"),
  );
}

async function buildApp(appId) {
  const appRoot = path.join(builtinRoot, appId);
  const appOutDir = path.join(distRoot, "apps", appId);
  fs.mkdirSync(appOutDir, { recursive: true });

  await build({
    configFile: false,
    root: appRoot,
    base: "./",
    logLevel: "warn",
    plugins: [tailwindcss(), solidPlugin()],
    resolve: {
      alias: {
        "@noosalt/editor-core": path.join(
          repoRoot,
          "packages/editor-core/src/index.ts",
        ),
        "@noosalt/sdk": path.join(repoRoot, "packages/sdk/src/index.ts"),
        "@noosalt/sdk-solid": path.join(
          repoRoot,
          "packages/sdk-solid/src/index.ts",
        ),
        "@noosalt/ui/tailwind.css": path.join(
          repoRoot,
          "packages/ui/src/tailwind.css",
        ),
        "@noosalt/ui": path.join(repoRoot, "packages/ui/src/index.ts"),
      },
    },
    build: {
      outDir: appOutDir,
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
  });

  const rawPkg = JSON.parse(
    fs.readFileSync(path.join(appRoot, "package.json"), "utf8"),
  );
  if (rawPkg.name !== appId) {
    throw new Error(
      `${appId}: package.json name "${rawPkg.name}" does not match directory "${appId}"`,
    );
  }
  if (!rawPkg.noosalt || rawPkg.noosalt.schemaVersion !== 1) {
    throw new Error(`${appId}: package.json missing noosalt.schemaVersion === 1`);
  }
  const distPkg = {
    name: rawPkg.name,
    version: rawPkg.version,
    ...(rawPkg.description ? { description: rawPkg.description } : {}),
    noosalt: rawPkg.noosalt,
  };
  fs.writeFileSync(
    path.join(appOutDir, "package.json"),
    `${JSON.stringify(distPkg, null, 2)}\n`,
  );
  const assetsOutDir = path.join(appOutDir, "assets");
  fs.mkdirSync(assetsOutDir, { recursive: true });
  fs.copyFileSync(
    path.join(appRoot, "assets/icon.svg"),
    path.join(assetsOutDir, "icon.svg"),
  );

  const builtFiles = collectFilesRecursively(appOutDir).map((p) =>
    path.relative(appOutDir, p).split(path.sep).join("/"),
  );
  if (!builtFiles.includes("package.json")) {
    throw new Error(`${appId}: missing package.json in dist`);
  }
  if (builtFiles.includes("manifest.json")) {
    throw new Error(`${appId}: legacy manifest.json must not exist in dist`);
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
}

function copySkills() {
  const skillsSrcDir = path.join(builtinRoot, "skills");
  if (!fs.existsSync(skillsSrcDir)) return;
  const skillsOutDir = path.join(distRoot, "skills");
  fs.mkdirSync(skillsOutDir, { recursive: true });
  for (const absFile of collectFilesRecursively(skillsSrcDir)) {
    const rel = path.relative(skillsSrcDir, absFile);
    const dest = path.join(skillsOutDir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(absFile, dest);
  }
}

async function main() {
  fs.rmSync(distRoot, { recursive: true, force: true });
  fs.mkdirSync(distRoot, { recursive: true });
  await buildSdk();
  copySkills();
  for (const appId of SYSTEM_APPS) {
    await buildApp(appId);
  }
  console.log(
    `Built sys-apps SDK, skills, and ${SYSTEM_APPS.length} system applications into ${distRoot}`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
