#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build as viteBuild } from "vite";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const hostDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(hostDir, "../..");
const distDir = path.join(hostDir, "dist");
const publicIconsDir = path.join(hostDir, "public", "icons");
const distPkgDir = path.join(distDir, "pkg");
const distSysAppsDir = path.join(distDir, "sys-apps");
const tauriIconsDir = path.join(hostDir, "src-tauri", "icons");

function run(cmd, args, cwd = repoRoot) {
  execFileSync(cmd, args, { cwd, stdio: "inherit" });
}

function sha256Short(buf) {
  return createHash("sha256").update(buf).digest("hex").slice(0, 12);
}

function hasCommand(cmd) {
  try {
    execFileSync("which", [cmd], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function buildIcoFromPngs(entries) {
  const count = entries.length;
  const headerSize = 6 + count * 16;
  let offset = headerSize;
  const parts = [];
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // image type = ICO
  header.writeUInt16LE(count, 4);
  parts.push(header);

  for (const { size, png } of entries) {
    const dir = Buffer.alloc(16);
    dir.writeUInt8(size >= 256 ? 0 : size, 0); // width (0 means 256)
    dir.writeUInt8(size >= 256 ? 0 : size, 1); // height (0 means 256)
    dir.writeUInt8(0, 2); // color palette count
    dir.writeUInt8(0, 3); // reserved
    dir.writeUInt16LE(1, 4); // color planes
    dir.writeUInt16LE(32, 6); // bits per pixel
    dir.writeUInt32LE(png.length, 8);
    dir.writeUInt32LE(offset, 12);
    parts.push(dir);
    offset += png.length;
  }

  for (const { png } of entries) {
    parts.push(png);
  }
  return Buffer.concat(parts);
}

function buildIcnsFromPngs(entries) {
  const chunks = [];
  let totalLen = 8;
  for (const { ostype, png } of entries) {
    const chunkHeader = Buffer.alloc(8);
    chunkHeader.write(ostype, 0, 4, "ascii");
    chunkHeader.writeUInt32BE(8 + png.length, 4);
    chunks.push(chunkHeader, png);
    totalLen += 8 + png.length;
  }
  const fileHeader = Buffer.alloc(8);
  fileHeader.write("icns", 0, 4, "ascii");
  fileHeader.writeUInt32BE(totalLen, 4);
  return Buffer.concat([fileHeader, ...chunks]);
}

function generateIcons() {
  const svgPath = path.join(hostDir, "public", "favicon.svg");
  mkdirSync(publicIconsDir, { recursive: true });
  mkdirSync(tauriIconsDir, { recursive: true });

  // Strip CSS @media block for resvg rasterization while keeping adaptive browser favicon.svg intact.
  const rawSvg = readFileSync(svgPath, "utf8").replace(/<style>[\s\S]*?<\/style>/i, "");
  const tmpBaseSvg = path.join(publicIconsDir, ".base.svg");
  writeFileSync(tmpBaseSvg, rawSvg, "utf8");

  // Maskable SVG with comfortable safe-zone padding on subtle light canvas
  const innerMatch = rawSvg.match(/<svg[^>]*>([\s\S]*?)<\/svg>/i);
  const inner = innerMatch ? innerMatch[1] : "";
  const maskableSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
  <rect width="512" height="512" fill="#f2f4f7"/>
  <g transform="translate(86 86) scale(1.328125)">${inner}</g>
</svg>`;
  const tmpMaskableSvg = path.join(publicIconsDir, ".maskable.svg");
  writeFileSync(tmpMaskableSvg, maskableSvg, "utf8");

  if (!hasCommand("resvg")) {
    throw new Error("resvg is required to generate PWA and desktop icons");
  }
  run("resvg", ["--width", "192", "--height", "192", tmpBaseSvg, path.join(publicIconsDir, "icon-192.png")]);
  run("resvg", ["--width", "512", "--height", "512", tmpBaseSvg, path.join(publicIconsDir, "icon-512.png")]);
  run("resvg", ["--width", "512", "--height", "512", tmpMaskableSvg, path.join(publicIconsDir, "icon-maskable-512.png")]);
  // Tauri desktop/mobile bundle icons (PNG set + multi-size Windows ICO + macOS ICNS)
  const icon32Path = path.join(tauriIconsDir, "32x32.png");
  const icon128Path = path.join(tauriIconsDir, "128x128.png");
  const icon256Path = path.join(tauriIconsDir, "128x128@2x.png");
  const icon512Path = path.join(tauriIconsDir, "icon.png");
  run("resvg", ["--width", "32", "--height", "32", tmpMaskableSvg, icon32Path]);
  run("resvg", ["--width", "128", "--height", "128", tmpMaskableSvg, icon128Path]);
  run("resvg", ["--width", "256", "--height", "256", tmpMaskableSvg, icon256Path]);
  run("resvg", ["--width", "512", "--height", "512", tmpMaskableSvg, icon512Path]);

  const icoEntries = [];
  for (const size of [16, 32, 48, 256]) {
    if (size === 32) {
      icoEntries.push({ size, png: readFileSync(icon32Path) });
      continue;
    }
    if (size === 256) {
      icoEntries.push({ size, png: readFileSync(icon256Path) });
      continue;
    }
    const tmpPng = path.join(tauriIconsDir, `.icon-${size}.png`);
    try {
      run("resvg", ["--width", String(size), "--height", String(size), tmpMaskableSvg, tmpPng]);
      icoEntries.push({ size, png: readFileSync(tmpPng) });
    } finally {
      rmSync(tmpPng, { force: true });
    }
  }
  writeFileSync(path.join(tauriIconsDir, "icon.ico"), buildIcoFromPngs(icoEntries));
  writeFileSync(
    path.join(tauriIconsDir, "icon.icns"),
    buildIcnsFromPngs([
      { ostype: "ic07", png: readFileSync(icon128Path) },
      { ostype: "ic08", png: readFileSync(icon256Path) },
      { ostype: "ic09", png: readFileSync(icon512Path) },
    ]),
  );
  rmSync(tmpBaseSvg, { force: true });
  rmSync(tmpMaskableSvg, { force: true });
}

function getCargoTargetDir() {
  const raw = execFileSync("cargo", ["metadata", "--format-version=1", "--no-deps"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  return JSON.parse(raw).target_directory;
}

function walkRelativeUrls(rootDir, prefix = "") {
  const out = [];
  if (!existsSync(rootDir)) return out;
  for (const entry of readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      out.push(...walkRelativeUrls(full, rel));
    } else if (entry.isFile()) {
      out.push(`/${rel}`);
    }
  }
  return out;
}

function emitHashedAsset(srcPath, targetDir, stem, ext) {
  const bytes = readFileSync(srcPath);
  const hash = sha256Short(bytes);
  const outName = `${stem}.${hash}${ext}`;
  const outPath = path.join(targetDir, outName);
  writeFileSync(outPath, bytes);
  return { outName, outPath, hash };
}

async function bundlePushWorkerSource() {
  const entry = path.join(hostDir, "src", "pwa", "pushWorker.ts");
  const result = await viteBuild({
    configFile: false,
    logLevel: "silent",
    build: {
      write: false,
      target: "es2022",
      minify: true,
      sourcemap: false,
      lib: {
        entry,
        name: "__spacekernelPushWorker",
        formats: ["iife"],
        fileName: () => "push-worker.js",
      },
    },
  });
  const outputs = Array.isArray(result) ? result : [result];
  for (const out of outputs) {
    if (out && typeof out === "object" && "output" in out && Array.isArray(out.output)) {
      const chunk = out.output.find((item) => item.type === "chunk" && typeof item.code === "string");
      if (chunk) {
        return chunk.code;
      }
    }
  }
  throw new Error("Failed to bundle apps/host/src/pwa/pushWorker.ts");
}

function generateServiceWorker(
  buildId,
  corePrecacheUrls,
  runtimeCacheUrls,
  pushSwWasmUrl,
  pushSwGlueSource,
  pushWorkerBundleSource,
) {
  const swSource = `'use strict';
const BUILD_ID = ${JSON.stringify(buildId)};
const CACHE_NAME = 'space-host-' + BUILD_ID;
const PUSH_SW_WASM_URL = ${JSON.stringify(pushSwWasmUrl)};
const CORE_PRECACHE_URLS = ${JSON.stringify(corePrecacheUrls, null, 2)};
const CORE_PRECACHE_SET = new Set(CORE_PRECACHE_URLS);
const RUNTIME_CACHE_SET = new Set(${JSON.stringify(runtimeCacheUrls, null, 2)});
const NON_SPA_PREFIXES = ['/pkg/', '/sys-apps/', '/assets/', '/icons/', '/updates/'];

const PRECACHE_CONCURRENCY = 6;

async function fetchForPrecache(url) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch(url, attempt === 0 ? undefined : { cache: 'no-store' });
      if (!res.ok) {
        throw new Error('Precache HTTP ' + res.status + ' for ' + url);
      }
      const body = await res.arrayBuffer();
      return new Response(body, {
        status: res.status,
        statusText: res.statusText,
        headers: res.headers,
      });
    } catch (err) {
      if (attempt === 1) throw err;
    }
  }
}

async function precacheCoreAtomic() {
  const cache = await caches.open(CACHE_NAME);
  let cursor = 0;
  try {
    const workers = Array.from({ length: Math.min(PRECACHE_CONCURRENCY, CORE_PRECACHE_URLS.length) }, async () => {
      while (cursor < CORE_PRECACHE_URLS.length) {
        const url = CORE_PRECACHE_URLS[cursor++];
        const response = await fetchForPrecache(url);
        await cache.put(url, response);
      }
    });
    await Promise.all(workers);
  } catch (err) {
    await caches.delete(CACHE_NAME);
    throw err;
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(precacheCoreAtomic());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith('space-host-') && k !== CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname === '/version.json') {
    event.respondWith(
      fetch(req, { cache: 'no-store' }).catch(() => caches.match('/version.json'))
    );
    return;
  }

  if (url.pathname.startsWith('/updates/')) {
    event.respondWith(fetch(req, { cache: 'no-store' }));
    return;
  }

  if (req.mode === 'navigate') {
    if (NON_SPA_PREFIXES.some((p) => url.pathname.startsWith(p))) {
      event.respondWith(fetch(req));
      return;
    }
    event.respondWith(
      fetch(req)
        .then((res) => (res && res.ok ? res : caches.match('/index.html').then((c) => c || res)))
        .catch(() => caches.match('/index.html'))
    );
    return;
  }

  if (CORE_PRECACHE_SET.has(url.pathname) || RUNTIME_CACHE_SET.has(url.pathname)) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        const hit = await cache.match(url.pathname);
        if (hit) return hit;
        const res = await fetch(req);
        if (res && res.ok) {
          cache.put(url.pathname, res.clone()).catch(() => {});
        }
        return res;
      })
    );
  }
});

// --- Push Notification Decryptor Glue & Service Worker Handlers ---
${pushSwGlueSource}
if (typeof __spacekernelPushSwWasm !== 'undefined') {
  self.__spacekernelPushSwWasm = __spacekernelPushSwWasm;
}
${pushWorkerBundleSource}
if (typeof __spacekernelPushWorker !== 'undefined' && typeof __spacekernelPushWorker.installPushWorkerListeners === 'function') {
  __spacekernelPushWorker.installPushWorkerListeners(self, {
    cacheName: CACHE_NAME,
    pushSwWasmUrl: PUSH_SW_WASM_URL,
  });
}
`;
  writeFileSync(path.join(distDir, "sw.js"), swSource, "utf8");
}

function discoverCoreSysAppPrefixes(sysAppsDir) {
  const prefixes = ["/sys-apps/sdk/"];
  const appsDir = path.join(sysAppsDir, "apps");
  if (!existsSync(appsDir)) {
    throw new Error(
      `Missing built-in apps directory at ${appsDir}; run 'mise run build-sys-apps' first.`,
    );
  }
  for (const entry of readdirSync(appsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const pkgPath = path.join(appsDir, entry.name, "package.json");
    if (!existsSync(pkgPath)) continue;
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
    const units = Array.isArray(pkg?.spaceApp?.units) ? pkg.spaceApp.units : [];
    const isLayerApp =
      pkg?.spaceApp?.role === "layer" ||
      units.some((unit) => unit && typeof unit === "object" && unit.role === "layer");
    if (isLayerApp) {
      prefixes.push(`/sys-apps/apps/${entry.name}/`);
    }
  }
  return prefixes.sort();
}

async function main() {
  const iconsOnly = process.argv.includes("--icons-only");
  if (iconsOnly) {
    generateIcons();
    console.log("Generated host PWA and desktop icons.");
    return;
  }

  // 1. Build SolidJS host bundle
  run("pnpm", ["--filter", "@spacekernel/host", "run", "build"]);

  // 2. Build host-wasm + space-shell-wasm + blind-push-sw-wasm in wasm-release profile
  run("cargo", [
    "build",
    "-p",
    "host-wasm",
    "--target",
    "wasm32-unknown-unknown",
    "--profile",
    "wasm-release",
    "--features",
    "web-lazy-sys-apps",
    "--locked",
  ]);
  run("cargo", [
    "build",
    "-p",
    "space-shell-wasm",
    "--target",
    "wasm32-unknown-unknown",
    "--profile",
    "wasm-release",
    "--locked",
  ]);
  run("cargo", [
    "build",
    "-p",
    "blind-push-sw-wasm",
    "--target",
    "wasm32-unknown-unknown",
    "--profile",
    "wasm-release",
    "--locked",
  ]);

  // 3. Copy sys-apps dist
  const sysAppsSrc = path.join(repoRoot, "crates", "sys-apps", "dist");
  if (!existsSync(sysAppsSrc)) {
    throw new Error(`Missing ${sysAppsSrc}; run 'mise run build-sys-apps' first.`);
  }
  rmSync(distSysAppsDir, { recursive: true, force: true });
  cpSync(sysAppsSrc, distSysAppsDir, { recursive: true });

  // 4. wasm-bindgen + optional wasm-opt into temporary staging directory
  const targetDir = getCargoTargetDir();
  const tmpPkgDir = path.join(distDir, ".pkg-tmp");
  rmSync(tmpPkgDir, { recursive: true, force: true });
  rmSync(distPkgDir, { recursive: true, force: true });
  mkdirSync(tmpPkgDir, { recursive: true });
  mkdirSync(distPkgDir, { recursive: true });

  run("wasm-bindgen", [
    "--target",
    "no-modules",
    "--no-typescript",
    "--out-dir",
    tmpPkgDir,
    "--out-name",
    "host_wasm",
    path.join(targetDir, "wasm32-unknown-unknown", "wasm-release", "host_wasm.wasm"),
  ]);
  run("wasm-bindgen", [
    "--target",
    "web",
    "--no-typescript",
    "--out-dir",
    tmpPkgDir,
    "--out-name",
    "space_shell_wasm",
    path.join(targetDir, "wasm32-unknown-unknown", "wasm-release", "space_shell_wasm.wasm"),
  ]);
  run("wasm-bindgen", [
    "--target",
    "no-modules",
    "--no-modules-global",
    "__spacekernelPushSwWasm",
    "--no-typescript",
    "--out-dir",
    tmpPkgDir,
    "--out-name",
    "blind_push_sw_wasm",
    path.join(targetDir, "wasm32-unknown-unknown", "wasm-release", "blind_push_sw_wasm.wasm"),
  ]);

  if (hasCommand("wasm-opt")) {
    for (const [wasmName, level] of [
      ["host_wasm_bg.wasm", "-Os"],
      ["space_shell_wasm_bg.wasm", "-Os"],
      ["blind_push_sw_wasm_bg.wasm", "-Oz"],
    ]) {
      const wasmPath = path.join(tmpPkgDir, wasmName);
      const optPath = `${wasmPath}.opt`;
      run("wasm-opt", [
        level,
        "--enable-bulk-memory",
        "--enable-sign-ext",
        "--enable-mutable-globals",
        "--enable-nontrapping-float-to-int",
        "--enable-reference-types",
        "-o",
        optPath,
        wasmPath,
      ]);
      rmSync(wasmPath);
      cpSync(optPath, wasmPath);
      rmSync(optPath);
    }
  }

  // 5. Emit content-hashed WASM + Worker artifacts
  const hostJs = emitHashedAsset(path.join(tmpPkgDir, "host_wasm.js"), distPkgDir, "host_wasm", ".js");
  const hostBg = emitHashedAsset(
    path.join(tmpPkgDir, "host_wasm_bg.wasm"),
    distPkgDir,
    "host_wasm_bg",
    ".wasm",
  );
  const shellJs = emitHashedAsset(
    path.join(tmpPkgDir, "space_shell_wasm.js"),
    distPkgDir,
    "space_shell_wasm",
    ".js",
  );
  const shellBg = emitHashedAsset(
    path.join(tmpPkgDir, "space_shell_wasm_bg.wasm"),
    distPkgDir,
    "space_shell_wasm_bg",
    ".wasm",
  );
  const pushSwGluePath = path.join(tmpPkgDir, "blind_push_sw_wasm.js");
  const pushSwGlueSource = readFileSync(pushSwGluePath, "utf8");
  const pushSwBg = emitHashedAsset(
    path.join(tmpPkgDir, "blind_push_sw_wasm_bg.wasm"),
    distPkgDir,
    "blind-push-sw",
    ".wasm",
  );
  rmSync(tmpPkgDir, { recursive: true, force: true });

  const workerSrc = path.join(distDir, "host_worker.js");
  const workerHashed = emitHashedAsset(workerSrc, distDir, "host_worker", ".js");
  rmSync(workerSrc, { force: true });

  const pushWorkerBundleSource = await bundlePushWorkerSource();

  // 6. Compute atomic buildId over all dist files (excluding mutable release manifests under /updates/)
  const allUrls = walkRelativeUrls(distDir)
    .filter(
      (u) =>
        u !== "/_headers" &&
        u !== "/version.json" &&
        u !== "/sw.js" &&
        !u.startsWith("/updates/"),
    )
    .sort();
  const buildHash = createHash("sha256");
  for (const url of allUrls) {
    const filePath = path.join(distDir, url.slice(1));
    if (statSync(filePath).isFile()) {
      buildHash.update(url);
      buildHash.update(readFileSync(filePath));
    }
  }
  buildHash.update(pushSwGlueSource);
  buildHash.update(pushWorkerBundleSource);
  const buildId = buildHash.digest("hex").slice(0, 16);

  const appVersion = (() => {
    const envVer = (process.env.APP_VERSION ?? "").trim();
    if (envVer.length > 0) return envVer;
    try {
      const conf = JSON.parse(
        readFileSync(path.join(hostDir, "src-tauri", "tauri.conf.json"), "utf8"),
      );
      if (typeof conf?.version === "string" && conf.version.trim().length > 0) {
        return conf.version.trim();
      }
    } catch {
      // Fallback to default dev version.
    }
    return "0.1.0";
  })();

  const pushSwWasmUrl = `/pkg/${pushSwBg.outName}`;
  const manifest = {
    version: appVersion,
    buildId,
    workerScript: `/${workerHashed.outName}`,
    hostWasmJs: `/pkg/${hostJs.outName}`,
    hostWasmBg: `/pkg/${hostBg.outName}`,
    shellWasmJs: `/pkg/${shellJs.outName}`,
    shellWasmBg: `/pkg/${shellBg.outName}`,
    pushSwWasmBg: pushSwWasmUrl,
  };
  writeFileSync(path.join(distDir, "version.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

  // 7. Emit split PWA Service Worker: compact atomic core shell precache (derived from
  //    sys-apps manifest `role: "layer"` metadata plus shared SDK assets and push decryptor WASM)
  //    and on-demand runtime caching for lazy windowed /sys-apps/* and space_shell_wasm chunks.
  const coreSysAppPrefixes = discoverCoreSysAppPrefixes(distSysAppsDir);
  const isLazyRuntimeUrl = (u) =>
    (u.startsWith("/sys-apps/") &&
      !coreSysAppPrefixes.some((prefix) => u.startsWith(prefix))) ||
    u.startsWith("/pkg/space_shell_wasm");
  const allCacheable = Array.from(new Set(["/", "/version.json", ...allUrls])).sort();
  const corePrecacheUrls = allCacheable.filter((u) => !isLazyRuntimeUrl(u));
  const runtimeCacheUrls = allCacheable.filter((u) => isLazyRuntimeUrl(u));
  generateServiceWorker(
    buildId,
    corePrecacheUrls,
    runtimeCacheUrls,
    pushSwWasmUrl,
    pushSwGlueSource,
    pushWorkerBundleSource,
  );

  console.log(
    `Built Web PWA host bundle (${buildId}): ${corePrecacheUrls.length} core precached + ${runtimeCacheUrls.length} runtime-cached assets (push SW WASM: ${pushSwBg.outName}).`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
