import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const repoRoot = path.resolve(__dirname, "../..");
export const webRoot = path.join(repoRoot, "apps/host/dist");

const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".otf": "font/otf",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ttf": "font/ttf",
  ".wasm": "application/wasm",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

export function resolveChromiumExecutable(chromium) {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && fs.existsSync(defaultPath)) {
      return defaultPath;
    }
  } catch {
    // Continue searching ~/.cache/ms-playwright.
  }
  const cacheDir = path.join(os.homedir(), ".cache/ms-playwright");
  if (fs.existsSync(cacheDir)) {
    const dirs = fs
      .readdirSync(cacheDir)
      .filter((d) => d.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const dir of dirs) {
      for (const sub of ["chrome-linux64/chrome", "chrome-linux/chrome"]) {
        const candidate = path.join(cacheDir, dir, sub);
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  throw new Error(
    "Unable to locate Chromium executable. Set PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH.",
  );
}

const IGNORED_SOURCE_DIRS = new Set([
  ".git",
  "node_modules",
  "target",
  "tests",
  "benches",
  "examples",
]);

function walkNewestMtime(targetPath, rootDir, newest, allowDistDir = false) {
  if (!fs.existsSync(targetPath)) return;
  const st = fs.statSync(targetPath);
  if (st.isFile()) {
    const base = path.basename(targetPath);
    if (/\.test\.|\.spec\./.test(base) || base === "README.md") return;
    if (st.mtimeMs > newest.mtimeMs) {
      newest.mtimeMs = st.mtimeMs;
      newest.relPath = path.relative(rootDir, targetPath).split(path.sep).join("/");
    }
    return;
  }
  if (!st.isDirectory()) return;
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (IGNORED_SOURCE_DIRS.has(entry.name)) continue;
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory() && entry.name === "dist") {
      const rel = path.relative(rootDir, full).split(path.sep).join("/");
      if (!allowDistDir && rel !== "crates/sys-apps/dist") continue;
    }
    walkNewestMtime(full, rootDir, newest, allowDistDir);
  }
}

export function findNewestWebBundleSource(rootDir = repoRoot) {
  const newest = { mtimeMs: 0, relPath: "" };
  const sourcePaths = [
    "apps/host/src",
    "apps/host/public",
    "apps/host/index.html",
    "apps/host/package.json",
    "apps/host/vite.config.ts",
    "apps/host/vite.config.mjs",
    "apps/host/scripts/build-web-assets.mjs",
    "apps/builtin",
    "packages",
    "crates",
  ];
  for (const rel of sourcePaths) {
    walkNewestMtime(path.join(rootDir, rel), rootDir, newest, false);
  }
  return newest;
}

export function assertWebBundleBuilt(bundleRoot = webRoot, rootDir = repoRoot) {
  const indexHtml = path.join(bundleRoot, "index.html");
  const versionJsonPath = path.join(bundleRoot, "version.json");
  const headersPath = path.join(bundleRoot, "_headers");
  if (!fs.existsSync(indexHtml) || !fs.existsSync(versionJsonPath) || !fs.existsSync(headersPath)) {
    throw new Error(
      `Missing Web build artifacts in ${bundleRoot}. Run 'mise run build-web' first.`,
    );
  }
  const manifest = JSON.parse(fs.readFileSync(versionJsonPath, "utf8"));
  for (const key of ["workerScript", "hostWasmJs", "hostWasmBg", "shellWasmJs", "shellWasmBg"]) {
    const rel = typeof manifest[key] === "string" ? manifest[key].replace(/^\/+/, "") : "";
    if (!rel || !fs.existsSync(path.join(bundleRoot, rel))) {
      throw new Error(
        `Missing Web bundle artifact '${key}' (${rel || "<empty>"}) in ${bundleRoot}. Run 'mise run build-web' first.`,
      );
    }
  }
  if (process.env.ALLOW_STALE_WEB_BUNDLE !== "1") {
    const bundleMtimeMs = fs.statSync(versionJsonPath).mtimeMs;
    const newestSource = findNewestWebBundleSource(rootDir);
    if (newestSource.mtimeMs > bundleMtimeMs + 1000) {
      throw new Error(
        `Stale Web build in ${bundleRoot}: source '${newestSource.relPath}' is newer than apps/host/dist/version.json. Run 'mise run build-web' first (or set ALLOW_STALE_WEB_BUNDLE=1 to override).`,
      );
    }
  }
}

function loadStaticHeaders() {
  const headersPath = path.join(webRoot, "_headers");
  if (!fs.existsSync(headersPath)) {
    throw new Error(`Missing Web security headers file ${headersPath}. Run 'mise run build-web' first.`);
  }
  const rules = [];
  let current = null;
  for (const rawLine of fs.readFileSync(headersPath, "utf8").split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (!/^\s/.test(rawLine)) {
      current = { pattern: trimmed, headers: [] };
      rules.push(current);
      continue;
    }
    if (!current) continue;
    const colon = trimmed.indexOf(":");
    if (colon <= 0) continue;
    const name = trimmed.slice(0, colon).trim();
    const value = trimmed.slice(colon + 1).trim();
    if (name && value) {
      current.headers.push([name, value]);
    }
  }
  return rules;
}

function matchHeadersForPath(rules, reqPath) {
  const out = {};
  for (const rule of rules) {
    const matched =
      rule.pattern === "/*" ||
      rule.pattern === reqPath ||
      (rule.pattern.endsWith("/*") && reqPath.startsWith(rule.pattern.slice(0, -1)));
    if (!matched) continue;
    for (const [name, value] of rule.headers) {
      out[name] = value;
    }
  }
  return out;
}

export function startStaticServer() {
  const headerRules = loadStaticHeaders();
  const server = http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (urlPath === "/__test_blank.html") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><head><title>blank</title></head><body>blank</body></html>");
      return;
    }
    const rel = path.posix.normalize(urlPath === "/" ? "/index.html" : urlPath).replace(/^\/+/, "");
    let filePath = path.resolve(webRoot, rel);
    const isStaticAssetPrefix =
      urlPath.startsWith("/pkg/") ||
      urlPath.startsWith("/sys-apps/") ||
      urlPath.startsWith("/assets/") ||
      urlPath.startsWith("/icons/");
    if (!filePath.startsWith(webRoot) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      if (isStaticAssetPrefix) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
        return;
      }
      filePath = path.join(webRoot, "index.html");
    }
    const ext = path.extname(filePath);
    const securityHeaders = matchHeadersForPath(headerRules, urlPath);
    res.writeHead(200, {
      ...securityHeaders,
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    });
    fs.createReadStream(filePath).pipe(res);
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}
