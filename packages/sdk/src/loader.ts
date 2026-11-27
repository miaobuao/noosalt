import { dirOf, resolveInBundle } from "./pathUtil.ts";

interface BundleEntry {
  mime: string;
  base64: string;
}

interface BundlePayload {
  entryDir?: string;
  files?: Record<string, BundleEntry>;
}

(function () {
  const bundleEl = document.getElementById("spacekernel-app-bundle");
  if (!bundleEl || !bundleEl.textContent) return;

  let payload: BundlePayload;
  try {
    payload = JSON.parse(bundleEl.textContent) as BundlePayload;
  } catch {
    return;
  }

  const files = payload.files || {};
  const entryDir = payload.entryDir || "";
  const hasAny = Object.keys(files).length > 0;
  if (!hasAny) return;

  const decoder = new TextDecoder("utf-8");
  const createdBlobUrls: string[] = [];

  function createTrackedBlobUrl(blob: Blob): string {
    const url = URL.createObjectURL(blob);
    createdBlobUrls.push(url);
    return url;
  }

  let revoked = false;
  function revokeAllBlobUrls(): void {
    if (revoked) return;
    revoked = true;
    for (const url of createdBlobUrls) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore teardown revocation errors.
      }
    }
    createdBlobUrls.length = 0;
  }

  window.addEventListener("pagehide", revokeAllBlobUrls, { once: true });
  window.addEventListener("unload", revokeAllBlobUrls, { once: true });

  function decodeBase64(b64: string): Uint8Array {
    const bin = atob(b64 || "");
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function normalizeRelative(baseDir: string, rawSpec: string): string | null {
    return resolveInBundle(baseDir, rawSpec, files);
  }

  function isJsMime(mime: string, path: string): boolean {
    return (
      /javascript/i.test(mime) ||
      path.endsWith(".js") ||
      path.endsWith(".mjs")
    );
  }

  function isCssMime(mime: string, path: string): boolean {
    return /text\/css/i.test(mime) || path.endsWith(".css");
  }

  const rawBytes: Record<string, Uint8Array> = {};
  const blobUrls: Record<string, string> = {};

  for (const [path, entry] of Object.entries(files)) {
    const bytes = decodeBase64(entry.base64);
    rawBytes[path] = bytes;
    if (!isJsMime(entry.mime, path) && !isCssMime(entry.mime, path)) {
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      blobUrls[path] = createTrackedBlobUrl(
        new Blob([copy], { type: entry.mime || "application/octet-stream" }),
      );
    }
  }

  for (const [path, entry] of Object.entries(files)) {
    if (!isCssMime(entry.mime, path)) continue;
    const cssDir = dirOf(path);
    const rawCss = decoder.decode(rawBytes[path]);
    const rewrittenCss = rawCss.replace(
      /url\(\s*(["']?)([^)"']+)\1\s*\)/g,
      (full, _q, spec: string) => {
        const resolved = normalizeRelative(cssDir, spec);
        if (!resolved || !blobUrls[resolved]) return full;
        return `url("${blobUrls[resolved]}")`;
      },
    );
    blobUrls[path] = createTrackedBlobUrl(
      new Blob([rewrittenCss], { type: "text/css; charset=utf-8" }),
    );
  }

  function rewriteModuleImports(code: string, baseDir: string): string {
    const mapSpec = (spec: string): string => {
      const resolved = normalizeRelative(baseDir, spec);
      return resolved ? `@ns-app/${resolved}` : spec;
    };

    let out = code.replace(
      /(\bfrom\s*)(["'])((?:\.{1,2}\/|\/)[^"']+)\2/g,
      (_m, pre: string, q: string, spec: string) => `${pre}${q}${mapSpec(spec)}${q}`,
    );
    out = out.replace(
      /((?:^|[;{}\n]|\*\/)\s*import\s*)(["'])((?:\.{1,2}\/|\/)[^"']+)\2/g,
      (_m, pre: string, q: string, spec: string) => `${pre}${q}${mapSpec(spec)}${q}`,
    );
    out = out.replace(
      /(\bimport\s*\(\s*)(["'`])((?:\.{1,2}\/|\/)[^"'`$]+)\2(\s*\))/g,
      (_m, pre: string, q: string, spec: string, post: string) =>
        `${pre}${q}${mapSpec(spec)}${q}${post}`,
    );
    return out;
  }

  const importsMap: Record<string, string> = {};
  for (const [path, entry] of Object.entries(files)) {
    if (!isJsMime(entry.mime, path)) continue;
    const jsDir = dirOf(path);
    const rawJs = decoder.decode(rawBytes[path]);
    const rewrittenJs = rewriteModuleImports(rawJs, jsDir);
    const blobUrl = createTrackedBlobUrl(
      new Blob([rewrittenJs], { type: "text/javascript; charset=utf-8" }),
    );
    blobUrls[path] = blobUrl;
    importsMap[`@ns-app/${path}`] = blobUrl;
  }

  for (const link of Array.from(
    document.querySelectorAll<HTMLLinkElement>("link[data-ns-href]"),
  )) {
    const relPath = link.getAttribute("data-ns-href") || "";
    const resolved = normalizeRelative(entryDir, relPath) || relPath;
    if (blobUrls[resolved]) {
      link.setAttribute("href", blobUrls[resolved]);
      link.removeAttribute("data-ns-href");
    }
  }

  for (const img of Array.from(
    document.querySelectorAll<HTMLImageElement>("img[data-ns-src]"),
  )) {
    const relPath = img.getAttribute("data-ns-src") || "";
    const resolved = normalizeRelative(entryDir, relPath) || relPath;
    if (blobUrls[resolved]) {
      img.src = blobUrls[resolved];
      img.removeAttribute("data-ns-src");
    }
  }

  if (Object.keys(importsMap).length > 0) {
    const importMapScript = document.createElement("script");
    importMapScript.type = "importmap";
    importMapScript.textContent = JSON.stringify({ imports: importsMap });
    (document.head || document.documentElement).appendChild(importMapScript);
  }

  const modulePlaceholders = Array.from(
    document.querySelectorAll<HTMLScriptElement>(
      'script[type="application/x-spacekernel-module"]',
    ),
  );
  for (const placeholder of modulePlaceholders) {
    const srcAttr = placeholder.getAttribute("data-ns-src");
    let targetBlobUrl: string | null = null;
    if (srcAttr) {
      const resolved = normalizeRelative(entryDir, srcAttr) || srcAttr;
      targetBlobUrl = blobUrls[resolved] || null;
    } else if (placeholder.textContent) {
      const rewrittenInline = rewriteModuleImports(
        placeholder.textContent,
        entryDir,
      );
      targetBlobUrl = createTrackedBlobUrl(
        new Blob([rewrittenInline], { type: "text/javascript; charset=utf-8" }),
      );
    }
    if (!targetBlobUrl) continue;
    const modScript = document.createElement("script");
    modScript.type = "module";
    modScript.async = false;
    modScript.src = targetBlobUrl;
    placeholder.parentNode?.replaceChild(modScript, placeholder);
  }
})();
