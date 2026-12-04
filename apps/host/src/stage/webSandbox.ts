import type { AppBundleFileInfo } from "../transport/types.ts";

// Strictly opaque Web child CSP:
// - `frame-src 'none'` blocks nested iframes & subframe navigations
// - Deliberately omits `child-src 'none'` so blob DedicatedWorkers work cleanly
export const WEB_CHILD_SANDBOX_CSP_META =
  '<meta http-equiv="Content-Security-Policy" content="' +
  "default-src 'none'; " +
  "base-uri 'none'; " +
  "form-action 'none'; " +
  "script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; " +
  "style-src 'unsafe-inline' blob:; " +
  "img-src data: blob:; " +
  "font-src data: blob:; " +
  "media-src data: blob:; " +
  "connect-src 'none'; " +
  "frame-src 'none'; " +
  "object-src 'none';" +
  '" />';

export function mintRandomHex(byteLen = 32): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function escapeInlineScript(js: string): string {
  return js.replace(/<\/(script)/gi, "<\\/$1");
}

function bytesToBase64(bytes: Uint8Array | number[]): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < u8.length; i += step) {
    const chunk = u8.subarray(i, i + step);
    bin += String.fromCharCode(...chunk);
  }
  return btoa(bin);
}

function normalizeEntryRel(entryPath?: string | null): string {
  const raw = (entryPath || "").replace(/^\/+/, "");
  return raw.startsWith("app/") ? raw.slice(4) : raw;
}

function dirOfRel(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? "" : relPath.slice(0, idx);
}

function resolveInBundle(
  baseDir: string,
  rawRef: string,
  bundleMap: Map<string, { mime: string; base64: string }>,
): string | null {
  const clean = (rawRef.split("#")[0] ?? "").split("?")[0]?.trim() ?? "";
  if (!clean || /^(?:data:|blob:|https?:|\/\/|#)/i.test(clean)) {
    return null;
  }
  const combined = clean.startsWith("/")
    ? clean.slice(1)
    : baseDir.length === 0
      ? clean
      : `${baseDir}/${clean}`;
  const stack: string[] = [];
  for (const seg of combined.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length === 0) return null;
      stack.pop();
    } else {
      stack.push(seg);
    }
  }
  const normalized = stack.join("/");
  return bundleMap.has(normalized) ? normalized : null;
}

function findHeadCloseAfterOpen(html: string, openStart: number): number | null {
  let quote: string | null = null;
  for (let i = openStart + 1; i < html.length; i++) {
    const ch = html[i];
    if (quote !== null) {
      if (ch === ">" || ch === "<") return null;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "<") {
      return null;
    } else if (ch === ">") {
      return i;
    }
  }
  return null;
}

function isAsciiWs(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d || code === 0x0c;
}

export function findSafeHeadInsertionOffset(rawHtml: string): number | null {
  const len = rawHtml.length;
  let pos = 0;
  let seenDoctype = false;
  let seenHtml = false;

  while (pos < len) {
    while (pos < len && isAsciiWs(rawHtml.charCodeAt(pos))) {
      pos++;
    }
    if (pos >= len || rawHtml.charCodeAt(pos) !== 0x3c) break;
    if (rawHtml.startsWith("<!--", pos)) {
      const closeIdx = rawHtml.indexOf("-->", pos + 4);
      if (closeIdx === -1) break;
      pos = closeIdx + 3;
      continue;
    }
    const rest = rawHtml.slice(pos);
    if (!seenDoctype && !seenHtml) {
      const doctypeMatch = /^<!doctype\s+html\s*>/i.exec(rest);
      if (doctypeMatch) {
        seenDoctype = true;
        pos += doctypeMatch[0].length;
        continue;
      }
      if (/^<!doctype\b/i.test(rest)) break;
    }
    if (!seenHtml) {
      if (/^<html(?=\s|>|\/)/i.test(rest)) {
        const end = findHeadCloseAfterOpen(rawHtml, pos);
        if (end === null || rawHtml.charCodeAt(end - 1) === 0x2f) break;
        seenHtml = true;
        pos = end + 1;
        continue;
      }
    }
    if (/^<head(?=\s|>|\/)/i.test(rest)) {
      const end = findHeadCloseAfterOpen(rawHtml, pos);
      if (end !== null && rawHtml.charCodeAt(end - 1) !== 0x2f) {
        return end + 1;
      }
    }
    break;
  }
  return null;
}

export function assembleFlatWebSrcdocHtml(args: {
  rawHtml: string;
  tokensCss: string;
  sdkJs: string;
  stageAttachNonce: string;
  uiKitCss?: string | null;
  entryPath?: string | null;
  appFiles?: AppBundleFileInfo[];
  loaderJs?: string | null;
}): string {
  const entryRel = normalizeEntryRel(args.entryPath);
  const entryDir = dirOfRel(entryRel);
  const bundleMap = new Map<string, { mime: string; base64: string }>();
  let nonEntryCount = 0;

  for (const f of args.appFiles ?? []) {
    const rel = normalizeEntryRel(f.path);
    if (!rel) continue;
    bundleMap.set(rel, { mime: f.mime, base64: bytesToBase64(f.bytes) });
    if (rel !== entryRel) nonEntryCount++;
  }

  let html = args.rawHtml;
  if (nonEntryCount > 0 && args.loaderJs && args.loaderJs.length > 0) {
    const tagAttrs = '((?:[^>"\']|"[^"]*"|\'[^\']*\')*)';
    const hrefAttrRe = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/i;
    const srcAttrRe = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)')/i;

    html = html.replace(new RegExp(`<link\\b${tagAttrs}>`, "gi"), (full, attrs: string) => {
      if (/\brel\s*=\s*(?:"(?:modulepreload|preload)"|'(?:modulepreload|preload)')/i.test(attrs)) {
        return "";
      }
      if (!/\brel\s*=\s*(?:"stylesheet"|'stylesheet')/i.test(attrs)) {
        return full;
      }
      const hrefMatch = hrefAttrRe.exec(attrs);
      if (!hrefMatch) return full;
      const rawHref = hrefMatch[1] ?? hrefMatch[2] ?? "";
      const resolved = resolveInBundle(entryDir, rawHref, bundleMap);
      if (!resolved) return full;
      const nextAttrs = attrs
        .replace(/\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?/gi, "")
        .replace(hrefAttrRe, `data-ns-href="${escapeHtmlAttr(resolved)}"`);
      return `<link${nextAttrs}>`;
    });

    html = html.replace(
      new RegExp(`<script\\b${tagAttrs}>([\\s\\S]*?)</script>`, "gi"),
      (full, attrs: string, body: string) => {
        if (!/\btype\s*=\s*(?:"module"|'module')/i.test(attrs)) {
          return full;
        }
        const srcMatch = srcAttrRe.exec(attrs);
        if (srcMatch) {
          const rawSrc = srcMatch[1] ?? srcMatch[2] ?? "";
          const resolved = resolveInBundle(entryDir, rawSrc, bundleMap);
          if (!resolved) return full;
          const nextAttrs = attrs
            .replace(/\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?/gi, "")
            .replace(/\btype\s*=\s*(?:"module"|'module')/i, 'type="application/x-spacekernel-module"')
            .replace(srcAttrRe, `data-ns-src="${escapeHtmlAttr(resolved)}"`);
          return `<script${nextAttrs}></script>`;
        }
        const nextAttrs = attrs.replace(
          /\btype\s*=\s*(?:"module"|'module')/i,
          'type="application/x-spacekernel-module"',
        );
        return `<script${nextAttrs}>${body}</script>`;
      },
    );

    html = html.replace(new RegExp(`<img\\b${tagAttrs}>`, "gi"), (full, attrs: string) => {
      const srcMatch = srcAttrRe.exec(attrs);
      if (!srcMatch) return full;
      const rawSrc = srcMatch[1] ?? srcMatch[2] ?? "";
      const resolved = resolveInBundle(entryDir, rawSrc, bundleMap);
      if (!resolved) return full;
      const nextAttrs = attrs.replace(srcAttrRe, `data-ns-src="${escapeHtmlAttr(resolved)}"`);
      return `<img${nextAttrs}>`;
    });
  }

  const tokensStyle = `<style id="spacekernel-tokens">\n${args.tokensCss}\n</style>`;
  const kitStyle =
    args.uiKitCss && args.uiKitCss.length > 0
      ? `<style id="spacekernel-ui-kit">\n${args.uiKitCss}\n</style>`
      : "";
  const wrappedSdkJs =
    "(function(__SPACEKERNEL_STAGE_ATTACH_NONCE__){\n" +
    "try{if(document.currentScript)document.currentScript.remove();}catch(_){}\n" +
    `${args.sdkJs}\n` +
    `})(${JSON.stringify(args.stageAttachNonce)});`;
  const sdkScript = `<script>\n${escapeInlineScript(wrappedSdkJs)}\n</script>`;
  const injected = `${WEB_CHILD_SANDBOX_CSP_META}${kitStyle}${tokensStyle}${sdkScript}`;
  const headInsertOffset = findSafeHeadInsertionOffset(html);

  if (headInsertOffset !== null) {
    html = html.slice(0, headInsertOffset) + injected + html.slice(headInsertOffset);
  } else {
    html = `<!doctype html><html><head>${injected}</head><body>${html}</body></html>`;
  }

  if (nonEntryCount > 0 && args.loaderJs && args.loaderJs.length > 0) {
    const filesObj: Record<string, { mime: string; base64: string }> = {};
    for (const [key, val] of bundleMap.entries()) {
      filesObj[key] = val;
    }
    const safeBundleJson = JSON.stringify({
      entryDir,
      files: filesObj,
    }).replaceAll("<", "\\u003c");
    const loaderBlock =
      `<script id="spacekernel-app-bundle" type="application/json">${safeBundleJson}</script>` +
      `<script>\n${escapeInlineScript(args.loaderJs)}\n</script>`;
    const bodyCloseMatch = /<\/body>/i.exec(html);
    if (bodyCloseMatch && bodyCloseMatch.index >= 0) {
      html =
        html.slice(0, bodyCloseMatch.index) +
        loaderBlock +
        html.slice(bodyCloseMatch.index);
    } else {
      html += loaderBlock;
    }
  }
  return html;
}
