import type { AppBundleFileWire } from "./types.ts";
import { dirOf, normalizeEntryRel, resolveInBundle } from "./pathUtil.ts";

export interface AssembleShellParams {
  entryPath?: string;
  entryHtml: string;
  appFiles?: AppBundleFileWire[];
  tokensCss: string;
  uiKitCss?: string;
  sdkJs: string;
  loaderJs?: string;
}

const CSP_META =
  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; base-uri \'none\'; form-action \'none\'; script-src \'unsafe-inline\' blob: \'wasm-unsafe-eval\'; style-src \'unsafe-inline\' blob:; img-src data: blob:; font-src data: blob:; media-src data: blob:; connect-src \'none\';" />';

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function escapeInlineScript(js: string): string {
  return js.replace(/<\/(script)/gi, "<\\/$1");
}

function escapeInlineStyle(css: string): string {
  return css.replace(/<\/(style)/gi, "<\\/$1");
}

function findTagEnd(html: string, startPos: number): number {
  let quote: string | null = null;
  for (let i = startPos; i < html.length; i++) {
    const ch = html[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ">") {
      return i;
    }
  }
  return -1;
}

function isWs(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

function injectHeadPayload(html: string, headInjected: string): string {
  let pos = 0;
  const len = html.length;
  let sawDoctype = false;
  let sawHtmlOpen = false;
  let afterPreludePos = 0;

  while (pos < len) {
    while (pos < len && isWs(html[pos])) pos++;
    if (pos >= len) break;

    if (html.startsWith("<!--", pos)) {
      const commentEnd = html.indexOf("-->", pos + 4);
      if (commentEnd === -1) break;
      pos = commentEnd + 3;
      continue;
    }

    const tail = html.slice(pos);

    if (!sawDoctype && !sawHtmlOpen && /^<!doctype(?:\s|>)/i.test(tail)) {
      const end = findTagEnd(html, pos + 9);
      if (end === -1) break;
      pos = end + 1;
      sawDoctype = true;
      afterPreludePos = pos;
      continue;
    }

    if (!sawHtmlOpen && /^<html(?=[\s/>])/i.test(tail)) {
      const end = findTagEnd(html, pos + 5);
      if (end === -1) break;
      pos = end + 1;
      sawHtmlOpen = true;
      afterPreludePos = pos;
      continue;
    }

    if (/^<head(?=[\s/>])/i.test(tail)) {
      const end = findTagEnd(html, pos + 5);
      if (end === -1) break;
      const openTag = html.slice(pos, end + 1);
      if (/\/>\s*$/.test(openTag)) {
        const normalizedOpen = openTag.replace(/\/\s*>$/, ">");
        return (
          html.slice(0, pos) +
          normalizedOpen +
          headInjected +
          "</head>" +
          html.slice(end + 1)
        );
      }
      return html.slice(0, end + 1) + headInjected + html.slice(end + 1);
    }

    // Any other tag or content (e.g. <script>, <meta>, <base>, text) appeared
    // before <head>: stop here so we inject CSP + SDK strictly ahead of it.
    break;
  }

  if (sawHtmlOpen || sawDoctype) {
    return (
      html.slice(0, afterPreludePos) +
      headInjected +
      html.slice(afterPreludePos)
    );
  }

  return `<!doctype html><html><head>${headInjected}</head><body>${html}</body></html>`;
}

function findLastBodyCloseOutsideComments(html: string): number {
  let lastIdx = -1;
  let pos = 0;
  const len = html.length;
  while (pos < len) {
    const lt = html.indexOf("<", pos);
    if (lt === -1) break;
    if (html.startsWith("<!--", lt)) {
      const commentEnd = html.indexOf("-->", lt + 4);
      if (commentEnd === -1) break;
      pos = commentEnd + 3;
      continue;
    }
    const tail = html.slice(lt);
    if (/^<script(?=[\s/>])/i.test(tail)) {
      const openEnd = findTagEnd(html, lt + 7);
      if (openEnd === -1) break;
      const closeMatch = /<\/script\s*>/i.exec(html.slice(openEnd + 1));
      if (!closeMatch) break;
      pos = openEnd + 1 + closeMatch.index + closeMatch[0].length;
      continue;
    }
    if (/^<\/body\s*>/i.test(tail)) {
      lastIdx = lt;
    }
    pos = lt + 1;
  }
  return lastIdx;
}

export function assembleSandboxedHtml(params: AssembleShellParams): string {
  const entryRel = normalizeEntryRel(params.entryPath);
  const entryDir = dirOf(entryRel);
  const bundleMap: Record<string, { mime: string; base64: string }> = {};
  let nonEntryCount = 0;
  for (const f of params.appFiles || []) {
    bundleMap[f.path] = { mime: f.mime, base64: f.base64 };
    if (f.path !== entryRel) {
      nonEntryCount++;
    }
  }

  let html = params.entryHtml;
  if (nonEntryCount > 0 && params.loaderJs) {
    html = html.replace(
      /<link\b(?:"[^"]*"|'[^']*'|[^>"'])*\brel\s*=\s*(?:"(?:modulepreload|preload)"|'(?:modulepreload|preload)')(?:"[^"]*"|'[^']*'|[^>"'])*>/gi,
      "",
    );
    html = html.replace(
      /<link\b((?:"[^"]*"|'[^']*'|[^>"'])*)>/gi,
      (full, attrs: string) => {
        if (!/\brel\s*=\s*(?:"stylesheet"|'stylesheet')/i.test(attrs)) return full;
        const hrefMatch = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
        const rawHref = hrefMatch ? hrefMatch[1] ?? hrefMatch[2] : undefined;
        if (!rawHref) return full;
        const resolved = resolveInBundle(entryDir, rawHref, bundleMap);
        if (!resolved) return full;
        const escaped = escapeHtmlAttr(resolved);
        const nextAttrs = attrs
          .replace(/\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?/gi, "")
          .replace(
            /\bhref\s*=\s*(?:"[^"]+"|'[^']+')/i,
            () => `data-ns-href="${escaped}"`,
          );
        return `<link${nextAttrs}>`;
      },
    );

    html = html.replace(
      /<script\b((?:"[^"]*"|'[^']*'|[^>"'])*)>([\s\S]*?)<\/script>/gi,
      (full, attrs: string, body: string) => {
        if (!/\btype\s*=\s*(?:"module"|'module')/i.test(attrs)) return full;
        const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
        const rawSrc = srcMatch ? srcMatch[1] ?? srcMatch[2] : undefined;
        if (rawSrc) {
          const resolved = resolveInBundle(entryDir, rawSrc, bundleMap);
          if (!resolved) return full;
          const escaped = escapeHtmlAttr(resolved);
          const nextAttrs = attrs
            .replace(/\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?/gi, "")
            .replace(
              /\btype\s*=\s*(?:"module"|'module')/i,
              'type="application/x-noosalt-module"',
            )
            .replace(
              /\bsrc\s*=\s*(?:"[^"]+"|'[^']+')/i,
              () => `data-ns-src="${escaped}"`,
            );
          return `<script${nextAttrs}></script>`;
        }
        const nextAttrs = attrs.replace(
          /\btype\s*=\s*(?:"module"|'module')/i,
          'type="application/x-noosalt-module"',
        );
        return `<script${nextAttrs}>${body}</script>`;
      },
    );

    html = html.replace(
      /<img\b((?:"[^"]*"|'[^']*'|[^>"'])*)>/gi,
      (full, attrs: string) => {
        const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
        const rawSrc = srcMatch ? srcMatch[1] ?? srcMatch[2] : undefined;
        if (!rawSrc) return full;
        const resolved = resolveInBundle(entryDir, rawSrc, bundleMap);
        if (!resolved) return full;
        const escaped = escapeHtmlAttr(resolved);
        const nextAttrs = attrs.replace(
          /\bsrc\s*=\s*(?:"[^"]+"|'[^']+')/i,
          () => `data-ns-src="${escaped}"`,
        );
        return `<img${nextAttrs}>`;
      },
    );
  }

  const tokensStyle = `<style id="noosalt-tokens">\n${escapeInlineStyle(params.tokensCss)}\n</style>`;
  const kitStyle =
    params.uiKitCss && params.uiKitCss.length > 0
      ? `<style id="noosalt-ui-kit">\n${escapeInlineStyle(params.uiKitCss)}\n</style>`
      : "";
  const sdkScript =
    `<script>\n${escapeInlineScript(params.sdkJs)}\n<` + `/script>`;
  const headInjected = `${CSP_META}${tokensStyle}${kitStyle}${sdkScript}`;

  html = injectHeadPayload(html, headInjected);

  if (nonEntryCount > 0 && params.loaderJs) {
    const safeBundleJson = JSON.stringify({
      entryDir,
      files: bundleMap,
    }).replace(/</g, "\\u003c");
    const loaderBlock =
      `<script id="noosalt-app-bundle" type="application/json">${safeBundleJson}</script>` +
      `<script>\n${escapeInlineScript(params.loaderJs)}\n<` +
      `/script>`;
    const bodyCloseIdx = findLastBodyCloseOutsideComments(html);
    if (bodyCloseIdx !== -1) {
      html =
        html.slice(0, bodyCloseIdx) + loaderBlock + html.slice(bodyCloseIdx);
    } else {
      html += loaderBlock;
    }
  }

  return html;
}
