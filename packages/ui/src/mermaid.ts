type PeleModule = typeof import("pele");

export type MermaidRenderResult =
  | { ok: true; svg: string }
  | { ok: false; error: string };

const MAX_MERMAID_SOURCE_CHARS = 64_000;
const MAX_CACHE_ENTRIES = 96;
const SVG_NS = "http://www.w3.org/2000/svg";
const FORBIDDEN_SVG_TAGS = new Set([
  "script",
  "iframe",
  "object",
  "embed",
  "foreignobject",
]);

let enginePromise: Promise<PeleModule> | null = null;
const svgCache = new Map<string, string>();

export function isMermaidLanguage(lang: string | null | undefined): boolean {
  return (lang ?? "").trim().toLowerCase() === "mermaid";
}

function loadMermaidEngine(): Promise<PeleModule> {
  if (!enginePromise) {
    enginePromise = import("pele").catch((err: unknown) => {
      enginePromise = null;
      throw err;
    });
  }
  return enginePromise;
}

function getCachedSvg(key: string): string | undefined {
  const hit = svgCache.get(key);
  if (hit === undefined) return undefined;
  svgCache.delete(key);
  svgCache.set(key, hit);
  return hit;
}

function setCachedSvg(key: string, svg: string): void {
  if (svgCache.has(key)) {
    svgCache.delete(key);
  } else if (svgCache.size >= MAX_CACHE_ENTRIES) {
    const oldest = svgCache.keys().next().value;
    if (oldest !== undefined) svgCache.delete(oldest);
  }
  svgCache.set(key, svg);
}

/**
 * Lazily loads the MIT-licensed `pele` renderer into a dedicated chunk on first
 * Mermaid diagram encounter and renders Mermaid syntax into a themeable SVG string.
 */
export async function renderMermaidSvg(
  source: string,
): Promise<MermaidRenderResult> {
  const trimmed = source.trim();
  if (!trimmed) {
    return { ok: false, error: "empty diagram" };
  }
  if (trimmed.length > MAX_MERMAID_SOURCE_CHARS) {
    return { ok: false, error: "diagram exceeds size limit" };
  }

  const cached = getCachedSvg(trimmed);
  if (cached !== undefined) {
    return { ok: true, svg: cached };
  }

  try {
    const engine = await loadMermaidEngine();
    const { svg } = engine.render(trimmed);
    if (typeof svg !== "string" || !svg.trim().startsWith("<svg")) {
      return { ok: false, error: "invalid SVG output" };
    }
    setCachedSvg(trimmed, svg);
    return { ok: true, svg };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, error: message || "render failed" };
  }
}

function isAllowedSvgHref(value: string): boolean {
  let clean = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code > 0x20 && code !== 0x7f) {
      clean += value[i];
    }
  }
  const lower = clean.toLowerCase();
  if (!lower || lower.startsWith("#")) return true;
  return lower.startsWith("https://") || lower.startsWith("http://");
}

function sanitizeSvgTree(root: Element): void {
  const stack: Element[] = [root];
  while (stack.length > 0) {
    const el = stack.pop()!;
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      if (name.startsWith("on")) {
        el.removeAttribute(attr.name);
        continue;
      }
      if (
        (name === "href" || name === "xlink:href") &&
        !isAllowedSvgHref(attr.value)
      ) {
        el.removeAttribute(attr.name);
      }
    }
    for (const child of Array.from(el.children)) {
      if (FORBIDDEN_SVG_TAGS.has(child.localName.toLowerCase())) {
        child.remove();
      } else {
        stack.push(child);
      }
    }
  }
}

/**
 * Parses an SVG string via `DOMParser` (never `innerHTML`), verifies and
 * sanitizes the SVG DOM tree, and imports it into `targetDoc`.
 */
export function parseSafeMermaidSvgElement(
  svgMarkup: string,
  targetDoc: Document = document,
): SVGSVGElement | null {
  if (typeof DOMParser === "undefined") return null;
  const parsed = new DOMParser().parseFromString(svgMarkup, "image/svg+xml");
  if (parsed.getElementsByTagName("parsererror").length > 0) {
    return null;
  }
  const root = parsed.documentElement;
  if (
    !root ||
    root.localName.toLowerCase() !== "svg" ||
    root.namespaceURI !== SVG_NS
  ) {
    return null;
  }
  sanitizeSvgTree(root);
  const adopted = targetDoc.importNode(root, true);
  return adopted as unknown as SVGSVGElement;
}

export function mountMermaidSvgInto(
  container: HTMLElement,
  svgMarkup: string,
): boolean {
  const svgEl = parseSafeMermaidSvgElement(svgMarkup, container.ownerDocument);
  if (!svgEl) return false;
  container.replaceChildren(svgEl);
  return true;
}

export function clearMermaidCacheForTest(): void {
  svgCache.clear();
}
