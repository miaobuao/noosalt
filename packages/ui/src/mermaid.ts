type PeleModule = typeof import("pele");

export type MermaidRenderResult =
  | { ok: true; svg: string }
  | { ok: false; error: string };

const MAX_MERMAID_SOURCE_CHARS = 64_000;
const MAX_CACHE_ENTRIES = 96;
const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Strict SVG element allowlist for rendered Mermaid diagrams.
 * Blocks `<style>`, SMIL animations (`<animate>`, `<animateMotion>`, `<animateTransform>`, `<set>`),
 * `<script>`, `<foreignObject>`, `<a>`, `<iframe>`, `<object>`, `<embed>`, and all HTML elements.
 */
const ALLOWED_SVG_TAGS = new Set([
  "svg",
  "g",
  "defs",
  "symbol",
  "marker",
  "clippath",
  "mask",
  "pattern",
  "title",
  "desc",
  "path",
  "rect",
  "circle",
  "ellipse",
  "line",
  "polyline",
  "polygon",
  "text",
  "tspan",
  "textpath",
  "use",
  "image",
  "lineargradient",
  "radialgradient",
  "stop",
  "filter",
  "fegaussianblur",
  "feoffset",
  "feblend",
  "fecolormatrix",
  "fedropshadow",
  "femerge",
  "femergenode",
  "feflood",
  "fecomposite",
  "feimage",
]);

/** Elements permitted to carry a local `#id` fragment `href` / `xlink:href`. */
const FRAGMENT_HREF_TAGS = new Set([
  "use",
  "image",
  "feimage",
  "textpath",
  "lineargradient",
  "radialgradient",
  "pattern",
]);

const ALLOWED_SVG_ATTRS = new Set([
  "id",
  "class",
  "role",
  "aria-label",
  "aria-labelledby",
  "aria-describedby",
  "aria-hidden",
  "aria-roledescription",
  "xmlns",
  "xmlns:xlink",
  "xml:space",
  "viewbox",
  "preserveaspectratio",
  "width",
  "height",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "cx",
  "cy",
  "r",
  "rx",
  "ry",
  "dx",
  "dy",
  "d",
  "points",
  "transform",
  "transform-origin",
  "fill",
  "fill-opacity",
  "fill-rule",
  "stroke",
  "stroke-width",
  "stroke-opacity",
  "stroke-linecap",
  "stroke-linejoin",
  "stroke-dasharray",
  "stroke-dashoffset",
  "stroke-miterlimit",
  "opacity",
  "color",
  "visibility",
  "display",
  "overflow",
  "clip-path",
  "clip-rule",
  "mask",
  "filter",
  "marker-start",
  "marker-mid",
  "marker-end",
  "font-family",
  "font-size",
  "font-weight",
  "font-style",
  "font-variant",
  "text-anchor",
  "dominant-baseline",
  "alignment-baseline",
  "letter-spacing",
  "word-spacing",
  "text-decoration",
  "direction",
  "textlength",
  "lengthadjust",
  "markerwidth",
  "markerheight",
  "markerunits",
  "refx",
  "refy",
  "orient",
  "patternunits",
  "patterncontentunits",
  "patterntransform",
  "gradientunits",
  "gradienttransform",
  "spreadmethod",
  "offset",
  "stop-color",
  "stop-opacity",
  "fx",
  "fy",
  "fr",
  "stddeviation",
  "result",
  "in",
  "in2",
  "mode",
  "values",
  "type",
  "flood-color",
  "flood-opacity",
  "operator",
  "k1",
  "k2",
  "k3",
  "k4",
  "filterunits",
  "primitiveunits",
  "focusable",
  "vector-effect",
  "paint-order",
  "shape-rendering",
  "text-rendering",
  "style",
  "href",
  "xlink:href",
]);

const URL_REFERENCE_ATTRS = new Set([
  "fill",
  "stroke",
  "clip-path",
  "mask",
  "filter",
  "marker-start",
  "marker-mid",
  "marker-end",
]);

const SAFE_DATA_ATTR_RE = /^data-[a-z0-9-]+$/;
const FRAGMENT_ID_RE = /^#[A-Za-z_][A-Za-z0-9_.:-]*$/;
const LOCAL_URL_FUNC_RE = /^url\(\s*['"]?#[A-Za-z_][A-Za-z0-9_.:-]*['"]?\s*\)$/i;
const UNSAFE_STYLE_RE =
  /(?:url\s*\(|@import|expression\s*\(|-moz-binding|behavior\s*:|javascript\s*:)/i;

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

function stripControlAndSpaces(value: string): string {
  let clean = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code > 0x20 && code !== 0x7f) {
      clean += value[i];
    }
  }
  return clean;
}

function isAllowedFragmentHref(tagName: string, value: string): boolean {
  if (!FRAGMENT_HREF_TAGS.has(tagName)) return false;
  const clean = stripControlAndSpaces(value);
  return FRAGMENT_ID_RE.test(clean);
}

function isSafeSvgStyle(value: string): boolean {
  // Strip CSS comments and control characters before checking for unsafe functions.
  const withoutComments = value.replace(/\/\*[\s\S]*?\*\//g, "");
  return !UNSAFE_STYLE_RE.test(withoutComments);
}

function isSafeUrlReferenceAttr(value: string): boolean {
  const trimmed = value.trim();
  if (!/url\s*\(/i.test(trimmed)) return true;
  return LOCAL_URL_FUNC_RE.test(trimmed);
}

export interface SanitizableSvgElement {
  localName: string;
  namespaceURI: string | null;
  attributes: Iterable<{ name: string; value: string }>;
  children: Iterable<SanitizableSvgElement>;
  removeAttribute(name: string): void;
  remove(): void;
}

/**
 * Enforces the strict SVG element and attribute allowlist on a parsed SVG DOM tree.
 */
export function sanitizeSvgTree(root: SanitizableSvgElement): void {
  const stack: SanitizableSvgElement[] = [root];
  while (stack.length > 0) {
    const el = stack.pop()!;
    const tag = el.localName.toLowerCase();
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      if (name.startsWith("on")) {
        el.removeAttribute(attr.name);
        continue;
      }
      const allowed = ALLOWED_SVG_ATTRS.has(name) || SAFE_DATA_ATTR_RE.test(name);
      if (!allowed) {
        el.removeAttribute(attr.name);
        continue;
      }
      if (name === "href" || name === "xlink:href") {
        if (!isAllowedFragmentHref(tag, attr.value)) {
          el.removeAttribute(attr.name);
        }
        continue;
      }
      if (name === "style") {
        if (!isSafeSvgStyle(attr.value)) {
          el.removeAttribute(attr.name);
        }
        continue;
      }
      if (URL_REFERENCE_ATTRS.has(name) && !isSafeUrlReferenceAttr(attr.value)) {
        el.removeAttribute(attr.name);
      }
    }
    for (const child of Array.from(el.children)) {
      const childTag = child.localName.toLowerCase();
      const validNs = child.namespaceURI === null || child.namespaceURI === SVG_NS;
      if (!validNs || !ALLOWED_SVG_TAGS.has(childTag)) {
        child.remove();
      } else {
        stack.push(child);
      }
    }
  }
}

/**
 * Parses an SVG string via `DOMParser` (never `innerHTML`), verifies and
 * sanitizes the SVG DOM tree against the strict allowlist, and imports it into `targetDoc`.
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
