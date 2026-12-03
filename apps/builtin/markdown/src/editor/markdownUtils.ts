export interface OutlineItem {
  level: number;
  text: string;
  line: number; // 1-based
}

export interface MarkdownDocStats {
  words: number;
  chars: number;
  lines: number;
  readingMinutes: number;
}

export type TableAlign = "left" | "center" | "right";

export interface ParsedMarkdownTable {
  headers: string[];
  alignments: TableAlign[];
  rows: string[][];
}

/**
 * Strip inline Markdown syntax markers from heading text for clean outline labels.
 */
function cleanHeadingText(raw: string): string {
  return raw
    .replace(/\s+#+\s*$/, "")
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/(\*\*|__|~~|\*|_)/g, "")
    .trim();
}

/**
 * Extract ATX headings while skipping fenced code blocks and leading YAML frontmatter.
 */
export function extractOutline(text: string): OutlineItem[] {
  const items: OutlineItem[] = [];
  const lines = text.split("\n");
  let fenceChar: string | null = null;
  let fenceLen = 0;
  let inFrontmatter = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (i === 0 && line.trim() === "---") {
      inFrontmatter = true;
      continue;
    }
    if (inFrontmatter) {
      if (line.trim() === "---" || line.trim() === "...") {
        inFrontmatter = false;
      }
      continue;
    }

    const fenceMatch = /^\s*(`{3,}|~{3,})/.exec(line);
    if (fenceMatch && fenceMatch[1]) {
      const marker = fenceMatch[1];
      if (!fenceChar) {
        fenceChar = marker[0] ?? "`";
        fenceLen = marker.length;
      } else if (marker[0] === fenceChar && marker.length >= fenceLen) {
        fenceChar = null;
        fenceLen = 0;
      }
      continue;
    }
    if (fenceChar) continue;

    const headingMatch = /^(#{1,6})\s+(.+)$/.exec(line);
    if (headingMatch && headingMatch[1] && headingMatch[2]) {
      const cleaned = cleanHeadingText(headingMatch[2]);
      if (cleaned) {
        items.push({
          level: headingMatch[1].length,
          text: cleaned,
          line: i + 1,
        });
      }
    }
  }
  return items;
}

const CJK_CHAR_RE =
  /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]/g;
const LATIN_WORD_RE = /[A-Za-z0-9]+(?:['’-][A-Za-z0-9]+)*/g;

/**
 * CJK-aware word count and reading time estimate (~260 words/min).
 */
export function computeMarkdownStats(text: string): MarkdownDocStats {
  const chars = text.length;
  const lines = text.length === 0 ? 1 : text.split("\n").length;

  // Strip frontmatter & markdown punctuation noise for accurate word counts.
  const withoutFrontmatter = text.replace(/^---\n[\s\S]*?\n---(?:\n|$)/, "");
  const cjkMatches = withoutFrontmatter.match(CJK_CHAR_RE);
  const latinMatches = withoutFrontmatter.match(LATIN_WORD_RE);
  const words = (cjkMatches ? cjkMatches.length : 0) + (latinMatches ? latinMatches.length : 0);
  const readingMinutes = words === 0 ? 0 : Math.max(1, Math.round(words / 260));
  return { words, chars, lines, readingMinutes };
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) {
    trimmed = trimmed.slice(0, -1);
  }
  const cells: string[] = [];
  let cur = "";
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (ch === "\\" && trimmed[i + 1] === "|") {
      cur += "|";
      i++;
    } else if (ch === "|") {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

/**
 * Parse a GFM pipe table block into headers, column alignments, and body rows.
 */
export function parseMarkdownTable(raw: string): ParsedMarkdownTable | null {
  const lines = raw
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) return null;

  const headers = splitTableRow(lines[0]!);
  const sepCells = splitTableRow(lines[1]!);
  if (headers.length === 0 || sepCells.length === 0) return null;

  const alignments: TableAlign[] = headers.map((_, idx) => {
    const sep = (sepCells[idx] || "").trim();
    const left = sep.startsWith(":");
    const right = sep.endsWith(":");
    if (left && right) return "center";
    if (right) return "right";
    return "left";
  });

  const rows: string[][] = [];
  for (let i = 2; i < lines.length; i++) {
    const cells = splitTableRow(lines[i]!);
    const normalized = headers.map((_, idx) => cells[idx] ?? "");
    rows.push(normalized);
  }
  return { headers, alignments, rows };
}

const SAFE_RASTER_EXT_TO_MIME: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  avif: "image/avif",
  bmp: "image/bmp",
  ico: "image/x-icon",
};

const SAFE_DATA_IMAGE_RE = /^data:image\/(png|jpe?g|gif|webp|avif);base64,[A-Za-z0-9+/=\s]+$/i;

export function isSafeRasterDataUri(src: string): boolean {
  return SAFE_DATA_IMAGE_RE.test(src.trim());
}

export function inferSafeRasterMime(pathOrSrc: string): string | null {
  const clean = pathOrSrc.split(/[?#]/)[0] ?? "";
  const dot = clean.lastIndexOf(".");
  if (dot < 0) return null;
  const ext = clean.slice(dot + 1).toLowerCase();
  return SAFE_RASTER_EXT_TO_MIME[ext] ?? null;
}

export function isExternalHref(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return (
    lower.startsWith("https://") ||
    lower.startsWith("http://") ||
    lower.startsWith("mailto:")
  );
}

/**
 * Resolve a Markdown image path against the currently opened document path without allowing
 * traversal above root. Returns null for external URLs, unsupported schemes, or non-raster paths.
 */
export function resolveMarkdownImagePath(
  docPath: string | null | undefined,
  rawSrc: string,
): string | null {
  const trimmed = rawSrc.trim();
  if (!trimmed) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed)) return null;

  const cleanSrc = trimmed.split(/[?#]/)[0] ?? "";
  if (!cleanSrc || !inferSafeRasterMime(cleanSrc)) return null;

  let decoded: string;
  try {
    decoded = decodeURIComponent(cleanSrc);
  } catch {
    decoded = cleanSrc;
  }

  const baseParts: string[] = [];
  if (!decoded.startsWith("/")) {
    if (!docPath) return null;
    const docSegments = docPath.split("/").filter(Boolean);
    docSegments.pop(); // drop current file name
    baseParts.push(...docSegments);
  }

  const parts = [...baseParts];
  for (const seg of decoded.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (parts.length === 0) return null;
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  if (parts.length === 0) return null;
  return `/${parts.join("/")}`;
}

/**
 * Find the 1-based line number of a heading matching a `#slug` anchor.
 */
export function findHeadingLineBySlug(
  outline: ReadonlyArray<OutlineItem>,
  hashFragment: string,
): number | null {
  const slugify = (s: string) =>
    s
      .trim()
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\s-]/gu, "")
      .replace(/\s+/g, "-");
  const target = slugify(decodeURIComponent(hashFragment.replace(/^#/, "")));
  if (!target) return null;
  for (const item of outline) {
    if (slugify(item.text) === target) return item.line;
  }
  return null;
}
