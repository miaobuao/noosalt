import MiniSearch from "minisearch";
import { minimatch } from "minimatch";
import type { ToolCatalogEntry } from "../domain/types.ts";

export interface ToolSelectionQuery {
  names?: string[];
  namespace?: string;
  pattern?: string;
  query?: string;
  limit?: number;
}

export interface ToolSelectionResult {
  matched: ToolCatalogEntry[];
  tier: "exact" | "filter" | "search";
  missingNames: string[];
}

const wordSegmenter =
  typeof Intl !== "undefined" && typeof Intl.Segmenter === "function"
    ? new Intl.Segmenter("zh", { granularity: "word" })
    : null;

function splitIdentifierSegments(token: string): string[] {
  const spaced = token
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[._/:-]+/g, " ");
  return spaced
    .toLowerCase()
    .split(/\s+/)
    .filter((s) => s.length > 0);
}

/**
 * CJK + ASCII identifier-aware tokenizer for deterministic tool selection.
 * Uses `Intl.Segmenter` when available so unspaced Chinese/Japanese/Korean
 * phrases tokenize reliably without dropping short tokens or compound names.
 */
export function tokenizeToolQuery(text: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  const tokens = new Set<string>();

  if (wordSegmenter) {
    for (const seg of wordSegmenter.segment(trimmed)) {
      const piece = seg.segment.trim();
      if (!piece) continue;
      if (/^[\p{P}\p{S}\s]+$/u.test(piece)) continue;
      const lower = piece.toLowerCase();
      tokens.add(lower);
      for (const sub of splitIdentifierSegments(piece)) {
        tokens.add(sub);
      }
      // Emit bigrams for longer CJK runs so partial phrases still match cleanly
      if (/^[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]{2,}$/u.test(lower)) {
        const chars = Array.from(lower);
        for (let i = 0; i < chars.length; i += 1) {
          tokens.add(chars[i]!);
          if (i + 1 < chars.length) {
            tokens.add(`${chars[i]!}${chars[i + 1]!}`);
          }
        }
      }
    }
  } else {
    for (const sub of splitIdentifierSegments(trimmed)) {
      tokens.add(sub);
    }
  }

  return [...tokens];
}

function matchesWildcardOrSubstring(target: string, rawPattern: string): boolean {
  const clean = rawPattern.trim();
  if (!clean) return true;
  const hasGlob = /[*?[\]{}]/.test(clean);
  if (!hasGlob) {
    return target.toLowerCase().includes(clean.toLowerCase());
  }
  return minimatch(target, clean, { nocase: true, matchBase: !clean.includes("/") });
}

interface SearchableToolLike {
  name: string;
  description: string;
  namespace?: string;
}

/**
 * Ranks tools using MiniSearch BM25+ with CJK `Intl.Segmenter` tokenization and
 * exact-name boost, tie-breaking deterministically by tool name.
 */
export function rankSearchableTools<T extends SearchableToolLike>(
  queryRaw: string,
  tools: ReadonlyArray<T>,
  limit?: number,
): T[] {
  const queryLower = queryRaw.trim().toLowerCase();
  const queryTokens = tokenizeToolQuery(queryRaw);
  if (!queryLower || queryTokens.length === 0) {
    return limit !== undefined ? tools.slice(0, limit) : [...tools];
  }

  const index = new MiniSearch<SearchableToolLike & { _idx: number }>({
    idField: "_idx",
    fields: ["name", "namespace", "description"],
    extractField: (doc, fieldName) =>
      String((doc as unknown as Record<string, unknown>)[fieldName] ?? ""),
    tokenize: (text) => tokenizeToolQuery(text),
    processTerm: (term) => term.toLowerCase(),
  });

  const indexed = tools.map((tool, _idx) => ({
    _idx,
    name: tool.name,
    namespace: tool.namespace ?? "",
    description: tool.description,
  }));
  index.addAll(indexed);

  const hits = index.search(queryRaw, {
    boost: { name: 4, namespace: 2, description: 1 },
    prefix: true,
    combineWith: "OR",
  });

  const scoreByIdx = new Map<number, number>();
  for (const h of hits) {
    scoreByIdx.set(Number(h.id), h.score);
  }
  // Ensure literal substring matches on tool name/description are surfaced even if unsplit
  for (const item of indexed) {
    const nameLower = item.name.toLowerCase();
    const nsLower = item.namespace.toLowerCase();
    const prev = scoreByIdx.get(item._idx) ?? 0;
    let bonus = 0;
    if (nameLower === queryLower) bonus += 20;
    else if (nameLower.includes(queryLower)) bonus += 6;
    else if (nsLower.includes(queryLower)) bonus += 3;
    if (prev > 0 || bonus > 0) {
      scoreByIdx.set(item._idx, prev + bonus);
    }
  }

  const ranked = [...scoreByIdx.entries()]
    .map(([idx, score]) => ({ tool: tools[idx]!, score }))
    .sort((a, b) =>
      b.score !== a.score
        ? b.score - a.score
        : a.tool.name.localeCompare(b.tool.name),
    )
    .map((entry) => entry.tool);

  return limit !== undefined ? ranked.slice(0, limit) : ranked;
}

/**
 * Deterministic 3-tier tool lookup:
 * 1) Exact `names[]`
 * 2) Structural `namespace` / `pattern` filter (`minimatch`)
 * 3) CJK-aware `Intl.Segmenter` + identifier-split + `MiniSearch` BM25 search
 */
export function resolveToolSelection(
  catalog: ReadonlyArray<ToolCatalogEntry>,
  input: ToolSelectionQuery,
): ToolSelectionResult {
  const limit = Math.max(1, Math.min(50, input.limit ?? 12));
  const byName = new Map<string, ToolCatalogEntry>();
  for (const entry of catalog) {
    byName.set(entry.name, entry);
  }

  if (input.names && input.names.length > 0) {
    const matched: ToolCatalogEntry[] = [];
    const missingNames: string[] = [];
    const seen = new Set<string>();
    for (const rawName of input.names) {
      const clean = rawName.trim();
      if (!clean) continue;
      const hit = byName.get(clean);
      if (hit) {
        if (!seen.has(hit.name)) {
          seen.add(hit.name);
          matched.push(hit);
        }
      } else {
        missingNames.push(clean);
      }
    }
    return { matched: matched.slice(0, limit), tier: "exact", missingNames };
  }

  const hasNs = Boolean(input.namespace && input.namespace.trim());
  const hasPattern = Boolean(input.pattern && input.pattern.trim());
  if (hasNs || hasPattern) {
    const ns = input.namespace?.trim().toLowerCase() ?? "";
    const pattern = input.pattern?.trim() ?? "";
    const filtered = catalog
      .filter((entry) => {
        if (ns) {
          const entryNs = entry.namespace.toLowerCase();
          if (entryNs !== ns && !entryNs.startsWith(`${ns}.`)) return false;
        }
        if (pattern) {
          return (
            matchesWildcardOrSubstring(entry.name, pattern) ||
            matchesWildcardOrSubstring(entry.namespace, pattern)
          );
        }
        return true;
      })
      .slice()
      .sort((a, b) => a.name.localeCompare(b.name))
      .slice(0, limit);
    return { matched: filtered, tier: "filter", missingNames: [] };
  }

  const query = input.query?.trim() ?? "";
  if (!query) {
    return {
      matched: catalog
        .slice()
        .sort((a, b) => a.name.localeCompare(b.name))
        .slice(0, limit),
      tier: "search",
      missingNames: [],
    };
  }

  return {
    matched: rankSearchableTools(query, catalog, limit),
    tier: "search",
    missingNames: [],
  };
}
