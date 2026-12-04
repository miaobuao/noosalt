import {
  compareCodeUnits,
  type CallOptions,
  type FsDirEntry,
  type FsStat,
} from "@spacekernel/sdk";
import {
  canonicalizeFsPath,
  isSafeSegment,
  parseSpacePath,
} from "../transfer/crossSpaceTransfer.ts";

// ---------------------------------------------------------------------------
// Shared path helpers
// ---------------------------------------------------------------------------

export function joinFsPaths(base: string, name: string): string {
  const cleanBase = base === "/" ? "" : base.replace(/\/+$/, "");
  const cleanName = name.replace(/^\/+/, "");
  if (!cleanName) return cleanBase || "/";
  return `${cleanBase}/${cleanName}`;
}

export function parentFsPath(fullPath: string): string {
  const canonical = canonicalizeFsPath(fullPath);
  if (!canonical || canonical === "/") return "/";
  const idx = canonical.lastIndexOf("/");
  return idx <= 0 ? "/" : canonical.slice(0, idx);
}

export function baseNameFsPath(fullPath: string): string {
  const canonical = canonicalizeFsPath(fullPath);
  if (!canonical || canonical === "/") return "";
  const idx = canonical.lastIndexOf("/");
  return idx < 0 ? canonical : canonical.slice(idx + 1);
}

export function isSameOrDescendantPath(
  ancestorPath: string,
  candidatePath: string,
): boolean {
  const ancestor = canonicalizeFsPath(ancestorPath);
  const candidate = canonicalizeFsPath(candidatePath);
  if (!ancestor || !candidate) return false;
  if (ancestor === candidate) return true;
  if (ancestor === "/") return true;
  return candidate.startsWith(`${ancestor}/`);
}

/**
 * Deduplicates canonical paths and removes any path that is a strict descendant
 * of another path in the same list, preserving deterministic parent-first order.
 */
export function pruneNestedPaths(paths: readonly string[]): string[] {
  const canonical: string[] = [];
  const seen = new Set<string>();
  for (const raw of paths) {
    const c = canonicalizeFsPath(raw);
    if (!c || seen.has(c)) continue;
    seen.add(c);
    canonical.push(c);
  }
  const byDepth = canonical
    .slice()
    .sort((a, b) => a.length - b.length || compareCodeUnits(a, b));
  const kept: string[] = [];
  for (const p of byDepth) {
    if (kept.some((anc) => isSameOrDescendantPath(anc, p))) {
      continue;
    }
    kept.push(p);
  }
  const keptSet = new Set(kept);
  return canonical.filter((p) => keptSet.has(p));
}

// ---------------------------------------------------------------------------
// 1. Safe bounded post-order recursive removal & protected root guard
// ---------------------------------------------------------------------------

export type RemoveErrorCode =
  | "invalid_path"
  | "protected_root"
  | "depth_limit"
  | "entry_limit";

export class RemoveError extends Error {
  readonly code: RemoveErrorCode;

  constructor(code: RemoveErrorCode, message: string) {
    super(message);
    this.name = "RemoveError";
    this.code = code;
  }
}

export interface RemoveFsAdapter {
  stat(path: string, opts?: CallOptions): Promise<Pick<FsStat, "kind">>;
  readdir(path: string, opts?: CallOptions): Promise<FsDirEntry[]>;
  remove(path: string, opts?: CallOptions): Promise<void>;
}

export interface RemoveRecursiveOptions {
  signal?: AbortSignal;
  maxDepth?: number;
  maxEntries?: number;
  onProgress?: (removedCount: number, currentPath: string) => void;
}

export const DEFAULT_REMOVE_MAX_DEPTH = 32;
export const DEFAULT_REMOVE_MAX_ENTRIES = 20_000;

/**
 * Returns true if `rawPath` is invalid or refers to a protected volume/system
 * root that must never be removed (`/`, `/spaces`, `/local`, `/spaces/<hex>`,
 * `/spaces/<hex>/data`, `/spaces/<hex>/.meta`, or read-only system trees).
 */
export function isProtectedRemovePath(rawPath: string): boolean {
  const canonical = canonicalizeFsPath(rawPath);
  if (!canonical) return true;
  if (
    canonical === "/" ||
    canonical === "/spaces" ||
    canonical === "/local" ||
    canonical.startsWith("/local/") ||
    canonical === "/sys" ||
    canonical.startsWith("/sys/") ||
    canonical === "/app" ||
    canonical.startsWith("/app/") ||
    canonical === "/dev" ||
    canonical.startsWith("/dev/") ||
    canonical === "/open"
  ) {
    return true;
  }
  const sp = parseSpacePath(canonical);
  if (sp && sp.relativePath === "/") {
    return true;
  }
  return false;
}

function createAbortError(message = "Operation cancelled"): Error {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError();
  }
}

/**
 * Safely deletes a file, append log, or non-empty directory in strict depth-first
 * post-order (children before parent) with depth and entry-count bounds and
 * refusal on protected volume/system roots.
 */
export async function removeRecursive(
  fs: RemoveFsAdapter,
  fullPath: string,
  opts?: RemoveRecursiveOptions,
): Promise<{ removedCount: number }> {
  const canonical = canonicalizeFsPath(fullPath);
  if (!canonical) {
    throw new RemoveError("invalid_path", "Invalid path for deletion.");
  }
  if (isProtectedRemovePath(canonical)) {
    throw new RemoveError(
      "protected_root",
      `Refusing to remove protected root path: ${canonical}`,
    );
  }

  const signal = opts?.signal;
  const maxDepth = opts?.maxDepth ?? DEFAULT_REMOVE_MAX_DEPTH;
  const maxEntries = opts?.maxEntries ?? DEFAULT_REMOVE_MAX_ENTRIES;
  let removedCount = 0;
  let visitedEntries = 0;

  async function walkAndRemove(targetPath: string, depth: number): Promise<void> {
    throwIfAborted(signal);
    if (depth > maxDepth) {
      throw new RemoveError(
        "depth_limit",
        `Directory nesting exceeds safe delete depth limit (${maxDepth}).`,
      );
    }
    visitedEntries += 1;
    if (visitedEntries > maxEntries) {
      throw new RemoveError(
        "entry_limit",
        `Deletion exceeds safe entry limit (${maxEntries}).`,
      );
    }

    const st = await fs.stat(targetPath, { signal });
    if (st.kind === "Directory") {
      const children = await fs.readdir(targetPath, { signal });
      for (const child of children) {
        throwIfAborted(signal);
        if (!isSafeSegment(child.name)) continue;
        const childPath = joinFsPaths(targetPath, child.name);
        if (child.kind === "Directory") {
          await walkAndRemove(childPath, depth + 1);
        } else {
          visitedEntries += 1;
          if (visitedEntries > maxEntries) {
            throw new RemoveError(
              "entry_limit",
              `Deletion exceeds safe entry limit (${maxEntries}).`,
            );
          }
          await fs.remove(childPath, { signal });
          removedCount += 1;
          opts?.onProgress?.(removedCount, childPath);
        }
      }
    }

    throwIfAborted(signal);
    await fs.remove(targetPath, { signal });
    removedCount += 1;
    opts?.onProgress?.(removedCount, targetPath);
  }

  await walkAndRemove(canonical, 0);
  return { removedCount };
}

// ---------------------------------------------------------------------------
// 2. Multi-select state & reducer
// ---------------------------------------------------------------------------

export interface SelectionState {
  selected: ReadonlySet<string>;
  anchor: string | null;
  focused: string | null;
}

export interface SelectionClickModifiers {
  shiftKey?: boolean;
  metaKey?: boolean;
  ctrlKey?: boolean;
}

export const EMPTY_SELECTION: SelectionState = {
  selected: new Set<string>(),
  anchor: null,
  focused: null,
};

export function selectSinglePath(path: string): SelectionState {
  return {
    selected: new Set([path]),
    anchor: path,
    focused: path,
  };
}

export function toggleSelectPath(
  state: SelectionState,
  path: string,
): SelectionState {
  const next = new Set(state.selected);
  const wasSelected = next.has(path);
  if (wasSelected) {
    next.delete(path);
  } else {
    next.add(path);
  }
  let nextAnchor = state.anchor;
  if (!wasSelected) {
    nextAnchor = path;
  } else if (state.anchor === path) {
    const remaining = Array.from(next);
    nextAnchor = remaining.length > 0 ? remaining[remaining.length - 1]! : null;
  }
  return {
    selected: next,
    anchor: nextAnchor,
    focused: path,
  };
}

export function selectRangeToPath(
  state: SelectionState,
  orderedPaths: readonly string[],
  targetPath: string,
  additive = false,
): SelectionState {
  const targetIdx = orderedPaths.indexOf(targetPath);
  if (targetIdx < 0) return state;
  const anchorCandidate = state.anchor ?? state.focused;
  const anchorIdx = anchorCandidate
    ? orderedPaths.indexOf(anchorCandidate)
    : -1;
  if (anchorIdx < 0) {
    return selectSinglePath(targetPath);
  }
  const lo = Math.min(anchorIdx, targetIdx);
  const hi = Math.max(anchorIdx, targetIdx);
  const next = additive ? new Set(state.selected) : new Set<string>();
  for (let i = lo; i <= hi; i++) {
    const p = orderedPaths[i];
    if (p) next.add(p);
  }
  return {
    selected: next,
    anchor: orderedPaths[anchorIdx]!,
    focused: targetPath,
  };
}

export function applySelectionClick(
  state: SelectionState,
  orderedPaths: readonly string[],
  targetPath: string,
  mods: SelectionClickModifiers,
): SelectionState {
  if (mods.shiftKey) {
    return selectRangeToPath(
      state,
      orderedPaths,
      targetPath,
      Boolean(mods.metaKey || mods.ctrlKey),
    );
  }
  if (mods.metaKey || mods.ctrlKey) {
    return toggleSelectPath(state, targetPath);
  }
  return selectSinglePath(targetPath);
}

export function selectAllPaths(orderedPaths: readonly string[]): SelectionState {
  if (orderedPaths.length === 0) return EMPTY_SELECTION;
  return {
    selected: new Set(orderedPaths),
    anchor: orderedPaths[0] ?? null,
    focused: orderedPaths[0] ?? null,
  };
}

export function reconcileSelection(
  state: SelectionState,
  validPaths: ReadonlySet<string>,
): SelectionState {
  if (state.selected.size === 0 && !state.anchor && !state.focused) {
    return state;
  }
  const next = new Set<string>();
  for (const p of state.selected) {
    if (validPaths.has(p)) next.add(p);
  }
  const anchor = state.anchor && validPaths.has(state.anchor) ? state.anchor : null;
  const focused = state.focused && validPaths.has(state.focused) ? state.focused : null;
  if (
    next.size === state.selected.size &&
    anchor === state.anchor &&
    focused === state.focused
  ) {
    return state;
  }
  return {
    selected: next,
    anchor: anchor ?? (next.size > 0 ? Array.from(next)[0]! : null),
    focused: focused ?? (next.size > 0 ? Array.from(next)[0]! : null),
  };
}

export function moveSelectionByArrow(
  state: SelectionState,
  orderedPaths: readonly string[],
  delta: number,
  extend = false,
): SelectionState {
  if (orderedPaths.length === 0) return EMPTY_SELECTION;
  const currentPath =
    (state.focused && orderedPaths.includes(state.focused) ? state.focused : null) ??
    (state.anchor && orderedPaths.includes(state.anchor) ? state.anchor : null) ??
    orderedPaths.find((p) => state.selected.has(p)) ??
    null;

  if (!currentPath) {
    const startIdx = delta >= 0 ? 0 : orderedPaths.length - 1;
    return selectSinglePath(orderedPaths[startIdx]!);
  }

  const curIdx = orderedPaths.indexOf(currentPath);
  const nextIdx = Math.max(0, Math.min(orderedPaths.length - 1, curIdx + delta));
  const nextPath = orderedPaths[nextIdx]!;
  if (extend) {
    return selectRangeToPath(state, orderedPaths, nextPath, false);
  }
  return selectSinglePath(nextPath);
}

export function primarySelectedPath(
  state: SelectionState,
  orderedPaths: readonly string[],
): string | null {
  if (state.focused && state.selected.has(state.focused)) {
    return state.focused;
  }
  for (const p of orderedPaths) {
    if (state.selected.has(p)) return p;
  }
  for (const p of state.selected) {
    return p;
  }
  return null;
}

// ---------------------------------------------------------------------------
// 3. Sorting (Name, Size, Kind)
// ---------------------------------------------------------------------------

export type FilesSortKey = "name" | "size" | "kind";
export type FilesSortDir = "asc" | "desc";

export interface FilesSortSpec {
  key: FilesSortKey;
  dir: FilesSortDir;
}

export const DEFAULT_FILES_SORT: FilesSortSpec = {
  key: "name",
  dir: "asc",
};

export function extractFileExtension(name: string): string {
  const trimmed = name.trim();
  const dot = trimmed.lastIndexOf(".");
  if (dot <= 0 || dot >= trimmed.length - 1) return "";
  return trimmed.slice(dot + 1).toLowerCase();
}

export function entryKindSortKey(entry: Pick<FsDirEntry, "kind" | "name">): string {
  if (entry.kind === "Directory") return "0:folder";
  if (entry.kind === "AppendLog") return "2:log";
  const ext = extractFileExtension(entry.name);
  return ext ? `1:ext:${ext}` : "1:file";
}

function compareNames(aName: string, bName: string): number {
  const cmp = aName
    .toLowerCase()
    .localeCompare(bName.toLowerCase(), undefined, { numeric: true, sensitivity: "base" });
  if (cmp !== 0) return cmp;
  return compareCodeUnits(aName, bName);
}

/**
 * Compares two directory entries keeping Directories grouped above non-directories
 * while sorting by `name`, `size`, or `kind` in `asc` or `desc` direction.
 */
export function compareDirEntries(
  a: Pick<FsDirEntry, "name" | "kind" | "size">,
  b: Pick<FsDirEntry, "name" | "kind" | "size">,
  spec: FilesSortSpec,
): number {
  const ad = a.kind === "Directory" ? 0 : 1;
  const bd = b.kind === "Directory" ? 0 : 1;
  if (ad !== bd) return ad - bd;

  const mult = spec.dir === "desc" ? -1 : 1;

  if (spec.key === "name") {
    return compareNames(a.name, b.name) * mult;
  }

  if (spec.key === "size") {
    if (ad === 0) {
      return compareNames(a.name, b.name);
    }
    const asz = typeof a.size === "number" && Number.isFinite(a.size) ? a.size : 0;
    const bsz = typeof b.size === "number" && Number.isFinite(b.size) ? b.size : 0;
    if (asz !== bsz) return (asz - bsz) * mult;
    return compareNames(a.name, b.name);
  }

  // kind
  if (ad === 0) {
    return compareNames(a.name, b.name);
  }
  const ak = entryKindSortKey(a);
  const bk = entryKindSortKey(b);
  if (ak !== bk) {
    return compareCodeUnits(ak, bk) * mult;
  }
  return compareNames(a.name, b.name);
}

export function sortDirEntries<T extends Pick<FsDirEntry, "name" | "kind" | "size">>(
  items: readonly T[],
  spec: FilesSortSpec,
): T[] {
  return items.slice().sort((a, b) => compareDirEntries(a, b, spec));
}

// ---------------------------------------------------------------------------
// 4. Bounded async recursive search (BFS with AbortSignal)
// ---------------------------------------------------------------------------

export interface RecursiveSearchFsAdapter {
  readdir(path: string, opts?: CallOptions): Promise<FsDirEntry[]>;
}

export interface SearchResultEntry {
  entry: FsDirEntry;
  fullPath: string;
  /** Relative folder path under `rootDir` (empty string for direct children). */
  relativeDir: string;
  /** Relative path under `rootDir`, e.g. `projects/2026/notes.md`. */
  relativePath: string;
  score: number;
}

export type QueryMatchFn = (
  query: string,
  name: string,
  relativePath: string,
) => number | null;

export interface RecursiveSearchOptions {
  fs: RecursiveSearchFsAdapter;
  rootDir: string;
  query: string;
  signal?: AbortSignal;
  maxEntries?: number;
  maxDepth?: number;
  maxResults?: number;
  matchQuery?: QueryMatchFn;
  onBatch?: (
    results: SearchResultEntry[],
    meta: { scanned: number; truncated: boolean },
  ) => void;
}

export interface RecursiveSearchOutcome {
  results: SearchResultEntry[];
  scanned: number;
  truncated: boolean;
}

export const DEFAULT_SEARCH_MAX_ENTRIES = 2_000;
export const DEFAULT_SEARCH_MAX_DEPTH = 16;
export const DEFAULT_SEARCH_MAX_RESULTS = 500;

function defaultQueryMatch(
  query: string,
  name: string,
  relativePath: string,
): number | null {
  const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return 0;
  const nameLower = name.toLowerCase();
  const relLower = relativePath.toLowerCase();
  let score = 0;
  for (const tok of tokens) {
    const nameIdx = nameLower.indexOf(tok);
    if (nameIdx >= 0) {
      score += nameLower === tok ? 500 : nameIdx === 0 ? 120 : 60;
      continue;
    }
    const relIdx = relLower.indexOf(tok);
    if (relIdx >= 0) {
      score += 20;
      continue;
    }
    return null;
  }
  return score;
}

export async function searchDirectoryRecursive(
  opts: RecursiveSearchOptions,
): Promise<RecursiveSearchOutcome> {
  const canonicalRoot = canonicalizeFsPath(opts.rootDir);
  const query = opts.query.trim();
  if (!canonicalRoot || !query) {
    return { results: [], scanned: 0, truncated: false };
  }

  const maxEntries = opts.maxEntries ?? DEFAULT_SEARCH_MAX_ENTRIES;
  const maxDepth = opts.maxDepth ?? DEFAULT_SEARCH_MAX_DEPTH;
  const maxResults = opts.maxResults ?? DEFAULT_SEARCH_MAX_RESULTS;
  const matchFn = opts.matchQuery ?? defaultQueryMatch;
  const signal = opts.signal;

  const queue: Array<{ dirPath: string; relDir: string; depth: number }> = [
    { dirPath: canonicalRoot, relDir: "", depth: 0 },
  ];
  const visited = new Set<string>([canonicalRoot]);
  const results: SearchResultEntry[] = [];
  let scanned = 0;
  let truncated = false;
  let lastEmitAt = 0;

  while (queue.length > 0) {
    throwIfAborted(signal);
    const cur = queue.shift()!;
    let children: FsDirEntry[];
    try {
      children = await opts.fs.readdir(cur.dirPath, { signal });
    } catch (err) {
      if (signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
        throw createAbortError("Search cancelled");
      }
      // Skip unreadable directories without aborting the entire recursive search.
      continue;
    }

    for (const child of children) {
      throwIfAborted(signal);
      if (!isSafeSegment(child.name)) continue;

      if (scanned >= maxEntries) {
        truncated = true;
        break;
      }
      scanned += 1;

      const fullPath = joinFsPaths(cur.dirPath, child.name);
      const relativePath = cur.relDir ? `${cur.relDir}/${child.name}` : child.name;
      const score = matchFn(query, child.name, relativePath);
      if (score !== null && results.length < maxResults) {
        results.push({
          entry: child,
          fullPath,
          relativeDir: cur.relDir,
          relativePath,
          score,
        });
      }

      if (
        child.kind === "Directory" &&
        cur.depth < maxDepth &&
        !visited.has(fullPath)
      ) {
        visited.add(fullPath);
        queue.push({
          dirPath: fullPath,
          relDir: relativePath,
          depth: cur.depth + 1,
        });
      }
    }

    if (truncated) break;

    if (opts.onBatch) {
      const now = Date.now();
      if (now - lastEmitAt >= 40) {
        lastEmitAt = now;
        opts.onBatch(results.slice(), { scanned, truncated });
      }
    }
  }

  throwIfAborted(signal);
  opts.onBatch?.(results.slice(), { scanned, truncated });
  return { results, scanned, truncated };
}

// ---------------------------------------------------------------------------
// 5. Internal drag-and-drop helpers & descendant guard
// ---------------------------------------------------------------------------

export const INTERNAL_DRAG_MIME = "application/x-space-files-paths";

export function hasInternalFilesDrag(
  dt: Pick<DataTransfer, "types"> | null | undefined,
): boolean {
  if (!dt || !dt.types) return false;
  return Array.from(dt.types).includes(INTERNAL_DRAG_MIME);
}

export function serializeInternalDragPaths(paths: readonly string[]): string {
  return JSON.stringify(pruneNestedPaths(paths));
}

export function parseInternalDragPaths(raw: string): string[] {
  if (!raw || typeof raw !== "string") return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const valid: string[] = [];
    for (const item of parsed) {
      if (typeof item !== "string") continue;
      const canonical = canonicalizeFsPath(item);
      if (!canonical || isProtectedRemovePath(canonical)) continue;
      valid.push(canonical);
    }
    return pruneNestedPaths(valid);
  } catch {
    return [];
  }
}

export type InternalDropBlockReason =
  | "invalid_path"
  | "protected_root"
  | "into_self"
  | "same_parent";

export interface InternalDropValidation {
  valid: boolean;
  movablePaths: string[];
  blockedReason?: InternalDropBlockReason;
}

/**
 * Validates moving `sourcePaths` into `targetDir`:
 * - Rejects invalid/protected source paths
 * - Rejects dropping any source folder onto itself or into any of its own descendants
 * - Skips items already residing directly in `targetDir` (fails with `same_parent` if none move)
 * - Prunes redundant nested descendants if both a folder and its child were selected
 */
export function validateInternalDrop(
  sourcePaths: readonly string[],
  targetDir: string,
): InternalDropValidation {
  const canonicalTarget = canonicalizeFsPath(targetDir);
  if (!canonicalTarget || sourcePaths.length === 0) {
    return { valid: false, movablePaths: [], blockedReason: "invalid_path" };
  }

  const normalizedSources: string[] = [];
  for (const raw of sourcePaths) {
    const c = canonicalizeFsPath(raw);
    if (!c) {
      return { valid: false, movablePaths: [], blockedReason: "invalid_path" };
    }
    if (isProtectedRemovePath(c)) {
      return { valid: false, movablePaths: [], blockedReason: "protected_root" };
    }
    if (isSameOrDescendantPath(c, canonicalTarget)) {
      return { valid: false, movablePaths: [], blockedReason: "into_self" };
    }
    normalizedSources.push(c);
  }

  const pruned = pruneNestedPaths(normalizedSources);
  const movablePaths = pruned.filter((p) => parentFsPath(p) !== canonicalTarget);
  if (movablePaths.length === 0) {
    return { valid: false, movablePaths: [], blockedReason: "same_parent" };
  }

  return { valid: true, movablePaths };
}

export function canDropInternalPathsOntoDir(
  sourcePaths: readonly string[],
  targetDir: string,
): boolean {
  return validateInternalDrop(sourcePaths, targetDir).valid;
}

export function isDeleteSelectionShortcut(ev: {
  key: string;
  metaKey?: boolean;
  ctrlKey?: boolean;
  altKey?: boolean;
}): boolean {
  if (ev.key === "Delete") {
    return !ev.metaKey && !ev.ctrlKey && !ev.altKey;
  }
  if (ev.key === "Backspace") {
    return Boolean(ev.metaKey) && !ev.ctrlKey && !ev.altKey;
  }
  return false;
}

export function allocateDuplicateCopyName(
  name: string,
  existingNames: ReadonlySet<string>,
): string {
  const dotIdx = name.lastIndexOf(".");
  const hasExt = dotIdx > 0 && dotIdx < name.length - 1;
  const stem = hasExt ? name.slice(0, dotIdx) : name;
  const ext = hasExt ? name.slice(dotIdx) : "";
  const first = `${stem} (copy)${ext}`;
  if (!existingNames.has(first)) return first;
  for (let n = 2; n < 10_000; n += 1) {
    const candidate = `${stem} (copy ${n})${ext}`;
    if (!existingNames.has(candidate)) return candidate;
  }
  return `${stem} (copy ${Date.now()})${ext}`;
}
