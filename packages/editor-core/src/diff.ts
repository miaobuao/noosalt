import { diffArrays } from "diff";

export interface DiffInlineSegment {
  text: string;
  changed: boolean;
}

export interface DiffLine {
  kind: "equal" | "add" | "remove";
  text: string;
  oldLine: number | null;
  newLine: number | null;
  segments?: DiffInlineSegment[];
}

export interface LineDiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  identical: boolean;
  truncated: boolean;
}

export type CollapsedDiffEntry =
  | DiffLine
  | { kind: "fold"; skippedCount: number };

export interface DagVersionNode {
  versionHex: string;
  parentVersionHexes?: readonly string[];
}

export type MergeRegion =
  | {
      kind: "clean";
      lines: string[];
    }
  | {
      kind: "conflict";
      id: string;
      baseLines: string[];
      oursLines: string[];
      theirsLines: string[];
    };

export interface ThreeWayMergeResult {
  clean: boolean;
  conflictCount: number;
  regions: MergeRegion[];
  trailingNewline: boolean;
  mergedText: string;
  truncated: boolean;
}

export type ConflictChoice =
  | "ours"
  | "theirs"
  | "both"
  | "base"
  | { custom: string };

export interface ConflictLabels {
  ours?: string;
  theirs?: string;
}

const DEFAULT_MAX_LINE_EDIT_LENGTH = 8_000;
const MAX_INLINE_HIGHLIGHT_LINE_LEN = 2_000;
const MAX_INLINE_CHAR_EDIT_LENGTH = 400;
const MIN_INLINE_SIMILARITY_RATIO = 0.35;
const MAX_PAIRED_INLINE_BLOCK = 24;

function normalizeNewlines(text: string): string {
  return text.replace(/\r\n?/g, "\n");
}

function splitNormalizedLines(text: string): string[] {
  if (text.length === 0) return [];
  return normalizeNewlines(text).split("\n");
}

function splitLinesPreservingEof(text: string): {
  lines: string[];
  trailingNewline: boolean;
} {
  if (text.length === 0) {
    return { lines: [], trailingNewline: false };
  }
  const normalized = normalizeNewlines(text);
  const trailingNewline = normalized.endsWith("\n");
  const body = trailingNewline ? normalized.slice(0, -1) : normalized;
  if (body.length === 0) {
    return { lines: [""], trailingNewline };
  }
  return { lines: body.split("\n"), trailingNewline };
}

function joinLinesPreservingEof(lines: string[], trailingNewline: boolean): string {
  if (lines.length === 0) return "";
  return trailingNewline ? `${lines.join("\n")}\n` : lines.join("\n");
}

function pushSegment(target: DiffInlineSegment[], text: string, changed: boolean) {
  if (text.length === 0) return;
  const last = target[target.length - 1];
  if (last && last.changed === changed) {
    last.text += text;
  } else {
    target.push({ text, changed });
  }
}

const INLINE_TOKEN_RE = /[A-Za-z0-9_]+|\s+|./gu;

function tokenizeForInlineDiff(line: string): string[] {
  return line.match(INLINE_TOKEN_RE) ?? [];
}

/**
 * Computes inline word/CJK-character highlight segments for a paired modified line.
 * Keeps Latin identifiers and numbers intact while diffing CJK and punctuation
 * at single-character granularity. Returns `null` when lines are empty,
 * excessively long, or too dissimilar (avoiding noisy confetti highlights).
 */
export function computeInlineLineHighlights(
  oldLine: string,
  newLine: string,
): { oldSegments: DiffInlineSegment[]; newSegments: DiffInlineSegment[] } | null {
  if (oldLine === newLine) return null;
  if (oldLine.length === 0 || newLine.length === 0) return null;
  if (
    oldLine.length > MAX_INLINE_HIGHLIGHT_LINE_LEN ||
    newLine.length > MAX_INLINE_HIGHLIGHT_LINE_LEN
  ) {
    return null;
  }

  const oldTokens = tokenizeForInlineDiff(oldLine);
  const newTokens = tokenizeForInlineDiff(newLine);
  const changes = diffArrays(oldTokens, newTokens, {
    maxEditLength: MAX_INLINE_CHAR_EDIT_LENGTH,
  });
  if (!changes) return null;

  let unchangedChars = 0;
  const oldSegments: DiffInlineSegment[] = [];
  const newSegments: DiffInlineSegment[] = [];

  for (const part of changes) {
    const chunk = part.value.join("");
    if (part.added) {
      pushSegment(newSegments, chunk, true);
    } else if (part.removed) {
      pushSegment(oldSegments, chunk, true);
    } else {
      unchangedChars += chunk.length;
      pushSegment(oldSegments, chunk, false);
      pushSegment(newSegments, chunk, false);
    }
  }

  const maxLen = Math.max(oldLine.length, newLine.length);
  if (maxLen === 0 || unchangedChars / maxLen < MIN_INLINE_SIMILARITY_RATIO) {
    return null;
  }
  return { oldSegments, newSegments };
}

function attachInlineHighlights(lines: DiffLine[]): void {
  let idx = 0;
  while (idx < lines.length) {
    if (lines[idx]!.kind !== "remove") {
      idx++;
      continue;
    }
    const remStart = idx;
    while (idx < lines.length && lines[idx]!.kind === "remove") {
      idx++;
    }
    const remEnd = idx;
    const addStart = idx;
    while (idx < lines.length && lines[idx]!.kind === "add") {
      idx++;
    }
    const addEnd = idx;

    const remCount = remEnd - remStart;
    const addCount = addEnd - addStart;
    if (addCount === 0) continue;

    const pairCount = Math.min(remCount, addCount);
    if (pairCount > MAX_PAIRED_INLINE_BLOCK) continue;

    for (let k = 0; k < pairCount; k++) {
      const remLine = lines[remStart + k]!;
      const addLine = lines[addStart + k]!;
      const highlighted = computeInlineLineHighlights(remLine.text, addLine.text);
      if (highlighted) {
        remLine.segments = highlighted.oldSegments;
        addLine.segments = highlighted.newSegments;
      }
    }
  }
}

/**
 * Compute a bounded Myers line-level diff powered by `diff` (jsdiff),
 * annotated with inline character-level highlight segments on modified lines.
 */
export function computeLineDiff(
  oldText: string,
  newText: string,
  maxEditLength = DEFAULT_MAX_LINE_EDIT_LENGTH,
): LineDiffResult {
  const oldLines = splitNormalizedLines(oldText);
  const newLines = splitNormalizedLines(newText);

  if (oldLines.length === newLines.length) {
    let allSame = true;
    for (let i = 0; i < oldLines.length; i++) {
      if (oldLines[i] !== newLines[i]) {
        allSame = false;
        break;
      }
    }
    if (allSame) {
      return {
        lines: oldLines.map((text, idx) => ({
          kind: "equal",
          text,
          oldLine: idx + 1,
          newLine: idx + 1,
        })),
        added: 0,
        removed: 0,
        identical: true,
        truncated: false,
      };
    }
  }

  const changes = diffArrays(oldLines, newLines, { maxEditLength });
  const lines: DiffLine[] = [];
  let added = 0;
  let removed = 0;

  if (!changes) {
    for (let i = 0; i < oldLines.length; i++) {
      lines.push({
        kind: "remove",
        text: oldLines[i]!,
        oldLine: i + 1,
        newLine: null,
      });
      removed++;
    }
    for (let j = 0; j < newLines.length; j++) {
      lines.push({
        kind: "add",
        text: newLines[j]!,
        oldLine: null,
        newLine: j + 1,
      });
      added++;
    }
    return { lines, added, removed, identical: false, truncated: true };
  }

  let oldNo = 1;
  let newNo = 1;
  for (const part of changes) {
    if (part.added) {
      for (const text of part.value) {
        lines.push({ kind: "add", text, oldLine: null, newLine: newNo++ });
        added++;
      }
    } else if (part.removed) {
      for (const text of part.value) {
        lines.push({ kind: "remove", text, oldLine: oldNo++, newLine: null });
        removed++;
      }
    } else {
      for (const text of part.value) {
        lines.push({ kind: "equal", text, oldLine: oldNo++, newLine: newNo++ });
      }
    }
  }

  attachInlineHighlights(lines);

  return {
    lines,
    added,
    removed,
    identical: added === 0 && removed === 0,
    truncated: false,
  };
}

/**
 * Collapse long runs of unchanged lines, keeping `contextLines` surrounding each change.
 */
export function collapseUnchangedDiff(
  lines: DiffLine[],
  contextLines = 3,
): CollapsedDiffEntry[] {
  const n = lines.length;
  if (n === 0) return [];
  const keep = new Uint8Array(n);
  let hasChanges = false;
  for (let i = 0; i < n; i++) {
    if (lines[i]!.kind !== "equal") {
      hasChanges = true;
      const start = Math.max(0, i - contextLines);
      const end = Math.min(n - 1, i + contextLines);
      for (let k = start; k <= end; k++) {
        keep[k] = 1;
      }
    }
  }
  if (!hasChanges) {
    return lines.slice();
  }

  const out: CollapsedDiffEntry[] = [];
  let i = 0;
  while (i < n) {
    if (keep[i] === 1) {
      out.push(lines[i]!);
      i++;
    } else {
      let skipped = 0;
      while (i < n && keep[i] === 0) {
        skipped++;
        i++;
      }
      if (skipped === 1) {
        out.push(lines[i - 1]!);
      } else {
        out.push({ kind: "fold", skippedCount: skipped });
      }
    }
  }
  return out;
}

/**
 * Find the deterministic Lowest Common Ancestor (LCA) of two version hashes
 * in a file's causal version DAG.
 */
export function findCommonAncestorVersionHex(
  versions: ReadonlyArray<DagVersionNode>,
  versionA: string,
  versionB: string,
): string | null {
  if (!versionA || !versionB) return null;
  if (versionA === versionB) return versionA;

  const parentsMap = new Map<string, readonly string[]>();
  const orderIndex = new Map<string, number>();
  for (let i = 0; i < versions.length; i++) {
    const v = versions[i]!;
    parentsMap.set(v.versionHex, v.parentVersionHexes ?? []);
    orderIndex.set(v.versionHex, i);
  }

  if (!parentsMap.has(versionA) || !parentsMap.has(versionB)) {
    return null;
  }

  function bfsAncestors(start: string): Map<string, number> {
    const dist = new Map<string, number>();
    const queue: string[] = [start];
    dist.set(start, 0);
    let head = 0;
    while (head < queue.length) {
      const cur = queue[head++]!;
      const curDist = dist.get(cur)!;
      const parents = parentsMap.get(cur);
      if (!parents) continue;
      for (const p of parents) {
        if (!dist.has(p) && parentsMap.has(p)) {
          dist.set(p, curDist + 1);
          queue.push(p);
        }
      }
    }
    return dist;
  }

  const distA = bfsAncestors(versionA);
  const distB = bfsAncestors(versionB);

  const common: string[] = [];
  for (const hex of distA.keys()) {
    if (distB.has(hex)) {
      common.push(hex);
    }
  }
  if (common.length === 0) return null;
  if (common.length === 1) return common[0]!;

  // Remove any common ancestor that is strictly an ancestor of another common ancestor.
  const commonSet = new Set(common);
  const dominated = new Set<string>();
  for (const candidate of common) {
    const anc = bfsAncestors(candidate);
    for (const other of anc.keys()) {
      if (other !== candidate && commonSet.has(other)) {
        dominated.add(other);
      }
    }
  }

  const lowest = common.filter((hex) => !dominated.has(hex));
  const pool = lowest.length > 0 ? lowest : common;
  pool.sort((a, b) => {
    const idxDiff = (orderIndex.get(b) ?? -1) - (orderIndex.get(a) ?? -1);
    if (idxDiff !== 0) return idxDiff;
    const sumA = (distA.get(a) ?? 0) + (distB.get(a) ?? 0);
    const sumB = (distA.get(b) ?? 0) + (distB.get(b) ?? 0);
    if (sumA !== sumB) return sumA - sumB;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  return pool[0] ?? null;
}

interface BaseEditHunk {
  baseStart: number;
  baseEnd: number;
  lines: string[];
}

function extractEditHunks(
  baseLines: string[],
  targetLines: string[],
  maxEditLength: number,
): BaseEditHunk[] | null {
  const changes = diffArrays(baseLines, targetLines, { maxEditLength });
  if (!changes) return null;

  const hunks: BaseEditHunk[] = [];
  let basePos = 0;
  let i = 0;

  while (i < changes.length) {
    const part = changes[i]!;
    if (!part.added && !part.removed) {
      basePos += part.value.length;
      i++;
      continue;
    }

    const baseStart = basePos;
    let baseEnd = basePos;
    const replacement: string[] = [];

    while (i < changes.length && (changes[i]!.added || changes[i]!.removed)) {
      const cur = changes[i]!;
      if (cur.removed) {
        baseEnd += cur.value.length;
        basePos += cur.value.length;
      } else if (cur.added) {
        replacement.push(...cur.value);
      }
      i++;
    }

    hunks.push({ baseStart, baseEnd, lines: replacement });
  }

  return hunks;
}

function hunksOverlap(a: BaseEditHunk, b: BaseEditHunk): boolean {
  const aPureInsert = a.baseStart === a.baseEnd;
  const bPureInsert = b.baseStart === b.baseEnd;
  if (aPureInsert && bPureInsert) {
    return a.baseStart === b.baseStart;
  }
  if (aPureInsert) {
    return a.baseStart > b.baseStart && a.baseStart < b.baseEnd;
  }
  if (bPureInsert) {
    return b.baseStart > a.baseStart && b.baseStart < a.baseEnd;
  }
  return a.baseStart < b.baseEnd && b.baseStart < a.baseEnd;
}

function hunkTouchesCluster(
  hunk: BaseEditHunk,
  clusterStart: number,
  clusterEnd: number,
  clusterIsPureInsert: boolean,
): boolean {
  const hPureInsert = hunk.baseStart === hunk.baseEnd;
  if (clusterIsPureInsert && hPureInsert) {
    return hunk.baseStart === clusterStart;
  }
  if (hPureInsert) {
    return hunk.baseStart > clusterStart && hunk.baseStart < clusterEnd;
  }
  if (clusterIsPureInsert) {
    return clusterStart > hunk.baseStart && clusterStart < hunk.baseEnd;
  }
  return hunk.baseStart < clusterEnd && clusterStart < hunk.baseEnd;
}

function applyHunksToBaseRange(
  baseLines: string[],
  rangeStart: number,
  rangeEnd: number,
  hunks: BaseEditHunk[],
): string[] {
  const out: string[] = [];
  let cursor = rangeStart;
  for (const h of hunks) {
    while (cursor < h.baseStart) {
      out.push(baseLines[cursor]!);
      cursor++;
    }
    out.push(...h.lines);
    cursor = h.baseEnd;
  }
  while (cursor < rangeEnd) {
    out.push(baseLines[cursor]!);
    cursor++;
  }
  return out;
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function pushCleanRegion(regions: MergeRegion[], lines: string[]): void {
  if (lines.length === 0) return;
  const last = regions[regions.length - 1];
  if (last && last.kind === "clean") {
    last.lines.push(...lines);
  } else {
    regions.push({ kind: "clean", lines: lines.slice() });
  }
}

export function formatConflictMarkedText(
  regions: readonly MergeRegion[],
  trailingNewline = false,
  labels?: ConflictLabels,
): string {
  const oursLabel = labels?.ours ?? "Current (Mine)";
  const theirsLabel = labels?.theirs ?? "Remote";
  const out: string[] = [];

  for (const region of regions) {
    if (region.kind === "clean") {
      out.push(...region.lines);
    } else {
      out.push(`<<<<<<< ${oursLabel}`);
      out.push(...region.oursLines);
      out.push("=======");
      out.push(...region.theirsLines);
      out.push(`>>>>>>> ${theirsLabel}`);
    }
  }
  return joinLinesPreservingEof(out, trailingNewline);
}

/**
 * Resolve all conflict regions using per-hunk user choices and return clean merged text.
 */
export function resolveMergeRegions(
  regions: readonly MergeRegion[],
  choices: Readonly<Record<string, ConflictChoice>>,
  trailingNewline = false,
): string {
  const out: string[] = [];
  for (const region of regions) {
    if (region.kind === "clean") {
      out.push(...region.lines);
      continue;
    }
    const choice = choices[region.id] ?? "ours";
    if (choice === "ours") {
      out.push(...region.oursLines);
    } else if (choice === "theirs") {
      out.push(...region.theirsLines);
    } else if (choice === "both") {
      out.push(...region.oursLines, ...region.theirsLines);
    } else if (choice === "base") {
      out.push(...region.baseLines);
    } else if (typeof choice === "object" && "custom" in choice) {
      const customLines = splitNormalizedLines(choice.custom);
      out.push(...customLines);
    }
  }
  return joinLinesPreservingEof(out, trailingNewline);
}

/**
 * Git-style line-based 3-way merge (`base` -> `ours` & `base` -> `theirs`).
 * Non-overlapping edits and identical edits on both sides merge cleanly with
 * zero conflicts; incompatible overlapping edits are isolated into structured
 * conflict hunks for visual resolution.
 */
export function mergeThreeWay(
  baseText: string,
  oursText: string,
  theirsText: string,
  options?: { maxEditLength?: number; labels?: ConflictLabels },
): ThreeWayMergeResult {
  const maxEditLength = options?.maxEditLength ?? DEFAULT_MAX_LINE_EDIT_LENGTH;
  const baseSplit = splitLinesPreservingEof(baseText);
  const oursSplit = splitLinesPreservingEof(oursText);
  const theirsSplit = splitLinesPreservingEof(theirsText);

  const trailingNewline =
    oursSplit.trailingNewline !== baseSplit.trailingNewline
      ? oursSplit.trailingNewline
      : theirsSplit.trailingNewline !== baseSplit.trailingNewline
        ? theirsSplit.trailingNewline
        : baseSplit.trailingNewline;

  if (normalizeNewlines(oursText) === normalizeNewlines(theirsText)) {
    const regions: MergeRegion[] =
      oursSplit.lines.length > 0 ? [{ kind: "clean", lines: oursSplit.lines }] : [];
    return {
      clean: true,
      conflictCount: 0,
      regions,
      trailingNewline: oursSplit.trailingNewline,
      mergedText: joinLinesPreservingEof(oursSplit.lines, oursSplit.trailingNewline),
      truncated: false,
    };
  }

  if (normalizeNewlines(oursText) === normalizeNewlines(baseText)) {
    const regions: MergeRegion[] =
      theirsSplit.lines.length > 0 ? [{ kind: "clean", lines: theirsSplit.lines }] : [];
    return {
      clean: true,
      conflictCount: 0,
      regions,
      trailingNewline: theirsSplit.trailingNewline,
      mergedText: joinLinesPreservingEof(theirsSplit.lines, theirsSplit.trailingNewline),
      truncated: false,
    };
  }

  if (normalizeNewlines(theirsText) === normalizeNewlines(baseText)) {
    const regions: MergeRegion[] =
      oursSplit.lines.length > 0 ? [{ kind: "clean", lines: oursSplit.lines }] : [];
    return {
      clean: true,
      conflictCount: 0,
      regions,
      trailingNewline: oursSplit.trailingNewline,
      mergedText: joinLinesPreservingEof(oursSplit.lines, oursSplit.trailingNewline),
      truncated: false,
    };
  }

  const oursHunks = extractEditHunks(baseSplit.lines, oursSplit.lines, maxEditLength);
  const theirsHunks = extractEditHunks(baseSplit.lines, theirsSplit.lines, maxEditLength);

  if (!oursHunks || !theirsHunks) {
    const regions: MergeRegion[] = [
      {
        kind: "conflict",
        id: "conflict-1",
        baseLines: baseSplit.lines,
        oursLines: oursSplit.lines,
        theirsLines: theirsSplit.lines,
      },
    ];
    return {
      clean: false,
      conflictCount: 1,
      regions,
      trailingNewline,
      mergedText: formatConflictMarkedText(regions, trailingNewline, options?.labels),
      truncated: true,
    };
  }

  const regions: MergeRegion[] = [];
  let basePos = 0;
  let oi = 0;
  let ti = 0;
  let conflictIdx = 0;

  while (oi < oursHunks.length || ti < theirsHunks.length) {
    const oHunk = oi < oursHunks.length ? oursHunks[oi]! : null;
    const tHunk = ti < theirsHunks.length ? theirsHunks[ti]! : null;

    if (oHunk && (!tHunk || (!hunksOverlap(oHunk, tHunk) && (oHunk.baseEnd <= tHunk.baseStart || (oHunk.baseStart < tHunk.baseStart))))) {
      if (oHunk.baseStart > basePos) {
        pushCleanRegion(regions, baseSplit.lines.slice(basePos, oHunk.baseStart));
      }
      pushCleanRegion(regions, oHunk.lines);
      basePos = Math.max(basePos, oHunk.baseEnd);
      oi++;
      continue;
    }

    if (tHunk && (!oHunk || (!hunksOverlap(oHunk, tHunk) && (tHunk.baseEnd <= oHunk.baseStart || (tHunk.baseStart < oHunk.baseStart))))) {
      if (tHunk.baseStart > basePos) {
        pushCleanRegion(regions, baseSplit.lines.slice(basePos, tHunk.baseStart));
      }
      pushCleanRegion(regions, tHunk.lines);
      basePos = Math.max(basePos, tHunk.baseEnd);
      ti++;
      continue;
    }

    // Overlapping hunks from both sides: expand into a minimal closed conflict cluster.
    const clusterOurs: BaseEditHunk[] = [oHunk!];
    const clusterTheirs: BaseEditHunk[] = [tHunk!];
    oi++;
    ti++;

    let clusterStart = Math.min(oHunk!.baseStart, tHunk!.baseStart);
    let clusterEnd = Math.max(oHunk!.baseEnd, tHunk!.baseEnd);
    let clusterIsPureInsert = clusterStart === clusterEnd;

    let expanded = true;
    while (expanded) {
      expanded = false;
      while (
        oi < oursHunks.length &&
        hunkTouchesCluster(oursHunks[oi]!, clusterStart, clusterEnd, clusterIsPureInsert)
      ) {
        const next = oursHunks[oi++]!;
        clusterOurs.push(next);
        clusterStart = Math.min(clusterStart, next.baseStart);
        clusterEnd = Math.max(clusterEnd, next.baseEnd);
        clusterIsPureInsert = clusterStart === clusterEnd;
        expanded = true;
      }
      while (
        ti < theirsHunks.length &&
        hunkTouchesCluster(theirsHunks[ti]!, clusterStart, clusterEnd, clusterIsPureInsert)
      ) {
        const next = theirsHunks[ti++]!;
        clusterTheirs.push(next);
        clusterStart = Math.min(clusterStart, next.baseStart);
        clusterEnd = Math.max(clusterEnd, next.baseEnd);
        clusterIsPureInsert = clusterStart === clusterEnd;
        expanded = true;
      }
    }

    if (clusterStart > basePos) {
      pushCleanRegion(regions, baseSplit.lines.slice(basePos, clusterStart));
    }

    const oursResolved = applyHunksToBaseRange(
      baseSplit.lines,
      clusterStart,
      clusterEnd,
      clusterOurs,
    );
    const theirsResolved = applyHunksToBaseRange(
      baseSplit.lines,
      clusterStart,
      clusterEnd,
      clusterTheirs,
    );

    if (stringArraysEqual(oursResolved, theirsResolved)) {
      pushCleanRegion(regions, oursResolved);
    } else {
      conflictIdx++;
      regions.push({
        kind: "conflict",
        id: `conflict-${conflictIdx}`,
        baseLines: baseSplit.lines.slice(clusterStart, clusterEnd),
        oursLines: oursResolved,
        theirsLines: theirsResolved,
      });
    }
    basePos = Math.max(basePos, clusterEnd);
  }

  if (basePos < baseSplit.lines.length) {
    pushCleanRegion(regions, baseSplit.lines.slice(basePos));
  }

  const clean = conflictIdx === 0;
  return {
    clean,
    conflictCount: conflictIdx,
    regions,
    trailingNewline,
    mergedText: clean
      ? joinLinesPreservingEof(
          regions.flatMap((r) => (r.kind === "clean" ? r.lines : [])),
          trailingNewline,
        )
      : formatConflictMarkedText(regions, trailingNewline, options?.labels),
    truncated: false,
  };
}
