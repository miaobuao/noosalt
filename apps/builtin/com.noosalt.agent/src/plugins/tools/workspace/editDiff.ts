/**
 * Production file-editing & diff engine modeled directly on pi-coding-agent's
 * edit-diff.ts and file-mutation-queue.ts:
 * - UTF-8 BOM preservation
 * - CRLF / LF line-ending preservation per replaced seam
 * - Exact-first then progressive fuzzy matching (NFKC, trailing whitespace, smart quotes, dashes, Unicode spaces)
 * - Multi-edit batch support + legacy single {oldText, newText} + stringified edits compatibility
 * - Strict uniqueness, non-empty, non-overlap, and non-noop validation
 * - Multi-hunk LCS unified diff with line stats
 * - Per-file async mutation queue preventing parallel write races
 */

import { structuredPatch } from "diff";

export interface EditReplacement {
  oldText: string;
  newText: string;
}

export interface AppliedReplacement {
  editIndex?: number;
  matchIndex: number;
  matchLength: number;
  newText: string;
}

export interface FuzzyFindResult {
  found: boolean;
  index: number;
  matchLength: number;
  usedFuzzyMatch: boolean;
  contentForReplacement: string;
}

export interface UnifiedDiffResult {
  diff: string;
  addedLines: number;
  removedLines: number;
  firstChangedLine?: number;
}

export interface OriginalEditSpan {
  start: number;
  length: number;
  newText: string;
}

export interface ResolvedFileEditSpans {
  finalContent: string;
  baseNormalized: string;
  newNormalized: string;
  usedFuzzyMatch: boolean;
  originalSpans: OriginalEditSpan[];
}

const fileMutationQueues = new Map<string, Promise<void>>();

/**
 * Serializes mutating operations targeting the same VFS path so concurrent
 * tool calls never race and clobber each other's writes.
 */
export async function withFileMutationQueue<T>(
  filePath: string,
  fn: () => Promise<T>,
): Promise<T> {
  const prev = fileMutationQueues.get(filePath) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = prev.catch(() => {}).then(() => gate);
  fileMutationQueues.set(filePath, chained);

  await prev.catch(() => {});
  try {
    return await fn();
  } finally {
    release();
    if (fileMutationQueues.get(filePath) === chained) {
      fileMutationQueues.delete(filePath);
    }
  }
}

export function splitBom(text: string): { bom: string; text: string } {
  if (text.startsWith("\uFEFF")) {
    return { bom: "\uFEFF", text: text.slice(1) };
  }
  return { bom: "", text };
}

export function normalizeToLF(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

function getLineEndingAt(content: string, offset: number): "\r\n" | "\r" | "\n" {
  let lineFeed = content.indexOf("\n", offset);
  if (lineFeed === -1) lineFeed = content.lastIndexOf("\n", offset);
  if (lineFeed === -1) return content.includes("\r") ? "\r" : "\n";
  return content[lineFeed - 1] === "\r" ? "\r\n" : "\n";
}

/**
 * Apply replacements matched in LF-normalized content back to originalContent
 * so untouched lines keep their exact bytes & line endings.
 */
export function applyReplacementsToOriginal(
  originalContent: string,
  replacements: AppliedReplacement[],
): string {
  let crlfBefore = 0;
  let nextCrlf = originalContent.indexOf("\r\n");
  const toOriginal = (offset: number): number => {
    while (nextCrlf !== -1 && nextCrlf - crlfBefore < offset) {
      crlfBefore += 1;
      nextCrlf = originalContent.indexOf("\r\n", nextCrlf + 2);
    }
    return offset + crlfBefore;
  };

  const parts: string[] = [];
  let endsWithCr = false;
  const push = (part: string) => {
    if (part.length === 0) return;
    if (endsWithCr && part[0] === "\n") {
      parts.push("\n");
    }
    parts.push(part);
    endsWithCr = part[part.length - 1] === "\r";
  };

  let position = 0;
  for (const replacement of replacements) {
    const start = toOriginal(replacement.matchIndex);
    push(originalContent.slice(position, start));
    const ending = getLineEndingAt(originalContent, start);
    push(
      ending === "\n"
        ? replacement.newText
        : replacement.newText.replaceAll("\n", ending),
    );
    position = toOriginal(replacement.matchIndex + replacement.matchLength);
  }
  push(originalContent.slice(position));
  return parts.join("");
}

/**
 * Progressive normalization for fuzzy matching:
 * - NFKC normalization
 * - Strip trailing whitespace per line
 * - Normalize smart quotes, Unicode dashes, and special Unicode spaces to ASCII
 */
export function normalizeForFuzzyMatch(text: string): string {
  return text
    .normalize("NFKC")
    .split("\n")
    .map((line) => line.trimEnd())
    .join("\n")
    .replace(/[\u2018\u2019\u201A\u201B]/g, "'")
    .replace(/[\u201C\u201D\u201E\u201F]/g, '"')
    .replace(/[\u2010\u2011\u2012\u2013\u2014\u2015\u2212]/g, "-")
    .replace(/[\u00A0\u2002-\u200A\u202F\u205F\u3000]/g, " ");
}

function splitLinesWithEndings(content: string): string[] {
  return content.match(/[^\n]*\n|[^\n]+/g) ?? [];
}

function getLineSpans(content: string): Array<{ start: number; end: number }> {
  let offset = 0;
  return splitLinesWithEndings(content).map((line) => {
    const span = { start: offset, end: offset + line.length };
    offset = span.end;
    return span;
  });
}

function getReplacementLineRange(
  lines: Array<{ start: number; end: number }>,
  replacement: AppliedReplacement,
): { startLine: number; endLine: number } {
  const replacementStart = replacement.matchIndex;
  const replacementEnd = replacement.matchIndex + replacement.matchLength;
  let startLine = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (replacementStart >= line.start && replacementStart < line.end) {
      startLine = i;
      break;
    }
  }
  if (startLine === -1) {
    throw new Error("Replacement range is outside the base content.");
  }
  let endLine = startLine;
  while (endLine < lines.length && lines[endLine]!.end < replacementEnd) {
    endLine += 1;
  }
  if (endLine >= lines.length) {
    throw new Error("Replacement range is outside the base content.");
  }
  return { startLine, endLine: endLine + 1 };
}

function applyReplacements(
  content: string,
  replacements: AppliedReplacement[],
  offset = 0,
): string {
  let result = content;
  for (let i = replacements.length - 1; i >= 0; i -= 1) {
    const replacement = replacements[i]!;
    const matchIndex = replacement.matchIndex - offset;
    result =
      result.substring(0, matchIndex) +
      replacement.newText +
      result.substring(matchIndex + replacement.matchLength);
  }
  return result;
}

function widenReplacementsToLines(
  originalContent: string,
  baseContent: string,
  replacements: AppliedReplacement[],
): AppliedReplacement[] {
  const originalLines = getLineSpans(originalContent);
  const baseLines = getLineSpans(baseContent);
  if (originalLines.length !== baseLines.length) {
    throw new Error(
      "Cannot preserve unchanged lines because normalized content changed line count.",
    );
  }

  const groups: Array<{
    startLine: number;
    endLine: number;
    replacements: AppliedReplacement[];
  }> = [];
  const sorted = [...replacements].sort((a, b) => a.matchIndex - b.matchIndex);
  for (const replacement of sorted) {
    const range = getReplacementLineRange(baseLines, replacement);
    const current = groups[groups.length - 1];
    if (current && range.startLine < current.endLine) {
      current.endLine = Math.max(current.endLine, range.endLine);
      current.replacements.push(replacement);
      continue;
    }
    groups.push({ ...range, replacements: [replacement] });
  }

  return groups.map((group) => {
    const groupStartOffset = baseLines[group.startLine]!.start;
    const groupEndOffset = baseLines[group.endLine - 1]!.end;
    const originalStart = originalLines[group.startLine]!.start;
    return {
      matchIndex: originalStart,
      matchLength: originalLines[group.endLine - 1]!.end - originalStart,
      newText: applyReplacements(
        baseContent.slice(groupStartOffset, groupEndOffset),
        group.replacements,
        groupStartOffset,
      ),
    };
  });
}

export function fuzzyFindText(content: string, oldText: string): FuzzyFindResult {
  const exactIndex = content.indexOf(oldText);
  if (exactIndex !== -1) {
    return {
      found: true,
      index: exactIndex,
      matchLength: oldText.length,
      usedFuzzyMatch: false,
      contentForReplacement: content,
    };
  }

  const fuzzyContent = normalizeForFuzzyMatch(content);
  const fuzzyOldText = normalizeForFuzzyMatch(oldText);
  const fuzzyIndex = fuzzyContent.indexOf(fuzzyOldText);
  if (fuzzyIndex === -1) {
    return {
      found: false,
      index: -1,
      matchLength: 0,
      usedFuzzyMatch: false,
      contentForReplacement: content,
    };
  }

  return {
    found: true,
    index: fuzzyIndex,
    matchLength: fuzzyOldText.length,
    usedFuzzyMatch: true,
    contentForReplacement: fuzzyContent,
  };
}

function countOccurrences(content: string, oldText: string): number {
  const fuzzyContent = normalizeForFuzzyMatch(content);
  const fuzzyOldText = normalizeForFuzzyMatch(oldText);
  if (!fuzzyOldText) return 0;
  return fuzzyContent.split(fuzzyOldText).length - 1;
}

function isSingleEditInput(value: unknown): value is EditReplacement {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  return typeof obj.oldText === "string" && typeof obj.newText === "string";
}

/**
 * Normalizes LLM edit arguments: supports multi-edit `edits: [...]`,
 * legacy single `{ oldText, newText }`, and stringified JSON `edits`.
 */
export function prepareEditArguments(input: unknown): {
  path: string;
  edits: EditReplacement[];
} {
  if (!input || typeof input !== "object") {
    throw new Error("Edit tool input must be an object with path and edits.");
  }
  const raw = { ...(input as Record<string, unknown>) };
  if (typeof raw.edits === "string") {
    try {
      const parsed: unknown = JSON.parse(raw.edits);
      if (Array.isArray(parsed)) raw.edits = parsed;
      else if (isSingleEditInput(parsed)) raw.edits = [parsed];
    } catch {
      // Leave invalid edits for validation below
    }
  } else if (isSingleEditInput(raw.edits)) {
    raw.edits = [raw.edits];
  }

  const edits: EditReplacement[] = Array.isArray(raw.edits)
    ? raw.edits.filter(isSingleEditInput).map((e) => ({
        oldText: e.oldText,
        newText: e.newText,
      }))
    : [];

  if (typeof raw.oldText === "string" && typeof raw.newText === "string") {
    edits.push({ oldText: raw.oldText, newText: raw.newText });
  }

  const path = typeof raw.path === "string" ? raw.path : "";
  if (!path.trim()) {
    throw new Error("Edit tool input requires a non-empty path.");
  }
  if (edits.length === 0) {
    throw new Error(
      "Edit tool input is invalid: provide at least one replacement in edits[] (or oldText/newText).",
    );
  }
  return { path, edits };
}

export function applyEditsToNormalizedContent(
  normalizedContent: string,
  edits: EditReplacement[],
  filePath: string,
): {
  baseContent: string;
  newContent: string;
  replacements: AppliedReplacement[];
  usedFuzzyMatch: boolean;
} {
  const normalizedEdits = edits.map((e) => ({
    oldText: normalizeToLF(e.oldText),
    newText: normalizeToLF(e.newText),
  }));

  for (let i = 0; i < normalizedEdits.length; i += 1) {
    if (normalizedEdits[i]!.oldText.length === 0) {
      throw new Error(
        normalizedEdits.length === 1
          ? `oldText must not be empty in ${filePath}.`
          : `edits[${i}].oldText must not be empty in ${filePath}.`,
      );
    }
  }

  const initialMatches = normalizedEdits.map((edit) =>
    fuzzyFindText(normalizedContent, edit.oldText),
  );
  const usedFuzzyMatch = initialMatches.some((m) => m.usedFuzzyMatch);
  const replacementBaseContent = usedFuzzyMatch
    ? normalizeForFuzzyMatch(normalizedContent)
    : normalizedContent;

  const matchedEdits: AppliedReplacement[] = [];
  for (let i = 0; i < normalizedEdits.length; i += 1) {
    const edit = normalizedEdits[i]!;
    const matchResult = fuzzyFindText(replacementBaseContent, edit.oldText);
    if (!matchResult.found) {
      throw new Error(
        normalizedEdits.length === 1
          ? `Could not find exact text in ${filePath}. Read the file first and ensure oldText matches including whitespace and newlines.`
          : `Could not find edits[${i}] in ${filePath}. Read the file first and ensure oldText matches including whitespace and newlines.`,
      );
    }
    const occurrences = countOccurrences(replacementBaseContent, edit.oldText);
    if (occurrences > 1) {
      throw new Error(
        normalizedEdits.length === 1
          ? `Found ${occurrences} occurrences of oldText in ${filePath}. Provide more surrounding context to make the match unique.`
          : `Found ${occurrences} occurrences of edits[${i}] in ${filePath}. Each oldText must be unique; provide more surrounding context.`,
      );
    }
    matchedEdits.push({
      editIndex: i,
      matchIndex: matchResult.index,
      matchLength: matchResult.matchLength,
      newText: edit.newText,
    });
  }

  matchedEdits.sort((a, b) => a.matchIndex - b.matchIndex);
  for (let i = 1; i < matchedEdits.length; i += 1) {
    const prev = matchedEdits[i - 1]!;
    const curr = matchedEdits[i]!;
    if (prev.matchIndex + prev.matchLength > curr.matchIndex) {
      throw new Error(
        `edits[${prev.editIndex}] and edits[${curr.editIndex}] overlap in ${filePath}. Merge them into a single edit or target disjoint regions.`,
      );
    }
  }

  const replacements = usedFuzzyMatch
    ? widenReplacementsToLines(
        normalizedContent,
        replacementBaseContent,
        matchedEdits,
      )
    : matchedEdits;
  const newContent = applyReplacements(normalizedContent, replacements);
  if (newContent === normalizedContent) {
    throw new Error(
      `No changes made to ${filePath}. The replacement produced identical content.`,
    );
  }

  return {
    baseContent: normalizedContent,
    newContent,
    replacements,
    usedFuzzyMatch,
  };
}

/**
 * Resolves targeted edits onto raw file/document content, returning both the
 * rendered final content and the non-overlapping ascending spans mapped back into
 * raw UTF-16 coordinates (accounting for BOM and CRLF/LF line endings).
 */
export function resolveFileEditSpans(
  rawContent: string,
  edits: EditReplacement[],
  filePath: string,
): ResolvedFileEditSpans {
  const { bom, text: content } = splitBom(rawContent);
  const normalizedContent = normalizeToLF(content);
  const { baseContent, newContent, replacements, usedFuzzyMatch } =
    applyEditsToNormalizedContent(normalizedContent, edits, filePath);

  let originalSpans: OriginalEditSpan[];
  if (content === normalizedContent) {
    originalSpans = replacements.map((r) => ({
      start: bom.length + r.matchIndex,
      length: r.matchLength,
      newText: r.newText,
    }));
  } else {
    const lfToRaw = new Int32Array(normalizedContent.length + 1);
    let rawIdx = 0;
    let lfIdx = 0;
    while (rawIdx < content.length) {
      lfToRaw[lfIdx] = bom.length + rawIdx;
      if (content[rawIdx] === "\r" && content[rawIdx + 1] === "\n") {
        rawIdx += 2;
      } else {
        rawIdx += 1;
      }
      lfIdx += 1;
    }
    lfToRaw[lfIdx] = bom.length + content.length;

    originalSpans = replacements.map((r) => {
      const start = lfToRaw[r.matchIndex]!;
      const end = lfToRaw[r.matchIndex + r.matchLength]!;
      const ending = getLineEndingAt(content, start - bom.length);
      return {
        start,
        length: end - start,
        newText: ending === "\n" ? r.newText : r.newText.replaceAll("\n", ending),
      };
    });
  }

  const finalContent =
    bom +
    (content === normalizedContent
      ? newContent
      : applyReplacementsToOriginal(content, replacements));
  return {
    finalContent,
    baseNormalized: baseContent,
    newNormalized: newContent,
    usedFuzzyMatch,
    originalSpans,
  };
}

/**
 * Applies edits end-to-end onto raw file content (preserving BOM & CRLF/LF).
 */
export function applyFileEdits(
  rawContent: string,
  edits: EditReplacement[],
  filePath: string,
): {
  finalContent: string;
  baseNormalized: string;
  newNormalized: string;
  usedFuzzyMatch: boolean;
} {
  const resolved = resolveFileEditSpans(rawContent, edits, filePath);
  return {
    finalContent: resolved.finalContent,
    baseNormalized: resolved.baseNormalized,
    newNormalized: resolved.newNormalized,
    usedFuzzyMatch: resolved.usedFuzzyMatch,
  };
}

/**
 * Generates a real multi-hunk unified diff with per-hunk headers and line stats via `diff`.
 */
export function generateUnifiedDiff(
  before: string,
  after: string,
  filePath: string,
  contextLines = 3,
  maxLines = 120,
): UnifiedDiffResult {
  const normBefore = normalizeToLF(before);
  const normAfter = normalizeToLF(after);
  const patch = structuredPatch(
    `a${filePath}`,
    `b${filePath}`,
    normBefore,
    normAfter,
    "",
    "",
    { context: contextLines },
  );

  const out: string[] = [`--- a${filePath}`, `+++ b${filePath}`];
  if (patch.hunks.length === 0) {
    return { diff: out.join("\n"), addedLines: 0, removedLines: 0 };
  }

  let addedLines = 0;
  let removedLines = 0;
  let firstChangedLine: number | undefined;

  for (const hunk of patch.hunks) {
    out.push(`@@ -${hunk.oldStart},${hunk.oldLines} +${hunk.newStart},${hunk.newLines} @@`);
    let newLn = hunk.newStart;
    for (const line of hunk.lines) {
      if (line.startsWith("\\")) continue;
      if (line.startsWith("+")) {
        if (firstChangedLine === undefined) firstChangedLine = newLn;
        addedLines += 1;
        newLn += 1;
      } else if (line.startsWith("-")) {
        if (firstChangedLine === undefined) firstChangedLine = newLn;
        removedLines += 1;
      } else {
        newLn += 1;
      }
      out.push(line);
    }
  }

  const diff =
    out.length > maxLines
      ? `${out.slice(0, maxLines).join("\n")}\n… (${out.length - maxLines} more lines)`
      : out.join("\n");

  return { diff, addedLines, removedLines, firstChangedLine };
}
