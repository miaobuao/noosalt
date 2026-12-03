export interface DiffLine {
  kind: "equal" | "add" | "remove";
  text: string;
  oldLine: number | null;
  newLine: number | null;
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

function splitNormalizedLines(text: string): string[] {
  if (text.length === 0) return [];
  return text.replace(/\r\n?/g, "\n").split("\n");
}

/**
 * Compute a bounded line-level diff comparing `oldText` (e.g. current document)
 * against `newText` (e.g. selected historical version).
 * Prefix/suffix trimming handles large files with localized edits in O(N) time;
 * pathological completely-divergent huge inputs fall back gracefully instead of hanging.
 */
export function computeLineDiff(
  oldText: string,
  newText: string,
  maxMatrixCells = 400_000,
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

  let prefix = 0;
  const minLen = Math.min(oldLines.length, newLines.length);
  while (prefix < minLen && oldLines[prefix] === newLines[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const midOld = oldLines.slice(prefix, oldLines.length - suffix);
  const midNew = newLines.slice(prefix, newLines.length - suffix);
  const lines: DiffLine[] = [];

  for (let i = 0; i < prefix; i++) {
    lines.push({
      kind: "equal",
      text: oldLines[i]!,
      oldLine: i + 1,
      newLine: i + 1,
    });
  }

  let added = 0;
  let removed = 0;
  let truncated = false;

  const m = midOld.length;
  const n = midNew.length;

  if (m === 0) {
    for (let j = 0; j < n; j++) {
      lines.push({
        kind: "add",
        text: midNew[j]!,
        oldLine: null,
        newLine: prefix + j + 1,
      });
      added++;
    }
  } else if (n === 0) {
    for (let i = 0; i < m; i++) {
      lines.push({
        kind: "remove",
        text: midOld[i]!,
        oldLine: prefix + i + 1,
        newLine: null,
      });
      removed++;
    }
  } else if (m * n > maxMatrixCells) {
    truncated = true;
    for (let i = 0; i < m; i++) {
      lines.push({
        kind: "remove",
        text: midOld[i]!,
        oldLine: prefix + i + 1,
        newLine: null,
      });
      removed++;
    }
    for (let j = 0; j < n; j++) {
      lines.push({
        kind: "add",
        text: midNew[j]!,
        oldLine: null,
        newLine: prefix + j + 1,
      });
      added++;
    }
  } else {
    const stride = n + 1;
    const dp = new Int32Array((m + 1) * stride);
    for (let i = m - 1; i >= 0; i--) {
      const rowOff = i * stride;
      const nextRowOff = (i + 1) * stride;
      const a = midOld[i];
      for (let j = n - 1; j >= 0; j--) {
        if (a === midNew[j]) {
          dp[rowOff + j] = dp[nextRowOff + j + 1]! + 1;
        } else {
          const down = dp[nextRowOff + j]!;
          const right = dp[rowOff + j + 1]!;
          dp[rowOff + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midOld[i] === midNew[j]) {
        lines.push({
          kind: "equal",
          text: midOld[i]!,
          oldLine: prefix + i + 1,
          newLine: prefix + j + 1,
        });
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j]! >= dp[i * stride + j + 1]!) {
        lines.push({
          kind: "remove",
          text: midOld[i]!,
          oldLine: prefix + i + 1,
          newLine: null,
        });
        removed++;
        i++;
      } else {
        lines.push({
          kind: "add",
          text: midNew[j]!,
          oldLine: null,
          newLine: prefix + j + 1,
        });
        added++;
        j++;
      }
    }
    while (i < m) {
      lines.push({
        kind: "remove",
        text: midOld[i]!,
        oldLine: prefix + i + 1,
        newLine: null,
      });
      removed++;
      i++;
    }
    while (j < n) {
      lines.push({
        kind: "add",
        text: midNew[j]!,
        oldLine: null,
        newLine: prefix + j + 1,
      });
      added++;
      j++;
    }
  }

  for (let k = 0; k < suffix; k++) {
    const oldIdx = oldLines.length - suffix + k;
    const newIdx = newLines.length - suffix + k;
    lines.push({
      kind: "equal",
      text: oldLines[oldIdx]!,
      oldLine: oldIdx + 1,
      newLine: newIdx + 1,
    });
  }

  return {
    lines,
    added,
    removed,
    identical: added === 0 && removed === 0,
    truncated,
  };
}

/**
 * Collapse long runs of unchanged lines while keeping `contextLines` around each change.
 */
export function collapseUnchangedDiff(
  lines: ReadonlyArray<DiffLine>,
  contextLines = 3,
): CollapsedDiffEntry[] {
  const n = lines.length;
  if (n === 0) return [];
  const keep = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    if (lines[i]!.kind !== "equal") {
      const start = Math.max(0, i - contextLines);
      const end = Math.min(n - 1, i + contextLines);
      for (let k = start; k <= end; k++) {
        keep[k] = 1;
      }
    }
  }

  const out: CollapsedDiffEntry[] = [];
  let i = 0;
  while (i < n) {
    if (keep[i]) {
      out.push(lines[i]!);
      i++;
    } else {
      let j = i;
      while (j < n && !keep[j]) j++;
      const count = j - i;
      if (count <= 2) {
        for (let k = i; k < j; k++) out.push(lines[k]!);
      } else {
        out.push({ kind: "fold", skippedCount: count });
      }
      i = j;
    }
  }
  return out;
}
