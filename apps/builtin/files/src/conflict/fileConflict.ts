import type { CallOptions, FileVersion, FsFileTip, FsStat } from "@spacekernel/sdk";
import {
  computeLineDiff as computeSharedLineDiff,
  findCommonAncestorVersionHex,
  mergeThreeWay,
  type DiffInlineSegment,
  type ThreeWayMergeResult,
} from "@spacekernel/editor-core/diff";

export interface ConflictFsAdapter {
  versions: {
    tips(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
    readBytes(path: string, versionHex: string, opts?: CallOptions): Promise<Uint8Array>;
    merge(
      path: string,
      parentVersionHexes: string[],
      content: Uint8Array | string,
      opts?: CallOptions,
    ): Promise<string | null>;
    list?(path: string, opts?: CallOptions): Promise<FileVersion[]>;
  };
  writeBytes(path: string, bytes: Uint8Array, opts?: CallOptions): Promise<void>;
  stat?(path: string, opts?: CallOptions): Promise<Pick<FsStat, "kind">>;
}

export interface ConflictTipDetail {
  versionHex: string;
  size: number;
  authorUserHex: string | null;
  authorDeviceHex: string | null;
  bytes: Uint8Array | null;
  text: string | null;
}

export interface LineDiffRow {
  kind: "same" | "removed" | "added";
  text: string;
  segments?: DiffInlineSegment[];
}

export interface ConflictBundle {
  tips: ConflictTipDetail[];
  history: FileVersion[];
}

export const MAX_INLINE_PREVIEW_BYTES = 512 * 1024;

export function decodeUtf8OrNull(bytes: Uint8Array): string | null {
  if (bytes.byteLength > MAX_INLINE_PREVIEW_BYTES) return null;
  const checkLen = Math.min(bytes.byteLength, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (bytes[i] === 0) return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function makeConflictCopyPath(
  fullPath: string,
  versionHex: string,
  suffixIndex = 0,
): string {
  const shortHex = versionHex.slice(0, 8) || "copy";
  const disambig = suffixIndex > 0 ? `-${suffixIndex + 1}` : "";
  const slashIdx = fullPath.lastIndexOf("/");
  const dir = slashIdx >= 0 ? fullPath.slice(0, slashIdx) : "";
  const name = slashIdx >= 0 ? fullPath.slice(slashIdx + 1) : fullPath;
  const dotIdx = name.lastIndexOf(".");
  const copyName =
    dotIdx > 0
      ? `${name.slice(0, dotIdx)} (conflict ${shortHex}${disambig})${name.slice(dotIdx)}`
      : `${name} (conflict ${shortHex}${disambig})`;
  return dir ? `${dir}/${copyName}` : copyName;
}

async function allocateUniqueConflictCopyPath(
  fs: ConflictFsAdapter,
  fullPath: string,
  versionHex: string,
  usedPaths: Set<string>,
  opts?: CallOptions,
): Promise<string> {
  for (let i = 0; i < 64; i++) {
    const candidate = makeConflictCopyPath(fullPath, versionHex, i);
    if (usedPaths.has(candidate)) continue;
    if (fs.stat) {
      let exists = false;
      try {
        await fs.stat(candidate, opts);
        exists = true;
      } catch {
        exists = false;
      }
      if (exists) continue;
    }
    usedPaths.add(candidate);
    return candidate;
  }
  const fallback = makeConflictCopyPath(fullPath, `${versionHex.slice(0, 8)}-${Date.now()}`);
  usedPaths.add(fallback);
  return fallback;
}

export function computeLineDiff(leftText: string, rightText: string): LineDiffRow[] {
  const result = computeSharedLineDiff(leftText, rightText);
  return result.lines.map((line) => ({
    kind: line.kind === "remove" ? "removed" : line.kind === "add" ? "added" : "same",
    text: line.text,
    ...(line.segments ? { segments: line.segments } : {}),
  }));
}

export async function loadConflictBundle(
  fs: ConflictFsAdapter,
  fullPath: string,
  opts?: CallOptions,
): Promise<ConflictBundle> {
  const [tips, history] = await Promise.all([
    fs.versions.tips(fullPath, opts),
    fs.versions.list
      ? fs.versions.list(fullPath, opts).catch(() => [] as FileVersion[])
      : Promise.resolve([] as FileVersion[]),
  ]);
  const metaByHex = new Map<string, FileVersion>();
  for (const v of history) {
    metaByHex.set(v.versionHex, v);
  }
  const details: ConflictTipDetail[] = [];
  for (const tip of tips) {
    const meta = metaByHex.get(tip.versionHex);
    // Avoid eager full-file memory allocation for large files; read on demand during resolution.
    if (tip.size > MAX_INLINE_PREVIEW_BYTES) {
      details.push({
        versionHex: tip.versionHex,
        size: tip.size,
        authorUserHex: meta?.authorUserHex ?? null,
        authorDeviceHex: meta?.authorDeviceHex ?? null,
        bytes: null,
        text: null,
      });
      continue;
    }
    const bytes = await fs.versions.readBytes(fullPath, tip.versionHex, opts);
    details.push({
      versionHex: tip.versionHex,
      size: tip.size,
      authorUserHex: meta?.authorUserHex ?? null,
      authorDeviceHex: meta?.authorDeviceHex ?? null,
      bytes,
      text: decodeUtf8OrNull(bytes),
    });
  }
  return { tips: details, history };
}

export async function loadConflictTips(
  fs: ConflictFsAdapter,
  fullPath: string,
  opts?: CallOptions,
): Promise<ConflictTipDetail[]> {
  const bundle = await loadConflictBundle(fs, fullPath, opts);
  return bundle.tips;
}

export async function computeConflictThreeWayMerge(
  fs: ConflictFsAdapter,
  fullPath: string,
  left: ConflictTipDetail,
  right: ConflictTipDetail,
  history: readonly FileVersion[],
  opts?: CallOptions,
): Promise<{ baseVersionHex: string | null; result: ThreeWayMergeResult } | null> {
  if (left.text === null || right.text === null) return null;
  const baseVersionHex = findCommonAncestorVersionHex(
    history,
    left.versionHex,
    right.versionHex,
  );
  let baseText = "";
  if (baseVersionHex) {
    try {
      const baseBytes = await fs.versions.readBytes(fullPath, baseVersionHex, opts);
      baseText = decodeUtf8OrNull(baseBytes) ?? "";
    } catch {
      baseText = "";
    }
  }
  const result = mergeThreeWay(baseText, left.text, right.text, {
    labels: {
      ours: `Version (${left.versionHex.slice(0, 8)})`,
      theirs: `Version (${right.versionHex.slice(0, 8)})`,
    },
  });
  return { baseVersionHex, result };
}

export async function resolveKeepVersion(
  fs: ConflictFsAdapter,
  fullPath: string,
  allTipHexes: string[],
  chosenVersionHex: string,
  opts?: CallOptions,
): Promise<string | null> {
  const bytes = await fs.versions.readBytes(fullPath, chosenVersionHex, opts);
  return fs.versions.merge(fullPath, allTipHexes, bytes, opts);
}

/**
 * Preserves EVERY non-primary tip in `allTipHexes` as a non-colliding sibling
 * conflict copy before collapsing the primary file across `allTipHexes`.
 */
export async function resolveSaveBoth(
  fs: ConflictFsAdapter,
  fullPath: string,
  allTipHexes: string[],
  primaryVersionHex: string,
  secondaryVersionHex?: string,
  opts?: CallOptions,
): Promise<{ copyPath: string; copyPaths: string[]; mergedVersionHex: string | null }> {
  const uniqueTips = Array.from(new Set(allTipHexes));
  const otherTips = uniqueTips.filter((hex) => hex !== primaryVersionHex);
  if (secondaryVersionHex && secondaryVersionHex !== primaryVersionHex && !otherTips.includes(secondaryVersionHex)) {
    otherTips.unshift(secondaryVersionHex);
  }
  const usedPaths = new Set<string>();
  const copyPaths: string[] = [];
  for (const otherHex of otherTips) {
    const otherBytes = await fs.versions.readBytes(fullPath, otherHex, opts);
    const copyPath = await allocateUniqueConflictCopyPath(fs, fullPath, otherHex, usedPaths, opts);
    await fs.writeBytes(copyPath, otherBytes, opts);
    copyPaths.push(copyPath);
  }
  const primaryBytes = await fs.versions.readBytes(fullPath, primaryVersionHex, opts);
  const mergedVersionHex = await fs.versions.merge(fullPath, uniqueTips, primaryBytes, opts);
  return {
    copyPath: copyPaths[0] ?? "",
    copyPaths,
    mergedVersionHex,
  };
}

export async function resolveManualMergeText(
  fs: ConflictFsAdapter,
  fullPath: string,
  allTipHexes: string[],
  mergedText: string,
  opts?: CallOptions,
): Promise<string | null> {
  return fs.versions.merge(fullPath, allTipHexes, mergedText, opts);
}
