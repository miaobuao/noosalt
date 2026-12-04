import {
  compareCodeUnits,
  type CallOptions,
  type FileVersion,
  type FsFileTip,
  type FsStat,
} from "@spacekernel/sdk";
import { mergeTextCrdt } from "./collab.ts";
import { findCommonAncestorVersionHex } from "./diff.ts";

export interface EditorMergeFsAdapter {
  readText(path: string, opts?: CallOptions): Promise<string>;
  stat?(path: string, opts?: CallOptions): Promise<FsStat>;
  versions: {
    list(path: string, opts?: CallOptions): Promise<FileVersion[]>;
    tips(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
    readText(path: string, versionHex: string, opts?: CallOptions): Promise<string>;
    writeCas(
      path: string,
      content: Uint8Array | string,
      expectedVersionHex: string | null,
      opts?: CallOptions,
    ): Promise<string | null>;
    merge(
      path: string,
      parentVersionHexes: string[],
      content: Uint8Array | string,
      opts?: CallOptions,
    ): Promise<string | null>;
  };
}

export interface AutoMergeCommitResult {
  mergedText: string;
  versionHex: string | null;
  baseVersionHex: string | null;
  parentVersionHexes: string[];
  collapsedTipCount: number;
}

interface FoldedTipsResult {
  mergedText: string;
  primaryLcaHex: string | null;
  parentVersionHexes: string[];
  canonicalKey: string;
}

function hashTextKey(text: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    h1 ^= ch & 0xff;
    h1 = Math.imul(h1, 16777619);
    h2 ^= ch >>> 8;
    h2 = Math.imul(h2, 16777619);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
}

function sortTipsCanonical(tips: readonly FsFileTip[]): FsFileTip[] {
  return [...tips].sort((a, b) => compareCodeUnits(a.versionHex, b.versionHex));
}

async function foldSortedTipsCrdt(
  fs: EditorMergeFsAdapter,
  path: string,
  sortedTips: readonly FsFileTip[],
  opts?: CallOptions,
): Promise<FoldedTipsResult> {
  const history = await fs.versions.list(path, opts).catch(() => [] as FileVersion[]);

  let accText = await fs.versions.readText(path, sortedTips[0]!.versionHex, opts);
  let accDagHex = sortedTips[0]!.versionHex;
  let accKey = sortedTips[0]!.versionHex;
  let primaryLcaHex: string | null = null;

  for (let i = 1; i < sortedTips.length; i++) {
    const nextTip = sortedTips[i]!;
    const lcaHex = findCommonAncestorVersionHex(history, accDagHex, nextTip.versionHex);
    if (i === 1) primaryLcaHex = lcaHex;
    const [nextText, lcaText] = await Promise.all([
      fs.versions.readText(path, nextTip.versionHex, opts),
      lcaHex ? fs.versions.readText(path, lcaHex, opts).catch(() => "") : Promise.resolve(""),
    ]);
    accText = mergeTextCrdt(lcaText, accText, nextText, {
      oursKey: accKey,
      theirsKey: nextTip.versionHex,
    });
    if (lcaHex) accDagHex = lcaHex;
    accKey = `${accKey}+${nextTip.versionHex}`;
  }

  return {
    mergedText: accText,
    primaryLcaHex,
    parentVersionHexes: Array.from(new Set(sortedTips.map((t) => t.versionHex))),
    canonicalKey: accKey,
  };
}

/**
 * Automatically converges a file's concurrent offline DAG tips (>= 2) against their exact
 * DAG common ancestor using deterministic character/token-level CRDT merge, and commits the
 * merged snapshot via `versions.merge` while preserving every original tip in version history.
 */
export async function autoMergeMultiTipCrdt(
  fs: EditorMergeFsAdapter,
  path: string,
  encodeBytes?: (text: string) => Uint8Array | string,
  opts?: CallOptions,
): Promise<AutoMergeCommitResult | null> {
  const tips = await fs.versions.tips(path, opts);
  if (tips.length < 2) return null;

  const sortedTips = sortTipsCanonical(tips);
  const folded = await foldSortedTipsCrdt(fs, path, sortedTips, opts);

  const payload = encodeBytes ? encodeBytes(folded.mergedText) : folded.mergedText;
  const versionHex = await fs.versions.merge(path, folded.parentVersionHexes, payload, opts);

  return {
    mergedText: folded.mergedText,
    versionHex,
    baseVersionHex: folded.primaryLcaHex,
    parentVersionHexes: folded.parentVersionHexes,
    collapsedTipCount: folded.parentVersionHexes.length,
  };
}

/**
 * Automatically converges local unsaved editor edits with a newer remote file state (after a
 * CAS Conflict on save) using deterministic character/token-level CRDT merge, then commits
 * atomically via `versions.merge` (when remote also has >= 2 tips) or `versions.writeCas`.
 */
export async function autoMergeLocalConflictCrdt(
  fs: EditorMergeFsAdapter,
  path: string,
  input: {
    baseText: string;
    baseVersionHex: string | null;
    oursText: string;
    oursKey?: string;
    encodeBytes?: (text: string) => Uint8Array | string;
  },
  opts?: CallOptions,
): Promise<AutoMergeCommitResult> {
  const tips = await fs.versions.tips(path, opts).catch(() => [] as FsFileTip[]);
  const sortedTips = sortTipsCanonical(tips);

  let remoteVersionHex: string | null = sortedTips[0]?.versionHex ?? null;
  if (!remoteVersionHex && fs.stat) {
    const st = await fs.stat(path, opts).catch(() => null);
    if (st?.kind === "File" && st.versionHex) {
      remoteVersionHex = st.versionHex;
    }
  }

  let theirsText: string;
  let parentVersionHexes: string[];
  let theirsKey: string;

  if (sortedTips.length >= 2) {
    const folded = await foldSortedTipsCrdt(fs, path, sortedTips, opts);
    theirsText = folded.mergedText;
    parentVersionHexes = folded.parentVersionHexes;
    theirsKey = folded.canonicalKey;
  } else {
    theirsText = remoteVersionHex
      ? await fs.versions.readText(path, remoteVersionHex, opts)
      : await fs.readText(path, opts);
    parentVersionHexes = remoteVersionHex ? [remoteVersionHex] : [];
    theirsKey = remoteVersionHex ?? `remote:${hashTextKey(theirsText)}`;
  }

  const oursKey =
    input.oursKey ??
    `local:${input.baseVersionHex ?? "genesis"}:${hashTextKey(input.oursText)}`;

  const mergedText = mergeTextCrdt(input.baseText, input.oursText, theirsText, {
    oursKey,
    theirsKey,
  });
  const payload = input.encodeBytes ? input.encodeBytes(mergedText) : mergedText;
  const versionHex =
    parentVersionHexes.length >= 2
      ? await fs.versions.merge(path, parentVersionHexes, payload, opts)
      : await fs.versions.writeCas(path, payload, remoteVersionHex, opts);

  return {
    mergedText,
    versionHex,
    baseVersionHex: input.baseVersionHex,
    parentVersionHexes,
    collapsedTipCount: parentVersionHexes.length,
  };
}
