import type { CallOptions, FileVersion, FsFileTip, FsStat } from "@spacekernel/sdk";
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

  const sortedTips = [...tips].sort((a, b) => a.versionHex.localeCompare(b.versionHex));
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

  const parentVersionHexes = Array.from(new Set(sortedTips.map((t) => t.versionHex)));
  const payload = encodeBytes ? encodeBytes(accText) : accText;
  const versionHex = await fs.versions.merge(path, parentVersionHexes, payload, opts);

  return {
    mergedText: accText,
    versionHex,
    baseVersionHex: primaryLcaHex,
    parentVersionHexes,
    collapsedTipCount: parentVersionHexes.length,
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
    encodeBytes?: (text: string) => Uint8Array | string;
  },
  opts?: CallOptions,
): Promise<AutoMergeCommitResult> {
  const tips = await fs.versions.tips(path, opts).catch(() => [] as FsFileTip[]);
  const sortedTips = [...tips].sort((a, b) => a.versionHex.localeCompare(b.versionHex));

  let remoteVersionHex: string | null = sortedTips[0]?.versionHex ?? null;
  if (!remoteVersionHex && fs.stat) {
    const st = await fs.stat(path, opts).catch(() => null);
    if (st?.kind === "File" && st.versionHex) {
      remoteVersionHex = st.versionHex;
    }
  }

  let theirsText: string;
  let parentVersionHexes: string[];

  if (sortedTips.length >= 2) {
    const history = await fs.versions.list(path, opts).catch(() => [] as FileVersion[]);
    let accText = await fs.versions.readText(path, sortedTips[0]!.versionHex, opts);
    let accDagHex = sortedTips[0]!.versionHex;
    let accKey = sortedTips[0]!.versionHex;
    for (let i = 1; i < sortedTips.length; i++) {
      const nextTip = sortedTips[i]!;
      const lcaHex = findCommonAncestorVersionHex(history, accDagHex, nextTip.versionHex);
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
    theirsText = accText;
    parentVersionHexes = Array.from(new Set(sortedTips.map((t) => t.versionHex)));
  } else {
    theirsText = remoteVersionHex
      ? await fs.versions.readText(path, remoteVersionHex, opts)
      : await fs.readText(path, opts);
    parentVersionHexes = remoteVersionHex ? [remoteVersionHex] : [];
  }

  const mergedText = mergeTextCrdt(input.baseText, input.oursText, theirsText);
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
