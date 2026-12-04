import type { CallOptions, FileVersion, FsFileTip, FsStat } from "@spacekernel/sdk";
import {
  findCommonAncestorVersionHex,
  mergeThreeWay,
  type ThreeWayMergeResult,
} from "./diff.ts";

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

export interface EditorMergeSession {
  mode: "local-vs-remote" | "multi-tip";
  baseVersionHex: string | null;
  remoteVersionHex: string | null;
  parentVersionHexes: string[];
  oursLabel?: string;
  theirsLabel?: string;
  mergeResult: ThreeWayMergeResult;
}

/**
 * Prepares a 3-way merge session when local unsaved edits conflict with a newer
 * remote file state (either via CAS Conflict on save or live remote sync).
 */
export async function prepareLocalConflictMerge(
  fs: EditorMergeFsAdapter,
  path: string,
  input: {
    baseText: string;
    baseVersionHex: string | null;
    oursText: string;
  },
  opts?: CallOptions,
): Promise<EditorMergeSession> {
  const tips = await fs.versions.tips(path, opts).catch(() => [] as FsFileTip[]);
  let remoteVersionHex: string | null = tips[0]?.versionHex ?? null;
  if (!remoteVersionHex && fs.stat) {
    const st = await fs.stat(path, opts).catch(() => null);
    if (st?.kind === "File" && st.versionHex) {
      remoteVersionHex = st.versionHex;
    }
  }

  let theirsText: string;
  let parentVersionHexes: string[];

  if (tips.length >= 2) {
    // Collapse existing concurrent tips first against their common ancestor so local edits
    // merge cleanly on top of the combined remote state when possible.
    const history = await fs.versions.list(path, opts).catch(() => [] as FileVersion[]);
    const tip0 = tips[0]!;
    const tip1 = tips[1]!;
    const lcaHex = findCommonAncestorVersionHex(history, tip0.versionHex, tip1.versionHex);
    const [t0Text, t1Text, lcaText] = await Promise.all([
      fs.versions.readText(path, tip0.versionHex, opts),
      fs.versions.readText(path, tip1.versionHex, opts),
      lcaHex ? fs.versions.readText(path, lcaHex, opts).catch(() => "") : Promise.resolve(""),
    ]);
    const remoteCombined = mergeThreeWay(lcaText, t0Text, t1Text);
    theirsText = remoteCombined.clean ? remoteCombined.mergedText : t0Text;
    parentVersionHexes = Array.from(new Set(tips.map((t) => t.versionHex)));
  } else {
    theirsText = remoteVersionHex
      ? await fs.versions.readText(path, remoteVersionHex, opts)
      : await fs.readText(path, opts);
    parentVersionHexes = remoteVersionHex ? [remoteVersionHex] : [];
  }

  const mergeResult = mergeThreeWay(input.baseText, input.oursText, theirsText);
  return {
    mode: "local-vs-remote",
    baseVersionHex: input.baseVersionHex,
    remoteVersionHex,
    parentVersionHexes,
    mergeResult,
  };
}

/**
 * Prepares a 3-way merge session for a file that already has >= 2 concurrent
 * DAG tips (for example after offline edits on multiple devices synced).
 */
export async function prepareMultiTipMerge(
  fs: EditorMergeFsAdapter,
  path: string,
  opts?: CallOptions,
): Promise<EditorMergeSession | null> {
  const tips = await fs.versions.tips(path, opts);
  if (tips.length < 2) return null;

  const history = await fs.versions.list(path, opts).catch(() => [] as FileVersion[]);
  const leftTip = tips[0]!;
  const rightTip = tips[1]!;
  const lcaHex = findCommonAncestorVersionHex(
    history,
    leftTip.versionHex,
    rightTip.versionHex,
  );

  const [leftText, rightText, baseText] = await Promise.all([
    fs.versions.readText(path, leftTip.versionHex, opts),
    fs.versions.readText(path, rightTip.versionHex, opts),
    lcaHex ? fs.versions.readText(path, lcaHex, opts).catch(() => "") : Promise.resolve(""),
  ]);

  const leftShort = `#${leftTip.versionHex.slice(0, 8)}`;
  const rightShort = `#${rightTip.versionHex.slice(0, 8)}`;
  const mergeResult = mergeThreeWay(baseText, leftText, rightText, {
    labels: { ours: leftShort, theirs: rightShort },
  });

  return {
    mode: "multi-tip",
    baseVersionHex: lcaHex,
    remoteVersionHex: leftTip.versionHex,
    parentVersionHexes: Array.from(new Set(tips.map((t) => t.versionHex))),
    oursLabel: leftShort,
    theirsLabel: rightShort,
    mergeResult,
  };
}

/**
 * Persists a resolved merge session atomically back to the Space filesystem.
 * Uses `versions.merge` when collapsing multiple DAG tips and `versions.writeCas`
 * when advancing a single remote tip.
 */
export async function commitEditorMergeSession(
  fs: EditorMergeFsAdapter,
  path: string,
  session: EditorMergeSession,
  mergedContent: Uint8Array | string,
  opts?: CallOptions,
): Promise<string | null> {
  if (session.parentVersionHexes.length >= 2) {
    return fs.versions.merge(path, session.parentVersionHexes, mergedContent, opts);
  }
  return fs.versions.writeCas(path, mergedContent, session.remoteVersionHex, opts);
}
