import type { SpaceKernelApi, VfsFileTip } from "@spacekernel/sdk";

export type SpaceSyncedVfs = Pick<
  SpaceKernelApi["vfs"],
  "mkdir" | "readText" | "writeText" | "readTips" | "readVersionText" | "mergeWrite"
>;

export interface ReadMergedSpaceFileOptions<T> {
  vfs: Pick<SpaceKernelApi["vfs"], "readText" | "readTips" | "readVersionText" | "mergeWrite">;
  path: string;
  useTips: boolean;
  parse: (raw: string) => T;
  merge: (values: T[]) => T;
  serialize: (value: T) => string;
}

export type ReadMergedSpaceFileResult<T> =
  | {
      exists: true;
      value: T;
      tipHexes: string[];
    }
  | {
      exists: false;
    };

export async function readMergedSpaceFile<T>(
  opts: ReadMergedSpaceFileOptions<T>,
): Promise<ReadMergedSpaceFileResult<T>> {
  const { vfs, path, useTips, parse, merge, serialize } = opts;
  if (useTips) {
    try {
      const tips = await vfs.readTips(path);
      if (tips.length > 1) {
        const raws = await Promise.all(
          tips.map((t: VfsFileTip) => vfs.readVersionText(path, t.versionHex)),
        );
        const merged = merge(raws.map(parse));
        let nextTips = tips.map((t) => t.versionHex);
        try {
          const ver = await vfs.mergeWrite(path, nextTips, serialize(merged));
          if (ver) nextTips = [ver];
        } catch {
          // Concurrent writer will merge cleanly later
        }
        return { exists: true, value: merged, tipHexes: nextTips };
      }
      if (tips.length === 1) {
        const raw = await vfs.readText(path);
        return { exists: true, value: parse(raw), tipHexes: [tips[0]!.versionHex] };
      }
    } catch {
      // Fallback to direct read
    }
  }

  try {
    const raw = await vfs.readText(path);
    return { exists: true, value: parse(raw), tipHexes: [] };
  } catch {
    return { exists: false };
  }
}

export interface WriteMergedSpaceFileOptions<T> {
  vfs: SpaceSyncedVfs;
  dir: string;
  path: string;
  useTips: boolean;
  localValue: T;
  knownTipHexes?: ReadonlyArray<string>;
  parse: (raw: string) => T;
  merge: (values: T[]) => T;
  serialize: (value: T) => string;
}

export interface WriteMergedSpaceFileResult<T> {
  value: T;
  tipHexes: string[];
  mergedRemote: boolean;
}

export async function writeMergedSpaceFile<T>(
  opts: WriteMergedSpaceFileOptions<T>,
): Promise<WriteMergedSpaceFileResult<T>> {
  const { vfs, dir, path, useTips, localValue, knownTipHexes = [], parse, merge, serialize } =
    opts;
  try {
    await vfs.mkdir(dir);
  } catch {
    // Directory already exists
  }

  if (!useTips) {
    await vfs.writeText(path, serialize(localValue));
    return { value: localValue, tipHexes: [], mergedRemote: false };
  }

  const tips = await vfs.readTips(path).catch(() => [] as VfsFileTip[]);
  const knownSet = new Set(knownTipHexes);
  const needsMerge =
    tips.length > 1 ||
    (tips.length === 1 && !knownSet.has(tips[0]!.versionHex));

  if (!needsMerge) {
    await vfs.writeText(path, serialize(localValue));
    const afterTips = await vfs.readTips(path).catch(() => [] as VfsFileTip[]);
    return {
      value: localValue,
      tipHexes: afterTips.map((t) => t.versionHex),
      mergedRemote: false,
    };
  }

  const parentHexes = tips.map((t) => t.versionHex);
  const remoteParsed = await Promise.all(
    tips.map(async (t) => parse(await vfs.readVersionText(path, t.versionHex))),
  );
  const merged = merge([localValue, ...remoteParsed]);
  const mergedVer = await vfs.mergeWrite(path, parentHexes, serialize(merged));
  const nextTips = mergedVer
    ? [mergedVer]
    : await vfs
        .readTips(path)
        .then((ts) => ts.map((t) => t.versionHex))
        .catch(() => [] as string[]);

  return {
    value: merged,
    tipHexes: nextTips,
    mergedRemote: true,
  };
}
