import {
  isSpaceKernelError,
  type SpaceKernelApi,
  type VfsFileTip,
} from "@spacekernel/sdk";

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

function isVfsNotFoundError(err: unknown): boolean {
  if (isSpaceKernelError(err, "NotFound")) return true;
  if (err instanceof Error && !isSpaceKernelError(err)) {
    return /^(?:NotFound|ENOENT)\b/i.test(err.message.trim());
  }
  return false;
}

function isVfsAlreadyExistsError(err: unknown): boolean {
  if (isSpaceKernelError(err, "AlreadyExists")) return true;
  if (err instanceof Error && !isSpaceKernelError(err)) {
    return /^(?:AlreadyExists|EEXIST)\b/i.test(err.message.trim());
  }
  return false;
}

export async function readMergedSpaceFile<T>(
  opts: ReadMergedSpaceFileOptions<T>,
): Promise<ReadMergedSpaceFileResult<T>> {
  const { vfs, path, useTips, parse, merge, serialize } = opts;
  if (useTips) {
    let tips: VfsFileTip[] | null = null;
    try {
      tips = await vfs.readTips(path);
    } catch (err) {
      if (isVfsNotFoundError(err)) {
        return { exists: false };
      }
      if (!isSpaceKernelError(err, "Unsupported")) {
        throw err;
      }
    }

    if (tips !== null) {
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
          // Opportunistic read-side compaction may fail on read-only mounts or concurrent writes.
        }
        return { exists: true, value: merged, tipHexes: nextTips };
      }
      if (tips.length === 1) {
        let raw: string;
        try {
          raw = await vfs.readText(path);
        } catch (err) {
          if (isVfsNotFoundError(err)) {
            return { exists: false };
          }
          throw err;
        }
        return { exists: true, value: parse(raw), tipHexes: [tips[0]!.versionHex] };
      }
    }
  }

  let raw: string;
  try {
    raw = await vfs.readText(path);
  } catch (err) {
    if (isVfsNotFoundError(err)) {
      return { exists: false };
    }
    throw err;
  }
  return { exists: true, value: parse(raw), tipHexes: [] };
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
  } catch (err) {
    if (!isVfsAlreadyExistsError(err)) {
      throw err;
    }
  }

  if (!useTips) {
    await vfs.writeText(path, serialize(localValue));
    return { value: localValue, tipHexes: [], mergedRemote: false };
  }

  let tips: VfsFileTip[] = [];
  let confirmedNotFound = false;
  let tipsUnsupported = false;
  try {
    tips = await vfs.readTips(path);
  } catch (err) {
    if (isVfsNotFoundError(err)) {
      confirmedNotFound = true;
    } else if (isSpaceKernelError(err, "Unsupported")) {
      tipsUnsupported = true;
    } else {
      throw err;
    }
  }

  if (tipsUnsupported) {
    await vfs.writeText(path, serialize(localValue));
    return { value: localValue, tipHexes: [], mergedRemote: false };
  }

  if (tips.length === 0) {
    if (!confirmedNotFound) {
      let existingRaw: string | null = null;
      try {
        existingRaw = await vfs.readText(path);
      } catch (err) {
        if (!isVfsNotFoundError(err)) {
          throw err;
        }
      }
      if (existingRaw !== null) {
        const merged = merge([localValue, parse(existingRaw)]);
        await vfs.writeText(path, serialize(merged));
        const afterTips = await vfs.readTips(path).catch(() => [] as VfsFileTip[]);
        return {
          value: merged,
          tipHexes: afterTips.map((t) => t.versionHex),
          mergedRemote: true,
        };
      }
    }

    await vfs.writeText(path, serialize(localValue));
    const afterTips = await vfs.readTips(path).catch(() => [] as VfsFileTip[]);
    return {
      value: localValue,
      tipHexes: afterTips.map((t) => t.versionHex),
      mergedRemote: false,
    };
  }

  const knownSet = new Set(knownTipHexes);
  const needsMerge =
    tips.length > 1 || (tips.length === 1 && !knownSet.has(tips[0]!.versionHex));

  if (!needsMerge) {
    const parentHex = tips[0]!.versionHex;
    const writtenVer = await vfs.mergeWrite(path, [parentHex], serialize(localValue));
    const nextTips = writtenVer
      ? [writtenVer]
      : await vfs
          .readTips(path)
          .then((ts) => ts.map((t) => t.versionHex))
          .catch(() => [] as string[]);
    return {
      value: localValue,
      tipHexes: nextTips,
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
