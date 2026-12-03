import {
  isSpaceKernelError,
  type SpaceKernelApi,
  type FsFileTip,
} from "@spacekernel/sdk";

export type SpaceSyncedFs = Pick<
  SpaceKernelApi["fs"],
  "mkdir" | "readText" | "writeText"
> & {
  versions: Pick<SpaceKernelApi["fs"]["versions"], "tips" | "readText" | "merge">;
};

export interface ReadMergedSpaceFileOptions<T> {
  fs: Pick<SpaceKernelApi["fs"], "readText"> & {
    versions: Pick<SpaceKernelApi["fs"]["versions"], "tips" | "readText" | "merge">;
  };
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

function isFsNotFoundError(err: unknown): boolean {
  if (isSpaceKernelError(err, "NotFound")) return true;
  if (err instanceof Error && !isSpaceKernelError(err)) {
    return /^(?:NotFound|ENOENT)\b/i.test(err.message.trim());
  }
  return false;
}

function isFsAlreadyExistsError(err: unknown): boolean {
  if (isSpaceKernelError(err, "AlreadyExists")) return true;
  if (err instanceof Error && !isSpaceKernelError(err)) {
    return /^(?:AlreadyExists|EEXIST)\b/i.test(err.message.trim());
  }
  return false;
}

export async function readMergedSpaceFile<T>(
  opts: ReadMergedSpaceFileOptions<T>,
): Promise<ReadMergedSpaceFileResult<T>> {
  const { fs, path, useTips, parse, merge, serialize } = opts;
  if (useTips) {
    let tips: FsFileTip[] | null = null;
    try {
      tips = await fs.versions.tips(path);
    } catch (err) {
      if (isFsNotFoundError(err)) {
        return { exists: false };
      }
      if (!isSpaceKernelError(err, "Unsupported")) {
        throw err;
      }
    }

    if (tips !== null) {
      if (tips.length > 1) {
        const raws = await Promise.all(
          tips.map((t: FsFileTip) => fs.versions.readText(path, t.versionHex)),
        );
        const merged = merge(raws.map(parse));
        let nextTips = tips.map((t) => t.versionHex);
        try {
          const ver = await fs.versions.merge(path, nextTips, serialize(merged));
          if (ver) nextTips = [ver];
        } catch {
          // Opportunistic read-side compaction may fail on read-only mounts or concurrent writes.
        }
        return { exists: true, value: merged, tipHexes: nextTips };
      }
      if (tips.length === 1) {
        let raw: string;
        try {
          raw = await fs.readText(path);
        } catch (err) {
          if (isFsNotFoundError(err)) {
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
    raw = await fs.readText(path);
  } catch (err) {
    if (isFsNotFoundError(err)) {
      return { exists: false };
    }
    throw err;
  }
  return { exists: true, value: parse(raw), tipHexes: [] };
}

export interface WriteMergedSpaceFileOptions<T> {
  fs: SpaceSyncedFs;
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
  const { fs, dir, path, useTips, localValue, knownTipHexes = [], parse, merge, serialize } =
    opts;
  try {
    await fs.mkdir(dir);
  } catch (err) {
    if (!isFsAlreadyExistsError(err)) {
      throw err;
    }
  }

  if (!useTips) {
    await fs.writeText(path, serialize(localValue));
    return { value: localValue, tipHexes: [], mergedRemote: false };
  }

  let tips: FsFileTip[] = [];
  let confirmedNotFound = false;
  let tipsUnsupported = false;
  try {
    tips = await fs.versions.tips(path);
  } catch (err) {
    if (isFsNotFoundError(err)) {
      confirmedNotFound = true;
    } else if (isSpaceKernelError(err, "Unsupported")) {
      tipsUnsupported = true;
    } else {
      throw err;
    }
  }

  if (tipsUnsupported) {
    await fs.writeText(path, serialize(localValue));
    return { value: localValue, tipHexes: [], mergedRemote: false };
  }

  if (tips.length === 0) {
    if (!confirmedNotFound) {
      let existingRaw: string | null = null;
      try {
        existingRaw = await fs.readText(path);
      } catch (err) {
        if (!isFsNotFoundError(err)) {
          throw err;
        }
      }
      if (existingRaw !== null) {
        const merged = merge([localValue, parse(existingRaw)]);
        await fs.writeText(path, serialize(merged));
        const afterTips = await fs.versions.tips(path).catch(() => [] as FsFileTip[]);
        return {
          value: merged,
          tipHexes: afterTips.map((t) => t.versionHex),
          mergedRemote: true,
        };
      }
    }

    await fs.writeText(path, serialize(localValue));
    const afterTips = await fs.versions.tips(path).catch(() => [] as FsFileTip[]);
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
    const writtenVer = await fs.versions.merge(path, [parentHex], serialize(localValue));
    const nextTips = writtenVer
      ? [writtenVer]
      : await fs
          .versions.tips(path)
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
    tips.map(async (t) => parse(await fs.versions.readText(path, t.versionHex))),
  );
  const merged = merge([localValue, ...remoteParsed]);
  const mergedVer = await fs.versions.merge(path, parentHexes, serialize(merged));
  const nextTips = mergedVer
    ? [mergedVer]
    : await fs
        .versions.tips(path)
        .then((ts) => ts.map((t) => t.versionHex))
        .catch(() => [] as string[]);

  return {
    value: merged,
    tipHexes: nextTips,
    mergedRemote: true,
  };
}
