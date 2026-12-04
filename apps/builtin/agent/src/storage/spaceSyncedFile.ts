import {
  createSyncedJsonStore,
  type SpaceKernelApi,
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

export async function readMergedSpaceFile<T>(
  opts: ReadMergedSpaceFileOptions<T>,
): Promise<ReadMergedSpaceFileResult<T>> {
  const { fs, path, useTips, parse, merge, serialize } = opts;
  const store = createSyncedJsonStore<T>({
    parse,
    serialize,
    merge: (docs) => merge([...docs]),
    skipCorruptTips: false,
    reconcileBestEffort: true,
  });
  const res = await store.load(fs, path, { useTips, reconcile: true });
  if (!res.exists) {
    return { exists: false };
  }
  return {
    exists: true,
    value: res.doc,
    tipHexes: res.tipHexes,
  };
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
  const store = createSyncedJsonStore<T>({
    parse,
    serialize,
    merge: (docs) => merge([...docs]),
    skipCorruptTips: false,
    reconcileBestEffort: true,
  });
  const res = await store.write(fs, path, localValue, {
    useTips,
    knownTipHexes,
    dir,
  });
  return {
    value: res.doc,
    tipHexes: res.tipHexes,
    mergedRemote: res.mergedRemote,
  };
}
