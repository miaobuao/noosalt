import { isSpaceKernelError } from "./errors.ts";
import type { CallOptions, FsFileTip } from "./types.ts";
import {
  compareCodeUnits,
  isNotFoundFsError,
  isVersionTooNewError,
  mergeUnknownJsonFields,
  parseVersionedJson,
  serializeVersionedJson,
} from "./versionedJson.ts";

export interface SyncedJsonReadFsAdapter {
  readText?(path: string, opts?: CallOptions): Promise<string>;
  versions: {
    tips(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
    readText(path: string, versionHex: string, opts?: CallOptions): Promise<string>;
    merge(
      path: string,
      parentVersionHexes: string[],
      content: Uint8Array | string,
      opts?: CallOptions,
    ): Promise<string | null>;
  };
}

export interface SyncedJsonFsAdapter extends SyncedJsonReadFsAdapter {
  mkdir?(path: string, opts?: CallOptions): Promise<void>;
  writeText(path: string, text: string, opts?: CallOptions): Promise<void>;
}

export interface SyncedJsonStoreVersionedOptions<T extends object> {
  documentName: string;
  knownKeys: ReadonlySet<string>;
  empty: () => T;
  validate: (obj: Record<string, unknown>) => T;
  merge: (docs: readonly T[]) => T;
  pretty?: boolean;
  skipCorruptTips?: boolean;
  reconcileBestEffort?: boolean;
  ensureParentDirs?: (
    fs: SyncedJsonFsAdapter,
    filePath: string,
    opts?: CallOptions,
  ) => Promise<void>;
}

export interface SyncedJsonStoreCustomOptions<T> {
  parse: (raw: string) => T;
  serialize: (value: T) => string;
  merge: (docs: readonly T[]) => T;
  empty?: () => T;
  skipCorruptTips?: boolean;
  reconcileBestEffort?: boolean;
  ensureParentDirs?: (
    fs: SyncedJsonFsAdapter,
    filePath: string,
    opts?: CallOptions,
  ) => Promise<void>;
}

export type SyncedJsonStoreOptions<T> =
  | (T extends object ? SyncedJsonStoreVersionedOptions<T> : never)
  | SyncedJsonStoreCustomOptions<T>;

export interface SyncedJsonLoadOptions extends CallOptions {
  useTips?: boolean;
  reconcile?: boolean;
}

export interface SyncedJsonLoadResult<T> {
  exists: boolean;
  doc: T;
  tips: FsFileTip[];
  tipHexes: string[];
  validTipCount: number;
  reconciled: boolean;
  unknownFields: Record<string, unknown>;
}

export interface SyncedJsonWriteOptions extends CallOptions {
  useTips?: boolean;
  knownTipHexes?: ReadonlyArray<string>;
  dir?: string;
}

export interface SyncedJsonWriteResult<T> {
  doc: T;
  tipHexes: string[];
  mergedRemote: boolean;
}

export interface SyncedJsonStore<T> {
  readTips(
    fs: SyncedJsonReadFsAdapter,
    path: string,
    opts?: SyncedJsonLoadOptions,
  ): Promise<Omit<SyncedJsonLoadResult<T>, "reconciled">>;
  load(
    fs: SyncedJsonReadFsAdapter,
    path: string,
    opts?: SyncedJsonLoadOptions,
  ): Promise<SyncedJsonLoadResult<T>>;
  mutate(
    fs: SyncedJsonFsAdapter,
    path: string,
    updater: (current: T) => T,
    opts?: CallOptions & { useTips?: boolean },
  ): Promise<{ doc: T; tipHexes: string[] }>;
  write(
    fs: SyncedJsonFsAdapter,
    path: string,
    localValue: T,
    opts?: SyncedJsonWriteOptions,
  ): Promise<SyncedJsonWriteResult<T>>;
}

function isCustomCodec<T>(
  opts: SyncedJsonStoreOptions<T>,
): opts is SyncedJsonStoreCustomOptions<T> {
  return "parse" in opts && typeof opts.parse === "function";
}

function isNotFoundError(err: unknown): boolean {
  if (isSpaceKernelError(err, "NotFound") || isNotFoundFsError(err)) {
    return true;
  }
  if (err instanceof Error && !isSpaceKernelError(err)) {
    return /^(?:NotFound|ENOENT)\b/i.test(err.message.trim());
  }
  return false;
}

function isAlreadyExistsError(err: unknown): boolean {
  if (isSpaceKernelError(err, "AlreadyExists")) return true;
  if (err && typeof err === "object" && "code" in err) {
    if ((err as { code?: unknown }).code === "AlreadyExists") return true;
  }
  if (err instanceof Error) {
    return /^(?:AlreadyExists|EEXIST)\b/i.test(err.message.trim()) ||
      /already\s*exists/i.test(err.message);
  }
  return false;
}

/**
 * Reusable multi-tip CAS/merge JSON document store built on Space FS version tips.
 *
 * Eliminates duplicated tip-enumeration, deterministic UTF-16 sorting, unknown-field
 * preservation, `StorageVersionTooNew` fail-closed guards, and atomic multi-parent merge loops.
 */
export function createSyncedJsonStore<T>(
  options: SyncedJsonStoreOptions<T>,
): SyncedJsonStore<T> {
  const custom = isCustomCodec(options);
  const skipCorruptTips = options.skipCorruptTips ?? !custom;
  const reconcileBestEffort = options.reconcileBestEffort ?? false;
  const pretty = !custom ? (options.pretty ?? true) : false;

  function parseRaw(rawText: string): {
    doc: T;
    unknownFields: Record<string, unknown>;
  } {
    if (custom) {
      return { doc: options.parse(rawText), unknownFields: {} };
    }
    const env = parseVersionedJson(rawText, {
      documentName: options.documentName,
      knownKeys: options.knownKeys,
      validate: options.validate,
    });
    return { doc: env.data, unknownFields: env.unknownFields };
  }

  function serializeDoc(
    value: T,
    unknownFields: Record<string, unknown>,
  ): string {
    if (custom) {
      return options.serialize(value);
    }
    return serializeVersionedJson(
      value as unknown as Record<string, unknown>,
      unknownFields,
      pretty,
    );
  }

  function defaultEmpty(): T {
    if (options.empty) {
      return options.empty();
    }
    return undefined as T;
  }

  async function ensureDirIfNeeded(
    fs: SyncedJsonFsAdapter,
    filePath: string,
    explicitDir: string | undefined,
    opts?: CallOptions,
  ): Promise<void> {
    if (explicitDir && fs.mkdir) {
      try {
        await fs.mkdir(explicitDir, opts);
      } catch (err) {
        if (!isAlreadyExistsError(err)) {
          throw err;
        }
      }
      return;
    }
    if (options.ensureParentDirs) {
      await options.ensureParentDirs(fs, filePath, opts);
    }
  }

  async function readTips(
    fs: SyncedJsonReadFsAdapter,
    path: string,
    opts?: SyncedJsonLoadOptions,
  ): Promise<Omit<SyncedJsonLoadResult<T>, "reconciled">> {
    const useTips = opts?.useTips ?? true;
    const callOpts: CallOptions | undefined = opts?.signal
      ? { signal: opts.signal }
      : undefined;

    if (useTips) {
      let tips: FsFileTip[] | null = null;
      try {
        tips = await fs.versions.tips(path, callOpts);
      } catch (err) {
        if (isNotFoundError(err)) {
          return {
            exists: false,
            doc: defaultEmpty(),
            tips: [],
            tipHexes: [],
            validTipCount: 0,
            unknownFields: {},
          };
        }
        if (!isSpaceKernelError(err, "Unsupported")) {
          throw err;
        }
      }

      if (tips !== null && tips.length > 0) {
        const orderedTips = [...tips].sort((a, b) =>
          compareCodeUnits(a.versionHex, b.versionHex),
        );
        const parsedDocs: T[] = [];
        const unknownSources: Array<Record<string, unknown>> = [];

        if (custom && orderedTips.length === 1 && typeof fs.readText === "function") {
          let rawText: string;
          try {
            rawText = await fs.readText(path, callOpts);
          } catch (err) {
            if (isNotFoundError(err)) {
              return {
                exists: false,
                doc: defaultEmpty(),
                tips: [],
                tipHexes: [],
                validTipCount: 0,
                unknownFields: {},
              };
            }
            throw err;
          }
          const parsed = parseRaw(rawText);
          return {
            exists: true,
            doc: parsed.doc,
            tips,
            tipHexes: [orderedTips[0]!.versionHex],
            validTipCount: 1,
            unknownFields: parsed.unknownFields,
          };
        }

        for (const tip of orderedTips) {
          const text = await fs.versions.readText(path, tip.versionHex, callOpts);
          try {
            const parsed = parseRaw(text);
            parsedDocs.push(parsed.doc);
            unknownSources.push(parsed.unknownFields);
          } catch (err) {
            if (isVersionTooNewError(err) || !skipCorruptTips) {
              throw err;
            }
            // Skip malformed tip JSON while preserving valid sibling tips.
          }
        }

        const merged =
          parsedDocs.length > 0 ? options.merge(parsedDocs) : defaultEmpty();
        return {
          exists: true,
          doc: merged,
          tips,
          tipHexes: tips.map((t) => t.versionHex),
          validTipCount: parsedDocs.length,
          unknownFields: mergeUnknownJsonFields(unknownSources),
        };
      }
    }

    if (typeof fs.readText !== "function") {
      return {
        exists: false,
        doc: defaultEmpty(),
        tips: [],
        tipHexes: [],
        validTipCount: 0,
        unknownFields: {},
      };
    }

    let rawText: string;
    try {
      rawText = await fs.readText(path, callOpts);
    } catch (err) {
      if (isNotFoundError(err)) {
        return {
          exists: false,
          doc: defaultEmpty(),
          tips: [],
          tipHexes: [],
          validTipCount: 0,
          unknownFields: {},
        };
      }
      throw err;
    }
    const parsed = parseRaw(rawText);
    return {
      exists: true,
      doc: parsed.doc,
      tips: [],
      tipHexes: [],
      validTipCount: 1,
      unknownFields: parsed.unknownFields,
    };
  }

  async function load(
    fs: SyncedJsonReadFsAdapter,
    path: string,
    opts?: SyncedJsonLoadOptions,
  ): Promise<SyncedJsonLoadResult<T>> {
    const callOpts: CallOptions | undefined = opts?.signal
      ? { signal: opts.signal }
      : undefined;
    const state = await readTips(fs, path, opts);
    const shouldReconcile = (opts?.reconcile ?? true) && state.tips.length > 1;
    if (shouldReconcile && (state.validTipCount > 0 || custom)) {
      const serialized = serializeDoc(state.doc, state.unknownFields);
      if (reconcileBestEffort) {
        try {
          const mergedHex = await fs.versions.merge(
            path,
            state.tipHexes,
            serialized,
            callOpts,
          );
          if (mergedHex) {
            return {
              ...state,
              tips: [{ ...state.tips[0]!, versionHex: mergedHex }],
              tipHexes: [mergedHex],
              reconciled: true,
            };
          }
        } catch {
          // Opportunistic read-side compaction may fail on read-only mounts or concurrent writes.
        }
        return { ...state, reconciled: false };
      }
      const mergedHex = await fs.versions.merge(
        path,
        state.tipHexes,
        serialized,
        callOpts,
      );
      const nextTips = mergedHex
        ? [{ ...state.tips[0]!, versionHex: mergedHex }]
        : state.tips;
      return {
        ...state,
        tips: nextTips,
        tipHexes: nextTips.map((t) => t.versionHex),
        reconciled: true,
      };
    }
    return { ...state, reconciled: false };
  }

  async function mutate(
    fs: SyncedJsonFsAdapter,
    path: string,
    updater: (current: T) => T,
    opts?: CallOptions & { useTips?: boolean },
  ): Promise<{ doc: T; tipHexes: string[] }> {
    const callOpts: CallOptions | undefined = opts?.signal
      ? { signal: opts.signal }
      : undefined;
    const current = await readTips(fs, path, opts);
    const next = updater(current.doc);
    const serialized = serializeDoc(next, current.unknownFields);
    if (current.tipHexes.length > 0) {
      const mergedVer = await fs.versions.merge(
        path,
        current.tipHexes,
        serialized,
        callOpts,
      );
      return {
        doc: next,
        tipHexes: mergedVer ? [mergedVer] : current.tipHexes,
      };
    }
    await ensureDirIfNeeded(fs, path, undefined, callOpts);
    await fs.writeText(path, serialized, callOpts);
    return { doc: next, tipHexes: [] };
  }

  async function write(
    fs: SyncedJsonFsAdapter,
    path: string,
    localValue: T,
    opts?: SyncedJsonWriteOptions,
  ): Promise<SyncedJsonWriteResult<T>> {
    const callOpts: CallOptions | undefined = opts?.signal
      ? { signal: opts.signal }
      : undefined;
    const useTips = opts?.useTips ?? true;
    const knownTipHexes = opts?.knownTipHexes ?? [];

    await ensureDirIfNeeded(fs, path, opts?.dir, callOpts);

    if (!useTips) {
      await fs.writeText(path, serializeDoc(localValue, {}), callOpts);
      return { doc: localValue, tipHexes: [], mergedRemote: false };
    }

    let tips: FsFileTip[] = [];
    let confirmedNotFound = false;
    let tipsUnsupported = false;
    try {
      tips = await fs.versions.tips(path, callOpts);
    } catch (err) {
      if (isNotFoundError(err)) {
        confirmedNotFound = true;
      } else if (isSpaceKernelError(err, "Unsupported")) {
        tipsUnsupported = true;
      } else {
        throw err;
      }
    }

    if (tipsUnsupported) {
      await fs.writeText(path, serializeDoc(localValue, {}), callOpts);
      return { doc: localValue, tipHexes: [], mergedRemote: false };
    }

    if (tips.length === 0) {
      if (!confirmedNotFound && typeof fs.readText === "function") {
        let existingRaw: string | null = null;
        try {
          existingRaw = await fs.readText(path, callOpts);
        } catch (err) {
          if (!isNotFoundError(err)) {
            throw err;
          }
        }
        if (existingRaw !== null) {
          const parsed = parseRaw(existingRaw);
          const merged = options.merge([localValue, parsed.doc]);
          await fs.writeText(
            path,
            serializeDoc(merged, parsed.unknownFields),
            callOpts,
          );
          const afterTips = await fs.versions
            .tips(path, callOpts)
            .catch(() => [] as FsFileTip[]);
          return {
            doc: merged,
            tipHexes: afterTips.map((t) => t.versionHex),
            mergedRemote: true,
          };
        }
      }

      await fs.writeText(path, serializeDoc(localValue, {}), callOpts);
      const afterTips = await fs.versions
        .tips(path, callOpts)
        .catch(() => [] as FsFileTip[]);
      return {
        doc: localValue,
        tipHexes: afterTips.map((t) => t.versionHex),
        mergedRemote: false,
      };
    }

    const knownSet = new Set(knownTipHexes);
    const needsMerge =
      tips.length > 1 || (tips.length === 1 && !knownSet.has(tips[0]!.versionHex));

    if (!needsMerge) {
      const parentHex = tips[0]!.versionHex;
      const writtenVer = await fs.versions.merge(
        path,
        [parentHex],
        serializeDoc(localValue, {}),
        callOpts,
      );
      const nextTips = writtenVer
        ? [writtenVer]
        : await fs.versions
            .tips(path, callOpts)
            .then((ts) => ts.map((t) => t.versionHex))
            .catch(() => [] as string[]);
      return {
        doc: localValue,
        tipHexes: nextTips,
        mergedRemote: false,
      };
    }

    const orderedTips = [...tips].sort((a, b) =>
      compareCodeUnits(a.versionHex, b.versionHex),
    );
    const parentHexes = tips.map((t) => t.versionHex);
    const remoteDocs: T[] = [];
    const unknownSources: Array<Record<string, unknown>> = [];

    for (const tip of orderedTips) {
      const rawText = await fs.versions.readText(path, tip.versionHex, callOpts);
      try {
        const parsed = parseRaw(rawText);
        remoteDocs.push(parsed.doc);
        unknownSources.push(parsed.unknownFields);
      } catch (err) {
        if (isVersionTooNewError(err) || !skipCorruptTips) {
          throw err;
        }
      }
    }

    const merged = options.merge([localValue, ...remoteDocs]);
    const unknownFields = mergeUnknownJsonFields(unknownSources);
    const mergedVer = await fs.versions.merge(
      path,
      parentHexes,
      serializeDoc(merged, unknownFields),
      callOpts,
    );
    const nextTips = mergedVer
      ? [mergedVer]
      : await fs.versions
          .tips(path, callOpts)
          .then((ts) => ts.map((t) => t.versionHex))
          .catch(() => [] as string[]);

    return {
      doc: merged,
      tipHexes: nextTips,
      mergedRemote: true,
    };
  }

  return {
    readTips,
    load,
    mutate,
    write,
  };
}
