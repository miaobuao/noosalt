import {
  compareCodeUnits,
  isNotFoundFsError,
  isSpaceKernelError,
  isVersionTooNewError,
  mergeUnknownJsonFields,
  parseVersionedJson,
  parseVersionedJsonObject,
  personalConfigPath,
  serializeVersionedJson,
  type BindingEntry,
  type BindingMatchKind,
  type CallOptions,
  type PackageSummary,
  type FsBeginWriteOptions,
  type FsDirEntry,
  type FsFileTip,
  type FsMkdirOptions,
  type FsReadChunk,
  type FsWriteChunkAck,
  type FsWriteSession,
} from "@spacekernel/sdk";

export function storeSyncPath(personalSpaceHex: string): string {
  return personalConfigPath(personalSpaceHex, "app-store", "store-sync.json");
}

const STORE_SYNC_KNOWN_KEYS = new Set([
  "schema_version",
  "installed",
  "defaults",
]);

export const PRIVILEGED_SURFACE_WM = "sys.surface.wm@1";
export const PRIVILEGED_SURFACE_FILES = "sys.surface.files@1";

const SPACE_HEX_RE = /^[0-9a-f]{64}$/;
const APP_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
// eslint-disable-next-line no-control-regex -- explicitly reject control characters in FS names
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const STREAM_CHUNK_BYTES = 256 * 1024;
const MAX_SAFE_TS = Number.MAX_SAFE_INTEGER - 1;
const MAX_PUBLISH_FILES = 256;
const MAX_PUBLISH_DIRS = 128;
const MAX_PUBLISH_DEPTH = 12;
export const MAX_PUBLISH_TOTAL_BYTES = 64 * 1024 * 1024;

export type PublishPackageErrorCode =
  | "invalid_space_id"
  | "same_space"
  | "invalid_dir_name"
  | "already_exists"
  | "size_limit_exceeded"
  | "depth_limit_exceeded"
  | "dir_limit_exceeded"
  | "file_limit_exceeded";

export function wasPackageInstallCommitted(result: unknown): boolean {
  if (!result || typeof result !== "object") return true;
  const status = (result as { status?: unknown }).status;
  return status !== "cancelled";
}

export class PublishPackageError extends Error {
  readonly code: PublishPackageErrorCode;
  readonly dirName?: string;

  constructor(
    code: PublishPackageErrorCode,
    message: string,
    opts?: { dirName?: string },
  ) {
    super(message);
    this.name = "PublishPackageError";
    this.code = code;
    this.dirName = opts?.dirName;
  }
}

export interface SyncedInstalledApp {
  key: string;
  appId: string;
  sourceSpaceHex: string | null;
  sourcePath: string;
  displayName?: string;
  updatedAtMs: number;
  deleted?: boolean;
}

export interface SyncedDefaultBinding {
  key: string;
  matchKind: BindingMatchKind;
  matchKey: string;
  targetPackageId: string;
  targetSourceSpaceHex: string | null;
  targetUnitId: string | null;
  updatedAtMs: number;
  deleted?: boolean;
}

export interface StoreSyncDocument {
  schema_version: 1;
  installed: SyncedInstalledApp[];
  defaults: SyncedDefaultBinding[];
}

export interface StoreSyncFsAdapter {
  versions: {
    tips(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
    readText(
      path: string,
      versionHex: string,
      opts?: CallOptions,
    ): Promise<string>;
    merge(
      path: string,
      parentVersionHexes: string[],
      content: Uint8Array | string,
      opts?: CallOptions,
    ): Promise<string | null>;
  };
  writeText(path: string, text: string, opts?: CallOptions): Promise<void>;
}

export interface PublishFsAdapter {
  readdir(path: string, opts?: CallOptions): Promise<FsDirEntry[]>;
  mkdir(path: string, opts?: FsMkdirOptions): Promise<void>;
  open(
    path: string,
    opts?: { writable?: boolean; signal?: AbortSignal },
  ): Promise<number>;
  readRange(
    handleId: number,
    offset: number,
    length: number,
    opts?: CallOptions,
  ): Promise<FsReadChunk>;
  close(handleId: number, opts?: CallOptions): Promise<void>;
  beginWrite(
    path: string,
    options?: FsBeginWriteOptions,
  ): Promise<FsWriteSession>;
  writeChunk(
    sessionId: string,
    offset: number,
    data: Uint8Array,
    opts?: CallOptions,
  ): Promise<FsWriteChunkAck>;
  commitWrite(sessionId: string, opts?: CallOptions): Promise<unknown>;
  abortWrite(sessionId: string, opts?: CallOptions): Promise<void>;
}

function hasErrorCode(err: unknown, code: "NotFound" | "AlreadyExists"): boolean {
  if (isSpaceKernelError(err, code)) return true;
  if (err && typeof err === "object" && "code" in err) {
    return (err as { code?: unknown }).code === code;
  }
  return false;
}

export function isValidSpaceHex(raw: string): boolean {
  return SPACE_HEX_RE.test(raw.toLowerCase());
}

export function isPrivilegedContractBinding(
  matchKind: BindingMatchKind | string,
  key: string,
): boolean {
  if (matchKind !== "Contract") return false;
  const norm = key.trim().toLowerCase();
  return (
    norm === PRIVILEGED_SURFACE_WM || norm === PRIVILEGED_SURFACE_FILES
  );
}

export function normalizeBindingMatchKey(
  matchKind: BindingMatchKind,
  rawKey: string,
): string {
  const trimmed = rawKey.trim().toLowerCase();
  if (!trimmed) return "";
  if (matchKind === "Extension") {
    return trimmed.startsWith(".") ? trimmed : `.${trimmed}`;
  }
  return trimmed;
}

export function makeInstalledKey(
  appId: string,
  sourceSpaceHex: string | null,
): string {
  const src = sourceSpaceHex ? sourceSpaceHex.toLowerCase() : "bundled";
  return `${src}::${appId}`;
}

export function makeDefaultBindingKey(
  matchKind: BindingMatchKind,
  matchKey: string,
): string {
  return `${matchKind}:${normalizeBindingMatchKey(matchKind, matchKey)}`;
}

export function emptyStoreSyncDocument(): StoreSyncDocument {
  return { schema_version: 1, installed: [], defaults: [] };
}

function normalizeMatchKind(raw: unknown): BindingMatchKind | null {
  if (
    raw === "Contract" ||
    raw === "Extension" ||
    raw === "MimeExact" ||
    raw === "MimeFamily"
  ) {
    return raw;
  }
  return null;
}

function normalizeTimestamp(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return 0;
  return Math.min(MAX_SAFE_TS, Math.max(0, Math.floor(raw)));
}

function bumpLogicalClock(nowMs: number, prevTs: number | undefined): number {
  const baseNow = normalizeTimestamp(nowMs);
  const prev = normalizeTimestamp(prevTs ?? 0);
  return Math.min(MAX_SAFE_TS, Math.max(baseNow, prev + 1));
}

function validateStoreSyncObject(obj: Record<string, unknown>): StoreSyncDocument {
  const installed: SyncedInstalledApp[] = [];
  if (Array.isArray(obj.installed)) {
    for (const item of obj.installed) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const appId = typeof rec.appId === "string" ? rec.appId.trim() : "";
      if (!APP_ID_RE.test(appId)) continue;
      let sourceSpaceHex: string | null = null;
      if (typeof rec.sourceSpaceHex === "string" && rec.sourceSpaceHex.trim()) {
        const candidate = rec.sourceSpaceHex.trim().toLowerCase();
        if (!isValidSpaceHex(candidate)) continue;
        sourceSpaceHex = candidate;
      }
      const sourcePath =
        typeof rec.sourcePath === "string" && rec.sourcePath.trim()
          ? rec.sourcePath.trim()
          : appId;
      const displayName =
        typeof rec.displayName === "string" && rec.displayName.trim()
          ? rec.displayName.trim()
          : undefined;
      const updatedAtMs = normalizeTimestamp(rec.updatedAtMs);
      const deleted = rec.deleted === true;
      installed.push({
        key: makeInstalledKey(appId, sourceSpaceHex),
        appId,
        sourceSpaceHex,
        sourcePath,
        ...(displayName ? { displayName } : {}),
        updatedAtMs,
        ...(deleted ? { deleted: true } : {}),
      });
    }
  }

  const defaults: SyncedDefaultBinding[] = [];
  if (Array.isArray(obj.defaults)) {
    for (const item of obj.defaults) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const matchKind = normalizeMatchKind(rec.matchKind);
      if (!matchKind) continue;
      const rawMatchKey = typeof rec.matchKey === "string" ? rec.matchKey : "";
      const matchKey = normalizeBindingMatchKey(matchKind, rawMatchKey);
      if (!matchKey || isPrivilegedContractBinding(matchKind, matchKey)) {
        continue;
      }
      const targetPackageId =
        typeof rec.targetPackageId === "string"
          ? rec.targetPackageId.trim()
          : "";
      const deleted = rec.deleted === true;
      if (!deleted && !APP_ID_RE.test(targetPackageId)) continue;
      let targetSourceSpaceHex: string | null = null;
      if (
        typeof rec.targetSourceSpaceHex === "string" &&
        rec.targetSourceSpaceHex.trim()
      ) {
        const candidate = rec.targetSourceSpaceHex.trim().toLowerCase();
        if (!isValidSpaceHex(candidate)) continue;
        targetSourceSpaceHex = candidate;
      }
      const targetUnitId =
        typeof rec.targetUnitId === "string" && rec.targetUnitId.trim()
          ? rec.targetUnitId.trim()
          : null;
      defaults.push({
        key: makeDefaultBindingKey(matchKind, matchKey),
        matchKind,
        matchKey,
        targetPackageId,
        targetSourceSpaceHex,
        targetUnitId,
        updatedAtMs: normalizeTimestamp(rec.updatedAtMs),
        ...(deleted ? { deleted: true } : {}),
      });
    }
  }

  return mergeStoreSyncDocuments([{ schema_version: 1, installed, defaults }]);
}

export function parseStoreSyncDocument(raw: unknown): StoreSyncDocument {
  try {
    return parseVersionedJsonObject(raw, {
      documentName: "store sync",
      knownKeys: STORE_SYNC_KNOWN_KEYS,
      validate: validateStoreSyncObject,
    }).data;
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return emptyStoreSyncDocument();
  }
}

function compareInstalledPrecedence(
  a: SyncedInstalledApp,
  b: SyncedInstalledApp,
): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  const aDel = a.deleted === true ? 1 : 0;
  const bDel = b.deleted === true ? 1 : 0;
  if (aDel !== bDel) return aDel - bDel;
  const pathCmp = compareCodeUnits(a.sourcePath, b.sourcePath);
  if (pathCmp !== 0) return pathCmp;
  return compareCodeUnits(a.displayName ?? "", b.displayName ?? "");
}

function compareDefaultPrecedence(
  a: SyncedDefaultBinding,
  b: SyncedDefaultBinding,
): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  const aDel = a.deleted === true ? 1 : 0;
  const bDel = b.deleted === true ? 1 : 0;
  if (aDel !== bDel) return aDel - bDel;
  const pkgCmp = compareCodeUnits(a.targetPackageId, b.targetPackageId);
  if (pkgCmp !== 0) return pkgCmp;
  const srcCmp = compareCodeUnits(
    a.targetSourceSpaceHex ?? "",
    b.targetSourceSpaceHex ?? "",
  );
  if (srcCmp !== 0) return srcCmp;
  const unitCmp = compareCodeUnits(a.targetUnitId ?? "", b.targetUnitId ?? "");
  if (unitCmp !== 0) return unitCmp;
  return compareCodeUnits(a.matchKey, b.matchKey);
}

/**
 * Deterministic, locale-independent LWW-element-set merge across arbitrary concurrent tips.
 * Commutative, associative, and idempotent.
 */
export function mergeStoreSyncDocuments(
  docs: readonly StoreSyncDocument[],
): StoreSyncDocument {
  const installedByKey = new Map<string, SyncedInstalledApp>();
  const defaultsByKey = new Map<string, SyncedDefaultBinding>();

  for (const doc of docs) {
    for (const entry of doc.installed) {
      const prev = installedByKey.get(entry.key);
      if (!prev || compareInstalledPrecedence(prev, entry) < 0) {
        installedByKey.set(entry.key, entry);
      }
    }
    for (const entry of doc.defaults) {
      if (isPrivilegedContractBinding(entry.matchKind, entry.matchKey)) {
        continue;
      }
      const prev = defaultsByKey.get(entry.key);
      if (!prev || compareDefaultPrecedence(prev, entry) < 0) {
        defaultsByKey.set(entry.key, entry);
      }
    }
  }

  return {
    schema_version: 1,
    installed: Array.from(installedByKey.values()).sort((a, b) =>
      compareCodeUnits(a.key, b.key),
    ),
    defaults: Array.from(defaultsByKey.values()).sort((a, b) =>
      compareCodeUnits(a.key, b.key),
    ),
  };
}

export function recordInstalledInDoc(
  doc: StoreSyncDocument,
  input: {
    appId: string;
    sourceSpaceHex: string | null;
    sourcePath?: string;
    displayName?: string;
  },
  nowMs = Date.now(),
): StoreSyncDocument {
  const sourceSpaceHex = input.sourceSpaceHex
    ? input.sourceSpaceHex.toLowerCase()
    : null;
  if (!APP_ID_RE.test(input.appId)) return doc;
  if (sourceSpaceHex !== null && !isValidSpaceHex(sourceSpaceHex)) return doc;
  const key = makeInstalledKey(input.appId, sourceSpaceHex);
  const prev = doc.installed.find((e) => e.key === key);
  const nextTs = bumpLogicalClock(nowMs, prev?.updatedAtMs);
  const entry: SyncedInstalledApp = {
    key,
    appId: input.appId,
    sourceSpaceHex,
    sourcePath: input.sourcePath?.trim() || prev?.sourcePath || input.appId,
    ...(input.displayName?.trim()
      ? { displayName: input.displayName.trim() }
      : prev?.displayName
        ? { displayName: prev.displayName }
        : {}),
    updatedAtMs: nextTs,
  };
  return mergeStoreSyncDocuments([
    doc,
    { schema_version: 1, installed: [entry], defaults: [] },
  ]);
}

export function recordUninstalledInDoc(
  doc: StoreSyncDocument,
  appId: string,
  sourceSpaceHex: string | null,
  nowMs = Date.now(),
): StoreSyncDocument {
  const normSrc = sourceSpaceHex ? sourceSpaceHex.toLowerCase() : null;
  if (!APP_ID_RE.test(appId)) return doc;
  if (normSrc !== null && !isValidSpaceHex(normSrc)) return doc;
  const key = makeInstalledKey(appId, normSrc);
  const prev = doc.installed.find((e) => e.key === key);
  const nextTs = bumpLogicalClock(nowMs, prev?.updatedAtMs);
  const tombstone: SyncedInstalledApp = {
    key,
    appId,
    sourceSpaceHex: normSrc,
    sourcePath: prev?.sourcePath ?? appId,
    ...(prev?.displayName ? { displayName: prev.displayName } : {}),
    updatedAtMs: nextTs,
    deleted: true,
  };
  return mergeStoreSyncDocuments([
    doc,
    { schema_version: 1, installed: [tombstone], defaults: [] },
  ]);
}

export function recordDefaultBindingInDoc(
  doc: StoreSyncDocument,
  binding: {
    matchKind: BindingMatchKind;
    matchKey: string;
    targetPackageId: string;
    targetSourceSpaceHex: string | null;
    targetUnitId: string | null;
  },
  nowMs = Date.now(),
): StoreSyncDocument {
  const matchKey = normalizeBindingMatchKey(binding.matchKind, binding.matchKey);
  if (!matchKey || isPrivilegedContractBinding(binding.matchKind, matchKey)) {
    return doc;
  }
  const targetPackageId = binding.targetPackageId.trim();
  if (!APP_ID_RE.test(targetPackageId)) return doc;
  let targetSourceSpaceHex: string | null = null;
  if (binding.targetSourceSpaceHex && binding.targetSourceSpaceHex.trim()) {
    const candidate = binding.targetSourceSpaceHex.trim().toLowerCase();
    if (!isValidSpaceHex(candidate)) return doc;
    targetSourceSpaceHex = candidate;
  }
  const key = makeDefaultBindingKey(binding.matchKind, matchKey);
  const prev = doc.defaults.find((e) => e.key === key);
  const nextTs = bumpLogicalClock(nowMs, prev?.updatedAtMs);
  const entry: SyncedDefaultBinding = {
    key,
    matchKind: binding.matchKind,
    matchKey,
    targetPackageId,
    targetSourceSpaceHex,
    targetUnitId: binding.targetUnitId?.trim() || null,
    updatedAtMs: nextTs,
  };
  return mergeStoreSyncDocuments([
    doc,
    { schema_version: 1, installed: [], defaults: [entry] },
  ]);
}

export function recordDefaultClearedInDoc(
  doc: StoreSyncDocument,
  matchKind: BindingMatchKind,
  matchKeyRaw: string,
  nowMs = Date.now(),
): StoreSyncDocument {
  const matchKey = normalizeBindingMatchKey(matchKind, matchKeyRaw);
  if (!matchKey || isPrivilegedContractBinding(matchKind, matchKey)) return doc;
  const key = makeDefaultBindingKey(matchKind, matchKey);
  const prev = doc.defaults.find((e) => e.key === key);
  const nextTs = bumpLogicalClock(nowMs, prev?.updatedAtMs);
  const tombstone: SyncedDefaultBinding = {
    key,
    matchKind,
    matchKey,
    targetPackageId: prev?.targetPackageId ?? "",
    targetSourceSpaceHex: prev?.targetSourceSpaceHex ?? null,
    targetUnitId: prev?.targetUnitId ?? null,
    updatedAtMs: nextTs,
    deleted: true,
  };
  return mergeStoreSyncDocuments([
    doc,
    { schema_version: 1, installed: [], defaults: [tombstone] },
  ]);
}

export interface CrossDeviceReconciliation {
  /** Keys (`sourceSpaceHex::appId`) installed on another device but not locally. */
  remoteOnlyKeys: Set<string>;
  /** Full entries for remote-installed apps whose source Space may or may not be discovered locally. */
  remoteOnlyApps: SyncedInstalledApp[];
  /** Non-privileged Global defaults that should be applied locally (target pkg IS installed locally). */
  bindingsToApply: SyncedDefaultBinding[];
  /** Non-privileged Global defaults tombstoned remotely that still exist locally. */
  bindingsToClear: BindingEntry[];
  /** Local non-privileged Global defaults that do not yet exist in syncDoc and should be exported. */
  localBindingsToExport: BindingEntry[];
}

export function computeCrossDeviceReconciliation(input: {
  localInstalled: readonly PackageSummary[];
  localBindings: readonly BindingEntry[];
  syncDoc: StoreSyncDocument;
}): CrossDeviceReconciliation {
  const installedKeys = new Set<string>();
  for (const pkg of input.localInstalled) {
    if (
      pkg.installStatus === "Installed" ||
      pkg.installStatus === "UpdateAvailable"
    ) {
      installedKeys.add(makeInstalledKey(pkg.appId, pkg.sourceSpaceHex ?? null));
    }
  }

  const remoteOnlyKeys = new Set<string>();
  const remoteOnlyApps: SyncedInstalledApp[] = [];
  for (const rec of input.syncDoc.installed) {
    if (rec.deleted) continue;
    if (!installedKeys.has(rec.key)) {
      remoteOnlyKeys.add(rec.key);
      remoteOnlyApps.push(rec);
    }
  }

  const localGlobalBindings = new Map<string, BindingEntry>();
  for (const b of input.localBindings) {
    if (b.scope !== "Global") continue;
    if (isPrivilegedContractBinding(b.matchKind, b.key)) continue;
    localGlobalBindings.set(makeDefaultBindingKey(b.matchKind, b.key), b);
  }

  const syncedKeys = new Set<string>();
  const bindingsToApply: SyncedDefaultBinding[] = [];
  const bindingsToClear: BindingEntry[] = [];

  for (const synced of input.syncDoc.defaults) {
    if (isPrivilegedContractBinding(synced.matchKind, synced.matchKey)) {
      continue;
    }
    syncedKeys.add(synced.key);
    const local = localGlobalBindings.get(synced.key);
    if (synced.deleted) {
      if (local) bindingsToClear.push(local);
      continue;
    }
    const targetKey = makeInstalledKey(
      synced.targetPackageId,
      synced.targetSourceSpaceHex ?? null,
    );
    if (!installedKeys.has(targetKey)) continue;

    const matchesLocal =
      local &&
      local.targetPackageId === synced.targetPackageId &&
      (local.targetSourceSpaceHex ?? null) === synced.targetSourceSpaceHex &&
      (local.targetUnitId ?? null) === synced.targetUnitId;
    if (!matchesLocal) {
      bindingsToApply.push(synced);
    }
  }

  const localBindingsToExport: BindingEntry[] = [];
  for (const [key, local] of localGlobalBindings.entries()) {
    if (!syncedKeys.has(key)) {
      localBindingsToExport.push(local);
    }
  }

  return {
    remoteOnlyKeys,
    remoteOnlyApps,
    bindingsToApply,
    bindingsToClear,
    localBindingsToExport,
  };
}

export interface LoadStoreSyncResult {
  doc: StoreSyncDocument;
  tips: FsFileTip[];
  reconciled: boolean;
}

async function readAndMergeStoreSyncTips(
  fs: StoreSyncFsAdapter,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<{
  doc: StoreSyncDocument;
  tips: FsFileTip[];
  path: string;
  unknownFields: Record<string, unknown>;
}> {
  const path = storeSyncPath(personalSpaceHex);
  let tips: FsFileTip[];
  try {
    tips = await fs.versions.tips(path, opts);
  } catch (err) {
    if (isNotFoundFsError(err) || hasErrorCode(err, "NotFound")) {
      return { doc: emptyStoreSyncDocument(), tips: [], path, unknownFields: {} };
    }
    throw err;
  }
  if (!tips || tips.length === 0) {
    return { doc: emptyStoreSyncDocument(), tips: [], path, unknownFields: {} };
  }

  const orderedTips = [...tips].sort((a, b) =>
    compareCodeUnits(a.versionHex, b.versionHex),
  );
  const docs: StoreSyncDocument[] = [];
  const unknownSources: Array<Record<string, unknown>> = [];
  for (const tip of orderedTips) {
    const rawText = await fs.versions.readText(path, tip.versionHex, opts);
    try {
      const env = parseVersionedJson(rawText, {
        documentName: "store sync",
        knownKeys: STORE_SYNC_KNOWN_KEYS,
        validate: validateStoreSyncObject,
      });
      docs.push(env.data);
      unknownSources.push(env.unknownFields);
    } catch (err) {
      if (isVersionTooNewError(err)) {
        throw err;
      }
      // Ignore syntactically corrupt tip payloads while preserving valid sibling tips.
    }
  }

  return {
    doc: mergeStoreSyncDocuments(docs),
    tips,
    path,
    unknownFields: mergeUnknownJsonFields(unknownSources),
  };
}

export async function loadAndReconcileStoreSync(
  fs: StoreSyncFsAdapter,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<LoadStoreSyncResult> {
  const { doc: merged, tips, path, unknownFields } = await readAndMergeStoreSyncTips(
    fs,
    personalSpaceHex,
    opts,
  );
  if (tips.length > 1) {
    const parentHexes = tips.map((t) => t.versionHex);
    const mergedHex = await fs.versions.merge(
      path,
      parentHexes,
      serializeVersionedJson(
        merged as unknown as Record<string, unknown>,
        unknownFields,
        true,
      ),
      opts,
    );
    const nextTips = mergedHex
      ? [{ ...tips[0]!, versionHex: mergedHex }]
      : tips;
    return { doc: merged, tips: nextTips, reconciled: true };
  }
  return { doc: merged, tips, reconciled: false };
}

export async function mutateStoreSyncDocument(
  fs: StoreSyncFsAdapter,
  personalSpaceHex: string,
  mutator: (current: StoreSyncDocument) => StoreSyncDocument,
  opts?: CallOptions,
): Promise<StoreSyncDocument> {
  const { doc: current, tips, path, unknownFields } = await readAndMergeStoreSyncTips(
    fs,
    personalSpaceHex,
    opts,
  );
  const next = mutator(current);
  const serialized = serializeVersionedJson(
    next as unknown as Record<string, unknown>,
    unknownFields,
    true,
  );
  if (tips.length > 0) {
    await fs.versions.merge(
      path,
      tips.map((t) => t.versionHex),
      serialized,
      opts,
    );
  } else {
    await fs.writeText(path, serialized, opts);
  }
  return next;
}

export interface PublishPackageResult {
  targetPath: string;
  filesCopied: number;
  bytesCopied: number;
}

/**
 * Publishes a Space application bundle by streaming its directory tree from
 * `/spaces/<sourceSpaceHex>/data/apps/<dirName>` into `/spaces/<targetSpaceHex>/data/apps/<dirName>`.
 */
export async function publishPackageBetweenSpaces(
  fs: PublishFsAdapter,
  input: {
    sourceSpaceHex: string;
    sourceDirName: string;
    targetSpaceHex: string;
    overwrite?: boolean;
    maxTotalBytes?: number;
  },
  opts?: CallOptions,
): Promise<PublishPackageResult> {
  const srcHex = input.sourceSpaceHex.trim().toLowerCase();
  const dstHex = input.targetSpaceHex.trim().toLowerCase();
  const dirName = input.sourceDirName.trim().replace(/^\/+|\/+$/g, "");
  if (!isValidSpaceHex(srcHex) || !isValidSpaceHex(dstHex)) {
    throw new PublishPackageError(
      "invalid_space_id",
      "invalid space identifier",
    );
  }
  if (srcHex === dstHex) {
    throw new PublishPackageError(
      "same_space",
      "source and destination spaces must differ",
    );
  }
  if (!SAFE_SEGMENT_RE.test(dirName) || dirName === "." || dirName === "..") {
    throw new PublishPackageError(
      "invalid_dir_name",
      "invalid package directory name",
    );
  }

  const maxTotalBytes = Math.max(
    1,
    Math.min(
      MAX_PUBLISH_TOTAL_BYTES,
      Math.floor(input.maxTotalBytes ?? MAX_PUBLISH_TOTAL_BYTES),
    ),
  );
  const srcRoot = `/spaces/${srcHex}/data/apps/${dirName}`;
  const dstRoot = `/spaces/${dstHex}/data/apps/${dirName}`;

  if (!input.overwrite) {
    let existingTargetEntries: FsDirEntry[] = [];
    try {
      existingTargetEntries = await fs.readdir(`/spaces/${dstHex}/data/apps`, opts);
    } catch (err) {
      if (!(isNotFoundFsError(err) || hasErrorCode(err, "NotFound"))) {
        throw err;
      }
    }
    if (existingTargetEntries.some((e) => e.name === dirName)) {
      throw new PublishPackageError(
        "already_exists",
        `package '${dirName}' already exists in target space`,
        { dirName },
      );
    }
  }

  let filesCopied = 0;
  let dirsCreated = 0;
  let bytesCopied = 0;

  async function copyFileStreaming(
    srcFile: string,
    dstFile: string,
    sizeHint: number,
  ): Promise<void> {
    if (sizeHint > 0 && bytesCopied + sizeHint > maxTotalBytes) {
      throw new PublishPackageError(
        "size_limit_exceeded",
        "package total size limit exceeded",
      );
    }
    const handleId = await fs.open(srcFile, {
      writable: false,
      signal: opts?.signal,
    });
    let sessionId: string | null = null;
    let committed = false;
    try {
      const session = await fs.beginWrite(dstFile, {
        totalSize: sizeHint,
        signal: opts?.signal,
      });
      sessionId = session.sessionId;
      const hint =
        session.chunkBytesHint > 0 ? session.chunkBytesHint : STREAM_CHUNK_BYTES;
      const max =
        session.maxChunkBytes > 0 ? session.maxChunkBytes : STREAM_CHUNK_BYTES;
      const chunkSize = Math.max(1, Math.min(hint, max));

      let offset = 0;
      for (;;) {
        const chunk = await fs.readRange(handleId, offset, chunkSize, opts);
        if (chunk.data.byteLength > 0) {
          if (bytesCopied + chunk.data.byteLength > maxTotalBytes) {
            throw new PublishPackageError(
              "size_limit_exceeded",
              "package total size limit exceeded",
            );
          }
          await fs.writeChunk(session.sessionId, offset, chunk.data, opts);
          offset += chunk.data.byteLength;
          bytesCopied += chunk.data.byteLength;
        }
        if (chunk.eof || chunk.data.byteLength === 0) {
          break;
        }
      }
      await fs.commitWrite(session.sessionId, opts);
      committed = true;
      filesCopied += 1;
    } finally {
      if (sessionId && !committed) {
        await fs.abortWrite(sessionId, opts).catch(() => {});
      }
      await fs.close(handleId, opts).catch(() => {});
    }
  }

  async function copyDir(
    srcDir: string,
    dstDir: string,
    depth: number,
  ): Promise<void> {
    if (depth > MAX_PUBLISH_DEPTH) {
      throw new PublishPackageError(
        "depth_limit_exceeded",
        "package directory nesting limit exceeded",
      );
    }
    if (dirsCreated >= MAX_PUBLISH_DIRS) {
      throw new PublishPackageError(
        "dir_limit_exceeded",
        "package directory count limit exceeded",
      );
    }
    // Read source directory FIRST so missing/unreadable source never leaves an orphan destination dir.
    const entries = await fs.readdir(srcDir, opts);
    dirsCreated += 1;
    try {
      await fs.mkdir(dstDir, { ...opts, writePolicy: "managers_only" });
    } catch (err) {
      if (!(input.overwrite && hasErrorCode(err, "AlreadyExists"))) {
        throw err;
      }
    }
    for (const entry of entries) {
      if (
        !entry.name ||
        entry.name === "." ||
        entry.name === ".." ||
        entry.name.includes("/") ||
        entry.name.includes("\\") ||
        CONTROL_CHAR_RE.test(entry.name)
      ) {
        continue;
      }
      const nextSrc = `${srcDir}/${entry.name}`;
      const nextDst = `${dstDir}/${entry.name}`;
      if (entry.kind === "Directory") {
        await copyDir(nextSrc, nextDst, depth + 1);
      } else if (entry.kind === "File") {
        if (filesCopied >= MAX_PUBLISH_FILES) {
          throw new PublishPackageError(
            "file_limit_exceeded",
            "package file count limit exceeded",
          );
        }
        await copyFileStreaming(nextSrc, nextDst, entry.size || 0);
      }
      // Strictly skip non-File/non-Directory entries (e.g., AppendLog).
    }
  }

  await copyDir(srcRoot, dstRoot, 0);
  return { targetPath: dstRoot, filesCopied, bytesCopied };
}
