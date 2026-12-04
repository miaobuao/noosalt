import type {
  CallOptions,
  SpaceKernelApi,
  PubsubServiceConnection,
  PubsubServiceEvent,
  FsLogEvent,
} from "./types.ts";
import {
  compareCodeUnits,
  isNotFoundFsError,
  isPlainJsonObject,
  isVersionTooNewError,
  parseVersionedJson,
  serializeVersionedJson,
} from "./versionedJson.ts";

/**
 * Pure user-space CRDT Bundle over generic FS primitives (`AppendLog` + `File` snapshot)
 * and `sys.pubsub@1` ephemeral gossip.
 *
 * Directory layout at `<bundleDir>`:
 * - `<bundleDir>/ops`      — `AppendLog` (`core.log@1`) Delta WAL
 * - `<bundleDir>/snapshot` — `File` (`core.file@1`) periodic compacted state + `CausalFrontierV1`
 *
 * Any user-space CRDT engine (Loro-WASM, Yjs, Automerge, or custom deterministic codecs)
 * plugs into [`CrdtCodec`] without adding a single byte of CRDT engine code to the kernel.
 */

export interface CausalFrontierV1 {
  schema_version: 1;
  coveredRecordHexes: string[];
  /**
   * Deprecated legacy field preserved only for reading older snapshots.
   * Never used to skip earlier log entries because `AppendLog` is ordered by
   * `(origin_causal_height, origin_record_id)`, where late offline peers can
   * synchronize lower-causal-height deltas behind any 1D cursor.
   */
  watermarkCursor?: string | null;
  coveredCount?: number;
  updatedAtMs: number;
}

export interface CrdtSnapshotEnvelopeV1<TSnapshot = unknown> {
  schema_version: 1;
  frontier: CausalFrontierV1;
  snapshot: TSnapshot;
}

export interface CrdtCodec<TState, TDelta, TSnapshot = TState> {
  createInitialState(): TState;
  encodeDelta(delta: TDelta): Uint8Array;
  decodeDelta(bytes: Uint8Array): TDelta;
  applyDelta(
    state: TState,
    delta: TDelta,
    meta: { recordHex: string; authorUserHex: string },
  ): TState;
  exportSnapshot(state: TState): TSnapshot;
  importSnapshot(snapshot: unknown): TState;
}

export type CrdtBundleFs = Pick<
  SpaceKernelApi["fs"],
  "mkdir" | "readText" | "stat"
> & {
  versions: Pick<SpaceKernelApi["fs"]["versions"], "writeCas">;
  log: Pick<SpaceKernelApi["fs"]["log"], "create" | "append" | "read">;
};

export interface OpenCrdtBundleOptions<TState, TDelta, TSnapshot = TState> {
  fs: CrdtBundleFs;
  bundleDir: string;
  codec: CrdtCodec<TState, TDelta, TSnapshot>;
  pubsub?: PubsubServiceConnection | null;
  channel?: string;
  compactThresholdOps?: number;
}

export interface CrdtBundleHandle<TState, TDelta> {
  readonly bundleDir: string;
  readonly opsPath: string;
  readonly snapshotPath: string;
  getState(): TState;
  getCoveredRecordHexes(): string[];
  getPendingOpsSinceSnapshot(): number;
  refresh(opts?: CallOptions): Promise<TState>;
  applyDelta(
    delta: TDelta,
    opts?: CallOptions,
  ): Promise<{ state: TState; event: FsLogEvent }>;
  compact(opts?: CallOptions): Promise<CausalFrontierV1>;
  publishPresence(payload: Uint8Array | string, opts?: CallOptions): Promise<void>;
  onEphemeralDelta(fn: (delta: TDelta, raw: PubsubServiceEvent) => void): () => void;
  onPresence(fn: (payload: Uint8Array, raw: PubsubServiceEvent) => void): () => void;
  dispose(): void;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isSafeMapKey(key: unknown): key is string {
  return typeof key === "string" && key.length > 0 && !FORBIDDEN_KEYS.has(key);
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function normalizeDir(dir: string): string {
  const trimmed = dir.trim().replace(/\/+$/, "");
  return trimmed || "/";
}

const SNAPSHOT_KNOWN_KEYS = new Set(["frontier", "snapshot"]);

function parseSnapshotEnvelope(rawText: string): {
  envelope: CrdtSnapshotEnvelopeV1<unknown>;
  unknownFields: Record<string, unknown>;
  isTruncatedLegacyFrontier: boolean;
} {
  let isTruncatedLegacyFrontier = false;
  const parsed = parseVersionedJson(rawText, {
    documentName: "crdt snapshot",
    knownKeys: SNAPSHOT_KNOWN_KEYS,
    validate: (raw) => {
      const frontier = raw.frontier;
      if (
        !isPlainJsonObject(frontier) ||
        frontier.schema_version !== 1 ||
        !Array.isArray(frontier.coveredRecordHexes) ||
        typeof frontier.updatedAtMs !== "number" ||
        !Number.isFinite(frontier.updatedAtMs)
      ) {
        throw new Error("Invalid CRDT snapshot frontier");
      }
      const deduped = new Set<string>();
      for (const recHex of frontier.coveredRecordHexes) {
        if (typeof recHex === "string" && recHex.length > 0) {
          deduped.add(recHex);
        }
      }
      const coveredRecordHexes = Array.from(deduped).sort(compareCodeUnits);
      const coveredCount =
        typeof frontier.coveredCount === "number" &&
        Number.isInteger(frontier.coveredCount) &&
        frontier.coveredCount >= coveredRecordHexes.length
          ? frontier.coveredCount
          : coveredRecordHexes.length;
      if (coveredCount > coveredRecordHexes.length) {
        isTruncatedLegacyFrontier = true;
      }
      return {
        schema_version: 1 as const,
        frontier: {
          schema_version: 1 as const,
          coveredRecordHexes,
          updatedAtMs: frontier.updatedAtMs,
        },
        snapshot: raw.snapshot,
      };
    },
  });
  return {
    envelope: parsed.data,
    unknownFields: parsed.unknownFields,
    isTruncatedLegacyFrontier,
  };
}

const MAX_LOG_REPLAY_PAGES = 4096;
const LOG_REPLAY_PAGE_SIZE = 200;

async function readAllLogEventsFromGenesis(
  fs: Pick<CrdtBundleFs, "log">,
  opsPath: string,
  opts?: CallOptions,
): Promise<FsLogEvent[]> {
  const all: FsLogEvent[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < MAX_LOG_REPLAY_PAGES; page += 1) {
    const res = await fs.log.read(opsPath, {
      cursor,
      limit: LOG_REPLAY_PAGE_SIZE,
      direction: "Forward",
      signal: opts?.signal,
    });
    for (const ev of res.events) {
      all.push(ev);
    }
    if (!res.nextCursor) {
      return all;
    }
    if (res.nextCursor === cursor) {
      throw new Error("CRDT AppendLog pagination stalled on repeating cursor");
    }
    cursor = res.nextCursor;
  }
  throw new Error(
    `CRDT AppendLog replay exceeded ${MAX_LOG_REPLAY_PAGES} pages; refusing truncated state`,
  );
}

export async function openCrdtBundle<TState, TDelta, TSnapshot = TState>(
  options: OpenCrdtBundleOptions<TState, TDelta, TSnapshot>,
): Promise<CrdtBundleHandle<TState, TDelta>> {
  const bundleDir = normalizeDir(options.bundleDir);
  const opsPath = `${bundleDir}/ops`;
  const snapshotPath = `${bundleDir}/snapshot`;
  const channel = options.channel ?? `crdt:${bundleDir}`;
  const compactThreshold = Math.max(0, options.compactThresholdOps ?? 0);
  const { fs, codec, pubsub } = options;

  try {
    await fs.mkdir(bundleDir);
  } catch {
    // Directory may already exist.
  }
  try {
    await fs.log.create(opsPath, { flags: 0 });
  } catch {
    // AppendLog may already exist.
  }

  let state: TState = codec.createInitialState();
  let snapshotVersionHex: string | null = null;
  let snapshotUnknownFields: Record<string, unknown> = {};
  let snapshotBlockedErr: unknown = null;
  const appliedRecords = new Set<string>();
  let pendingSinceSnapshot = 0;
  let opQueue: Promise<unknown> = Promise.resolve();

  function enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = opQueue.catch(() => undefined).then(fn);
    opQueue = run.catch(() => undefined);
    return run;
  }

  const deltaListeners = new Set<(delta: TDelta, raw: PubsubServiceEvent) => void>();
  const presenceListeners = new Set<(payload: Uint8Array, raw: PubsubServiceEvent) => void>();

  async function reloadUnlocked(opts?: CallOptions): Promise<TState> {
    let nextState = codec.createInitialState();
    const nextSnapshotCovered = new Set<string>();
    let nextVersionHex: string | null = null;
    let nextUnknownFields: Record<string, unknown> = {};

    let rawText: string | null = null;
    let st: Awaited<ReturnType<CrdtBundleFs["stat"]>> | null = null;
    try {
      rawText = await fs.readText(snapshotPath, opts);
      st = await fs.stat(snapshotPath, opts).catch(() => null);
    } catch (err) {
      if (isNotFoundFsError(err)) {
        rawText = null;
        snapshotBlockedErr = null;
      } else {
        // Non-NotFound I/O error MUST NOT be treated as missing snapshot (would risk overwriting).
        snapshotBlockedErr = err;
        throw err;
      }
    }

    if (rawText !== null && rawText.trim().length > 0) {
      try {
        const { envelope, unknownFields, isTruncatedLegacyFrontier } =
          parseSnapshotEnvelope(rawText);
        nextVersionHex = st?.kind === "File" ? (st.versionHex ?? null) : null;
        nextUnknownFields = unknownFields;
        snapshotBlockedErr = null;
        if (!isTruncatedLegacyFrontier) {
          nextState = codec.importSnapshot(envelope.snapshot);
          for (const recHex of envelope.frontier.coveredRecordHexes) {
            nextSnapshotCovered.add(recHex);
          }
        }
        // If a legacy snapshot had a truncated frontier, rebuild losslessly from genesis
        // while retaining `nextVersionHex` so the next `compact()` heals it via CAS.
      } catch (err) {
        if (isVersionTooNewError(err)) {
          // Latch write block so compact() NEVER overwrites a newer schema snapshot.
          snapshotBlockedErr = err;
          throw err;
        }
        // Snapshot exists with invalid v1 payload; preserve versionHex so CAS sees existing file,
        // and replay ops from genesis to rebuild state safely.
        nextVersionHex = st?.kind === "File" ? (st.versionHex ?? null) : null;
      }
    }

    // Always scan from genesis so late offline deltas authored at lower causal heights
    // are never skipped behind a 1D cursor. Exact `nextApplied` membership deduplicates
    // all records already folded into the snapshot with zero dropped or duplicated deltas.
    const events = await readAllLogEventsFromGenesis(fs, opsPath, opts);
    const nextApplied = new Set<string>(nextSnapshotCovered);
    let tailCount = 0;

    for (const ev of events) {
      if (ev.redacted) continue;
      if (nextApplied.has(ev.latestRecordHex)) continue;
      let delta: TDelta;
      try {
        delta = codec.decodeDelta(ev.body);
      } catch {
        // Skip corrupt/unrecognized delta payload so one bad record cannot brick the bundle.
        continue;
      }
      nextState = codec.applyDelta(nextState, delta, {
        recordHex: ev.latestRecordHex,
        authorUserHex: ev.authorUserHex,
      });
      nextApplied.add(ev.latestRecordHex);
      tailCount += 1;
    }

    state = nextState;
    snapshotVersionHex = nextVersionHex;
    snapshotUnknownFields = nextUnknownFields;
    appliedRecords.clear();
    for (const r of nextApplied) appliedRecords.add(r);
    pendingSinceSnapshot = tailCount;
    return state;
  }

  async function compactUnlocked(opts?: CallOptions): Promise<CausalFrontierV1> {
    if (snapshotBlockedErr !== null) {
      throw snapshotBlockedErr;
    }
    await reloadUnlocked(opts);
    if (snapshotBlockedErr !== null) {
      throw snapshotBlockedErr;
    }
    // Store the exact complete set of covered record hashes (never truncate random BLAKE3 hashes
    // and never emit a 1D watermark cursor that would skip lower-causal-height offline deltas).
    const exactCovered = Array.from(appliedRecords).sort(compareCodeUnits);
    const frontier: CausalFrontierV1 = {
      schema_version: 1,
      coveredRecordHexes: exactCovered,
      updatedAtMs: Date.now(),
    };
    const serialized = serializeVersionedJson(
      {
        frontier,
        snapshot: codec.exportSnapshot(state),
      },
      snapshotUnknownFields,
    );
    const nextVer = await fs.versions.writeCas(
      snapshotPath,
      serialized,
      snapshotVersionHex,
      opts,
    );
    snapshotVersionHex = nextVer;
    pendingSinceSnapshot = 0;
    return frontier;
  }

  let offPubsub: (() => void) | null = null;
  let pubsubSubId: string | null = null;
  let disposed = false;
  if (pubsub) {
    offPubsub = pubsub.onEvent((ev) => {
      if (ev.raw.kind !== "ephemeral") return;
      if (ev.raw.channel !== channel) return;
      if (ev.raw.path !== opsPath) return;
      if (pubsubSubId !== null && ev.raw.subId !== pubsubSubId) return;
      if (ev.raw.mode === "write" && ev.payload.byteLength > 0) {
        try {
          const decoded = codec.decodeDelta(ev.payload);
          for (const fn of deltaListeners) fn(decoded, ev);
        } catch {
          // Ignore malformed advisory ephemeral delta.
        }
      } else if (ev.raw.mode === "read") {
        for (const fn of presenceListeners) fn(ev.payload, ev);
      }
    });
    pubsub
      .call("subscribe", { channel, path: opsPath })
      .then((res) => {
        if (disposed) {
          if (res?.subId) {
            pubsub.call("unsubscribe", { subId: res.subId }).catch(() => {});
          }
          return;
        }
        if (res && typeof res.subId === "string") {
          pubsubSubId = res.subId;
        }
      })
      .catch(() => {
        offPubsub?.();
        offPubsub = null;
      });
  }

  await enqueue(() => reloadUnlocked());

  const handle: CrdtBundleHandle<TState, TDelta> = {
    bundleDir,
    opsPath,
    snapshotPath,
    getState: () => state,
    getCoveredRecordHexes: () => Array.from(appliedRecords).sort(compareCodeUnits),
    getPendingOpsSinceSnapshot: () => pendingSinceSnapshot,
    refresh: (opts) => enqueue(() => reloadUnlocked(opts)),
    applyDelta(delta, opts) {
      return enqueue(async () => {
        const encoded = codec.encodeDelta(delta);
        const event = await fs.log.append(opsPath, encoded, opts);
        if (!appliedRecords.has(event.latestRecordHex)) {
          state = codec.applyDelta(state, delta, {
            recordHex: event.latestRecordHex,
            authorUserHex: event.authorUserHex,
          });
          appliedRecords.add(event.latestRecordHex);
          pendingSinceSnapshot += 1;
        }
        if (pubsub) {
          pubsub
            .call("publish", {
              channel,
              mode: "write",
              path: opsPath,
              payload: encoded.slice(),
            })
            .catch(() => {});
        }
        if (compactThreshold > 0 && pendingSinceSnapshot >= compactThreshold) {
          await compactUnlocked(opts).catch(() => {});
        }
        return { state, event };
      });
    },
    compact: (opts) => enqueue(() => compactUnlocked(opts)),
    async publishPresence(payload, opts) {
      if (!pubsub) return;
      const bytes =
        typeof payload === "string" ? textEncoder.encode(payload) : payload.slice();
      await pubsub.call(
        "publish",
        { channel, mode: "read", path: opsPath, payload: bytes },
        opts,
      );
    },
    onEphemeralDelta(fn) {
      deltaListeners.add(fn);
      return () => deltaListeners.delete(fn);
    },
    onPresence(fn) {
      presenceListeners.add(fn);
      return () => presenceListeners.delete(fn);
    },
    dispose() {
      disposed = true;
      offPubsub?.();
      offPubsub = null;
      if (pubsub && pubsubSubId) {
        const subId = pubsubSubId;
        pubsubSubId = null;
        pubsub.call("unsubscribe", { subId }).catch(() => {});
      }
      deltaListeners.clear();
      presenceListeners.clear();
    },
  };

  return handle;
}

/**
 * Deterministic LWW-Map codec demonstrating pure user-space CRDT convergence
 * over `AppendLog` + `CausalFrontierV1` snapshots without any native kernel CRDT engine.
 */
export interface LwwMapEntry {
  value: unknown;
  hlc: number;
  recordHex: string;
}

export interface LwwMapState {
  entries: Record<string, LwwMapEntry>;
}

export interface LwwMapDelta {
  key: string;
  value: unknown;
  hlc: number;
}

function emptyEntries(): Record<string, LwwMapEntry> {
  return Object.create(null) as Record<string, LwwMapEntry>;
}

export const lwwMapCrdtCodec: CrdtCodec<LwwMapState, LwwMapDelta, LwwMapState> = {
  createInitialState: () => ({ entries: emptyEntries() }),
  encodeDelta: (delta) => {
    if (!isSafeMapKey(delta.key)) {
      throw new Error("invalid LWW-Map delta key");
    }
    if (typeof delta.hlc !== "number" || !Number.isFinite(delta.hlc)) {
      throw new Error("invalid LWW-Map delta hlc");
    }
    return textEncoder.encode(JSON.stringify(delta));
  },
  decodeDelta: (bytes) => {
    const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
    if (!isPlainRecord(parsed)) {
      throw new Error("LWW-Map delta must be an object");
    }
    if (!isSafeMapKey(parsed.key)) {
      throw new Error("invalid LWW-Map delta key");
    }
    if (typeof parsed.hlc !== "number" || !Number.isFinite(parsed.hlc)) {
      throw new Error("invalid LWW-Map delta hlc");
    }
    return {
      key: parsed.key,
      value: parsed.value,
      hlc: parsed.hlc,
    };
  },
  applyDelta(state, delta, meta) {
    if (!isSafeMapKey(delta.key) || !Number.isFinite(delta.hlc)) {
      return state;
    }
    const prev = Object.hasOwn(state.entries, delta.key)
      ? state.entries[delta.key]
      : undefined;
    const wins =
      !prev ||
      delta.hlc > prev.hlc ||
      (delta.hlc === prev.hlc && meta.recordHex > prev.recordHex);
    if (!wins) return state;
    const next = Object.assign(emptyEntries(), state.entries);
    next[delta.key] = {
      value: delta.value,
      hlc: delta.hlc,
      recordHex: meta.recordHex,
    };
    return { entries: next };
  },
  exportSnapshot: (state) => {
    const out: Record<string, LwwMapEntry> = {};
    for (const key of Object.keys(state.entries)) {
      if (isSafeMapKey(key)) {
        out[key] = state.entries[key]!;
      }
    }
    return { entries: out };
  },
  importSnapshot: (snap) => {
    const entries = emptyEntries();
    if (!isPlainRecord(snap) || !isPlainRecord(snap.entries)) {
      throw new Error("invalid LWW-Map snapshot");
    }
    for (const [key, rawEntry] of Object.entries(snap.entries)) {
      if (!isSafeMapKey(key) || !isPlainRecord(rawEntry)) {
        throw new Error("invalid LWW-Map snapshot entry");
      }
      if (
        typeof rawEntry.hlc !== "number" ||
        !Number.isFinite(rawEntry.hlc) ||
        typeof rawEntry.recordHex !== "string" ||
        rawEntry.recordHex.length === 0
      ) {
        throw new Error("invalid LWW-Map snapshot entry metadata");
      }
      entries[key] = {
        value: rawEntry.value,
        hlc: rawEntry.hlc,
        recordHex: rawEntry.recordHex,
      };
    }
    return { entries };
  },
};
