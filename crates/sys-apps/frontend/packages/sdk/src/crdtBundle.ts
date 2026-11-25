import type {
  CallOptions,
  NoosaltApi,
  NoosaltServiceConnection,
  ServiceEvent,
  VfsLogEvent,
} from "./types.ts";

/**
 * Pure user-space CRDT Bundle over generic VFS primitives (`AppendLog` + `File` snapshot)
 * and `com.noosalt.pubsub@1` ephemeral gossip.
 *
 * Directory layout at `<bundleDir>`:
 * - `<bundleDir>/ops`      — `AppendLog` (`core.log@1`) Delta WAL
 * - `<bundleDir>/snapshot` — `File` (`core.file@1`) periodic compacted state + `CausalFrontierV1`
 *
 * Any user-space CRDT engine (Loro-WASM, Yjs, Automerge, or custom deterministic codecs)
 * plugs into [`CrdtCodec`] without adding a single byte of CRDT engine code to the kernel.
 */

export interface CausalFrontierV1 {
  schemaVersion: 1;
  coveredRecordHexes: string[];
  updatedAtMs: number;
}

export interface CrdtSnapshotEnvelopeV1<TSnapshot = unknown> {
  schemaVersion: 1;
  frontier: CausalFrontierV1;
  snapshot: TSnapshot;
}

export interface CrdtCodec<TState, TDelta, TSnapshot = TState> {
  createInitialState(): TState;
  encodeDelta(delta: TDelta): Uint8Array;
  decodeDelta(bytes: Uint8Array): TDelta;
  applyDelta(state: TState, delta: TDelta, meta: { recordHex: string; authorUserHex: string }): TState;
  exportSnapshot(state: TState): TSnapshot;
  importSnapshot(snapshot: TSnapshot): TState;
}

export type CrdtBundleVfs = Pick<
  NoosaltApi["vfs"],
  "mkdir" | "readText" | "writeCas" | "stat" | "createLog" | "appendLog" | "readLog"
>;

export interface OpenCrdtBundleOptions<TState, TDelta, TSnapshot = TState> {
  vfs: CrdtBundleVfs;
  bundleDir: string;
  codec: CrdtCodec<TState, TDelta, TSnapshot>;
  pubsub?: NoosaltServiceConnection | null;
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
  applyDelta(delta: TDelta, opts?: CallOptions): Promise<{ state: TState; event: VfsLogEvent }>;
  compact(opts?: CallOptions): Promise<CausalFrontierV1>;
  publishPresence(payload: Uint8Array | string, opts?: CallOptions): Promise<void>;
  onEphemeralDelta(fn: (delta: TDelta, raw: ServiceEvent) => void): () => void;
  onPresence(fn: (payload: Uint8Array, raw: ServiceEvent) => void): () => void;
  dispose(): void;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function normalizeDir(dir: string): string {
  const trimmed = dir.trim().replace(/\/+$/, "");
  return trimmed || "/";
}

const MAX_LOG_REPLAY_PAGES = 1024;

async function readAllLogEvents(
  vfs: Pick<CrdtBundleVfs, "readLog">,
  opsPath: string,
  opts?: CallOptions,
): Promise<VfsLogEvent[]> {
  const all: VfsLogEvent[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < MAX_LOG_REPLAY_PAGES; page += 1) {
    const res = await vfs.readLog(opsPath, {
      cursor,
      limit: 200,
      direction: "Forward",
      signal: opts?.signal,
    });
    for (const ev of res.events) {
      all.push(ev);
    }
    if (!res.nextCursor) return all;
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
  const { vfs, codec, pubsub } = options;

  try {
    await vfs.mkdir(bundleDir);
  } catch {
    // Directory may already exist.
  }
  try {
    await vfs.createLog(opsPath, { flags: 0 });
  } catch {
    // AppendLog may already exist.
  }

  let state: TState = codec.createInitialState();
  let snapshotVersionHex: string | null = null;
  const appliedRecords = new Set<string>();
  let pendingSinceSnapshot = 0;
  let opQueue: Promise<unknown> = Promise.resolve();

  function enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = opQueue.catch(() => undefined).then(fn);
    opQueue = run.catch(() => undefined);
    return run;
  }

  const deltaListeners = new Set<(delta: TDelta, raw: ServiceEvent) => void>();
  const presenceListeners = new Set<(payload: Uint8Array, raw: ServiceEvent) => void>();

  async function reloadUnlocked(opts?: CallOptions): Promise<TState> {
    let nextState = codec.createInitialState();
    const nextSnapshotCovered = new Set<string>();
    let nextVersionHex: string | null = null;

    try {
      const [rawText, st] = await Promise.all([
        vfs.readText(snapshotPath, opts),
        vfs.stat(snapshotPath, opts).catch(() => null),
      ]);
      const parsed = JSON.parse(rawText) as CrdtSnapshotEnvelopeV1<TSnapshot>;
      if (parsed && parsed.schemaVersion === 1 && parsed.frontier?.schemaVersion === 1) {
        nextState = codec.importSnapshot(parsed.snapshot);
        for (const recHex of parsed.frontier.coveredRecordHexes || []) {
          if (typeof recHex === "string" && recHex.length > 0) {
            nextSnapshotCovered.add(recHex);
          }
        }
        nextVersionHex = st?.versionHex ?? null;
      }
    } catch {
      // No snapshot yet; replay ops from empty state.
    }

    const events = await readAllLogEvents(vfs, opsPath, opts);
    const nextApplied = new Set<string>(nextSnapshotCovered);
    let tailCount = 0;

    for (const ev of events) {
      if (ev.redacted || !ev.body) continue;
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
    appliedRecords.clear();
    for (const r of nextApplied) appliedRecords.add(r);
    pendingSinceSnapshot = tailCount;
    return state;
  }

  async function compactUnlocked(opts?: CallOptions): Promise<CausalFrontierV1> {
    await reloadUnlocked(opts);
    const frontier: CausalFrontierV1 = {
      schemaVersion: 1,
      coveredRecordHexes: Array.from(appliedRecords).sort(),
      updatedAtMs: Date.now(),
    };
    const envelope: CrdtSnapshotEnvelopeV1<TSnapshot> = {
      schemaVersion: 1,
      frontier,
      snapshot: codec.exportSnapshot(state),
    };
    const nextVer = await vfs.writeCas(
      snapshotPath,
      JSON.stringify(envelope),
      snapshotVersionHex,
      opts,
    );
    snapshotVersionHex = nextVer;
    pendingSinceSnapshot = 0;
    return frontier;
  }

  let offPubsub: (() => void) | null = null;
  if (pubsub) {
    offPubsub = pubsub.onEvent((ev) => {
      if (ev.raw.kind !== "ephemeral") return;
      const evChan = ev.channel ?? (typeof ev.raw.channel === "string" ? ev.raw.channel : "");
      if (evChan !== channel) return;
      const cls = ev.raw.class;
      if (cls === "EditDelta" && ev.payload.byteLength > 0) {
        try {
          const decoded = codec.decodeDelta(ev.payload);
          for (const fn of deltaListeners) fn(decoded, ev);
        } catch {
          // Ignore malformed advisory ephemeral delta.
        }
      } else if (cls === "Presence") {
        for (const fn of presenceListeners) fn(ev.payload, ev);
      }
    });
    pubsub.call("subscribe", { channel, path: opsPath }).catch(() => {});
  }

  await enqueue(() => reloadUnlocked());

  const handle: CrdtBundleHandle<TState, TDelta> = {
    bundleDir,
    opsPath,
    snapshotPath,
    getState: () => state,
    getCoveredRecordHexes: () => Array.from(appliedRecords).sort(),
    getPendingOpsSinceSnapshot: () => pendingSinceSnapshot,
    refresh: (opts) => enqueue(() => reloadUnlocked(opts)),
    applyDelta(delta, opts) {
      return enqueue(async () => {
        const encoded = codec.encodeDelta(delta);
        const event = await vfs.appendLog(opsPath, encoded, opts);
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
              class: "EditDelta",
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
      const bytes = typeof payload === "string" ? textEncoder.encode(payload) : payload.slice();
      await pubsub.call(
        "publish",
        { channel, class: "Presence", path: opsPath, payload: bytes },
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
      offPubsub?.();
      offPubsub = null;
      if (pubsub) {
        pubsub.call("unsubscribe", { channel }).catch(() => {});
      }
      deltaListeners.clear();
      presenceListeners.clear();
    },
  };

  return handle;
}

/**
 * Deterministic LWW-Map + appendable text codec demonstrating pure user-space CRDT convergence
 * over `AppendLog` + `CausalFrontierV1` snapshots without any native kernel CRDT engine.
 */
export interface LwwMapState {
  entries: Record<string, { value: unknown; hlc: number; recordHex: string }>;
}

export interface LwwMapDelta {
  key: string;
  value: unknown;
  hlc: number;
}

export const lwwMapCrdtCodec: CrdtCodec<LwwMapState, LwwMapDelta, LwwMapState> = {
  createInitialState: () => ({ entries: {} }),
  encodeDelta: (delta) => textEncoder.encode(JSON.stringify(delta)),
  decodeDelta: (bytes) => JSON.parse(textDecoder.decode(bytes)) as LwwMapDelta,
  applyDelta(state, delta, meta) {
    const prev = state.entries[delta.key];
    const wins =
      !prev ||
      delta.hlc > prev.hlc ||
      (delta.hlc === prev.hlc && meta.recordHex > prev.recordHex);
    if (!wins) return state;
    return {
      entries: {
        ...state.entries,
        [delta.key]: { value: delta.value, hlc: delta.hlc, recordHex: meta.recordHex },
      },
    };
  },
  exportSnapshot: (state) => ({ entries: { ...state.entries } }),
  importSnapshot: (snap) => ({ entries: { ...snap?.entries } }),
};
