import {
  openCrdtBundle,
  type CrdtBundleHandle,
  type CrdtBundleFs,
  type PubsubServiceConnection,
} from "@spacekernel/sdk";
import type {
  BoardRemotePresenceEvent,
  BoardSyncAdapter,
} from "../core/adapter.ts";
import {
  boardCrdtCodec,
  createBoardHlcClock,
  decodeBoardPresence,
  encodeBoardPresence,
  resolveBoardDeltaHlc,
  type BoardCrdtDelta,
  type BoardCrdtDeltaInput,
  type BoardCrdtState,
  type BoardPresencePacket,
} from "../core/model.ts";

export interface SpaceKernelBoardAdapterOptions {
  fs: CrdtBundleFs;
  bundleDir: string;
  pubsub?: PubsubServiceConnection | null;
  channel: string;
  selfUserHex: string;
  canWrite: boolean;
  compactThresholdOps?: number;
  onMutated?: () => void;
}

interface PendingLocalOp {
  opId: number;
  delta: BoardCrdtDelta;
  authorUserHex: string;
}

interface EphemeralOverlayOp {
  receivedAt: number;
  delta: BoardCrdtDelta;
  authorUserHex: string;
}

const MAX_PENDING_LOCAL_OPS = 512;
const MAX_EPHEMERAL_OVERLAY_OPS = 256;
const EPHEMERAL_OVERLAY_TTL_MS = 15_000;
const REFRESH_COALESCE_COOLDOWN_MS = 40;

/**
 * Space Kernel backend adapter bridging `@spacekernel/board` onto `@spacekernel/sdk`'s
 * user-space CRDT Bundle (`AppendLog` WAL + CAS `snapshot` + `pubsub` ephemeral gossip).
 *
 * Maintains a strict separation between `persistedState` (backed by real kernel records)
 * and transient `pendingLocalDeltas` / `ephemeralOverlays` queues so optimistic local
 * edits render immediately, survive concurrent refreshes without clobbering, and never
 * inject synthetic record hashes into persisted CRDT state.
 */
export function createSpaceKernelBoardAdapter(
  options: SpaceKernelBoardAdapterOptions,
): BoardSyncAdapter {
  const selfAuthorId = options.selfUserHex.trim().toLowerCase();
  const canWrite = options.canWrite;
  const hlcClock = createBoardHlcClock();

  let persistedState: BoardCrdtState = boardCrdtCodec.createInitialState();
  let viewState: BoardCrdtState = persistedState;
  const pendingLocalDeltas = new Map<number, PendingLocalOp>();
  let ephemeralOverlays: EphemeralOverlayOp[] = [];
  let nextOpId = 1;

  let bundle: CrdtBundleHandle<BoardCrdtState, BoardCrdtDelta> | null = null;
  let disposed = false;
  let refreshTimer: ReturnType<typeof setTimeout> | null = null;
  let refreshInFlight = false;
  let refreshPending = false;

  const stateListeners = new Set<(state: BoardCrdtState) => void>();
  const presenceListeners = new Set<(ev: BoardRemotePresenceEvent) => void>();
  const errorListeners = new Set<(error: Error | null) => void>();
  let lastError: Error | null = null;
  let openError: Error | null = null;

  function recomputeViewState() {
    let next = persistedState;
    const now = Date.now();
    if (ephemeralOverlays.length > 0) {
      ephemeralOverlays = ephemeralOverlays.filter(
        (item) => now - item.receivedAt < EPHEMERAL_OVERLAY_TTL_MS,
      );
      for (let i = 0; i < ephemeralOverlays.length; i += 1) {
        const item = ephemeralOverlays[i]!;
        next = boardCrdtCodec.applyDelta(next, item.delta, {
          recordHex: "",
          authorUserHex: item.authorUserHex,
        });
      }
    }
    if (pendingLocalDeltas.size > 0) {
      for (const op of pendingLocalDeltas.values()) {
        next = boardCrdtCodec.applyDelta(next, op.delta, {
          recordHex: "",
          authorUserHex: op.authorUserHex,
        });
      }
    }
    viewState = next;
  }

  function emitState() {
    for (const fn of stateListeners) fn(viewState);
  }

  function emitError(err: Error | null) {
    lastError = err;
    for (const fn of errorListeners) fn(err);
  }

  function updatePersistedState(next: BoardCrdtState, clearEphemeralBeforeMs?: number) {
    persistedState = next;
    hlcClock.observeState(persistedState);
    if (clearEphemeralBeforeMs !== undefined && ephemeralOverlays.length > 0) {
      ephemeralOverlays = ephemeralOverlays.filter(
        (item) => item.receivedAt >= clearEphemeralBeforeMs,
      );
    }
    recomputeViewState();
    emitState();
  }

  function runCoalescedRefresh() {
    if (!bundle || disposed) return;
    if (refreshInFlight) {
      refreshPending = true;
      return;
    }
    refreshInFlight = true;
    refreshPending = false;
    const startedAt = Date.now();
    bundle
      .refresh()
      .then((next) => {
        if (disposed) return;
        updatePersistedState(next, startedAt);
      })
      .catch(() => {})
      .finally(() => {
        refreshInFlight = false;
        if (disposed || !refreshPending) return;
        refreshPending = false;
        if (refreshTimer) clearTimeout(refreshTimer);
        refreshTimer = setTimeout(() => {
          refreshTimer = null;
          runCoalescedRefresh();
        }, REFRESH_COALESCE_COOLDOWN_MS);
      });
  }

  function scheduleRefresh() {
    if (!bundle || disposed) return;
    if (refreshInFlight || refreshTimer) {
      refreshPending = true;
      return;
    }
    runCoalescedRefresh();
  }

  const readyPromise: Promise<CrdtBundleHandle<BoardCrdtState, BoardCrdtDelta> | null> =
    openCrdtBundle({
      fs: options.fs,
      bundleDir: options.bundleDir,
      codec: boardCrdtCodec,
      pubsub: options.pubsub,
      channel: options.channel,
      compactThresholdOps: options.compactThresholdOps ?? 80,
    })
      .then((opened) => {
        if (disposed) {
          opened.dispose();
          return null;
        }
        bundle = opened;
        updatePersistedState(opened.getState());

        opened.onEphemeralDelta((delta, raw) => {
          if (disposed) return;
          hlcClock.observe(delta.hlc);
          const sender = String(raw.senderUserHex || "").trim().toLowerCase();
          if (ephemeralOverlays.length >= MAX_EPHEMERAL_OVERLAY_OPS) {
            ephemeralOverlays.shift();
          }
          ephemeralOverlays.push({
            receivedAt: Date.now(),
            delta,
            authorUserHex: sender,
          });
          recomputeViewState();
          emitState();
          scheduleRefresh();
        });

        opened.onPresence((payload, raw) => {
          if (disposed) return;
          const sender = String(raw.senderUserHex || "").trim().toLowerCase();
          if (!sender || sender === selfAuthorId) return;
          const packet = decodeBoardPresence(payload);
          if (!packet) return;
          for (const fn of presenceListeners) {
            fn({ authorId: sender, packet });
          }
        });

        return opened;
      })
      .catch((err) => {
        const normalized = err instanceof Error ? err : new Error(String(err));
        openError = normalized;
        if (!disposed) emitError(normalized);
        return null;
      });

  return {
    canWrite,
    selfAuthorId,
    getState: () => viewState,
    nextHlc: () => hlcClock.tick(),
    subscribeState(fn) {
      stateListeners.add(fn);
      return () => {
        stateListeners.delete(fn);
      };
    },
    subscribePresence(fn) {
      presenceListeners.add(fn);
      return () => {
        presenceListeners.delete(fn);
      };
    },
    subscribeError(fn) {
      errorListeners.add(fn);
      if (lastError) fn(lastError);
      return () => {
        errorListeners.delete(fn);
      };
    },
    async applyDelta(input: BoardCrdtDeltaInput) {
      if (!canWrite || disposed) return;
      const delta = resolveBoardDeltaHlc(input, hlcClock);
      const opId = nextOpId++;
      if (pendingLocalDeltas.size >= MAX_PENDING_LOCAL_OPS) {
        const oldestKey = pendingLocalDeltas.keys().next().value;
        if (oldestKey !== undefined) {
          pendingLocalDeltas.delete(oldestKey);
        }
      }
      pendingLocalDeltas.set(opId, {
        opId,
        delta,
        authorUserHex: selfAuthorId,
      });
      recomputeViewState();
      emitState();

      const opened = bundle ?? (await readyPromise);
      if (disposed) {
        pendingLocalDeltas.delete(opId);
        return;
      }
      if (!opened) {
        pendingLocalDeltas.delete(opId);
        recomputeViewState();
        emitState();
        const err = openError ?? new Error("Board storage unavailable");
        emitError(err);
        throw err;
      }
      try {
        const res = await opened.applyDelta(delta);
        pendingLocalDeltas.delete(opId);
        if (disposed) return;
        if (lastError) emitError(null);
        updatePersistedState(res.state);
        options.onMutated?.();
      } catch (err) {
        pendingLocalDeltas.delete(opId);
        if (!disposed) {
          recomputeViewState();
          emitState();
        }
        const normalized = err instanceof Error ? err : new Error(String(err));
        if (!disposed) emitError(normalized);
        throw normalized;
      }
    },
    publishPresence(packet: BoardPresencePacket) {
      if (disposed || !bundle) return;
      bundle.publishPresence(encodeBoardPresence(packet)).catch(() => {});
    },
    async refresh() {
      const opened = bundle ?? (await readyPromise);
      if (!opened || disposed) return;
      const startedAt = Date.now();
      const next = await opened.refresh();
      if (disposed) return;
      updatePersistedState(next, startedAt);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      if (refreshTimer) {
        clearTimeout(refreshTimer);
        refreshTimer = null;
      }
      if (bundle) {
        bundle.publishPresence(encodeBoardPresence({ kind: "leave" })).catch(() => {});
        bundle.dispose();
        bundle = null;
      }
      pendingLocalDeltas.clear();
      ephemeralOverlays = [];
      stateListeners.clear();
      presenceListeners.clear();
      errorListeners.clear();
    },
  };
}
