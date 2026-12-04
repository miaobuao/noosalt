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
  decodeBoardPresence,
  encodeBoardPresence,
  mergeBoardStates,
  type BoardCrdtDelta,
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

/**
 * Space Kernel backend adapter bridging `@spacekernel/board` onto `@spacekernel/sdk`'s
 * user-space CRDT Bundle (`AppendLog` WAL + CAS `snapshot` + `pubsub` ephemeral gossip).
 *
 * Updates local state optimistically on every `applyDelta` and awaits the initial
 * bundle open promise before persisting, guaranteeing zero dropped strokes even
 * when a user begins drawing immediately after opening a board.
 */
export function createSpaceKernelBoardAdapter(
  options: SpaceKernelBoardAdapterOptions,
): BoardSyncAdapter {
  const selfAuthorId = options.selfUserHex.trim().toLowerCase();
  const canWrite = options.canWrite;

  let localState: BoardCrdtState = boardCrdtCodec.createInitialState();
  let bundle: CrdtBundleHandle<BoardCrdtState, BoardCrdtDelta> | null = null;
  let disposed = false;
  let refreshTimer: ReturnType<typeof setTimeout> | null = null;
  let refreshInFlight = false;
  let refreshPending = false;
  const REFRESH_COALESCE_COOLDOWN_MS = 40;

  const stateListeners = new Set<(state: BoardCrdtState) => void>();
  const presenceListeners = new Set<(ev: BoardRemotePresenceEvent) => void>();
  const errorListeners = new Set<(error: Error | null) => void>();
  let lastError: Error | null = null;
  let openError: Error | null = null;

  function emitState() {
    for (const fn of stateListeners) fn(localState);
  }

  function emitError(err: Error | null) {
    lastError = err;
    for (const fn of errorListeners) fn(err);
  }

  function runCoalescedRefresh() {
    if (!bundle || disposed) return;
    if (refreshInFlight) {
      refreshPending = true;
      return;
    }
    refreshInFlight = true;
    refreshPending = false;
    bundle
      .refresh()
      .then((next) => {
        if (disposed) return;
        localState = next;
        emitState();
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
        localState = mergeBoardStates(opened.getState(), localState);
        emitState();

        opened.onEphemeralDelta((delta, raw) => {
          if (disposed) return;
          const sender = String(raw.senderUserHex || "").trim().toLowerCase();
          localState = boardCrdtCodec.applyDelta(localState, delta, {
            recordHex: `ephemeral_${Date.now()}`,
            authorUserHex: sender,
          });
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
    getState: () => localState,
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
    async applyDelta(delta) {
      if (!canWrite || disposed) return;
      // Apply optimistically immediately so zero frames or initial strokes are dropped
      localState = boardCrdtCodec.applyDelta(localState, delta, {
        recordHex: `local_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
        authorUserHex: selfAuthorId,
      });
      emitState();

      const opened = bundle ?? (await readyPromise);
      if (disposed) return;
      if (!opened) {
        const err = openError ?? new Error("Board storage unavailable");
        emitError(err);
        throw err;
      }
      try {
        const res = await opened.applyDelta(delta);
        if (disposed) return;
        if (lastError) emitError(null);
        localState = mergeBoardStates(res.state, localState);
        emitState();
        options.onMutated?.();
      } catch (err) {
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
      const next = await opened.refresh();
      if (disposed) return;
      localState = next;
      emitState();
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
      stateListeners.clear();
      presenceListeners.clear();
      errorListeners.clear();
    },
  };
}
