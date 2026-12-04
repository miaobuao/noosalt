import type {
  BoardRemotePresenceEvent,
  BoardSyncAdapter,
} from "../core/adapter.ts";
import {
  boardCrdtCodec,
  createBoardHlcClock,
  resolveBoardDeltaHlc,
  type BoardCrdtDelta,
  type BoardCrdtDeltaInput,
  type BoardCrdtState,
  type BoardPresencePacket,
} from "../core/model.ts";

interface HubPeer {
  readonly authorId: string;
  receiveDelta(delta: BoardCrdtDelta, recordHex: string, authorId: string): void;
  receivePresence(ev: BoardRemotePresenceEvent): void;
}

/**
 * In-memory hub connecting multiple `MemoryBoardAdapter` instances for standalone
 * previews, local multi-pane demos, and deterministic multi-peer unit tests.
 */
export interface MemoryBoardHub {
  register(peer: HubPeer): () => void;
  broadcastDelta(delta: BoardCrdtDelta, authorId: string): string;
  broadcastPresence(authorId: string, packet: BoardPresencePacket): void;
  getHistory(): ReadonlyArray<{ delta: BoardCrdtDelta; recordHex: string; authorId: string }>;
}

export function createMemoryBoardHub(): MemoryBoardHub {
  const peers = new Set<HubPeer>();
  const history: Array<{ delta: BoardCrdtDelta; recordHex: string; authorId: string }> = [];
  let seq = 0;

  return {
    register(peer) {
      peers.add(peer);
      return () => {
        peers.delete(peer);
      };
    },
    broadcastDelta(delta, authorId) {
      const recordHex = String(++seq).padStart(64, "a");
      history.push({ delta, recordHex, authorId });
      for (const peer of peers) {
        peer.receiveDelta(delta, recordHex, authorId);
      }
      return recordHex;
    },
    broadcastPresence(authorId, packet) {
      for (const peer of peers) {
        if (peer.authorId !== authorId) {
          peer.receivePresence({ authorId, packet });
        }
      }
    },
    getHistory: () => history,
  };
}

export interface MemoryBoardAdapterOptions {
  selfAuthorId?: string;
  canWrite?: boolean;
  initialState?: BoardCrdtState;
  hub?: MemoryBoardHub;
}

export function createMemoryBoardAdapter(
  options: MemoryBoardAdapterOptions = {},
): BoardSyncAdapter {
  const selfAuthorId = (options.selfAuthorId ?? "local").trim().toLowerCase();
  const canWrite = options.canWrite ?? true;
  const hub = options.hub;

  let state: BoardCrdtState = options.initialState ?? boardCrdtCodec.createInitialState();
  const hlcClock = createBoardHlcClock();
  hlcClock.observeState(state);
  let localSeq = 0;
  let disposed = false;

  const stateListeners = new Set<(next: BoardCrdtState) => void>();
  const presenceListeners = new Set<(ev: BoardRemotePresenceEvent) => void>();

  function emitState() {
    for (const fn of stateListeners) fn(state);
  }

  let unregisterHub: (() => void) | null = null;
  if (hub) {
    for (const item of hub.getHistory()) {
      hlcClock.observe(item.delta.hlc);
      state = boardCrdtCodec.applyDelta(state, item.delta, {
        recordHex: item.recordHex,
        authorUserHex: item.authorId,
      });
    }
    unregisterHub = hub.register({
      authorId: selfAuthorId,
      receiveDelta(delta, recordHex, authorId) {
        if (disposed) return;
        hlcClock.observe(delta.hlc);
        state = boardCrdtCodec.applyDelta(state, delta, {
          recordHex,
          authorUserHex: authorId,
        });
        emitState();
      },
      receivePresence(ev) {
        if (disposed) return;
        for (const fn of presenceListeners) fn(ev);
      },
    });
  }

  return {
    canWrite,
    selfAuthorId,
    getState: () => state,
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
    async applyDelta(input: BoardCrdtDeltaInput) {
      if (!canWrite || disposed) return;
      const delta = resolveBoardDeltaHlc(input, hlcClock);
      if (hub) {
        hub.broadcastDelta(delta, selfAuthorId);
        return;
      }
      const recordHex = String(++localSeq).padStart(64, "0");
      state = boardCrdtCodec.applyDelta(state, delta, {
        recordHex,
        authorUserHex: selfAuthorId,
      });
      emitState();
    },
    publishPresence(packet) {
      if (disposed || !hub) return;
      hub.broadcastPresence(selfAuthorId, packet);
    },
    async refresh() {
      if (disposed) return;
      if (hub) {
        let rebuilt = boardCrdtCodec.createInitialState();
        for (const item of hub.getHistory()) {
          rebuilt = boardCrdtCodec.applyDelta(rebuilt, item.delta, {
            recordHex: item.recordHex,
            authorUserHex: item.authorId,
          });
        }
        state = rebuilt;
        emitState();
      }
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      unregisterHub?.();
      unregisterHub = null;
      stateListeners.clear();
      presenceListeners.clear();
    },
  };
}
