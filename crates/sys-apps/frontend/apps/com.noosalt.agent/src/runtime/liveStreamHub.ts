import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type { AssistantMessage } from "@earendil-works/pi-ai";
import type { RetryStatus, TurnSpeedMetrics } from "../domain/types.ts";
import type { Plugin } from "../kernel/kernel.ts";
import { TOKENS } from "../kernel/tokens.ts";

export const LIVE_TOOL_RING_BUFFER_LINES = 200;
export const LIVE_STREAM_THROTTLE_MS = 100;

export interface LiveToolOutputBuffer {
  lines: string[];
  totalLines: number;
  truncatedLines: number;
  lastUpdatedAt: number;
  details?: Record<string, unknown>;
}

export interface LiveThreadView {
  threadId: string;
  activeRunId: string | null;
  streamingMessage: AssistantMessage | null;
  pendingToolIds: string[];
  toolLiveOutputs: Record<string, LiveToolOutputBuffer>;
  retryStatus: RetryStatus | null;
  isCompacting: boolean;
  errorMessage: string | null;
  turnSpeed: TurnSpeedMetrics | null;
  liveMessages: AgentMessage[];
}

export interface LiveStreamService {
  getThreadView(threadId: string): LiveThreadView;
  subscribeThread(threadId: string, fn: (view: LiveThreadView) => void): () => void;
  subscribeAll(fn: (threadId: string, view: LiveThreadView) => void): () => void;
  beginRun(threadId: string, runId: string): void;
  endRun(threadId: string): void;
  setStreamingMessage(threadId: string, msg: AssistantMessage | null, immediate?: boolean): void;
  setLiveMessages(threadId: string, messages: AgentMessage[], immediate?: boolean): void;
  setPendingToolIds(threadId: string, ids: string[]): void;
  appendToolOutput(
    threadId: string,
    toolCallId: string,
    chunk: string,
    details?: Record<string, unknown>,
  ): void;
  setToolDetails(threadId: string, toolCallId: string, details: Record<string, unknown>): void;
  finishTool(threadId: string, toolCallId: string): void;
  setRetryStatus(threadId: string, status: RetryStatus | null): void;
  setCompacting(threadId: string, active: boolean): void;
  setTurnSpeed(threadId: string, metrics: TurnSpeedMetrics | null): void;
  setErrorMessage(threadId: string, message: string | null): void;
  dispose(): void;
}

function emptyView(threadId: string): LiveThreadView {
  return {
    threadId,
    activeRunId: null,
    streamingMessage: null,
    pendingToolIds: [],
    toolLiveOutputs: {},
    retryStatus: null,
    isCompacting: false,
    errorMessage: null,
    turnSpeed: null,
    liveMessages: [],
  };
}

/**
 * Pure in-memory bypass for high-frequency token deltas and tool live output.
 * Keeps 200-line ring buffers and throttles high-frequency UI emissions to 100ms
 * without ever writing streaming chunks to the persisted ThreadEvent log.
 */
export function createLiveStreamService(
  throttleMs = LIVE_STREAM_THROTTLE_MS,
): LiveStreamService {
  const views = new Map<string, LiveThreadView>();
  const threadListeners = new Map<string, Set<(view: LiveThreadView) => void>>();
  const globalListeners = new Set<(threadId: string, view: LiveThreadView) => void>();
  const flushTimers = new Map<string, ReturnType<typeof setTimeout>>();

  const getOrCreate = (threadId: string): LiveThreadView => {
    let view = views.get(threadId);
    if (!view) {
      view = emptyView(threadId);
      views.set(threadId, view);
    }
    return view;
  };

  const emitNow = (threadId: string) => {
    const pendingTimer = flushTimers.get(threadId);
    if (pendingTimer !== undefined) {
      clearTimeout(pendingTimer);
      flushTimers.delete(threadId);
    }
    const view = getOrCreate(threadId);
    const snapshot: LiveThreadView = {
      ...view,
      pendingToolIds: [...view.pendingToolIds],
      toolLiveOutputs: { ...view.toolLiveOutputs },
      liveMessages: [...view.liveMessages],
    };
    const perThread = threadListeners.get(threadId);
    if (perThread) {
      for (const fn of Array.from(perThread)) fn(snapshot);
    }
    for (const fn of Array.from(globalListeners)) fn(threadId, snapshot);
  };

  const scheduleEmit = (threadId: string, immediate = false) => {
    if (immediate || throttleMs <= 0) {
      emitNow(threadId);
      return;
    }
    if (flushTimers.has(threadId)) return;
    const timer = setTimeout(() => {
      flushTimers.delete(threadId);
      emitNow(threadId);
    }, throttleMs);
    flushTimers.set(threadId, timer);
  };

  return {
    getThreadView(threadId) {
      const existing = views.get(threadId);
      return existing ?? emptyView(threadId);
    },

    subscribeThread(threadId, fn) {
      let set = threadListeners.get(threadId);
      if (!set) {
        set = new Set();
        threadListeners.set(threadId, set);
      }
      set.add(fn);
      return () => {
        set?.delete(fn);
        if (set && set.size === 0) threadListeners.delete(threadId);
      };
    },

    subscribeAll(fn) {
      globalListeners.add(fn);
      return () => {
        globalListeners.delete(fn);
      };
    },

    beginRun(threadId, runId) {
      const view = getOrCreate(threadId);
      view.activeRunId = runId;
      view.streamingMessage = null;
      view.pendingToolIds = [];
      view.toolLiveOutputs = {};
      view.retryStatus = null;
      view.errorMessage = null;
      view.liveMessages = [];
      scheduleEmit(threadId, true);
    },

    endRun(threadId) {
      const view = getOrCreate(threadId);
      view.activeRunId = null;
      view.streamingMessage = null;
      view.pendingToolIds = [];
      view.retryStatus = null;
      view.isCompacting = false;
      view.liveMessages = [];
      scheduleEmit(threadId, true);
    },

    setStreamingMessage(threadId, msg, immediate = false) {
      const view = getOrCreate(threadId);
      view.streamingMessage = msg;
      scheduleEmit(threadId, immediate || msg === null);
    },

    setLiveMessages(threadId, messages, immediate = false) {
      const view = getOrCreate(threadId);
      view.liveMessages = messages;
      scheduleEmit(threadId, immediate);
    },

    setPendingToolIds(threadId, ids) {
      const view = getOrCreate(threadId);
      view.pendingToolIds = [...ids];
      scheduleEmit(threadId, true);
    },

    appendToolOutput(threadId, toolCallId, chunk, details) {
      const view = getOrCreate(threadId);
      const prev = view.toolLiveOutputs[toolCallId] ?? {
        lines: [],
        totalLines: 0,
        truncatedLines: 0,
        lastUpdatedAt: Date.now(),
      };
      const incomingLines = chunk.length > 0 ? chunk.split(/\r?\n/) : [];
      const merged = [...prev.lines, ...incomingLines];
      const overflow = Math.max(0, merged.length - LIVE_TOOL_RING_BUFFER_LINES);
      const clipped = overflow > 0 ? merged.slice(overflow) : merged;

      view.toolLiveOutputs = {
        ...view.toolLiveOutputs,
        [toolCallId]: {
          lines: clipped,
          totalLines: prev.totalLines + incomingLines.length,
          truncatedLines: prev.truncatedLines + overflow,
          lastUpdatedAt: Date.now(),
          details: details ? { ...prev.details, ...details } : prev.details,
        },
      };
      scheduleEmit(threadId, false);
    },

    setToolDetails(threadId, toolCallId, details) {
      const view = getOrCreate(threadId);
      const prev = view.toolLiveOutputs[toolCallId] ?? {
        lines: [],
        totalLines: 0,
        truncatedLines: 0,
        lastUpdatedAt: Date.now(),
      };
      const text =
        typeof details.output === "string"
          ? details.output
          : typeof details.tail === "string"
            ? details.tail
            : "";
      if (text) {
        const split = text.split(/\r?\n/);
        const overflow = Math.max(0, split.length - LIVE_TOOL_RING_BUFFER_LINES);
        const clipped = overflow > 0 ? split.slice(overflow) : split;
        view.toolLiveOutputs = {
          ...view.toolLiveOutputs,
          [toolCallId]: {
            lines: clipped,
            totalLines: Math.max(prev.totalLines, split.length),
            truncatedLines: overflow,
            lastUpdatedAt: Date.now(),
            details: { ...prev.details, ...details },
          },
        };
      } else {
        view.toolLiveOutputs = {
          ...view.toolLiveOutputs,
          [toolCallId]: {
            ...prev,
            lastUpdatedAt: Date.now(),
            details: { ...prev.details, ...details },
          },
        };
      }
      scheduleEmit(threadId, false);
    },

    finishTool(threadId, toolCallId) {
      const view = getOrCreate(threadId);
      if (toolCallId in view.toolLiveOutputs) {
        const next = { ...view.toolLiveOutputs };
        delete next[toolCallId];
        view.toolLiveOutputs = next;
      }
      if (view.pendingToolIds.includes(toolCallId)) {
        view.pendingToolIds = view.pendingToolIds.filter((id) => id !== toolCallId);
      }
      scheduleEmit(threadId, true);
    },

    setRetryStatus(threadId, status) {
      const view = getOrCreate(threadId);
      view.retryStatus = status;
      scheduleEmit(threadId, true);
    },

    setCompacting(threadId, active) {
      const view = getOrCreate(threadId);
      view.isCompacting = active;
      scheduleEmit(threadId, true);
    },

    setTurnSpeed(threadId, metrics) {
      const view = getOrCreate(threadId);
      view.turnSpeed = metrics;
      scheduleEmit(threadId, true);
    },

    setErrorMessage(threadId, message) {
      const view = getOrCreate(threadId);
      view.errorMessage = message;
      scheduleEmit(threadId, true);
    },

    dispose() {
      for (const timer of flushTimers.values()) {
        clearTimeout(timer);
      }
      flushTimers.clear();
      threadListeners.clear();
      globalListeners.clear();
      views.clear();
    },
  };
}

export function createLiveStreamPlugin(throttleMs = LIVE_STREAM_THROTTLE_MS): Plugin {
  return {
    id: "runtime:liveStream",
    name: "Ephemeral Live Stream Hub",
    setup(kernel) {
      const service = createLiveStreamService(throttleMs);
      kernel.provide(TOKENS.liveStream, service);
      kernel.onDispose(() => service.dispose());
    },
  };
}
