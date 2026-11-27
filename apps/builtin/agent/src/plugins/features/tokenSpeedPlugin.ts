import type { AssistantMessage } from "@earendil-works/pi-ai";
import type { TurnSpeedMetrics } from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";

export const TOKEN_SPEED_STATUS_KEY = "token-speed";
const CHARS_PER_TOKEN_ESTIMATE = 4;
const LIVE_UPDATE_THROTTLE_MS = 80;

export function formatDurationCompact(ms: number): string {
  const safe = Math.max(0, Math.round(ms));
  if (safe < 1000) return `${safe}ms`;
  return `${(safe / 1000).toFixed(safe >= 10_000 ? 0 : 1)}s`;
}

export function formatSpeedMetrics(metrics: TurnSpeedMetrics): string {
  const rate =
    metrics.tokPerSec >= 100
      ? Math.round(metrics.tokPerSec).toString()
      : metrics.tokPerSec.toFixed(1);
  return `${rate} tok/s · TTFT ${formatDurationCompact(metrics.ttftMs)}`;
}

function measureAssistantChars(msg: AssistantMessage): number {
  let chars = 0;
  for (const block of msg.content) {
    if (block.type === "text") chars += block.text.length;
    else if (block.type === "thinking") chars += block.thinking.length;
    else if (block.type === "toolCall") {
      try {
        chars += block.name.length + JSON.stringify(block.arguments ?? {}).length;
      } catch {
        chars += block.name.length;
      }
    }
  }
  return chars;
}

export interface TokenSpeedService {
  getMetrics(msg: AssistantMessage): TurnSpeedMetrics | null;
  getHistory(threadId?: string): TurnSpeedMetrics[];
}

export function createTokenSpeedPlugin(now: () => number = () => Date.now()): Plugin {
  return {
    id: "feature:tokenSpeed",
    name: "Real-Time Token Speed & TTFT Plugin",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const tools = kernel.require(TOKENS.tools);

      const perThreadTrackers = new Map<
        string,
        {
          requestStartMs: number | null;
          firstTokenMs: number | null;
          lastEmitMs: number;
          lastChars: number;
          history: TurnSpeedMetrics[];
        }
      >();
      const metricsByMsg = new WeakMap<AssistantMessage, TurnSpeedMetrics>();
      const metricsByKey = new Map<string, TurnSpeedMetrics>();

      const trackerFor = (threadId: string) => {
        let t = perThreadTrackers.get(threadId);
        if (!t) {
          t = {
            requestStartMs: null,
            firstTokenMs: null,
            lastEmitMs: 0,
            lastChars: 0,
            history: [],
          };
          perThreadTrackers.set(threadId, t);
        }
        return t;
      };

      const isActiveThread = (threadId: string) => {
        const ui = kernel.optional(TOKENS.uiBridge);
        return !ui || ui.getActiveThreadId() === threadId;
      };

      const offThreadDelete = bus.on("thread:changed", ({ threadId, kind }) => {
        if (kind === "deleted") {
          perThreadTrackers.delete(threadId);
        }
      });

      const offStart = bus.on("agent:session_start", ({ threadId }) => {
        perThreadTrackers.set(threadId, {
          requestStartMs: null,
          firstTokenMs: null,
          lastEmitMs: 0,
          lastChars: 0,
          history: [],
        });
        kernel.optional(TOKENS.liveStream)?.setTurnSpeed(threadId, null);
        if (isActiveThread(threadId)) {
          bus.emit("ui:status", { threadId, key: TOKEN_SPEED_STATUS_KEY, text: null });
        }
      });

      const offMsgStart = bus.on("agent:message_start", ({ threadId, message }) => {
        if (message.role !== "assistant") return;
        const tr = trackerFor(threadId);
        tr.requestStartMs = now();
        tr.firstTokenMs = null;
        tr.lastEmitMs = 0;
        tr.lastChars = 0;
      });

      const offMsgUpdate = bus.on("agent:message_update", ({ threadId, message }) => {
        const tr = trackerFor(threadId);
        const ts = now();
        tr.requestStartMs ??= ts;
        const chars = measureAssistantChars(message);
        if (chars <= 0) return;
        if (tr.firstTokenMs === null) {
          tr.firstTokenMs = ts;
        }
        if (chars === tr.lastChars && ts - tr.lastEmitMs < LIVE_UPDATE_THROTTLE_MS) {
          return;
        }
        tr.lastChars = chars;
        if (ts - tr.lastEmitMs < LIVE_UPDATE_THROTTLE_MS) return;
        tr.lastEmitMs = ts;

        const ttftMs = Math.max(1, tr.firstTokenMs - tr.requestStartMs);
        const durationMs = Math.max(1, ts - tr.firstTokenMs);
        const estTok = Math.max(1, Math.round(chars / CHARS_PER_TOKEN_ESTIMATE));
        const liveMetrics: TurnSpeedMetrics = {
          ttftMs,
          durationMs,
          outputTokens: estTok,
          tokPerSec: Number((estTok / Math.max(0.05, durationMs / 1000)).toFixed(1)),
          estimated: true,
        };
        kernel.optional(TOKENS.liveStream)?.setTurnSpeed(threadId, liveMetrics);
        if (isActiveThread(threadId)) {
          bus.emit("ui:status", {
            threadId,
            key: TOKEN_SPEED_STATUS_KEY,
            text: formatSpeedMetrics(liveMetrics),
          });
        }
      });

      const offMsgEnd = bus.on("agent:message_end", ({ threadId, message }) => {
        if (message.role !== "assistant") return;
        const tr = trackerFor(threadId);
        const endMs = now();
        const startMs = tr.requestStartMs ?? endMs;
        const chars = measureAssistantChars(message);
        const reportedOut = message.usage?.output ?? 0;
        const outputTokens =
          reportedOut > 0 ? reportedOut : Math.round(chars / CHARS_PER_TOKEN_ESTIMATE);
        tr.requestStartMs = null;

        if (outputTokens <= 0 || message.stopReason === "error") {
          tr.firstTokenMs = null;
          tr.lastChars = 0;
          if (isActiveThread(threadId)) {
            bus.emit("ui:status", { threadId, key: TOKEN_SPEED_STATUS_KEY, text: null });
          }
          return;
        }

        const ttftMs = Math.max(1, (tr.firstTokenMs ?? endMs) - startMs);
        const durationMs = Math.max(1, endMs - (tr.firstTokenMs ?? startMs));
        const tokPerSec = Number(
          (outputTokens / Math.max(0.05, durationMs / 1000)).toFixed(1),
        );
        const metrics: TurnSpeedMetrics = {
          ttftMs,
          durationMs,
          outputTokens,
          tokPerSec,
          estimated: reportedOut <= 0,
        };
        tr.history.push(metrics);
        tr.firstTokenMs = null;
        tr.lastChars = 0;
        metricsByMsg.set(message, metrics);
        metricsByKey.set(`${message.timestamp}:${reportedOut}`, metrics);

        kernel.optional(TOKENS.liveStream)?.setTurnSpeed(threadId, metrics);
        if (isActiveThread(threadId)) {
          bus.emit("ui:status", {
            threadId,
            key: TOKEN_SPEED_STATUS_KEY,
            text: formatSpeedMetrics(metrics),
          });
        }
      });

      const offCmd = tools.registerCommand({
        name: "/speed",
        usage: "/speed",
        description: "Show token generation speed (tok/s) and TTFT telemetry",
        pluginId: "feature:tokenSpeed",
        handler: (_args, { threadId }) => {
          const hist = trackerFor(threadId).history;
          if (hist.length === 0) {
            bus.emit("ui:notify", {
              code: "cmd.speed.summary",
              data: { turns: 0 },
              message: "No completed responses measured yet in this session.",
              level: "info",
            });
            return;
          }
          const last = hist[hist.length - 1]!;
          const avgRate =
            hist.reduce((s, item) => s + item.tokPerSec, 0) / hist.length;
          const avgTtft = hist.reduce((s, item) => s + item.ttftMs, 0) / hist.length;
          const totalOut = hist.reduce((s, item) => s + item.outputTokens, 0);
          bus.emit("ui:notify", {
            code: "cmd.speed.summary",
            data: {
              turns: hist.length,
              last: {
                tokPerSec: last.tokPerSec,
                ttftMs: last.ttftMs,
                outputTokens: last.outputTokens,
              },
              avgTokPerSec: Number(avgRate.toFixed(1)),
              avgTtftMs: Math.round(avgTtft),
              totalOutputTokens: totalOut,
            },
            message: `Last: ${formatSpeedMetrics(last)} · Session avg: ${avgRate.toFixed(1)} tok/s, TTFT ${formatDurationCompact(avgTtft)} (${totalOut} output tok across ${hist.length} ${hist.length === 1 ? "turn" : "turns"})`,
            level: "info",
          });
        },
      });

      kernel.provide(TOKENS.tokenSpeed, {
        getMetrics(msg) {
          return (
            metricsByMsg.get(msg) ??
            metricsByKey.get(`${msg.timestamp}:${msg.usage.output}`) ??
            null
          );
        },
        getHistory(threadId) {
          const tid = threadId ?? kernel.optional(TOKENS.uiBridge)?.getActiveThreadId() ?? "";
          return trackerFor(tid).history.slice();
        },
      });

      return () => {
        offThreadDelete();
        offStart();
        offMsgStart();
        offMsgUpdate();
        offMsgEnd();
        offCmd();
        perThreadTrackers.clear();
        metricsByKey.clear();
      };
    },
  };
}
