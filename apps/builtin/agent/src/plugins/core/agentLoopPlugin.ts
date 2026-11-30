import {
  Agent,
  type AgentEvent,
  type AgentMessage,
  type AgentTool,
  type StreamFn,
} from "@earendil-works/pi-agent-core";
import {
  contentText,
  isContextOverflow,
  isRecoverableLength,
  isRetryableAssistantError,
  retryDelayMs,
  type Api,
  type AssistantMessage,
  type ImageContent,
  type JsonObject,
  type Model,
  type ToolResultMessage,
} from "@earendil-works/pi-ai";
import type {
  AgentThinkingLevel,
  AttachmentRef,
  LlmProviderProfile,
  NewThreadEvent,
  QueuedInputItem,
  RunTrigger,
  ThreadEvent,
  ThreadRunStatus,
  ThreadState,
  ThreadStatus,
  ToolRunContext,
  UserItemSource,
} from "../../domain/types.ts";
import { isSpaceKernelError } from "@spacekernel/sdk";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { STATIC_SYSTEM_PROMPT } from "../../context/workspaceContext.ts";
import { planZeroLlmToolResultPrunes } from "../../runtime/spillPolicy.ts";
import {
  ANTHROPIC_TOOL_UPDATE_PLACEHOLDER,
  compileWireTranscript,
  computeWirePrefixDigest,
  findDanglingToolCalls,
} from "../../runtime/wireCompiler.ts";
import {
  estimateContextTokens,
  prepareCompaction,
  resolveCompactionSettings,
  runCompaction,
  shouldCompact,
} from "../../session/compaction.ts";
import { generateUuid } from "../../utils/id.ts";

const MAX_AUTO_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1500;
const RETRY_MAX_DELAY_MS = 15_000;
const THINKING_CYCLE: AgentThinkingLevel[] = ["off", "minimal", "low", "medium", "high"];

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new Error("Aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("Aborted"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function findLastAssistant(messages: ReadonlyArray<AgentMessage>): AssistantMessage | undefined {
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const m = messages[i];
    if (m && m.role === "assistant") return m as AssistantMessage;
  }
  return undefined;
}

function summarizeCompletion(messages: ReadonlyArray<AgentMessage>): {
  summary: string | null;
  error: string | null;
  stoppedCleanly: boolean;
} {
  const last = findLastAssistant(messages);
  if (!last) return { summary: null, error: null, stoppedCleanly: true };
  const text = contentText(last.content, "").trim();
  const error = last.errorMessage?.trim() || null;
  if (last.stopReason === "error") {
    return { summary: text || null, error: error || "Assistant run failed", stoppedCleanly: false };
  }
  if (last.stopReason === "aborted") {
    return { summary: text || null, error: error || "Aborted", stoppedCleanly: false };
  }
  return { summary: text || "(no text output)", error: null, stoppedCleanly: true };
}

function normalizeNestedCallsOnToolResult(msg: ToolResultMessage): ToolResultMessage {
  if (msg.nestedCalls) return msg;
  const details = msg.details as { calls?: unknown } | undefined;
  if (!details || !Array.isArray(details.calls) || details.calls.length === 0) {
    return msg;
  }
  const calls = details.calls.map((c: Record<string, unknown>, idx: number) => {
    let parsedArgs: JsonObject | undefined;
    let argumentsBytes: number | undefined;
    if (c.args && typeof c.args === "object" && !Array.isArray(c.args)) {
      parsedArgs = c.args as JsonObject;
    } else if (typeof c.args === "string") {
      try {
        const parsed = JSON.parse(c.args) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          parsedArgs = parsed as JsonObject;
        } else {
          argumentsBytes = c.args.length;
        }
      } catch {
        argumentsBytes = c.args.length;
      }
    }
    return {
      id: typeof c.id === "string" ? c.id : `${msg.toolCallId}/${idx + 1}`,
      name: typeof c.name === "string" ? c.name : "tool",
      ...(parsedArgs ? { arguments: parsedArgs } : {}),
      ...(argumentsBytes !== undefined ? { argumentsBytes } : {}),
      status: (
        c.status === "ok"
          ? "ok"
          : c.status === "error" || c.status === "cancelled"
            ? "error"
            : "unfinished"
      ) as "ok" | "error" | "unfinished",
      ...(typeof c.durationMs === "number" ? { durationMs: c.durationMs } : {}),
      ...(typeof c.error === "string" ? { error: c.error } : {}),
    };
  });
  return {
    ...msg,
    nestedCalls: { calls, complete: true },
  };
}

function hasTerminateTurnDetail(msg: ToolResultMessage): boolean {
  const details = msg.details as { terminateTurn?: unknown } | undefined;
  return Boolean(details && details.terminateTurn === true);
}

function makePlaceholderAgentTool(): AgentTool<any> {
  return {
    ...ANTHROPIC_TOOL_UPDATE_PLACEHOLDER,
    label: "Placeholder",
    execute: async () => ({
      content: [{ type: "text", text: "No active tools available." }],
      details: {},
    }),
  };
}

interface ActiveRunInternal {
  threadId: string;
  runId: string;
  trigger: RunTrigger;
  agent: Agent;
  provider: LlmProviderProfile;
  modelId: string;
  model: Model<Api>;
  streamFn: StreamFn;
  cancelRequested: boolean;
  cancelReason?: string;
  requestedWaitStatus: boolean;
  contextDirtyPending: boolean;
  retryAc: AbortController | null;
  compactionAc: AbortController | null;
  currentPrefixDigestByTurn: string;
  persistedMessages: WeakSet<AgentMessage>;
  assistantEventIdByMsg: WeakMap<AgentMessage, string>;
  completionPromise: Promise<{
    status: Exclude<ThreadRunStatus, "running" | "queued">;
    summary: string | null;
    error: string | null;
  }>;
}

interface StartRunInputBase {
  threadId: string;
  runId?: string;
  trigger: RunTrigger;
  mode?: "auto" | "queue" | "steer" | "restart";
  freshContext?: boolean;
  providerId?: string;
  model?: string;
  thinkingLevel?: AgentThinkingLevel;
}

export type StartRunInput =
  | (StartRunInputBase & {
      continueOnly: true;
      skipAppendUser?: undefined;
      promptText?: undefined;
      attachments?: undefined;
      images?: undefined;
      source?: undefined;
      meta?: undefined;
    })
  | (StartRunInputBase & {
      continueOnly?: false;
      skipAppendUser: true;
      promptText?: string;
      attachments?: AttachmentRef[];
      images?: ImageContent[];
      source?: UserItemSource;
      meta?: Record<string, unknown>;
    })
  | (StartRunInputBase & {
      continueOnly?: false;
      skipAppendUser?: false;
      promptText: string;
      attachments?: AttachmentRef[];
      images?: ImageContent[];
      source?: UserItemSource;
      meta?: Record<string, unknown>;
    });

export interface StartRunResult {
  threadId: string;
  runId: string;
  status: ThreadStatus;
  delivery: "started" | "queued" | "steered" | "restarted";
  completionPromise: Promise<{
    status: Exclude<ThreadRunStatus, "running" | "queued">;
    summary: string | null;
    error: string | null;
  }>;
}

export type CompactThreadResult =
  | { compacted: true }
  | { compacted: false; reason: string };

export interface AgentLoopService {
  startOrSteerRun(input: StartRunInput): Promise<StartRunResult>;
  abortRun(threadId: string, reason?: string): Promise<boolean>;
  cancelRetry(threadId: string): void;
  cancelCompacting(threadId: string): void;
  compactThread(
    threadId: string,
    reason: "manual" | "threshold" | "overflow",
    customInstructions?: string,
  ): Promise<CompactThreadResult>;
  retryErroredMessage(threadId: string, failedEventId?: string): Promise<void>;
  toggleQueueKind(threadId: string, promptId: string): Promise<void>;
  removeQueuedPrompt(threadId: string, promptId: string): Promise<void>;
  popQueuedPromptForEdit(threadId: string, promptId: string): Promise<string | null>;
  updateQueuedPrompt(
    threadId: string,
    promptId: string,
    patch: { text?: string; kind?: "steer" | "followUp" },
  ): Promise<void>;
  moveQueuedPrompt(
    threadId: string,
    promptId: string,
    direction: "up" | "down",
  ): Promise<void>;
  promoteQueuedToSteer(threadId: string, promptId: string): Promise<void>;
  resumeHeldQueue(threadId: string): Promise<void>;
  clearQueue(threadId: string): Promise<void>;
  getRunningThreadIds(): string[];
  getRuntimeStatuses(): Map<string, ThreadStatus>;
  waitForRun(threadId: string, timeoutMs?: number): Promise<{ timedOut: boolean }>;
}

export const agentLoopPlugin: Plugin = {
  id: "core:agentLoop",
  name: "Unified Agent Execution Loop Plugin",
  setup(kernel) {
    const bus = kernel.require(TOKENS.eventBus);
    const config = kernel.require(TOKENS.config);
    const llm = kernel.require(TOKENS.llm);
    const threads = kernel.require(TOKENS.threads);
    const contextRegistry = kernel.require(TOKENS.context);
    const liveStream = kernel.require(TOKENS.liveStream);
    const permissions = kernel.require(TOKENS.permissions);
    const tools = kernel.require(TOKENS.tools);

    const running = new Map<string, ActiveRunInternal>();
    const compactingThreads = new Set<string>();
    const compactingControllers = new Map<string, AbortController>();
    const controlLocks = new Map<string, Promise<void>>();
    let disposed = false;

    /** Non-reentrant per-thread mutex serializing run start/finish and queue mutations. Never call startOrSteerRun inside it. */
    const withThreadControlLock = async <T>(
      threadId: string,
      fn: () => Promise<T>,
    ): Promise<T> => {
      const prev = controlLocks.get(threadId) ?? Promise.resolve();
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const next = prev.then(() => gate);
      controlLocks.set(threadId, next);
      await prev;
      try {
        return await fn();
      } finally {
        release();
        if (controlLocks.get(threadId) === next) {
          controlLocks.delete(threadId);
        }
      }
    };

    const offDirty = bus.on("context:dirty", ({ threadId }) => {
      if (threadId) {
        const entry = running.get(threadId);
        if (entry) entry.contextDirtyPending = true;
      } else {
        for (const entry of running.values()) {
          entry.contextDirtyPending = true;
        }
      }
    });

    const offThreadDelete = bus.on("thread:changed", ({ threadId, kind }) => {
      if (kind !== "deleted") return;
      const compactAc = compactingControllers.get(threadId);
      if (compactAc) {
        compactAc.abort();
        compactingControllers.delete(threadId);
      }
      compactingThreads.delete(threadId);
      const active = running.get(threadId);
      if (active) {
        active.cancelRequested = true;
        active.retryAc?.abort();
        active.agent.abort();
      }
    });

    const syncContextAndHealThread = async (
      threadId: string,
      reason: string,
      opts?: { extraInstructionPatches?: Record<string, string | null> },
    ): Promise<ThreadState> => {
      await permissions.commitPendingPolicyIntents(threadId);
      let state = await threads.get(threadId);

      // 1) Heal any dangling toolCalls left from interrupted past sessions
      const dangling = findDanglingToolCalls(state);
      if (dangling.length > 0) {
        const recoveryEvents = dangling.map((d) => ({
          type: "item.tool_result" as const,
          recoveryKind: d.recoveryKind,
          message: {
            role: "toolResult" as const,
            toolCallId: d.call.id,
            toolName: d.call.name,
            content: [
              {
                type: "text" as const,
                text:
                  d.recoveryKind === "TOOL_NOT_STARTED"
                    ? `[Recovered interrupted tool call "${d.call.name}" (${d.call.id}): TOOL_NOT_STARTED — approval was interrupted before execution.]`
                    : `[Recovered interrupted tool call "${d.call.name}" (${d.call.id}): TOOL_OUTCOME_UNKNOWN — run terminated before completion.]`,
              },
            ],
            isError: true,
            timestamp: Date.now(),
          },
        }));
        const res = await threads.appendBatch(threadId, recoveryEvents);
        state = res.state;
      }

      // 2) Sync baseline or diff dual-layer ContextRegistry sections
      const workspaceService = kernel.optional(TOKENS.workspace);
      if (workspaceService) {
        const resolvedWs = workspaceService.resolveThreadWorkspace(
          state.workspaceId,
          state.scratchDir,
        );
        for (const f of resolvedWs.folders) {
          if (f.kind === "scratch" && f.mounted) {
            await workspaceService.ensureScratchDir(f.path);
          }
        }
      }

      const toolCtx: ToolRunContext = {
        threadId: state.id,
        originKind: state.origin.kind,
        policy: state.policy,
        workspaceId: state.workspaceId,
        scratchDir: state.scratchDir,
      };

      if (state.baseline === null) {
        const initialLoadout = tools.resolveInitialLoadout(toolCtx);
        const snap = await contextRegistry.buildBaselineSnapshot(
          {
            threadId: state.id,
            origin: state.origin,
            policy: state.policy,
            activePlan: state.activePlan,
            workspaceId: state.workspaceId,
            scratchDir: state.scratchDir,
          },
          initialLoadout.map((t) => ({
            name: t.name,
            description: t.description,
            parameters: t.parameters,
          })),
          STATIC_SYSTEM_PROMPT,
        );
        if (opts?.extraInstructionPatches) {
          for (const [k, v] of Object.entries(opts.extraInstructionPatches)) {
            if (
              !k.startsWith("ext.") ||
              k === "__proto__" ||
              k === "constructor" ||
              k === "prototype"
            ) {
              continue;
            }
            if (v === null) delete snap.baseline.sections[k];
            else snap.baseline.sections[k] = v;
          }
        }
        const batch: NewThreadEvent[] = [
          { type: "context.baseline", baseline: snap.baseline },
        ];
        if (Object.keys(snap.runtimeFacts).length > 0) {
          batch.push({
            type: "context.section_patched",
            layer: "runtime_fact",
            patches: snap.runtimeFacts,
            reason: "baseline",
          });
        }
        const res = await threads.appendBatch(threadId, batch);
        state = res.state;
      } else {
        const resolved = await contextRegistry.resolveSections({
          threadId: state.id,
          origin: state.origin,
          policy: state.policy,
          activePlan: state.activePlan,
          workspaceId: state.workspaceId,
          scratchDir: state.scratchDir,
        });
        if (opts?.extraInstructionPatches) {
          for (const [k, v] of Object.entries(opts.extraInstructionPatches)) {
            if (
              !k.startsWith("ext.") ||
              k === "__proto__" ||
              k === "constructor" ||
              k === "prototype"
            ) {
              continue;
            }
            if (v === null) delete resolved.instruction[k];
            else resolved.instruction[k] = v;
          }
        }
        const instPatches = contextRegistry.diffSections(
          state.instructionSections,
          resolved.instruction,
        );
        const factPatches = contextRegistry.diffSections(
          state.runtimeFactSections,
          resolved.runtime_fact,
        );
        const batch: NewThreadEvent[] = [];
        if (instPatches) {
          batch.push({
            type: "context.section_patched",
            layer: "instruction",
            patches: instPatches,
            reason,
          });
        }
        if (factPatches) {
          batch.push({
            type: "context.section_patched",
            layer: "runtime_fact",
            patches: factPatches,
            reason,
          });
        }
        if (batch.length > 0) {
          const res = await threads.appendBatch(threadId, batch);
          state = res.state;
        }
      }

      return state;
    };

    const resolveExecutableToolsForState = (
      state: ThreadState,
      requiresPlaceholder: boolean,
    ): AgentTool<any>[] => {
      const ctx: ToolRunContext = {
        threadId: state.id,
        originKind: state.origin.kind,
        policy: state.policy,
        workspaceId: state.workspaceId,
        scratchDir: state.scratchDir,
      };
      const resolved = tools.resolveThreadLoadout(state, ctx);
      if (requiresPlaceholder && resolved.length === 0) {
        return [makePlaceholderAgentTool()];
      }
      return resolved;
    };

    const cancelRetry = (threadId: string) => {
      const entry = running.get(threadId);
      if (!entry) return;
      entry.cancelRequested = true;
      entry.cancelReason = "Retry cancelled by user";
      entry.retryAc?.abort();
      entry.retryAc = null;
      liveStream.setRetryStatus(threadId, null);
    };

    const cancelCompacting = (threadId: string) => {
      const entry = running.get(threadId);
      if (entry?.compactionAc) {
        entry.compactionAc.abort();
        entry.compactionAc = null;
        liveStream.setCompacting(threadId, false);
      }
      const ac = compactingControllers.get(threadId);
      if (ac) {
        ac.abort();
        compactingControllers.delete(threadId);
      }
      if (compactingThreads.delete(threadId)) {
        liveStream.setCompacting(threadId, false);
      }
    };

    const compactThread: AgentLoopService["compactThread"] = async (
      threadId,
      _reason,
      customInstructions,
    ) => {
      const state = await threads.get(threadId);
      if (state.messageCount === 0 || state.wireEvents.length === 0) {
        return { compacted: false, reason: "nothing_to_compact" };
      }
      const liveEntry = running.get(threadId);
      const resolved = config.resolveTargetModel({
        providerId: liveEntry?.provider.id ?? state.providerId ?? undefined,
        model: liveEntry?.modelId ?? state.modelId ?? undefined,
      });
      const piModel = liveEntry?.model ?? llm.buildModel(resolved.provider, resolved.modelId);
      const streamFn =
        liveEntry?.streamFn ??
        llm.createStreamFn(
          () => resolved.provider,
          () => threadId,
          () => resolved.thinkingLevel,
        );

      const compat = llm.getModelCompat(resolved.provider, resolved.modelId);
      const compiled = compileWireTranscript(state, {
        systemPrompt: STATIC_SYSTEM_PROMPT,
        modelCompat: compat,
      });
      const est = estimateContextTokens(compiled.messages);
      const settings = resolveCompactionSettings(piModel.contextWindow, true);
      const prep = prepareCompaction(state, settings, est.tokens, STATIC_SYSTEM_PROMPT);
      if (!prep) return { compacted: false, reason: "nothing_to_compact" };

      const ac = new AbortController();
      if (liveEntry) {
        liveEntry.compactionAc = ac;
      } else {
        compactingThreads.add(threadId);
        compactingControllers.set(threadId, ac);
      }
      liveStream.setCompacting(threadId, true);

      try {
        const out = await runCompaction(
          prep,
          piModel,
          streamFn,
          { customInstructions, signal: ac.signal },
          state.editsByTargetId,
        );

        await threads.append(threadId, {
          type: "context.compacted",
          summary: out.summary,
          firstKeptEventId: out.firstKeptEventId,
          tokensBefore: out.tokensBefore,
          baselineSnapshot: out.baselineSnapshot,
          details: out.details,
          usage: out.usage,
        });

        bus.emit("session:compact", {
          threadId,
          summary: out.summary,
          tokensBefore: out.tokensBefore,
        });

        if (liveEntry) {
          liveEntry.contextDirtyPending = true;
        }
        return { compacted: true };
      } catch (err) {
        return {
          compacted: false,
          reason: err instanceof Error ? err.message : String(err),
        };
      } finally {
        if (liveEntry && liveEntry.compactionAc === ac) {
          liveEntry.compactionAc = null;
        }
        compactingControllers.delete(threadId);
        compactingThreads.delete(threadId);
        liveStream.setCompacting(threadId, false);
      }
    };

    const persistQueueUpdate = async (
      threadId: string,
      items: QueuedInputItem[],
      held: boolean,
    ) => {
      await threads.append(threadId, {
        type: "queue.updated",
        items,
        held,
      });
    };

    const abortRun = async (threadId: string, reason = "Cancelled"): Promise<boolean> => {
      const entry = running.get(threadId);
      cancelCompacting(threadId);
      await permissions.cancelPendingForThread(threadId, reason);
      if (!entry) {
        // Even if idle/waiting, preserve any existing queued prompts cleanly
        return false;
      }
      entry.cancelRequested = true;
      entry.cancelReason = reason;
      entry.retryAc?.abort();
      entry.agent.abort();
      try {
        await withThreadControlLock(threadId, async () => {
          const curState = await threads.get(threadId);
          if (curState.queue.items.length > 0 && !curState.queue.held) {
            await persistQueueUpdate(threadId, curState.queue.items, true);
          }
        });
      } catch {
        // Ignore missing thread on teardown
      }
      return true;
    };

    const startOrSteerRun = async (input: StartRunInput): Promise<StartRunResult> => {
      const mode = input.mode ?? "auto";
      const promptText = (input.promptText ?? "").trim();

      while (true) {
        const step = await withThreadControlLock(
          input.threadId,
          async (): Promise<
            | { restartTarget: ActiveRunInternal }
            | { result: StartRunResult }
          > => {
            const existing = running.get(input.threadId);
            if (existing) {
              if (mode === "restart") {
                return { restartTarget: existing };
              }
              if (!promptText && (!input.images || input.images.length === 0)) {
                throw new Error("Empty queued message.");
              }
              const qItem: QueuedInputItem = {
                id: `q_${generateUuid()}`,
                kind: mode === "steer" ? "steer" : "followUp",
                text: promptText,
                attachments: input.attachments,
                images: input.images,
                trigger: input.trigger,
                source: input.source,
                ...(input.meta ? { meta: input.meta } : {}),
                createdAt: Date.now(),
              };
              const state = await threads.get(input.threadId);
              await persistQueueUpdate(
                input.threadId,
                [...state.queue.items, qItem],
                mode === "steer" ? false : state.queue.held,
              );

              return {
                result: {
                  threadId: input.threadId,
                  runId: existing.runId,
                  status: "running",
                  delivery: mode === "steer" ? "steered" : "queued",
                  completionPromise: existing.completionPromise,
                },
              };
            }

      if (input.freshContext) {
        const cur = await threads.get(input.threadId);
        const keepEvents = cur.wireEvents.filter((e) => e.id);
        if (keepEvents.length > 0) {
          const last = keepEvents[keepEvents.length - 1]!;
          await threads.append(input.threadId, {
            type: "context.compacted",
            summary: "Started fresh context session.",
            firstKeptEventId: last.id,
            tokensBefore: 0,
            baselineSnapshot: {
              systemPrompt: STATIC_SYSTEM_PROMPT,
              sections: { ...cur.instructionSections },
              tools: [...cur.activeTools],
            },
          });
        }
      }

      const initialThread = await threads.get(input.threadId);
      const resolved = config.resolveTargetModel({
        providerId: input.providerId ?? initialThread.providerId ?? undefined,
        model: input.model ?? initialThread.modelId ?? undefined,
        thinkingLevel: input.thinkingLevel ?? initialThread.thinkingLevel ?? undefined,
      });

      // Append clean item.user before compilation unless already persisted (e.g. delegation/resume)
      if (!input.continueOnly && !input.skipAppendUser) {
        await threads.append(input.threadId, {
          type: "item.user",
          text: promptText,
          ...(input.attachments?.length ? { attachments: input.attachments } : {}),
          ...(input.images?.length ? { images: input.images } : {}),
          source: input.source ?? "human",
          ...(input.meta ? { meta: input.meta } : {}),
        });
      }

      // Run before_agent_start extension hook before freezing/patching context
      const beforeResults = await bus.runHook("before_agent_start", {
        threadId: input.threadId,
        origin: initialThread.origin,
        policy: initialThread.policy,
        prompt: promptText,
      });
      let extraPatches: Record<string, string | null> | undefined;
      for (const r of beforeResults) {
        if (!r) continue;
        if (r.systemSectionPatches) {
          extraPatches = { ...extraPatches, ...r.systemSectionPatches };
        }
        if (r.customMessage) {
          await threads.append(input.threadId, {
            type: "item.custom_message",
            customType: r.customMessage.customType,
            content: r.customMessage.content,
            display: r.customMessage.display,
            ...(r.customMessage.details !== undefined
              ? { details: r.customMessage.details }
              : {}),
          });
        }
      }

      const preRunState = await syncContextAndHealThread(
        input.threadId,
        "run:start",
        { extraInstructionPatches: extraPatches },
      );

      const runId = input.runId?.trim() || `run_${generateUuid()}`;
      await threads.append(input.threadId, {
        type: "run.transition",
        runId,
        status: "running",
        trigger: input.trigger,
        startedPolicy: preRunState.policy,
        providerId: resolved.provider.id,
        modelId: resolved.modelId,
      });

      const modelCompat = llm.getModelCompat(resolved.provider, resolved.modelId);
      const piModel = llm.buildModel(resolved.provider, resolved.modelId);
      const streamFn = llm.createStreamFn(
        () => resolved.provider,
        () => input.threadId,
        () => resolved.thinkingLevel,
      );

      const compiledInitial = compileWireTranscript(preRunState, {
        systemPrompt: STATIC_SYSTEM_PROMPT,
        modelCompat,
      });
      const executableInitial = resolveExecutableToolsForState(
        preRunState,
        modelCompat.requiresNonEmptyTools,
      );

      liveStream.beginRun(input.threadId, runId);
      bus.emit("agent:session_start", { threadId: input.threadId, runId });

      let resolveCompletion!: (res: {
        status: Exclude<ThreadRunStatus, "running" | "queued">;
        summary: string | null;
        error: string | null;
      }) => void;
      const completionPromise = new Promise<{
        status: Exclude<ThreadRunStatus, "running" | "queued">;
        summary: string | null;
        error: string | null;
      }>((resolve) => {
        resolveCompletion = resolve;
      });

      let entry!: ActiveRunInternal;
      let persistChain = Promise.resolve();
      let turnCounter = 0;

      const agent = new Agent({
        streamFn,
        initialState: {
          model: piModel,
          thinkingLevel: resolved.thinkingLevel,
          systemPrompt: STATIC_SYSTEM_PROMPT,
          tools: executableInitial,
          messages: compiledInitial.messages,
        },
        prepareRequest: async ({ context }) => {
          const prefixBeforeAssistant = context.messages;
          entry.currentPrefixDigestByTurn = computeWirePrefixDigest(prefixBeforeAssistant);
          return undefined;
        },
        prepareNextTurnWithContext: async (_lastTurn, _signal) => {
          await persistChain.catch(() => {});
          let st = await syncContextAndHealThread(
            input.threadId,
            entry.contextDirtyPending ? "context:dirty" : "next_turn",
          );
          entry.contextDirtyPending = false;

          // Drain durable steer items cleanly at turn boundary (zero duplicate live injection)
          const drainedSteerState = await withThreadControlLock(input.threadId, async () => {
            const curSt = await threads.get(input.threadId);
            if (!curSt.queue.held) {
              const steerItems = curSt.queue.items.filter((q) => q.kind === "steer");
              if (steerItems.length > 0) {
                const remaining = curSt.queue.items.filter((q) => q.kind !== "steer");
                const steerEvents: NewThreadEvent[] = [
                  { type: "queue.updated", items: remaining, held: false },
                  ...steerItems.map((sItem) => ({
                    type: "item.user" as const,
                    text: sItem.text,
                    ...(sItem.attachments?.length ? { attachments: sItem.attachments } : {}),
                    ...(sItem.images?.length ? { images: sItem.images } : {}),
                    source: sItem.source ?? ("human" as const),
                    ...(sItem.meta ? { meta: sItem.meta } : {}),
                  })),
                ];
                const res = await threads.appendBatch(input.threadId, steerEvents);
                return res.state;
              }
            }
            return null;
          });
          if (drainedSteerState) {
            st = drainedSteerState;
          }

          // Zero-LLM pre-compaction pruning before invoking heavy LLM compaction
          const prunePatches = planZeroLlmToolResultPrunes(st, {
            contextWindow: piModel.contextWindow,
          });
          if (prunePatches.length > 0) {
            const batch = prunePatches.map((p) => ({
              type: "context.edited" as const,
              targetEventId: p.targetEventId,
              replacement: p.replacement,
              reason: p.reason,
            }));
            const res = await threads.appendBatch(input.threadId, batch);
            st = res.state;
          }

          // Compaction threshold check
          const recompiledPreCompact = compileWireTranscript(st, {
            systemPrompt: STATIC_SYSTEM_PROMPT,
            modelCompat,
          });
          const est = estimateContextTokens(recompiledPreCompact.messages);
          const settings = resolveCompactionSettings(piModel.contextWindow, true);
          if (shouldCompact(est.tokens, piModel.contextWindow, settings)) {
            await compactThread(input.threadId, "threshold");
            st = await threads.get(input.threadId);
          }

          // External `context` hooks (strictly excludes role === "system")
          const nonSystemItems = st.wireEvents
            .filter(
              (ev) =>
                st.editsByTargetId[ev.id] !== null &&
                (ev.type === "item.user" ||
                  ev.type === "item.assistant" ||
                  ev.type === "item.tool_result" ||
                  ev.type === "item.custom_message"),
            )
            .map((ev) => {
              if (ev.type === "item.user") {
                return {
                  id: ev.id,
                  role: "user" as const,
                  text: st.editsByTargetId[ev.id]?.content ?? ev.text,
                  message: {
                    role: "user" as const,
                    content: [{ type: "text" as const, text: ev.text }],
                    timestamp: ev.ts,
                  },
                };
              }
              if (ev.type === "item.assistant") {
                return {
                  id: ev.id,
                  role: "assistant" as const,
                  text: contentText(ev.message.content, ""),
                  message: ev.message,
                };
              }
              if (ev.type === "item.tool_result") {
                return {
                  id: ev.id,
                  role: "toolResult" as const,
                  text: st.editsByTargetId[ev.id]?.content ?? contentText(ev.message.content, ""),
                  message: ev.message,
                };
              }
              return {
                id: ev.id,
                role: "custom" as const,
                text: st.editsByTargetId[ev.id]?.content ?? (ev as Extract<ThreadEvent, { type: "item.custom_message" }>).content,
                message: {
                  role: "user" as const,
                  content: [{ type: "text" as const, text: (ev as Extract<ThreadEvent, { type: "item.custom_message" }>).content }],
                  timestamp: ev.ts,
                },
              };
            });

          const hookOuts = await bus.runHook("context", {
            threadId: input.threadId,
            messages: nonSystemItems,
          });
          const editEvents: NewThreadEvent[] = [];
          for (const out of hookOuts) {
            if (!out?.edits?.length) continue;
            for (const ed of out.edits) {
              editEvents.push({
                type: "context.edited",
                targetEventId: ed.targetId,
                replacement: ed.replacement,
                reason: ed.reason ?? "extension_context_hook",
              });
            }
          }
          if (editEvents.length > 0) {
            const res = await threads.appendBatch(input.threadId, editEvents);
            st = res.state;
          }

          const finalCompiled = compileWireTranscript(st, {
            systemPrompt: STATIC_SYSTEM_PROMPT,
            modelCompat,
          });
          const finalTools = resolveExecutableToolsForState(
            st,
            modelCompat.requiresNonEmptyTools,
          );
          return {
            context: {
              messages: finalCompiled.messages,
              tools: finalTools,
            },
          };
        },
        finishTurn: async (lastTurn) => {
          const toPersist: NewThreadEvent[] = [];
          const assistantMsg = lastTurn.message as AssistantMessage;
          if (!entry.persistedMessages.has(assistantMsg)) {
            entry.persistedMessages.add(assistantMsg);
            toPersist.push({
              type: "item.assistant",
              message: assistantMsg,
              prefixDigest: entry.currentPrefixDigestByTurn,
            });
          }

          let shouldWait = false;
          for (const rawTr of lastTurn.toolResults) {
            const tr = normalizeNestedCallsOnToolResult(rawTr as ToolResultMessage);
            if (!entry.persistedMessages.has(rawTr)) {
              entry.persistedMessages.add(rawTr);
              toPersist.push({
                type: "item.tool_result",
                message: tr,
              });
            }
            if (hasTerminateTurnDetail(tr)) {
              shouldWait = true;
            }
          }

          if (toPersist.length > 0) {
            persistChain = persistChain.then(async () => {
              const res = await threads.appendBatch(input.threadId, toPersist);
              const firstAssistant = res.events.find((e) => e.type === "item.assistant");
              if (firstAssistant) {
                entry.assistantEventIdByMsg.set(assistantMsg, firstAssistant.id);
              }
            });
            await persistChain;
          }

          if (shouldWait) {
            entry.requestedWaitStatus = true;
            return { action: "end" };
          }
          const latestAfterTurn = await threads.get(input.threadId);
          if (
            !latestAfterTurn.queue.held &&
            latestAfterTurn.queue.items.some((q) => q.kind === "steer")
          ) {
            return { action: "continue" };
          }
          return undefined;
        },
      });

      entry = {
        threadId: input.threadId,
        runId,
        trigger: input.trigger,
        agent,
        provider: resolved.provider,
        modelId: resolved.modelId,
        model: piModel,
        streamFn,
        cancelRequested: false,
        requestedWaitStatus: false,
        contextDirtyPending: false,
        retryAc: null,
        compactionAc: null,
        currentPrefixDigestByTurn: computeWirePrefixDigest(compiledInitial.messages),
        persistedMessages: new WeakSet<AgentMessage>(),
        assistantEventIdByMsg: new WeakMap<AgentMessage, string>(),
        completionPromise,
      };
      running.set(input.threadId, entry);

      // Forward streaming & live execution ONLY to ephemeral LiveStreamHub
      const unsub = agent.subscribe((ev: AgentEvent) => {
        if (ev.type === "turn_start") {
          turnCounter += 1;
          bus.emit("agent:turn_start", {
            threadId: input.threadId,
            runId,
            turnIndex: turnCounter,
          });
        } else if (ev.type === "message_start") {
          const msg = ev.message;
          bus.emit("agent:message_start", { threadId: input.threadId, message: msg });
          if (msg.role === "assistant") {
            liveStream.setStreamingMessage(input.threadId, msg as AssistantMessage, true);
          }
        } else if (ev.type === "message_update") {
          const msg = ev.message as AssistantMessage;
          bus.emit("agent:message_update", { threadId: input.threadId, message: msg });
          liveStream.setStreamingMessage(input.threadId, msg, false);
        } else if (ev.type === "message_end") {
          const msg = ev.message;
          bus.emit("agent:message_end", { threadId: input.threadId, message: msg });
          if (msg.role === "assistant") {
            liveStream.setStreamingMessage(input.threadId, null, true);
          }
        } else if (ev.type === "tool_execution_start") {
          const curPending = new Set(liveStream.getThreadView(input.threadId).pendingToolIds);
          curPending.add(ev.toolCallId);
          liveStream.setPendingToolIds(input.threadId, [...curPending]);
        } else if (ev.type === "tool_execution_update") {
          if (ev.partialResult?.details && typeof ev.partialResult.details === "object") {
            liveStream.setToolDetails(
              input.threadId,
              ev.toolCallId,
              ev.partialResult.details as Record<string, unknown>,
            );
          }
        } else if (ev.type === "tool_execution_end") {
          liveStream.finishTool(input.threadId, ev.toolCallId);
        } else if (ev.type === "turn_end") {
          bus.emit("agent:turn_end", {
            threadId: input.threadId,
            runId,
            toolResultsCount: Array.isArray(ev.toolResults) ? ev.toolResults.length : 0,
            message: ev.message?.role === "assistant" ? (ev.message as AssistantMessage) : undefined,
          });
        } else if (ev.type === "agent_end") {
          bus.emit("agent:end", { threadId: input.threadId });
        }
      });

      void (async () => {
        let terminalStatus: Exclude<ThreadRunStatus, "running" | "queued"> = "completed";
        let finalSummary: string | null = null;
        let finalError: string | null = null;
        let retryAttempt = 0;
        let overflowRecovered = false;

        try {
          let shouldRun = true;
          while (shouldRun) {
            shouldRun = false;
            await agent.continue();
            await agent.waitForIdle();
            await persistChain.catch(() => {});

            if (entry.cancelRequested || entry.requestedWaitStatus) {
              break;
            }

            const lastAssistant = findLastAssistant(agent.state.messages);
            if (
              lastAssistant &&
              isRetryableAssistantError(lastAssistant) &&
              retryAttempt < MAX_AUTO_RETRIES
            ) {
              retryAttempt += 1;
              const delayMs = retryDelayMs(
                { baseDelayMs: RETRY_BASE_DELAY_MS, maxAgentDelayMs: RETRY_MAX_DELAY_MS },
                retryAttempt,
              );
              const failedEventId = entry.assistantEventIdByMsg.get(lastAssistant);
              if (failedEventId) {
                await threads.append(input.threadId, {
                  type: "context.edited",
                  targetEventId: failedEventId,
                  replacement: null,
                  reason: "retry_error",
                });
              }
              liveStream.setRetryStatus(input.threadId, {
                attempt: retryAttempt,
                max: MAX_AUTO_RETRIES,
                untilTs: Date.now() + delayMs,
              });
              const ac = new AbortController();
              entry.retryAc = ac;
              try {
                await abortableSleep(delayMs, ac.signal);
                if (!entry.cancelRequested) {
                  const healedState = await threads.get(input.threadId);
                  const recompiled = compileWireTranscript(healedState, {
                    systemPrompt: STATIC_SYSTEM_PROMPT,
                    modelCompat,
                  });
                  agent.state.messages = recompiled.messages;
                  shouldRun = true;
                }
              } catch {
                shouldRun = false;
              } finally {
                if (entry.retryAc === ac) entry.retryAc = null;
                liveStream.setRetryStatus(input.threadId, null);
              }
            } else if (lastAssistant && !overflowRecovered) {
              const overflow = isContextOverflow(lastAssistant, piModel.contextWindow);
              const recLength = isRecoverableLength(lastAssistant, piModel.maxTokens);
              if ((overflow || recLength) && lastAssistant.stopReason !== "stop") {
                overflowRecovered = true;
                const failedEventId = entry.assistantEventIdByMsg.get(lastAssistant);
                if (failedEventId) {
                  await threads.append(input.threadId, {
                    type: "context.edited",
                    targetEventId: failedEventId,
                    replacement: null,
                    reason: "overflow_retry",
                  });
                }
                const compactRes = await compactThread(input.threadId, "overflow");
                if (compactRes.compacted && !entry.cancelRequested) {
                  const freshSt = await threads.get(input.threadId);
                  const recompiled = compileWireTranscript(freshSt, {
                    systemPrompt: STATIC_SYSTEM_PROMPT,
                    modelCompat,
                  });
                  agent.state.messages = recompiled.messages;
                  shouldRun = true;
                }
              }
            }
          }

          await persistChain.catch(() => {});
          const latestState = await threads.get(input.threadId);
          const hasWaitingRequest = latestState.requests.some(
            (r) => r.status === "pending" && r.responseCapability === "message",
          );
          const outcome = summarizeCompletion(agent.state.messages);
          finalSummary = outcome.summary;
          finalError = outcome.error;

          if (entry.cancelRequested) {
            terminalStatus = "cancelled";
            finalError = entry.cancelReason ?? "Cancelled";
          } else if (entry.requestedWaitStatus || hasWaitingRequest) {
            terminalStatus = "waiting";
            finalError = null;
          } else if (!outcome.stoppedCleanly) {
            terminalStatus = "failed";
            liveStream.setErrorMessage(input.threadId, finalError);
          } else {
            terminalStatus = "completed";
          }
        } catch (err) {
          terminalStatus = entry.cancelRequested ? "cancelled" : "failed";
          finalError =
            entry.cancelReason ?? (err instanceof Error ? err.message : String(err));
          liveStream.setErrorMessage(input.threadId, finalError);
        } finally {
          unsub();
          liveStream.endRun(input.threadId);
          try {
            if (terminalStatus === "waiting") {
              await threads.append(input.threadId, {
                type: "run.transition",
                runId,
                status: "waiting",
                trigger: input.trigger,
              });
            } else if (terminalStatus === "completed") {
              await threads.append(input.threadId, {
                type: "run.transition",
                runId,
                status: "completed",
                trigger: input.trigger,
                ...(finalSummary ? { summary: finalSummary } : {}),
              });
            } else if (terminalStatus === "failed") {
              await threads.append(input.threadId, {
                type: "run.transition",
                runId,
                status: "failed",
                trigger: input.trigger,
                ...(finalSummary ? { summary: finalSummary } : {}),
                error: finalError ?? "Assistant run failed",
              });
            } else {
              await threads.append(input.threadId, {
                type: "run.transition",
                runId,
                status: terminalStatus,
                trigger: input.trigger,
                ...(finalSummary ? { summary: finalSummary } : {}),
                ...(finalError ? { error: finalError } : {}),
              });
            }
          } catch {
            // Thread may have been deleted while active
          }

          let nextQueuedItem: QueuedInputItem | undefined;
          await withThreadControlLock(input.threadId, async () => {
            if (running.get(input.threadId)?.runId === runId) {
              running.delete(input.threadId);
            }
            if (!disposed && terminalStatus === "completed") {
              try {
                const afterSt = await threads.get(input.threadId);
                if (!afterSt.queue.held && afterSt.queue.items.length > 0) {
                  const [nextItem, ...rest] = afterSt.queue.items;
                  await persistQueueUpdate(input.threadId, rest, false);
                  nextQueuedItem = nextItem;
                }
              } catch {
                // Ignore teardown
              }
            }
          });

          resolveCompletion({
            status: terminalStatus,
            summary: finalSummary,
            error: finalError,
          });

          // Drain durable un-held queue automatically upon clean completion
          if (nextQueuedItem && !disposed) {
            void startOrSteerRun({
              threadId: input.threadId,
              trigger: nextQueuedItem.trigger ?? "user",
              promptText: nextQueuedItem.text,
              attachments: nextQueuedItem.attachments,
              images: nextQueuedItem.images,
              source: nextQueuedItem.source ?? "human",
              ...(nextQueuedItem.meta ? { meta: nextQueuedItem.meta } : {}),
            }).catch((err) => {
              bus.emit("ui:notify", {
                level: "error",
                message: err instanceof Error ? err.message : String(err),
                ...(isSpaceKernelError(err)
                  ? { data: { errorCode: err.code } }
                  : {}),
              });
            });
          }
        }
      })();

            return {
              result: {
                threadId: input.threadId,
                runId,
                status: "running",
                delivery: mode === "restart" ? "restarted" : "started",
                completionPromise,
              },
            };
          },
        );
        if ("restartTarget" in step) {
          await abortRun(input.threadId, "Restarted");
          await step.restartTarget.completionPromise.catch(() => {});
          continue;
        }
        return step.result;
      }
    };

    const retryErroredMessage: AgentLoopService["retryErroredMessage"] = async (
      threadId,
      failedEventId,
    ) => {
      if (running.has(threadId)) return;
      const state = await threads.get(threadId);
      let targetId = failedEventId;
      if (!targetId) {
        for (let i = state.wireEvents.length - 1; i >= 0; i -= 1) {
          const ev = state.wireEvents[i]!;
          if (state.editsByTargetId[ev.id] === null) continue;
          if (ev.type === "item.assistant") {
            targetId = ev.id;
            break;
          }
        }
      }
      if (targetId) {
        await threads.append(threadId, {
          type: "context.edited",
          targetEventId: targetId,
          replacement: null,
          reason: "user_retry",
        });
      }
      await startOrSteerRun({ threadId, trigger: "user", continueOnly: true });
    };

    // Built-in core slash commands registered uniformly via ToolRegistry
    const commandDisposers: Array<() => void> = [
      tools.registerCommand({
        name: "/new",
        usage: "/new",
        description: "Start a fresh conversation",
        pluginId: "core:agentLoop",
        handler: () => {
          kernel.optional(TOKENS.uiBridge)?.startNewChat();
        },
      }),
      tools.registerCommand({
        name: "/clear",
        usage: "/clear",
        description: "Start a fresh conversation",
        pluginId: "core:agentLoop",
        handler: () => {
          kernel.optional(TOKENS.uiBridge)?.startNewChat();
        },
      }),
      tools.registerCommand({
        name: "/compact",
        usage: "/compact [focus]",
        description: "Summarize older turns to free context window",
        pluginId: "core:agentLoop",
        handler: async (args, { threadId }) => {
          const res = await compactThread(threadId, "manual", args);
          bus.emit("ui:notify", {
            code: res.compacted
              ? "cmd.compact.done"
              : res.reason === "nothing_to_compact"
                ? "cmd.compact.nothing"
                : "cmd.compact.failed",
            data: res.compacted ? {} : { reason: res.reason },
            message: res.compacted
              ? "Context compacted into a clean summary checkpoint."
              : res.reason || "Nothing to compact yet.",
            level: res.compacted ? "info" : "warn",
          });
        },
      }),
      tools.registerCommand({
        name: "/stop",
        usage: "/stop",
        description: "Abort the currently running turn (preserves held queue)",
        pluginId: "core:agentLoop",
        handler: async (_args, { threadId }) => {
          const aborted = await abortRun(threadId, "Stopped by user command");
          bus.emit("ui:notify", {
            code: aborted ? "cmd.stop.aborted" : "cmd.stop.idle",
            message: aborted ? "Stopped the active run." : "No active run to stop.",
            level: "info",
          });
        },
      }),
      tools.registerCommand({
        name: "/think",
        usage: "/think [off|minimal|low|medium|high]",
        description: "Cycle or set model reasoning effort",
        pluginId: "core:agentLoop",
        handler: async (args, { threadId }) => {
          const norm = args.trim().toLowerCase() as AgentThinkingLevel;
          const st = await threads.get(threadId);
          const cur = st.thinkingLevel ?? config.getThinkingLevel();
          const next = THINKING_CYCLE.includes(norm)
            ? norm
            : THINKING_CYCLE[(THINKING_CYCLE.indexOf(cur) + 1) % THINKING_CYCLE.length]!;
          await threads.patchMeta(threadId, { thinkingLevel: next });
          config.setThinkingLevel(next);
          bus.emit("ui:notify", {
            code: "cmd.think.changed",
            data: { level: next },
            message: `Thinking level set to "${next}".`,
            level: "info",
          });
        },
      }),
      tools.registerCommand({
        name: "/auto",
        usage: "/auto [read-only|ask|auto]",
        description: "Set runtime permission mode for this thread",
        pluginId: "core:agentLoop",
        handler: async (args, { threadId }) => {
          const norm = args.trim().toLowerCase();
          const cur = (await threads.get(threadId)).policy.runtimeMode;
          const next =
            norm === "read-only" || norm === "readonly" || norm === "ro"
              ? "read-only"
              : norm === "ask" || norm === "approval-required" || norm === "off"
                ? "approval-required"
                : norm === "auto" || norm === "on"
                  ? "auto"
                  : cur === "auto"
                    ? "approval-required"
                    : "auto";
          await permissions.stagePolicyChange(threadId, { runtimeMode: next }, { immediate: true });
          bus.emit("ui:notify", {
            code: "cmd.auto.changed",
            data: { mode: next },
            message:
              next === "read-only"
                ? "Read-only mode active for this thread."
                : next === "auto"
                  ? "Auto-approve enabled for this thread."
                  : "Manual confirmation enabled before edits & shell commands.",
            level: "info",
          });
        },
      }),
    ];

    const service: AgentLoopService = {
      startOrSteerRun,
      abortRun,
      cancelRetry,
      cancelCompacting,
      compactThread,
      retryErroredMessage,

      async toggleQueueKind(threadId, promptId) {
        await withThreadControlLock(threadId, async () => {
          const st = await threads.get(threadId);
          const next = st.queue.items.map((q) =>
            q.id === promptId
              ? { ...q, kind: (q.kind === "steer" ? "followUp" : "steer") as "steer" | "followUp" }
              : q,
          );
          await persistQueueUpdate(threadId, next, st.queue.held);
        });
      },

      async removeQueuedPrompt(threadId, promptId) {
        await withThreadControlLock(threadId, async () => {
          const st = await threads.get(threadId);
          const next = st.queue.items.filter((q) => q.id !== promptId);
          await persistQueueUpdate(
            threadId,
            next,
            next.length === 0 ? false : st.queue.held,
          );
        });
      },

      async popQueuedPromptForEdit(threadId, promptId) {
        return await withThreadControlLock(threadId, async () => {
          const st = await threads.get(threadId);
          const hit = st.queue.items.find((q) => q.id === promptId);
          if (!hit) return null;
          const next = st.queue.items.filter((q) => q.id !== promptId);
          await persistQueueUpdate(
            threadId,
            next,
            next.length === 0 ? false : st.queue.held,
          );
          return hit.text;
        });
      },

      async updateQueuedPrompt(threadId, promptId, patch) {
        await withThreadControlLock(threadId, async () => {
          const st = await threads.get(threadId);
          const next = st.queue.items.map((q) =>
            q.id === promptId
              ? {
                  ...q,
                  ...(patch.text !== undefined ? { text: patch.text } : {}),
                  ...(patch.kind !== undefined ? { kind: patch.kind } : {}),
                }
              : q,
          );
          await persistQueueUpdate(threadId, next, st.queue.held);
        });
      },

      async moveQueuedPrompt(threadId, promptId, direction) {
        await withThreadControlLock(threadId, async () => {
          const st = await threads.get(threadId);
          const idx = st.queue.items.findIndex((q) => q.id === promptId);
          if (idx < 0) return;
          const swapWith = direction === "up" ? idx - 1 : idx + 1;
          if (swapWith < 0 || swapWith >= st.queue.items.length) return;
          const next = [...st.queue.items];
          const tmp = next[idx]!;
          next[idx] = next[swapWith]!;
          next[swapWith] = tmp;
          await persistQueueUpdate(threadId, next, st.queue.held);
        });
      },

      async promoteQueuedToSteer(threadId, promptId) {
        const toStart = await withThreadControlLock(
          threadId,
          async (): Promise<QueuedInputItem | null> => {
            const st = await threads.get(threadId);
            const idx = st.queue.items.findIndex((q) => q.id === promptId);
            if (idx < 0) return null;
            const target = st.queue.items[idx]!;
            const rest = st.queue.items.filter((q) => q.id !== promptId);
            if (running.has(threadId)) {
              await persistQueueUpdate(
                threadId,
                [{ ...target, kind: "steer" }, ...rest],
                false,
              );
              return null;
            }
            await persistQueueUpdate(threadId, rest, false);
            return target;
          },
        );
        if (toStart) {
          await startOrSteerRun({
            threadId,
            trigger: toStart.trigger ?? "user",
            promptText: toStart.text,
            attachments: toStart.attachments,
            images: toStart.images,
            source: toStart.source ?? "human",
            ...(toStart.meta ? { meta: toStart.meta } : {}),
            mode: "auto",
          });
        }
      },

      async resumeHeldQueue(threadId) {
        const toStart = await withThreadControlLock(
          threadId,
          async (): Promise<QueuedInputItem | null> => {
            const st = await threads.get(threadId);
            if (st.queue.items.length === 0) {
              if (st.queue.held) await persistQueueUpdate(threadId, [], false);
              return null;
            }
            if (running.has(threadId)) {
              await persistQueueUpdate(threadId, st.queue.items, false);
              return null;
            }
            const [first, ...rest] = st.queue.items;
            await persistQueueUpdate(threadId, rest, false);
            return first ?? null;
          },
        );
        if (toStart) {
          await startOrSteerRun({
            threadId,
            trigger: toStart.trigger ?? "user",
            promptText: toStart.text,
            attachments: toStart.attachments,
            images: toStart.images,
            source: toStart.source ?? "human",
            ...(toStart.meta ? { meta: toStart.meta } : {}),
          });
        }
      },

      async clearQueue(threadId) {
        await withThreadControlLock(threadId, async () => {
          await persistQueueUpdate(threadId, [], false);
        });
      },

      getRunningThreadIds: () => Array.from(running.keys()),

      getRuntimeStatuses() {
        const map = new Map<string, ThreadStatus>();
        for (const id of running.keys()) map.set(id, "running");
        return map;
      },

      async waitForRun(threadId, timeoutMs = 45_000) {
        const entry = running.get(threadId);
        if (!entry) return { timedOut: false };
        let timer: ReturnType<typeof setTimeout> | null = null;
        try {
          return await Promise.race([
            entry.completionPromise.then(() => ({ timedOut: false })),
            new Promise<{ timedOut: boolean }>((resolve) => {
              timer = setTimeout(() => resolve({ timedOut: true }), timeoutMs);
            }),
          ]);
        } finally {
          if (timer) clearTimeout(timer);
        }
      },
    };

    kernel.provide(TOKENS.agentLoop, service);

    return () => {
      disposed = true;
      offDirty();
      offThreadDelete();
      for (const disposeCmd of commandDisposers) disposeCmd();
      for (const id of Array.from(running.keys())) {
        void abortRun(id, "Kernel disposed");
      }
      for (const ac of compactingControllers.values()) ac.abort();
      compactingControllers.clear();
      compactingThreads.clear();
    };
  },
};
