import type { ImageContent } from "@earendil-works/pi-ai";
import { compile as compileJsonSchema, type JsonSchema } from "@earendil-works/pi-schema";
import type {
  ActiveThreadRunStatus,
  AgentThinkingLevel,
  AttachmentRef,
  DelegationDeliveredVia,
  DelegationRecord,
  DelegationTransitionEvent,
  DelegationWorkState,
  InteractionMode,
  NewThreadEvent,
  RuntimeMode,
  RuntimeRequestRecord,
  RuntimeRequestResolution,
  ThreadEvent,
  ThreadPolicy,
  ThreadRunStatus,
  ThreadState,
  ThreadStatus,
  UserItemSource,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { truncateUtf8BytesSafe } from "../../runtime/spillPolicy.ts";
import { findDanglingToolCalls } from "../../runtime/wireCompiler.ts";
import {
  assertAgentPolicyTransition,
  assertCanDriveThread,
  assertChildPolicy,
  assertPeerCreatePolicy,
  type CallerAuthority,
} from "../../domain/policy.ts";
import { generateUuid } from "../../utils/id.ts";
import type { StartRunResult } from "./agentLoopPlugin.ts";
import { extractTimelineItemText } from "./threadStorePlugin.ts";

export const RUNNING_TASK_NEXT =
  "Completion wakes this thread. Do not poll task_status in a loop. Continue other work, call thread_wait to block for results now, or end your turn to receive completion automatically.";

const DEFAULT_MAX_CONCURRENT_BACKGROUND = 4;
const SIDE_CHAT_MAX_SEED_BYTES = 8 * 1024;

export interface DelegateTaskInput {
  task: string;
  title?: string;
  runtimeMode?: RuntimeMode;
  interactionMode?: InteractionMode;
  maxDelegationDepth?: number;
  providerId?: string;
  model?: string;
  thinkingLevel?: AgentThinkingLevel;
  mode?: "async" | "wait";
  timeoutMs?: number;
  outputSchema?: Record<string, unknown>;
}

export interface DelegateTaskResult {
  taskId: string;
  childThreadId: string;
  title: string;
  policy: ThreadPolicy;
  providerId: string | null;
  model: string | null;
  status: ThreadRunStatus;
  workState: DelegationWorkState;
  hasPendingRequest?: boolean;
  structuredOutput?: unknown;
  summary: string | null;
  error: string | null;
  waitTimedOut: boolean;
  next?: string;
}

export interface SendUserInput {
  text: string;
  attachments?: AttachmentRef[];
  images?: ImageContent[];
  source?: UserItemSource;
  meta?: Record<string, unknown>;
  mode?: "auto" | "queue" | "steer" | "restart";
  freshContext?: boolean;
  providerId?: string;
  model?: string;
  thinkingLevel?: AgentThinkingLevel;
}

export interface SendToThreadInput {
  threadId: string;
  message: string;
  source?: UserItemSource;
  meta?: Record<string, unknown>;
  mode?: "auto" | "queue" | "steer" | "restart";
  freshContext?: boolean;
}

export interface ForkThreadInput {
  sourceThreadId: string;
  cutoffEventId?: string | null;
  title?: string;
  createdBy?: "user" | "agent";
}

export interface SideChatInput {
  parentThreadId: string;
  title?: string;
  prompt?: string;
}

export interface OrganizeThreadInput {
  threadId?: string;
  title?: string;
  pinned?: boolean;
  archived?: boolean;
  settled?: boolean;
  runtimeMode?: RuntimeMode;
  interactionMode?: InteractionMode;
}

export interface MergeBackThreadInput {
  sourceThreadId?: string;
  targetThreadId: string;
  summary?: string;
}

export type InterruptThreadStatus =
  | "interrupt_requested"
  | "no_active_run"
  | Exclude<ThreadStatus, "idle" | "running">;

export interface DelegationService {
  sendUserMessage(
    threadId: string,
    input: SendUserInput,
  ): Promise<{
    threadId: string;
    runId: string;
    delivery: StartRunResult["delivery"] | "handled";
  }>;
  resumeFromRequest(
    threadId: string,
    request: RuntimeRequestRecord,
    resolution: RuntimeRequestResolution,
  ): Promise<{ threadId: string; runId: string; delivery: StartRunResult["delivery"] }>;
  sendToThread(
    callerThreadId: string,
    input: SendToThreadInput,
  ): Promise<{
    threadId: string;
    runId: string;
    taskId?: string;
    delivery: StartRunResult["delivery"];
    status: ThreadStatus;
  }>;
  delegateTask(callerThreadId: string, input: DelegateTaskInput): Promise<DelegateTaskResult>;
  taskStatus(callerThreadId: string, taskId: string): Promise<DelegateTaskResult>;
  cancelTask(
    callerThreadId: string,
    taskId: string,
    reason?: string,
  ): Promise<{ taskId: string; childThreadId: string; status: "cancelled" }>;
  createThread(
    opts: {
      title?: string;
      message?: string;
      runtimeMode?: RuntimeMode;
      interactionMode?: InteractionMode;
      maxDelegationDepth?: number;
      providerId?: string;
      model?: string;
      thinkingLevel?: AgentThinkingLevel;
    },
    authority: CallerAuthority,
  ): Promise<ThreadState & { runId: string | null }>;
  createSideChat(input: SideChatInput, authority: CallerAuthority): Promise<ThreadState>;
  forkThread(opts: ForkThreadInput, authority: CallerAuthority): Promise<ThreadState>;
  waitForThread(
    callerThreadId: string,
    opts: { threadId: string; timeoutMs?: number; untilDelegatedWorkSettled?: boolean },
  ): Promise<{
    threadId: string;
    status: ThreadStatus;
    timedOut: boolean;
    summary: string | null;
    error: string | null;
    next?: string;
  }>;
  interruptThread(
    opts: {
      threadId: string;
      stop?: boolean;
      reason?: string;
    },
    authority: CallerAuthority,
  ): Promise<{ threadId: string; status: InterruptThreadStatus }>;
  organizeThread(input: OrganizeThreadInput, authority: CallerAuthority): Promise<ThreadState>;
  mergeBackThread(
    input: MergeBackThreadInput,
    authority: CallerAuthority,
  ): Promise<{ mergedInto: string; fromThreadId: string; ok: true }>;
  acknowledgeChildRead(
    callerThreadId: string,
    targetThreadId: string,
    via: "read" | "wait",
  ): Promise<void>;
}

function deriveDelegatedTitle(task: string, explicit?: string): string {
  const clean = explicit?.trim();
  if (clean) return clean;
  const single = task.replace(/\s+/g, " ").trim();
  return single.length <= 44 ? single || "Delegated task" : `${single.slice(0, 41)}…`;
}

export function validateStructuredOutput(
  rawText: string | null,
  schema: Record<string, unknown>,
): { ok: true; data: unknown } | { ok: false; error: string } {
  if (!rawText) {
    return { ok: false, error: "Structured output missing (empty response)." };
  }
  const jsonMatch = rawText.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (jsonMatch?.[1] ?? rawText).trim();
  let parsed: unknown;
  try {
    parsed = JSON.parse(candidate);
  } catch (err) {
    return {
      ok: false,
      error: `Delegated output was not valid JSON matching outputSchema: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  try {
    const validator = compileJsonSchema(schema as JsonSchema, { unresolvedRefs: "reject" });
    const result = validator.validate(parsed);
    if (!result.ok) {
      const detail = result.errors
        .map((e) => `${e.path || "$"}: ${e.message}`)
        .join("; ");
      return { ok: false, error: detail || "Output did not match outputSchema." };
    }
    return { ok: true, data: result.value };
  } catch (err) {
    return {
      ok: false,
      error: `Invalid outputSchema: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

function buildRequestResumeMessage(
  req: RuntimeRequestRecord,
  resolution: RuntimeRequestResolution,
): string {
  if (req.kind === "user_input") {
    const answers = resolution.decision === "answered" ? resolution.answers : {};
    const lines = ["User responded to your questions:"];
    for (const [qid, vals] of Object.entries(answers)) {
      lines.push(`- ${qid}: ${vals.join(", ") || "(empty)"}`);
    }
    if (resolution.feedback) lines.push(`Note: ${resolution.feedback}`);
    return lines.join("\n");
  }
  if (req.kind === "plan_approval") {
    if (resolution.decision === "approve_plan") {
      return `User approved plan "${req.payload.title}" (${req.payload.path}). Execution mode is now default; proceed with implementation.`;
    }
    return `User requested revision of plan "${req.payload.title}" (${req.payload.path})${resolution.feedback ? `: ${resolution.feedback}` : "."}`;
  }
  return `Request ${req.requestId} resolved with decision "${resolution.decision}"${resolution.feedback ? `: ${resolution.feedback}` : "."}`;
}

type DelegationTransitionInput =
  DelegationTransitionEvent extends infer E
    ? E extends DelegationTransitionEvent
      ? Omit<E, "id" | "ts">
      : never
    : never;

function buildDeliveredDelegationTransition(
  rec: DelegationRecord,
  via: DelegationDeliveredVia,
): DelegationTransitionInput {
  const base = {
    type: "delegation.transition" as const,
    taskId: rec.taskId,
    childThreadId: rec.childThreadId,
    title: rec.title,
    policy: rec.policy,
    task: rec.task,
    mode: rec.mode,
    hasPendingRequest: rec.hasPendingRequest,
    ...(rec.outputSchema ? { outputSchema: rec.outputSchema } : {}),
    delivered: true as const,
    deliveredVia: via,
  };
  if (rec.status === "queued") {
    return { ...base, status: "queued", workState: rec.workState };
  }
  if (rec.status === "running") {
    return { ...base, status: "running", workState: rec.workState };
  }
  if (rec.status === "waiting") {
    return { ...base, status: "waiting", workState: rec.workState };
  }
  if (rec.status === "completed") {
    return {
      ...base,
      status: "completed",
      workState: "result_available",
      ...(rec.summary ? { summary: rec.summary } : {}),
      ...(rec.structuredOutput !== undefined
        ? { structuredOutput: rec.structuredOutput }
        : {}),
    };
  }
  if (rec.status === "failed") {
    return {
      ...base,
      status: "failed",
      workState: "result_available",
      ...(rec.summary ? { summary: rec.summary } : {}),
      error: rec.error,
    };
  }
  if (rec.status === "cancelled") {
    return {
      ...base,
      status: "cancelled",
      workState: "result_available",
      ...(rec.summary ? { summary: rec.summary } : {}),
      ...(rec.error ? { error: rec.error } : {}),
    };
  }
  return {
    ...base,
    status: "interrupted",
    workState: "result_available",
    ...(rec.summary ? { summary: rec.summary } : {}),
    ...(rec.error ? { error: rec.error } : {}),
  };
}

export function createDelegationPlugin(
  maxConcurrentBackground = DEFAULT_MAX_CONCURRENT_BACKGROUND,
): Plugin {
  return {
    id: "core:delegation",
    name: "Thread Lifecycle, Delegation, SideChat & Wake Plugin",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const config = kernel.require(TOKENS.config);
      const threads = kernel.require(TOKENS.threads);
      const agentLoop = kernel.require(TOKENS.agentLoop);

      const trackedRuns = new Map<
        string,
        { parentThreadId: string; taskId: string; childThreadId: string }
      >();
      const cancelledTaskIds = new Set<string>();
      const activeWaiters = new Map<string, number>();
      let disposed = false;

      const incWaiter = (tid: string) =>
        activeWaiters.set(tid, (activeWaiters.get(tid) ?? 0) + 1);
      const decWaiter = (tid: string) => {
        const next = (activeWaiters.get(tid) ?? 0) - 1;
        if (next <= 0) activeWaiters.delete(tid);
        else activeWaiters.set(tid, next);
      };

      const activeBackgroundCount = () => {
        let count = 0;
        const live = new Set(agentLoop.getRunningThreadIds());
        for (const t of trackedRuns.values()) {
          if (live.has(t.childThreadId)) count += 1;
        }
        return count;
      };

      const computeWorkState = (
        status: ThreadRunStatus,
        childState?: ThreadState,
      ): DelegationWorkState => {
        if (status === "completed" || status === "failed" || status === "cancelled" || status === "interrupted") {
          return "result_available";
        }
        if (
          status === "waiting" ||
          childState?.delegations.some(
            (d) => d.status === "running" || d.status === "waiting",
          )
        ) {
          return "waiting_for_children";
        }
        return "working";
      };

      const markDelivered = async (
        parentThreadId: string,
        childThreadId: string,
        via: DelegationDeliveredVia,
        taskId?: string,
      ) => {
        try {
          const parent = await threads.get(parentThreadId);
          const rec = parent.delegations.find((d) =>
            taskId ? d.taskId === taskId : d.childThreadId === childThreadId,
          );
          if (!rec || rec.delivered) return;
          await threads.append(
            parentThreadId,
            buildDeliveredDelegationTransition(rec, via),
          );
        } catch {
          // Parent might be deleted
        }
      };

      const sendToThread = async (
        callerThreadId: string,
        input: SendToThreadInput,
      ): Promise<{
        threadId: string;
        runId: string;
        taskId?: string;
        delivery: StartRunResult["delivery"];
        status: ThreadStatus;
      }> => {
        const caller = await threads.get(callerThreadId);
        const target = await threads.get(input.threadId);
        assertCanDriveThread(caller.policy, target.policy);
        const msg = input.message.trim();
        if (!msg) throw new Error("sendToThread requires a non-empty message.");

        const res = await agentLoop.startOrSteerRun({
          threadId: input.threadId,
          trigger: input.source === "wake" ? "wake" : "agent",
          promptText: msg,
          source: input.source ?? "delegation",
          meta: input.meta,
          mode: input.mode ?? "auto",
          freshContext: input.freshContext,
        });

        let taskId: string | undefined;
        if (target.origin.kind !== "root" && target.origin.parentThreadId === callerThreadId) {
          const rec = caller.delegations.find((d) => d.childThreadId === input.threadId);
          if (rec) {
            taskId = rec.taskId;
            trackedRuns.set(res.runId, {
              parentThreadId: callerThreadId,
              taskId: rec.taskId,
              childThreadId: input.threadId,
            });
            await threads.append(callerThreadId, {
              type: "delegation.transition",
              taskId: rec.taskId,
              childThreadId: input.threadId,
              title: rec.title,
              policy: rec.policy,
              task: rec.task,
              mode: rec.mode,
              status: "running",
              workState: "working",
              hasPendingRequest: false,
              delivered: false,
            });
          }
        }
        return {
          threadId: input.threadId,
          runId: res.runId,
          ...(taskId ? { taskId } : {}),
          delivery: res.delivery,
          status: res.status,
        };
      };

      const stopDescendantsAndSelf = async (threadId: string, reason?: string) => {
        await agentLoop.abortRun(threadId, reason || "Cancelled");
        try {
          const state = await threads.get(threadId);
          for (const d of state.delegations) {
            if (
              d.status === "running" ||
              d.status === "waiting" ||
              agentLoop.getRunningThreadIds().includes(d.childThreadId)
            ) {
              cancelledTaskIds.add(d.taskId);
              await markDelivered(threadId, d.childThreadId, "cancel", d.taskId);
              await stopDescendantsAndSelf(d.childThreadId, reason);
            }
          }
        } catch {
          // Ignore missing thread
        }
      };

      const handledTerminalRuns = new Set<string>();

      const unsubThread = bus.on("thread:changed", (ev) => {
        if (disposed) return;
        const { threadId } = ev;
        if (ev.kind === "deleted") {
          activeWaiters.delete(threadId);
          for (const [runId, tracked] of Array.from(trackedRuns.entries())) {
            if (tracked.childThreadId === threadId || tracked.parentThreadId === threadId) {
              trackedRuns.delete(runId);
            }
          }
          return;
        }
        const { state } = ev;

        const matchingTracked = Array.from(trackedRuns.entries()).filter(
          ([, v]) => v.childThreadId === threadId,
        );
        if (matchingTracked.length === 0) return;

        for (const [runId, tracked] of matchingTracked) {
          const runRec = state.runs.find((r) => r.runId === runId);
          if (!runRec) continue;

          // Propagate live waiting / pending request state immediately to parent
          if (
            runRec.status === "waiting" ||
            ((runRec.status === "running" || runRec.status === "queued") &&
              state.hasPendingRequest)
          ) {
            const activeStatus: ActiveThreadRunStatus = runRec.status;
            void (async () => {
              const parent = await threads.get(tracked.parentThreadId).catch(() => null);
              const rec = parent?.delegations.find((d) => d.taskId === tracked.taskId);
              if (!rec) return;
              const computedWork = computeWorkState(activeStatus, state);
              const activeWork: "working" | "waiting_for_children" =
                computedWork === "waiting_for_children"
                  ? "waiting_for_children"
                  : "working";
              if (
                rec.status !== activeStatus ||
                rec.workState !== activeWork ||
                Boolean(rec.hasPendingRequest) !== state.hasPendingRequest
              ) {
                const activeCommon = {
                  type: "delegation.transition" as const,
                  taskId: rec.taskId,
                  childThreadId: tracked.childThreadId,
                  title: rec.title,
                  policy: rec.policy,
                  task: rec.task,
                  mode: rec.mode,
                  workState: activeWork,
                  hasPendingRequest: state.hasPendingRequest,
                };
                if (activeStatus === "queued") {
                  await threads.append(tracked.parentThreadId, {
                    ...activeCommon,
                    status: "queued",
                  });
                } else if (activeStatus === "running") {
                  await threads.append(tracked.parentThreadId, {
                    ...activeCommon,
                    status: "running",
                  });
                } else {
                  await threads.append(tracked.parentThreadId, {
                    ...activeCommon,
                    status: "waiting",
                  });
                }
              }
            })();
            continue;
          }

          if (runRec.status === "running" || runRec.status === "queued") {
            continue;
          }
          if (handledTerminalRuns.has(runId)) continue;
          handledTerminalRuns.add(runId);
          trackedRuns.delete(runId);

          const terminalRun = runRec;
          void (async () => {
            const parentBefore = await threads.get(tracked.parentThreadId).catch(() => null);
            const existingRec = parentBefore?.delegations.find(
              (d) => d.taskId === tracked.taskId,
            );
            if (!existingRec) return;

            const summary = terminalRun.summary;
            let error: string | null = terminalRun.error;
            let structuredOutput: unknown = undefined;
            let finalStatus: "completed" | "failed" | "cancelled" | "interrupted" =
              terminalRun.status;

            if (existingRec.outputSchema && terminalRun.status === "completed") {
              const valRes = validateStructuredOutput(summary, existingRec.outputSchema);
              if (valRes.ok) {
                structuredOutput = valRes.data;
              } else {
                finalStatus = "failed";
                error = valRes.error;
              }
            }

            const common = {
              type: "delegation.transition" as const,
              taskId: tracked.taskId,
              childThreadId: tracked.childThreadId,
              title: existingRec.title,
              policy: existingRec.policy,
              task: existingRec.task,
              mode: existingRec.mode,
              workState: "result_available" as const,
              hasPendingRequest: false,
            };
            if (finalStatus === "completed") {
              await threads.append(tracked.parentThreadId, {
                ...common,
                status: "completed",
                ...(summary ? { summary } : {}),
                ...(structuredOutput !== undefined ? { structuredOutput } : {}),
              });
            } else if (finalStatus === "failed") {
              await threads.append(tracked.parentThreadId, {
                ...common,
                status: "failed",
                ...(summary ? { summary } : {}),
                error: error ?? "Delegated task failed",
              });
            } else if (finalStatus === "cancelled") {
              await threads.append(tracked.parentThreadId, {
                ...common,
                status: "cancelled",
                ...(summary ? { summary } : {}),
                ...(error ? { error } : {}),
              });
            } else {
              await threads.append(tracked.parentThreadId, {
                ...common,
                status: "interrupted",
                ...(summary ? { summary } : {}),
                ...(error ? { error } : {}),
              });
            }

            await Promise.resolve();
            if (disposed || cancelledTaskIds.has(tracked.taskId)) return;
            if ((activeWaiters.get(tracked.childThreadId) ?? 0) > 0) return;
            if (finalStatus === "cancelled" || finalStatus === "interrupted") return;

            const freshParent = await threads.get(tracked.parentThreadId).catch(() => null);
            const freshRec = freshParent?.delegations.find(
              (d) => d.taskId === tracked.taskId,
            );
            if (!freshRec || freshRec.delivered) return;

            const wakeText =
              freshRec.status === "failed"
                ? `Delegated task "${freshRec.title}" (${freshRec.taskId}) failed: ${freshRec.error || "Unknown error"}`
                : `Delegated task "${freshRec.title}" (${freshRec.taskId}) completed.\n\n${freshRec.summary || "(no output)"}`;

            try {
              await agentLoop.startOrSteerRun({
                threadId: tracked.parentThreadId,
                trigger: "wake",
                promptText: wakeText,
                source: "wake",
                meta: {
                  taskId: freshRec.taskId,
                  childThreadId: freshRec.childThreadId,
                  title: freshRec.title,
                  runtimeMode: freshRec.policy.runtimeMode,
                  status: freshRec.status,
                  ...(structuredOutput !== undefined ? { structuredOutput } : {}),
                },
                mode: "queue",
              });
              await markDelivered(
                tracked.parentThreadId,
                freshRec.childThreadId,
                "wake",
                freshRec.taskId,
              );
            } catch {
              // Parent can inspect via task_status / thread_read if wake delivery fails
            }
          })();
        }
      });

      const service: DelegationService = {
        async sendUserMessage(threadId, input) {
          const text = input.text.trim();
          if (!text && (!input.images || input.images.length === 0)) {
            throw new Error("Cannot send an empty message.");
          }
          let transformedText = text;
          let transformedImages = input.images;
          const hookOuts = await bus.runHook("input", {
            threadId,
            text,
            images: input.images,
            source: input.source ?? "human",
          });
          for (const hr of hookOuts) {
            if (!hr) continue;
            if (hr.action === "handled") {
              return { threadId, runId: "", delivery: "handled" };
            }
            if (hr.action === "transform") {
              transformedText = hr.text;
              if (hr.images) transformedImages = hr.images;
            }
          }

          const res = await agentLoop.startOrSteerRun({
            threadId,
            trigger: "user",
            promptText: transformedText,
            attachments: input.attachments,
            images: transformedImages,
            source: input.source ?? "human",
            meta: input.meta,
            mode: input.mode,
            freshContext: input.freshContext,
            providerId: input.providerId,
            model: input.model,
            thinkingLevel: input.thinkingLevel,
          });
          return { threadId, runId: res.runId, delivery: res.delivery };
        },

        async resumeFromRequest(threadId, request, resolution) {
          const summaryText = buildRequestResumeMessage(request, resolution);
          const res = await agentLoop.startOrSteerRun({
            threadId,
            trigger: "request_resume",
            promptText: summaryText,
            source: "request_resume",
            meta: {
              requestId: request.requestId,
              kind: request.kind,
              resolution,
            },
            mode: "auto",
          });
          return { threadId, runId: res.runId, delivery: res.delivery };
        },

        sendToThread,

        async delegateTask(callerThreadId, input) {
          const task = input.task.trim();
          if (!task) throw new Error("delegate_task requires a non-empty task description.");
          const caller = await threads.get(callerThreadId);
          const childPolicy = assertChildPolicy(caller.policy, {
            runtimeMode: input.runtimeMode,
            interactionMode: input.interactionMode,
            maxDelegationDepth: input.maxDelegationDepth,
          });
          if (activeBackgroundCount() >= maxConcurrentBackground) {
            throw new Error(
              `Maximum concurrent background threads (${maxConcurrentBackground}) reached.`,
            );
          }
          const resolved = config.resolveTargetModel({
            providerId: input.providerId ?? caller.providerId ?? undefined,
            model: input.model ?? caller.modelId ?? undefined,
            thinkingLevel: input.thinkingLevel,
          });
          const title = deriveDelegatedTitle(task, input.title);
          const child = await threads.create({
            title,
            createdBy: "agent",
            origin: {
              kind: "subagent",
              parentThreadId: callerThreadId,
              rootThreadId: caller.origin.rootThreadId,
            },
            policy: childPolicy,
            workspaceId: caller.workspaceId,
            scratchDir: caller.scratchDir,
            providerId: resolved.provider.id,
            modelId: resolved.modelId,
            thinkingLevel: resolved.thinkingLevel,
          });

          const taskId = `task_${generateUuid()}`;
          const runId = `run_${generateUuid()}`;
          const mode = input.mode === "wait" ? "wait" : "async";

          trackedRuns.set(runId, {
            parentThreadId: callerThreadId,
            taskId,
            childThreadId: child.id,
          });

          await threads.append(callerThreadId, {
            type: "delegation.transition",
            taskId,
            childThreadId: child.id,
            title,
            policy: childPolicy,
            task,
            mode,
            status: "running",
            workState: "working",
            hasPendingRequest: false,
            ...(input.outputSchema ? { outputSchema: input.outputSchema } : {}),
            delivered: false,
            providerId: resolved.provider.id,
            modelId: resolved.modelId,
          });

          const started = await agentLoop.startOrSteerRun({
            threadId: child.id,
            runId,
            trigger: "delegation",
            promptText: task,
            source: "delegation",
            meta: {
              taskId,
              parentThreadId: callerThreadId,
              runtimeMode: childPolicy.runtimeMode,
              ...(input.outputSchema ? { outputSchema: input.outputSchema } : {}),
            },
            providerId: resolved.provider.id,
            model: resolved.modelId,
            thinkingLevel: resolved.thinkingLevel,
          });

          if (mode === "async") {
            return {
              taskId,
              childThreadId: child.id,
              title,
              policy: childPolicy,
              providerId: resolved.provider.id,
              model: resolved.modelId,
              status: "running",
              workState: "working",
              hasPendingRequest: false,
              summary: null,
              error: null,
              waitTimedOut: false,
              next: RUNNING_TASK_NEXT,
            };
          }

          const boundedMs = Math.max(1000, Math.min(120_000, input.timeoutMs ?? 45_000));
          incWaiter(child.id);
          let waitTimedOut = false;
          try {
            const w = await agentLoop.waitForRun(child.id, boundedMs);
            waitTimedOut = w.timedOut;
            if (!waitTimedOut) {
              await started.completionPromise.catch(() => {});
              await markDelivered(callerThreadId, child.id, "wait", taskId);
            }
          } finally {
            decWaiter(child.id);
          }

          const latestChild = await threads.get(child.id);
          const parentLatest = await threads.get(callerThreadId);
          const delRec = parentLatest.delegations.find((d) => d.taskId === taskId);
          const lastRun = latestChild.runs[latestChild.runs.length - 1];
          const curStatus = (delRec?.status ?? latestChild.status ?? "running") as ThreadRunStatus;
          return {
            taskId,
            childThreadId: child.id,
            title,
            policy: childPolicy,
            providerId: resolved.provider.id,
            model: resolved.modelId,
            status: curStatus,
            workState: computeWorkState(curStatus, latestChild),
            hasPendingRequest: latestChild.hasPendingRequest,
            structuredOutput: delRec?.structuredOutput,
            summary: waitTimedOut ? null : (delRec?.summary ?? lastRun?.summary ?? null),
            error: waitTimedOut ? null : (delRec?.error ?? lastRun?.error ?? null),
            waitTimedOut,
            ...(waitTimedOut ? { next: RUNNING_TASK_NEXT } : {}),
          };
        },

        async taskStatus(callerThreadId, taskId) {
          const caller = await threads.get(callerThreadId);
          const rec = caller.delegations.find((d) => d.taskId === taskId);
          if (!rec) {
            throw new Error(`Task "${taskId}" not found on thread "${callerThreadId}".`);
          }
          const child = await threads.get(rec.childThreadId).catch(() => null);
          const isRunning = agentLoop.getRunningThreadIds().includes(rec.childThreadId);
          const status = (
            isRunning
              ? "running"
              : rec.status
          ) as ThreadRunStatus;
          const workState = computeWorkState(status, child ?? undefined);
          if (workState === "result_available" && !rec.delivered) {
            await markDelivered(callerThreadId, rec.childThreadId, "status", rec.taskId);
          }
          return {
            taskId: rec.taskId,
            childThreadId: rec.childThreadId,
            title: rec.title,
            policy: rec.policy,
            providerId: rec.providerId,
            model: rec.modelId,
            status,
            workState,
            hasPendingRequest: child?.hasPendingRequest ?? rec.hasPendingRequest ?? false,
            structuredOutput: rec.structuredOutput,
            summary: rec.summary,
            error: rec.error,
            waitTimedOut: false,
            ...(workState !== "result_available" ? { next: RUNNING_TASK_NEXT } : {}),
          };
        },

        async cancelTask(callerThreadId, taskId, reason) {
          const caller = await threads.get(callerThreadId);
          const rec = caller.delegations.find((d) => d.taskId === taskId);
          if (!rec) {
            throw new Error(`Task "${taskId}" not found on thread "${callerThreadId}".`);
          }
          cancelledTaskIds.add(rec.taskId);
          await markDelivered(callerThreadId, rec.childThreadId, "cancel", rec.taskId);
          await stopDescendantsAndSelf(rec.childThreadId, reason || "Task cancelled");
          return { taskId: rec.taskId, childThreadId: rec.childThreadId, status: "cancelled" };
        },

        async createThread(opts, authority) {
          const caller =
            authority.kind === "agent" ? await threads.get(authority.threadId) : null;
          if (caller && caller.origin.kind === "subagent") {
            throw new Error("Subagent threads cannot create top-level peer threads.");
          }
          const policy = caller
            ? assertChildPolicy(caller.policy, {
                runtimeMode: opts.runtimeMode,
                interactionMode: opts.interactionMode,
                maxDelegationDepth: opts.maxDelegationDepth,
              })
            : {
                runtimeMode: opts.runtimeMode ?? ("approval-required" as RuntimeMode),
                interactionMode: opts.interactionMode ?? ("default" as InteractionMode),
                maxDelegationDepth: opts.maxDelegationDepth ?? 2,
              };
          if (caller && opts.message?.trim()) {
            const runningOthers = agentLoop
              .getRunningThreadIds()
              .filter((id) => id !== caller.id).length;
            if (Math.max(activeBackgroundCount(), runningOthers) >= maxConcurrentBackground) {
              throw new Error(
                `Maximum concurrent background threads (${maxConcurrentBackground}) reached.`,
              );
            }
          }
          const resolved = config.resolveTargetModel({
            providerId: opts.providerId ?? caller?.providerId ?? undefined,
            model: opts.model ?? caller?.modelId ?? undefined,
            thinkingLevel: opts.thinkingLevel,
          });
          const created = await threads.create({
            title: opts.title?.trim() ?? "",
            createdBy: caller ? "agent" : "user",
            policy,
            ...(caller ? { workspaceId: caller.workspaceId, scratchDir: caller.scratchDir } : {}),
            providerId: resolved.provider.id,
            modelId: resolved.modelId,
            thinkingLevel: resolved.thinkingLevel,
          });
          if (opts.message?.trim()) {
            const started = await agentLoop.startOrSteerRun({
              threadId: created.id,
              trigger: caller ? "agent" : "user",
              promptText: opts.message.trim(),
              source: caller ? "delegation" : "human",
              providerId: resolved.provider.id,
              model: resolved.modelId,
              thinkingLevel: resolved.thinkingLevel,
            });
            return { ...(await threads.get(created.id)), runId: started.runId };
          }
          return { ...created, runId: null };
        },

        async createSideChat({ parentThreadId, title, prompt }, authority) {
          const caller =
            authority.kind === "agent" ? await threads.get(authority.threadId) : null;
          const parent = await threads.get(parentThreadId);
          if (caller) {
            assertCanDriveThread(caller.policy, parent.policy);
          }
          const sidePolicy = caller
            ? assertPeerCreatePolicy(caller.policy, {
                runtimeMode: parent.policy.runtimeMode,
                interactionMode: parent.policy.interactionMode,
                maxDelegationDepth: parent.policy.maxDelegationDepth,
              })
            : {
                runtimeMode: parent.policy.runtimeMode,
                interactionMode: "default" as InteractionMode,
                maxDelegationDepth: parent.policy.maxDelegationDepth,
              };
          const recentSnippets: string[] = [];
          const tailItems = parent.timeline.slice(-12);
          for (const item of tailItems) {
            if (item.kind === "user" || item.kind === "assistant") {
              const txt = extractTimelineItemText(item).trim();
              if (txt) {
                recentSnippets.push(`[${item.kind === "user" ? "User" : "Assistant"}]: ${txt}`);
              }
            }
          }
          const rawSeed = recentSnippets.join("\n\n") || "(No recent conversation messages)";
          const header = `Side chat seeded from "${parent.title || parent.id}" (recent excerpt <= 8KB):\n\n`;
          const budget = Math.max(512, SIDE_CHAT_MAX_SEED_BYTES - header.length - 64);
          const clippedSeed = truncateUtf8BytesSafe(rawSeed, budget);
          const seedBody = `${header}${clippedSeed.text}${clippedSeed.truncated ? "\n\n[Excerpt clipped to 8KB seed budget]" : ""}`;

          const sideThread = await threads.create({
            title: title?.trim() || (parent.title ? `Side: ${parent.title}` : "Side Chat"),
            createdBy: caller ? "agent" : "user",
            origin: {
              kind: "side_chat",
              parentThreadId,
              rootThreadId: parent.origin.rootThreadId,
            },
            policy: sidePolicy,
            workspaceId: parent.workspaceId,
            scratchDir: parent.scratchDir,
            providerId: parent.providerId ?? undefined,
            modelId: parent.modelId ?? undefined,
            thinkingLevel: parent.thinkingLevel ?? undefined,
          });

          await threads.append(sideThread.id, {
            type: "item.user",
            text: prompt?.trim() ? `${seedBody}\n\n${prompt.trim()}` : seedBody,
            source: "side_chat_seed",
            meta: {
              parentThreadId,
              parentTitle: parent.title,
            },
          });

          return await threads.get(sideThread.id);
        },

        async forkThread({ sourceThreadId, cutoffEventId, title, createdBy = "user" }, authority) {
          const caller =
            authority.kind === "agent" ? await threads.get(authority.threadId) : null;
          const srcState = await threads.get(sourceThreadId);
          if (caller) {
            assertCanDriveThread(caller.policy, srcState.policy);
          }
          const effectiveActor = caller ? "agent" : createdBy;
          const forkPolicy = caller
            ? assertPeerCreatePolicy(caller.policy, {
                runtimeMode: srcState.policy.runtimeMode,
                interactionMode: srcState.policy.interactionMode,
                maxDelegationDepth: srcState.policy.maxDelegationDepth,
              })
            : {
                runtimeMode: srcState.policy.runtimeMode,
                interactionMode: srcState.policy.interactionMode,
                maxDelegationDepth:
                  effectiveActor === "user"
                    ? Math.max(2, srcState.policy.maxDelegationDepth)
                    : srcState.policy.maxDelegationDepth,
              };
          const srcEvents = await threads.getEvents(sourceThreadId);
          let endIdx = srcEvents.length - 1;
          if (cutoffEventId) {
            const foundIdx = srcEvents.findIndex((e) => e.id === cutoffEventId);
            if (foundIdx < 0) {
              throw new Error(
                `Event "${cutoffEventId}" not found in thread "${sourceThreadId}".`,
              );
            }
            endIdx = foundIdx;
          }

          const forked = await threads.create({
            title:
              title?.trim() ||
              (srcState.title ? `${srcState.title} (fork)` : "Forked thread"),
            createdBy: effectiveActor,
            origin: {
              kind: "fork",
              parentThreadId: sourceThreadId,
              rootThreadId: srcState.origin.rootThreadId,
              sourceEventId: cutoffEventId ?? null,
            },
            policy: forkPolicy,
            workspaceId: srcState.workspaceId,
            scratchDir: srcState.scratchDir,
            providerId: srcState.providerId ?? undefined,
            modelId: srcState.modelId ?? undefined,
            thinkingLevel: srcState.thinkingLevel ?? undefined,
          });

          const copyTypes = new Set<ThreadEvent["type"]>([
            "item.user",
            "item.assistant",
            "item.tool_result",
            "item.custom_message",
            "context.baseline",
            "context.section_patched",
            "tools.loadout_patched",
            "context.edited",
            "context.compacted",
          ]);
          const clonedEvents: NewThreadEvent[] = [];
          for (let i = 0; i <= endIdx; i += 1) {
            const ev = srcEvents[i]!;
            if (!copyTypes.has(ev.type)) continue;
            clonedEvents.push(ev);
          }
          if (clonedEvents.length > 0) {
            await threads.appendBatch(forked.id, clonedEvents);
          }

          // Heal any unclosed toolCalls at fork cutoff cleanly with ToolCallRecovery
          const forkedPreHeal = await threads.get(forked.id);
          const dangling = findDanglingToolCalls(forkedPreHeal);
          if (dangling.length > 0) {
            await threads.appendBatch(
              forked.id,
              dangling.map((d) => ({
                type: "item.tool_result" as const,
                recoveryKind: d.recoveryKind,
                message: {
                  role: "toolResult" as const,
                  toolCallId: d.call.id,
                  toolName: d.call.name,
                  content: [
                    {
                      type: "text" as const,
                      text: `[Recovered incomplete tool call "${d.call.name}" (${d.call.id}) at fork boundary: ${d.recoveryKind}.]`,
                    },
                  ],
                  isError: true,
                  timestamp: Date.now(),
                },
              })),
            );
          }

          return await threads.get(forked.id);
        },

        async waitForThread(
          callerThreadId,
          { threadId, timeoutMs = 45_000, untilDelegatedWorkSettled },
        ) {
          const bounded = Math.max(1000, Math.min(120_000, Math.floor(timeoutMs)));
          let timedOut = false;
          if (agentLoop.getRunningThreadIds().includes(threadId)) {
            incWaiter(threadId);
            try {
              const r = await agentLoop.waitForRun(threadId, bounded);
              if (r.timedOut) timedOut = true;
              else await markDelivered(callerThreadId, threadId, "wait");
            } finally {
              decWaiter(threadId);
            }
          }
          if (!timedOut && untilDelegatedWorkSettled) {
            const st = await threads.get(threadId);
            const activeChildren = st.delegations
              .filter((d) => agentLoop.getRunningThreadIds().includes(d.childThreadId))
              .map((d) => d.childThreadId);
            const t0 = Date.now();
            for (const cid of activeChildren) {
              const left = Math.max(100, bounded - (Date.now() - t0));
              incWaiter(cid);
              try {
                const r = await agentLoop.waitForRun(cid, left);
                if (r.timedOut) {
                  timedOut = true;
                  break;
                }
              } finally {
                decWaiter(cid);
              }
            }
          }
          const latest = await threads.get(threadId);
          const isRunning = agentLoop.getRunningThreadIds().includes(threadId);
          const lastRun = latest.runs[latest.runs.length - 1];
          return {
            threadId,
            status: isRunning ? "running" : latest.status,
            timedOut,
            summary: timedOut ? null : (lastRun?.summary ?? null),
            error: timedOut ? null : (lastRun?.error ?? null),
            ...(timedOut ? { next: RUNNING_TASK_NEXT } : {}),
          };
        },

        async interruptThread({ threadId, stop, reason }, authority) {
          const caller =
            authority.kind === "agent" ? await threads.get(authority.threadId) : null;
          if (caller) {
            const target = await threads.get(threadId);
            assertCanDriveThread(caller.policy, target.policy);
          }
          if (stop) {
            const st = await threads.get(threadId);
            for (const d of st.delegations) {
              if (
                d.status === "running" ||
                d.status === "waiting" ||
                agentLoop.getRunningThreadIds().includes(d.childThreadId)
              ) {
                cancelledTaskIds.add(d.taskId);
                await markDelivered(threadId, d.childThreadId, "cancel", d.taskId);
                await stopDescendantsAndSelf(d.childThreadId, reason);
              }
            }
          }
          const wasRunning = await agentLoop.abortRun(threadId, reason || "Interrupted");
          if (wasRunning) return { threadId, status: "interrupt_requested" };
          const st = await threads.get(threadId);
          return {
            threadId,
            status: st.status === "idle" || st.status === "running" ? "no_active_run" : st.status,
          };
        },

        async organizeThread(input, authority) {
          const caller =
            authority.kind === "agent" ? await threads.get(authority.threadId) : null;
          const tid =
            input.threadId?.trim() || (authority.kind === "agent" ? authority.threadId : "");
          if (!tid) {
            throw new Error("organizeThread requires a target threadId.");
          }
          const target = await threads.get(tid);
          let nextPolicy: ThreadPolicy | undefined;
          if (input.runtimeMode !== undefined || input.interactionMode !== undefined) {
            if (caller) {
              nextPolicy = assertAgentPolicyTransition(caller.policy, target.policy, {
                runtimeMode: input.runtimeMode,
                interactionMode: input.interactionMode,
              });
            } else {
              nextPolicy = {
                runtimeMode: input.runtimeMode ?? target.policy.runtimeMode,
                interactionMode: input.interactionMode ?? target.policy.interactionMode,
                maxDelegationDepth: target.policy.maxDelegationDepth,
              };
            }
          } else if (caller) {
            assertCanDriveThread(caller.policy, target.policy);
          }
          return await threads.patchMeta(tid, {
            ...(typeof input.title === "string"
              ? { title: input.title, titleSource: caller ? "agent" : "user" }
              : {}),
            ...(typeof input.pinned === "boolean" ? { pinned: input.pinned } : {}),
            ...(typeof input.archived === "boolean" ? { archived: input.archived } : {}),
            ...(typeof input.settled === "boolean" ? { settled: input.settled } : {}),
            ...(nextPolicy ? { policy: nextPolicy } : {}),
          });
        },

        async mergeBackThread(input, authority) {
          const caller =
            authority.kind === "agent" ? await threads.get(authority.threadId) : null;
          const sourceId =
            input.sourceThreadId?.trim() || (authority.kind === "agent" ? authority.threadId : "");
          if (!sourceId) throw new Error("mergeBackThread requires sourceThreadId.");
          const targetId = input.targetThreadId.trim();
          if (!targetId) throw new Error("merge_back requires targetThreadId.");
          const src = await threads.get(sourceId);
          const target = await threads.get(targetId);
          if (caller) {
            assertCanDriveThread(caller.policy, src.policy);
            assertCanDriveThread(caller.policy, target.policy);
          }
          let excerpt = typeof input.summary === "string" ? input.summary.trim() : "";
          if (!excerpt) {
            const lastAssistant = [...src.timeline].reverse().find((x) => x.kind === "assistant");
            excerpt = lastAssistant ? extractTimelineItemText(lastAssistant).trim() : "";
          }
          if (!excerpt) excerpt = "(no summary)";
          await threads.append(targetId, {
            type: "item.user",
            text: `Merged findings from thread "${src.title || src.id}":\n\n${excerpt}`,
            source: "merge_back",
            meta: { sourceThreadId: src.id, sourceTitle: src.title },
          });
          return { mergedInto: targetId, fromThreadId: sourceId, ok: true };
        },

        async acknowledgeChildRead(callerThreadId, targetThreadId, via) {
          await markDelivered(callerThreadId, targetThreadId, via);
        },
      };

      kernel.provide(TOKENS.delegation, service);

      return () => {
        disposed = true;
        unsubThread();
        trackedRuns.clear();
        cancelledTaskIds.clear();
        handledTerminalRuns.clear();
        activeWaiters.clear();
      };
    },
  };
}
