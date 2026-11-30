import { contentText } from "@earendil-works/pi-ai";
import { arr, bool, int, obj, oneOf, opt, str } from "@earendil-works/pi-schema";
import type {
  InteractionMode,
  RuntimeMode,
  ThreadState,
  ThreadStatus,
  ToolSpec,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { truncateUtf8BytesSafe } from "../../runtime/spillPolicy.ts";
import { utf8ByteLength } from "../../utils/truncate.ts";

export const THREAD_READ_RESULT_MAX_BYTES = 30_000;

export interface ThreadTimelineItem {
  id: string;
  position: number;
  kind:
    | "user"
    | "assistant"
    | "tool_call"
    | "tool_result"
    | "compaction"
    | "notice"
    | "custom"
    | "run"
    | "subagent"
    | "request"
    | "policy_change";
  ts: number;
  text: string;
  truncated?: boolean;
  nextTextOffset?: number | null;
  meta?: Record<string, unknown>;
}

function buildTimeline(
  state: ThreadState,
  view: "messages" | "activity",
): ThreadTimelineItem[] {
  const items: ThreadTimelineItem[] = [];
  let pos = 0;

  for (const item of state.timeline) {
    if (item.kind === "user") {
      items.push({
        id: item.id,
        position: pos++,
        kind: "user",
        ts: item.ts,
        text: item.text,
        meta: {
          source: item.source,
          ...(item.attachments?.length ? { attachments: item.attachments } : {}),
          ...(item.meta ? { meta: item.meta } : {}),
        },
      });
    } else if (item.kind === "assistant") {
      const txt = contentText(item.message.content, "").trim();
      if (txt) {
        items.push({
          id: item.id,
          position: pos++,
          kind: "assistant",
          ts: item.ts,
          text: txt,
          meta: {
            stopReason: item.message.stopReason,
            model: item.message.model,
            provider: item.message.provider,
          },
        });
      }
      if (view === "activity") {
        for (const block of item.message.content) {
          if (block.type === "toolCall") {
            items.push({
              id: `${item.id}:${block.id}`,
              position: pos++,
              kind: "tool_call",
              ts: item.ts,
              text: `${block.name}(${JSON.stringify(block.arguments ?? {})})`,
              meta: { toolCallId: block.id, toolName: block.name },
            });
          }
        }
      }
    } else if (item.kind === "tool_result" && view === "activity") {
      const txt = contentText(item.message.content, "").trim();
      items.push({
        id: item.id,
        position: pos++,
        kind: "tool_result",
        ts: item.ts,
        text: txt,
        meta: {
          toolCallId: item.message.toolCallId,
          toolName: item.message.toolName,
          isError: item.message.isError,
          ...(item.recoveryKind ? { recoveryKind: item.recoveryKind } : {}),
        },
      });
    } else if (item.kind === "custom") {
      items.push({
        id: item.id,
        position: pos++,
        kind: "custom",
        ts: item.ts,
        text: item.content,
        meta: { customType: item.customType, details: item.details },
      });
    } else if (item.kind === "compaction" && view === "activity") {
      items.push({
        id: item.id,
        position: pos++,
        kind: "compaction",
        ts: item.ts,
        text: item.summary,
        meta: { tokensBefore: item.tokensBefore, details: item.details },
      });
    } else if (item.kind === "notice" && view === "activity") {
      items.push({
        id: item.id,
        position: pos++,
        kind: "notice",
        ts: item.ts,
        text: item.summary,
        meta: { code: item.code, reason: item.reason },
      });
    }
  }

  if (view === "activity") {
    for (const del of state.delegations) {
      items.push({
        id: `del_${del.taskId}`,
        position: pos++,
        kind: "subagent",
        ts: del.updatedAt,
        text: `${del.title} [${del.status} · ${del.workState}]`,
        meta: {
          taskId: del.taskId,
          childThreadId: del.childThreadId,
          status: del.status,
          workState: del.workState,
          hasPendingRequest: del.hasPendingRequest,
        },
      });
    }
    for (const req of state.requests) {
      items.push({
        id: `req_${req.requestId}`,
        position: pos++,
        kind: "request",
        ts: req.openedAt,
        text: `${req.kind} [${req.status}]`,
        meta: {
          requestId: req.requestId,
          kind: req.kind,
          status: req.status,
          responseCapability: req.responseCapability,
        },
      });
    }
  }

  return items;
}

export function readThreadPage(
  state: ThreadState,
  opts: {
    view?: "messages" | "activity";
    afterPosition?: number;
    beforePosition?: number;
    itemId?: string;
    textOffset?: number;
    limit?: number;
    maxCharsPerItem?: number;
    maxResultBytes?: number;
  },
) {
  const view = opts.view ?? "messages";
  const all = buildTimeline(state, view);
  const limit = Math.max(1, Math.min(100, Math.floor(opts.limit ?? 25)));
  const maxChars = Math.max(200, Math.min(20_000, Math.floor(opts.maxCharsPerItem ?? 6_000)));
  const maxBytes = Math.max(
    1024,
    Math.min(THREAD_READ_RESULT_MAX_BYTES, Math.floor(opts.maxResultBytes ?? THREAD_READ_RESULT_MAX_BYTES)),
  );

  if (opts.itemId) {
    const found = all.find((x) => x.id === opts.itemId);
    if (!found) {
      return {
        threadId: state.id,
        title: state.title,
        status: state.status,
        policy: state.policy,
        origin: state.origin,
        view,
        items: [] as ThreadTimelineItem[],
        nextPosition: null,
        earlierPosition: null,
        totalItems: all.length,
        truncatedByBudget: false,
      };
    }
    const off = Math.max(0, Math.floor(opts.textOffset ?? 0));
    const slicedByChars = found.text.slice(off, off + maxChars);
    const safeBytes = truncateUtf8BytesSafe(slicedByChars, Math.max(512, maxBytes - 512));
    const slice = safeBytes.text;
    const hasMore = off + slice.length < found.text.length;
    return {
      threadId: state.id,
      title: state.title,
      status: state.status,
      policy: state.policy,
      origin: state.origin,
      view,
      items: [
        {
          ...found,
          text: slice,
          truncated: hasMore,
          nextTextOffset: hasMore ? off + slice.length : null,
        },
      ],
      nextPosition: null,
      earlierPosition: null,
      totalItems: all.length,
      truncatedByBudget: safeBytes.truncated,
    };
  }

  let selected: ThreadTimelineItem[];
  if (typeof opts.afterPosition === "number") {
    const start = Math.max(0, Math.floor(opts.afterPosition) + 1);
    selected = all.slice(start, start + limit);
  } else if (typeof opts.beforePosition === "number") {
    const end = Math.max(0, Math.min(all.length, Math.floor(opts.beforePosition)));
    selected = all.slice(Math.max(0, end - limit), end);
  } else {
    selected = all.slice(Math.max(0, all.length - limit));
  }

  const clipped: ThreadTimelineItem[] = [];
  let runningBytes = 350; // reserve envelope overhead
  let truncatedByBudget = false;
  const perItemReserve = 240;

  for (const item of selected) {
    let text = item.text;
    let truncated = false;
    let nextTextOffset: number | null = null;
    if (text.length > maxChars) {
      text = text.slice(0, maxChars);
      truncated = true;
      nextTextOffset = maxChars;
    }

    const remainingBytes = maxBytes - runningBytes - perItemReserve;
    if (remainingBytes <= 256 && clipped.length > 0) {
      truncatedByBudget = true;
      break;
    }

    const safe = truncateUtf8BytesSafe(text, Math.max(256, remainingBytes));
    if (safe.truncated) {
      text = safe.text;
      truncated = true;
      nextTextOffset = text.length;
      truncatedByBudget = true;
    }
    const cost = utf8ByteLength(text) + perItemReserve;
    runningBytes += cost;
    clipped.push({
      ...item,
      text,
      ...(truncated ? { truncated, nextTextOffset } : {}),
    });
    if (safe.truncated) break;
  }

  const firstPos = clipped[0]?.position ?? null;
  const lastPos = clipped[clipped.length - 1]?.position ?? null;
  return {
    threadId: state.id,
    title: state.title,
    status: state.status,
    policy: state.policy,
    origin: state.origin,
    view,
    items: clipped,
    nextPosition: lastPos !== null && lastPos + 1 < all.length ? lastPos : null,
    earlierPosition: firstPos !== null && firstPos > 0 ? firstPos : null,
    totalItems: all.length,
    truncatedByBudget,
  };
}

function runtimeModeSchema(desc: string) {
  return opt(oneOf(["read-only", "approval-required", "auto"], { description: desc }));
}

function interactionModeSchema(desc: string) {
  return opt(oneOf(["default", "plan"], { description: desc }));
}

function jsonText(value: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }],
    details: value as Record<string, unknown>,
  };
}

export const threadToolsPlugin: Plugin = {
  id: "tools:thread",
  name: "Thread & Delegation Agent Tools Plugin",
  setup(kernel) {
    const config = kernel.require(TOKENS.config);
    const threads = kernel.require(TOKENS.threads);
    const agentLoop = kernel.require(TOKENS.agentLoop);
    const delegation = kernel.require(TOKENS.delegation);
    const registry = kernel.require(TOKENS.tools);

    const register = (
      name: string,
      description: string,
      create: ToolSpec["create"],
      extra?: Partial<Pick<ToolSpec, "effect" | "exposure" | "readOnlyHint" | "allowSubagent">>,
    ) =>
      registry.registerTool({
        id: `tools:thread:${name}`,
        name,
        description,
        namespace: "thread",
        effect: extra?.effect ?? "control",
        exposure: extra?.exposure ?? "direct",
        readOnlyHint: extra?.readOnlyHint ?? true,
        ...(extra?.allowSubagent !== undefined ? { allowSubagent: extra.allowSubagent } : {}),
        pluginId: "tools:thread",
        create,
      });

    const disposers: Array<() => void> = [];

    disposers.push(
      register("orchestrator_capabilities", "List enabled AI providers, models, and active thread policies.", (ctx) => ({
        name: "orchestrator_capabilities",
        label: "orchestrator_capabilities",
        description:
          "List available AI providers, models, and active runtime/interaction policy limits.",
        parameters: obj({}),
        execute: async () => {
          const providers = config.getProviders();
          return jsonText({
            activeProviderId: config.getActiveProviderId(),
            activeModelId: config.getActiveModelId(),
            thinkingLevel: config.getThinkingLevel(),
            callerPolicy: ctx.policy,
            providers: providers
              .filter((p) => p.enabled)
              .map((p) => ({
                id: p.id,
                name: p.name,
                apiKind: p.apiKind,
                defaultModel: p.defaultModel,
                models: p.models,
              })),
          });
        },
      })),
    );

    disposers.push(
      register("thread_list", "List recent threads with runtime status, lineage origin, and policy.", (ctx) => ({
        name: "thread_list",
        label: "thread_list",
        description: "List threads in this workspace sorted newest first.",
        parameters: obj({
          includeSubagents: opt(bool({ description: "Include subagent threads (default true)" })),
          archived: opt(bool({ description: "Include archived threads (default false)" })),
          titleContains: opt(str({ description: "Case-insensitive title substring filter" })),
          statuses: opt(arr(str({ description: "Filter by status: idle|running|waiting|completed|failed|cancelled|interrupted" }))),
          limit: opt(int({ minimum: 1, maximum: 100 })),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const includeSubagents = params.includeSubagents !== false;
          const archived = Boolean(params.archived);
          const titleFilter =
            typeof params.titleContains === "string"
              ? params.titleContains.trim().toLowerCase()
              : "";
          const statusSet = Array.isArray(params.statuses)
            ? new Set(params.statuses.map(String))
            : null;
          const limit = Math.max(1, Math.min(100, Math.floor(Number(params.limit ?? 30))));

          const liveStatuses = agentLoop.getRuntimeStatuses();
          const all = await threads.listAll();
          const filtered = all
            .map((t) => ({
              ...t,
              status: (liveStatuses.get(t.id) ?? t.status) as ThreadStatus,
            }))
            .filter((t) => {
              if (!includeSubagents && t.origin.kind === "subagent") return false;
              if (t.archived !== archived) return false;
              if (titleFilter && !t.title.toLowerCase().includes(titleFilter)) return false;
              if (statusSet && !statusSet.has(t.status)) return false;
              return true;
            })
            .slice(0, limit);

          return jsonText({
            callerThreadId: ctx.threadId,
            threads: filtered.map((t) => ({
              id: t.id,
              title: t.title,
              status: t.status,
              origin: t.origin,
              policy: t.policy,
              hasPendingRequest: t.hasPendingRequest,
              activePlan: t.activePlan,
              updatedAt: t.updatedAt,
              messageCount: t.messageCount,
              pinned: t.pinned,
            })),
          });
        },
      }), { allowSubagent: false }),
    );

    disposers.push(
      register("thread_read", "Read messages or tool/subagent activity from a thread with strict 30KB CJK-safe byte paging.", (ctx) => ({
        name: "thread_read",
        label: "thread_read",
        description:
          "Read a thread's timeline (`messages` or `activity`). Enforces a 30KB UTF-8 byte ceiling per call with pagination cursors.",
        parameters: obj({
          threadId: str({ description: "Thread ID to read" }),
          view: opt(oneOf(["messages", "activity"])),
          afterPosition: opt(int({ description: "Return items strictly after this position" })),
          beforePosition: opt(int({ description: "Return items strictly before this position" })),
          itemId: opt(str({ description: "Read a single large item with textOffset" })),
          textOffset: opt(int({ minimum: 0 })),
          limit: opt(int({ minimum: 1, maximum: 100 })),
          maxCharsPerItem: opt(int({ minimum: 200, maximum: 20_000 })),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const targetId = String(params.threadId ?? "").trim();
          if (!targetId) throw new Error("thread_read requires threadId.");
          const state = await threads.get(targetId);
          if (ctx.originKind === "subagent" && targetId !== ctx.threadId) {
            const isOwnedChild =
              state.origin.kind !== "root" && state.origin.parentThreadId === ctx.threadId;
            if (!isOwnedChild) {
              throw new Error(
                `Subagent thread "${ctx.threadId}" is not permitted to read unrelated thread "${targetId}".`,
              );
            }
          }
          await delegation.acknowledgeChildRead(ctx.threadId, targetId, "read");
          const page = readThreadPage(state, {
            view: params.view === "activity" ? "activity" : "messages",
            afterPosition:
              typeof params.afterPosition === "number" ? params.afterPosition : undefined,
            beforePosition:
              typeof params.beforePosition === "number" ? params.beforePosition : undefined,
            itemId: typeof params.itemId === "string" ? params.itemId : undefined,
            textOffset:
              typeof params.textOffset === "number" ? params.textOffset : undefined,
            limit: typeof params.limit === "number" ? params.limit : undefined,
            maxCharsPerItem:
              typeof params.maxCharsPerItem === "number"
                ? params.maxCharsPerItem
                : undefined,
            maxResultBytes: THREAD_READ_RESULT_MAX_BYTES,
          });
          const live = agentLoop.getRuntimeStatuses().get(targetId);
          return jsonText({ ...page, status: live ?? page.status });
        },
      })),
    );

    disposers.push(
      register("thread_search", "Search threads by title or message content.", () => ({
        name: "thread_search",
        label: "thread_search",
        description: "Full-text search over thread titles and clean conversation items.",
        parameters: obj({
          query: str({ description: "Search query tokens" }),
          includeSubagents: opt(bool()),
          archived: opt(bool()),
          limit: opt(int({ minimum: 1, maximum: 50 })),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const matches = await threads.search(String(params.query ?? ""), {
            includeSubagents: Boolean(params.includeSubagents),
            archived: Boolean(params.archived),
            limit: typeof params.limit === "number" ? params.limit : 20,
          });
          return jsonText({ matches });
        },
      }), { allowSubagent: false }),
    );

    disposers.push(
      register("delegate_task", "Spawn a subagent thread within your ThreadPolicy ceiling.", (ctx) => ({
        name: "delegate_task",
        label: "delegate_task",
        description:
          "Start an isolated subagent thread. Subagents start with zero parent history and cannot exceed caller's policy or depth ceiling. Skip delegation for ordinary single-step lookups.",
        parameters: obj({
          task: str({ description: "Self-contained instructions and context paths for the child agent" }),
          title: opt(str({ description: "Short descriptive task title" })),
          runtimeMode: runtimeModeSchema("Optional narrower runtimeMode (read-only | approval-required | auto)"),
          interactionMode: interactionModeSchema("Optional interactionMode (default | plan)"),
          maxDelegationDepth: opt(int({ minimum: 0, maximum: 5 })),
          providerId: opt(str()),
          model: opt(str()),
          mode: opt(oneOf(["async", "wait"])),
          timeoutMs: opt(int({ minimum: 1000, maximum: 120_000 })),
          outputSchema: opt(obj({}, { open: true, description: "Optional JSON Schema to validate child's final output" })),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const res = await delegation.delegateTask(ctx.threadId, {
            task: String(params.task ?? ""),
            title: typeof params.title === "string" ? params.title : undefined,
            runtimeMode: params.runtimeMode as RuntimeMode | undefined,
            interactionMode: params.interactionMode as InteractionMode | undefined,
            maxDelegationDepth:
              typeof params.maxDelegationDepth === "number"
                ? params.maxDelegationDepth
                : undefined,
            providerId: typeof params.providerId === "string" ? params.providerId : undefined,
            model: typeof params.model === "string" ? params.model : undefined,
            mode: params.mode === "wait" ? "wait" : "async",
            timeoutMs: typeof params.timeoutMs === "number" ? params.timeoutMs : undefined,
            outputSchema:
              params.outputSchema && typeof params.outputSchema === "object"
                ? (params.outputSchema as Record<string, unknown>)
                : undefined,
          });
          return jsonText(res);
        },
      })),
    );

    disposers.push(
      register("task_status", "Read status, workState, and result of a delegated task.", (ctx) => ({
        name: "task_status",
        label: "task_status",
        description:
          "Check task workState (`working` | `waiting_for_children` | `result_available`), pending request flag, and final output. Do not poll async tasks in a loop while working.",
        parameters: obj({ taskId: str({ description: "Task ID returned by delegate_task" }) }),
        execute: async (_id, params: Record<string, unknown>) => {
          const res = await delegation.taskStatus(ctx.threadId, String(params.taskId ?? ""));
          return jsonText(res);
        },
      })),
    );

    disposers.push(
      register("task_cancel", "Cancel a running delegated subagent task tree.", (ctx) => ({
        name: "task_cancel",
        label: "task_cancel",
        description: "Cancel a running child task and all its descendants.",
        parameters: obj({
          taskId: str(),
          reason: opt(str()),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const res = await delegation.cancelTask(
            ctx.threadId,
            String(params.taskId ?? ""),
            typeof params.reason === "string" ? params.reason : undefined,
          );
          return jsonText(res);
        },
      })),
    );

    disposers.push(
      register("thread_create", "Create a top-level peer thread or Side Chat.", (ctx) => ({
        name: "thread_create",
        label: "thread_create",
        description: "Create a top-level peer thread within caller policy limits.",
        parameters: obj({
          title: opt(str()),
          message: opt(str({ description: "Optional initial prompt to start running immediately" })),
          runtimeMode: runtimeModeSchema("Optional runtimeMode within caller ceiling"),
          interactionMode: interactionModeSchema("Optional interactionMode"),
          maxDelegationDepth: opt(int({ minimum: 0, maximum: 5 })),
          providerId: opt(str()),
          model: opt(str()),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const created = await delegation.createThread(
            {
              title: typeof params.title === "string" ? params.title : undefined,
              message: typeof params.message === "string" ? params.message : undefined,
              runtimeMode: params.runtimeMode as RuntimeMode | undefined,
              interactionMode: params.interactionMode as InteractionMode | undefined,
              maxDelegationDepth:
                typeof params.maxDelegationDepth === "number"
                  ? params.maxDelegationDepth
                  : undefined,
              providerId: typeof params.providerId === "string" ? params.providerId : undefined,
              model: typeof params.model === "string" ? params.model : undefined,
            },
            { kind: "agent", threadId: ctx.threadId },
          );
          return jsonText({
            threadId: created.id,
            title: created.title,
            policy: created.policy,
            status: created.status,
            runId: created.runId,
          });
        },
      }), { allowSubagent: false }),
    );

    disposers.push(
      register("thread_send", "Send a message to an existing thread (queue, steer, restart).", (ctx) => ({
        name: "thread_send",
        label: "thread_send",
        description: "Send a message to another thread within caller's policy ceiling.",
        parameters: obj({
          threadId: str(),
          message: str(),
          mode: opt(oneOf(["auto", "queue", "steer", "restart"])),
          freshContext: opt(bool()),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const res = await delegation.sendToThread(ctx.threadId, {
            threadId: String(params.threadId ?? ""),
            message: String(params.message ?? ""),
            mode: (params.mode as "auto" | "queue" | "steer" | "restart") ?? "auto",
            freshContext: Boolean(params.freshContext),
          });
          return jsonText(res);
        },
      }), { allowSubagent: false }),
    );

    disposers.push(
      register("thread_wait", "Block until a thread's run (and optionally its children) completes.", (ctx) => ({
        name: "thread_wait",
        label: "thread_wait",
        description: "Wait synchronously (up to 120s) for a thread's active run to finish.",
        parameters: obj({
          threadId: str(),
          timeoutMs: opt(int({ minimum: 1000, maximum: 120_000 })),
          untilDelegatedWorkSettled: opt(bool()),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const res = await delegation.waitForThread(ctx.threadId, {
            threadId: String(params.threadId ?? ""),
            timeoutMs: typeof params.timeoutMs === "number" ? params.timeoutMs : undefined,
            untilDelegatedWorkSettled: Boolean(params.untilDelegatedWorkSettled),
          });
          return jsonText(res);
        },
      })),
    );

    disposers.push(
      register("thread_interrupt", "Interrupt a running thread or stop its child tree.", (ctx) => ({
        name: "thread_interrupt",
        label: "thread_interrupt",
        description: "Interrupt the active run on a thread (with optional child tree stop).",
        parameters: obj({
          threadId: str(),
          stop: opt(bool({ description: "Also cancel all running child tasks" })),
          reason: opt(str()),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const res = await delegation.interruptThread(
            {
              threadId: String(params.threadId ?? ""),
              stop: Boolean(params.stop),
              reason: typeof params.reason === "string" ? params.reason : undefined,
            },
            { kind: "agent", threadId: ctx.threadId },
          );
          return jsonText(res);
        },
      }), { allowSubagent: false }),
    );

    disposers.push(
      register("thread_organize", "Rename, pin, archive, settle, or adjust policy on a thread.", (ctx) => ({
        name: "thread_organize",
        label: "thread_organize",
        description: "Update thread metadata flags (title, pinned, archived, settled) or narrow its policy.",
        parameters: obj({
          threadId: opt(str({ description: "Defaults to current thread" })),
          title: opt(str()),
          pinned: opt(bool()),
          archived: opt(bool()),
          settled: opt(bool()),
          runtimeMode: runtimeModeSchema("Optional runtimeMode within caller ceiling"),
          interactionMode: interactionModeSchema("Optional interactionMode"),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const tid =
            typeof params.threadId === "string" && params.threadId.trim()
              ? params.threadId.trim()
              : ctx.threadId;
          const updated = await delegation.organizeThread(
            {
              threadId: tid,
              ...(typeof params.title === "string" ? { title: params.title } : {}),
              ...(typeof params.pinned === "boolean" ? { pinned: params.pinned } : {}),
              ...(typeof params.archived === "boolean" ? { archived: params.archived } : {}),
              ...(typeof params.settled === "boolean" ? { settled: params.settled } : {}),
              ...(typeof params.runtimeMode === "string"
                ? { runtimeMode: params.runtimeMode as RuntimeMode }
                : {}),
              ...(typeof params.interactionMode === "string"
                ? { interactionMode: params.interactionMode as InteractionMode }
                : {}),
            },
            { kind: "agent", threadId: ctx.threadId },
          );
          return jsonText({
            threadId: updated.id,
            title: updated.title,
            pinned: updated.pinned,
            archived: updated.archived,
            settled: updated.settled,
            policy: updated.policy,
          });
        },
      }), { allowSubagent: false }),
    );

    disposers.push(
      register("thread_transfer", "Fork a thread at a checkpoint, create a compact Side Chat, or merge findings back.", (ctx) => ({
        name: "thread_transfer",
        label: "thread_transfer",
        description:
          "Fork conversation context, launch a <=8KB seeded side_chat, or merge branch findings cleanly into a target thread.",
        parameters: obj({
          action: oneOf(["fork", "side_chat", "merge_back", "status"]),
          sourceThreadId: opt(str()),
          targetThreadId: opt(str()),
          cutoffEventId: opt(str()),
          title: opt(str()),
          summary: opt(str()),
        }),
        execute: async (_id, params: Record<string, unknown>) => {
          const action = String(params.action ?? "status");
          const sourceId =
            typeof params.sourceThreadId === "string" && params.sourceThreadId.trim()
              ? params.sourceThreadId.trim()
              : ctx.threadId;

          if (action === "fork") {
            const forked = await delegation.forkThread(
              {
                sourceThreadId: sourceId,
                cutoffEventId:
                  typeof params.cutoffEventId === "string" ? params.cutoffEventId : null,
                title: typeof params.title === "string" ? params.title : undefined,
                createdBy: "agent",
              },
              { kind: "agent", threadId: ctx.threadId },
            );
            return jsonText({ threadId: forked.id, origin: forked.origin, title: forked.title });
          }

          if (action === "side_chat") {
            const side = await delegation.createSideChat(
              {
                parentThreadId: sourceId,
                title: typeof params.title === "string" ? params.title : undefined,
                prompt: typeof params.summary === "string" ? params.summary : undefined,
              },
              { kind: "agent", threadId: ctx.threadId },
            );
            return jsonText({ threadId: side.id, origin: side.origin, title: side.title });
          }

          if (action === "merge_back") {
            const targetId = String(params.targetThreadId ?? "").trim();
            const res = await delegation.mergeBackThread(
              {
                sourceThreadId: sourceId,
                targetThreadId: targetId,
                summary: typeof params.summary === "string" ? params.summary : undefined,
              },
              { kind: "agent", threadId: ctx.threadId },
            );
            return jsonText(res);
          }

          const st = await threads.get(sourceId);
          return jsonText({
            threadId: st.id,
            origin: st.origin,
            messageCount: st.messageCount,
            compactions: st.compactions.length,
          });
        },
      }), { allowSubagent: false }),
    );

    return () => {
      for (const d of disposers) d();
    };
  },
};
