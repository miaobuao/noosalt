import type { Tool } from "@earendil-works/pi-ai";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import {
  SCRATCH_WORKSPACE_ID,
  type ActiveThreadRunStatus,
  type AgentThinkingLevel,
  type ApprovalResolution,
  type AttachmentRef,
  type CompactionRecord,
  type DelegationDelivery,
  type DelegationRecord,
  type DelegationRecordOutcome,
  type NewThreadEvent,
  type PlanApprovalResolution,
  type RuntimeRequestRecord,
  type RuntimeRequestResolution,
  type SessionStorageMode,
  type ThreadActor,
  type ThreadEvent,
  type ThreadMetaPatch,
  type ThreadOrigin,
  type ThreadPolicy,
  type ThreadRunRecord,
  type ThreadSearchMatch,
  type ThreadShell,
  type ThreadState,
  type ThreadStatus,
  type TimelineItem,
  type UserInputResolution,
} from "../../domain/types.ts";
import { buildScratchDirPath } from "../../config/workspaceStore.ts";
import { resolveHomeBase } from "../../config/homeRoot.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { readMergedSpaceFile, writeMergedSpaceFile } from "../../storage/spaceSyncedFile.ts";
import { generateUuid } from "../../utils/id.ts";
export { generateUuid } from "../../utils/id.ts";

export type SessionFs = Pick<
  SpaceKernelApi["fs"],
  "mkdir" | "readdir" | "readText" | "writeText" | "remove"
> & {
  versions: Pick<SpaceKernelApi["fs"]["versions"], "tips" | "readText" | "merge">;
};

export function sessionDirForMode(mode: SessionStorageMode, homeRoot?: string | null): string {
  return mode === "local" ? "/var/sessions" : `${resolveHomeBase(homeRoot)}/sessions`;
}

export function sessionPathForMode(mode: SessionStorageMode, threadId: string): string {
  return `${sessionDirForMode(mode)}/${threadId}.jsonl`;
}

export function defaultPolicyForOrigin(
  createdBy: ThreadActor,
  origin: ThreadOrigin,
  inherited?: Partial<ThreadPolicy>,
): ThreadPolicy {
  if (origin.kind === "subagent" || createdBy === "agent") {
    return {
      runtimeMode: inherited?.runtimeMode ?? "approval-required",
      interactionMode: inherited?.interactionMode ?? "default",
      maxDelegationDepth: inherited?.maxDelegationDepth ?? 0,
    };
  }
  return {
    runtimeMode: inherited?.runtimeMode ?? "approval-required",
    interactionMode: inherited?.interactionMode ?? "default",
    maxDelegationDepth: inherited?.maxDelegationDepth ?? 2,
  };
}

export function deriveTitleFromUserEvent(
  text: string,
  attachments?: AttachmentRef[],
): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (!clean) {
    const first = attachments?.[0];
    if (first?.name) {
      return first.name.length <= 56 ? first.name : `${first.name.slice(0, 53)}…`;
    }
    return "";
  }
  return clean.length <= 56 ? clean : `${clean.slice(0, 53)}…`;
}

export function createThreadEvents(opts?: {
  id?: string;
  title?: string;
  createdBy?: ThreadActor;
  origin?: ThreadOrigin;
  policy?: ThreadPolicy;
  workspaceId?: string;
  scratchDir?: string | null;
  scratchBase?: "data" | "var";
  providerId?: string;
  modelId?: string;
  thinkingLevel?: AgentThinkingLevel;
}): ThreadEvent[] {
  const id = opts?.id?.trim() || `thr_${generateUuid()}`;
  const now = Date.now();
  const createdBy = opts?.createdBy ?? "user";
  const origin: ThreadOrigin = opts?.origin ?? {
    kind: "root",
    rootThreadId: id,
  };
  const policy = opts?.policy ?? defaultPolicyForOrigin(createdBy, origin);
  const workspaceId = opts?.workspaceId?.trim() || SCRATCH_WORKSPACE_ID;
  const scratchDir =
    opts?.scratchDir !== undefined
      ? opts.scratchDir
      : workspaceId === SCRATCH_WORKSPACE_ID
        ? buildScratchDirPath(id, now, opts?.scratchBase ?? "data")
        : null;
  const events: ThreadEvent[] = [
    {
      id: `ev_${generateUuid()}`,
      ts: now,
      type: "thread.created",
      threadId: id,
      origin,
      policy,
      title: opts?.title?.trim() ?? "",
      createdBy,
      workspaceId,
      scratchDir,
    },
  ];
  if (opts?.providerId || opts?.modelId || opts?.thinkingLevel) {
    events.push({
      id: `ev_${generateUuid()}`,
      ts: now + 1,
      type: "thread.meta",
      patch: {
        ...(opts.providerId ? { providerId: opts.providerId } : {}),
        ...(opts.modelId ? { modelId: opts.modelId } : {}),
        ...(opts.thinkingLevel ? { thinkingLevel: opts.thinkingLevel } : {}),
      },
    });
  }
  return events;
}

export function sortEventsDeterministic(events: ReadonlyArray<ThreadEvent>): ThreadEvent[] {
  return [...events].sort((a, b) =>
    a.ts !== b.ts ? a.ts - b.ts : a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
}

export function mergeThreadEventLogs(
  logs: ReadonlyArray<ReadonlyArray<ThreadEvent>>,
): ThreadEvent[] {
  const byId = new Map<string, ThreadEvent>();
  for (const log of logs) {
    for (const ev of log) {
      if (ev && typeof ev.id === "string") {
        byId.set(ev.id, ev);
      }
    }
  }
  return sortEventsDeterministic([...byId.values()]);
}

const VALID_RUNTIME_MODES = new Set<string>(["read-only", "approval-required", "auto"]);
const VALID_INTERACTION_MODES = new Set<string>(["default", "plan"]);
const VALID_ACTORS = new Set<string>(["user", "agent", "system"]);
const VALID_USER_SOURCES = new Set<string>([
  "human",
  "delegation",
  "merge_back",
  "wake",
  "side_chat_seed",
  "request_resume",
  "skill",
]);
const VALID_RUN_TRIGGERS = new Set<string>([
  "user",
  "agent",
  "delegation",
  "wake",
  "request_resume",
]);
const VALID_ACTIVE_RUN_STATUSES = new Set<string>(["queued", "running", "waiting"]);
const VALID_RESPONSE_CAPS = new Set<string>(["live", "message", "not_resumable"]);
const VALID_THINKING_LEVELS = new Set<string>(["off", "minimal", "low", "medium", "high"]);
const VALID_DELIVERED_VIA = new Set<string>(["wait", "status", "read", "wake", "cancel"]);
const VALID_REQUEST_DECISIONS = new Set<string>([
  "approve_once",
  "approve_session",
  "approve_plan",
  "revise_plan",
  "decline",
  "answered",
  "cancel",
]);

function isPlainRecord(raw: unknown): raw is Record<string, unknown> {
  return Boolean(raw && typeof raw === "object" && !Array.isArray(raw));
}

function isValidThreadPolicy(raw: unknown): raw is ThreadPolicy {
  if (!isPlainRecord(raw)) return false;
  return (
    typeof raw.runtimeMode === "string" &&
    VALID_RUNTIME_MODES.has(raw.runtimeMode) &&
    typeof raw.interactionMode === "string" &&
    VALID_INTERACTION_MODES.has(raw.interactionMode) &&
    typeof raw.maxDelegationDepth === "number" &&
    Number.isFinite(raw.maxDelegationDepth)
  );
}

function isValidThreadOrigin(raw: unknown): raw is ThreadOrigin {
  if (!isPlainRecord(raw)) return false;
  if (typeof raw.rootThreadId !== "string") return false;
  if (raw.kind === "root") return true;
  if (raw.kind === "fork") {
    return (
      typeof raw.parentThreadId === "string" &&
      raw.parentThreadId.length > 0 &&
      (raw.sourceEventId === null ||
        raw.sourceEventId === undefined ||
        typeof raw.sourceEventId === "string")
    );
  }
  if (raw.kind === "subagent" || raw.kind === "side_chat") {
    return typeof raw.parentThreadId === "string" && raw.parentThreadId.length > 0;
  }
  return false;
}

function isValidContextBaseline(raw: unknown): boolean {
  if (!isPlainRecord(raw)) return false;
  return (
    typeof raw.systemPrompt === "string" &&
    isPlainRecord(raw.sections) &&
    Array.isArray(raw.tools)
  );
}

function isValidRuntimeRequestResolution(raw: unknown): raw is RuntimeRequestResolution {
  if (!isPlainRecord(raw)) return false;
  if (typeof raw.decision !== "string" || !VALID_REQUEST_DECISIONS.has(raw.decision)) {
    return false;
  }
  if (raw.feedback !== undefined && typeof raw.feedback !== "string") return false;
  if (raw.decision === "answered") {
    return isPlainRecord(raw.answers);
  }
  return true;
}

function isThreadEventRecord(raw: unknown): raw is ThreadEvent {
  if (!isPlainRecord(raw)) return false;
  if (typeof raw.id !== "string" || raw.id.length === 0) return false;
  if (typeof raw.ts !== "number" || !Number.isFinite(raw.ts)) return false;
  if (typeof raw.type !== "string") return false;

  switch (raw.type) {
    case "thread.created":
      return (
        typeof raw.threadId === "string" &&
        raw.threadId.length > 0 &&
        isValidThreadOrigin(raw.origin) &&
        isValidThreadPolicy(raw.policy) &&
        typeof raw.title === "string" &&
        typeof raw.createdBy === "string" &&
        VALID_ACTORS.has(raw.createdBy)
      );

    case "thread.meta": {
      if (!isPlainRecord(raw.patch)) return false;
      const p = raw.patch;
      if (p.policy !== undefined && !isValidThreadPolicy(p.policy)) return false;
      if (
        p.thinkingLevel !== undefined &&
        (typeof p.thinkingLevel !== "string" || !VALID_THINKING_LEVELS.has(p.thinkingLevel))
      ) {
        return false;
      }
      return true;
    }

    case "item.user":
      return (
        typeof raw.text === "string" &&
        typeof raw.source === "string" &&
        VALID_USER_SOURCES.has(raw.source)
      );

    case "item.assistant":
      return (
        isPlainRecord(raw.message) &&
        raw.message.role === "assistant" &&
        Array.isArray(raw.message.content)
      );

    case "item.tool_result":
      return (
        isPlainRecord(raw.message) &&
        raw.message.role === "toolResult" &&
        typeof raw.message.toolCallId === "string" &&
        typeof raw.message.toolName === "string" &&
        Array.isArray(raw.message.content)
      );

    case "item.custom_message":
      return (
        typeof raw.customType === "string" &&
        typeof raw.content === "string" &&
        typeof raw.display === "boolean"
      );

    case "context.baseline":
      return isValidContextBaseline(raw.baseline);

    case "context.section_patched":
      return (
        (raw.layer === "instruction" || raw.layer === "runtime_fact") &&
        isPlainRecord(raw.patches) &&
        typeof raw.reason === "string"
      );

    case "tools.loadout_patched":
      return (
        typeof raw.reason === "string" &&
        (raw.added === undefined || Array.isArray(raw.added)) &&
        (raw.removed === undefined ||
          (Array.isArray(raw.removed) && raw.removed.every((x) => typeof x === "string")))
      );

    case "context.edited":
      return (
        typeof raw.targetEventId === "string" &&
        (raw.replacement === null ||
          (isPlainRecord(raw.replacement) && typeof raw.replacement.content === "string"))
      );

    case "context.compacted":
      return (
        typeof raw.summary === "string" &&
        typeof raw.firstKeptEventId === "string" &&
        typeof raw.tokensBefore === "number" &&
        Number.isFinite(raw.tokensBefore) &&
        isValidContextBaseline(raw.baselineSnapshot)
      );

    case "run.transition": {
      if (
        typeof raw.runId !== "string" ||
        typeof raw.trigger !== "string" ||
        !VALID_RUN_TRIGGERS.has(raw.trigger) ||
        typeof raw.status !== "string"
      ) {
        return false;
      }
      if (VALID_ACTIVE_RUN_STATUSES.has(raw.status)) return true;
      if (raw.status === "completed") return true;
      if (raw.status === "failed") return typeof raw.error === "string";
      return raw.status === "interrupted" || raw.status === "cancelled";
    }

    case "queue.updated":
      return Array.isArray(raw.items) && typeof raw.held === "boolean";

    case "request.opened": {
      if (
        typeof raw.requestId !== "string" ||
        typeof raw.responseCapability !== "string" ||
        !VALID_RESPONSE_CAPS.has(raw.responseCapability) ||
        !isPlainRecord(raw.payload)
      ) {
        return false;
      }
      const payload = raw.payload;
      if (raw.kind === "approval") {
        return (
          typeof payload.toolCallId === "string" &&
          typeof payload.toolName === "string" &&
          isPlainRecord(payload.args)
        );
      }
      if (raw.kind === "user_input") {
        return typeof payload.toolCallId === "string" && Array.isArray(payload.questions);
      }
      if (raw.kind === "plan_approval") {
        return (
          typeof payload.planId === "string" &&
          typeof payload.title === "string" &&
          typeof payload.path === "string" &&
          typeof payload.markdown === "string" &&
          typeof payload.toolCallId === "string"
        );
      }
      return false;
    }

    case "request.resolved":
      if (typeof raw.requestId !== "string") return false;
      if (raw.status === "resolved") {
        return isValidRuntimeRequestResolution(raw.resolution);
      }
      if (raw.status === "cancelled" || raw.status === "expired") {
        return raw.resolution === undefined || isValidRuntimeRequestResolution(raw.resolution);
      }
      return false;

    case "delegation.transition": {
      if (
        typeof raw.taskId !== "string" ||
        typeof raw.childThreadId !== "string" ||
        typeof raw.title !== "string" ||
        !isValidThreadPolicy(raw.policy) ||
        typeof raw.task !== "string" ||
        (raw.mode !== "async" && raw.mode !== "wait") ||
        typeof raw.status !== "string" ||
        typeof raw.workState !== "string"
      ) {
        return false;
      }
      if (raw.delivered === true) {
        if (typeof raw.deliveredVia !== "string" || !VALID_DELIVERED_VIA.has(raw.deliveredVia)) {
          return false;
        }
      } else if (raw.deliveredVia !== undefined) {
        return false;
      }
      if (VALID_ACTIVE_RUN_STATUSES.has(raw.status)) {
        return raw.workState === "working" || raw.workState === "waiting_for_children";
      }
      if (raw.workState !== "result_available") return false;
      if (raw.status === "completed") return true;
      if (raw.status === "failed") return typeof raw.error === "string";
      return raw.status === "interrupted" || raw.status === "cancelled";
    }

    case "custom.state":
      return typeof raw.namespace === "string";

    default:
      return false;
  }
}

export function parseThreadEventsJsonl(raw: string): ThreadEvent[] {
  if (!raw || typeof raw !== "string") return [];
  const events: ThreadEvent[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isThreadEventRecord(parsed)) {
        events.push(parsed);
      }
    } catch {
      // Skip malformed JSONL lines gracefully
    }
  }
  return sortEventsDeterministic(events);
}

function stripTransientEventPayloads(ev: ThreadEvent): ThreadEvent {
  if (ev.type === "item.user" && ev.images?.length && ev.attachments?.length) {
    const { images: _dropped, ...rest } = ev;
    return rest;
  }
  if (ev.type === "queue.updated" && ev.items.some((it) => it.images?.length && it.attachments?.length)) {
    return {
      ...ev,
      items: ev.items.map((it) => {
        if (it.images?.length && it.attachments?.length) {
          const { images: _dropped, ...rest } = it;
          return rest;
        }
        return it;
      }),
    };
  }
  return ev;
}

export function serializeThreadEventsJsonl(events: ReadonlyArray<ThreadEvent>): string {
  return sortEventsDeterministic(events)
    .map((ev) => JSON.stringify(stripTransientEventPayloads(ev)))
    .join("\n");
}

function mergeOrderedTools(
  current: ReadonlyArray<Tool>,
  added?: ReadonlyArray<Tool>,
  removed?: ReadonlyArray<string>,
): Tool[] {
  const removedSet = new Set(removed ?? []);
  const next: Tool[] = [];
  const seen = new Set<string>();
  for (const t of current) {
    if (removedSet.has(t.name) || seen.has(t.name)) continue;
    seen.add(t.name);
    next.push(t);
  }
  for (const t of added ?? []) {
    if (removedSet.has(t.name)) continue;
    if (seen.has(t.name)) {
      const idx = next.findIndex((existing) => existing.name === t.name);
      if (idx >= 0) next[idx] = t;
    } else {
      seen.add(t.name);
      next.push(t);
    }
  }
  return next;
}

function formatPatchNoticeSummary(ev: Extract<ThreadEvent, { type: "context.section_patched" }>): string {
  const keys = Object.keys(ev.patches);
  if (keys.length === 0) return ev.reason;
  const retired = keys.filter((k) => ev.patches[k] === null);
  const updated = keys.filter((k) => ev.patches[k] !== null);
  const parts: string[] = [];
  if (updated.length > 0) parts.push(`Updated context: ${updated.join(", ")}`);
  if (retired.length > 0) parts.push(`Retired context: ${retired.join(", ")}`);
  return `${parts.join(" · ")} (${ev.reason})`;
}

function formatLoadoutNoticeSummary(ev: Extract<ThreadEvent, { type: "tools.loadout_patched" }>): string {
  const addedNames = (ev.added ?? []).map((t) => t.name);
  const removedNames = ev.removed ?? [];
  const parts: string[] = [];
  if (addedNames.length > 0) parts.push(`+${addedNames.length} tools (${addedNames.join(", ")})`);
  if (removedNames.length > 0) parts.push(`-${removedNames.length} tools (${removedNames.join(", ")})`);
  return parts.length > 0 ? `${parts.join(" · ")} — ${ev.reason}` : ev.reason;
}

export function extractThreadShell(state: ThreadState): ThreadShell {
  return {
    id: state.id,
    storage: state.storage,
    path: state.path,
    title: state.title,
    titleSource: state.titleSource,
    createdAt: state.createdAt,
    updatedAt: state.updatedAt,
    createdBy: state.createdBy,
    origin: state.origin,
    policy: state.policy,
    workspaceId: state.workspaceId,
    scratchDir: state.scratchDir,
    pinned: state.pinned,
    archived: state.archived,
    settled: state.settled,
    providerId: state.providerId,
    modelId: state.modelId,
    thinkingLevel: state.thinkingLevel,
    activePlan: state.activePlan,
    status: state.status,
    activeRunId: state.activeRunId,
    hasPendingRequest: state.hasPendingRequest,
    queuedCount: state.queuedCount,
    queueHeld: state.queueHeld,
    messageCount: state.messageCount,
  };
}

export function createEmptyThreadState(
  threadId: string,
  storage: SessionStorageMode,
  path: string,
): ThreadState {
  const origin: ThreadOrigin = {
    kind: "root",
    rootThreadId: threadId,
  };
  return {
    id: threadId,
    storage,
    path,
    title: "",
    titleSource: null,
    createdAt: 0,
    updatedAt: 0,
    createdBy: "user",
    origin,
    policy: { runtimeMode: "approval-required", interactionMode: "default", maxDelegationDepth: 2 },
    workspaceId: SCRATCH_WORKSPACE_ID,
    scratchDir: null,
    pinned: false,
    archived: false,
    settled: false,
    providerId: null,
    modelId: null,
    thinkingLevel: null,
    activePlan: null,
    status: "idle",
    activeRunId: null,
    hasPendingRequest: false,
    queuedCount: 0,
    queueHeld: false,
    messageCount: 0,
    timeline: [],
    wireEvents: [],
    baseline: null,
    instructionSections: {},
    runtimeFactSections: {},
    activeTools: [],
    editsByTargetId: {},
    compactions: [],
    latestCompaction: null,
    customStates: {},
    runs: [],
    delegations: [],
    requests: [],
    queue: { items: [], held: false, updatedAt: 0 },
  };
}

function isTerminalRunStatus(status: ThreadStatus): boolean {
  return (
    status === "completed" ||
    status === "failed" ||
    status === "cancelled" ||
    status === "interrupted"
  );
}

/**
 * Pure O(1) incremental reducer over `ThreadEvent`.
 * Preserves exact `Object.is(next.timeline, prev.timeline)` identity for all
 * control/metadata/edit/runtime-fact events so UI QuietTimeline never rerenders on churn.
 */
export function reduceThreadEvent(prev: ThreadState, ev: ThreadEvent): ThreadState {
  const updatedAt = Math.max(prev.updatedAt, ev.ts);

  switch (ev.type) {
    case "thread.created": {
      const workspaceId = ev.workspaceId?.trim() || SCRATCH_WORKSPACE_ID;
      const scratchDir =
        ev.scratchDir !== undefined
          ? ev.scratchDir
          : workspaceId === SCRATCH_WORKSPACE_ID
            ? buildScratchDirPath(ev.threadId, ev.ts)
            : null;
      return {
        ...prev,
        id: ev.threadId,
        origin: ev.origin,
        policy: ev.policy,
        workspaceId,
        scratchDir,
        title: ev.title,
        titleSource: ev.title ? "user" : prev.titleSource,
        createdAt: prev.createdAt > 0 ? Math.min(prev.createdAt, ev.ts) : ev.ts,
        updatedAt,
        createdBy: ev.createdBy,
      };
    }

    case "thread.meta": {
      const p = ev.patch;
      return {
        ...prev,
        updatedAt,
        ...(p.title !== undefined ? { title: p.title } : {}),
        ...(p.titleSource !== undefined ? { titleSource: p.titleSource } : {}),
        ...(p.pinned !== undefined ? { pinned: p.pinned } : {}),
        ...(p.archived !== undefined ? { archived: p.archived } : {}),
        ...(p.settled !== undefined ? { settled: p.settled } : {}),
        ...(p.workspaceId !== undefined ? { workspaceId: p.workspaceId } : {}),
        ...(p.scratchDir !== undefined ? { scratchDir: p.scratchDir } : {}),
        ...(p.policy !== undefined ? { policy: p.policy } : {}),
        ...(p.providerId !== undefined ? { providerId: p.providerId } : {}),
        ...(p.modelId !== undefined ? { modelId: p.modelId } : {}),
        ...(p.thinkingLevel !== undefined ? { thinkingLevel: p.thinkingLevel } : {}),
        ...(p.activePlan !== undefined ? { activePlan: p.activePlan } : {}),
      };
    }

    case "item.user": {
      const item: TimelineItem = {
        kind: "user",
        id: ev.id,
        ts: ev.ts,
        text: ev.text,
        attachments: ev.attachments,
        images: ev.images,
        source: ev.source,
        meta: ev.meta,
      };
      const shouldAutoTitle = !prev.title && ev.source === "human";
      const derivedTitle = shouldAutoTitle
        ? deriveTitleFromUserEvent(ev.text, ev.attachments)
        : "";
      return {
        ...prev,
        updatedAt,
        ...(derivedTitle ? { title: derivedTitle, titleSource: "auto" } : {}),
        messageCount: prev.messageCount + 1,
        timeline: [...prev.timeline, item],
        wireEvents: [...prev.wireEvents, ev],
      };
    }

    case "item.assistant": {
      const item: TimelineItem = {
        kind: "assistant",
        id: ev.id,
        ts: ev.ts,
        message: ev.message,
        prefixDigest: ev.prefixDigest,
      };
      return {
        ...prev,
        updatedAt,
        messageCount: prev.messageCount + 1,
        timeline: [...prev.timeline, item],
        wireEvents: [...prev.wireEvents, ev],
      };
    }

    case "item.tool_result": {
      const item: TimelineItem = {
        kind: "tool_result",
        id: ev.id,
        ts: ev.ts,
        message: ev.message,
        recoveryKind: ev.recoveryKind,
      };
      return {
        ...prev,
        updatedAt,
        messageCount: prev.messageCount + 1,
        timeline: [...prev.timeline, item],
        wireEvents: [...prev.wireEvents, ev],
      };
    }

    case "item.custom_message": {
      const nextWire = [...prev.wireEvents, ev];
      if (!ev.display) {
        return {
          ...prev,
          updatedAt,
          wireEvents: nextWire,
        };
      }
      const item: TimelineItem = {
        kind: "custom",
        id: ev.id,
        ts: ev.ts,
        customType: ev.customType,
        content: ev.content,
        details: ev.details,
      };
      return {
        ...prev,
        updatedAt,
        timeline: [...prev.timeline, item],
        wireEvents: nextWire,
      };
    }

    case "context.baseline": {
      return {
        ...prev,
        updatedAt,
        baseline: ev.baseline,
        instructionSections: { ...ev.baseline.sections },
        activeTools: [...ev.baseline.tools],
      };
    }

    case "context.section_patched": {
      const targetSections =
        ev.layer === "instruction"
          ? { ...prev.instructionSections }
          : { ...prev.runtimeFactSections };
      for (const [key, value] of Object.entries(ev.patches)) {
        if (value === null) {
          delete targetSections[key];
        } else {
          targetSections[key] = value;
        }
      }
      const nextWire = [...prev.wireEvents, ev];
      const nextStateBase: ThreadState = {
        ...prev,
        updatedAt,
        wireEvents: nextWire,
        ...(ev.layer === "instruction"
          ? { instructionSections: targetSections }
          : { runtimeFactSections: targetSections }),
      };

      if (ev.layer !== "instruction" || ev.reason === "baseline" || ev.reason === "initial") {
        return nextStateBase;
      }

      const notice: TimelineItem = {
        kind: "notice",
        id: ev.id,
        ts: ev.ts,
        code: "instruction",
        reason: ev.reason,
        summary: formatPatchNoticeSummary(ev),
        patches: ev.patches,
      };
      return {
        ...nextStateBase,
        timeline: [...prev.timeline, notice],
      };
    }

    case "tools.loadout_patched": {
      const nextTools = mergeOrderedTools(prev.activeTools, ev.added, ev.removed);
      const notice: TimelineItem = {
        kind: "notice",
        id: ev.id,
        ts: ev.ts,
        code: "loadout",
        reason: ev.reason,
        summary: formatLoadoutNoticeSummary(ev),
        addedTools: ev.added?.map((t) => t.name),
        removedTools: ev.removed,
      };
      return {
        ...prev,
        updatedAt,
        activeTools: nextTools,
        timeline: [...prev.timeline, notice],
        wireEvents: [...prev.wireEvents, ev],
      };
    }

    case "context.edited": {
      return {
        ...prev,
        updatedAt,
        editsByTargetId: {
          ...prev.editsByTargetId,
          [ev.targetEventId]: ev.replacement,
        },
      };
    }

    case "context.compacted": {
      const rec: CompactionRecord = {
        id: ev.id,
        ts: ev.ts,
        summary: ev.summary,
        firstKeptEventId: ev.firstKeptEventId,
        tokensBefore: ev.tokensBefore,
        baselineSnapshot: ev.baselineSnapshot,
        details: ev.details,
        usage: ev.usage,
      };
      const keepIdx = prev.wireEvents.findIndex((item) => item.id === ev.firstKeptEventId);
      const keptWire = keepIdx >= 0 ? prev.wireEvents.slice(keepIdx) : [];
      const item: TimelineItem = {
        kind: "compaction",
        id: ev.id,
        ts: ev.ts,
        summary: ev.summary,
        tokensBefore: ev.tokensBefore,
        details: ev.details,
      };
      return {
        ...prev,
        updatedAt,
        baseline: ev.baselineSnapshot,
        instructionSections: { ...ev.baselineSnapshot.sections },
        activeTools: [...ev.baselineSnapshot.tools],
        compactions: [...prev.compactions, rec],
        latestCompaction: rec,
        timeline: [...prev.timeline, item],
        wireEvents: [ev, ...keptWire],
      };
    }

    case "run.transition": {
      const runs = [...prev.runs];
      const existingIdx = runs.findIndex((r) => r.runId === ev.runId);
      const existing = existingIdx >= 0 ? runs[existingIdx]! : undefined;
      const base = {
        runId: ev.runId,
        ordinal: existing ? existing.ordinal : runs.length + 1,
        trigger: existing ? existing.trigger : ev.trigger,
        startedPolicy: ev.startedPolicy ?? existing?.startedPolicy,
        providerId: ev.providerId ?? existing?.providerId ?? null,
        modelId: ev.modelId ?? existing?.modelId ?? null,
        startedAt: existing ? existing.startedAt : ev.ts,
      };
      let nextRun: ThreadRunRecord;
      if (ev.status === "queued" || ev.status === "running" || ev.status === "waiting") {
        nextRun = {
          ...base,
          status: ev.status,
          completedAt: null,
          summary: null,
          error: null,
        };
      } else if (ev.status === "completed") {
        nextRun = {
          ...base,
          status: "completed",
          completedAt: ev.ts,
          summary: ev.summary ?? existing?.summary ?? null,
          error: null,
          ...(ev.structuredOutput !== undefined
            ? { structuredOutput: ev.structuredOutput }
            : existing?.status === "completed" && existing.structuredOutput !== undefined
              ? { structuredOutput: existing.structuredOutput }
              : {}),
        };
      } else if (ev.status === "failed") {
        nextRun = {
          ...base,
          status: "failed",
          completedAt: ev.ts,
          summary: ev.summary ?? existing?.summary ?? null,
          error: ev.error,
        };
      } else if (ev.status === "cancelled" || ev.status === "interrupted") {
        nextRun = {
          ...base,
          status: ev.status,
          completedAt: ev.ts,
          summary: ev.summary ?? existing?.summary ?? null,
          error: ev.error ?? existing?.error ?? null,
        };
      } else {
        const _exhaustive: never = ev;
        return _exhaustive;
      }
      if (existingIdx >= 0) runs[existingIdx] = nextRun;
      else runs.push(nextRun);

      const nextActiveRunId = isTerminalRunStatus(ev.status)
        ? prev.activeRunId === ev.runId
          ? null
          : prev.activeRunId
        : ev.runId;
      return {
        ...prev,
        updatedAt,
        runs,
        status: ev.status,
        activeRunId: nextActiveRunId,
      };
    }

    case "queue.updated": {
      return {
        ...prev,
        updatedAt,
        queue: {
          items: ev.items,
          held: ev.held,
          updatedAt: ev.ts,
        },
        queuedCount: ev.items.length,
        queueHeld: ev.held,
      };
    }

    case "request.opened": {
      const nextRequests = [...prev.requests];
      const idx = nextRequests.findIndex((r) => r.requestId === ev.requestId);
      const base = {
        requestId: ev.requestId,
        threadId: prev.id,
        threadTitle: prev.title,
        status: "pending" as const,
        responseCapability: ev.responseCapability,
        openedAt: idx >= 0 ? nextRequests[idx]!.openedAt : ev.ts,
        resolvedAt: null,
      };
      const record: RuntimeRequestRecord =
        ev.kind === "approval"
          ? { ...base, kind: "approval", payload: ev.payload }
          : ev.kind === "user_input"
            ? { ...base, kind: "user_input", payload: ev.payload }
            : { ...base, kind: "plan_approval", payload: ev.payload };
      if (idx >= 0) nextRequests[idx] = record;
      else nextRequests.push(record);
      return {
        ...prev,
        updatedAt,
        requests: nextRequests,
        hasPendingRequest: nextRequests.some((r) => r.status === "pending"),
      };
    }

    case "request.resolved": {
      const nextRequests: RuntimeRequestRecord[] = prev.requests.map((req): RuntimeRequestRecord => {
        if (req.requestId !== ev.requestId) return req;
        const common = {
          requestId: req.requestId,
          threadId: req.threadId,
          threadTitle: req.threadTitle,
          responseCapability: req.responseCapability,
          openedAt: req.openedAt,
          resolvedAt: ev.ts,
        };
        if (req.kind === "approval") {
          const res = ev.resolution as ApprovalResolution | undefined;
          if (ev.status === "resolved" && res) {
            return {
              ...common,
              kind: "approval",
              payload: req.payload,
              status: "resolved",
              resolution: res,
            };
          }
          return {
            ...common,
            kind: "approval",
            payload: req.payload,
            status: ev.status === "resolved" ? "cancelled" : ev.status,
            ...(res ? { resolution: res } : {}),
          };
        }
        if (req.kind === "user_input") {
          const res = ev.resolution as UserInputResolution | undefined;
          if (ev.status === "resolved" && res) {
            return {
              ...common,
              kind: "user_input",
              payload: req.payload,
              status: "resolved",
              resolution: res,
            };
          }
          return {
            ...common,
            kind: "user_input",
            payload: req.payload,
            status: ev.status === "resolved" ? "cancelled" : ev.status,
            ...(res ? { resolution: res } : {}),
          };
        }
        const res = ev.resolution as PlanApprovalResolution | undefined;
        if (ev.status === "resolved" && res) {
          return {
            ...common,
            kind: "plan_approval",
            payload: req.payload,
            status: "resolved",
            resolution: res,
          };
        }
        return {
          ...common,
          kind: "plan_approval",
          payload: req.payload,
          status: ev.status === "resolved" ? "cancelled" : ev.status,
          ...(res ? { resolution: res } : {}),
        };
      });
      return {
        ...prev,
        updatedAt,
        requests: nextRequests,
        hasPendingRequest: nextRequests.some((r) => r.status === "pending"),
      };
    }

    case "delegation.transition": {
      const delegations = [...prev.delegations];
      const existingIdx = delegations.findIndex(
        (d) => d.taskId === ev.taskId || d.childThreadId === ev.childThreadId,
      );
      const prevRec = existingIdx >= 0 ? delegations[existingIdx] : undefined;
      const delivery: DelegationDelivery =
        ev.delivered === true
          ? { delivered: true, deliveredVia: ev.deliveredVia }
          : ev.delivered === false
            ? { delivered: false, deliveredVia: null }
            : prevRec?.delivered
              ? { delivered: true, deliveredVia: prevRec.deliveredVia }
              : { delivered: false, deliveredVia: null };

      let outcome: DelegationRecordOutcome;
      if (ev.status === "queued" || ev.status === "running" || ev.status === "waiting") {
        outcome = {
          status: ev.status as ActiveThreadRunStatus,
          workState: ev.workState,
          completedAt: null,
          summary: null,
          error: null,
        };
      } else if (ev.status === "completed") {
        const prevStructured =
          prevRec?.status === "completed" ? prevRec.structuredOutput : undefined;
        const structuredOutput = ev.structuredOutput ?? prevStructured;
        outcome = {
          status: "completed",
          workState: "result_available",
          completedAt: prevRec?.completedAt ?? ev.ts,
          summary: ev.summary ?? prevRec?.summary ?? null,
          error: null,
          ...(structuredOutput !== undefined ? { structuredOutput } : {}),
        };
      } else if (ev.status === "failed") {
        outcome = {
          status: "failed",
          workState: "result_available",
          completedAt: prevRec?.completedAt ?? ev.ts,
          summary: ev.summary ?? prevRec?.summary ?? null,
          error: ev.error,
        };
      } else if (ev.status === "cancelled" || ev.status === "interrupted") {
        outcome = {
          status: ev.status,
          workState: "result_available",
          completedAt: prevRec?.completedAt ?? ev.ts,
          summary: ev.summary ?? prevRec?.summary ?? null,
          error: ev.error ?? prevRec?.error ?? null,
        };
      } else {
        const _exhaustive: never = ev;
        return _exhaustive;
      }

      const nextRec: DelegationRecord = {
        taskId: ev.taskId,
        childThreadId: ev.childThreadId,
        title: ev.title,
        policy: ev.policy,
        task: ev.task,
        mode: ev.mode,
        hasPendingRequest: ev.hasPendingRequest ?? prevRec?.hasPendingRequest,
        outputSchema: ev.outputSchema ?? prevRec?.outputSchema,
        providerId: ev.providerId ?? prevRec?.providerId ?? null,
        modelId: ev.modelId ?? prevRec?.modelId ?? null,
        spawnedAt: prevRec?.spawnedAt ?? ev.ts,
        updatedAt: ev.ts,
        ...delivery,
        ...outcome,
      };
      if (existingIdx >= 0) delegations[existingIdx] = nextRec;
      else delegations.push(nextRec);
      return {
        ...prev,
        updatedAt,
        delegations,
      };
    }

    case "custom.state": {
      return {
        ...prev,
        updatedAt,
        customStates: {
          ...prev.customStates,
          [ev.namespace]: { ts: ev.ts, data: ev.data },
        },
      };
    }
  }
}

export function normalizeLoadedThreadState(state: ThreadState): ThreadState {
  let requestsChanged = false;
  const requests: RuntimeRequestRecord[] = state.requests.map((req): RuntimeRequestRecord => {
    if (req.status !== "pending") return req;
    requestsChanged = true;
    if (req.kind === "approval") {
      return {
        requestId: req.requestId,
        threadId: req.threadId,
        threadTitle: req.threadTitle,
        kind: "approval",
        payload: req.payload,
        openedAt: req.openedAt,
        status: "expired",
        responseCapability: "not_resumable",
        resolvedAt: state.updatedAt,
      };
    }
    return {
      ...req,
      responseCapability: "message",
    };
  });

  const hasResumablePending = requests.some(
    (r) => r.status === "pending" && r.responseCapability === "message",
  );

  let nextStatus = state.status;
  let nextActiveRunId = state.activeRunId;
  if (state.status === "running" || state.status === "queued") {
    nextStatus = hasResumablePending ? "waiting" : "interrupted";
    nextActiveRunId = null;
  } else if (state.status === "waiting" && !hasResumablePending) {
    nextStatus = "interrupted";
    nextActiveRunId = null;
  }

  const normalizedRequests = requestsChanged ? requests : state.requests;
  const nextTitleSynced = normalizedRequests.map((r) =>
    r.threadTitle === state.title ? r : { ...r, threadTitle: state.title },
  );

  if (
    !requestsChanged &&
    nextStatus === state.status &&
    nextActiveRunId === state.activeRunId
  ) {
    return {
      ...state,
      requests: nextTitleSynced,
    };
  }

  return {
    ...state,
    status: nextStatus,
    activeRunId: nextActiveRunId,
    requests: nextTitleSynced,
    hasPendingRequest: nextTitleSynced.some((r) => r.status === "pending"),
  };
}

export function foldThreadEvents(
  threadId: string,
  events: ReadonlyArray<ThreadEvent>,
  opts?: {
    storage?: SessionStorageMode;
    path?: string;
    coldLoad?: boolean;
  },
): ThreadState {
  const storage = opts?.storage ?? "local";
  const path = opts?.path ?? sessionPathForMode(storage, threadId);
  let state = createEmptyThreadState(threadId, storage, path);
  for (const ev of sortEventsDeterministic(events)) {
    state = reduceThreadEvent(state, ev);
  }
  if (opts?.coldLoad) {
    state = normalizeLoadedThreadState(state);
  } else if (state.requests.some((r) => r.threadTitle !== state.title)) {
    state = {
      ...state,
      requests: state.requests.map((r) =>
        r.threadTitle === state.title ? r : { ...r, threadTitle: state.title },
      ),
    };
  }
  return state;
}

export const projectThread = foldThreadEvents;

export function findSearchHighlightRanges(
  text: string,
  query: string,
): Array<[number, number]> {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0 || !text) return [];
  const lower = text.toLowerCase();
  const ranges: Array<[number, number]> = [];
  for (const token of tokens) {
    let idx = lower.indexOf(token);
    while (idx >= 0) {
      ranges.push([idx, idx + token.length]);
      idx = lower.indexOf(token, idx + token.length);
    }
  }
  ranges.sort((a, b) => a[0] - b[0]);
  const merged: Array<[number, number]> = [];
  for (const [start, end] of ranges) {
    const prev = merged[merged.length - 1];
    if (prev && start <= prev[1]) {
      prev[1] = Math.max(prev[1], end);
    } else {
      merged.push([start, end]);
    }
  }
  return merged;
}

function buildSearchSnippet(text: string, query: string): string {
  const compact = text.replace(/\s+/g, " ").trim();
  if (compact.length <= 140) return compact;
  const ranges = findSearchHighlightRanges(compact, query);
  const firstHit = ranges[0]?.[0] ?? 0;
  const start = Math.max(0, firstHit - 48);
  const end = Math.min(compact.length, start + 140);
  const prefix = start > 0 ? "…" : "";
  const suffix = end < compact.length ? "…" : "";
  return `${prefix}${compact.slice(start, end)}${suffix}`;
}

export function extractTimelineItemText(item: TimelineItem): string {
  if (item.kind === "user") return item.text;
  if (item.kind === "assistant") {
    return item.message.content
      .filter((part): part is { type: "text"; text: string } => part.type === "text")
      .map((part) => part.text)
      .join("\n");
  }
  if (item.kind === "custom") return item.content;
  if (item.kind === "compaction") return item.summary;
  if (item.kind === "notice") return item.summary;
  return "";
}

export function searchThreadStates(
  states: ReadonlyArray<ThreadState>,
  query: string,
  options?: { includeSubagents?: boolean; archived?: boolean; limit?: number },
): ThreadSearchMatch[] {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) return [];
  const includeSubagents = options?.includeSubagents ?? false;
  const archivedFilter = options?.archived ?? false;
  const limit = options?.limit ?? 30;

  const matches: ThreadSearchMatch[] = [];
  for (const state of states) {
    if (!includeSubagents && state.origin.kind === "subagent") continue;
    if (state.archived !== archivedFilter) continue;

    const titleLower = (state.title || "Untitled").toLowerCase();
    if (tokens.every((tok) => titleLower.includes(tok))) {
      matches.push({
        threadId: state.id,
        title: state.title || "Untitled",
        source: "title",
        snippet: state.title || "Untitled",
        messageTs: state.updatedAt,
        score: 1000 + state.updatedAt / 1e13,
      });
      continue;
    }

    for (let i = state.timeline.length - 1; i >= 0; i -= 1) {
      const item = state.timeline[i]!;
      if (item.kind !== "user" && item.kind !== "assistant") continue;
      const body = extractTimelineItemText(item);
      if (!body) continue;
      const bodyLower = body.toLowerCase();
      if (tokens.every((tok) => bodyLower.includes(tok))) {
        matches.push({
          threadId: state.id,
          title: state.title || "Untitled",
          source: "message",
          messageRole: item.kind,
          snippet: buildSearchSnippet(body, query),
          eventId: item.id,
          messageTs: item.ts,
          score: 500 + item.ts / 1e13,
        });
        break;
      }
    }
  }

  matches.sort((a, b) => b.score - a.score);
  return matches.slice(0, limit);
}

export interface ThreadStoreService {
  getStorageMode(): SessionStorageMode;
  setStorageMode(mode: SessionStorageMode): void;
  invalidateCache(): void;
  reconcileFromDisk(): Promise<void>;
  createDraft(opts?: Parameters<typeof createThreadEvents>[0]): ThreadState;
  getDraft(threadId: string): ThreadState | null;
  getCachedState(threadId: string): ThreadState | null;
  listShells(opts?: { includeArchived?: boolean; includeSubagents?: boolean }): ThreadShell[];
  listPendingRequests(threadId?: string): RuntimeRequestRecord[];
  create(opts?: Parameters<typeof createThreadEvents>[0]): Promise<ThreadState>;
  has(threadId: string): Promise<boolean>;
  get(threadId: string): Promise<ThreadState>;
  getEvents(threadId: string): Promise<ThreadEvent[]>;
  listAll(): Promise<ThreadState[]>;
  append(
    threadId: string,
    newEvent: NewThreadEvent,
  ): Promise<{ event: ThreadEvent; state: ThreadState }>;
  appendBatch(
    threadId: string,
    newEvents: ReadonlyArray<NewThreadEvent>,
  ): Promise<{ events: ThreadEvent[]; state: ThreadState }>;
  patchMeta(threadId: string, patch: ThreadMetaPatch): Promise<ThreadState>;
  delete(threadId: string, storage?: SessionStorageMode): Promise<void>;
  search(
    query: string,
    options?: { includeSubagents?: boolean; archived?: boolean; limit?: number },
  ): Promise<ThreadSearchMatch[]>;
}

const MATERIALIZING_EVENT_TYPES = new Set<ThreadEvent["type"]>([
  "item.user",
  "item.assistant",
  "item.tool_result",
  "item.custom_message",
  "context.edited",
  "context.compacted",
  "run.transition",
  "queue.updated",
  "request.opened",
  "request.resolved",
  "delegation.transition",
  "custom.state",
]);

function materializeEvent(newEvent: NewThreadEvent, minTs = 0): ThreadEvent {
  return {
    ...newEvent,
    id: newEvent.id?.trim() || `ev_${generateUuid()}`,
    ts: typeof newEvent.ts === "number" ? newEvent.ts : Math.max(Date.now(), minTs),
  } as ThreadEvent;
}

export function createThreadStorePlugin(
  fs: SessionFs,
  initialMode: SessionStorageMode = "local",
): Plugin {
  return {
    id: "core:threads",
    name: "Single-Log Event-Sourced Thread Store",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      let storageMode: SessionStorageMode = initialMode;
      const locks = new Map<string, Promise<unknown>>();
      const drafts = new Map<string, { events: ThreadEvent[]; state: ThreadState }>();
      const committedEvents = new Map<string, ThreadEvent[]>();
      const committedStates = new Map<string, ThreadState>();
      const knownTips = new Map<string, string[]>();
      let allLoadedMode: SessionStorageMode | null = null;

      const withLock = <T>(threadId: string, fn: () => Promise<T>): Promise<T> => {
        const prev = locks.get(threadId) ?? Promise.resolve();
        const next = prev.catch(() => {}).then(fn);
        locks.set(threadId, next);
        void next.finally(() => {
          if (locks.get(threadId) === next) locks.delete(threadId);
        });
        return next;
      };

      const collectPendingRequests = (targetThreadId?: string): RuntimeRequestRecord[] => {
        const out: RuntimeRequestRecord[] = [];
        for (const state of committedStates.values()) {
          if (targetThreadId && state.id !== targetThreadId) continue;
          for (const req of state.requests) {
            if (req.status === "pending") out.push(req);
          }
        }
        return out.sort((a, b) => a.openedAt - b.openedAt);
      };

      const emitShellsList = () => {
        const shells = [...committedStates.values()]
          .map(extractThreadShell)
          .sort((a, b) => b.updatedAt - a.updatedAt);
        bus.emit("threads:list", { shells });
      };

      const readDiskEvents = async (
        threadId: string,
        mode = storageMode,
      ): Promise<ThreadEvent[] | null> => {
        const path = sessionPathForMode(mode, threadId);
        const tipKey = `${mode}:${threadId}`;
        const res = await readMergedSpaceFile<ThreadEvent[]>({
          fs,
          path,
          useTips: mode === "home",
          parse: parseThreadEventsJsonl,
          merge: (logs) => mergeThreadEventLogs(logs),
          serialize: serializeThreadEventsJsonl,
        });
        if (!res.exists || res.value.length === 0) {
          knownTips.delete(tipKey);
          return null;
        }
        knownTips.set(tipKey, res.tipHexes);
        return res.value;
      };

      const commitEventsToDisk = async (
        threadId: string,
        events: ThreadEvent[],
        mode = storageMode,
      ): Promise<ThreadEvent[]> => {
        const dir = sessionDirForMode(mode);
        const path = sessionPathForMode(mode, threadId);
        const tipKey = `${mode}:${threadId}`;
        const sorted = sortEventsDeterministic(events);
        const writeRes = await writeMergedSpaceFile<ThreadEvent[]>({
          fs,
          dir,
          path,
          useTips: mode === "home",
          localValue: sorted,
          knownTipHexes: knownTips.get(tipKey) ?? [],
          parse: parseThreadEventsJsonl,
          merge: (logs) => mergeThreadEventLogs(logs),
          serialize: serializeThreadEventsJsonl,
        });
        knownTips.set(tipKey, writeRes.tipHexes);
        drafts.delete(threadId);
        committedEvents.set(threadId, writeRes.value);
        return writeRes.value;
      };

      const loadStateLocked = async (
        threadId: string,
        opts?: { coldLoad?: boolean },
      ): Promise<ThreadState> => {
        const cached = committedStates.get(threadId);
        if (cached) return cached;

        const diskEvents = await readDiskEvents(threadId, storageMode);
        if (diskEvents) {
          committedEvents.set(threadId, diskEvents);
          const state = foldThreadEvents(threadId, diskEvents, {
            storage: storageMode,
            path: sessionPathForMode(storageMode, threadId),
            coldLoad: opts?.coldLoad ?? true,
          });
          committedStates.set(threadId, state);
          return state;
        }

        const draft = drafts.get(threadId);
        if (draft) return draft.state;
        throw new Error(`Thread not found: ${threadId}`);
      };

      const listAllCommitted = async (): Promise<ThreadState[]> => {
        if (allLoadedMode !== storageMode) {
          const dir = sessionDirForMode(storageMode);
          try {
            const items = await fs.readdir(dir);
            await Promise.all(
              items
                .filter((item) => item.name.endsWith(".jsonl") && item.kind !== "Directory")
                .map(async (item) => {
                  const id = item.name.slice(0, -".jsonl".length);
                  if (committedStates.has(id)) return;
                  try {
                    await withLock(id, () => loadStateLocked(id, { coldLoad: true }));
                  } catch {
                    // Ignore unreadable/corrupt individual log files
                  }
                }),
            );
          } catch {
            // Sessions dir might not exist yet
          }
          allLoadedMode = storageMode;
        }
        return [...committedStates.values()].sort((a, b) => b.updatedAt - a.updatedAt);
      };

      const service: ThreadStoreService = {
        getStorageMode() {
          return storageMode;
        },

        setStorageMode(mode) {
          if (mode === storageMode) return;
          storageMode = mode;
          committedEvents.clear();
          committedStates.clear();
          knownTips.clear();
          allLoadedMode = null;
        },

        invalidateCache() {
          committedEvents.clear();
          committedStates.clear();
          knownTips.clear();
          allLoadedMode = null;
        },

        async reconcileFromDisk() {
          const mode = storageMode;
          const dir = sessionDirForMode(mode);
          const candidateIds = new Set<string>(committedStates.keys());
          try {
            const items = await fs.readdir(dir);
            for (const item of items) {
              if (item.name.endsWith(".jsonl") && item.kind !== "Directory") {
                candidateIds.add(item.name.slice(0, -".jsonl".length));
              }
            }
          } catch {
            // Sessions dir might not exist yet
          }

          let anyListChange = false;
          for (const threadId of candidateIds) {
            await withLock(threadId, async () => {
              if (storageMode !== mode) return;
              const diskEvents = await readDiskEvents(threadId, mode).catch(() => null);
              const prevEvents = committedEvents.get(threadId);
              if (!diskEvents || diskEvents.length === 0) {
                const hadState = committedStates.delete(threadId);
                committedEvents.delete(threadId);
                knownTips.delete(`${mode}:${threadId}`);
                if (hadState) {
                  anyListChange = true;
                  bus.emit("thread:changed", { threadId, kind: "deleted" });
                }
                return;
              }
              const mergedEvents = prevEvents
                ? mergeThreadEventLogs([prevEvents, diskEvents])
                : diskEvents;
              const changed =
                !prevEvents ||
                mergedEvents.length !== prevEvents.length ||
                mergedEvents.some((ev, i) => ev.id !== prevEvents[i]?.id);
              if (changed || !committedStates.has(threadId)) {
                committedEvents.set(threadId, mergedEvents);
                const state = foldThreadEvents(threadId, mergedEvents, {
                  storage: mode,
                  path: sessionPathForMode(mode, threadId),
                  coldLoad: true,
                });
                committedStates.set(threadId, state);
                anyListChange = true;
                bus.emit("thread:changed", {
                  threadId,
                  kind: "reloaded",
                  shell: extractThreadShell(state),
                  state,
                });
              }
            });
          }
          if (anyListChange) {
            emitShellsList();
            bus.emit("requests:changed", { requests: collectPendingRequests() });
          }
        },

        createDraft(opts) {
          const events = createThreadEvents({
            ...opts,
            scratchBase: opts?.scratchBase ?? (storageMode === "home" ? "data" : "var"),
          });
          const created = events[0] as Extract<ThreadEvent, { type: "thread.created" }>;
          const id = created.threadId;
          const state = foldThreadEvents(id, events, {
            storage: storageMode,
            path: sessionPathForMode(storageMode, id),
          });
          drafts.set(id, { events, state });
          return state;
        },

        getDraft(threadId) {
          return drafts.get(threadId)?.state ?? null;
        },

        getCachedState(threadId) {
          return committedStates.get(threadId) ?? drafts.get(threadId)?.state ?? null;
        },

        listShells(opts) {
          const includeArchived = opts?.includeArchived ?? true;
          const includeSubagents = opts?.includeSubagents ?? true;
          const result: ThreadShell[] = [];
          for (const state of committedStates.values()) {
            if (!includeArchived && state.archived) continue;
            if (!includeSubagents && state.origin.kind === "subagent") continue;
            result.push(extractThreadShell(state));
          }
          return result.sort((a, b) => b.updatedAt - a.updatedAt);
        },

        listPendingRequests(threadId) {
          return collectPendingRequests(threadId);
        },

        async create(opts) {
          const events = createThreadEvents({
            ...opts,
            scratchBase: opts?.scratchBase ?? (storageMode === "home" ? "data" : "var"),
          });
          const created = events[0] as Extract<ThreadEvent, { type: "thread.created" }>;
          const id = created.threadId;
          return withLock(id, async () => {
            const sorted = await commitEventsToDisk(id, events, storageMode);
            const state = foldThreadEvents(id, sorted, {
              storage: storageMode,
              path: sessionPathForMode(storageMode, id),
            });
            committedStates.set(id, state);
            const shell = extractThreadShell(state);
            bus.emit("thread:changed", { threadId: id, kind: "created", shell, state });
            emitShellsList();
            return state;
          });
        },

        async has(threadId) {
          if (drafts.has(threadId) || committedStates.has(threadId)) return true;
          try {
            const events = await readDiskEvents(threadId, storageMode);
            return Boolean(events && events.length > 0);
          } catch {
            return false;
          }
        },

        async get(threadId) {
          const draft = drafts.get(threadId);
          if (draft) return draft.state;
          return withLock(threadId, () => loadStateLocked(threadId, { coldLoad: true }));
        },

        async getEvents(threadId) {
          const draft = drafts.get(threadId);
          if (draft) return [...draft.events];
          return withLock(threadId, async () => {
            const cached = committedEvents.get(threadId);
            if (cached) return [...cached];
            await loadStateLocked(threadId, { coldLoad: true });
            return [...(committedEvents.get(threadId) ?? [])];
          });
        },

        listAll: listAllCommitted,

        async append(threadId, newEvent) {
          const res = await this.appendBatch(threadId, [newEvent]);
          return { event: res.events[0]!, state: res.state };
        },

        async appendBatch(threadId, newEvents) {
          if (newEvents.length === 0) {
            const state = await this.get(threadId);
            return { events: [], state };
          }
          return withLock(threadId, async () => {
            const draft = drafts.get(threadId);
            const shouldMaterializeDraft = newEvents.some((ev) =>
              MATERIALIZING_EVENT_TYPES.has(ev.type),
            );

            if (draft && !shouldMaterializeDraft) {
              let lastTs = draft.events.reduce((m, e) => Math.max(m, e.ts), 0);
              const materialized = newEvents.map((ev) => {
                const mat = materializeEvent(ev, lastTs + 1);
                lastTs = Math.max(lastTs, mat.ts);
                return mat;
              });
              let nextState = draft.state;
              const nextEvents = [...draft.events];
              for (const ev of materialized) {
                nextEvents.push(ev);
                nextState = reduceThreadEvent(nextState, ev);
              }
              drafts.set(threadId, { events: nextEvents, state: nextState });
              bus.emit("thread:changed", {
                threadId,
                kind: "updated",
                shell: extractThreadShell(nextState),
                state: nextState,
              });
              return { events: materialized, state: nextState };
            }

            let baseEvents: ThreadEvent[];
            let baseState: ThreadState;
            let wasDraft = false;

            if (draft) {
              baseEvents = draft.events;
              baseState = draft.state;
              wasDraft = true;
            } else {
              baseState = await loadStateLocked(threadId, { coldLoad: false });
              baseEvents = committedEvents.get(threadId) ?? [];
            }

            let lastTs = baseEvents.reduce((m, e) => Math.max(m, e.ts), 0);
            const materialized = newEvents.map((ev) => {
              const mat = materializeEvent(ev, lastTs + 1);
              lastTs = Math.max(lastTs, mat.ts);
              return mat;
            });

            const prevReqIds = new Set(
              baseState.requests.map((r) => `${r.requestId}:${r.status}:${r.responseCapability}`),
            );
            let nextState = baseState;
            const nextEvents = [...baseEvents];
            for (const ev of materialized) {
              nextEvents.push(ev);
              nextState = reduceThreadEvent(nextState, ev);
            }

            // Sync request titles if thread title auto-derived on item.user
            if (
              nextState.requests.some((r) => r.threadTitle !== nextState.title)
            ) {
              nextState = {
                ...nextState,
                requests: nextState.requests.map((r) =>
                  r.threadTitle === nextState.title ? r : { ...r, threadTitle: nextState.title },
                ),
              };
            }

            const finalEvents = await commitEventsToDisk(threadId, nextEvents, storageMode);
            const finalState =
              finalEvents.length !== nextEvents.length ||
              finalEvents.some((ev, idx) => ev.id !== nextEvents[idx]?.id)
                ? foldThreadEvents(threadId, finalEvents, {
                    storage: storageMode,
                    path: sessionPathForMode(storageMode, threadId),
                  })
                : nextState;
            committedStates.set(threadId, finalState);
            const shell = extractThreadShell(finalState);

            bus.emit("thread:changed", {
              threadId,
              kind: wasDraft ? "created" : "event",
              shell,
              state: finalState,
            });
            emitShellsList();

            const nextReqIds = new Set(
              finalState.requests.map((r) => `${r.requestId}:${r.status}:${r.responseCapability}`),
            );
            const reqChanged =
              materialized.some((e) => e.type === "request.opened" || e.type === "request.resolved") ||
              prevReqIds.size !== nextReqIds.size;
            if (reqChanged) {
              bus.emit("requests:changed", { requests: collectPendingRequests() });
            }

            return { events: materialized, state: finalState };
          });
        },

        async patchMeta(threadId, patch) {
          const { state } = await this.append(threadId, {
            type: "thread.meta",
            patch,
          });
          return state;
        },

        async delete(threadId, storage = storageMode) {
          await withLock(threadId, async () => {
            drafts.delete(threadId);
            committedEvents.delete(threadId);
            knownTips.delete(`${storage}:${threadId}`);
            const hadState = committedStates.delete(threadId);
            try {
              await fs.remove(sessionPathForMode(storage, threadId));
            } catch {
              // Draft-only or already removed
            }
            if (hadState) {
              bus.emit("thread:changed", { threadId, kind: "deleted" });
              emitShellsList();
              bus.emit("requests:changed", { requests: collectPendingRequests() });
            }
          });
        },

        async search(query, options) {
          const all = await listAllCommitted();
          return searchThreadStates(all, query, options);
        },
      };

      kernel.provide(TOKENS.threads, service);
    },
  };
}
