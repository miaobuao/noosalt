import type { Tool } from "@earendil-works/pi-ai";
import type { NoosaltApi } from "@noosalt/sdk";
import type {
  AttachmentRef,
  CompactionRecord,
  DelegationRecord,
  NewThreadEvent,
  RuntimeRequestRecord,
  SessionStorageMode,
  ThreadActor,
  ThreadEvent,
  ThreadMetaPatch,
  ThreadOrigin,
  ThreadPolicy,
  ThreadSearchMatch,
  ThreadShell,
  ThreadState,
  ThreadStatus,
  TimelineItem,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { readMergedSpaceFile, writeMergedSpaceFile } from "../../storage/spaceSyncedFile.ts";
import { generateUuid } from "../../utils/id.ts";
export { generateUuid } from "../../utils/id.ts";

export type SessionVfs = Pick<
  NoosaltApi["vfs"],
  "mkdir" | "readdir" | "readText" | "writeText" | "remove" | "readTips" | "readVersionText" | "mergeWrite"
>;

export const SESSION_SCHEMA_VERSION = 3 as const;

export function sessionDirForMode(mode: SessionStorageMode): string {
  return mode === "local" ? "/var/sessions" : "/home/sessions";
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
  providerId?: string;
  modelId?: string;
  thinkingLevel?: string;
}): ThreadEvent[] {
  const id = opts?.id?.trim() || `thr_${generateUuid()}`;
  const now = Date.now();
  const createdBy = opts?.createdBy ?? "user";
  const origin: ThreadOrigin = opts?.origin ?? {
    kind: "root",
    parentThreadId: null,
    rootThreadId: id,
  };
  const policy = opts?.policy ?? defaultPolicyForOrigin(createdBy, origin);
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
  return [...events].sort((a, b) => (a.ts !== b.ts ? a.ts - b.ts : a.id.localeCompare(b.id)));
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

function isThreadEventRecord(raw: unknown): raw is ThreadEvent {
  if (!raw || typeof raw !== "object") return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.id === "string" &&
    typeof obj.ts === "number" &&
    typeof obj.type === "string"
  );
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
    parentThreadId: null,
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
      return {
        ...prev,
        id: ev.threadId,
        origin: ev.origin,
        policy: ev.policy,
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
      if (existingIdx >= 0) {
        const existing = runs[existingIdx]!;
        runs[existingIdx] = {
          ...existing,
          status: ev.status,
          ...(ev.providerId !== undefined ? { providerId: ev.providerId } : {}),
          ...(ev.modelId !== undefined ? { modelId: ev.modelId } : {}),
          ...(ev.startedPolicy !== undefined ? { startedPolicy: ev.startedPolicy } : {}),
          ...(ev.summary !== undefined ? { summary: ev.summary } : {}),
          ...(ev.error !== undefined ? { error: ev.error } : {}),
          ...(ev.structuredOutput !== undefined ? { structuredOutput: ev.structuredOutput } : {}),
          completedAt: isTerminalRunStatus(ev.status) ? ev.ts : existing.completedAt,
        };
      } else {
        runs.push({
          runId: ev.runId,
          ordinal: runs.length + 1,
          status: ev.status,
          trigger: ev.trigger,
          startedPolicy: ev.startedPolicy,
          providerId: ev.providerId ?? null,
          modelId: ev.modelId ?? null,
          startedAt: ev.ts,
          completedAt: isTerminalRunStatus(ev.status) ? ev.ts : null,
          summary: ev.summary ?? null,
          error: ev.error ?? null,
          structuredOutput: ev.structuredOutput,
        });
      }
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
      const record: RuntimeRequestRecord = {
        requestId: ev.requestId,
        threadId: prev.id,
        threadTitle: prev.title,
        kind: ev.kind,
        status: "pending",
        responseCapability: ev.responseCapability,
        payload: ev.payload,
        openedAt: idx >= 0 ? nextRequests[idx]!.openedAt : ev.ts,
        resolvedAt: null,
      };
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
      const nextRequests = prev.requests.map((req) =>
        req.requestId === ev.requestId
          ? {
              ...req,
              status: ev.status,
              resolvedAt: ev.ts,
              resolution: ev.resolution,
            }
          : req,
      );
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
      const nextRec: DelegationRecord = {
        taskId: ev.taskId,
        childThreadId: ev.childThreadId,
        title: ev.title,
        policy: ev.policy,
        task: ev.task,
        mode: ev.mode,
        status: ev.status,
        workState: ev.workState,
        hasPendingRequest: ev.hasPendingRequest ?? prevRec?.hasPendingRequest,
        outputSchema: ev.outputSchema ?? prevRec?.outputSchema,
        structuredOutput: ev.structuredOutput ?? prevRec?.structuredOutput,
        delivered: ev.delivered ?? prevRec?.delivered ?? false,
        deliveredVia: ev.deliveredVia ?? prevRec?.deliveredVia ?? null,
        providerId: ev.providerId ?? prevRec?.providerId ?? null,
        modelId: ev.modelId ?? prevRec?.modelId ?? null,
        spawnedAt: prevRec?.spawnedAt ?? ev.ts,
        updatedAt: ev.ts,
        completedAt: isTerminalRunStatus(ev.status)
          ? prevRec?.completedAt ?? ev.ts
          : prevRec?.completedAt ?? null,
        summary: ev.summary ?? prevRec?.summary ?? null,
        error: ev.error ?? prevRec?.error ?? null,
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
  const requests = state.requests.map((req) => {
    if (req.status !== "pending") return req;
    requestsChanged = true;
    if (req.kind === "approval") {
      return {
        ...req,
        status: "expired" as const,
        responseCapability: "not_resumable" as const,
        resolvedAt: req.resolvedAt ?? state.updatedAt,
      };
    }
    return {
      ...req,
      responseCapability: "message" as const,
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
  vfs: SessionVfs,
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
          vfs,
          path,
          useTips: mode === "home",
          parse: parseThreadEventsJsonl,
          merge: (logs) => mergeThreadEventLogs(logs),
          serialize: serializeThreadEventsJsonl,
        });
        if (!res.exists || !res.value || res.value.length === 0) {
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
          vfs,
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
            const items = await vfs.readdir(dir);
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
            const items = await vfs.readdir(dir);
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
          const events = createThreadEvents(opts);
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
          const events = createThreadEvents(opts);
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
              await vfs.remove(sessionPathForMode(storage, threadId));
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
