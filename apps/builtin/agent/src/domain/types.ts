import type { AgentTool } from "@earendil-works/pi-agent-core";
import type {
  AssistantMessage,
  ImageContent,
  Tool,
  ToolResultMessage,
  Usage,
} from "@earendil-works/pi-ai";
import type {
  LlmApiKind,
  LlmProviderProfile,
  McpServerProfile,
} from "../config/agentConfigStore.ts";
import type { AgentThinkingLevel } from "../llm/modelCatalog.ts";
import type { ModelsDevCatalogMap } from "../query/queryClient.ts";

export type SessionStorageMode = "home" | "local";
export type RuntimeMode = "read-only" | "approval-required" | "auto";
export type InteractionMode = "default" | "plan";

export const SCRATCH_WORKSPACE_ID = "ws_scratch" as const;

export type WorkspaceFolderRef =
  | {
      kind: "space";
      id: string;
      label: string;
      spaceHex: string;
      spaceSubpath: string;
      mountPoint: string;
      writable: boolean;
    }
  | {
      kind: "scratch";
      id: string;
      label: string;
      scratchPath: string;
    };

export interface AgentWorkspace {
  id: string;
  name: string;
  folders: WorkspaceFolderRef[];
  primaryFolderId?: string;
  defaultPolicy?: Partial<ThreadPolicy>;
  defaultProviderId?: string;
  defaultModelId?: string;
  pinned?: boolean;
  archived?: boolean;
  createdAt: number;
  updatedAtMs: number;
}

export interface ResolvedWorkspaceFolder {
  id: string;
  kind: "space" | "scratch";
  label: string;
  path: string;
  primary: boolean;
  mounted: boolean;
  writable: boolean;
  desiredWritable: boolean;
  sourceLabel: string;
  spaceHex?: string;
  spaceSubpath?: string;
}

export interface ResolvedThreadWorkspace {
  workspaceId: string;
  isScratch: boolean;
  name: string;
  folders: ResolvedWorkspaceFolder[];
  primaryRoot: string | null;
  mountedRoots: string[];
  missingSpaceFolders: ResolvedWorkspaceFolder[];
  otherNamespaceMounts: Array<{
    mountPoint: string;
    writable: boolean;
    sourceLabel: string;
  }>;
}

export interface ThreadPolicy {
  runtimeMode: RuntimeMode;
  interactionMode: InteractionMode;
  maxDelegationDepth: number;
}

export type ThreadOriginKind = "root" | "fork" | "subagent" | "side_chat";

export type ThreadOrigin =
  | {
      kind: "root";
      rootThreadId: string;
    }
  | {
      kind: "fork";
      parentThreadId: string;
      rootThreadId: string;
      sourceEventId: string | null;
    }
  | {
      kind: "subagent";
      parentThreadId: string;
      rootThreadId: string;
    }
  | {
      kind: "side_chat";
      parentThreadId: string;
      rootThreadId: string;
    };

export type ThreadActor = "user" | "agent" | "system";
export type RunTrigger = "user" | "agent" | "delegation" | "wake" | "request_resume";

export type ActiveThreadRunStatus = "queued" | "running" | "waiting";
export type TerminalThreadRunStatus = "completed" | "interrupted" | "failed" | "cancelled";
export type ThreadRunStatus = ActiveThreadRunStatus | TerminalThreadRunStatus;

export type ThreadStatus = "idle" | ThreadRunStatus;

export interface AttachmentRef {
  id: string;
  name: string;
  vfsPath: string;
  mimeType: string;
  kind: "image" | "file";
  sizeBytes: number;
}

export type UserItemSource =
  | "human"
  | "delegation"
  | "merge_back"
  | "wake"
  | "side_chat_seed"
  | "request_resume"
  | "skill";

export type RuntimeRequestKind = "approval" | "user_input" | "plan_approval";

/**
 * Recovery capability across timeouts and page reloads:
 * - live:          blocked on an active in-memory Promise in the current browser session
 * - message:       resumable across timeouts or page reloads via `item.user(source: "request_resume")`
 * - not_resumable: depended on a live tool call stack that died on reload (e.g. tool approval)
 */
export type RequestResponseCapability = "live" | "message" | "not_resumable";

export interface ApprovalRequestPayload {
  toolCallId: string;
  parentToolCallId?: string;
  toolName: string;
  args: Record<string, unknown>;
  diffPreview?: { diff: string; addedLines: number; removedLines: number };
}

export interface UserInputQuestion {
  id: string;
  question: string;
  options: Array<{ label: string; description?: string }>;
  multiSelect?: boolean;
  allowCustom?: boolean;
}

export interface UserInputRequestPayload {
  toolCallId: string;
  questions: UserInputQuestion[];
}

export interface PlanApprovalRequestPayload {
  planId: string;
  title: string;
  path: string;
  markdown: string;
  toolCallId: string;
}

export type RuntimeRequestPayload =
  | ApprovalRequestPayload
  | UserInputRequestPayload
  | PlanApprovalRequestPayload;

export type RuntimeRequestPayloadByKind = {
  approval: ApprovalRequestPayload;
  user_input: UserInputRequestPayload;
  plan_approval: PlanApprovalRequestPayload;
};

export type ApprovalResolution = {
  decision: "approve_once" | "approve_session" | "decline" | "cancel";
  feedback?: string;
};

export type UserInputResolution =
  | {
      decision: "answered";
      answers: Record<string, string[]>;
      feedback?: string;
    }
  | {
      decision: "cancel";
      feedback?: string;
    };

export type PlanApprovalResolution =
  | {
      decision: "approve_plan" | "cancel";
      feedback?: string;
    }
  | {
      decision: "revise_plan";
      feedback?: string;
    };

export type RuntimeRequestResolution =
  | ApprovalResolution
  | UserInputResolution
  | PlanApprovalResolution;

export type RuntimeRequestResolutionByKind = {
  approval: ApprovalResolution;
  user_input: UserInputResolution;
  plan_approval: PlanApprovalResolution;
};

export type RuntimeRequestDecision = RuntimeRequestResolution["decision"];

type ExpandStatus<S extends string, Body> = S extends string
  ? { status: S } & Body
  : never;

export type RequestLifecycle<R> =
  | { status: "pending"; resolvedAt: null }
  | { status: "resolved"; resolvedAt: number; resolution: R }
  | ExpandStatus<"cancelled" | "expired", { resolvedAt: number; resolution?: R }>;

interface RuntimeRequestBase {
  requestId: string;
  threadId: string;
  threadTitle: string;
  responseCapability: RequestResponseCapability;
  openedAt: number;
}

export type ApprovalRequestRecord = RuntimeRequestBase & {
  kind: "approval";
  payload: ApprovalRequestPayload;
} & RequestLifecycle<ApprovalResolution>;

export type UserInputRequestRecord = RuntimeRequestBase & {
  kind: "user_input";
  payload: UserInputRequestPayload;
} & RequestLifecycle<UserInputResolution>;

export type PlanApprovalRequestRecord = RuntimeRequestBase & {
  kind: "plan_approval";
  payload: PlanApprovalRequestPayload;
} & RequestLifecycle<PlanApprovalResolution>;

export type RuntimeRequestRecord =
  | ApprovalRequestRecord
  | UserInputRequestRecord
  | PlanApprovalRequestRecord;

export type ContextLayer = "instruction" | "runtime_fact";

export interface ContextBaselineSnapshot {
  sections: Record<string, string>;
  tools: Tool[];
}

export interface ActivePlanSummary {
  planId: string;
  title: string;
  path: string;
  status: "proposed" | "approved";
  updatedAt: number;
}

export interface CompactionDetails {
  readFiles: string[];
  modifiedFiles: string[];
  activePlanPath?: string;
}

export interface CompactionRecord {
  id: string;
  ts: number;
  summary: string;
  firstKeptEventId: string;
  tokensBefore: number;
  baselineSnapshot: ContextBaselineSnapshot;
  details?: CompactionDetails;
  usage?: Usage;
}

export interface QueuedInputItem {
  id: string;
  kind: "steer" | "followUp";
  text: string;
  attachments?: AttachmentRef[];
  images?: ImageContent[];
  trigger?: RunTrigger;
  source?: UserItemSource;
  meta?: Record<string, unknown>;
  createdAt: number;
}

export interface QueueState {
  items: QueuedInputItem[];
  held: boolean;
  updatedAt: number;
}

interface ThreadRunRecordBase {
  runId: string;
  ordinal: number;
  trigger: RunTrigger;
  startedPolicy?: ThreadPolicy;
  providerId: string | null;
  modelId: string | null;
  startedAt: number;
}

export type ThreadRunRecord =
  | ExpandStatus<
      ActiveThreadRunStatus,
      ThreadRunRecordBase & {
        completedAt: null;
        summary: null;
        error: null;
      }
    >
  | (ThreadRunRecordBase & {
      status: "completed";
      completedAt: number;
      summary: string | null;
      error: null;
      structuredOutput?: unknown;
    })
  | (ThreadRunRecordBase & {
      status: "failed";
      completedAt: number;
      summary: string | null;
      error: string;
    })
  | ExpandStatus<
      "interrupted" | "cancelled",
      ThreadRunRecordBase & {
        completedAt: number;
        summary: string | null;
        error: string | null;
      }
    >;

export type DelegationWorkState = "working" | "waiting_for_children" | "result_available";
export type DelegationDeliveredVia = "wait" | "status" | "read" | "wake" | "cancel";

export type DelegationDelivery =
  | {
      delivered: false;
      deliveredVia: null;
    }
  | {
      delivered: true;
      deliveredVia: DelegationDeliveredVia;
    };

interface DelegationRecordBase {
  taskId: string;
  childThreadId: string;
  title: string;
  policy: ThreadPolicy;
  task: string;
  mode: "async" | "wait";
  hasPendingRequest?: boolean;
  outputSchema?: Record<string, unknown>;
  providerId: string | null;
  modelId: string | null;
  spawnedAt: number;
  updatedAt: number;
}

export type DelegationRecordOutcome =
  | ExpandStatus<
      ActiveThreadRunStatus,
      {
        workState: "working" | "waiting_for_children";
        completedAt: null;
        summary: null;
        error: null;
        structuredOutput?: undefined;
      }
    >
  | {
      status: "completed";
      workState: "result_available";
      completedAt: number;
      summary: string | null;
      error: null;
      structuredOutput?: unknown;
    }
  | {
      status: "failed";
      workState: "result_available";
      completedAt: number;
      summary: string | null;
      error: string;
      structuredOutput?: undefined;
    }
  | ExpandStatus<
      "interrupted" | "cancelled",
      {
        workState: "result_available";
        completedAt: number;
        summary: string | null;
        error: string | null;
        structuredOutput?: undefined;
      }
    >;

export type DelegationRecord = DelegationRecordBase & DelegationDelivery & DelegationRecordOutcome;

export interface ThreadMetaPatch {
  title?: string;
  titleSource?: "auto" | "user" | "agent";
  pinned?: boolean;
  archived?: boolean;
  settled?: boolean;
  workspaceId?: string;
  scratchDir?: string | null;
  policy?: ThreadPolicy;
  providerId?: string;
  modelId?: string;
  thinkingLevel?: AgentThinkingLevel;
  activePlan?: ActivePlanSummary | null;
}

export type ToolRecoveryKind = "TOOL_NOT_STARTED" | "TOOL_OUTCOME_UNKNOWN";

interface RunTransitionEventBase {
  id: string;
  ts: number;
  type: "run.transition";
  runId: string;
  trigger: RunTrigger;
  startedPolicy?: ThreadPolicy;
  providerId?: string;
  modelId?: string;
}

export type RunTransitionEvent =
  | ExpandStatus<ActiveThreadRunStatus, RunTransitionEventBase>
  | (RunTransitionEventBase & {
      status: "completed";
      summary?: string;
      structuredOutput?: unknown;
    })
  | (RunTransitionEventBase & {
      status: "failed";
      summary?: string;
      error: string;
    })
  | ExpandStatus<
      "interrupted" | "cancelled",
      RunTransitionEventBase & {
        summary?: string;
        error?: string;
      }
    >;

export type RequestOpenedEvent =
  | {
      id: string;
      ts: number;
      type: "request.opened";
      requestId: string;
      kind: "approval";
      payload: ApprovalRequestPayload;
      responseCapability: RequestResponseCapability;
    }
  | {
      id: string;
      ts: number;
      type: "request.opened";
      requestId: string;
      kind: "user_input";
      payload: UserInputRequestPayload;
      responseCapability: RequestResponseCapability;
    }
  | {
      id: string;
      ts: number;
      type: "request.opened";
      requestId: string;
      kind: "plan_approval";
      payload: PlanApprovalRequestPayload;
      responseCapability: RequestResponseCapability;
    };

export type RequestResolvedEvent =
  | {
      id: string;
      ts: number;
      type: "request.resolved";
      requestId: string;
      status: "resolved";
      resolution: RuntimeRequestResolution;
    }
  | ExpandStatus<
      "cancelled" | "expired",
      {
        id: string;
        ts: number;
        type: "request.resolved";
        requestId: string;
        resolution?: RuntimeRequestResolution;
      }
    >;

export type DelegationTransitionDelivery =
  | { delivered?: false; deliveredVia?: undefined }
  | { delivered: true; deliveredVia: DelegationDeliveredVia };

export type DelegationTransitionOutcome =
  | ExpandStatus<
      ActiveThreadRunStatus,
      {
        workState: "working" | "waiting_for_children";
      }
    >
  | {
      status: "completed";
      workState: "result_available";
      summary?: string;
      structuredOutput?: unknown;
    }
  | {
      status: "failed";
      workState: "result_available";
      summary?: string;
      error: string;
    }
  | ExpandStatus<
      "interrupted" | "cancelled",
      {
        workState: "result_available";
        summary?: string;
        error?: string;
      }
    >;

export type DelegationTransitionEvent = {
  id: string;
  ts: number;
  type: "delegation.transition";
  taskId: string;
  childThreadId: string;
  title: string;
  policy: ThreadPolicy;
  task: string;
  mode: "async" | "wait";
  hasPendingRequest?: boolean;
  outputSchema?: Record<string, unknown>;
  providerId?: string;
  modelId?: string;
} & DelegationTransitionDelivery &
  DelegationTransitionOutcome;

export type ThreadEvent =
  | {
      id: string;
      ts: number;
      type: "thread.created";
      threadId: string;
      origin: ThreadOrigin;
      policy: ThreadPolicy;
      title: string;
      createdBy: ThreadActor;
      workspaceId?: string;
      scratchDir?: string | null;
    }
  | {
      id: string;
      ts: number;
      type: "thread.meta";
      patch: ThreadMetaPatch;
    }
  | {
      id: string;
      ts: number;
      type: "item.user";
      text: string;
      attachments?: AttachmentRef[];
      images?: ImageContent[];
      source: UserItemSource;
      meta?: Record<string, unknown>;
    }
  | {
      id: string;
      ts: number;
      type: "item.assistant";
      message: AssistantMessage;
      prefixDigest?: string;
    }
  | {
      id: string;
      ts: number;
      type: "item.tool_result";
      message: ToolResultMessage;
      recoveryKind?: ToolRecoveryKind;
    }
  | {
      id: string;
      ts: number;
      type: "item.custom_message";
      customType: string;
      content: string;
      display: boolean;
      details?: unknown;
    }
  | {
      id: string;
      ts: number;
      type: "context.baseline";
      baseline: ContextBaselineSnapshot;
    }
  | {
      id: string;
      ts: number;
      type: "context.section_patched";
      layer: ContextLayer;
      patches: Record<string, string | null>;
      reason: string;
    }
  | {
      id: string;
      ts: number;
      type: "tools.loadout_patched";
      added?: Tool[];
      removed?: string[];
      reason: string;
    }
  | {
      id: string;
      ts: number;
      type: "context.edited";
      targetEventId: string;
      replacement: { content: string } | null;
      reason?: string;
    }
  | {
      id: string;
      ts: number;
      type: "context.compacted";
      summary: string;
      firstKeptEventId: string;
      tokensBefore: number;
      baselineSnapshot: ContextBaselineSnapshot;
      details?: CompactionDetails;
      usage?: Usage;
    }
  | RunTransitionEvent
  | {
      id: string;
      ts: number;
      type: "queue.updated";
      items: QueuedInputItem[];
      held: boolean;
    }
  | RequestOpenedEvent
  | RequestResolvedEvent
  | DelegationTransitionEvent
  | {
      id: string;
      ts: number;
      type: "custom.state";
      namespace: string;
      data: unknown;
    };

export type NewThreadEvent = ThreadEvent extends infer E
  ? E extends { id: string; ts: number }
    ? Omit<E, "id" | "ts"> & { id?: string; ts?: number }
    : never
  : never;

export type TimelineItem =
  | {
      kind: "user";
      id: string;
      ts: number;
      text: string;
      attachments?: AttachmentRef[];
      images?: ImageContent[];
      source: UserItemSource;
      meta?: Record<string, unknown>;
    }
  | {
      kind: "assistant";
      id: string;
      ts: number;
      message: AssistantMessage;
      prefixDigest?: string;
    }
  | {
      kind: "tool_result";
      id: string;
      ts: number;
      message: ToolResultMessage;
      recoveryKind?: ToolRecoveryKind;
    }
  | {
      kind: "custom";
      id: string;
      ts: number;
      customType: string;
      content: string;
      details?: unknown;
    }
  | {
      kind: "compaction";
      id: string;
      ts: number;
      summary: string;
      tokensBefore: number;
      details?: CompactionDetails;
    }
  | {
      kind: "notice";
      id: string;
      ts: number;
      code: "instruction";
      reason: string;
      summary: string;
      patches: Record<string, string | null>;
    }
  | {
      kind: "notice";
      id: string;
      ts: number;
      code: "loadout";
      reason: string;
      summary: string;
      addedTools?: string[];
      removedTools?: string[];
    };

/**
 * Lightweight sidebar / switcher / badge slice projected per thread.
 * Allows thread-list sorting and unread/waiting counters to update without
 * touching heavy timeline arrays.
 */
export interface ThreadShell {
  id: string;
  storage: SessionStorageMode;
  path: string;
  title: string;
  titleSource: "auto" | "user" | "agent" | null;
  createdAt: number;
  updatedAt: number;
  createdBy: ThreadActor;
  origin: ThreadOrigin;
  policy: ThreadPolicy;
  workspaceId: string;
  scratchDir: string | null;
  pinned: boolean;
  archived: boolean;
  settled: boolean;
  providerId: string | null;
  modelId: string | null;
  thinkingLevel: AgentThinkingLevel | null;
  activePlan: ActivePlanSummary | null;
  status: ThreadStatus;
  activeRunId: string | null;
  hasPendingRequest: boolean;
  queuedCount: number;
  queueHeld: boolean;
  messageCount: number;
}

/**
 * Single event-sourced aggregate folded incrementally from `ThreadEvent[]`.
 */
export interface ThreadState extends ThreadShell {
  timeline: TimelineItem[];
  wireEvents: ThreadEvent[];
  baseline: ContextBaselineSnapshot | null;
  instructionSections: Record<string, string>;
  runtimeFactSections: Record<string, string>;
  activeTools: Tool[];
  editsByTargetId: Record<string, { content: string } | null>;
  compactions: CompactionRecord[];
  latestCompaction: CompactionRecord | null;
  customStates: Record<string, { ts: number; data: unknown }>;
  runs: ThreadRunRecord[];
  delegations: DelegationRecord[];
  requests: RuntimeRequestRecord[];
  queue: QueueState;
}

export type ThreadSearchMatch =
  | {
      threadId: string;
      title: string;
      source: "title";
      snippet: string;
      messageTs: number;
      score: number;
    }
  | {
      threadId: string;
      title: string;
      source: "message";
      messageRole: "user" | "assistant";
      snippet: string;
      eventId: string;
      messageTs: number;
      score: number;
    };

export interface RetryStatus {
  attempt: number;
  max: number;
  untilTs: number;
}

export interface TurnSpeedMetrics {
  ttftMs: number;
  durationMs: number;
  outputTokens: number;
  tokPerSec: number;
  estimated: boolean;
}

export type ToolExposure = "direct" | "model-only" | "codemode" | "deferred" | "hidden";
export type ToolEffect = "read" | "write" | "exec" | "external" | "control";

export interface ToolRunContext {
  threadId: string;
  originKind: ThreadOriginKind;
  policy: ThreadPolicy;
  workspaceId?: string;
  scratchDir?: string | null;
  activeTools?: Tool[];
  signal?: AbortSignal;
  toolCallId?: string;
  parentToolCallId?: string;
  onToolEvent?: (ev: Record<string, unknown>) => void;
}

export interface ToolSpec {
  id: string;
  name: string;
  description?: string;
  parametersSchema?: Record<string, unknown>;
  namespace: string;
  effect: ToolEffect;
  exposure: ToolExposure;
  readOnlyHint?: boolean;
  supportsReadOnlySandbox?: boolean;
  pluginId: string;
  deferred?: boolean;
  spillPolicy?: "default" | "never";
  allowSubagent?: boolean;
  create: (ctx: ToolRunContext) => AgentTool<any> | null;
  previewDiff?: (
    args: Record<string, unknown>,
    ctx: ToolRunContext,
  ) => Promise<{ diff: string; addedLines: number; removedLines: number } | undefined>;
}

export interface ToolCatalogEntry {
  name: string;
  namespace: string;
  description: string;
  effect: ToolEffect;
  exposure: ToolExposure;
  readOnlyHint: boolean;
  pluginId: string;
}

export interface ContextSectionRegistration {
  key: string;
  layer: ContextLayer;
  ownerPluginId: string;
  priority: number;
  maxBytes?: number;
  render: (ctx: {
    threadId: string;
    origin: ThreadOrigin;
    policy: ThreadPolicy;
    activePlan: ActivePlanSummary | null;
    workspaceId?: string;
    scratchDir?: string | null;
  }) => string | null | Promise<string | null>;
}

export interface WireModelCompat {
  supportsMidConvoSystemMessages: boolean;
  requiresNonEmptyTools: boolean;
  supportsThinkingSignature: boolean;
  supportsStrictJsonSchema: boolean;
  supportsDeveloperRole?: boolean;
  supportsStore?: boolean;
  maxTokensField?: "max_completion_tokens" | "max_tokens";
}

interface ProviderOptionDescriptorBase {
  key: string;
  label: string;
  description?: string;
}

export type ProviderOptionDescriptor =
  | (ProviderOptionDescriptorBase & {
      type: "select";
      options: Array<{ value: string; label: string }>;
      defaultValue?: string;
    })
  | (ProviderOptionDescriptorBase & {
      type: "boolean";
      defaultValue?: boolean;
    })
  | (ProviderOptionDescriptorBase & {
      type: "number";
      defaultValue?: number;
    })
  | (ProviderOptionDescriptorBase & {
      type: "string";
      defaultValue?: string;
    });

export interface SlashCommandSpec {
  name: string;
  usage: string;
  description: string;
  pluginId: string;
  handler: (args: string, ctx: { threadId: string }) => void | Promise<void>;
}

export interface ProviderSummary {
  providers: LlmProviderProfile[];
  mcpServers: McpServerProfile[];
  catalog: ModelsDevCatalogMap;
  activeProviderId: string;
  activeModelId: string;
  thinkingLevel: AgentThinkingLevel;
}

export type { LlmApiKind, LlmProviderProfile, McpServerProfile, AgentThinkingLevel };
