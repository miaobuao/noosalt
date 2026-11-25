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

export interface ThreadPolicy {
  runtimeMode: RuntimeMode;
  interactionMode: InteractionMode;
  maxDelegationDepth: number;
}

export type ThreadOriginKind = "root" | "fork" | "subagent" | "side_chat";

export interface ThreadOrigin {
  kind: ThreadOriginKind;
  parentThreadId: string | null;
  rootThreadId: string;
  sourceEventId?: string | null;
}

export type ThreadActor = "user" | "agent" | "system";
export type RunTrigger = "user" | "agent" | "delegation" | "wake" | "request_resume";

export type ThreadRunStatus =
  | "queued"
  | "running"
  | "waiting"
  | "completed"
  | "interrupted"
  | "failed"
  | "cancelled";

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

export type RuntimeRequestDecision =
  | "approve_once"
  | "approve_session"
  | "approve_plan"
  | "revise_plan"
  | "decline"
  | "answered"
  | "cancel";

export interface RuntimeRequestResolution {
  decision: RuntimeRequestDecision;
  feedback?: string;
  answers?: Record<string, string[]>;
}

export interface RuntimeRequestRecord {
  requestId: string;
  threadId: string;
  threadTitle: string;
  kind: RuntimeRequestKind;
  status: "pending" | "resolved" | "cancelled" | "expired";
  responseCapability: RequestResponseCapability;
  payload: RuntimeRequestPayload;
  openedAt: number;
  resolvedAt: number | null;
  resolution?: RuntimeRequestResolution;
}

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

export interface ThreadRunRecord {
  runId: string;
  ordinal: number;
  status: ThreadRunStatus;
  trigger: RunTrigger;
  startedPolicy?: ThreadPolicy;
  providerId: string | null;
  modelId: string | null;
  startedAt: number;
  completedAt: number | null;
  summary: string | null;
  error: string | null;
  structuredOutput?: unknown;
}

export type DelegationWorkState = "working" | "waiting_for_children" | "result_available";

export interface DelegationRecord {
  taskId: string;
  childThreadId: string;
  title: string;
  policy: ThreadPolicy;
  task: string;
  mode: "async" | "wait";
  status: ThreadRunStatus;
  workState: DelegationWorkState;
  hasPendingRequest?: boolean;
  outputSchema?: Record<string, unknown>;
  structuredOutput?: unknown;
  delivered: boolean;
  deliveredVia: "wait" | "status" | "read" | "wake" | "cancel" | null;
  providerId: string | null;
  modelId: string | null;
  spawnedAt: number;
  updatedAt: number;
  completedAt: number | null;
  summary: string | null;
  error: string | null;
}

export interface ThreadMetaPatch {
  title?: string;
  titleSource?: "auto" | "user" | "agent";
  pinned?: boolean;
  archived?: boolean;
  settled?: boolean;
  policy?: ThreadPolicy;
  providerId?: string;
  modelId?: string;
  thinkingLevel?: string;
  activePlan?: ActivePlanSummary | null;
}

export type ToolRecoveryKind = "TOOL_NOT_STARTED" | "TOOL_OUTCOME_UNKNOWN";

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
  | {
      id: string;
      ts: number;
      type: "run.transition";
      runId: string;
      status: ThreadRunStatus;
      trigger: RunTrigger;
      startedPolicy?: ThreadPolicy;
      providerId?: string;
      modelId?: string;
      summary?: string;
      error?: string;
      structuredOutput?: unknown;
    }
  | {
      id: string;
      ts: number;
      type: "queue.updated";
      items: QueuedInputItem[];
      held: boolean;
    }
  | {
      id: string;
      ts: number;
      type: "request.opened";
      requestId: string;
      kind: RuntimeRequestKind;
      payload: RuntimeRequestPayload;
      responseCapability: RequestResponseCapability;
    }
  | {
      id: string;
      ts: number;
      type: "request.resolved";
      requestId: string;
      status: "resolved" | "cancelled" | "expired";
      resolution?: RuntimeRequestResolution;
    }
  | {
      id: string;
      ts: number;
      type: "delegation.transition";
      taskId: string;
      childThreadId: string;
      title: string;
      policy: ThreadPolicy;
      task: string;
      mode: "async" | "wait";
      status: ThreadRunStatus;
      workState: DelegationWorkState;
      hasPendingRequest?: boolean;
      outputSchema?: Record<string, unknown>;
      structuredOutput?: unknown;
      delivered?: boolean;
      deliveredVia?: "wait" | "status" | "read" | "wake" | "cancel";
      providerId?: string;
      modelId?: string;
      summary?: string;
      error?: string;
    }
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
      code: "loadout" | "instruction";
      reason: string;
      summary: string;
      patches?: Record<string, string | null>;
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
  pinned: boolean;
  archived: boolean;
  settled: boolean;
  providerId: string | null;
  modelId: string | null;
  thinkingLevel: string | null;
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

export interface ThreadSearchMatch {
  threadId: string;
  title: string;
  source: "title" | "message";
  messageRole?: "user" | "assistant";
  snippet: string;
  eventId?: string;
  messageTs?: number;
  score: number;
}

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

export interface ProviderOptionDescriptor {
  key: string;
  label: string;
  type: "select" | "boolean" | "number" | "string";
  options?: Array<{ value: string; label: string }>;
  defaultValue?: string | number | boolean;
  description?: string;
}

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
