import { createEffect, createMemo, createSignal, onCleanup, onMount, untrack } from "solid-js";
import {
  createJsonPrefsStore,
  getSpaceKernel,
  localizeError,
  localizeSpaceKernelErrorCode,
  type SpaceKernelErrorCode,
  type FsMountInfo,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelMeta } from "@spacekernel/sdk-solid";
import type { AssistantMessage } from "@earendil-works/pi-ai";
import {
  detectImageMimeFromBytes,
  inferMimeType,
  prepareAttachmentsForLlm,
  stageAttachmentToFs,
  uint8ArrayToBase64,
  type AttachmentOrigin,
  type StagedAttachment,
} from "../attachments/attachmentStore";
import { bootstrapAgentKernel } from "../bootstrap";
import {
  SCRATCH_WORKSPACE_ID,
  type AgentThinkingLevel,
  type AgentWorkspace,
  type ApprovalRequestRecord,
  type AttachmentRef,
  type DelegationRecord,
  type InteractionMode,
  type LlmProviderProfile,
  type McpServerProfile,
  type PlanApprovalRequestRecord,
  type QueuedInputItem,
  type ResolvedThreadWorkspace,
  type RuntimeMode,
  type RuntimeRequestRecord,
  type RuntimeRequestResolution,
  type SessionStorageMode,
  type ThreadSearchMatch,
  type ThreadShell,
  type ThreadState,
  type TimelineItem,
  type TurnSpeedMetrics,
  type UserInputRequestRecord,
  type WorkspaceFolderRef,
} from "../domain/types";
import { buildScratchDirPath } from "../config/workspaceStore";
import { findAgentHomeMount, setActiveAgentHomeRoot } from "../config/homeRoot";
import { isWorkspaceHandleMount } from "../context/workspaceContext";
import type {
  WorkspaceModalState,
  WorkspaceModalSubmitPayload,
} from "../components/WorkspaceModal";
import { generateUuid } from "../utils/id";
import type { Kernel } from "../kernel/kernel";
import { TOKENS } from "../kernel/tokens";
import { buildPiModel } from "../llm/modelCatalog";
import { useMessages } from "../locales";
import type { CodemodeMode } from "../plugins/features/codemode/codemodePlugin";
import { TOKEN_SPEED_STATUS_KEY } from "../plugins/features/tokenSpeedPlugin";
import {
  createThreadEvents,
  extractThreadShell,
  foldThreadEvents,
} from "../plugins/core/threadStorePlugin";
import { compileWireTranscript } from "../runtime/wireCompiler";
import { STATIC_SYSTEM_PROMPT } from "../context/workspaceContext";
import type { ModelsDevCatalogMap } from "../query/queryClient";
import { ConfigError } from "../plugins/core/configPlugin";
import {
  CompactionError,
  estimateContextTokens,
} from "../session/compaction";
import { resolveAgentLayoutTier } from "../threads/threadUiHelpers";
import {
  discoverWorkspaceProjectInstructions,
  type ProjectInstructionFile,
} from "../context/workspaceContext";
import { copyTextToClipboard } from "../utils/clipboard";
import type {
  PaletteActionId,
  PaletteOpenThreadOptions,
} from "../components/CommandPalette";
import type { RichComposerHandle, ComposerAttachmentInsertion } from "../components/RichComposer";
import type { ThreadRowItem, ThreadUndoNoticeState } from "../components/ThreadList";
import type { LiveThreadView } from "../runtime/liveStreamHub";

export interface SlashCommandItem {
  name: string;
  usage: string;
  desc: string;
  badge?: string;
  badgeActive?: boolean;
  kind: "command" | "skill";
}

export interface SlashArgOption {
  command: string;
  value: string;
  label: string;
  desc: string;
  active: boolean;
}

export type SlashPopupState =
  | { mode: "closed" }
  | { mode: "commands"; items: SlashCommandItem[] }
  | { mode: "args"; command: string; items: SlashArgOption[] }
  | { mode: "hint"; command: string; hint: string };

export interface ComposerNoticeState {
  id: number;
  level: "info" | "warn";
  message: string;
}

export type CommandInspectorCard =
  | {
      kind: "skills";
      skills: Array<{
        name: string;
        description: string;
        source: "builtin" | "home" | "workspace";
        path: string;
      }>;
    }
  | {
      kind: "mcp";
      servers: Array<{
        id: string;
        name: string;
        url: string;
        toolCount: number;
      }>;
    }
  | {
      kind: "speed";
      turns: number;
      last?: { tokPerSec: number; ttftMs: number; outputTokens: number };
      avgTokPerSec?: number;
      avgTtftMs?: number;
      totalOutputTokens?: number;
    }
  | {
      kind: "plan_status";
      mode: InteractionMode;
      staged: boolean;
      activePlan: {
        title: string;
        status: "proposed" | "approved";
        path: string;
      } | null;
    };

export interface FeedApiHandle {
  scrollToBottom: (force?: boolean, opts?: { smooth?: boolean }) => void;
  remeasureVisible: () => void;
  jumpToEventId: (eventId: string, highlightQuery?: string) => void;
  scrollToMainApproval: () => void;
}

export type SidePaneState =
  | { open: false }
  | { open: true; thread: ThreadState; liveView: LiveThreadView };

export type ActivePopover = "none" | "sessions" | "model" | "palette" | "workspace";

const RUNTIME_MODE_ORDER: RuntimeMode[] = ["read-only", "approval-required", "auto"];
const THINKING_CYCLE: AgentThinkingLevel[] = ["off", "minimal", "low", "medium", "high"];

function makeInitialDraftState(): ThreadState {
  const events = createThreadEvents({
    createdBy: "user",
    origin: { kind: "root", rootThreadId: "" },
    policy: { runtimeMode: "approval-required", interactionMode: "default", maxDelegationDepth: 2 },
    scratchBase: "var",
  });
  return foldThreadEvents("draft", events, { storage: "local" });
}

function emptyLiveView(threadId: string): LiveThreadView {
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

function fileToFallbackName(f: File): string {
  if (f.name && f.name.trim().length > 0) return f.name;
  if (f.type && f.type.startsWith("image/")) {
    const subtype = f.type.split("/")[1]?.split(";")[0]?.trim() || "png";
    return `pasted-image.${subtype === "jpeg" ? "jpg" : subtype}`;
  }
  if (f.type === "text/plain") return "pasted-text.txt";
  return "attachment.bin";
}

/**
 * Three-tier SolidJS state container:
 * - Tier 1 (`threadShells`): sidebar, badges, search
 * - Tier 2 (`currentThread` + `currentTimeline`): `Object.is`-stable historical timeline
 * - Tier 3 (`liveView` / `sideLiveView`): 100ms-throttled ephemeral streaming bypass
 */
export function useAgentState() {
  const api = getSpaceKernel();
  const meta = useSpaceKernelMeta();
  const locale = useLocale();
  const t = useMessages();

  const formatAgentError = (err: unknown, fallback?: string): string => {
    const msg = t();
    if (err instanceof ConfigError) {
      switch (err.code) {
        case "no_enabled_providers":
          return msg.noEnabledProvidersHint;
        case "provider_not_found":
          return msg.providerNotFound(err.providerName ?? "");
        case "provider_no_model":
          return msg.providerNoModel(err.providerName ?? "");
      }
    }
    if (err instanceof CompactionError) {
      switch (err.code) {
        case "no_content":
          return msg.compactionNoContent;
        case "aborted":
          return msg.compactionAborted;
        case "llm_failed":
          return msg.compactionLlmFailed;
        case "output_cap":
          return msg.compactionOutputCap;
        case "empty_summary":
          return msg.compactionEmptySummary;
      }
    }
    return localizeError(err, locale(), fallback);
  };

  const [kernel, setKernel] = createSignal<Kernel | null>(null);
  const [providers, setProviders] = createSignal<LlmProviderProfile[]>([]);
  const [mcpServers, setMcpServers] = createSignal<McpServerProfile[]>([]);
  const [modelsCatalog, setModelsCatalog] = createSignal<ModelsDevCatalogMap>({});
  const [providerLogos, setProviderLogos] = createSignal<Record<string, string>>({});
  const [isRefreshingCatalog, setIsRefreshingCatalog] = createSignal(false);
  const [selectedProviderId, setSelectedProviderId] = createSignal("");
  const [selectedModelId, setSelectedModelId] = createSignal("");
  const [thinkingLevel, setThinkingLevel] = createSignal<AgentThinkingLevel>("off");
  const [storageMode, setStorageMode] = createSignal<SessionStorageMode>("local");
  const [codemodeMode, setCodemodeMode] = createSignal<CodemodeMode>("on");
  const [commandsVersion, setCommandsVersion] = createSignal(0);

  // Tier 1: Lightweight ThreadShell store & Named Workspaces
  const [threadShells, setThreadShells] = createSignal<ThreadShell[]>([]);
  const [workspaces, setWorkspaces] = createSignal<AgentWorkspace[]>([]);
  const [workspaceModalState, setWorkspaceModalState] =
    createSignal<WorkspaceModalState>({ open: false });

  // Tier 2: Current Thread & strictly Object.is-stable QuietTimeline
  const initialDraft = makeInitialDraftState();
  const [currentThread, setCurrentThread] = createSignal<ThreadState>(initialDraft);
  const [currentTimeline, setCurrentTimeline] = createSignal<TimelineItem[]>(
    initialDraft.timeline,
  );
  const [stagedInteractionMode, setStagedInteractionMode] =
    createSignal<InteractionMode | null>(null);

  const [sidePane, setSidePane] = createSignal<SidePaneState>({ open: false });

  // Tier 3: Ephemeral LiveStreamHub state
  const [liveView, setLiveView] = createSignal<LiveThreadView>(
    emptyLiveView(initialDraft.id),
  );

  const [pendingRequests, setPendingRequests] = createSignal<RuntimeRequestRecord[]>([]);

  const [statusMap, setStatusMap] = createSignal<Record<string, string>>({});
  const [speedVersion, setSpeedVersion] = createSignal(0);
  const [errorBanner, setErrorBanner] = createSignal<string | null>(null);
  const [composerNotice, setComposerNotice] = createSignal<ComposerNoticeState | null>(null);
  const [commandCard, setCommandCard] = createSignal<CommandInspectorCard | null>(null);

  const [settingsOpen, setSettingsOpen] = createSignal(false);
  const [settingsInitialTab, setSettingsInitialTab] = createSignal<"models" | "mcp">("models");
  const [activePopover, setActivePopover] = createSignal<ActivePopover>("none");
  const makePopoverSetter =
    (kind: Exclude<ActivePopover, "none">) =>
    (next: boolean | ((prev: boolean) => boolean)) => {
      setActivePopover((cur) => {
        const wasOpen = cur === kind;
        const wantOpen = typeof next === "function" ? next(wasOpen) : next;
        if (wantOpen) return kind;
        return cur === kind ? "none" : cur;
      });
    };
  const sessionsMenuOpen = createMemo(() => activePopover() === "sessions");
  const setSessionsMenuOpen = makePopoverSetter("sessions");
  const modelMenuOpen = createMemo(() => activePopover() === "model");
  const setModelMenuOpen = makePopoverSetter("model");
  const paletteOpen = createMemo(() => activePopover() === "palette");
  const setPaletteOpen = makePopoverSetter("palette");
  const workspacePopoverOpen = createMemo(() => activePopover() === "workspace");
  const setWorkspacePopoverOpen = makePopoverSetter("workspace");
  const [sidebarPrefOpen, setSidebarPrefOpen] = createSignal(true);
  const [viewportWidth, setViewportWidth] = createSignal(
    typeof window !== "undefined" ? window.innerWidth : 1280,
  );
  const [nowTickMs, setNowTickMs] = createSignal(Date.now());
  const [isAtBottom, setIsAtBottom] = createSignal(true);
  const [composerInsetPx, setComposerInsetPx] = createSignal(124);

  const [threadSearchQuery, setThreadSearchQuery] = createSignal("");
  const [threadFilterSubagents, setThreadFilterSubagents] = createSignal(false);
  const [threadFilterArchived, setThreadFilterArchived] = createSignal(false);
  const [threadSearchMatches, setThreadSearchMatches] = createSignal<
    ThreadSearchMatch[]
  >([]);
  const [pendingDeleteIds, setPendingDeleteIds] = createSignal<Set<string>>(
    new Set(),
  );
  const [pendingDeleteWorkspace, setPendingDeleteWorkspace] = createSignal<{
    id: string;
    name: string;
  } | null>(null);
  const [undoToast, setUndoToast] = createSignal<{
    id: number;
    action: "archive" | "delete";
    shell: ThreadShell;
    previousActiveId: string;
    timer: ReturnType<typeof setTimeout>;
  } | null>(null);

  const [composerText, setComposerText] = createSignal("");
  const [mountedFiles, setMountedFiles] = createSignal<string[]>([]);
  const [projectInstructions, setProjectInstructions] = createSignal<
    ProjectInstructionFile[]
  >([]);
  const [atQuery, setAtQuery] = createSignal<string | null>(null);
  const [atSelectedIdx, setAtSelectedIdx] = createSignal(0);
  const [slashSelectedIdx, setSlashSelectedIdx] = createSignal(0);

  const [stagedAttachmentsById, setStagedAttachmentsById] = createSignal<
    Record<string, StagedAttachment>
  >({});
  const [isAttachingFiles, setIsAttachingFiles] = createSignal(false);
  const [isComposerDragOver, setIsComposerDragOver] = createSignal(false);
  const [fsPreviewUrlCache, setFsPreviewUrlCache] = createSignal<
    Record<string, string>
  >({});
  const [lightboxImage, setLightboxImage] = createSignal<{
    src: string;
    alt: string;
  } | null>(null);
  const [copiedMsgKey, setCopiedMsgKey] = createSignal<string | null>(null);

  const loadingFsPreviews = new Set<string>();
  const uiPrefsStore = createJsonPrefsStore<{ sidebarOpen: boolean }>({
    path: "/var/agent-ui-prefs.json",
    defaultValue: () => ({ sidebarOpen: true }),
    normalize: (raw) => {
      if (
        raw &&
        typeof raw === "object" &&
        typeof (raw as { sidebarOpen?: unknown }).sidebarOpen === "boolean"
      ) {
        return { sidebarOpen: (raw as { sidebarOpen: boolean }).sidebarOpen };
      }
      return { sidebarOpen: true };
    },
  });

  let userSelectedStorage = false;
  let copiedMsgTimer: ReturnType<typeof setTimeout> | null = null;
  let noticeTimer: ReturnType<typeof setTimeout> | null = null;
  let noticeSeq = 0;
  let undoSeq = 0;
  let searchSeq = 0;

  const clearNoticeTimer = () => {
    if (noticeTimer) {
      clearTimeout(noticeTimer);
      noticeTimer = null;
    }
  };

  const dismissComposerNotice = () => {
    clearNoticeTimer();
    setComposerNotice(null);
  };

  const showComposerNotice = (
    message: string,
    level: "info" | "warn" = "info",
    durationMs = 3600,
  ) => {
    clearNoticeTimer();
    const id = ++noticeSeq;
    setComposerNotice({ id, level, message });
    if (durationMs > 0) {
      noticeTimer = setTimeout(() => {
        setComposerNotice((cur) => (cur?.id === id ? null : cur));
        noticeTimer = null;
      }, durationMs);
    }
  };

  const pauseComposerNotice = () => {
    clearNoticeTimer();
  };

  const resumeComposerNotice = () => {
    const cur = composerNotice();
    if (!cur) return;
    clearNoticeTimer();
    const id = cur.id;
    noticeTimer = setTimeout(() => {
      setComposerNotice((c) => (c?.id === id ? null : c));
      noticeTimer = null;
    }, 2200);
  };

  const setInfoNotice = (msg: string | null) => {
    if (msg === null) dismissComposerNotice();
    else showComposerNotice(msg, "info");
  };

  const openSettings = (tab: "models" | "mcp" = "models") => {
    closeAllPopovers();
    setCommandCard(null);
    setSettingsInitialTab(tab);
    setSettingsOpen(true);
  };

  let shellEl: HTMLDivElement | undefined;
  let composerHandle: RichComposerHandle | undefined;
  let fileInputEl: HTMLInputElement | undefined;
  let feedApi: FeedApiHandle | undefined;

  const setActiveThreadProjection = (state: ThreadState) => {
    setCurrentThread(state);
    if (!Object.is(untrack(currentTimeline), state.timeline)) {
      setCurrentTimeline(state.timeline);
    }
  };

  const ctxMounts = createMemo<FsMountInfo[]>(() =>
    (meta().mounts ?? []).filter(isWorkspaceHandleMount),
  );
  const ctxMountsKey = createMemo(() =>
    ctxMounts()
      .map((m) => `${m.mountPoint}:${m.source}:${m.writable ? 1 : 0}`)
      .join("|"),
  );
  const mountsReady = createMemo(() => Array.isArray(meta().mounts));
  const homeMountInfo = createMemo(() =>
    findAgentHomeMount(meta().mounts, meta().env?.personalSpaceHex),
  );
  const hasHomeMount = createMemo(() => Boolean(homeMountInfo()?.writable));
  const hasScratchMount = createMemo(
    () =>
      hasHomeMount() ||
      (meta().mounts ?? []).some((m) => m.mountPoint === "/var" && m.writable),
  );
  const spaceNamesByHex = createMemo<Record<string, string>>(() => {
    const map: Record<string, string> = {};
    const active = meta().env?.activeSpace;
    if (active) map[active.spaceHex] = active.name;
    return map;
  });
  const activeWorkspace = createMemo<ResolvedThreadWorkspace>(() => {
    // Subscribe reactively to workspaces, mounts, space names, and current thread
    const _wsList = workspaces();
    const _mounts = meta().mounts;
    const _spaces = spaceNamesByHex();
    void _wsList;
    void _mounts;
    void _spaces;
    const cur = currentThread();
    const k = kernel();
    if (k) {
      return k
        .require(TOKENS.workspace)
        .resolveThreadWorkspace(cur.workspaceId, cur.scratchDir);
    }
    return {
      workspaceId: cur.workspaceId || SCRATCH_WORKSPACE_ID,
      isScratch: !cur.workspaceId || cur.workspaceId === SCRATCH_WORKSPACE_ID,
      name: t().scratchWorkspaceName,
      folders: [],
      primaryRoot: null,
      mountedRoots: [],
      missingSpaceFolders: [],
      otherNamespaceMounts: [],
    };
  });
  const isZhLocale = createMemo(() =>
    (meta().env?.locale ?? "").toLowerCase().startsWith("zh"),
  );

  const enabledProviders = createMemo(() => providers().filter((p) => p.enabled));
  const activeProvider = createMemo<LlmProviderProfile | null>(() => {
    const list = enabledProviders();
    return list.find((p) => p.id === selectedProviderId()) ?? list[0] ?? null;
  });
  const activeModelId = createMemo(() => {
    const prov = activeProvider();
    if (!prov) return "";
    const cur = selectedModelId();
    if (cur && prov.models.includes(cur)) return cur;
    return prov.defaultModel || prov.models[0] || "";
  });
  const activePiModel = createMemo(() => {
    modelsCatalog();
    const prov = activeProvider();
    const id = activeModelId();
    return prov && id ? buildPiModel(prov, id) : null;
  });

  const runningThreadIds = createMemo<Set<string>>(() => {
    const set = new Set<string>();
    for (const sh of threadShells()) {
      if (sh.status === "running") set.add(sh.id);
    }
    const lv = liveView();
    if (lv.activeRunId) set.add(lv.threadId);
    return set;
  });

  const currentRuntimeMode = createMemo<RuntimeMode>(
    () => currentThread().policy.runtimeMode,
  );
  const currentInteractionMode = createMemo<InteractionMode>(
    () => stagedInteractionMode() ?? currentThread().policy.interactionMode,
  );
  const isCurrentThreadLive = () => {
    const cur = currentThread();
    return cur.status === "running" || Boolean(liveView().activeRunId);
  };

  // Derived Tier 3 streaming fields for ChatFeed / Composer compatibility
  const streamingMsg = createMemo(() => liveView().streamingMessage);
  const pendingToolIds = createMemo(() => new Set(liveView().pendingToolIds));
  const toolLiveDetails = createMemo<Record<string, Record<string, unknown>>>(() => {
    const out: Record<string, Record<string, unknown>> = {};
    for (const [id, buf] of Object.entries(liveView().toolLiveOutputs)) {
      if (buf.details) out[id] = buf.details;
      else if (buf.lines.length > 0) {
        out[id] = { tail: buf.lines.join("\n"), truncatedLines: buf.truncatedLines };
      }
    }
    return out;
  });
  const retryStatus = createMemo(() => liveView().retryStatus);
  const isCompacting = createMemo(() => liveView().isCompacting);
  const queuedPrompts = createMemo<QueuedInputItem[]>(() => currentThread().queue.items);
  const queueHeld = createMemo<boolean>(() => currentThread().queue.held);

  const sideThreadId = createMemo<string | null>(() => {
    const sp = sidePane();
    return sp.open ? sp.thread.id : null;
  });
  const sideThread = createMemo<ThreadState | null>(() => {
    const sp = sidePane();
    return sp.open ? sp.thread : null;
  });
  const sideLiveView = createMemo<LiveThreadView | null>(() => {
    const sp = sidePane();
    return sp.open ? sp.liveView : null;
  });
  const sideStreamingMsg = createMemo(() => sideLiveView()?.streamingMessage ?? null);
  const sidePendingTools = createMemo(
    () => new Set(sideLiveView()?.pendingToolIds ?? []),
  );

  const contextUsage = createMemo(() => {
    const prov = activeProvider();
    const model = activePiModel();
    const limit = model?.contextWindow ?? 128_000;
    const th = currentThread();
    const k = kernel();
    const compat =
      prov && k
        ? k.require(TOKENS.llm).getModelCompat(prov, activeModelId())
        : {
            supportsMidConvoSystemMessages: false,
            requiresNonEmptyTools: false,
            supportsThinkingSignature: false,
            supportsStrictJsonSchema: false,
          };
    const compiled = compileWireTranscript(th, {
      systemPrompt: STATIC_SYSTEM_PROMPT,
      modelCompat: compat,
    });
    const est = estimateContextTokens(compiled.messages);
    const pct = limit > 0 ? Math.min(100, Math.round((est.tokens / limit) * 100)) : 0;
    return { tokens: est.tokens, limit, pct };
  });

  // Requests scoped cleanly
  const approvalRequestsForActive = createMemo<ApprovalRequestRecord[]>(() => {
    const activeId = currentThread().id;
    return pendingRequests().filter(
      (r): r is ApprovalRequestRecord =>
        r.threadId === activeId && r.kind === "approval",
    );
  });
  const pendingApproval = createMemo<ApprovalRequestRecord | null>(
    () => approvalRequestsForActive()[0] ?? null,
  );
  const pendingChildApprovals = createMemo<ApprovalRequestRecord[]>(() => {
    const activeId = currentThread().id;
    return pendingRequests().filter(
      (r): r is ApprovalRequestRecord =>
        r.threadId !== activeId && r.kind === "approval",
    );
  });
  const pendingUserInputRequest = createMemo<UserInputRequestRecord | null>(() => {
    const activeId = currentThread().id;
    return (
      pendingRequests().find(
        (r): r is UserInputRequestRecord =>
          r.threadId === activeId && r.kind === "user_input",
      ) ?? null
    );
  });
  const pendingPlanApprovalRequest = createMemo<PlanApprovalRequestRecord | null>(() => {
    const activeId = currentThread().id;
    return (
      pendingRequests().find(
        (r): r is PlanApprovalRequestRecord =>
          r.threadId === activeId && r.kind === "plan_approval",
      ) ?? null
    );
  });

  const runningSubagents = createMemo<DelegationRecord[]>(() =>
    currentThread().delegations.filter(
      (sub) =>
        sub.status === "running" ||
        sub.status === "waiting" ||
        runningThreadIds().has(sub.childThreadId),
    ),
  );
  const currentParentSummary = createMemo(() => {
    const origin = currentThread().origin;
    if (origin.kind === "root") return null;
    return threadShells().find((s) => s.id === origin.parentThreadId) ?? null;
  });

  const liveSpeedBadge = createMemo(
    () => statusMap()[TOKEN_SPEED_STATUS_KEY] ?? null,
  );
  const extraExtensionStatuses = createMemo(() =>
    Object.entries(statusMap())
      .filter(([key]) => key !== TOKEN_SPEED_STATUS_KEY)
      .map(([key, text]) => ({ key, text })),
  );

  const thinkingLevelLabel = (level: AgentThinkingLevel): string => {
    switch (level) {
      case "minimal":
        return t().thinkingMinimal;
      case "low":
        return t().thinkingLow;
      case "medium":
        return t().thinkingMedium;
      case "high":
        return t().thinkingHigh;
      default:
        return t().thinkingOff;
    }
  };

  const SLASH_COMMAND_PRIORITY: Record<string, number> = {
    "/plan": 1,
    "/new": 2,
    "/compact": 3,
    "/think": 4,
    "/auto": 5,
    "/stop": 6,
    "/skills": 7,
    "/mcp": 8,
    "/speed": 9,
    "/reload": 10,
    "/codemode": 11,
  };

  const slashCommands = createMemo<SlashCommandItem[]>(() => {
    commandsVersion();
    const k = kernel();
    const msg = t();
    const localizedDesc: Record<string, string> = {
      "/plan": msg.slashPlanDesc,
      "/stop": msg.slashStopDesc,
      "/compact": msg.slashCompactDesc,
      "/new": msg.slashNewDesc,
      "/think": msg.slashThinkDesc,
      "/auto": msg.slashAutoDesc,
      "/codemode": msg.slashCodemodeDesc,
      "/skills": msg.slashSkillsDesc,
      "/reload": msg.slashReloadDesc,
      "/speed": msg.slashSpeedDesc,
      "/mcp": msg.slashMcpDesc,
    };
    const isPlan = currentInteractionMode() === "plan";
    const rtMode = currentRuntimeMode();
    const rtBadge =
      rtMode === "read-only"
        ? msg.runtimeModeReadOnly
        : rtMode === "auto"
          ? msg.runtimeModeAuto
          : msg.runtimeModeApproval;
    const thinkLvl = thinkingLevel();
    const cmOn = codemodeMode() === "on";

    const raw = k ? k.require(TOKENS.tools).listCommands() : [];
    return raw
      .filter((c) => c.name !== "/clear")
      .map((c): SlashCommandItem => {
        const isSkill = c.name.startsWith("/skill:");
        let badge: string | undefined;
        let badgeActive = false;
        if (c.name === "/plan") {
          badge = isPlan ? msg.planStatusOn : msg.planStatusOff;
          badgeActive = isPlan;
        } else if (c.name === "/auto") {
          badge = rtBadge;
          badgeActive = rtMode !== "approval-required";
        } else if (c.name === "/think") {
          badge = thinkingLevelLabel(thinkLvl);
          badgeActive = thinkLvl !== "off";
        } else if (c.name === "/codemode") {
          badge = cmOn ? msg.planStatusOn : msg.planStatusOff;
          badgeActive = cmOn;
        } else if (isSkill) {
          badge = msg.skillLabel;
        }
        return {
          name: c.name,
          usage: c.usage,
          desc: localizedDesc[c.name] ?? c.description,
          badge,
          badgeActive,
          kind: isSkill ? "skill" : "command",
        };
      })
      .sort((a, b) => {
        if (a.kind !== b.kind) return a.kind === "command" ? -1 : 1;
        const pa = SLASH_COMMAND_PRIORITY[a.name] ?? 100;
        const pb = SLASH_COMMAND_PRIORITY[b.name] ?? 100;
        if (pa !== pb) return pa - pb;
        return a.name.localeCompare(b.name);
      });
  });

  const slashPopup = createMemo<SlashPopupState>(() => {
    const val = composerText();
    if (!val.startsWith("/") || val.includes("\n")) return { mode: "closed" };
    const spaceIdx = val.indexOf(" ");
    if (spaceIdx < 0) {
      const needle = val.toLowerCase();
      const needleBare = needle.slice(1);
      const list = slashCommands();
      const matched = !needleBare
        ? list
        : list
            .filter(
              (c) =>
                c.name.toLowerCase().includes(needleBare) ||
                c.desc.toLowerCase().includes(needleBare),
            )
            .sort((a, b) => {
              const aPref = a.name.toLowerCase().startsWith(needle) ? 0 : 1;
              const bPref = b.name.toLowerCase().startsWith(needle) ? 0 : 1;
              return aPref - bPref;
            });
      return matched.length > 0
        ? { mode: "commands", items: matched }
        : { mode: "closed" };
    }

    const cmdName = val.slice(0, spaceIdx).toLowerCase();
    const argRaw = val.slice(spaceIdx + 1);
    const argTrim = argRaw.trim().toLowerCase();
    const msg = t();

    if (cmdName === "/auto") {
      const cur = currentRuntimeMode();
      const all: SlashArgOption[] = [
        {
          command: "/auto",
          value: "ask",
          label: msg.runtimeModeApproval,
          desc: msg.slashOptAutoAsk,
          active: cur === "approval-required",
        },
        {
          command: "/auto",
          value: "auto",
          label: msg.runtimeModeAuto,
          desc: msg.slashOptAutoOn,
          active: cur === "auto",
        },
        {
          command: "/auto",
          value: "read-only",
          label: msg.runtimeModeReadOnly,
          desc: msg.slashOptAutoReadOnly,
          active: cur === "read-only",
        },
      ];
      const filtered = argTrim
        ? all.filter(
            (o) =>
              o.value.includes(argTrim) ||
              o.label.toLowerCase().includes(argTrim),
          )
        : all;
      return filtered.length > 0
        ? { mode: "args", command: cmdName, items: filtered }
        : { mode: "closed" };
    }

    if (cmdName === "/think") {
      const cur = thinkingLevel();
      const all: SlashArgOption[] = [
        {
          command: "/think",
          value: "off",
          label: msg.thinkingOff,
          desc: msg.slashOptThinkOff,
          active: cur === "off",
        },
        {
          command: "/think",
          value: "minimal",
          label: msg.thinkingMinimal,
          desc: msg.slashOptThinkMinimal,
          active: cur === "minimal",
        },
        {
          command: "/think",
          value: "low",
          label: msg.thinkingLow,
          desc: msg.slashOptThinkLow,
          active: cur === "low",
        },
        {
          command: "/think",
          value: "medium",
          label: msg.thinkingMedium,
          desc: msg.slashOptThinkMedium,
          active: cur === "medium",
        },
        {
          command: "/think",
          value: "high",
          label: msg.thinkingHigh,
          desc: msg.slashOptThinkHigh,
          active: cur === "high",
        },
      ];
      const filtered = argTrim
        ? all.filter(
            (o) =>
              o.value.includes(argTrim) ||
              o.label.toLowerCase().includes(argTrim),
          )
        : all;
      return filtered.length > 0
        ? { mode: "args", command: cmdName, items: filtered }
        : { mode: "closed" };
    }

    if (cmdName === "/plan") {
      const cur = currentInteractionMode();
      const all: SlashArgOption[] = [
        {
          command: "/plan",
          value: "on",
          label: msg.planStatusOn,
          desc: msg.slashOptPlanOn,
          active: cur === "plan",
        },
        {
          command: "/plan",
          value: "off",
          label: msg.planStatusOff,
          desc: msg.slashOptPlanOff,
          active: cur === "default",
        },
        {
          command: "/plan",
          value: "status",
          label: "status",
          desc: msg.slashOptPlanStatus,
          active: false,
        },
      ];
      const filtered = argTrim
        ? all.filter(
            (o) =>
              o.value.includes(argTrim) ||
              o.label.toLowerCase().includes(argTrim),
          )
        : all;
      return filtered.length > 0
        ? { mode: "args", command: cmdName, items: filtered }
        : { mode: "closed" };
    }

    if (cmdName === "/codemode") {
      const cur = codemodeMode();
      const all: SlashArgOption[] = [
        {
          command: "/codemode",
          value: "on",
          label: msg.planStatusOn,
          desc: msg.slashOptCodemodeOn,
          active: cur === "on",
        },
        {
          command: "/codemode",
          value: "off",
          label: msg.planStatusOff,
          desc: msg.slashOptCodemodeOff,
          active: cur === "off",
        },
      ];
      const filtered = argTrim
        ? all.filter(
            (o) =>
              o.value.includes(argTrim) ||
              o.label.toLowerCase().includes(argTrim),
          )
        : all;
      return filtered.length > 0
        ? { mode: "args", command: cmdName, items: filtered }
        : { mode: "closed" };
    }

    if (cmdName === "/compact" && !argTrim) {
      return { mode: "hint", command: cmdName, hint: msg.slashArgHintCompact };
    }

    if (cmdName.startsWith("/skill:") && !argTrim) {
      const skillName = cmdName.slice("/skill:".length);
      return {
        mode: "hint",
        command: cmdName,
        hint: msg.slashArgHintSkill(skillName),
      };
    }

    return { mode: "closed" };
  });

  const slashSuggestions = createMemo<SlashCommandItem[]>(() => {
    const popup = slashPopup();
    return popup.mode === "commands" ? popup.items : [];
  });

  const filteredAtFiles = createMemo(() => {
    const q = atQuery();
    if (q === null) return [];
    const needle = q.toLowerCase();
    return mountedFiles()
      .filter((p) => p.toLowerCase().includes(needle))
      .slice(0, 12);
  });

  const visibleThreads = createMemo<ThreadRowItem[]>(() => {
    const q = threadSearchQuery().trim();
    const deleted = pendingDeleteIds();
    const list =
      deleted.size > 0
        ? threadShells().filter((s) => !deleted.has(s.id))
        : threadShells();
    if (q.length > 0) {
      const byId = new Map(list.map((s) => [s.id, s]));
      return threadSearchMatches().flatMap((m) => {
        const s = byId.get(m.threadId);
        if (!s) return [];
        return [
          {
            ...s,
            searchMatch: m,
          },
        ];
      });
    }
    return list;
  });

  const layoutTier = createMemo(() => resolveAgentLayoutTier(viewportWidth()));
  const effectiveSidebarOpen = () => {
    const tier = layoutTier();
    if (tier === "drawer") return false;
    if (tier === "medium-wide" && sideThreadId() !== null) return false;
    return sidebarPrefOpen();
  };

  const undoNoticeForSidebar = createMemo<ThreadUndoNoticeState | null>(() => {
    const u = undoToast();
    if (!u) return null;
    return {
      id: u.id,
      label:
        u.action === "delete" ? t().threadDeletedToast : t().threadArchivedToast,
    };
  });

  const getTurnSpeedMetrics = (msg: AssistantMessage): TurnSpeedMetrics | null => {
    speedVersion();
    const k = kernel();
    return k?.optional(TOKENS.tokenSpeed)?.getMetrics(msg) ?? null;
  };

  const syncConfigSignals = (k: Kernel) => {
    const cfg = k.require(TOKENS.config);
    setProviders([...cfg.getProviders()]);
    setMcpServers([...cfg.getMcpServers()]);
    setModelsCatalog({ ...cfg.getCatalog() });
    setProviderLogos({ ...cfg.getProviderLogos() });
    setSelectedProviderId(cfg.getActiveProviderId());
    setSelectedModelId(cfg.getActiveModelId());
    setThinkingLevel(cfg.getThinkingLevel());
  };

  const refreshThreads = async (k = kernel()) => {
    if (!k) return;
    try {
      const thr = k.require(TOKENS.threads);
      const list = await thr.listAll();
      setThreadShells(list.map(extractThreadShell));
      setPendingRequests(thr.listPendingRequests());
    } catch {
      setThreadShells([]);
    }
  };

  const scanMountedFilesAndInstructions = async (k = kernel()) => {
    const allMounts = meta().mounts ?? [];
    const mounts = ctxMounts();
    k?.optional(TOKENS.workspace)?.updateSnapshot(
      {
        mounts: allMounts.map((m) => ({
          mountPoint: m.mountPoint,
          writable: m.writable,
          source: m.source,
        })),
        spaceNamesByHex: spaceNamesByHex(),
        activeSpaceName: meta().env?.activeSpace?.name,
      },
      "ui:workspace_sync",
    );

    const collected: string[] = [];
    const walk = async (dir: string, depth: number) => {
      if (depth > 3 || collected.length >= 160) return;
      try {
        const items = await api.fs.readdir(dir);
        for (const item of items) {
          if (item.name.startsWith(".")) continue;
          const full = `${dir}/${item.name}`;
          if (item.kind === "Directory") {
            collected.push(`${full}/`);
            await walk(full, depth + 1);
          } else {
            collected.push(full);
          }
          if (collected.length >= 160) break;
        }
      } catch {
        // Ignore unreadable subdirectory
      }
    };
    const activeScratch = currentThread().scratchDir;
    const scanRoots = new Set<string>(mounts.map((m) => m.mountPoint));
    if (activeScratch && hasScratchMount()) {
      scanRoots.add(activeScratch);
    }
    for (const root of scanRoots) await walk(root, 0);
    setMountedFiles(collected);
    const instr = await discoverWorkspaceProjectInstructions(api, mounts);
    setProjectInstructions(instr);
    k?.optional(TOKENS.workspace)?.updateSnapshot(
      {
        mounts: allMounts.map((m) => ({
          mountPoint: m.mountPoint,
          writable: m.writable,
          source: m.source,
        })),
        spaceNamesByHex: spaceNamesByHex(),
        activeSpaceName: meta().env?.activeSpace?.name,
        projectInstructions: instr,
      },
      "ui:workspace_sync",
    );
  };

  const closeAllPopovers = () => {
    setActivePopover("none");
  };

  const closeSideThread = () => {
    setSidePane({ open: false });
  };

  const startNewChatInWorkspace = (workspaceId: string, k = kernel()) => {
    const ws =
      workspaceId !== SCRATCH_WORKSPACE_ID
        ? k?.optional(TOKENS.workspace)?.getWorkspace(workspaceId) ?? null
        : null;
    const effectiveWsId = ws ? ws.id : SCRATCH_WORKSPACE_ID;
    const defaultPolicy = ws?.defaultPolicy
      ? {
          runtimeMode: ws.defaultPolicy.runtimeMode ?? "approval-required",
          interactionMode: ws.defaultPolicy.interactionMode ?? "default",
          maxDelegationDepth: 2,
        }
      : undefined;
    const scratchBase: "data" | "var" = hasHomeMount() ? "data" : "var";
    const next = k
      ? k.require(TOKENS.threads).createDraft({
          workspaceId: effectiveWsId,
          scratchBase,
          ...(defaultPolicy ? { policy: defaultPolicy } : {}),
          ...(ws?.defaultProviderId ? { providerId: ws.defaultProviderId } : {}),
          ...(ws?.defaultModelId ? { modelId: ws.defaultModelId } : {}),
        })
      : makeInitialDraftState();
    closeSideThread();
    setThreadSearchQuery("");
    setStagedInteractionMode(null);
    setActiveThreadProjection(next);
    setLiveView(k ? k.require(TOKENS.liveStream).getThreadView(next.id) : emptyLiveView(next.id));
    setErrorBanner(null);
    setInfoNotice(null);
    setCommandCard(null);
    closeAllPopovers();
    feedApi?.remeasureVisible();
    feedApi?.scrollToBottom(true);
    composerHandle?.focus();
  };

  const startNewChat = (k = kernel()) => {
    const targetWsId = untrack(() => currentThread().workspaceId) || SCRATCH_WORKSPACE_ID;
    startNewChatInWorkspace(targetWsId, k);
  };

  const startNewScratchChat = (k = kernel()) => {
    startNewChatInWorkspace(SCRATCH_WORKSPACE_ID, k);
  };

  const openCreateWorkspaceModal = () => {
    closeAllPopovers();
    setWorkspaceModalState({ open: true, mode: "create" });
  };

  const openEditWorkspaceModal = (ws: AgentWorkspace) => {
    closeAllPopovers();
    setWorkspaceModalState({ open: true, mode: "edit", workspace: ws });
  };

  const openPromoteThreadModal = (thread = currentThread()) => {
    closeAllPopovers();
    setWorkspaceModalState({
      open: true,
      mode: "promote",
      threadId: thread.id,
      suggestedName: thread.title || "",
      scratchDir: thread.scratchDir,
    });
  };

  const closeWorkspaceModal = () => {
    setWorkspaceModalState({ open: false });
  };

  const pickSpaceFolderForWorkspace = async (): Promise<WorkspaceFolderRef | null> => {
    try {
      const picked = await api.portal.pick({
        kind: "directory",
        writable: true,
        persistent: true,
      });
      const handle = picked[0];
      if (!handle) return null;
      await scanMountedFilesAndInstructions(kernel());
      return {
        kind: "space",
        id: `fld_${generateUuid()}`,
        label: handle.displayName || handle.handleId,
        handleId: handle.handleId,
        mountPoint: handle.path,
        ...(handle.spaceHex ? { spaceHex: handle.spaceHex } : {}),
        writable: handle.writable,
      };
    } catch {
      return null;
    }
  };

  const attachSpaceFolderToActiveWorkspace = async (): Promise<void> => {
    const folder = await pickSpaceFolderForWorkspace();
    if (!folder || folder.kind !== "space") return;
    const k = kernel();
    if (!k) return;
    const wsSvc = k.require(TOKENS.workspace);
    const active = activeWorkspace();
    const existingWs = !active.isScratch
      ? wsSvc.getWorkspace(active.workspaceId)
      : null;
    if (existingWs) {
      const alreadyAttached = existingWs.folders.some(
        (f) => f.kind === "space" && f.handleId === folder.handleId,
      );
      if (!alreadyAttached) {
        await wsSvc.updateWorkspace(existingWs.id, {
          folders: [...existingWs.folders, folder],
          primaryFolderId: existingWs.primaryFolderId ?? folder.id,
        });
        setWorkspaces(wsSvc.listWorkspaces());
      }
      await scanMountedFilesAndInstructions(k);
      return;
    }
    const created = await wsSvc.createWorkspace({
      name: folder.label || folder.handleId,
      folders: [folder],
      primaryFolderId: folder.id,
    });
    setWorkspaces(wsSvc.listWorkspaces());
    await moveThreadToWorkspace(currentThread().id, created.id);
  };

  const remountWorkspaceFolder = async (
    folder: Extract<WorkspaceFolderRef, { kind: "space" }>,
  ): Promise<boolean> => {
    try {
      const res = await api.permissions.request({
        kind: "handle",
        handleId: folder.handleId,
      });
      if (res.state === "granted") {
        await scanMountedFilesAndInstructions(kernel());
        return true;
      }
      return false;
    } catch {
      return false;
    }
  };

  const remountMissingWorkspaceFolders = async (workspaceId: string) => {
    const k = kernel();
    if (!k) return;
    const ws = k.require(TOKENS.workspace).getWorkspace(workspaceId);
    if (!ws) return;
    const resolved = k.require(TOKENS.workspace).resolveThreadWorkspace(ws.id, null);
    for (const missing of resolved.missingSpaceFolders) {
      const ref = ws.folders.find(
        (f): f is Extract<WorkspaceFolderRef, { kind: "space" }> =>
          f.kind === "space" && f.id === missing.id,
      );
      if (!ref) continue;
      const ok = await remountWorkspaceFolder(ref);
      if (!ok) break;
    }
  };

  const moveThreadToWorkspace = async (
    threadId: string,
    targetWorkspaceId: string,
  ) => {
    const k = kernel();
    if (!k) return;
    const thr = k.require(TOKENS.threads);
    if (runningThreadIds().has(threadId)) {
      showComposerNotice(t().workspaceMoveBlockedRunning, "warn");
      return;
    }
    const targetWs =
      targetWorkspaceId === SCRATCH_WORKSPACE_ID
        ? null
        : k.require(TOKENS.workspace).getWorkspace(targetWorkspaceId);
    const effectiveWsId = targetWs ? targetWs.id : SCRATCH_WORKSPACE_ID;
    const cur =
      thr.getDraft(threadId) ??
      thr.getCachedState(threadId) ??
      (await thr.get(threadId));
    if (cur.workspaceId === effectiveWsId) return;

    const scratchBase: "data" | "var" = hasHomeMount() ? "data" : "var";
    const patch = {
      workspaceId: effectiveWsId,
      ...(effectiveWsId === SCRATCH_WORKSPACE_ID && !cur.scratchDir
        ? {
            scratchDir: buildScratchDirPath(
              cur.id,
              cur.createdAt || Date.now(),
              scratchBase,
            ),
          }
        : {}),
    };
    const updated = await thr.patchMeta(threadId, patch);
    if (updated.id === currentThread().id) {
      setActiveThreadProjection(updated);
      void scanMountedFilesAndInstructions(k);
    }
    showComposerNotice(
      t().workspaceMovedNotice(targetWs ? targetWs.name : t().scratchWorkspaceName),
      "info",
    );
  };

  const submitWorkspaceModal = async (payload: WorkspaceModalSubmitPayload) => {
    const k = kernel();
    if (!k) return;
    const wsSvc = k.require(TOKENS.workspace);
    const st = workspaceModalState();
    if (!st.open) return;

    const defaultPolicy =
      payload.defaultRuntimeMode === null || payload.defaultRuntimeMode === undefined
        ? undefined
        : { runtimeMode: payload.defaultRuntimeMode };

    if (st.mode === "create") {
      const created = await wsSvc.createWorkspace({
        name: payload.name,
        folders: payload.folders,
        primaryFolderId: payload.primaryFolderId,
        defaultPolicy,
      });
      setWorkspaces(wsSvc.listWorkspaces());
      startNewChatInWorkspace(created.id, k);
      showComposerNotice(t().workspaceCreatedNotice(created.name), "info");
      return;
    }

    if (st.mode === "edit") {
      await wsSvc.updateWorkspace(st.workspace.id, {
        name: payload.name,
        folders: payload.folders,
        primaryFolderId: payload.primaryFolderId,
        defaultPolicy: defaultPolicy ?? null,
      });
      setWorkspaces(wsSvc.listWorkspaces());
      void scanMountedFilesAndInstructions(k);
      return;
    }

    if (st.mode === "promote") {
      const created = await wsSvc.createWorkspace({
        name: payload.name,
        folders: payload.folders,
        primaryFolderId: payload.primaryFolderId,
        defaultPolicy,
      });
      setWorkspaces(wsSvc.listWorkspaces());
      const thr = k.require(TOKENS.threads);
      const updated = await thr.patchMeta(st.threadId, { workspaceId: created.id });
      if (updated.id === currentThread().id) {
        setActiveThreadProjection(updated);
      }
      void scanMountedFilesAndInstructions(k);
      showComposerNotice(t().workspacePromotedNotice(created.name), "info");
    }
  };

  const requestDeleteWorkspace = (workspaceId: string) => {
    const existing = workspaces().find((w) => w.id === workspaceId);
    if (!existing) return;
    setPendingDeleteWorkspace({ id: existing.id, name: existing.name });
  };

  const cancelDeleteWorkspace = () => {
    setPendingDeleteWorkspace(null);
  };

  const confirmDeleteWorkspace = async () => {
    const pending = pendingDeleteWorkspace();
    setPendingDeleteWorkspace(null);
    if (!pending) return;
    const modal = workspaceModalState();
    if (
      modal.open &&
      modal.mode === "edit" &&
      modal.workspace.id === pending.id
    ) {
      closeWorkspaceModal();
    }
    await deleteWorkspaceById(pending.id);
  };

  const deleteWorkspaceById = async (workspaceId: string) => {
    const k = kernel();
    if (!k) return;
    const wsSvc = k.require(TOKENS.workspace);
    const existing = wsSvc.getWorkspace(workspaceId);
    if (!existing) return;
    const thr = k.require(TOKENS.threads);
    // Preserve all conversations cleanly by moving them back to Scratch before deleting the workspace
    const affected = thr
      .listShells({ includeArchived: true, includeSubagents: true })
      .filter((s) => s.workspaceId === workspaceId);
    const scratchBase: "data" | "var" = hasHomeMount() ? "data" : "var";
    for (const shell of affected) {
      await thr.patchMeta(shell.id, {
        workspaceId: SCRATCH_WORKSPACE_ID,
        ...(shell.scratchDir
          ? {}
          : {
              scratchDir: buildScratchDirPath(
                shell.id,
                shell.createdAt || Date.now(),
                scratchBase,
              ),
            }),
      });
    }
    await wsSvc.deleteWorkspace(workspaceId);
    setWorkspaces(wsSvc.listWorkspaces());
    if (currentThread().workspaceId === workspaceId) {
      const updated = await thr.patchMeta(currentThread().id, {
        workspaceId: SCRATCH_WORKSPACE_ID,
        ...(currentThread().scratchDir
          ? {}
          : { scratchDir: buildScratchDirPath(currentThread().id, Date.now(), scratchBase) }),
      });
      setActiveThreadProjection(updated);
    }
    showComposerNotice(t().workspaceDeletedNotice(existing.name), "info");
  };

  const openSideThread = async (threadId: string) => {
    const k = kernel();
    if (!k) return;
    closeAllPopovers();
    try {
      const state = await k.require(TOKENS.threads).get(threadId);
      setSidePane({
        open: true,
        thread: state,
        liveView: k.require(TOKENS.liveStream).getThreadView(threadId),
      });
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const openSideChat = async (parentThreadId = currentThread().id) => {
    const k = kernel();
    if (!k) return;
    closeAllPopovers();
    try {
      const side = await k.require(TOKENS.delegation).createSideChat(
        {
          parentThreadId,
        },
        { kind: "user" },
      );
      await openThreadInContext(side.id);
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const openThreadById = async (
    threadId: string,
    _preferredStorage?: SessionStorageMode,
    options?: PaletteOpenThreadOptions,
  ) => {
    const k = kernel();
    if (!k) return;
    closeAllPopovers();
    if (sideThreadId() === threadId) closeSideThread();
    if (threadId === currentThread().id) {
      if (options?.targetEntryUuid) {
        feedApi?.jumpToEventId(options.targetEntryUuid, options.highlightQuery);
      }
      return;
    }
    try {
      const thr = k.require(TOKENS.threads);
      const cfg = k.require(TOKENS.config);
      const state = await thr.get(threadId);
      if (state.providerId && state.modelId) {
        const prov = enabledProviders().find((p) => p.id === state.providerId);
        if (prov) cfg.setActiveSelection(prov.id, state.modelId);
      }
      if (state.thinkingLevel) {
        cfg.setThinkingLevel(state.thinkingLevel);
      }
      const pendingIntent = k.require(TOKENS.permissions).getPendingPolicyIntent(threadId);
      setStagedInteractionMode(pendingIntent?.interactionMode ?? null);
      setActiveThreadProjection(state);
      setLiveView(k.require(TOKENS.liveStream).getThreadView(threadId));
      setErrorBanner(null);
      setInfoNotice(null);
      setCommandCard(null);
      if (options?.targetEntryUuid) {
        requestAnimationFrame(() => {
          feedApi?.remeasureVisible();
          feedApi?.jumpToEventId(options.targetEntryUuid!, options.highlightQuery);
        });
      } else {
        setIsAtBottom(true);
        requestAnimationFrame(() => {
          feedApi?.remeasureVisible();
          feedApi?.scrollToBottom(true);
        });
      }
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const openThreadInContext = async (
    threadId: string,
    options?: PaletteOpenThreadOptions & { forceMain?: boolean },
  ) => {
    const tier = layoutTier();
    if (
      !options?.forceMain &&
      !options?.targetEntryUuid &&
      (tier === "medium-wide" || tier === "wide") &&
      threadId !== currentThread().id
    ) {
      await openSideThread(threadId);
      return;
    }
    await openThreadById(threadId, undefined, options);
  };

  const switchStorageModeInternal = (k: Kernel, next: SessionStorageMode) => {
    const thr = k.require(TOKENS.threads);
    thr.setStorageMode(next);
    setStorageMode(next);
    const cur = currentThread();
    if (cur.timeline.length === 0 && cur.runs.length === 0) {
      startNewChat(k);
    }
    void refreshThreads(k);
  };

  const toggleStorageMode = async () => {
    const k = kernel();
    userSelectedStorage = true;
    const next: SessionStorageMode =
      storageMode() === "home" ? "local" : hasHomeMount() ? "home" : "local";
    setStorageMode(next);
    if (!k) return;
    k.require(TOKENS.threads).setStorageMode(next);
    k.require(TOKENS.threads).invalidateCache();
    startNewChat(k);
    await refreshThreads(k);
  };

  const commitPendingDelete = async (id: string, storage: SessionStorageMode) => {
    const k = kernel();
    if (!k) return;
    try {
      await k.require(TOKENS.threads).delete(id, storage);
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    } finally {
      setPendingDeleteIds((prev) => {
        if (!prev.has(id)) return prev;
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
      await refreshThreads(k);
    }
  };

  const flushPendingUndoDelete = async () => {
    const cur = undoToast();
    if (!cur) return;
    clearTimeout(cur.timer);
    setUndoToast(null);
    if (cur.action === "delete") {
      await commitPendingDelete(cur.shell.id, cur.shell.storage);
    }
  };

  const triggerUndo = async () => {
    const k = kernel();
    const cur = undoToast();
    if (!cur || !k) return;
    clearTimeout(cur.timer);
    setUndoToast(null);
    if (cur.action === "delete") {
      setPendingDeleteIds((prev) => {
        const next = new Set(prev);
        next.delete(cur.shell.id);
        return next;
      });
      if (cur.previousActiveId === cur.shell.id) {
        await openThreadById(cur.shell.id, cur.shell.storage);
      }
      return;
    }
    if (cur.action === "archive") {
      try {
        await k.require(TOKENS.threads).patchMeta(cur.shell.id, { archived: false });
      } catch (err) {
        setErrorBanner(formatAgentError(err));
      }
    }
  };

  const removeThread = async (thread: ThreadShell, ev: MouseEvent) => {
    ev.stopPropagation();
    const k = kernel();
    if (!k) return;
    await flushPendingUndoDelete();
    const previousActiveId = currentThread().id;
    try {
      if (runningThreadIds().has(thread.id)) {
        await k.require(TOKENS.delegation).interruptThread(
          {
            threadId: thread.id,
            stop: true,
            reason: "Thread deleted",
          },
          { kind: "user" },
        );
      }
      if (sideThreadId() === thread.id) closeSideThread();
      setPendingDeleteIds((prev) => new Set(prev).add(thread.id));
      if (previousActiveId === thread.id) {
        const remaining = threadShells().find(
          (s) => s.id !== thread.id && !s.archived && s.origin.kind !== "subagent",
        );
        if (remaining) await openThreadById(remaining.id, remaining.storage);
        else startNewChat(k);
      }
      const id = ++undoSeq;
      const timer = setTimeout(() => {
        setUndoToast((cur) => (cur?.id === id ? null : cur));
        void commitPendingDelete(thread.id, thread.storage);
      }, 5500);
      setUndoToast({ id, action: "delete", shell: thread, previousActiveId, timer });
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const renameThread = async (threadId: string, nextTitle: string) => {
    const k = kernel();
    const clean = nextTitle.trim();
    if (!k || !clean) return;
    try {
      await k.require(TOKENS.threads).patchMeta(threadId, {
        title: clean,
        titleSource: "user",
      });
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const togglePinThread = async (thread: ThreadShell, ev: MouseEvent) => {
    ev.stopPropagation();
    const k = kernel();
    if (!k) return;
    try {
      await k.require(TOKENS.threads).patchMeta(thread.id, { pinned: !thread.pinned });
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const toggleArchiveThread = async (thread: ThreadShell, ev: MouseEvent) => {
    ev.stopPropagation();
    const k = kernel();
    if (!k) return;
    const archiving = !thread.archived;
    if (archiving) await flushPendingUndoDelete();
    try {
      await k.require(TOKENS.threads).patchMeta(thread.id, { archived: archiving });
      if (archiving) {
        const id = ++undoSeq;
        const timer = setTimeout(() => {
          setUndoToast((cur) => (cur?.id === id ? null : cur));
        }, 5500);
        setUndoToast({
          id,
          action: "archive",
          shell: thread,
          previousActiveId: currentThread().id,
          timer,
        });
      }
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const forkFromEntry = async (eventId: string) => {
    const k = kernel();
    if (!k || isCurrentThreadLive() || isCompacting()) return;
    closeAllPopovers();
    setErrorBanner(null);
    try {
      const forked = await k.require(TOKENS.delegation).forkThread(
        {
          sourceThreadId: currentThread().id,
          cutoffEventId: eventId,
          createdBy: "user",
        },
        { kind: "user" },
      );
      await openThreadById(forked.id);
      setInfoNotice(t().forkedNotice);
      composerHandle?.focus();
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const setActiveRuntimeMode = async (mode: RuntimeMode) => {
    const k = kernel();
    if (!k) return;
    try {
      await k
        .require(TOKENS.permissions)
        .stagePolicyChange(currentThread().id, { runtimeMode: mode }, { immediate: true });
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const cycleActiveRuntimeMode = () => {
    const cur = currentRuntimeMode();
    const next =
      RUNTIME_MODE_ORDER[(RUNTIME_MODE_ORDER.indexOf(cur) + 1) % RUNTIME_MODE_ORDER.length]!;
    void setActiveRuntimeMode(next);
  };

  const setInteractionMode = async (mode: InteractionMode) => {
    const k = kernel();
    if (!k) return;
    try {
      await k
        .require(TOKENS.permissions)
        .stagePolicyChange(currentThread().id, { interactionMode: mode });
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const togglePlanMode = () => {
    const next: InteractionMode =
      currentInteractionMode() === "plan" ? "default" : "plan";
    void setInteractionMode(next);
  };

  const resolveRuntimeRequest = async (
    requestId: string,
    resolution: RuntimeRequestResolution,
  ) => {
    const k = kernel();
    if (!k) return;
    try {
      await k.require(TOKENS.permissions).resolveRequest(requestId, resolution);
      setPendingRequests(k.require(TOKENS.threads).listPendingRequests());
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const selectModelAndRecord = (providerId: string, modelId: string) => {
    const k = kernel();
    if (!k) return;
    k.require(TOKENS.config).setActiveSelection(providerId, modelId);
    const cur = currentThread();
    if (cur.timeline.length > 0 || cur.runs.length > 0) {
      void k.require(TOKENS.threads).patchMeta(cur.id, { providerId, modelId }).catch(() => {});
    }
  };

  const applyThinkingLevelAndRecord = (next: AgentThinkingLevel) => {
    const k = kernel();
    if (!k) return;
    k.require(TOKENS.config).setThinkingLevel(next);
    const cur = currentThread();
    if (cur.timeline.length > 0 || cur.runs.length > 0) {
      void k.require(TOKENS.threads).patchMeta(cur.id, { thinkingLevel: next }).catch(() => {});
    }
  };

  const cycleThinkingLevel = () => {
    const idx = THINKING_CYCLE.indexOf(thinkingLevel());
    applyThinkingLevelAndRecord(THINKING_CYCLE[(idx + 1) % THINKING_CYCLE.length]!);
  };

  const abortActiveWork = () => {
    const k = kernel();
    if (!k) return;
    const activeId = currentThread().id;
    k.require(TOKENS.agentLoop).cancelRetry(activeId);
    k.require(TOKENS.agentLoop).cancelCompacting(activeId);
    void k.require(TOKENS.delegation).interruptThread(
      {
        threadId: activeId,
        stop: true,
        reason: "Aborted by user",
      },
      { kind: "user" },
    );
  };

  const runManualCompaction = async (customInstructions?: string) => {
    const k = kernel();
    if (!k) return;
    setErrorBanner(null);
    try {
      const res = await k
        .require(TOKENS.agentLoop)
        .compactThread(currentThread().id, "manual", customInstructions);
      if (!res.compacted && res.reason === "nothing_to_compact") {
        setInfoNotice(t().nothingToCompact);
      } else if (res.compacted) {
        feedApi?.remeasureVisible();
        feedApi?.scrollToBottom(true);
      }
    } catch (err) {
      setErrorBanner(t().compactionFailed(formatAgentError(err)));
    }
  };

  const retryLastErroredTurn = async (failedEventId?: string) => {
    const k = kernel();
    if (!k || isCurrentThreadLive() || isCompacting()) return;
    setErrorBanner(null);
    try {
      await k.require(TOKENS.agentLoop).retryErroredMessage(currentThread().id, failedEventId);
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const submitPrompt = async (
    overrideText?: string,
    queueMode: "steer" | "followUp" = "steer",
  ) => {
    const k = kernel();
    if (!k) return;
    const rawComposer =
      overrideText !== undefined
        ? overrideText
        : (composerHandle?.getText() ?? composerText());
    const text = rawComposer.trim();
    if (!text) return;

    const currentStagedMap = stagedAttachmentsById();
    const matchedAttachments: StagedAttachment[] = [];
    const seenIds = new Set<string>();
    const refIds =
      overrideText === undefined ? (composerHandle?.getReferencedIds() ?? []) : [];
    for (const id of refIds) {
      const att = currentStagedMap[id];
      if (att && !seenIds.has(att.id)) {
        seenIds.add(att.id);
        matchedAttachments.push(att);
      }
    }
    for (const att of Object.values(currentStagedMap)) {
      if (!seenIds.has(att.id) && text.includes(att.fsPath)) {
        seenIds.add(att.id);
        matchedAttachments.push(att);
      }
    }

    setErrorBanner(null);
    setInfoNotice(null);
    setCommandCard(null);
    setAtQuery(null);
    closeAllPopovers();
    if (overrideText === undefined) {
      if (composerHandle) composerHandle.clear();
      else setComposerText("");
      if (seenIds.size > 0) {
        setStagedAttachmentsById((prev) => {
          const copy = { ...prev };
          for (const id of seenIds) delete copy[id];
          return copy;
        });
      }
    }

    const threadId = currentThread().id;
    const tools = k.require(TOKENS.tools);

    try {
      if (text.startsWith("/")) {
        const handled = await tools.executeCommand(text, { threadId });
        if (handled) return;
      }

      const prov = activeProvider();
      const modelId = activeModelId();
      if (!prov || !modelId) {
        setErrorBanner(t().noEnabledProvidersHint);
        return;
      }

      const attachmentRefs: AttachmentRef[] = matchedAttachments.map((a) => ({
        id: a.id,
        name: a.name,
        fsPath: a.fsPath,
        mimeType: a.mimeType,
        kind: a.kind,
        sizeBytes: a.sizeBytes,
      }));
      const preparedImages = await prepareAttachmentsForLlm(matchedAttachments);
      const userMeta: Record<string, unknown> = {};
      if (preparedImages.dimensionNotes.length > 0) {
        userMeta.imageDimensionNotes = preparedImages.dimensionNotes;
      }
      if (preparedImages.omitNotes.length > 0) {
        userMeta.imageOmitNotes = preparedImages.omitNotes;
      }
      await k.require(TOKENS.delegation).sendUserMessage(threadId, {
        text,
        attachments: attachmentRefs.length > 0 ? attachmentRefs : undefined,
        images: preparedImages.images.length > 0 ? preparedImages.images : undefined,
        ...(Object.keys(userMeta).length > 0 ? { meta: userMeta } : {}),
        source: "human",
        mode: queueMode === "followUp" ? "queue" : "steer",
        providerId: prov.id,
        model: modelId,
        thinkingLevel: thinkingLevel(),
      });
      feedApi?.scrollToBottom(true);
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    }
  };

  const applySlashSuggestion = (cmd: SlashCommandItem) => {
    const immediate = new Set([
      "/new",
      "/stop",
      "/plan",
      "/reload",
      "/skills",
      "/mcp",
      "/speed",
    ]);
    if (immediate.has(cmd.name)) {
      if (composerHandle) composerHandle.clear();
      else setComposerText("");
      void submitPrompt(cmd.name);
      composerHandle?.focus();
      return;
    }
    const next = `${cmd.name} `;
    setSlashSelectedIdx(0);
    if (composerHandle) {
      composerHandle.setPlainText(next);
      composerHandle.focus();
    } else {
      setComposerText(next);
    }
  };

  const applySlashArgOption = (opt: SlashArgOption) => {
    if (composerHandle) composerHandle.clear();
    else setComposerText("");
    setSlashSelectedIdx(0);
    void submitPrompt(`${opt.command} ${opt.value}`);
    composerHandle?.focus();
  };

  const prefillComposer = (text: string) => {
    setCommandCard(null);
    setSlashSelectedIdx(0);
    if (composerHandle) {
      composerHandle.setPlainText(text);
      composerHandle.focus();
    } else {
      setComposerText(text);
    }
  };

  const focusComposer = () => {
    composerHandle?.focus();
  };

  const handleComposerInput = (val: string, beforeCaret?: string) => {
    setComposerText(val);
    setSlashSelectedIdx(0);
    const beforeCursor = beforeCaret ?? val;
    const match = /(?:^|\s)@([^\s]*)$/.exec(beforeCursor);
    if (match && mountedFiles().length > 0) {
      setAtQuery(match[1] ?? "");
      setAtSelectedIdx(0);
    } else {
      setAtQuery(null);
    }
  };

  const insertAtCompletion = (path: string) => {
    setAtQuery(null);
    composerHandle?.insertAtCompletion(path);
    composerHandle?.focus();
  };

  const handleComposerPreKeyDown = (ev: KeyboardEvent): boolean => {
    const popup = slashPopup();
    if (popup.mode === "commands" && popup.items.length > 0) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setSlashSelectedIdx((i) => (i + 1) % popup.items.length);
        return true;
      }
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setSlashSelectedIdx((i) => (i - 1 + popup.items.length) % popup.items.length);
        return true;
      }
      if (ev.key === "Enter" || ev.key === "Tab") {
        const chosen = popup.items[slashSelectedIdx()] ?? popup.items[0];
        if (chosen) {
          ev.preventDefault();
          applySlashSuggestion(chosen);
          return true;
        }
      }
      if (ev.key === "Escape") {
        ev.preventDefault();
        if (composerHandle) composerHandle.clear();
        else setComposerText("");
        return true;
      }
    } else if (popup.mode === "args" && popup.items.length > 0) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setSlashSelectedIdx((i) => (i + 1) % popup.items.length);
        return true;
      }
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setSlashSelectedIdx((i) => (i - 1 + popup.items.length) % popup.items.length);
        return true;
      }
      if (ev.key === "Enter" || ev.key === "Tab") {
        const chosen = popup.items[slashSelectedIdx()] ?? popup.items[0];
        if (chosen) {
          ev.preventDefault();
          applySlashArgOption(chosen);
          return true;
        }
      }
      if (ev.key === "Escape") {
        ev.preventDefault();
        if (composerHandle) composerHandle.clear();
        else setComposerText("");
        return true;
      }
    } else if (popup.mode === "hint" && ev.key === "Escape") {
      ev.preventDefault();
      if (composerHandle) composerHandle.clear();
      else setComposerText("");
      return true;
    }

    const matches = filteredAtFiles();
    if (atQuery() !== null && matches.length > 0) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setAtSelectedIdx((i) => (i + 1) % matches.length);
        return true;
      }
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setAtSelectedIdx((i) => (i - 1 + matches.length) % matches.length);
        return true;
      }
      if (ev.key === "Enter" || ev.key === "Tab") {
        ev.preventDefault();
        const chosen = matches[atSelectedIdx()] ?? matches[0];
        if (chosen) insertAtCompletion(chosen);
        return true;
      }
      if (ev.key === "Escape") {
        setAtQuery(null);
        return true;
      }
    }
    return false;
  };

  const stageAndInsertFiles = async (
    items: Array<{ name: string; bytes: Uint8Array; mimeType?: string }>,
    capturedInsertion?: ComposerAttachmentInsertion | null,
    origin: AttachmentOrigin = "attachment",
  ) => {
    if (items.length === 0) {
      capturedInsertion?.dispose();
      return;
    }
    const insertion = capturedInsertion ?? composerHandle?.captureInsertionPoint() ?? null;
    setIsAttachingFiles(true);
    setErrorBanner(null);
    const mode = storageMode();
    const sessionId = currentThread().id;
    const refsToInsert = [];
    try {
      for (const item of items) {
        const staged = await stageAttachmentToFs(api.fs, {
          storageMode: mode,
          sessionId,
          name: item.name,
          bytes: item.bytes,
          mimeType: item.mimeType,
          origin,
        });
        const previewUrl =
          staged.kind === "image" ? staged.previewUrl : undefined;
        if (previewUrl) {
          setFsPreviewUrlCache((prev) => ({
            ...prev,
            [staged.fsPath]: previewUrl,
          }));
        }
        setStagedAttachmentsById((prev) => ({ ...prev, [staged.id]: staged }));
        refsToInsert.push({
          id: staged.id,
          kind: staged.kind,
          label: staged.name,
          fsPath: staged.fsPath,
          previewUrl,
          sizeBytes: staged.sizeBytes,
        });
      }
      if (!insertion?.insert(refsToInsert)) {
        for (const ref of refsToInsert) composerHandle?.insertAttachmentChip(ref);
      }
      composerHandle?.focus();
    } catch (err) {
      setErrorBanner(formatAgentError(err));
    } finally {
      insertion?.dispose();
      setIsAttachingFiles(false);
    }
  };

  const handleBrowserFiles = async (
    files: File[],
    capturedInsertion?: ComposerAttachmentInsertion | null,
    origin: AttachmentOrigin = "attachment",
  ) => {
    try {
      const payloads: Array<{ name: string; bytes: Uint8Array; mimeType?: string }> = [];
      for (const f of files) {
        payloads.push({
          name: fileToFallbackName(f),
          bytes: new Uint8Array(await f.arrayBuffer()),
          mimeType: f.type || undefined,
        });
      }
      await stageAndInsertFiles(payloads, capturedInsertion, origin);
    } catch (err) {
      capturedInsertion?.dispose();
      setErrorBanner(formatAgentError(err));
    }
  };

  const handlePickAttachments = async () => {
    const insertion = composerHandle?.captureInsertionPoint() ?? null;
    if (typeof api.portal?.pick === "function") {
      try {
        const picked = await api.portal.pick({
          kind: "file",
          source: "device",
          multiple: true,
        });
        if (Array.isArray(picked) && picked.length > 0) {
          const payloads = await Promise.all(
            picked.map(async (h) => ({
              name: h.displayName,
              bytes: await api.fs.readBytes(h.path),
            })),
          );
          await stageAndInsertFiles(payloads, insertion, "attachment");
        } else {
          insertion?.dispose();
        }
        return;
      } catch {
        // Fallback to native file input
      }
    }
    insertion?.dispose();
    fileInputEl?.click();
  };

  const ensureFsImagePreviewUrl = async (fsPath: string) => {
    if (!fsPath || fsPreviewUrlCache()[fsPath] || loadingFsPreviews.has(fsPath)) {
      return;
    }
    loadingFsPreviews.add(fsPath);
    try {
      const bytes = await api.fs.readBytes(fsPath);
      const mime = detectImageMimeFromBytes(bytes) ?? inferMimeType(fsPath, "image/png");
      const url = `data:${mime};base64,${uint8ArrayToBase64(bytes)}`;
      setFsPreviewUrlCache((prev) => ({ ...prev, [fsPath]: url }));
    } catch {
      // Missing preview falls back cleanly to icon placeholder
    } finally {
      loadingFsPreviews.delete(fsPath);
    }
  };

  const handleCopyMessage = async (key: string, text: string) => {
    if (!(await copyTextToClipboard(text))) return;
    setCopiedMsgKey(key);
    if (copiedMsgTimer) clearTimeout(copiedMsgTimer);
    copiedMsgTimer = setTimeout(() => {
      setCopiedMsgKey((cur) => (cur === key ? null : cur));
      copiedMsgTimer = null;
    }, 1600);
  };

  const toggleSidebar = () => {
    const tier = layoutTier();
    if (tier === "drawer") {
      setSessionsMenuOpen((v) => !v);
      return;
    }
    if (tier === "medium-wide" && sideThreadId() !== null) {
      closeSideThread();
      setSidebarPrefOpen(true);
      void uiPrefsStore.scheduleSave(api, { sidebarOpen: true });
      return;
    }
    const next = !sidebarPrefOpen();
    setSidebarPrefOpen(next);
    void uiPrefsStore.scheduleSave(api, { sidebarOpen: next });
  };

  const handlePaletteAction = (id: PaletteActionId) => {
    switch (id) {
      case "new_chat":
        startNewChat();
        break;
      case "open_side_chat":
        void openSideChat();
        break;
      case "toggle_plan":
        togglePlanMode();
        break;
      case "toggle_sidebar":
        toggleSidebar();
        break;
      case "compact_context":
        void runManualCompaction();
        break;
      case "open_settings":
        closeAllPopovers();
        setSettingsOpen(true);
        break;
      case "cycle_thinking":
        cycleThinkingLevel();
        break;
      case "toggle_auto_approve":
        cycleActiveRuntimeMode();
        break;
    }
  };

  // Tier 3 live subscription effect scoped cleanly to active + side thread
  createEffect(() => {
    const k = kernel();
    const activeId = currentThread().id;
    if (!k) return;
    const hub = k.require(TOKENS.liveStream);
    setLiveView(hub.getThreadView(activeId));
    const unsub = hub.subscribeThread(activeId, (view) => {
      setLiveView(view);
      feedApi?.scrollToBottom(false);
    });
    onCleanup(unsub);
  });

  createEffect(() => {
    const k = kernel();
    const sid = sideThreadId();
    if (!k || !sid) return;
    const hub = k.require(TOKENS.liveStream);
    setSidePane((cur) =>
      cur.open && cur.thread.id === sid
        ? { ...cur, liveView: hub.getThreadView(sid) }
        : cur,
    );
    const unsub = hub.subscribeThread(sid, (view) => {
      setSidePane((cur) =>
        cur.open && cur.thread.id === sid ? { ...cur, liveView: view } : cur,
      );
    });
    onCleanup(unsub);
  });

  onMount(() => {
    let disposed = false;
    let bootPromise: Promise<Kernel> | null = null;
    const unsubs: Array<() => void> = [];
    const watchAbort = new AbortController();

    bootPromise = bootstrapAgentKernel({
      api,
      initialStorageMode: "local",
      initialCodemodeMode: codemodeMode(),
      onConfigChange: () => {
        if (bootPromise) {
          const cur = kernel();
          if (cur) syncConfigSignals(cur);
        }
      },
      onSkillsChange: () => setCommandsVersion((v) => v + 1),
      onExtensionsChange: () => setCommandsVersion((v) => v + 1),
      onCodemodeChange: (m) => setCodemodeMode(m),
    });

    void (async () => {
      const k = await bootPromise!;
      if (disposed) {
        await k.dispose();
        return;
      }

      k.provide(TOKENS.uiBridge, {
        startNewChat: () => untrack(() => startNewChat(k)),
        getActiveThreadId: () => untrack(() => currentThread().id),
      });

      const bus = k.require(TOKENS.eventBus);
      const thr = k.require(TOKENS.threads);

      unsubs.push(
        bus.on("threads:list", ({ shells }) => {
          setThreadShells(shells);
        }),
        bus.on("workspaces:changed", ({ workspaces: nextWorkspaces }) => {
          setWorkspaces(nextWorkspaces);
        }),
        bus.on("thread:changed", (ev) => {
          setPendingRequests(thr.listPendingRequests());
          if (ev.kind === "deleted") {
            if (ev.threadId === sideThreadId()) closeSideThread();
            return;
          }
          if (ev.threadId === currentThread().id) {
            setActiveThreadProjection(ev.state);
            if (ev.state.status !== "running") {
              setStagedInteractionMode(null);
              void scanMountedFilesAndInstructions(k);
            }
          }
          setSidePane((cur) =>
            cur.open && cur.thread.id === ev.threadId
              ? { ...cur, thread: ev.state }
              : cur,
          );
        }),
        bus.on("requests:changed", ({ requests }) => {
          setPendingRequests(requests);
        }),
        bus.on("policy:changed", ({ threadId, policy, staged }) => {
          if (threadId === currentThread().id) {
            setStagedInteractionMode(staged ? policy.interactionMode : null);
          }
        }),
        bus.on("ui:status", ({ key, text }) => {
          setStatusMap((prev) => {
            const next = { ...prev };
            if (text === null) delete next[key];
            else next[key] = text;
            return next;
          });
        }),
        bus.on("ui:notify", ({ message, level, code, data }) => {
          const msg = t();
          const payload = data ?? {};
          if (code === "cmd.skills.list") {
            const list = Array.isArray(payload.skills)
              ? (payload.skills as Array<{
                  name: string;
                  description: string;
                  source: "builtin" | "home" | "workspace";
                  path: string;
                }>)
              : [];
            dismissComposerNotice();
            setErrorBanner(null);
            setCommandCard({ kind: "skills", skills: list });
            return;
          }
          if (code === "cmd.mcp.list") {
            const list = Array.isArray(payload.servers)
              ? (payload.servers as Array<{
                  id: string;
                  name: string;
                  url: string;
                  toolCount: number;
                }>)
              : [];
            dismissComposerNotice();
            setErrorBanner(null);
            setCommandCard({ kind: "mcp", servers: list });
            return;
          }
          if (code === "cmd.speed.summary") {
            const turns = typeof payload.turns === "number" ? payload.turns : 0;
            dismissComposerNotice();
            setErrorBanner(null);
            setCommandCard({
              kind: "speed",
              turns,
              last: payload.last as
                | { tokPerSec: number; ttftMs: number; outputTokens: number }
                | undefined,
              avgTokPerSec:
                typeof payload.avgTokPerSec === "number" ? payload.avgTokPerSec : undefined,
              avgTtftMs:
                typeof payload.avgTtftMs === "number" ? payload.avgTtftMs : undefined,
              totalOutputTokens:
                typeof payload.totalOutputTokens === "number"
                  ? payload.totalOutputTokens
                  : undefined,
            });
            return;
          }
          if (code === "cmd.plan.status") {
            dismissComposerNotice();
            setErrorBanner(null);
            setCommandCard({
              kind: "plan_status",
              mode: payload.mode === "plan" ? "plan" : "default",
              staged: Boolean(payload.staged),
              activePlan: (payload.activePlan as
                | { title: string; status: "proposed" | "approved"; path: string }
                | null) ?? null,
            });
            return;
          }

          if (code === "cmd.plan.toggled") {
            const isPlan = payload.mode === "plan";
            const isStaged = Boolean(payload.staged);
            showComposerNotice(
              isPlan
                ? isStaged
                  ? msg.cmdPlanStagedOn
                  : msg.cmdPlanEnabled
                : isStaged
                  ? msg.cmdPlanStagedOff
                  : msg.cmdPlanDisabled,
              "info",
            );
            return;
          }
          if (code === "cmd.auto.changed") {
            const m = payload.mode;
            showComposerNotice(
              m === "read-only"
                ? msg.cmdAutoReadOnly
                : m === "auto"
                  ? msg.cmdAutoOn
                  : msg.cmdAutoAsk,
              "info",
            );
            return;
          }
          if (code === "cmd.think.changed") {
            const lvl = (payload.level as AgentThinkingLevel) ?? "off";
            showComposerNotice(msg.cmdThinkChanged(thinkingLevelLabel(lvl)), "info");
            return;
          }
          if (code === "cmd.codemode.changed") {
            showComposerNotice(msg.cmdCodemodeChanged(payload.mode === "on"), "info");
            return;
          }
          if (code === "cmd.compact.done") {
            showComposerNotice(msg.cmdCompactDone, "info");
            return;
          }
          if (code === "cmd.compact.nothing") {
            showComposerNotice(msg.nothingToCompact, "warn");
            return;
          }
          if (code === "cmd.compact.failed") {
            const reason =
              typeof payload.reason === "string" && payload.reason
                ? payload.reason
                : message;
            setErrorBanner(msg.compactionFailed(reason));
            return;
          }
          if (code === "cmd.stop.aborted") {
            showComposerNotice(msg.cmdStopAborted, "info");
            return;
          }
          if (code === "cmd.stop.idle") {
            showComposerNotice(msg.cmdStopIdle, "info");
            return;
          }
          if (code === "cmd.reload.done") {
            const ext = typeof payload.extensions === "number" ? payload.extensions : 0;
            const failed = typeof payload.failed === "number" ? payload.failed : 0;
            const sk = typeof payload.skills === "number" ? payload.skills : 0;
            showComposerNotice(
              msg.cmdReloadDone(ext, failed, sk),
              failed > 0 ? "warn" : "info",
            );
            return;
          }

          if (level === "error") {
            const errCode =
              typeof payload.errorCode === "string"
                ? (payload.errorCode as SpaceKernelErrorCode)
                : null;
            setErrorBanner(
              errCode
                ? localizeSpaceKernelErrorCode(errCode, locale())
                : message,
            );
          } else showComposerNotice(message, level === "warn" ? "warn" : "info");
        }),
        bus.on("agent:message_end", () => {
          setSpeedVersion((v) => v + 1);
        }),
      );

      setKernel(k);
      setCommandsVersion((v) => v + 1);

      const [prefs, initMeta] = await Promise.all([
        uiPrefsStore.load(api),
        api.ready(),
      ]);
      if (disposed) return;

      setSidebarPrefOpen(prefs.sidebarOpen);
      const initHomeMount = findAgentHomeMount(
        initMeta.mounts,
        initMeta.env?.personalSpaceHex,
      );
      const hasHome = Boolean(initHomeMount?.writable);
      k.require(TOKENS.config).setHomeRoot(hasHome ? initHomeMount!.mountPoint : null);
      if (!userSelectedStorage) {
        const target: SessionStorageMode = hasHome ? "home" : "local";
        k.require(TOKENS.threads).setStorageMode(target);
        setStorageMode(target);
      }

      startNewChat(k);
      await scanMountedFilesAndInstructions(k);
      await Promise.all([
        k.require(TOKENS.config).refreshAll().then(() => syncConfigSignals(k)),
        k
          .require(TOKENS.workspace)
          .reloadWorkspaces()
          .then((list) => setWorkspaces(list)),
        refreshThreads(k),
        k.optional(TOKENS.skills)?.refresh(),
        k.optional(TOKENS.userExtensions)?.refresh(),
        k
          .require(TOKENS.config)
          .refreshCatalogAndLogos(false)
          .then(() => syncConfigSignals(k)),
      ]);
      const activeWatches = new Map<string, () => Promise<void>>();
      const reconcileWatches = (mounts: ReadonlyArray<{ mountPoint: string }>) => {
        const desired = new Set<string>();
        for (const m of mounts) {
          if (m.mountPoint.startsWith("/spaces/") || m.mountPoint.startsWith("/open/")) {
            desired.add(m.mountPoint);
          }
        }
        for (const [p, unwatch] of Array.from(activeWatches.entries())) {
          if (!desired.has(p)) {
            activeWatches.delete(p);
            void unwatch().catch(() => {});
          }
        }
        for (const watchPath of desired) {
          if (activeWatches.has(watchPath) || disposed) continue;
          void api.fs
            .watch(
              watchPath,
              () => {
                const curK = kernel();
                if (curK) {
                  void curK
                    .require(TOKENS.threads)
                    .reconcileFromDisk()
                    .then(() => refreshThreads(curK));
                }
                void scanMountedFilesAndInstructions(curK);
              },
              { recursive: true, signal: watchAbort.signal },
            )
            .then((unwatch) => {
              if (disposed || !desired.has(watchPath)) {
                void unwatch().catch(() => {});
                return;
              }
              activeWatches.set(watchPath, unwatch);
            })
            .catch(() => {});
        }
      };
      reconcileWatches(initMeta.mounts);
      unsubs.push(
        api.onEnvChange((nextMeta) => {
          reconcileWatches(nextMeta.mounts);
        }),
      );
      unsubs.push(() => {
        for (const unwatch of activeWatches.values()) {
          void unwatch().catch(() => {});
        }
        activeWatches.clear();
      });
    })();

    const shellResizeObserver =
      typeof ResizeObserver !== "undefined" && shellEl
        ? new ResizeObserver((entries) => {
            const w = entries[0]?.contentRect.width;
            if (w && w > 0) setViewportWidth(Math.round(w));
          })
        : null;
    if (shellEl && shellResizeObserver) {
      shellResizeObserver.observe(shellEl);
      if (shellEl.clientWidth > 0) setViewportWidth(Math.round(shellEl.clientWidth));
    }
    const onWinResize = () => {
      const w = shellEl?.clientWidth || window.innerWidth;
      if (w > 0) setViewportWidth(Math.round(w));
    };
    window.addEventListener("resize", onWinResize);
    const tickId = setInterval(() => setNowTickMs(Date.now()), 60_000);

    const onGlobalKeyDown = (ev: KeyboardEvent) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      const keyLow = ev.key.toLowerCase();
      if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && keyLow === "k") {
        ev.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if ((ev.metaKey || ev.ctrlKey) && keyLow === "b") {
        ev.preventDefault();
        toggleSidebar();
        return;
      }
      if (ev.altKey && !ev.metaKey && !ev.ctrlKey && keyLow === "n") {
        ev.preventDefault();
        startNewChat();
        return;
      }
      if ((ev.metaKey || ev.ctrlKey) && ev.key === ",") {
        ev.preventDefault();
        closeAllPopovers();
        setSettingsOpen((v) => !v);
        return;
      }
      if (ev.key === "Escape") {
        const active = document.activeElement as HTMLElement | null;
        if (
          active &&
          (active.classList.contains("thread-rename-input") ||
            active.classList.contains("side-mini-textarea"))
        ) {
          return;
        }
        if (lightboxImage()) {
          ev.preventDefault();
          setLightboxImage(null);
        } else if (paletteOpen()) {
          ev.preventDefault();
          setPaletteOpen(false);
        } else if (sessionsMenuOpen() || modelMenuOpen()) {
          ev.preventDefault();
          closeAllPopovers();
        } else if (settingsOpen()) {
          if (document.querySelector('[role="dialog"], [role="alertdialog"]')) {
            return;
          }
          ev.preventDefault();
          setSettingsOpen(false);
        } else if (commandCard()) {
          ev.preventDefault();
          setCommandCard(null);
        } else if (sideThreadId()) {
          ev.preventDefault();
          closeSideThread();
        }
      }
    };
    document.addEventListener("keydown", onGlobalKeyDown, true);

    onCleanup(() => {
      disposed = true;
      watchAbort.abort();
      for (const u of unsubs) u();
      shellResizeObserver?.disconnect();
      window.removeEventListener("resize", onWinResize);
      clearInterval(tickId);
      document.removeEventListener("keydown", onGlobalKeyDown, true);
      if (copiedMsgTimer) clearTimeout(copiedMsgTimer);
      clearNoticeTimer();
      const pendingUndo = undoToast();
      if (pendingUndo) {
        clearTimeout(pendingUndo.timer);
        setUndoToast(null);
        if (pendingUndo.action === "delete") {
          void commitPendingDelete(pendingUndo.shell.id, pendingUndo.shell.storage);
        }
      }
      uiPrefsStore.dispose();
      void bootPromise?.then((k) => k.dispose());
    });
  });

  let prevHomeRoot: string | null | undefined = undefined;
  createEffect(() => {
    const ready = mountsReady();
    const mount = homeMountInfo();
    const homeRoot = mount?.writable ? mount.mountPoint : null;
    const home = homeRoot !== null;
    const k = kernel();
    if (!ready) return;
    untrack(() => {
      const flipped = prevHomeRoot !== undefined && prevHomeRoot !== homeRoot;
      prevHomeRoot = homeRoot;
      setActiveAgentHomeRoot(homeRoot);
      if (!k) {
        if (!userSelectedStorage) setStorageMode(home ? "home" : "local");
        return;
      }
      const cfg = k.require(TOKENS.config);
      cfg.setHomeRoot(homeRoot);
      if (flipped) {
        void cfg.refreshAll().then(() => syncConfigSignals(k));
        void k.optional(TOKENS.skills)?.refresh();
        void k.optional(TOKENS.userExtensions)?.refresh();
      }
      if (!userSelectedStorage) {
        const target: SessionStorageMode = home ? "home" : "local";
        if (storageMode() !== target) switchStorageModeInternal(k, target);
      }
    });
  });

  createEffect(() => {
    ctxMountsKey();
    const k = kernel();
    untrack(() => {
      void scanMountedFilesAndInstructions(k);
      if (k) {
        void k.optional(TOKENS.skills)?.refresh();
      }
    });
  });

  createEffect(() => {
    const q = threadSearchQuery().trim();
    const includeSubagents = threadFilterSubagents();
    const includeArchived = threadFilterArchived();
    threadShells();
    const k = kernel();
    const seq = ++searchSeq;
    if (!q || !k) {
      setThreadSearchMatches([]);
      return;
    }
    const timer = setTimeout(() => {
      void k
        .require(TOKENS.threads)
        .search(q, { limit: 40, includeSubagents, archived: includeArchived })
        .then((matches) => {
          if (seq === searchSeq) setThreadSearchMatches(matches);
        })
        .catch(() => {
          if (seq === searchSeq) setThreadSearchMatches([]);
        });
    }, 90);
    onCleanup(() => clearTimeout(timer));
  });

  return {
    api,
    meta,
    t,
    kernel,
    setShellEl: (el: HTMLDivElement | undefined) => {
      shellEl = el;
    },
    setComposerHandle: (h: RichComposerHandle | undefined) => {
      composerHandle = h;
    },
    getFileInputEl: () => fileInputEl,
    setFileInputEl: (el: HTMLInputElement | undefined) => {
      fileInputEl = el;
    },
    registerFeedApi: (h: FeedApiHandle) => {
      feedApi = h;
    },
    feedApi: () => feedApi,

    // Config & Models
    providers,
    enabledProviders,
    mcpServers,
    modelsCatalog,
    providerLogos,
    isRefreshingCatalog,
    activeProvider,
    activeModelId,
    activePiModel,
    thinkingLevel,
    thinkingLevelLabel,
    selectModelAndRecord,
    cycleThinkingLevel,
    refreshModelsCatalog: async (force = false) => {
      const k = kernel();
      if (!k) return;
      setIsRefreshingCatalog(true);
      try {
        await k.require(TOKENS.config).refreshCatalogAndLogos(force);
        syncConfigSignals(k);
      } catch {
        // Keep current catalog state on refresh failure
      } finally {
        setIsRefreshingCatalog(false);
      }
    },
    handleSaveProviderProfile: async (profile: LlmProviderProfile) => {
      const k = kernel();
      if (!k) return;
      await k.require(TOKENS.config).upsertProvider(profile);
      syncConfigSignals(k);
    },
    handleDeleteProviderProfile: async (id: string) => {
      const k = kernel();
      if (!k) return;
      await k.require(TOKENS.config).deleteProvider(id);
      syncConfigSignals(k);
    },
    handleSaveMcpProfile: async (server: McpServerProfile) => {
      const k = kernel();
      if (!k) return;
      await k.require(TOKENS.config).upsertMcpServer(server);
      syncConfigSignals(k);
    },
    handleDeleteMcpProfile: async (id: string) => {
      const k = kernel();
      if (!k) return;
      await k.require(TOKENS.config).deleteMcpServer(id);
      syncConfigSignals(k);
    },
    handleTestMcpServer: async (server: McpServerProfile) => {
      const mcpSvc = kernel()?.optional(TOKENS.mcp);
      if (!mcpSvc) {
        return {
          ok: false as const,
          latencyMs: 0,
          error: "MCP plugin is not active.",
        };
      }
      return await mcpSvc.listRemoteTools(server);
    },

    // Threads & Runtime (3-Tier Store)
    storageMode,
    toggleStorageMode,
    threads: threadShells,
    threadShells,
    visibleThreads,
    currentThread,
    currentTimeline,
    currentRuntimeMode,
    currentInteractionMode,
    stagedInteractionMode,
    setInteractionMode,
    togglePlanMode,
    cycleActiveRuntimeMode,
    currentParentSummary,
    isCurrentThreadLive,
    runningThreadIds,
    runningSubagents,
    pendingDeleteIds,
    refreshThreads: () => refreshThreads(),
    startNewChat: () => startNewChat(),
    openSideChat,
    openThreadById,
    openThreadInContext,
    renameThread,
    togglePinThread,
    toggleArchiveThread,
    removeThread,
    forkFromEntry,
    undoToast,
    undoNoticeForSidebar,
    triggerUndo,

    // Side Pane
    sidePane,
    sideThreadId,
    sideThread,
    sideLiveView,
    sideStreamingMsg,
    sidePendingTools,
    openSideThread,
    closeSideThread,
    sendToSideThread: async (text: string, mode: "auto" | "steer" | "queue") => {
      const k = kernel();
      const tid = sideThread()?.id;
      if (!k || !tid) return;
      await k.require(TOKENS.delegation).sendUserMessage(tid, { text, mode });
    },
    stopSideThread: () => {
      const k = kernel();
      const tid = sideThread()?.id;
      if (!k || !tid) return;
      void k.require(TOKENS.delegation).interruptThread(
        {
          threadId: tid,
          stop: true,
          reason: "Stopped from side pane",
        },
        { kind: "user" },
      );
    },

    // Feed / Streaming / Control Requests / Durable Queue
    liveView,
    streamingMsg,
    pendingToolIds,
    toolLiveDetails,
    queuedPrompts,
    queueHeld,
    retryStatus,
    isCompacting,
    pendingRequests,
    pendingApproval,
    pendingChildApprovals,
    pendingUserInputRequest,
    pendingPlanApprovalRequest,
    resolveRuntimeRequest,
    hasHiddenMainApproval: createMemo(
      () => Boolean(pendingApproval()) && !isAtBottom(),
    ),
    isAtBottom,
    setIsAtBottom,
    composerInsetPx,
    setComposerInsetPx,
    copiedMsgKey,
    handleCopyMessage,
    getTurnSpeedMetrics,
    ensureFsImagePreviewUrl,
    fsPreviewUrlCache,
    lightboxImage,
    setLightboxImage,
    abortActiveWork,
    cancelRetryOnly: () => kernel()?.require(TOKENS.agentLoop).cancelRetry(currentThread().id),
    cancelCompactingOnly: () =>
      kernel()?.require(TOKENS.agentLoop).cancelCompacting(currentThread().id),
    runManualCompaction,
    retryLastErroredTurn,
    toggleQueueKind: (id: string) => {
      void kernel()?.require(TOKENS.agentLoop).toggleQueueKind(currentThread().id, id);
    },
    removeQueuedPrompt: (id: string) => {
      void kernel()?.require(TOKENS.agentLoop).removeQueuedPrompt(currentThread().id, id);
    },
    editQueuedPrompt: async (id: string) => {
      const k = kernel();
      if (!k) return;
      const text = await k.require(TOKENS.agentLoop).popQueuedPromptForEdit(currentThread().id, id);
      if (text === null || text === undefined) return;
      if (composerHandle) {
        composerHandle.setPlainText(text);
        composerHandle.focus();
      } else {
        setComposerText(text);
      }
    },
    moveQueuedPrompt: (id: string, direction: "up" | "down") => {
      void kernel()?.require(TOKENS.agentLoop).moveQueuedPrompt(currentThread().id, id, direction);
    },
    promoteQueuedToSteer: (id: string) => {
      void kernel()?.require(TOKENS.agentLoop).promoteQueuedToSteer(currentThread().id, id);
    },
    resumeHeldQueue: () => {
      void kernel()?.require(TOKENS.agentLoop).resumeHeldQueue(currentThread().id);
    },
    clearQueue: () => {
      void kernel()?.require(TOKENS.agentLoop).clearQueue(currentThread().id);
    },
    cancelSubagent: (taskId: string) => {
      const k = kernel();
      if (!k) return;
      void k
        .require(TOKENS.delegation)
        .cancelTask(currentThread().id, taskId, "Cancelled by user");
    },
    cancelAllSubagents: () => {
      const k = kernel();
      if (!k) return;
      const tid = currentThread().id;
      const del = k.require(TOKENS.delegation);
      for (const sub of runningSubagents()) {
        void del.cancelTask(tid, sub.taskId, "Cancelled by user");
      }
    },

    // Composer / Statuses / Context / UI
    contextUsage,
    ctxMounts,
    hasScratchMount,
    workspaces,
    activeWorkspace,
    workspaceModalState,
    openCreateWorkspaceModal,
    openEditWorkspaceModal,
    openPromoteThreadModal,
    closeWorkspaceModal,
    pickSpaceFolderForWorkspace,
    attachSpaceFolderToActiveWorkspace,
    remountWorkspaceFolder,
    remountMissingWorkspaceFolders,
    submitWorkspaceModal,
    deleteWorkspaceById,
    pendingDeleteWorkspace,
    requestDeleteWorkspace,
    cancelDeleteWorkspace,
    confirmDeleteWorkspace,
    moveThreadToWorkspace,
    startNewChatInWorkspace,
    startNewScratchChat,
    workspacePopoverOpen,
    setWorkspacePopoverOpen,
    projectInstructions,
    liveSpeedBadge,
    extraExtensionStatuses,
    composerText,
    isComposerDragOver,
    setIsComposerDragOver,
    isAttachingFiles,
    handleBrowserFiles,
    handlePickAttachments,
    removeStagedAttachment: (id: string) => {
      setStagedAttachmentsById((prev) => {
        if (!(id in prev)) return prev;
        const copy = { ...prev };
        delete copy[id];
        return copy;
      });
    },
    slashPopup,
    slashSuggestions,
    slashSelectedIdx,
    applySlashSuggestion,
    applySlashArgOption,
    prefillComposer,
    focusComposer,
    atQuery,
    filteredAtFiles,
    atSelectedIdx,
    insertAtCompletion,
    handleComposerInput,
    handleComposerPreKeyDown,
    submitPrompt,
    searchThreads: async (input: {
      query: string;
      includeSubagents?: boolean;
      archived?: boolean;
      limit?: number;
    }) => {
      const k = kernel();
      if (!k) return [];
      return await k.require(TOKENS.threads).search(input.query, {
        includeSubagents: input.includeSubagents,
        archived: input.archived,
        limit: input.limit,
      });
    },

    // Chrome / Layout / Modals
    isZhLocale,
    nowTickMs,
    layoutTier,
    effectiveSidebarOpen,
    toggleSidebar,
    settingsOpen,
    setSettingsOpen,
    settingsInitialTab,
    openSettings,
    activePopover,
    setActivePopover,
    sessionsMenuOpen,
    setSessionsMenuOpen,
    modelMenuOpen,
    setModelMenuOpen,
    paletteOpen,
    setPaletteOpen,
    closeAllPopovers,
    handlePaletteAction,
    threadSearchQuery,
    setThreadSearchQuery,
    threadFilterSubagents,
    setThreadFilterSubagents,
    threadFilterArchived,
    setThreadFilterArchived,
    errorBanner,
    setErrorBanner,
    composerNotice,
    dismissComposerNotice,
    pauseComposerNotice,
    resumeComposerNotice,
    commandCard,
    setCommandCard,
    setInfoNotice,
  };
}

export type AgentStateContext = ReturnType<typeof useAgentState>;
