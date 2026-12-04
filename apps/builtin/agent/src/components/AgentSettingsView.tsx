/**
 * Self-contained Agent Settings Studio inside `sys.agent` (SolidJS Web App).
 *
 * Includes:
 * 1. AI Models Studio (Master-Detail presets + Custom provider, OpenAI Chat Completions /
 *    OpenAI Responses API / Anthropic Messages / Google Gemini, Fetch `/models`,
 *    Fuzzy Search + `@tanstack/solid-virtual` model list, `models.dev` context badges & logos).
 * 2. Remote HTTP MCP Servers + Curated Discovery (3 color-coded Auth Tier chips:
 *    No Key / Optional Key / Key Required; 1-click hot-reload add for No Key;
 *    auto-open & pre-filled `Authorization: Bearer ` with auto-focused caret for Key Required).
 */
import {
  createEffect,
  createMemo,
  createSignal,
  For,
  Show,
  type Accessor,
} from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import {
  localizeSpaceKernelErrorCode,
  type SpaceKernelApi,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  BUILTIN_PROVIDER_PRESETS,
  CURATED_REMOTE_MCP_SERVERS,
  probeProviderModels,
  type BuiltinProviderPreset,
  type CuratedRemoteMcpServer,
  type LlmApiKind,
  type LlmProviderProfile,
  type McpAuthTier,
  type McpHeaderEntry,
  type McpServerProfile,
  type ProviderProbeResult,
} from "../config/agentConfigStore";
import {
  formatContextWindowBadge,
  lookupModelsDevEntry,
} from "../llm/modelCatalog";
import type { AgentMessages } from "../locales";
import type { McpListToolsResult } from "../plugins/features/mcp/mcpPlugin";
import {
  resolveProviderLogoId,
  type ModelsDevCatalogMap,
} from "../query/queryClient";
import {
  ArrowLeftIcon,
  CheckIcon,
  Dialog,
  EditIcon,
  EyeIcon,
  EyeOffIcon,
  LockIcon,
  NsButton,
  NsDialog,
  NsSwitch,
  PlugIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  Tabs,
  TrashIcon,
  XIcon,
  cn,
} from "@spacekernel/ui";
import fuzzysort from "fuzzysort";
import { ProviderLogoMask } from "./ProviderLogoMask";

export function fuzzyMatchModelQuery(
  query: string,
  candidate: string,
): { score: number; indices: number[] } | null {
  const tokens = query
    .trim()
    .split(/\s+/)
    .filter((tok) => tok.length > 0);
  if (tokens.length === 0) return { score: 0, indices: [] };

  let totalScore = 0;
  const indexSet = new Set<number>();
  const candLower = candidate.toLowerCase();

  for (const tok of tokens) {
    const hit = fuzzysort.single(tok, candidate);
    if (!hit) return null;
    for (const idx of hit.indexes) indexSet.add(idx);
    totalScore += hit.score + (candLower === tok.toLowerCase() ? 1 : 0);
  }
  return {
    score: totalScore,
    indices: Array.from(indexSet).sort((a, b) => a - b),
  };
}

type BuiltinProviderSlot = {
  kind: "builtin";
  slotId: string;
  builtin: BuiltinProviderPreset;
  saved?: LlmProviderProfile;
};

type CustomProviderSlot = {
  kind: "custom";
  slotId: string;
  saved?: LlmProviderProfile;
};

type ProviderSlot = BuiltinProviderSlot | CustomProviderSlot;

function buildProviderSlots(
  savedList: LlmProviderProfile[],
  customDraftId: string | null,
): ProviderSlot[] {
  const remaining = savedList.slice();
  const slots: ProviderSlot[] = [];

  for (const preset of BUILTIN_PROVIDER_PRESETS) {
    const idx = remaining.findIndex(
      (p) =>
        p.id === preset.id ||
        p.id.startsWith(`${preset.key}-`) ||
        p.name.trim().toLowerCase() === preset.name.toLowerCase(),
    );
    const matched = idx >= 0 ? remaining.splice(idx, 1)[0] : undefined;
    slots.push({
      kind: "builtin",
      slotId: matched?.id ?? preset.id,
      builtin: preset,
      saved: matched,
    });
  }

  for (const custom of remaining) {
    slots.push({ kind: "custom", slotId: custom.id, saved: custom });
  }

  if (customDraftId && !slots.some((s) => s.slotId === customDraftId)) {
    slots.push({ kind: "custom", slotId: customDraftId });
  }
  return slots;
}

function resolvedEndpointPreview(apiKind: LlmApiKind, rawBaseUrl: string): string {
  const base = rawBaseUrl.trim().replace(/\/+$/, "");
  if (!base) return "";
  switch (apiKind) {
    case "open_ai_responses":
      return `${base}/responses`;
    case "anthropic_messages":
      return base.endsWith("/v1") ? `${base}/messages` : `${base}/v1/messages`;
    case "google_generative_ai":
      return `${base}/models/{model}:streamGenerateContent`;
    case "open_ai_completions":
    default:
      return `${base}/chat/completions`;
  }
}

function formatCompactEndpoint(url: string): string {
  return url.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
}

export interface AgentSettingsViewProps {
  api: SpaceKernelApi;
  t: Accessor<AgentMessages>;
  isZh: Accessor<boolean>;
  initialTab?: Accessor<"models" | "mcp">;
  providers: Accessor<LlmProviderProfile[]>;
  mcpServers: Accessor<McpServerProfile[]>;
  modelsCatalog: Accessor<ModelsDevCatalogMap>;
  providerLogos: Accessor<Record<string, string>>;
  isRefreshingCatalog: Accessor<boolean>;
  onRefreshCatalog: () => void;
  onSaveProvider: (profile: LlmProviderProfile) => Promise<void>;
  onDeleteProvider: (id: string) => Promise<void>;
  onSaveMcpServer: (server: McpServerProfile) => Promise<void>;
  onDeleteMcpServer: (id: string) => Promise<void>;
  onTestMcpServer: (server: McpServerProfile) => Promise<McpListToolsResult>;
  onClose: () => void;
}

const ICON_BTN_CLS =
  "inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ui-control border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink disabled:cursor-not-allowed disabled:opacity-45";
const SETTINGS_INPUT_BASE_CLS =
  "h-9 rounded-ui-control border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.8125rem] text-ui-ink shadow-[var(--ag-shadow-inset)] outline-none transition focus:border-ui-primary focus:bg-ag-floating focus:shadow-[var(--ag-shadow-inset),0_0_0_3px_color-mix(in_srgb,var(--ui-primary)_15%,transparent)]";
const SETTINGS_INPUT_CLS = `${SETTINGS_INPUT_BASE_CLS} w-full`;
const MINI_BTN_CLS =
  "inline-flex h-7 cursor-pointer items-center justify-center rounded-ui-control border border-ag-rim-strong bg-ag-floating px-2.5 font-[inherit] text-[0.75rem] leading-[1.2] font-semibold text-ui-ink shadow-[var(--ag-top-light),var(--ag-shadow-xs)] transition hover:not-disabled:bg-ag-card hover:not-disabled:shadow-[var(--ag-top-light),var(--ag-shadow-sm)]";

function renderHighlightedModelId(id: string, indices: number[]) {
  if (indices.length === 0) return id;
  const hit = new Set(indices);
  const out: Array<{ text: string; mark: boolean }> = [];
  for (let i = 0; i < id.length; i += 1) {
    const m = hit.has(i);
    const last = out[out.length - 1];
    if (last && last.mark === m) last.text += id[i]!;
    else out.push({ text: id[i]!, mark: m });
  }
  return (
    <For each={out}>
      {(seg) =>
        seg.mark ? (
          <span class="font-bold text-ui-primary">{seg.text}</span>
        ) : (
          <span>{seg.text}</span>
        )
      }
    </For>
  );
}

function ModelsVirtualList(props: {
  items: Accessor<
    Array<{
      id: string;
      added: boolean;
      isDefault: boolean;
      indices: number[];
    }>
  >;
  modelSearch: Accessor<string>;
  modelsCount: Accessor<number>;
  modelsDevId: Accessor<string | undefined>;
  modelsCatalog: Accessor<ModelsDevCatalogMap>;
  t: Accessor<AgentMessages>;
  onSelectDefault: (id: string) => void;
  onAddModel: (id: string) => void;
  onRemoveModel: (id: string) => void;
}) {
  let scrollEl: HTMLDivElement | undefined;

  const virtualizer = createVirtualizer({
    get count() {
      return props.items().length;
    },
    getScrollElement: () => scrollEl ?? null,
    estimateSize: () => 34,
    overscan: 6,
    initialRect: { width: 480, height: 152 },
  });

  return (
    <div
      class="h-[152px] overflow-y-auto bg-ag-well shadow-[var(--ag-shadow-inset)]"
      ref={scrollEl}
      data-testid="provider-models-virtual-list"
    >
      <Show
        when={props.items().length > 0}
        fallback={
          <div class="flex h-full items-center justify-center p-3 text-center text-[0.7188rem] text-ui-muted">
            {props.modelSearch().trim()
              ? props.t().noMatchingModels
              : props.t().emptyModelsHint}
          </div>
        }
      >
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: "100%",
            position: "relative",
          }}
        >
          <For each={virtualizer.getVirtualItems()}>
            {(vRow) => {
              const item = () => props.items()[vRow.index];
              return (
                <Show when={item()}>
                  {(entry) => {
                    const meta = () =>
                      lookupModelsDevEntry(
                        entry().id,
                        props.modelsDevId(),
                        props.modelsCatalog(),
                      );
                    return (
                      <div
                        class={`flex cursor-pointer items-center gap-[7px] border-b border-ag-rim/70 px-2.5 text-[0.7188rem] leading-[1.25] transition hover:bg-ui-surface-high ${
                          entry().isDefault ? "bg-ui-primary/[0.06]" : "bg-ag-card"
                        }`}
                        style={{
                          position: "absolute",
                          top: "0",
                          left: "0",
                          width: "100%",
                          height: `${vRow.size}px`,
                          transform: `translateY(${vRow.start}px)`,
                        }}
                        onClick={() =>
                          entry().added
                            ? props.onSelectDefault(entry().id)
                            : props.onAddModel(entry().id)
                        }
                      >
                        <span
                          class={`w-3.5 shrink-0 text-center text-[0.8125rem] ${
                            entry().isDefault
                              ? "text-ui-primary"
                              : "text-ui-muted"
                          }`}
                        >
                          {entry().added
                            ? entry().isDefault
                              ? "★"
                              : "☆"
                            : "+"}
                        </span>
                        <span
                          class="min-w-0 flex-1 truncate font-mono text-ui-ink"
                          title={meta()?.name ?? entry().id}
                        >
                          {renderHighlightedModelId(
                            entry().id,
                            entry().indices,
                          )}
                        </span>
                        <Show when={meta()?.contextWindow}>
                          {(cw) => (
                            <span class="shrink-0 rounded-[4px] border border-ag-rim bg-ag-well px-[5px] py-px font-mono text-[0.5938rem] font-bold text-ui-muted">
                              {formatContextWindowBadge(cw())}
                            </span>
                          )}
                        </Show>
                        <Show when={entry().added && props.modelsCount() > 1}>
                          <button
                            type="button"
                            class="h-5 w-5 cursor-pointer rounded-[5px] border-none bg-transparent text-[0.875rem] text-ui-muted hover:bg-ui-error-container hover:text-ui-on-error-container"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              props.onRemoveModel(entry().id);
                            }}
                          >
                            −
                          </button>
                        </Show>
                      </div>
                    );
                  }}
                </Show>
              );
            }}
          </For>
        </div>
      </Show>
    </div>
  );
}

export function AgentSettingsView(props: AgentSettingsViewProps) {
  const [section, setSection] = createSignal<"models" | "mcp">(
    props.initialTab?.() ?? "models",
  );
  createEffect(() => {
    const target = props.initialTab?.();
    if (target) setSection(target);
  });

  // --- AI Models Studio State ---
  const [customDraftId, setCustomDraftId] = createSignal<string | null>(null);
  const [selectedSlotId, setSelectedSlotId] = createSignal<string>("");

  const slots = createMemo(() =>
    buildProviderSlots(props.providers(), customDraftId()),
  );
  const builtinSlots = createMemo(() =>
    slots().filter((s): s is BuiltinProviderSlot => s.kind === "builtin"),
  );
  const customSlots = createMemo(() =>
    slots().filter((s): s is CustomProviderSlot => s.kind === "custom"),
  );

  const selectedSlot = createMemo<ProviderSlot>(() => {
    const all = slots();
    const hit = all.find((s) => s.slotId === selectedSlotId());
    if (hit) return hit;
    const firstEnabled = all.find((s) => s.saved?.enabled);
    const firstSaved = all.find((s) => Boolean(s.saved));
    return firstEnabled ?? firstSaved ?? all[0]!;
  });

  // Editable provider draft fields
  const [name, setName] = createSignal("");
  const [apiKind, setApiKind] = createSignal<LlmApiKind>("open_ai_completions");
  const [baseUrl, setBaseUrl] = createSignal("");
  const [apiKey, setApiKey] = createSignal("");
  const [showKey, setShowKey] = createSignal(false);
  const [enabled, setEnabled] = createSignal(true);
  const [models, setModels] = createSignal<string[]>([]);
  const [defaultModel, setDefaultModel] = createSignal("");
  const [modelSearch, setModelSearch] = createSignal("");
  const [newModelId, setNewModelId] = createSignal("");
  const [dirty, setDirty] = createSignal(false);
  const [saving, setSaving] = createSignal(false);
  const [savedNotice, setSavedNotice] = createSignal(false);
  const [probing, setProbing] = createSignal(false);
  const [probeResult, setProbeResult] = createSignal<ProviderProbeResult | null>(
    null,
  );

  let hydratedSlotKey = "";

  function hydrateFromSlot(slot: ProviderSlot) {
    setProbeResult(null);
    setModelSearch("");
    setNewModelId("");
    setDirty(false);
    setSavedNotice(false);
    setShowKey(false);
    if (slot.saved) {
      setName(slot.saved.name);
      setApiKind(slot.saved.apiKind);
      setBaseUrl(slot.saved.baseUrl);
      setApiKey(slot.saved.apiKey);
      setEnabled(slot.saved.enabled);
      const uniq = Array.from(
        new Set(
          [slot.saved.defaultModel, ...slot.saved.models]
            .map((m) => m.trim())
            .filter(Boolean),
        ),
      );
      setModels(uniq);
      setDefaultModel(slot.saved.defaultModel || uniq[0] || "");
    } else if (slot.kind === "builtin") {
      setName(slot.builtin.name);
      setApiKind(slot.builtin.apiKind);
      setBaseUrl(slot.builtin.baseUrl);
      setApiKey("");
      setEnabled(true);
      setModels(slot.builtin.models.slice());
      setDefaultModel(slot.builtin.defaultModel);
    } else {
      setName("");
      setApiKind("open_ai_completions");
      setBaseUrl("");
      setApiKey("");
      setEnabled(true);
      setModels([]);
      setDefaultModel("");
    }
  }

  createEffect(() => {
    const slot = selectedSlot();
    const key = `${slot.slotId}:${slot.saved?.updatedAtMs ?? 0}`;
    if (key !== hydratedSlotKey) {
      hydratedSlotKey = key;
      hydrateFromSlot(slot);
    }
  });

  const effectiveDefaultModel = createMemo(() => {
    const d = defaultModel().trim();
    const list = models();
    if (d && list.includes(d)) return d;
    if (list.length > 0) return list[0]!;
    return newModelId().trim();
  });

  const filteredModels = createMemo(() => {
    const q = modelSearch().trim();
    const addedList = models();
    const pr = probeResult();
    const discovered = pr?.ok ? pr.models : [];
    const seen = new Set<string>();
    const combined: Array<{ id: string; added: boolean }> = [];
    for (const m of addedList) {
      if (!seen.has(m)) {
        seen.add(m);
        combined.push({ id: m, added: true });
      }
    }
    for (const m of discovered) {
      if (!seen.has(m)) {
        seen.add(m);
        combined.push({ id: m, added: false });
      }
    }

    const out: Array<{
      id: string;
      added: boolean;
      isDefault: boolean;
      indices: number[];
      score: number;
    }> = [];
    for (const item of combined) {
      if (!q) {
        out.push({
          id: item.id,
          added: item.added,
          isDefault: item.added && item.id === effectiveDefaultModel(),
          indices: [],
          score: 0,
        });
      } else {
        const hit = fuzzyMatchModelQuery(q, item.id);
        if (hit) {
          out.push({
            id: item.id,
            added: item.added,
            isDefault: item.added && item.id === effectiveDefaultModel(),
            indices: hit.indices,
            score: hit.score + (item.added ? 0.05 : 0),
          });
        }
      }
    }
    if (q) {
      out.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
    }
    return out;
  });

  function addModel(raw: string) {
    const clean = raw.trim();
    if (!clean) return;
    setModels((prev) => (prev.includes(clean) ? prev : [...prev, clean]));
    if (!defaultModel().trim()) setDefaultModel(clean);
    setNewModelId("");
    setDirty(true);
    setSavedNotice(false);
  }

  function setAsDefaultModel(id: string) {
    setModels((prev) => [id, ...prev.filter((m) => m !== id)]);
    setDefaultModel(id);
    setDirty(true);
    setSavedNotice(false);
  }

  function removeModel(id: string) {
    setModels((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((m) => m !== id);
      if (defaultModel() === id) setDefaultModel(next[0] ?? "");
      return next;
    });
    setDirty(true);
    setSavedNotice(false);
  }

  async function handleProbeProvider() {
    if (!baseUrl().trim() || probing()) return;
    setProbing(true);
    setProbeResult(null);
    const res = await probeProviderModels(props.api.http, {
      apiKind: apiKind(),
      baseUrl: baseUrl().trim(),
      apiKey: apiKey().trim(),
    });
    setProbing(false);
    setProbeResult(res);
    if (res.ok && res.models.length > 0 && models().length === 0) {
      setModels([res.models[0]!]);
      setDefaultModel(res.models[0]!);
      setDirty(true);
    }
  }

  const canSaveProvider = createMemo(
    () =>
      !saving() &&
      name().trim().length > 0 &&
      baseUrl().trim().length > 0 &&
      effectiveDefaultModel().length > 0,
  );

  async function handleSaveProvider(enabledOverride?: boolean) {
    if (!canSaveProvider()) return;
    setSaving(true);
    try {
      const pending = newModelId().trim();
      const ordered = models().slice();
      if (pending && !ordered.includes(pending)) ordered.push(pending);
      const def =
        defaultModel().trim() && ordered.includes(defaultModel().trim())
          ? defaultModel().trim()
          : ordered[0]!;
      const finalModels = [def, ...ordered.filter((m) => m !== def)];
      const slot = selectedSlot();
      const profile: LlmProviderProfile = {
        id: slot.saved?.id ?? slot.slotId,
        name: name().trim(),
        apiKind: apiKind(),
        baseUrl: baseUrl().trim(),
        apiKey: apiKey().trim(),
        defaultModel: def,
        models: finalModels,
        enabled: enabledOverride ?? enabled(),
        updatedAtMs: Date.now(),
      };
      await props.onSaveProvider(profile);
      if (customDraftId() === slot.slotId) {
        setCustomDraftId(null);
      }
      setSelectedSlotId(profile.id);
      setDirty(false);
      setSavedNotice(true);
      setNewModelId("");
    } finally {
      setSaving(false);
    }
  }

  function apiKindFullLabel(kind: LlmApiKind): string {
    switch (kind) {
      case "open_ai_responses":
        return props.t().apiKindOpenAiResponses;
      case "anthropic_messages":
        return props.t().apiKindAnthropic;
      case "google_generative_ai":
        return props.t().apiKindGemini;
      case "open_ai_completions":
      default:
        return props.t().apiKindOpenAiChat;
    }
  }

  function apiKindShortLabel(kind: LlmApiKind): string {
    switch (kind) {
      case "open_ai_responses":
        return "Responses";
      case "anthropic_messages":
        return "Anthropic";
      case "google_generative_ai":
        return "Gemini";
      case "open_ai_completions":
      default:
        return "Chat";
    }
  }

  // --- MCP Servers & Discovery State ---
  const [mcpTab, setMcpTab] = createSignal<"installed" | "discovery">(
    "installed",
  );
  const [mcpAuthFilter, setMcpAuthFilter] = createSignal<McpAuthTier | "all">(
    "all",
  );
  const [mcpProbingIds, setMcpProbingIds] = createSignal<Set<string>>(
    new Set(),
  );
  const [mcpProbeResults, setMcpProbeResults] = createSignal<
    Record<string, McpListToolsResult>
  >({});

  // MCP Editor Modal state (with auto-focus + caret at end of "Bearer "!)
  const [mcpEditorOpen, setMcpEditorOpen] = createSignal(false);
  const [mcpEditId, setMcpEditId] = createSignal("");
  const [mcpEditName, setMcpEditName] = createSignal("");
  const [mcpEditUrl, setMcpEditUrl] = createSignal("");
  const [mcpEditHeaders, setMcpEditHeaders] = createSignal<McpHeaderEntry[]>([]);
  const [mcpEditEnabled, setMcpEditEnabled] = createSignal(true);
  const [mcpEditDirectExpose, setMcpEditDirectExpose] = createSignal(false);
  const [mcpEditNote, setMcpEditNote] = createSignal<string | null>(null);
  const [mcpFocusHeaderIdx, setMcpFocusHeaderIdx] = createSignal<number | null>(
    null,
  );
  const [mcpRevealedHeaderIndices, setMcpRevealedHeaderIndices] = createSignal<
    Set<number>
  >(new Set());
  const [mcpSaving, setMcpSaving] = createSignal(false);
  const [pendingDeleteProvider, setPendingDeleteProvider] = createSignal<{
    id: string;
    name: string;
  } | null>(null);
  const [pendingDeleteMcp, setPendingDeleteMcp] = createSignal<{
    id: string;
    name: string;
  } | null>(null);

  const headerValueRefs = new Map<number, HTMLInputElement>();
  let customNameInputEl: HTMLInputElement | undefined;

  function startCreateCustomProvider() {
    const id = `custom-${Date.now().toString(36)}`;
    setCustomDraftId(id);
    setSelectedSlotId(id);
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        customNameInputEl?.focus();
      });
    });
  }

  function openMcpEditor(opts: {
    id?: string;
    name?: string;
    url?: string;
    headers?: McpHeaderEntry[];
    enabled?: boolean;
    directExpose?: boolean;
    note?: string | null;
    focusHeaderIndex?: number | null;
  }) {
    setMcpEditId(
      opts.id ?? `mcp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    );
    setMcpEditName(opts.name ?? "");
    setMcpEditUrl(opts.url ?? "");
    setMcpEditHeaders(
      opts.headers && opts.headers.length > 0
        ? opts.headers.map((h) => ({ ...h }))
        : [],
    );
    setMcpEditEnabled(opts.enabled ?? true);
    setMcpEditDirectExpose(opts.directExpose ?? false);
    setMcpEditNote(opts.note ?? null);
    setMcpFocusHeaderIdx(opts.focusHeaderIndex ?? null);
    setMcpRevealedHeaderIndices(new Set<number>());
    setMcpEditorOpen(true);

    const targetIdx = opts.focusHeaderIndex;
    if (typeof targetIdx === "number") {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          const input = headerValueRefs.get(targetIdx);
          if (input) {
            input.focus();
            const len = input.value.length;
            try {
              input.setSelectionRange(len, len);
            } catch {
              // Ignore selection errors on unfocused element
            }
          }
        });
      });
    }
  }

  async function handleAddCuratedMcp(
    item: CuratedRemoteMcpServer,
    forceConfigureKey: boolean,
  ) {
    if (item.authTier === "key_required" || forceConfigureKey) {
      const prefilled: McpHeaderEntry[] =
        item.authTier !== "no_key"
          ? [
              {
                key: item.authHeaderName,
                value: item.authHeaderPrefix ?? "",
              },
            ]
          : [{ key: "Authorization", value: "Bearer " }];
      const note =
        item.authTier === "optional_key"
          ? props.isZh()
            ? item.optionalNoteZh
            : item.optionalNoteEn
          : undefined;
      openMcpEditor({
        id: item.id,
        name: item.name,
        url: item.url,
        headers: prefilled,
        enabled: true,
        note,
        focusHeaderIndex: 0,
      });
      return;
    }

    // No Key (or Optional Key direct quick-add): save directly to E2EE FS & hot-reload immediately!
    await props.onSaveMcpServer({
      id: item.id,
      name: item.name,
      url: item.url,
      headers: [],
      enabled: true,
      updatedAtMs: Date.now(),
    });
  }

  async function handleSaveMcpEditor() {
    if (!mcpEditName().trim() || !mcpEditUrl().trim() || mcpSaving()) return;
    setMcpSaving(true);
    try {
      await props.onSaveMcpServer({
        id: mcpEditId(),
        name: mcpEditName().trim(),
        url: mcpEditUrl().trim(),
        headers: mcpEditHeaders(),
        enabled: mcpEditEnabled(),
        directExpose: mcpEditDirectExpose(),
        updatedAtMs: Date.now(),
      });
      setMcpEditorOpen(false);
    } finally {
      setMcpSaving(false);
    }
  }

  async function handleTestMcpServer(server: McpServerProfile) {
    setMcpProbingIds((prev) => new Set(prev).add(server.id));
    const res = await props.onTestMcpServer(server);
    setMcpProbeResults((prev) => ({ ...prev, [server.id]: res }));
    setMcpProbingIds((prev) => {
      const next = new Set(prev);
      next.delete(server.id);
      return next;
    });
  }

  const filteredCuratedMcp = createMemo(() => {
    const f = mcpAuthFilter();
    if (f === "all") return CURATED_REMOTE_MCP_SERVERS;
    return CURATED_REMOTE_MCP_SERVERS.filter((s) => s.authTier === f);
  });

  function isMcpInstalled(item: CuratedRemoteMcpServer): boolean {
    return props
      .mcpServers()
      .some((s) => s.id === item.id || s.url.replace(/\/+$/, "") === item.url.replace(/\/+$/, ""));
  }

  const topTabTriggerCls =
    "relative inline-flex h-full cursor-pointer items-center gap-1.5 border-none bg-transparent px-2.5 font-[inherit] text-[0.7813rem] font-semibold text-ui-muted transition hover:text-ui-ink outline-none data-[selected]:text-ui-ink data-[selected]:after:content-[''] data-[selected]:after:absolute data-[selected]:after:inset-x-2.5 data-[selected]:after:bottom-0 data-[selected]:after:h-0.5 data-[selected]:after:rounded-t-[2px] data-[selected]:after:bg-ui-primary";
  const mcpSubTabCls =
    "relative inline-flex cursor-pointer items-center gap-1.5 border-none bg-transparent px-0.5 pt-1 pb-2 font-[inherit] text-[0.75rem] font-semibold text-ui-muted transition hover:text-ui-ink outline-none data-[selected]:text-ui-ink data-[selected]:after:content-[''] data-[selected]:after:absolute data-[selected]:after:inset-x-0 data-[selected]:after:-bottom-px data-[selected]:after:h-0.5 data-[selected]:after:rounded-[2px] data-[selected]:after:bg-ui-primary";

  return (
    <div
      class="ag-fade-up relative flex h-full flex-col overflow-hidden bg-ag-canvas text-ui-ink"
      data-testid="agent-settings-studio"
    >
      {/* Single Clean Navigation Bar (Back + Underline Tabs + 1 Contextual Action) */}
      <header class="relative z-12 flex h-[var(--ui-bar-height)] shrink-0 items-center justify-between gap-2 border-b border-ag-rim bg-ag-card/88 px-3 shadow-[var(--ag-shadow-xs)] backdrop-blur-md">
        <div class="flex h-full min-w-0 items-center gap-1.5">
          <button
            type="button"
            class={ICON_BTN_CLS}
            data-testid="agent-settings-close-btn"
            title={props.t().closeLabel}
            aria-label={props.t().closeLabel}
            onClick={props.onClose}
          >
            <ArrowLeftIcon size={15} />
          </button>

          <Tabs.Root
            value={section()}
            onChange={(val) => {
              if (val === "models" || val === "mcp") setSection(val);
            }}
            class="h-full"
          >
            <Tabs.List
              class="inline-flex h-full items-center gap-0.5"
              aria-label={props.t().settingsSectionsAriaLabel}
            >
              <Tabs.Trigger
                value="models"
                class={topTabTriggerCls}
                data-testid="agent-settings-tab-models"
              >
                <span class="leading-[1.2]">{props.t().settingsTabModels}</span>
              </Tabs.Trigger>
              <Tabs.Trigger
                value="mcp"
                class={topTabTriggerCls}
                data-testid="agent-settings-tab-mcp"
              >
                <span class="leading-[1.2]">{props.t().settingsTabMcp}</span>
                <Show when={props.mcpServers().filter((s) => s.enabled).length > 0}>
                  <span class="rounded-full bg-ui-primary/16 px-[5px] text-[0.625rem] font-bold text-ui-primary">
                    {props.mcpServers().filter((s) => s.enabled).length}
                  </span>
                </Show>
              </Tabs.Trigger>
            </Tabs.List>
          </Tabs.Root>
        </div>

        <div class="flex items-center gap-1">
          <Show when={section() === "models"}>
            <button
              type="button"
              class={ICON_BTN_CLS}
              title={props.t().refreshCatalogTooltip}
              aria-label={props.t().refreshCatalogTooltip}
              disabled={props.isRefreshingCatalog()}
              onClick={props.onRefreshCatalog}
            >
              <RefreshCwIcon size={13} />
            </button>
          </Show>
          <Show when={section() === "mcp"}>
            <button
              type="button"
              class={ICON_BTN_CLS}
              data-testid="mcp-add-custom-btn"
              title={props.t().mcpAddCustomAction}
              aria-label={props.t().mcpAddCustomAction}
              onClick={() => openMcpEditor({})}
            >
              <PlusIcon size={14} />
            </button>
          </Show>
        </div>
      </header>

      {/* TAB 1: AI MODELS (Responsive: horizontal chip bar in split drawer, sidebar rail in wide mode) */}
      <Show when={section() === "models"}>
        <div class="mx-auto flex min-h-0 w-full max-w-[68rem] flex-1 overflow-hidden min-[1120px]:border-x min-[1120px]:border-ag-rim/60 max-[640px]:flex-col">
          <aside class="flex w-[13rem] shrink-0 flex-col border-r border-ag-rim bg-ag-well max-[640px]:w-full max-[640px]:flex-row-reverse max-[640px]:items-center max-[640px]:gap-1.5 max-[640px]:border-r-0 max-[640px]:border-b max-[640px]:px-2 max-[640px]:py-1.5">
            <div class="flex shrink-0 items-center justify-between pt-2.5 pr-2 pb-1 pl-3 max-[640px]:p-0">
              <span class="text-[0.6563rem] font-bold tracking-[0.05em] text-ui-muted uppercase max-[640px]:hidden">
                {props.isZh() ? "模型提供商" : "Providers"}
              </span>
              <button
                type="button"
                class="inline-flex h-[22px] w-[22px] shrink-0 cursor-pointer items-center justify-center rounded-md border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink max-[640px]:h-7 max-[640px]:w-7 max-[640px]:rounded-lg max-[640px]:border-ag-rim max-[640px]:bg-ag-card max-[640px]:shadow-[var(--ag-top-light),var(--ag-shadow-xs)]"
                data-testid="add-custom-provider-btn"
                title={props.t().addCustomProvider}
                aria-label={props.t().addCustomProvider}
                onClick={startCreateCustomProvider}
              >
                <PlusIcon size={13} />
              </button>
            </div>
            <div class="flex flex-1 flex-col gap-0.5 overflow-y-auto px-1.5 pt-1 pb-2.5 max-[640px]:flex-row max-[640px]:items-center max-[640px]:gap-1 max-[640px]:overflow-x-auto max-[640px]:overflow-y-hidden max-[640px]:p-0 max-[640px]:[scrollbar-width:none] max-[640px]:[&::-webkit-scrollbar]:hidden">
              <For each={builtinSlots()}>
                {(slot) => {
                  const isSel = () => selectedSlot().slotId === slot.slotId;
                  return (
                    <button
                      type="button"
                      class={`group flex w-full cursor-pointer items-center gap-[9px] rounded-[9px] border px-[9px] py-[7px] text-left font-[inherit] text-[0.7813rem] leading-[1.25] transition max-[640px]:w-auto max-[640px]:shrink-0 max-[640px]:gap-1.5 max-[640px]:rounded-full max-[640px]:px-2.5 max-[640px]:py-[5px] max-[640px]:text-[0.75rem] ${
                        isSel()
                          ? "border-ag-rim bg-ag-card font-semibold text-ui-ink shadow-[var(--ag-top-light),var(--ag-shadow-xs)]"
                          : "border-transparent bg-transparent font-medium text-ui-muted hover:bg-ag-card/65 hover:text-ui-ink"
                      }`}
                      data-testid={`provider-rail-${slot.builtin.key}`}
                      onClick={() => setSelectedSlotId(slot.slotId)}
                    >
                      <span
                        class={`inline-flex h-[18px] w-[18px] shrink-0 items-center justify-center transition ${
                          isSel()
                            ? "opacity-100"
                            : "opacity-85 group-hover:opacity-100"
                        }`}
                        style={{
                          color: isSel() ? slot.builtin.accent : undefined,
                        }}
                      >
                        <Show
                          when={
                            props.providerLogos()[
                              resolveProviderLogoId(slot.builtin.modelsDevId) ?? ""
                            ]
                          }
                          fallback={
                            <span class="text-[0.6875rem] font-extrabold tracking-[-0.02em]">
                              {slot.builtin.monogram}
                            </span>
                          }
                        >
                          {(logoUrl) => (
                            <ProviderLogoMask dataUrl={logoUrl()} size={17} />
                          )}
                        </Show>
                      </span>
                      <span class="min-w-0 flex-1 truncate">
                        {slot.saved?.name || slot.builtin.name}
                      </span>
                      <Show when={slot.saved?.enabled}>
                        <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-ui-success" />
                      </Show>
                      <Show when={slot.saved && !slot.saved.enabled}>
                        <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-ui-muted opacity-45" />
                      </Show>
                    </button>
                  );
                }}
              </For>

              <Show when={customSlots().length > 0}>
                <div class="px-2 pt-2.5 pb-1 text-[0.6563rem] font-bold tracking-[0.04em] text-ui-muted uppercase max-[640px]:hidden">
                  {props.t().customProvidersLabel}
                </div>
                <For each={customSlots()}>
                  {(slot) => {
                    const isSel = () => selectedSlot().slotId === slot.slotId;
                    return (
                      <button
                        type="button"
                        class={`group flex w-full cursor-pointer items-center gap-[9px] rounded-[9px] border px-[9px] py-[7px] text-left font-[inherit] text-[0.7813rem] leading-[1.25] transition max-[640px]:w-auto max-[640px]:shrink-0 max-[640px]:gap-1.5 max-[640px]:rounded-full max-[640px]:px-2.5 max-[640px]:py-[5px] max-[640px]:text-[0.75rem] ${
                          isSel()
                            ? "border-ag-rim bg-ag-card font-semibold text-ui-ink shadow-[var(--ag-top-light),var(--ag-shadow-xs)]"
                            : "border-transparent bg-transparent font-medium text-ui-muted hover:bg-ag-card/65 hover:text-ui-ink"
                        }`}
                        data-testid={`provider-rail-${slot.slotId}`}
                        onClick={() => setSelectedSlotId(slot.slotId)}
                      >
                        <span class="inline-flex h-[18px] w-[18px] shrink-0 items-center justify-center text-ui-primary opacity-100">
                          <SparklesIcon size={14} />
                        </span>
                        <span class="min-w-0 flex-1 truncate">
                          {slot.saved?.name || props.t().customProviderDefaultName}
                        </span>
                        <Show when={slot.saved?.enabled}>
                          <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-ui-success" />
                        </Show>
                      </button>
                    );
                  }}
                </For>
              </Show>
            </div>
          </aside>

          {/* Provider Detail Form */}
          <div class="flex min-w-0 flex-1 flex-col overflow-hidden bg-ag-canvas">
            <div class="flex flex-1 flex-col overflow-y-auto px-5 pt-4 pb-5">
              <div class="mx-auto flex w-full max-w-[46rem] flex-col gap-[13px]">
              <div class="flex items-center justify-between gap-2.5 border-b border-ag-rim pb-2.5">
                <div class="flex min-w-0 items-center gap-2.5">
                  <Show
                    when={(() => {
                      const s = selectedSlot();
                      return s.kind === "builtin" ? s.builtin : null;
                    })()}
                    fallback={
                      <span class="inline-flex h-6 w-6 shrink-0 items-center justify-center text-ui-primary">
                        <SparklesIcon size={18} />
                      </span>
                    }
                  >
                    {(b) => (
                      <span
                        class="inline-flex h-6 w-6 shrink-0 items-center justify-center"
                        style={{ color: b().accent }}
                      >
                        <Show
                          when={
                            props.providerLogos()[
                              resolveProviderLogoId(b().modelsDevId) ?? ""
                            ]
                          }
                          fallback={
                            <span class="text-[0.6875rem] font-extrabold tracking-[-0.02em]">
                              {b().monogram}
                            </span>
                          }
                        >
                          {(logoUrl) => (
                            <ProviderLogoMask dataUrl={logoUrl()} size={22} />
                          )}
                        </Show>
                      </span>
                    )}
                  </Show>
                  <div class="min-w-0">
                    <div class="truncate text-[0.875rem] font-bold tracking-[-0.02em]">
                      {(() => {
                        const s = selectedSlot();
                        return (
                          name().trim() ||
                          (s.kind === "builtin" ? s.builtin.name : "") ||
                          props.t().customProviderDefaultName
                        );
                      })()}
                    </div>
                    <div class="text-[0.6875rem] text-ui-muted">
                      {apiKindFullLabel(apiKind())}
                    </div>
                  </div>
                </div>
                <div class="flex items-center gap-1.5">
                  <Show when={selectedSlot().saved}>
                    {(saved) => (
                      <button
                        type="button"
                        class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-error-container hover:text-ui-on-error-container"
                        data-testid="provider-delete-btn"
                        title={props.t().deleteLabel}
                        aria-label={props.t().deleteLabel}
                        onClick={() => {
                          const s = selectedSlot();
                          const displayName =
                            name().trim() ||
                            (s.kind === "builtin" ? s.builtin.name : "") ||
                            saved().name ||
                            props.t().customProviderDefaultName;
                          setPendingDeleteProvider({
                            id: saved().id,
                            name: displayName,
                          });
                        }}
                      >
                        <TrashIcon size={13} />
                      </button>
                    )}
                  </Show>
                  <NsSwitch
                    checked={enabled()}
                    aria-label={props.t().enabledLabel}
                    onChange={(next) => {
                      setEnabled(next);
                      if (selectedSlot().saved && !dirty() && canSaveProvider()) {
                        void handleSaveProvider(next);
                      } else {
                        setDirty(true);
                      }
                    }}
                  />
                </div>
              </div>

              <Show when={selectedSlot().kind === "custom"}>
                <div class="flex flex-col gap-[5px]">
                  <label class="text-[0.7188rem] font-semibold text-ui-ink">
                    {props.t().providerNameLabel}
                  </label>
                  <input
                    ref={customNameInputEl}
                    type="text"
                    class={SETTINGS_INPUT_CLS}
                    data-testid="provider-name-input"
                    value={name()}
                    placeholder={props.t().customProviderDefaultName}
                    onInput={(ev) => {
                      setName(ev.currentTarget.value);
                      setDirty(true);
                      setSavedNotice(false);
                    }}
                  />
                </div>

                <div class="flex flex-col gap-[5px]">
                  <label class="text-[0.7188rem] font-semibold text-ui-ink">
                    {props.t().apiProtocolLabel}
                  </label>
                  <div class="flex gap-[3px] rounded-[10px] border border-ag-rim bg-ag-well p-[3px] shadow-[var(--ag-shadow-inset)]">
                    <For
                      each={
                        [
                          "open_ai_completions",
                          "open_ai_responses",
                          "anthropic_messages",
                          "google_generative_ai",
                        ] as LlmApiKind[]
                      }
                    >
                      {(kind) => (
                        <button
                          type="button"
                          class={`flex-1 cursor-pointer truncate rounded-[7px] border px-2 py-1.5 font-[inherit] text-[0.7188rem] font-semibold transition ${
                            apiKind() === kind
                              ? "border-ui-primary/30 bg-ag-floating text-ui-primary shadow-[var(--ag-top-light),var(--ag-shadow-xs)]"
                              : "border-transparent bg-transparent text-ui-muted hover:text-ui-ink"
                          }`}
                          data-testid={`protocol-btn-${kind}`}
                          onClick={() => {
                            setApiKind(kind);
                            setDirty(true);
                            setSavedNotice(false);
                          }}
                        >
                          {apiKindShortLabel(kind)}
                        </button>
                      )}
                    </For>
                  </div>
                </div>
              </Show>

              <Show
                when={(() => {
                  const s = selectedSlot();
                  return s.kind === "builtin" && Boolean(s.builtin.supportsResponsesApi);
                })()}
              >
                <div class="flex flex-col gap-[5px]">
                  <label class="text-[0.7188rem] font-semibold text-ui-ink">
                    {props.t().apiProtocolLabel}
                  </label>
                  <div class="flex gap-[3px] rounded-[10px] border border-ag-rim bg-ag-well p-[3px] shadow-[var(--ag-shadow-inset)]">
                    <For
                      each={
                        ["open_ai_completions", "open_ai_responses"] as LlmApiKind[]
                      }
                    >
                      {(kind) => (
                        <button
                          type="button"
                          class={`flex-1 cursor-pointer truncate rounded-[7px] border px-2 py-1.5 font-[inherit] text-[0.7188rem] font-semibold transition ${
                            apiKind() === kind
                              ? "border-ui-primary/30 bg-ag-floating text-ui-primary shadow-[var(--ag-top-light),var(--ag-shadow-xs)]"
                              : "border-transparent bg-transparent text-ui-muted hover:text-ui-ink"
                          }`}
                          data-testid={`protocol-btn-${kind}`}
                          onClick={() => {
                            setApiKind(kind);
                            setDirty(true);
                            setSavedNotice(false);
                          }}
                        >
                          {apiKindFullLabel(kind)}
                        </button>
                      )}
                    </For>
                  </div>
                </div>
              </Show>

              {/* Base URL + Endpoint Preview */}
              <div class="flex flex-col gap-[5px]">
                <label class="text-[0.7188rem] font-semibold text-ui-ink">
                  {props.t().baseUrlLabel}
                </label>
                <input
                  type="text"
                  class={`${SETTINGS_INPUT_CLS} font-mono`}
                  data-testid="provider-baseurl-input"
                  value={baseUrl()}
                  placeholder="https://api.openai.com/v1"
                  onInput={(ev) => {
                    setBaseUrl(ev.currentTarget.value);
                    setDirty(true);
                    setSavedNotice(false);
                  }}
                />
                <Show when={resolvedEndpointPreview(apiKind(), baseUrl())}>
                  {(ep) => (
                    <div class="truncate font-mono text-[0.6563rem] text-ui-muted">
                      {ep()}
                    </div>
                  )}
                </Show>
              </div>

              {/* API Key + Check/Fetch Button */}
              <div class="flex flex-col gap-[5px]">
                <label class="text-[0.7188rem] font-semibold text-ui-ink">
                  {props.t().apiKeyLabel}
                </label>
                <div class="flex items-center gap-1.5">
                  <div class="relative flex flex-1 items-center">
                    <input
                      type={showKey() ? "text" : "password"}
                      class={`${SETTINGS_INPUT_CLS} pr-11 font-mono`}
                      data-testid="provider-apikey-input"
                      value={apiKey()}
                      placeholder="sk-..."
                      onInput={(ev) => {
                        setApiKey(ev.currentTarget.value);
                        setDirty(true);
                        setSavedNotice(false);
                      }}
                    />
                    <button
                      type="button"
                      class="absolute right-1.5 cursor-pointer border-none bg-transparent text-[0.6563rem] font-semibold text-ui-muted hover:text-ui-ink"
                      title={showKey() ? "Hide API key" : "Show API key"}
                      aria-label={showKey() ? "Hide API key" : "Show API key"}
                      onClick={() => setShowKey((v) => !v)}
                    >
                      <Show when={showKey()} fallback={<EyeIcon size={13} />}>
                        <EyeOffIcon size={13} />
                      </Show>
                    </button>
                  </div>
                  <button
                    type="button"
                    class="inline-flex h-[33px] cursor-pointer items-center gap-1 rounded-[9px] border border-ag-rim-strong bg-ag-floating px-[11px] font-[inherit] text-[0.7188rem] leading-[1.2] font-semibold whitespace-nowrap text-ui-ink shadow-[var(--ag-top-light),var(--ag-shadow-xs)] transition hover:not-disabled:bg-ag-card hover:not-disabled:shadow-[var(--ag-top-light),var(--ag-shadow-sm)] active:not-disabled:translate-y-[0.5px] disabled:cursor-not-allowed disabled:opacity-45"
                    data-testid="provider-fetch-models-btn"
                    disabled={!baseUrl().trim() || probing()}
                    onClick={() => void handleProbeProvider()}
                  >
                    {probing() ? "…" : props.t().checkAndFetchAction}
                  </button>
                </div>
                <Show when={probeResult()}>
                  {(res) => (
                    <div
                      class={`text-[0.6875rem] font-semibold ${
                        res().ok ? "text-ui-success" : "text-ui-error"
                      }`}
                    >
                      {(() => {
                        const pr = res();
                        return pr.ok
                          ? props.t().probeSuccess(pr.latencyMs, pr.models.length)
                          : pr.errorCode
                            ? localizeSpaceKernelErrorCode(pr.errorCode, useLocale()())
                            : pr.error || props.t().probeFailed;
                      })()}
                    </div>
                  )}
                </Show>
              </div>

              {/* Top-to-bottom Models Box: Fuzzy Search + Virtual Scroll + Add Input */}
              <div class="flex flex-col gap-[5px]">
                <div class="flex items-center justify-between gap-2">
                  <label class="text-[0.7188rem] font-semibold text-ui-ink">
                    {props.t().modelsSectionLabel}
                  </label>
                  <span class="rounded-full border border-ag-rim bg-ag-card px-1.5 py-px text-[0.6563rem] font-bold text-ui-muted">
                    {models().length}
                  </span>
                </div>
                <div class="flex flex-col overflow-hidden rounded-xl border border-ag-rim-strong bg-ag-card shadow-[var(--ag-top-light),var(--ag-shadow-sm)]">
                  <div class="flex items-center gap-1.5 border-b border-ag-rim bg-ag-floating px-2.5 py-[5px] text-ui-muted">
                    <SearchIcon size={13} />
                    <input
                      type="text"
                      class="h-6 flex-1 border-none bg-transparent font-mono text-[0.7188rem] text-ui-ink outline-none"
                      data-testid="provider-model-search-input"
                      value={modelSearch()}
                      placeholder={props.t().searchModelsPlaceholder}
                      onInput={(ev) => setModelSearch(ev.currentTarget.value)}
                    />
                    <Show when={modelSearch()}>
                      <button
                        type="button"
                        class={ICON_BTN_CLS}
                        onClick={() => setModelSearch("")}
                      >
                        <XIcon size={11} />
                      </button>
                    </Show>
                  </div>

                  <ModelsVirtualList
                    items={filteredModels}
                    modelSearch={modelSearch}
                    modelsCount={() => models().length}
                    modelsDevId={() => {
                      const s = selectedSlot();
                      return s.kind === "builtin" ? s.builtin.modelsDevId : undefined;
                    }}
                    modelsCatalog={props.modelsCatalog}
                    t={props.t}
                    onSelectDefault={setAsDefaultModel}
                    onAddModel={addModel}
                    onRemoveModel={removeModel}
                  />

                  <div class="flex items-center gap-1.5 border-t border-ui-border/70 bg-ui-surface px-2 py-[5px]">
                    <input
                      type="text"
                      class="h-6 flex-1 border-none bg-transparent font-mono text-[0.7188rem] text-ui-ink outline-none"
                      data-testid="provider-add-model-input"
                      value={newModelId()}
                      placeholder={props.t().addModelPlaceholder}
                      onInput={(ev) => setNewModelId(ev.currentTarget.value)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter") {
                          ev.preventDefault();
                          addModel(newModelId());
                        }
                      }}
                    />
                    <button
                      type="button"
                      class="cursor-pointer rounded-md border-none bg-ui-secondary-container px-[9px] py-1 font-[inherit] text-[0.6875rem] font-semibold text-ui-on-secondary-container disabled:cursor-not-allowed disabled:opacity-40"
                      disabled={!newModelId().trim()}
                      onClick={() => addModel(newModelId())}
                    >
                      {props.t().addAction}
                    </button>
                  </div>
                </div>
              </div>
              </div>
            </div>

            <footer class="shrink-0 border-t border-ag-rim bg-ag-card px-5 py-2.5 shadow-[0_-2px_10px_rgba(0,0,0,0.04)]">
              <div class="mx-auto flex w-full max-w-[46rem] items-center justify-between gap-2">
                <span class="inline-flex min-w-0 items-center gap-[5px] truncate text-[0.75rem] text-ui-muted">
                  <LockIcon size={12} />
                  <span class="truncate">{props.t().keysEncryptedFsHint}</span>
                </span>
                <div class="flex shrink-0 items-center gap-2">
                  <Show when={savedNotice() && !dirty()}>
                    <span class="inline-flex items-center gap-1 text-[0.75rem] font-semibold text-ui-success">
                      <CheckIcon size={12} />
                      <span>{props.t().savedLabel}</span>
                    </span>
                  </Show>
                  <NsButton
                    size="sm"
                    data-testid="provider-save-btn"
                    disabled={!canSaveProvider()}
                    onClick={() => void handleSaveProvider()}
                  >
                    {saving() ? "…" : props.t().saveAction}
                  </NsButton>
                </div>
              </div>
            </footer>
          </div>
        </div>
      </Show>

      {/* TAB 2: REMOTE HTTP MCP SERVERS + DISCOVERY */}
      <Show when={section() === "mcp"}>
        <div
          class="flex min-h-0 flex-1 flex-col overflow-hidden"
          data-testid="mcp-settings-pane"
        >
          <Tabs.Root
            value={mcpTab()}
            onChange={(val) => {
              if (val === "installed" || val === "discovery") setMcpTab(val);
            }}
            class="shrink-0"
          >
            <Tabs.List class="flex items-center gap-3.5 border-b border-ag-rim px-4 pt-2">
              <Tabs.Trigger
                value="installed"
                class={mcpSubTabCls}
                data-testid="mcp-tab-installed"
              >
                <span class="leading-[1.2]">{props.t().mcpInstalledTab}</span>
                <span class="rounded-full bg-ui-primary/16 px-[5px] text-[0.625rem] font-bold text-ui-primary">
                  {props.mcpServers().length}
                </span>
              </Tabs.Trigger>
              <Tabs.Trigger
                value="discovery"
                class={mcpSubTabCls}
                data-testid="mcp-tab-discovery"
              >
                <span class="leading-[1.2]">{props.t().mcpDiscoveryTab}</span>
              </Tabs.Trigger>
            </Tabs.List>
          </Tabs.Root>

          <Show when={mcpTab() === "installed"}>
            <div class="flex-1 overflow-y-auto px-4 pt-2.5 pb-[18px]">
              <Show
                when={props.mcpServers().length > 0}
                fallback={
                  <div class="flex flex-col items-center gap-2 px-4 py-7 text-center">
                    <div class="text-[0.8438rem] font-bold">
                      {props.t().mcpNoServersTitle}
                    </div>
                    <div class="max-w-[340px] text-[0.75rem] text-ui-muted">
                      {props.t().mcpNoServersBody}
                    </div>
                    <NsButton
                      size="sm"
                      class="min-h-7 rounded-lg px-3 text-[0.7188rem]"
                      onClick={() => setMcpTab("discovery")}
                    >
                      {props.t().mcpDiscoveryTab}
                    </NsButton>
                  </div>
                }
              >
                <div class="mx-auto grid w-full max-w-[960px] grid-cols-1 gap-2.5 min-[680px]:grid-cols-2 min-[680px]:auto-rows-fr min-[680px]:gap-3">
                  <For each={props.mcpServers()}>
                    {(srv) => {
                      const probe = () => mcpProbeResults()[srv.id];
                      const isProbing = () => mcpProbingIds().has(srv.id);
                      return (
                        <div
                          class="flex h-full flex-col gap-2.5 rounded-xl border border-ag-rim bg-ag-card px-[15px] py-3.5 shadow-[var(--ag-top-light),var(--ag-shadow-sm)] transition hover:-translate-y-px hover:border-ag-rim-strong hover:shadow-[var(--ag-top-light),var(--ag-shadow-md)]"
                          data-testid={`mcp-installed-${srv.id}`}
                        >
                          <div class="flex min-h-[22px] items-center justify-between gap-2">
                            <div class="flex min-w-0 flex-1 items-center gap-1.5 overflow-hidden">
                              <span
                                class="truncate text-[0.8125rem] font-bold"
                                title={srv.name}
                              >
                                {srv.name}
                              </span>
                              <Show when={srv.headers.length > 0}>
                                <span class="shrink-0 rounded-full bg-ui-primary/15 px-[7px] py-[3.5px] text-[0.625rem] leading-[1.2] font-bold whitespace-nowrap text-ui-primary">
                                  {srv.headers.map((h) => h.key).join(", ")}
                                </span>
                              </Show>
                            </div>
                            <NsSwitch
                              checked={srv.enabled}
                              aria-label={srv.name}
                              onChange={(next) =>
                                void props.onSaveMcpServer({
                                  ...srv,
                                  enabled: next,
                                  updatedAtMs: Date.now(),
                                })
                              }
                            />
                          </div>

                          <div
                            class="min-h-[18px] flex-none truncate font-mono text-[0.6875rem] text-ui-muted"
                            title={srv.url}
                          >
                            {formatCompactEndpoint(srv.url)}
                          </div>

                          <div class="mt-auto flex items-center justify-between gap-2.5 border-t border-ag-rim/70 pt-[9px]">
                            <div class="flex flex-wrap items-center gap-1">
                              <button
                                type="button"
                                class={ICON_BTN_CLS}
                                title={props.t().mcpTestAction}
                                aria-label={props.t().mcpTestAction}
                                disabled={isProbing()}
                                onClick={() => void handleTestMcpServer(srv)}
                              >
                                <PlugIcon size={13} />
                              </button>
                              <button
                                type="button"
                                class={ICON_BTN_CLS}
                                title={props.t().editAction}
                                aria-label={props.t().editAction}
                                onClick={() =>
                                  openMcpEditor({
                                    id: srv.id,
                                    name: srv.name,
                                    url: srv.url,
                                    headers: srv.headers,
                                    enabled: srv.enabled,
                                    directExpose: srv.directExpose,
                                  })
                                }
                              >
                                <EditIcon size={13} />
                              </button>
                              <button
                                type="button"
                                class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-error-container hover:text-ui-on-error-container"
                                title={props.t().deleteLabel}
                                aria-label={props.t().deleteLabel}
                                onClick={() =>
                                  setPendingDeleteMcp({
                                    id: srv.id,
                                    name: srv.name || srv.url,
                                  })
                                }
                              >
                                <TrashIcon size={13} />
                              </button>
                            </div>
                            <Show when={probe()}>
                              {(p) => (
                                <span
                                  class={`ml-auto text-[0.6875rem] font-semibold ${
                                    p().ok ? "text-ui-success" : "text-ui-error"
                                  }`}
                                >
                                  {(() => {
                                    const pr = p();
                                    return pr.ok
                                      ? props.t().mcpToolsFound(pr.tools.length, pr.latencyMs)
                                      : pr.errorCode
                                        ? localizeSpaceKernelErrorCode(pr.errorCode, useLocale()())
                                        : pr.error || props.t().toolError;
                                  })()}
                                </span>
                              )}
                            </Show>
                          </div>
                        </div>
                      );
                    }}
                  </For>
                </div>
              </Show>
            </div>
          </Show>

          <Show when={mcpTab() === "discovery"}>
            <div class="mx-auto flex w-full max-w-[960px] shrink-0 flex-wrap items-center gap-1.5 px-4 pt-3 pb-1">
              <For
                each={
                  [
                    { key: "all", label: props.t().mcpFilterAll },
                    { key: "no_key", label: props.t().mcpAuthNoKey },
                    { key: "optional_key", label: props.t().mcpAuthOptional },
                    { key: "key_required", label: props.t().mcpAuthKeyRequired },
                  ] as Array<{ key: McpAuthTier | "all"; label: string }>
                }
              >
                {(f) => (
                  <button
                    type="button"
                    class={`cursor-pointer rounded-full border px-2.5 py-1 font-[inherit] text-[0.6875rem] leading-[1.2] font-semibold shadow-[var(--ag-top-light),var(--ag-shadow-xs)] transition ${
                      mcpAuthFilter() === f.key
                        ? "border-ui-primary/50 bg-ui-primary-container text-ui-on-primary-container"
                        : "border-ag-rim bg-ag-card text-ui-muted hover:border-ag-rim-strong hover:text-ui-ink"
                    }`}
                    data-testid={`mcp-filter-${f.key}`}
                    onClick={() => setMcpAuthFilter(f.key)}
                  >
                    {f.label}
                  </button>
                )}
              </For>
            </div>

            <div class="flex-1 overflow-y-auto px-4 pt-2.5 pb-[18px]">
              <div class="mx-auto grid w-full max-w-[960px] grid-cols-1 gap-2.5 min-[680px]:grid-cols-2 min-[680px]:auto-rows-fr min-[680px]:gap-3">
                <For each={filteredCuratedMcp()}>
                  {(item) => {
                    const installed = () => isMcpInstalled(item);
                    const descText = () =>
                      props.isZh() ? item.descriptionZh : item.descriptionEn;
                    const noteText = () =>
                      item.authTier === "optional_key"
                        ? props.isZh()
                          ? item.optionalNoteZh
                          : item.optionalNoteEn
                        : undefined;
                    const descTitle = () =>
                      noteText() ? `${descText()}\n\n${noteText()}` : descText();
                    const tierChipCls = () => {
                      if (item.authTier === "no_key") {
                        return "bg-ui-success/15 text-ui-success";
                      }
                      if (item.authTier === "optional_key") {
                        return "bg-amber-500/16 text-amber-600 dark:text-amber-400";
                      }
                      return "bg-ui-primary/15 text-ui-primary";
                    };
                    return (
                      <div
                        class="flex h-full flex-col gap-2.5 rounded-xl border border-ag-rim bg-ag-card px-[15px] py-3.5 shadow-[var(--ag-top-light),var(--ag-shadow-sm)] transition hover:-translate-y-px hover:border-ag-rim-strong hover:shadow-[var(--ag-top-light),var(--ag-shadow-md)]"
                        data-testid={`mcp-discover-card-${item.key}`}
                      >
                        <div class="flex min-h-[22px] items-center justify-between gap-2">
                          <div class="flex min-w-0 flex-1 items-center gap-1.5 overflow-hidden">
                            <span
                              class="truncate text-[0.8125rem] font-bold"
                              title={item.name}
                            >
                              {item.name}
                            </span>
                            <span class="shrink-0 rounded-[4px] bg-ui-surface-high px-1.5 py-px text-[0.625rem] text-ui-muted">
                              {item.category}
                            </span>
                          </div>
                          <span
                            class={`shrink-0 rounded-full px-[7px] py-[3.5px] text-[0.625rem] leading-[1.2] font-bold whitespace-nowrap ${tierChipCls()}`}
                            data-testid={`mcp-tier-${item.key}`}
                          >
                            {item.authTier === "no_key"
                              ? props.t().mcpAuthNoKey
                              : item.authTier === "optional_key"
                                ? props.t().mcpAuthOptional
                                : props.t().mcpAuthKeyRequired}
                          </span>
                        </div>

                        <div
                          class="line-clamp-2 min-h-[3em] text-[0.75rem] leading-[1.5] text-ui-muted"
                          title={descTitle()}
                        >
                          {descText()}
                        </div>

                        <div class="mt-auto flex items-center justify-between gap-2.5 border-t border-ag-rim/70 pt-[9px]">
                          <span
                            class="min-w-0 flex-1 truncate font-mono text-[0.6875rem] text-ui-muted"
                            title={item.url}
                          >
                            {formatCompactEndpoint(item.url)}
                          </span>
                          <div class="inline-flex shrink-0 items-center gap-1.5">
                            <Show
                              when={!installed()}
                              fallback={
                                <span class="inline-flex items-center gap-1 rounded-full bg-ui-success/14 px-2 py-1 text-[0.6875rem] font-bold text-ui-success">
                                  <CheckIcon size={11} />
                                  <span class="leading-[1.2]">
                                    {props.t().mcpAddedBadge}
                                  </span>
                                </span>
                              }
                            >
                              <Show when={item.authTier === "optional_key"}>
                                <button
                                  type="button"
                                  class={MINI_BTN_CLS}
                                  data-testid={`mcp-discover-key-${item.key}`}
                                  title={
                                    noteText()
                                      ? `${props.t().mcpConfigureKeyAction} — ${noteText()}`
                                      : props.t().mcpConfigureKeyAction
                                  }
                                  aria-label={props.t().mcpConfigureKeyAction}
                                  onClick={() => void handleAddCuratedMcp(item, true)}
                                >
                                  {props.t().mcpKeyShortAction}
                                </button>
                              </Show>
                              <NsButton
                                size="sm"
                                class="min-h-[26px] rounded-[7px] px-2.5 text-[0.6875rem]"
                                data-testid={`mcp-discover-add-${item.key}`}
                                onClick={() => void handleAddCuratedMcp(item, false)}
                              >
                                {props.t().addAction}
                              </NsButton>
                            </Show>
                          </div>
                        </div>
                      </div>
                    );
                  }}
                </For>
              </div>
            </div>
          </Show>

          <footer class="flex shrink-0 items-center justify-between gap-2 border-t border-ag-rim bg-ag-card px-4 py-[9px] shadow-[0_-2px_10px_rgba(0,0,0,0.04)]">
            <span class="inline-flex min-w-0 items-center gap-[5px] truncate text-[0.6875rem] text-ui-muted">
              <LockIcon size={11} />
              <span class="truncate">{props.t().mcpHotReloadHint}</span>
            </span>
          </footer>
        </div>
      </Show>

      {/* MCP SERVER EDITOR MODAL (with pre-filled Header + auto-focus caret!) */}
      <Dialog.Root
        open={mcpEditorOpen()}
        onOpenChange={(open) => setMcpEditorOpen(open)}
      >
        <Dialog.Portal>
          <Dialog.Overlay class="fixed inset-0 z-60 bg-ui-scrim/90 backdrop-blur-[7px]" />
          <div class="pointer-events-none fixed inset-0 z-61 flex items-center justify-center p-4">
            <Dialog.Content
              class="ag-fade-up pointer-events-auto flex max-h-[calc(100dvh-24px)] w-full max-w-[452px] flex-col overflow-hidden rounded-2xl border border-ag-rim-strong bg-ag-floating shadow-[var(--ag-top-light),var(--ag-shadow-lg)] outline-none"
              data-testid="mcp-server-editor-modal"
              onOpenAutoFocus={(e) => {
                const targetIdx = mcpFocusHeaderIdx();
                if (typeof targetIdx === "number") {
                  e.preventDefault();
                  requestAnimationFrame(() => {
                    const input = headerValueRefs.get(targetIdx);
                    if (input) {
                      input.focus();
                      const len = input.value.length;
                      try {
                        input.setSelectionRange(len, len);
                      } catch {
                        // Ignore selection errors
                      }
                    }
                  });
                }
              }}
            >
              <div class="flex items-center justify-between border-b border-ag-rim bg-ag-card px-4 py-[11px] text-[0.8438rem] font-bold">
                <Dialog.Title class="m-0 text-[0.8438rem] font-bold text-ui-ink">
                  {props.t().mcpEditorTitle}
                </Dialog.Title>
                <Dialog.CloseButton
                  class={ICON_BTN_CLS}
                  aria-label={props.t().cancelAction}
                >
                  <XIcon size={13} />
                </Dialog.CloseButton>
              </div>

              <div class="flex max-h-[min(360px,62dvh)] flex-col gap-[11px] overflow-x-hidden overflow-y-auto bg-ag-floating px-4 py-3.5">
                <Show when={mcpEditNote()}>
                  {(note) => (
                    <div class="rounded-lg border border-ag-rim bg-ag-well px-2.5 py-2 text-[0.7188rem] leading-[1.45] text-ui-muted">
                      {note()}
                    </div>
                  )}
                </Show>

                <div class="flex flex-col gap-[5px]">
                  <label class="text-[0.7188rem] font-semibold text-ui-ink">
                    {props.t().mcpServerNameLabel}
                  </label>
                  <input
                    type="text"
                    class={SETTINGS_INPUT_CLS}
                    data-testid="mcp-editor-name-input"
                    value={mcpEditName()}
                    placeholder="GitHub MCP"
                    onInput={(ev) => setMcpEditName(ev.currentTarget.value)}
                  />
                </div>

                <div class="flex flex-col gap-[5px]">
                  <label class="text-[0.7188rem] font-semibold text-ui-ink">
                    {props.t().mcpServerUrlLabel}
                  </label>
                  <input
                    type="text"
                    class={`${SETTINGS_INPUT_CLS} font-mono`}
                    data-testid="mcp-editor-url-input"
                    value={mcpEditUrl()}
                    placeholder="https://mcp.example.com/mcp"
                    onInput={(ev) => setMcpEditUrl(ev.currentTarget.value)}
                  />
                </div>

                <div class="flex flex-col gap-[5px]">
                  <div class="flex items-center justify-between gap-2">
                    <label class="text-[0.7188rem] font-semibold text-ui-ink">
                      {props.t().mcpHeadersLabel}
                    </label>
                    <button
                      type="button"
                      class={MINI_BTN_CLS}
                      onClick={() =>
                        setMcpEditHeaders((prev) => [
                          ...prev,
                          { key: "", value: "" },
                        ])
                      }
                    >
                      + {props.t().mcpAddHeaderAction}
                    </button>
                  </div>
                  <div class="flex min-w-0 flex-col gap-1.5">
                    <For each={mcpEditHeaders()}>
                      {(h, idx) => {
                        const revealed = () =>
                          mcpRevealedHeaderIndices().has(idx());
                        return (
                          <div class="flex w-full min-w-0 items-center gap-1.5">
                            <input
                              type="text"
                              class={cn(
                                SETTINGS_INPUT_BASE_CLS,
                                "w-[36%] min-w-0 shrink-0 font-mono",
                              )}
                              data-testid={`mcp-header-key-${idx()}`}
                              value={h.key}
                              placeholder="Authorization"
                              onInput={(ev) => {
                                const val = ev.currentTarget.value;
                                setMcpEditHeaders((prev) =>
                                  prev.map((row, i) =>
                                    i === idx() ? { ...row, key: val } : row,
                                  ),
                                );
                              }}
                            />
                            <div class="relative flex min-w-0 flex-1 items-center">
                              <input
                                type={revealed() ? "text" : "password"}
                                autocomplete="off"
                                spellcheck={false}
                                class={cn(
                                  SETTINGS_INPUT_BASE_CLS,
                                  "min-w-0 w-full pr-8 font-mono",
                                  mcpFocusHeaderIdx() === idx() &&
                                    "focus:shadow-[var(--ag-shadow-inset),0_0_0_3px_color-mix(in_srgb,var(--ui-primary)_24%,transparent)]",
                                )}
                                data-testid={`mcp-header-val-${idx()}`}
                                ref={(el) => {
                                  headerValueRefs.set(idx(), el);
                                }}
                                value={h.value}
                                placeholder="Bearer ..."
                                onInput={(ev) => {
                                  const val = ev.currentTarget.value;
                                  setMcpEditHeaders((prev) =>
                                    prev.map((row, i) =>
                                      i === idx() ? { ...row, value: val } : row,
                                    ),
                                  );
                                }}
                              />
                              <button
                                type="button"
                                class="absolute right-1 inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-[5px] border-none bg-transparent text-ui-muted transition hover:bg-ag-hover hover:text-ui-ink"
                                data-testid={`mcp-header-reveal-${idx()}`}
                                title={
                                  revealed()
                                    ? props.t().hideSecretValue
                                    : props.t().showSecretValue
                                }
                                aria-label={
                                  revealed()
                                    ? props.t().hideSecretValue
                                    : props.t().showSecretValue
                                }
                                onClick={() => {
                                  const i = idx();
                                  setMcpRevealedHeaderIndices((prev) => {
                                    const next = new Set(prev);
                                    if (next.has(i)) next.delete(i);
                                    else next.add(i);
                                    return next;
                                  });
                                }}
                              >
                                <Show
                                  when={revealed()}
                                  fallback={<EyeIcon size={12} />}
                                >
                                  <EyeOffIcon size={12} />
                                </Show>
                              </button>
                            </div>
                            <button
                              type="button"
                              class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-error-container hover:text-ui-on-error-container"
                              onClick={() => {
                                const removed = idx();
                                setMcpEditHeaders((prev) =>
                                  prev.filter((_, i) => i !== removed),
                                );
                                setMcpRevealedHeaderIndices((prev) => {
                                  const next = new Set<number>();
                                  for (const i of prev) {
                                    if (i < removed) next.add(i);
                                    else if (i > removed) next.add(i - 1);
                                  }
                                  return next;
                                });
                              }}
                            >
                              <XIcon size={12} />
                            </button>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </div>

                <div class="flex flex-col gap-[5px]">
                  <div
                    class="flex items-center justify-between gap-2"
                    data-testid="mcp-editor-direct-expose-label"
                  >
                    <NsSwitch
                      checked={mcpEditDirectExpose()}
                      onChange={setMcpEditDirectExpose}
                      label={props.t().mcpDirectExposeLabel}
                      description={props.t().mcpDirectExposeHint}
                      data-testid="mcp-editor-direct-expose-checkbox"
                      class="w-full justify-between"
                    />
                  </div>
                </div>
              </div>

              <div class="flex items-center justify-end gap-2 border-t border-ag-rim bg-ag-card px-4 py-2.5">
                <button
                  type="button"
                  class={MINI_BTN_CLS}
                  onClick={() => setMcpEditorOpen(false)}
                >
                  {props.t().cancelAction}
                </button>
                <NsButton
                  size="sm"
                  class="min-h-7 rounded-lg px-3 text-[0.7188rem]"
                  data-testid="mcp-editor-save-btn"
                  disabled={
                    !mcpEditName().trim() || !mcpEditUrl().trim() || mcpSaving()
                  }
                  onClick={() => void handleSaveMcpEditor()}
                >
                  {mcpSaving() ? "…" : props.t().saveAction}
                </NsButton>
              </div>
            </Dialog.Content>
          </div>
        </Dialog.Portal>
      </Dialog.Root>

      <NsDialog
        open={pendingDeleteProvider() !== null}
        onOpenChange={(open) => {
          if (!open) setPendingDeleteProvider(null);
        }}
        title={props.t().confirmDeleteProviderTitle}
        size="sm"
        closeLabel={props.t().dismissLabel}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => setPendingDeleteProvider(null)}
            >
              {props.t().cancelAction}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              data-testid="confirm-delete-provider-btn"
              onClick={() => {
                const pending = pendingDeleteProvider();
                setPendingDeleteProvider(null);
                if (pending) {
                  void props.onDeleteProvider(pending.id);
                }
              }}
            >
              {props.t().deleteLabel}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {pendingDeleteProvider()
            ? props.t().confirmDeleteProviderBody(pendingDeleteProvider()!.name)
            : ""}
        </p>
      </NsDialog>

      <NsDialog
        open={pendingDeleteMcp() !== null}
        onOpenChange={(open) => {
          if (!open) setPendingDeleteMcp(null);
        }}
        title={props.t().confirmDeleteMcpTitle}
        size="sm"
        closeLabel={props.t().dismissLabel}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => setPendingDeleteMcp(null)}
            >
              {props.t().cancelAction}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              data-testid="confirm-delete-mcp-btn"
              onClick={() => {
                const pending = pendingDeleteMcp();
                setPendingDeleteMcp(null);
                if (pending) {
                  void props.onDeleteMcpServer(pending.id);
                }
              }}
            >
              {props.t().deleteLabel}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {pendingDeleteMcp()
            ? props.t().confirmDeleteMcpBody(pendingDeleteMcp()!.name)
            : ""}
        </p>
      </NsDialog>
    </div>
  );
}
