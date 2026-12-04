import { For, Show, createEffect, createMemo, createSignal, onCleanup, untrack } from "solid-js";
import {
  isSpaceKernelError,
  localizeError,
  type HostNetworkPreferences,
  type HostNodeStatus,
} from "@spacekernel/sdk";
import {
  AlertTriangleIcon,
  CheckIcon,
  ChevronDownIcon,
  FileIcon,
  GlobeIcon,
  LockIcon,
  MessageSquareIcon,
  NsButton,
  NsCollapsible,
  NsCollapsibleContent,
  NsCollapsibleTrigger,
  NsSwitch,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldIcon,
  SlidersIcon,
  TrashIcon,
  cn,
} from "@spacekernel/ui";
import type { SettingsDict } from "../locales/en";

export interface NetworkSectionProps {
  dict: SettingsDict;
  locale: string;
  network: HostNetworkPreferences;
  nodeStatus: HostNodeStatus | null;
  onRefresh: () => Promise<void>;
  onSave: (next: HostNetworkPreferences) => Promise<HostNetworkPreferences>;
  onOpenDedicatedNodes: () => Promise<void>;
  onOpenAccessTokens: () => Promise<void>;
}

const MAX_CUSTOM_RELAYS = 16;
const MAX_BLIND_CACHE_MB = 8_589_934_591;
const MAX_U32_PREF = 4_294_967_295;

const DEFAULT_OFFLINE_SYNC_CACHE_MB = 512;
const DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB = 16;
const DEFAULT_BLIND_FILE_CACHE_MB = 2048;
const DEFAULT_PER_SOURCE_FILE_CACHE_MB = 64;
const DEFAULT_AUTO_BLIND_FILE_MAX_MB = 64;

const AUTO_FILE_MAX_PRESETS = [0, 16, 64, 256] as const;
const MSG_CACHE_PRESETS = [256, 512, 2048, 8192, 32768] as const;
const FILE_CACHE_PRESETS = [0, 512, 2048, 16384, 65536] as const;

function normalizeNetworkPrefs(net: HostNetworkPreferences): HostNetworkPreferences {
  return {
    useOfficialRelays: Boolean(net.useOfficialRelays),
    customRelayUrls: Array.isArray(net.customRelayUrls) ? [...net.customRelayUrls] : [],
    enableLanDiscovery: Boolean(net.enableLanDiscovery),
    assistOfflineSync: Boolean(net.assistOfflineSync),
    offlineSyncCacheMb:
      typeof net.offlineSyncCacheMb === "number" && Number.isFinite(net.offlineSyncCacheMb)
        ? Math.round(net.offlineSyncCacheMb)
        : DEFAULT_OFFLINE_SYNC_CACHE_MB,
    offlineSyncPerMailboxMb:
      typeof net.offlineSyncPerMailboxMb === "number" &&
      Number.isFinite(net.offlineSyncPerMailboxMb)
        ? Math.round(net.offlineSyncPerMailboxMb)
        : DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB,
    blindFileCacheMb:
      typeof net.blindFileCacheMb === "number" && Number.isFinite(net.blindFileCacheMb)
        ? Math.round(net.blindFileCacheMb)
        : DEFAULT_BLIND_FILE_CACHE_MB,
    perSourceFileCacheMb:
      typeof net.perSourceFileCacheMb === "number" && Number.isFinite(net.perSourceFileCacheMb)
        ? Math.round(net.perSourceFileCacheMb)
        : DEFAULT_PER_SOURCE_FILE_CACHE_MB,
    blindCustodianWhitelistOnly: Boolean(net.blindCustodianWhitelistOnly),
    autoBlindFileMaxMb:
      typeof net.autoBlindFileMaxMb === "number" && Number.isFinite(net.autoBlindFileMaxMb)
        ? Math.round(net.autoBlindFileMaxMb)
        : DEFAULT_AUTO_BLIND_FILE_MAX_MB,
    blindDedicatedOnly: Boolean(net.blindDedicatedOnly),
  };
}

function networkPrefsEqual(a: HostNetworkPreferences, b: HostNetworkPreferences): boolean {
  const na = normalizeNetworkPrefs(a);
  const nb = normalizeNetworkPrefs(b);
  if (na.useOfficialRelays !== nb.useOfficialRelays) return false;
  if (na.enableLanDiscovery !== nb.enableLanDiscovery) return false;
  if (na.assistOfflineSync !== nb.assistOfflineSync) return false;
  if (na.offlineSyncCacheMb !== nb.offlineSyncCacheMb) return false;
  if (na.offlineSyncPerMailboxMb !== nb.offlineSyncPerMailboxMb) return false;
  if (na.blindFileCacheMb !== nb.blindFileCacheMb) return false;
  if (na.perSourceFileCacheMb !== nb.perSourceFileCacheMb) return false;
  if (na.blindCustodianWhitelistOnly !== nb.blindCustodianWhitelistOnly) return false;
  if (na.autoBlindFileMaxMb !== nb.autoBlindFileMaxMb) return false;
  if (na.blindDedicatedOnly !== nb.blindDedicatedOnly) return false;
  if (na.customRelayUrls.length !== nb.customRelayUrls.length) return false;
  for (let i = 0; i < na.customRelayUrls.length; i++) {
    if (na.customRelayUrls[i] !== nb.customRelayUrls[i]) return false;
  }
  return true;
}

type ParsedInt =
  | { kind: "ok"; value: number }
  | { kind: "overflow" }
  | { kind: "invalid" };

function parseNonNegInt(raw: string): ParsedInt {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return { kind: "invalid" };
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed)) return { kind: "overflow" };
  return { kind: "ok", value: parsed };
}

function okIntValue(parsed: ParsedInt): number | null {
  return parsed.kind === "ok" ? parsed.value : null;
}

function formatMib(mib: number): string {
  if (!Number.isFinite(mib) || mib <= 0) return "0 MiB";
  if (mib >= 1024 * 1024) {
    const tib = mib / (1024 * 1024);
    return Number.isInteger(tib) ? `${tib} TiB` : `${tib.toFixed(1)} TiB`;
  }
  if (mib >= 1024) {
    const gib = mib / 1024;
    return Number.isInteger(gib) ? `${gib} GiB` : `${gib.toFixed(1)} GiB`;
  }
  return `${Math.round(mib)} MiB`;
}

function formatBytes(rawBytes: number): string {
  const bytes = Number.isFinite(rawBytes) && rawBytes > 0 ? rawBytes : 0;
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"] as const;
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const unit = units[idx]!;
  if (val >= 100) return `${Math.round(val)} ${unit}`;
  const fixed = val >= 10 || unit === "KiB" ? val.toFixed(1) : val.toFixed(2);
  return `${fixed.replace(/\.0+$/, "").replace(/(\.\d*?[1-9])0+$/, "$1")} ${unit}`;
}

function shortHex(hex: string): string {
  const clean = hex.trim();
  return clean.length <= 14 ? clean : `${clean.slice(0, 8)}…${clean.slice(-6)}`;
}

function normalizeRelayUrlInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    if (!parsed.hostname) return null;
    return trimmed;
  } catch {
    return null;
  }
}

export function NetworkSection(props: NetworkSectionProps) {
  const initialNet = normalizeNetworkPrefs(props.network);

  const [useOfficialRelays, setUseOfficialRelays] = createSignal(initialNet.useOfficialRelays);
  const [enableLanDiscovery, setEnableLanDiscovery] = createSignal(initialNet.enableLanDiscovery);
  const [customRelayUrls, setCustomRelayUrls] = createSignal<string[]>([
    ...initialNet.customRelayUrls,
  ]);

  const [autoFileMaxText, setAutoFileMaxText] = createSignal(
    String(initialNet.autoBlindFileMaxMb),
  );
  const [blindDedicatedOnly, setBlindDedicatedOnly] = createSignal(initialNet.blindDedicatedOnly);

  const [assistOfflineSync, setAssistOfflineSync] = createSignal(initialNet.assistOfflineSync);
  const [msgCacheText, setMsgCacheText] = createSignal(String(initialNet.offlineSyncCacheMb));
  const [fileCacheText, setFileCacheText] = createSignal(String(initialNet.blindFileCacheMb));
  const [whitelistOnly, setWhitelistOnly] = createSignal(initialNet.blindCustodianWhitelistOnly);
  const [perSourceText, setPerSourceText] = createSignal(String(initialNet.perSourceFileCacheMb));
  const [perMailboxText, setPerMailboxText] = createSignal(
    String(initialNet.offlineSyncPerMailboxMb),
  );
  const [advancedOpen, setAdvancedOpen] = createSignal(false);

  const [newRelayInput, setNewRelayInput] = createSignal("");
  const [relayInputError, setRelayInputError] = createSignal<string | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [refreshing, setRefreshing] = createSignal(false);
  const [savedNotice, setSavedNotice] = createSignal(false);
  const [saveError, setSaveError] = createSignal<string | null>(null);

  let savedTimer: number | null = null;
  let lastSyncedNet: HostNetworkPreferences | null = null;

  onCleanup(() => {
    if (savedTimer !== null) {
      window.clearTimeout(savedTimer);
      savedTimer = null;
    }
  });

  function applyPersistedToForm(net: HostNetworkPreferences): void {
    const n = normalizeNetworkPrefs(net);
    setUseOfficialRelays(n.useOfficialRelays);
    setEnableLanDiscovery(n.enableLanDiscovery);
    setCustomRelayUrls([...n.customRelayUrls]);
    setAutoFileMaxText(String(n.autoBlindFileMaxMb));
    setBlindDedicatedOnly(n.blindDedicatedOnly);
    setAssistOfflineSync(n.assistOfflineSync);
    setMsgCacheText(String(n.offlineSyncCacheMb));
    setFileCacheText(String(n.blindFileCacheMb));
    setWhitelistOnly(n.blindCustodianWhitelistOnly);
    setPerSourceText(String(n.perSourceFileCacheMb));
    setPerMailboxText(String(n.offlineSyncPerMailboxMb));
  }

  const hostingControlsActive = createMemo(
    () => props.nodeStatus?.canAssistOfflineSync === true && assistOfflineSync(),
  );

  const parsedAutoFileMaxState = createMemo(() => parseNonNegInt(autoFileMaxText()));
  const parsedMsgCacheState = createMemo(() => parseNonNegInt(msgCacheText()));
  const parsedFileCacheState = createMemo(() => parseNonNegInt(fileCacheText()));
  const parsedPerSourceState = createMemo(() => parseNonNegInt(perSourceText()));
  const parsedPerMailboxState = createMemo(() => parseNonNegInt(perMailboxText()));

  const parsedAutoFileMax = createMemo(() => okIntValue(parsedAutoFileMaxState()));
  const parsedMsgCache = createMemo(() => okIntValue(parsedMsgCacheState()));
  const parsedFileCache = createMemo(() => okIntValue(parsedFileCacheState()));
  const parsedPerSource = createMemo(() => okIntValue(parsedPerSourceState()));
  const parsedPerMailbox = createMemo(() => okIntValue(parsedPerMailboxState()));

  const autoFileMaxError = createMemo(() => {
    const st = parsedAutoFileMaxState();
    if (st.kind === "overflow") return props.dict.networkErrorAutoFileMaxMax;
    if (st.kind === "invalid" || st.value < 0) return props.dict.networkErrorAutoFileMaxInvalid;
    if (st.value > MAX_U32_PREF) return props.dict.networkErrorAutoFileMaxMax;
    return null;
  });

  const msgCacheError = createMemo(() => {
    const st = parsedMsgCacheState();
    if (st.kind === "overflow") return props.dict.networkErrorMessageCacheMax;
    if (st.kind === "invalid" || st.value < 64) return props.dict.networkErrorMessageCacheMin;
    if (st.value > MAX_BLIND_CACHE_MB) return props.dict.networkErrorMessageCacheMax;
    return null;
  });

  const fileCacheError = createMemo(() => {
    const st = parsedFileCacheState();
    if (st.kind === "overflow") return props.dict.networkErrorFileCacheMax;
    if (st.kind === "invalid" || st.value < 0) return props.dict.networkErrorFileCacheInvalid;
    if (st.value > MAX_BLIND_CACHE_MB) return props.dict.networkErrorFileCacheMax;
    return null;
  });

  const perSourceError = createMemo(() => {
    const st = parsedPerSourceState();
    if (st.kind === "overflow") return props.dict.networkErrorPerSourceMax;
    if (st.kind === "invalid" || st.value < 8) return props.dict.networkErrorPerSourceMin;
    if (st.value > MAX_U32_PREF) return props.dict.networkErrorPerSourceMax;
    return null;
  });

  const perMailboxError = createMemo(() => {
    const st = parsedPerMailboxState();
    if (st.kind === "overflow") return props.dict.networkErrorPerMailboxMax;
    if (st.kind === "invalid" || st.value < 1) return props.dict.networkErrorPerMailboxRange;
    if (st.value > MAX_U32_PREF) return props.dict.networkErrorPerMailboxMax;
    const msgCap = parsedMsgCache();
    if (msgCap !== null && st.value > msgCap) {
      return props.dict.networkErrorPerMailboxRange;
    }
    return null;
  });

  const firstValidationError = createMemo(() => {
    if (autoFileMaxError()) return autoFileMaxError();
    if (hostingControlsActive()) {
      return msgCacheError() ?? fileCacheError() ?? perSourceError() ?? perMailboxError();
    }
    return null;
  });

  const persistedNormalized = createMemo(() => normalizeNetworkPrefs(props.network));

  const draft = createMemo<HostNetworkPreferences>(() => {
    const base = persistedNormalized();
    const hostingActive = hostingControlsActive();
    return {
      useOfficialRelays: useOfficialRelays(),
      customRelayUrls: customRelayUrls(),
      enableLanDiscovery: enableLanDiscovery(),
      assistOfflineSync: assistOfflineSync(),
      offlineSyncCacheMb: hostingActive
        ? (parsedMsgCache() ?? base.offlineSyncCacheMb)
        : base.offlineSyncCacheMb,
      offlineSyncPerMailboxMb: hostingActive
        ? (parsedPerMailbox() ?? base.offlineSyncPerMailboxMb)
        : base.offlineSyncPerMailboxMb,
      blindFileCacheMb: hostingActive
        ? (parsedFileCache() ?? base.blindFileCacheMb)
        : base.blindFileCacheMb,
      perSourceFileCacheMb: hostingActive
        ? (parsedPerSource() ?? base.perSourceFileCacheMb)
        : base.perSourceFileCacheMb,
      blindCustodianWhitelistOnly: hostingActive
        ? whitelistOnly()
        : base.blindCustodianWhitelistOnly,
      autoBlindFileMaxMb: parsedAutoFileMax() ?? base.autoBlindFileMaxMb,
      blindDedicatedOnly: blindDedicatedOnly(),
    };
  });

  const hasRawTextEdits = createMemo(() => {
    const base = persistedNormalized();
    if (autoFileMaxText().trim() !== String(base.autoBlindFileMaxMb)) {
      return true;
    }
    if (!hostingControlsActive()) {
      return false;
    }
    return (
      msgCacheText().trim() !== String(base.offlineSyncCacheMb) ||
      fileCacheText().trim() !== String(base.blindFileCacheMb) ||
      perSourceText().trim() !== String(base.perSourceFileCacheMb) ||
      perMailboxText().trim() !== String(base.offlineSyncPerMailboxMb)
    );
  });

  const hasPendingRelayInput = createMemo(() => newRelayInput().trim().length > 0);
  const isDirty = createMemo(
    () =>
      !networkPrefsEqual(draft(), persistedNormalized()) ||
      hasRawTextEdits() ||
      hasPendingRelayInput(),
  );

  // Sync form when persisted preferences change externally without clobbering active unsaved edits.
  createEffect(() => {
    const net = normalizeNetworkPrefs(props.network);
    if (lastSyncedNet !== null && networkPrefsEqual(net, lastSyncedNet)) return;
    const wasClean =
      lastSyncedNet === null ||
      (networkPrefsEqual(untrack(draft), lastSyncedNet) && !untrack(hasRawTextEdits));
    if (wasClean) {
      applyPersistedToForm(net);
    }
    lastSyncedNet = net;
  });

  const activeModeLabel = createMemo(() => {
    const net = persistedNormalized();
    const hasCustom = net.customRelayUrls.length > 0;
    if (net.useOfficialRelays && hasCustom) return props.dict.networkModeHybrid;
    if (net.useOfficialRelays) return props.dict.networkModeDefault;
    if (hasCustom) return props.dict.networkModeCustom;
    return props.dict.networkModeLocalOnly;
  });

  const connectionLabel = createMemo(() => {
    const n = props.nodeStatus;
    if (!n) return props.dict.offlineStatus;
    if (n.syncing) return props.dict.syncingStatus;
    return n.online ? props.dict.onlineStatus : props.dict.offlineStatus;
  });

  const dedicatedNodes = createMemo(() => props.nodeStatus?.dedicatedBlindNodes ?? []);
  const custodianStatus = createMemo(() => props.nodeStatus?.blindCustodian ?? null);
  const activeAccessTokenCount = createMemo(() => {
    const st = custodianStatus();
    if (st && typeof st.activeAccessTokenCount === "number") {
      return st.activeAccessTokenCount;
    }
    const list = props.nodeStatus?.blindAccessTokens ?? [];
    return list.filter((t) => !t.revoked).length;
  });

  const hostingModeBadge = createMemo(() => {
    const st = custodianStatus();
    if (st?.mode === "draining") {
      return {
        label: props.dict.networkHostingModeDraining,
        className: "bg-ui-warning-container text-ui-on-warning-container",
      };
    }
    if (st?.whitelistOnly ?? whitelistOnly()) {
      return {
        label: props.dict.networkHostingModeWhitelist,
        className: "bg-ui-primary-container text-ui-on-primary-container",
      };
    }
    return {
      label: props.dict.networkHostingModePublic,
      className: "bg-ui-surface-high text-ui-ink",
    };
  });

  function clearFeedback(): void {
    setSaveError(null);
    setSavedNotice(false);
  }

  function handleAddRelay(): boolean {
    setRelayInputError(null);
    setSaveError(null);
    const normalized = normalizeRelayUrlInput(newRelayInput());
    if (!normalized) {
      setRelayInputError(props.dict.networkRelayErrorInvalid);
      return false;
    }
    const existing = customRelayUrls();
    if (existing.length >= MAX_CUSTOM_RELAYS) {
      setRelayInputError(props.dict.networkRelayErrorLimit);
      return false;
    }
    if (existing.includes(normalized)) {
      setRelayInputError(props.dict.networkRelayErrorDuplicate);
      return false;
    }
    setCustomRelayUrls([...existing, normalized]);
    setNewRelayInput("");
    setSavedNotice(false);
    return true;
  }

  function handleRemoveRelay(url: string) {
    setCustomRelayUrls((prev) => prev.filter((item) => item !== url));
    setRelayInputError(null);
    clearFeedback();
  }

  function handleReset() {
    applyPersistedToForm(props.network);
    setNewRelayInput("");
    setRelayInputError(null);
    clearFeedback();
  }

  async function handleSave() {
    if (saving() || !isDirty()) return;
    const validationErr = firstValidationError();
    if (validationErr) {
      setSaveError(validationErr);
      if (hostingControlsActive() && (perSourceError() || perMailboxError())) {
        setAdvancedOpen(true);
      }
      return;
    }
    if (hasPendingRelayInput()) {
      if (!handleAddRelay()) return;
    }
    if (networkPrefsEqual(draft(), persistedNormalized())) {
      applyPersistedToForm(props.network);
      return;
    }
    setSaving(true);
    setSaveError(null);
    setSavedNotice(false);
    try {
      const saved = normalizeNetworkPrefs(await props.onSave(draft()));
      lastSyncedNet = saved;
      applyPersistedToForm(saved);
      setSavedNotice(true);
      if (savedTimer !== null) window.clearTimeout(savedTimer);
      savedTimer = window.setTimeout(() => {
        setSavedNotice(false);
        savedTimer = null;
      }, 2600);
    } catch (err) {
      const current = draft();
      if (
        isSpaceKernelError(err, "InvalidInput") &&
        !current.useOfficialRelays &&
        current.customRelayUrls.length === 0
      ) {
        setSaveError(props.dict.networkSaveErrorRequireRelay);
      } else if (isSpaceKernelError(err, "InvalidInput")) {
        setSaveError(err.message || props.dict.networkSaveError);
      } else {
        setSaveError(localizeError(err, props.locale, props.dict.networkSaveError));
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleRefresh() {
    if (refreshing()) return;
    setRefreshing(true);
    try {
      await props.onRefresh();
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <section
      data-testid="settings-network-section"
      class="ns-anim-view space-y-5"
    >
      {/* Header */}
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div class="min-w-0 flex-1 space-y-1">
          <h2 class="text-[0.9063rem] font-semibold text-ui-ink">
            {props.dict.networkTitle}
          </h2>
          <p class="text-[0.75rem] leading-relaxed text-ui-muted">
            {props.dict.networkSubtitle}
          </p>
        </div>
        <NsButton
          size="sm"
          variant="outlined"
          disabled={refreshing()}
          onClick={() => void handleRefresh()}
        >
          <RefreshCwIcon size={13} class={cn(refreshing() && "animate-spin")} />
          <span>{props.dict.refresh}</span>
        </NsButton>
      </div>

      {/* Live Connectivity Summary */}
      <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-ui-border bg-ui-surface-low/50 px-4 py-3.5">
        <div class="flex min-w-0 items-center gap-3">
          <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-ui-primary-container/70 text-ui-on-primary-container">
            <GlobeIcon size={18} />
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="inline-flex items-center gap-1.5 text-[0.8438rem] font-semibold text-ui-ink">
                <span
                  aria-hidden="true"
                  class={cn(
                    "h-2 w-2 shrink-0 rounded-full",
                    props.nodeStatus?.syncing
                      ? "bg-ui-primary"
                      : props.nodeStatus?.online
                        ? "bg-ui-success"
                        : "bg-ui-muted/50",
                  )}
                />
                <span>{connectionLabel()}</span>
              </span>
              <span class="rounded-full bg-ui-surface-high px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted">
                {activeModeLabel()}
              </span>
            </div>
            <div class="mt-0.5 text-[0.75rem] text-ui-muted tabular-nums">
              {props.dict.networkPeersSummary(
                props.nodeStatus?.connectedPeers ?? 0,
                props.nodeStatus?.knownPeers ?? 0,
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Connectivity Switches */}
      <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
        <div class="space-y-3 px-4 py-3.5">
          <NsSwitch
            class="flex w-full items-start justify-between gap-4"
            checked={useOfficialRelays()}
            onChange={(checked) => {
              setUseOfficialRelays(checked);
              clearFeedback();
            }}
            label={props.dict.networkOfficialRelaysLabel}
            description={props.dict.networkOfficialRelaysHint}
            data-testid="network-official-relays-switch"
          />
          <Show when={!useOfficialRelays()}>
            <div
              data-testid="network-private-mode-warning"
              class="flex items-start gap-2 rounded-xl border border-ui-warning/35 bg-ui-warning-container/65 px-3 py-2 text-[0.75rem] leading-relaxed text-ui-on-warning-container"
            >
              <AlertTriangleIcon size={15} class="mt-0.5 shrink-0" />
              <span>{props.dict.networkPrivateModeWarning}</span>
            </div>
          </Show>
        </div>

        <div class="px-4 py-3.5">
          <NsSwitch
            class="flex w-full items-start justify-between gap-4"
            checked={enableLanDiscovery()}
            onChange={(checked) => {
              setEnableLanDiscovery(checked);
              clearFeedback();
            }}
            label={props.dict.networkLanDiscoveryLabel}
            description={props.dict.networkLanDiscoveryHint}
            data-testid="network-lan-discovery-switch"
          />
        </div>
      </div>

      {/* Offline Backup & Dedicated Nodes (always visible across desktop, mobile, web) */}
      <div
        data-testid="network-offline-backup-card"
        class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50"
      >
        <div class="flex items-start gap-3 px-4 py-3.5">
          <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-ui-primary-container/70 text-ui-on-primary-container">
            <ShieldIcon size={16} />
          </div>
          <div class="min-w-0 flex-1 space-y-0.5">
            <h3 class="text-[0.8438rem] font-semibold text-ui-ink">
              {props.dict.networkOfflineBackupTitle}
            </h3>
            <p class="text-[0.75rem] leading-relaxed text-ui-muted">
              {props.dict.networkOfflineBackupHint}
            </p>
          </div>
        </div>

        {/* Auto offline file backup threshold */}
        <div class="space-y-2.5 px-4 py-3.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <label
              for="network-auto-file-max-input"
              class="text-[0.8125rem] font-medium text-ui-ink"
            >
              {props.dict.networkAutoFileMaxLabel}
            </label>
            <span
              data-testid="network-auto-file-max-value"
              class="rounded-full bg-ui-surface-high px-2.5 py-0.5 font-mono text-[0.75rem] font-semibold text-ui-ink tabular-nums"
            >
              {parsedAutoFileMax() === null
                ? "—"
                : parsedAutoFileMax() === 0
                  ? props.dict.networkAutoFileManualOnly
                  : formatMib(parsedAutoFileMax()!)}
            </span>
          </div>

          <div class="flex flex-wrap items-center gap-2">
            <div class="flex w-full items-center gap-1.5 sm:w-40">
              <input
                id="network-auto-file-max-input"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck={false}
                data-testid="network-auto-file-max-input"
                value={autoFileMaxText()}
                onInput={(e) => {
                  setAutoFileMaxText(e.currentTarget.value);
                  clearFeedback();
                }}
                class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.8125rem] text-ui-ink tabular-nums focus:border-ui-primary focus:outline-none"
              />
              <span class="shrink-0 text-[0.75rem] font-medium text-ui-muted">MiB</span>
            </div>

            <div class="flex flex-wrap items-center gap-1.5">
              <For each={AUTO_FILE_MAX_PRESETS}>
                {(preset) => {
                  const active = () => parsedAutoFileMax() === preset;
                  return (
                    <button
                      type="button"
                      class={cn(
                        "cursor-pointer rounded-full border px-2.5 py-1 text-[0.7188rem] font-medium transition-colors tabular-nums",
                        active()
                          ? "border-ui-primary/45 bg-ui-primary-container text-ui-on-primary-container"
                          : "border-ui-border bg-ui-surface text-ui-muted hover:border-ui-outline hover:text-ui-ink",
                      )}
                      onClick={() => {
                        setAutoFileMaxText(String(preset));
                        clearFeedback();
                      }}
                    >
                      {preset === 0 ? props.dict.networkPresetOff : formatMib(preset)}
                    </button>
                  );
                }}
              </For>
            </div>
          </div>

          <Show when={autoFileMaxError()}>
            {(err) => <p class="text-[0.75rem] text-ui-error">{err()}</p>}
          </Show>
          <p class="text-[0.72rem] leading-relaxed text-ui-muted">
            {props.dict.networkAutoFileMaxHint}
          </p>
        </div>

        {/* Dedicated-only toggle */}
        <div class="space-y-3 px-4 py-3.5">
          <NsSwitch
            class="flex w-full items-start justify-between gap-4"
            checked={blindDedicatedOnly()}
            onChange={(checked) => {
              setBlindDedicatedOnly(checked);
              clearFeedback();
            }}
            label={props.dict.networkDedicatedOnlyLabel}
            description={props.dict.networkDedicatedOnlyHint}
            data-testid="network-dedicated-only-switch"
          />
          <Show when={blindDedicatedOnly() && dedicatedNodes().length === 0}>
            <div
              data-testid="network-dedicated-only-warning"
              class="flex items-start gap-2 rounded-xl border border-ui-warning/35 bg-ui-warning-container/65 px-3 py-2 text-[0.75rem] leading-relaxed text-ui-on-warning-container"
            >
              <AlertTriangleIcon size={15} class="mt-0.5 shrink-0" />
              <span>{props.dict.networkDedicatedOnlyWarning}</span>
            </div>
          </Show>
        </div>

        {/* Dedicated nodes live preview + manage trigger */}
        <div class="space-y-3 px-4 py-3.5">
          <div class="flex flex-wrap items-center justify-between gap-2.5">
            <div class="flex min-w-0 items-center gap-2">
              <span class="text-[0.8125rem] font-medium text-ui-ink">
                {props.dict.networkDedicatedNodesHeading}
              </span>
              <span class="rounded-full bg-ui-surface-high px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted tabular-nums">
                {dedicatedNodes().length}
              </span>
            </div>
            <NsButton
              size="sm"
              variant="tonal"
              data-testid="network-manage-dedicated-nodes-btn"
              onClick={() => void props.onOpenDedicatedNodes()}
            >
              <ServerIcon size={13} />
              <span>{props.dict.networkManageDedicatedNodesAction}</span>
            </NsButton>
          </div>

          <Show
            when={dedicatedNodes().length > 0}
            fallback={
              <div class="rounded-xl border border-dashed border-ui-border/80 bg-ui-surface/40 px-3.5 py-2.5 text-center text-[0.75rem] text-ui-muted">
                {props.dict.networkDedicatedNodesEmpty}
              </div>
            }
          >
            <div class="divide-y divide-ui-border/60 overflow-hidden rounded-xl border border-ui-border bg-ui-surface/65">
              <For each={dedicatedNodes()}>
                {(node) => (
                  <div
                    data-testid="network-dedicated-node-preview"
                    class="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                  >
                    <div class="flex min-w-0 flex-1 items-center gap-2.5">
                      <ServerIcon size={14} class="shrink-0 text-ui-muted" />
                      <div class="min-w-0 flex-1">
                        <div class="flex flex-wrap items-center gap-1.5">
                          <span class="truncate text-[0.8125rem] font-medium text-ui-ink">
                            {node.label?.trim() || props.dict.networkDedicatedNodeFallback}
                          </span>
                          <span
                            class={cn(
                              "inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[0.6875rem] font-medium",
                              node.hasToken
                                ? "bg-ui-primary-container/80 text-ui-on-primary-container"
                                : "bg-ui-surface-high text-ui-muted",
                            )}
                          >
                            <Show when={node.hasToken}>
                              <LockIcon size={10} />
                            </Show>
                            <span>
                              {node.hasToken
                                ? props.dict.networkDedicatedNodeTokenBadge
                                : props.dict.networkDedicatedNodeOwnDeviceBadge}
                            </span>
                          </span>
                        </div>
                        <div class="mt-0.5 flex flex-wrap items-center gap-x-2.5 text-[0.7188rem] text-ui-muted">
                          <span class="font-mono" title={node.endpointHex}>
                            {shortHex(node.endpointHex)}
                          </span>
                          <Show when={node.addrs.length > 0}>
                            <span class="tabular-nums">
                              {props.dict.networkDedicatedNodeAddrsCount(node.addrs.length)}
                            </span>
                          </Show>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </For>
            </div>
          </Show>
        </div>
      </div>

      {/* Assist Network Offline Sync (Desktop / CLI hosts only) */}
      <Show when={props.nodeStatus?.canAssistOfflineSync === true}>
        <div
          data-testid="network-assist-offline-sync-row"
          class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50"
        >
          <div class="space-y-3 px-4 py-3.5">
            <NsSwitch
              class="flex w-full items-start justify-between gap-4"
              checked={assistOfflineSync()}
              onChange={(checked) => {
                setAssistOfflineSync(checked);
                clearFeedback();
              }}
              label={props.dict.networkAssistOfflineSyncLabel}
              description={props.dict.networkAssistOfflineSyncHint}
              data-testid="network-assist-offline-sync-switch"
            />
            <Show when={!assistOfflineSync() && custodianStatus()?.mode === "draining"}>
              <div class="flex items-start gap-2 rounded-xl border border-ui-warning/35 bg-ui-warning-container/60 px-3 py-2 text-[0.75rem] leading-relaxed text-ui-on-warning-container">
                <AlertTriangleIcon size={14} class="mt-0.5 shrink-0" />
                <span>{props.dict.networkHostingDrainingNote}</span>
              </div>
            </Show>
          </div>

          <Show when={assistOfflineSync()}>
            {/* Live Usage Strip (only when custodian is active or draining) */}
            <Show
              when={custodianStatus() && custodianStatus()!.mode !== "off"}
              fallback={
                <Show when={custodianStatus()?.mode === "off"}>
                  <div
                    data-testid="network-hosting-pending-notice"
                    class="px-4 py-3 text-[0.75rem] leading-relaxed text-ui-muted"
                  >
                    {props.dict.networkHostingPendingSaveNote}
                  </div>
                </Show>
              }
            >
              {(() => {
                const st = () => custodianStatus()!;
                const msgPct = () =>
                  st().messagePoolCapBytes > 0
                    ? Math.min(100, (st().messagePoolUsedBytes / st().messagePoolCapBytes) * 100)
                    : 0;
                const filePct = () =>
                  st().filePoolCapBytes > 0
                    ? Math.min(100, (st().filePoolUsedBytes / st().filePoolCapBytes) * 100)
                    : 0;
                return (
                  <div class="space-y-3 px-4 py-3.5">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <span
                        data-testid="network-hosting-mode-badge"
                        class={cn(
                          "rounded-full px-2.5 py-0.5 text-[0.6875rem] font-semibold",
                          hostingModeBadge().className,
                        )}
                      >
                        {hostingModeBadge().label}
                      </span>
                    </div>

                    <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      {/* Message Pool */}
                      <div class="flex flex-col justify-between gap-2 rounded-xl border border-ui-border/80 bg-ui-surface/65 p-3">
                        <div class="flex items-center justify-between gap-2">
                          <span class="inline-flex items-center gap-1.5 text-[0.75rem] font-medium text-ui-muted">
                            <MessageSquareIcon size={13} />
                            <span>{props.dict.networkMessagePoolLabel}</span>
                          </span>
                          <span class="text-[0.6875rem] text-ui-muted tabular-nums">
                            {props.dict.networkPoolItemsCount(st().messagePoolItemCount)}
                          </span>
                        </div>
                        <div class="text-[0.8125rem] font-semibold text-ui-ink tabular-nums">
                          {formatBytes(st().messagePoolUsedBytes)} /{" "}
                          {formatBytes(st().messagePoolCapBytes)}
                        </div>
                        <div class="h-1.5 w-full overflow-hidden rounded-full bg-ui-surface-high">
                          <div
                            class="h-full rounded-full bg-ui-primary transition-[width] duration-200"
                            style={{ width: `${msgPct()}%` }}
                          />
                        </div>
                      </div>

                      {/* File Pool */}
                      <div class="flex flex-col justify-between gap-2 rounded-xl border border-ui-border/80 bg-ui-surface/65 p-3">
                        <div class="flex items-center justify-between gap-2">
                          <span class="inline-flex items-center gap-1.5 text-[0.75rem] font-medium text-ui-muted">
                            <FileIcon size={13} />
                            <span>{props.dict.networkFilePoolLabel}</span>
                          </span>
                          <span class="text-[0.6875rem] text-ui-muted tabular-nums">
                            {st().filePoolCapBytes === 0
                              ? props.dict.networkFileCacheDisabled
                              : props.dict.networkPoolBlocksCount(st().filePoolChunkCount)}
                          </span>
                        </div>
                        <div class="text-[0.8125rem] font-semibold text-ui-ink tabular-nums">
                          {st().filePoolCapBytes === 0
                            ? props.dict.networkFileCacheDisabled
                            : `${formatBytes(st().filePoolUsedBytes)} / ${formatBytes(st().filePoolCapBytes)}`}
                        </div>
                        <div class="h-1.5 w-full overflow-hidden rounded-full bg-ui-surface-high">
                          <div
                            class="h-full rounded-full bg-ui-primary transition-[width] duration-200"
                            style={{ width: `${filePct()}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })()}
            </Show>

            {/* Dual Capacity Controls */}
            <div class="space-y-4 px-4 py-3.5">
              {/* Message cache limit */}
              <div class="space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <label
                    for="network-msg-cache-input"
                    class="text-[0.8125rem] font-medium text-ui-ink"
                  >
                    {props.dict.networkMessageCacheLimitLabel}
                  </label>
                  <span
                    data-testid="network-assist-cache-value"
                    class="rounded-full bg-ui-surface-high px-2.5 py-0.5 font-mono text-[0.75rem] font-semibold text-ui-ink tabular-nums"
                  >
                    {parsedMsgCache() === null ? "—" : formatMib(parsedMsgCache()!)}
                  </span>
                </div>

                <div class="flex flex-wrap items-center gap-2">
                  <div class="flex w-full items-center gap-1.5 sm:w-44">
                    <input
                      id="network-msg-cache-input"
                      type="text"
                      inputmode="numeric"
                      autocomplete="off"
                      spellcheck={false}
                      data-testid="network-msg-cache-input"
                      value={msgCacheText()}
                      onInput={(e) => {
                        setMsgCacheText(e.currentTarget.value);
                        clearFeedback();
                      }}
                      class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.8125rem] text-ui-ink tabular-nums focus:border-ui-primary focus:outline-none"
                    />
                    <span class="shrink-0 text-[0.75rem] font-medium text-ui-muted">MiB</span>
                  </div>

                  <div class="flex flex-wrap items-center gap-1.5">
                    <For each={MSG_CACHE_PRESETS}>
                      {(preset) => {
                        const active = () => parsedMsgCache() === preset;
                        return (
                          <button
                            type="button"
                            class={cn(
                              "cursor-pointer rounded-full border px-2.5 py-1 text-[0.7188rem] font-medium transition-colors tabular-nums",
                              active()
                                ? "border-ui-primary/45 bg-ui-primary-container text-ui-on-primary-container"
                                : "border-ui-border bg-ui-surface text-ui-muted hover:border-ui-outline hover:text-ui-ink",
                            )}
                            onClick={() => {
                              setMsgCacheText(String(preset));
                              clearFeedback();
                            }}
                          >
                            {formatMib(preset)}
                          </button>
                        );
                      }}
                    </For>
                  </div>
                </div>

                <Show when={msgCacheError()}>
                  {(err) => <p class="text-[0.75rem] text-ui-error">{err()}</p>}
                </Show>
                <p class="text-[0.72rem] leading-relaxed text-ui-muted">
                  {props.dict.networkMessageCacheLimitHint}
                </p>
              </div>

              {/* File cache limit */}
              <div class="space-y-2 border-t border-ui-border/50 pt-4">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <label
                    for="network-file-cache-input"
                    class="text-[0.8125rem] font-medium text-ui-ink"
                  >
                    {props.dict.networkFileCacheLimitLabel}
                  </label>
                  <span
                    data-testid="network-file-cache-value"
                    class="rounded-full bg-ui-surface-high px-2.5 py-0.5 font-mono text-[0.75rem] font-semibold text-ui-ink tabular-nums"
                  >
                    {parsedFileCache() === null
                      ? "—"
                      : parsedFileCache() === 0
                        ? props.dict.networkFileCacheDisabled
                        : formatMib(parsedFileCache()!)}
                  </span>
                </div>

                <div class="flex flex-wrap items-center gap-2">
                  <div class="flex w-full items-center gap-1.5 sm:w-44">
                    <input
                      id="network-file-cache-input"
                      type="text"
                      inputmode="numeric"
                      autocomplete="off"
                      spellcheck={false}
                      data-testid="network-file-cache-input"
                      value={fileCacheText()}
                      onInput={(e) => {
                        setFileCacheText(e.currentTarget.value);
                        clearFeedback();
                      }}
                      class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.8125rem] text-ui-ink tabular-nums focus:border-ui-primary focus:outline-none"
                    />
                    <span class="shrink-0 text-[0.75rem] font-medium text-ui-muted">MiB</span>
                  </div>

                  <div class="flex flex-wrap items-center gap-1.5">
                    <For each={FILE_CACHE_PRESETS}>
                      {(preset) => {
                        const active = () => parsedFileCache() === preset;
                        return (
                          <button
                            type="button"
                            class={cn(
                              "cursor-pointer rounded-full border px-2.5 py-1 text-[0.7188rem] font-medium transition-colors tabular-nums",
                              active()
                                ? "border-ui-primary/45 bg-ui-primary-container text-ui-on-primary-container"
                                : "border-ui-border bg-ui-surface text-ui-muted hover:border-ui-outline hover:text-ui-ink",
                            )}
                            onClick={() => {
                              setFileCacheText(String(preset));
                              clearFeedback();
                            }}
                          >
                            {preset === 0 ? props.dict.networkPresetOff : formatMib(preset)}
                          </button>
                        );
                      }}
                    </For>
                  </div>
                </div>

                <Show when={fileCacheError()}>
                  {(err) => <p class="text-[0.75rem] text-ui-error">{err()}</p>}
                </Show>
                <p class="text-[0.72rem] leading-relaxed text-ui-muted">
                  {props.dict.networkFileCacheLimitHint}
                </p>
              </div>
            </div>

            {/* Whitelist-only toggle */}
            <div class="px-4 py-3.5">
              <NsSwitch
                class="flex w-full items-start justify-between gap-4"
                checked={whitelistOnly()}
                onChange={(checked) => {
                  setWhitelistOnly(checked);
                  clearFeedback();
                }}
                label={props.dict.networkWhitelistOnlyLabel}
                description={props.dict.networkWhitelistOnlyHint}
                data-testid="network-whitelist-only-switch"
              />
            </div>

            {/* Device Connection & Access Tokens Row */}
            <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
              <div class="min-w-0 flex-1 space-y-0.5">
                <div class="text-[0.8125rem] font-medium text-ui-ink">
                  {props.dict.networkAccessTokensTitle}
                </div>
                <div class="text-[0.75rem] text-ui-muted tabular-nums">
                  {props.dict.networkAccessTokensActiveCount(activeAccessTokenCount())}
                </div>
              </div>
              <NsButton
                size="sm"
                variant="tonal"
                data-testid="network-manage-access-tokens-btn"
                onClick={() => void props.onOpenAccessTokens()}
              >
                <LockIcon size={13} />
                <span>{props.dict.networkManageAccessTokensAction}</span>
              </NsButton>
            </div>

            {/* Advanced Quotas Collapsible */}
            <div class="px-4 py-3">
              <NsCollapsible open={advancedOpen()} onOpenChange={setAdvancedOpen}>
                <NsCollapsibleTrigger
                  data-testid="network-advanced-quotas-trigger"
                  class="justify-between rounded-lg py-1 text-[0.8125rem] font-medium text-ui-ink hover:text-ui-primary"
                >
                  <span class="inline-flex items-center gap-2">
                    <SlidersIcon size={14} class="text-ui-muted" />
                    <span>{props.dict.networkAdvancedQuotasTitle}</span>
                  </span>
                  <ChevronDownIcon
                    size={15}
                    class={cn(
                      "shrink-0 text-ui-muted transition-transform duration-150",
                      advancedOpen() && "rotate-180",
                    )}
                  />
                </NsCollapsibleTrigger>
                <NsCollapsibleContent>
                  <div class="grid grid-cols-1 gap-3.5 pt-3 sm:grid-cols-2">
                    <div class="space-y-1.5 rounded-xl border border-ui-border/75 bg-ui-surface/65 p-3">
                      <div class="flex items-center justify-between gap-2">
                        <label
                          for="network-per-source-quota-input"
                          class="text-[0.7813rem] font-medium text-ui-ink"
                        >
                          {props.dict.networkPerSourceQuotaLabel}
                        </label>
                        <span class="shrink-0 whitespace-nowrap font-mono text-[0.7188rem] font-semibold text-ui-muted tabular-nums">
                          {parsedPerSource() === null ? "—" : formatMib(parsedPerSource()!)}
                        </span>
                      </div>
                      <div class="flex items-center gap-1.5">
                        <input
                          id="network-per-source-quota-input"
                          type="text"
                          inputmode="numeric"
                          autocomplete="off"
                          spellcheck={false}
                          data-testid="network-per-source-quota-input"
                          value={perSourceText()}
                          onInput={(e) => {
                            setPerSourceText(e.currentTarget.value);
                            clearFeedback();
                          }}
                          class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-2.5 py-1.5 font-mono text-[0.8125rem] text-ui-ink tabular-nums focus:border-ui-primary focus:outline-none"
                        />
                        <span class="shrink-0 text-[0.75rem] font-medium text-ui-muted">MiB</span>
                      </div>
                      <Show when={perSourceError()}>
                        {(err) => <p class="text-[0.7188rem] text-ui-error">{err()}</p>}
                      </Show>
                      <p class="text-[0.7188rem] leading-relaxed text-ui-muted">
                        {props.dict.networkPerSourceQuotaHint}
                      </p>
                    </div>

                    <div class="space-y-1.5 rounded-xl border border-ui-border/75 bg-ui-surface/65 p-3">
                      <div class="flex items-center justify-between gap-2">
                        <label
                          for="network-per-mailbox-quota-input"
                          class="text-[0.7813rem] font-medium text-ui-ink"
                        >
                          {props.dict.networkPerMailboxQuotaLabel}
                        </label>
                        <span class="shrink-0 whitespace-nowrap font-mono text-[0.7188rem] font-semibold text-ui-muted tabular-nums">
                          {parsedPerMailbox() === null ? "—" : formatMib(parsedPerMailbox()!)}
                        </span>
                      </div>
                      <div class="flex items-center gap-1.5">
                        <input
                          id="network-per-mailbox-quota-input"
                          type="text"
                          inputmode="numeric"
                          autocomplete="off"
                          spellcheck={false}
                          data-testid="network-per-mailbox-quota-input"
                          value={perMailboxText()}
                          onInput={(e) => {
                            setPerMailboxText(e.currentTarget.value);
                            clearFeedback();
                          }}
                          class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-2.5 py-1.5 font-mono text-[0.8125rem] text-ui-ink tabular-nums focus:border-ui-primary focus:outline-none"
                        />
                        <span class="shrink-0 text-[0.75rem] font-medium text-ui-muted">MiB</span>
                      </div>
                      <Show when={perMailboxError()}>
                        {(err) => <p class="text-[0.7188rem] text-ui-error">{err()}</p>}
                      </Show>
                      <p class="text-[0.7188rem] leading-relaxed text-ui-muted">
                        {props.dict.networkPerMailboxQuotaHint}
                      </p>
                    </div>
                  </div>
                </NsCollapsibleContent>
              </NsCollapsible>
            </div>
          </Show>
        </div>
      </Show>

      {/* Custom Relays */}
      <div class="space-y-3.5 rounded-2xl border border-ui-border bg-ui-surface-low/50 p-4">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="min-w-0 space-y-0.5">
            <h3 class="text-[0.8438rem] font-semibold text-ui-ink">
              {props.dict.networkCustomRelaysTitle}
            </h3>
            <p class="text-[0.75rem] text-ui-muted">
              {props.dict.networkCustomRelaysHint}
            </p>
          </div>
          <span class="shrink-0 rounded-full bg-ui-surface-high px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted tabular-nums">
            {customRelayUrls().length} / {MAX_CUSTOM_RELAYS}
          </span>
        </div>

        <div class="flex items-center gap-2">
          <input
            type="url"
            data-testid="network-relay-input"
            value={newRelayInput()}
            placeholder={props.dict.networkRelayPlaceholder}
            onInput={(e) => {
              setNewRelayInput(e.currentTarget.value);
              if (relayInputError()) setRelayInputError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                handleAddRelay();
              }
            }}
            class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.7813rem] text-ui-ink placeholder:text-ui-muted/65 focus:border-ui-primary focus:outline-none"
          />
          <NsButton
            type="button"
            size="sm"
            variant="tonal"
            data-testid="network-relay-add-btn"
            disabled={customRelayUrls().length >= MAX_CUSTOM_RELAYS}
            onClick={handleAddRelay}
          >
            <PlusIcon size={14} />
            <span>{props.dict.networkRelayAddAction}</span>
          </NsButton>
        </div>

        <Show when={relayInputError()}>
          {(err) => <p class="text-[0.75rem] text-ui-error">{err()}</p>}
        </Show>

        <Show
          when={customRelayUrls().length > 0}
          fallback={
            <div class="rounded-xl border border-dashed border-ui-border/80 bg-ui-surface/40 px-3.5 py-3 text-center text-[0.75rem] text-ui-muted">
              {props.dict.networkCustomRelaysEmpty}
            </div>
          }
        >
          <div class="divide-y divide-ui-border/60 overflow-hidden rounded-xl border border-ui-border bg-ui-surface/65">
            <For each={customRelayUrls()}>
              {(url, idx) => (
                <div
                  data-testid="network-relay-item"
                  class="flex items-center justify-between gap-2.5 px-3 py-2.5"
                >
                  <div class="flex min-w-0 flex-1 items-center gap-2">
                    <ServerIcon size={14} class="shrink-0 text-ui-muted" />
                    <span class="min-w-0 break-all font-mono text-[0.7813rem] text-ui-ink select-text">
                      {url}
                    </span>
                  </div>
                  <NsButton
                    size="sm"
                    variant="text"
                    data-testid={`network-relay-remove-${idx()}`}
                    aria-label={`${props.dict.networkRelayRemoveLabel}: ${url}`}
                    title={props.dict.networkRelayRemoveLabel}
                    class="!shrink-0 !px-2 !text-ui-muted hover:!bg-ui-error-container/60 hover:!text-ui-error"
                    onClick={() => handleRemoveRelay(url)}
                  >
                    <TrashIcon size={13} />
                  </NsButton>
                </div>
              )}
            </For>
          </div>
        </Show>
      </div>

      {/* Error Banner */}
      <Show when={saveError()}>
        {(err) => (
          <div
            data-testid="network-error-banner"
            class="rounded-xl border border-ui-error/30 bg-ui-error-container/55 px-3.5 py-2.5 text-[0.7813rem] text-ui-error"
          >
            {err()}
          </div>
        )}
      </Show>

      {/* Action Footer */}
      <div class="flex flex-wrap items-center justify-between gap-3 pt-0.5">
        <div class="min-w-0 text-[0.75rem]">
          <Show
            when={savedNotice()}
            fallback={
              <Show
                when={isDirty()}
                fallback={
                  <span class="text-ui-muted">{props.dict.networkApplyHint}</span>
                }
              >
                <span class="font-medium text-ui-primary">
                  {props.dict.networkUnsavedStatus}
                </span>
              </Show>
            }
          >
            <span
              data-testid="network-saved-badge"
              class="inline-flex items-center gap-1 font-medium text-ui-success"
            >
              <CheckIcon size={14} />
              <span>{props.dict.networkSavedStatus}</span>
            </span>
          </Show>
        </div>

        <div class="flex shrink-0 items-center gap-2">
          <Show when={isDirty()}>
            <NsButton
              size="sm"
              variant="outlined"
              data-testid="network-reset-btn"
              disabled={saving()}
              onClick={handleReset}
            >
              {props.dict.networkResetAction}
            </NsButton>
          </Show>
          <NsButton
            size="sm"
            variant="primary"
            data-testid="network-save-btn"
            disabled={!isDirty() || saving()}
            onClick={() => void handleSave()}
          >
            {saving() ? props.dict.networkSavingAction : props.dict.networkSaveAction}
          </NsButton>
        </div>
      </div>
    </section>
  );
}
