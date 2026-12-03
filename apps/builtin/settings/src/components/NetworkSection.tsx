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
  GlobeIcon,
  NsButton,
  NsSwitch,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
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
}

const MAX_CUSTOM_RELAYS = 16;
const CACHE_PRESET_MB = [64, 128, 256, 512, 1024, 2048, 4096, 8192] as const;
const DEFAULT_ASSIST_CACHE_MB = 512;

function nearestCachePresetIndex(mb: number): number {
  let bestIdx = 0;
  let bestDist = Number.POSITIVE_INFINITY;
  for (let i = 0; i < CACHE_PRESET_MB.length; i++) {
    const preset = CACHE_PRESET_MB[i];
    if (preset === undefined) continue;
    const dist = Math.abs(preset - mb);
    if (dist < bestDist) {
      bestDist = dist;
      bestIdx = i;
    }
  }
  return bestIdx;
}

function formatCacheCap(mb: number): string {
  if (mb >= 1024) {
    const gb = mb / 1024;
    return Number.isInteger(gb) ? `${gb} GiB` : `${gb.toFixed(1)} GiB`;
  }
  return `${mb} MiB`;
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

function normalizeManifestUrlDraft(raw: string): string | null {
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function networkPrefsEqual(a: HostNetworkPreferences, b: HostNetworkPreferences): boolean {
  if (a.useOfficialRelays !== b.useOfficialRelays) return false;
  if (a.enableLanDiscovery !== b.enableLanDiscovery) return false;
  if ((a.assistOfflineSync ?? false) !== (b.assistOfflineSync ?? false)) return false;
  if (
    (a.offlineSyncCacheMb ?? DEFAULT_ASSIST_CACHE_MB) !==
    (b.offlineSyncCacheMb ?? DEFAULT_ASSIST_CACHE_MB)
  ) {
    return false;
  }
  if ((a.manifestUrl ?? null) !== (b.manifestUrl ?? null)) return false;
  if (a.customRelayUrls.length !== b.customRelayUrls.length) return false;
  for (let i = 0; i < a.customRelayUrls.length; i++) {
    if (a.customRelayUrls[i] !== b.customRelayUrls[i]) return false;
  }
  return true;
}

export function NetworkSection(props: NetworkSectionProps) {
  const [useOfficialRelays, setUseOfficialRelays] = createSignal(props.network.useOfficialRelays);
  const [enableLanDiscovery, setEnableLanDiscovery] = createSignal(
    props.network.enableLanDiscovery,
  );
  const [assistOfflineSync, setAssistOfflineSync] = createSignal(
    props.network.assistOfflineSync ?? false,
  );
  const [offlineSyncCacheMb, setOfflineSyncCacheMb] = createSignal(
    props.network.offlineSyncCacheMb ?? DEFAULT_ASSIST_CACHE_MB,
  );
  const [customRelayUrls, setCustomRelayUrls] = createSignal<string[]>([
    ...props.network.customRelayUrls,
  ]);
  const [manifestUrlDraft, setManifestUrlDraft] = createSignal(props.network.manifestUrl ?? "");
  const [newRelayInput, setNewRelayInput] = createSignal("");
  const [relayInputError, setRelayInputError] = createSignal<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = createSignal(Boolean(props.network.manifestUrl));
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

  const draft = createMemo<HostNetworkPreferences>(() => ({
    useOfficialRelays: useOfficialRelays(),
    customRelayUrls: customRelayUrls(),
    manifestUrl: normalizeManifestUrlDraft(manifestUrlDraft()),
    enableLanDiscovery: enableLanDiscovery(),
    assistOfflineSync: assistOfflineSync(),
    offlineSyncCacheMb: offlineSyncCacheMb(),
  }));

  const isDirty = createMemo(() => !networkPrefsEqual(draft(), props.network));

  // Sync draft when persisted props change externally (e.g., first load or another tab),
  // without clobbering active unsaved edits.
  createEffect(() => {
    const net = props.network;
    if (lastSyncedNet !== null && networkPrefsEqual(net, lastSyncedNet)) return;
    const wasClean =
      lastSyncedNet === null || networkPrefsEqual(untrack(draft), lastSyncedNet);
    if (wasClean) {
      setUseOfficialRelays(net.useOfficialRelays);
      setEnableLanDiscovery(net.enableLanDiscovery);
      setAssistOfflineSync(net.assistOfflineSync ?? false);
      setOfflineSyncCacheMb(net.offlineSyncCacheMb ?? DEFAULT_ASSIST_CACHE_MB);
      setCustomRelayUrls([...net.customRelayUrls]);
      setManifestUrlDraft(net.manifestUrl ?? "");
      if (net.manifestUrl) setAdvancedOpen(true);
    }
    lastSyncedNet = {
      ...net,
      customRelayUrls: [...net.customRelayUrls],
    };
  });

  const activeModeLabel = createMemo(() => {
    const net = props.network;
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

  function handleAddRelay() {
    setRelayInputError(null);
    setSaveError(null);
    const normalized = normalizeRelayUrlInput(newRelayInput());
    if (!normalized) {
      setRelayInputError(props.dict.networkRelayErrorInvalid);
      return;
    }
    const existing = customRelayUrls();
    if (existing.length >= MAX_CUSTOM_RELAYS) {
      setRelayInputError(props.dict.networkRelayErrorLimit);
      return;
    }
    if (existing.includes(normalized)) {
      setRelayInputError(props.dict.networkRelayErrorDuplicate);
      return;
    }
    setCustomRelayUrls([...existing, normalized]);
    setNewRelayInput("");
    setSavedNotice(false);
  }

  function handleRemoveRelay(url: string) {
    setCustomRelayUrls((prev) => prev.filter((item) => item !== url));
    setRelayInputError(null);
    setSaveError(null);
    setSavedNotice(false);
  }

  function handleReset() {
    const net = props.network;
    setUseOfficialRelays(net.useOfficialRelays);
    setEnableLanDiscovery(net.enableLanDiscovery);
    setAssistOfflineSync(net.assistOfflineSync ?? false);
    setOfflineSyncCacheMb(net.offlineSyncCacheMb ?? DEFAULT_ASSIST_CACHE_MB);
    setCustomRelayUrls([...net.customRelayUrls]);
    setManifestUrlDraft(net.manifestUrl ?? "");
    setNewRelayInput("");
    setRelayInputError(null);
    setSaveError(null);
    setSavedNotice(false);
  }

  async function handleSave() {
    if (saving() || !isDirty()) return;
    setSaving(true);
    setSaveError(null);
    setSavedNotice(false);
    try {
      const saved = await props.onSave(draft());
      lastSyncedNet = {
        ...saved,
        customRelayUrls: [...saved.customRelayUrls],
      };
      setUseOfficialRelays(saved.useOfficialRelays);
      setEnableLanDiscovery(saved.enableLanDiscovery);
      setAssistOfflineSync(saved.assistOfflineSync ?? false);
      setOfflineSyncCacheMb(saved.offlineSyncCacheMb ?? DEFAULT_ASSIST_CACHE_MB);
      setCustomRelayUrls([...saved.customRelayUrls]);
      setManifestUrlDraft(saved.manifestUrl ?? "");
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
        current.customRelayUrls.length === 0 &&
        !current.manifestUrl
      ) {
        setSaveError(props.dict.networkSaveErrorRequireRelay);
      } else if (isSpaceKernelError(err, "InvalidInput")) {
        setSaveError(props.dict.networkSaveError);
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
              setSaveError(null);
              setSavedNotice(false);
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
              setSaveError(null);
              setSavedNotice(false);
            }}
            label={props.dict.networkLanDiscoveryLabel}
            description={props.dict.networkLanDiscoveryHint}
            data-testid="network-lan-discovery-switch"
          />
        </div>

        <Show when={props.nodeStatus?.canAssistOfflineSync === true}>
          <div class="space-y-3 px-4 py-3.5" data-testid="network-assist-offline-sync-row">
            <NsSwitch
              class="flex w-full items-start justify-between gap-4"
              checked={assistOfflineSync()}
              onChange={(checked) => {
                setAssistOfflineSync(checked);
                setSaveError(null);
                setSavedNotice(false);
              }}
              label={props.dict.networkAssistOfflineSyncLabel}
              description={props.dict.networkAssistOfflineSyncHint}
              data-testid="network-assist-offline-sync-switch"
            />
            <Show when={assistOfflineSync()}>
              <div class="space-y-2 rounded-xl border border-ui-border/70 bg-ui-surface/55 px-3.5 py-3">
                <div class="flex items-center justify-between gap-3">
                  <label
                    for="network-assist-cache-range"
                    class="text-[0.7813rem] font-medium text-ui-ink"
                  >
                    {props.dict.networkAssistCacheLimitLabel}
                  </label>
                  <span
                    data-testid="network-assist-cache-value"
                    class="rounded-full bg-ui-surface-high px-2.5 py-0.5 font-mono text-[0.75rem] font-semibold text-ui-ink tabular-nums"
                  >
                    {formatCacheCap(offlineSyncCacheMb())}
                  </span>
                </div>
                <input
                  id="network-assist-cache-range"
                  type="range"
                  min={0}
                  max={CACHE_PRESET_MB.length - 1}
                  step={1}
                  value={nearestCachePresetIndex(offlineSyncCacheMb())}
                  aria-valuetext={formatCacheCap(offlineSyncCacheMb())}
                  data-testid="network-assist-cache-slider"
                  onInput={(e) => {
                    const idx = Number(e.currentTarget.value);
                    const nextMb = CACHE_PRESET_MB[idx];
                    if (nextMb !== undefined) {
                      setOfflineSyncCacheMb(nextMb);
                      setSaveError(null);
                      setSavedNotice(false);
                    }
                  }}
                  class="h-1.5 w-full cursor-pointer accent-ui-primary"
                />
                <div class="flex items-center justify-between text-[0.6875rem] text-ui-muted tabular-nums">
                  <span>64 MiB</span>
                  <span>256 MiB</span>
                  <span>2 GiB</span>
                  <span>8 GiB</span>
                </div>
                <p class="text-[0.72rem] leading-relaxed text-ui-muted">
                  {props.dict.networkAssistCacheLimitHint}
                </p>
              </div>
            </Show>
          </div>
        </Show>
      </div>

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
          {(err) => (
            <p class="text-[0.75rem] text-ui-error">{err()}</p>
          )}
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

      {/* Advanced: Signed Network Directory URL */}
      <div class="overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
        <button
          type="button"
          data-testid="network-advanced-toggle"
          aria-expanded={advancedOpen()}
          class="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-ui-surface-high/45"
          onClick={() => setAdvancedOpen((v) => !v)}
        >
          <div class="min-w-0">
            <div class="text-[0.8125rem] font-semibold text-ui-ink">
              {props.dict.networkAdvancedTitle}
            </div>
            <div class="text-[0.72rem] text-ui-muted">
              {props.dict.networkAdvancedHint}
            </div>
          </div>
          <ChevronDownIcon
            size={15}
            class={cn(
              "shrink-0 text-ui-muted transition-transform duration-150",
              advancedOpen() && "rotate-180",
            )}
          />
        </button>

        <Show when={advancedOpen()}>
          <div class="space-y-2 border-t border-ui-border/60 px-4 py-3.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <label
                for="network-manifest-url"
                class="text-[0.7813rem] font-medium text-ui-ink"
              >
                {props.dict.networkManifestUrlLabel}
              </label>
              <Show when={manifestUrlDraft().trim().length > 0}>
                <button
                  type="button"
                  class="cursor-pointer text-[0.72rem] font-medium text-ui-primary hover:underline"
                  onClick={() => {
                    setManifestUrlDraft("");
                    setSaveError(null);
                    setSavedNotice(false);
                  }}
                >
                  {props.dict.networkManifestClearAction}
                </button>
              </Show>
            </div>
            <input
              id="network-manifest-url"
              type="url"
              data-testid="network-manifest-url-input"
              value={manifestUrlDraft()}
              placeholder={props.dict.networkManifestUrlPlaceholder}
              onInput={(e) => {
                setManifestUrlDraft(e.currentTarget.value);
                setSaveError(null);
                setSavedNotice(false);
              }}
              class="w-full rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.7813rem] text-ui-ink placeholder:text-ui-muted/65 focus:border-ui-primary focus:outline-none"
            />
            <p class="text-[0.72rem] leading-relaxed text-ui-muted">
              {props.dict.networkManifestUrlHint}
            </p>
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
