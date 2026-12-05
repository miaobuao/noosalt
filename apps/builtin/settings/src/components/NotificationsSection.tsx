import { For, Show, createEffect, createMemo, createSignal, onCleanup, untrack } from "solid-js";
import {
  localizeError,
  type HostNetworkPreferences,
  type HostNetworkPreferencesPatch,
  type HostNodeStatus,
  type HostPushAgentMode,
  type HostPushAgentPublicStatus,
  type HostPushPreferencesPatch,
  type HostPushStatusSnapshot,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import {
  AlertTriangleIcon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  GlobeIcon,
  LockIcon,
  NsButton,
  NsCollapsible,
  NsCollapsibleContent,
  NsCollapsibleTrigger,
  NsSwitch,
  PlusIcon,
  RefreshCwIcon,
  SegmentedControl,
  ServerIcon,
  SlidersIcon,
  TrashIcon,
  UserIcon,
  UsersIcon,
  Volume2Icon,
  VolumeXIcon,
  cn,
} from "@spacekernel/ui";
import type { SettingsDict } from "../locales/en";

export interface NotificationsSectionProps {
  dict: SettingsDict;
  locale: string;
  network: HostNetworkPreferences;
  nodeStatus: HostNodeStatus | null;
  spaces: SpaceStatusSummary[];
  pushStatus: HostPushStatusSnapshot | null;
  agentStatus: HostPushAgentPublicStatus | null;
  loading: boolean;
  copiedKey: string | null;
  onCopy: (key: string, value: string) => void;
  onRefresh: () => Promise<void>;
  onUpdatePushPreferences: (patch: HostPushPreferencesPatch) => Promise<void>;
  onSetMutedDomain: (domainId: string, muted: boolean) => Promise<void>;
  onOpenCustomRelayModal: () => Promise<void>;
  onOpenIssueInviteModal: () => Promise<void>;
  onSaveRelayService: (patch: HostNetworkPreferencesPatch) => Promise<void>;
}

const MAX_RULES = 32;
const MIN_CHANNELS_CAP = 1;
const MAX_CHANNELS_CAP = 1024;
const DEFAULT_CHANNELS_CAP = 64;
const CHANNELS_CAP_PRESETS = [16, 64, 256] as const;

interface RelayServiceConfig {
  mode: HostPushAgentMode;
  maxChannels: number;
  allowPreviewForwarding: boolean;
  rules: string[];
}

function normalizeRelayService(net: HostNetworkPreferences): RelayServiceConfig {
  const rawMode = net.pushAgentMode;
  const mode: HostPushAgentMode =
    rawMode === "private" || rawMode === "public" || rawMode === "off" ? rawMode : "off";
  const maxChannels =
    typeof net.pushAgentMaxMailboxesPerClient === "number" &&
    Number.isFinite(net.pushAgentMaxMailboxesPerClient)
      ? Math.max(
          MIN_CHANNELS_CAP,
          Math.min(MAX_CHANNELS_CAP, Math.round(net.pushAgentMaxMailboxesPerClient)),
        )
      : DEFAULT_CHANNELS_CAP;
  const allowPreviewForwarding =
    typeof net.pushAgentAllowPreviewForwarding === "boolean"
      ? net.pushAgentAllowPreviewForwarding
      : true;
  const rules = Array.isArray(net.pushAgentAllowedRules) ? [...net.pushAgentAllowedRules] : [];
  return { mode, maxChannels, allowPreviewForwarding, rules };
}

function relayServiceEqual(a: RelayServiceConfig, b: RelayServiceConfig): boolean {
  if (
    a.mode !== b.mode ||
    a.maxChannels !== b.maxChannels ||
    a.allowPreviewForwarding !== b.allowPreviewForwarding ||
    a.rules.length !== b.rules.length
  ) {
    return false;
  }
  for (let i = 0; i < a.rules.length; i++) {
    if (a.rules[i] !== b.rules[i]) return false;
  }
  return true;
}

function shortHex(hex: string): string {
  const clean = hex.trim();
  return clean.length <= 14 ? clean : `${clean.slice(0, 8)}…${clean.slice(-6)}`;
}

function normalizeRuleInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 320 || trimmed.includes("://") || /\s/.test(trimmed)) {
    return null;
  }
  if (trimmed.includes("..") || trimmed.includes("?") || trimmed.includes("#") || trimmed.includes("\\")) {
    return null;
  }
  const slashIdx = trimmed.indexOf("/");
  const hostPort = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
  if (!hostPort || hostPort.startsWith(".") || hostPort.endsWith(".")) {
    return null;
  }
  return trimmed;
}

export function NotificationsSection(props: NotificationsSectionProps) {
  const [busyAction, setBusyAction] = createSignal<string | null>(null);
  const [syncing, setSyncing] = createSignal(false);
  const [clientError, setClientError] = createSignal<string | null>(null);

  // Desktop relay service form state
  const initialService = normalizeRelayService(props.network);
  const [serviceMode, setServiceMode] = createSignal<HostPushAgentMode>(initialService.mode);
  const [maxChannelsText, setMaxChannelsText] = createSignal(String(initialService.maxChannels));
  const [forwardPreviews, setForwardPreviews] = createSignal(initialService.allowPreviewForwarding);
  const [rules, setRules] = createSignal<string[]>([...initialService.rules]);
  const [ruleInput, setRuleInput] = createSignal("");
  const [ruleError, setRuleError] = createSignal<string | null>(null);
  const [rulesOpen, setRulesOpen] = createSignal(false);
  const [savingService, setSavingService] = createSignal(false);
  const [savedNotice, setSavedNotice] = createSignal(false);
  const [serviceError, setServiceError] = createSignal<string | null>(null);

  let savedTimer: number | null = null;
  let lastSyncedService: RelayServiceConfig | null = null;

  onCleanup(() => {
    if (savedTimer !== null) {
      window.clearTimeout(savedTimer);
      savedTimer = null;
    }
  });

  const client = createMemo(() => props.pushStatus?.client ?? null);
  const env = createMemo(() => props.pushStatus?.env ?? null);

  const showDesktopService = createMemo(
    () =>
      props.nodeStatus?.canAssistOfflineSync === true &&
      props.agentStatus?.platformSupported !== false,
  );

  const mutedSet = createMemo(() => {
    const ids = client()?.mutedDomainIds ?? [];
    return new Set(ids.map((id) => id.trim().toLowerCase()));
  });

  const statusTone = createMemo<"connected" | "waiting" | "paused" | "attention">(() => {
    const c = client();
    const e = env();
    if (!c) return "paused";
    if (!c.enabled) return "paused";
    if (e?.runtimeKind === "web" && e.iosBrowserNotInstalledPwa) return "attention";
    if (e?.runtimeKind === "web" && e.notificationPermission === "denied") return "attention";
    if (c.registrationState === "registered") return "connected";
    if (c.registrationState === "rejected" || c.registrationState === "error") return "attention";
    return "waiting";
  });

  const statusLabel = createMemo(() => {
    switch (statusTone()) {
      case "connected":
        return props.dict.notificationsStatusConnected;
      case "waiting":
        return props.dict.notificationsStatusWaiting;
      case "attention":
        return props.dict.notificationsStatusAttention;
      default:
        return props.dict.notificationsStatusPaused;
    }
  });

  const statusSubtitle = createMemo(() => {
    const c = client();
    const e = env();
    if (!c || !c.enabled) return null;
    if (e?.runtimeKind === "web" && e.iosBrowserNotInstalledPwa) {
      return props.dict.notificationsIosInstallTitle;
    }
    if (e?.runtimeKind === "web" && e.notificationPermission === "denied") {
      return props.dict.notificationsPermissionBlocked;
    }
    if (e?.runtimeKind === "web" && e.notificationPermission === "default" && e.webPushSupported) {
      return props.dict.notificationsPermissionNeededTitle;
    }
    if (c.registrationState === "registered") {
      return props.dict.notificationsChannelsCount(c.acceptedMailboxCount);
    }
    return null;
  });

  const webPushBlocked = createMemo(() => {
    const e = env();
    return Boolean(e && e.runtimeKind === "web" && e.notificationPermission === "denied");
  });

  const webPushPermissionNeeded = createMemo(() => {
    const e = env();
    const c = client();
    return Boolean(
      c?.enabled &&
        e &&
        e.runtimeKind === "web" &&
        e.webPushSupported &&
        !e.iosBrowserNotInstalledPwa &&
        e.notificationPermission === "default",
    );
  });

  const webPushUnsupported = createMemo(() => {
    const e = env();
    return Boolean(
      e && e.runtimeKind === "web" && !e.webPushSupported && !e.iosBrowserNotInstalledPwa,
    );
  });

  const iosInstallNeeded = createMemo(() => {
    const e = env();
    return Boolean(e && e.runtimeKind === "web" && e.iosBrowserNotInstalledPwa);
  });

  const persistedService = createMemo(() => normalizeRelayService(props.network));

  const parsedMaxChannels = createMemo<number | null>(() => {
    const trimmed = maxChannelsText().trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const val = Number(trimmed);
    if (!Number.isSafeInteger(val) || val < MIN_CHANNELS_CAP || val > MAX_CHANNELS_CAP) {
      return null;
    }
    return val;
  });

  const maxChannelsError = createMemo(() => {
    if (serviceMode() === "off") return null;
    return parsedMaxChannels() === null ? props.dict.notificationsServiceMaxChannelsError : null;
  });

  const serviceDraft = createMemo<RelayServiceConfig>(() => ({
    mode: serviceMode(),
    maxChannels:
      serviceMode() === "off"
        ? persistedService().maxChannels
        : (parsedMaxChannels() ?? persistedService().maxChannels),
    allowPreviewForwarding:
      serviceMode() === "off" ? persistedService().allowPreviewForwarding : forwardPreviews(),
    rules: serviceMode() === "off" ? persistedService().rules : rules(),
  }));

  const isServiceDirty = createMemo(() => {
    if (!relayServiceEqual(serviceDraft(), persistedService())) return true;
    if (serviceMode() !== "off") {
      if (maxChannelsText().trim() !== String(persistedService().maxChannels)) return true;
      if (ruleInput().trim().length > 0) return true;
    }
    return false;
  });

  createEffect(() => {
    const next = normalizeRelayService(props.network);
    if (lastSyncedService !== null && relayServiceEqual(next, lastSyncedService)) return;
    const wasClean =
      lastSyncedService === null || relayServiceEqual(untrack(serviceDraft), lastSyncedService);
    if (wasClean) {
      setServiceMode(next.mode);
      setMaxChannelsText(String(next.maxChannels));
      setForwardPreviews(next.allowPreviewForwarding);
      setRules([...next.rules]);
    }
    lastSyncedService = next;
  });

  async function runClientMutation(key: string, fn: () => Promise<void>): Promise<void> {
    if (busyAction() !== null) return;
    setBusyAction(key);
    setClientError(null);
    try {
      await fn();
    } catch (err) {
      setClientError(localizeError(err, props.locale, props.dict.notificationsUpdateError));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRefresh(): Promise<void> {
    if (syncing()) return;
    setSyncing(true);
    setClientError(null);
    try {
      await props.onRefresh();
    } catch (err) {
      setClientError(localizeError(err, props.locale, props.dict.notificationsUpdateError));
    } finally {
      setSyncing(false);
    }
  }

  function clearServiceFeedback(): void {
    setSavedNotice(false);
    setServiceError(null);
  }

  function handleAddRule(): void {
    setRuleError(null);
    const normalized = normalizeRuleInput(ruleInput());
    if (!normalized) {
      setRuleError(props.dict.notificationsServiceRulesErrorInvalid);
      return;
    }
    if (rules().includes(normalized)) {
      setRuleError(props.dict.notificationsServiceRulesErrorDuplicate);
      return;
    }
    if (rules().length >= MAX_RULES) {
      setRuleError(props.dict.notificationsServiceRulesErrorLimit);
      return;
    }
    setRules((prev) => [...prev, normalized]);
    setRuleInput("");
    clearServiceFeedback();
  }

  function handleRemoveRule(target: string): void {
    setRules((prev) => prev.filter((item) => item !== target));
    setRuleError(null);
    clearServiceFeedback();
  }

  function handleResetService(): void {
    const base = persistedService();
    setServiceMode(base.mode);
    setMaxChannelsText(String(base.maxChannels));
    setForwardPreviews(base.allowPreviewForwarding);
    setRules([...base.rules]);
    setRuleInput("");
    setRuleError(null);
    clearServiceFeedback();
  }

  async function handleSaveService(): Promise<void> {
    if (savingService()) return;
    clearServiceFeedback();
    if (maxChannelsError()) {
      setServiceError(maxChannelsError());
      return;
    }
    let nextRules = [...rules()];
    const pendingRule = ruleInput().trim();
    if (serviceMode() !== "off" && pendingRule.length > 0) {
      const normalized = normalizeRuleInput(pendingRule);
      if (!normalized) {
        setRuleError(props.dict.notificationsServiceRulesErrorInvalid);
        return;
      }
      if (!nextRules.includes(normalized)) {
        if (nextRules.length >= MAX_RULES) {
          setRuleError(props.dict.notificationsServiceRulesErrorLimit);
          return;
        }
        nextRules = [...nextRules, normalized];
      }
    }
    const maxCap =
      serviceMode() === "off"
        ? persistedService().maxChannels
        : (parsedMaxChannels() ?? DEFAULT_CHANNELS_CAP);
    const effectiveForwardPreviews =
      serviceMode() === "off" ? persistedService().allowPreviewForwarding : forwardPreviews();
    const effectiveRules = serviceMode() === "off" ? persistedService().rules : nextRules;

    setSavingService(true);
    try {
      await props.onSaveRelayService({
        pushAgentMode: serviceMode(),
        pushAgentMaxMailboxesPerClient: maxCap,
        pushAgentAllowPreviewForwarding: effectiveForwardPreviews,
        pushAgentAllowedRules: effectiveRules,
      });
      setRules(effectiveRules);
      setRuleInput("");
      setRuleError(null);
      setSavedNotice(true);
      if (savedTimer !== null) window.clearTimeout(savedTimer);
      savedTimer = window.setTimeout(() => {
        setSavedNotice(false);
        savedTimer = null;
      }, 2200);
    } catch (err) {
      setServiceError(localizeError(err, props.locale, props.dict.notificationsServiceSaveError));
    } finally {
      setSavingService(false);
    }
  }

  const serviceModeOptions = createMemo(() => [
    { value: "off" as const, label: props.dict.notificationsServiceModeOff },
    { value: "private" as const, label: props.dict.notificationsServiceModePrivate },
    { value: "public" as const, label: props.dict.notificationsServiceModePublic },
  ]);

  return (
    <section data-testid="settings-notifications-section" class="ns-anim-view space-y-5">
      {/* Compact Status Header */}
      <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-ui-border bg-ui-surface-low/60 px-4 py-3">
        <div class="flex min-w-0 flex-1 items-center gap-2.5">
          <span
            aria-hidden="true"
            class={cn(
              "h-2.5 w-2.5 shrink-0 rounded-full",
              statusTone() === "connected"
                ? "bg-ui-success"
                : statusTone() === "waiting"
                  ? "bg-ui-warning"
                  : statusTone() === "attention"
                    ? "bg-ui-error"
                    : "bg-ui-muted/45",
            )}
          />
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <span
                data-testid="notifications-status-label"
                class="text-[0.8438rem] font-semibold text-ui-ink"
              >
                {statusLabel()}
              </span>
              <Show when={statusSubtitle()}>
                {(sub) => (
                  <span class="text-[0.75rem] text-ui-muted truncate">{sub()}</span>
                )}
              </Show>
            </div>
          </div>
        </div>
        <NsButton
          size="sm"
          variant="outlined"
          data-testid="notifications-refresh-btn"
          disabled={syncing() || props.loading}
          onClick={() => void handleRefresh()}
        >
          <RefreshCwIcon size={13} class={syncing() ? "animate-spin" : undefined} />
          <span>
            {syncing()
              ? props.dict.notificationsRefreshingAction
              : props.dict.notificationsRefreshAction}
          </span>
        </NsButton>
      </div>

      {/* iOS Safari Add to Home Screen Guidance */}
      <Show when={iosInstallNeeded()}>
        <div
          data-testid="notifications-ios-install-card"
          class="rounded-2xl border border-ui-warning/40 bg-ui-warning-container/65 p-4 text-ui-on-warning-container space-y-2.5"
        >
          <div class="flex items-start gap-2.5">
            <AlertTriangleIcon size={16} class="mt-0.5 shrink-0" />
            <div class="min-w-0 space-y-1">
              <div class="text-[0.8438rem] font-semibold">
                {props.dict.notificationsIosInstallTitle}
              </div>
              <p class="m-0 text-[0.75rem] leading-relaxed opacity-90">
                {props.dict.notificationsIosInstallBody}
              </p>
            </div>
          </div>
          <ol class="m-0 list-decimal space-y-1 pl-9 text-[0.75rem] leading-relaxed">
            <li>{props.dict.notificationsIosInstallStep1}</li>
            <li>{props.dict.notificationsIosInstallStep2}</li>
            <li>{props.dict.notificationsIosInstallStep3}</li>
          </ol>
        </div>
      </Show>

      {/* Device Notifications Controls */}
      <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
        {/* Enable Background Notifications */}
        <div class="space-y-2 px-4 py-3.5">
          <NsSwitch
            class="flex w-full items-start justify-between gap-4"
            checked={Boolean(client()?.enabled)}
            disabled={
              props.loading ||
              busyAction() !== null ||
              iosInstallNeeded() ||
              webPushUnsupported()
            }
            onChange={(checked) => {
              void runClientMutation("toggle-enabled", () =>
                props.onUpdatePushPreferences({ enabled: checked }),
              );
            }}
            label={props.dict.notificationsEnabledLabel}
            description={props.dict.notificationsEnabledHint}
            data-testid="notifications-enabled-switch"
          />
          <Show when={webPushPermissionNeeded()}>
            <div
              data-testid="notifications-permission-needed-banner"
              class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-ui-primary/25 bg-ui-primary-container/45 px-3.5 py-2.5 text-ui-on-primary-container"
            >
              <div class="min-w-0 flex-1 space-y-0.5">
                <div class="text-[0.7813rem] font-semibold">
                  {props.dict.notificationsPermissionNeededTitle}
                </div>
                <p class="m-0 text-[0.7188rem] leading-relaxed opacity-90">
                  {props.dict.notificationsPermissionNeededBody}
                </p>
              </div>
              <NsButton
                size="sm"
                variant="primary"
                data-testid="notifications-allow-browser-btn"
                disabled={props.loading || busyAction() !== null}
                onClick={() => {
                  void runClientMutation("allow-browser-permission", () =>
                    props.onUpdatePushPreferences({ enabled: true }),
                  );
                }}
              >
                {props.dict.notificationsPermissionNeededAction}
              </NsButton>
            </div>
          </Show>
          <Show when={webPushBlocked()}>
            <div
              data-testid="notifications-permission-blocked-note"
              class="flex items-start gap-2 rounded-xl border border-ui-warning/35 bg-ui-warning-container/60 px-3 py-2 text-[0.75rem] leading-relaxed text-ui-on-warning-container"
            >
              <AlertTriangleIcon size={14} class="mt-0.5 shrink-0" />
              <span>{props.dict.notificationsPermissionBlocked}</span>
            </div>
          </Show>
          <Show when={webPushUnsupported()}>
            <p class="m-0 text-[0.75rem] leading-relaxed text-ui-muted">
              {props.dict.notificationsUnsupportedBrowser}
            </p>
          </Show>
        </div>

        {/* Message Previews */}
        <div class="px-4 py-3.5">
          <NsSwitch
            class="flex w-full items-start justify-between gap-4"
            checked={Boolean(client()?.previewEnabled)}
            disabled={
              props.loading ||
              busyAction() !== null ||
              !client()?.enabled
            }
            onChange={(checked) => {
              void runClientMutation("toggle-preview", () =>
                props.onUpdatePushPreferences({ previewEnabled: checked }),
              );
            }}
            label={props.dict.notificationsPreviewLabel}
            description={props.dict.notificationsPreviewHint}
            data-testid="notifications-preview-switch"
          />
        </div>

        {/* Notification Relay Picker */}
        <div
          data-testid="notifications-relay-row"
          class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
        >
          <div class="min-w-0 flex-1 space-y-1">
            <div class="text-[0.8125rem] font-medium text-ui-ink">
              {props.dict.notificationsRelayTitle}
            </div>
            <Show
              when={client()?.isCustomAgent}
              fallback={
                <div class="flex items-center gap-1.5 text-[0.75rem] text-ui-muted">
                  <GlobeIcon size={13} class="shrink-0" />
                  <span class="truncate">
                    {(client()?.directoryAgentsCount ?? 0) > 0
                      ? props.dict.notificationsRelayAutomaticCount(
                          client()!.directoryAgentsCount,
                        )
                      : props.dict.notificationsRelayAutomatic}
                  </span>
                </div>
              }
            >
              <div class="flex flex-wrap items-center gap-1.5 text-[0.75rem]">
                <ServerIcon size={13} class="shrink-0 text-ui-primary" />
                <span class="font-medium text-ui-ink truncate">
                  {client()?.activeAgentLabel || props.dict.notificationsRelayCustomFallback}
                </span>
                <span class="rounded-full bg-ui-primary-container/75 px-2 py-0.5 text-[0.6563rem] font-medium text-ui-on-primary-container">
                  {client()?.customAgentHasToken
                    ? props.dict.notificationsRelayPrivateBadge
                    : props.dict.notificationsRelayPublicBadge}
                </span>
                <Show when={client()?.activeAgentEndpointHex}>
                  {(ep) => (
                    <span class="font-mono text-[0.6875rem] text-ui-muted">
                      {shortHex(ep())}
                    </span>
                  )}
                </Show>
              </div>
            </Show>
          </div>
          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <NsButton
              size="sm"
              variant="tonal"
              data-testid="notifications-custom-relay-btn"
              disabled={busyAction() !== null}
              onClick={() => void props.onOpenCustomRelayModal()}
            >
              <LockIcon size={13} />
              <span>
                {client()?.isCustomAgent
                  ? props.dict.notificationsRelayChangeCustomAction
                  : props.dict.notificationsRelayUseCustomAction}
              </span>
            </NsButton>
          </div>
        </div>

        {/* Optional Personal Space on public relays toggle when using Automatic */}
        <Show when={!client()?.isCustomAgent && Boolean(client()?.enabled)}>
          <div class="px-4 py-3.5">
            <NsSwitch
              class="flex w-full items-start justify-between gap-4"
              checked={Boolean(client()?.includePersonalOnThirdParty)}
              disabled={props.loading || busyAction() !== null}
              onChange={(checked) => {
                void runClientMutation("toggle-personal-public", () =>
                  props.onUpdatePushPreferences({ includePersonalOnThirdParty: checked }),
                );
              }}
              label={props.dict.notificationsPersonalPublicLabel}
              description={props.dict.notificationsPersonalPublicHint}
              data-testid="notifications-personal-public-switch"
            />
          </div>
        </Show>
      </div>

      {/* Client Error Banner */}
      <Show when={clientError()}>
        {(err) => (
          <div
            data-testid="notifications-error-banner"
            class="rounded-xl border border-ui-error/30 bg-ui-error-container/55 px-3.5 py-2.5 text-[0.7813rem] text-ui-error"
          >
            {err()}
          </div>
        )}
      </Show>

      {/* Per-Space Alert Toggles (Muted Spaces) */}
      <div class="space-y-2.5">
        <div class="space-y-0.5 px-0.5">
          <h3 class="text-[0.8438rem] font-semibold text-ui-ink">
            {props.dict.notificationsMutedSpacesTitle}
          </h3>
          <p class="m-0 text-[0.75rem] text-ui-muted">
            {props.dict.notificationsMutedSpacesHint}
          </p>
        </div>

        <Show
          when={props.spaces.length > 0}
          fallback={
            <div class="rounded-2xl border border-ui-border bg-ui-surface-low/40 px-4 py-5 text-center text-xs text-ui-muted">
              {props.dict.notificationsMutedSpacesEmpty}
            </div>
          }
        >
          <div
            data-testid="notifications-spaces-list"
            class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50"
          >
            <For each={props.spaces}>
              {(sp) => {
                const domainKey = () => (sp.domainHex || sp.spaceHex).trim().toLowerCase();
                const isMuted = () => mutedSet().has(domainKey());
                return (
                  <div
                    data-testid={`notifications-space-row-${sp.spaceHex.slice(0, 8)}`}
                    class="flex items-center justify-between gap-3 px-4 py-3"
                  >
                    <div class="flex min-w-0 flex-1 items-center gap-2.5">
                      <span
                        class={cn(
                          "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg",
                          isMuted()
                            ? "bg-ui-surface-high text-ui-muted"
                            : "bg-ui-primary-container/65 text-ui-on-primary-container",
                        )}
                      >
                        <Show when={isMuted()} fallback={<Volume2Icon size={14} />}>
                          <VolumeXIcon size={14} />
                        </Show>
                      </span>
                      <div class="min-w-0 flex-1">
                        <div class="truncate text-[0.8125rem] font-semibold text-ui-ink">
                          {sp.name}
                        </div>
                        <div class="mt-0.5 flex items-center gap-1.5 text-[0.6875rem] text-ui-muted">
                          <Show when={sp.isPersonal} fallback={<UsersIcon size={10} />}>
                            <UserIcon size={10} />
                          </Show>
                          <span>
                            {sp.isPersonal ? props.dict.personalBadge : props.dict.sharedBadge}
                          </span>
                          <span>·</span>
                          <span>
                            {isMuted()
                              ? props.dict.notificationsSpaceMutedBadge
                              : props.dict.notificationsSpaceActiveBadge}
                          </span>
                        </div>
                      </div>
                    </div>

                    <NsSwitch
                      checked={!isMuted()}
                      disabled={props.loading || busyAction() !== null}
                      aria-label={props.dict.notificationsMuteToggleLabel(sp.name)}
                      data-testid={`notifications-space-switch-${sp.spaceHex.slice(0, 8)}`}
                      onChange={(alertsEnabled) => {
                        const dom = domainKey();
                        if (!/^[0-9a-f]{64}$/.test(dom)) return;
                        void runClientMutation(`mute-${dom}`, () =>
                          props.onSetMutedDomain(dom, !alertsEnabled),
                        );
                      }}
                    />
                  </div>
                );
              }}
            </For>
          </div>
        </Show>
      </div>

      {/* Desktop-Only Node Notification Relay Service (STRICTLY HIDDEN on Web and Mobile) */}
      <Show when={showDesktopService()}>
        <div
          data-testid="notifications-desktop-service-card"
          class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50"
        >
          {/* Header & Mode Selector */}
          <div class="space-y-3.5 px-4 py-4">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div class="min-w-0 space-y-0.5">
                <h3 class="text-[0.8438rem] font-semibold text-ui-ink">
                  {props.dict.notificationsServiceTitle}
                </h3>
                <p class="m-0 text-[0.75rem] leading-relaxed text-ui-muted">
                  {props.dict.notificationsServiceHint}
                </p>
              </div>
              <div class="shrink-0">
                <SegmentedControl
                  role="radiogroup"
                  aria-label={props.dict.notificationsServiceModeLabel}
                  options={serviceModeOptions()}
                  value={serviceMode()}
                  onChange={(nextMode) => {
                    setServiceMode(nextMode);
                    clearServiceFeedback();
                  }}
                />
              </div>
            </div>

            <Show when={props.agentStatus && props.agentStatus.mode !== "off" ? props.agentStatus : null}>
              {(st) => (
                <div class="flex flex-wrap items-center gap-2 text-[0.7188rem] text-ui-muted tabular-nums">
                  <span class="rounded-full bg-ui-surface-high px-2.5 py-0.5 font-medium text-ui-ink">
                    {props.dict.notificationsServiceStatsClients(st().activeRegistrations)}
                  </span>
                  <span class="rounded-full bg-ui-surface-high px-2.5 py-0.5">
                    {props.dict.notificationsServiceStatsChannels(st().activeWatchedMailboxes)}
                  </span>
                  <span class="rounded-full bg-ui-surface-high px-2.5 py-0.5">
                    {props.dict.notificationsServiceStatsDelivered(st().deliveredCount)}
                  </span>
                </div>
              )}
            </Show>
          </div>

          <Show when={serviceMode() !== "off"}>
            {/* Public Address Share Row (when Public URI is available) */}
            <Show when={props.agentStatus?.publicUri}>
              {(pubUri) => (
                <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                  <div class="min-w-0 flex-1 space-y-0.5">
                    <div class="text-[0.8125rem] font-medium text-ui-ink">
                      {props.dict.notificationsServicePublicAddressTitle}
                    </div>
                    <p class="m-0 text-[0.75rem] text-ui-muted">
                      {props.dict.notificationsServicePublicAddressHint}
                    </p>
                  </div>
                  <NsButton
                    size="sm"
                    variant="outlined"
                    data-testid="notifications-copy-public-uri-btn"
                    onClick={() => props.onCopy("push-public-uri", pubUri())}
                  >
                    <Show
                      when={props.copiedKey === "push-public-uri"}
                      fallback={<CopyIcon size={13} />}
                    >
                      <CheckIcon size={13} />
                    </Show>
                    <span>
                      {props.copiedKey === "push-public-uri"
                        ? props.dict.copied
                        : props.dict.notificationsServiceCopyAddressAction}
                    </span>
                  </NsButton>
                </div>
              )}
            </Show>

            {/* Private Invite Row */}
            <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
              <div class="min-w-0 flex-1 space-y-0.5">
                <div class="text-[0.8125rem] font-medium text-ui-ink">
                  {props.dict.notificationsServicePrivateInviteTitle}
                </div>
                <p class="m-0 text-[0.75rem] text-ui-muted">
                  {props.dict.notificationsServicePrivateInviteHint}
                </p>
              </div>
              <NsButton
                size="sm"
                variant="tonal"
                data-testid="notifications-issue-invite-btn"
                onClick={() => void props.onOpenIssueInviteModal()}
              >
                <LockIcon size={13} />
                <span>{props.dict.notificationsServiceCreateInviteAction}</span>
              </NsButton>
            </div>

            {/* Max Watched Channels Cap */}
            <div class="space-y-2 px-4 py-3.5">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <label
                  for="notifications-max-channels-input"
                  class="text-[0.8125rem] font-medium text-ui-ink"
                >
                  {props.dict.notificationsServiceMaxChannelsLabel}
                </label>
                <span class="rounded-full bg-ui-surface-high px-2.5 py-0.5 font-mono text-[0.75rem] font-semibold text-ui-ink tabular-nums">
                  {parsedMaxChannels() ?? "—"}
                </span>
              </div>

              <div class="flex flex-wrap items-center gap-2">
                <input
                  id="notifications-max-channels-input"
                  type="text"
                  inputmode="numeric"
                  autocomplete="off"
                  spellcheck={false}
                  data-testid="notifications-max-channels-input"
                  value={maxChannelsText()}
                  onInput={(e) => {
                    setMaxChannelsText(e.currentTarget.value);
                    clearServiceFeedback();
                  }}
                  class="w-28 rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.8125rem] text-ui-ink tabular-nums focus:border-ui-primary focus:outline-none"
                />
                <div class="flex flex-wrap items-center gap-1.5">
                  <For each={CHANNELS_CAP_PRESETS}>
                    {(preset) => {
                      const active = () => parsedMaxChannels() === preset;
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
                            setMaxChannelsText(String(preset));
                            clearServiceFeedback();
                          }}
                        >
                          {preset}
                        </button>
                      );
                    }}
                  </For>
                </div>
              </div>
              <Show when={maxChannelsError()}>
                {(err) => <p class="m-0 text-[0.75rem] text-ui-error">{err()}</p>}
              </Show>
              <p class="m-0 text-[0.72rem] leading-relaxed text-ui-muted">
                {props.dict.notificationsServiceMaxChannelsHint}
              </p>
            </div>

            {/* Forward Previews Toggle */}
            <div class="px-4 py-3.5">
              <NsSwitch
                class="flex w-full items-start justify-between gap-4"
                checked={forwardPreviews()}
                onChange={(checked) => {
                  setForwardPreviews(checked);
                  clearServiceFeedback();
                }}
                label={props.dict.notificationsServiceForwardPreviewsLabel}
                description={props.dict.notificationsServiceForwardPreviewsHint}
                data-testid="notifications-forward-previews-switch"
              />
            </div>

            {/* Allowed Push Service Rules Editor */}
            <div class="px-4 py-3">
              <NsCollapsible open={rulesOpen()} onOpenChange={setRulesOpen}>
                <NsCollapsibleTrigger
                  data-testid="notifications-rules-trigger"
                  class="justify-between rounded-lg py-1 text-[0.8125rem] font-medium text-ui-ink hover:text-ui-primary"
                >
                  <span class="inline-flex items-center gap-2">
                    <SlidersIcon size={14} class="text-ui-muted" />
                    <span>{props.dict.notificationsServiceRulesTitle}</span>
                    <span class="rounded-full bg-ui-surface-high px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted tabular-nums">
                      {rules().length}
                    </span>
                  </span>
                  <ChevronDownIcon
                    size={15}
                    class={cn(
                      "shrink-0 text-ui-muted transition-transform duration-150",
                      rulesOpen() && "rotate-180",
                    )}
                  />
                </NsCollapsibleTrigger>
                <NsCollapsibleContent>
                  <div class="space-y-3 pt-3">
                    <p class="m-0 text-[0.75rem] leading-relaxed text-ui-muted">
                      {props.dict.notificationsServiceRulesHint}
                    </p>
                    <div class="flex items-center gap-2">
                      <input
                        type="text"
                        data-testid="notifications-rule-input"
                        autocomplete="off"
                        spellcheck={false}
                        value={ruleInput()}
                        placeholder={props.dict.notificationsServiceRulesPlaceholder}
                        onInput={(e) => {
                          setRuleInput(e.currentTarget.value);
                          if (ruleError()) setRuleError(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            handleAddRule();
                          }
                        }}
                        class="min-w-0 flex-1 rounded-ui-control border border-ui-border bg-ui-surface px-3 py-1.5 font-mono text-[0.7813rem] text-ui-ink placeholder:text-ui-muted/65 focus:border-ui-primary focus:outline-none"
                      />
                      <NsButton
                        type="button"
                        size="sm"
                        variant="tonal"
                        data-testid="notifications-rule-add-btn"
                        disabled={rules().length >= MAX_RULES}
                        onClick={handleAddRule}
                      >
                        <PlusIcon size={14} />
                        <span>{props.dict.notificationsServiceRulesAddAction}</span>
                      </NsButton>
                    </div>
                    <Show when={ruleError()}>
                      {(err) => <p class="m-0 text-[0.75rem] text-ui-error">{err()}</p>}
                    </Show>
                    <Show
                      when={rules().length > 0}
                      fallback={
                        <div class="rounded-xl border border-dashed border-ui-border/80 bg-ui-surface/40 px-3.5 py-2.5 text-center text-[0.75rem] text-ui-muted">
                          {props.dict.notificationsServiceRulesEmpty}
                        </div>
                      }
                    >
                      <div class="divide-y divide-ui-border/60 overflow-hidden rounded-xl border border-ui-border bg-ui-surface/65">
                        <For each={rules()}>
                          {(rule, idx) => (
                            <div class="flex items-center justify-between gap-2.5 px-3 py-2">
                              <span class="min-w-0 break-all font-mono text-[0.7813rem] text-ui-ink select-text">
                                {rule}
                              </span>
                              <NsButton
                                size="sm"
                                variant="text"
                                data-testid={`notifications-rule-remove-${idx()}`}
                                aria-label={`${props.dict.notificationsServiceRulesRemoveLabel}: ${rule}`}
                                class="!shrink-0 !px-2 !text-ui-muted hover:!bg-ui-error-container/60 hover:!text-ui-error"
                                onClick={() => handleRemoveRule(rule)}
                              >
                                <TrashIcon size={13} />
                              </NsButton>
                            </div>
                          )}
                        </For>
                      </div>
                    </Show>
                  </div>
                </NsCollapsibleContent>
              </NsCollapsible>
            </div>
          </Show>

          {/* Service Save Footer */}
          <Show when={isServiceDirty() || savedNotice() || serviceError()}>
            <div class="space-y-2.5 px-4 py-3">
              <Show when={serviceError()}>
                {(err) => (
                  <div class="rounded-xl border border-ui-error/30 bg-ui-error-container/55 px-3 py-2 text-[0.75rem] text-ui-error">
                    {err()}
                  </div>
                )}
              </Show>
              <div class="flex flex-wrap items-center justify-between gap-3">
                <div class="text-[0.75rem]">
                  <Show
                    when={savedNotice()}
                    fallback={
                      <Show when={isServiceDirty()}>
                        <span class="font-medium text-ui-primary">
                          {props.dict.notificationsServiceUnsavedStatus}
                        </span>
                      </Show>
                    }
                  >
                    <span
                      data-testid="notifications-service-saved-badge"
                      class="inline-flex items-center gap-1 font-medium text-ui-success"
                    >
                      <CheckIcon size={14} />
                      <span>{props.dict.notificationsServiceSavedStatus}</span>
                    </span>
                  </Show>
                </div>
                <div class="flex shrink-0 items-center gap-2">
                  <Show when={isServiceDirty()}>
                    <NsButton
                      size="sm"
                      variant="outlined"
                      disabled={savingService()}
                      onClick={handleResetService}
                    >
                      {props.dict.networkResetAction}
                    </NsButton>
                  </Show>
                  <NsButton
                    size="sm"
                    variant="primary"
                    data-testid="notifications-service-save-btn"
                    disabled={!isServiceDirty() || savingService()}
                    onClick={() => void handleSaveService()}
                  >
                    {savingService()
                      ? props.dict.notificationsServiceSavingAction
                      : props.dict.notificationsServiceSaveAction}
                  </NsButton>
                </div>
              </div>
            </div>
          </Show>
        </div>
      </Show>
    </section>
  );
}
