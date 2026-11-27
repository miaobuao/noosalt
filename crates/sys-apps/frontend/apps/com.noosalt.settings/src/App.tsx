import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  getNoosalt,
  type HostLocalePref,
  type HostSecurityAction,
  type HostSettingsState,
  type HostThemeMode,
  type SpaceStatusSummary,
} from "@noosalt/sdk";
import { useLocale } from "@noosalt/sdk-solid";
import {
  CheckIcon,
  CopyIcon,
  HardDriveIcon,
  LockIcon,
  NsButton,
  PlusIcon,
  ShieldPlusIcon,
  SlidersIcon,
  UserIcon,
  UsersIcon,
  cn,
} from "@noosalt/ui";
import { getSettingsDict } from "./locales";

type SectionId = "appearance" | "account" | "devices" | "spaces" | "storage";

function shortHex(hex: string): string {
  if (hex.length <= 16) return hex;
  return `${hex.slice(0, 8)}…${hex.slice(-6)}`;
}

function groupHex(hex: string): string {
  return hex.replace(/(.{8})(?=.)/g, "$1 ");
}

function monogram(label: string | null, fallbackHex: string | null): string {
  const trimmed = label?.trim() ?? "";
  if (trimmed.length > 0) return trimmed.slice(0, 1).toUpperCase();
  if (fallbackHex && fallbackHex.length > 0) return fallbackHex.slice(0, 2).toUpperCase();
  return "N";
}

export function App() {
  const api = getNoosalt();
  const locale = useLocale();
  const dict = createMemo(() => getSettingsDict(locale()));

  const [section, setSection] = createSignal<SectionId>("appearance");
  const [state, setState] = createSignal<HostSettingsState | null>(null);
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [copiedKey, setCopiedKey] = createSignal<string | null>(null);
  let copyResetTimer: number | null = null;
  let refreshSeq = 0;

  async function refreshState(refreshDevices = false): Promise<void> {
    const seq = ++refreshSeq;
    try {
      const [nextState, nextSpaces] = await Promise.all([
        api.host.getSettingsState({ refreshDevices }),
        api.spaces.list().catch(() => spaces()),
      ]);
      if (seq !== refreshSeq) return;
      setState(nextState);
      setSpaces(nextSpaces);
    } catch {
      // Keep cached settings snapshot on transient failure.
    }
  }

  async function updatePrefs(patch: {
    themeMode?: HostThemeMode;
    locale?: HostLocalePref;
  }): Promise<void> {
    try {
      const res = await api.host.updatePreferences(patch);
      setState((prev) =>
        prev ? { ...prev, themeMode: res.themeMode, locale: res.locale } : prev,
      );
    } catch {
      // Ignore transient write failures.
    }
  }

  async function invokeSecurityAction(action: HostSecurityAction): Promise<void> {
    try {
      await api.host.openSecurityAction(action);
      await refreshState(action === "devices_pairing");
    } catch {
      // Host modal handles its own errors.
    }
  }

  async function copyValue(key: string, value: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      if (copyResetTimer !== null) window.clearTimeout(copyResetTimer);
      copyResetTimer = window.setTimeout(() => {
        setCopiedKey(null);
        copyResetTimer = null;
      }, 1500);
    } catch {
      // Clipboard may be restricted in headless contexts.
    }
  }

  onMount(() => {
    const offHost = api.onHostUpdate(() => {
      void refreshState(false);
    });
    const offSpace = api.onSpaceChange(() => {
      void refreshState(false);
    });
    const offSpaces = api.spaces.subscribe((next) => {
      setSpaces(next);
    });
    const onFocus = () => {
      void refreshState(false);
    };
    window.addEventListener("focus", onFocus);

    onCleanup(() => {
      offHost();
      offSpace();
      offSpaces();
      window.removeEventListener("focus", onFocus);
      if (copyResetTimer !== null) window.clearTimeout(copyResetTimer);
    });

    void api.ready().then(() => refreshState(true));
  });

  const navItems = createMemo<Array<{ id: SectionId; label: string; badge?: number }>>(() => [
    { id: "appearance", label: dict().navAppearance },
    { id: "account", label: dict().navAccount },
    {
      id: "devices",
      label: dict().navDevices,
      badge: state()?.pendingPairingsCount ?? 0,
    },
    { id: "spaces", label: dict().navSpaces },
    { id: "storage", label: dict().navStorage },
  ]);

  const connectionLabel = createMemo(() => {
    const s = state();
    if (!s) return dict().offlineStatus;
    if (s.syncing) return dict().syncingStatus;
    return s.online ? dict().onlineStatus : dict().offlineStatus;
  });

  function renderThemePreview(mode: HostThemeMode) {
    const lightThumb = (
      <div class="flex h-14 w-full gap-1 bg-[#eeeff7] p-1.5">
        <div class="w-4 rounded bg-[#e2e5f1] p-1">
          <div class="mb-1 h-1.5 w-1.5 rounded-full bg-[#3145d2]/50" />
          <div class="h-1 w-full rounded bg-[#c5cae0]" />
        </div>
        <div class="flex flex-1 flex-col rounded bg-white p-1.5">
          <div class="mb-1 h-1 w-6 rounded bg-[#d5d9e8]" />
          <div class="h-3.5 w-full rounded bg-[#f1f3fa]" />
          <div class="mt-auto ml-auto h-1.5 w-4 rounded-full bg-[#3145d2]" />
        </div>
      </div>
    );
    const darkThumb = (
      <div class="flex h-14 w-full gap-1 bg-[#14151c] p-1.5">
        <div class="w-4 rounded bg-[#1d1f2b] p-1">
          <div class="mb-1 h-1.5 w-1.5 rounded-full bg-[#759bff]/60" />
          <div class="h-1 w-full rounded bg-[#34384c]" />
        </div>
        <div class="flex flex-1 flex-col rounded bg-[#232533] p-1.5">
          <div class="mb-1 h-1 w-6 rounded bg-[#3b3f56]" />
          <div class="h-3.5 w-full rounded bg-[#181924]" />
          <div class="mt-auto ml-auto h-1.5 w-4 rounded-full bg-[#759bff]" />
        </div>
      </div>
    );
    if (mode === "light") return lightThumb;
    if (mode === "dark") return darkThumb;
    return (
      <div class="grid h-14 w-full grid-cols-2 overflow-hidden">
        <div class="overflow-hidden">{lightThumb}</div>
        <div class="overflow-hidden">{darkThumb}</div>
      </div>
    );
  }

  return (
    <div
      data-testid="settings-app-root"
      class="flex h-full w-full flex-row overflow-hidden bg-ns-surface text-ns-ink max-[640px]:flex-col"
    >
      {/* Navigation Rail (left sidebar on desktop, scrollable pill strip on narrow/mobile) */}
      <aside class="flex w-[clamp(168px,24vw,212px)] shrink-0 flex-col border-r border-ns-border bg-ns-surface-low/80 p-3 max-[640px]:w-full max-[640px]:border-r-0 max-[640px]:border-b max-[640px]:px-3 max-[640px]:py-2.5">
        <div class="mb-3 flex items-center gap-2 px-2 max-[640px]:mb-2 max-[640px]:px-0">
          <SlidersIcon size={17} class="text-ns-primary" />
          <h1 class="text-[15px] font-semibold tracking-tight text-ns-ink">
            {dict().title}
          </h1>
        </div>
        <nav
          aria-label={dict().title}
          class="flex flex-col gap-1 max-[640px]:flex-row max-[640px]:overflow-x-auto max-[640px]:pb-0.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
        >
          <For each={navItems()}>
            {(item) => {
              const active = () => section() === item.id;
              return (
                <button
                  type="button"
                  data-testid={`settings-nav-${item.id}`}
                  class={cn(
                    "flex shrink-0 cursor-pointer items-center justify-between gap-2 rounded-xl px-3 py-2 text-left text-[13px] font-medium transition-colors max-[640px]:rounded-full max-[640px]:px-3 max-[640px]:py-1.5 max-[640px]:text-[12px]",
                    active()
                      ? "bg-ns-secondary-container text-ns-on-secondary-container"
                      : "text-ns-muted hover:bg-ns-surface-high/70 hover:text-ns-ink",
                  )}
                  onClick={() => {
                    setSection(item.id);
                    if (item.id === "devices") {
                      void refreshState(true);
                    }
                  }}
                >
                  <span class="truncate">{item.label}</span>
                  <Show when={(item.badge ?? 0) > 0}>
                    <span class="flex h-4 min-w-4 items-center justify-center rounded-full bg-ns-primary px-1 text-[10px] font-bold text-ns-on-primary">
                      {item.badge}
                    </span>
                  </Show>
                </button>
              );
            }}
          </For>
        </nav>

        <Show when={state()}>
          {(s) => (
            <div class="mt-auto flex items-center gap-2.5 border-t border-ns-border/70 pt-3 max-[640px]:hidden">
              <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-ns-primary-container text-xs font-bold text-ns-on-primary-container">
                {monogram(s().accountLabel, s().userHex)}
              </div>
              <div class="min-w-0 flex-1">
                <div class="truncate text-[12.5px] font-semibold text-ns-ink">
                  {s().accountLabel?.trim() ||
                    (s().userHex ? shortHex(s().userHex!) : dict().unnamedAccount)}
                </div>
                <div class="truncate text-[11px] text-ns-muted">
                  {connectionLabel()}
                </div>
              </div>
            </div>
          )}
        </Show>
      </aside>

      {/* Main Content */}
      <main class="min-h-0 min-w-0 flex-1 overflow-y-auto px-6 py-5 max-[640px]:px-4 max-[640px]:py-4">
        <div class="mx-auto max-w-[560px] space-y-5">
          <Show
            when={state()}
            fallback={
              <div class="py-12 text-center text-xs text-ns-muted">
                {dict().loading}
              </div>
            }
          >
            {(s) => (
              <>
                {/* 1. Appearance & Language */}
                <Show when={section() === "appearance"}>
                  <section class="space-y-5">
                    <div class="space-y-2.5">
                      <h2 class="text-[12px] font-semibold tracking-wide text-ns-muted uppercase">
                        {dict().themeLabel}
                      </h2>
                      <div class="grid grid-cols-1 gap-2.5 min-[300px]:grid-cols-3">
                        {(
                          [
                            { id: "system" as const, label: dict().themeSystem },
                            { id: "light" as const, label: dict().themeLight },
                            { id: "dark" as const, label: dict().themeDark },
                          ] as const
                        ).map((opt) => {
                          const selected = () => s().themeMode === opt.id;
                          return (
                            <button
                              type="button"
                              data-testid={`theme-option-${opt.id}`}
                              aria-pressed={selected()}
                              class={cn(
                                "flex cursor-pointer flex-col overflow-hidden rounded-2xl border p-2 text-left transition-all",
                                selected()
                                  ? "border-ns-primary bg-ns-primary-container/25 ring-1 ring-ns-primary"
                                  : "border-ns-border bg-ns-surface-low/60 hover:bg-ns-surface-high/60",
                              )}
                              onClick={() => void updatePrefs({ themeMode: opt.id })}
                            >
                              <div class="overflow-hidden rounded-lg border border-ns-border/60">
                                {renderThemePreview(opt.id)}
                              </div>
                              <div class="mt-2 flex items-center justify-center gap-1 text-[12.5px] font-medium">
                                <Show when={selected()}>
                                  <CheckIcon size={13} class="text-ns-primary" />
                                </Show>
                                <span
                                  class={
                                    selected() ? "font-semibold text-ns-primary" : "text-ns-ink"
                                  }
                                >
                                  {opt.label}
                                </span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div class="space-y-2.5">
                      <h2 class="text-[12px] font-semibold tracking-wide text-ns-muted uppercase">
                        {dict().languageLabel}
                      </h2>
                      <div class="divide-y divide-ns-border/60 overflow-hidden rounded-2xl border border-ns-border bg-ns-surface-low/50">
                        {(
                          [
                            { id: "system" as const, label: dict().languageSystem },
                            { id: "en_US" as const, label: dict().languageEnglish },
                            { id: "zh_CN" as const, label: dict().languageChinese },
                          ] as const
                        ).map((opt) => {
                          const selected = () => s().locale === opt.id;
                          return (
                            <button
                              type="button"
                              data-testid={`language-option-${opt.id}`}
                              aria-pressed={selected()}
                              class="flex w-full cursor-pointer items-center justify-between px-4 py-3 text-left text-[13.5px] transition-colors hover:bg-ns-surface-high/60"
                              onClick={() => void updatePrefs({ locale: opt.id })}
                            >
                              <span
                                class={
                                  selected()
                                    ? "font-semibold text-ns-primary"
                                    : "font-medium text-ns-ink"
                                }
                              >
                                {opt.label}
                              </span>
                              <Show when={selected()}>
                                <CheckIcon size={16} class="text-ns-primary" />
                              </Show>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  </section>
                </Show>

                {/* 2. Account */}
                <Show when={section() === "account"}>
                  <section class="space-y-4">
                    <div class="flex items-center gap-4 rounded-2xl border border-ns-border bg-ns-surface-low/60 p-4">
                      <div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-ns-primary-container text-base font-bold text-ns-on-primary-container">
                        {monogram(s().accountLabel, s().userHex)}
                      </div>
                      <div class="min-w-0 flex-1">
                        <div class="flex items-center gap-2">
                          <span class="truncate text-[16px] font-semibold text-ns-ink">
                            {s().accountLabel?.trim() || dict().unnamedAccount}
                          </span>
                          <NsButton
                            size="sm"
                            variant="text"
                            data-testid="settings-rename-account-btn"
                            onClick={() => void invokeSecurityAction("rename_account")}
                          >
                            {dict().renameAccount}
                          </NsButton>
                        </div>
                        <div class="text-xs font-medium text-ns-muted">
                          {connectionLabel()}
                        </div>
                      </div>
                    </div>

                    <div class="divide-y divide-ns-border/60 rounded-2xl border border-ns-border bg-ns-surface-low/50">
                      <Show when={s().userHex}>
                        {(hex) => (
                          <div class="flex items-start justify-between gap-3 px-4 py-3.5">
                            <div class="min-w-0 flex-1">
                              <div class="text-[11.5px] font-semibold text-ns-muted">
                                {dict().identityIdLabel}
                              </div>
                              <div class="mt-1 break-all font-mono text-[12px] text-ns-ink select-text">
                                {groupHex(hex())}
                              </div>
                            </div>
                            <NsButton
                              size="sm"
                              variant="tonal"
                              onClick={() => void copyValue("userHex", hex())}
                            >
                              <Show
                                when={copiedKey() === "userHex"}
                                fallback={<CopyIcon size={13} />}
                              >
                                <CheckIcon size={13} />
                              </Show>
                              <span>
                                {copiedKey() === "userHex" ? dict().copied : dict().copy}
                              </span>
                            </NsButton>
                          </div>
                        )}
                      </Show>

                      <div class="flex items-center justify-between gap-3 px-4 py-3">
                        <div class="flex items-center gap-2.5 text-[13.5px] font-medium text-ns-ink">
                          <UserIcon size={16} class="text-ns-muted" />
                          <span>{dict().localAccountsCount(s().localAccountCount)}</span>
                        </div>
                        <NsButton
                          size="sm"
                          variant="tonal"
                          data-testid="settings-switch-account-btn"
                          onClick={() => void invokeSecurityAction("accounts")}
                        >
                          {dict().switchAccount}
                        </NsButton>
                      </div>
                    </div>

                    <div class="rounded-2xl border border-ns-border bg-ns-surface-low/50 p-3">
                      <NsButton
                        variant="text"
                        data-testid="settings-remove-account-btn"
                        class="w-full justify-start !text-red-600 dark:!text-red-400"
                        onClick={() => void invokeSecurityAction("remove_account")}
                      >
                        {dict().removeAccount}
                      </NsButton>
                    </div>
                  </section>
                </Show>

                {/* 3. Devices & Pairing */}
                <Show when={section() === "devices"}>
                  <section class="space-y-4">
                    <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-ns-border bg-ns-surface-low/60 p-4">
                      <div class="min-w-0 flex-1 space-y-1">
                        <div class="flex items-center gap-2">
                          <h2 class="text-[14.5px] font-semibold text-ns-ink">
                            {dict().devicesTitle}
                          </h2>
                          <Show when={s().pendingPairingsCount > 0}>
                            <span class="rounded-full bg-ns-primary px-2 py-0.5 text-[10.5px] font-semibold text-ns-on-primary">
                              {dict().pendingPairings(s().pendingPairingsCount)}
                            </span>
                          </Show>
                        </div>
                        <p class="text-xs text-ns-muted">{dict().devicesHint}</p>
                      </div>
                      <NsButton
                        variant="primary"
                        size="sm"
                        data-testid="settings-open-pairing-btn"
                        onClick={() => void invokeSecurityAction("devices_pairing")}
                      >
                        {dict().manageDevicesAction}
                      </NsButton>
                    </div>

                    <div class="space-y-2">
                      <Show
                        when={s().devices.length > 0}
                        fallback={
                          <div class="rounded-2xl border border-ns-border bg-ns-surface-low/40 px-4 py-6 text-center text-xs text-ns-muted">
                            {dict().noDevices}
                          </div>
                        }
                      >
                        <For each={s().devices}>
                          {(dev) => (
                            <div
                              data-testid="settings-device-row"
                              class="flex flex-col gap-1.5 rounded-2xl border border-ns-border bg-ns-surface-low/50 px-4 py-3"
                            >
                              <div class="flex flex-wrap items-center gap-1.5">
                                <Show when={dev.isLocal}>
                                  <span class="rounded-full bg-ns-primary-container px-2 py-0.5 text-[10.5px] font-semibold text-ns-on-primary-container">
                                    {dict().thisDeviceBadge}
                                  </span>
                                </Show>
                                <Show when={dev.status === "management_host"}>
                                  <span class="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10.5px] font-semibold text-emerald-700 dark:text-emerald-300">
                                    {dict().managementHostBadge}
                                  </span>
                                </Show>
                                <Show when={dev.status === "active"}>
                                  <span class="rounded-full bg-ns-surface-high px-2 py-0.5 text-[10.5px] font-medium text-ns-muted">
                                    {dict().activeBadge}
                                  </span>
                                </Show>
                                <Show when={dev.status === "retired"}>
                                  <span class="rounded-full bg-red-500/15 px-2 py-0.5 text-[10.5px] font-semibold text-red-700 dark:text-red-300">
                                    {dict().retiredBadge}
                                  </span>
                                </Show>
                              </div>
                              <div class="break-all font-mono text-[12px] text-ns-ink select-text">
                                {groupHex(dev.deviceHex)}
                              </div>
                            </div>
                          )}
                        </For>
                      </Show>
                    </div>
                  </section>
                </Show>

                {/* 4. Spaces */}
                <Show when={section() === "spaces"}>
                  <section class="space-y-4">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <h2 class="text-[14.5px] font-semibold text-ns-ink">
                        {dict().spacesTitle}
                      </h2>
                      <div class="flex items-center gap-1.5">
                        <NsButton
                          size="sm"
                          variant="tonal"
                          data-testid="settings-create-space-btn"
                          onClick={() => void invokeSecurityAction("create_space")}
                        >
                          <PlusIcon size={14} />
                          <span>{dict().newSpace}</span>
                        </NsButton>
                        <NsButton
                          size="sm"
                          variant="outlined"
                          data-testid="settings-join-space-btn"
                          onClick={() => void invokeSecurityAction("join_space")}
                        >
                          <ShieldPlusIcon size={14} />
                          <span>{dict().joinSpace}</span>
                        </NsButton>
                      </div>
                    </div>

                    <Show
                      when={spaces().length > 0}
                      fallback={
                        <div class="rounded-2xl border border-ns-border bg-ns-surface-low/40 px-4 py-6 text-center text-xs text-ns-muted">
                          {dict().noSpaces}
                        </div>
                      }
                    >
                      <div class="divide-y divide-ns-border/60 overflow-hidden rounded-2xl border border-ns-border bg-ns-surface-low/50">
                        <For each={spaces()}>
                          {(sp) => (
                            <div class="flex items-center justify-between gap-3 px-4 py-3">
                              <div class="min-w-0 flex-1">
                                <div class="truncate text-[13.5px] font-semibold text-ns-ink">
                                  {sp.name}
                                </div>
                                <div class="mt-0.5 flex items-center gap-1.5 text-[11px] text-ns-muted">
                                  <span>
                                    {sp.isPersonal
                                      ? dict().personalBadge
                                      : dict().membersCount(sp.memberCount)}
                                  </span>
                                  <Show when={!sp.canWrite}>
                                    <span>· {dict().readOnlyBadge}</span>
                                  </Show>
                                </div>
                              </div>
                              <span
                                class={cn(
                                  "inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-[10.5px] font-medium",
                                  sp.isPersonal
                                    ? "bg-ns-primary-container/70 text-ns-on-primary-container"
                                    : !sp.canWrite
                                      ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                                      : "bg-ns-surface-high text-ns-muted",
                                )}
                              >
                                <Show when={sp.isPersonal || !sp.canWrite} fallback={<UsersIcon size={10} />}>
                                  <LockIcon size={10} />
                                </Show>
                                <span>
                                  {sp.isPersonal
                                    ? dict().personalBadge
                                    : !sp.canWrite
                                      ? dict().readOnlyBadge
                                      : dict().sharedBadge}
                                </span>
                              </span>
                            </div>
                          )}
                        </For>
                      </div>
                    </Show>
                  </section>
                </Show>

                {/* 5. Storage & Node */}
                <Show when={section() === "storage"}>
                  <section class="space-y-4">
                    <div class="divide-y divide-ns-border/60 rounded-2xl border border-ns-border bg-ns-surface-low/50">
                      <div class="flex items-start justify-between gap-3 px-4 py-3">
                        <div class="min-w-0 flex-1">
                          <div class="text-[11.5px] font-semibold text-ns-muted">
                            {dict().workspaceStorageLabel}
                          </div>
                          <div class="mt-1 break-all font-mono text-[12.5px] text-ns-ink select-text">
                            {s().dataDir}
                          </div>
                        </div>
                        <NsButton
                          size="sm"
                          variant="text"
                          onClick={() => void copyValue("dataDir", s().dataDir)}
                        >
                          <Show
                            when={copiedKey() === "dataDir"}
                            fallback={<CopyIcon size={13} />}
                          >
                            <CheckIcon size={13} />
                          </Show>
                        </NsButton>
                      </div>

                      <div class="px-4 py-3">
                        <div class="text-[11.5px] font-semibold text-ns-muted">
                          {dict().accountsLabel}
                        </div>
                        <div class="mt-1 text-[13px] text-ns-ink">
                          {dict().localAccountsCount(s().localAccountCount)}
                        </div>
                      </div>

                      <Show when={s().deviceHex}>
                        {(hex) => (
                          <div class="flex items-start justify-between gap-3 px-4 py-3">
                            <div class="min-w-0 flex-1">
                              <div class="text-[11.5px] font-semibold text-ns-muted">
                                {dict().deviceIdLabel}
                              </div>
                              <div class="mt-1 font-mono text-[12.5px] text-ns-ink select-text">
                                {shortHex(hex())}
                              </div>
                            </div>
                            <NsButton
                              size="sm"
                              variant="text"
                              onClick={() => void copyValue("deviceHex", hex())}
                            >
                              <Show
                                when={copiedKey() === "deviceHex"}
                                fallback={<CopyIcon size={13} />}
                              >
                                <CheckIcon size={13} />
                              </Show>
                            </NsButton>
                          </div>
                        )}
                      </Show>

                      <Show when={s().endpointHex}>
                        {(hex) => (
                          <div class="flex items-start justify-between gap-3 px-4 py-3">
                            <div class="min-w-0 flex-1">
                              <div class="text-[11.5px] font-semibold text-ns-muted">
                                {dict().nodeEndpointLabel}
                              </div>
                              <div class="mt-1 font-mono text-[12.5px] text-ns-ink select-text">
                                {shortHex(hex())}
                              </div>
                            </div>
                            <NsButton
                              size="sm"
                              variant="text"
                              onClick={() => void copyValue("endpointHex", hex())}
                            >
                              <Show
                                when={copiedKey() === "endpointHex"}
                                fallback={<CopyIcon size={13} />}
                              >
                                <CheckIcon size={13} />
                              </Show>
                            </NsButton>
                          </div>
                        )}
                      </Show>

                      <Show when={s().addrs.length > 0}>
                        <div class="px-4 py-3">
                          <div class="text-[11.5px] font-semibold text-ns-muted">
                            {dict().listeningAddressesLabel}
                          </div>
                          <div class="mt-1 whitespace-pre-wrap break-all font-mono text-[12px] text-ns-ink select-text">
                            {s().addrs.join("\n")}
                          </div>
                        </div>
                      </Show>
                    </div>

                    <div class="flex items-center gap-3 px-1">
                      <div class="flex h-8 w-8 items-center justify-center rounded-xl bg-ns-primary-container text-ns-on-primary-container">
                        <HardDriveIcon size={16} />
                      </div>
                      <div>
                        <div class="text-[13.5px] font-semibold text-ns-ink">
                          {dict().aboutTitle}
                        </div>
                        <div class="text-xs text-ns-muted">{dict().aboutSummary}</div>
                      </div>
                    </div>
                  </section>
                </Show>
              </>
            )}
          </Show>
        </div>
      </main>
    </div>
  );
}
