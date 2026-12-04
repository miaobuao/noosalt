import { createEffect, createSignal, onCleanup, Show } from "solid-js";
import {
  Camera,
  Eye,
  EyeOff,
  FileUp,
  Languages,
  Lock,
  LockOpen,
  Moon,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Sun,
  Users,
} from "lucide-solid";
import { normalizeMemberName } from "@spacekernel/sdk";
import type { HostMessageDict } from "../i18n/en.ts";
import { ensurePersonalSpaceInitialized } from "../spaceVolume.ts";
import { isCameraQrScanSupported, QrScannerDialog } from "./QrScannerDialog.tsx";
import {
  type AccountSessionInfo,
  type BundlePreview,
  type EnrolleePairingInfo,
  type HostBridge,
  HostClientError,
  type NodeInit,
  type NodeStatus,
  type RecoveryCardPreview,
} from "../transport/types.ts";

export interface OnboardingScreenProps {
  bridge: HostBridge;
  nodeId: number;
  accounts: AccountSessionInfo[];
  messages: HostMessageDict;
  isDark: boolean;
  locale: "en" | "zh";
  onToggleTheme: () => void;
  onToggleLocale: () => void;
  onEnterSafeMode: () => void;
  onOpenAccountSwitcher: () => void;
  onSwitchToAccount: (accountId: string) => Promise<void>;
  onIdentityReady: () => Promise<void>;
}

type OnboardingTab = "create" | "pair" | "recover";

function formatGroupedHex(hex: string): string {
  const clean = hex.trim().toLowerCase();
  const short = clean.length > 24 ? `${clean.slice(0, 12)}${clean.slice(-12)}` : clean;
  return short.replace(/(.{4})(?=.)/g, "$1 ");
}

export function OnboardingScreen(props: OnboardingScreenProps) {
  const [tab, setTab] = createSignal<OnboardingTab>("create");

  // Create identity state (1-click zero-password)
  const [displayName, setDisplayName] = createSignal("");

  // Pair device state
  const [pairingBundle, setPairingBundle] = createSignal("");
  const [qrScanOpen, setQrScanOpen] = createSignal(false);
  const [pairingPreview, setPairingPreview] = createSignal<BundlePreview | null>(null);
  const [enrolleeStatus, setEnrolleeStatus] = createSignal<EnrolleePairingInfo | null>(null);
  const [pairingPending, setPairingPending] = createSignal(false);

  // Recover identity state (encrypted or explicit unencrypted; peer-assisted or standalone)
  const [cardArmorInput, setCardArmorInput] = createSignal("");
  const [cardFileBytes, setCardFileBytes] = createSignal<Uint8Array | null>(null);
  const [cardPreview, setCardPreview] = createSignal<RecoveryCardPreview | null>(null);
  const [recoverPassword, setRecoverPassword] = createSignal("");
  const [showRecoverPassword, setShowRecoverPassword] = createSignal(false);
  const [assistBundle, setAssistBundle] = createSignal("");
  const [standaloneConfirmed, setStandaloneConfirmed] = createSignal(false);

  const [busy, setBusy] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  const hasOtherAccounts = () => props.accounts.length > 1;

  const findDuplicateAccount = (userHex: string | null | undefined): AccountSessionInfo | null => {
    if (!userHex) return null;
    const lower = userHex.trim().toLowerCase();
    return (
      props.accounts.find((a) => a.identity?.userHex.toLowerCase() === lower) ?? null
    );
  };

  // Auto-inspect pairing bundle
  createEffect(() => {
    const raw = pairingBundle().trim();
    if (raw.length < 16) {
      setPairingPreview(null);
      return;
    }
    let cancelled = false;
    void props.bridge
      .invoke<BundlePreview>("inspect_pairing_bundle", { bundleHex: raw })
      .then((res) => {
        if (!cancelled) setPairingPreview(res.result);
      })
      .catch(() => {
        if (!cancelled) setPairingPreview(null);
      });
    onCleanup(() => {
      cancelled = true;
    });
  });

  // Auto-inspect recovery card text or uploaded bytes
  createEffect(() => {
    const fileBytes = cardFileBytes();
    const rawText = cardArmorInput().trim();
    const bytes = fileBytes ?? (rawText.length > 0 ? new TextEncoder().encode(rawText) : null);
    if (!bytes || bytes.byteLength < 12) {
      setCardPreview(null);
      return;
    }
    let cancelled = false;
    void props.bridge
      .invoke<RecoveryCardPreview>("inspect_recovery_card", {}, bytes)
      .then((res) => {
        if (!cancelled) setCardPreview(res.result);
      })
      .catch(() => {
        if (!cancelled) setCardPreview(null);
      });
    onCleanup(() => {
      cancelled = true;
    });
  });

  // Reset standalone confirmation if assist bundle is filled
  createEffect(() => {
    if (assistBundle().trim().length > 0) {
      setStandaloneConfirmed(false);
    }
  });

  // Poll enrollee pairing completion while waiting for approval
  createEffect(() => {
    if (!pairingPending()) return;
    let active = true;
    const poll = async () => {
      if (!active) return;
      try {
        const status = (
          await props.bridge.invoke<NodeStatus>("node_status", { nodeId: props.nodeId })
        ).result;
        if (!active) return;
        if (status.identity.kind === "unlocked") {
          setPairingPending(false);
          await props.onIdentityReady();
          return;
        }
        const enr = (
          await props.bridge.invoke<EnrolleePairingInfo | null>("enrollee_pairing_status", {
            nodeId: props.nodeId,
          })
        ).result;
        if (!active) return;
        setEnrolleeStatus(enr);
        if (enr?.phase === "enrolled") {
          setPairingPending(false);
          await props.onIdentityReady();
        }
      } catch {
        // Ignore transient poll errors.
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 1000);
    onCleanup(() => {
      active = false;
      clearInterval(timer);
    });
  });

  const handleCreateIdentity = async (ev: Event) => {
    ev.preventDefault();
    if (busy()) return;
    setBusy(true);
    setErrorText(null);
    try {
      const normalizedName = normalizeMemberName(displayName());
      const init = (
        await props.bridge.invoke<NodeInit>("create_node_identity", {
          nodeId: props.nodeId,
        })
      ).result;
      await ensurePersonalSpaceInitialized(
        props.bridge,
        props.nodeId,
        init.userHex,
        init.personalSpaceHex,
        normalizedName,
      );
      await props.onIdentityReady();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleJoinSubmit = async (ev: Event) => {
    ev.preventDefault();
    const bundleHex = pairingBundle().trim();
    if (!bundleHex || busy()) return;
    setBusy(true);
    setErrorText(null);
    try {
      const info = (
        await props.bridge.invoke<EnrolleePairingInfo>("join_pairing", {
          nodeId: props.nodeId,
          bundleHex,
        })
      ).result;
      setEnrolleeStatus(info);
      setPairingPending(true);
      await props.bridge.invoke("trigger_sync", { nodeId: props.nodeId }).catch(() => {});
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResetPairing = async () => {
    setBusy(true);
    try {
      await props.bridge.invoke("reset_enrollee_pairing", { nodeId: props.nodeId });
      setPairingPending(false);
      setEnrolleeStatus(null);
      setErrorText(null);
    } finally {
      setBusy(false);
    }
  };

  const handleChooseCardFile = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".space-card,.card,.txt";
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) return;
      void file.arrayBuffer().then((buf) => {
        const bytes = new Uint8Array(buf);
        setCardFileBytes(bytes);
        setCardArmorInput(new TextDecoder("utf-8").decode(bytes));
      });
    };
    input.click();
  };

  const isPlaintextCard = () => cardPreview()?.isEncrypted === false;
  const isStandaloneRecover = () => assistBundle().trim().length === 0;

  const recoverValidationHint = (): string | null => {
    const hasCard = cardFileBytes() !== null || cardArmorInput().trim().length > 0;
    if (!hasCard) return props.messages.recoverValidationNoCard;
    if (findDuplicateAccount(cardPreview()?.userHex)) return null;
    if (!isPlaintextCard() && recoverPassword().length === 0) {
      return props.messages.recoverValidationNoPassword;
    }
    if (isStandaloneRecover() && !standaloneConfirmed()) {
      return props.messages.recoverValidationConfirmStandalone;
    }
    return null;
  };

  const canSubmitRecover = () => {
    if (busy()) return false;
    const hasCard = cardFileBytes() !== null || cardArmorInput().trim().length > 0;
    if (!hasCard) return false;
    if (findDuplicateAccount(cardPreview()?.userHex)) return false;
    if (!isPlaintextCard() && recoverPassword().length === 0) return false;
    if (isStandaloneRecover() && !standaloneConfirmed()) return false;
    return true;
  };

  const handleRecoverSubmit = async (ev: Event) => {
    ev.preventDefault();
    const rawText = cardArmorInput().trim();
    const bytes = cardFileBytes() ?? (rawText.length > 0 ? new TextEncoder().encode(rawText) : null);
    if (!bytes || !canSubmitRecover()) return;
    setBusy(true);
    setErrorText(null);
    try {
      const assist = assistBundle().trim();
      const init = (
        await props.bridge.invoke<NodeInit>(
          "recover_node_identity",
          {
            nodeId: props.nodeId,
            password: isPlaintextCard() ? "" : recoverPassword(),
            assistBundleHex: assist.length > 0 ? assist : null,
          },
          bytes,
        )
      ).result;
      if (init.standalone) {
        await ensurePersonalSpaceInitialized(
          props.bridge,
          props.nodeId,
          init.userHex,
          init.personalSpaceHex,
          init.recoveryLabel,
        );
      }
      await props.onIdentityReady();
    } catch (err) {
      if (err instanceof HostClientError && err.code === "WrongPassword") {
        setErrorText(props.messages.wrongPasswordMessage);
      } else {
        setErrorText(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  const pairDuplicate = () => findDuplicateAccount(pairingPreview()?.userHex);
  const recoverDuplicate = () => findDuplicateAccount(cardPreview()?.userHex);

  return (
    <div
      class="min-h-dvh w-full overflow-y-auto flex flex-col"
      style={{
        background:
          "radial-gradient(1200px 620px at 15% -10%, color-mix(in srgb, var(--ui-primary) 12%, transparent), transparent 62%), var(--ui-bg)",
        color: "var(--ui-ink)",
      }}
    >
      <header class="w-full max-w-5xl mx-auto px-5 sm:px-8 pt-5 pb-2 flex items-center justify-between gap-3">
        <div class="flex items-center gap-2.5">
          <img src="/favicon.svg" alt="" class="w-7 h-7" />
          <span class="font-semibold text-base tracking-tight">{props.messages.appTitle}</span>
        </div>
        <div class="flex items-center gap-2">
          <Show when={hasOtherAccounts()}>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-3 h-9 rounded-lg text-xs font-medium border cursor-pointer"
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface)",
                color: "var(--ui-ink)",
              }}
              onClick={props.onOpenAccountSwitcher}
            >
              <Users size={14} />
              <span>{props.messages.switchAccount}</span>
            </button>
          </Show>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 px-3 h-9 rounded-lg text-xs font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-muted)",
            }}
            onClick={props.onToggleLocale}
            aria-label={props.messages.switchLanguage}
          >
            <Languages size={15} />
            <span>{props.locale === "zh" ? "中文" : "EN"}</span>
          </button>
          <button
            type="button"
            class="inline-flex items-center justify-center w-9 h-9 rounded-lg border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-muted)",
            }}
            onClick={props.onToggleTheme}
            aria-label={props.messages.switchTheme}
          >
            <Show when={props.isDark} fallback={<Moon size={16} />}>
              <Sun size={16} />
            </Show>
          </button>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 px-3 h-9 rounded-lg text-xs font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-muted)",
            }}
            onClick={props.onEnterSafeMode}
          >
            <ShieldAlert size={14} />
            <span>{props.messages.openSafeMode}</span>
          </button>
        </div>
      </header>

      <main class="flex-1 w-full max-w-xl mx-auto px-5 sm:px-8 py-8 sm:py-12 flex flex-col justify-center">
        <div class="space-y-7">
          <div class="space-y-3">
            <div
              class="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold"
              style={{
                background: "var(--ui-primary-container)",
                color: "var(--ui-on-primary-container)",
              }}
            >
              <Sparkles size={13} />
              <span>{props.messages.onboardingEyebrow}</span>
            </div>
            <h1 class="text-3xl sm:text-4xl font-semibold tracking-tight leading-tight">
              {props.messages.onboardingTitle}
            </h1>
            <p class="text-base leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {props.messages.onboardingSubtitle}
            </p>
          </div>

          <div
            class="rounded-2xl border p-6 sm:p-7 space-y-6"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <div
              role="tablist"
              class="grid grid-cols-3 gap-1 p-1 rounded-xl border"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <button
                type="button"
                role="tab"
                aria-selected={tab() === "create"}
                class="h-9 rounded-lg text-xs sm:text-sm font-medium cursor-pointer"
                style={{
                  background: tab() === "create" ? "var(--ui-surface)" : "transparent",
                  color: tab() === "create" ? "var(--ui-ink)" : "var(--ui-muted)",
                  "box-shadow": tab() === "create" ? "var(--ui-shadow-sm)" : "none",
                }}
                onClick={() => {
                  setTab("create");
                  setErrorText(null);
                }}
              >
                {props.messages.tabCreateIdentity}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab() === "pair"}
                class="h-9 rounded-lg text-xs sm:text-sm font-medium cursor-pointer"
                style={{
                  background: tab() === "pair" ? "var(--ui-surface)" : "transparent",
                  color: tab() === "pair" ? "var(--ui-ink)" : "var(--ui-muted)",
                  "box-shadow": tab() === "pair" ? "var(--ui-shadow-sm)" : "none",
                }}
                onClick={() => {
                  setTab("pair");
                  setErrorText(null);
                }}
              >
                {props.messages.tabPairDevice}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab() === "recover"}
                class="h-9 rounded-lg text-xs sm:text-sm font-medium cursor-pointer"
                style={{
                  background: tab() === "recover" ? "var(--ui-surface)" : "transparent",
                  color: tab() === "recover" ? "var(--ui-ink)" : "var(--ui-muted)",
                  "box-shadow": tab() === "recover" ? "var(--ui-shadow-sm)" : "none",
                }}
                onClick={() => {
                  setTab("recover");
                  setErrorText(null);
                }}
              >
                {props.messages.tabRecover}
              </button>
            </div>

            <Show when={tab() === "create"}>
              <form class="space-y-4" onSubmit={handleCreateIdentity}>
                <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                  {props.messages.createIdentityDesc}
                </p>
                <label class="block space-y-1.5">
                  <span class="text-sm font-medium">{props.messages.displayNameLabel}</span>
                  <input
                    type="text"
                    maxLength={64}
                    data-testid="onboarding-display-name"
                    aria-label={props.messages.displayNameLabel}
                    placeholder={props.messages.displayNamePlaceholder}
                    value={displayName()}
                    onInput={(e) => setDisplayName(e.currentTarget.value)}
                    class="w-full h-10 px-3.5 rounded-xl border text-sm"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                  />
                </label>
                <Show when={errorText()}>
                  <div
                    class="rounded-xl px-3.5 py-2.5 text-sm"
                    style={{
                      background: "var(--ui-error-container)",
                      color: "var(--ui-error)",
                    }}
                  >
                    {errorText()}
                  </div>
                </Show>
                <button
                  type="submit"
                  disabled={busy()}
                  data-testid="onboarding-create-identity"
                  class="w-full h-11 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                >
                  {busy() ? props.messages.creatingIdentity : props.messages.createIdentity}
                </button>
              </form>
            </Show>

            <Show when={tab() === "pair"}>
              <Show
                when={!pairingPending()}
                fallback={
                  <div class="space-y-4">
                    <div
                      class="rounded-xl border p-4 space-y-2.5"
                      style={{
                        background: "var(--ui-surface-low)",
                        "border-color": "var(--ui-border)",
                      }}
                    >
                      <div class="text-sm font-semibold">
                        {enrolleeStatus()?.phase === "rejected"
                          ? props.messages.pairingRejected
                          : enrolleeStatus()
                            ? props.messages.awaitingApproval
                            : props.messages.joining}
                      </div>
                      <Show when={enrolleeStatus()}>
                        {(st) => (
                          <div class="text-xs space-y-1">
                            <div class="flex justify-between gap-2">
                              <span style={{ color: "var(--ui-muted)" }}>
                                {props.messages.deviceIdLabel}
                              </span>
                              <span class="host-mono">{formatGroupedHex(st().deviceHex)}</span>
                            </div>
                            <div class="flex justify-between gap-2">
                              <span style={{ color: "var(--ui-muted)" }}>
                                {props.messages.pairingIdLabel}
                              </span>
                              <span class="host-mono">{formatGroupedHex(st().ceremonyHex)}</span>
                            </div>
                          </div>
                        )}
                      </Show>
                    </div>
                    <div class="flex justify-end gap-2.5">
                      <button
                        type="button"
                        class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                        style={{
                          "border-color": "var(--ui-border)",
                          background: "var(--ui-surface)",
                        }}
                        onClick={() => void handleResetPairing()}
                      >
                        {props.messages.resetPairing}
                      </button>
                      <button
                        type="button"
                        class="inline-flex items-center gap-1.5 px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
                        style={{
                          background: "var(--ui-primary)",
                          color: "var(--ui-on-primary)",
                        }}
                        onClick={() => {
                          void props.bridge
                            .invoke("trigger_sync", { nodeId: props.nodeId })
                            .catch(() => {});
                        }}
                      >
                        <RefreshCw size={14} />
                        <span>{props.messages.syncNow}</span>
                      </button>
                    </div>
                  </div>
                }
              >
                <form class="space-y-4" onSubmit={handleJoinSubmit}>
                  <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                    {props.messages.joinDesc}
                  </p>
                  <label class="block space-y-1.5">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-sm font-medium">{props.messages.pairingBundleLabel}</span>
                      <Show when={isCameraQrScanSupported()}>
                        <button
                          type="button"
                          data-testid="pairing-scan-qr-btn"
                          class="inline-flex items-center gap-1.5 px-2.5 h-7 rounded-lg text-xs font-medium border cursor-pointer"
                          style={{
                            "border-color": "var(--ui-border)",
                            background: "var(--ui-surface-low)",
                            color: "var(--ui-ink)",
                          }}
                          onClick={() => setQrScanOpen(true)}
                        >
                          <Camera size={13} />
                          <span>{props.messages.qrScanAction}</span>
                        </button>
                      </Show>
                    </div>
                    <textarea
                      rows={4}
                      aria-label={props.messages.pairingBundleLabel}
                      placeholder={props.messages.pairingBundlePlaceholder}
                      value={pairingBundle()}
                      onInput={(e) => setPairingBundle(e.currentTarget.value)}
                      class="w-full p-3 rounded-xl border text-xs host-mono resize-none"
                      style={{
                        background: "var(--ui-surface-low)",
                        "border-color": "var(--ui-border)",
                        color: "var(--ui-ink)",
                      }}
                    />
                  </label>
                  <Show when={pairDuplicate()}>
                    {(dup) => (
                      <div
                        class="rounded-xl p-3.5 space-y-2 text-sm"
                        style={{
                          background: "var(--ui-warning-container)",
                          color: "var(--ui-ink)",
                        }}
                      >
                        <p>{props.messages.duplicateAccountNotice}</p>
                        <button
                          type="button"
                          class="px-3 h-8 rounded-lg text-xs font-semibold cursor-pointer"
                          style={{
                            background: "var(--ui-primary)",
                            color: "var(--ui-on-primary)",
                          }}
                          onClick={() => void props.onSwitchToAccount(dup().accountId)}
                        >
                          {props.messages.switchToThisAccount}
                        </button>
                      </div>
                    )}
                  </Show>
                  <Show when={errorText()}>
                    <div
                      class="rounded-xl px-3.5 py-2.5 text-sm"
                      style={{
                        background: "var(--ui-error-container)",
                        color: "var(--ui-error)",
                      }}
                    >
                      {errorText()}
                    </div>
                  </Show>
                  <button
                    type="submit"
                    disabled={busy() || !pairingBundle().trim() || Boolean(pairDuplicate())}
                    class="w-full h-10 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                    style={{
                      background: "var(--ui-primary)",
                      color: "var(--ui-on-primary)",
                    }}
                  >
                    {busy() ? props.messages.joining : props.messages.joinSubmit}
                  </button>
                </form>
              </Show>
            </Show>

            <Show when={tab() === "recover"}>
              <form class="space-y-4" onSubmit={handleRecoverSubmit}>
                <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                  {props.messages.recoverDesc}
                </p>
                <div>
                  <button
                    type="button"
                    class="inline-flex items-center gap-2 px-3.5 h-9 rounded-xl text-xs font-medium border cursor-pointer"
                    style={{
                      "border-color": "var(--ui-border)",
                      background: "var(--ui-surface-low)",
                      color: "var(--ui-ink)",
                    }}
                    onClick={handleChooseCardFile}
                  >
                    <FileUp size={14} />
                    <span>{props.messages.chooseCardFile}</span>
                  </button>
                </div>
                <label class="block space-y-1.5">
                  <span class="text-sm font-medium">{props.messages.recoverArmorLabel}</span>
                  <textarea
                    rows={3}
                    data-testid="recover-armor-input"
                    aria-label={props.messages.recoverArmorLabel}
                    placeholder={props.messages.recoverArmorPlaceholder}
                    value={cardArmorInput()}
                    onInput={(e) => {
                      setCardFileBytes(null);
                      setCardArmorInput(e.currentTarget.value);
                    }}
                    class="w-full p-3 rounded-xl border text-xs host-mono resize-none"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                  />
                </label>
                <Show when={cardPreview()}>
                  {(preview) => (
                    <div
                      data-testid="recover-card-preview"
                      class="rounded-xl border p-3 text-xs space-y-1.5"
                      style={{
                        background: "var(--ui-surface-low)",
                        "border-color": "var(--ui-border)",
                      }}
                    >
                      <div class="flex items-center justify-between gap-2">
                        <span style={{ color: "var(--ui-muted)" }}>
                          {props.messages.identityIdLabel}
                        </span>
                        <span class="host-mono">{formatGroupedHex(preview().userHex)}</span>
                      </div>
                      <div class="flex items-center justify-between gap-2">
                        <span
                          class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium"
                          style={{
                            background: preview().isEncrypted
                              ? "var(--ui-primary-container)"
                              : "var(--ui-warning-container)",
                            color: preview().isEncrypted
                              ? "var(--ui-on-primary-container)"
                              : "var(--ui-on-warning-container)",
                          }}
                        >
                          <Show when={preview().isEncrypted} fallback={<LockOpen size={11} />}>
                            <Lock size={11} />
                          </Show>
                          <span>
                            {preview().isEncrypted
                              ? props.messages.exportRecoveryEncryptedBadge
                              : props.messages.exportRecoveryPlaintextBadge}
                          </span>
                        </span>
                      </div>
                      <Show when={preview().hint}>
                        <div style={{ color: "var(--ui-ink)" }}>
                          {props.messages.hintPrefix} {preview().hint}
                        </div>
                      </Show>
                    </div>
                  )}
                </Show>
                <Show when={recoverDuplicate()}>
                  {(dup) => (
                    <div
                      class="rounded-xl p-3.5 space-y-2 text-sm"
                      style={{
                        background: "var(--ui-warning-container)",
                        color: "var(--ui-ink)",
                      }}
                    >
                      <p>{props.messages.duplicateAccountNotice}</p>
                      <button
                        type="button"
                        class="px-3 h-8 rounded-lg text-xs font-semibold cursor-pointer"
                        style={{
                          background: "var(--ui-primary)",
                          color: "var(--ui-on-primary)",
                        }}
                        onClick={() => void props.onSwitchToAccount(dup().accountId)}
                      >
                        {props.messages.switchToThisAccount}
                      </button>
                    </div>
                  )}
                </Show>
                <Show
                  when={!isPlaintextCard()}
                  fallback={
                    <p class="text-xs leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                      {props.messages.recoverPlaintextDetected}
                    </p>
                  }
                >
                  <label class="block space-y-1.5">
                    <span class="text-sm font-medium">{props.messages.passwordLabel}</span>
                    <div class="relative">
                      <input
                        type={showRecoverPassword() ? "text" : "password"}
                        data-testid="recover-password-input"
                        aria-label={props.messages.passwordLabel}
                        value={recoverPassword()}
                        onInput={(e) => setRecoverPassword(e.currentTarget.value)}
                        class="w-full h-10 pl-3.5 pr-10 rounded-xl border text-sm"
                        style={{
                          background: "var(--ui-surface-low)",
                          "border-color": "var(--ui-border)",
                          color: "var(--ui-ink)",
                        }}
                      />
                      <button
                        type="button"
                        aria-label={
                          showRecoverPassword()
                            ? props.messages.hidePassword
                            : props.messages.showPassword
                        }
                        class="absolute right-2 top-1/2 -translate-y-1/2 w-7 h-7 inline-flex items-center justify-center rounded-md cursor-pointer"
                        style={{ color: "var(--ui-muted)" }}
                        onClick={() => setShowRecoverPassword((v) => !v)}
                      >
                        <Show when={showRecoverPassword()} fallback={<Eye size={15} />}>
                          <EyeOff size={15} />
                        </Show>
                      </button>
                    </div>
                  </label>
                </Show>
                <label class="block space-y-1.5">
                  <span class="text-sm font-medium">{props.messages.recoverAssistLabel}</span>
                  <input
                    type="text"
                    data-testid="recover-assist-input"
                    aria-label={props.messages.recoverAssistLabel}
                    placeholder={props.messages.recoverAssistPlaceholder}
                    value={assistBundle()}
                    onInput={(e) => setAssistBundle(e.currentTarget.value)}
                    class="w-full h-10 px-3.5 rounded-xl border text-xs host-mono"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                  />
                </label>
                <Show when={isStandaloneRecover()}>
                  <div
                    data-testid="recover-standalone-notice"
                    class="rounded-xl border p-3.5 space-y-2.5 text-xs"
                    style={{
                      background: "var(--ui-warning-container)",
                      "border-color": "color-mix(in srgb, var(--ui-warning) 35%, transparent)",
                      color: "var(--ui-on-warning-container)",
                    }}
                  >
                    <div class="font-semibold">{props.messages.recoverStandaloneTitle}</div>
                    <p class="leading-relaxed opacity-90">
                      {props.messages.recoverStandaloneWarning}
                    </p>
                    <label class="flex items-start gap-2.5 cursor-pointer select-none font-medium">
                      <input
                        type="checkbox"
                        data-testid="recover-standalone-confirm"
                        checked={standaloneConfirmed()}
                        onChange={(e) => setStandaloneConfirmed(e.currentTarget.checked)}
                        class="mt-0.5 cursor-pointer"
                      />
                      <span class="leading-snug">{props.messages.recoverStandaloneConfirm}</span>
                    </label>
                  </div>
                </Show>
                <Show when={errorText()}>
                  <div
                    class="rounded-xl px-3.5 py-2.5 text-sm"
                    style={{
                      background: "var(--ui-error-container)",
                      color: "var(--ui-error)",
                    }}
                  >
                    {errorText()}
                  </div>
                </Show>
                <Show when={!canSubmitRecover() && !busy() && recoverValidationHint()}>
                  {(hint) => (
                    <p
                      data-testid="recover-validation-hint"
                      class="text-xs leading-relaxed m-0"
                      style={{ color: "var(--ui-muted)" }}
                    >
                      {hint()}
                    </p>
                  )}
                </Show>
                <button
                  type="submit"
                  data-testid="recover-submit-btn"
                  disabled={!canSubmitRecover()}
                  class="w-full h-10 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                >
                  {busy() ? props.messages.recovering : props.messages.recoverSubmit}
                </button>
              </form>
            </Show>
          </div>
        </div>
      </main>
      <QrScannerDialog
        open={qrScanOpen()}
        messages={props.messages}
        onDetected={(raw) => {
          setPairingBundle(raw);
          setQrScanOpen(false);
        }}
        onClose={() => setQrScanOpen(false)}
      />
    </div>
  );
}
