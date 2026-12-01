import { createSignal, Show } from "solid-js";
import {
  ArrowLeft,
  Check,
  Copy,
  Download,
  KeyRound,
  Languages,
  Moon,
  ShieldAlert,
  Smartphone,
  Sparkles,
  Sun,
} from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import {
  type HostBridge,
  HostClientError,
  type PreparedEncryptedRecoveryCard,
} from "../transport/types.ts";

export interface OnboardingScreenProps {
  bridge: HostBridge;
  nodeId: number;
  messages: HostMessageDict;
  isDark: boolean;
  locale: "en" | "zh";
  onToggleTheme: () => void;
  onToggleLocale: () => void;
  onEnterSafeMode: () => void;
  onIdentityReady: () => Promise<void>;
}

type OnboardingView = "welcome" | "create" | "join" | "recover";

export function OnboardingScreen(props: OnboardingScreenProps) {
  const [view, setView] = createSignal<OnboardingView>("welcome");
  const [password, setPassword] = createSignal("");
  const [confirmPassword, setConfirmPassword] = createSignal("");
  const [passwordHint, setPasswordHint] = createSignal("");
  const [preparedCard, setPreparedCard] = createSignal<PreparedEncryptedRecoveryCard | null>(null);
  const [copied, setCopied] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  // Join / Recover state
  const [pairingBundle, setPairingBundle] = createSignal("");
  const [pairingPending, setPairingPending] = createSignal(false);
  const [cardArmorInput, setCardArmorInput] = createSignal("");
  const [recoverPassword, setRecoverPassword] = createSignal("");
  const [assistBundle, setAssistBundle] = createSignal("");

  const resetSubflow = () => {
    const prev = preparedCard();
    if (prev) {
      void props.bridge
        .invoke("discard_prepared_recovery_card", { preparationId: prev.preparationId })
        .catch(() => {});
      setPreparedCard(null);
    }
    setErrorText(null);
    setBusy(false);
    setPairingPending(false);
    setView("welcome");
  };

  const handleGenerateCard = async (ev: Event) => {
    ev.preventDefault();
    setErrorText(null);
    const pwd = password();
    if (pwd.length < 10) {
      setErrorText(props.messages.passwordTooShort);
      return;
    }
    if (pwd !== confirmPassword()) {
      setErrorText(props.messages.passwordsMismatch);
      return;
    }
    setBusy(true);
    try {
      const hint = passwordHint().trim();
      const res = await props.bridge.invoke<PreparedEncryptedRecoveryCard>(
        "prepare_encrypted_recovery_card",
        {
          password: pwd,
          hint: hint.length > 0 ? hint : null,
          displayName: null,
        },
      );
      setPreparedCard(res.result);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyArmor = async () => {
    const card = preparedCard();
    if (!card) return;
    try {
      await navigator.clipboard.writeText(card.cardArmor);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = card.cardArmor;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadCard = () => {
    const card = preparedCard();
    if (!card) return;
    const blob = new Blob([card.cardArmor], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `recovery-card-${card.cardIdHex.slice(0, 8)}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleFinishIdentity = async () => {
    const card = preparedCard();
    if (!card) return;
    setBusy(true);
    setErrorText(null);
    try {
      await props.bridge.invoke("initialize_node_identity_from_prepared", {
        nodeId: props.nodeId,
        preparationId: card.preparationId,
      });
      setPreparedCard(null);
      await props.onIdentityReady();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const handleJoinDevice = async (ev: Event) => {
    ev.preventDefault();
    setErrorText(null);
    const bundleHex = pairingBundle().trim();
    if (!bundleHex) return;
    setBusy(true);
    try {
      await props.bridge.invoke("join_pairing", {
        nodeId: props.nodeId,
        bundleHex,
      });
      setPairingPending(true);
      await props.onIdentityReady();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRecoverIdentity = async (ev: Event) => {
    ev.preventDefault();
    setErrorText(null);
    const armor = cardArmorInput().trim();
    if (!armor || !recoverPassword()) return;
    setBusy(true);
    try {
      const bytes = new TextEncoder().encode(armor);
      await props.bridge.invoke(
        "recover_node_identity",
        {
          nodeId: props.nodeId,
          password: recoverPassword(),
          assistBundleHex: assistBundle().trim(),
        },
        bytes,
      );
      await props.onIdentityReady();
    } catch (err) {
      if (err instanceof HostClientError) {
        setErrorText(`${err.code}: ${err.message}`);
      } else {
        setErrorText(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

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
          <button
            type="button"
            class="inline-flex items-center gap-1.5 px-3 h-9 rounded-lg text-xs font-medium border transition-colors cursor-pointer"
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
            class="inline-flex items-center justify-center w-9 h-9 rounded-lg border transition-colors cursor-pointer"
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
            class="inline-flex items-center gap-1.5 px-3 h-9 rounded-lg text-xs font-medium border transition-colors cursor-pointer"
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

      <main class="flex-1 w-full max-w-2xl mx-auto px-5 sm:px-8 py-8 sm:py-12 flex flex-col justify-center">
        <Show when={view() === "welcome"}>
          <div class="space-y-8">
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
              <p
                class="text-base leading-relaxed max-w-xl"
                style={{ color: "var(--ui-muted)" }}
              >
                {props.messages.onboardingSubtitle}
              </p>
            </div>

            <div class="grid grid-cols-1 gap-3.5">
              <button
                type="button"
                data-testid="onboarding-create-identity"
                aria-label={props.messages.createIdentity}
                class="group w-full text-left p-5 rounded-2xl border transition-all flex items-center gap-4 cursor-pointer"
                style={{
                  background: "var(--ui-surface)",
                  "border-color": "var(--ui-border)",
                  "box-shadow": "var(--ui-shadow-sm)",
                }}
                onClick={() => {
                  setErrorText(null);
                  setView("create");
                }}
              >
                <div
                  class="w-11 h-11 rounded-xl flex items-center justify-center shrink-0"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                >
                  <Sparkles size={20} />
                </div>
                <div class="min-w-0 flex-1">
                  <div class="font-semibold text-base">{props.messages.createIdentity}</div>
                  <div class="text-sm mt-0.5" style={{ color: "var(--ui-muted)" }}>
                    {props.messages.createIdentityDesc}
                  </div>
                </div>
              </button>

              <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <button
                  type="button"
                  data-testid="onboarding-join-device"
                  aria-label={props.messages.joinDevice}
                  class="w-full text-left p-5 rounded-2xl border transition-all flex items-start gap-3.5 cursor-pointer"
                  style={{
                    background: "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                    "box-shadow": "var(--ui-shadow-xs)",
                  }}
                  onClick={() => {
                    setErrorText(null);
                    setView("join");
                  }}
                >
                  <div
                    class="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                    style={{
                      background: "var(--ui-secondary-container)",
                      color: "var(--ui-on-secondary-container)",
                    }}
                  >
                    <Smartphone size={18} />
                  </div>
                  <div class="min-w-0 flex-1">
                    <div class="font-semibold text-sm">{props.messages.joinDevice}</div>
                    <div class="text-xs mt-1 leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                      {props.messages.joinDeviceDesc}
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  data-testid="onboarding-recover-identity"
                  aria-label={props.messages.recoverIdentity}
                  class="w-full text-left p-5 rounded-2xl border transition-all flex items-start gap-3.5 cursor-pointer"
                  style={{
                    background: "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                    "box-shadow": "var(--ui-shadow-xs)",
                  }}
                  onClick={() => {
                    setErrorText(null);
                    setView("recover");
                  }}
                >
                  <div
                    class="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                    style={{
                      background: "var(--ui-secondary-container)",
                      color: "var(--ui-on-secondary-container)",
                    }}
                  >
                    <KeyRound size={18} />
                  </div>
                  <div class="min-w-0 flex-1">
                    <div class="font-semibold text-sm">{props.messages.recoverIdentity}</div>
                    <div class="text-xs mt-1 leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                      {props.messages.recoverIdentityDesc}
                    </div>
                  </div>
                </button>
              </div>
            </div>
          </div>
        </Show>

        <Show when={view() === "create"}>
          <section
            class="rounded-2xl border p-6 sm:p-8 space-y-6"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <div class="flex items-center gap-3">
              <button
                type="button"
                class="inline-flex h-9 w-9 items-center justify-center rounded-lg border cursor-pointer"
                style={{
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-muted)",
                }}
                onClick={resetSubflow}
                aria-label={props.messages.back}
              >
                <ArrowLeft size={16} />
              </button>
              <h2 class="text-xl font-semibold tracking-tight">
                {preparedCard() ? props.messages.cardReadyTitle : props.messages.createIdentityTitle}
              </h2>
            </div>

            <Show when={errorText()}>
              <div
                role="alert"
                class="rounded-xl px-4 py-3 text-sm"
                style={{
                  background: "var(--ui-error-container)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                {errorText()}
              </div>
            </Show>

            <Show
              when={preparedCard()}
              fallback={
                <form class="space-y-4" onSubmit={(ev) => void handleGenerateCard(ev)}>
                  <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                    {props.messages.createIdentityStep1Hint}
                  </p>

                  <label class="block space-y-1.5">
                    <span class="block text-sm font-medium">
                      {props.messages.recoveryPasswordLabel}
                    </span>
                    <input
                      type="password"
                      autocomplete="new-password"
                      aria-label={props.messages.recoveryPasswordLabel}
                      placeholder={props.messages.recoveryPasswordPlaceholder}
                      class="host-field-input"
                      value={password()}
                      onInput={(e) => setPassword(e.currentTarget.value)}
                      required
                    />
                  </label>

                  <label class="block space-y-1.5">
                    <span class="block text-sm font-medium">
                      {props.messages.confirmRecoveryPasswordLabel}
                    </span>
                    <input
                      type="password"
                      autocomplete="new-password"
                      aria-label={props.messages.confirmRecoveryPasswordLabel}
                      placeholder={props.messages.confirmRecoveryPasswordPlaceholder}
                      class="host-field-input"
                      value={confirmPassword()}
                      onInput={(e) => setConfirmPassword(e.currentTarget.value)}
                      required
                    />
                  </label>

                  <label class="block space-y-1.5">
                    <span class="block text-sm font-medium">
                      {props.messages.passwordHintLabel}
                    </span>
                    <input
                      type="text"
                      aria-label={props.messages.passwordHintLabel}
                      placeholder={props.messages.passwordHintPlaceholder}
                      class="host-field-input"
                      value={passwordHint()}
                      onInput={(e) => setPasswordHint(e.currentTarget.value)}
                    />
                  </label>

                  <div class="pt-2 flex items-center justify-end gap-3">
                    <button
                      type="button"
                      class="px-4 h-10 rounded-xl text-sm font-medium border cursor-pointer"
                      style={{
                        "border-color": "var(--ui-border)",
                        color: "var(--ui-ink)",
                      }}
                      onClick={resetSubflow}
                      disabled={busy()}
                    >
                      {props.messages.cancel}
                    </button>
                    <button
                      type="submit"
                      data-testid="generate-recovery-card"
                      class="px-5 h-10 rounded-xl text-sm font-semibold transition-opacity cursor-pointer disabled:opacity-60"
                      style={{
                        background: "var(--ui-primary)",
                        color: "var(--ui-on-primary)",
                      }}
                      disabled={busy()}
                    >
                      {busy() ? props.messages.generatingCard : props.messages.generateEncryptedCard}
                    </button>
                  </div>
                </form>
              }
            >
              {(card) => (
                <div class="space-y-4">
                  <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                    {props.messages.cardReadySubtitle}
                  </p>
                  <pre
                    class="host-mono text-xs leading-relaxed p-4 rounded-xl border whitespace-pre-wrap break-all max-h-48 overflow-y-auto select-all"
                    style={{
                      background: "var(--ui-surface-recessed)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                  >
                    {card().cardArmor}
                  </pre>

                  <div class="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      data-testid="copy-recovery-text"
                      class="inline-flex items-center gap-2 px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                      style={{
                        "border-color": "var(--ui-border)",
                        background: "var(--ui-surface-low)",
                      }}
                      onClick={() => void handleCopyArmor()}
                    >
                      <Show when={copied()} fallback={<Copy size={15} />}>
                        <Check size={15} />
                      </Show>
                      <span>{copied() ? props.messages.copied : props.messages.copyRecoveryText}</span>
                    </button>
                    <button
                      type="button"
                      class="inline-flex items-center gap-2 px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                      style={{
                        "border-color": "var(--ui-border)",
                        background: "var(--ui-surface-low)",
                      }}
                      onClick={handleDownloadCard}
                    >
                      <Download size={15} />
                      <span>{props.messages.downloadRecoveryCard}</span>
                    </button>
                  </div>

                  <div class="pt-2 flex items-center justify-end gap-3">
                    <button
                      type="button"
                      data-testid="confirm-recovery-saved"
                      class="px-5 h-10 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-60"
                      style={{
                        background: "var(--ui-primary)",
                        color: "var(--ui-on-primary)",
                      }}
                      onClick={() => void handleFinishIdentity()}
                      disabled={busy()}
                    >
                      {busy() ? props.messages.finishingIdentity : props.messages.iHaveSavedIt}
                    </button>
                  </div>
                </div>
              )}
            </Show>
          </section>
        </Show>

        <Show when={view() === "join"}>
          <section
            class="rounded-2xl border p-6 sm:p-8 space-y-5"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <div class="flex items-center gap-3">
              <button
                type="button"
                class="inline-flex h-9 w-9 items-center justify-center rounded-lg border cursor-pointer"
                style={{ "border-color": "var(--ui-border)", color: "var(--ui-muted)" }}
                onClick={resetSubflow}
                aria-label={props.messages.back}
              >
                <ArrowLeft size={16} />
              </button>
              <h2 class="text-xl font-semibold tracking-tight">{props.messages.joinDeviceTitle}</h2>
            </div>

            <Show when={errorText()}>
              <div
                role="alert"
                class="rounded-xl px-4 py-3 text-sm"
                style={{
                  background: "var(--ui-error-container)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                {errorText()}
              </div>
            </Show>

            <form class="space-y-4" onSubmit={(ev) => void handleJoinDevice(ev)}>
              <label class="block space-y-1.5">
                <span class="block text-sm font-medium">{props.messages.pairingBundleLabel}</span>
                <textarea
                  rows={4}
                  class="host-field-input host-mono text-xs resize-y"
                  placeholder={props.messages.pairingBundlePlaceholder}
                  value={pairingBundle()}
                  onInput={(e) => setPairingBundle(e.currentTarget.value)}
                  required
                />
              </label>

              <Show when={pairingPending()}>
                <p class="text-sm" style={{ color: "var(--ui-muted)" }}>
                  {props.messages.pairingWaiting}
                </p>
              </Show>

              <div class="flex justify-end gap-3 pt-1">
                <button
                  type="button"
                  class="px-4 h-10 rounded-xl text-sm font-medium border cursor-pointer"
                  style={{ "border-color": "var(--ui-border)" }}
                  onClick={resetSubflow}
                >
                  {props.messages.cancel}
                </button>
                <button
                  type="submit"
                  class="px-5 h-10 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-60"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                  disabled={busy()}
                >
                  {props.messages.startPairing}
                </button>
              </div>
            </form>
          </section>
        </Show>

        <Show when={view() === "recover"}>
          <section
            class="rounded-2xl border p-6 sm:p-8 space-y-5"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <div class="flex items-center gap-3">
              <button
                type="button"
                class="inline-flex h-9 w-9 items-center justify-center rounded-lg border cursor-pointer"
                style={{ "border-color": "var(--ui-border)", color: "var(--ui-muted)" }}
                onClick={resetSubflow}
                aria-label={props.messages.back}
              >
                <ArrowLeft size={16} />
              </button>
              <h2 class="text-xl font-semibold tracking-tight">
                {props.messages.recoverIdentityTitle}
              </h2>
            </div>

            <Show when={errorText()}>
              <div
                role="alert"
                class="rounded-xl px-4 py-3 text-sm"
                style={{
                  background: "var(--ui-error-container)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                {errorText()}
              </div>
            </Show>

            <form class="space-y-4" onSubmit={(ev) => void handleRecoverIdentity(ev)}>
              <label class="block space-y-1.5">
                <span class="block text-sm font-medium">
                  {props.messages.recoveryCardArmorLabel}
                </span>
                <textarea
                  rows={4}
                  class="host-field-input host-mono text-xs resize-y"
                  placeholder={props.messages.recoveryCardArmorPlaceholder}
                  value={cardArmorInput()}
                  onInput={(e) => setCardArmorInput(e.currentTarget.value)}
                  required
                />
              </label>

              <label class="block space-y-1.5">
                <span class="block text-sm font-medium">
                  {props.messages.recoveryPasswordLabel}
                </span>
                <input
                  type="password"
                  class="host-field-input"
                  value={recoverPassword()}
                  onInput={(e) => setRecoverPassword(e.currentTarget.value)}
                  required
                />
              </label>

              <label class="block space-y-1.5">
                <span class="block text-sm font-medium">{props.messages.recoverAssistLabel}</span>
                <input
                  type="text"
                  class="host-field-input host-mono text-xs"
                  placeholder={props.messages.recoverAssistPlaceholder}
                  value={assistBundle()}
                  onInput={(e) => setAssistBundle(e.currentTarget.value)}
                />
              </label>

              <div class="flex justify-end gap-3 pt-1">
                <button
                  type="button"
                  class="px-4 h-10 rounded-xl text-sm font-medium border cursor-pointer"
                  style={{ "border-color": "var(--ui-border)" }}
                  onClick={resetSubflow}
                >
                  {props.messages.cancel}
                </button>
                <button
                  type="submit"
                  class="px-5 h-10 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-60"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                  disabled={busy()}
                >
                  {props.messages.restoreIdentityAction}
                </button>
              </div>
            </form>
          </section>
        </Show>
      </main>
    </div>
  );
}
