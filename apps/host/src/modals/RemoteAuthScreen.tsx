import { Eye, EyeOff, Lock } from "lucide-solid";
import { createSignal, onCleanup, Show } from "solid-js";
import type { HostMessageDict } from "../i18n/en.ts";
import { RemoteAuthError } from "../transport/remoteBridge.ts";
import type { RemoteAuthBridge } from "../transport/types.ts";

export interface RemoteAuthScreenProps {
  remoteAuth: RemoteAuthBridge;
  messages: HostMessageDict;
  onAuthenticated: () => void;
}

export function RemoteAuthScreen(props: RemoteAuthScreenProps) {
  const [secret, setSecret] = createSignal("");
  const [showSecret, setShowSecret] = createSignal(false);
  const [submitting, setSubmitting] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [retryCountdown, setRetryCountdown] = createSignal(0);
  let countdownTimer: number | null = null;

  const stopCountdown = () => {
    if (countdownTimer !== null) {
      window.clearInterval(countdownTimer);
      countdownTimer = null;
    }
  };

  onCleanup(() => {
    stopCountdown();
  });

  const startCountdown = (secs: number) => {
    stopCountdown();
    const initial = Math.max(1, Math.ceil(secs));
    setRetryCountdown(initial);
    countdownTimer = window.setInterval(() => {
      setRetryCountdown((prev) => {
        if (prev <= 1) {
          stopCountdown();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
  };

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    const trimmed = secret().trim();
    if (!trimmed || submitting() || retryCountdown() > 0) return;

    setSubmitting(true);
    setErrorMsg(null);
    try {
      await props.remoteAuth.login(trimmed);
      setSecret("");
      props.onAuthenticated();
    } catch (err) {
      if (err instanceof RemoteAuthError) {
        if (err.code === "RateLimited") {
          const secs = err.retryAfterSecs ?? 60;
          startCountdown(secs);
          setErrorMsg(null);
        } else if (err.code === "Unauthorized") {
          setErrorMsg(props.messages.remoteAuthInvalidSecret);
        } else {
          setErrorMsg(err.message || props.messages.remoteAuthConnectionError);
        }
      } else {
        setErrorMsg(props.messages.remoteAuthConnectionError);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const hostLabel = () => (typeof window !== "undefined" ? window.location.host : "");

  return (
    <div
      data-testid="remote-auth-screen"
      class="w-full min-h-dvh flex flex-col items-center justify-center px-5 py-8"
      style={{ background: "var(--ui-bg)", color: "var(--ui-ink)" }}
    >
      <form
        class="w-full max-w-md rounded-2xl border p-6 space-y-5"
        style={{
          background: "var(--ui-surface)",
          "border-color": "var(--ui-border)",
          "box-shadow": "var(--ui-shadow-md)",
        }}
        onSubmit={(e) => void handleSubmit(e)}
      >
        <div class="flex items-start gap-3.5">
          <div
            class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
            style={{
              background: "var(--ui-primary-container)",
              color: "var(--ui-on-primary-container)",
            }}
          >
            <Lock size={19} />
          </div>
          <div class="min-w-0 flex-1 space-y-1">
            <h1 class="text-base font-semibold tracking-tight">{props.messages.remoteAuthTitle}</h1>
            <p class="text-xs leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {props.messages.remoteAuthSubtitle}
            </p>
          </div>
        </div>

        <Show when={hostLabel()}>
          <div
            class="flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
            }}
          >
            <span style={{ color: "var(--ui-muted)" }}>{props.messages.remoteAuthHostLabel}</span>
            <span class="truncate font-mono font-medium">{hostLabel()}</span>
          </div>
        </Show>

        <div class="space-y-1.5">
          <label for="remote-auth-secret-input" class="block text-xs font-medium">
            {props.messages.remoteAuthSecretLabel}
          </label>
          <div class="relative flex items-center">
            <input
              id="remote-auth-secret-input"
              data-testid="remote-auth-secret-input"
              type={showSecret() ? "text" : "password"}
              autocomplete="current-password"
              autofocus
              value={secret()}
              placeholder={props.messages.remoteAuthSecretPlaceholder}
              disabled={submitting() || retryCountdown() > 0}
              onInput={(e) => {
                setSecret(e.currentTarget.value);
                if (errorMsg()) setErrorMsg(null);
              }}
              class="w-full rounded-xl border px-3 py-2.5 pr-10 font-mono text-sm focus:outline-none"
              style={{
                background: "var(--ui-bg)",
                "border-color": "var(--ui-border)",
                color: "var(--ui-ink)",
              }}
            />
            <button
              type="button"
              data-testid="remote-auth-toggle-visibility"
              aria-label={
                showSecret()
                  ? props.messages.remoteAuthHideSecret
                  : props.messages.remoteAuthShowSecret
              }
              title={
                showSecret()
                  ? props.messages.remoteAuthHideSecret
                  : props.messages.remoteAuthShowSecret
              }
              class="absolute right-2 flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg"
              style={{ color: "var(--ui-muted)" }}
              onClick={() => setShowSecret((v) => !v)}
            >
              <Show when={showSecret()} fallback={<Eye size={15} />}>
                <EyeOff size={15} />
              </Show>
            </button>
          </div>
        </div>

        <Show when={retryCountdown() > 0 || errorMsg()}>
          <div
            data-testid="remote-auth-error"
            class="rounded-xl border px-3 py-2 text-xs leading-relaxed"
            style={{
              background: "var(--ui-error-container)",
              "border-color": "color-mix(in srgb, var(--ui-error) 35%, transparent)",
              color: "var(--ui-on-error-container)",
            }}
          >
            {retryCountdown() > 0
              ? props.messages.remoteAuthRateLimited.replace("{seconds}", String(retryCountdown()))
              : errorMsg()}
          </div>
        </Show>

        <button
          type="submit"
          data-testid="remote-auth-submit"
          disabled={!secret().trim() || submitting() || retryCountdown() > 0}
          class="w-full h-10 rounded-xl text-sm font-semibold cursor-pointer transition-opacity disabled:opacity-50 disabled:cursor-not-allowed"
          style={{
            background: "var(--ui-primary)",
            color: "var(--ui-on-primary)",
          }}
        >
          {submitting() ? props.messages.remoteAuthSubmitting : props.messages.remoteAuthSubmit}
        </button>
      </form>
    </div>
  );
}
