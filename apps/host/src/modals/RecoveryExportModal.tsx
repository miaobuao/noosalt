import { createEffect, createMemo, createSignal, Show } from "solid-js";
import { Check, Copy, Download, Eye, EyeOff, Lock, LockOpen, ShieldAlert } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type { ExportedRecoveryCard, HostBridge } from "../transport/types.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

function formatGroupedHex(hex: string): string {
  const clean = hex.trim().toLowerCase();
  const short = clean.length > 24 ? `${clean.slice(0, 12)}${clean.slice(-12)}` : clean;
  return short.replace(/(.{4})(?=.)/g, "$1 ");
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
}

function passwordStrength(pwd: string): "weak" | "fair" | "strong" {
  if (pwd.length < 8) return "weak";
  let variety = 0;
  if (/[a-z]/.test(pwd)) variety++;
  if (/[A-Z]/.test(pwd)) variety++;
  if (/[0-9]/.test(pwd)) variety++;
  if (/[^A-Za-z0-9]/.test(pwd)) variety++;
  if (pwd.length >= 12 && variety >= 3) return "strong";
  if (pwd.length >= 10 || variety >= 2) return "fair";
  return "weak";
}

export interface RecoveryExportModalProps {
  open: boolean;
  bridge: HostBridge;
  nodeId: number | null;
  hasSealedRoot: boolean;
  messages: HostMessageDict;
  resolveExportLabel?: () => Promise<string | null>;
  onClose: () => void;
  onOpenDevices: () => void;
  onExported: () => Promise<void>;
}

export function RecoveryExportModal(props: RecoveryExportModalProps) {
  const [password, setPassword] = createSignal("");
  const [confirmPassword, setConfirmPassword] = createSignal("");
  const [showPassword, setShowPassword] = createSignal(false);
  const [hint, setHint] = createSignal("");
  const [plaintextConfirmed, setPlaintextConfirmed] = createSignal(false);
  const [exported, setExported] = createSignal<ExportedRecoveryCard | null>(null);
  const [copied, setCopied] = createSignal(false);
  const [downloaded, setDownloaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  createEffect(() => {
    if (!props.open) {
      setPassword("");
      setConfirmPassword("");
      setShowPassword(false);
      setHint("");
      setPlaintextConfirmed(false);
      setExported(null);
      setCopied(false);
      setDownloaded(false);
      setErrorText(null);
    }
  });

  const isPlaintext = () => password().length === 0;
  const strength = createMemo(() => (password().length > 0 ? passwordStrength(password()) : null));

  const canExport = () => {
    if (busy() || props.nodeId === null || !props.hasSealedRoot) return false;
    if (isPlaintext()) return plaintextConfirmed();
    return password() === confirmPassword();
  };

  const handleExport = async (ev: Event) => {
    ev.preventDefault();
    if (!canExport() || props.nodeId === null) return;
    const pwd = password();
    if (pwd.length > 0 && pwd !== confirmPassword()) {
      setErrorText(props.messages.passwordsMismatch);
      return;
    }
    setBusy(true);
    setErrorText(null);
    try {
      const trimmedHint = hint().trim();
      const exportLabel = (await props.resolveExportLabel?.().catch(() => null)) ?? null;
      const res = await props.bridge.invoke<ExportedRecoveryCard>("export_recovery_card", {
        nodeId: props.nodeId,
        password: pwd.length > 0 ? pwd : null,
        hint: trimmedHint.length > 0 ? trimmedHint : null,
        label: exportLabel,
      });
      setExported(res.result);
      setCopied(false);
      setDownloaded(false);
      await props.onExported();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    const card = exported();
    if (!card) return;
    await copyText(card.cardArmor);
    setCopied(true);
  };

  const handleDownload = () => {
    const card = exported();
    if (!card) return;
    const blob = new Blob([card.cardArmor], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `space-recovery-${card.userHex.slice(0, 8)}.space-card`;
    a.click();
    URL.revokeObjectURL(url);
    setDownloaded(true);
  };

  return (
    <TopLayerDialog
      open={props.open}
      dismissible={!exported()}
      title={exported() ? props.messages.saveCardTitle : props.messages.exportRecoveryTitle}
      subtitle={
        exported() ? props.messages.saveCardDesc : props.messages.exportRecoverySubtitle
      }
      wide={true}
      closeLabel={props.messages.close}
      testId="recovery-export-dialog"
      onClose={props.onClose}
      footer={
        <Show
          when={exported()}
          fallback={
            <>
              <button
                type="button"
                class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                style={{
                  "border-color": "var(--ui-border)",
                  background: "var(--ui-surface)",
                  color: "var(--ui-ink)",
                }}
                onClick={props.onClose}
              >
                {props.messages.cancel}
              </button>
              <Show when={props.hasSealedRoot}>
                <button
                  type="submit"
                  form="recovery-export-form"
                  data-testid="recovery-export-submit"
                  disabled={!canExport()}
                  class="px-5 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                >
                  {busy() ? props.messages.exportingRecovery : props.messages.exportRecoveryAction}
                </button>
              </Show>
            </>
          }
        >
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => {
              setExported(null);
              setPassword("");
              setConfirmPassword("");
              setPlaintextConfirmed(false);
              setErrorText(null);
            }}
          >
            {props.messages.exportAnotherBackup}
          </button>
          <button
            type="button"
            data-testid="recovery-export-done-btn"
            class="px-5 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={props.onClose}
          >
            {props.messages.done}
          </button>
        </Show>
      }
    >
      <Show
        when={props.hasSealedRoot}
        fallback={
          <div class="space-y-4">
            <div
              class="rounded-xl border p-4 space-y-2"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <div class="flex items-center gap-2 text-sm font-semibold">
                <ShieldAlert size={16} />
                <span>{props.messages.exportRecoveryNoRootTitle}</span>
              </div>
              <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                {props.messages.exportRecoveryNoRootBody}
              </p>
            </div>
            <div class="flex justify-end">
              <button
                type="button"
                class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
                style={{
                  background: "var(--ui-primary)",
                  color: "var(--ui-on-primary)",
                }}
                onClick={() => {
                  props.onClose();
                  props.onOpenDevices();
                }}
              >
                {props.messages.exportRecoveryOpenDevices}
              </button>
            </div>
          </div>
        }
      >
        <Show
          when={exported()}
          fallback={
            <form id="recovery-export-form" class="space-y-4" onSubmit={handleExport}>
              <label class="block space-y-1.5">
                <span class="text-sm font-medium">{props.messages.passwordOptionalLabel}</span>
                <div class="relative">
                  <input
                    type={showPassword() ? "text" : "password"}
                    data-testid="recovery-export-password"
                    aria-label={props.messages.passwordOptionalLabel}
                    placeholder={props.messages.passwordPlaceholder}
                    value={password()}
                    onInput={(e) => {
                      setPassword(e.currentTarget.value);
                      setErrorText(null);
                    }}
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
                      showPassword() ? props.messages.hidePassword : props.messages.showPassword
                    }
                    class="absolute right-2 top-1/2 -translate-y-1/2 w-7 h-7 inline-flex items-center justify-center rounded-md cursor-pointer"
                    style={{ color: "var(--ui-muted)" }}
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    <Show when={showPassword()} fallback={<Eye size={15} />}>
                      <EyeOff size={15} />
                    </Show>
                  </button>
                </div>
              </label>

              <Show when={strength()}>
                {(lvl) => (
                  <div class="space-y-1.5">
                    <div class="grid grid-cols-3 gap-1.5 h-1.5">
                      <div
                        class="rounded-full"
                        style={{
                          background:
                            lvl() === "weak"
                              ? "var(--ui-error)"
                              : lvl() === "fair"
                                ? "var(--ui-warning)"
                                : "var(--ui-success)",
                        }}
                      />
                      <div
                        class="rounded-full"
                        style={{
                          background:
                            lvl() === "fair"
                              ? "var(--ui-warning)"
                              : lvl() === "strong"
                                ? "var(--ui-success)"
                                : "var(--ui-border)",
                        }}
                      />
                      <div
                        class="rounded-full"
                        style={{
                          background:
                            lvl() === "strong" ? "var(--ui-success)" : "var(--ui-border)",
                        }}
                      />
                    </div>
                    <div class="text-xs" style={{ color: "var(--ui-muted)" }}>
                      {lvl() === "strong"
                        ? props.messages.passwordStrengthStrong
                        : lvl() === "fair"
                          ? props.messages.passwordStrengthFair
                          : props.messages.passwordStrengthWeak}
                    </div>
                  </div>
                )}
              </Show>

              <Show when={!isPlaintext()}>
                <label class="block space-y-1.5">
                  <span class="text-sm font-medium">{props.messages.confirmPasswordLabel}</span>
                  <input
                    type={showPassword() ? "text" : "password"}
                    data-testid="recovery-export-confirm-password"
                    aria-label={props.messages.confirmPasswordLabel}
                    placeholder={props.messages.confirmPasswordPlaceholder}
                    value={confirmPassword()}
                    onInput={(e) => {
                      setConfirmPassword(e.currentTarget.value);
                      setErrorText(null);
                    }}
                    class="w-full h-10 px-3.5 rounded-xl border text-sm"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color":
                        confirmPassword().length > 0 && password() !== confirmPassword()
                          ? "var(--ui-error)"
                          : "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                  />
                  <Show when={confirmPassword().length > 0 && password() !== confirmPassword()}>
                    <p class="text-xs m-0" style={{ color: "var(--ui-error)" }}>
                      {props.messages.passwordsMismatch}
                    </p>
                  </Show>
                </label>
              </Show>

              <label class="block space-y-1.5">
                <span class="text-sm font-medium">{props.messages.passwordHintLabel}</span>
                <input
                  type="text"
                  maxLength={256}
                  data-testid="recovery-export-hint"
                  aria-label={props.messages.passwordHintLabel}
                  placeholder={props.messages.passwordHintPlaceholder}
                  value={hint()}
                  onInput={(e) => setHint(e.currentTarget.value)}
                  class="w-full h-10 px-3.5 rounded-xl border text-sm"
                  style={{
                    background: "var(--ui-surface-low)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-ink)",
                  }}
                />
              </label>

              <Show when={isPlaintext()}>
                <div
                  data-testid="recovery-export-plaintext-warning"
                  class="rounded-xl border p-3.5 space-y-2.5 text-xs"
                  style={{
                    background: "var(--ui-warning-container)",
                    "border-color": "color-mix(in srgb, var(--ui-warning) 35%, transparent)",
                    color: "var(--ui-on-warning-container)",
                  }}
                >
                  <div class="font-semibold flex items-center gap-1.5">
                    <LockOpen size={14} />
                    <span>{props.messages.exportRecoveryUnencryptedTitle}</span>
                  </div>
                  <p class="leading-relaxed opacity-90">
                    {props.messages.exportRecoveryUnencryptedWarning}
                  </p>
                  <label class="flex items-start gap-2.5 cursor-pointer select-none font-medium">
                    <input
                      type="checkbox"
                      data-testid="recovery-export-plaintext-confirm"
                      checked={plaintextConfirmed()}
                      onChange={(e) => setPlaintextConfirmed(e.currentTarget.checked)}
                      class="mt-0.5 cursor-pointer"
                    />
                    <span class="leading-snug">
                      {props.messages.exportRecoveryUnencryptedConfirm}
                    </span>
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
            </form>
          }
        >
          {(card) => (
            <div class="space-y-4">
              <div
                class="rounded-xl border p-3.5 text-xs space-y-2"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <div class="flex items-center justify-between gap-2">
                  <span style={{ color: "var(--ui-muted)" }}>
                    {props.messages.identityIdLabel}
                  </span>
                  <span class="host-mono">{formatGroupedHex(card().userHex)}</span>
                </div>
                <div class="flex items-center justify-between gap-2">
                  <span
                    class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium"
                    style={{
                      background: card().isEncrypted
                        ? "var(--ui-primary-container)"
                        : "var(--ui-warning-container)",
                      color: card().isEncrypted
                        ? "var(--ui-on-primary-container)"
                        : "var(--ui-on-warning-container)",
                    }}
                  >
                    <Show when={card().isEncrypted} fallback={<LockOpen size={11} />}>
                      <Lock size={11} />
                    </Show>
                    <span>
                      {card().isEncrypted
                        ? props.messages.exportRecoveryEncryptedBadge
                        : props.messages.exportRecoveryPlaintextBadge}
                    </span>
                  </span>
                </div>
                <Show when={card().hint}>
                  <div>
                    {props.messages.hintPrefix} {card().hint}
                  </div>
                </Show>
              </div>

              <div
                class="rounded-xl border p-4 overflow-x-auto"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <pre
                  data-testid="recovery-export-armor"
                  class="host-mono text-xs leading-relaxed whitespace-pre-wrap break-all select-all"
                >
                  {card().cardArmor}
                </pre>
              </div>

              <div class="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  data-testid="recovery-export-copy"
                  class="inline-flex items-center gap-2 px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                  style={{
                    "border-color": "var(--ui-border)",
                    background: "var(--ui-surface-low)",
                    color: "var(--ui-ink)",
                  }}
                  onClick={() => void handleCopy()}
                >
                  <Show when={copied()} fallback={<Copy size={15} />}>
                    <Check size={15} />
                  </Show>
                  <span>
                    {copied() ? props.messages.copied : props.messages.copyRecoveryText}
                  </span>
                </button>
                <button
                  type="button"
                  data-testid="recovery-export-download"
                  class="inline-flex items-center gap-2 px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                  style={{
                    "border-color": "var(--ui-border)",
                    background: "var(--ui-surface-low)",
                    color: "var(--ui-ink)",
                  }}
                  onClick={handleDownload}
                >
                  <Download size={15} />
                  <span>
                    {downloaded() ? props.messages.saved : props.messages.saveCardFile}
                  </span>
                </button>
              </div>
            </div>
          )}
        </Show>
      </Show>
    </TopLayerDialog>
  );
}
