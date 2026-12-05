import { createEffect, createSignal, onCleanup, Show } from "solid-js";
import {
  AlertTriangle,
  Bell,
  Camera,
  Check,
  Copy,
  KeyRound,
  QrCode,
  Radio,
  RotateCcw,
  ShieldCheck,
  X,
} from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import {
  getNotificationPermissionState,
  requestNotificationPermissionFromGesture,
  type NotificationPermissionState,
} from "../pwa/webPush.ts";
import {
  invokePushAgentPublicStatus,
  invokePushClearCustomAgent,
  invokePushGetClientStatus,
  invokePushIssueInviteUri,
  invokePushSetCustomAgent,
} from "../transport/pushClient.ts";
import type {
  HostBridge,
  IssuedPushInviteInfo,
  PushAgentPublicStatusInfo,
  PushClientStatusInfo,
} from "../transport/types.ts";
import { isCameraQrScanSupported, QrCodeSvg, QrScannerDialog } from "./QrScannerDialog.tsx";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

const PUSH_INVITE_URI_PREFIX = "push-invite://v1/";
const PUSH_AGENT_URI_PREFIX = "push-agent://v1/";

function shortHex(hex: string): string {
  const clean = hex.trim();
  return clean.length <= 14 ? clean : `${clean.slice(0, 8)}…${clean.slice(-6)}`;
}

function isValidPushRelayUriPrefix(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    (trimmed.startsWith(PUSH_INVITE_URI_PREFIX) &&
      trimmed.length > PUSH_INVITE_URI_PREFIX.length) ||
    (trimmed.startsWith(PUSH_AGENT_URI_PREFIX) && trimmed.length > PUSH_AGENT_URI_PREFIX.length)
  );
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const mountRoot = document.querySelector("dialog[open]") ?? document.body;
    if (!mountRoot) return false;
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.readOnly = true;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    mountRoot.appendChild(ta);
    try {
      ta.focus({ preventScroll: true });
      ta.select();
      return document.execCommand("copy");
    } catch {
      return false;
    } finally {
      ta.value = "";
      ta.remove();
    }
  }
}

export interface PushCustomAgentModalProps {
  open: boolean;
  bridge: HostBridge;
  nodeId: number | null;
  messages: HostMessageDict;
  onClose: () => void;
  onChanged?: (updated: PushClientStatusInfo) => void | Promise<void>;
}

/**
 * Trusted host modal for connecting a custom notification relay (`push-invite://v1/...` or
 * `push-agent://v1/...`) so secret invite tokens never pass through sandboxed app iframes.
 */
export function PushCustomAgentModal(props: PushCustomAgentModalProps) {
  const [status, setStatus] = createSignal<PushClientStatusInfo | null>(null);
  const [uriInput, setUriInput] = createSignal("");
  const [loading, setLoading] = createSignal(false);
  const [submitting, setSubmitting] = createSignal(false);
  const [clearing, setClearing] = createSignal(false);
  const [confirmResetPrivate, setConfirmResetPrivate] = createSignal(false);
  const [scannerOpen, setScannerOpen] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);
  let sessionGen = 0;

  const canScanQr = isCameraQrScanSupported();

  const isCurrentSession = (gen: number, nid: number): boolean =>
    gen === sessionGen && props.open && props.nodeId === nid;

  const resetAllState = () => {
    setStatus(null);
    setUriInput("");
    setLoading(false);
    setSubmitting(false);
    setClearing(false);
    setConfirmResetPrivate(false);
    setScannerOpen(false);
    setErrorText(null);
  };

  onCleanup(() => {
    sessionGen += 1;
    resetAllState();
  });

  const loadStatus = async (activeNodeId: number, gen: number) => {
    setLoading(true);
    setErrorText(null);
    try {
      const next = await invokePushGetClientStatus(props.bridge, activeNodeId);
      if (!isCurrentSession(gen, activeNodeId)) return;
      setStatus(next);
    } catch (err) {
      if (!isCurrentSession(gen, activeNodeId)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, activeNodeId)) {
        setLoading(false);
      }
    }
  };

  createEffect(() => {
    const isOpen = props.open;
    const nid = props.nodeId;
    sessionGen += 1;
    const gen = sessionGen;
    resetAllState();
    if (!isOpen || nid === null) return;
    void loadStatus(nid, gen);
  });

  const handleConnect = async (ev: Event) => {
    ev.preventDefault();
    const nid = props.nodeId;
    if (nid === null || submitting()) return;
    const trimmed = uriInput().trim();
    if (!isValidPushRelayUriPrefix(trimmed)) {
      setErrorText(props.messages.pushCustomRelayInvalidUri);
      return;
    }
    const gen = sessionGen;
    setConfirmResetPrivate(false);
    setSubmitting(true);
    setErrorText(null);
    try {
      const updated = await invokePushSetCustomAgent(props.bridge, nid, trimmed);
      if (!isCurrentSession(gen, nid)) return;
      setConfirmResetPrivate(false);
      setStatus(updated);
      setUriInput("");
      await props.onChanged?.(updated);
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setSubmitting(false);
      }
    }
  };

  const handleResetToAutomatic = async () => {
    const nid = props.nodeId;
    if (nid === null || clearing()) return;
    if (status()?.customAgentHasToken && !confirmResetPrivate()) {
      setConfirmResetPrivate(true);
      return;
    }
    const gen = sessionGen;
    setClearing(true);
    setErrorText(null);
    try {
      const updated = await invokePushClearCustomAgent(props.bridge, nid);
      if (!isCurrentSession(gen, nid)) return;
      setConfirmResetPrivate(false);
      setStatus(updated);
      await props.onChanged?.(updated);
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setClearing(false);
      }
    }
  };

  return (
    <>
      <TopLayerDialog
        open={props.open}
        wide={true}
        dismissible={true}
        onClose={props.onClose}
        closeLabel={props.messages.close}
        testId="push-custom-agent-dialog"
        title={props.messages.pushCustomRelayTitle}
        subtitle={props.messages.pushCustomRelaySubtitle}
        footer={
          <button
            type="button"
            data-testid="push-custom-agent-done-btn"
            class="px-4 h-9 rounded-xl border text-sm font-medium cursor-pointer"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
            }}
            onClick={props.onClose}
          >
            {props.messages.done}
          </button>
        }
      >
        <div class="space-y-5">
          <div
            class="flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-muted)",
            }}
          >
            <ShieldCheck
              size={15}
              class="mt-0.5 shrink-0"
              style={{ color: "var(--ui-primary)" }}
            />
            <span>{props.messages.pushCustomRelaySyncHint}</span>
          </div>

          <Show when={!loading() && status()?.isCustomAgent ? status() : null}>
            {(st) => (
              <div
                data-testid="push-custom-agent-active-card"
                class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border p-3.5"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <div class="min-w-0 space-y-1">
                  <div
                    class="text-[11px] font-semibold uppercase tracking-wide"
                    style={{ color: "var(--ui-muted)" }}
                  >
                    {props.messages.pushCustomRelayActiveHeading}
                  </div>
                  <div class="flex flex-wrap items-center gap-2">
                    <Radio size={14} style={{ color: "var(--ui-primary)" }} />
                    <span
                      class="text-sm font-semibold truncate"
                      style={{ color: "var(--ui-ink)" }}
                    >
                      {st().activeAgentLabel || props.messages.pushCustomRelayActiveFallback}
                    </span>
                    <span
                      class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium"
                      style={{
                        background: "var(--ui-primary-container)",
                        color: "var(--ui-on-primary-container)",
                      }}
                    >
                      <KeyRound size={11} />
                      <span>
                        {st().customAgentHasToken
                          ? props.messages.pushCustomRelayPrivateBadge
                          : props.messages.pushCustomRelayPublicBadge}
                      </span>
                    </span>
                  </div>
                  <Show when={st().activeAgentEndpointHex}>
                    {(ep) => (
                      <div class="host-mono text-xs" style={{ color: "var(--ui-muted)" }}>
                        {shortHex(ep())}
                      </div>
                    )}
                  </Show>
                  <Show when={confirmResetPrivate()}>
                    <p
                      data-testid="push-custom-agent-reset-warning"
                      class="m-0 pt-1 text-xs leading-relaxed"
                      style={{ color: "var(--ui-error)" }}
                    >
                      {props.messages.pushCustomRelayResetPrivateHint}
                    </p>
                  </Show>
                </div>
                <button
                  type="button"
                  data-testid="push-custom-agent-clear-btn"
                  disabled={clearing()}
                  class="inline-flex h-9 shrink-0 items-center justify-center gap-1.5 rounded-xl border px-3.5 text-xs font-semibold cursor-pointer disabled:opacity-50"
                  style={{
                    background: confirmResetPrivate()
                      ? "var(--ui-error-container)"
                      : "var(--ui-surface)",
                    "border-color": confirmResetPrivate()
                      ? "var(--ui-error)"
                      : "var(--ui-border)",
                    color: confirmResetPrivate()
                      ? "var(--ui-on-error-container)"
                      : "var(--ui-ink)",
                  }}
                  onClick={() => void handleResetToAutomatic()}
                >
                  <RotateCcw size={13} />
                  <span>
                    {clearing()
                      ? props.messages.pushCustomRelayResetting
                      : confirmResetPrivate()
                        ? props.messages.pushCustomRelayConfirmResetAction
                        : props.messages.pushCustomRelayResetAction}
                  </span>
                </button>
              </div>
            )}
          </Show>

          <form noValidate class="space-y-2.5" onSubmit={(ev) => void handleConnect(ev)}>
            <div class="flex items-center justify-between gap-2">
              <label
                for="push-custom-agent-uri-input"
                class="block text-xs font-semibold"
                style={{ color: "var(--ui-ink)" }}
              >
                {props.messages.pushCustomRelayUriLabel}
              </label>
              <Show when={canScanQr}>
                <button
                  type="button"
                  data-testid="push-custom-agent-scan-btn"
                  class="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium cursor-pointer"
                  style={{
                    background: "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-ink)",
                  }}
                  onClick={() => setScannerOpen(true)}
                >
                  <Camera size={13} />
                  <span>{props.messages.pushCustomRelayScanAction}</span>
                </button>
              </Show>
            </div>
            <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
              <input
                id="push-custom-agent-uri-input"
                type="text"
                data-testid="push-custom-agent-uri-input"
                autocomplete="off"
                spellcheck={false}
                placeholder={props.messages.pushCustomRelayUriPlaceholder}
                value={uriInput()}
                onInput={(e) => {
                  setUriInput(e.currentTarget.value);
                  if (confirmResetPrivate()) setConfirmResetPrivate(false);
                  if (errorText()) setErrorText(null);
                }}
                class="host-field-input host-mono min-w-0 flex-1 text-xs"
              />
              <button
                type="submit"
                data-testid="push-custom-agent-submit-btn"
                disabled={submitting() || props.nodeId === null}
                class="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 px-4 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                style={{
                  background: "var(--ui-primary)",
                  color: "var(--ui-on-primary)",
                }}
              >
                <Bell size={14} />
                <span>
                  {submitting()
                    ? props.messages.pushCustomRelayConnecting
                    : props.messages.pushCustomRelayConnectAction}
                </span>
              </button>
            </div>
          </form>

          <Show when={errorText()}>
            {(err) => (
              <div
                role="alert"
                data-testid="push-custom-agent-error"
                class="flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
                style={{
                  background: "var(--ui-error-container)",
                  "border-color": "var(--ui-error)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                <AlertTriangle size={14} class="mt-0.5 shrink-0" />
                <span>{err()}</span>
              </div>
            )}
          </Show>
        </div>
      </TopLayerDialog>

      <QrScannerDialog
        open={scannerOpen()}
        messages={props.messages}
        onClose={() => setScannerOpen(false)}
        onDetected={(val) => {
          setScannerOpen(false);
          setUriInput(val);
          if (confirmResetPrivate()) setConfirmResetPrivate(false);
          if (errorText()) setErrorText(null);
        }}
      />
    </>
  );
}

export interface PushIssueInviteModalProps {
  open: boolean;
  bridge: HostBridge;
  nodeId: number | null;
  messages: HostMessageDict;
  onClose: () => void;
  onChanged?: () => void | Promise<void>;
}

/**
 * Trusted desktop-only modal for issuing a one-time private notification relay invite
 * (`push-invite://v1/...`) with an inline QR code and copy action.
 */
export function PushIssueInviteModal(props: PushIssueInviteModalProps) {
  const [agentStatus, setAgentStatus] = createSignal<PushAgentPublicStatusInfo | null>(null);
  const [labelInput, setLabelInput] = createSignal("");
  const [issuedInvite, setIssuedInvite] = createSignal<IssuedPushInviteInfo | null>(null);
  const [showQr, setShowQr] = createSignal(true);
  const [loading, setLoading] = createSignal(false);
  const [issuing, setIssuing] = createSignal(false);
  const [copied, setCopied] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);
  let sessionGen = 0;
  let copyTimer: number | null = null;

  const isCurrentSession = (gen: number, nid: number): boolean =>
    gen === sessionGen && props.open && props.nodeId === nid;

  const clearCopyTimer = () => {
    if (copyTimer !== null) {
      window.clearTimeout(copyTimer);
      copyTimer = null;
    }
  };

  const resetAllState = () => {
    clearCopyTimer();
    setAgentStatus(null);
    setLabelInput("");
    setIssuedInvite(null);
    setShowQr(true);
    setLoading(false);
    setIssuing(false);
    setCopied(false);
    setErrorText(null);
  };

  onCleanup(() => {
    sessionGen += 1;
    resetAllState();
  });

  const loadAgentStatus = async (activeNodeId: number, gen: number) => {
    setLoading(true);
    setErrorText(null);
    try {
      const next = await invokePushAgentPublicStatus(props.bridge, activeNodeId);
      if (!isCurrentSession(gen, activeNodeId)) return;
      setAgentStatus(next);
    } catch (err) {
      if (!isCurrentSession(gen, activeNodeId)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, activeNodeId)) {
        setLoading(false);
      }
    }
  };

  createEffect(() => {
    const isOpen = props.open;
    const nid = props.nodeId;
    sessionGen += 1;
    const gen = sessionGen;
    resetAllState();
    if (!isOpen || nid === null) return;
    void loadAgentStatus(nid, gen);
  });

  const handleIssueInvite = async (ev: Event) => {
    ev.preventDefault();
    const nid = props.nodeId;
    if (nid === null || issuing()) return;
    const label = labelInput().trim();
    if (!label) {
      setErrorText(props.messages.pushIssueInviteLabelRequired);
      return;
    }
    const gen = sessionGen;
    setIssuing(true);
    setErrorText(null);
    try {
      const issued = await invokePushIssueInviteUri(props.bridge, nid, label);
      if (!isCurrentSession(gen, nid)) return;
      setIssuedInvite(issued);
      setShowQr(true);
      setLabelInput("");
      await props.onChanged?.();
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setIssuing(false);
      }
    }
  };

  const canIssue = () => {
    const st = agentStatus();
    return Boolean(st && st.platformSupported && props.nodeId !== null);
  };

  return (
    <TopLayerDialog
      open={props.open}
      wide={true}
      dismissible={true}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="push-issue-invite-dialog"
      title={props.messages.pushIssueInviteTitle}
      subtitle={props.messages.pushIssueInviteSubtitle}
      footer={
        <button
          type="button"
          data-testid="push-issue-invite-done-btn"
          class="px-4 h-9 rounded-xl border text-sm font-medium cursor-pointer"
          style={{
            background: "var(--ui-surface)",
            "border-color": "var(--ui-border)",
            color: "var(--ui-ink)",
          }}
          onClick={props.onClose}
        >
          {props.messages.done}
        </button>
      }
    >
      <div class="space-y-5">
        <Show when={!loading() && agentStatus() && !agentStatus()!.platformSupported}>
          <div
            data-testid="push-issue-invite-unsupported"
            class="flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-muted)",
            }}
          >
            <AlertTriangle size={15} class="mt-0.5 shrink-0" />
            <span>{props.messages.pushIssueInviteUnsupportedNotice}</span>
          </div>
        </Show>

        <Show
          when={
            !loading() && agentStatus()?.platformSupported && agentStatus()?.mode === "off"
          }
        >
          <div
            data-testid="push-issue-invite-off-notice"
            class="flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
            style={{
              background: "var(--ui-warning-container)",
              "border-color": "var(--ui-warning)",
              color: "var(--ui-on-warning-container)",
            }}
          >
            <AlertTriangle size={15} class="mt-0.5 shrink-0" />
            <span>{props.messages.pushIssueInviteOffNotice}</span>
          </div>
        </Show>

        <Show when={issuedInvite()}>
          {(issued) => (
            <div
              data-testid="push-issued-invite-card"
              class="rounded-xl border p-4 space-y-3.5"
              style={{
                background: "var(--ui-warning-container)",
                "border-color": "var(--ui-warning)",
                color: "var(--ui-on-warning-container)",
              }}
            >
              <div class="flex items-start justify-between gap-2">
                <div class="flex items-start gap-2 min-w-0">
                  <AlertTriangle size={16} class="mt-0.5 shrink-0" />
                  <div class="min-w-0 space-y-0.5">
                    <div class="text-sm font-semibold">
                      {props.messages.pushIssueInviteOneTimeTitle}
                    </div>
                    <p class="text-xs leading-relaxed opacity-90 m-0">
                      {props.messages.pushIssueInviteOneTimeWarning}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={props.messages.close}
                  class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg cursor-pointer"
                  style={{ color: "var(--ui-on-warning-container)" }}
                  onClick={() => setIssuedInvite(null)}
                >
                  <X size={14} />
                </button>
              </div>

              <Show when={showQr()}>
                <div class="flex justify-center py-1">
                  <QrCodeSvg
                    value={issued().inviteUri}
                    size={184}
                    label={props.messages.pushIssueInviteQrAlt}
                  />
                </div>
              </Show>

              <div
                data-testid="push-issued-invite-uri"
                class="rounded-lg border px-3 py-2.5 host-mono text-xs break-all select-all"
                style={{
                  background: "var(--ui-surface)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-ink)",
                }}
              >
                {issued().inviteUri}
              </div>

              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="text-xs font-medium">{issued().label}</div>
                <div class="flex items-center gap-2">
                  <button
                    type="button"
                    class="inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-semibold cursor-pointer"
                    style={{
                      background: "var(--ui-surface)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                    onClick={() => setShowQr((prev) => !prev)}
                  >
                    <QrCode size={13} />
                    <span>{showQr() ? props.messages.qrHideCode : props.messages.qrShowCode}</span>
                  </button>
                  <button
                    type="button"
                    data-testid="push-issued-invite-copy-btn"
                    class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3.5 text-xs font-semibold cursor-pointer"
                    style={{
                      background: "var(--ui-primary)",
                      color: "var(--ui-on-primary)",
                    }}
                    onClick={async () => {
                      const gen = sessionGen;
                      if (await copyText(issued().inviteUri)) {
                        setCopied(true);
                        clearCopyTimer();
                        copyTimer = window.setTimeout(() => {
                          copyTimer = null;
                          if (gen === sessionGen && props.open) {
                            setCopied(false);
                          }
                        }, 1800);
                      }
                    }}
                  >
                    <Show when={copied()} fallback={<Copy size={13} />}>
                      <Check size={13} />
                    </Show>
                    <span>
                      {copied() ? props.messages.copied : props.messages.pushIssueInviteCopyAction}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          )}
        </Show>

        <form noValidate class="space-y-2.5" onSubmit={(ev) => void handleIssueInvite(ev)}>
          <label
            for="push-issue-invite-label-input"
            class="block text-xs font-semibold"
            style={{ color: "var(--ui-ink)" }}
          >
            {props.messages.pushIssueInviteLabelField}
          </label>
          <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
            <input
              id="push-issue-invite-label-input"
              type="text"
              data-testid="push-issue-invite-label-input"
              autocomplete="off"
              maxLength={64}
              placeholder={props.messages.pushIssueInviteLabelPlaceholder}
              value={labelInput()}
              disabled={!canIssue() || issuing()}
              onInput={(e) => {
                setLabelInput(e.currentTarget.value);
                if (errorText()) setErrorText(null);
              }}
              class="host-field-input min-w-0 flex-1 text-sm"
            />
            <button
              type="submit"
              data-testid="push-issue-invite-submit-btn"
              disabled={!canIssue() || issuing()}
              class="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 px-4 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
            >
              <KeyRound size={14} />
              <span>
                {issuing()
                  ? props.messages.pushIssueInviteCreating
                  : props.messages.pushIssueInviteCreateAction}
              </span>
            </button>
          </div>
        </form>

        <Show when={errorText()}>
          {(err) => (
            <div
              role="alert"
              data-testid="push-issue-invite-error"
              class="flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
              style={{
                background: "var(--ui-error-container)",
                "border-color": "var(--ui-error)",
                color: "var(--ui-on-error-container)",
              }}
            >
              <AlertTriangle size={14} class="mt-0.5 shrink-0" />
              <span>{err()}</span>
            </div>
          )}
        </Show>
      </div>
    </TopLayerDialog>
  );
}

export interface PushPermissionModalProps {
  open: boolean;
  messages: HostMessageDict;
  onResolve: (permission: NotificationPermissionState) => void;
}

/**
 * Trusted top-level modal so `Notification.requestPermission()` executes directly inside
 * a genuine top-level user gesture (required by iOS Safari 16.4+ PWAs and Firefox when
 * triggered from a sandboxed opaque-origin Settings iframe).
 */
export function PushPermissionModal(props: PushPermissionModalProps) {
  const [requesting, setRequesting] = createSignal(false);

  createEffect(() => {
    if (!props.open) {
      setRequesting(false);
    }
  });

  const handleDismiss = () => {
    if (requesting()) return;
    props.onResolve(getNotificationPermissionState());
  };

  const handleAllow = () => {
    if (requesting()) return;
    // Start `Notification.requestPermission()` synchronously before any await so browsers
    // preserve HTML transient user activation on iOS Safari 16.4+ PWAs and Firefox.
    const permissionPromise = requestNotificationPermissionFromGesture();
    setRequesting(true);
    void permissionPromise
      .then((perm) => {
        setRequesting(false);
        props.onResolve(perm);
      })
      .catch(() => {
        setRequesting(false);
        props.onResolve(getNotificationPermissionState());
      });
  };

  return (
    <TopLayerDialog
      open={props.open}
      wide={false}
      dismissible={!requesting()}
      onClose={handleDismiss}
      closeLabel={props.messages.close}
      testId="push-permission-dialog"
      title={props.messages.pushPermissionModalTitle}
      subtitle={props.messages.pushPermissionModalSubtitle}
      footer={
        <div class="flex items-center justify-end gap-2">
          <button
            type="button"
            data-testid="push-permission-cancel-btn"
            disabled={requesting()}
            class="px-4 h-9 rounded-xl border text-sm font-medium cursor-pointer disabled:opacity-50"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
            }}
            onClick={handleDismiss}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            data-testid="push-permission-allow-btn"
            disabled={requesting()}
            class="inline-flex h-9 items-center justify-center gap-1.5 px-4 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={handleAllow}
          >
            <Bell size={14} />
            <span>
              {requesting()
                ? props.messages.pushPermissionModalRequesting
                : props.messages.pushPermissionModalAllowAction}
            </span>
          </button>
        </div>
      }
    >
      <div
        class="flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-xs leading-relaxed"
        style={{
          background: "var(--ui-surface-low)",
          "border-color": "var(--ui-border)",
          color: "var(--ui-muted)",
        }}
      >
        <ShieldCheck
          size={15}
          class="mt-0.5 shrink-0"
          style={{ color: "var(--ui-primary)" }}
        />
        <span>{props.messages.pushPermissionModalBody}</span>
      </div>
    </TopLayerDialog>
  );
}
