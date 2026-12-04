import { createEffect, createSignal, Show } from "solid-js";
import { Check, Copy, ExternalLink, QrCode } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  CreatedInvitation,
  ExternalUrlConfirmRequest,
  GovernanceConfirmRequest,
  TrustedInviteRequest,
  TrustedInviteResult,
} from "./modalTypes.ts";
import { QrCodeSvg } from "./QrScannerDialog.tsx";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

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

function formatExpiry(unixSecs: number | null | undefined, neverLabel: string): string {
  if (!unixSecs) return neverLabel;
  const d = new Date(unixSecs * 1000);
  const p2 = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`;
}

function localizedRoleLabel(role: string | undefined, messages: HostMessageDict): string {
  switch (role) {
    case "Owner":
      return messages.roleOwner;
    case "Manager":
      return messages.roleManager;
    case "Editor":
      return messages.roleEditor;
    case "Viewer":
      return messages.roleViewer;
    default:
      return role ?? "";
  }
}

export interface TrustedInviteDialogProps {
  request: TrustedInviteRequest | null;
  messages: HostMessageDict;
  onResolve: (result: TrustedInviteResult | null) => void;
}

export function TrustedInviteDialog(props: TrustedInviteDialogProps) {
  const [created, setCreated] = createSignal<CreatedInvitation | null>(null);
  const [copied, setCopied] = createSignal(false);
  const [showQr, setShowQr] = createSignal(true);
  const [busy, setBusy] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  createEffect(() => {
    const req = props.request;
    if (req) {
      setCreated(req.existingInvitation ?? null);
      setCopied(false);
      setShowQr(true);
      setBusy(false);
      setErrorText(null);
    }
  });

  const handleConfirm = async () => {
    const req = props.request;
    if (!req || busy()) return;
    setBusy(true);
    setErrorText(null);
    try {
      const res = await req.onConfirm(req.requestedRole, req.audience, req.expiresAtUnixSecs);
      setCreated(res);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={Boolean(props.request?.existingInvitation)}
      onClose={() => props.onResolve(null)}
      testId="trusted-invite-dialog"
      title={
        props.request?.existingInvitation
          ? props.messages.showInviteCodeTitle
          : props.messages.confirmInviteTitle
      }
      footer={
        <Show
          when={created()}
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
                onClick={() => props.onResolve(null)}
              >
                {props.messages.cancel}
              </button>
              <button
                type="button"
                disabled={busy()}
                class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                style={{
                  background: "var(--ui-primary)",
                  color: "var(--ui-on-primary)",
                }}
                onClick={() => void handleConfirm()}
              >
                {props.messages.createInviteAction}
              </button>
            </>
          }
        >
          {(inv) => (
            <button
              type="button"
              class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
              onClick={() => {
                const req = props.request;
                if (!req) return;
                props.onResolve({
                  invitationHex: inv().invitationHex,
                  domainHex: inv().domainHex,
                  role: req.requestedRole,
                  restricted: req.audience.kind === "targeted",
                });
              }}
            >
              {props.messages.done}
            </button>
          )}
        </Show>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-4">
            <Show
              when={created()}
              fallback={
                <div
                  class="rounded-xl border p-4 space-y-2.5 text-sm"
                  style={{
                    background: "var(--ui-surface-low)",
                    "border-color": "var(--ui-border)",
                  }}
                >
                  <div class="flex justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>{props.messages.inviteSpaceLabel}</span>
                    <span class="font-semibold">{req().spaceName}</span>
                  </div>
                  <div class="flex justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>{props.messages.inviteRoleLabel}</span>
                    <span class="font-medium">
                      {localizedRoleLabel(req().requestedRole, props.messages)}
                    </span>
                  </div>
                  <div class="flex justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>
                      {props.messages.inviteRecipientLabel}
                    </span>
                    <span class="host-mono text-xs">
                      {(() => {
                        const aud = req().audience;
                        return aud.kind === "targeted"
                          ? aud.targetUserHex
                          : props.messages.inviteAnyone;
                      })()}
                    </span>
                  </div>
                  <Show when={req().audience.kind === "open"}>
                    <div class="flex justify-between gap-3">
                      <span style={{ color: "var(--ui-muted)" }}>
                        {props.messages.inviteUseLimitLabel}
                      </span>
                      <span>
                        {(() => {
                          const aud = req().audience;
                          return aud.kind === "open" && aud.maxUses
                            ? props.messages.inviteUsesTemplate.replace(
                                "{count}",
                                String(aud.maxUses),
                              )
                            : props.messages.inviteUnlimited;
                        })()}
                      </span>
                    </div>
                  </Show>
                  <div class="flex justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>
                      {props.messages.inviteExpiresLabel}
                    </span>
                    <span>
                      {formatExpiry(req().expiresAtUnixSecs, props.messages.inviteNever)}
                    </span>
                  </div>
                  <div class="flex justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>
                      {props.messages.inviteHistoryLabel}
                    </span>
                    <span>{props.messages.inviteIncludeHistory}</span>
                  </div>
                </div>
              }
            >
              {(inv) => (
                <div
                  class="rounded-xl border p-4 space-y-2.5"
                  style={{
                    background: "var(--ui-surface-low)",
                    "border-color": "var(--ui-border)",
                  }}
                >
                  <div class="flex items-center justify-between gap-2">
                    <span
                      class="text-xs font-semibold uppercase tracking-wider"
                      style={{ color: "var(--ui-muted)" }}
                    >
                      {props.messages.invitationCodeLabel}
                    </span>
                    <div class="flex items-center gap-1.5">
                      <button
                        type="button"
                        class="inline-flex items-center gap-1.5 px-2.5 h-7 rounded-lg text-xs font-medium border cursor-pointer"
                        style={{
                          "border-color": "var(--ui-border)",
                          background: "var(--ui-surface)",
                          color: "var(--ui-ink)",
                        }}
                        onClick={() => setShowQr((v) => !v)}
                      >
                        <QrCode size={13} />
                        <span>{showQr() ? props.messages.qrHideCode : props.messages.qrShowCode}</span>
                      </button>
                      <button
                        type="button"
                        class="inline-flex items-center gap-1.5 px-3 h-7 rounded-lg text-xs font-medium border cursor-pointer"
                        style={{
                          "border-color": "var(--ui-border)",
                          background: "var(--ui-surface)",
                          color: "var(--ui-ink)",
                        }}
                        onClick={async () => {
                          await copyText(inv().bundleHex);
                          setCopied(true);
                          window.setTimeout(() => setCopied(false), 1800);
                        }}
                      >
                        <Show when={copied()} fallback={<Copy size={13} />}>
                          <Check size={13} />
                        </Show>
                        <span>{copied() ? props.messages.copied : props.messages.copy}</span>
                      </button>
                    </div>
                  </div>
                  <Show when={showQr()}>
                    <div class="flex justify-center py-1.5">
                      <QrCodeSvg value={inv().bundleHex} size={184} label={props.messages.invitationCodeLabel} />
                    </div>
                  </Show>
                  <pre class="host-mono text-xs whitespace-pre-wrap break-all select-all">
                    {inv().bundleHex}
                  </pre>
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
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}

export interface GovernanceConfirmDialogProps {
  request: GovernanceConfirmRequest | null;
  messages: HostMessageDict;
  onResolve: (confirmed: boolean) => void;
}

export function GovernanceConfirmDialog(props: GovernanceConfirmDialogProps) {
  const title = () => {
    const req = props.request;
    if (!req) return "";
    if (req.kind === "revoke_grant") return props.messages.revokeGrantTitle;
    if (req.kind === "set_role") return props.messages.changeRoleTitle;
    if (req.kind === "remove_member") return props.messages.removeMemberTitle;
    return props.messages.transferOwnershipTitle;
  };

  const confirmLabel = () => {
    const req = props.request;
    if (!req) return "";
    if (req.kind === "revoke_grant") return props.messages.revokeAction;
    if (req.kind === "set_role") return props.messages.updateRoleAction;
    if (req.kind === "remove_member") return props.messages.removeMemberAction;
    return props.messages.transferOwnershipAction;
  };

  const destructive = () =>
    props.request?.kind === "remove_member" || props.request?.kind === "transfer_ownership";

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={false}
      testId="governance-confirm-dialog"
      title={title()}
      footer={
        <>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => props.onResolve(false)}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: destructive() ? "var(--ui-error)" : "var(--ui-primary)",
              color: destructive() ? "var(--ui-on-error)" : "var(--ui-on-primary)",
            }}
            onClick={() => props.onResolve(true)}
          >
            {confirmLabel()}
          </button>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-2 text-sm" style={{ color: "var(--ui-muted)" }}>
            <div>
              {props.messages.govSpaceLabel}{" "}
              <span class="font-semibold" style={{ color: "var(--ui-ink)" }}>
                {req().spaceName}
              </span>
            </div>
            <Show when={req().memberLabel}>
              <div>
                {props.messages.govMemberLabel}{" "}
                <span class="host-mono">{req().memberLabel}</span>
              </div>
            </Show>
            <Show when={req().role}>
              <div>
                {props.messages.govRoleLabel}{" "}
                <span class="font-semibold" style={{ color: "var(--ui-ink)" }}>
                  {localizedRoleLabel(req().role, props.messages)}
                </span>
              </div>
            </Show>
            <Show when={req().grantIdHex}>
              <div>
                {props.messages.govGrantLabel}{" "}
                <span class="host-mono">{req().grantIdHex}</span>
              </div>
            </Show>
            <Show when={req().kind === "transfer_ownership"}>
              <div
                role="alert"
                class="rounded-xl px-3.5 py-2.5 text-xs leading-relaxed"
                style={{
                  background: "var(--ui-error-container)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                {props.messages.transferOwnershipWarning}
              </div>
            </Show>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}

export interface ExternalUrlConfirmDialogProps {
  request: ExternalUrlConfirmRequest | null;
  messages: HostMessageDict;
  onResolve: (confirmed: boolean) => void;
}

export function ExternalUrlConfirmDialog(props: ExternalUrlConfirmDialogProps) {
  const [copied, setCopied] = createSignal(false);

  createEffect(() => {
    if (props.request) {
      setCopied(false);
    }
  });

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={true}
      onClose={() => props.onResolve(false)}
      testId="external-url-confirm-dialog"
      title={props.messages.externalLinkTitle}
      footer={
        <>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => props.onResolve(false)}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            data-testid="external-url-open-btn"
            class="inline-flex items-center gap-1.5 px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => props.onResolve(true)}
          >
            <ExternalLink size={14} />
            <span>{props.messages.externalLinkOpenAction}</span>
          </button>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-3.5 text-sm">
            <p class="m-0 leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {props.messages.externalLinkBody.replace("{app}", req().appName)}
            </p>
            <div
              class="rounded-xl border p-3.5 space-y-2.5"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <div class="flex items-center justify-between gap-2">
                <span
                  class="text-xs font-semibold uppercase tracking-wider"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.messages.externalLinkTargetLabel}
                </span>
                <span
                  class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold host-mono"
                  style={{
                    background: "var(--ui-surface-highest)",
                    color: "var(--ui-ink)",
                  }}
                >
                  <span>{req().protocol.replace(":", "")}</span>
                  <span>·</span>
                  <span>{req().displayHost}</span>
                </span>
              </div>
              <div class="flex items-center justify-between gap-2">
                <span
                  class="text-xs font-semibold uppercase tracking-wider"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.messages.externalLinkUrlLabel}
                </span>
                <button
                  type="button"
                  class="inline-flex items-center gap-1.5 px-2.5 h-7 rounded-lg text-xs font-medium border cursor-pointer"
                  style={{
                    "border-color": "var(--ui-border)",
                    background: "var(--ui-surface)",
                    color: "var(--ui-ink)",
                  }}
                  onClick={async () => {
                    await copyText(req().url);
                    setCopied(true);
                    window.setTimeout(() => setCopied(false), 1800);
                  }}
                >
                  <Show when={copied()} fallback={<Copy size={12} />}>
                    <Check size={12} />
                  </Show>
                  <span>{copied() ? props.messages.copied : props.messages.externalLinkCopyAction}</span>
                </button>
              </div>
              <pre
                data-testid="external-url-preview"
                class="host-mono text-xs whitespace-pre-wrap break-all select-all m-0 max-h-28 overflow-y-auto"
                style={{ color: "var(--ui-ink)" }}
              >
                {req().url}
              </pre>
            </div>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}
