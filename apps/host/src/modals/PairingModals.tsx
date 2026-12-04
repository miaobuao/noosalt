import { createEffect, createSignal, For, onCleanup, Show } from "solid-js";
import { Check, Copy, QrCode, Trash2 } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  ApproverPairingInfo,
  DeviceInfo,
  HostBridge,
  PairingOfferInfo,
} from "../transport/types.ts";
import { QrCodeSvg } from "./QrScannerDialog.tsx";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

function detectLocalDeviceHint(): string {
  if (typeof navigator === "undefined") return "";
  const ua = navigator.userAgent || "";
  const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
  let os = "";
  if (/Mac OS X|Macintosh/i.test(ua)) os = "macOS";
  else if (/Windows/i.test(ua)) os = "Windows";
  else if (/Android/i.test(ua)) os = "Android";
  else if (/iPhone|iPad|iPod/i.test(ua)) os = "iOS";
  else if (/Linux/i.test(ua)) os = "Linux";
  const isMobileOs = os === "iOS" || os === "Android";
  const runtime = isTauri ? (isMobileOs ? "App" : "Desktop") : "Web";
  return os ? `${os} · ${runtime}` : runtime;
}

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

export interface DevicesPairingDialogProps {
  open: boolean;
  bridge: HostBridge;
  nodeId: number | null;
  messages: HostMessageDict;
  onClose: () => void;
}

type ConfirmModalState =
  | { kind: "approve"; ceremonyHex: string; deviceHex: string }
  | { kind: "reject"; ceremonyHex: string }
  | { kind: "delete"; ceremonyHex: string }
  | { kind: "handover" }
  | { kind: "retire"; deviceHex: string };

export function DevicesPairingDialog(props: DevicesPairingDialogProps) {
  const [tab, setTab] = createSignal<"pairing" | "devices">("pairing");
  const [offer, setOffer] = createSignal<PairingOfferInfo | null>(null);
  const [offerCopied, setOfferCopied] = createSignal(false);
  const [showOfferQr, setShowOfferQr] = createSignal(true);
  const localDeviceHint = detectLocalDeviceHint();
  const [pairings, setPairings] = createSignal<ApproverPairingInfo[]>([]);
  const [devices, setDevices] = createSignal<DeviceInfo[]>([]);
  const [assistCode, setAssistCode] = createSignal<string | null>(null);
  const [assistCopied, setAssistCopied] = createSignal(false);
  const [confirmState, setConfirmState] = createSignal<ConfirmModalState | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  const refreshAll = async () => {
    const nid = props.nodeId;
    if (nid === null || !props.open) return;
    try {
      const [pRes, dRes] = await Promise.all([
        props.bridge.invoke<ApproverPairingInfo[]>("list_pairings", { nodeId: nid }),
        props.bridge.invoke<DeviceInfo[]>("list_devices", { nodeId: nid }),
      ]);
      setPairings(pRes.result);
      setDevices(dRes.result);
    } catch {
      // Ignore transient poll errors while dialog is open.
    }
  };

  createEffect(() => {
    if (!props.open) {
      setConfirmState(null);
      setErrorText(null);
      return;
    }
    setTab("pairing");
    setOffer(null);
    setAssistCode(null);
    setErrorText(null);
    void refreshAll();
    const timer = window.setInterval(() => {
      void refreshAll();
    }, 1200);
    onCleanup(() => clearInterval(timer));
  });

  const handleGenerateOffer = async () => {
    const nid = props.nodeId;
    if (nid === null || busy()) return;
    setBusy(true);
    setErrorText(null);
    try {
      const res = await props.bridge.invoke<PairingOfferInfo>("create_pairing_offer", {
        nodeId: nid,
      });
      setOffer(res.result);
      await refreshAll();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyAssist = async () => {
    const nid = props.nodeId;
    if (nid === null || busy()) return;
    setBusy(true);
    setErrorText(null);
    try {
      const res = await props.bridge.invoke<string>("create_recovery_assist_bundle", {
        nodeId: nid,
      });
      setAssistCode(res.result);
      await copyText(res.result);
      setAssistCopied(true);
      window.setTimeout(() => setAssistCopied(false), 1800);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const executeConfirm = async () => {
    const nid = props.nodeId;
    const st = confirmState();
    if (nid === null || !st || busy()) return;
    setBusy(true);
    setErrorText(null);
    try {
      if (st.kind === "approve") {
        await props.bridge.invoke("approve_pairing", {
          nodeId: nid,
          ceremonyHex: st.ceremonyHex,
        });
      } else if (st.kind === "reject") {
        await props.bridge.invoke("reject_pairing", {
          nodeId: nid,
          ceremonyHex: st.ceremonyHex,
        });
      } else if (st.kind === "delete") {
        await props.bridge.invoke("dismiss_pairing", {
          nodeId: nid,
          ceremonyHex: st.ceremonyHex,
        });
      } else if (st.kind === "handover") {
        await props.bridge.invoke("request_management_handover", { nodeId: nid });
      } else if (st.kind === "retire") {
        await props.bridge.invoke("retire_device", { nodeId: nid, deviceHex: st.deviceHex });
      }
      setConfirmState(null);
      await refreshAll();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
      setConfirmState(null);
    } finally {
      setBusy(false);
    }
  };

  const statusLabel = (kind: ApproverPairingInfo["state"]["kind"]) => {
    if (kind === "verified") return props.messages.statusVerified;
    if (kind === "approved") return props.messages.statusApproved;
    if (kind === "rejected") return props.messages.statusRejected;
    return props.messages.statusWaiting;
  };

  return (
    <>
      <TopLayerDialog
        open={props.open && confirmState() === null}
        wide={true}
        dismissible={true}
        onClose={props.onClose}
        closeLabel={props.messages.close}
        testId="devices-pairing-dialog"
        title={props.messages.devicesPairingTitle}
      >
        <div class="space-y-5">
          <div
            role="tablist"
            class="inline-flex rounded-xl p-1 border"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
            }}
          >
            <button
              type="button"
              role="tab"
              aria-selected={tab() === "pairing"}
              class="px-4 h-8 rounded-lg text-sm font-medium cursor-pointer"
              style={{
                background: tab() === "pairing" ? "var(--ui-surface)" : "transparent",
                color: tab() === "pairing" ? "var(--ui-ink)" : "var(--ui-muted)",
              }}
              onClick={() => setTab("pairing")}
            >
              {props.messages.tabPairing}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab() === "devices"}
              class="px-4 h-8 rounded-lg text-sm font-medium cursor-pointer"
              style={{
                background: tab() === "devices" ? "var(--ui-surface)" : "transparent",
                color: tab() === "devices" ? "var(--ui-ink)" : "var(--ui-muted)",
              }}
              onClick={() => setTab("devices")}
            >
              {props.messages.tabDevices}
            </button>
          </div>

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

          <Show when={tab() === "pairing"}>
            <div class="space-y-4">
              <div>
                <button
                  type="button"
                  disabled={busy()}
                  class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                  onClick={() => void handleGenerateOffer()}
                >
                  {props.messages.generateOffer}
                </button>
              </div>

              <Show when={offer()}>
                {(o) => (
                  <div
                    class="rounded-xl border p-4 space-y-2"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                    }}
                  >
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ui-muted)" }}>
                        {props.messages.pairingOfferLabel}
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
                          onClick={() => setShowOfferQr((v) => !v)}
                        >
                          <QrCode size={13} />
                          <span>{showOfferQr() ? props.messages.qrHideCode : props.messages.qrShowCode}</span>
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
                            await copyText(o().bundleHex);
                            setOfferCopied(true);
                            window.setTimeout(() => setOfferCopied(false), 1800);
                          }}
                        >
                          <Show when={offerCopied()} fallback={<Copy size={13} />}>
                            <Check size={13} />
                          </Show>
                          <span>{offerCopied() ? props.messages.copied : props.messages.copy}</span>
                        </button>
                      </div>
                    </div>
                    <Show when={showOfferQr()}>
                      <div class="flex justify-center py-1.5">
                        <QrCodeSvg value={o().bundleHex} size={184} label={props.messages.pairingOfferLabel} />
                      </div>
                    </Show>
                    <pre class="host-mono text-xs whitespace-pre-wrap break-all select-all">
                      {o().bundleHex}
                    </pre>
                  </div>
                )}
              </Show>

              <div class="space-y-2.5">
                <div class="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ui-muted)" }}>
                  {props.messages.pairingRecordsTitle}
                </div>
                <Show
                  when={pairings().length > 0}
                  fallback={
                    <p class="text-sm" style={{ color: "var(--ui-muted)" }}>
                      {props.messages.noPendingRequests}
                    </p>
                  }
                >
                  <For each={pairings()}>
                    {(item) => {
                      const candidate = () =>
                        "candidate" in item.state ? item.state.candidate : null;
                      return (
                        <div
                          class="rounded-xl border p-3.5 space-y-2.5"
                          style={{
                            background: "var(--ui-surface-low)",
                            "border-color": "var(--ui-border)",
                          }}
                        >
                          <div class="flex items-center justify-between gap-2">
                            <span
                              class="px-2.5 py-0.5 rounded-full text-xs font-semibold"
                              style={{
                                background: "var(--ui-primary-container)",
                                color: "var(--ui-on-primary-container)",
                              }}
                            >
                              {statusLabel(item.state.kind)}
                            </span>
                            <button
                              type="button"
                              aria-label={props.messages.delete}
                              class="w-7 h-7 rounded-lg inline-flex items-center justify-center cursor-pointer"
                              style={{ color: "var(--ui-muted)" }}
                              onClick={() =>
                                setConfirmState({ kind: "delete", ceremonyHex: item.ceremonyHex })
                              }
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>

                          <div class="text-xs space-y-1">
                            <Show when={candidate()}>
                              {(c) => (
                                <div class="flex justify-between gap-3">
                                  <span style={{ color: "var(--ui-muted)" }}>
                                    {props.messages.deviceIdLabel}
                                  </span>
                                  <span class="host-mono">{formatGroupedHex(c().deviceHex)}</span>
                                </div>
                              )}
                            </Show>
                            <div class="flex justify-between gap-3">
                              <span style={{ color: "var(--ui-muted)" }}>
                                {props.messages.pairingIdLabel}
                              </span>
                              <span class="host-mono">{formatGroupedHex(item.ceremonyHex)}</span>
                            </div>
                          </div>

                          <Show when={item.state.kind === "verified" && candidate()}>
                            <div class="flex justify-end gap-2 pt-1">
                              <button
                                type="button"
                                class="px-3.5 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                                style={{
                                  "border-color": "var(--ui-border)",
                                  background: "var(--ui-surface)",
                                  color: "var(--ui-ink)",
                                }}
                                onClick={() =>
                                  setConfirmState({ kind: "reject", ceremonyHex: item.ceremonyHex })
                                }
                              >
                                {props.messages.reject}
                              </button>
                              <button
                                type="button"
                                class="px-3.5 h-8 rounded-lg text-xs font-semibold cursor-pointer"
                                style={{
                                  background: "var(--ui-primary)",
                                  color: "var(--ui-on-primary)",
                                }}
                                onClick={() =>
                                  setConfirmState({
                                    kind: "approve",
                                    ceremonyHex: item.ceremonyHex,
                                    deviceHex: candidate()!.deviceHex,
                                  })
                                }
                              >
                                {props.messages.approve}
                              </button>
                            </div>
                          </Show>
                        </div>
                      );
                    }}
                  </For>
                </Show>
              </div>
            </div>
          </Show>

          <Show when={tab() === "devices"}>
            <div class="space-y-4">
              <div
                class="rounded-xl border p-4 space-y-2.5"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
                  <span class="text-sm font-semibold">{props.messages.recoveryAssistTitle}</span>
                  <button
                    type="button"
                    disabled={busy()}
                    class="inline-flex items-center justify-center gap-1.5 px-3.5 min-h-8 py-1.5 rounded-lg text-xs font-semibold whitespace-nowrap self-start sm:self-auto cursor-pointer disabled:opacity-50"
                    style={{
                      background: "var(--ui-primary)",
                      color: "var(--ui-on-primary)",
                    }}
                    onClick={() => void handleCopyAssist()}
                  >
                    <Show when={assistCopied()} fallback={<Copy size={13} />}>
                      <Check size={13} />
                    </Show>
                    <span>
                      {assistCopied()
                        ? props.messages.copied
                        : props.messages.copyRecoveryAssistCode}
                    </span>
                  </button>
                </div>
                <Show when={assistCode()}>
                  {(code) => (
                    <pre class="host-mono text-xs whitespace-pre-wrap break-all select-all pt-1">
                      {code()}
                    </pre>
                  )}
                </Show>
              </div>

              <div class="space-y-2.5">
                <Show
                  when={devices().length > 0}
                  fallback={
                    <p class="text-sm" style={{ color: "var(--ui-muted)" }}>
                      {props.messages.noDevicesRecorded}
                    </p>
                  }
                >
                  <For each={devices()}>
                    {(dev) => (
                      <div
                        class="rounded-xl border p-3.5 flex items-center justify-between gap-3"
                        style={{
                          background: "var(--ui-surface-low)",
                          "border-color": "var(--ui-border)",
                        }}
                      >
                        <div class="min-w-0 space-y-1">
                          <div class="flex flex-wrap items-center gap-1.5">
                            <span class="text-xs font-semibold" style={{ color: "var(--ui-ink)" }}>
                              {dev.isLocal
                                ? `${props.messages.deviceLabelLocal}${localDeviceHint ? ` (${localDeviceHint})` : ""}`
                                : `${props.messages.deviceLabelPeer} #${dev.deviceHex.slice(0, 6)}`}
                            </span>
                            <Show when={dev.isLocal}>
                              <span
                                class="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                                style={{
                                  background: "var(--ui-primary-container)",
                                  color: "var(--ui-on-primary-container)",
                                }}
                              >
                                {props.messages.thisDeviceBadge}
                              </span>
                            </Show>
                            <Show when={dev.status === "managementHost"}>
                              <span
                                class="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                                style={{
                                  background: "var(--ui-success-container)",
                                  color: "var(--ui-success)",
                                }}
                              >
                                {props.messages.managementHostBadge}
                              </span>
                            </Show>
                            <Show when={dev.status === "retired"}>
                              <span
                                class="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                                style={{
                                  background: "var(--ui-error-container)",
                                  color: "var(--ui-error)",
                                }}
                              >
                                {props.messages.retiredBadge}
                              </span>
                            </Show>
                          </div>
                          <div class="host-mono text-xs" style={{ color: "var(--ui-muted)" }}>
                            {formatGroupedHex(dev.deviceHex)}
                          </div>
                        </div>

                        <div class="flex items-center gap-2 shrink-0">
                          <Show when={dev.isLocal && dev.status === "active"}>
                            <button
                              type="button"
                              class="px-3 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                              style={{
                                "border-color": "var(--ui-border)",
                                background: "var(--ui-surface)",
                                color: "var(--ui-ink)",
                              }}
                              onClick={() => setConfirmState({ kind: "handover" })}
                            >
                              {props.messages.makeHost}
                            </button>
                          </Show>
                          <Show when={!dev.isLocal && dev.status !== "retired"}>
                            <button
                              type="button"
                              class="px-3 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                              style={{
                                "border-color": "var(--ui-error)",
                                background: "var(--ui-error-container)",
                                color: "var(--ui-error)",
                              }}
                              onClick={() =>
                                setConfirmState({ kind: "retire", deviceHex: dev.deviceHex })
                              }
                            >
                              {props.messages.retireDevice}
                            </button>
                          </Show>
                        </div>
                      </div>
                    )}
                  </For>
                </Show>
              </div>
            </div>
          </Show>
        </div>
      </TopLayerDialog>

      <TopLayerDialog
        open={confirmState() !== null}
        dismissible={false}
        testId="pairing-confirm-dialog"
        title={
          confirmState()?.kind === "approve"
            ? props.messages.approveDeviceTitle
            : confirmState()?.kind === "reject"
              ? props.messages.rejectPairingTitle
              : confirmState()?.kind === "delete"
                ? props.messages.deletePairingTitle
                : confirmState()?.kind === "handover"
                  ? props.messages.takeoverHostTitle
                  : props.messages.retireDeviceTitle
        }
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
              onClick={() => setConfirmState(null)}
            >
              {props.messages.cancel}
            </button>
            <button
              type="button"
              disabled={busy()}
              class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
              style={{
                background:
                  confirmState()?.kind === "approve" || confirmState()?.kind === "handover"
                    ? "var(--ui-primary)"
                    : "var(--ui-error)",
                color:
                  confirmState()?.kind === "approve" || confirmState()?.kind === "handover"
                    ? "var(--ui-on-primary)"
                    : "var(--ui-on-error)",
              }}
              onClick={() => void executeConfirm()}
            >
              {confirmState()?.kind === "approve"
                ? props.messages.approve
                : confirmState()?.kind === "reject"
                  ? props.messages.reject
                  : confirmState()?.kind === "delete"
                    ? props.messages.delete
                    : confirmState()?.kind === "handover"
                      ? props.messages.makeHost
                      : props.messages.retireDevice}
            </button>
          </>
        }
      >
        <div class="space-y-3">
          <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
            {confirmState()?.kind === "approve"
              ? props.messages.approveDeviceBody
              : confirmState()?.kind === "reject"
                ? props.messages.rejectPairingBody
                : confirmState()?.kind === "delete"
                  ? props.messages.deletePairingBody
                  : confirmState()?.kind === "handover"
                    ? props.messages.takeoverHostBody
                    : props.messages.retireDeviceBody}
          </p>
          <Show
            when={
              confirmState()?.kind === "approve" ||
              confirmState()?.kind === "retire" ||
              confirmState()?.kind === "reject" ||
              confirmState()?.kind === "delete"
            }
          >
            <div
              data-testid="pairing-confirm-target-id"
              class="rounded-xl border px-3.5 py-2.5 text-xs space-y-1.5"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <Show
                when={
                  confirmState()?.kind === "approve"
                    ? (confirmState() as { kind: "approve"; deviceHex: string }).deviceHex
                    : confirmState()?.kind === "retire"
                      ? (confirmState() as { kind: "retire"; deviceHex: string }).deviceHex
                      : null
                }
              >
                {(devHex) => (
                  <div class="flex items-center justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>
                      {props.messages.deviceIdLabel}
                    </span>
                    <span class="host-mono font-medium">{formatGroupedHex(devHex())}</span>
                  </div>
                )}
              </Show>
              <Show
                when={
                  confirmState()?.kind === "approve" ||
                  confirmState()?.kind === "reject" ||
                  confirmState()?.kind === "delete"
                    ? (confirmState() as { ceremonyHex: string }).ceremonyHex
                    : null
                }
              >
                {(cerHex) => (
                  <div class="flex items-center justify-between gap-3">
                    <span style={{ color: "var(--ui-muted)" }}>
                      {props.messages.pairingIdLabel}
                    </span>
                    <span class="host-mono font-medium">{formatGroupedHex(cerHex())}</span>
                  </div>
                )}
              </Show>
            </div>
          </Show>
        </div>
      </TopLayerDialog>
    </>
  );
}
