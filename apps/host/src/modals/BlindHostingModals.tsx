import { createEffect, createMemo, createSignal, For, onCleanup, Show } from "solid-js";
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Pencil,
  Plus,
  Server,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  BlindAccessTokenSummary,
  BlindCustodianStatusInfo,
  DedicatedBlindNodeSummary,
  DedicatedBlindNodesView,
  HostBridge,
  IssuedBlindAccessTokenInfo,
} from "../transport/types.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

const MAX_QUOTA_MIB = 8_589_934_591;

function shortHex(hex: string): string {
  const clean = hex.trim();
  return clean.length <= 14 ? clean : `${clean.slice(0, 8)}…${clean.slice(-6)}`;
}

function formatBytes(rawBytes: number): string {
  const bytes = Number.isFinite(rawBytes) && rawBytes > 0 ? rawBytes : 0;
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"] as const;
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const unit = units[idx]!;
  if (value >= 100) return `${Math.round(value)} ${unit}`;
  const fixed = value >= 10 || unit === "KiB" ? value.toFixed(1) : value.toFixed(2);
  return `${fixed.replace(/\.0+$/, "").replace(/(\.\d*?[1-9])0+$/, "$1")} ${unit}`;
}

function formatMib(mib: number): string {
  if (!Number.isFinite(mib) || mib <= 0) return "0 MiB";
  if (mib >= 1024 * 1024) {
    const tib = mib / (1024 * 1024);
    return Number.isInteger(tib) ? `${tib} TiB` : `${tib.toFixed(1)} TiB`;
  }
  if (mib >= 1024) {
    const gib = mib / 1024;
    return Number.isInteger(gib) ? `${gib} GiB` : `${gib.toFixed(1)} GiB`;
  }
  return `${Math.round(mib)} MiB`;
}

function parseOptionalQuotaMib(raw: string): { ok: true; value: number | null } | { ok: false } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  if (!/^\d+$/.test(trimmed)) return { ok: false };
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_QUOTA_MIB) {
    return { ok: false };
  }
  return { ok: true, value: parsed };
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

export interface DedicatedBlindNodesModalProps {
  open: boolean;
  bridge: HostBridge;
  nodeId: number | null;
  messages: HostMessageDict;
  onClose: () => void;
  onChanged?: () => void | Promise<void>;
}

export function DedicatedBlindNodesModal(props: DedicatedBlindNodesModalProps) {
  const [nodes, setNodes] = createSignal<DedicatedBlindNodeSummary[]>([]);
  const [uriInput, setUriInput] = createSignal("");
  const [loading, setLoading] = createSignal(false);
  const [submitting, setSubmitting] = createSignal(false);
  const [removingHex, setRemovingHex] = createSignal<string | null>(null);
  const [errorText, setErrorText] = createSignal<string | null>(null);
  let sessionGen = 0;

  const isCurrentSession = (gen: number, nid: number): boolean =>
    gen === sessionGen && props.open && props.nodeId === nid;

  const resetAllState = () => {
    setNodes([]);
    setUriInput("");
    setLoading(false);
    setSubmitting(false);
    setRemovingHex(null);
    setErrorText(null);
  };

  onCleanup(() => {
    sessionGen += 1;
    resetAllState();
  });

  const loadNodes = async (activeNodeId: number, gen: number) => {
    setLoading(true);
    setErrorText(null);
    try {
      const res = await props.bridge.invoke<DedicatedBlindNodesView>("blind_list_dedicated_nodes", {
        nodeId: activeNodeId,
      });
      if (!isCurrentSession(gen, activeNodeId)) return;
      setNodes(Array.isArray(res.result?.nodes) ? res.result.nodes : []);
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
    if (!isOpen || nid === null) {
      return;
    }
    void loadNodes(nid, gen);
  });

  const handleAddNode = async (ev: Event) => {
    ev.preventDefault();
    const nid = props.nodeId;
    if (nid === null || submitting()) return;
    const trimmed = uriInput().trim();
    if (!trimmed || !trimmed.startsWith("blind://v1/")) {
      setErrorText(props.messages.dedicatedNodesInvalidUri);
      return;
    }
    const gen = sessionGen;
    setSubmitting(true);
    setErrorText(null);
    try {
      const res = await props.bridge.invoke<DedicatedBlindNodesView>("blind_add_dedicated_node", {
        nodeId: nid,
        connectionUri: trimmed,
      });
      if (!isCurrentSession(gen, nid)) return;
      setNodes(Array.isArray(res.result?.nodes) ? res.result.nodes : []);
      setUriInput("");
      await props.onChanged?.();
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setSubmitting(false);
      }
    }
  };

  const handleRemoveNode = async (endpointHex: string) => {
    const nid = props.nodeId;
    if (nid === null || removingHex() !== null) return;
    const gen = sessionGen;
    setRemovingHex(endpointHex);
    setErrorText(null);
    try {
      const res = await props.bridge.invoke<DedicatedBlindNodesView>(
        "blind_remove_dedicated_node",
        {
          nodeId: nid,
          endpointHex,
        },
      );
      if (!isCurrentSession(gen, nid)) return;
      setNodes(Array.isArray(res.result?.nodes) ? res.result.nodes : []);
      await props.onChanged?.();
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setRemovingHex(null);
      }
    }
  };

  return (
    <TopLayerDialog
      open={props.open}
      wide={true}
      dismissible={true}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="dedicated-blind-nodes-dialog"
      title={props.messages.dedicatedNodesTitle}
      subtitle={props.messages.dedicatedNodesSubtitle}
      footer={
        <button
          type="button"
          class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
          style={{
            background: "var(--ui-primary)",
            color: "var(--ui-on-primary)",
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
          <span>{props.messages.dedicatedNodesSyncHint}</span>
        </div>

        <form noValidate class="space-y-2" onSubmit={(e) => void handleAddNode(e)}>
          <label
            for="dedicated-node-uri-input"
            class="block text-xs font-semibold"
            style={{ color: "var(--ui-ink)" }}
          >
            {props.messages.dedicatedNodesUriLabel}
          </label>
          <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
            <input
              id="dedicated-node-uri-input"
              type="text"
              data-testid="dedicated-node-uri-input"
              autocomplete="off"
              spellcheck={false}
              placeholder={props.messages.dedicatedNodesUriPlaceholder}
              value={uriInput()}
              onInput={(e) => {
                setUriInput(e.currentTarget.value);
                if (errorText()) setErrorText(null);
              }}
              class="host-field-input host-mono min-w-0 flex-1 text-xs"
            />
            <button
              type="submit"
              data-testid="dedicated-node-add-btn"
              disabled={submitting() || props.nodeId === null}
              class="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 px-4 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
            >
              <Plus size={15} />
              <span>
                {submitting()
                  ? props.messages.dedicatedNodesAdding
                  : props.messages.dedicatedNodesAddAction}
              </span>
            </button>
          </div>
        </form>

        <Show when={errorText()}>
          {(err) => (
            <div
              role="alert"
              data-testid="dedicated-nodes-error"
              class="flex items-start gap-2 rounded-xl px-3.5 py-2.5 text-sm leading-relaxed break-words"
              style={{
                background: "var(--ui-error-container)",
                color: "var(--ui-on-error-container)",
              }}
            >
              <AlertTriangle size={16} class="mt-0.5 shrink-0" />
              <span>{err()}</span>
            </div>
          )}
        </Show>

        <div class="space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <h3 class="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ui-muted)" }}>
              {props.messages.dedicatedNodesListHeading}
            </h3>
            <span
              class="rounded-full px-2 py-0.5 text-[11px] font-semibold tabular-nums"
              style={{
                background: "var(--ui-surface-high)",
                color: "var(--ui-muted)",
              }}
            >
              {nodes().length}
            </span>
          </div>

          <Show
            when={!loading()}
            fallback={
              <div
                class="rounded-xl border px-4 py-6 text-center text-sm"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-muted)",
                }}
              >
                {props.messages.loadingEntries}
              </div>
            }
          >
            <Show
              when={nodes().length > 0}
              fallback={
                <div
                  data-testid="dedicated-nodes-empty"
                  class="rounded-xl border border-dashed px-4 py-6 text-center text-sm"
                  style={{
                    background: "var(--ui-surface-low)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-muted)",
                  }}
                >
                  {props.messages.dedicatedNodesEmpty}
                </div>
              }
            >
              <div class="space-y-2.5">
                <For each={nodes()}>
                  {(node) => {
                    const isRemoving = () => removingHex() === node.endpointHex;
                    const displayName = () =>
                      node.label?.trim() || props.messages.dedicatedNodesFallbackName;
                    return (
                      <div
                        data-testid="dedicated-node-card"
                        class="rounded-xl border p-3.5 space-y-2"
                        style={{
                          background: "var(--ui-surface-low)",
                          "border-color": "var(--ui-border)",
                        }}
                      >
                        <div class="flex items-start justify-between gap-3">
                          <div class="flex min-w-0 flex-1 items-start gap-2.5">
                            <div
                              class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                              style={{
                                background: "var(--ui-primary-container)",
                                color: "var(--ui-on-primary-container)",
                              }}
                            >
                              <Server size={15} />
                            </div>
                            <div class="min-w-0 flex-1 space-y-1">
                              <div class="flex flex-wrap items-center gap-1.5">
                                <span
                                  class="text-sm font-semibold truncate"
                                  style={{ color: "var(--ui-ink)" }}
                                >
                                  {displayName()}
                                </span>
                                <span
                                  class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium"
                                  style={
                                    node.hasToken
                                      ? {
                                          background: "var(--ui-primary-container)",
                                          color: "var(--ui-on-primary-container)",
                                        }
                                      : {
                                          background: "var(--ui-surface-high)",
                                          color: "var(--ui-muted)",
                                        }
                                  }
                                >
                                  <Show when={node.hasToken}>
                                    <KeyRound size={11} />
                                  </Show>
                                  <span>
                                    {node.hasToken
                                      ? props.messages.dedicatedNodesTokenBadge
                                      : props.messages.dedicatedNodesOwnDeviceBadge}
                                  </span>
                                </span>
                              </div>
                              <div
                                class="flex flex-wrap items-center gap-x-3 gap-y-0.5 host-mono text-xs"
                                style={{ color: "var(--ui-muted)" }}
                              >
                                <span title={node.endpointHex}>{shortHex(node.endpointHex)}</span>
                                <Show when={node.tokenIdHex}>
                                  {(tid) => <span title={tid()}>#{shortHex(tid())}</span>}
                                </Show>
                                <Show when={node.addrs.length > 0}>
                                  <span class="font-sans tabular-nums">
                                    {node.addrs.length === 1
                                      ? props.messages.dedicatedNodesAddressSingle
                                      : props.messages.dedicatedNodesAddressesCount.replace(
                                          "{count}",
                                          String(node.addrs.length),
                                        )}
                                  </span>
                                </Show>
                              </div>
                            </div>
                          </div>

                          <button
                            type="button"
                            data-testid={`dedicated-node-remove-${node.endpointHex.slice(0, 8)}`}
                            disabled={removingHex() !== null}
                            aria-label={`${props.messages.dedicatedNodesRemoveAction}: ${displayName()}`}
                            class="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium cursor-pointer disabled:opacity-50"
                            style={{
                              "border-color": "var(--ui-border)",
                              background: "var(--ui-surface)",
                              color: "var(--ui-error)",
                            }}
                            onClick={() => void handleRemoveNode(node.endpointHex)}
                          >
                            <Trash2 size={13} />
                            <span>
                              {isRemoving() ? "…" : props.messages.dedicatedNodesRemoveAction}
                            </span>
                          </button>
                        </div>

                        <Show when={node.addrs.length > 0}>
                          <div class="flex flex-wrap gap-1.5 pl-10">
                            <For each={node.addrs.slice(0, 3)}>
                              {(addr) => (
                                <span
                                  class="max-w-full truncate rounded-md px-2 py-0.5 host-mono text-[11px]"
                                  style={{
                                    background: "var(--ui-surface)",
                                    color: "var(--ui-muted)",
                                    border: "1px solid var(--ui-border)",
                                  }}
                                  title={addr}
                                >
                                  {addr}
                                </span>
                              )}
                            </For>
                            <Show when={node.addrs.length > 3}>
                              <span
                                class="rounded-md px-2 py-0.5 text-[11px] font-medium tabular-nums"
                                style={{
                                  background: "var(--ui-surface-high)",
                                  color: "var(--ui-muted)",
                                }}
                              >
                                +{node.addrs.length - 3}
                              </span>
                            </Show>
                          </div>
                        </Show>
                      </div>
                    );
                  }}
                </For>
              </div>
            </Show>
          </Show>
        </div>
      </div>
    </TopLayerDialog>
  );
}

export interface BlindAccessTokensModalProps {
  open: boolean;
  bridge: HostBridge;
  nodeId: number | null;
  messages: HostMessageDict;
  onClose: () => void;
  onChanged?: () => void | Promise<void>;
}

export function BlindAccessTokensModal(props: BlindAccessTokensModalProps) {
  const [status, setStatus] = createSignal<BlindCustodianStatusInfo | null>(null);
  const [tokens, setTokens] = createSignal<BlindAccessTokenSummary[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  const [labelInput, setLabelInput] = createSignal("");
  const [quotaInput, setQuotaInput] = createSignal("");
  const [issuing, setIssuing] = createSignal(false);
  const [issuedToken, setIssuedToken] = createSignal<IssuedBlindAccessTokenInfo | null>(null);

  const [editingTokenId, setEditingTokenId] = createSignal<string | null>(null);
  const [editQuotaInput, setEditQuotaInput] = createSignal("");
  const [savingQuota, setSavingQuota] = createSignal(false);

  const [confirmRevokeId, setConfirmRevokeId] = createSignal<string | null>(null);
  const [revokingId, setRevokingId] = createSignal<string | null>(null);

  const [copiedKey, setCopiedKey] = createSignal<string | null>(null);
  let copyTimer: number | null = null;
  let sessionGen = 0;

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
    setStatus(null);
    setTokens([]);
    setLoading(false);
    setErrorText(null);
    setLabelInput("");
    setQuotaInput("");
    setIssuing(false);
    setIssuedToken(null);
    setEditingTokenId(null);
    setEditQuotaInput("");
    setSavingQuota(false);
    setConfirmRevokeId(null);
    setRevokingId(null);
    setCopiedKey(null);
  };

  onCleanup(() => {
    sessionGen += 1;
    resetAllState();
  });

  const markCopied = (key: string, gen: number) => {
    if (gen !== sessionGen || !props.open) return;
    setCopiedKey(key);
    clearCopyTimer();
    copyTimer = window.setTimeout(() => {
      copyTimer = null;
      if (gen === sessionGen && props.open) {
        setCopiedKey(null);
      }
    }, 1800);
  };

  const refreshData = async (activeNodeId: number, gen: number, showSpinner = false) => {
    if (showSpinner) setLoading(true);
    try {
      const [statusRes, tokensRes] = await Promise.all([
        props.bridge.invoke<BlindCustodianStatusInfo>("blind_custodian_status", {
          nodeId: activeNodeId,
        }),
        props.bridge.invoke<BlindAccessTokenSummary[]>("blind_list_access_tokens", {
          nodeId: activeNodeId,
        }),
      ]);
      if (!isCurrentSession(gen, activeNodeId)) return;
      setStatus(statusRes.result ?? null);
      setTokens(Array.isArray(tokensRes.result) ? tokensRes.result : []);
    } catch (err) {
      if (!isCurrentSession(gen, activeNodeId)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (showSpinner && isCurrentSession(gen, activeNodeId)) {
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
    if (!isOpen || nid === null) {
      return;
    }
    void refreshData(nid, gen, true);
  });

  const activeCount = createMemo(() => tokens().filter((t) => !t.revoked).length);

  const handleIssueToken = async (ev: Event) => {
    ev.preventDefault();
    const nid = props.nodeId;
    if (nid === null || issuing()) return;
    const label = labelInput().trim();
    if (!label) {
      setErrorText(props.messages.accessTokensLabelRequired);
      return;
    }
    const parsedQuota = parseOptionalQuotaMib(quotaInput());
    if (!parsedQuota.ok) {
      setErrorText(props.messages.accessTokensInvalidQuota);
      return;
    }
    const gen = sessionGen;
    setIssuing(true);
    setErrorText(null);
    try {
      const res = await props.bridge.invoke<IssuedBlindAccessTokenInfo>(
        "blind_create_access_token",
        {
          nodeId: nid,
          label,
          quotaMb: parsedQuota.value,
        },
      );
      if (!isCurrentSession(gen, nid)) return;
      setIssuedToken(res.result);
      setLabelInput("");
      setQuotaInput("");
      await refreshData(nid, gen, false);
      if (!isCurrentSession(gen, nid)) return;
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

  const handleSaveQuota = async (tokenIdHex: string) => {
    const nid = props.nodeId;
    if (nid === null || savingQuota()) return;
    const parsedQuota = parseOptionalQuotaMib(editQuotaInput());
    if (!parsedQuota.ok) {
      setErrorText(props.messages.accessTokensInvalidQuota);
      return;
    }
    const gen = sessionGen;
    setSavingQuota(true);
    setErrorText(null);
    try {
      await props.bridge.invoke<boolean>("blind_update_access_token_quota", {
        nodeId: nid,
        tokenIdHex,
        quotaMb: parsedQuota.value,
      });
      if (!isCurrentSession(gen, nid)) return;
      setEditingTokenId(null);
      setEditQuotaInput("");
      await refreshData(nid, gen, false);
      if (!isCurrentSession(gen, nid)) return;
      await props.onChanged?.();
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setSavingQuota(false);
      }
    }
  };

  const handleRevokeToken = async (tokenIdHex: string) => {
    const nid = props.nodeId;
    if (nid === null || revokingId() !== null) return;
    const gen = sessionGen;
    setRevokingId(tokenIdHex);
    setErrorText(null);
    try {
      await props.bridge.invoke<boolean>("blind_revoke_access_token", {
        nodeId: nid,
        tokenIdHex,
      });
      if (!isCurrentSession(gen, nid)) return;
      setConfirmRevokeId(null);
      if (editingTokenId() === tokenIdHex) {
        setEditingTokenId(null);
        setEditQuotaInput("");
      }
      if (issuedToken()?.tokenIdHex === tokenIdHex) {
        setIssuedToken(null);
      }
      await refreshData(nid, gen, false);
      if (!isCurrentSession(gen, nid)) return;
      await props.onChanged?.();
    } catch (err) {
      if (!isCurrentSession(gen, nid)) return;
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrentSession(gen, nid)) {
        setRevokingId(null);
      }
    }
  };

  return (
    <TopLayerDialog
      open={props.open}
      wide={true}
      dismissible={true}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="blind-access-tokens-dialog"
      title={props.messages.accessTokensTitle}
      subtitle={props.messages.accessTokensSubtitle}
      footer={
        <button
          type="button"
          class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
          style={{
            background: "var(--ui-primary)",
            color: "var(--ui-on-primary)",
          }}
          onClick={props.onClose}
        >
          {props.messages.done}
        </button>
      }
    >
      <div class="space-y-5">
        <Show when={status()?.mode === "off"}>
          <div
            class="flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
            style={{
              background: "var(--ui-warning-container)",
              "border-color": "var(--ui-warning)",
              color: "var(--ui-on-warning-container)",
            }}
          >
            <AlertTriangle size={15} class="mt-0.5 shrink-0" />
            <span>{props.messages.accessTokensHostingOffNotice}</span>
          </div>
        </Show>

        <Show when={status()?.mode === "draining"}>
          <div
            class="flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
            style={{
              background: "var(--ui-warning-container)",
              "border-color": "var(--ui-warning)",
              color: "var(--ui-on-warning-container)",
            }}
          >
            <AlertTriangle size={15} class="mt-0.5 shrink-0" />
            <span>{props.messages.accessTokensHostingDrainingNotice}</span>
          </div>
        </Show>

        {/* This Device's Connection URI */}
        <div
          class="rounded-xl border p-4 space-y-2.5"
          style={{
            background: "var(--ui-surface-low)",
            "border-color": "var(--ui-border)",
          }}
        >
          <div class="space-y-0.5">
            <h3 class="text-sm font-semibold" style={{ color: "var(--ui-ink)" }}>
              {props.messages.accessTokensSelfUriHeading}
            </h3>
            <p class="text-xs leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {props.messages.accessTokensSelfUriHint}
            </p>
          </div>

          <Show
            when={status()?.selfConnectionUri}
            fallback={
              <div class="text-xs" style={{ color: "var(--ui-muted)" }}>
                {loading()
                  ? props.messages.loadingEntries
                  : props.messages.accessTokensSelfUriUnavailable}
              </div>
            }
          >
            {(uri) => (
              <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                <div
                  data-testid="blind-self-connection-uri"
                  class="min-w-0 flex-1 rounded-lg border px-3 py-2 host-mono text-xs break-all select-all"
                  style={{
                    background: "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-ink)",
                  }}
                >
                  {uri()}
                </div>
                <button
                  type="button"
                  data-testid="blind-self-uri-copy-btn"
                  class="inline-flex h-9 shrink-0 items-center justify-center gap-1.5 rounded-xl border px-3.5 text-xs font-semibold cursor-pointer"
                  style={{
                    "border-color": "var(--ui-border)",
                    background: "var(--ui-surface)",
                    color: "var(--ui-ink)",
                  }}
                  onClick={async () => {
                    const gen = sessionGen;
                    if (await copyText(uri())) {
                      markCopied("self-uri", gen);
                    }
                  }}
                >
                  <Show when={copiedKey() === "self-uri"} fallback={<Copy size={13} />}>
                    <Check size={13} style={{ color: "var(--ui-success)" }} />
                  </Show>
                  <span>
                    {copiedKey() === "self-uri" ? props.messages.copied : props.messages.copy}
                  </span>
                </button>
              </div>
            )}
          </Show>
        </div>

        {/* One-time Issued Token Reveal Card */}
        <Show when={issuedToken()}>
          {(issued) => (
            <div
              data-testid="blind-issued-token-card"
              class="rounded-xl border p-4 space-y-3"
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
                    <div class="text-sm font-semibold">{props.messages.accessTokensOneTimeTitle}</div>
                    <p class="text-xs leading-relaxed opacity-90">
                      {props.messages.accessTokensOneTimeWarning}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={props.messages.dismissAction}
                  class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg cursor-pointer"
                  style={{ color: "var(--ui-on-warning-container)" }}
                  onClick={() => setIssuedToken(null)}
                >
                  <X size={14} />
                </button>
              </div>

              <div
                data-testid="blind-issued-token-uri"
                class="rounded-lg border px-3 py-2.5 host-mono text-xs break-all select-all"
                style={{
                  background: "var(--ui-surface)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-ink)",
                }}
              >
                {issued().connectionUri}
              </div>

              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="text-xs font-medium tabular-nums">
                  {issued().label} ·{" "}
                  {issued().quotaMb !== null
                    ? formatMib(issued().quotaMb!)
                    : props.messages.accessTokensUnlimited}
                </div>
                <button
                  type="button"
                  data-testid="blind-issued-token-copy-btn"
                  class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3.5 text-xs font-semibold cursor-pointer"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                  onClick={async () => {
                    const gen = sessionGen;
                    if (await copyText(issued().connectionUri)) {
                      markCopied("issued-uri", gen);
                    }
                  }}
                >
                  <Show when={copiedKey() === "issued-uri"} fallback={<Copy size={13} />}>
                    <Check size={13} />
                  </Show>
                  <span>
                    {copiedKey() === "issued-uri"
                      ? props.messages.copied
                      : props.messages.accessTokensCopyUriAction}
                  </span>
                </button>
              </div>
            </div>
          )}
        </Show>

        {/* Issue New Access Token Form */}
        <form
          noValidate
          class="rounded-xl border p-4 space-y-3"
          style={{
            background: "var(--ui-surface-low)",
            "border-color": "var(--ui-border)",
          }}
          onSubmit={(e) => void handleIssueToken(e)}
        >
          <h3 class="text-sm font-semibold" style={{ color: "var(--ui-ink)" }}>
            {props.messages.accessTokensIssueHeading}
          </h3>
          <div class="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_11rem_auto] gap-2.5 items-end">
            <div class="space-y-1 min-w-0">
              <label
                for="blind-token-label-input"
                class="block text-xs font-medium"
                style={{ color: "var(--ui-muted)" }}
              >
                {props.messages.accessTokensLabelField}
              </label>
              <input
                id="blind-token-label-input"
                type="text"
                autocomplete="off"
                data-testid="blind-token-label-input"
                placeholder={props.messages.accessTokensLabelPlaceholder}
                value={labelInput()}
                onInput={(e) => {
                  setLabelInput(e.currentTarget.value);
                  if (errorText()) setErrorText(null);
                }}
                class="host-field-input text-sm"
              />
            </div>

            <div class="space-y-1 min-w-0">
              <label
                for="blind-token-quota-input"
                class="block text-xs font-medium"
                style={{ color: "var(--ui-muted)" }}
              >
                {props.messages.accessTokensQuotaField}
              </label>
              <input
                id="blind-token-quota-input"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck={false}
                data-testid="blind-token-quota-input"
                placeholder={props.messages.accessTokensQuotaPlaceholder}
                value={quotaInput()}
                onInput={(e) => {
                  setQuotaInput(e.currentTarget.value);
                  if (errorText()) setErrorText(null);
                }}
                class="host-field-input text-sm tabular-nums"
              />
            </div>

            <button
              type="submit"
              data-testid="blind-token-issue-btn"
              disabled={issuing() || props.nodeId === null}
              class="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 px-4 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
            >
              <KeyRound size={14} />
              <span>
                {issuing()
                  ? props.messages.accessTokensIssuing
                  : props.messages.accessTokensIssueAction}
              </span>
            </button>
          </div>
        </form>

        <Show when={errorText()}>
          {(err) => (
            <div
              role="alert"
              data-testid="blind-access-tokens-error"
              class="flex items-start gap-2 rounded-xl px-3.5 py-2.5 text-sm leading-relaxed break-words"
              style={{
                background: "var(--ui-error-container)",
                color: "var(--ui-on-error-container)",
              }}
            >
              <AlertTriangle size={16} class="mt-0.5 shrink-0" />
              <span>{err()}</span>
            </div>
          )}
        </Show>

        {/* Issued Tokens List */}
        <div class="space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <h3 class="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ui-muted)" }}>
              {props.messages.accessTokensIssuedListHeading}
            </h3>
            <span
              class="rounded-full px-2 py-0.5 text-[11px] font-semibold tabular-nums"
              style={{
                background: "var(--ui-surface-high)",
                color: "var(--ui-muted)",
              }}
            >
              {activeCount()} / {tokens().length}
            </span>
          </div>

          <Show
            when={!loading()}
            fallback={
              <div
                class="rounded-xl border px-4 py-6 text-center text-sm"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-muted)",
                }}
              >
                {props.messages.loadingEntries}
              </div>
            }
          >
            <Show
              when={tokens().length > 0}
              fallback={
                <div
                  data-testid="blind-access-tokens-empty"
                  class="rounded-xl border border-dashed px-4 py-6 text-center text-sm"
                  style={{
                    background: "var(--ui-surface-low)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-muted)",
                  }}
                >
                  {props.messages.accessTokensEmpty}
                </div>
              }
            >
              <div class="space-y-2.5">
                <For each={tokens()}>
                  {(token) => {
                    const isEditing = () => editingTokenId() === token.tokenIdHex;
                    const isConfirmingRevoke = () => confirmRevokeId() === token.tokenIdHex;
                    const limitLabel = () =>
                      token.quotaMb !== null
                        ? formatMib(token.quotaMb)
                        : props.messages.accessTokensUnlimited;
                    const usagePct = () => {
                      if (token.quotaMb === null || token.quotaMb <= 0) return null;
                      const capBytes = token.quotaMb * 1024 * 1024;
                      return Math.min(100, Math.round((token.usedBytes / capBytes) * 100));
                    };

                    return (
                      <div
                        data-testid="blind-access-token-row"
                        class="rounded-xl border p-3.5 space-y-2.5"
                        style={{
                          background: "var(--ui-surface-low)",
                          "border-color": "var(--ui-border)",
                          opacity: token.revoked ? 0.65 : 1,
                        }}
                      >
                        <div class="flex flex-wrap items-start justify-between gap-2.5">
                          <div class="min-w-0 flex-1 space-y-1">
                            <div class="flex flex-wrap items-center gap-2">
                              <span
                                class="text-sm font-semibold truncate"
                                style={{
                                  color: "var(--ui-ink)",
                                  "text-decoration": token.revoked ? "line-through" : "none",
                                }}
                              >
                                {token.label}
                              </span>
                              <span
                                class="rounded-full px-2 py-0.5 text-[11px] font-semibold"
                                style={
                                  token.revoked
                                    ? {
                                        background: "var(--ui-surface-high)",
                                        color: "var(--ui-muted)",
                                      }
                                    : {
                                        background: "var(--ui-primary-container)",
                                        color: "var(--ui-on-primary-container)",
                                      }
                                }
                              >
                                {token.revoked
                                  ? props.messages.accessTokensStatusRevoked
                                  : props.messages.accessTokensStatusActive}
                              </span>
                            </div>
                            <div
                              class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs tabular-nums"
                              style={{ color: "var(--ui-muted)" }}
                            >
                              <span class="host-mono" title={token.tokenIdHex}>
                                {shortHex(token.tokenIdHex)}
                              </span>
                              <span>
                                {props.messages.accessTokensUsageSummary
                                  .replace("{used}", formatBytes(token.usedBytes))
                                  .replace("{limit}", limitLabel())}
                              </span>
                            </div>
                          </div>

                          <Show when={!token.revoked}>
                            <div class="flex flex-wrap items-center gap-1.5 shrink-0">
                              <Show
                                when={!isConfirmingRevoke()}
                                fallback={
                                  <>
                                    <button
                                      type="button"
                                      data-testid={`blind-token-confirm-revoke-${token.tokenIdHex.slice(0, 8)}`}
                                      disabled={revokingId() !== null}
                                      class="px-2.5 h-8 rounded-lg text-xs font-semibold cursor-pointer disabled:opacity-50"
                                      style={{
                                        background: "var(--ui-error)",
                                        color: "var(--ui-on-error)",
                                      }}
                                      onClick={() => void handleRevokeToken(token.tokenIdHex)}
                                    >
                                      {props.messages.accessTokensConfirmRevokeAction}
                                    </button>
                                    <button
                                      type="button"
                                      class="px-2.5 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                                      style={{
                                        "border-color": "var(--ui-border)",
                                        background: "var(--ui-surface)",
                                        color: "var(--ui-ink)",
                                      }}
                                      onClick={() => setConfirmRevokeId(null)}
                                    >
                                      {props.messages.cancel}
                                    </button>
                                  </>
                                }
                              >
                                <button
                                  type="button"
                                  data-testid={`blind-token-edit-quota-${token.tokenIdHex.slice(0, 8)}`}
                                  class="inline-flex h-8 items-center gap-1 rounded-lg border px-2.5 text-xs font-medium cursor-pointer"
                                  style={{
                                    "border-color": "var(--ui-border)",
                                    background: "var(--ui-surface)",
                                    color: "var(--ui-ink)",
                                  }}
                                  onClick={() => {
                                    setConfirmRevokeId(null);
                                    if (isEditing()) {
                                      setEditingTokenId(null);
                                      setEditQuotaInput("");
                                    } else {
                                      setEditingTokenId(token.tokenIdHex);
                                      setEditQuotaInput(
                                        token.quotaMb !== null ? String(token.quotaMb) : "",
                                      );
                                    }
                                  }}
                                >
                                  <Pencil size={12} />
                                  <span>{props.messages.accessTokensEditQuotaAction}</span>
                                </button>
                                <button
                                  type="button"
                                  data-testid={`blind-token-revoke-${token.tokenIdHex.slice(0, 8)}`}
                                  class="inline-flex h-8 items-center gap-1 rounded-lg border px-2.5 text-xs font-medium cursor-pointer"
                                  style={{
                                    "border-color": "var(--ui-border)",
                                    background: "var(--ui-surface)",
                                    color: "var(--ui-error)",
                                  }}
                                  onClick={() => {
                                    setEditingTokenId(null);
                                    setEditQuotaInput("");
                                    setConfirmRevokeId(token.tokenIdHex);
                                  }}
                                >
                                  <Trash2 size={12} />
                                  <span>{props.messages.accessTokensRevokeAction}</span>
                                </button>
                              </Show>
                            </div>
                          </Show>
                        </div>

                        <Show when={usagePct() !== null && !token.revoked}>
                          <div
                            class="h-1.5 w-full overflow-hidden rounded-full"
                            style={{ background: "var(--ui-surface-high)" }}
                          >
                            <div
                              class="h-full rounded-full transition-[width] duration-200"
                              style={{
                                width: `${usagePct()!}%`,
                                background:
                                  usagePct()! >= 90 ? "var(--ui-warning)" : "var(--ui-primary)",
                              }}
                            />
                          </div>
                        </Show>

                        <Show when={isEditing()}>
                          <form
                            noValidate
                            class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 pt-2 border-t"
                            style={{ "border-color": "var(--ui-border)" }}
                            onSubmit={(e) => {
                              e.preventDefault();
                              void handleSaveQuota(token.tokenIdHex);
                            }}
                          >
                            <input
                              type="text"
                              inputmode="numeric"
                              autocomplete="off"
                              spellcheck={false}
                              data-testid="blind-token-edit-quota-input"
                              placeholder={props.messages.accessTokensQuotaInputPlaceholder}
                              value={editQuotaInput()}
                              onInput={(e) => {
                                setEditQuotaInput(e.currentTarget.value);
                                if (errorText()) setErrorText(null);
                              }}
                              class="host-field-input min-w-0 flex-1 text-xs tabular-nums"
                            />
                            <div class="flex items-center gap-1.5 shrink-0">
                              <button
                                type="submit"
                                data-testid="blind-token-save-quota-btn"
                                disabled={savingQuota()}
                                class="px-3 h-9 rounded-lg text-xs font-semibold cursor-pointer disabled:opacity-50"
                                style={{
                                  background: "var(--ui-primary)",
                                  color: "var(--ui-on-primary)",
                                }}
                              >
                                {props.messages.save}
                              </button>
                              <button
                                type="button"
                                class="px-3 h-9 rounded-lg text-xs font-medium border cursor-pointer"
                                style={{
                                  "border-color": "var(--ui-border)",
                                  background: "var(--ui-surface)",
                                  color: "var(--ui-ink)",
                                }}
                                onClick={() => {
                                  setEditingTokenId(null);
                                  setEditQuotaInput("");
                                }}
                              >
                                {props.messages.cancel}
                              </button>
                            </div>
                          </form>
                        </Show>
                      </div>
                    );
                  }}
                </For>
              </div>
            </Show>
          </Show>
        </div>
      </div>
    </TopLayerDialog>
  );
}
