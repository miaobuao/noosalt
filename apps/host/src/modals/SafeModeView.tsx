import { createSignal, onMount, Show } from "solid-js";
import { HardDrive, RefreshCw, RotateCcw, ShieldAlert, Trash2, Wrench } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  HostBridge,
  LaunchedProcessInfo,
  NodeStatus,
  StorageOverview,
  StorageReclaimResult,
} from "../transport/types.ts";

export interface SafeModeViewProps {
  bridge: HostBridge;
  nodeId: number | null;
  rootDir: string;
  nodeStatus: NodeStatus | null;
  messages: HostMessageDict;
  onExitSafeMode: () => void;
  onEnterRescueSession?: () => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 10 || unit === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}

export function SafeModeView(props: SafeModeViewProps) {
  const [overview, setOverview] = createSignal<StorageOverview | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [feedback, setFeedback] = createSignal<{ kind: "info" | "error"; text: string } | null>(
    null,
  );

  const loadOverview = async () => {
    if (props.nodeId === null) return;
    try {
      const res = await props.bridge.invoke<StorageOverview>("storage_overview", {
        nodeId: props.nodeId,
      });
      setOverview(res.result);
    } catch {
      // Node might be uninitialized or recovering.
    }
  };

  onMount(() => {
    void loadOverview();
  });

  const handleReclaim = async () => {
    if (props.nodeId === null) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await props.bridge.invoke<StorageReclaimResult>("host_reclaim_storage", {
        nodeId: props.nodeId,
      });
      setFeedback({
        kind: "info",
        text: `${props.messages.safeModeActionDone} (${formatBytes(res.result.freedBytes)})`,
      });
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRepair = async () => {
    if (props.nodeId === null) return;
    setBusy(true);
    setFeedback(null);
    try {
      await props.bridge.invoke("recover_node_storage", {
        nodeId: props.nodeId,
      });
      setFeedback({ kind: "info", text: props.messages.repairSuccess });
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleResetDefaultWorkbench = async () => {
    if (props.nodeId === null) return;
    setBusy(true);
    setFeedback(null);
    let tempPid: number | null = null;
    try {
      const wb = (
        await props.bridge.invoke<LaunchedProcessInfo>("proc_spawn_workbench", {
          nodeId: props.nodeId,
          target: "sessionRescue",
        })
      ).result;
      tempPid = wb.pid;
      for (const scope of ["global", "space"] as const) {
        await props.bridge.invoke("srv_set_contract_binding_by_host", {
          nodeId: props.nodeId,
          pid: wb.pid,
          scope,
          contract: "sys.surface.wm@1",
          targetPackageId: wb.appId || "sys.workbench",
          targetSourceSpaceHex: wb.sourceSpaceHex ?? null,
          targetUnitId: null,
        });
      }
      setFeedback({ kind: "info", text: props.messages.safeModeResetWorkbenchDone });
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      if (tempPid !== null) {
        await props.bridge
          .invoke("host_proc_kill", { nodeId: props.nodeId, pid: tempPid })
          .catch(() => {});
      }
      setBusy(false);
    }
  };

  const identityUserHex = () => {
    const id = props.nodeStatus?.identity;
    return id && id.kind === "unlocked" ? id.userHex : "—";
  };

  const identityDeviceHex = () => {
    const id = props.nodeStatus?.identity;
    return id && id.kind === "unlocked" ? id.deviceHex : "—";
  };

  return (
    <div
      data-testid="safe-mode-console"
      class="min-h-dvh w-full overflow-y-auto px-5 sm:px-8 py-10 flex items-center justify-center"
      style={{
        background: "var(--ui-bg)",
        color: "var(--ui-ink)",
      }}
    >
      <div
        class="w-full max-w-2xl rounded-2xl border p-6 sm:p-8 space-y-6"
        style={{
          background: "var(--ui-surface)",
          "border-color": "var(--ui-border)",
          "box-shadow": "var(--ui-shadow-md)",
        }}
      >
        <div class="flex flex-wrap items-start justify-between gap-4">
          <div class="space-y-2">
            <div
              class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold"
              style={{
                background: "var(--ui-error-container)",
                color: "var(--ui-on-error-container)",
              }}
            >
              <ShieldAlert size={14} />
              <span>{props.messages.safeModeBadge}</span>
            </div>
            <h1 class="text-2xl font-semibold tracking-tight">{props.messages.safeModeTitle}</h1>
            <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {props.messages.safeModeSubtitle}
            </p>
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div
            class="rounded-xl p-4 border"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
            }}
          >
            <div class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
              {props.messages.safeModeStorageUsed}
            </div>
            <div class="mt-1 text-lg font-semibold flex items-center gap-1.5">
              <HardDrive size={16} style={{ color: "var(--ui-primary)" }} />
              <span>{overview() ? formatBytes(overview()!.totalUsedBytes) : "—"}</span>
            </div>
          </div>

          <div
            class="rounded-xl p-4 border"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
            }}
          >
            <div class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
              {props.messages.safeModeReclaimable}
            </div>
            <div class="mt-1 text-lg font-semibold">
              {overview() ? formatBytes(overview()!.reclaimableBytes) : "—"}
            </div>
          </div>

          <div
            class="rounded-xl p-4 border"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
            }}
          >
            <div class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
              {props.messages.safeModeSpacesCount}
            </div>
            <div class="mt-1 text-lg font-semibold">
              {overview() ? String(overview()!.spaces.length) : "—"}
            </div>
          </div>
        </div>

        <div
          class="rounded-xl p-4 border space-y-2 text-xs"
          style={{
            background: "var(--ui-surface-recessed)",
            "border-color": "var(--ui-border)",
          }}
        >
          <div class="flex items-center justify-between gap-4">
            <span style={{ color: "var(--ui-muted)" }}>{props.messages.safeModeUserId}</span>
            <span class="host-mono truncate">{identityUserHex()}</span>
          </div>
          <div class="flex items-center justify-between gap-4">
            <span style={{ color: "var(--ui-muted)" }}>{props.messages.safeModeDeviceId}</span>
            <span class="host-mono truncate">{identityDeviceHex()}</span>
          </div>
        </div>

        <Show when={feedback()}>
          {(fb) => (
            <div
              role={fb().kind === "error" ? "alert" : "status"}
              data-testid={fb().kind === "error" ? "safe-mode-error" : "safe-mode-feedback"}
              class="rounded-xl px-4 py-3 text-sm break-words"
              style={{
                background:
                  fb().kind === "error"
                    ? "var(--ui-error-container)"
                    : "var(--ui-primary-container)",
                color:
                  fb().kind === "error"
                    ? "var(--ui-on-error-container)"
                    : "var(--ui-on-primary-container)",
              }}
            >
              {fb().text}
            </div>
          )}
        </Show>

        <div class="space-y-4 pt-1">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <button
              type="button"
              class="inline-flex items-center justify-center gap-1.5 px-3 h-10 rounded-xl text-[0.8125rem] font-medium whitespace-nowrap border cursor-pointer disabled:opacity-50"
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface-low)",
              }}
              onClick={() => void handleReclaim()}
              disabled={busy() || props.nodeId === null}
            >
              <Trash2 size={14} class="shrink-0" />
              <span class="truncate">{props.messages.safeModeReclaim}</span>
            </button>

            <button
              type="button"
              data-testid="safe-mode-repair"
              class="inline-flex items-center justify-center gap-1.5 px-3 h-10 rounded-xl text-[0.8125rem] font-medium whitespace-nowrap border cursor-pointer disabled:opacity-50"
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface-low)",
              }}
              onClick={() => void handleRepair()}
              disabled={busy() || props.nodeId === null}
            >
              <Wrench size={14} class="shrink-0" />
              <span class="truncate">{props.messages.safeModeRepair}</span>
            </button>

            <Show when={props.nodeId !== null && props.nodeStatus?.identity.kind === "unlocked"}>
              <button
                type="button"
                data-testid="safe-mode-reset-workbench"
                class="inline-flex items-center justify-center gap-1.5 px-3 h-10 rounded-xl text-[0.8125rem] font-medium whitespace-nowrap border cursor-pointer disabled:opacity-50"
                style={{
                  "border-color": "var(--ui-border)",
                  background: "var(--ui-surface-low)",
                }}
                onClick={() => void handleResetDefaultWorkbench()}
                disabled={busy()}
              >
                <RotateCcw size={14} class="shrink-0" />
                <span class="truncate">{props.messages.safeModeResetWorkbench}</span>
              </button>
            </Show>

            <Show
              when={
                props.onEnterRescueSession &&
                props.nodeId !== null &&
                props.nodeStatus?.identity.kind === "unlocked"
              }
            >
              <button
                type="button"
                data-testid="safe-mode-rescue-session"
                class="inline-flex items-center justify-center gap-1.5 px-3 h-10 rounded-xl text-[0.8125rem] font-medium whitespace-nowrap border cursor-pointer disabled:opacity-50"
                style={{
                  "border-color": "var(--ui-border)",
                  background: "var(--ui-surface-low)",
                }}
                onClick={() => props.onEnterRescueSession?.()}
                disabled={busy()}
              >
                <ShieldAlert size={14} class="shrink-0" />
                <span class="truncate">{props.messages.safeModeRescueSession}</span>
              </button>
            </Show>
          </div>

          <div
            class="flex items-center justify-end border-t pt-4"
            style={{ "border-color": "var(--ui-border)" }}
          >
            <button
              type="button"
              data-testid="safe-mode-exit"
              class="inline-flex items-center justify-center gap-2 px-5 h-10 rounded-xl text-sm font-semibold cursor-pointer w-full sm:w-auto"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
              onClick={props.onExitSafeMode}
            >
              <RefreshCw size={15} />
              <span>{props.messages.safeModeExit}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
