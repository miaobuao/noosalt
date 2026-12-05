import { createEffect, createSignal, onCleanup, onMount } from "solid-js";
import type { HostUiModalsDelegate } from "../modals/modalTypes.ts";
import { renderDesignTokensCss } from "../theme/designTokens.ts";
import {
  type AccountsWorkspace,
  type ClientPreferences,
  type CommittedOpenInfo,
  type HostAssetInfo,
  type HostBridge,
  HostClientError,
  type LaunchedProcessInfo,
  type LaunchedProcessSummary,
  type NativeCommittedOpenResult,
  type NativeSpawnedSurface,
  type NativeSpawnedWorker,
  type NativeUiRpcRequest,
  type OpenTargetInfo,
  type ServiceBusDirective,
  type SpaceInfo,
  type WatchBatch,
} from "../transport/types.ts";
import { CompositorStateMachine } from "./compositorState.ts";
import {
  dispatchKernelRpc,
  mountsToWire,
  normalizeRpcError,
  type RpcHostContext,
} from "./rpcDispatcher.ts";
import {
  createStageSceneRuntime,
  type StageSceneRuntime,
  type SurfaceFrameWire,
} from "./stageSceneRuntime.ts";
import {
  assertSurfaceOwnsSeatForModal,
  assertWorkbenchCaller,
  buildFilteredProcessEnv,
  preparePortTransferables,
} from "./stageSecurity.ts";
import { WebAudioCaptureController } from "./webAudioCapture.ts";
import { WebPickedFileStore } from "./webHostFiles.ts";
import { WebHostHttpProxy } from "./webHttpProxy.ts";
import { assembleFlatWebSrcdocHtml, mintRandomHex } from "./webSandbox.ts";
import { WebShellService } from "./webShellService.ts";
import {
  hasPendingJoinProfiles,
  isSpaceMetaResourceUpdate,
} from "../spaceVolume.ts";
import { type WorkerMountSpec, WorkerPoolRuntime } from "./workerPool.ts";
import {
  buildIsolatedWorkerPreludeJs,
  buildWebWorkerBootstrapHtml,
} from "./workerSandbox.ts";

export interface HostStageProps {
  bridge: HostBridge;
  nodeId: number;
  rootDir: string;
  workspace: AccountsWorkspace | null;
  inert: boolean;
  safeMode: boolean;
  isDark: boolean;
  effectiveUiScale: number;
  tokens: Record<string, string>;
  appEnv: Record<string, unknown>;
  preferences: ClientPreferences;
  spaces: SpaceInfo[];
  onUpdatePreferences: (next: ClientPreferences) => Promise<ClientPreferences>;
  onSpacesDirty: () => Promise<SpaceInfo[]>;
  onFlushPendingJoinProfiles?: () => Promise<void>;
  onHostAssetUpdated: (slot: string, asset: HostAssetInfo | null) => void;
  onSafeModeTriggered: () => void;
  onCancelPidOperations?: (nodeId: number, pid: number) => void;
  pushControl?: RpcHostContext["pushControl"];
  notificationRoute?: { seq: number; routeRef: string } | null;
  onNotificationRouteHandled?: (seq: number) => void;
  uiModals: HostUiModalsDelegate;
}

interface MountedSurface {
  surfaceId: string;
  pid: number;
  process: LaunchedProcessSummary;
  iframe: HTMLIFrameElement;
  mode: "web" | "tauri";
  attachNonce?: string;
  port?: MessagePort;
  loadCount: number;
  origin?: string;
  launchTarget?: OpenTargetInfo | null;
}

interface MountedWorker {
  workerId: string;
  pid: number;
  mode: "web" | "tauri";
  origin?: string;
  preludeUrl?: string;
  entryUrl?: string;
  process: LaunchedProcessSummary;
  entryPath: string;
  entryCode: string;
  files: Array<{ path: string; mime: string; base64: string }>;
  iframe: HTMLIFrameElement;
  attachNonce: string;
  ctrlPort?: MessagePort;
  rpcPort?: MessagePort;
  loadCount: number;
}

interface GlobalShortcutSpec {
  id: string;
  key: string;
  meta: boolean;
  ctrl: boolean;
  alt: boolean;
  shift: boolean;
}

function summarizeProcess(p: LaunchedProcessInfo): LaunchedProcessSummary {
  return {
    pid: p.pid,
    ppid: p.ppid,
    kind: p.kind,
    appId: p.appId,
    sourceSpaceHex: p.sourceSpaceHex,
    personalSpaceHex: p.personalSpaceHex,
    name: p.name,
    iconDataUrl: p.iconDataUrl,
    uiKit: p.uiKit,
    launchType: p.launchType,
    treeHashHex: p.treeHashHex,
    entryPath: p.entryPath,
    mounts: p.mounts,
    capabilities: p.capabilities,
    httpHosts: p.httpHosts,
  };
}

function bytesToBase64(bytes: Uint8Array | number[]): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  const step = 0x8000;
  for (let i = 0; i < u8.length; i += step) {
    out += String.fromCharCode(...u8.subarray(i, i + step));
  }
  return btoa(out);
}

function sanitizeWindowText(raw: unknown, maxLen = 160): string | null {
  if (raw === null || raw === undefined) return null;
  let cleaned = "";
  const str = String(raw);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    cleaned += code <= 0x1f || code === 0x7f ? " " : str[i]!;
  }
  const trimmed = cleaned.trim();
  if (!trimmed) return null;
  return trimmed.length <= maxLen ? trimmed : trimmed.slice(0, maxLen);
}

export function HostStage(props: HostStageProps) {
  let stageRootEl: HTMLDivElement | undefined;
  let scene: StageSceneRuntime | null = null;
  const compositor = new CompositorStateMachine();

  const surfacesById = new Map<string, MountedSurface>();
  const surfacesByPid = new Map<number, MountedSurface>();
  const pendingWebByNonce = new Map<string, MountedSurface>();

  const workersByPid = new Map<number, MountedWorker>();
  const pendingWorkersByNonce = new Map<string, MountedWorker>();

  const instanceIdBySurfaceId = new Map<string, string>();
  const surfaceIdByInstanceId = new Map<string, string>();
  const windowMetaBySurfaceId = new Map<
    string,
    { title: string | null; subtitle: string | null; dirty: boolean }
  >();
  const initialTargetBySurfaceId = new Map<string, OpenTargetInfo>();

  let workbenchPid: number | null = null;
  const [workbenchReadyPid, setWorkbenchReadyPid] = createSignal<number | null>(null);
  let wmSeq = 0;
  let disposed = false;
  let lastObservedActiveElement: Element | null = null;
  let sdkJsText = "";
  let uiKitCssText: string | null = null;
  let loaderJsText: string | null = null;

  async function ensureSdkJsText(): Promise<string> {
    if (sdkJsText) return sdkJsText;
    const dec = new TextDecoder("utf-8");
    const sdkAsset = await props.bridge.invoke("read_sys_asset", {
      path: "/sys/sdk/spacekernel.js",
    });
    sdkJsText = dec.decode(sdkAsset.binary ?? new Uint8Array(0));
    return sdkJsText;
  }
  let globalShortcuts: GlobalShortcutSpec[] = [
    { id: "escape", key: "Escape", meta: false, ctrl: false, alt: false, shift: false },
  ];
  const backCapablePids = new Set<number>();
  let backSentinelArmed = false;

  function readSafeAreaInsets(): { top: number; right: number; bottom: number; left: number } {
    try {
      const style = window.getComputedStyle(document.documentElement);
      const parsePx = (prop: string): number => {
        const raw = style.getPropertyValue(prop).trim();
        const num = Number.parseFloat(raw);
        return Number.isFinite(num) && num > 0 ? Math.round(num) : 0;
      };
      return {
        top: parsePx("--host-sai-top"),
        right: parsePx("--host-sai-right"),
        bottom: parsePx("--host-sai-bottom"),
        left: parsePx("--host-sai-left"),
      };
    } catch {
      return { top: 0, right: 0, bottom: 0, left: 0 };
    }
  }

  function syncBackHistorySentinel(): void {
    try {
      const shouldArm = backCapablePids.size > 0;
      if (shouldArm && !backSentinelArmed) {
        window.history.pushState({ spacekernelBackGuard: true }, "", window.location.href);
        backSentinelArmed = true;
      } else if (!shouldArm) {
        backSentinelArmed = false;
      }
    } catch {
      // Ignore history restrictions in opaque/sandboxed frames.
    }
  }

  function triggerSystemBack(): void {
    if (disposed || props.inert || workbenchPid === null) return;
    const seatTarget = compositor.getSeatTarget();
    if (
      seatTarget &&
      seatTarget !== CompositorStateMachine.SEAT_WM &&
      seatTarget !== CompositorStateMachine.SEAT_HOST
    ) {
      const focusedSurface = surfacesById.get(seatTarget);
      if (focusedSurface && backCapablePids.has(focusedSurface.pid)) {
        pushEventToPid(focusedSurface.pid, "nav-back", {});
        return;
      }
    }
    syncSeatFromActiveElement();
    const grant = compositor.issueWmInteractiveGrant();
    pushEventToPid(workbenchPid, "compositor-event", {
      payload: {
        kind: "system_back_triggered",
        grantId: grant.id,
        controlEpoch: compositor.getControlEpoch(),
      },
    });
  }

  const webShell = new WebShellService(() => props.bridge.getManifest?.());
  const webHttpProxy = new WebHostHttpProxy();
  const webHostFiles = new WebPickedFileStore();
  const webAudio = new WebAudioCaptureController(
    (pid, eventName, payload) => pushEventToPid(pid, eventName, payload),
    (pid) => !disposed && surfacesByPid.has(pid),
  );

  const workerPool = new WorkerPoolRuntime({
    mountWorker: (spec) => mountWorkerUnit(spec),
    unmountWorker: (pid) => unmountWorkerUnit(pid),
    killProcess: async (pid) => {
      props.onCancelPidOperations?.(props.nodeId, pid);
      await props.bridge.invoke("host_proc_kill", { nodeId: props.nodeId, pid }).catch(() => {});
    },
  });

  function currentViewportWire(): Record<string, unknown> {
    const width = Math.max(1, Math.round(window.innerWidth));
    const height = Math.max(1, Math.round(window.innerHeight));
    const formFactor = width < 680 ? "mobile" : width < 1024 ? "tablet" : "desktop";
    return {
      width,
      height,
      safeArea: readSafeAreaInsets(),
      formFactor,
      viewportRevision: compositor.getViewportRevision(),
      controlEpoch: compositor.getControlEpoch(),
    };
  }

  function buildFilteredEnv(proc: LaunchedProcessSummary): Record<string, unknown> {
    return buildFilteredProcessEnv(props.appEnv, proc);
  }

  function buildSessionMeta(
    proc: LaunchedProcessSummary,
    launchTarget?: OpenTargetInfo | null,
  ): Record<string, unknown> {
    const env = buildFilteredEnv(proc);
    return {
      abiVersion: 1,
      pid: proc.pid,
      ppid: proc.ppid,
      appId: proc.appId,
      sourceSpaceHex: proc.sourceSpaceHex,
      ...(typeof env.personalSpaceHex === "string" ? { personalSpaceHex: env.personalSpaceHex } : {}),
      name: proc.name,
      iconDataUrl: proc.iconDataUrl,
      kind: proc.kind === "service" ? "Service" : "Gui",
      mounts: mountsToWire(proc.mounts),
      capabilities: proc.capabilities,
      ...(launchTarget ? { launchTarget } : {}),
      tokens: props.tokens,
      env,
    };
  }

  function syncSeatFromActiveElement(): void {
    if (disposed || props.inert || typeof document === "undefined") return;
    const active = document.activeElement;
    if (active === lastObservedActiveElement) return;
    lastObservedActiveElement = active;
    if (!active || active.tagName !== "IFRAME") return;
    for (const surface of surfacesById.values()) {
      if (
        surface.iframe === active &&
        !surface.iframe.inert &&
        (surface.surfaceId === CompositorStateMachine.SEAT_WM || Boolean(scene?.isVisible(surface.surfaceId)))
      ) {
        handleSurfaceInteracted(surface.surfaceId);
        return;
      }
    }
  }

  function assertInteractiveModalAllowed(callerPid: number): void {
    syncSeatFromActiveElement();
    const surface = surfacesByPid.get(callerPid) ?? null;
    const surfaceVisible = surface
      ? surface.surfaceId === CompositorStateMachine.SEAT_WM || Boolean(scene?.isVisible(surface.surfaceId))
      : false;
    assertSurfaceOwnsSeatForModal({
      callerPid,
      surface: surface ? { surfaceId: surface.surfaceId, inert: surface.iframe.inert } : null,
      surfaceVisible,
      seatTarget: compositor.getSeatTarget(),
      hostModalActive: compositor.isHostModalActive() || props.inert,
    });
  }

  function getAnyProcessSummary(pid: number): LaunchedProcessSummary | null {
    return surfacesByPid.get(pid)?.process ?? workersByPid.get(pid)?.process ?? null;
  }

  function collectEventTransferables(payload: Record<string, unknown>): Transferable[] {
    const seen = new Set<Transferable>();
    const out: Transferable[] = [];
    for (const key of Object.keys(payload)) {
      const val = payload[key];
      if (val instanceof ArrayBuffer) {
        if (!seen.has(val)) {
          seen.add(val);
          out.push(val);
        }
      } else if (val instanceof Uint8Array) {
        const owned =
          val.byteOffset === 0 && val.byteLength === val.buffer.byteLength ? val : val.slice();
        if (owned !== val) {
          payload[key] = owned;
        }
        if (owned.buffer instanceof ArrayBuffer && !seen.has(owned.buffer)) {
          seen.add(owned.buffer);
          out.push(owned.buffer);
        }
      }
    }
    return out;
  }

  function pushEventToPid(pid: number, eventName: string, payload: Record<string, unknown>): void {
    if (disposed) return;
    const surface = surfacesByPid.get(pid);
    if (surface) {
      if (surface.mode === "tauri") {
        void props.bridge.pushNativeEvent?.(props.nodeId, pid, eventName, payload).catch(() => {});
        return;
      }
      if (surface.port) {
        try {
          const msg = { type: "spacekernel:event", event: eventName, ...payload };
          const transfers = collectEventTransferables(msg);
          if (transfers.length > 0) {
            surface.port.postMessage(msg, transfers);
          } else {
            surface.port.postMessage(msg);
          }
        } catch {
          // Ignore closed port.
        }
      }
      return;
    }
    const worker = workersByPid.get(pid);
    if (worker?.rpcPort) {
      try {
        const msg = { event: eventName, ...payload };
        const transfers = collectEventTransferables(msg);
        if (transfers.length > 0) {
          worker.rpcPort.postMessage(msg, transfers);
        } else {
          worker.rpcPort.postMessage(msg);
        }
      } catch {
        // Ignore closed worker port.
      }
    }
  }

  function focusSurfaceDom(surfaceId: string): void {
    const surface = surfacesById.get(surfaceId);
    if (!surface || surface.iframe.inert) return;
    try {
      const active = typeof document !== "undefined" ? document.activeElement : null;
      if (active && active !== surface.iframe && active instanceof HTMLElement) {
        active.blur();
      }
      // Focus contentWindow (not iframe element) so Chromium does not pin activeElement.
      surface.iframe.contentWindow?.focus();
    } catch {
      // Ignore cross-origin focus errors.
    }
    if (typeof document !== "undefined") {
      lastObservedActiveElement = document.activeElement;
    }
  }

  function pushViewportChanged(): void {
    if (workbenchPid === null) return;
    pushEventToPid(workbenchPid, "compositor-event", {
      payload: {
        kind: "viewport_changed",
        viewport: currentViewportWire(),
      },
    });
  }

  function pushSeatFocusChanged(): void {
    if (workbenchPid === null) return;
    pushEventToPid(workbenchPid, "compositor-event", {
      payload: {
        kind: "seat_focus_changed",
        activeTarget: compositor.getSeatTarget(),
        controlEpoch: compositor.getControlEpoch(),
        seatInteractionEpoch: compositor.getSeatInteractionEpoch(),
      },
    });
  }

  function handleSurfaceInteracted(surfaceId: string): void {
    if (disposed) return;
    if (!compositor.observeExternalFocus(surfaceId)) return;
    if (workbenchPid !== null && surfaceId !== CompositorStateMachine.SEAT_WM) {
      const grant = compositor.issueTargetedGrant(surfaceId);
      pushEventToPid(workbenchPid, "compositor-event", {
        payload: {
          kind: "surface_interacted",
          surfaceId,
          grantId: grant.id,
          controlEpoch: compositor.getControlEpoch(),
          seatInteractionEpoch: compositor.getSeatInteractionEpoch(),
        },
      });
    }
    pushSeatFocusChanged();
  }

  async function unmountSurface(surfaceId: string): Promise<void> {
    const existing = surfacesById.get(surfaceId);
    if (!existing) return;
    surfacesById.delete(surfaceId);
    surfacesByPid.delete(existing.pid);
    backCapablePids.delete(existing.pid);
    syncBackHistorySentinel();
    props.onCancelPidOperations?.(props.nodeId, existing.pid);
    if (existing.attachNonce) {
      pendingWebByNonce.delete(existing.attachNonce);
    }
    webShell.invalidatePid(existing.pid);
    webHttpProxy.abortAllForPid(existing.pid);
    webHostFiles.revokeAllForPid(existing.pid);
    webAudio.cancel(existing.pid);
    scene?.unregisterSurface(surfaceId);
    if (existing.port) {
      try {
        existing.port.close();
      } catch {
        // Ignore close error.
      }
    }
    existing.iframe.inert = true;
    existing.iframe.srcdoc = "";
    existing.iframe.remove();
    if (existing.mode === "tauri") {
      await props.bridge.closeNativeSurface?.(props.nodeId, existing.pid).catch(() => {});
    }
  }

  async function mountWorkerUnit(spec: WorkerMountSpec): Promise<void> {
    if (spec.mode === "tauri") {
      await mountNativeWorker(spec.nativeWorker);
      return;
    }
    await mountWebWorker(spec.process);
  }

  function applyIframeSandbox(iframe: HTMLIFrameElement, args: { mode: "web" | "tauri" }): void {
    if (args.mode === "web") {
      // Strict opaque origin on Web: allow-scripts ONLY, NEVER allow-same-origin.
      iframe.setAttribute("sandbox", "allow-scripts");
    } else {
      iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
    }
  }

  async function mountNativeWorker(nativeWorker: NativeSpawnedWorker): Promise<void> {
    if (disposed || !stageRootEl) return;
    if (!nativeWorker.origin.startsWith("http://127.0.0.1:")) {
      throw new HostClientError("PermissionDenied", "native worker requires loopback origin");
    }
    await unmountWorkerUnit(nativeWorker.process.pid);

    const workerId = `wrk_${nativeWorker.process.pid}`;
    const iframe = document.createElement("iframe");
    iframe.className = "ns-worker-frame";
    applyIframeSandbox(iframe, { mode: "tauri" });
    iframe.setAttribute("referrerpolicy", "no-referrer");
    iframe.setAttribute("allow", "microphone 'none'; camera 'none'");
    iframe.setAttribute("data-worker-id", workerId);
    iframe.setAttribute("data-pid", String(nativeWorker.process.pid));
    iframe.setAttribute("data-role", "worker");
    iframe.inert = true;
    iframe.style.display = "none";
    iframe.style.position = "absolute";
    iframe.style.width = "0px";
    iframe.style.height = "0px";
    iframe.style.border = "0";

    const workerEntry: MountedWorker = {
      workerId,
      pid: nativeWorker.process.pid,
      mode: "tauri",
      origin: nativeWorker.origin,
      preludeUrl: nativeWorker.preludeUrl,
      entryUrl: nativeWorker.entryUrl,
      process: nativeWorker.process,
      entryPath: nativeWorker.process.entryPath,
      entryCode: "",
      files: [],
      iframe,
      attachNonce: nativeWorker.attachNonce,
      loadCount: 0,
    };

    workersByPid.set(nativeWorker.process.pid, workerEntry);
    pendingWorkersByNonce.set(nativeWorker.attachNonce, workerEntry);

    iframe.addEventListener("load", () => {
      if (disposed) return;
      const cur = workersByPid.get(nativeWorker.process.pid);
      if (!cur || cur.iframe !== iframe) return;
      cur.loadCount += 1;
      if (cur.loadCount >= 2 || (iframe.contentWindow && iframe.contentWindow.length > 0)) {
        void workerPool.terminateWorker(nativeWorker.process.pid, "worker_container_violation");
      }
    });

    iframe.src = nativeWorker.bootUrl;
    stageRootEl.appendChild(iframe);
  }

  async function mountWebWorker(process: LaunchedProcessInfo): Promise<void> {
    if (disposed || !stageRootEl) return;
    await unmountWorkerUnit(process.pid);

    const workerId = `wrk_${process.pid}`;
    const bootNonce = mintRandomHex(16);
    const attachNonce = mintRandomHex(32);
    const sdkJs = await ensureSdkJsText();
    const html = buildWebWorkerBootstrapHtml({ bootNonce, attachNonce, workerId, sdkJs });

    const iframe = document.createElement("iframe");
    iframe.className = "ns-worker-frame";
    iframe.setAttribute("sandbox", "allow-scripts");
    iframe.setAttribute("referrerpolicy", "no-referrer");
    iframe.setAttribute("allow", "microphone 'none'; camera 'none'");
    iframe.setAttribute("data-worker-id", workerId);
    iframe.setAttribute("data-pid", String(process.pid));
    iframe.setAttribute("data-role", "worker");
    iframe.inert = true;
    iframe.style.display = "none";
    iframe.style.position = "absolute";
    iframe.style.width = "0px";
    iframe.style.height = "0px";
    iframe.style.border = "0";

    const files = (process.appFiles ?? []).map((f) => ({
      path: f.path.replace(/^\/+/, "").replace(/^app\//, ""),
      mime: f.mime,
      base64: bytesToBase64(f.bytes),
    }));
    const entryPath = (process.entryPath || "").replace(/^\/+/, "").replace(/^app\//, "");

    const workerEntry: MountedWorker = {
      workerId,
      pid: process.pid,
      mode: "web",
      process: summarizeProcess(process),
      entryPath,
      entryCode: process.entryHtml || "",
      files,
      iframe,
      attachNonce,
      loadCount: 0,
    };

    workersByPid.set(process.pid, workerEntry);
    pendingWorkersByNonce.set(attachNonce, workerEntry);

    iframe.addEventListener("load", () => {
      if (disposed) return;
      const cur = workersByPid.get(process.pid);
      if (!cur || cur.iframe !== iframe) return;
      cur.loadCount += 1;
      if (cur.loadCount >= 2 || (iframe.contentWindow && iframe.contentWindow.length > 0)) {
        void workerPool.terminateWorker(process.pid, "worker_container_violation");
      }
    });

    iframe.srcdoc = html;
    stageRootEl.appendChild(iframe);
  }

  async function unmountWorkerUnit(pid: number): Promise<void> {
    const existing = workersByPid.get(pid);
    if (!existing) return;
    workersByPid.delete(pid);
    pendingWorkersByNonce.delete(existing.attachNonce);
    props.onCancelPidOperations?.(props.nodeId, pid);
    webShell.invalidatePid(pid);
    webHttpProxy.abortAllForPid(pid);
    webHostFiles.revokeAllForPid(pid);

    if (existing.ctrlPort) {
      try {
        existing.ctrlPort.postMessage({ type: "spacekernel:worker-terminate" });
      } catch {
        // Ignore closed port.
      }
      try {
        existing.ctrlPort.close();
      } catch {
        // Ignore close error.
      }
    }
    if (existing.rpcPort) {
      try {
        existing.rpcPort.close();
      } catch {
        // Ignore close error.
      }
    }
    existing.iframe.inert = true;
    existing.iframe.srcdoc = "";
    existing.iframe.remove();
    if (existing.mode === "tauri") {
      await props.bridge.closeNativeSurface?.(props.nodeId, pid).catch(() => {});
    }
  }

  async function handleContainerViolation(
    surfaceId: string,
    pid: number,
    reason: string,
  ): Promise<void> {
    if (disposed) return;
    props.onCancelPidOperations?.(props.nodeId, pid);
    await unmountSurface(surfaceId);

    if (surfaceId === CompositorStateMachine.SEAT_WM) {
      const tripped = compositor.recordWmCrash();
      await props.bridge
        .invoke("proc_report_surface_crashed", { nodeId: props.nodeId, pid })
        .catch(() => {});
      if (tripped) {
        props.onSafeModeTriggered();
        return;
      }
      await spawnAndMountWorkbench();
      return;
    }

    const instanceId = instanceIdBySurfaceId.get(surfaceId) ?? null;
    instanceIdBySurfaceId.delete(surfaceId);
    if (instanceId) surfaceIdByInstanceId.delete(instanceId);
    windowMetaBySurfaceId.delete(surfaceId);
    initialTargetBySurfaceId.delete(surfaceId);

    try {
      await props.bridge.invoke("proc_report_surface_crashed", { nodeId: props.nodeId, pid });
    } catch {
      await props.bridge.invoke("host_proc_kill", { nodeId: props.nodeId, pid }).catch(() => {});
    }

    compositor.unregisterSurface(surfaceId);

    if (workbenchPid !== null) {
      pushEventToPid(workbenchPid, "compositor-event", {
        payload: {
          kind: "surface_crashed",
          surfaceId,
          instanceId,
          pid,
          reason,
          crashLoopTripped: false,
        },
      });
    }
    pushSeatFocusChanged();
  }

  function createSurfaceIframe(args: {
    surfaceId: string;
    appId: string;
    pid: number;
    isWorkbench: boolean;
    mode: "web" | "tauri";
  }): HTMLIFrameElement {
    const iframe = document.createElement("iframe");
    applyIframeSandbox(iframe, { mode: args.mode });
    iframe.setAttribute("referrerpolicy", "no-referrer");
    iframe.setAttribute("allow", "microphone 'none'; camera 'none'; clipboard-write");
    iframe.setAttribute("data-surface-id", args.surfaceId);
    iframe.setAttribute("data-app-id", args.appId);
    iframe.setAttribute("data-role", args.isWorkbench ? "wm" : "window");
    iframe.setAttribute("data-pid", String(args.pid));

    iframe.style.position = "absolute";
    iframe.style.border = "0";
    iframe.style.margin = "0";
    iframe.style.padding = "0";
    iframe.style.background = "transparent";
    iframe.style.colorScheme = props.isDark ? "dark" : "light";

    if (args.isWorkbench) {
      iframe.style.left = "0px";
      iframe.style.top = "0px";
      iframe.style.width = "100%";
      iframe.style.height = "100%";
      iframe.style.zIndex = "1";
      iframe.style.display = "block";
      iframe.inert = false;
    } else {
      iframe.style.left = "0px";
      iframe.style.top = "0px";
      iframe.style.width = "0px";
      iframe.style.height = "0px";
      iframe.style.zIndex = "10";
      iframe.style.display = "none";
      iframe.inert = true;
    }
    return iframe;
  }

  async function mountWebSurface(
    surfaceId: string,
    process: LaunchedProcessInfo,
    isWorkbench: boolean,
    launchTarget?: OpenTargetInfo | null,
  ): Promise<void> {
    if (disposed || !stageRootEl) return;
    await unmountSurface(surfaceId);

    const attachNonce = mintRandomHex(32);
    const tokensCss = renderDesignTokensCss(props.tokens, props.isDark);
    const html = assembleFlatWebSrcdocHtml({
      rawHtml: process.entryHtml,
      tokensCss,
      sdkJs: sdkJsText,
      stageAttachNonce: attachNonce,
      uiKitCss: process.uiKit ? uiKitCssText : null,
      entryPath: process.entryPath,
      appFiles: process.appFiles,
      loaderJs: loaderJsText,
    });

    const iframe = createSurfaceIframe({
      surfaceId,
      appId: process.appId,
      pid: process.pid,
      isWorkbench,
      mode: "web",
    });

    const entry: MountedSurface = {
      surfaceId,
      pid: process.pid,
      process: summarizeProcess(process),
      iframe,
      mode: "web",
      attachNonce,
      loadCount: 0,
      launchTarget: launchTarget ?? null,
    };

    surfacesById.set(surfaceId, entry);
    surfacesByPid.set(process.pid, entry);
    pendingWebByNonce.set(attachNonce, entry);
    scene?.registerSurface(surfaceId, iframe, isWorkbench ? "wm" : "window");
    compositor.registerSurface(surfaceId);

    iframe.addEventListener("load", () => {
      if (disposed) return;
      const cur = surfacesById.get(surfaceId);
      if (!cur || cur.iframe !== iframe) return;
      cur.loadCount += 1;
      if (cur.loadCount >= 2) {
        void handleContainerViolation(
          surfaceId,
          process.pid,
          "unexpected_reload_or_navigation",
        );
        return;
      }
      if (iframe.contentWindow && iframe.contentWindow.length > 0) {
        void handleContainerViolation(surfaceId, process.pid, "nested_subframe_detected");
      }
    });

    iframe.srcdoc = html;
    stageRootEl.appendChild(iframe);
  }

  async function mountNativeSurface(
    surfaceId: string,
    process: LaunchedProcessSummary,
    launchUrl: string,
    origin: string,
    isWorkbench: boolean,
    launchTarget?: OpenTargetInfo | null,
  ): Promise<void> {
    if (disposed || !stageRootEl) return;
    await unmountSurface(surfaceId);

    const iframe = createSurfaceIframe({
      surfaceId,
      appId: process.appId,
      pid: process.pid,
      isWorkbench,
      mode: "tauri",
    });

    const entry: MountedSurface = {
      surfaceId,
      pid: process.pid,
      process,
      iframe,
      mode: "tauri",
      origin,
      loadCount: 0,
      launchTarget: launchTarget ?? null,
    };

    surfacesById.set(surfaceId, entry);
    surfacesByPid.set(process.pid, entry);
    scene?.registerSurface(surfaceId, iframe, isWorkbench ? "wm" : "window");
    compositor.registerSurface(surfaceId);

    iframe.addEventListener("load", () => {
      if (disposed) return;
      const cur = surfacesById.get(surfaceId);
      if (!cur || cur.iframe !== iframe) return;
      cur.loadCount += 1;
      if (cur.loadCount >= 2) {
        void handleContainerViolation(
          surfaceId,
          process.pid,
          "unexpected_reload_or_navigation",
        );
        return;
      }
      if (iframe.contentWindow && iframe.contentWindow.length > 0) {
        void handleContainerViolation(surfaceId, process.pid, "nested_subframe_detected");
      }
    });

    iframe.src = launchUrl;
    stageRootEl.appendChild(iframe);
  }

  async function reclaimSpawnedGuiProcess(pid: number, isNative: boolean): Promise<void> {
    if (isNative) {
      await props.bridge.closeNativeSurface?.(props.nodeId, pid).catch(() => {});
    }
    await props.bridge.invoke("host_proc_kill", { nodeId: props.nodeId, pid }).catch(() => {});
  }

  async function mountGuiSurface(
    spec:
      | {
          mode: "tauri";
          surfaceId: string;
          nativeSurface: NativeSpawnedSurface;
          isWorkbench: boolean;
          launchTarget?: OpenTargetInfo | null;
        }
      | {
          mode: "web";
          surfaceId: string;
          process: LaunchedProcessInfo;
          isWorkbench: boolean;
          launchTarget?: OpenTargetInfo | null;
        },
  ): Promise<boolean> {
    if (props.bridge.kind === "tauri" && spec.mode !== "tauri") {
      await reclaimSpawnedGuiProcess(spec.process.pid, false);
      throw new HostClientError(
        "Internal",
        "refusing to mount opaque srcdoc surface on native runtime",
      );
    }
    if (disposed || !stageRootEl) {
      const pid = spec.mode === "tauri" ? spec.nativeSurface.process.pid : spec.process.pid;
      await reclaimSpawnedGuiProcess(pid, spec.mode === "tauri");
      return false;
    }
    if (spec.mode === "tauri") {
      await mountNativeSurface(
        spec.surfaceId,
        spec.nativeSurface.process,
        spec.nativeSurface.launchUrl,
        spec.nativeSurface.origin,
        spec.isWorkbench,
        spec.launchTarget,
      );
      return true;
    }
    await mountWebSurface(spec.surfaceId, spec.process, spec.isWorkbench, spec.launchTarget);
    return true;
  }

  async function handleChildOpened(
    args:
      | {
          kind: "web";
          callerPid: number;
          committed: CommittedOpenInfo;
        }
      | {
          kind: "native";
          callerPid: number;
          committed: NativeCommittedOpenResult;
        },
  ): Promise<void> {
    const { callerPid, committed } = args;
    const isNew = committed.outcome.kind === "spawnedNew";
    let surfaceId: string;
    let instanceId: string;
    let procSummary: LaunchedProcessSummary;

    if (committed.outcome.kind === "spawnedNew") {
      if (args.kind === "native") {
        const nativeSurface = args.committed.outcome.value as NativeSpawnedSurface;
        procSummary = nativeSurface.process;
        surfaceId = committed.surfaceId || `surf-${procSummary.pid}`;
        instanceId = committed.instanceId || `inst-${procSummary.pid}`;
        instanceIdBySurfaceId.set(surfaceId, instanceId);
        surfaceIdByInstanceId.set(instanceId, surfaceId);
        initialTargetBySurfaceId.set(surfaceId, committed.target);
        const mounted = await mountGuiSurface({
          mode: "tauri",
          surfaceId,
          nativeSurface,
          isWorkbench: false,
          launchTarget: committed.target,
        });
        if (!mounted) return;
      } else {
        const launched = args.committed.outcome.value as LaunchedProcessInfo;
        procSummary = summarizeProcess(launched);
        surfaceId = committed.surfaceId || `surf-${launched.pid}`;
        instanceId = committed.instanceId || `inst-${launched.pid}`;
        instanceIdBySurfaceId.set(surfaceId, instanceId);
        surfaceIdByInstanceId.set(instanceId, surfaceId);
        initialTargetBySurfaceId.set(surfaceId, committed.target);
        const mounted = await mountGuiSurface({
          mode: "web",
          surfaceId,
          process: launched,
          isWorkbench: false,
          launchTarget: committed.target,
        });
        if (!mounted) return;
      }
    } else {
      const existing = surfacesByPid.get(committed.outcome.value.pid);
      if (!existing) return;
      surfaceId = existing.surfaceId;
      instanceId =
        committed.instanceId || instanceIdBySurfaceId.get(surfaceId) || `inst-${existing.pid}`;
      procSummary = existing.process;
      existing.launchTarget = committed.target;
      initialTargetBySurfaceId.set(surfaceId, committed.target);
      pushEventToPid(existing.pid, "open-target", { target: committed.target });
    }

    if (workbenchPid === null || disposed) return;
    syncSeatFromActiveElement();
    const grant = compositor.issueTargetedGrant(surfaceId);
    wmSeq += 1;
    const callerSurfaceId = surfacesByPid.get(callerPid)?.surfaceId;
    const meta = windowMetaBySurfaceId.get(surfaceId);

    pushEventToPid(workbenchPid, "wm-instance-event", {
      payload: {
        kind: isNew ? "instance_created" : "instance_updated",
        seq: wmSeq,
        grantId: grant.id,
        controlEpoch: compositor.getControlEpoch(),
        instance: {
          instanceId,
          surfaceId,
          domainId: procSummary.sourceSpaceHex ?? "",
          domainKind: "global",
          appId: procSummary.appId,
          sourceSpaceHex: procSummary.sourceSpaceHex,
          unitId: "main",
          name: procSummary.name,
          iconDataUrl: procSummary.iconDataUrl,
          launchType: procSummary.launchType,
          role: "window",
          lifecycle: { state: "Running", pid: procSummary.pid },
          activeTarget: committed.target,
          windowTitle: meta?.title ?? null,
          windowSubtitle: meta?.subtitle ?? null,
          windowDirty: meta?.dirty ?? false,
          launchOrigin: {
            kind: "derived_open",
            ...(callerSurfaceId ? { sourceSurfaceId: callerSurfaceId } : {}),
          },
        },
      },
    });
  }

  async function handleProcessesKilled(pids: number[]): Promise<void> {
    for (const pid of pids) {
      props.onCancelPidOperations?.(props.nodeId, pid);
      webShell.invalidatePid(pid);
      webHttpProxy.abortAllForPid(pid);
      webHostFiles.revokeAllForPid(pid);
      webAudio.cancel(pid);
      backCapablePids.delete(pid);
      syncBackHistorySentinel();
      if (workersByPid.has(pid)) {
        await workerPool.terminateWorker(pid, "process_killed");
      }
      const surface = surfacesByPid.get(pid);
      if (surface && surface.surfaceId !== CompositorStateMachine.SEAT_WM) {
        const sid = surface.surfaceId;
        const instId = instanceIdBySurfaceId.get(sid);
        instanceIdBySurfaceId.delete(sid);
        if (instId) surfaceIdByInstanceId.delete(instId);
        windowMetaBySurfaceId.delete(sid);
        initialTargetBySurfaceId.delete(sid);
        await unmountSurface(sid);
        compositor.unregisterSurface(sid);
      }
    }
    pushSeatFocusChanged();
  }

  function makeRpcContext(): RpcHostContext {
    return {
      bridge: props.bridge,
      nodeId: props.nodeId,
      rootDir: props.rootDir,
      getWorkbenchPid: () => workbenchPid,
      getWorkspace: () => props.workspace,
      getPreferences: () => props.preferences,
      getTokens: () => props.tokens,
      getIsDark: () => props.isDark,
      getAppEnv: () => props.appEnv,
      getEffectiveUiScale: () => props.effectiveUiScale,
      updatePreferences: props.onUpdatePreferences,
      getSpaces: () => props.spaces,
      getProcessSummary: (pid) => getAnyProcessSummary(pid),
      buildSessionMetaForPid: (pid) => {
        const s = surfacesByPid.get(pid);
        if (s) return buildSessionMeta(s.process, s.launchTarget);
        const w = workersByPid.get(pid);
        if (w) return buildSessionMeta(w.process);
        return null;
      },
      pushEventToPid,
      onSpacesDirty: props.onSpacesDirty,
      onProcessMountsUpdated: (pid, mounts, capabilities, httpRevoked) => {
        const surface = surfacesByPid.get(pid);
        if (surface) {
          surface.process = { ...surface.process, mounts, capabilities };
        }
        const worker = workersByPid.get(pid);
        if (worker) {
          worker.process = { ...worker.process, mounts, capabilities };
        }
        webShell.invalidatePid(pid);
        if (httpRevoked) {
          webHttpProxy.abortAllForPid(pid);
        }
      },
      onProcessesKilled: handleProcessesKilled,
      onChildOpened: handleChildOpened,
      onHostAssetUpdated: props.onHostAssetUpdated,
      onWorkerReady: (pid) => workerPool.markReady(pid),
      onWorkerCallEnded: (pid) => workerPool.endCall(pid),
      assertInteractiveModalAllowed,
      pushControl: props.pushControl,
      uiModals: props.uiModals,
      webShell,
      webHttpProxy,
      webAudio,
      webHostFiles,
    };
  }

  async function handleWmSnapshot(callerPid: number): Promise<Record<string, unknown>> {
    const raw = (
      await props.bridge.invoke<string>("proc_session_snapshot_json", {
        nodeId: props.nodeId,
        workbenchPid: callerPid,
      })
    ).result;
    const snap = (JSON.parse(raw || "{}") as Record<string, unknown>) || {};
    const snapSeq = Number(snap.wmSeq ?? 0);
    if (snapSeq > wmSeq) wmSeq = snapSeq;
    const rawInstances = Array.isArray(snap.instances) ? snap.instances : [];
    const instances: Record<string, unknown>[] = [];
    for (const item of rawInstances) {
      if (!item || typeof item !== "object") continue;
      const m = item as Record<string, unknown>;
      const instanceId = String(m.instanceId ?? "");
      const surfaceId = String(m.surfaceId ?? "");
      if (!instanceId || !surfaceId) continue;
      const stateObj = (m.state && typeof m.state === "object" ? m.state : {}) as Record<
        string,
        unknown
      >;
      const stateKind = String(stateObj.kind ?? "dormant").toLowerCase();
      const parsedPid = stateObj.pid !== undefined ? Number(stateObj.pid) : undefined;
      instanceIdBySurfaceId.set(surfaceId, instanceId);
      surfaceIdByInstanceId.set(instanceId, surfaceId);
      compositor.registerSurface(surfaceId);
      const mountedProc = parsedPid !== undefined ? surfacesByPid.get(parsedPid)?.process : undefined;
      const meta = windowMetaBySurfaceId.get(surfaceId);
      instances.push({
        instanceId,
        surfaceId,
        domainId: String(m.contextDomainHex ?? m.domainId ?? ""),
        domainKind: String(m.domainKind ?? "space"),
        appId: String(m.appId ?? ""),
        sourceSpaceHex: m.sourceSpaceHex ?? null,
        unitId: String(m.unitId ?? "main"),
        name: mountedProc?.name ?? m.title ?? m.name ?? "",
        iconDataUrl: mountedProc?.iconDataUrl ?? m.iconDataUrl ?? null,
        launchType: String(m.launchType ?? "singleton"),
        role: "window",
        lifecycle:
          stateKind === "running" && parsedPid !== undefined && surfacesByPid.has(parsedPid)
            ? { state: "Running", pid: parsedPid }
            : { state: "Dormant" },
        ...(initialTargetBySurfaceId.has(surfaceId)
          ? { activeTarget: initialTargetBySurfaceId.get(surfaceId) }
          : {}),
        ...(meta?.title ? { windowTitle: meta.title } : {}),
        ...(meta?.subtitle ? { windowSubtitle: meta.subtitle } : {}),
        windowDirty: meta?.dirty ?? false,
      });
    }
    return { wmSeq, instances };
  }

  async function handleWmLaunch(
    callerPid: number,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const appId = String(params.appId ?? "");
    if (!appId) {
      throw new HostClientError("InvalidInput", "appId is required");
    }
    const domainHex =
      typeof params.domainHex === "string" && params.domainHex ? params.domainHex : null;
    const sourceSpaceHex =
      typeof params.sourceSpaceHex === "string" && params.sourceSpaceHex
        ? params.sourceSpaceHex
        : null;
    const unitId = typeof params.unitId === "string" && params.unitId ? params.unitId : null;
    const instanceKey =
      typeof params.instanceKey === "string" && params.instanceKey ? params.instanceKey : null;

    let procSummary: LaunchedProcessSummary;
    let eventJson = "{}";
    let reusedExisting = false;

    if (props.bridge.kind === "tauri" && props.bridge.spawnNativeInstance) {
      const nativeRes = await props.bridge.spawnNativeInstance({
        nodeId: props.nodeId,
        callerPid,
        appId,
        domainHex,
        sourceSpaceHex,
        unitId,
        instanceKey,
        tokens: props.tokens,
        isDark: props.isDark,
        env: props.appEnv,
      });
      eventJson = nativeRes.eventJson;
      const ev = JSON.parse(eventJson || "{}") as Record<string, unknown>;
      const instanceObj = (ev.instance ?? ev) as Record<string, unknown>;
      const surfaceId = String(instanceObj.surfaceId ?? `s-${appId}`);
      const instanceId = String(instanceObj.instanceId ?? surfaceId);
      if (nativeRes.launched) {
        procSummary = nativeRes.launched.process;
        const mounted = await mountGuiSurface({
          mode: "tauri",
          surfaceId,
          nativeSurface: nativeRes.launched,
          isWorkbench: false,
        });
        if (!mounted) {
          throw new HostClientError("Cancelled", "host stage disposed during launch");
        }
      } else {
        reusedExisting = true;
        const existing = surfacesById.get(surfaceId);
        if (!existing) {
          throw new HostClientError("Internal", "reused instance has no mounted surface");
        }
        procSummary = existing.process;
      }
      instanceIdBySurfaceId.set(surfaceId, instanceId);
      surfaceIdByInstanceId.set(instanceId, surfaceId);
      syncSeatFromActiveElement();
      const grant = compositor.issueTargetedGrant(surfaceId);
      wmSeq += 1;
      return {
        instance: {
          instanceId,
          surfaceId,
          domainId: String(instanceObj.contextDomainHex ?? domainHex ?? ""),
          domainKind: String(instanceObj.domainKind ?? "space"),
          appId: procSummary.appId,
          sourceSpaceHex: procSummary.sourceSpaceHex,
          unitId: "main",
          name: procSummary.name,
          iconDataUrl: procSummary.iconDataUrl,
          launchType: procSummary.launchType,
          role: "window",
          lifecycle: { state: "Running", pid: procSummary.pid },
          windowDirty: false,
        },
        reusedExisting,
        grantId: grant.id,
        controlEpoch: compositor.getControlEpoch(),
        wmSeq,
      };
    }

    const res = (
      await props.bridge.invoke<{
        launched: LaunchedProcessInfo | null;
        eventJson: string;
      }>("proc_spawn_instance", {
        nodeId: props.nodeId,
        workbenchPid: callerPid,
        sourceSpaceHex,
        appId,
        launchOrigin: "launcher",
      })
    ).result;
    eventJson = res.eventJson;
    const ev = JSON.parse(eventJson || "{}") as Record<string, unknown>;
    const instanceObj = (ev.instance ?? ev) as Record<string, unknown>;
    const surfaceId = String(instanceObj.surfaceId ?? `s-${appId}`);
    const instanceId = String(instanceObj.instanceId ?? surfaceId);

    if (res.launched) {
      procSummary = summarizeProcess(res.launched);
      const mounted = await mountGuiSurface({
        mode: "web",
        surfaceId,
        process: res.launched,
        isWorkbench: false,
      });
      if (!mounted) {
        throw new HostClientError("Cancelled", "host stage disposed during launch");
      }
    } else {
      reusedExisting = true;
      const existing = surfacesById.get(surfaceId);
      if (!existing) {
        throw new HostClientError("Internal", "reused instance has no mounted surface");
      }
      procSummary = existing.process;
    }

    instanceIdBySurfaceId.set(surfaceId, instanceId);
    surfaceIdByInstanceId.set(instanceId, surfaceId);
    syncSeatFromActiveElement();
    const grant = compositor.issueTargetedGrant(surfaceId);
    wmSeq += 1;
    return {
      instance: {
        instanceId,
        surfaceId,
        domainId: String(instanceObj.contextDomainHex ?? domainHex ?? ""),
        domainKind: String(instanceObj.domainKind ?? "space"),
        appId: procSummary.appId,
        sourceSpaceHex: procSummary.sourceSpaceHex,
        unitId: "main",
        name: procSummary.name,
        iconDataUrl: procSummary.iconDataUrl,
        launchType: procSummary.launchType,
        role: "window",
        lifecycle: { state: "Running", pid: procSummary.pid },
        windowDirty: false,
      },
      reusedExisting,
      grantId: grant.id,
      controlEpoch: compositor.getControlEpoch(),
      wmSeq,
    };
  }

  async function handleWmClose(callerPid: number, params: Record<string, unknown>): Promise<void> {
    const instanceId = String(params.instanceId ?? "");
    if (!instanceId) {
      throw new HostClientError("InvalidInput", "instanceId is required");
    }
    const res = await props.bridge.invoke<string | null>("proc_close_instance", {
      nodeId: props.nodeId,
      workbenchPid: callerPid,
      instanceId,
    });
    if (res.result === null || res.result === undefined) {
      throw new HostClientError("NotFound", `instance ${instanceId} could not be closed`);
    }
    const surfaceId = surfaceIdByInstanceId.get(instanceId);
    if (surfaceId) {
      surfaceIdByInstanceId.delete(instanceId);
      instanceIdBySurfaceId.delete(surfaceId);
      windowMetaBySurfaceId.delete(surfaceId);
      initialTargetBySurfaceId.delete(surfaceId);
      await unmountSurface(surfaceId);
      if (compositor.unregisterSurface(surfaceId)) {
        pushSeatFocusChanged();
      }
    }
  }

  function handleWindowSetMeta(callerPid: number, params: Record<string, unknown>): void {
    const surface = surfacesByPid.get(callerPid);
    if (!surface || surface.surfaceId === CompositorStateMachine.SEAT_WM) return;
    const instanceId = instanceIdBySurfaceId.get(surface.surfaceId);
    if (!instanceId) return;
    const prev = windowMetaBySurfaceId.get(surface.surfaceId) ?? {
      title: null,
      subtitle: null,
      dirty: false,
    };
    const next = {
      title: "title" in params ? sanitizeWindowText(params.title) : prev.title,
      subtitle: "subtitle" in params ? sanitizeWindowText(params.subtitle) : prev.subtitle,
      dirty: "dirty" in params ? params.dirty === true : prev.dirty,
    };
    if (next.title === prev.title && next.subtitle === prev.subtitle && next.dirty === prev.dirty) {
      return;
    }
    if (!next.title && !next.subtitle && !next.dirty) {
      windowMetaBySurfaceId.delete(surface.surfaceId);
    } else {
      windowMetaBySurfaceId.set(surface.surfaceId, next);
    }
    if (workbenchPid === null || disposed) return;
    wmSeq += 1;
    pushEventToPid(workbenchPid, "wm-instance-event", {
      payload: {
        kind: "instance_meta_changed",
        seq: wmSeq,
        instanceId,
        surfaceId: surface.surfaceId,
        windowTitle: next.title,
        windowSubtitle: next.subtitle,
        windowDirty: next.dirty,
      },
    });
  }

  function handleCommitFrame(params: Record<string, unknown>): Record<string, unknown> {
    syncSeatFromActiveElement();
    const controlEpoch = Number(params.controlEpoch ?? -1);
    const revision = Number(params.revision ?? 0);
    const viewportRevision = Number(params.viewportRevision ?? -1);
    const shellLayer = params.shellLayer === "overlay" ? "overlay" : "bottom";
    const focusPolicy =
      params.focusPolicy === "exclusive"
        ? "exclusive"
        : params.focusPolicy === "none"
          ? "none"
          : "on_demand";

    const rawSurfaces = Array.isArray(params.surfaces) ? params.surfaces : [];
    const wireSurfaces: SurfaceFrameWire[] = [];
    const visibleIds = new Set<string>();
    for (const item of rawSurfaces) {
      if (!item || typeof item !== "object") continue;
      const s = item as Record<string, unknown>;
      const sid = String(s.surfaceId ?? "");
      if (!sid) continue;
      const rectRaw = (s.rect && typeof s.rect === "object" ? s.rect : {}) as Record<
        string,
        unknown
      >;
      const visible = Boolean(s.visible);
      if (visible) visibleIds.add(sid);
      wireSurfaces.push({
        surfaceId: sid,
        visible,
        rect: {
          x: Number(rectRaw.x ?? 0),
          y: Number(rectRaw.y ?? 0),
          width: Number(rectRaw.width ?? 0),
          height: Number(rectRaw.height ?? 0),
        },
        zOrder: typeof s.zOrder === "number" ? s.zOrder : 0,
        style: (s.style as SurfaceFrameWire["style"]) ?? null,
        enterTransition: (s.enterTransition as SurfaceFrameWire["enterTransition"]) ?? null,
        exitTransition: (s.exitTransition as SurfaceFrameWire["exitTransition"]) ?? null,
        relayoutTransition:
          (s.relayoutTransition as SurfaceFrameWire["relayoutTransition"]) ?? null,
        interceptInactivePointer: Boolean(s.interceptInactivePointer),
      });
    }

    const rawOverlay =
      params.overlaySession && typeof params.overlaySession === "object"
        ? (params.overlaySession as Record<string, unknown>)
        : null;
    const overlaySession =
      rawOverlay && typeof rawOverlay.sessionId === "string" && rawOverlay.sessionId
        ? {
            sessionId: rawOverlay.sessionId,
            kind: (rawOverlay.kind === "drag" ? "drag" : "menu") as "drag" | "menu",
            grantId: typeof rawOverlay.grantId === "string" ? rawOverlay.grantId : undefined,
          }
        : null;

    const focusIntent =
      params.focusIntent && typeof params.focusIntent === "object"
        ? (params.focusIntent as {
            kind?: string;
            target?: string;
            grantId?: string;
            concludingSessionId?: string;
          })
        : null;

    const outcome = compositor.commitFrame({
      controlEpoch,
      revision,
      viewportRevision,
      shellLayer,
      focusPolicy,
      overlaySession,
      focusIntent,
      visibleSurfaceIds: visibleIds,
    });

    scene?.applyFrame({
      shellLayer,
      surfaces: wireSurfaces,
      seatTarget: outcome.seatTarget,
    });

    if (outcome.seatFocusChanged) {
      focusSurfaceDom(outcome.seatTarget);
      pushSeatFocusChanged();
    }

    return {
      accepted: true,
      controlEpoch: compositor.getControlEpoch(),
      revision,
      activeTarget: outcome.seatTarget,
      seatInteractionEpoch: compositor.getSeatInteractionEpoch(),
    };
  }

  async function dispatchSurfaceRpc(
    callerPid: number,
    method: string,
    params: Record<string, unknown>,
    connectionId?: string | null,
  ): Promise<unknown> {
    assertWorkbenchCaller(callerPid, workbenchPid, method);
    if (method === "compositor.getViewport") {
      return currentViewportWire();
    }
    if (method === "compositor.commitFrame") {
      return handleCommitFrame(params);
    }
    if (method === "compositor.registerGlobalShortcuts") {
      const list = Array.isArray(params.shortcuts) ? params.shortcuts : [];
      const next: GlobalShortcutSpec[] = [
        { id: "escape", key: "Escape", meta: false, ctrl: false, alt: false, shift: false },
      ];
      for (const item of list) {
        if (!item || typeof item !== "object") continue;
        const r = item as Record<string, unknown>;
        const id = String(r.id ?? "").trim();
        const key = String(r.key ?? "").trim();
        if (!id || !key) continue;
        next.push({
          id,
          key,
          meta: Boolean(r.meta),
          ctrl: Boolean(r.ctrl),
          alt: Boolean(r.alt),
          shift: Boolean(r.shift),
        });
      }
      globalShortcuts = next;
      return null;
    }
    if (method === "compositor.setCanHandleBack" || method === "nav.setCanGoBack") {
      const canHandle = Boolean(params.canHandle ?? params.canGoBack ?? params.enabled);
      if (canHandle) {
        backCapablePids.add(callerPid);
      } else {
        backCapablePids.delete(callerPid);
      }
      syncBackHistorySentinel();
      return null;
    }
    if (method === "window.setMeta") {
      handleWindowSetMeta(callerPid, params);
      return null;
    }
    if (method === "wm.setActiveWindow") {
      return null;
    }
    if (method === "wm.snapshot") {
      return handleWmSnapshot(callerPid);
    }
    if (method === "wm.launch") {
      return handleWmLaunch(callerPid, params);
    }
    if (method === "wm.close") {
      await handleWmClose(callerPid, params);
      return null;
    }
    if (method === "wm.resume") {
      const instanceId = String(params.instanceId ?? "");
      const existingSid = surfaceIdByInstanceId.get(instanceId);
      const existingSurface = existingSid ? surfacesById.get(existingSid) : undefined;
      if (existingSurface) {
        const meta = windowMetaBySurfaceId.get(existingSurface.surfaceId);
        return {
          instanceId,
          surfaceId: existingSurface.surfaceId,
          domainId: existingSurface.process.sourceSpaceHex ?? "",
          domainKind: "global",
          appId: existingSurface.process.appId,
          sourceSpaceHex: existingSurface.process.sourceSpaceHex,
          unitId: "main",
          name: existingSurface.process.name,
          iconDataUrl: existingSurface.process.iconDataUrl,
          launchType: existingSurface.process.launchType,
          role: "window",
          lifecycle: { state: "Running", pid: existingSurface.pid },
          ...(initialTargetBySurfaceId.has(existingSurface.surfaceId)
            ? { activeTarget: initialTargetBySurfaceId.get(existingSurface.surfaceId) }
            : {}),
          ...(meta?.title ? { windowTitle: meta.title } : {}),
          ...(meta?.subtitle ? { windowSubtitle: meta.subtitle } : {}),
          windowDirty: meta?.dirty ?? false,
        };
      }
      const snap = await handleWmSnapshot(callerPid);
      const list = Array.isArray(snap.instances) ? snap.instances : [];
      const found = list.find(
        (item) =>
          item &&
          typeof item === "object" &&
          String((item as Record<string, unknown>).instanceId ?? "") === instanceId,
      ) as Record<string, unknown> | undefined;
      if (!found) {
        throw new HostClientError("NotFound", "instance not found");
      }
      const launched = await handleWmLaunch(callerPid, {
        appId: found.appId,
        domainHex: found.domainKind === "space" ? found.domainId : undefined,
        ...(typeof found.sourceSpaceHex === "string" && found.sourceSpaceHex
          ? { sourceSpaceHex: found.sourceSpaceHex }
          : {}),
      });
      return launched.instance;
    }
    return dispatchKernelRpc(makeRpcContext(), callerPid, method, params, connectionId);
  }

  function onWindowMessage(ev: MessageEvent<unknown>): void {
    if (disposed) return;
    const data = ev.data;
    if (!data || typeof data !== "object") return;
    const rec = data as Record<string, unknown>;

    // 1. GUI surface attach handshake
    if (rec.type === "spacekernel:stage-attach") {
      const nonce = typeof rec.attachNonce === "string" ? rec.attachNonce : "";
      if (!nonce) return;
      const pending = pendingWebByNonce.get(nonce);
      if (!pending) return;
      if (!ev.source || ev.source !== pending.iframe.contentWindow) return;
      const port = ev.ports[0];
      if (!port) return;

      pendingWebByNonce.delete(nonce);
      pending.port = port;
      port.onmessage = (portEv: MessageEvent<unknown>) => {
        void onPortMessage(port, pending.pid, portEv);
      };
      port.start();
      port.postMessage({
        type: "spacekernel:init",
        meta: buildSessionMeta(pending.process, pending.launchTarget),
      });
      if (pending.surfaceId === CompositorStateMachine.SEAT_WM) {
        pushViewportChanged();
        pushSeatFocusChanged();
      }
      return;
    }

    // 2. Headless isolated worker bootstrap attach handshake
    if (rec.type === "spacekernel:worker-attach") {
      const nonce = typeof rec.attachNonce === "string" ? rec.attachNonce : "";
      if (!nonce) return;
      const pending = pendingWorkersByNonce.get(nonce);
      if (!pending) return;
      if (!ev.source || ev.source !== pending.iframe.contentWindow) return;
      if (pending.mode === "tauri" && pending.origin && ev.origin !== pending.origin) return;
      const ctrlPort = ev.ports[0];
      if (!ctrlPort) return;

      pendingWorkersByNonce.delete(nonce);
      pending.ctrlPort = ctrlPort;

      const rpcCh = new MessageChannel();
      pending.rpcPort = rpcCh.port1;
      rpcCh.port1.onmessage = (portEv: MessageEvent<unknown>) => {
        const pdata = portEv.data;
        if (pdata && typeof pdata === "object") {
          const prec = pdata as Record<string, unknown>;
          if (prec.type === "spacekernel:worker-init-error") {
            void workerPool.terminateWorker(
              pending.pid,
              String(prec.message ?? "worker_init_error"),
            );
            return;
          }
          if (prec.type === "spacekernel:worker-prelude-ready") {
            return;
          }
        }
        void onPortMessage(rpcCh.port1, pending.pid, portEv);
      };
      rpcCh.port1.start();

      ctrlPort.onmessage = (ctrlEv: MessageEvent<unknown>) => {
        const cdata = ctrlEv.data;
        if (!cdata || typeof cdata !== "object") return;
        const crec = cdata as Record<string, unknown>;
        if (crec.type === "spacekernel:worker-error") {
          void workerPool.terminateWorker(
            pending.pid,
            String(crec.message ?? "worker_runtime_error"),
          );
        }
      };
      ctrlPort.start();

      if (pending.mode === "tauri") {
        ctrlPort.postMessage(
          {
            type: "spacekernel:worker-start",
            rpcPort: rpcCh.port2,
            meta: buildSessionMeta(pending.process),
            preludeUrl: pending.preludeUrl,
            entryUrl: pending.entryUrl,
          },
          [rpcCh.port2],
        );
      } else {
        ctrlPort.postMessage(
          {
            type: "spacekernel:worker-start",
            rpcPort: rpcCh.port2,
            meta: buildSessionMeta(pending.process),
            entryPath: pending.entryPath,
            entryCode: pending.entryCode,
            files: pending.files,
          },
          [rpcCh.port2],
        );
      }
    }
  }

  async function onPortMessage(
    port: MessagePort,
    callerPid: number,
    ev: MessageEvent<unknown>,
  ): Promise<void> {
    if (disposed) return;
    const data = ev.data;
    if (!data || typeof data !== "object") return;
    const rec = data as Record<string, unknown>;
    const id = rec.id;
    if (id === undefined || id === null) return;
    const method = String(rec.method ?? "");
    const params =
      rec.params && typeof rec.params === "object" && !Array.isArray(rec.params)
        ? (rec.params as Record<string, unknown>)
        : {};
    const connectionId = typeof rec.connectionId === "string" ? rec.connectionId : null;
    try {
      const result = await dispatchSurfaceRpc(callerPid, method, params, connectionId);
      if (disposed) return;
      const reply = { id, ok: true, result };
      const transfers = preparePortTransferables(reply);
      if (transfers.length > 0) {
        port.postMessage(reply, transfers);
      } else {
        port.postMessage(reply);
      }
    } catch (err) {
      if (disposed) return;
      const norm = normalizeRpcError(err);
      port.postMessage({
        id,
        ok: false,
        errorCode: norm.code,
        errorMessage: norm.message,
        error: `${norm.code}: ${norm.message}`,
      });
    }
  }

  async function handleServiceBusDirective(dir: ServiceBusDirective): Promise<void> {
    if (disposed) return;
    if (dir.kind === "terminateIdleWorker" && typeof dir.pid === "number") {
      await workerPool.terminateWorker(dir.pid, dir.reason ?? "kernel_idle_eviction");
      return;
    }
    if (dir.kind === "ensureProviderUnit") {
      const requestId = dir.requestId ?? "";
      const appId = dir.appId ?? "";
      const unitId = dir.unitId ?? "main";
      const unitKind = dir.unitKind ?? "service";
      const sourceSpaceHex = dir.sourceSpaceHex ?? null;

      if (unitKind === "surface") {
        let seatAllowed = false;
        if (dir.callerIsGui && workbenchPid !== null && typeof dir.callerPid === "number") {
          try {
            assertInteractiveModalAllowed(dir.callerPid);
            seatAllowed = true;
          } catch {
            seatAllowed = false;
          }
        }
        if (!seatAllowed || workbenchPid === null) {
          if (requestId) {
            await props.bridge
              .invoke("srv_report_provider_launch_error", {
                nodeId: props.nodeId,
                requestId,
                errorCode: "PermissionDenied",
                message: "surface provider unit requires the seat-focused foreground GUI surface",
              })
              .catch(() => {});
          }
          return;
        }
        try {
          const launched = await handleWmLaunch(workbenchPid, {
            appId,
            sourceSpaceHex,
            unitId,
          });
          const callerSurfaceId =
            typeof dir.callerPid === "number"
              ? surfacesByPid.get(dir.callerPid)?.surfaceId
              : undefined;
          const instanceObj =
            launched.instance && typeof launched.instance === "object"
              ? (launched.instance as Record<string, unknown>)
              : {};
          pushEventToPid(workbenchPid, "wm-instance-event", {
            payload: {
              kind: launched.reusedExisting ? "instance_updated" : "instance_created",
              seq: launched.wmSeq,
              grantId: launched.grantId,
              controlEpoch: launched.controlEpoch,
              instance: {
                ...instanceObj,
                launchOrigin: {
                  kind: "derived_open",
                  ...(callerSurfaceId ? { sourceSurfaceId: callerSurfaceId } : {}),
                },
              },
            },
          });
        } catch (err) {
          const norm = normalizeRpcError(err);
          if (requestId) {
            await props.bridge
              .invoke("srv_report_provider_launch_error", {
                nodeId: props.nodeId,
                requestId,
                errorCode: norm.code,
                message: norm.message,
              })
              .catch(() => {});
          }
        }
        return;
      }

      let spawnedPid: number | null = null;
      let spawnedNative = false;
      try {
        if (props.bridge.kind === "tauri" && props.bridge.spawnNativeWorker) {
          const sdkJs = await ensureSdkJsText();
          const nativeWorker = await props.bridge.spawnNativeWorker({
            nodeId: props.nodeId,
            appId,
            sourceSpaceHex,
            unitId,
            preludeJs: buildIsolatedWorkerPreludeJs(sdkJs),
            tokens: props.tokens,
            isDark: props.isDark,
            env: props.appEnv,
          });
          spawnedPid = nativeWorker.process.pid;
          spawnedNative = true;
          const contextDomain =
            sourceSpaceHex ||
            nativeWorker.process.sourceSpaceHex ||
            nativeWorker.process.personalSpaceHex ||
            "global";
          await workerPool.spawnWorker(
            { mode: "tauri", nativeWorker },
            contextDomain,
            unitKind === "oneshot" ? "oneshot" : "service",
          );
        } else {
          const proc = (
            await props.bridge.invoke<LaunchedProcessInfo>("proc_spawn_service_unit", {
              nodeId: props.nodeId,
              appId,
              sourceSpaceHex,
              unitId,
            })
          ).result;
          spawnedPid = proc.pid;
          const contextDomain =
            sourceSpaceHex || proc.sourceSpaceHex || proc.personalSpaceHex || "global";
          await workerPool.spawnWorker(
            { mode: "web", process: proc },
            contextDomain,
            unitKind === "oneshot" ? "oneshot" : "service",
          );
        }
      } catch (err) {
        if (spawnedPid !== null) {
          if (spawnedNative) {
            await props.bridge.closeNativeSurface?.(props.nodeId, spawnedPid).catch(() => {});
          }
          await props.bridge
            .invoke("host_proc_kill", { nodeId: props.nodeId, pid: spawnedPid })
            .catch(() => {});
        }
        const norm = normalizeRpcError(err);
        if (requestId) {
          await props.bridge
            .invoke("srv_report_provider_launch_error", {
              nodeId: props.nodeId,
              requestId,
              errorCode: norm.code,
              message: norm.message,
            })
            .catch(() => {});
        }
      }
    }
  }

  function handleWatchBatch(batch: WatchBatch): void {
    if (disposed) return;
    let spacesNeedRefresh = Boolean(batch.lagged);
    let pendingJoinNeedsFlush = Boolean(batch.lagged);
    const activeAccountId = props.workspace?.activeAccountId ?? null;
    for (const ev of batch.events) {
      if (
        ev.kind === "spaceChanged" ||
        ev.kind === "domainConverged" ||
        ev.kind === "invitationUpdated"
      ) {
        spacesNeedRefresh = true;
        pendingJoinNeedsFlush = true;
      } else if (ev.kind === "resourceUpdated") {
        if (isSpaceMetaResourceUpdate(ev.domainHex, ev.resourceHex)) {
          spacesNeedRefresh = true;
        }
        if (hasPendingJoinProfiles(activeAccountId)) {
          pendingJoinNeedsFlush = true;
        }
      }
    }
    if (spacesNeedRefresh) {
      void props.onSpacesDirty();
    } else if (pendingJoinNeedsFlush && hasPendingJoinProfiles(activeAccountId)) {
      void props.onFlushPendingJoinProfiles?.();
    }

    for (const wev of batch.fsWatchEvents ?? []) {
      pushEventToPid(wev.pid, "fs-watch", {
        watchId: wev.watchId,
        path: wev.path,
        lagged: wev.lagged,
      });
    }

    for (const sev of batch.serviceEvents) {
      let parsedData: Record<string, unknown> = {};
      try {
        const parsed: unknown = sev.eventJson.trim() ? JSON.parse(sev.eventJson) : {};
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          parsedData = parsed as Record<string, unknown>;
        }
      } catch {
        parsedData = {};
      }
      const srvKind = String(parsedData.kind ?? "");
      if (srvKind === "srv.call") {
        workerPool.beginCall(sev.pid);
      } else if (srvKind === "srv.cancel") {
        workerPool.endCall(sev.pid);
      }
      const binary =
        sev.binaryPayload instanceof Uint8Array
          ? sev.binaryPayload
          : sev.binaryPayload
            ? new Uint8Array(sev.binaryPayload)
            : null;
      pushEventToPid(sev.pid, "srv-event", {
        connectionId: sev.connectionId,
        serviceId: sev.serviceId,
        data: parsedData,
        ...(binary ? { payload: binary } : {}),
      });
    }

    for (const dir of batch.serviceDirectives ?? []) {
      void handleServiceBusDirective(dir);
    }
  }

  async function spawnAndMountWorkbench(): Promise<void> {
    if (disposed) return;
    if (workbenchPid !== null) {
      await unmountSurface(CompositorStateMachine.SEAT_WM);
      workbenchPid = null;
      setWorkbenchReadyPid(null);
    }
    compositor.activateNewWm();
    const targetKind = props.safeMode ? "sessionRescue" : "sessionGraphical";

    if (props.bridge.kind === "tauri" && props.bridge.spawnNativeWorkbench) {
      const spawned = await props.bridge.spawnNativeWorkbench({
        nodeId: props.nodeId,
        targetKind,
        tokens: props.tokens,
        isDark: props.isDark,
        env: props.appEnv,
      });
      const mounted = await mountGuiSurface({
        mode: "tauri",
        surfaceId: CompositorStateMachine.SEAT_WM,
        nativeSurface: spawned,
        isWorkbench: true,
      });
      if (!mounted) return;
      workbenchPid = spawned.process.pid;
      setWorkbenchReadyPid(spawned.process.pid);
    } else {
      const wb = (
        await props.bridge.invoke<LaunchedProcessInfo>("proc_spawn_workbench", {
          nodeId: props.nodeId,
          target: targetKind,
        })
      ).result;
      const mounted = await mountGuiSurface({
        mode: "web",
        surfaceId: CompositorStateMachine.SEAT_WM,
        process: wb,
        isWorkbench: true,
      });
      if (!mounted) return;
      workbenchPid = wb.pid;
      setWorkbenchReadyPid(wb.pid);
    }
  }

  let lastHandledNotificationSeq = 0;
  createEffect(() => {
    const nav = props.notificationRoute;
    const wbPid = workbenchReadyPid();
    if (!nav || nav.seq <= lastHandledNotificationSeq) return;
    if (wbPid === null || disposed) return;
    lastHandledNotificationSeq = nav.seq;
    props.onNotificationRouteHandled?.(nav.seq);
    const routeRef = nav.routeRef;
    const spaceChatMatch = /^\/space\/([0-9a-f]{64})\/chat(?:[/?]|$)/i.exec(routeRef);
    const isChatRoute = Boolean(spaceChatMatch) || /^\/chat(?:[/?]|$)/i.test(routeRef);
    if (isChatRoute) {
      const targetSpaceHex = spaceChatMatch?.[1]?.toLowerCase() ?? undefined;
      void handleWmLaunch(wbPid, {
        appId: "sys.chat",
        ...(targetSpaceHex ? { domainHex: targetSpaceHex } : {}),
      })
        .then((launched) => {
          const instance = launched.instance as
            | { lifecycle?: { state?: string; pid?: number }; surfaceId?: string }
            | undefined;
          const chatPid =
            instance?.lifecycle?.state === "Running" && typeof instance.lifecycle.pid === "number"
              ? instance.lifecycle.pid
              : null;
          if (chatPid !== null) {
            pushEventToPid(chatPid, "notification-route", { routeRef });
          }
          if (typeof instance?.surfaceId === "string" && instance.surfaceId) {
            focusSurfaceDom(instance.surfaceId);
          }
        })
        .catch(() => {
          // Best-effort notification navigation; keep host responsive.
        });
    } else {
      pushEventToPid(wbPid, "notification-route", { routeRef });
    }
  });

  createEffect(() => {
    const active = props.inert;
    const ended = compositor.setHostModalActive(active);
    if (ended && workbenchPid !== null) {
      pushEventToPid(workbenchPid, "compositor-event", {
        payload: {
          kind: "overlay_session_ended",
          sessionId: ended.sessionId,
          reason: "host_modal",
        },
      });
    }
    if (!active) {
      focusSurfaceDom(compositor.getSeatTarget());
    }
  });

  createEffect(() => {
    const currentTokens = props.tokens;
    const currentDark = props.isDark;
    const _envTrack = props.appEnv;
    void _envTrack;
    for (const surface of surfacesByPid.values()) {
      surface.iframe.style.colorScheme = currentDark ? "dark" : "light";
      if (surface.mode === "web" && surface.port) {
        pushEventToPid(surface.pid, "host-update", {
          meta: {
            tokens: currentTokens,
            env: buildFilteredEnv(surface.process),
          },
        });
      }
    }
  });

  onMount(() => {
    scene = createStageSceneRuntime({
      stageRoot: stageRootEl ?? null,
      onInactiveSurfacePointer: (surfaceId) => handleSurfaceInteracted(surfaceId),
    });

    window.addEventListener("message", onWindowMessage);

    const onWindowBlur = () => {
      syncSeatFromActiveElement();
      queueMicrotask(() => syncSeatFromActiveElement());
    };
    const onDocumentFocusIn = () => {
      syncSeatFromActiveElement();
    };
    const onStagePointerDown = () => {
      queueMicrotask(() => syncSeatFromActiveElement());
    };
    window.addEventListener("blur", onWindowBlur);
    document.addEventListener("focusin", onDocumentFocusIn, true);
    stageRootEl?.addEventListener("pointerdown", onStagePointerDown, true);

    const onResize = () => {
      compositor.bumpViewportRevision();
      pushViewportChanged();
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("orientationchange", onResize);
    window.visualViewport?.addEventListener("resize", onResize);

    const onPopState = () => {
      if (backCapablePids.size === 0) {
        backSentinelArmed = false;
        return;
      }
      backSentinelArmed = false;
      triggerSystemBack();
      syncBackHistorySentinel();
    };
    window.addEventListener("popstate", onPopState);

    const onKeyDown = (ev: KeyboardEvent) => {
      if (disposed || props.inert || workbenchPid === null) return;
      const lower = ev.key.toLowerCase();
      for (const sc of globalShortcuts) {
        if (
          sc.key.toLowerCase() === lower &&
          sc.meta === ev.metaKey &&
          sc.ctrl === ev.ctrlKey &&
          sc.alt === ev.altKey &&
          sc.shift === ev.shiftKey
        ) {
          ev.preventDefault();
          syncSeatFromActiveElement();
          const grant = compositor.issueWmInteractiveGrant();
          pushEventToPid(workbenchPid, "compositor-event", {
            payload: {
              kind: "shortcut_triggered",
              shortcutId: sc.id,
              grantId: grant.id,
              controlEpoch: compositor.getControlEpoch(),
            },
          });
          break;
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);

    const onBeforeUnload = (ev: BeforeUnloadEvent) => {
      if (disposed) return;
      for (const meta of windowMetaBySurfaceId.values()) {
        if (meta.dirty) {
          ev.preventDefault();
          ev.returnValue = "";
          return;
        }
      }
    };
    window.addEventListener("beforeunload", onBeforeUnload);

    // Periodic nested-iframe container integrity sweep (500ms Web / 150ms Native).
    const sweepIntervalMs = props.bridge.kind === "tauri" ? 150 : 500;
    const containerSweepTimer = window.setInterval(() => {
      if (disposed) return;
      syncSeatFromActiveElement();
      for (const surface of Array.from(surfacesById.values())) {
        try {
          if (surface.iframe.contentWindow && surface.iframe.contentWindow.length > 0) {
            void handleContainerViolation(
              surface.surfaceId,
              surface.pid,
              "nested_subframe_detected",
            );
          }
        } catch {
          // Ignore detached iframe errors.
        }
      }
      for (const worker of Array.from(workersByPid.values())) {
        try {
          if (worker.iframe.contentWindow && worker.iframe.contentWindow.length > 0) {
            void workerPool.terminateWorker(worker.pid, "nested_subframe_detected");
          }
        } catch {
          // Ignore detached iframe errors.
        }
      }
    }, sweepIntervalMs);

    let unlistenNativeUiRpc: (() => void) | null = null;
    let unsubEvents: (() => void) | null = null;

    void (async () => {
      if (props.bridge.kind === "tauri" && props.bridge.onNativeUiRpc) {
        unlistenNativeUiRpc = await props.bridge.onNativeUiRpc((req: NativeUiRpcRequest) => {
          if (req.nodeId !== undefined && req.nodeId !== props.nodeId) {
            return;
          }
          if (disposed) {
            void props.bridge.replyNativeUiRpc?.({
              requestId: req.requestId,
              ok: false,
              errorCode: "Cancelled",
              errorMessage: "host stage disposed",
            });
            return;
          }
          void (async () => {
            try {
              const result = await dispatchSurfaceRpc(
                req.pid,
                req.method,
                req.params,
                req.connectionId,
              );
              await props.bridge.replyNativeUiRpc?.({
                requestId: req.requestId,
                ok: true,
                result,
              });
            } catch (err) {
              const norm = normalizeRpcError(err);
              await props.bridge.replyNativeUiRpc?.({
                requestId: req.requestId,
                ok: false,
                errorCode: norm.code,
                errorMessage: norm.message,
              });
            }
          })();
        });
      }

      if (props.bridge.kind !== "tauri") {
        const dec = new TextDecoder("utf-8");
        await ensureSdkJsText();
        try {
          const cssAsset = await props.bridge.invoke("read_sys_asset", {
            path: "/sys/sdk/ui.css",
          });
          uiKitCssText = cssAsset.binary ? dec.decode(cssAsset.binary) : null;
        } catch {
          uiKitCssText = null;
        }
        try {
          const loaderAsset = await props.bridge.invoke("read_sys_asset", {
            path: "/sys/sdk/loader.js",
          });
          loaderJsText = loaderAsset.binary ? dec.decode(loaderAsset.binary) : null;
        } catch {
          loaderJsText = null;
        }
      }

      if (disposed) return;

      const latestCursor = (
        await props.bridge.invoke<number>("latest_cursor", { nodeId: props.nodeId })
      ).result;
      unsubEvents = await props.bridge.subscribeEvents(
        props.nodeId,
        latestCursor,
        handleWatchBatch,
      );

      if (disposed) return;
      await spawnAndMountWorkbench();
    })();

    onCleanup(() => {
      disposed = true;
      clearInterval(containerSweepTimer);
      window.removeEventListener("message", onWindowMessage);
      window.removeEventListener("blur", onWindowBlur);
      document.removeEventListener("focusin", onDocumentFocusIn, true);
      stageRootEl?.removeEventListener("pointerdown", onStagePointerDown, true);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("orientationchange", onResize);
      window.visualViewport?.removeEventListener("resize", onResize);
      window.removeEventListener("popstate", onPopState);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("beforeunload", onBeforeUnload);
      unlistenNativeUiRpc?.();
      unsubEvents?.();
      webShell.disposeAll();
      webHttpProxy.disposeAll();
      webHostFiles.disposeAll();
      webAudio.teardown();
      void workerPool.dispose();
      scene?.dispose();
      const pidsToKill = new Set<number>();
      if (workbenchPid !== null) pidsToKill.add(workbenchPid);
      for (const pid of surfacesByPid.keys()) pidsToKill.add(pid);
      for (const pid of workersByPid.keys()) pidsToKill.add(pid);
      for (const pid of pidsToKill) {
        props.onCancelPidOperations?.(props.nodeId, pid);
        void props.bridge
          .invoke("host_proc_kill", { nodeId: props.nodeId, pid })
          .catch(() => {});
      }
      for (const sid of Array.from(surfacesById.keys())) {
        void unmountSurface(sid);
      }
    });
  });

  return (
    <div
      ref={stageRootEl}
      id="spacekernel-stage-root"
      data-testid="spacekernel-flat-stage"
      class="host-stage-root spacekernel-stage-root"
      style={{ "pointer-events": props.inert ? "none" : "auto" }}
      inert={props.inert}
    />
  );
}
