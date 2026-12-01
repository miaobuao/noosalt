import { createEffect, onCleanup, onMount } from "solid-js";
import { renderDesignTokensCss } from "../theme/designTokens.ts";
import {
  type ClientPreferences,
  type HostBridge,
  HostClientError,
  type LaunchedProcessInfo,
  type LaunchedProcessSummary,
  type NativeUiRpcRequest,
  type NodeStatus,
  type SpaceInfo,
  type WatchBatch,
} from "../transport/types.ts";
import { CompositorStateMachine } from "./compositorState.ts";
import {
  dispatchKernelRpc,
  normalizeRpcError,
  type PermissionPromptRequest,
  type PermissionPromptResult,
  type RpcHostContext,
} from "./rpcDispatcher.ts";
import {
  createStageSceneRuntime,
  type StageSceneRuntime,
  type SurfaceFrameWire,
} from "./stageSceneRuntime.ts";
import { assembleFlatWebSrcdocHtml, mintRandomHex } from "./webSandbox.ts";

export interface HostStageProps {
  bridge: HostBridge;
  nodeId: number;
  rootDir: string;
  inert: boolean;
  isDark: boolean;
  tokens: Record<string, string>;
  appEnv: Record<string, unknown>;
  preferences: ClientPreferences;
  spaces: SpaceInfo[];
  nodeStatus: NodeStatus | null;
  onUpdatePreferences: (next: ClientPreferences) => Promise<ClientPreferences>;
  onRequestPermissionPrompt: (req: PermissionPromptRequest) => Promise<PermissionPromptResult>;
  onOpenSecurityAction: (action: string, spaceHex?: string) => Promise<void>;
  onSpacesDirty: () => void;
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

export function HostStage(props: HostStageProps) {
  let stageRootEl: HTMLDivElement | undefined;
  let scene: StageSceneRuntime | null = null;
  const compositor = new CompositorStateMachine();

  const surfacesById = new Map<string, MountedSurface>();
  const surfacesByPid = new Map<number, MountedSurface>();
  const pendingWebByNonce = new Map<string, MountedSurface>();
  const instanceIdBySurfaceId = new Map<string, string>();
  const surfaceIdByInstanceId = new Map<string, string>();

  let workbenchPid: number | null = null;
  let wmSeq = 0;
  let disposed = false;
  let sdkJsText = "";
  let uiKitCssText: string | null = null;
  let loaderJsText: string | null = null;

  function currentViewportWire(): Record<string, unknown> {
    const width = Math.max(1, Math.round(window.innerWidth));
    const height = Math.max(1, Math.round(window.innerHeight));
    const formFactor = width < 680 ? "mobile" : width < 1024 ? "tablet" : "desktop";
    return {
      width,
      height,
      safeArea: { top: 0, right: 0, bottom: 0, left: 0 },
      formFactor,
      viewportRevision: compositor.getViewportRevision(),
      controlEpoch: compositor.getControlEpoch(),
    };
  }

  function buildSessionMeta(proc: LaunchedProcessSummary): Record<string, unknown> {
    return {
      abiVersion: 1,
      pid: proc.pid,
      ppid: proc.ppid,
      appId: proc.appId,
      sourceSpaceHex: proc.sourceSpaceHex,
      personalSpaceHex: proc.personalSpaceHex,
      name: proc.name,
      iconDataUrl: proc.iconDataUrl,
      kind: proc.kind,
      mounts: proc.mounts,
      capabilities: proc.capabilities,
      tokens: props.tokens,
      env: {
        ...props.appEnv,
        personalSpaceHex: proc.personalSpaceHex,
      },
    };
  }

  function pushEventToPid(pid: number, eventName: string, payload: Record<string, unknown>): void {
    if (disposed) return;
    const surface = surfacesByPid.get(pid);
    if (!surface) return;
    if (surface.mode === "tauri") {
      void props.bridge.pushNativeEvent?.(pid, eventName, payload).catch(() => {});
      return;
    }
    if (surface.port) {
      try {
        surface.port.postMessage({ type: "spacekernel:event", event: eventName, ...payload });
      } catch {
        // Ignore closed port.
      }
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
    if (existing.attachNonce) {
      pendingWebByNonce.delete(existing.attachNonce);
    }
    scene?.unregisterSurface(surfaceId);
    if (existing.port) {
      try {
        existing.port.close();
      } catch {
        // Ignore close error.
      }
    }
    existing.iframe.inert = true;
    existing.iframe.remove();
    if (existing.mode === "tauri") {
      await props.bridge.closeNativeSurface?.(existing.pid).catch(() => {});
    }
  }

  function createSurfaceIframe(args: {
    surfaceId: string;
    appId: string;
    pid: number;
    isWorkbench: boolean;
    mode: "web" | "tauri";
  }): HTMLIFrameElement {
    const iframe = document.createElement("iframe");
    if (args.mode === "web") {
      // Strict opaque origin on Web: allow-scripts ONLY, NEVER allow-same-origin.
      iframe.setAttribute("sandbox", "allow-scripts");
    } else {
      // Native loopback per-PID origin (`http://127.0.0.1:<port>`): cross-origin to `tauri://localhost`.
      iframe.setAttribute("sandbox", "allow-scripts allow-same-origin allow-downloads");
    }
    iframe.setAttribute("referrerpolicy", "no-referrer");
    iframe.setAttribute("allow", "microphone 'none'");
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
        void unmountSurface(surfaceId);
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
        void unmountSurface(surfaceId);
      }
    });

    iframe.src = launchUrl;
    stageRootEl.appendChild(iframe);
  }

  function makeRpcContext(): RpcHostContext {
    return {
      bridge: props.bridge,
      nodeId: props.nodeId,
      rootDir: props.rootDir,
      getPreferences: () => props.preferences,
      updatePreferences: props.onUpdatePreferences,
      getSpaces: () => props.spaces,
      getNodeStatus: () => props.nodeStatus,
      getProcessSummary: (pid) => surfacesByPid.get(pid)?.process ?? null,
      pushEventToPid,
      requestPermissionPrompt: props.onRequestPermissionPrompt,
      openSecurityAction: props.onOpenSecurityAction,
      onProcessMountsUpdated: (pid, mounts, capabilities) => {
        const surface = surfacesByPid.get(pid);
        if (surface) {
          surface.process = { ...surface.process, mounts, capabilities };
        }
      },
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
          stateKind === "running"
            ? { state: "Running", ...(parsedPid !== undefined ? { pid: parsedPid } : {}) }
            : { state: "Dormant" },
        windowDirty: false,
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
    const domainHex = typeof params.domainHex === "string" && params.domainHex ? params.domainHex : null;

    let procSummary: LaunchedProcessSummary;
    let eventJson = "{}";
    let reusedExisting = false;

    if (props.bridge.kind === "tauri" && props.bridge.spawnNativeInstance) {
      const nativeRes = await props.bridge.spawnNativeInstance({
        nodeId: props.nodeId,
        callerPid,
        appId,
        domainHex,
        sourceSpaceHex: domainHex,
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
        await mountNativeSurface(
          surfaceId,
          procSummary,
          nativeRes.launched.launchUrl,
          nativeRes.launched.origin,
          false,
        );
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
        sourceSpaceHex: domainHex,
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
      await mountWebSurface(surfaceId, res.launched, false);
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
    await props.bridge
      .invoke("proc_close_instance", {
        nodeId: props.nodeId,
        workbenchPid: callerPid,
        instanceId,
      })
      .catch(() => {});
    const surfaceId = surfaceIdByInstanceId.get(instanceId);
    if (surfaceId) {
      surfaceIdByInstanceId.delete(instanceId);
      instanceIdBySurfaceId.delete(surfaceId);
      await unmountSurface(surfaceId);
      if (compositor.unregisterSurface(surfaceId)) {
        pushSeatFocusChanged();
      }
    }
  }

  function handleCommitFrame(params: Record<string, unknown>): Record<string, unknown> {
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
  ): Promise<unknown> {
    if (method === "compositor.getViewport") {
      return currentViewportWire();
    }
    if (method === "compositor.commitFrame") {
      return handleCommitFrame(params);
    }
    if (method === "compositor.registerGlobalShortcuts" || method === "compositor.setCanHandleBack") {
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
      });
      return launched.instance;
    }
    if (method === "nav.setCanGoBack" || method === "window.setMeta") {
      return null;
    }
    return dispatchKernelRpc(makeRpcContext(), callerPid, method, params);
  }

  function onWindowMessage(ev: MessageEvent<unknown>): void {
    if (disposed) return;
    const data = ev.data;
    if (!data || typeof data !== "object") return;
    const rec = data as Record<string, unknown>;
    if (rec.type !== "spacekernel:stage-attach") return;
    const nonce = typeof rec.attachNonce === "string" ? rec.attachNonce : "";
    if (!nonce) return;
    const pending = pendingWebByNonce.get(nonce);
    if (!pending) return;

    // Strict channel binding: ev.source MUST equal exact expected iframe.contentWindow.
    if (!ev.source || ev.source !== pending.iframe.contentWindow) {
      return;
    }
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
      meta: buildSessionMeta(pending.process),
    });
    if (pending.surfaceId === CompositorStateMachine.SEAT_WM) {
      pushViewportChanged();
      pushSeatFocusChanged();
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
    if (rec.type === "spacekernel:surface-interacted") {
      const surface = surfacesByPid.get(callerPid);
      if (surface && scene?.isVisible(surface.surfaceId)) {
        handleSurfaceInteracted(surface.surfaceId);
      }
      return;
    }
    const id = rec.id;
    if (id === undefined || id === null) return;
    const method = String(rec.method ?? "");
    const params =
      rec.params && typeof rec.params === "object" && !Array.isArray(rec.params)
        ? (rec.params as Record<string, unknown>)
        : {};
    try {
      const result = await dispatchSurfaceRpc(callerPid, method, params);
      if (disposed) return;
      port.postMessage({ id, ok: true, result });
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

  function handleWatchBatch(batch: WatchBatch): void {
    if (disposed) return;
    for (const ev of batch.events) {
      if (ev.kind === "spaceChanged" || ev.kind === "domainConverged") {
        props.onSpacesDirty();
        for (const pid of surfacesByPid.keys()) {
          pushEventToPid(pid, "space-changed", { seq: ev.seq });
        }
      }
    }
    for (const sev of batch.serviceEvents) {
      pushEventToPid(sev.pid, "srv-event", {
        connectionId: sev.connectionId,
        serviceId: sev.serviceId,
        eventJson: sev.eventJson,
        binaryPayload: sev.binaryPayload ? new Uint8Array(sev.binaryPayload) : null,
      });
    }
  }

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
  });

  createEffect(() => {
    const currentTokens = props.tokens;
    const currentDark = props.isDark;
    const currentEnv = props.appEnv;
    for (const surface of surfacesByPid.values()) {
      surface.iframe.style.colorScheme = currentDark ? "dark" : "light";
      if (surface.mode === "web" && surface.port) {
        pushEventToPid(surface.pid, "host-update", {
          meta: {
            tokens: currentTokens,
            env: { ...currentEnv, personalSpaceHex: surface.process.personalSpaceHex },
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

    const onResize = () => {
      compositor.bumpViewportRevision();
      pushViewportChanged();
    };
    window.addEventListener("resize", onResize);

    let unlistenNativeUiRpc: (() => void) | null = null;
    let unsubEvents: (() => void) | null = null;

    void (async () => {
      if (props.bridge.kind === "tauri" && props.bridge.onNativeUiRpc) {
        unlistenNativeUiRpc = await props.bridge.onNativeUiRpc((req: NativeUiRpcRequest) => {
          void (async () => {
            try {
              const result = await dispatchSurfaceRpc(req.pid, req.method, req.params);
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

      if (props.bridge.kind === "web") {
        const dec = new TextDecoder("utf-8");
        const sdkAsset = await props.bridge.invoke("read_sys_asset", {
          path: "/sys/sdk/spacekernel.js",
        });
        sdkJsText = dec.decode(sdkAsset.binary ?? new Uint8Array(0));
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

      compositor.activateNewWm();

      if (props.bridge.kind === "tauri" && props.bridge.spawnNativeWorkbench) {
        const spawned = await props.bridge.spawnNativeWorkbench({
          nodeId: props.nodeId,
          targetKind: "sessionGraphical",
          tokens: props.tokens,
          isDark: props.isDark,
          env: props.appEnv,
        });
        if (disposed) return;
        workbenchPid = spawned.process.pid;
        await mountNativeSurface(
          CompositorStateMachine.SEAT_WM,
          spawned.process,
          spawned.launchUrl,
          spawned.origin,
          true,
        );
      } else {
        const wb = (
          await props.bridge.invoke<LaunchedProcessInfo>("proc_spawn_workbench", {
            nodeId: props.nodeId,
            target: "sessionGraphical",
          })
        ).result;
        if (disposed) return;
        workbenchPid = wb.pid;
        await mountWebSurface(CompositorStateMachine.SEAT_WM, wb, true);
      }
    })();

    onCleanup(() => {
      disposed = true;
      window.removeEventListener("message", onWindowMessage);
      window.removeEventListener("resize", onResize);
      unlistenNativeUiRpc?.();
      unsubEvents?.();
      scene?.dispose();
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
      class="host-stage-root"
      inert={props.inert}
    />
  );
}
