import { Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  getNoosalt,
  isNoosaltError,
  type CompositorEvent,
  type CompositorFrameCommit,
  type CompositorViewportInfo,
  type FocusIntent,
  type HostSecurityAction,
  type InstanceRecord,
  type InstanceWmEvent,
  type OverlaySession,
  type PackageSummary,
  type SpaceStatusSummary,
  type SurfaceFrameSpec,
} from "@noosalt/sdk";
import { useLocale, useNoosaltEnv } from "@noosalt/sdk-solid";
import { CompanionSlot } from "./components/CompanionSlot";
import { MobileSpaceHome } from "./components/MobileSpaceHome";
import { QuickSwitcher } from "./components/QuickSwitcher";
import { SpaceFrame } from "./components/SpaceFrame";
import { SpaceSidebar } from "./components/SpaceSidebar";
import {
  closeSurface,
  compactPopBack,
  createEmptySpaceState,
  findLeafContainingSurface,
  focusSurface,
  moveSurfaceToDropZone,
  openInActiveLeaf,
  planOpen,
  projectDesktopLayout,
  setSplitRatio,
} from "./layout/bspTree";
import type {
  DropZone,
  LeafId,
  Rect,
  SpaceWorkspaceState,
  SplitId,
  SurfaceId,
} from "./layout/types";
import { getWorkbenchDict } from "./locales";

const LAYOUT_STORE_PATH = "/var/workbench-layout.json";

interface PersistedWorkbenchLayout {
  activeSpaceHex: string | null;
  sidebarCollapsed: boolean;
  companionOpen: boolean;
  companionExpanded: boolean;
  spaces: Record<string, SpaceWorkspaceState>;
}

function defaultViewport(): CompositorViewportInfo {
  const width = typeof window !== "undefined" ? window.innerWidth : 1280;
  const height = typeof window !== "undefined" ? window.innerHeight : 800;
  return {
    width,
    height,
    safeArea: { top: 0, right: 0, bottom: 0, left: 0 },
    formFactor: width < 680 ? "mobile" : width < 1024 ? "tablet" : "desktop",
    viewportRevision: 0,
    controlEpoch: 1,
  };
}

export default function App() {
  const api = getNoosalt();
  const env = useNoosaltEnv();
  const locale = useLocale();
  const dict = createMemo(() => getWorkbenchDict(locale()));

  const [viewport, setViewport] = createSignal<CompositorViewportInfo>(defaultViewport());
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [activeSpaceHex, setActiveSpaceHex] = createSignal<string | null>(null);
  const [spaceAppsByDomain, setSpaceAppsByDomain] = createSignal<
    Record<string, PackageSummary[]>
  >({});
  const [homeApps, setHomeApps] = createSignal<PackageSummary[]>([]);
  const [instancesById, setInstancesById] = createSignal<Map<string, InstanceRecord>>(new Map());
  const [workspaces, setWorkspaces] = createSignal<Record<string, SpaceWorkspaceState>>({});

  const [sidebarCollapsed, setSidebarCollapsed] = createSignal(false);
  const [sidebarManualOverride, setSidebarManualOverride] = createSignal<boolean | null>(null);
  const effectiveSidebarCollapsed = createMemo(() => {
    const manual = sidebarManualOverride();
    if (manual !== null) return manual;
    return viewport().width < 960 || sidebarCollapsed();
  });
  const [companionOpen, setCompanionOpen] = createSignal(false);
  const [companionExpanded, setCompanionExpanded] = createSignal(false);
  const [companionInstanceId, setCompanionInstanceId] = createSignal<string | null>(null);
  const [quickSwitcherOpen, setQuickSwitcherOpen] = createSignal(false);
  const [dragActive, setDragActive] = createSignal(false);
  const [activeTarget, setActiveTarget] = createSignal<SurfaceId | "workbench" | "host" | null>(
    "workbench",
  );
  const [netRect, setNetRect] = createSignal<Rect>({ x: 0, y: 0, width: 1024, height: 720 });

  let wmSeqWatermark = 0;
  let frameRevision = 0;
  let overlaySeq = 0;
  let activeOverlaySession: OverlaySession | null = null;
  let pendingOverlayGrantId: string | null = null;
  let pendingFocusIntent: FocusIntent = { kind: "preserve" };
  let commitRaf: number | null = null;
  let persistTimer: number | null = null;
  let workspaceCanvasEl: HTMLDivElement | undefined;
  let companionSlotEl: HTMLDivElement | undefined;
  const slotElements = new Map<SurfaceId, HTMLDivElement>();
  let resizeObserver: ResizeObserver | null = null;

  const compact = createMemo(
    () => viewport().formFactor === "mobile" || Boolean(env().compactHost),
  );

  const instancesBySurface = createMemo(() => {
    const map = new Map<SurfaceId, InstanceRecord>();
    for (const inst of instancesById().values()) {
      map.set(inst.surfaceId, inst);
    }
    return map;
  });

  const activeSpace = createMemo(
    () => spaces().find((s) => s.spaceHex === activeSpaceHex()) ?? null,
  );

  const activeWorkspace = createMemo<SpaceWorkspaceState>(() => {
    const hex = activeSpaceHex();
    if (!hex) return createEmptySpaceState("");
    return workspaces()[hex] ?? createEmptySpaceState(hex);
  });

  const activeSpaceApps = createMemo(() => {
    const hex = activeSpaceHex();
    if (!hex) return [];
    return (spaceAppsByDomain()[hex] ?? []).filter(
      (p) => p.scope !== "home" && p.appId !== "com.noosalt.workbench",
    );
  });

  const companionApps = createMemo(() =>
    homeApps().filter(
      (p) =>
        p.scope === "home" &&
        p.appId !== "com.noosalt.workbench" &&
        !p.provides.includes("com.noosalt.surface.workbench@1"),
    ),
  );

  const activeCompanionInstance = createMemo<InstanceRecord | null>(() => {
    const explicitId = companionInstanceId();
    if (explicitId) {
      const found = instancesById().get(explicitId);
      if (found) return found;
    }
    for (const inst of instancesById().values()) {
      if (inst.domainKind === "home" && inst.role === "window") {
        return inst;
      }
    }
    return null;
  });

  const activeSpaceInstances = createMemo(() => {
    const hex = activeSpaceHex();
    if (!hex) return [];
    const list: InstanceRecord[] = [];
    for (const inst of instancesById().values()) {
      if (inst.domainId === hex && inst.role === "window") {
        list.push(inst);
      }
    }
    return list;
  });

  const compactActiveSurfaceId = createMemo<SurfaceId | null>(() => {
    const ws = activeWorkspace();
    if (!ws.activeNavEntryId) return null;
    const entry = ws.navStack.find((e) => e.entryId === ws.activeNavEntryId);
    return entry?.surfaceId ?? null;
  });

  const activeSurfaceId = createMemo<SurfaceId | null>(() => {
    if (compact()) return compactActiveSurfaceId();
    const target = activeTarget();
    if (target && target !== "workbench" && target !== "host") {
      return target;
    }
    const ws = activeWorkspace();
    const mruLeaf = ws.leafMru[0];
    if (mruLeaf) {
      const proj = projectDesktopLayout(ws, netRect());
      const leaf = proj.visibleLeaves.find((v) => v.leaf.id === mruLeaf)?.leaf;
      if (leaf) return leaf.activeTab;
    }
    return null;
  });

  function schedulePersist(): void {
    if (persistTimer !== null) {
      window.clearTimeout(persistTimer);
    }
    persistTimer = window.setTimeout(() => {
      persistTimer = null;
      const payload: PersistedWorkbenchLayout = {
        activeSpaceHex: activeSpaceHex(),
        sidebarCollapsed: sidebarCollapsed(),
        companionOpen: companionOpen(),
        companionExpanded: companionExpanded(),
        spaces: workspaces(),
      };
      api.vfs
        .writeText(LAYOUT_STORE_PATH, JSON.stringify(payload))
        .catch(() => {});
    }, 300);
  }

  function updateWorkspace(
    spaceHex: string,
    updater: (cur: SpaceWorkspaceState) => SpaceWorkspaceState,
  ): void {
    setWorkspaces((prev) => {
      const cur = prev[spaceHex] ?? createEmptySpaceState(spaceHex);
      const next = updater(cur);
      if (next === cur) return prev;
      return { ...prev, [spaceHex]: next };
    });
    schedulePersist();
    scheduleFrameCommit();
  }

  function measureCanvasRect(): void {
    if (!workspaceCanvasEl) return;
    const r = workspaceCanvasEl.getBoundingClientRect();
    const next: Rect = {
      x: Math.round(r.left),
      y: Math.round(r.top),
      width: Math.max(0, Math.round(r.width)),
      height: Math.max(0, Math.round(r.height)),
    };
    setNetRect((prev) =>
      prev.x === next.x &&
      prev.y === next.y &&
      prev.width === next.width &&
      prev.height === next.height
        ? prev
        : next,
    );
  }

  function nextOverlay(
    kind: OverlaySession["kind"],
    restoreFocusOnEnd: boolean,
    grantId?: string | null,
  ): OverlaySession {
    if (activeOverlaySession && activeOverlaySession.kind === kind) {
      return activeOverlaySession;
    }
    activeOverlaySession = {
      sessionId: `ov-${++overlaySeq}`,
      kind,
      restoreFocusOnEnd,
      ...(grantId ? { grantId } : {}),
    };
    return activeOverlaySession;
  }

  function resolveSlotElement(surfaceId: SurfaceId): HTMLElement | null {
    if (workspaceCanvasEl) {
      const found = workspaceCanvasEl.querySelector<HTMLElement>(
        `[data-slot-surface-id="${CSS.escape(surfaceId)}"]`,
      );
      if (found) return found;
    }
    return slotElements.get(surfaceId) ?? null;
  }

  function collectVisibleSurfaces(): SurfaceFrameSpec[] {
    const specs: SurfaceFrameSpec[] = [];
    const seen = new Set<SurfaceId>();
    const bySurface = instancesBySurface();
    const isOverlayBlocking = quickSwitcherOpen();

    if (compact()) {
      const activeSid = compactActiveSurfaceId();
      if (activeSid && !companionOpen()) {
        const el = resolveSlotElement(activeSid);
        if (el) {
          const r = el.getBoundingClientRect();
          const inst = bySurface.get(activeSid);
          if (inst && r.width > 0 && r.height > 0) {
            seen.add(activeSid);
            specs.push({
              surfaceId: activeSid,
              rect: {
                x: Math.round(r.left),
                y: Math.round(r.top),
                width: Math.round(r.width),
                height: Math.round(r.height),
              },
              visible: !isOverlayBlocking,
              zOrder: 10,
            });
          }
        }
      }
    } else {
      const ws = activeWorkspace();
      const proj = projectDesktopLayout(ws, netRect());
      let z = 10;
      for (const item of proj.visibleLeaves) {
        const sid = item.leaf.activeTab;
        const el = resolveSlotElement(sid);
        if (!el) continue;
        const r = el.getBoundingClientRect();
        const inst = bySurface.get(sid);
        if (inst && r.width > 0 && r.height > 0) {
          seen.add(sid);
          specs.push({
            surfaceId: sid,
            rect: {
              x: Math.round(r.left),
              y: Math.round(r.top),
              width: Math.round(r.width),
              height: Math.round(r.height),
            },
            visible: true,
            zOrder: z++,
          });
        }
      }
    }

    const compInst = activeCompanionInstance();
    if (companionOpen() && compInst && companionSlotEl) {
      const r = companionSlotEl.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) {
        seen.add(compInst.surfaceId);
        specs.push({
          surfaceId: compInst.surfaceId,
          rect: {
            x: Math.round(r.left),
            y: Math.round(r.top),
            width: Math.round(r.width),
            height: Math.round(r.height),
          },
          visible: true,
          zOrder: 30,
        });
      }
    }

    for (const inst of instancesById().values()) {
      if (inst.role !== "window" || seen.has(inst.surfaceId)) continue;
      specs.push({
        surfaceId: inst.surfaceId,
        rect: { x: 0, y: 0, width: 0, height: 0 },
        visible: false,
        zOrder: 0,
      });
    }

    return specs;
  }

  async function commitCurrentFrame(): Promise<void> {
    measureCanvasRect();
    const surfaces = collectVisibleSurfaces();

    // Wake any Dormant surface that is now visible.
    const bySurface = instancesBySurface();
    for (const spec of surfaces) {
      if (!spec.visible) continue;
      const inst = bySurface.get(spec.surfaceId);
      if (inst && inst.lifecycle.state === "Dormant") {
        api.wm.resume(inst.instanceId).catch(() => {});
      }
    }

    const isMenu = quickSwitcherOpen();
    const isDrag = dragActive();
    let overlaySession: OverlaySession | null = null;
    if (isMenu) {
      overlaySession = nextOverlay("menu", true, pendingOverlayGrantId);
      pendingOverlayGrantId = null;
    } else if (isDrag) {
      overlaySession = nextOverlay("drag", false);
    } else {
      activeOverlaySession = null;
      pendingOverlayGrantId = null;
    }

    const intent = pendingFocusIntent;
    pendingFocusIntent = { kind: "preserve" };

    const commit: CompositorFrameCommit = {
      controlEpoch: viewport().controlEpoch,
      revision: ++frameRevision,
      viewportRevision: viewport().viewportRevision,
      shellLayer: overlaySession ? "overlay" : "bottom",
      focusPolicy: isMenu ? "exclusive" : "on_demand",
      overlaySession,
      focusIntent: intent,
      surfaces,
    };

    try {
      const ack = await api.compositor.commitFrame(commit);
      setActiveTarget(ack.activeTarget);
    } catch (err) {
      if (isNoosaltError(err, "StaleFocusGrant")) {
        const retryCommit: CompositorFrameCommit = {
          ...commit,
          revision: ++frameRevision,
          focusIntent: { kind: "preserve" },
        };
        try {
          const ack = await api.compositor.commitFrame(retryCommit);
          setActiveTarget(ack.activeTarget);
        } catch {
          // Next layout tick will reconcile.
        }
      }
    }
  }

  function scheduleFrameCommit(): void {
    if (commitRaf !== null) return;
    commitRaf = window.requestAnimationFrame(() => {
      commitRaf = null;
      void commitCurrentFrame();
    });
  }

  async function refreshPackagesForSpace(spaceHex: string): Promise<void> {
    try {
      const list = await api.pkg.listInstalled({ spaceHex });
      setSpaceAppsByDomain((prev) => ({ ...prev, [spaceHex]: list }));
      setHomeApps((prev) => {
        const merged = new Map<string, PackageSummary>();
        for (const p of prev) merged.set(p.appId, p);
        for (const p of list) {
          if (p.scope === "home") merged.set(p.appId, p);
        }
        return Array.from(merged.values());
      });
    } catch {
      // Ignore transient refresh failures.
    }
  }

  async function refreshSpaces(): Promise<void> {
    try {
      const list = await api.spaces.list();
      setSpaces(list);
      const curHex = activeSpaceHex();
      if (!curHex || !list.some((s) => s.spaceHex === curHex)) {
        const personal = list.find((s) => s.isPersonal) ?? list[0] ?? null;
        if (personal) {
          setActiveSpaceHex(personal.spaceHex);
          void refreshPackagesForSpace(personal.spaceHex);
        }
      } else {
        void refreshPackagesForSpace(curHex);
      }
    } catch {
      // Keep cached space list on transient failures.
    }
  }

  function liveCanvasRect(): Rect {
    if (workspaceCanvasEl) {
      const r = workspaceCanvasEl.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) {
        const next: Rect = {
          x: Math.round(r.left),
          y: Math.round(r.top),
          width: Math.round(r.width),
          height: Math.round(r.height),
        };
        setNetRect((prev) =>
          prev.x === next.x &&
          prev.y === next.y &&
          prev.width === next.width &&
          prev.height === next.height
            ? prev
            : next,
        );
        return next;
      }
    }
    return netRect();
  }

  function applyInstanceUpsert(
    inst: InstanceRecord,
    grantId?: string | null,
    controlEpoch?: number | null,
    opts?: { forceSplit?: boolean },
  ): void {
    setInstancesById((prev) => {
      const next = new Map(prev);
      next.set(inst.instanceId, inst);
      return next;
    });
    if (inst.role !== "window") return;
    if (inst.domainKind === "home") {
      setCompanionInstanceId(inst.instanceId);
      setCompanionOpen(true);
    } else {
      const canvasRect = liveCanvasRect();
      updateWorkspace(inst.domainId, (ws) => {
        const origin = inst.launchOrigin;
        if (opts?.forceSplit || (origin && origin.kind === "derived_open")) {
          const srcSurfaceId =
            origin && origin.kind === "derived_open"
              ? origin.sourceSurfaceId
              : activeSurfaceId();
          const srcLeaf = srcSurfaceId
            ? findLeafContainingSurface(ws.root, srcSurfaceId)
            : null;
          return planOpen(
            ws,
            srcLeaf?.id ?? null,
            inst.surfaceId,
            canvasRect,
            compact(),
            ws.activeNavEntryId ?? undefined,
          );
        }
        return openInActiveLeaf(ws, inst.surfaceId);
      });
      if (inst.domainId !== activeSpaceHex()) {
        setActiveSpaceHex(inst.domainId);
      }
    }
    if (grantId && typeof controlEpoch === "number") {
      pendingFocusIntent = {
        kind: "activate",
        target: inst.surfaceId,
        grantId,
        controlEpoch,
      };
    }
    scheduleFrameCommit();
  }

  function applyInstanceClosed(instanceId: string, surfaceId: SurfaceId): void {
    const existing = instancesById().get(instanceId);
    setInstancesById((prev) => {
      const next = new Map(prev);
      next.delete(instanceId);
      return next;
    });
    if (companionInstanceId() === instanceId) {
      setCompanionInstanceId(null);
    }
    if (existing && existing.domainKind === "space") {
      updateWorkspace(existing.domainId, (ws) => {
        const res = closeSurface(ws, surfaceId, compact());
        return res.state;
      });
    } else {
      scheduleFrameCommit();
    }
  }

  function handleWmEvent(ev: InstanceWmEvent): void {
    if (ev.kind === "session_reset") {
      wmSeqWatermark = ev.snapshot.wmSeq;
      const map = new Map<string, InstanceRecord>();
      for (const inst of ev.snapshot.instances) {
        map.set(inst.instanceId, inst);
      }
      setInstancesById(map);
      scheduleFrameCommit();
      return;
    }
    if (ev.seq <= wmSeqWatermark) return;
    wmSeqWatermark = ev.seq;

    if (ev.kind === "instance_created" || ev.kind === "instance_updated") {
      applyInstanceUpsert(ev.instance, ev.grantId, ev.controlEpoch);
    } else if (ev.kind === "instance_state_changed") {
      setInstancesById((prev) => {
        const cur = prev.get(ev.instanceId);
        if (!cur) return prev;
        const next = new Map(prev);
        next.set(ev.instanceId, { ...cur, lifecycle: ev.lifecycle });
        return next;
      });
      scheduleFrameCommit();
    } else if (ev.kind === "instance_closed") {
      applyInstanceClosed(ev.instanceId, ev.surfaceId);
    } else if (ev.kind === "open_routed") {
      const inst = instancesById().get(ev.instanceId);
      if (inst && inst.domainKind === "space") {
        updateWorkspace(ev.domainId, (ws) => {
          const srcLeaf =
            ev.origin.kind === "derived_open"
              ? findLeafContainingSurface(ws.root, ev.origin.sourceSurfaceId)
              : null;
          return planOpen(
            ws,
            srcLeaf?.id ?? null,
            ev.surfaceId,
            netRect(),
            compact(),
            ws.activeNavEntryId ?? undefined,
          );
        });
        if (ev.domainId !== activeSpaceHex()) {
          setActiveSpaceHex(ev.domainId);
        }
        if (ev.grantId && typeof ev.controlEpoch === "number") {
          pendingFocusIntent = {
            kind: "activate",
            target: ev.surfaceId,
            grantId: ev.grantId,
            controlEpoch: ev.controlEpoch,
          };
        }
        scheduleFrameCommit();
      }
    }
  }

  function handleCompositorEvent(ev: CompositorEvent): void {
    if (ev.kind === "viewport_changed") {
      setViewport(ev.viewport);
      scheduleFrameCommit();
    } else if (ev.kind === "seat_focus_changed") {
      setActiveTarget(ev.activeTarget);
    } else if (ev.kind === "surface_interacted") {
      const inst = instancesBySurface().get(ev.surfaceId);
      if (inst && inst.domainKind === "space") {
        updateWorkspace(inst.domainId, (ws) => focusSurface(ws, ev.surfaceId));
      }
      pendingFocusIntent = {
        kind: "activate",
        target: ev.surfaceId,
        grantId: ev.grantId,
        controlEpoch: ev.controlEpoch,
      };
      scheduleFrameCommit();
    } else if (ev.kind === "overlay_session_ended") {
      activeOverlaySession = null;
      setQuickSwitcherOpen(false);
      setDragActive(false);
      scheduleFrameCommit();
    } else if (ev.kind === "shortcut_triggered") {
      if (ev.shortcutId === "quick-switcher") {
        pendingOverlayGrantId = ev.grantId;
        pendingFocusIntent = {
          kind: "activate",
          target: "workbench",
          grantId: ev.grantId,
          controlEpoch: ev.controlEpoch,
        };
        setQuickSwitcherOpen((prev) => !prev);
        scheduleFrameCommit();
      } else if (ev.shortcutId === "close-active") {
        const sid = activeSurfaceId();
        if (sid) void handleCloseSurface(sid);
      }
    } else if (ev.kind === "system_back_triggered") {
      const hex = activeSpaceHex();
      if (quickSwitcherOpen()) {
        setQuickSwitcherOpen(false);
        scheduleFrameCommit();
      } else if (companionOpen() && compact()) {
        setCompanionOpen(false);
        scheduleFrameCommit();
      } else if (hex && compact()) {
        updateWorkspace(hex, (ws) => compactPopBack(ws));
      }
    } else if (ev.kind === "surface_crashed") {
      if (ev.instanceId) {
        applyInstanceClosed(ev.instanceId, ev.surfaceId);
      }
    }
  }

  async function handleLaunchSpaceApp(
    appId: string,
    opts?: { split?: boolean },
  ): Promise<void> {
    const hex = activeSpaceHex();
    if (!hex) return;
    try {
      const res = await api.wm.launch({ appId, domainHex: hex, focus: true });
      applyInstanceUpsert(res.instance, res.grantId, res.controlEpoch, {
        forceSplit: Boolean(opts?.split),
      });
    } catch {
      // Host surfaces any authorization/error UI.
    }
  }

  async function handleLaunchCompanionApp(appId: string): Promise<void> {
    try {
      const res = await api.wm.launch({ appId, focus: true });
      setCompanionInstanceId(res.instance.instanceId);
      setCompanionOpen(true);
      applyInstanceUpsert(res.instance, res.grantId, res.controlEpoch);
    } catch {
      // Ignore launch rejection.
    }
  }

  function handleFocusSurface(surfaceId: SurfaceId): void {
    const inst = instancesBySurface().get(surfaceId);
    if (!inst) return;
    if (inst.domainKind === "home") {
      setCompanionInstanceId(inst.instanceId);
      setCompanionOpen(true);
    } else {
      if (inst.domainId !== activeSpaceHex()) {
        setActiveSpaceHex(inst.domainId);
      }
      updateWorkspace(inst.domainId, (ws) => focusSurface(ws, surfaceId));
    }
    scheduleFrameCommit();
  }

  async function handleCloseSurface(surfaceId: SurfaceId): Promise<void> {
    const inst = instancesBySurface().get(surfaceId);
    if (!inst) return;
    applyInstanceClosed(inst.instanceId, surfaceId);
    try {
      await api.wm.close(inst.instanceId);
    } catch {
      // Already closed.
    }
  }

  async function handleCloseInstance(instanceId: string): Promise<void> {
    const inst = instancesById().get(instanceId);
    if (!inst) return;
    applyInstanceClosed(instanceId, inst.surfaceId);
    try {
      await api.wm.close(instanceId);
    } catch {
      // Already closed.
    }
  }

  function handleSelectSpace(spaceHex: string): void {
    if (activeSpaceHex() === spaceHex) return;
    setActiveSpaceHex(spaceHex);
    void refreshPackagesForSpace(spaceHex);
    schedulePersist();
    scheduleFrameCommit();
  }

  function handleHostAction(action: HostSecurityAction): void {
    api.host.openSecurityAction(action).catch(() => {});
  }

  function handleSetSplitRatio(splitId: SplitId, ratio: number): void {
    const hex = activeSpaceHex();
    if (!hex) return;
    updateWorkspace(hex, (ws) => setSplitRatio(ws, splitId, ratio));
  }

  function handleMoveSurfaceToDropZone(
    surfaceId: SurfaceId,
    targetLeafId: LeafId,
    zone: DropZone,
  ): void {
    const hex = activeSpaceHex();
    if (!hex) return;
    updateWorkspace(hex, (ws) =>
      moveSurfaceToDropZone(ws, surfaceId, targetLeafId, zone, netRect()),
    );
  }

  // Keep OS back-gesture interception strictly bound to compact navigation depth.
  createEffect(() => {
    const canHandle =
      quickSwitcherOpen() ||
      (compact() && (companionOpen() || activeWorkspace().activeNavEntryId !== null));
    api.compositor.setCanHandleBack(canHandle).catch(() => {});
  });

  // Trigger layout commit when active space or compact state flips.
  createEffect(() => {
    void activeSpaceHex();
    void compact();
    void companionOpen();
    void companionExpanded();
    void sidebarCollapsed();
    void effectiveSidebarCollapsed();
    void quickSwitcherOpen();
    scheduleFrameCommit();
  });

  onMount(async () => {
    const offWm = api.wm.subscribe(handleWmEvent);
    const offComp = api.compositor.subscribe(handleCompositorEvent);
    const offSpaces = api.spaces.subscribe((next) => {
      setSpaces(next);
      if (!activeSpaceHex() && next.length > 0) {
        const personal = next.find((s) => s.isPersonal) ?? next[0]!;
        setActiveSpaceHex(personal.spaceHex);
        void refreshPackagesForSpace(personal.spaceHex);
      }
    });
    const offPkgs = api.onPackagesChange(() => {
      const hex = activeSpaceHex();
      if (hex) void refreshPackagesForSpace(hex);
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setQuickSwitcherOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);

    resizeObserver = new ResizeObserver(() => {
      measureCanvasRect();
      scheduleFrameCommit();
    });
    if (workspaceCanvasEl) resizeObserver.observe(workspaceCanvasEl);

    onCleanup(() => {
      offWm();
      offComp();
      offSpaces();
      offPkgs();
      window.removeEventListener("keydown", onKeyDown);
      resizeObserver?.disconnect();
      if (commitRaf !== null) window.cancelAnimationFrame(commitRaf);
      if (persistTimer !== null) window.clearTimeout(persistTimer);
    });

    await api.ready();

    // Load persisted layout state from private /var before hydrating snapshot.
    try {
      const raw = await api.vfs.readText(LAYOUT_STORE_PATH);
      const parsed = JSON.parse(raw) as Partial<PersistedWorkbenchLayout>;
      if (parsed && typeof parsed === "object") {
        if (typeof parsed.sidebarCollapsed === "boolean") {
          setSidebarCollapsed(parsed.sidebarCollapsed);
        }
        if (typeof parsed.companionOpen === "boolean") {
          setCompanionOpen(parsed.companionOpen);
        }
        if (typeof parsed.companionExpanded === "boolean") {
          setCompanionExpanded(parsed.companionExpanded);
        }
        if (parsed.spaces && typeof parsed.spaces === "object") {
          setWorkspaces(parsed.spaces);
        }
        if (typeof parsed.activeSpaceHex === "string" && parsed.activeSpaceHex) {
          setActiveSpaceHex(parsed.activeSpaceHex);
        }
      }
    } catch {
      // Fresh workbench layout on first boot.
    }

    try {
      const vp = await api.compositor.getViewport();
      setViewport(vp);
    } catch {
      // Keep window-measured viewport fallback.
    }

    await api.compositor
      .registerGlobalShortcuts([
        { id: "quick-switcher", key: "k", meta: true },
        { id: "quick-switcher", key: "k", ctrl: true },
        { id: "close-active", key: "w", meta: true },
      ])
      .catch(() => {});

    await refreshSpaces();

    try {
      const snap = await api.wm.snapshot();
      wmSeqWatermark = snap.wmSeq;
      const map = new Map<string, InstanceRecord>();
      const liveSurfaceIds = new Set<SurfaceId>();
      for (const inst of snap.instances) {
        map.set(inst.instanceId, inst);
        liveSurfaceIds.add(inst.surfaceId);
      }
      setInstancesById(map);
      // Prune any persisted layout references to surfaces from closed prior sessions.
      setWorkspaces((prev) => {
        const next: Record<string, SpaceWorkspaceState> = {};
        for (const [hex, ws] of Object.entries(prev)) {
          let cleaned = ws;
          const visited = new Set<SurfaceId>();
          const stack: Array<SpaceWorkspaceState["root"]> = [ws.root];
          while (stack.length > 0) {
            const node = stack.pop();
            if (!node) continue;
            if (node.kind === "leaf") {
              for (const t of node.tabs) visited.add(t);
            } else {
              stack.push(node.first, node.second);
            }
          }
          for (const e of ws.navStack) visited.add(e.surfaceId);
          for (const sid of visited) {
            if (!liveSurfaceIds.has(sid)) {
              cleaned = closeSurface(cleaned, sid, compact()).state;
            }
          }
          next[hex] = cleaned;
        }
        return next;
      });
      for (const inst of snap.instances) {
        if (inst.role !== "window") continue;
        if (inst.domainKind === "home") {
          setCompanionInstanceId(inst.instanceId);
        } else {
          updateWorkspace(inst.domainId, (ws) =>
            findLeafContainingSurface(ws.root, inst.surfaceId)
              ? ws
              : openInActiveLeaf(ws, inst.surfaceId),
          );
        }
      }
    } catch {
      // Empty initial snapshot.
    }

    scheduleFrameCommit();
  });

  const showMobileHome = createMemo(
    () => compact() && compactActiveSurfaceId() === null,
  );

  return (
    <div data-testid="workbench-root" class="wb-shell">
      <Show when={!compact()}>
        <SpaceSidebar
          dict={dict()}
          spaces={spaces()}
          activeSpaceHex={activeSpaceHex()}
          onSelectSpace={handleSelectSpace}
          onHostAction={handleHostAction}
        />
      </Show>

      <Show
        when={!showMobileHome()}
        fallback={
          <MobileSpaceHome
            dict={dict()}
            spaces={spaces()}
            activeSpace={activeSpace()}
            installedApps={activeSpaceApps()}
            runningInstances={activeSpaceInstances()}
            hasCompanion={companionApps().length > 0}
            onSelectSpace={handleSelectSpace}
            onLaunchApp={(appId) => void handleLaunchSpaceApp(appId)}
            onFocusInstance={(inst) => handleFocusSurface(inst.surfaceId)}
            onCloseInstance={(id) => void handleCloseInstance(id)}
            onOpenQuickSwitcher={() => setQuickSwitcherOpen(true)}
            onToggleCompanion={() => {
              const next = !companionOpen();
              setCompanionOpen(next);
              if (next && !activeCompanionInstance() && companionApps()[0]) {
                void handleLaunchCompanionApp(companionApps()[0]!.appId);
              }
            }}
            onHostAction={handleHostAction}
          />
        }
      >
        <SpaceFrame
          dict={dict()}
          space={activeSpace()}
          workspace={activeWorkspace()}
          installedApps={activeSpaceApps()}
          spaceInstances={activeSpaceInstances()}
          instancesBySurface={instancesBySurface()}
          activeSurfaceId={activeSurfaceId()}
          compact={compact()}
          sidebarCollapsed={effectiveSidebarCollapsed()}
          netRect={netRect()}
          hasCompanion={companionApps().length > 0}
          companionOpen={companionOpen()}
          onToggleSidebar={() => {
            const next = !effectiveSidebarCollapsed();
            setSidebarManualOverride(next);
            setSidebarCollapsed(next);
            schedulePersist();
          }}
          onLaunchApp={(appId, opts) => void handleLaunchSpaceApp(appId, opts)}
          onFocusSurface={handleFocusSurface}
          onCloseSurface={(sid) => void handleCloseSurface(sid)}
          onCompactBack={() => {
            const hex = activeSpaceHex();
            if (hex) updateWorkspace(hex, (ws) => compactPopBack(ws));
          }}
          onSetSplitRatio={handleSetSplitRatio}
          onMoveSurfaceToDropZone={handleMoveSurfaceToDropZone}
          onDragSessionChange={(active) => {
            setDragActive(active);
            scheduleFrameCommit();
          }}
          onOpenQuickSwitcher={() => setQuickSwitcherOpen(true)}
          onToggleCompanion={() => {
            const next = !companionOpen();
            setCompanionOpen(next);
            schedulePersist();
            if (next && !activeCompanionInstance() && companionApps()[0]) {
              void handleLaunchCompanionApp(companionApps()[0]!.appId);
            }
          }}
          onWorkspaceCanvasRef={(el) => {
            workspaceCanvasEl = el;
            if (el && resizeObserver) {
              resizeObserver.observe(el);
              measureCanvasRect();
            }
          }}
          onSlotRef={(sid, el) => {
            if (el) {
              slotElements.set(sid, el);
            } else {
              slotElements.delete(sid);
            }
            scheduleFrameCommit();
          }}
        />
      </Show>

      <CompanionSlot
        dict={dict()}
        companionApps={companionApps()}
        activeInstance={activeCompanionInstance()}
        open={companionOpen()}
        expanded={companionExpanded()}
        compact={compact()}
        onLaunchCompanion={(appId) => void handleLaunchCompanionApp(appId)}
        onToggleExpand={() => {
          setCompanionExpanded((prev) => !prev);
          schedulePersist();
        }}
        onCloseSlot={() => {
          setCompanionOpen(false);
          schedulePersist();
        }}
        onCloseInstance={(id) => void handleCloseInstance(id)}
        onSlotRef={(el) => {
          companionSlotEl = el;
          scheduleFrameCommit();
        }}
      />

      <QuickSwitcher
        open={quickSwitcherOpen()}
        dict={dict()}
        spaces={spaces()}
        apps={activeSpaceApps()}
        companionApps={companionApps()}
        instances={Array.from(instancesById().values()).filter((i) => i.role === "window")}
        onSelectSpace={handleSelectSpace}
        onLaunchApp={(appId, isComp) => {
          if (isComp) {
            void handleLaunchCompanionApp(appId);
          } else {
            void handleLaunchSpaceApp(appId);
          }
        }}
        onFocusInstance={(inst) => handleFocusSurface(inst.surfaceId)}
        onClose={() => setQuickSwitcherOpen(false)}
      />
    </div>
  );
}
