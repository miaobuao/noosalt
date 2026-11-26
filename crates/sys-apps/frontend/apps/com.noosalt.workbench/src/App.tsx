import { Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  CONTRACT_SURFACE_WORKBENCH,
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
import { MobileSpaceHome } from "./components/MobileSpaceHome";
import { PinnedPane } from "./components/PinnedPane";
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
import {
  clampPinnedPaneWidth,
  createEmptyPinnedPane,
  focusPinnedSurface,
  isSurfacePinned,
  pinSurfaceToPane,
  prunePinnedPane,
  unpinSurfaceFromPane,
  type GlobalPinnedPaneState,
} from "./layout/pinnedPane";
import type {
  DropZone,
  LeafId,
  Rect,
  SpaceWorkspaceState,
  SplitId,
  SurfaceId,
} from "./layout/types";
import { getWorkbenchDict } from "./locales";
import {
  applyPrefsToSpaces,
  emptyWorkbenchPrefsDocument,
  loadAndReconcileWorkbenchPrefs,
  mergeWorkbenchPrefsDocuments,
  moveSpaceInOrder,
  mutateWorkbenchPrefsDocument,
  setSpaceAliasInPrefs,
  setSpaceOrderInPrefs,
  type WorkbenchPrefsDocument,
} from "./storage/workbenchPrefs";

const LAYOUT_STORE_PATH = "/var/workbench-layout.json";

interface PersistedWorkbenchLayout {
  activeSpaceHex: string | null;
  sidebarCollapsed: boolean;
  pinnedPane: GlobalPinnedPaneState;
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

function isLaunchableApp(pkg: PackageSummary): boolean {
  return (
    pkg.appId !== "com.noosalt.workbench" &&
    !pkg.provides.includes(CONTRACT_SURFACE_WORKBENCH)
  );
}

export default function App() {
  const api = getNoosalt();
  const env = useNoosaltEnv();
  const locale = useLocale();
  const dict = createMemo(() => getWorkbenchDict(locale()));

  const [viewport, setViewport] = createSignal<CompositorViewportInfo>(defaultViewport());
  const [rawSpaces, setRawSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [workbenchPrefs, setWorkbenchPrefs] = createSignal<WorkbenchPrefsDocument>(
    emptyWorkbenchPrefsDocument(),
  );
  const spaces = createMemo(() => applyPrefsToSpaces(rawSpaces(), workbenchPrefs()));
  const aliasedSpaceHexes = createMemo(() => {
    const set = new Set<string>();
    for (const a of workbenchPrefs().aliases) {
      if (!a.deleted && a.alias) set.add(a.spaceHex);
    }
    return set;
  });
  const [spaceMenuOpen, setSpaceMenuOpen] = createSignal(false);
  const [activeSpaceHex, setActiveSpaceHex] = createSignal<string | null>(null);
  const [spaceAppsByDomain, setSpaceAppsByDomain] = createSignal<
    Record<string, PackageSummary[]>
  >({});
  const [instancesById, setInstancesById] = createSignal<Map<string, InstanceRecord>>(new Map());
  const [workspaces, setWorkspaces] = createSignal<Record<string, SpaceWorkspaceState>>({});
  const [pinnedPane, setPinnedPane] = createSignal<GlobalPinnedPaneState>(createEmptyPinnedPane());

  const [sidebarCollapsed, setSidebarCollapsed] = createSignal(false);
  const [sidebarManualOverride, setSidebarManualOverride] = createSignal<boolean | null>(null);
  const effectiveSidebarCollapsed = createMemo(() => {
    const manual = sidebarManualOverride();
    if (manual !== null) return manual;
    return viewport().width < 960 || sidebarCollapsed();
  });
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
  let pendingActiveWindowInst: InstanceRecord | null | undefined = undefined;
  let commitRaf: number | null = null;
  let persistTimer: number | null = null;
  let prefsWriteQueue: Promise<void> = Promise.resolve();
  let workspaceCanvasEl: HTMLDivElement | undefined;
  let pinnedContainerEl: HTMLElement | undefined;
  const slotElements = new Map<SurfaceId, HTMLDivElement>();
  const pinnedSlotElements = new Map<SurfaceId, HTMLDivElement>();
  let resizeObserver: ResizeObserver | null = null;
  let wasCompact = false;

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
    const seen = new Set<string>();
    const list: PackageSummary[] = [];
    for (const pkg of spaceAppsByDomain()[hex] ?? []) {
      if (!isLaunchableApp(pkg) || seen.has(pkg.appId)) continue;
      seen.add(pkg.appId);
      list.push(pkg);
    }
    return list;
  });

  const activeSpaceInstances = createMemo(() => {
    const hex = activeSpaceHex();
    if (!hex) return [];
    const pinnedSet = new Set(pinnedPane().tabs);
    const list: InstanceRecord[] = [];
    for (const inst of instancesById().values()) {
      if (inst.role !== "window") continue;
      if (compact()) {
        // Compact mode converges active Space instances and cross-space/pinned instances.
        if (
          inst.domainId === hex ||
          inst.domainKind === "home" ||
          pinnedSet.has(inst.surfaceId)
        ) {
          list.push(inst);
        }
      } else if (
        !pinnedSet.has(inst.surfaceId) &&
        (inst.domainId === hex ||
          findLeafContainingSurface(activeWorkspace().root, inst.surfaceId) !== null)
      ) {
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
    const pane = pinnedPane();
    if (pane.open && pane.activeTab) return pane.activeTab;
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
        pinnedPane: pinnedPane(),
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

  function removeSurfaceFromAllWorkspaces(surfaceId: SurfaceId): void {
    setWorkspaces((prev) => {
      let changed = false;
      const next: Record<string, SpaceWorkspaceState> = {};
      for (const [hex, ws] of Object.entries(prev)) {
        const hasInTree = findLeafContainingSurface(ws.root, surfaceId) !== null;
        const hasInNav = ws.navStack.some((e) => e.surfaceId === surfaceId);
        if (hasInTree || hasInNav) {
          next[hex] = closeSurface(ws, surfaceId, compact()).state;
          changed = true;
        } else {
          next[hex] = ws;
        }
      }
      return changed ? next : prev;
    });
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

  function resolvePinnedSlotElement(surfaceId: SurfaceId): HTMLElement | null {
    if (pinnedContainerEl) {
      const found = pinnedContainerEl.querySelector<HTMLElement>(
        `[data-slot-surface-id="${CSS.escape(surfaceId)}"]`,
      );
      if (found) return found;
    }
    return pinnedSlotElements.get(surfaceId) ?? null;
  }

  function collectVisibleSurfaces(): SurfaceFrameSpec[] {
    const specs: SurfaceFrameSpec[] = [];
    const seen = new Set<SurfaceId>();
    const bySurface = instancesBySurface();
    const isOverlayBlocking = quickSwitcherOpen();

    if (compact()) {
      const activeSid = compactActiveSurfaceId();
      if (activeSid) {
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

      const pane = pinnedPane();
      if (pane.open && pane.activeTab && !seen.has(pane.activeTab)) {
        const sid = pane.activeTab;
        const el = resolvePinnedSlotElement(sid);
        const inst = bySurface.get(sid);
        if (el && inst) {
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {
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

    const bySurface = instancesBySurface();
    for (const spec of surfaces) {
      if (!spec.visible) continue;
      const inst = bySurface.get(spec.surfaceId);
      if (inst && inst.lifecycle.state === "Dormant") {
        api.wm.resume(inst.instanceId).catch(() => {});
      }
    }

    const isMenu = quickSwitcherOpen() || spaceMenuOpen();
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

    let resolvedActiveTarget: SurfaceId | "workbench" | "host" | null = null;
    try {
      const ack = await api.compositor.commitFrame(commit);
      resolvedActiveTarget = ack.activeTarget;
      setActiveTarget(ack.activeTarget);
    } catch (err) {
      if (overlaySession) {
        activeOverlaySession = null;
      }
      if (isNoosaltError(err, "StaleFocusGrant") || isNoosaltError(err, "InvalidInput")) {
        const retryCommit: CompositorFrameCommit = {
          ...commit,
          revision: ++frameRevision,
          shellLayer: "bottom",
          focusPolicy: "on_demand",
          overlaySession: null,
          focusIntent: { kind: "preserve" },
        };
        try {
          const ack = await api.compositor.commitFrame(retryCommit);
          resolvedActiveTarget = ack.activeTarget;
          setActiveTarget(ack.activeTarget);
        } catch {
          // Next layout tick will reconcile.
        }
      }
    }

    if (pendingActiveWindowInst !== undefined) {
      const targetInst = pendingActiveWindowInst;
      pendingActiveWindowInst = undefined;
      if (!targetInst) {
        api.wm.setActiveWindow(null).catch(() => {});
      } else if (
        targetInst.lifecycle.state === "Running" &&
        resolvedActiveTarget === targetInst.surfaceId
      ) {
        api.wm
          .setActiveWindow(targetInst.lifecycle.pid, {
            title: targetInst.activeTarget?.name ?? targetInst.name,
          })
          .catch(() => {});
      }
    }
  }

  function flushFrameCommitSoon(): void {
    if (commitRaf !== null) {
      window.cancelAnimationFrame(commitRaf);
      commitRaf = null;
    }
    queueMicrotask(() => {
      void commitCurrentFrame();
    });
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
    } catch {
      // Ignore transient refresh failures.
    }
  }

  async function refreshWorkbenchPrefs(): Promise<void> {
    try {
      const res = await loadAndReconcileWorkbenchPrefs(api.vfs);
      setWorkbenchPrefs(res.doc);
    } catch {
      // Keep cached preferences on transient VFS failure.
    }
  }

  function enqueuePrefsMutation(
    mutator: (current: WorkbenchPrefsDocument) => WorkbenchPrefsDocument,
  ): void {
    setWorkbenchPrefs((prev) => mutator(prev));
    prefsWriteQueue = prefsWriteQueue
      .then(async () => {
        const updated = await mutateWorkbenchPrefsDocument(api.vfs, mutator);
        setWorkbenchPrefs((prev) => mergeWorkbenchPrefsDocuments([prev, updated]));
      })
      .catch(() => {
        void refreshWorkbenchPrefs();
      });
  }

  function handleMoveSpace(spaceHex: string, delta: -1 | 1): void {
    const nextOrder = moveSpaceInOrder(spaces(), spaceHex, delta);
    enqueuePrefsMutation((cur) => setSpaceOrderInPrefs(cur, nextOrder));
  }

  function handleSetSpaceAlias(spaceHex: string, alias: string | null): void {
    enqueuePrefsMutation((cur) => setSpaceAliasInPrefs(cur, spaceHex, alias));
  }

  async function refreshSpaces(): Promise<void> {
    try {
      const list = await api.spaces.list();
      setRawSpaces(list);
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

  function targetSpaceHexForInstance(inst: InstanceRecord): string | null {
    if (inst.domainKind === "space") return inst.domainId;
    return activeSpaceHex() ?? inst.domainId ?? spaces()[0]?.spaceHex ?? null;
  }

  function syncActiveWindow(inst: InstanceRecord | null): void {
    pendingActiveWindowInst = inst;
  }

  function applyInstanceUpsert(
    inst: InstanceRecord,
    grantId?: string | null,
    controlEpoch?: number | null,
    opts?: { forceSplit?: boolean; pin?: boolean },
  ): void {
    setInstancesById((prev) => {
      const next = new Map(prev);
      next.set(inst.instanceId, inst);
      return next;
    });
    if (inst.role !== "window") return;
    syncActiveWindow(inst);

    if (!compact() && (opts?.pin || isSurfacePinned(pinnedPane(), inst.surfaceId))) {
      removeSurfaceFromAllWorkspaces(inst.surfaceId);
      setPinnedPane((prev) => pinSurfaceToPane(prev, inst.surfaceId));
      schedulePersist();
    } else {
      const destHex = targetSpaceHexForInstance(inst);
      if (destHex) {
        const canvasRect = liveCanvasRect();
        updateWorkspace(destHex, (ws) => {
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
        if (inst.domainKind === "space" && destHex !== activeSpaceHex()) {
          setActiveSpaceHex(destHex);
        }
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
    setInstancesById((prev) => {
      const next = new Map(prev);
      next.delete(instanceId);
      return next;
    });
    if (isSurfacePinned(pinnedPane(), surfaceId)) {
      setPinnedPane((prev) => unpinSurfaceFromPane(prev, surfaceId));
    }
    removeSurfaceFromAllWorkspaces(surfaceId);
    schedulePersist();
    scheduleFrameCommit();
  }

  function handleWmEvent(ev: InstanceWmEvent): void {
    if (ev.kind === "session_reset") {
      wmSeqWatermark = ev.snapshot.wmSeq;
      const map = new Map<string, InstanceRecord>();
      const liveSurfaces = new Set<SurfaceId>();
      for (const inst of ev.snapshot.instances) {
        map.set(inst.instanceId, inst);
        liveSurfaces.add(inst.surfaceId);
      }
      setInstancesById(map);
      setPinnedPane((prev) => prunePinnedPane(prev, liveSurfaces));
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
      if (!inst) return;
      if (!compact() && isSurfacePinned(pinnedPane(), ev.surfaceId)) {
        setPinnedPane((prev) => focusPinnedSurface(prev, ev.surfaceId));
      } else {
        const destHex =
          inst.domainKind === "space"
            ? ev.domainId
            : activeSpaceHex() ?? ev.domainId;
        updateWorkspace(destHex, (ws) => {
          const srcLeaf =
            ev.origin.kind === "derived_open"
              ? findLeafContainingSurface(ws.root, ev.origin.sourceSurfaceId)
              : null;
          return planOpen(
            ws,
            srcLeaf?.id ?? null,
            ev.surfaceId,
            liveCanvasRect(),
            compact(),
            ws.activeNavEntryId ?? undefined,
          );
        });
        if (inst.domainKind === "space" && destHex !== activeSpaceHex()) {
          setActiveSpaceHex(destHex);
        }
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

  function handleCompositorEvent(ev: CompositorEvent): void {
    if (ev.kind === "viewport_changed") {
      setViewport(ev.viewport);
      scheduleFrameCommit();
    } else if (ev.kind === "seat_focus_changed") {
      setActiveTarget(ev.activeTarget);
      if (
        ev.activeTarget === "workbench" &&
        (spaceMenuOpen() || quickSwitcherOpen()) &&
        !activeOverlaySession
      ) {
        scheduleFrameCommit();
      }
    } else if (ev.kind === "surface_interacted") {
      const inst = instancesBySurface().get(ev.surfaceId) ?? null;
      if (!compact() && isSurfacePinned(pinnedPane(), ev.surfaceId)) {
        setPinnedPane((prev) => focusPinnedSurface(prev, ev.surfaceId));
      } else {
        const destHex = inst ? targetSpaceHexForInstance(inst) : activeSpaceHex();
        if (destHex) {
          updateWorkspace(destHex, (ws) => focusSurface(ws, ev.surfaceId));
        }
      }
      if (inst) syncActiveWindow(inst);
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
      setSpaceMenuOpen(false);
      setDragActive(false);
      scheduleFrameCommit();
    } else if (ev.kind === "shortcut_triggered") {
      if (ev.shortcutId === "quick-switcher") {
        setSpaceMenuOpen(false);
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
      if (quickSwitcherOpen() || spaceMenuOpen()) {
        setQuickSwitcherOpen(false);
        setSpaceMenuOpen(false);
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

  async function handleLaunchApp(
    appId: string,
    opts?: { split?: boolean; pin?: boolean },
  ): Promise<void> {
    const hex = activeSpaceHex();
    if (!hex) return;
    if (!opts?.split && !opts?.pin) {
      const existing = activeSpaceInstances().find((inst) => inst.appId === appId);
      if (existing) {
        handleFocusSurface(existing.surfaceId);
        return;
      }
    }
    try {
      const res = await api.wm.launch({ appId, domainHex: hex, focus: true });
      applyInstanceUpsert(res.instance, res.grantId, res.controlEpoch, {
        forceSplit: Boolean(opts?.split),
        pin: Boolean(opts?.pin),
      });
    } catch {
      // Host surfaces any authorization/error UI.
    }
  }

  function findWorkspaceContainingSurface(surfaceId: SurfaceId): string | null {
    for (const [hex, ws] of Object.entries(workspaces())) {
      if (findLeafContainingSurface(ws.root, surfaceId) !== null) {
        return hex;
      }
    }
    return null;
  }

  function handleFocusSurface(surfaceId: SurfaceId): void {
    const inst = instancesBySurface().get(surfaceId);
    if (!inst) return;
    pendingFocusIntent = {
      kind: "activate",
      target: surfaceId,
      grantId: "",
      controlEpoch: viewport().controlEpoch,
    };
    syncActiveWindow(inst);
    if (!compact() && isSurfacePinned(pinnedPane(), surfaceId)) {
      setPinnedPane((prev) => focusPinnedSurface(prev, surfaceId));
      schedulePersist();
      flushFrameCommitSoon();
      return;
    }
    const existingHex = findWorkspaceContainingSurface(surfaceId);
    const destHex =
      inst.domainKind === "space"
        ? inst.domainId
        : existingHex ?? targetSpaceHexForInstance(inst);
    if (!destHex) return;
    if (destHex !== activeSpaceHex()) {
      setActiveSpaceHex(destHex);
    }
    updateWorkspace(destHex, (ws) =>
      findLeafContainingSurface(ws.root, surfaceId)
        ? focusSurface(ws, surfaceId)
        : openInActiveLeaf(ws, surfaceId),
    );
    flushFrameCommitSoon();
  }

  function handlePinSurface(surfaceId: SurfaceId): void {
    if (compact()) return;
    removeSurfaceFromAllWorkspaces(surfaceId);
    setPinnedPane((prev) => pinSurfaceToPane(prev, surfaceId));
    schedulePersist();
    scheduleFrameCommit();
  }

  function handleUnpinSurface(surfaceId: SurfaceId): void {
    const inst = instancesBySurface().get(surfaceId);
    setPinnedPane((prev) => unpinSurfaceFromPane(prev, surfaceId));
    if (inst) {
      const destHex = targetSpaceHexForInstance(inst);
      if (destHex) {
        if (inst.domainKind === "space" && destHex !== activeSpaceHex()) {
          setActiveSpaceHex(destHex);
        }
        updateWorkspace(destHex, (ws) => openInActiveLeaf(ws, surfaceId));
      }
    }
    schedulePersist();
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

  createEffect(() => {
    const canHandle =
      quickSwitcherOpen() ||
      spaceMenuOpen() ||
      (compact() && activeWorkspace().activeNavEntryId !== null);
    api.compositor.setCanHandleBack(canHandle).catch(() => {});
  });

  createEffect(() => {
    const nowCompact = compact();
    if (nowCompact && spaceMenuOpen()) {
      setSpaceMenuOpen(false);
    }
    if (wasCompact && !nowCompact) {
      // Strip any pinned surfaces that were visited in compact navStack so desktop never duplicates them.
      for (const pinnedSid of pinnedPane().tabs) {
        removeSurfaceFromAllWorkspaces(pinnedSid);
      }
    }
    wasCompact = nowCompact;
    void activeSpaceHex();
    void pinnedPane();
    void sidebarCollapsed();
    void effectiveSidebarCollapsed();
    void quickSwitcherOpen();
    void spaceMenuOpen();
    scheduleFrameCommit();
  });

  onMount(async () => {
    const offWm = api.wm.subscribe(handleWmEvent);
    const offComp = api.compositor.subscribe(handleCompositorEvent);
    const offSpaces = api.spaces.subscribe((next) => {
      setRawSpaces(next);
      if (!activeSpaceHex() && next.length > 0) {
        const personal = next.find((s) => s.isPersonal) ?? next[0]!;
        setActiveSpaceHex(personal.spaceHex);
        void refreshPackagesForSpace(personal.spaceHex);
      }
      void refreshWorkbenchPrefs();
    });
    const offSpaceChange = api.onSpaceChange(() => {
      void refreshWorkbenchPrefs();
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
      offSpaceChange();
      offPkgs();
      window.removeEventListener("keydown", onKeyDown);
      resizeObserver?.disconnect();
      if (commitRaf !== null) window.cancelAnimationFrame(commitRaf);
      if (persistTimer !== null) window.clearTimeout(persistTimer);
    });

    await api.ready();

    try {
      const raw = await api.vfs.readText(LAYOUT_STORE_PATH);
      const parsed = JSON.parse(raw) as Partial<PersistedWorkbenchLayout>;
      if (parsed && typeof parsed === "object") {
        if (typeof parsed.sidebarCollapsed === "boolean") {
          setSidebarCollapsed(parsed.sidebarCollapsed);
        }
        if (parsed.pinnedPane && typeof parsed.pinnedPane === "object") {
          setPinnedPane({
            open: Boolean(parsed.pinnedPane.open),
            widthPx: clampPinnedPaneWidth(
              Number(parsed.pinnedPane.widthPx ?? 360),
              viewport().width,
            ),
            tabs: Array.isArray(parsed.pinnedPane.tabs)
              ? parsed.pinnedPane.tabs.filter((x): x is string => typeof x === "string")
              : [],
            activeTab:
              typeof parsed.pinnedPane.activeTab === "string"
                ? parsed.pinnedPane.activeTab
                : null,
          });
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
    await refreshWorkbenchPrefs();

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
      setPinnedPane((prev) => prunePinnedPane(prev, liveSurfaceIds));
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
            if (!liveSurfaceIds.has(sid) || isSurfacePinned(pinnedPane(), sid)) {
              cleaned = closeSurface(cleaned, sid, compact()).state;
            }
          }
          next[hex] = cleaned;
        }
        return next;
      });
      for (const inst of snap.instances) {
        if (inst.role !== "window") continue;
        if (isSurfacePinned(pinnedPane(), inst.surfaceId)) continue;
        const destHex = targetSpaceHexForInstance(inst);
        if (!destHex) continue;
        updateWorkspace(destHex, (ws) =>
          findLeafContainingSurface(ws.root, inst.surfaceId)
            ? ws
            : openInActiveLeaf(ws, inst.surfaceId),
        );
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
          aliasedSpaceHexes={aliasedSpaceHexes()}
          menuOpen={spaceMenuOpen()}
          onSelectSpace={handleSelectSpace}
          onMoveSpace={handleMoveSpace}
          onSetSpaceAlias={handleSetSpaceAlias}
          onMenuOpenChange={(open) => {
            if (open) setQuickSwitcherOpen(false);
            setSpaceMenuOpen(open);
            scheduleFrameCommit();
          }}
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
            onSelectSpace={handleSelectSpace}
            onLaunchApp={(appId) => void handleLaunchApp(appId)}
            onFocusInstance={(inst) => handleFocusSurface(inst.surfaceId)}
            onCloseInstance={(id) => void handleCloseInstance(id)}
            onOpenQuickSwitcher={() => setQuickSwitcherOpen(true)}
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
          pinnedCount={pinnedPane().tabs.length}
          pinnedOpen={pinnedPane().open}
          onToggleSidebar={() => {
            const next = !effectiveSidebarCollapsed();
            setSidebarManualOverride(next);
            setSidebarCollapsed(next);
            schedulePersist();
          }}
          onLaunchApp={(appId, opts) => void handleLaunchApp(appId, opts)}
          onFocusSurface={handleFocusSurface}
          onPinSurface={handlePinSurface}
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
          onTogglePinnedPane={() => {
            setPinnedPane((prev) => ({
              ...prev,
              open: prev.tabs.length > 0 ? !prev.open : false,
            }));
            schedulePersist();
            scheduleFrameCommit();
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

      <Show when={!compact()}>
        <PinnedPane
          dict={dict()}
          pane={pinnedPane()}
          viewportWidth={viewport().width}
          instancesBySurface={instancesBySurface()}
          activeSurfaceId={activeSurfaceId()}
          onSelectTab={(sid) => {
            const inst = instancesBySurface().get(sid) ?? null;
            pendingFocusIntent = {
              kind: "activate",
              target: sid,
              grantId: "",
              controlEpoch: viewport().controlEpoch,
            };
            if (inst) syncActiveWindow(inst);
            setPinnedPane((prev) => focusPinnedSurface(prev, sid));
            schedulePersist();
            flushFrameCommitSoon();
          }}
          onUnpinSurface={handleUnpinSurface}
          onCloseSurface={(sid) => void handleCloseSurface(sid)}
          onCollapsePane={() => {
            setPinnedPane((prev) => ({ ...prev, open: false }));
            schedulePersist();
            scheduleFrameCommit();
          }}
          onResizeWidth={(widthPx) => {
            setPinnedPane((prev) => ({ ...prev, widthPx }));
            schedulePersist();
            scheduleFrameCommit();
          }}
          onDragSessionChange={(active) => {
            setDragActive(active);
            scheduleFrameCommit();
          }}
          onContainerRef={(el) => {
            pinnedContainerEl = el;
            scheduleFrameCommit();
          }}
          onSlotRef={(sid, el) => {
            if (el) {
              pinnedSlotElements.set(sid, el);
            } else {
              pinnedSlotElements.delete(sid);
            }
            scheduleFrameCommit();
          }}
        />
      </Show>

      <QuickSwitcher
        open={quickSwitcherOpen()}
        dict={dict()}
        spaces={spaces()}
        apps={activeSpaceApps()}
        instances={Array.from(instancesById().values()).filter((i) => i.role === "window")}
        onSelectSpace={handleSelectSpace}
        onLaunchApp={(appId) => void handleLaunchApp(appId)}
        onFocusInstance={(inst) => handleFocusSurface(inst.surfaceId)}
        onClose={() => setQuickSwitcherOpen(false)}
      />
    </div>
  );
}
