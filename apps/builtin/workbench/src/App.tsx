import { Show, batch, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  CONTRACT_HOST_BACKDROP,
  CONTRACT_SURFACE_WM,
  SLOT_WORKBENCH_BACKDROP,
  SpaceKernelError,
  createAvatarLoader,
  getSpaceKernel,
  isNotFoundFsError,
  isSpaceKernelError,
  isVersionTooNewError,
  memberAvatarPath,
  resolveHostAssetMedia,
  resolveLocalizedText,
  type CompositorEvent,
  type CompositorFrameCommit,
  type CompositorViewportInfo,
  type FocusIntent,
  type HostSecurityAction,
  type HostWallpaperFit,
  type InstanceRecord,
  type InstanceWmEvent,
  type OverlaySession,
  type PackageSummary,
  type ResolvedHostAssetMedia,
  type SelfProfileInfo,
  type SpaceStatusSummary,
  type SurfaceFrameSpec,
  type SurfaceTransitionSpec,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelEnv } from "@spacekernel/sdk-solid";
import { NsButton, NsDialog } from "@spacekernel/ui";
import { AppDock } from "./components/AppDock";
import { AppDrawer } from "./components/AppDrawer";
import { PinnedPane } from "./components/PinnedPane";
import { QuickSwitcher } from "./components/QuickSwitcher";
import { WallpaperLayer } from "./components/WallpaperLayer";
import {
  WorkspaceCanvas,
  type ChromeFlightPhase,
  type DragPreviewTarget,
} from "./components/WorkspaceCanvas";
import { playChromeTransition } from "./layout/chromeProjection";
import {
  planCloseTransition,
  planOpenTransition,
  planRelayoutTransition,
} from "./layout/motionPolicy";
import {
  DROP_PLACEHOLDER_SURFACE_ID,
  closeSurface,
  compactPopBack,
  createEmptySpaceState,
  findLeafContainingSurface,
  focusSurface,
  moveSurfaceToDropZone,
  openInActiveLeaf,
  planOpen,
  previewMoveSurfaceToDropZone,
  projectDesktopLayout,
  setSplitRatio,
} from "./layout/bspTree";
import { resolveInstanceTitle } from "./layout/instanceTitle";
import {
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
  dockPinKey,
  emptyWorkbenchPrefsDocument,
  loadAndReconcileWorkbenchPrefs,
  mergeWorkbenchPrefsDocuments,
  moveDockPinInPrefs,
  moveSpaceInOrder,
  mutateWorkbenchPrefsDocument,
  pinToDockInPrefs,
  resolveEffectiveDockPins,
  setSpaceAliasInPrefs,
  setSpaceOrderInPrefs,
  unpinFromDockInPrefs,
  type DockPinSpec,
  type WorkbenchPrefsDocument,
} from "./storage/workbenchPrefs";
import {
  buildPersistedSession,
  collectReferencedSurfaceIds,
  findReusableWindowInstance,
  groupInstalledPackagesByDomain,
  parsePersistedSessionEnvelope,
  remapPersistedSession,
  resolveRestoredWindowDomainHex,
  serializePersistedSession,
  type PersistedWorkbenchSession,
} from "./storage/workbenchSession";

const LAYOUT_STORE_PATH = "/var/workbench-layout.json";
const GLOBAL_WORKSPACE_ID = "global";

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
  if (pkg.provides.includes(CONTRACT_SURFACE_WM)) return false;
  if (Array.isArray(pkg.units) && pkg.units.length > 0) {
    return pkg.units.some((u) => u.kind === "Surface");
  }
  return true;
}

export default function App() {
  const api = getSpaceKernel();
  const env = useSpaceKernelEnv();
  const locale = useLocale();
  const dict = createMemo(() => getWorkbenchDict(locale()));

  const [viewport, setViewport] = createSignal<CompositorViewportInfo>(defaultViewport());
  const [rawSpaces, setRawSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [workbenchPrefs, setWorkbenchPrefs] = createSignal<WorkbenchPrefsDocument>(
    emptyWorkbenchPrefsDocument(),
  );
  const spaces = createMemo(() => applyPrefsToSpaces(rawSpaces(), workbenchPrefs()));
  const spacesByHex = createMemo(() => {
    const map = new Map<string, SpaceStatusSummary>();
    for (const s of spaces()) map.set(s.spaceHex.toLowerCase(), s);
    return map;
  });
  const aliasedSpaceHexes = createMemo(() => {
    const set = new Set<string>();
    for (const a of workbenchPrefs().aliases) {
      if (!a.deleted && a.alias) set.add(a.spaceHex);
    }
    return set;
  });
  const [spaceAppsByDomain, setSpaceAppsByDomain] = createSignal<
    Record<string, PackageSummary[]>
  >({});
  const defaultDockPins = createMemo<DockPinSpec[]>(() => {
    const seen = new Set<string>();
    const out: DockPinSpec[] = [];
    const byDomain = spaceAppsByDomain();
    const order = [
      ...(spaces().find((s) => s.isPersonal)?.spaceHex
        ? [spaces().find((s) => s.isPersonal)!.spaceHex]
        : []),
      ...Object.keys(byDomain),
    ];
    for (const hex of order) {
      for (const pkg of byDomain[hex] ?? []) {
        if (!isLaunchableApp(pkg) || seen.has(pkg.appId)) continue;
        seen.add(pkg.appId);
        out.push({ appId: pkg.appId, spaceHex: null });
      }
    }
    return out;
  });
  const effectiveDockPins = createMemo(() =>
    resolveEffectiveDockPins(workbenchPrefs(), defaultDockPins()),
  );
  const [instancesById, setInstancesById] = createSignal<Map<string, InstanceRecord>>(new Map());
  const [workspace, setWorkspace] = createSignal<SpaceWorkspaceState>(
    createEmptySpaceState(GLOBAL_WORKSPACE_ID),
  );
  const [pinnedPane, setPinnedPane] = createSignal<GlobalPinnedPaneState>(createEmptyPinnedPane());

  const [appDrawerOpen, setAppDrawerOpen] = createSignal(false);
  const [dockMenuOpen, setDockMenuOpen] = createSignal(false);
  const [quickSwitcherOpen, setQuickSwitcherOpen] = createSignal(false);
  const [pendingDirtyClose, setPendingDirtyClose] = createSignal<{
    instanceId: string;
    surfaceId: SurfaceId;
    title: string;
  } | null>(null);
  const [dragActive, setDragActive] = createSignal(false);
  const [dragPreview, setDragPreview] = createSignal<DragPreviewTarget | null>(null);
  const [activeTarget, setActiveTarget] = createSignal<SurfaceId | "wm" | "host" | null>(
    "wm",
  );
  const [netRect, setNetRect] = createSignal<Rect>({ x: 0, y: 0, width: 1024, height: 720 });
  const [wallpaperMedia, setWallpaperMedia] = createSignal<ResolvedHostAssetMedia | null>(null);
  const [wallpaperRefreshTick, setWallpaperRefreshTick] = createSignal(0);
  const [selfProfile, setSelfProfile] = createSignal<SelfProfileInfo | null>(null);
  const [selfAvatarUrl, setSelfAvatarUrl] = createSignal<string | null>(null);
  const [visibleSurfaceRects, setVisibleSurfaceRects] = createSignal<Rect[]>([]);
  const [chromeFlightBySurface, setChromeFlightBySurface] = createSignal<
    Map<SurfaceId, ChromeFlightPhase>
  >(new Map());
  const [sdkReady, setSdkReady] = createSignal(false);

  const avatarLoader = createAvatarLoader(api);
  let profileRefreshSeq = 0;
  let wallpaperAbort: AbortController | null = null;
  let wallpaperLoadSeq = 0;
  let loadedWallpaperRevision: number | null = null;

  async function refreshSelfProfile(): Promise<void> {
    const seq = ++profileRefreshSeq;
    try {
      const profile = await api.members.getSelfProfile();
      if (seq !== profileRefreshSeq) return;
      setSelfProfile(profile);
      const avatar = profile.defaultAvatar;
      if (!avatar) {
        setSelfAvatarUrl(null);
        return;
      }
      const pHex = personalSpaceHex();
      if (!pHex) {
        setSelfAvatarUrl(null);
        return;
      }
      const url = await avatarLoader.load({
        path: memberAvatarPath(pHex, avatar.fileName),
        avatar,
        expectedUserHex: env().userHex ?? null,
      });
      if (seq !== profileRefreshSeq) return;
      setSelfAvatarUrl(url);
    } catch {
      // Keep existing dock profile fallback on transient failure.
    }
  }

  let wmSeqWatermark = 0;
  let frameRevision = 0;
  let overlaySeq = 0;
  let activeOverlaySession: OverlaySession | null = null;
  let pendingOverlayGrantId: string | null = null;
  let pendingFocusIntent: FocusIntent = { kind: "preserve" };
  let pendingActiveWindowInst: InstanceRecord | null | undefined = undefined;
  let commitRaf: number | null = null;
  let persistTimer: number | null = null;
  let restoringSession = false;
  let prefsWriteQueue: Promise<void> = Promise.resolve();
  let workspaceCanvasEl: HTMLDivElement | undefined;
  let pinnedContainerEl: HTMLElement | undefined;
  const slotElements = new Map<SurfaceId, HTMLDivElement>();
  const pinnedSlotElements = new Map<SurfaceId, HTMLDivElement>();
  const pendingOriginRects = new Map<SurfaceId, Rect>();
  const lastOriginRectBySurface = new Map<SurfaceId, Rect>();
  const lastVisibleRectBySurface = new Map<SurfaceId, Rect>();
  const activeChromeAnims = new Map<SurfaceId, Animation>();
  let prevVisibleSurfaces = new Set<SurfaceId>();
  let pendingLaunchOrigin: {
    appId: string;
    spaceHex: string | null;
    rect: Rect;
    atMs: number;
  } | null = null;
  let resizeObserver: ResizeObserver | null = null;
  let wasCompact = false;

  function lookupMobileHomeOriginRect(inst: InstanceRecord | null | undefined): Rect | undefined {
    if (!inst || typeof document === "undefined") return undefined;
    const tile = document.querySelector<HTMLElement>(
      `[data-testid="mobile-app-home"] [data-app-id="${CSS.escape(inst.appId)}"]`,
    );
    const el = tile?.querySelector("[data-origin-icon]") ?? tile;
    if (!el) return undefined;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return undefined;
    return {
      x: Math.round(r.left),
      y: Math.round(r.top),
      width: Math.round(r.width),
      height: Math.round(r.height),
    };
  }

  function lookupDockOriginRect(inst: InstanceRecord | null | undefined): Rect | undefined {
    if (!inst || typeof document === "undefined") return undefined;
    const bySurface = document.querySelector<HTMLElement>(
      `[data-dock-surface-id="${CSS.escape(inst.surfaceId)}"]`,
    );
    const pinKey = dockPinKey({
      appId: inst.appId,
      spaceHex: null,
    });
    const el =
      bySurface ??
      document.querySelector<HTMLElement>(`[data-dock-pin-key="${CSS.escape(pinKey)}"]`);
    if (!el) return undefined;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return undefined;
    return {
      x: Math.round(r.left),
      y: Math.round(r.top),
      width: Math.round(r.width),
      height: Math.round(r.height),
    };
  }

  const compact = createMemo(
    () => viewport().formFactor === "mobile" || Boolean(env().compactHost),
  );

  const personalSpaceHex = createMemo(
    () =>
      env().personalSpaceHex?.trim().toLowerCase() ||
      spaces().find((s) => s.isPersonal)?.spaceHex ||
      spaces()[0]?.spaceHex ||
      null,
  );

  const instancesBySurface = createMemo(() => {
    const map = new Map<SurfaceId, InstanceRecord>();
    for (const inst of instancesById().values()) {
      map.set(inst.surfaceId, inst);
    }
    return map;
  });

  const windowInstances = createMemo(() =>
    Array.from(instancesById().values()).filter((inst) => inst.role === "window"),
  );

  const globalApps = createMemo(() => {
    const seen = new Set<string>();
    const out: PackageSummary[] = [];
    const byDomain = spaceAppsByDomain();
    const order = [
      ...(personalSpaceHex() ? [personalSpaceHex()!] : []),
      ...Object.keys(byDomain),
    ];
    for (const hex of order) {
      for (const pkg of byDomain[hex] ?? []) {
        if (!isLaunchableApp(pkg) || seen.has(pkg.appId)) continue;
        seen.add(pkg.appId);
        out.push(pkg);
      }
    }
    return out;
  });

  const compactActiveSurfaceId = createMemo<SurfaceId | null>(() => {
    const ws = workspace();
    if (!ws.activeNavEntryId) return null;
    const entry = ws.navStack.find((e) => e.entryId === ws.activeNavEntryId);
    return entry?.surfaceId ?? null;
  });

  const activeSurfaceId = createMemo<SurfaceId | null>(() => {
    if (compact()) return compactActiveSurfaceId();
    const target = activeTarget();
    if (target && target !== "wm" && target !== "host") {
      return target;
    }
    const ws = workspace();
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

  const displayWorkspace = createMemo<SpaceWorkspaceState>(() => {
    const base = workspace();
    const dp = dragPreview();
    if (!dp || compact()) return base;
    return (
      previewMoveSurfaceToDropZone(
        base,
        dp.surfaceId,
        dp.targetLeafId,
        dp.zone,
        netRect(),
      ) ?? base
    );
  });

  let sessionUnknownFields: Record<string, unknown> = {};
  let sessionWriteBlocked = false;

  function persistSessionNow(): void {
    if (restoringSession || sessionWriteBlocked) return;
    if (persistTimer !== null) {
      window.clearTimeout(persistTimer);
      persistTimer = null;
    }
    const payload = buildPersistedSession(
      workspace(),
      pinnedPane(),
      instancesBySurface(),
      activeSurfaceId(),
    );
    api.fs
      .writeText(
        LAYOUT_STORE_PATH,
        serializePersistedSession(payload, sessionUnknownFields),
      )
      .catch(() => {});
  }

  function schedulePersist(): void {
    if (restoringSession) return;
    if (persistTimer !== null) {
      window.clearTimeout(persistTimer);
    }
    persistTimer = window.setTimeout(() => {
      persistTimer = null;
      persistSessionNow();
    }, 250);
  }

  function updateWorkspace(
    updater: (cur: SpaceWorkspaceState) => SpaceWorkspaceState,
  ): void {
    setWorkspace((prev) => {
      const next = updater(prev);
      return next === prev ? prev : next;
    });
    schedulePersist();
    scheduleFrameCommit();
  }

  function removeSurfaceFromWorkspace(surfaceId: SurfaceId): void {
    setWorkspace((prev) => {
      const hasInTree = findLeafContainingSurface(prev.root, surfaceId) !== null;
      const hasInNav = prev.navStack.some((e) => e.surfaceId === surfaceId);
      if (!hasInTree && !hasInNav) return prev;
      return closeSurface(prev, surfaceId, compact()).state;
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
    const isOverlayBlocking =
      quickSwitcherOpen() || appDrawerOpen() || pendingDirtyClose() !== null;
    const vp = viewport();
    const relayoutTransition = planRelayoutTransition(dragActive());

    const pushVisibleSurface = (
      sid: SurfaceId,
      rect: Rect,
      visible: boolean,
      zOrder: number,
    ) => {
      seen.add(sid);
      const originRect = pendingOriginRects.get(sid);
      const isOpening = visible && !prevVisibleSurfaces.has(sid);
      const isClosing = !visible && prevVisibleSurfaces.has(sid);
      const enterTransition = isOpening
        ? planOpenTransition(originRect, rect, vp, { restoring: restoringSession })
        : undefined;
      const exitTransition = isClosing
        ? planCloseTransition(
            originRect ?? lastOriginRectBySurface.get(sid),
            lastVisibleRectBySurface.get(sid) ?? rect,
            vp,
          )
        : undefined;
      specs.push({
        surfaceId: sid,
        rect,
        visible,
        zOrder,
        ...(enterTransition ? { enterTransition } : {}),
        ...(exitTransition ? { exitTransition } : {}),
        ...(visible ? { relayoutTransition } : {}),
      });
    };

    if (compact()) {
      const activeSid = compactActiveSurfaceId();
      if (activeSid) {
        const el = resolveSlotElement(activeSid);
        if (el) {
          const r = el.getBoundingClientRect();
          const inst = bySurface.get(activeSid);
          if (inst && r.width > 0 && r.height > 0) {
            pushVisibleSurface(
              activeSid,
              {
                x: Math.round(r.left),
                y: Math.round(r.top),
                width: Math.round(r.width),
                height: Math.round(r.height),
              },
              !isOverlayBlocking,
              10,
            );
          }
        }
      }
    } else {
      const ws = displayWorkspace();
      const proj = projectDesktopLayout(ws, netRect());
      let z = 10;
      for (const item of proj.visibleLeaves) {
        const sid = item.leaf.activeTab;
        if (sid === DROP_PLACEHOLDER_SURFACE_ID) continue;
        const el = resolveSlotElement(sid);
        if (!el) continue;
        const r = el.getBoundingClientRect();
        const inst = bySurface.get(sid);
        if (inst && r.width > 0 && r.height > 0) {
          pushVisibleSurface(
            sid,
            {
              x: Math.round(r.left),
              y: Math.round(r.top),
              width: Math.round(r.width),
              height: Math.round(r.height),
            },
            true,
            z++,
          );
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
            pushVisibleSurface(
              sid,
              {
                x: Math.round(r.left),
                y: Math.round(r.top),
                width: Math.round(r.width),
                height: Math.round(r.height),
              },
              true,
              z++,
            );
          }
        }
      }
    }

    for (const inst of instancesById().values()) {
      if (inst.role !== "window" || seen.has(inst.surfaceId)) continue;
      const originRect = pendingOriginRects.get(inst.surfaceId);
      const exitTransition = prevVisibleSurfaces.has(inst.surfaceId)
        ? planCloseTransition(
            originRect ?? lastOriginRectBySurface.get(inst.surfaceId),
            lastVisibleRectBySurface.get(inst.surfaceId),
            vp,
          )
        : undefined;
      specs.push({
        surfaceId: inst.surfaceId,
        rect: { x: 0, y: 0, width: 0, height: 0 },
        visible: false,
        zOrder: 0,
        ...(exitTransition ? { exitTransition } : {}),
      });
    }

    for (const [sid, originRect] of pendingOriginRects.entries()) {
      if (seen.has(sid) || specs.some((s) => s.surfaceId === sid)) continue;
      const exitTransition = prevVisibleSurfaces.has(sid)
        ? planCloseTransition(originRect, lastVisibleRectBySurface.get(sid), vp)
        : undefined;
      specs.push({
        surfaceId: sid,
        rect: { x: 0, y: 0, width: 0, height: 0 },
        visible: false,
        zOrder: 0,
        ...(exitTransition ? { exitTransition } : {}),
      });
    }

    return specs;
  }

  async function commitCurrentFrame(): Promise<void> {
    measureCanvasRect();
    const surfaces = collectVisibleSurfaces();
    for (const spec of surfaces) {
      const origin = pendingOriginRects.get(spec.surfaceId);
      if (origin) {
        if (spec.visible) {
          lastOriginRectBySurface.set(spec.surfaceId, origin);
        }
        pendingOriginRects.delete(spec.surfaceId);
      }
    }

    const bySurface = instancesBySurface();
    for (const spec of surfaces) {
      if (!spec.visible) continue;
      const inst = bySurface.get(spec.surfaceId);
      if (inst && inst.lifecycle.state === "Dormant") {
        api.wm.resume(inst.instanceId).catch(() => {});
      }
    }

    const isMenu =
      quickSwitcherOpen() ||
      appDrawerOpen() ||
      dockMenuOpen() ||
      pendingDirtyClose() !== null;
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
    const nextVisibleRects = surfaces
      .filter((s) => s.visible && s.rect.width > 0 && s.rect.height > 0)
      .map((s) => s.rect);
    const flightSnapshot = chromeFlightBySurface();
    const pendingChromeLaunches: Array<{
      surfaceId: SurfaceId;
      rect: Rect;
      transition: SurfaceTransitionSpec | undefined;
    }> = [];
    for (const spec of surfaces) {
      if (!spec.visible || spec.rect.width <= 0 || spec.rect.height <= 0) continue;
      if (prevVisibleSurfaces.has(spec.surfaceId)) continue;
      if (flightSnapshot.get(spec.surfaceId) !== "pending") continue;
      pendingChromeLaunches.push({
        surfaceId: spec.surfaceId,
        rect: spec.rect,
        transition: spec.enterTransition,
      });
    }
    const nextPrevVisible = new Set<SurfaceId>();
    for (const s of surfaces) {
      if (s.visible && s.rect.width > 0 && s.rect.height > 0) {
        nextPrevVisible.add(s.surfaceId);
        lastVisibleRectBySurface.set(s.surfaceId, s.rect);
      } else {
        lastVisibleRectBySurface.delete(s.surfaceId);
      }
    }
    prevVisibleSurfaces = nextPrevVisible;
    setVisibleSurfaceRects(nextVisibleRects);

    let resolvedActiveTarget: SurfaceId | "wm" | "host" | null = null;
    const commitSentAt = performance.now();
    try {
      const ack = await api.compositor.commitFrame(commit);
      const halfRttMs = Math.max(0, Math.min(40, (performance.now() - commitSentAt) * 0.5));
      for (const item of pendingChromeLaunches) {
        launchSurfaceChromeFlight(item.surfaceId, item.rect, item.transition, halfRttMs);
      }
      resolvedActiveTarget = ack.activeTarget;
      setActiveTarget(ack.activeTarget);
    } catch (err) {
      for (const item of pendingChromeLaunches) {
        clearSurfaceChromeFlight(item.surfaceId);
      }
      if (overlaySession) {
        activeOverlaySession = null;
      }
      if (isSpaceKernelError(err, "StaleFocusGrant") || isSpaceKernelError(err, "InvalidInput")) {
        if (overlaySession) {
          setQuickSwitcherOpen(false);
          setAppDrawerOpen(false);
          setDockMenuOpen(false);
          setDragActive(false);
        }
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
            title: resolveInstanceTitle(targetInst, locale()),
            ...(targetInst.windowSubtitle
              ? { subtitle: targetInst.windowSubtitle }
              : {}),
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

  async function refreshPackagesForSpaces(targetSpaces: readonly SpaceStatusSummary[]): Promise<void> {
    try {
      const list = await api.pkg.listInstalled();
      const key = personalSpaceHex() ?? targetSpaces[0]?.spaceHex ?? "global";
      setSpaceAppsByDomain(groupInstalledPackagesByDomain(list, key));
    } catch {
      // Keep existing installed package list on transient RPC failure.
    }
  }

  async function refreshWorkbenchPrefs(): Promise<void> {
    const pHex = personalSpaceHex();
    if (!pHex) return;
    try {
      const res = await loadAndReconcileWorkbenchPrefs(api.fs, pHex);
      setWorkbenchPrefs(res.doc);
    } catch {
      // Keep cached preferences on transient FS failure.
    }
  }

  function enqueuePrefsMutation(
    mutator: (current: WorkbenchPrefsDocument) => WorkbenchPrefsDocument,
  ): void {
    const pHex = personalSpaceHex();
    setWorkbenchPrefs((prev) => mutator(prev));
    if (!pHex) return;
    prefsWriteQueue = prefsWriteQueue
      .then(async () => {
        const updated = await mutateWorkbenchPrefsDocument(api.fs, pHex, mutator);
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

  function handlePinToDock(pin: DockPinSpec): void {
    const defaults = defaultDockPins();
    enqueuePrefsMutation((cur) => pinToDockInPrefs(cur, pin, Date.now(), defaults));
  }

  function handleUnpinFromDock(pin: DockPinSpec): void {
    const defaults = defaultDockPins();
    enqueuePrefsMutation((cur) => unpinFromDockInPrefs(cur, pin, Date.now(), defaults));
  }

  function handleMoveDockPin(pin: DockPinSpec, delta: -1 | 1): void {
    const defaults = defaultDockPins();
    enqueuePrefsMutation((cur) => moveDockPinInPrefs(cur, pin, delta, Date.now(), defaults));
  }

  function handleToggleDockPin(pin: DockPinSpec): void {
    const key = dockPinKey(pin);
    const exists = effectiveDockPins().some((p) => dockPinKey(p) === key);
    if (exists) {
      handleUnpinFromDock(pin);
    } else {
      handlePinToDock(pin);
    }
  }

  async function refreshSpaces(): Promise<void> {
    try {
      const list = await api.spaces.list();
      setRawSpaces(list);
      void refreshPackagesForSpaces(list);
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

  function syncActiveWindow(inst: InstanceRecord | null): void {
    pendingActiveWindowInst = inst;
  }

  function clearSurfaceChromeFlight(surfaceId: SurfaceId): void {
    const prevAnim = activeChromeAnims.get(surfaceId);
    if (prevAnim) {
      activeChromeAnims.delete(surfaceId);
      try {
        prevAnim.cancel();
      } catch {
        // Ignore already-finished animations.
      }
    }
    setChromeFlightBySurface((prev) => {
      if (!prev.has(surfaceId)) return prev;
      const next = new Map(prev);
      next.delete(surfaceId);
      return next;
    });
  }

  function markSurfaceChromeFlight(surfaceId: SurfaceId): void {
    if (restoringSession || prevVisibleSurfaces.has(surfaceId)) return;
    // On mobile, only fly the header in when opening from Mobile Home.
    if (compact() && !showMobileHome()) return;
    const prevAnim = activeChromeAnims.get(surfaceId);
    if (prevAnim) {
      activeChromeAnims.delete(surfaceId);
      try {
        prevAnim.cancel();
      } catch {
        // Ignore.
      }
    }
    setChromeFlightBySurface((prev) => {
      if (prev.get(surfaceId) === "pending") return prev;
      const next = new Map(prev);
      next.set(surfaceId, "pending");
      return next;
    });
  }

  function launchSurfaceChromeFlight(
    surfaceId: SurfaceId,
    targetRect: Rect,
    transition: SurfaceTransitionSpec | undefined,
    initialTimeMs = 0,
  ): void {
    if (typeof document === "undefined") {
      clearSurfaceChromeFlight(surfaceId);
      return;
    }
    const chromeEl = document.querySelector<HTMLElement>(
      `[data-chrome-surface-id="${CSS.escape(surfaceId)}"]`,
    );
    if (!chromeEl) {
      clearSurfaceChromeFlight(surfaceId);
      return;
    }
    setChromeFlightBySurface((prev) => {
      const next = new Map(prev);
      next.set(surfaceId, "flying");
      return next;
    });
    let animRef: Animation | null = null;
    animRef = playChromeTransition(
      chromeEl,
      targetRect,
      transition,
      () => {
        if (animRef && activeChromeAnims.get(surfaceId) !== animRef) return;
        activeChromeAnims.delete(surfaceId);
        setChromeFlightBySurface((prev) => {
          if (!prev.has(surfaceId)) return prev;
          const next = new Map(prev);
          next.delete(surfaceId);
          return next;
        });
      },
      initialTimeMs,
    );
    if (animRef) {
      activeChromeAnims.set(surfaceId, animRef);
    }
  }

  function applyInstanceUpsert(
    inst: InstanceRecord,
    grantId?: string | null,
    controlEpoch?: number | null,
    opts?: { forceSplit?: boolean; pin?: boolean; originRect?: Rect },
  ): void {
    batch(() => {
      setInstancesById((prev) => {
        const next = new Map(prev);
        next.set(inst.instanceId, inst);
        return next;
      });
      if (inst.role !== "window") return;
      if (opts?.originRect) {
        pendingOriginRects.set(inst.surfaceId, opts.originRect);
      } else if (
        !pendingOriginRects.has(inst.surfaceId) &&
        pendingLaunchOrigin &&
        pendingLaunchOrigin.appId === inst.appId &&
        Date.now() - pendingLaunchOrigin.atMs < 3000
      ) {
        pendingOriginRects.set(inst.surfaceId, pendingLaunchOrigin.rect);
        pendingLaunchOrigin = null;
      } else if (
        !pendingOriginRects.has(inst.surfaceId) &&
        inst.launchOrigin?.kind === "derived_open"
      ) {
        const srcEl = resolveSlotElement(inst.launchOrigin.sourceSurfaceId);
        if (srcEl) {
          const sr = srcEl.getBoundingClientRect();
          if (sr.width > 0 && sr.height > 0) {
            pendingOriginRects.set(inst.surfaceId, {
              x: Math.round(sr.left + sr.width * 0.42),
              y: Math.round(sr.top + sr.height * 0.42),
              width: Math.max(40, Math.round(sr.width * 0.16)),
              height: Math.max(36, Math.round(sr.height * 0.12)),
            });
          }
        }
      } else if (!pendingOriginRects.has(inst.surfaceId)) {
        const dockRect = lookupDockOriginRect(inst);
        if (dockRect) pendingOriginRects.set(inst.surfaceId, dockRect);
      }
      markSurfaceChromeFlight(inst.surfaceId);
      syncActiveWindow(inst);

      if (!compact() && (opts?.pin || isSurfacePinned(pinnedPane(), inst.surfaceId))) {
        removeSurfaceFromWorkspace(inst.surfaceId);
        setPinnedPane((prev) => pinSurfaceToPane(prev, inst.surfaceId));
        schedulePersist();
      } else {
        const canvasRect = liveCanvasRect();
        updateWorkspace((ws) => {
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
      }
    });
    if (inst.role !== "window") return;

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
    clearSurfaceChromeFlight(surfaceId);
    setInstancesById((prev) => {
      const next = new Map(prev);
      next.delete(instanceId);
      return next;
    });
    if (isSurfacePinned(pinnedPane(), surfaceId)) {
      setPinnedPane((prev) => unpinSurfaceFromPane(prev, surfaceId));
    }
    removeSurfaceFromWorkspace(surfaceId);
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
      if (restoringSession) return;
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
    } else if (ev.kind === "instance_meta_changed") {
      let updatedFocused: InstanceRecord | null = null;
      setInstancesById((prev) => {
        const cur = prev.get(ev.instanceId);
        if (!cur) return prev;
        const updated: InstanceRecord = {
          ...cur,
          windowTitle: ev.windowTitle,
          windowSubtitle: ev.windowSubtitle,
          windowDirty: ev.windowDirty,
        };
        if (
          activeSurfaceId() === updated.surfaceId &&
          updated.lifecycle.state === "Running"
        ) {
          updatedFocused = updated;
        }
        const next = new Map(prev);
        next.set(ev.instanceId, updated);
        return next;
      });
      if (updatedFocused !== null) {
        const inst: InstanceRecord = updatedFocused;
        if (inst.lifecycle.state === "Running") {
          api.wm
            .setActiveWindow(inst.lifecycle.pid, {
              title: resolveInstanceTitle(inst, locale()),
              ...(inst.windowSubtitle ? { subtitle: inst.windowSubtitle } : {}),
            })
            .catch(() => {});
        }
      }
    } else if (ev.kind === "instance_closed") {
      applyInstanceClosed(ev.instanceId, ev.surfaceId);
    } else if (ev.kind === "open_routed") {
      const inst = instancesById().get(ev.instanceId);
      if (!inst) return;
      if (!compact() && isSurfacePinned(pinnedPane(), ev.surfaceId)) {
        setPinnedPane((prev) => focusPinnedSurface(prev, ev.surfaceId));
      } else {
        markSurfaceChromeFlight(ev.surfaceId);
        updateWorkspace((ws) => {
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
        ev.activeTarget === "wm" &&
        (dockMenuOpen() ||
          appDrawerOpen() ||
          quickSwitcherOpen() ||
          pendingDirtyClose() !== null) &&
        !activeOverlaySession
      ) {
        scheduleFrameCommit();
      }
    } else if (ev.kind === "surface_interacted") {
      const inst = instancesBySurface().get(ev.surfaceId) ?? null;
      if (!compact() && isSurfacePinned(pinnedPane(), ev.surfaceId)) {
        setPinnedPane((prev) => focusPinnedSurface(prev, ev.surfaceId));
      } else {
        updateWorkspace((ws) => focusSurface(ws, ev.surfaceId));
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
      setAppDrawerOpen(false);
      setDockMenuOpen(false);
      setPendingDirtyClose(null);
      setDragActive(false);
      scheduleFrameCommit();
    } else if (ev.kind === "shortcut_triggered") {
      if (ev.shortcutId === "quick-switcher") {
        if (dragActive()) return;
        const opening = !quickSwitcherOpen();
        setDockMenuOpen(false);
        setAppDrawerOpen(false);
        if (opening) {
          pendingOverlayGrantId = ev.grantId;
          pendingFocusIntent = {
            kind: "activate",
            target: "wm",
            grantId: ev.grantId,
            controlEpoch: ev.controlEpoch,
          };
        } else {
          pendingOverlayGrantId = null;
          pendingFocusIntent = { kind: "preserve" };
        }
        setQuickSwitcherOpen(opening);
        scheduleFrameCommit();
      } else if (ev.shortcutId === "close-active") {
        const sid = activeSurfaceId();
        if (sid) void handleCloseSurface(sid);
      }
    } else if (ev.kind === "system_back_triggered") {
      if (
        quickSwitcherOpen() ||
        appDrawerOpen() ||
        dockMenuOpen() ||
        pendingDirtyClose() !== null
      ) {
        setQuickSwitcherOpen(false);
        setAppDrawerOpen(false);
        setDockMenuOpen(false);
        setPendingDirtyClose(null);
        scheduleFrameCommit();
      } else if (compact()) {
        const leavingSid = compactActiveSurfaceId();
        if (leavingSid) {
          const leavingInst = instancesBySurface().get(leavingSid);
          const origin =
            lookupMobileHomeOriginRect(leavingInst) ?? lastOriginRectBySurface.get(leavingSid);
          if (origin) pendingOriginRects.set(leavingSid, origin);
        }
        updateWorkspace((ws) => compactPopBack(ws));
      }
    } else if (ev.kind === "surface_crashed") {
      if (ev.instanceId) {
        applyInstanceClosed(ev.instanceId, ev.surfaceId);
      }
    }
  }

  async function handleLaunchApp(
    appId: string,
    spaceHex: string | null,
    opts?: {
      split?: boolean;
      pin?: boolean;
      originRect?: Rect;
      sourceSpaceHex?: string | null;
    },
  ): Promise<void> {
    const originRect = opts?.originRect;
    setAppDrawerOpen(false);
    setDockMenuOpen(false);
    setQuickSwitcherOpen(false);

    const launchDomainHex = spaceHex ?? personalSpaceHex();
    if (!launchDomainHex) return;

    if (!opts?.split && !opts?.pin) {
      const existing = findReusableWindowInstance(
        windowInstances(),
        appId,
        spaceHex,
        opts?.sourceSpaceHex,
      );
      if (existing) {
        handleFocusSurface(existing.surfaceId, originRect);
        return;
      }
    }

    if (originRect) {
      pendingLaunchOrigin = {
        appId,
        spaceHex,
        rect: originRect,
        atMs: Date.now(),
      };
    }

    try {
      const res = await api.wm.launch({
        appId,
        domainHex: launchDomainHex,
        ...(opts?.sourceSpaceHex ? { sourceSpaceHex: opts.sourceSpaceHex } : {}),
        focus: true,
      });
      applyInstanceUpsert(res.instance, res.grantId, res.controlEpoch, {
        forceSplit: Boolean(opts?.split),
        pin: Boolean(opts?.pin),
        originRect,
      });
    } catch {
      pendingLaunchOrigin = null;
      // Host surfaces any authorization/error UI.
    }
  }

  function handleFocusSurface(surfaceId: SurfaceId, originRect?: Rect): void {
    const inst = instancesBySurface().get(surfaceId);
    if (!inst) return;
    if (originRect) {
      pendingOriginRects.set(surfaceId, originRect);
    } else {
      const dockRect = lookupDockOriginRect(inst);
      if (dockRect) pendingOriginRects.set(surfaceId, dockRect);
    }
    setAppDrawerOpen(false);
    setDockMenuOpen(false);
    setQuickSwitcherOpen(false);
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
    markSurfaceChromeFlight(surfaceId);
    updateWorkspace((ws) =>
      findLeafContainingSurface(ws.root, surfaceId)
        ? focusSurface(ws, surfaceId)
        : openInActiveLeaf(ws, surfaceId),
    );
    flushFrameCommitSoon();
  }

  function handlePinSurface(surfaceId: SurfaceId): void {
    if (compact()) return;
    removeSurfaceFromWorkspace(surfaceId);
    setPinnedPane((prev) => pinSurfaceToPane(prev, surfaceId));
    schedulePersist();
    scheduleFrameCommit();
  }

  function handleUnpinSurface(surfaceId: SurfaceId): void {
    const inst = instancesBySurface().get(surfaceId);
    setPinnedPane((prev) => unpinSurfaceFromPane(prev, surfaceId));
    if (inst) {
      updateWorkspace((ws) => openInActiveLeaf(ws, surfaceId));
    }
    schedulePersist();
    scheduleFrameCommit();
  }

  async function closeInstanceNow(inst: InstanceRecord): Promise<void> {
    applyInstanceClosed(inst.instanceId, inst.surfaceId);
    lastOriginRectBySurface.delete(inst.surfaceId);
    try {
      await api.wm.close(inst.instanceId);
    } catch {
      // Already closed.
    }
  }

  async function requestCloseInstance(
    inst: InstanceRecord,
    force = false,
  ): Promise<void> {
    if (!force && inst.windowDirty) {
      setAppDrawerOpen(false);
      setDockMenuOpen(false);
      setQuickSwitcherOpen(false);
      setPendingDirtyClose({
        instanceId: inst.instanceId,
        surfaceId: inst.surfaceId,
        title:
          inst.windowTitle?.trim() ||
          resolveLocalizedText(inst.name, locale(), inst.appId),
      });
      scheduleFrameCommit();
      return;
    }
    await closeInstanceNow(inst);
  }

  async function handleCloseSurface(surfaceId: SurfaceId): Promise<void> {
    const inst = instancesBySurface().get(surfaceId);
    if (!inst) return;
    await requestCloseInstance(inst);
  }

  async function handleCloseInstance(instanceId: string): Promise<void> {
    const inst = instancesById().get(instanceId);
    if (!inst) return;
    await requestCloseInstance(inst);
  }

  function handleHostAction(action: HostSecurityAction): void {
    api.host.openSecurityAction(action).catch((err) => {
      console.warn("[workbench] host action failed", action, err);
    });
  }

  function handleSetSplitRatio(splitId: SplitId, ratio: number): void {
    updateWorkspace((ws) => setSplitRatio(ws, splitId, ratio));
  }

  function handleMoveSurfaceToDropZone(
    surfaceId: SurfaceId,
    targetLeafId: LeafId,
    zone: DropZone,
  ): void {
    updateWorkspace((ws) =>
      moveSurfaceToDropZone(ws, surfaceId, targetLeafId, zone, netRect()),
    );
  }

  createEffect(() => {
    const canHandle =
      quickSwitcherOpen() ||
      appDrawerOpen() ||
      dockMenuOpen() ||
      pendingDirtyClose() !== null ||
      (compact() && workspace().activeNavEntryId !== null);
    api.compositor.setCanHandleBack(canHandle).catch(() => {});
  });

  createEffect(() => {
    const nowCompact = compact();
    if (nowCompact && (dockMenuOpen() || appDrawerOpen())) {
      setDockMenuOpen(false);
      setAppDrawerOpen(false);
    }
    if (wasCompact && !nowCompact) {
      for (const pinnedSid of pinnedPane().tabs) {
        removeSurfaceFromWorkspace(pinnedSid);
      }
    }
    wasCompact = nowCompact;
    void pinnedPane();
    void quickSwitcherOpen();
    void appDrawerOpen();
    void dockMenuOpen();
    void pendingDirtyClose();
    scheduleFrameCommit();
  });

  onMount(async () => {
    const offWm = api.wm.subscribe(handleWmEvent);
    const offComp = api.compositor.subscribe(handleCompositorEvent);
    const watchAbort = new AbortController();
    const offSpaces = api.spaces.subscribe((next) => {
      setRawSpaces(next);
      void refreshPackagesForSpaces(next);
      void refreshWorkbenchPrefs();
      void refreshSelfProfile();
    });
    const offPkgs = api.onPackagesChange(() => {
      void refreshPackagesForSpaces(rawSpaces());
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setAppDrawerOpen(false);
        setDockMenuOpen(false);
        setQuickSwitcherOpen((prev) => !prev);
      }
    };
    const onPageHide = () => {
      persistSessionNow();
    };
    const onVisibilityChange = () => {
      if (document.hidden) persistSessionNow();
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("pagehide", onPageHide);
    document.addEventListener("visibilitychange", onVisibilityChange);

    resizeObserver = new ResizeObserver(() => {
      measureCanvasRect();
      scheduleFrameCommit();
    });
    if (workspaceCanvasEl) resizeObserver.observe(workspaceCanvasEl);

    let stopBackdropService: (() => Promise<void>) | null = null;
    let stopSurfaceWmService: (() => Promise<void>) | null = null;
    let unmounted = false;

    onCleanup(() => {
      unmounted = true;
      watchAbort.abort();
      void stopBackdropService?.().catch(() => {});
      stopBackdropService = null;
      void stopSurfaceWmService?.().catch(() => {});
      stopSurfaceWmService = null;
      offWm();
      offComp();
      offSpaces();
      offPkgs();
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("pagehide", onPageHide);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      resizeObserver?.disconnect();
      wallpaperAbort?.abort();
      wallpaperMedia()?.revoke();
      avatarLoader.dispose();
      if (commitRaf !== null) window.cancelAnimationFrame(commitRaf);
      if (persistTimer !== null) window.clearTimeout(persistTimer);
      for (const anim of activeChromeAnims.values()) {
        try {
          anim.cancel();
        } catch {
          // Ignore.
        }
      }
      activeChromeAnims.clear();
    });

    const readyMeta = await api.ready();
    setSdkReady(true);
    const personalHex = (readyMeta?.personalSpaceHex ?? api.info().personalSpaceHex ?? "").trim();
    if (personalHex && !unmounted) {
      void api.fs
        .watch(
          `/spaces/${personalHex}/data/.config/workbench`,
          () => {
            void refreshWorkbenchPrefs();
          },
          { recursive: true, signal: watchAbort.signal },
        )
        .catch(() => {});
      void api.fs
        .watch(
          `/spaces/${personalHex}/.meta/members`,
          () => {
            void refreshSelfProfile();
          },
          { recursive: true, signal: watchAbort.signal },
        )
        .catch(() => {});
    }

    const backdropDescribe = {
      contract: CONTRACT_HOST_BACKDROP,
      version: 1,
      description:
        "Manage the device-local workbench backdrop asset slot using zero-copy read-only /open/<handle> transfers.",
      methods: {
        "meta.describe": {
          description: "Return machine-readable metadata for this service contract.",
          params: {},
        },
        setBackdrop: {
          description:
            "Apply a caller-provided read-only file handle as the device-local workbench backdrop.",
          params: {
            slot: "Optional asset slot name (defaults to 'workbench.backdrop').",
          },
          handles: "Requires 1 read-only call-scoped file handle.",
        },
        clearBackdrop: {
          description: "Clear the device-local workbench backdrop slot.",
          params: {
            slot: "Optional asset slot name (defaults to 'workbench.backdrop').",
          },
        },
      },
    };
    try {
      const stop = await api.srv.serve(CONTRACT_HOST_BACKDROP, {
        async onCall(req) {
          if (req.method === "meta.describe") {
            return { data: backdropDescribe };
          }
          const rawSlot = typeof req.params.slot === "string" ? req.params.slot.trim() : "";
          const slot = rawSlot.length > 0 ? rawSlot : SLOT_WORKBENCH_BACKDROP;
          if (req.method === "setBackdrop") {
            const handle = req.handles[0];
            if (!handle || handle.kind !== "file" || !handle.path) {
              throw new SpaceKernelError(
                "InvalidInput",
                "setBackdrop requires a readable file handle",
              );
            }
            const snap = await api.host.commitAssetFromFs(slot, handle.path, {
              signal: req.signal,
            });
            loadedWallpaperRevision = null;
            setWallpaperRefreshTick((n) => n + 1);
            return { data: { status: "applied", asset: snap.asset ?? null } };
          }
          if (req.method === "clearBackdrop") {
            await api.host.clearAsset(slot, { signal: req.signal });
            loadedWallpaperRevision = null;
            setWallpaperRefreshTick((n) => n + 1);
            return { data: { status: "cleared" } };
          }
          throw new SpaceKernelError(
            "NotFound",
            `unknown method '${req.method}' on ${CONTRACT_HOST_BACKDROP}`,
          );
        },
      });
      if (unmounted) {
        void stop().catch(() => {});
      } else {
        stopBackdropService = stop;
      }
    } catch (err) {
      console.warn("[workbench] failed to serve std.host.backdrop@1", err);
    }

    const surfaceWmDescribe = {
      contract: CONTRACT_SURFACE_WM,
      version: 1,
      description:
        "Launch installed applications into the active workbench workspace.",
      methods: {
        "meta.describe": {
          description: "Return machine-readable metadata for this service contract.",
          params: {},
        },
        launchApp: {
          description:
            "Launch or focus an installed application inside the active workspace.",
          params: {
            appId: "Required package identifier of the application to open.",
            sourceSpaceHex:
              "Optional source Space hex for space-scoped packages.",
          },
        },
      },
    };
    try {
      const stopWm = await api.srv.serve(CONTRACT_SURFACE_WM, {
        async onCall(req) {
          if (req.method === "meta.describe") {
            return { data: surfaceWmDescribe };
          }
          if (req.method === "launchApp") {
            const rawAppId =
              typeof req.params.appId === "string" ? req.params.appId.trim() : "";
            if (!rawAppId) {
              throw new SpaceKernelError(
                "InvalidInput",
                "launchApp requires a non-empty appId",
              );
            }
            const rawSourceSpaceHex =
              typeof req.params.sourceSpaceHex === "string"
                ? req.params.sourceSpaceHex.trim().toLowerCase()
                : "";
            const spaceHex = rawSourceSpaceHex.length > 0 ? rawSourceSpaceHex : null;
            await handleLaunchApp(rawAppId, spaceHex, {
              sourceSpaceHex: spaceHex,
            });
            return { data: { status: "launched", appId: rawAppId } };
          }
          throw new SpaceKernelError(
            "NotFound",
            `unknown method '${req.method}' on ${CONTRACT_SURFACE_WM}`,
          );
        },
      });
      if (unmounted) {
        void stopWm().catch(() => {});
      } else {
        stopSurfaceWmService = stopWm;
      }
    } catch (err) {
      console.warn("[workbench] failed to serve sys.surface.wm@1", err);
    }

    try {
      const vp = await api.compositor.getViewport();
      setViewport(vp);
    } catch {
      // Keep window-measured viewport fallback.
    }

    let persisted: PersistedWorkbenchSession | null = null;
    try {
      const raw = await api.fs.readText(LAYOUT_STORE_PATH);
      const env = parsePersistedSessionEnvelope(raw, viewport().width);
      if (env) {
        persisted = env.session;
        sessionUnknownFields = env.unknownFields;
        sessionWriteBlocked = false;
      }
    } catch (err) {
      if (isNotFoundFsError(err)) {
        sessionWriteBlocked = false;
      } else if (isVersionTooNewError(err)) {
        sessionWriteBlocked = true;
      } else {
        // Refuse silent overwrite after non-NotFound I/O error.
        sessionWriteBlocked = true;
      }
    }

    await api.compositor
      .registerGlobalShortcuts([
        { id: "quick-switcher", key: "k", meta: true },
        { id: "quick-switcher", key: "k", ctrl: true },
        { id: "close-active", key: "w", meta: true },
        { id: "close-active", key: "w", ctrl: true },
      ])
      .catch(() => {});

    await refreshSpaces();
    await refreshWorkbenchPrefs();
    void refreshSelfProfile();

    try {
      const snap = await api.wm.snapshot();
      wmSeqWatermark = snap.wmSeq;
      const liveWindows = snap.instances.filter((inst) => inst.role === "window");

      if (liveWindows.length === 0 && persisted) {
        const referenced = collectReferencedSurfaceIds(
          persisted.workspace,
          persisted.pinnedPane,
        );
        const toRestore = referenced.filter((sid) => Boolean(persisted!.windows[sid]));
        if (toRestore.length > 0) {
          restoringSession = true;
          try {
            const surfaceRemap = new Map<SurfaceId, SurfaceId>();
            const launchedById = new Map<string, InstanceRecord>();
            const fallbackHomeHex = personalSpaceHex();
            for (const oldSid of toRestore) {
              const desc = persisted.windows[oldSid];
              if (!desc) continue;
              const domainHex = resolveRestoredWindowDomainHex(
                desc,
                spaces(),
                fallbackHomeHex,
              );
              if (!domainHex) continue;
              try {
                const res = await api.wm.launch({
                  appId: desc.appId,
                  domainHex,
                  ...(desc.sourceSpaceHex ? { sourceSpaceHex: desc.sourceSpaceHex } : {}),
                  focus: false,
                });
                surfaceRemap.set(oldSid, res.instance.surfaceId);
                launchedById.set(res.instance.instanceId, res.instance);
              } catch {
                // Skip unavailable or uninstalled app during session restore.
              }
            }
            const postSnap = await api.wm.snapshot();
            wmSeqWatermark = postSnap.wmSeq;
            const restoredMap = new Map<string, InstanceRecord>(launchedById);
            for (const inst of postSnap.instances) {
              const existing = restoredMap.get(inst.instanceId);
              restoredMap.set(
                inst.instanceId,
                existing
                  ? {
                      ...existing,
                      lifecycle: inst.lifecycle,
                      activeTarget: inst.activeTarget ?? existing.activeTarget,
                    }
                  : inst,
              );
            }
            setInstancesById(restoredMap);
            const remapped = remapPersistedSession(
              persisted,
              surfaceRemap,
              compact(),
            );
            setPinnedPane(remapped.pinnedPane);
            setWorkspace(remapped.workspace);
            const focusSid = remapped.activeSurfaceId;
            if (focusSid) {
              const focusInst = Array.from(restoredMap.values()).find(
                (i) => i.surfaceId === focusSid,
              );
              if (focusInst) {
                syncActiveWindow(focusInst);
                pendingFocusIntent = {
                  kind: "activate",
                  target: focusSid,
                  grantId: "",
                  controlEpoch: viewport().controlEpoch,
                };
              }
            }
          } finally {
            restoringSession = false;
          }
          persistSessionNow();
        }
      } else {
        if (persisted) {
          setPinnedPane(persisted.pinnedPane);
          setWorkspace(persisted.workspace);
        }
        const map = new Map<string, InstanceRecord>();
        const liveSurfaceIds = new Set<SurfaceId>();
        for (const inst of snap.instances) {
          map.set(inst.instanceId, inst);
          liveSurfaceIds.add(inst.surfaceId);
        }
        setInstancesById(map);
        setPinnedPane((prev) => prunePinnedPane(prev, liveSurfaceIds));
        setWorkspace((prev) => {
          let cleaned = prev;
          const visited = new Set<SurfaceId>();
          const stack: Array<SpaceWorkspaceState["root"]> = [prev.root];
          while (stack.length > 0) {
            const node = stack.pop();
            if (!node) continue;
            if (node.kind === "leaf") {
              for (const t of node.tabs) visited.add(t);
            } else {
              stack.push(node.first, node.second);
            }
          }
          for (const e of prev.navStack) visited.add(e.surfaceId);
          for (const sid of visited) {
            if (!liveSurfaceIds.has(sid) || isSurfacePinned(pinnedPane(), sid)) {
              cleaned = closeSurface(cleaned, sid, compact()).state;
            }
          }
          return cleaned;
        });
        for (const inst of snap.instances) {
          if (inst.role !== "window") continue;
          if (isSurfacePinned(pinnedPane(), inst.surfaceId)) continue;
          updateWorkspace((ws) =>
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

  let backdropPrimed = false;
  createEffect(() => {
    if (!sdkReady()) return;
    const _tick = wallpaperRefreshTick();
    if (!backdropPrimed) {
      backdropPrimed = true;
      void api.host.getAssetMeta(SLOT_WORKBENCH_BACKDROP).catch(() => {});
    }
    const meta = env().hostAssets?.[SLOT_WORKBENCH_BACKDROP] ?? null;
    const rev = meta ? meta.revision : null;
    if (
      _tick === 0 &&
      rev === loadedWallpaperRevision &&
      (rev === null || wallpaperMedia() !== null)
    ) {
      return;
    }
    wallpaperAbort?.abort();
    const ac = new AbortController();
    wallpaperAbort = ac;
    const seq = ++wallpaperLoadSeq;

    if (rev === null) {
      loadedWallpaperRevision = null;
      setWallpaperMedia((prev) => {
        prev?.revoke();
        return null;
      });
      return;
    }

    void resolveHostAssetMedia(api, SLOT_WORKBENCH_BACKDROP, { signal: ac.signal })
      .then((resolved) => {
        if (seq !== wallpaperLoadSeq || ac.signal.aborted) {
          resolved?.revoke();
          return;
        }
        loadedWallpaperRevision = resolved?.info.revision ?? null;
        setWallpaperMedia((prev) => {
          prev?.revoke();
          return resolved;
        });
      })
      .catch(() => {
        // Keep current wallpaper on transient read failure.
      });
  });

  const showMobileHome = createMemo(
    () => compact() && compactActiveSurfaceId() === null,
  );
  const mobileHomeReceded = createMemo(
    () => !showMobileHome() && visibleSurfaceRects().length > 0,
  );
  let frozenMobileRunning: InstanceRecord[] = [];
  const mobileHomeRunningInstances = createMemo(() => {
    const live = windowInstances();
    if (showMobileHome()) {
      frozenMobileRunning = live;
      return live;
    }
    return frozenMobileRunning;
  });
  const readSurfaceInt = (key: string, min: number, max: number, fallback: number): number => {
    const raw = env().surfacePrefs?.[key];
    if (typeof raw !== "string") return fallback;
    const n = Number.parseInt(raw, 10);
    return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback;
  };
  const hasWallpaper = createMemo(() => wallpaperMedia() !== null);
  const wallpaperFit = createMemo<HostWallpaperFit>(() => {
    const raw = env().surfacePrefs?.wallpaperFit;
    return raw === "contain" || raw === "center" ? raw : "cover";
  });
  const wallpaperDimPct = createMemo(() => readSurfaceInt("wallpaperDimPct", 0, 60, 0));
  const windowOpacityPct = createMemo(() => readSurfaceInt("windowOpacityPct", 20, 100, 100));
  const windowBlurPx = createMemo(() => readSurfaceInt("windowBlurPx", 0, 40, 20));
  const dockOpacityPct = createMemo(() => readSurfaceInt("dockOpacityPct", 0, 100, 84));
  const windowFrosted = createMemo(
    () => windowOpacityPct() < 100 && windowBlurPx() > 0,
  );
  const overlayActive = createMemo(
    () =>
      quickSwitcherOpen() ||
      appDrawerOpen() ||
      dockMenuOpen() ||
      pendingDirtyClose() !== null ||
      dragActive(),
  );
  const wallpaperBlurRects = createMemo(() =>
    windowFrosted() && !overlayActive() ? visibleSurfaceRects() : [],
  );
  const wallpaperCutoutRects = createMemo(() =>
    overlayActive() ? visibleSurfaceRects() : [],
  );
  const wallpaperOccluded = createMemo(
    () =>
      windowOpacityPct() >= 100 &&
      (compact() || dockOpacityPct() >= 100) &&
      visibleSurfaceRects().length > 0 &&
      !overlayActive() &&
      !showMobileHome(),
  );

  return (
    <div
      data-testid="workbench-root"
      data-has-wallpaper={hasWallpaper() ? "true" : "false"}
      data-window-frosted={windowFrosted() ? "true" : "false"}
      data-overlay-active={overlayActive() ? "true" : "false"}
      class="wb-shell"
    >
      <WallpaperLayer
        media={wallpaperMedia()}
        fit={wallpaperFit()}
        dimPct={wallpaperDimPct()}
        occluded={wallpaperOccluded()}
        blurRects={wallpaperBlurRects()}
        cutoutRects={wallpaperCutoutRects()}
        viewportWidth={viewport().width}
        viewportHeight={viewport().height}
      />
      <Show when={!compact()}>
        <AppDock
          dict={dict()}
          pinnedApps={effectiveDockPins()}
          globalApps={globalApps()}
          spaceAppsByDomain={spaceAppsByDomain()}
          spacesByHex={spacesByHex()}
          runningInstances={windowInstances()}
          activeSurfaceId={activeSurfaceId()}
          drawerOpen={appDrawerOpen()}
          pinnedPaneCount={pinnedPane().tabs.length}
          pinnedPaneOpen={pinnedPane().open}
          menuOpen={dockMenuOpen()}
          selfUserHex={env().userHex}
          selfDisplayName={selfProfile()?.defaultDisplayName ?? null}
          selfAvatarUrl={selfAvatarUrl()}
          onToggleDrawer={() => {
            setDockMenuOpen(false);
            setQuickSwitcherOpen(false);
            setAppDrawerOpen((prev) => !prev);
            scheduleFrameCommit();
          }}
          onOpenQuickSwitcher={() => {
            setDockMenuOpen(false);
            setAppDrawerOpen(false);
            setQuickSwitcherOpen(true);
            scheduleFrameCommit();
          }}
          onActivatePin={(pin, originRect) =>
            void handleLaunchApp(pin.appId, pin.spaceHex, { originRect })
          }
          onFocusInstance={(inst, originRect) => handleFocusSurface(inst.surfaceId, originRect)}
          onPinToDock={handlePinToDock}
          onUnpinFromDock={handleUnpinFromDock}
          onMoveDockPin={handleMoveDockPin}
          onPinSurfaceToPane={handlePinSurface}
          onCloseSurface={(sid) => void handleCloseSurface(sid)}
          onTogglePinnedPane={() => {
            setPinnedPane((prev) => ({
              ...prev,
              open: prev.tabs.length > 0 ? !prev.open : false,
            }));
            schedulePersist();
            scheduleFrameCommit();
          }}
          onMenuOpenChange={(open) => {
            if (open) {
              setQuickSwitcherOpen(false);
              setAppDrawerOpen(false);
            }
            setDockMenuOpen(open);
            if (open) {
              flushFrameCommitSoon();
            } else {
              scheduleFrameCommit();
            }
          }}
          onHostAction={handleHostAction}
        />
      </Show>

      <Show when={compact()}>
        <div
          style={{ position: "absolute", inset: "0" }}
          class={
            showMobileHome()
              ? "z-0 h-full w-full"
              : "pointer-events-none z-0 h-full w-full"
          }
          aria-hidden={!showMobileHome()}
        >
          <AppDrawer
            mode="mobile"
            open={true}
            receded={mobileHomeReceded()}
            dict={dict()}
            spaces={spaces()}
            globalApps={globalApps()}
            spaceAppsByDomain={spaceAppsByDomain()}
            dockPins={effectiveDockPins()}
            aliasedSpaceHexes={aliasedSpaceHexes()}
            runningInstances={mobileHomeRunningInstances()}
            onLaunchApp={(appId, spaceHex, opts) => void handleLaunchApp(appId, spaceHex, opts)}
            onToggleDockPin={handleToggleDockPin}
            onMoveSpace={handleMoveSpace}
            onSetSpaceAlias={handleSetSpaceAlias}
            onFocusInstance={(inst, originRect) => handleFocusSurface(inst.surfaceId, originRect)}
            onCloseInstance={(id) => void handleCloseInstance(id)}
            onHostAction={handleHostAction}
          />
        </div>
      </Show>

      <Show when={!showMobileHome()}>
        <WorkspaceCanvas
          dict={dict()}
          hasSpaces={spaces().length > 0}
          hasWallpaper={hasWallpaper()}
          workspace={workspace()}
          previewWorkspace={displayWorkspace() !== workspace() ? displayWorkspace() : null}
          spacesByHex={spacesByHex()}
          instancesBySurface={instancesBySurface()}
          chromeFlightBySurface={chromeFlightBySurface()}
          activeSurfaceId={activeSurfaceId()}
          compact={compact()}
          netRect={netRect()}
          onOpenDrawer={() => {
            setDockMenuOpen(false);
            setQuickSwitcherOpen(false);
            setAppDrawerOpen(true);
            scheduleFrameCommit();
          }}
          onFocusSurface={handleFocusSurface}
          onPinSurface={handlePinSurface}
          onCloseSurface={(sid) => void handleCloseSurface(sid)}
          onCompactBack={() => {
            const leavingSid = compactActiveSurfaceId();
            if (leavingSid) {
              const leavingInst = instancesBySurface().get(leavingSid);
              const origin =
                lookupMobileHomeOriginRect(leavingInst) ?? lastOriginRectBySurface.get(leavingSid);
              if (origin) pendingOriginRects.set(leavingSid, origin);
            }
            updateWorkspace((ws) => compactPopBack(ws));
          }}
          onSetSplitRatio={handleSetSplitRatio}
          onMoveSurfaceToDropZone={handleMoveSurfaceToDropZone}
          onDragPreviewChange={(preview) => {
            setDragPreview(preview);
            scheduleFrameCommit();
          }}
          onDragSessionChange={(active) => {
            setDragActive(active);
            if (!active) setDragPreview(null);
            if (active) {
              flushFrameCommitSoon();
            } else {
              scheduleFrameCommit();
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

      <Show when={!compact()}>
        <PinnedPane
          dict={dict()}
          pane={pinnedPane()}
          viewportWidth={viewport().width}
          spacesByHex={spacesByHex()}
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

      <Show when={!compact()}>
        <AppDrawer
          mode="overlay"
          open={appDrawerOpen()}
          dict={dict()}
          spaces={spaces()}
          globalApps={globalApps()}
          spaceAppsByDomain={spaceAppsByDomain()}
          dockPins={effectiveDockPins()}
          aliasedSpaceHexes={aliasedSpaceHexes()}
          onLaunchApp={(appId, spaceHex, opts) => void handleLaunchApp(appId, spaceHex, opts)}
          onToggleDockPin={handleToggleDockPin}
          onMoveSpace={handleMoveSpace}
          onSetSpaceAlias={handleSetSpaceAlias}
          onHostAction={handleHostAction}
          onClose={() => {
            setAppDrawerOpen(false);
            scheduleFrameCommit();
          }}
        />
      </Show>

      <QuickSwitcher
        open={quickSwitcherOpen()}
        dict={dict()}
        spaces={spaces()}
        globalApps={globalApps()}
        spaceAppsByDomain={spaceAppsByDomain()}
        instances={windowInstances()}
        onLaunchApp={(appId, spaceHex, originRect) =>
          void handleLaunchApp(appId, spaceHex, { originRect })
        }
        onFocusInstance={(inst, originRect) => handleFocusSurface(inst.surfaceId, originRect)}
        onClose={() => setQuickSwitcherOpen(false)}
      />

      <NsDialog
        open={pendingDirtyClose() !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPendingDirtyClose(null);
            scheduleFrameCommit();
          }
        }}
        title={dict().unsavedCloseTitle}
        size="sm"
        closeLabel={dict().close}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              data-testid="wb-dirty-close-cancel"
              onClick={() => {
                setPendingDirtyClose(null);
                scheduleFrameCommit();
              }}
            >
              {dict().cancel}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              data-testid="wb-dirty-close-confirm"
              onClick={() => {
                const pending = pendingDirtyClose();
                setPendingDirtyClose(null);
                scheduleFrameCommit();
                if (!pending) return;
                const inst =
                  instancesById().get(pending.instanceId) ??
                  instancesBySurface().get(pending.surfaceId);
                if (inst) {
                  void closeInstanceNow(inst);
                }
              }}
            >
              {dict().discardAndClose}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {pendingDirtyClose()
            ? dict().unsavedCloseBody(pendingDirtyClose()!.title)
            : ""}
        </p>
      </NsDialog>
    </div>
  );
}
