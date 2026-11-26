import type { SurfaceId } from "./types.ts";

export const DEFAULT_PINNED_PANE_WIDTH = 360;
export const MIN_PINNED_PANE_WIDTH = 280;
export const MAX_PINNED_PANE_RATIO = 0.55;
export const MIN_MAIN_CANVAS_WIDTH = 320;

export interface GlobalPinnedPaneState {
  open: boolean;
  widthPx: number;
  tabs: SurfaceId[];
  activeTab: SurfaceId | null;
}

export function createEmptyPinnedPane(): GlobalPinnedPaneState {
  return {
    open: false,
    widthPx: DEFAULT_PINNED_PANE_WIDTH,
    tabs: [],
    activeTab: null,
  };
}

export function clampPinnedPaneWidth(widthPx: number, viewportWidth: number): number {
  const safeViewport = Number.isFinite(viewportWidth) && viewportWidth > 0 ? viewportWidth : 1280;
  const maxByRatio = Math.floor(safeViewport * MAX_PINNED_PANE_RATIO);
  const maxByRemaining = Math.max(MIN_PINNED_PANE_WIDTH, safeViewport - MIN_MAIN_CANVAS_WIDTH - 64);
  const upper = Math.max(MIN_PINNED_PANE_WIDTH, Math.min(maxByRatio, maxByRemaining));
  const raw = Number.isFinite(widthPx) ? Math.round(widthPx) : DEFAULT_PINNED_PANE_WIDTH;
  return Math.max(MIN_PINNED_PANE_WIDTH, Math.min(upper, raw));
}

export function isSurfacePinned(
  pane: GlobalPinnedPaneState,
  surfaceId: SurfaceId,
): boolean {
  return pane.tabs.includes(surfaceId);
}

export function pinSurfaceToPane(
  pane: GlobalPinnedPaneState,
  surfaceId: SurfaceId,
): GlobalPinnedPaneState {
  const tabs = pane.tabs.includes(surfaceId) ? pane.tabs : [...pane.tabs, surfaceId];
  return {
    ...pane,
    open: true,
    tabs,
    activeTab: surfaceId,
  };
}

export function unpinSurfaceFromPane(
  pane: GlobalPinnedPaneState,
  surfaceId: SurfaceId,
): GlobalPinnedPaneState {
  const idx = pane.tabs.indexOf(surfaceId);
  if (idx === -1) return pane;
  const nextTabs = pane.tabs.filter((id) => id !== surfaceId);
  if (nextTabs.length === 0) {
    return {
      ...pane,
      open: false,
      tabs: [],
      activeTab: null,
    };
  }
  const nextActive =
    pane.activeTab === surfaceId
      ? nextTabs[Math.min(idx, nextTabs.length - 1)]!
      : pane.activeTab;
  return {
    ...pane,
    tabs: nextTabs,
    activeTab: nextActive,
  };
}

export function focusPinnedSurface(
  pane: GlobalPinnedPaneState,
  surfaceId: SurfaceId,
): GlobalPinnedPaneState {
  if (!pane.tabs.includes(surfaceId)) return pane;
  return {
    ...pane,
    open: true,
    activeTab: surfaceId,
  };
}

export function prunePinnedPane(
  pane: GlobalPinnedPaneState,
  liveSurfaceIds: ReadonlySet<SurfaceId>,
): GlobalPinnedPaneState {
  const nextTabs = pane.tabs.filter((id) => liveSurfaceIds.has(id));
  if (nextTabs.length === 0) {
    return {
      ...pane,
      open: false,
      tabs: [],
      activeTab: null,
    };
  }
  const nextActive =
    pane.activeTab && nextTabs.includes(pane.activeTab)
      ? pane.activeTab
      : nextTabs[0]!;
  return {
    ...pane,
    tabs: nextTabs,
    activeTab: nextActive,
  };
}
