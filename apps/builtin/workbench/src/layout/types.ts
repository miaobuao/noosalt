export type LeafId = string;
export type SplitId = string;
export type NavEntryId = string;
export type SurfaceId = string;
export type SplitAxis = "horizontal" | "vertical";

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface NavEntry {
  entryId: NavEntryId;
  surfaceId: SurfaceId;
  openedFromEntryId?: NavEntryId;
}

export interface LeafNode {
  kind: "leaf";
  id: LeafId;
  tabs: SurfaceId[];
  activeTab: SurfaceId;
  /**
   * Unidirectional derived-open binding: records the target leaf spawned from this leaf
   * so consecutive derived opens from the same source (e.g. Files) collect cleanly into one
   * reading leaf without blocking secondary splits initiated from that target leaf.
   */
  linkedTargetLeafId?: LeafId;
}

export interface SplitNode {
  kind: "split";
  id: SplitId;
  axis: SplitAxis;
  ratio: number; // clamped to [0.15, 0.85]
  first: LayoutNode;
  second: LayoutNode;
}

export type LayoutNode = LeafNode | SplitNode;

export interface SpaceWorkspaceState {
  spaceId: string;
  root: LayoutNode | null;
  leafMru: LeafId[];
  navStack: NavEntry[];
  activeNavEntryId: NavEntryId | null;
}

export type DropZone = "center" | "left" | "right" | "top" | "bottom";

export const AUTO_SPLIT_MIN_WIDTH = 840;
export const AUTO_SPLIT_MIN_HEIGHT = 640;
export const MANUAL_SPLIT_MIN_WIDTH = 320;
export const MANUAL_SPLIT_MIN_HEIGHT = 220;
export const NARROW_FALLBACK_MIN_WIDTH = 300;
export const NARROW_FALLBACK_MIN_HEIGHT = 200;
export const MAX_NAV_STACK_ENTRIES = 64;
export const MIN_SPLIT_RATIO = 0.15;
export const MAX_SPLIT_RATIO = 0.85;
