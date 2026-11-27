import {
  allocateNavEntryId,
  navCloseSurface,
  navFocusSurface,
  navPopBack,
  navRecordOpen,
} from "./navStack.ts";
import {
  AUTO_SPLIT_MIN_HEIGHT,
  AUTO_SPLIT_MIN_WIDTH,
  MANUAL_SPLIT_MIN_HEIGHT,
  MANUAL_SPLIT_MIN_WIDTH,
  MAX_SPLIT_RATIO,
  MIN_SPLIT_RATIO,
  NARROW_FALLBACK_MIN_HEIGHT,
  NARROW_FALLBACK_MIN_WIDTH,
  type DropZone,
  type LayoutNode,
  type LeafId,
  type LeafNode,
  type NavEntryId,
  type Rect,
  type SpaceWorkspaceState,
  type SplitAxis,
  type SplitId,
  type SurfaceId,
} from "./types.ts";

let nextLeafCounter = 1;
let nextSplitCounter = 1;

export function allocateLeafId(): LeafId {
  return `leaf-${nextLeafCounter++}`;
}

export function allocateSplitId(): SplitId {
  return `split-${nextSplitCounter++}`;
}

export function resetLayoutCountersForTests(): void {
  nextLeafCounter = 1;
  nextSplitCounter = 1;
}

export function createEmptySpaceState(spaceId: string): SpaceWorkspaceState {
  return {
    spaceId,
    root: null,
    leafMru: [],
    navStack: [],
    activeNavEntryId: null,
  };
}

export function collectLeaves(node: LayoutNode | null, out: LeafNode[] = []): LeafNode[] {
  if (!node) return out;
  if (node.kind === "leaf") {
    out.push(node);
    return out;
  }
  collectLeaves(node.first, out);
  collectLeaves(node.second, out);
  return out;
}

export function findLeafById(node: LayoutNode | null, leafId: LeafId): LeafNode | null {
  if (!node) return null;
  if (node.kind === "leaf") return node.id === leafId ? node : null;
  return findLeafById(node.first, leafId) ?? findLeafById(node.second, leafId);
}

export function findLeafContainingSurface(
  node: LayoutNode | null,
  surfaceId: SurfaceId,
): LeafNode | null {
  if (!node) return null;
  if (node.kind === "leaf") return node.tabs.includes(surfaceId) ? node : null;
  return (
    findLeafContainingSurface(node.first, surfaceId) ??
    findLeafContainingSurface(node.second, surfaceId)
  );
}

function mapTree(
  node: LayoutNode | null,
  fn: (leaf: LeafNode) => LayoutNode,
): LayoutNode | null {
  if (!node) return null;
  if (node.kind === "leaf") return fn(node);
  return {
    ...node,
    first: mapTree(node.first, fn)!,
    second: mapTree(node.second, fn)!,
  };
}

function bumpLeafMru(mru: readonly LeafId[], leafId: LeafId, validIds: Set<LeafId>): LeafId[] {
  const filtered = mru.filter((id) => id !== leafId && validIds.has(id));
  if (validIds.has(leafId)) {
    return [leafId, ...filtered];
  }
  return filtered;
}

function pruneLeafMru(root: LayoutNode | null, mru: readonly LeafId[]): LeafId[] {
  const leaves = collectLeaves(root);
  const validIds = new Set(leaves.map((l) => l.id));
  const out = mru.filter((id) => validIds.has(id));
  for (const leaf of leaves) {
    if (!out.includes(leaf.id)) out.push(leaf.id);
  }
  return out;
}

function cleanStaleLinkedTargets(root: LayoutNode | null): LayoutNode | null {
  const validIds = new Set(collectLeaves(root).map((l) => l.id));
  return mapTree(root, (leaf) => {
    if (
      leaf.linkedTargetLeafId &&
      (!validIds.has(leaf.linkedTargetLeafId) || leaf.linkedTargetLeafId === leaf.id)
    ) {
      const copy: LeafNode = { ...leaf };
      delete copy.linkedTargetLeafId;
      return copy;
    }
    return leaf;
  });
}

export function computeLeafRects(
  node: LayoutNode | null,
  bounds: Rect,
  dividerSize = 4,
): Map<LeafId, Rect> {
  const rects = new Map<LeafId, Rect>();
  if (!node) return rects;

  function walk(cur: LayoutNode, r: Rect): void {
    if (cur.kind === "leaf") {
      rects.set(cur.id, r);
      return;
    }
    const clampedRatio = Math.min(MAX_SPLIT_RATIO, Math.max(MIN_SPLIT_RATIO, cur.ratio));
    if (cur.axis === "horizontal") {
      const usableW = Math.max(0, r.width - dividerSize);
      const firstW = Math.round(usableW * clampedRatio);
      const secondW = Math.max(0, usableW - firstW);
      walk(cur.first, { x: r.x, y: r.y, width: firstW, height: r.height });
      walk(cur.second, {
        x: r.x + firstW + dividerSize,
        y: r.y,
        width: secondW,
        height: r.height,
      });
    } else {
      const usableH = Math.max(0, r.height - dividerSize);
      const firstH = Math.round(usableH * clampedRatio);
      const secondH = Math.max(0, usableH - firstH);
      walk(cur.first, { x: r.x, y: r.y, width: r.width, height: firstH });
      walk(cur.second, {
        x: r.x,
        y: r.y + firstH + dividerSize,
        width: r.width,
        height: secondH,
      });
    }
  }

  walk(node, bounds);
  return rects;
}

export interface ProjectedLeafRect {
  leaf: LeafNode;
  rect: Rect;
}

export interface NarrowProjectionResult {
  narrowFallbackActive: boolean;
  visibleLeaves: ProjectedLeafRect[];
  hiddenLeaves: LeafNode[];
}

/**
 * Projects a desktop `BspTree` onto `netWorkspaceRect`. When any leaf falls below
 * `300px x 200px`, switches losslessly to a single-leaf focus projection without
 * mutating the underlying `BspTree` topology.
 */
export function projectDesktopLayout(
  state: SpaceWorkspaceState,
  netWorkspaceRect: Rect,
  dividerSize = 4,
): NarrowProjectionResult {
  const leaves = collectLeaves(state.root);
  if (leaves.length === 0) {
    return { narrowFallbackActive: false, visibleLeaves: [], hiddenLeaves: [] };
  }
  const rectMap = computeLeafRects(state.root, netWorkspaceRect, dividerSize);
  const needsFallback =
    leaves.length > 1 &&
    leaves.some((leaf) => {
      const r = rectMap.get(leaf.id);
      return !r || r.width < NARROW_FALLBACK_MIN_WIDTH || r.height < NARROW_FALLBACK_MIN_HEIGHT;
    });

  if (!needsFallback) {
    return {
      narrowFallbackActive: false,
      visibleLeaves: leaves.map((leaf) => ({
        leaf,
        rect: rectMap.get(leaf.id) ?? netWorkspaceRect,
      })),
      hiddenLeaves: [],
    };
  }

  const focusedLeafId = state.leafMru[0] ?? leaves[0]!.id;
  const focusedLeaf = leaves.find((l) => l.id === focusedLeafId) ?? leaves[0]!;
  return {
    narrowFallbackActive: true,
    visibleLeaves: [{ leaf: focusedLeaf, rect: netWorkspaceRect }],
    hiddenLeaves: leaves.filter((l) => l.id !== focusedLeaf.id),
  };
}

/**
 * Pure aspect-ratio-driven bounded auto-split algorithm (`planOpen`) for derived intents.
 * Strictly follows the 4-step rule:
 * 1. Deduplicate across the entire tree if `targetSurface` is already present.
 * 2. External pinned pane (`sourceLeaf === null`) & empty-tree handling + unidirectional `linkedTargetLeafId` reuse.
 * 3. Aspect-ratio adaptive split (`W >= 840` / `H >= 640`), keeping `sourceLeaf.id` on `first`
 *    and setting `sourceLeaf.linkedTargetLeafId = newLeaf.id` ONLY unidirectionally.
 * 4. Bounded fallback to sibling Tab in `sourceLeaf` (or when `compactHost === true`).
 */
export function planOpen(
  state: SpaceWorkspaceState,
  sourceLeafId: LeafId | null,
  targetSurface: SurfaceId,
  netWorkspaceRect: Rect,
  compactHost: boolean,
  fromNavEntryId?: NavEntryId,
): SpaceWorkspaceState {
  // Step 1: Full-tree deduplication
  const existingLeaf = findLeafContainingSurface(state.root, targetSurface);
  if (existingLeaf) {
    const nextRoot = mapTree(state.root, (leaf) =>
      leaf.id === existingLeaf.id ? { ...leaf, activeTab: targetSurface } : leaf,
    );
    const validIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
    const nav = navRecordOpen(
      { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
      targetSurface,
      fromNavEntryId,
    );
    return {
      ...state,
      root: nextRoot,
      leafMru: bumpLeafMru(state.leafMru, existingLeaf.id, validIds),
      ...nav,
    };
  }

  // Step 2a: Empty tree -> create sole root leaf
  if (!state.root) {
    const rootLeafId = allocateLeafId();
    const rootLeaf: LeafNode = {
      kind: "leaf",
      id: rootLeafId,
      tabs: [targetSurface],
      activeTab: targetSurface,
    };
    const nav = navRecordOpen(
      { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
      targetSurface,
      fromNavEntryId,
    );
    return {
      ...state,
      root: rootLeaf,
      leafMru: [rootLeafId],
      ...nav,
    };
  }

  const leaves = collectLeaves(state.root);
  let anchorLeaf: LeafNode | null =
    sourceLeafId !== null ? findLeafById(state.root, sourceLeafId) : null;
  let cameFromExternalSlot = sourceLeafId === null;

  if (!anchorLeaf) {
    // External pinned pane (or missing sourceLeaf): pick first live leaf in leafMru or leftmost leaf
    const mruLeaf = state.leafMru
      .map((id) => findLeafById(state.root, id))
      .find((l): l is LeafNode => l !== null);
    anchorLeaf = mruLeaf ?? leaves[0]!;
    cameFromExternalSlot = true;
  }

  // Step 2b: Directed linkedTargetLeafId reuse (only for in-tree sourceLeaf)
  if (!cameFromExternalSlot && anchorLeaf.linkedTargetLeafId) {
    const linked = findLeafById(state.root, anchorLeaf.linkedTargetLeafId);
    if (linked && linked.id !== anchorLeaf.id) {
      const nextRoot = mapTree(state.root, (leaf) =>
        leaf.id === linked.id
          ? {
              ...leaf,
              tabs: [...leaf.tabs, targetSurface],
              activeTab: targetSurface,
            }
          : leaf,
      );
      const validIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
      const nav = navRecordOpen(
        { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
        targetSurface,
        fromNavEntryId,
      );
      return {
        ...state,
        root: nextRoot,
        leafMru: bumpLeafMru(state.leafMru, linked.id, validIds),
        ...nav,
      };
    }
  }

  // Step 3: Aspect-ratio adaptive auto-split when non-compact and anchorLeaf meets thresholds
  const rectMap = computeLeafRects(state.root, netWorkspaceRect);
  const anchorRect = rectMap.get(anchorLeaf.id) ?? netWorkspaceRect;
  let splitAxis: SplitAxis | null = null;
  if (!compactHost) {
    const canH = anchorRect.width >= AUTO_SPLIT_MIN_WIDTH;
    const canV = anchorRect.height >= AUTO_SPLIT_MIN_HEIGHT;
    if (canH && canV) {
      splitAxis = anchorRect.width >= anchorRect.height ? "horizontal" : "vertical";
    } else if (canH) {
      splitAxis = "horizontal";
    } else if (canV) {
      splitAxis = "vertical";
    }
  }

  if (splitAxis !== null) {
    const newLeafId = allocateLeafId();
    const newSplitId = allocateSplitId();
    const anchorId = anchorLeaf.id;
    const nextRoot = mapTree(state.root, (leaf) => {
      if (leaf.id !== anchorId) return leaf;
      // Preserve anchorLeaf.id on `first` and set unidirectional `linkedTargetLeafId`!
      const updatedFirst: LeafNode = cameFromExternalSlot
        ? { ...leaf }
        : { ...leaf, linkedTargetLeafId: newLeafId };
      const secondLeaf: LeafNode = {
        kind: "leaf",
        id: newLeafId,
        tabs: [targetSurface],
        activeTab: targetSurface,
      };
      return {
        kind: "split",
        id: newSplitId,
        axis: splitAxis,
        ratio: 0.5,
        first: updatedFirst,
        second: secondLeaf,
      };
    });
    const validIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
    const nav = navRecordOpen(
      { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
      targetSurface,
      fromNavEntryId,
    );
    return {
      ...state,
      root: nextRoot,
      leafMru: bumpLeafMru(state.leafMru, newLeafId, validIds),
      ...nav,
    };
  }

  // Step 4: Bounded fallback -> insert as sibling Tab adjacent to activeTab in anchorLeaf
  const anchorId = anchorLeaf.id;
  const nextRoot = mapTree(state.root, (leaf) => {
    if (leaf.id !== anchorId) return leaf;
    const activeIdx = leaf.tabs.indexOf(leaf.activeTab);
    const nextTabs = [...leaf.tabs];
    if (activeIdx >= 0) {
      nextTabs.splice(activeIdx + 1, 0, targetSurface);
    } else {
      nextTabs.push(targetSurface);
    }
    return {
      ...leaf,
      tabs: nextTabs,
      activeTab: targetSurface,
    };
  });
  const validIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
  const nav = navRecordOpen(
    { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
    targetSurface,
    fromNavEntryId,
  );
  return {
    ...state,
    root: cleanStaleLinkedTargets(nextRoot),
    leafMru: bumpLeafMru(state.leafMru, anchorId, validIds),
    ...nav,
  };
}

/**
 * Sidebar single-click launch: focuses existing Tab if already open, else opens as a Tab
 * inside the active leaf (never disrupting existing splits unless explicit split requested).
 */
export function openInActiveLeaf(
  state: SpaceWorkspaceState,
  targetSurface: SurfaceId,
): SpaceWorkspaceState {
  const existing = findLeafContainingSurface(state.root, targetSurface);
  if (existing) {
    return focusSurface(state, targetSurface);
  }
  if (!state.root) {
    const id = allocateLeafId();
    const nav = navRecordOpen(
      { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
      targetSurface,
    );
    return {
      ...state,
      root: {
        kind: "leaf",
        id,
        tabs: [targetSurface],
        activeTab: targetSurface,
      },
      leafMru: [id],
      ...nav,
    };
  }
  const leaves = collectLeaves(state.root);
  const targetLeafId =
    state.leafMru.find((id) => findLeafById(state.root, id) !== null) ?? leaves[0]!.id;
  const nextRoot = mapTree(state.root, (leaf) =>
    leaf.id === targetLeafId
      ? {
          ...leaf,
          tabs: [...leaf.tabs, targetSurface],
          activeTab: targetSurface,
        }
      : leaf,
  );
  const validIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
  const nav = navRecordOpen(
    { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
    targetSurface,
  );
  return {
    ...state,
    root: nextRoot,
    leafMru: bumpLeafMru(state.leafMru, targetLeafId, validIds),
    ...nav,
  };
}

export function focusSurface(
  state: SpaceWorkspaceState,
  surfaceId: SurfaceId,
): SpaceWorkspaceState {
  const leaf = findLeafContainingSurface(state.root, surfaceId);
  if (!leaf) return state;
  const nextRoot = mapTree(state.root, (l) =>
    l.id === leaf.id ? { ...l, activeTab: surfaceId } : l,
  );
  const validIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
  const nav = navFocusSurface(
    { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
    surfaceId,
  );
  return {
    ...state,
    root: nextRoot,
    leafMru: bumpLeafMru(state.leafMru, leaf.id, validIds),
    ...nav,
  };
}

function removeSurfaceFromTree(
  node: LayoutNode | null,
  surfaceId: SurfaceId,
): LayoutNode | null {
  if (!node) return null;
  if (node.kind === "leaf") {
    const idx = node.tabs.indexOf(surfaceId);
    if (idx === -1) return node;
    const nextTabs = node.tabs.filter((t) => t !== surfaceId);
    if (nextTabs.length === 0) return null;
    const nextActive =
      node.activeTab === surfaceId
        ? nextTabs[Math.min(idx, nextTabs.length - 1)]!
        : node.activeTab;
    return {
      ...node,
      tabs: nextTabs,
      activeTab: nextActive,
    };
  }
  const nextFirst = removeSurfaceFromTree(node.first, surfaceId);
  const nextSecond = removeSurfaceFromTree(node.second, surfaceId);
  if (!nextFirst && !nextSecond) return null;
  if (!nextFirst) return nextSecond;
  if (!nextSecond) return nextFirst;
  return {
    ...node,
    first: nextFirst,
    second: nextSecond,
  };
}

/**
 * Closes a logical instance's surface across both `root` and `navStack`, collapsing empty
 * leaves, preserving `leaf.tabs.includes(leaf.activeTab)`, and syncing `activeNavEntryId`
 * in desktop mode via `leafMru` fallback.
 */
export function closeSurface(
  state: SpaceWorkspaceState,
  surfaceId: SurfaceId,
  compactHost: boolean,
): { state: SpaceWorkspaceState; fallbackSurface: SurfaceId | null } {
  const nextRoot = cleanStaleLinkedTargets(removeSurfaceFromTree(state.root, surfaceId));
  const nextMru = pruneLeafMru(nextRoot, state.leafMru);
  const fallbackLeaf =
    nextMru.length > 0 ? findLeafById(nextRoot, nextMru[0]!) : null;
  const fallbackSurface = fallbackLeaf ? fallbackLeaf.activeTab : null;

  const nav = navCloseSurface(
    { navStack: state.navStack, activeNavEntryId: state.activeNavEntryId },
    surfaceId,
    compactHost ? null : fallbackSurface,
    allocateNavEntryId,
  );
  return {
    state: {
      ...state,
      root: nextRoot,
      leafMru: nextMru,
      ...nav,
    },
    fallbackSurface,
  };
}

export function compactPopBack(state: SpaceWorkspaceState): SpaceWorkspaceState {
  const nav = navPopBack({
    navStack: state.navStack,
    activeNavEntryId: state.activeNavEntryId,
  });
  return {
    ...state,
    ...nav,
  };
}

export function setSplitRatio(
  state: SpaceWorkspaceState,
  splitId: SplitId,
  ratio: number,
): SpaceWorkspaceState {
  const clamped = Math.min(MAX_SPLIT_RATIO, Math.max(MIN_SPLIT_RATIO, ratio));
  function update(node: LayoutNode | null): LayoutNode | null {
    if (!node) return null;
    if (node.kind === "leaf") return node;
    if (node.id === splitId) {
      return { ...node, ratio: clamped };
    }
    return {
      ...node,
      first: update(node.first)!,
      second: update(node.second)!,
    };
  }
  return {
    ...state,
    root: update(state.root),
  };
}

/**
 * Moves a Tab via drag-and-drop to one of the 5 drop zones on `targetLeafId`
 * (`center` inserts as Tab; `left`/`right`/`top`/`bottom` splits if size guard passes).
 */
export function moveSurfaceToDropZone(
  state: SpaceWorkspaceState,
  surfaceId: SurfaceId,
  targetLeafId: LeafId,
  zone: DropZone,
  netWorkspaceRect: Rect,
): SpaceWorkspaceState {
  const srcLeaf = findLeafContainingSurface(state.root, surfaceId);
  const targetLeaf = findLeafById(state.root, targetLeafId);
  if (!srcLeaf || !targetLeaf) return state;
  if (srcLeaf.id === targetLeaf.id && srcLeaf.tabs.length === 1) {
    return state;
  }

  // Enforce manual split minimum pane size guard (320px x 220px).
  const rectMap = computeLeafRects(state.root, netWorkspaceRect);
  const targetRect = rectMap.get(targetLeaf.id) ?? netWorkspaceRect;
  let effectiveZone: DropZone = zone;
  if (
    (zone === "left" || zone === "right") &&
    targetRect.width < MANUAL_SPLIT_MIN_WIDTH * 2
  ) {
    effectiveZone = "center";
  }
  if (
    (zone === "top" || zone === "bottom") &&
    targetRect.height < MANUAL_SPLIT_MIN_HEIGHT * 2
  ) {
    effectiveZone = "center";
  }

  const prunedRoot = removeSurfaceFromTree(state.root, surfaceId);
  if (!prunedRoot) return state;

  let focusLeafId = targetLeafId;
  let nextRoot: LayoutNode | null;
  if (effectiveZone === "center") {
    nextRoot = mapTree(prunedRoot, (leaf) =>
      leaf.id === targetLeafId
        ? {
            ...leaf,
            tabs: [...leaf.tabs, surfaceId],
            activeTab: surfaceId,
          }
        : leaf,
    );
  } else {
    const newLeafId = allocateLeafId();
    const newSplitId = allocateSplitId();
    const axis: SplitAxis =
      effectiveZone === "left" || effectiveZone === "right" ? "horizontal" : "vertical";
    const placeFirst = effectiveZone === "left" || effectiveZone === "top";
    focusLeafId = newLeafId;
    nextRoot = mapTree(prunedRoot, (leaf) => {
      if (leaf.id !== targetLeafId) return leaf;
      const inserted: LeafNode = {
        kind: "leaf",
        id: newLeafId,
        tabs: [surfaceId],
        activeTab: surfaceId,
      };
      return {
        kind: "split",
        id: newSplitId,
        axis,
        ratio: 0.5,
        first: placeFirst ? inserted : leaf,
        second: placeFirst ? leaf : inserted,
      };
    });
  }

  const cleaned = cleanStaleLinkedTargets(nextRoot);
  const validIds = new Set(collectLeaves(cleaned).map((l) => l.id));
  return {
    ...state,
    root: cleaned,
    leafMru: bumpLeafMru(pruneLeafMru(cleaned, state.leafMru), focusLeafId, validIds),
  };
}

export const DROP_PLACEHOLDER_SURFACE_ID: SurfaceId = "__wb_drop_placeholder__";

/**
 * Computes a live preview BSP layout while dragging `draggedSurfaceId` over `(targetLeafId, zone)`:
 * existing panes displace in real time and `DROP_PLACEHOLDER_SURFACE_ID` occupies the exact target slot.
 * Returns `null` when the drop would be a no-op (e.g. dragging the sole tab onto its own pane).
 */
export function previewMoveSurfaceToDropZone(
  state: SpaceWorkspaceState,
  draggedSurfaceId: SurfaceId,
  targetLeafId: LeafId,
  zone: DropZone,
  netWorkspaceRect: Rect,
): SpaceWorkspaceState | null {
  const srcLeaf = findLeafContainingSurface(state.root, draggedSurfaceId);
  const targetLeaf = findLeafById(state.root, targetLeafId);
  if (!srcLeaf || !targetLeaf) return null;
  if (srcLeaf.id === targetLeaf.id && srcLeaf.tabs.length === 1) {
    return null;
  }

  const rectMap = computeLeafRects(state.root, netWorkspaceRect);
  const targetRect = rectMap.get(targetLeaf.id) ?? netWorkspaceRect;
  let effectiveZone: DropZone = zone;
  if (
    (zone === "left" || zone === "right") &&
    targetRect.width < MANUAL_SPLIT_MIN_WIDTH * 2
  ) {
    effectiveZone = "center";
  }
  if (
    (zone === "top" || zone === "bottom") &&
    targetRect.height < MANUAL_SPLIT_MIN_HEIGHT * 2
  ) {
    effectiveZone = "center";
  }

  if (srcLeaf.id === targetLeaf.id && effectiveZone === "center") {
    return null;
  }

  const prunedRoot = removeSurfaceFromTree(state.root, draggedSurfaceId);
  if (!prunedRoot) return null;

  const placeholderLeafId: LeafId = "__wb_drop_placeholder_leaf__";
  const placeholderSplitId: SplitId = "__wb_drop_placeholder_split__";
  let nextRoot: LayoutNode | null;
  if (effectiveZone === "center") {
    nextRoot = mapTree(prunedRoot, (leaf) =>
      leaf.id === targetLeafId
        ? {
            ...leaf,
            tabs: [...leaf.tabs, DROP_PLACEHOLDER_SURFACE_ID],
          }
        : leaf,
    );
  } else {
    const axis: SplitAxis =
      effectiveZone === "left" || effectiveZone === "right" ? "horizontal" : "vertical";
    const placeFirst = effectiveZone === "left" || effectiveZone === "top";
    nextRoot = mapTree(prunedRoot, (leaf) => {
      if (leaf.id !== targetLeafId) return leaf;
      const inserted: LeafNode = {
        kind: "leaf",
        id: placeholderLeafId,
        tabs: [DROP_PLACEHOLDER_SURFACE_ID],
        activeTab: DROP_PLACEHOLDER_SURFACE_ID,
      };
      return {
        kind: "split",
        id: placeholderSplitId,
        axis,
        ratio: 0.5,
        first: placeFirst ? inserted : leaf,
        second: placeFirst ? leaf : inserted,
      };
    });
  }

  const cleaned = cleanStaleLinkedTargets(nextRoot);
  return {
    ...state,
    root: cleaned,
    leafMru: pruneLeafMru(cleaned, state.leafMru),
  };
}
