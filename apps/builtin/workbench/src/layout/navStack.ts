import {
  MAX_NAV_STACK_ENTRIES,
  type NavEntry,
  type NavEntryId,
  type SurfaceId,
} from "./types.ts";

let nextNavCounter = 1;

export function allocateNavEntryId(): NavEntryId {
  return `nav-${nextNavCounter++}`;
}

export function resetNavCounterForTests(): void {
  nextNavCounter = 1;
}

export interface NavStateSlice {
  navStack: NavEntry[];
  activeNavEntryId: NavEntryId | null;
}

function findById(stack: readonly NavEntry[], id: NavEntryId | undefined | null): NavEntry | undefined {
  if (!id) return undefined;
  return stack.find((e) => e.entryId === id);
}

/**
 * Computes the set of entry IDs on the active return chain (`activeNavEntryId` and all its ancestors)
 * with cycle protection.
 */
export function computeActiveChain(
  stack: readonly NavEntry[],
  activeNavEntryId: NavEntryId | null,
): Set<NavEntryId> {
  const chain = new Set<NavEntryId>();
  let curId = activeNavEntryId;
  while (curId && !chain.has(curId)) {
    const entry = findById(stack, curId);
    if (!entry) break;
    chain.add(entry.entryId);
    curId = entry.openedFromEntryId ?? null;
  }
  return chain;
}

/**
 * Collapses adjacent duplicate views along the parent chain (`child.surfaceId === parent.surfaceId`)
 * so path compression never leaves a no-op self-transition like `Files -> Files`.
 */
function collapseAdjacentDuplicates(
  stack: NavEntry[],
  activeNavEntryId: NavEntryId | null,
): NavStateSlice {
  let entries = stack.map((e) => ({ ...e }));
  let active = activeNavEntryId;

  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < entries.length; i++) {
      const child = entries[i]!;
      if (!child.openedFromEntryId) continue;
      const parent = entries.find((e) => e.entryId === child.openedFromEntryId);
      if (!parent) {
        child.openedFromEntryId = undefined;
        changed = true;
        break;
      }
      if (parent.surfaceId === child.surfaceId) {
        const dropId = child.entryId;
        const keepId = parent.entryId;
        entries = entries
          .filter((e) => e.entryId !== dropId)
          .map((e) =>
            e.openedFromEntryId === dropId
              ? { ...e, openedFromEntryId: keepId }
              : e,
          );
        if (active === dropId) {
          active = keepId;
        }
        changed = true;
        break;
      }
    }
  }

  if (active && !entries.some((e) => e.entryId === active)) {
    active = null;
  }
  return { navStack: entries, activeNavEntryId: active };
}

/**
 * Removes a single `NavEntry` while path-compressing dependents (`x.openedFromEntryId -> E.openedFromEntryId`)
 * and collapsing any newly created adjacent duplicates.
 */
export function removeNavEntryWithStitch(
  slice: NavStateSlice,
  targetEntryId: NavEntryId,
): NavStateSlice {
  const target = findById(slice.navStack, targetEntryId);
  if (!target) return slice;

  const replacementParent = target.openedFromEntryId;
  const stitched: NavEntry[] = slice.navStack
    .filter((e) => e.entryId !== targetEntryId)
    .map((e) =>
      e.openedFromEntryId === targetEntryId
        ? { ...e, openedFromEntryId: replacementParent }
        : { ...e },
    );

  const nextActive =
    slice.activeNavEntryId === targetEntryId
      ? (replacementParent ?? null)
      : slice.activeNavEntryId;

  return collapseAdjacentDuplicates(stitched, nextActive);
}

/**
 * Enforces the bounded `MAX_NAV_STACK_ENTRIES` limit using active-chain-protected eviction:
 * evicts the oldest entry NOT on `activeChain` first (stitching + collapsing), only evicting
 * the root of `activeChain` if every entry belongs to `activeChain`.
 */
export function pruneNavStackProtected(
  slice: NavStateSlice,
  maxEntries: number = MAX_NAV_STACK_ENTRIES,
): NavStateSlice {
  let cur = slice;
  while (cur.navStack.length > maxEntries) {
    const activeChain = computeActiveChain(cur.navStack, cur.activeNavEntryId);
    const victim =
      cur.navStack.find((e) => !activeChain.has(e.entryId)) ??
      cur.navStack.find((e) => !e.openedFromEntryId && e.entryId !== cur.activeNavEntryId) ??
      cur.navStack[0];
    if (!victim) break;
    cur = removeNavEntryWithStitch(cur, victim.entryId);
  }
  return cur;
}

/**
 * Records an explicit `Open(surfaceId, fromEntryId?)`:
 * - Idempotently folds if current active entry already has `(surfaceId, fromEntryId)` or if
 *   `fromEntryId` points to the same `surfaceId` (prevents self-loops & repeat-click bloat).
 * - Otherwise appends a fresh `NavEntry` and enforces active-chain-protected 64-entry cap.
 */
export function navRecordOpen(
  slice: NavStateSlice,
  surfaceId: SurfaceId,
  fromEntryId?: NavEntryId,
  idFactory: () => NavEntryId = allocateNavEntryId,
): NavStateSlice {
  const validFrom = fromEntryId && findById(slice.navStack, fromEntryId) ? fromEntryId : undefined;
  const curActive = findById(slice.navStack, slice.activeNavEntryId);
  if (
    curActive &&
    curActive.surfaceId === surfaceId &&
    curActive.openedFromEntryId === validFrom
  ) {
    return slice;
  }
  if (validFrom) {
    const fromEntry = findById(slice.navStack, validFrom);
    if (fromEntry && fromEntry.surfaceId === surfaceId) {
      return {
        navStack: slice.navStack,
        activeNavEntryId: fromEntry.entryId,
      };
    }
  }
  const nextEntry: NavEntry = {
    entryId: idFactory(),
    surfaceId,
    ...(validFrom ? { openedFromEntryId: validFrom } : {}),
  };
  return pruneNavStackProtected({
    navStack: [...slice.navStack, nextEntry],
    activeNavEntryId: nextEntry.entryId,
  });
}

/**
 * Updates `activeNavEntryId` on desktop `Focus` / `Switch(surfaceId)` WITHOUT rewriting
 * any existing entry's `openedFromEntryId`.
 */
export function navFocusSurface(
  slice: NavStateSlice,
  surfaceId: SurfaceId,
  idFactory: () => NavEntryId = allocateNavEntryId,
): NavStateSlice {
  for (let i = slice.navStack.length - 1; i >= 0; i--) {
    if (slice.navStack[i]!.surfaceId === surfaceId) {
      return {
        navStack: slice.navStack,
        activeNavEntryId: slice.navStack[i]!.entryId,
      };
    }
  }
  const rootEntry: NavEntry = {
    entryId: idFactory(),
    surfaceId,
  };
  return pruneNavStackProtected({
    navStack: [...slice.navStack, rootEntry],
    activeNavEntryId: rootEntry.entryId,
  });
}

/**
 * Compact-mode `Back`: consumes current `activeNavEntryId`, path-compresses dependents,
 * and moves `activeNavEntryId` to `cur.openedFromEntryId ?? null`.
 * Callers MUST bind `compositor.setCanHandleBack(next.activeNavEntryId !== null)`.
 */
export function navPopBack(slice: NavStateSlice): NavStateSlice {
  if (!slice.activeNavEntryId) return slice;
  return removeNavEntryWithStitch(slice, slice.activeNavEntryId);
}

/**
 * Removes ALL entries for a closed `surfaceId`, stitching and collapsing adjacent duplicates.
 * If `desktopFallbackSurface` is provided (desktop mode after `leafMru` fallback), aligns
 * `activeNavEntryId` via `navFocusSurface` when the active entry was removed.
 */
export function navCloseSurface(
  slice: NavStateSlice,
  surfaceId: SurfaceId,
  desktopFallbackSurface: SurfaceId | null,
  idFactory: () => NavEntryId = allocateNavEntryId,
): NavStateSlice {
  const activeWasClosed =
    findById(slice.navStack, slice.activeNavEntryId)?.surfaceId === surfaceId;
  let cur = slice;
  while (true) {
    const found = cur.navStack.find((e) => e.surfaceId === surfaceId);
    if (!found) break;
    cur = removeNavEntryWithStitch(cur, found.entryId);
  }
  if (activeWasClosed && desktopFallbackSurface !== null) {
    return navFocusSurface(cur, desktopFallbackSurface, idFactory);
  }
  return cur;
}
