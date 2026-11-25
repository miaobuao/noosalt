export type SplitDirection = "horizontal" | "vertical";
export type FocusDirection = "left" | "right" | "up" | "down";

export interface PaneLeafNode {
  kind: "leaf";
  paneId: string;
}

export interface SplitNode {
  kind: "split";
  splitId: string;
  direction: SplitDirection;
  ratio: number;
  first: LayoutNode;
  second: LayoutNode;
}

export type LayoutNode = PaneLeafNode | SplitNode;

export interface TerminalTab {
  id: string;
  title: string;
  root: LayoutNode;
  activePaneId: string;
  zoomedPaneId: string | null;
}

export function clampSplitRatio(ratio: number): number {
  if (!Number.isFinite(ratio)) return 0.5;
  return Math.min(0.85, Math.max(0.15, ratio));
}

export function createLeaf(paneId: string): PaneLeafNode {
  return { kind: "leaf", paneId };
}

export function containsPane(node: LayoutNode, paneId: string): boolean {
  if (node.kind === "leaf") return node.paneId === paneId;
  return containsPane(node.first, paneId) || containsPane(node.second, paneId);
}

export function listLeafPaneIds(node: LayoutNode): string[] {
  if (node.kind === "leaf") return [node.paneId];
  return [...listLeafPaneIds(node.first), ...listLeafPaneIds(node.second)];
}

export function countPanes(node: LayoutNode): number {
  if (node.kind === "leaf") return 1;
  return countPanes(node.first) + countPanes(node.second);
}

export function splitPane(
  node: LayoutNode,
  targetPaneId: string,
  direction: SplitDirection,
  newPaneId: string,
  splitId: string,
): LayoutNode {
  if (node.kind === "leaf") {
    if (node.paneId !== targetPaneId) return node;
    return {
      kind: "split",
      splitId,
      direction,
      ratio: 0.5,
      first: node,
      second: createLeaf(newPaneId),
    };
  }
  const nextFirst = splitPane(
    node.first,
    targetPaneId,
    direction,
    newPaneId,
    splitId,
  );
  if (nextFirst !== node.first) {
    return { ...node, first: nextFirst };
  }
  const nextSecond = splitPane(
    node.second,
    targetPaneId,
    direction,
    newPaneId,
    splitId,
  );
  if (nextSecond !== node.second) {
    return { ...node, second: nextSecond };
  }
  return node;
}

export function removePane(
  node: LayoutNode,
  targetPaneId: string,
): LayoutNode | null {
  if (node.kind === "leaf") {
    return node.paneId === targetPaneId ? null : node;
  }
  const firstContains = containsPane(node.first, targetPaneId);
  if (firstContains) {
    const nextFirst = removePane(node.first, targetPaneId);
    if (!nextFirst) return node.second;
    return { ...node, first: nextFirst };
  }
  const secondContains = containsPane(node.second, targetPaneId);
  if (secondContains) {
    const nextSecond = removePane(node.second, targetPaneId);
    if (!nextSecond) return node.first;
    return { ...node, second: nextSecond };
  }
  return node;
}

export function updateSplitRatio(
  node: LayoutNode,
  splitId: string,
  ratio: number,
): LayoutNode {
  if (node.kind === "leaf") return node;
  const clamped = clampSplitRatio(ratio);
  if (node.splitId === splitId) {
    return { ...node, ratio: clamped };
  }
  const nextFirst = updateSplitRatio(node.first, splitId, clamped);
  if (nextFirst !== node.first) {
    return { ...node, first: nextFirst };
  }
  const nextSecond = updateSplitRatio(node.second, splitId, clamped);
  if (nextSecond !== node.second) {
    return { ...node, second: nextSecond };
  }
  return node;
}

export function equalizeSplits(node: LayoutNode): LayoutNode {
  if (node.kind === "leaf") return node;
  return {
    ...node,
    ratio: 0.5,
    first: equalizeSplits(node.first),
    second: equalizeSplits(node.second),
  };
}

interface LeafRect {
  paneId: string;
  x0: number;
  y0: number;
  x1: number;
  y1: number;
  cx: number;
  cy: number;
}

function collectLeafRects(
  node: LayoutNode,
  x0: number,
  y0: number,
  x1: number,
  y1: number,
  out: LeafRect[],
): void {
  if (node.kind === "leaf") {
    out.push({
      paneId: node.paneId,
      x0,
      y0,
      x1,
      y1,
      cx: (x0 + x1) / 2,
      cy: (y0 + y1) / 2,
    });
    return;
  }
  if (node.direction === "horizontal") {
    const mx = x0 + (x1 - x0) * node.ratio;
    collectLeafRects(node.first, x0, y0, mx, y1, out);
    collectLeafRects(node.second, mx, y0, x1, y1, out);
  } else {
    const my = y0 + (y1 - y0) * node.ratio;
    collectLeafRects(node.first, x0, y0, x1, my, out);
    collectLeafRects(node.second, x0, my, x1, y1, out);
  }
}

export function findNeighborPane(
  root: LayoutNode,
  currentPaneId: string,
  dir: FocusDirection,
): string | null {
  const rects: LeafRect[] = [];
  collectLeafRects(root, 0, 0, 1, 1, rects);
  const current = rects.find((r) => r.paneId === currentPaneId);
  if (!current) return null;

  const eps = 1e-4;
  let bestId: string | null = null;
  let bestScore = Infinity;

  for (const cand of rects) {
    if (cand.paneId === currentPaneId) continue;

    let primaryDist = Infinity;
    let overlap = 0;
    let perpDist = 0;

    if (dir === "left") {
      if (cand.x1 > current.x0 + eps && cand.cx >= current.cx - eps) continue;
      primaryDist = Math.max(0, current.x0 - cand.x1);
      overlap = Math.max(
        0,
        Math.min(current.y1, cand.y1) - Math.max(current.y0, cand.y0),
      );
      perpDist = Math.abs(current.cy - cand.cy);
    } else if (dir === "right") {
      if (cand.x0 < current.x1 - eps && cand.cx <= current.cx + eps) continue;
      primaryDist = Math.max(0, cand.x0 - current.x1);
      overlap = Math.max(
        0,
        Math.min(current.y1, cand.y1) - Math.max(current.y0, cand.y0),
      );
      perpDist = Math.abs(current.cy - cand.cy);
    } else if (dir === "up") {
      if (cand.y1 > current.y0 + eps && cand.cy >= current.cy - eps) continue;
      primaryDist = Math.max(0, current.y0 - cand.y1);
      overlap = Math.max(
        0,
        Math.min(current.x1, cand.x1) - Math.max(current.x0, cand.x0),
      );
      perpDist = Math.abs(current.cx - cand.cx);
    } else {
      if (cand.y0 < current.y1 - eps && cand.cy <= current.cy + eps) continue;
      primaryDist = Math.max(0, cand.y0 - current.y1);
      overlap = Math.max(
        0,
        Math.min(current.x1, cand.x1) - Math.max(current.x0, cand.x0),
      );
      perpDist = Math.abs(current.cx - cand.cx);
    }

    const overlapPenalty = overlap > eps ? 0 : 10;
    const score = overlapPenalty + primaryDist * 4 + perpDist - overlap * 0.5;
    if (score < bestScore) {
      bestScore = score;
      bestId = cand.paneId;
    }
  }

  return bestId;
}
