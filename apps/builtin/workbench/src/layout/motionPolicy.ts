import type { SurfaceTransitionSpec } from "@spacekernel/sdk";
import type { Rect } from "./types";

export interface MotionViewport {
  width: number;
  height: number;
}

const OPEN_ARC_EASING = "cubic-bezier(0.22, 0.85, 0.32, 1)";
const OPEN_FADE_EASING = "cubic-bezier(0.16, 1, 0.3, 1)";
const CLOSE_ARC_EASING = "cubic-bezier(0.4, 0, 0.2, 1)";
const CLOSE_FADE_EASING = "cubic-bezier(0.32, 0, 0.67, 0)";
const RELAYOUT_FLIP_EASING = "cubic-bezier(0.2, 0.9, 0.2, 1)";

function isPositiveRect(r: Rect | undefined): r is Rect {
  return Boolean(
    r &&
      Number.isFinite(r.x) &&
      Number.isFinite(r.y) &&
      Number.isFinite(r.width) &&
      Number.isFinite(r.height) &&
      r.width > 0 &&
      r.height > 0,
  );
}

function isCompactTrajectory(
  origin: Rect,
  target: Rect,
  viewport: MotionViewport,
): boolean {
  const vw = Math.max(1, viewport.width || 1280);
  const vh = Math.max(1, viewport.height || 800);
  const coverage = (target.width * target.height) / (vw * vh);
  const originCx = origin.x + origin.width / 2;
  const originCy = origin.y + origin.height / 2;
  const originInside =
    originCx >= target.x &&
    originCx <= target.x + target.width &&
    originCy >= target.y &&
    originCy <= target.y + target.height;
  return originInside || (coverage > 0.72 && vw < 760);
}

function computeArcLiftPx(
  origin: Rect,
  target: Rect,
  compact: boolean,
): number {
  const dx = origin.x + origin.width / 2 - (target.x + target.width / 2);
  const absDx = Math.abs(dx);
  return compact
    ? Math.min(36, absDx * 0.22)
    : Math.max(28, Math.min(130, absDx * 0.24));
}

/**
 * Single source of truth for Workbench window open transition policy.
 * Both the compositor Stage surface and the Workbench title bar execute this exact spec.
 */
export function planOpenTransition(
  originRect: Rect | undefined,
  targetRect: Rect,
  viewport: MotionViewport,
  opts?: { restoring?: boolean },
): SurfaceTransitionSpec {
  if (opts?.restoring || !isPositiveRect(targetRect)) {
    return { kind: "none" };
  }
  if (!isPositiveRect(originRect)) {
    return {
      kind: "fade_scale",
      fromScale: 0.975,
      durationMs: 200,
      easing: OPEN_FADE_EASING,
      borderRadiusPx: 10,
    };
  }
  const compact = isCompactTrajectory(originRect, targetRect, viewport);
  return {
    kind: "arc",
    originRect,
    arcLiftPx: Math.round(computeArcLiftPx(originRect, targetRect, compact)),
    durationMs: compact ? 350 : 380,
    easing: OPEN_ARC_EASING,
    borderRadiusPx: 24,
    elevation: true,
  };
}

/**
 * Single source of truth for Workbench window close / hide transition policy.
 */
export function planCloseTransition(
  originRect: Rect | undefined,
  fromRect: Rect | undefined,
  viewport: MotionViewport,
): SurfaceTransitionSpec {
  if (!isPositiveRect(fromRect)) {
    return { kind: "none" };
  }
  if (!isPositiveRect(originRect)) {
    return {
      kind: "fade_scale",
      fromScale: 0.955,
      durationMs: 165,
      easing: CLOSE_FADE_EASING,
      borderRadiusPx: 10,
    };
  }
  const compact = isCompactTrajectory(originRect, fromRect, viewport);
  return {
    kind: "arc",
    originRect,
    arcLiftPx: Math.round(computeArcLiftPx(originRect, fromRect, compact)),
    durationMs: compact ? 280 : 290,
    easing: CLOSE_ARC_EASING,
    borderRadiusPx: 24,
    elevation: true,
  };
}

/**
 * Relayout transition policy: disables FLIP interpolation during active
 * pointer dragging (divider resize / pinned pane resize / tab drag) so
 * surfaces track the pointer 1:1 with zero rubber-banding.
 */
export function planRelayoutTransition(
  interactiveDragging: boolean,
): SurfaceTransitionSpec {
  if (interactiveDragging) {
    return { kind: "none" };
  }
  return {
    kind: "flip",
    durationMs: 230,
    easing: RELAYOUT_FLIP_EASING,
  };
}
