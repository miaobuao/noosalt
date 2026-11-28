import type { SurfaceTransitionSpec } from "@spacekernel/sdk";
import type { Rect } from "./types";

function prefersReducedMotion(): boolean {
  try {
    return Boolean(
      typeof window !== "undefined" &&
        window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    );
  } catch {
    return false;
  }
}

interface CenterRect extends Rect {
  cx: number;
  cy: number;
}

function toCenterRect(r: Rect): CenterRect | null {
  if (
    !Number.isFinite(r.x) ||
    !Number.isFinite(r.y) ||
    !Number.isFinite(r.width) ||
    !Number.isFinite(r.height) ||
    r.width <= 0 ||
    r.height <= 0
  ) {
    return null;
  }
  return {
    ...r,
    cx: r.x + r.width / 2,
    cy: r.y + r.height / 2,
  };
}

/**
 * Executes the exact declarative `SurfaceTransitionSpec` planned by `motionPolicy.ts`
 * on a Workbench title bar element around the shared viewport pivot (`targetRect` center),
 * keeping title bar and Stage surface in rigid-body lockstep without duplicating policy.
 */
export function playChromeTransition(
  chromeEl: HTMLElement,
  rawTargetRect: Rect,
  spec: SurfaceTransitionSpec | undefined,
  onComplete?: () => void,
  initialTimeMs = 0,
): Animation | null {
  const target = toCenterRect(rawTargetRect);
  if (
    !target ||
    !spec ||
    spec.kind === "none" ||
    spec.kind === "flip" ||
    typeof chromeEl.animate !== "function"
  ) {
    onComplete?.();
    return null;
  }

  if (prefersReducedMotion()) {
    try {
      const anim = chromeEl.animate([{ opacity: 0 }, { opacity: 1 }], {
        duration: 90,
        easing: "ease-out",
      });
      anim.onfinish = anim.oncancel = () => onComplete?.();
      return anim;
    } catch {
      onComplete?.();
      return null;
    }
  }

  const duration = Math.max(0, spec.durationMs);
  if (duration <= 0) {
    onComplete?.();
    return null;
  }

  const chromeBounds = chromeEl.getBoundingClientRect();
  const pivotX = target.cx - chromeBounds.left;
  const pivotY = target.cy - chromeBounds.top;
  const transformOrigin = `${pivotX.toFixed(1)}px ${pivotY.toFixed(1)}px`;

  if (spec.kind === "fade_scale") {
    const radius = Math.max(0, spec.borderRadiusPx ?? 0);
    try {
      const anim = chromeEl.animate(
        [
          {
            opacity: 0,
            transformOrigin,
            transform: `scale(${spec.fromScale.toFixed(4)})`,
            ...(radius > 0
              ? {
                  borderTopLeftRadius: `${radius.toFixed(1)}px`,
                  borderTopRightRadius: `${radius.toFixed(1)}px`,
                }
              : {}),
          },
          {
            opacity: 1,
            transformOrigin,
            transform: "scale(1)",
            ...(radius > 0
              ? { borderTopLeftRadius: "0px", borderTopRightRadius: "0px" }
              : {}),
          },
        ],
        {
          duration,
          easing: spec.easing ?? "cubic-bezier(0.16, 1, 0.3, 1)",
        },
      );
      if (initialTimeMs > 0) {
        try {
          anim.currentTime = Math.min(initialTimeMs, duration * 0.5);
        } catch {
          // Ignore engines restricting currentTime before ready.
        }
      }
      anim.onfinish = anim.oncancel = () => onComplete?.();
      return anim;
    } catch {
      onComplete?.();
      return null;
    }
  }

  const origin = toCenterRect(spec.originRect);
  if (!origin) {
    onComplete?.();
    return null;
  }

  const dx0 = origin.cx - target.cx;
  const dy0 = origin.cy - target.cy;
  const arcLift = Math.max(0, spec.arcLiftPx);
  const ctrlX = dx0 * 0.5;
  const rawCtrlY = dy0 * 0.5 - arcLift;
  const minSafeCtrlY = Math.min(dy0, -target.height * 0.14);
  const ctrlY = Math.max(rawCtrlY, minSafeCtrlY);
  const s0 = Math.max(
    0.05,
    Math.min(
      0.45,
      Math.min(
        origin.width / Math.max(1, target.width),
        origin.height / Math.max(1, target.height),
      ),
    ),
  );
  const maxRadius = Math.max(0, spec.borderRadiusPx ?? 0);

  const steps = 11;
  const frames: Keyframe[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const u = t;
    const om = 1 - u;
    const x = om * om * dx0 + 2 * om * u * ctrlX;
    const y = om * om * dy0 + 2 * om * u * ctrlY;
    const scale = s0 + (1 - s0) * u;
    const radius = maxRadius > 0 ? Math.max(0, maxRadius * (1 - u)) : 0;
    const opacity = u < 0.16 ? 0.35 + 0.65 * (u / 0.16) : 1;
    const frame: Keyframe = {
      offset: t,
      opacity: Number(opacity.toFixed(3)),
      transformOrigin,
      transform: `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) scale(${scale.toFixed(4)})`,
    };
    if (maxRadius > 0) {
      frame.borderTopLeftRadius = `${radius.toFixed(1)}px`;
      frame.borderTopRightRadius = `${radius.toFixed(1)}px`;
    }
    frames.push(frame);
  }

  try {
    const anim = chromeEl.animate(frames, {
      duration,
      easing: spec.easing ?? "cubic-bezier(0.22, 0.85, 0.32, 1)",
    });
    if (initialTimeMs > 0) {
      try {
        anim.currentTime = Math.min(initialTimeMs, duration * 0.5);
      } catch {
        // Ignore engines restricting currentTime before ready.
      }
    }
    anim.onfinish = anim.oncancel = () => onComplete?.();
    return anim;
  } catch {
    onComplete?.();
    return null;
  }
}
