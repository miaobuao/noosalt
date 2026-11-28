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
  right: number;
  bottom: number;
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
    right: r.x + r.width,
    bottom: r.y + r.height,
  };
}

function isCompactViewport(origin: CenterRect, target: CenterRect): boolean {
  const vw = Math.max(1, window.innerWidth || 1280);
  const vh = Math.max(1, window.innerHeight || 800);
  const coverage = (target.width * target.height) / (vw * vh);
  const originInside =
    origin.cx >= target.x &&
    origin.cx <= target.right &&
    origin.cy >= target.y &&
    origin.cy <= target.bottom;
  return originInside || (coverage > 0.72 && vw < 760);
}

/**
 * Animates a window title bar / tab bar element in lockstep with the Stage's
 * parabolic `playOpen` animation on its companion app iframe.
 *
 * Uses the exact same parabolic trajectory, scale curve, duration, easing, and
 * shared viewport pivot (`targetRect` center expressed in `chromeEl` local coords)
 * so the title bar and app content fly together as a single rigid window.
 */
export function playChromeParabolicOpen(
  chromeEl: HTMLElement,
  rawTargetRect: Rect,
  rawOriginRect: Rect | undefined,
  onComplete?: () => void,
  initialTimeMs = 0,
): Animation | null {
  const target = toCenterRect(rawTargetRect);
  if (!target || typeof chromeEl.animate !== "function") {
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

  const chromeBounds = chromeEl.getBoundingClientRect();
  const pivotX = target.cx - chromeBounds.left;
  const pivotY = target.cy - chromeBounds.top;
  const transformOrigin = `${pivotX.toFixed(1)}px ${pivotY.toFixed(1)}px`;

  const origin = rawOriginRect ? toCenterRect(rawOriginRect) : null;
  if (!origin) {
    try {
      const anim = chromeEl.animate(
        [
          {
            opacity: 0,
            transformOrigin,
            transform: "scale(0.975)",
            borderTopLeftRadius: "10px",
            borderTopRightRadius: "10px",
          },
          {
            opacity: 1,
            transformOrigin,
            transform: "scale(1)",
            borderTopLeftRadius: "0px",
            borderTopRightRadius: "0px",
          },
        ],
        { duration: 200, easing: "cubic-bezier(0.16, 1, 0.3, 1)" },
      );
      anim.onfinish = anim.oncancel = () => onComplete?.();
      return anim;
    } catch {
      onComplete?.();
      return null;
    }
  }

  const dx0 = origin.cx - target.cx;
  const dy0 = origin.cy - target.cy;
  const absDx = Math.abs(dx0);
  const compact = isCompactViewport(origin, target);
  const arcLift = compact
    ? Math.min(36, absDx * 0.22)
    : Math.max(28, Math.min(130, absDx * 0.24));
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

  const steps = 11;
  const frames: Keyframe[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const u = t;
    const om = 1 - u;
    const x = om * om * dx0 + 2 * om * u * ctrlX;
    const y = om * om * dy0 + 2 * om * u * ctrlY;
    const scale = s0 + (1 - s0) * u;
    const radius = Math.max(0, Math.min(24, 24 * (1 - u)));
    const opacity = u < 0.16 ? 0.35 + 0.65 * (u / 0.16) : 1;
    frames.push({
      offset: t,
      opacity: Number(opacity.toFixed(3)),
      transformOrigin,
      transform: `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) scale(${scale.toFixed(4)})`,
      borderTopLeftRadius: `${radius.toFixed(1)}px`,
      borderTopRightRadius: `${radius.toFixed(1)}px`,
    });
  }

  try {
    const anim = chromeEl.animate(frames, {
      duration: compact ? 350 : 380,
      easing: "cubic-bezier(0.22, 0.85, 0.32, 1)",
    });
    if (initialTimeMs > 0) {
      try {
        anim.currentTime = Math.min(initialTimeMs, (compact ? 350 : 380) * 0.5);
      } catch {
        // Ignore engines that restrict setting currentTime before ready.
      }
    }
    anim.onfinish = anim.oncancel = () => onComplete?.();
    return anim;
  } catch {
    onComplete?.();
    return null;
  }
}
