export interface StageRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface ParsedRect extends StageRect {
  cx: number;
  cy: number;
  right: number;
  bottom: number;
}

export interface SurfaceTransitionSpec {
  kind?: "none" | "fade_scale" | "arc" | "flip";
  durationMs?: number;
  easing?: string;
  fromScale?: number;
  borderRadiusPx?: number;
  arcLiftPx?: number;
  elevation?: boolean;
  originRect?: StageRect | null;
}

export interface SurfaceStyleSpec {
  borderRadius?: number;
  elevation?: "flat" | "raised" | "floating";
  opacity?: number;
  clipRect?: StageRect | null;
}

export interface SurfaceFrameWire {
  surfaceId: string;
  visible: boolean;
  rect: StageRect;
  zOrder?: number;
  style?: SurfaceStyleSpec | null;
  enterTransition?: SurfaceTransitionSpec | null;
  exitTransition?: SurfaceTransitionSpec | null;
  relayoutTransition?: SurfaceTransitionSpec | null;
  interceptInactivePointer?: boolean;
}

export interface StageFrameMessage {
  shellLayer: "bottom" | "overlay";
  surfaces: SurfaceFrameWire[];
  seatTarget: string | null;
}

interface SceneEntry {
  iframe: HTMLIFrameElement;
  role: "wm" | "window";
  visible: boolean;
  lastRect: ParsedRect | null;
  closeAnim: Animation | null;
  shield: HTMLDivElement | null;
}

export interface StageSceneRuntime {
  registerSurface(surfaceId: string, iframe: HTMLIFrameElement, role: "wm" | "window"): void;
  unregisterSurface(surfaceId: string): void;
  isVisible(surfaceId: string): boolean;
  applyFrame(msg: StageFrameMessage): void;
  dispose(): void;
}

export const WM_OVERLAY_Z_INDEX = 1000;
const MAX_SURFACE_Z_ORDER = 400;
const MAX_TRANSITION_DURATION_MS = 1000;
const MAX_BORDER_RADIUS_PX = 64;
const MAX_ARC_LIFT_PX = 240;

const ALLOWED_EASING_KEYWORDS = new Set([
  "linear",
  "ease",
  "ease-in",
  "ease-out",
  "ease-in-out",
]);

const CUBIC_BEZIER_RE =
  /^cubic-bezier\(\s*([+-]?(?:\d+\.?\d*|\.\d+))\s*,\s*([+-]?(?:\d+\.?\d*|\.\d+))\s*,\s*([+-]?(?:\d+\.?\d*|\.\d+))\s*,\s*([+-]?(?:\d+\.?\d*|\.\d+))\s*\)$/i;

export function clampSurfaceZOrder(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(MAX_SURFACE_Z_ORDER, Math.floor(n)));
}

export function computeSurfaceZIndex(rawZOrder: unknown): number {
  return 10 + clampSurfaceZOrder(rawZOrder) * 2;
}

export function clampTransitionDurationMs(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(MAX_TRANSITION_DURATION_MS, Math.round(n));
}

export function clampBorderRadiusPx(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(MAX_BORDER_RADIUS_PX, n);
}

export function clampOpacity(raw: unknown): number | null {
  const n = Number(raw);
  if (!Number.isFinite(n)) return null;
  return Math.max(0, Math.min(1, n));
}

export function sanitizeCssEasing(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const lower = trimmed.toLowerCase();
  if (ALLOWED_EASING_KEYWORDS.has(lower)) {
    return lower;
  }
  const match = CUBIC_BEZIER_RE.exec(trimmed);
  if (!match) return fallback;
  const x1 = Number(match[1]);
  const y1 = Number(match[2]);
  const x2 = Number(match[3]);
  const y2 = Number(match[4]);
  if (
    !Number.isFinite(x1) ||
    !Number.isFinite(y1) ||
    !Number.isFinite(x2) ||
    !Number.isFinite(y2)
  ) {
    return fallback;
  }
  if (x1 < 0 || x1 > 1 || x2 < 0 || x2 > 1 || y1 < -2 || y1 > 3 || y2 < -2 || y2 > 3) {
    return fallback;
  }
  return `cubic-bezier(${x1}, ${y1}, ${x2}, ${y2})`;
}

export function createStageSceneRuntime(options: {
  stageRoot: HTMLElement | null;
  onInactiveSurfacePointer?: (surfaceId: string) => void;
}): StageSceneRuntime {
  const { stageRoot, onInactiveSurfacePointer } = options;
  const entries = new Map<string, SceneEntry>();

  function prefersReducedMotion(): boolean {
    try {
      return Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
    } catch {
      return false;
    }
  }

  function parsePositiveRect(raw: StageRect | null | undefined): ParsedRect | null {
    if (!raw || typeof raw !== "object") return null;
    const x = Number(raw.x);
    const y = Number(raw.y);
    const width = Number(raw.width);
    const height = Number(raw.height);
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(width) || !Number.isFinite(height)) {
      return null;
    }
    if (width <= 0 || height <= 0) return null;
    return {
      x,
      y,
      width,
      height,
      cx: x + width / 2,
      cy: y + height / 2,
      right: x + width,
      bottom: y + height,
    };
  }

  function rectsApproxEqual(a: ParsedRect, b: ParsedRect): boolean {
    return (
      Math.abs(a.x - b.x) < 1.5 &&
      Math.abs(a.y - b.y) < 1.5 &&
      Math.abs(a.width - b.width) < 1.5 &&
      Math.abs(a.height - b.height) < 1.5
    );
  }

  function elevationShadow(tier: string | undefined): string {
    if (tier === "floating") {
      return "0 14px 40px rgba(15, 23, 42, 0.22), 0 2px 8px rgba(15, 23, 42, 0.12)";
    }
    if (tier === "raised") {
      return "0 8px 24px rgba(15, 23, 42, 0.14), 0 1px 4px rgba(15, 23, 42, 0.08)";
    }
    return "";
  }

  function applyVisualStyle(
    iframe: HTMLIFrameElement,
    rect: ParsedRect | null,
    styleSpec: SurfaceStyleSpec | null | undefined,
  ): void {
    if (!styleSpec || typeof styleSpec !== "object") {
      iframe.style.borderRadius = "";
      iframe.style.boxShadow = "";
      iframe.style.opacity = "";
      iframe.style.clipPath = "";
      return;
    }
    const radius = clampBorderRadiusPx(styleSpec.borderRadius);
    iframe.style.borderRadius = radius > 0 ? `${radius.toFixed(1)}px` : "";
    iframe.style.boxShadow = elevationShadow(styleSpec.elevation);
    const opacity = clampOpacity(styleSpec.opacity);
    iframe.style.opacity = opacity !== null && opacity < 1 ? opacity.toFixed(3) : "";

    const clip = parsePositiveRect(styleSpec.clipRect);
    if (clip && rect) {
      const top = Math.max(0, clip.y - rect.y);
      const left = Math.max(0, clip.x - rect.x);
      const right = Math.max(0, rect.right - clip.right);
      const bottom = Math.max(0, rect.bottom - clip.bottom);
      if (top > 0 || left > 0 || right > 0 || bottom > 0) {
        iframe.style.clipPath = `inset(${top.toFixed(1)}px ${right.toFixed(1)}px ${bottom.toFixed(1)}px ${left.toFixed(1)}px)`;
      } else {
        iframe.style.clipPath = "";
      }
    } else {
      iframe.style.clipPath = "";
    }
  }

  function removeShield(entry: SceneEntry): void {
    if (!entry.shield) return;
    try {
      entry.shield.remove();
    } catch {
      // Ignore DOM detach errors.
    }
    entry.shield = null;
  }

  function syncPointerShield(
    surfaceId: string,
    entry: SceneEntry,
    rect: ParsedRect | null,
    zIndex: number,
    active: boolean,
  ): void {
    if (!active || !stageRoot || !rect) {
      removeShield(entry);
      return;
    }
    let shield = entry.shield;
    if (!shield) {
      shield = document.createElement("div");
      shield.className = "sk-surface-pointer-shield";
      shield.dataset.surfaceShield = surfaceId;
      shield.style.position = entry.iframe.style.position || "absolute";
      shield.style.background = "transparent";
      shield.style.margin = "0";
      shield.style.padding = "0";
      shield.style.border = "0";
      shield.addEventListener("pointerdown", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        onInactiveSurfacePointer?.(surfaceId);
      });
      stageRoot.appendChild(shield);
      entry.shield = shield;
    }
    shield.style.left = `${Math.round(rect.x)}px`;
    shield.style.top = `${Math.round(rect.y)}px`;
    shield.style.width = `${Math.max(0, Math.round(rect.width))}px`;
    shield.style.height = `${Math.max(0, Math.round(rect.height))}px`;
    shield.style.zIndex = String(zIndex + 1);
  }

  function buildArcKeyframes(
    origin: ParsedRect,
    target: ParsedRect,
    spec: SurfaceTransitionSpec,
    reverse: boolean,
  ): Keyframe[] {
    const dx0 = origin.cx - target.cx;
    const dy0 = origin.cy - target.cy;
    const rawArcLift = Number(spec.arcLiftPx || 0);
    const arcLift = Number.isFinite(rawArcLift)
      ? Math.max(0, Math.min(MAX_ARC_LIFT_PX, rawArcLift))
      : 0;
    const ctrlX = dx0 * 0.5;
    const rawCtrlY = dy0 * 0.5 - arcLift;
    const minSafeCtrlY = Math.min(dy0, -target.height * 0.14);
    const ctrlY = Math.max(rawCtrlY, minSafeCtrlY);
    const s0 = Math.max(
      0.05,
      Math.min(
        0.45,
        Math.min(origin.width / Math.max(1, target.width), origin.height / Math.max(1, target.height)),
      ),
    );
    const maxRadius = clampBorderRadiusPx(spec.borderRadiusPx);
    const useElevation = Boolean(spec.elevation);
    const steps = 11;
    const frames: Keyframe[] = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const u = reverse ? 1 - t : t;
      const om = 1 - u;
      const x = om * om * dx0 + 2 * om * u * ctrlX;
      const y = om * om * dy0 + 2 * om * u * ctrlY;
      const scale = s0 + (1 - s0) * u;
      const radius = maxRadius > 0 ? Math.max(0, maxRadius * (1 - u)) : 0;
      const air = Math.sin(Math.PI * u);
      const opacity = reverse
        ? u < 0.22
          ? u / 0.22
          : 1
        : u < 0.16
          ? 0.35 + 0.65 * (u / 0.16)
          : 1;
      const frame: Keyframe = {
        offset: t,
        opacity: Number(opacity.toFixed(3)),
        transformOrigin: "center center",
        transform: `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) scale(${scale.toFixed(4)})`,
      };
      if (maxRadius > 0) {
        frame.borderRadius = `${radius.toFixed(1)}px`;
      }
      if (useElevation) {
        frame.boxShadow =
          air > 0.02
            ? `0 ${(20 * air).toFixed(1)}px ${(48 * air).toFixed(1)}px rgba(15,23,42,${(0.24 * air).toFixed(3)})`
            : "none";
      }
      frames.push(frame);
    }
    return frames;
  }

  function cancelPendingClose(entry: SceneEntry): void {
    if (!entry.closeAnim) return;
    const prev = entry.closeAnim;
    entry.closeAnim = null;
    try {
      prev.cancel();
    } catch {
      // Ignore cancel errors.
    }
  }

  function playEnterTransition(
    entry: SceneEntry,
    targetRect: ParsedRect,
    spec: SurfaceTransitionSpec | null | undefined,
  ): void {
    cancelPendingClose(entry);
    if (!spec || spec.kind === "none") return;
    const duration = clampTransitionDurationMs(spec.durationMs);
    if (duration <= 0) return;
    if (prefersReducedMotion()) {
      try {
        entry.iframe.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 90, easing: "ease-out" });
      } catch {
        // Ignore WAAPI errors.
      }
      return;
    }
    if (spec.kind === "fade_scale") {
      const rawScale = Number(spec.fromScale);
      const fromScale = Number.isFinite(rawScale)
        ? Math.max(0.25, Math.min(1.5, rawScale))
        : 0.975;
      const radius = clampBorderRadiusPx(spec.borderRadiusPx);
      try {
        entry.iframe.animate(
          [
            {
              opacity: 0,
              transformOrigin: "center center",
              transform: `scale(${fromScale.toFixed(4)})`,
              ...(radius > 0 ? { borderRadius: `${radius.toFixed(1)}px` } : {}),
            },
            {
              opacity: 1,
              transformOrigin: "center center",
              transform: "scale(1)",
              ...(radius > 0 ? { borderRadius: "0px" } : {}),
            },
          ],
          { duration, easing: sanitizeCssEasing(spec.easing, "cubic-bezier(0.16, 1, 0.3, 1)") },
        );
      } catch {
        // Ignore WAAPI errors.
      }
      return;
    }
    if (spec.kind === "arc") {
      const origin = parsePositiveRect(spec.originRect);
      if (!origin) return;
      try {
        entry.iframe.animate(buildArcKeyframes(origin, targetRect, spec, false), {
          duration,
          easing: sanitizeCssEasing(spec.easing, "cubic-bezier(0.22, 0.85, 0.32, 1)"),
        });
      } catch {
        // Ignore WAAPI errors.
      }
    }
  }

  function playExitTransition(
    entry: SceneEntry,
    fromRect: ParsedRect | null,
    spec: SurfaceTransitionSpec | null | undefined,
    onComplete: () => void,
  ): void {
    cancelPendingClose(entry);
    if (!spec || spec.kind === "none" || !fromRect || prefersReducedMotion()) {
      onComplete();
      return;
    }
    const duration = clampTransitionDurationMs(spec.durationMs);
    if (duration <= 0) {
      onComplete();
      return;
    }
    let anim: Animation | null = null;
    try {
      if (spec.kind === "arc") {
        const origin = parsePositiveRect(spec.originRect);
        if (origin) {
          anim = entry.iframe.animate(buildArcKeyframes(origin, fromRect, spec, true), {
            duration,
            easing: sanitizeCssEasing(spec.easing, "cubic-bezier(0.4, 0, 0.2, 1)"),
          });
        }
      } else if (spec.kind === "fade_scale") {
        const rawScale = Number(spec.fromScale);
        const toScale = Number.isFinite(rawScale)
          ? Math.max(0.25, Math.min(1.5, rawScale))
          : 0.955;
        const radius = clampBorderRadiusPx(spec.borderRadiusPx);
        anim = entry.iframe.animate(
          [
            {
              opacity: 1,
              transformOrigin: "center center",
              transform: "scale(1)",
              ...(radius > 0 ? { borderRadius: "0px" } : {}),
            },
            {
              opacity: 0,
              transformOrigin: "center center",
              transform: `scale(${toScale.toFixed(4)})`,
              ...(radius > 0 ? { borderRadius: `${radius.toFixed(1)}px` } : {}),
            },
          ],
          { duration, easing: sanitizeCssEasing(spec.easing, "cubic-bezier(0.32, 0, 0.67, 0)") },
        );
      }
    } catch {
      anim = null;
    }
    if (!anim) {
      onComplete();
      return;
    }
    entry.closeAnim = anim;
    const finish = () => {
      if (entry.closeAnim === anim) {
        entry.closeAnim = null;
      }
      onComplete();
    };
    anim.onfinish = finish;
    anim.oncancel = finish;
  }

  function playRelayoutTransition(
    entry: SceneEntry,
    prevRect: ParsedRect | null,
    nextRect: ParsedRect | null,
    spec: SurfaceTransitionSpec | null | undefined,
  ): void {
    if (!spec || spec.kind !== "flip" || prefersReducedMotion()) return;
    if (!prevRect || !nextRect || rectsApproxEqual(prevRect, nextRect)) return;
    const duration = clampTransitionDurationMs(spec.durationMs);
    if (duration <= 0) return;
    const dx = prevRect.x - nextRect.x;
    const dy = prevRect.y - nextRect.y;
    const sx = Math.max(0.25, Math.min(4, prevRect.width / nextRect.width));
    const sy = Math.max(0.25, Math.min(4, prevRect.height / nextRect.height));
    try {
      entry.iframe.animate(
        [
          {
            transformOrigin: "0 0",
            transform: `translate(${dx.toFixed(1)}px,${dy.toFixed(1)}px) scale(${sx.toFixed(4)},${sy.toFixed(4)})`,
          },
          { transformOrigin: "0 0", transform: "translate(0px,0px) scale(1,1)" },
        ],
        { duration, easing: sanitizeCssEasing(spec.easing, "cubic-bezier(0.2, 0.9, 0.2, 1)") },
      );
    } catch {
      // Ignore WAAPI errors.
    }
  }

  return {
    registerSurface(surfaceId, iframe, role) {
      const prev = entries.get(surfaceId);
      if (prev) {
        cancelPendingClose(prev);
        removeShield(prev);
      }
      entries.set(surfaceId, {
        iframe,
        role,
        visible: role === "wm",
        lastRect: null,
        closeAnim: null,
        shield: null,
      });
    },

    unregisterSurface(surfaceId) {
      const entry = entries.get(surfaceId);
      if (!entry) return;
      entries.delete(surfaceId);
      cancelPendingClose(entry);
      removeShield(entry);
    },

    isVisible(surfaceId) {
      const entry = entries.get(surfaceId);
      return Boolean(entry && entry.visible);
    },

    applyFrame(msg) {
      const shellLayer = msg.shellLayer === "overlay" ? "overlay" : "bottom";
      const seatTarget = msg.seatTarget;
      const wmEntry = entries.get("wm");
      if (wmEntry) {
        wmEntry.iframe.style.zIndex = shellLayer === "overlay" ? String(WM_OVERLAY_Z_INDEX) : "1";
        wmEntry.iframe.style.display = "block";
        wmEntry.iframe.inert = false;
        wmEntry.visible = true;
      }

      const seen = new Set<string>(["wm"]);

      for (const spec of msg.surfaces) {
        const sid = String(spec.surfaceId || "");
        if (!sid || sid === "wm") continue;
        seen.add(sid);
        const entry = entries.get(sid);
        if (!entry) continue;

        const wasVisible = entry.visible;
        const prevRect = entry.lastRect;
        const visible = Boolean(spec.visible);
        const rect = spec.rect || { x: 0, y: 0, width: 0, height: 0 };
        entry.visible = visible;

        if (!visible) {
          entry.lastRect = null;
          removeShield(entry);
          entry.iframe.inert = true;
          if (document.activeElement === entry.iframe) {
            try {
              entry.iframe.blur();
            } catch {
              // Ignore blur error.
            }
          }
          if (wasVisible && prevRect) {
            playExitTransition(entry, prevRect, spec.exitTransition, () => {
              if (!entry.visible) {
                entry.iframe.style.display = "none";
              }
            });
          } else {
            cancelPendingClose(entry);
            entry.iframe.style.display = "none";
          }
        } else {
          cancelPendingClose(entry);
          const nextRect = parsePositiveRect({
            x: Math.round(Number(rect.x || 0)),
            y: Math.round(Number(rect.y || 0)),
            width: Math.max(0, Math.round(Number(rect.width || 0))),
            height: Math.max(0, Math.round(Number(rect.height || 0))),
          });
          const zIndex = computeSurfaceZIndex(spec.zOrder);
          entry.iframe.inert = false;
          entry.iframe.style.display = "block";
          entry.iframe.style.left = `${Math.round(Number(rect.x || 0))}px`;
          entry.iframe.style.top = `${Math.round(Number(rect.y || 0))}px`;
          entry.iframe.style.width = `${Math.max(0, Math.round(Number(rect.width || 0)))}px`;
          entry.iframe.style.height = `${Math.max(0, Math.round(Number(rect.height || 0)))}px`;
          entry.iframe.style.zIndex = String(zIndex);
          applyVisualStyle(entry.iframe, nextRect, spec.style);

          const needsShield =
            Boolean(spec.interceptInactivePointer) &&
            shellLayer === "bottom" &&
            seatTarget !== sid;
          syncPointerShield(sid, entry, nextRect, zIndex, needsShield);

          if (nextRect) {
            if (!wasVisible) {
              playEnterTransition(entry, nextRect, spec.enterTransition);
            } else if (prevRect) {
              playRelayoutTransition(entry, prevRect, nextRect, spec.relayoutTransition);
            }
            entry.lastRect = nextRect;
          }
        }
      }

      for (const [sid, entry] of entries.entries()) {
        if (seen.has(sid)) continue;
        entry.visible = false;
        entry.lastRect = null;
        cancelPendingClose(entry);
        removeShield(entry);
        entry.iframe.inert = true;
        entry.iframe.style.display = "none";
        if (document.activeElement === entry.iframe) {
          try {
            entry.iframe.blur();
          } catch {
            // Ignore blur error.
          }
        }
      }
    },

    dispose() {
      for (const entry of entries.values()) {
        cancelPendingClose(entry);
        removeShield(entry);
      }
      entries.clear();
    },
  };
}
