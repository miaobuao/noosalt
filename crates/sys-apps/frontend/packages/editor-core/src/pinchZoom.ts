export interface PinchFontZoomOptions {
  getFontSize: () => number;
  min: number;
  max: number;
  onChange: (nextSize: number) => void;
  onZoomActivity?: (size: number) => void;
}

export interface WheelZoomResult {
  nextSize: number;
  nextAccumulator: number;
}

const WHEEL_STEP_PX = 48;

export function clampZoomFontSize(
  size: number,
  min: number,
  max: number,
): number {
  if (!Number.isFinite(size)) return min;
  return Math.max(min, Math.min(max, Math.round(size)));
}

/**
 * Compute the new integer font size during a two-finger pinch gesture.
 * Uses natural proportional scaling from the pinch start distance so zooming
 * feels smooth without viewport/page magnification.
 */
export function computePinchedFontSize(
  startFontSize: number,
  startDistance: number,
  currentDistance: number,
  min: number,
  max: number,
): number {
  if (
    !Number.isFinite(startFontSize) ||
    !Number.isFinite(startDistance) ||
    !Number.isFinite(currentDistance) ||
    startDistance <= 0 ||
    currentDistance <= 0
  ) {
    return clampZoomFontSize(startFontSize, min, max);
  }
  const ratio = currentDistance / startDistance;
  return clampZoomFontSize(startFontSize * ratio, min, max);
}

/**
 * Compute font-size adjustment from a trackpad pinch (ctrl+wheel) delta.
 * Accumulates fractional trackpad deltas so small continuous gestures step
 * cleanly by 1px without jitter.
 */
export function computeWheelZoomFontSize(
  currentSize: number,
  deltaY: number,
  min: number,
  max: number,
  accumulator: number,
): WheelZoomResult {
  if (!Number.isFinite(deltaY) || deltaY === 0) {
    return { nextSize: currentSize, nextAccumulator: accumulator };
  }
  // Negative deltaY = fingers spreading apart (zoom in); positive = pinch in.
  const combined = accumulator - deltaY;
  const steps = Math.trunc(combined / WHEEL_STEP_PX);
  if (steps === 0) {
    return { nextSize: currentSize, nextAccumulator: combined };
  }
  const nextSize = clampZoomFontSize(currentSize + steps, min, max);
  const nextAccumulator = combined - steps * WHEEL_STEP_PX;
  return { nextSize, nextAccumulator };
}

function touchPairDistance(touches: TouchList): number {
  const a = touches.item(0);
  const b = touches.item(1);
  if (!a || !b) return 0;
  return Math.hypot(b.clientX - a.clientX, b.clientY - a.clientY);
}

/**
 * Attach two-finger pinch-to-zoom font-size handling (touch pinch, Safari
 * gesture prevention, and trackpad ctrl+wheel pinch) to an editor container.
 * Keeps single-finger scrolling native via `touch-action: pan-x pan-y` while
 * preventing browser page magnification.
 */
export function attachPinchFontZoom(
  el: HTMLElement,
  opts: PinchFontZoomOptions,
): () => void {
  const prevTouchAction = el.style.touchAction;
  el.style.touchAction = "pan-x pan-y";

  let pinching = false;
  let startDistance = 0;
  let startFontSize = opts.getFontSize();
  let lastAppliedSize = startFontSize;
  let wheelAccumulator = 0;

  const applySize = (nextSize: number) => {
    if (nextSize !== lastAppliedSize) {
      lastAppliedSize = nextSize;
      opts.onChange(nextSize);
    }
    opts.onZoomActivity?.(nextSize);
  };

  const onTouchStart = (e: TouchEvent) => {
    if (e.touches.length === 2) {
      const dist = touchPairDistance(e.touches);
      if (dist > 0) {
        pinching = true;
        startDistance = dist;
        startFontSize = opts.getFontSize();
        lastAppliedSize = startFontSize;
      }
    } else if (pinching) {
      pinching = false;
    }
  };

  const onTouchMove = (e: TouchEvent) => {
    if (e.touches.length !== 2) {
      if (pinching) pinching = false;
      return;
    }
    const dist = touchPairDistance(e.touches);
    if (dist <= 0) return;
    if (!pinching || startDistance <= 0) {
      pinching = true;
      startDistance = dist;
      startFontSize = opts.getFontSize();
      lastAppliedSize = startFontSize;
    }
    e.preventDefault();
    const nextSize = computePinchedFontSize(
      startFontSize,
      startDistance,
      dist,
      opts.min,
      opts.max,
    );
    applySize(nextSize);
  };

  const onTouchEnd = (e: TouchEvent) => {
    if (e.touches.length < 2) {
      pinching = false;
      startDistance = 0;
    }
  };

  // Prevent iOS Safari / WebKit native viewport magnification on pinch.
  const preventGesture = (e: Event) => {
    e.preventDefault();
  };

  const onWheel = (e: WheelEvent) => {
    if (!e.ctrlKey) return;
    e.preventDefault();
    const current = opts.getFontSize();
    lastAppliedSize = current;
    const { nextSize, nextAccumulator } = computeWheelZoomFontSize(
      current,
      e.deltaY,
      opts.min,
      opts.max,
      wheelAccumulator,
    );
    wheelAccumulator = nextAccumulator;
    applySize(nextSize);
  };

  el.addEventListener("touchstart", onTouchStart, { passive: true });
  el.addEventListener("touchmove", onTouchMove, { passive: false });
  el.addEventListener("touchend", onTouchEnd, { passive: true });
  el.addEventListener("touchcancel", onTouchEnd, { passive: true });
  el.addEventListener("gesturestart", preventGesture, { passive: false });
  el.addEventListener("gesturechange", preventGesture, { passive: false });
  el.addEventListener("wheel", onWheel, { passive: false });

  return () => {
    el.style.touchAction = prevTouchAction;
    el.removeEventListener("touchstart", onTouchStart);
    el.removeEventListener("touchmove", onTouchMove);
    el.removeEventListener("touchend", onTouchEnd);
    el.removeEventListener("touchcancel", onTouchEnd);
    el.removeEventListener("gesturestart", preventGesture);
    el.removeEventListener("gesturechange", preventGesture);
    el.removeEventListener("wheel", onWheel);
  };
}
