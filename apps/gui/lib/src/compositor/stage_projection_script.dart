/// Single-source-of-truth GPU-composited parabolic window projection engine
/// shared verbatim by both the Native flat Stage WebView (`stage_page.dart`)
/// and the Web flat Stage (`stage_projection_web.dart`).
const String kStageProjectionEngineJs = r'''
function createStageProjectionEngine() {
  'use strict';
  const closeAnims = new Map();

  function prefersReducedMotion() {
    try {
      return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    } catch (_) {
      return false;
    }
  }

  function parseRect(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const x = Number(raw.x);
    const y = Number(raw.y);
    const width = Number(raw.width);
    const height = Number(raw.height);
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(width) || !Number.isFinite(height)) return null;
    if (width <= 0 || height <= 0) return null;
    return { x, y, width, height, cx: x + width / 2, cy: y + height / 2, right: x + width, bottom: y + height };
  }

  function rectsApproxEqual(a, b) {
    return (
      Math.abs(a.x - b.x) < 1.5 &&
      Math.abs(a.y - b.y) < 1.5 &&
      Math.abs(a.width - b.width) < 1.5 &&
      Math.abs(a.height - b.height) < 1.5
    );
  }

  function isCompactViewport(origin, target) {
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

  function buildParabolicIframeKeyframes(origin, target, reverse) {
    const dx0 = origin.cx - target.cx;
    const dy0 = origin.cy - target.cy;
    const absDx = Math.abs(dx0);
    // Arc lift scales with horizontal throw distance so desktop cross-screen throws
    // have a clear basketball parabola while narrow mobile launches stay inside the viewport.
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
        Math.min(origin.width / Math.max(1, target.width), origin.height / Math.max(1, target.height))
      )
    );
    const steps = 11;
    const frames = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const u = reverse ? 1 - t : t;
      const om = 1 - u;
      const x = om * om * dx0 + 2 * om * u * ctrlX;
      const y = om * om * dy0 + 2 * om * u * ctrlY;
      const scale = s0 + (1 - s0) * u;
      const radius = Math.max(0, Math.min(24, 24 * (1 - u)));
      const air = Math.sin(Math.PI * u);
      const opacity = reverse ? (u < 0.22 ? u / 0.22 : 1) : (u < 0.16 ? 0.35 + 0.65 * (u / 0.16) : 1);
      frames.push({
        offset: t,
        opacity: Number(opacity.toFixed(3)),
        transformOrigin: 'center center',
        transform: 'translate(' + x.toFixed(1) + 'px,' + y.toFixed(1) + 'px) scale(' + scale.toFixed(4) + ')',
        borderRadius: radius.toFixed(1) + 'px',
        boxShadow:
          air > 0.02
            ? '0 ' + (20 * air).toFixed(1) + 'px ' + (48 * air).toFixed(1) + 'px rgba(15,23,42,' + (0.24 * air).toFixed(3) + ')'
            : 'none'
      });
    }
    return frames;
  }

  function cancelPendingClose(surfaceId) {
    const prev = closeAnims.get(surfaceId);
    if (prev) {
      closeAnims.delete(surfaceId);
      try { prev.cancel(); } catch (_) {}
    }
  }

  function playOpen(surfaceId, iframe, rawTarget, rawOrigin) {
    cancelPendingClose(surfaceId);
    const targetRect = parseRect(rawTarget);
    if (!targetRect) return;
    if (prefersReducedMotion()) {
      try { iframe.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 90, easing: 'ease-out' }); } catch (_) {}
      return;
    }
    const originRect = parseRect(rawOrigin);
    if (!originRect) {
      try {
        iframe.animate(
          [
            { opacity: 0, transform: 'scale(0.975)', borderRadius: '10px' },
            { opacity: 1, transform: 'scale(1)', borderRadius: '0px' }
          ],
          { duration: 200, easing: 'cubic-bezier(0.16, 1, 0.3, 1)' }
        );
      } catch (_) {}
      return;
    }
    const compact = isCompactViewport(originRect, targetRect);
    try {
      iframe.animate(buildParabolicIframeKeyframes(originRect, targetRect, false), {
        duration: compact ? 350 : 380,
        easing: 'cubic-bezier(0.22, 0.85, 0.32, 1)'
      });
    } catch (_) {}
  }

  function playClose(surfaceId, iframe, rawFrom, rawOrigin, onHideComplete) {
    cancelPendingClose(surfaceId);
    const fromRect = parseRect(rawFrom);
    if (!fromRect || prefersReducedMotion()) {
      if (typeof onHideComplete === 'function') onHideComplete();
      return;
    }
    const originRect = parseRect(rawOrigin);
    const compact = Boolean(originRect) && isCompactViewport(originRect, fromRect);
    try {
      const anim = originRect
        ? iframe.animate(buildParabolicIframeKeyframes(originRect, fromRect, true), {
            duration: compact ? 280 : 290,
            easing: 'cubic-bezier(0.4, 0, 0.2, 1)'
          })
        : iframe.animate(
            [
              { opacity: 1, transformOrigin: 'center center', transform: 'scale(1)', borderRadius: '0px' },
              { opacity: 0, transformOrigin: 'center center', transform: 'scale(0.955)', borderRadius: '10px' }
            ],
            { duration: 165, easing: 'cubic-bezier(0.32, 0, 0.67, 0)' }
          );
      closeAnims.set(surfaceId, anim);
      anim.onfinish = anim.oncancel = () => {
        if (closeAnims.get(surfaceId) === anim) closeAnims.delete(surfaceId);
        if (typeof onHideComplete === 'function') onHideComplete();
      };
    } catch (_) {
      if (typeof onHideComplete === 'function') onHideComplete();
    }
  }

  function playRelayoutFlip(iframe, rawPrev, rawNext) {
    const prevRect = parseRect(rawPrev);
    const nextRect = parseRect(rawNext);
    if (!prevRect || !nextRect || prefersReducedMotion() || rectsApproxEqual(prevRect, nextRect)) return;
    const dx = prevRect.x - nextRect.x;
    const dy = prevRect.y - nextRect.y;
    const sx = Math.max(0.25, Math.min(4, prevRect.width / nextRect.width));
    const sy = Math.max(0.25, Math.min(4, prevRect.height / nextRect.height));
    try {
      iframe.animate(
        [
          {
            transformOrigin: '0 0',
            transform: 'translate(' + dx.toFixed(1) + 'px,' + dy.toFixed(1) + 'px) scale(' + sx.toFixed(4) + ',' + sy.toFixed(4) + ')'
          },
          { transformOrigin: '0 0', transform: 'translate(0px,0px) scale(1,1)' }
        ],
        { duration: 230, easing: 'cubic-bezier(0.2, 0.9, 0.2, 1)' }
      );
    } catch (_) {}
  }

  function dispose() {
    for (const anim of closeAnims.values()) {
      try { anim.cancel(); } catch (_) {}
    }
    closeAnims.clear();
  }

  return {
    parseRect,
    cancelPendingClose,
    playOpen,
    playClose,
    playRelayoutFlip,
    dispose
  };
}
''';
