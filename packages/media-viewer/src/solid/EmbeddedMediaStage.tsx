import { Show, createEffect, onCleanup } from "solid-js";
import type PhotoSwipe from "photoswipe";
import { buildImageTransformCss, computeViewerZoomPlan } from "../mediaCore";
import { LivePhotoGlyph } from "./LivePhotoGlyph";
import { loadPhotoSwipeRuntime } from "./photoswipeRuntime";
import { LivePhotoOverlay } from "./LivePhotoOverlay";
import "../media-viewer.css";

export interface EmbeddedMediaStageController {
  zoomStep: (factor: number) => void;
  zoomToFit: () => void;
  zoomToActual: () => void;
  zoomToFitWidth: () => void;
  toggleFitOrActual: () => void;
}

export interface EmbeddedMediaStageProps {
  src: string;
  width: number;
  height: number;
  alt: string;
  rotationDeg: number;
  flipX: boolean;
  motionVideoUrl?: string | null;
  playingLive?: boolean;
  liveMuted?: boolean;
  liveLabel?: string;
  onVideoRef?: (el: HTMLVideoElement | undefined) => void;
  onToggleLive?: () => void;
  onStopLive?: () => void;
  onLongPressStart?: () => void;
  onLongPressEnd?: () => void;
  onZoomChange?: (info: { zoomPercent: number; isFitMode: boolean }) => void;
  onController?: (controller: EmbeddedMediaStageController | null) => void;
  onError?: () => void;
}

export function EmbeddedMediaStage(props: EmbeddedMediaStageProps) {
  let hostEl: HTMLDivElement | undefined;
  let activePswp: PhotoSwipe | null = null;
  let prevQuarterTurn = false;
  let pressOrigin: { x: number; y: number } | null = null;

  function applySlideTransform(rot: number, flip: boolean, adjustZoom: boolean) {
    const pswp = activePswp;
    const slide = pswp?.currSlide;
    if (!pswp || !slide) return;
    const el = slide.content?.element as HTMLElement | undefined;
    if (el) {
      el.style.transform = buildImageTransformCss(rot, flip);
    }
    if (adjustZoom) {
      const w = slide.width || 0;
      const h = slide.height || 0;
      const panW = slide.panAreaSize?.x || pswp.viewportSize?.x || 0;
      const panH = slide.panAreaSize?.y || pswp.viewportSize?.y || 0;
      if (w > 0 && h > 0 && panW > 0 && panH > 0) {
        const rotated = Math.abs(rot % 180) === 90;
        const targetZoom = rotated
          ? Math.min(panW / h, panH / w, 1)
          : slide.zoomLevels.initial;
        pswp.zoomTo(targetZoom, pswp.getViewportCenterPoint(), 180);
      }
    }
  }

  const controller: EmbeddedMediaStageController = {
    zoomStep(factor: number) {
      const pswp = activePswp;
      const slide = pswp?.currSlide;
      if (!pswp || !slide) return;
      const minZ = Math.min(slide.zoomLevels.fit, slide.zoomLevels.initial, 0.15);
      const next = Math.max(
        minZ,
        Math.min(slide.zoomLevels.max, slide.currZoomLevel * factor),
      );
      pswp.zoomTo(next, pswp.getViewportCenterPoint(), 180);
    },
    zoomToFit() {
      const pswp = activePswp;
      const slide = pswp?.currSlide;
      if (!pswp || !slide) return;
      pswp.zoomTo(slide.zoomLevels.fit, pswp.getViewportCenterPoint(), 200);
    },
    zoomToActual() {
      const pswp = activePswp;
      const slide = pswp?.currSlide;
      if (!pswp || !slide) return;
      const targetZoom = Math.min(slide.zoomLevels.max, 1);
      pswp.zoomTo(targetZoom, pswp.getViewportCenterPoint(), 200);
    },
    zoomToFitWidth() {
      const pswp = activePswp;
      const slide = pswp?.currSlide;
      if (!pswp || !slide || !slide.width) return;
      const panW = slide.panAreaSize?.x || pswp.viewportSize?.x || 0;
      if (panW <= 0) return;
      const widthZoom = Math.min(slide.zoomLevels.max, panW / slide.width);
      pswp.zoomTo(widthZoom, pswp.getViewportCenterPoint(), 200);
      if (slide.bounds.min.y > slide.bounds.max.y) {
        slide.panTo(slide.pan.x, slide.bounds.min.y);
      }
    },
    toggleFitOrActual() {
      const pswp = activePswp;
      const slide = pswp?.currSlide;
      if (!pswp || !slide) return;
      const fit = slide.zoomLevels.fit;
      if (Math.abs(slide.currZoomLevel - fit) < 0.04) {
        controller.zoomToActual();
      } else {
        controller.zoomToFit();
      }
    },
  };

  createEffect(() => {
    const rot = props.rotationDeg;
    const flip = props.flipX;
    const isQuarter = Math.abs(rot % 180) === 90;
    const shouldAdjustZoom = isQuarter !== prevQuarterTurn;
    prevQuarterTurn = isQuarter;
    applySlideTransform(rot, flip, shouldAdjustZoom);
  });

  createEffect(() => {
    const container = hostEl;
    const imageUrl = props.src;
    const imgW = props.width;
    const imgH = props.height;
    const altName = props.alt;
    if (!container || !imageUrl) return;

    let cancelled = false;
    let pswpInstance: PhotoSwipe | null = null;
    let ro: ResizeObserver | null = null;
    prevQuarterTurn = Math.abs(props.rotationDeg % 180) === 90;

    loadPhotoSwipeRuntime()
      .then((mod) => {
        if (cancelled) return;
        const PhotoSwipeCtor = mod.default;

        const pswp = new PhotoSwipeCtor({
          appendToEl: container,
          dataSource: [
            { src: imageUrl, width: imgW, height: imgH, alt: altName, type: "image" },
          ],
          index: 0,
          bgOpacity: 0,
          wheelToZoom: true,
          pinchToClose: false,
          closeOnVerticalDrag: false,
          allowPanToNext: false,
          escKey: false,
          arrowKeys: false,
          trapFocus: false,
          returnFocus: false,
          clickToCloseNonZoomable: false,
          imageClickAction: false,
          bgClickAction: false,
          doubleTapAction: "zoom",
          showHideAnimationType: "none",
          showAnimationDuration: 0,
          hideAnimationDuration: 0,
          zoomAnimationDuration: 200,
          zoom: false,
          close: false,
          counter: false,
          arrowPrev: false,
          arrowNext: false,
          getViewportSizeFn: () => ({
            x: Math.max(100, container.clientWidth || window.innerWidth),
            y: Math.max(100, container.clientHeight || window.innerHeight),
          }),
          paddingFn: (vp) => {
            const p = vp.x < 480 ? 8 : 20;
            return { top: p, bottom: p, left: p, right: p };
          },
          initialZoomLevel: (zl) => {
            const vw = zl.panAreaSize?.x || container.clientWidth || window.innerWidth;
            const vh = zl.panAreaSize?.y || container.clientHeight || window.innerHeight;
            return computeViewerZoomPlan(imgW, imgH, vw, vh).initial;
          },
          secondaryZoomLevel: (zl) => {
            const vw = zl.panAreaSize?.x || container.clientWidth || window.innerWidth;
            const vh = zl.panAreaSize?.y || container.clientHeight || window.innerHeight;
            return computeViewerZoomPlan(imgW, imgH, vw, vh).secondary;
          },
          maxZoomLevel: (zl) => {
            const vw = zl.panAreaSize?.x || container.clientWidth || window.innerWidth;
            const vh = zl.panAreaSize?.y || container.clientHeight || window.innerHeight;
            return computeViewerZoomPlan(imgW, imgH, vw, vh).max;
          },
        });

        pswpInstance = pswp;
        activePswp = pswp;
        props.onController?.(controller);

        pswp.on("initialZoomPan", ({ slide }) => {
          const vw = slide.panAreaSize?.x || container.clientWidth || window.innerWidth;
          const vh = slide.panAreaSize?.y || container.clientHeight || window.innerHeight;
          const plan = computeViewerZoomPlan(imgW, imgH, vw, vh);
          if (plan.alignTop && slide.bounds.min.y > slide.bounds.max.y) {
            slide.pan.y = slide.bounds.min.y;
          }
        });

        pswp.on("zoomPanUpdate", ({ slide }) => {
          if (Number.isFinite(slide.currZoomLevel) && slide.currZoomLevel > 0) {
            if (
              props.playingLive &&
              Math.abs(slide.currZoomLevel - slide.zoomLevels.initial) > 0.08
            ) {
              props.onStopLive?.();
            }
            props.onZoomChange?.({
              zoomPercent: Math.max(1, Math.round(slide.currZoomLevel * 100)),
              isFitMode: Math.abs(slide.currZoomLevel - slide.zoomLevels.fit) < 0.04,
            });
          }
        });

        pswp.on("contentActivate", () => {
          applySlideTransform(props.rotationDeg, props.flipX, false);
        });

        pswp.init();

        if (typeof ResizeObserver !== "undefined") {
          ro = new ResizeObserver(() => {
            if (!cancelled && pswpInstance && !pswpInstance.isDestroying) {
              pswpInstance.updateSize(true);
            }
          });
          ro.observe(container);
        }
      })
      .catch(() => {
        if (!cancelled) {
          props.onError?.();
        }
      });

    onCleanup(() => {
      cancelled = true;
      ro?.disconnect();
      ro = null;
      if (pswpInstance && !pswpInstance.isDestroying) {
        pswpInstance.destroy();
      }
      if (activePswp === pswpInstance) {
        activePswp = null;
        props.onController?.(null);
      }
    });
  });

  return (
    <div
      class="ns-embedded-stage"
      ref={hostEl}
      onPointerDown={(e) => {
        if (!props.motionVideoUrl || e.button !== 0) return;
        pressOrigin = { x: e.clientX, y: e.clientY };
        props.onLongPressStart?.();
      }}
      onPointerMove={(e) => {
        if (!pressOrigin) return;
        const dx = e.clientX - pressOrigin.x;
        const dy = e.clientY - pressOrigin.y;
        if (dx * dx + dy * dy > 64) {
          pressOrigin = null;
          props.onLongPressEnd?.();
        }
      }}
      onPointerUp={() => {
        if (!pressOrigin) return;
        pressOrigin = null;
        props.onLongPressEnd?.();
      }}
      onPointerCancel={() => {
        if (!pressOrigin) return;
        pressOrigin = null;
        props.onLongPressEnd?.();
      }}
    >
      <Show when={props.motionVideoUrl}>
        <button
          type="button"
          class={`ns-mv-live-corner-btn${props.playingLive ? " active" : ""}`}
          data-testid="mv-live-corner-icon"
          title={props.liveLabel}
          aria-label={props.liveLabel}
          onPointerDown={(e) => e.stopPropagation()}
          onClick={(e) => {
            e.stopPropagation();
            props.onToggleLive?.();
          }}
        >
          <LivePhotoGlyph size={18} />
        </button>
      </Show>
      <LivePhotoOverlay
        motionVideoUrl={props.motionVideoUrl}
        playing={Boolean(props.playingLive)}
        muted={Boolean(props.liveMuted)}
        rotationDeg={props.rotationDeg}
        flipX={props.flipX}
        variant="embedded"
        onVideoRef={(el) => props.onVideoRef?.(el)}
        onStop={() => props.onStopLive?.()}
        testId="mv-live-stage"
      />
    </div>
  );
}
