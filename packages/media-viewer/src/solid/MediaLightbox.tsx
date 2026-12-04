import { For, Show, createEffect, createMemo, createSignal, onCleanup, untrack } from "solid-js";
import { Portal } from "solid-js/web";
import type PhotoSwipe from "photoswipe";
import type { SlideData } from "photoswipe";
import {
  DownloadIcon,
  Maximize2Icon,
  RotateCwIcon,
  Volume2Icon,
  VolumeXIcon,
  XIcon,
  ZoomInIcon,
  ZoomOutIcon,
} from "@spacekernel/ui";
import {
  computeViewerZoomPlan,
  formatMediaBytes,
  probeNaturalSize,
} from "../mediaCore";
import { createSlideUrlCache } from "../slideUrlCache";
import { LivePhotoGlyph } from "./LivePhotoGlyph";
import { LivePhotoOverlay } from "./LivePhotoOverlay";
import { createLivePhotoController } from "./livePhotoController";
import { loadPhotoSwipeRuntime } from "./photoswipeRuntime";
import "../media-viewer.css";

export interface LightboxLoadedImage {
  src: string;
  motionVideoUrl?: string;
  width?: number;
  height?: number;
  /** Set true if `src` is a blob URL created exclusively for this lightbox session. */
  revokeOnDispose?: boolean;
  /** Set true if `motionVideoUrl` is a blob URL created exclusively for this lightbox session. */
  revokeMotionOnDispose?: boolean;
}

export interface LightboxImageItem {
  id: string;
  name: string;
  sizeBytes?: number;
  width?: number;
  height?: number;
  /** Optional contextual subtitle (e.g. Chat sender & timestamp "You · 11:36"). */
  senderLabel?: string;
  /** Optional message caption accompanying the image. */
  caption?: string;
  /** Ready URL (object URL or data URL) if already available. */
  src?: string;
  /** Ready embedded Motion Photo video URL if already extracted. */
  motionVideoUrl?: string;
  /** Lazy async loader for FS-backed or on-demand images. */
  load?: (signal: AbortSignal) => Promise<LightboxLoadedImage>;
}

export interface LightboxCustomAction {
  id: string;
  label: string;
  variant?: "primary" | "default";
  keepLabelOnMobile?: boolean;
  onClick: (item: LightboxImageItem) => void;
}

export interface MediaLightboxLabels {
  close: string;
  zoomIn: string;
  zoomOut: string;
  fitView: string;
  actualSize: string;
  rotate: string;
  download: string;
  prev: string;
  next: string;
  loading: string;
  loadFailed: string;
  livePlay: string;
  liveMute: string;
  liveUnmute: string;
}

const DEFAULT_LABELS: MediaLightboxLabels = {
  close: "Close",
  zoomIn: "Zoom in",
  zoomOut: "Zoom out",
  fitView: "Fit to screen",
  actualSize: "Actual size (100%)",
  rotate: "Rotate 90°",
  download: "Save",
  prev: "Previous",
  next: "Next",
  loading: "Loading image…",
  loadFailed: "Unable to load image",
  livePlay: "Live",
  liveMute: "Mute Live Photo",
  liveUnmute: "Unmute Live Photo",
};

export interface MediaLightboxProps {
  open: boolean;
  items: LightboxImageItem[];
  initialIndex: number;
  onClose: () => void;
  onDownload?: (item: LightboxImageItem) => void;
  actions?: LightboxCustomAction[];
  labels?: Partial<MediaLightboxLabels>;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function MediaLightbox(props: MediaLightboxProps) {
  const labels = createMemo<MediaLightboxLabels>(() => ({
    ...DEFAULT_LABELS,
    ...props.labels,
  }));

  const [mountEl, setMountEl] = createSignal<HTMLElement | null>(null);
  const [sessionItems, setSessionItems] = createSignal<LightboxImageItem[]>([]);
  const [activeIndex, setActiveIndex] = createSignal(0);
  const [zoomPercent, setZoomPercent] = createSignal(100);
  const [rotationDeg, setRotationDeg] = createSignal(0);
  const [activeDims, setActiveDims] = createSignal<{ width: number; height: number } | null>(
    null,
  );
  const [isFitMode, setIsFitMode] = createSignal(true);
  const [activeMotionUrl, setActiveMotionUrl] = createSignal<string | null>(null);

  const liveCtrl = createLivePhotoController(activeMotionUrl);
  let activePswp: PhotoSwipe | null = null;
  let syncOpenItems: ((nextItems: LightboxImageItem[]) => void) | null = null;

  const isOpen = createMemo(() => props.open && props.items.length > 0);

  const activeItem = createMemo<LightboxImageItem | null>(() => {
    const list = sessionItems();
    const idx = activeIndex();
    return list[idx] ?? list[0] ?? null;
  });

  function applyRotationToCurrentSlide(nextDeg: number) {
    const pswp = activePswp;
    const slide = pswp?.currSlide;
    if (!pswp || !slide) return;
    const el = slide.content?.element as HTMLElement | undefined;
    if (!el) return;
    el.style.transform = nextDeg % 360 === 0 ? "" : `rotate(${nextDeg}deg)`;
    const w = slide.width || 0;
    const h = slide.height || 0;
    const panW = slide.panAreaSize?.x || pswp.viewportSize?.x || 0;
    const panH = slide.panAreaSize?.y || pswp.viewportSize?.y || 0;
    if (w > 0 && h > 0 && panW > 0 && panH > 0) {
      const rotated = Math.abs(nextDeg % 180) === 90;
      const targetZoom = rotated
        ? Math.min(panW / h, panH / w, 1)
        : slide.zoomLevels.initial;
      pswp.zoomTo(targetZoom, pswp.getViewportCenterPoint(), 180);
    }
  }

  function handleRotate() {
    const next = (rotationDeg() + 90) % 360;
    setRotationDeg(next);
    applyRotationToCurrentSlide(next);
  }

  function handleZoomStep(factor: number) {
    const pswp = activePswp;
    const slide = pswp?.currSlide;
    if (!pswp || !slide) return;
    const minZ = Math.min(slide.zoomLevels.fit, slide.zoomLevels.initial, 0.2);
    const maxZ = slide.zoomLevels.max;
    const next = Math.max(minZ, Math.min(maxZ, slide.currZoomLevel * factor));
    pswp.zoomTo(next, pswp.getViewportCenterPoint(), 180);
  }

  function handleToggleFitOrActual() {
    const pswp = activePswp;
    const slide = pswp?.currSlide;
    if (!pswp || !slide) return;
    const fit = slide.zoomLevels.fit;
    const target = Math.abs(slide.currZoomLevel - fit) < 0.04 ? Math.max(1, fit * 2) : fit;
    const clamped = Math.min(slide.zoomLevels.max, target);
    pswp.zoomTo(clamped, pswp.getViewportCenterPoint(), 200);
  }

  function handleClose() {
    if (activePswp && !activePswp.isDestroying) {
      activePswp.close();
    } else {
      props.onClose();
    }
  }

  createEffect(() => {
    if (!isOpen()) {
      setMountEl(null);
      setSessionItems([]);
      syncOpenItems = null;
      return;
    }

    // Snapshot open parameters inside untrack so live props.items array updates (e.g. a new
    // incoming chat message) never destroy or reset the active PhotoSwipe viewer session.
    const itemsSnapshot = untrack(() => props.items.slice());
    const startIndex = Math.max(
      0,
      Math.min(itemsSnapshot.length - 1, Math.floor(untrack(() => props.initialIndex) || 0)),
    );
    const l = untrack(() => labels());
    setSessionItems(itemsSnapshot.slice());

    let cancelled = false;
    const abortController = new AbortController();
    const loadingIndexes = new Set<number>();
    const resolvedDims = new Map<number, { width: number; height: number }>();
    const resolvedMotionUrls = new Map<number, string>();
    const makeLoadingPlaceholder = (name: string): SlideData => ({
      html: `<div class="ns-lightbox-placeholder" data-testid="lightbox-loading"><div class="ns-lightbox-spinner"></div><div>${escapeHtml(l.loading)}</div></div>`,
      alt: name,
    });

    const slides: SlideData[] = itemsSnapshot.map((item, idx) => {
      if (item.width && item.height) {
        resolvedDims.set(idx, { width: item.width, height: item.height });
      }
      if (item.motionVideoUrl) {
        resolvedMotionUrls.set(idx, item.motionVideoUrl);
      }
      if (item.src && item.width && item.height) {
        return {
          src: item.src,
          width: item.width,
          height: item.height,
          alt: item.name,
          type: "image",
        };
      }
      return makeLoadingPlaceholder(item.name);
    });

    let pswpInstance: PhotoSwipe | null = null;
    const ownedUrlCache = createSlideUrlCache({
      maxEntries: 8,
      protectedRadius: 1,
      revokeUrl: (url) => URL.revokeObjectURL(url),
      onEvict: (evictedIdx, evicted) => {
        if (evicted.motionVideoUrl && resolvedMotionUrls.get(evictedIdx) === evicted.motionVideoUrl) {
          resolvedMotionUrls.delete(evictedIdx);
        }
        const evictedItem = itemsSnapshot[evictedIdx];
        if (!evictedItem) return;
        if (evicted.src) {
          slides[evictedIdx] = makeLoadingPlaceholder(evictedItem.name);
          if (!cancelled && pswpInstance && !pswpInstance.isDestroying) {
            pswpInstance.refreshSlideContent(evictedIdx);
          }
        }
      },
    });

    // Non-destructively reflect newly appended items or updated metadata while open.
    syncOpenItems = (nextItems: LightboxImageItem[]) => {
      if (cancelled) return;
      const byId = new Map<string, LightboxImageItem>();
      for (const item of nextItems) {
        byId.set(item.id, item);
      }
      let changed = false;
      for (let i = 0; i < itemsSnapshot.length; i += 1) {
        const updated = byId.get(itemsSnapshot[i]!.id);
        if (updated && updated !== itemsSnapshot[i]) {
          itemsSnapshot[i] = updated;
          changed = true;
        }
      }
      // Append strictly new trailing items when the existing prefix order matches.
      if (
        nextItems.length > itemsSnapshot.length &&
        itemsSnapshot.every((it, idx) => nextItems[idx]?.id === it.id)
      ) {
        for (let idx = itemsSnapshot.length; idx < nextItems.length; idx += 1) {
          const added = nextItems[idx]!;
          itemsSnapshot.push(added);
          if (added.width && added.height) {
            resolvedDims.set(idx, { width: added.width, height: added.height });
          }
          if (added.motionVideoUrl) {
            resolvedMotionUrls.set(idx, added.motionVideoUrl);
          }
          slides.push(
            added.src && added.width && added.height
              ? {
                  src: added.src,
                  width: added.width,
                  height: added.height,
                  alt: added.name,
                  type: "image",
                }
              : makeLoadingPlaceholder(added.name),
          );
          changed = true;
        }
      }
      if (changed) {
        setSessionItems(itemsSnapshot.slice());
      }
    };

    setActiveIndex(startIndex);
    setRotationDeg(0);

    const ensureSlideLoaded = (index: number, pswp: PhotoSwipe) => {
      if (cancelled || index < 0 || index >= itemsSnapshot.length) return;
      const slideData = slides[index];
      if (!slideData) return;
      if (slideData.src) {
        ownedUrlCache.touch(index, pswp.currIndex);
        return;
      }
      if (loadingIndexes.has(index)) return;
      const item = itemsSnapshot[index];
      if (!item) return;

      loadingIndexes.add(index);
      (async () => {
        try {
          let src = item.src;
          let width = item.width;
          let height = item.height;
          let ownedSrc: string | undefined;
          let ownedMotionUrl: string | undefined;

          if (!src && item.load) {
            const loaded = await item.load(abortController.signal);
            if (cancelled) {
              if (loaded.revokeOnDispose && loaded.src.startsWith("blob:")) {
                URL.revokeObjectURL(loaded.src);
              }
              if (loaded.revokeMotionOnDispose && loaded.motionVideoUrl?.startsWith("blob:")) {
                URL.revokeObjectURL(loaded.motionVideoUrl);
              }
              return;
            }
            src = loaded.src;
            if (loaded.revokeOnDispose && loaded.src.startsWith("blob:")) {
              ownedSrc = loaded.src;
            }
            if (loaded.motionVideoUrl) {
              resolvedMotionUrls.set(index, loaded.motionVideoUrl);
              if (
                loaded.revokeMotionOnDispose &&
                loaded.motionVideoUrl.startsWith("blob:")
              ) {
                ownedMotionUrl = loaded.motionVideoUrl;
              }
              if (pswp.currIndex === index) {
                setActiveMotionUrl(loaded.motionVideoUrl);
              }
            }
            if (loaded.width && loaded.height) {
              width = loaded.width;
              height = loaded.height;
            }
          }

          if (!src) {
            throw new Error(l.loadFailed);
          }

          if (!width || !height) {
            const probed = await probeNaturalSize(src);
            if (cancelled) {
              if (ownedSrc) URL.revokeObjectURL(ownedSrc);
              if (ownedMotionUrl) URL.revokeObjectURL(ownedMotionUrl);
              return;
            }
            width = probed?.width ?? 1200;
            height = probed?.height ?? 900;
          }

          resolvedDims.set(index, { width, height });
          slides[index] = {
            src,
            width,
            height,
            alt: item.name,
            type: "image",
          };
          if (ownedSrc || ownedMotionUrl) {
            ownedUrlCache.set(
              index,
              { src: ownedSrc, motionVideoUrl: ownedMotionUrl },
              pswp.currIndex,
            );
          }
          if (!cancelled && !pswp.isDestroying) {
            pswp.refreshSlideContent(index);
            if (pswp.currIndex === index) {
              setActiveDims({ width, height });
            }
          }
        } catch (err) {
          if (cancelled || abortController.signal.aborted) return;
          const msg =
            err instanceof Error && err.message.trim().length > 0
              ? err.message
              : l.loadFailed;
          slides[index] = {
            html: `<div class="ns-lightbox-placeholder" data-testid="lightbox-error"><div>${escapeHtml(msg)}</div></div>`,
            alt: item.name,
          };
          if (!pswp.isDestroying) {
            pswp.refreshSlideContent(index);
          }
        } finally {
          loadingIndexes.delete(index);
        }
      })();
    };

    const syncSlideStatus = (pswp: PhotoSwipe) => {
      const idx = pswp.currIndex;
      setActiveIndex(idx);
      setActiveMotionUrl(resolvedMotionUrls.get(idx) ?? null);
      const slide = pswp.currSlide;
      const known = resolvedDims.get(idx);
      if (known) {
        setActiveDims(known);
      } else if (slide && slide.width > 0 && slide.height > 0) {
        setActiveDims({ width: slide.width, height: slide.height });
      } else {
        setActiveDims(null);
      }
      if (slide && Number.isFinite(slide.currZoomLevel) && slide.currZoomLevel > 0) {
        setZoomPercent(Math.max(1, Math.round(slide.currZoomLevel * 100)));
        setIsFitMode(Math.abs(slide.currZoomLevel - slide.zoomLevels.fit) < 0.04);
      }
    };

    let onWindowKeyDown: ((e: KeyboardEvent) => void) | null = null;

    loadPhotoSwipeRuntime()
      .then((mod) => {
        if (cancelled) return;
        const PhotoSwipeCtor = mod.default;

        const pswp = new PhotoSwipeCtor({
          dataSource: slides,
          index: startIndex,
          mainClass: "ns-lightbox-pswp",
          bgOpacity: 0.94,
          spacing: 0.08,
          loop: false,
          wheelToZoom: true,
          pinchToClose: true,
          closeOnVerticalDrag: true,
          allowPanToNext: true,
          escKey: true,
          arrowKeys: true,
          trapFocus: true,
          returnFocus: true,
          clickToCloseNonZoomable: false,
          imageClickAction: false,
          bgClickAction: "close",
          doubleTapAction: "zoom",
          showHideAnimationType: "fade",
          showAnimationDuration: 180,
          hideAnimationDuration: 160,
          zoomAnimationDuration: 220,
          preload: [1, 1],
          zoom: false,
          close: false,
          counter: false,
          arrowPrev: itemsSnapshot.length > 1,
          arrowNext: itemsSnapshot.length > 1,
          arrowPrevTitle: l.prev,
          arrowNextTitle: l.next,
          paddingFn: (viewportSize) => {
            const topPad = viewportSize.x < 640 ? 56 : 64;
            const bottomPad = viewportSize.x < 640 ? 20 : 28;
            const sidePad = viewportSize.x < 640 ? 8 : 24;
            return { top: topPad, bottom: bottomPad, left: sidePad, right: sidePad };
          },
          initialZoomLevel: (zl) => {
            const nw = zl.elementSize?.x || zl.itemData.width || 1;
            const nh = zl.elementSize?.y || zl.itemData.height || 1;
            const vw = zl.panAreaSize?.x || window.innerWidth;
            const vh = zl.panAreaSize?.y || window.innerHeight;
            return computeViewerZoomPlan(nw, nh, vw, vh).initial;
          },
          secondaryZoomLevel: (zl) => {
            const nw = zl.elementSize?.x || zl.itemData.width || 1;
            const nh = zl.elementSize?.y || zl.itemData.height || 1;
            const vw = zl.panAreaSize?.x || window.innerWidth;
            const vh = zl.panAreaSize?.y || window.innerHeight;
            return computeViewerZoomPlan(nw, nh, vw, vh).secondary;
          },
          maxZoomLevel: (zl) => {
            const nw = zl.elementSize?.x || zl.itemData.width || 1;
            const nh = zl.elementSize?.y || zl.itemData.height || 1;
            const vw = zl.panAreaSize?.x || window.innerWidth;
            const vh = zl.panAreaSize?.y || window.innerHeight;
            return computeViewerZoomPlan(nw, nh, vw, vh).max;
          },
        });

        pswpInstance = pswp;
        activePswp = pswp;

        pswp.on("initialZoomPan", ({ slide }) => {
          const nw = slide.width || 0;
          const nh = slide.height || 0;
          const vw = slide.panAreaSize?.x || pswp.viewportSize?.x || window.innerWidth;
          const vh = slide.panAreaSize?.y || pswp.viewportSize?.y || window.innerHeight;
          if (nw > 0 && nh > 0) {
            const plan = computeViewerZoomPlan(nw, nh, vw, vh);
            if (plan.alignTop && slide.bounds.min.y > slide.bounds.max.y) {
              slide.pan.y = slide.bounds.min.y;
            }
          }
        });

        pswp.on("afterInit", () => {
          if (pswp.element) {
            setMountEl(pswp.element);
          }
          ensureSlideLoaded(startIndex, pswp);
          if (startIndex + 1 < itemsSnapshot.length) {
            ensureSlideLoaded(startIndex + 1, pswp);
          }
          if (startIndex - 1 >= 0) {
            ensureSlideLoaded(startIndex - 1, pswp);
          }
          syncSlideStatus(pswp);
        });

        pswp.on("change", () => {
          liveCtrl.stop();
          setRotationDeg(0);
          const idx = pswp.currIndex;
          ownedUrlCache.touch(idx, idx);
          ensureSlideLoaded(idx, pswp);
          if (idx + 1 < itemsSnapshot.length) ensureSlideLoaded(idx + 1, pswp);
          if (idx - 1 >= 0) ensureSlideLoaded(idx - 1, pswp);
          syncSlideStatus(pswp);
        });

        pswp.on("zoomPanUpdate", ({ slide }) => {
          if (slide === pswp.currSlide) {
            if (
              liveCtrl.playing() &&
              Math.abs(slide.currZoomLevel - slide.zoomLevels.initial) > 0.08
            ) {
              liveCtrl.stop();
            }
            setZoomPercent(Math.max(1, Math.round(slide.currZoomLevel * 100)));
            setIsFitMode(Math.abs(slide.currZoomLevel - slide.zoomLevels.fit) < 0.04);
          }
        });

        pswp.on("destroy", () => {
          if (activePswp === pswp) {
            activePswp = null;
          }
          setMountEl(null);
          if (!cancelled) {
            props.onClose();
          }
        });

        onWindowKeyDown = (e: KeyboardEvent) => {
          if (cancelled || !activePswp || activePswp.isDestroying) return;
          if (e.key === "+" || e.key === "=") {
            e.preventDefault();
            handleZoomStep(1.35);
          } else if (e.key === "-" || e.key === "_") {
            e.preventDefault();
            handleZoomStep(1 / 1.35);
          } else if (e.key === "0") {
            e.preventDefault();
            handleToggleFitOrActual();
          } else if (e.key === "r" || e.key === "R") {
            e.preventDefault();
            handleRotate();
          } else if ((e.key === "l" || e.key === "L" || e.key === " ") && activeMotionUrl()) {
            e.preventDefault();
            liveCtrl.toggle();
          } else if ((e.key === "m" || e.key === "M") && activeMotionUrl()) {
            e.preventDefault();
            liveCtrl.toggleMute();
          }
        };
        window.addEventListener("keydown", onWindowKeyDown);

        pswp.init();
      })
      .catch(() => {
        if (!cancelled) {
          props.onClose();
        }
      });

    onCleanup(() => {
      cancelled = true;
      syncOpenItems = null;
      abortController.abort();
      liveCtrl.stop();
      setActiveMotionUrl(null);
      if (onWindowKeyDown) {
        window.removeEventListener("keydown", onWindowKeyDown);
        onWindowKeyDown = null;
      }
      if (pswpInstance && !pswpInstance.isDestroying) {
        pswpInstance.destroy();
      }
      if (activePswp === pswpInstance) {
        activePswp = null;
      }
      setMountEl(null);
      ownedUrlCache.clear();
    });
  });

  createEffect(() => {
    const nextItems = props.items;
    if (isOpen()) {
      syncOpenItems?.(nextItems);
    }
  });

  const metaSummary = createMemo(() => {
    const item = activeItem();
    const dims = activeDims();
    const parts: string[] = [];
    if (item?.senderLabel) parts.push(item.senderLabel);
    if (dims) parts.push(`${dims.width} × ${dims.height}`);
    const sizeText = formatMediaBytes(item?.sizeBytes);
    if (sizeText) parts.push(sizeText);
    return parts.join(" · ");
  });

  const activeCaption = createMemo(() => activeItem()?.caption?.trim() ?? "");

  return (
    <Show when={mountEl()}>
      {(container) => (
        <Portal mount={container()}>
          <div
            class="ns-lightbox-bar"
            data-testid="image-lightbox-bar"
            onPointerDown={(e) => e.stopPropagation()}
            onClick={(e) => e.stopPropagation()}
          >
            <div class="ns-lightbox-bar-left">
              <Show when={sessionItems().length > 1}>
                <span class="ns-lightbox-counter" data-testid="lightbox-counter">
                  {activeIndex() + 1} / {sessionItems().length}
                </span>
              </Show>
              <div class="ns-lightbox-title-wrap">
                <div class="ns-lightbox-title" title={activeItem()?.name ?? ""}>
                  {activeItem()?.name ?? ""}
                </div>
                <Show when={metaSummary()}>
                  <div class="ns-lightbox-meta">{metaSummary()}</div>
                </Show>
              </div>
            </div>

            <div class="ns-lightbox-actions">
              <Show when={activeMotionUrl()}>
                <div class="ns-lightbox-pill-group">
                  <button
                    type="button"
                    class={`ns-lightbox-btn ns-lightbox-live-btn${liveCtrl.playing() ? " active" : ""}`}
                    title={labels().livePlay}
                    aria-label={labels().livePlay}
                    data-testid="lightbox-live-play"
                    onClick={liveCtrl.toggle}
                  >
                    <LivePhotoGlyph size={15} />
                  </button>
                  <button
                    type="button"
                    class="ns-lightbox-btn"
                    title={liveCtrl.muted() ? labels().liveUnmute : labels().liveMute}
                    aria-label={liveCtrl.muted() ? labels().liveUnmute : labels().liveMute}
                    data-testid="lightbox-live-mute"
                    onClick={liveCtrl.toggleMute}
                  >
                    <Show when={liveCtrl.muted()} fallback={<Volume2Icon size={15} />}>
                      <VolumeXIcon size={15} />
                    </Show>
                  </button>
                </div>
              </Show>

              <div class="ns-lightbox-pill-group ns-lightbox-zoom-controls">
                <button
                  type="button"
                  class="ns-lightbox-btn"
                  title={labels().zoomOut}
                  aria-label={labels().zoomOut}
                  data-testid="lightbox-zoom-out"
                  onClick={() => handleZoomStep(1 / 1.35)}
                >
                  <ZoomOutIcon size={15} />
                </button>
                <button
                  type="button"
                  class="ns-lightbox-btn ns-lightbox-zoom-readout"
                  title={isFitMode() ? labels().actualSize : labels().fitView}
                  aria-label={isFitMode() ? labels().actualSize : labels().fitView}
                  data-testid="lightbox-zoom-toggle"
                  onClick={handleToggleFitOrActual}
                >
                  {zoomPercent()}%
                </button>
                <button
                  type="button"
                  class="ns-lightbox-btn"
                  title={labels().zoomIn}
                  aria-label={labels().zoomIn}
                  data-testid="lightbox-zoom-in"
                  onClick={() => handleZoomStep(1.35)}
                >
                  <ZoomInIcon size={15} />
                </button>
              </div>

              <div class="ns-lightbox-pill-group">
                <button
                  type="button"
                  class="ns-lightbox-btn"
                  title={isFitMode() ? labels().actualSize : labels().fitView}
                  aria-label={isFitMode() ? labels().actualSize : labels().fitView}
                  onClick={handleToggleFitOrActual}
                >
                  <Maximize2Icon size={15} />
                </button>
                <button
                  type="button"
                  class="ns-lightbox-btn"
                  title={labels().rotate}
                  aria-label={labels().rotate}
                  data-testid="lightbox-rotate"
                  onClick={handleRotate}
                >
                  <RotateCwIcon size={15} />
                </button>
                <Show when={props.onDownload && activeItem()}>
                  <button
                    type="button"
                    class="ns-lightbox-btn"
                    title={labels().download}
                    aria-label={labels().download}
                    data-testid="lightbox-download"
                    onClick={() => {
                      const item = activeItem();
                      if (item) props.onDownload?.(item);
                    }}
                  >
                    <DownloadIcon size={15} />
                  </button>
                </Show>
                <For each={props.actions ?? []}>
                  {(act) => (
                    <button
                      type="button"
                      class={`ns-lightbox-btn${act.variant === "primary" ? " ns-lightbox-btn-primary" : ""}${act.keepLabelOnMobile ? " ns-lightbox-btn-text-keep" : ""}`}
                      data-testid={`lightbox-action-${act.id}`}
                      onClick={() => {
                        const item = activeItem();
                        if (item) act.onClick(item);
                      }}
                    >
                      <span class="ns-lightbox-btn-label">{act.label}</span>
                    </button>
                  )}
                </For>
              </div>

              <button
                type="button"
                class="ns-lightbox-btn ns-lightbox-btn-close"
                title={labels().close}
                aria-label={labels().close}
                data-testid="lightbox-close"
                onClick={handleClose}
              >
                <XIcon size={17} />
              </button>
            </div>
          </div>

          <LivePhotoOverlay
            motionVideoUrl={activeMotionUrl()}
            playing={liveCtrl.playing()}
            muted={liveCtrl.muted()}
            rotationDeg={rotationDeg()}
            variant="lightbox"
            liveLabel={labels().livePlay}
            onVideoRef={liveCtrl.bindVideoEl}
            onStop={liveCtrl.stop}
            testId="lightbox-live-stage"
          />

          <Show when={activeCaption()}>
            {(cap) => (
              <div
                class="ns-lightbox-caption"
                data-testid="lightbox-caption"
                onPointerDown={(e) => e.stopPropagation()}
                onClick={(e) => e.stopPropagation()}
              >
                {cap()}
              </div>
            )}
          </Show>
        </Portal>
      )}
    </Show>
  );
}
