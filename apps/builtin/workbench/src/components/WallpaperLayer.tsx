import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import type { HostWallpaperFit, ResolvedHostAssetMedia } from "@spacekernel/sdk";
import type { Rect } from "../layout/types";

export interface WallpaperLayerProps {
  media: ResolvedHostAssetMedia | null;
  fit: HostWallpaperFit;
  dimPct: number;
  occluded: boolean;
  blurRects: readonly Rect[];
  cutoutRects: readonly Rect[];
  viewportWidth: number;
  viewportHeight: number;
}

const CUTOUT_MASK_ID = "wb-wallpaper-overlay-cutout-mask";

function objectFitClass(fit: HostWallpaperFit): string {
  switch (fit) {
    case "contain":
      return "h-full w-full object-contain object-center";
    case "center":
      return "h-full w-full object-none object-center";
    case "cover":
    default:
      return "h-full w-full object-cover object-center";
  }
}

/**
 * Full-viewport desktop wallpaper backdrop living inside Workbench (`z-index: 0`).
 *
 * - Renders images and videos uniformly with zero native player controls, zero PiP,
 *   zero pointer interactivity, and automatic pause when hidden or fully occluded.
 * - During `shellLayer: "overlay"` transitions (context menus, drawer, drag), punches
 *   exact rectangular cutouts over visible child app windows so open apps are never hidden.
 */
export function WallpaperLayer(props: WallpaperLayerProps) {
  let videoEl: HTMLVideoElement | undefined;
  const [pageHidden, setPageHidden] = createSignal(
    typeof document !== "undefined" ? document.visibilityState === "hidden" : false,
  );
  const [reducedMotion, setReducedMotion] = createSignal(
    typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  );

  createEffect(() => {
    if (typeof document === "undefined") return;
    const onVisibility = () => {
      setPageHidden(document.visibilityState === "hidden");
    };
    document.addEventListener("visibilitychange", onVisibility);
    const mq =
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-reduced-motion: reduce)")
        : null;
    const onMotionChange = (ev: MediaQueryListEvent) => {
      setReducedMotion(ev.matches);
    };
    mq?.addEventListener("change", onMotionChange);
    onCleanup(() => {
      document.removeEventListener("visibilitychange", onVisibility);
      mq?.removeEventListener("change", onMotionChange);
    });
  });

  const shouldPauseVideo = createMemo(
    () => pageHidden() || props.occluded || reducedMotion(),
  );

  createEffect(() => {
    const media = props.media;
    const paused = shouldPauseVideo();
    const el = videoEl;
    if (!el || !media || media.info.kind !== "video") return;
    el.muted = true;
    el.defaultMuted = true;
    el.volume = 0;
    try {
      (el as HTMLVideoElement & { disablePictureInPicture?: boolean }).disablePictureInPicture =
        true;
      (el as HTMLVideoElement & { disableRemotePlayback?: boolean }).disableRemotePlayback =
        true;
    } catch {
      // Ignore engines that do not expose optional media properties.
    }
    if (paused) {
      el.pause();
    } else {
      el.play().catch(() => {});
    }
  });

  const hasCutouts = createMemo(() => props.cutoutRects.length > 0);
  const dimAlpha = createMemo(() =>
    Math.max(0, Math.min(60, Math.round(props.dimPct))) / 100,
  );

  return (
    <div
      data-testid="workbench-wallpaper-layer"
      data-wallpaper-kind={props.media?.info.kind ?? "none"}
      aria-hidden="true"
      class="wb-wallpaper-layer pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
      style={
        hasCutouts()
          ? {
              "mask-image": `url(#${CUTOUT_MASK_ID})`,
              "-webkit-mask-image": `url(#${CUTOUT_MASK_ID})`,
            }
          : undefined
      }
      onContextMenu={(e) => e.preventDefault()}
    >
      <Show when={hasCutouts()}>
        <svg
          aria-hidden="true"
          width="0"
          height="0"
          class="pointer-events-none absolute h-0 w-0 overflow-hidden"
        >
          <defs>
            <mask
              id={CUTOUT_MASK_ID}
              maskUnits="userSpaceOnUse"
              x="0"
              y="0"
              width={Math.max(1, props.viewportWidth)}
              height={Math.max(1, props.viewportHeight)}
            >
              <rect
                x="0"
                y="0"
                width={Math.max(1, props.viewportWidth)}
                height={Math.max(1, props.viewportHeight)}
                fill="white"
              />
              <For each={props.cutoutRects}>
                {(r) => (
                  <rect
                    x={r.x}
                    y={r.y}
                    width={r.width}
                    height={r.height}
                    fill="black"
                  />
                )}
              </For>
            </mask>
          </defs>
        </svg>
      </Show>

      <Show
        when={props.media}
        fallback={<div class="h-full w-full bg-[var(--ui-surface-solid,var(--ui-surface))]" />}
      >
        {(resolved) => (
          <>
            <div class="h-full w-full bg-[var(--ui-bg-solid,var(--ui-bg))]">
              <Show
                when={resolved().info.kind === "video"}
                fallback={
                  <img
                    data-testid="workbench-wallpaper-image"
                    src={resolved().url}
                    alt=""
                    aria-hidden="true"
                    draggable={false}
                    decoding="async"
                    class={`pointer-events-none select-none ${objectFitClass(props.fit)}`}
                  />
                }
              >
                <video
                  ref={(el) => {
                    videoEl = el;
                    el.muted = true;
                    el.defaultMuted = true;
                    el.volume = 0;
                    el.controls = false;
                    el.setAttribute("playsinline", "");
                    el.setAttribute("webkit-playsinline", "");
                    el.setAttribute("disablepictureinpicture", "");
                    el.setAttribute("disableremoteplayback", "");
                    el.setAttribute(
                      "controlslist",
                      "nodownload noplaybackrate noremoteplayback nofullscreen",
                    );
                    try {
                      (
                        el as HTMLVideoElement & { disablePictureInPicture?: boolean }
                      ).disablePictureInPicture = true;
                      (
                        el as HTMLVideoElement & { disableRemotePlayback?: boolean }
                      ).disableRemotePlayback = true;
                    } catch {
                      // Ignore unsupported properties.
                    }
                  }}
                  data-testid="workbench-wallpaper-video"
                  src={resolved().url}
                  autoplay
                  loop
                  muted
                  playsinline
                  preload="auto"
                  tabIndex={-1}
                  aria-hidden="true"
                  class={`pointer-events-none select-none ${objectFitClass(props.fit)}`}
                  onContextMenu={(e) => e.preventDefault()}
                  onLoadedMetadata={(e) => {
                    const el = e.currentTarget;
                    el.muted = true;
                    el.defaultMuted = true;
                    el.volume = 0;
                    if (!shouldPauseVideo()) {
                      el.play().catch(() => {});
                    }
                  }}
                  on:enterpictureinpicture={() => {
                    const doc = document as Document & {
                      exitPictureInPicture?: () => Promise<void>;
                    };
                    doc.exitPictureInPicture?.().catch(() => {});
                  }}
                />
              </Show>
            </div>
            {/* Transparent shield over media prevents hover PiP/cast overlays and context menus */}
            <div
              class="pointer-events-none absolute inset-0"
              style={
                dimAlpha() > 0
                  ? { background: `rgba(0, 0, 0, ${dimAlpha().toFixed(2)})` }
                  : undefined
              }
            />
            <Show when={!hasCutouts() && props.blurRects.length > 0}>
              <For each={props.blurRects}>
                {(r) => (
                  <div
                    data-testid="workbench-window-blur-plane"
                    class="wb-window-blur-plane"
                    style={{
                      left: `${r.x}px`,
                      top: `${r.y}px`,
                      width: `${r.width}px`,
                      height: `${r.height}px`,
                    }}
                  />
                )}
              </For>
            </Show>
          </>
        )}
      </Show>
    </div>
  );
}
