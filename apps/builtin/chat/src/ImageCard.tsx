import { Show, createEffect, createMemo, createSignal, onCleanup, untrack } from "solid-js";
import { DownloadIcon, ImageIcon, RefreshCwIcon, XIcon } from "@spacekernel/ui";
import {
  MAX_INLINE_IMAGE_BYTES,
  computeBubbleImageBox,
  createDisplayThumbnailUrl,
  extractMotionPhotoVideo,
  getImageMimeType,
  parseImageDimensionsFromBytes,
  toBlobBuffer,
  type ImageMeta,
} from "@spacekernel/media-viewer";
import { LivePhotoGlyph } from "@spacekernel/media-viewer/solid";
import { formatByteSize } from "./chatModel";

export interface ImageCardLabels {
  openPreview: string;
  save: string;
  remove: string;
  retry: string;
  loading: string;
  loadError: string;
  tooLarge: string;
  longBadge: string;
  wideBadge: string;
  liveBadge: string;
}

export interface ImageCardProps {
  cacheKey: string;
  fileName: string;
  sizeBytes: number;
  initialMeta?: ImageMeta;
  /** Pre-send preview mode: bytes already in memory. */
  inlineBytes?: Uint8Array;
  previewMode?: boolean;
  /** Lazy byte loader for persisted VFS attachments. */
  loadBytes?: (signal: AbortSignal) => Promise<Uint8Array>;
  /** Monotonic sync generation bumped when synced VFS state updates; retries failed loads automatically. */
  retryGeneration?: number;
  onOpen: (info: {
    originalUrl?: string;
    motionVideoUrl?: string;
    width?: number;
    height?: number;
  }) => void;
  onSave?: () => void;
  onDiscard?: () => void;
  labels: ImageCardLabels;
}

interface CachedImageEntry {
  displayUrl: string;
  motionVideoUrl?: string;
  downsampled: boolean;
  width: number;
  height: number;
  refs: number;
}

const MAX_IDLE_CACHE_ENTRIES = 36;
const imageCache = new Map<string, CachedImageEntry>();

function retainCache(key: string): CachedImageEntry | null {
  const entry = imageCache.get(key);
  if (!entry) return null;
  entry.refs += 1;
  imageCache.delete(key);
  imageCache.set(key, entry);
  return entry;
}

function storeAndRetainCache(
  key: string,
  data: Omit<CachedImageEntry, "refs">,
): CachedImageEntry {
  const existing = imageCache.get(key);
  if (existing) {
    existing.refs += 1;
    imageCache.delete(key);
    imageCache.set(key, existing);
    return existing;
  }
  const entry: CachedImageEntry = { ...data, refs: 1 };
  imageCache.set(key, entry);
  evictIdleCacheEntries();
  return entry;
}

function releaseCache(key: string): void {
  const entry = imageCache.get(key);
  if (!entry) return;
  entry.refs = Math.max(0, entry.refs - 1);
  evictIdleCacheEntries();
}

function evictIdleCacheEntries(): void {
  let idleCount = 0;
  for (const entry of imageCache.values()) {
    if (entry.refs === 0) idleCount += 1;
  }
  if (idleCount <= MAX_IDLE_CACHE_ENTRIES) return;
  for (const [k, entry] of imageCache.entries()) {
    if (idleCount <= MAX_IDLE_CACHE_ENTRIES) break;
    if (entry.refs === 0) {
      URL.revokeObjectURL(entry.displayUrl);
      if (entry.motionVideoUrl) URL.revokeObjectURL(entry.motionVideoUrl);
      imageCache.delete(k);
      idleCount -= 1;
    }
  }
}

export function ImageCard(props: ImageCardProps) {
  const [status, setStatus] = createSignal<"idle" | "loading" | "ready" | "too-large" | "error">(
    "idle",
  );
  const [displayUrl, setDisplayUrl] = createSignal<string | null>(null);
  const [motionVideoUrl, setMotionVideoUrl] = createSignal<string | null>(null);
  const [playingLive, setPlayingLive] = createSignal(false);
  const [downsampled, setDownsampled] = createSignal(false);
  const [dims, setDims] = createSignal<{ width: number; height: number } | null>(
    props.initialMeta
      ? { width: props.initialMeta.width, height: props.initialMeta.height }
      : null,
  );
  const [inView, setInView] = createSignal(Boolean(props.previewMode || props.inlineBytes));
  const [retryTick, setRetryTick] = createSignal(0);

  let io: IntersectionObserver | null = null;
  let videoEl: HTMLVideoElement | undefined;
  let longPressTimer: ReturnType<typeof setTimeout> | null = null;
  let suppressNextClick = false;

  function attachObserver(el: HTMLDivElement) {
    if (inView()) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    io?.disconnect();
    io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setInView(true);
          io?.disconnect();
          io = null;
        }
      },
      { rootMargin: "260px 0px" },
    );
    io.observe(el);
  }

  function startInlineLive() {
    if (!motionVideoUrl()) return;
    setPlayingLive(true);
    requestAnimationFrame(() => {
      if (!videoEl) return;
      videoEl.currentTime = 0;
      videoEl.play().catch(() => {
        setPlayingLive(false);
      });
    });
  }

  function stopInlineLive() {
    if (longPressTimer) {
      clearTimeout(longPressTimer);
      longPressTimer = null;
    }
    setPlayingLive(false);
    if (videoEl) {
      videoEl.pause();
      try {
        videoEl.currentTime = 0;
      } catch {
        // Ignore seek errors on unloaded video.
      }
    }
  }

  onCleanup(() => {
    io?.disconnect();
    io = null;
    stopInlineLive();
  });

  let lastSeenRetryGen = untrack(() => props.retryGeneration ?? 0);
  createEffect(() => {
    const gen = props.retryGeneration ?? 0;
    if (gen !== lastSeenRetryGen) {
      lastSeenRetryGen = gen;
      if (untrack(status) === "error") {
        setRetryTick((n) => n + 1);
      }
    }
  });

  createEffect(() => {
    const key = props.cacheKey;
    const inline = props.inlineBytes;
    const visible = inView();
    const _tick = retryTick();
    void _tick;

    if (!visible) return;

    if (!inline && props.sizeBytes > MAX_INLINE_IMAGE_BYTES) {
      setStatus("too-large");
      return;
    }

    let cancelled = false;
    const ac = new AbortController();
    const startRetryGen = untrack(() => props.retryGeneration ?? 0);
    let localOwnedUrl: string | null = null;
    let localOwnedVideoUrl: string | null = null;
    let retainedKey: string | null = null;

    if (!inline && key) {
      const cached = retainCache(key);
      if (cached) {
        retainedKey = key;
        setDisplayUrl(cached.displayUrl);
        setMotionVideoUrl(cached.motionVideoUrl ?? null);
        setDownsampled(cached.downsampled);
        if (cached.width > 0 && cached.height > 0) {
          setDims({ width: cached.width, height: cached.height });
        }
        setStatus("ready");
        onCleanup(() => {
          if (retainedKey) releaseCache(retainedKey);
        });
        return;
      }
    }

    setStatus("loading");
    (async () => {
      try {
        const bytes = inline
          ? inline
          : props.loadBytes
            ? await props.loadBytes(ac.signal)
            : null;
        if (cancelled) return;
        if (!bytes) {
          setStatus("error");
          return;
        }
        const parsed = parseImageDimensionsFromBytes(bytes);
        const initialW = props.initialMeta?.width ?? parsed?.width ?? 0;
        const initialH = props.initialMeta?.height ?? parsed?.height ?? 0;
        const mime =
          props.initialMeta?.mime ?? getImageMimeType(props.fileName) ?? "image/png";
        const extracted = extractMotionPhotoVideo(bytes);
        const videoUrl = extracted
          ? URL.createObjectURL(
              new Blob([toBlobBuffer(extracted.videoBytes)], {
                type: extracted.mime,
              }),
            )
          : undefined;
        const blob = new Blob([toBlobBuffer(bytes)], { type: mime });
        const thumb = await createDisplayThumbnailUrl(
          blob,
          initialW || 1200,
          initialH || 900,
        );
        if (cancelled) {
          URL.revokeObjectURL(thumb.url);
          if (videoUrl) URL.revokeObjectURL(videoUrl);
          return;
        }

        if (!inline && key) {
          const entry = storeAndRetainCache(key, {
            displayUrl: thumb.url,
            motionVideoUrl: videoUrl,
            downsampled: thumb.downsampled,
            width: initialW,
            height: initialH,
          });
          retainedKey = key;
          setDisplayUrl(entry.displayUrl);
          setMotionVideoUrl(entry.motionVideoUrl ?? null);
          setDownsampled(entry.downsampled);
          if (entry.width > 0 && entry.height > 0) {
            setDims({ width: entry.width, height: entry.height });
          }
        } else {
          localOwnedUrl = thumb.url;
          localOwnedVideoUrl = videoUrl ?? null;
          setDisplayUrl(thumb.url);
          setMotionVideoUrl(videoUrl ?? null);
          setDownsampled(thumb.downsampled);
          if (initialW > 0 && initialH > 0) {
            setDims({ width: initialW, height: initialH });
          }
        }
        setStatus("ready");
      } catch {
        if (cancelled || ac.signal.aborted) return;
        const latestGen = untrack(() => props.retryGeneration ?? 0);
        if (latestGen !== startRetryGen) {
          lastSeenRetryGen = latestGen;
          setRetryTick((n) => n + 1);
          return;
        }
        setStatus("error");
      }
    })();

    onCleanup(() => {
      cancelled = true;
      ac.abort();
      if (retainedKey) {
        releaseCache(retainedKey);
        retainedKey = null;
      }
      if (localOwnedUrl) {
        URL.revokeObjectURL(localOwnedUrl);
        localOwnedUrl = null;
      }
      if (localOwnedVideoUrl) {
        URL.revokeObjectURL(localOwnedVideoUrl);
        localOwnedVideoUrl = null;
      }
    });
  });

  const box = createMemo(() => {
    const d = dims();
    if (!d) {
      return {
        width: 240,
        height: 168,
        aspectClass: "normal" as const,
        cropped: false,
        objectPosition: "center" as const,
      };
    }
    return computeBubbleImageBox(d.width, d.height, 300, 320);
  });

  const aspectBadgeText = createMemo(() => {
    const b = box();
    if (b.aspectClass === "tall") return props.labels.longBadge;
    if (b.aspectClass === "wide" && b.cropped) return props.labels.wideBadge;
    return "";
  });

  const isLivePhoto = createMemo(() =>
    Boolean(motionVideoUrl() || props.initialMeta?.motionPhoto),
  );

  function openLightbox() {
    if (suppressNextClick) {
      suppressNextClick = false;
      return;
    }
    stopInlineLive();
    const d = dims();
    const url = displayUrl();
    props.onOpen({
      originalUrl: !downsampled() && url ? url : undefined,
      motionVideoUrl: motionVideoUrl() ?? undefined,
      width: d?.width,
      height: d?.height,
    });
  }

  if (props.previewMode) {
    return (
      <div class="composer-image-card" data-testid="composer-image-preview" ref={attachObserver}>
        <button
          type="button"
          class="composer-image-thumb-btn"
          title={props.labels.openPreview}
          aria-label={props.labels.openPreview}
          onClick={openLightbox}
        >
          <Show
            when={displayUrl()}
            fallback={
              <span class="composer-image-thumb-placeholder">
                <ImageIcon size={20} />
              </span>
            }
          >
            {(src) => (
              <img
                src={src()}
                alt={props.fileName}
                class="composer-image-thumb"
                onLoad={(e) => {
                  const nw = e.currentTarget.naturalWidth;
                  const nh = e.currentTarget.naturalHeight;
                  if (nw > 0 && nh > 0 && !dims()) {
                    setDims({ width: nw, height: nh });
                  }
                }}
              />
            )}
          </Show>
        </button>

        <div class="composer-image-info">
          <div class="composer-image-name" title={props.fileName}>
            {props.fileName}
          </div>
          <div class="composer-image-meta">
            <Show when={isLivePhoto()}>
              <span
                class="composer-live-icon"
                title={props.labels.liveBadge}
                aria-label={props.labels.liveBadge}
              >
                <LivePhotoGlyph size={12} />
              </span>
            </Show>
            <Show when={dims()}>
              {(d) => <span>{d().width} × {d().height} · </span>}
            </Show>
            <span>{formatByteSize(props.sizeBytes)}</span>
          </div>
        </div>

        <Show when={props.onDiscard}>
          <button
            type="button"
            class="file-card-action danger"
            title={props.labels.remove}
            aria-label={props.labels.remove}
            onClick={() => props.onDiscard?.()}
          >
            <XIcon size={15} />
          </button>
        </Show>
      </div>
    );
  }

  return (
    <div
      class={`image-card aspect-${box().aspectClass}${playingLive() ? " playing-live" : ""}`}
      data-testid="chat-image-card"
      data-aspect={box().aspectClass}
      data-live={isLivePhoto() ? "true" : undefined}
      ref={attachObserver}
      style={{
        width: `${box().width}px`,
        height: `${box().height}px`,
        "max-width": "100%",
      }}
      onMouseEnter={() => {
        if (motionVideoUrl()) startInlineLive();
      }}
      onMouseLeave={() => {
        if (playingLive()) stopInlineLive();
      }}
    >
      <Show
        when={status() === "ready" && displayUrl()}
        fallback={
          <div class="image-card-fallback">
            <Show
              when={status() === "error" || status() === "too-large"}
              fallback={
                <div class="image-card-skeleton" aria-label={props.labels.loading}>
                  <ImageIcon size={24} />
                </div>
              }
            >
              <div class="image-card-error">
                <ImageIcon size={20} />
                <span class="image-card-error-text">
                  {status() === "too-large" ? props.labels.tooLarge : props.labels.loadError}
                </span>
                <div class="image-card-error-actions">
                  <Show when={status() === "error"}>
                    <button
                      type="button"
                      class="image-card-mini-btn"
                      onClick={() => setRetryTick((n) => n + 1)}
                    >
                      <RefreshCwIcon size={12} />
                      <span>{props.labels.retry}</span>
                    </button>
                  </Show>
                  <Show when={props.onSave}>
                    <button
                      type="button"
                      class="image-card-mini-btn"
                      onClick={() => props.onSave?.()}
                    >
                      <DownloadIcon size={12} />
                      <span>{props.labels.save}</span>
                    </button>
                  </Show>
                </div>
              </div>
            </Show>
          </div>
        }
      >
        {(src) => (
          <>
            <button
              type="button"
              class="image-card-trigger"
              title={props.labels.openPreview}
              aria-label={`${props.labels.openPreview}: ${props.fileName}`}
              onPointerDown={(e) => {
                if (e.pointerType === "touch" && motionVideoUrl()) {
                  longPressTimer = setTimeout(() => {
                    suppressNextClick = true;
                    startInlineLive();
                  }, 320);
                }
              }}
              onPointerUp={() => {
                if (longPressTimer) {
                  clearTimeout(longPressTimer);
                  longPressTimer = null;
                }
                if (suppressNextClick) {
                  stopInlineLive();
                }
              }}
              onPointerCancel={() => stopInlineLive()}
              onClick={openLightbox}
            >
              <img
                src={src()}
                alt={props.fileName}
                class="image-card-img"
                classList={{
                  "is-cropped": box().cropped,
                  "align-top": box().objectPosition === "top",
                }}
                loading="lazy"
                decoding="async"
                onLoad={(e) => {
                  const nw = e.currentTarget.naturalWidth;
                  const nh = e.currentTarget.naturalHeight;
                  if (nw > 0 && nh > 0 && !dims()) {
                    setDims({ width: nw, height: nh });
                    const cached = imageCache.get(props.cacheKey);
                    if (cached && cached.width === 0) {
                      cached.width = nw;
                      cached.height = nh;
                    }
                  }
                }}
              />
              <Show when={motionVideoUrl()}>
                {(vUrl) => (
                  <video
                    ref={videoEl}
                    src={vUrl()}
                    class="image-card-live-video"
                    classList={{
                      "is-playing": playingLive(),
                      "is-cropped": box().cropped,
                      "align-top": box().objectPosition === "top",
                    }}
                    muted
                    playsinline
                    preload="metadata"
                    onEnded={() => setPlayingLive(false)}
                  />
                )}
              </Show>
            </button>

            <Show when={isLivePhoto()}>
              <button
                type="button"
                class={`image-card-live-badge${playingLive() ? " active" : ""}`}
                data-testid="image-live-badge"
                title={props.labels.liveBadge}
                aria-label={props.labels.liveBadge}
                onClick={(e) => {
                  e.stopPropagation();
                  if (playingLive()) stopInlineLive();
                  else startInlineLive();
                }}
              >
                <LivePhotoGlyph size={16} />
              </button>
            </Show>

            <Show when={aspectBadgeText()}>
              <span class="image-card-aspect-badge" data-testid="image-aspect-badge">
                {aspectBadgeText()}
              </span>
            </Show>

            <Show when={props.onSave}>
              <button
                type="button"
                class="image-card-save-btn"
                title={props.labels.save}
                aria-label={props.labels.save}
                onClick={(e) => {
                  e.stopPropagation();
                  props.onSave?.();
                }}
              >
                <DownloadIcon size={14} />
              </button>
            </Show>
          </>
        )}
      </Show>
    </div>
  );
}
