import { Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { spacekernel } from "@spacekernel/sdk";
import { FileTypeIcon } from "@spacekernel/ui";
import {
  getImageMimeType,
  isMotionPhotoBytes,
  toBlobBuffer,
} from "@spacekernel/media-viewer";

export interface FileThumbnailProps {
  name: string;
  fullPath: string;
  isDir: boolean;
  isAppPkg?: boolean;
  sizeBytes?: number;
  versionKey?: string | null;
  variant: "tile" | "row";
}

const MAX_THUMB_SOURCE_BYTES = 32 * 1024 * 1024;
const READ_CHUNK_SIZE = 1024 * 1024;
const MAX_CONCURRENT_LOADS = 4;
const MAX_IDLE_CACHE = 120;

interface CachedThumb {
  url: string;
  isMotionPhoto: boolean;
  isExtremeCrop: boolean;
  alignTop: boolean;
  refs: number;
}

const thumbCache = new Map<string, CachedThumb>();
let activeLoads = 0;
const pendingQueue: Array<() => void> = [];

function scheduleTask<T>(
  signal: AbortSignal,
  run: () => Promise<T>,
): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(new Error("aborted"));
  }
  return new Promise<T>((resolve, reject) => {
    const start = () => {
      if (signal.aborted) {
        reject(new Error("aborted"));
        drainQueue();
        return;
      }
      activeLoads += 1;
      run()
        .then(resolve, reject)
        .finally(() => {
          activeLoads = Math.max(0, activeLoads - 1);
          drainQueue();
        });
    };
    if (activeLoads < MAX_CONCURRENT_LOADS) {
      start();
    } else {
      const wrapped = () => start();
      pendingQueue.push(wrapped);
      signal.addEventListener(
        "abort",
        () => {
          const idx = pendingQueue.indexOf(wrapped);
          if (idx >= 0) pendingQueue.splice(idx, 1);
          reject(new Error("aborted"));
        },
        { once: true },
      );
    }
  });
}

function drainQueue() {
  while (activeLoads < MAX_CONCURRENT_LOADS && pendingQueue.length > 0) {
    const next = pendingQueue.shift();
    next?.();
  }
}

function retainThumb(key: string): CachedThumb | null {
  const entry = thumbCache.get(key);
  if (!entry) return null;
  entry.refs += 1;
  thumbCache.delete(key);
  thumbCache.set(key, entry);
  return entry;
}

function storeAndRetainThumb(
  key: string,
  data: Omit<CachedThumb, "refs">,
): CachedThumb {
  const existing = thumbCache.get(key);
  if (existing) {
    existing.refs += 1;
    thumbCache.delete(key);
    thumbCache.set(key, existing);
    return existing;
  }
  const entry: CachedThumb = { ...data, refs: 1 };
  thumbCache.set(key, entry);
  evictIdleThumbs();
  return entry;
}

function releaseThumb(key: string): void {
  const entry = thumbCache.get(key);
  if (!entry) return;
  entry.refs = Math.max(0, entry.refs - 1);
  evictIdleThumbs();
}

function evictIdleThumbs(): void {
  let idle = 0;
  for (const e of thumbCache.values()) {
    if (e.refs === 0) idle += 1;
  }
  if (idle <= MAX_IDLE_CACHE) return;
  for (const [k, e] of thumbCache.entries()) {
    if (idle <= MAX_IDLE_CACHE) break;
    if (e.refs === 0) {
      URL.revokeObjectURL(e.url);
      thumbCache.delete(k);
      idle -= 1;
    }
  }
}

async function readImageBytesBounded(
  fullPath: string,
  signal: AbortSignal,
): Promise<Uint8Array | null> {
  const handleId = await spacekernel.vfs.open(fullPath, { signal });
  try {
    const chunks: Uint8Array[] = [];
    let offset = 0;
    while (!signal.aborted) {
      const chunk = await spacekernel.vfs.readRange(
        handleId,
        offset,
        READ_CHUNK_SIZE,
        { signal },
      );
      if (
        chunk.totalSize > MAX_THUMB_SOURCE_BYTES ||
        offset + chunk.data.byteLength > MAX_THUMB_SOURCE_BYTES
      ) {
        return null;
      }
      if (chunk.data.byteLength > 0) {
        chunks.push(new Uint8Array(chunk.data));
        offset += chunk.data.byteLength;
      }
      if (chunk.eof || chunk.data.byteLength === 0) break;
    }
    const merged = new Uint8Array(offset);
    let pos = 0;
    for (const part of chunks) {
      merged.set(part, pos);
      pos += part.byteLength;
    }
    return merged;
  } finally {
    spacekernel.vfs.close(handleId).catch(() => {});
  }
}

async function renderMemoryThumbnail(
  bytes: Uint8Array,
  mime: string,
  maxEdge: number,
): Promise<{ url: string; isExtremeCrop: boolean; alignTop: boolean }> {
  const blob = new Blob([toBlobBuffer(bytes)], { type: mime });
  if (mime === "image/svg+xml" || mime === "image/gif") {
    return { url: URL.createObjectURL(blob), isExtremeCrop: false, alignTop: false };
  }
  if (typeof document === "undefined" || typeof createImageBitmap !== "function") {
    return { url: URL.createObjectURL(blob), isExtremeCrop: false, alignTop: false };
  }
  let bitmap: ImageBitmap | null = null;
  try {
    bitmap = await createImageBitmap(blob);
    const w = bitmap.width || 1;
    const h = bitmap.height || 1;
    const alignTop = h / w >= 2.2;
    const isExtremeCrop = alignTop || w / h >= 2.2;
    if (Math.max(w, h) <= maxEdge) {
      return { url: URL.createObjectURL(blob), isExtremeCrop, alignTop };
    }
    const scale = alignTop
      ? Math.min(1, maxEdge / w, (maxEdge * 2.5) / h)
      : w / h >= 2.2
        ? Math.min(1, (maxEdge * 2.5) / w, maxEdge / h)
        : Math.min(1, maxEdge / Math.max(w, h));
    const tw = Math.max(1, Math.round(w * scale));
    const th = Math.max(1, Math.round(h * scale));
    const canvas = document.createElement("canvas");
    canvas.width = tw;
    canvas.height = th;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return { url: URL.createObjectURL(blob), isExtremeCrop, alignTop };
    }
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bitmap, 0, 0, tw, th);
    const out = await new Promise<Blob | null>((res) =>
      canvas.toBlob((b) => res(b), "image/webp", 0.82),
    );
    return {
      url: URL.createObjectURL(out ?? blob),
      isExtremeCrop,
      alignTop,
    };
  } catch {
    return { url: URL.createObjectURL(blob), isExtremeCrop: false, alignTop: false };
  } finally {
    bitmap?.close();
  }
}

function LiveGlyph(props: { size: number }) {
  return (
    <svg
      width={props.size}
      height={props.size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2.2"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" stroke-dasharray="2.4 2.4" />
      <circle cx="12" cy="12" r="5.2" />
      <circle cx="12" cy="12" r="2" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function FileThumbnail(props: FileThumbnailProps) {
  const mime = createMemo(() =>
    props.isDir ? null : getImageMimeType(props.name),
  );
  const canThumb = createMemo(() => {
    if (!mime()) return false;
    if (
      typeof props.sizeBytes === "number" &&
      props.sizeBytes > MAX_THUMB_SOURCE_BYTES
    ) {
      return false;
    }
    return true;
  });
  const cacheKey = createMemo(
    () =>
      `${props.variant}:${props.fullPath}:${props.sizeBytes ?? 0}:${props.versionKey ?? ""}`,
  );

  const [inView, setInView] = createSignal(false);
  const [thumb, setThumb] = createSignal<{
    url: string;
    isMotionPhoto: boolean;
    isExtremeCrop: boolean;
    alignTop: boolean;
  } | null>(null);

  let io: IntersectionObserver | null = null;
  function attachObserver(el: HTMLSpanElement) {
    if (!canThumb() || inView()) return;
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
      { rootMargin: "220px 0px" },
    );
    io.observe(el);
  }

  onCleanup(() => {
    io?.disconnect();
    io = null;
  });

  createEffect(() => {
    const m = mime();
    const key = cacheKey();
    if (!canThumb() || !m || !inView()) {
      setThumb(null);
      return;
    }

    let cancelled = false;
    let retainedKey: string | null = null;
    const ac = new AbortController();

    const cached = retainThumb(key);
    if (cached) {
      retainedKey = key;
      setThumb({
        url: cached.url,
        isMotionPhoto: cached.isMotionPhoto,
        isExtremeCrop: cached.isExtremeCrop,
        alignTop: cached.alignTop,
      });
      onCleanup(() => {
        if (retainedKey) releaseThumb(retainedKey);
      });
      return;
    }

    const maxEdge = props.variant === "tile" ? 192 : 72;
    scheduleTask(ac.signal, async () => {
      const bytes = await readImageBytesBounded(props.fullPath, ac.signal);
      if (cancelled || !bytes || bytes.byteLength === 0) return;
      const isMotionPhoto = isMotionPhotoBytes(bytes);
      const rendered = await renderMemoryThumbnail(bytes, m, maxEdge);
      if (cancelled) {
        URL.revokeObjectURL(rendered.url);
        return;
      }
      const entry = storeAndRetainThumb(key, {
        url: rendered.url,
        isMotionPhoto,
        isExtremeCrop: rendered.isExtremeCrop,
        alignTop: rendered.alignTop,
      });
      retainedKey = key;
      setThumb({
        url: entry.url,
        isMotionPhoto: entry.isMotionPhoto,
        isExtremeCrop: entry.isExtremeCrop,
        alignTop: entry.alignTop,
      });
    }).catch(() => {});

    onCleanup(() => {
      cancelled = true;
      ac.abort();
      if (retainedKey) {
        releaseThumb(retainedKey);
        retainedKey = null;
      }
    });
  });

  const iconSize = () => (props.variant === "tile" ? 52 : 32);

  return (
    <span
      ref={attachObserver}
      class={
        props.variant === "tile"
          ? "relative inline-flex h-[60px] w-[88px] shrink-0 items-center justify-center"
          : "relative inline-flex h-[32px] w-[32px] shrink-0 items-center justify-center"
      }
    >
      <Show
        when={thumb()}
        fallback={
          <FileTypeIcon
            name={props.name}
            isDir={props.isDir}
            isAppPkg={props.isAppPkg}
            size={iconSize()}
          />
        }
      >
        {(t) => (
          <>
            <img
              src={t().url}
              alt=""
              draggable={false}
              data-testid={`file-thumb-${props.variant}`}
              class={
                props.variant === "tile"
                  ? `h-full w-full rounded-[8px] ${t().isExtremeCrop ? "object-cover" : "object-contain"} ${t().alignTop ? "object-top" : "object-center"}`
                  : `h-full w-full rounded-[6px] object-cover ${t().alignTop ? "object-top" : "object-center"}`
              }
            />
            <Show when={t().isMotionPhoto}>
              <span
                data-testid="file-thumb-live-badge"
                class={
                  props.variant === "tile"
                    ? "pointer-events-none absolute top-1 left-1 inline-flex items-center justify-center text-white/95 drop-shadow-[0_1px_2px_rgba(0,0,0,0.65)]"
                    : "pointer-events-none absolute top-0.5 left-0.5 inline-flex items-center justify-center text-white/95 drop-shadow-[0_1px_2px_rgba(0,0,0,0.75)]"
                }
              >
                <LiveGlyph size={props.variant === "tile" ? 13 : 10} />
              </span>
            </Show>
          </>
        )}
      </Show>
    </span>
  );
}
