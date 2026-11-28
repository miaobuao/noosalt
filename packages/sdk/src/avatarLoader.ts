import type {
  MemberAvatarInfo,
  SafeImageBounds,
  SpaceKernelApi,
} from "./types.ts";

export const AVATAR_MAX_BYTES = 512 * 1024;
export const AVATAR_MAX_DIMENSION = 512;
export const AVATAR_MAX_FRAMES = 120;
export const AVATAR_MAX_TOTAL_PIXELS = 33_554_432;
export const AVATAR_CACHE_MAX_ENTRIES = 256;
export const AVATAR_CACHE_MAX_TOTAL_BYTES = 32 * 1024 * 1024;

export const AVATAR_SAFE_IMAGE_BOUNDS: SafeImageBounds = {
  maxBytes: AVATAR_MAX_BYTES,
  maxWidth: AVATAR_MAX_DIMENSION,
  maxHeight: AVATAR_MAX_DIMENSION,
  maxFrames: AVATAR_MAX_FRAMES,
  maxTotalPixels: AVATAR_MAX_TOTAL_PIXELS,
};

const AUTHORITATIVE_RASTER_MIMES = new Set<string>([
  "image/webp",
  "image/png",
  "image/jpeg",
  "image/gif",
]);

const CANONICAL_DIGEST_RE = /^blake3:[0-9a-f]{64}$/;

export function memberAvatarPath(spaceHex: string, fileName: string): string {
  const cleanSpace = spaceHex.trim().toLowerCase();
  const cleanFile = fileName.trim().replace(/^\/+/, "");
  return `/spaces/${cleanSpace}/etc/members/avatars/${cleanFile}`;
}

export function homeAvatarPath(fileName: string): string {
  const cleanFile = fileName.trim().replace(/^\/+/, "");
  return `/home/etc/members/avatars/${cleanFile}`;
}

export interface AvatarLoadRequest {
  path: string;
  avatar: Pick<MemberAvatarInfo, "digest" | "fileName">;
  expectedUserHex?: string | null;
  reducedMotion?: boolean;
  signal?: AbortSignal;
}

export interface AvatarLoaderOptions {
  maxEntries?: number;
  maxTotalBytes?: number;
  matchReducedMotion?: () => boolean;
  freezeAnimatedFrame?: (
    bytes: Uint8Array,
    authoritativeMime: string,
  ) => Promise<Blob | null>;
  createObjectURL?: (blob: Blob) => string;
  revokeObjectURL?: (url: string) => void;
}

export interface AvatarLoader {
  load(req: AvatarLoadRequest): Promise<string | null>;
  peek(path: string, digest: string, reducedMotion?: boolean): string | null;
  clear(): void;
  dispose(): void;
  readonly size: number;
  readonly totalBytes: number;
}

interface CacheEntry {
  url: string;
  bytes: number;
}

function defaultMatchReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  try {
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

async function defaultFreezeAnimatedFrame(
  bytes: Uint8Array,
  authoritativeMime: string,
): Promise<Blob | null> {
  if (typeof document === "undefined") return null;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const srcBlob = new Blob([copy.buffer], { type: authoritativeMime });

  if (typeof createImageBitmap === "function") {
    let bitmap: ImageBitmap | null = null;
    try {
      bitmap = await createImageBitmap(srcBlob);
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, bitmap.width);
      canvas.height = Math.max(1, bitmap.height);
      const ctx = canvas.getContext("2d");
      if (!ctx) return null;
      ctx.drawImage(bitmap, 0, 0);
      return await canvasToStaticBlob(canvas);
    } catch {
      // Fall through to HTMLImageElement decoding below.
    } finally {
      bitmap?.close?.();
    }
  }

  if (typeof Image === "undefined" || typeof URL === "undefined") {
    return null;
  }
  const tmpUrl = URL.createObjectURL(srcBlob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.decoding = "async";
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("failed to decode animated avatar"));
      el.src = tmpUrl;
    });
    const w = Math.max(1, img.naturalWidth || img.width || 1);
    const h = Math.max(1, img.naturalHeight || img.height || 1);
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.drawImage(img, 0, 0, w, h);
    return await canvasToStaticBlob(canvas);
  } catch {
    return null;
  } finally {
    try {
      URL.revokeObjectURL(tmpUrl);
    } catch {
      // Ignore already-revoked URL.
    }
  }
}

function canvasToStaticBlob(canvas: HTMLCanvasElement): Promise<Blob | null> {
  return new Promise((resolve) => {
    try {
      canvas.toBlob((pngBlob) => {
        if (pngBlob && pngBlob.size > 0) {
          resolve(pngBlob);
          return;
        }
        canvas.toBlob((webpBlob) => {
          resolve(webpBlob && webpBlob.size > 0 ? webpBlob : null);
        }, "image/webp");
      }, "image/png");
    } catch {
      resolve(null);
    }
  });
}

function buildCacheKey(path: string, digest: string, reducedMotion: boolean): string {
  return `${path}\0${digest}\0${reducedMotion ? "1" : "0"}`;
}

function safeRevoke(revokeFn: (url: string) => void, url: string): void {
  try {
    revokeFn(url);
  } catch {
    // Ignore already-revoked object URLs.
  }
}

/**
 * Zero-trust bounded LRU loader for member avatars stored in VFS.
 *
 * - Reads images exclusively through `api.media.readSafeImage` with strict avatar bounds.
 * - Verifies unsalted BLAKE3 `digest`, byte ceiling (`<= 512 KiB`), authoritative sniffed
 *   raster MIME (never trusting untrusted metadata MIME), and author binding (`creatorUserHex`)
 *   when `expectedUserHex` is provided.
 * - Freezes animated GIF/WebP avatars to frame 0 when `prefers-reduced-motion: reduce` is active.
 * - Deduplicates concurrent in-flight loads and revokes Object URLs on eviction, clear, or dispose.
 */
export function createAvatarLoader(
  api: Pick<SpaceKernelApi, "media">,
  opts?: AvatarLoaderOptions,
): AvatarLoader {
  const maxEntries = Math.max(1, Math.floor(opts?.maxEntries ?? AVATAR_CACHE_MAX_ENTRIES));
  const maxTotalBytes = Math.max(
    1,
    Math.floor(opts?.maxTotalBytes ?? AVATAR_CACHE_MAX_TOTAL_BYTES),
  );
  const matchReducedMotion = opts?.matchReducedMotion ?? defaultMatchReducedMotion;
  const freezeAnimatedFrame = opts?.freezeAnimatedFrame ?? defaultFreezeAnimatedFrame;
  const createUrl = opts?.createObjectURL ?? ((blob: Blob) => URL.createObjectURL(blob));
  const revokeUrl = opts?.revokeObjectURL ?? ((url: string) => URL.revokeObjectURL(url));

  const cache = new Map<string, CacheEntry>();
  const inflight = new Map<string, Promise<string | null>>();
  let totalBytes = 0;
  let disposed = false;

  function evictIfNeeded(): void {
    while (cache.size > maxEntries || totalBytes > maxTotalBytes) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey === undefined) break;
      const entry = cache.get(oldestKey);
      cache.delete(oldestKey);
      if (entry) {
        totalBytes = Math.max(0, totalBytes - entry.bytes);
        safeRevoke(revokeUrl, entry.url);
      }
    }
  }

  function insertCache(key: string, url: string, byteSize: number): string | null {
    if (disposed) {
      safeRevoke(revokeUrl, url);
      return null;
    }
    const existing = cache.get(key);
    if (existing) {
      cache.delete(key);
      totalBytes = Math.max(0, totalBytes - existing.bytes);
      safeRevoke(revokeUrl, existing.url);
    }
    const safeBytes = Math.max(0, byteSize);
    cache.set(key, { url, bytes: safeBytes });
    totalBytes += safeBytes;
    evictIfNeeded();
    if (!cache.has(key)) {
      // Entry alone exceeded maxTotalBytes and was immediately evicted.
      return null;
    }
    return url;
  }

  function peek(path: string, digest: string, reducedMotion?: boolean): string | null {
    if (disposed || !path || !digest) return null;
    const key = buildCacheKey(path, digest, reducedMotion ?? matchReducedMotion());
    const hit = cache.get(key);
    if (!hit) return null;
    cache.delete(key);
    cache.set(key, hit);
    return hit.url;
  }

  async function load(req: AvatarLoadRequest): Promise<string | null> {
    if (disposed || req.signal?.aborted) return null;
    const path = req.path.trim();
    const expectedDigest = req.avatar?.digest?.trim() ?? "";
    if (!path || !CANONICAL_DIGEST_RE.test(expectedDigest)) {
      return null;
    }
    const expectedCreator = req.expectedUserHex?.trim().toLowerCase() || null;
    const reducedMotion = req.reducedMotion ?? matchReducedMotion();
    const key = buildCacheKey(path, expectedDigest, reducedMotion);

    const cached = cache.get(key);
    if (cached) {
      cache.delete(key);
      cache.set(key, cached);
      return cached.url;
    }

    const inflightKey = expectedCreator ? `${key}\0${expectedCreator}` : key;
    let task = inflight.get(inflightKey);
    if (!task) {
      task = (async (): Promise<string | null> => {
        try {
          const img = await api.media.readSafeImage(path, AVATAR_SAFE_IMAGE_BOUNDS);
          if (disposed) return null;
          if (!img || !(img.bytes instanceof Uint8Array)) return null;
          if (img.digest !== expectedDigest) return null;
          if (
            img.sizeBytes <= 0 ||
            img.sizeBytes > AVATAR_MAX_BYTES ||
            img.bytes.byteLength === 0 ||
            img.bytes.byteLength > AVATAR_MAX_BYTES
          ) {
            return null;
          }
          if (!AUTHORITATIVE_RASTER_MIMES.has(img.mime)) {
            return null;
          }
          if (expectedCreator !== null) {
            const actualCreator = img.creatorUserHex?.trim().toLowerCase() || null;
            if (!actualCreator || actualCreator !== expectedCreator) {
              return null;
            }
          }

          let blob: Blob;
          if (img.animated && reducedMotion) {
            const frozen = await freezeAnimatedFrame(img.bytes, img.mime);
            if (disposed || !frozen || frozen.size <= 0) return null;
            blob = frozen;
          } else {
            const copy = new Uint8Array(img.bytes.byteLength);
            copy.set(img.bytes);
            blob = new Blob([copy.buffer], { type: img.mime });
          }

          if (disposed) return null;
          const url = createUrl(blob);
          return insertCache(key, url, blob.size || img.bytes.byteLength);
        } catch {
          return null;
        } finally {
          inflight.delete(inflightKey);
        }
      })();
      inflight.set(inflightKey, task);
    }

    if (!req.signal) {
      return task;
    }
    const signal = req.signal;
    return await new Promise<string | null>((resolve) => {
      if (signal.aborted) {
        resolve(null);
        return;
      }
      const onAbort = () => resolve(null);
      signal.addEventListener("abort", onAbort, { once: true });
      task.then(
        (url) => {
          signal.removeEventListener("abort", onAbort);
          resolve(signal.aborted ? null : url);
        },
        () => {
          signal.removeEventListener("abort", onAbort);
          resolve(null);
        },
      );
    });
  }

  function clear(): void {
    for (const entry of cache.values()) {
      safeRevoke(revokeUrl, entry.url);
    }
    cache.clear();
    totalBytes = 0;
  }

  function dispose(): void {
    if (disposed) return;
    disposed = true;
    clear();
    inflight.clear();
  }

  return {
    load,
    peek,
    clear,
    dispose,
    get size() {
      return cache.size;
    },
    get totalBytes() {
      return totalBytes;
    },
  };
}

let defaultLoader: AvatarLoader | null = null;

export function getDefaultAvatarLoader(
  api?: Pick<SpaceKernelApi, "media">,
): AvatarLoader {
  if (api) {
    return createAvatarLoader(api);
  }
  if (!defaultLoader) {
    const proxyMedia: Pick<SpaceKernelApi, "media"> = {
      get media() {
        const sk = (globalThis as unknown as { spacekernel?: SpaceKernelApi }).spacekernel;
        if (!sk) {
          throw new Error("spacekernel runtime SDK is not initialized");
        }
        return sk.media;
      },
    };
    defaultLoader = createAvatarLoader(proxyMedia);
  }
  return defaultLoader;
}
