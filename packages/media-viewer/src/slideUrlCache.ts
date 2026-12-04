export interface SlideOwnedUrls {
  src?: string;
  motionVideoUrl?: string;
}

export interface SlideUrlCacheOptions {
  /** Maximum number of slides whose owned Blob URLs remain live simultaneously. Default: 8. */
  maxEntries?: number;
  /** Radius around the active slide index protected from eviction. Default: 1 (`currIndex ± 1`). */
  protectedRadius?: number;
  /** Called to revoke each evicted or cleared Blob URL. */
  revokeUrl: (url: string) => void;
  /** Called when a slide's owned URLs are evicted so the lightbox can restore a lazy placeholder. */
  onEvict?: (index: number, evicted: SlideOwnedUrls) => void;
}

export interface SlideUrlCache {
  readonly size: number;
  /** Record owned Blob URLs for `index`, updating LRU recency and evicting stale slides. */
  set(index: number, entry: SlideOwnedUrls, activeIndex: number): void;
  /** Mark `index` (and optionally evict stale entries relative to `activeIndex`) as recently used. */
  touch(index: number, activeIndex?: number): void;
  /** Evict least-recently-used slides outside `[activeIndex - radius, activeIndex + radius]`. */
  evict(activeIndex: number): number[];
  /** Revoke all remaining owned Blob URLs and clear the cache. */
  clear(): void;
  has(index: number): boolean;
}

/**
 * Bounded sliding-window LRU cache for lightbox-owned Blob URLs.
 *
 * Ensures browsing large photo folders never leaks unbounded Blob URLs while keeping the
 * currently displayed slide and its preloaded neighbors warm.
 */
export function createSlideUrlCache(options: SlideUrlCacheOptions): SlideUrlCache {
  const maxEntries = Math.max(3, options.maxEntries ?? 8);
  const protectedRadius = Math.max(0, options.protectedRadius ?? 1);
  const entries = new Map<number, SlideOwnedUrls>();

  function revokeEntry(entry: SlideOwnedUrls) {
    if (entry.src) options.revokeUrl(entry.src);
    if (entry.motionVideoUrl) options.revokeUrl(entry.motionVideoUrl);
  }

  function evict(activeIndex: number): number[] {
    const evictedIndexes: number[] = [];
    if (entries.size <= maxEntries) return evictedIndexes;
    for (const [idx, entry] of Array.from(entries.entries())) {
      if (entries.size <= maxEntries) break;
      if (Math.abs(idx - activeIndex) <= protectedRadius) continue;
      entries.delete(idx);
      revokeEntry(entry);
      options.onEvict?.(idx, entry);
      evictedIndexes.push(idx);
    }
    return evictedIndexes;
  }

  return {
    get size() {
      return entries.size;
    },
    set(index, entry, activeIndex) {
      const existing = entries.get(index);
      if (existing) {
        if (existing.src && existing.src !== entry.src) {
          options.revokeUrl(existing.src);
        }
        if (
          existing.motionVideoUrl &&
          existing.motionVideoUrl !== entry.motionVideoUrl
        ) {
          options.revokeUrl(existing.motionVideoUrl);
        }
        entries.delete(index);
      }
      const next: SlideOwnedUrls = {
        ...(entry.src ? { src: entry.src } : {}),
        ...(entry.motionVideoUrl ? { motionVideoUrl: entry.motionVideoUrl } : {}),
      };
      if (next.src || next.motionVideoUrl) {
        entries.set(index, next);
        evict(activeIndex);
      }
    },
    touch(index, activeIndex = index) {
      const existing = entries.get(index);
      if (existing) {
        entries.delete(index);
        entries.set(index, existing);
      }
      evict(activeIndex);
    },
    evict,
    clear() {
      for (const entry of entries.values()) {
        revokeEntry(entry);
      }
      entries.clear();
    },
    has(index) {
      return entries.has(index);
    },
  };
}
