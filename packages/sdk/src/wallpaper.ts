import type { CallOptions, HostWallpaperInfo, SpaceKernelApi } from "./types.ts";

export interface ResolvedWallpaperMedia {
  info: HostWallpaperInfo;
  url: string;
  revoke: () => void;
}

const WALLPAPER_READ_CHUNK_BYTES = 2 * 1024 * 1024;

/**
 * Resolves a playable/renderable URL for the active device-local wallpaper.
 *
 * - On Native hosts, uses the same-origin HTTP 206 Range streaming endpoint (`mediaUrl`)
 *   so large videos stream directly with constant memory.
 * - On Web hosts (opaque `srcdoc` iframes), streams chunks via `host.readWallpaperRange`
 *   into a revocable `Blob` URL.
 */
export async function resolveWallpaperMedia(
  api: SpaceKernelApi,
  opts?: CallOptions,
): Promise<ResolvedWallpaperMedia | null> {
  const snap = await api.host.getWallpaper(opts);
  if (!snap.wallpaper) return null;
  if (snap.mediaUrl) {
    return {
      info: snap.wallpaper,
      url: snap.mediaUrl,
      revoke: () => {},
    };
  }
  const chunks: Uint8Array[] = [];
  let offset = 0;
  while (!opts?.signal?.aborted) {
    const part = await api.host.readWallpaperRange(
      offset,
      WALLPAPER_READ_CHUNK_BYTES,
      opts,
    );
    if (part.data.byteLength > 0) {
      chunks.push(new Uint8Array(part.data));
      offset += part.data.byteLength;
    }
    if (part.eof || part.data.byteLength === 0) break;
  }
  if (opts?.signal?.aborted) {
    return null;
  }
  const merged = new Uint8Array(offset);
  let pos = 0;
  for (const c of chunks) {
    merged.set(c, pos);
    pos += c.byteLength;
  }
  const blob = new Blob([merged.buffer], {
    type: snap.wallpaper.mime || "application/octet-stream",
  });
  const url = URL.createObjectURL(blob);
  return {
    info: snap.wallpaper,
    url,
    revoke: () => {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore already-revoked object URLs.
      }
    },
  };
}
