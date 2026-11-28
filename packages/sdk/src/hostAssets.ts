import type { CallOptions, HostAssetInfo, SpaceKernelApi } from "./types.ts";

export interface ResolvedHostAssetMedia {
  info: HostAssetInfo;
  url: string;
  revoke: () => void;
}

const HOST_ASSET_READ_CHUNK_BYTES = 2 * 1024 * 1024;

/**
 * Resolves a playable/renderable URL for a device-local host asset slot.
 *
 * - On Native hosts, uses the same-origin HTTP 206 Range streaming endpoint (`mediaUrl`)
 *   so large videos stream directly with constant memory.
 * - On Web hosts (opaque `srcdoc` iframes), streams chunks via `host.readAssetRange`
 *   into a revocable `Blob` URL.
 */
export async function resolveHostAssetMedia(
  api: SpaceKernelApi,
  slot: string,
  opts?: CallOptions,
): Promise<ResolvedHostAssetMedia | null> {
  const snap = await api.host.getAssetMeta(slot, opts);
  if (!snap.asset) return null;
  if (snap.mediaUrl) {
    return {
      info: snap.asset,
      url: snap.mediaUrl,
      revoke: () => {},
    };
  }
  const chunks: Uint8Array[] = [];
  let offset = 0;
  while (!opts?.signal?.aborted) {
    const part = await api.host.readAssetRange(
      slot,
      offset,
      HOST_ASSET_READ_CHUNK_BYTES,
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
    type: snap.asset.mime || "application/octet-stream",
  });
  const url = URL.createObjectURL(blob);
  return {
    info: snap.asset,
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
