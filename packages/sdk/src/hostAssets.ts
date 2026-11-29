import type { CallOptions, HostAssetInfo, SpaceKernelApi } from "./types.ts";
import { CONTRACT_HOST_BACKDROP } from "./memberProfiles.ts";

export interface ResolvedHostAssetMedia {
  info: HostAssetInfo;
  url: string;
  revoke: () => void;
}

export type SetBackdropResult =
  | { status: "applied"; asset?: HostAssetInfo }
  | { status: "cancelled" };

/**
 * Sets a device-local workbench backdrop by passing a zero-copy, read-only,
 * call-scoped `/open/<handle>` to the bound `std.host.backdrop@1` provider over `/srv`.
 * Prompts via the unified capability grant sheet when permission state is `"prompt"`.
 */
export async function setHostBackdropViaService(
  api: Pick<SpaceKernelApi, "permissions" | "srv">,
  vfsPath: string,
  slot = "workbench.backdrop",
  opts?: CallOptions,
): Promise<SetBackdropResult> {
  const capability = `srv:connect:${CONTRACT_HOST_BACKDROP}`;
  const query = await api.permissions.query(
    { kind: "capability", key: capability },
    opts,
  );
  if (query.state === "prompt") {
    const req = await api.permissions.request(
      { kind: "capability", key: capability },
      opts,
    );
    if (req.state !== "granted") {
      return { status: "cancelled" };
    }
  } else if (query.state === "denied") {
    const err = new Error(`permission denied: ${capability}`) as Error & {
      code: string;
    };
    err.name = "SpaceKernelError";
    err.code = "PermissionDenied";
    throw err;
  }
  const conn = await api.srv.connect(
    { kind: "contract", contract: CONTRACT_HOST_BACKDROP },
    opts,
  );
  try {
    const reply = await conn.call<{ status?: string; asset?: HostAssetInfo }>(
      "setBackdrop",
      { slot },
      {
        handles: [{ path: vfsPath, writable: false, scope: "call" }],
        signal: opts?.signal,
      },
    );
    if (reply.data?.status === "cancelled") {
      return { status: "cancelled" };
    }
    return { status: "applied", asset: reply.data?.asset };
  } finally {
    await conn.close().catch(() => {});
  }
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
