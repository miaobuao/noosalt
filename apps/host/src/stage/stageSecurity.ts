import { HostClientError, type FsMountInfo } from "../transport/types.ts";

const SAFE_DISPLAY_ENV_KEYS = [
  "locale",
  "isDark",
  "pointer",
  "compactHost",
  "uiScale",
  "uiScaleMode",
  "uiScalePct",
  "viewportWidth",
  "viewportHeight",
] as const;

const SPACE_ENV_KEYS = [
  "activeSpace",
  "spaceHex",
  "spaceName",
  "spaceRole",
  "canWriteSpace",
  "isPersonalSpace",
] as const;

export function isWorkbenchOnlyRpc(method: string): boolean {
  return method.startsWith("compositor.") || method.startsWith("wm.");
}

export function assertWorkbenchCaller(
  callerPid: number,
  workbenchPid: number | null,
  method: string,
): void {
  if (!isWorkbenchOnlyRpc(method)) return;
  if (workbenchPid === null || callerPid !== workbenchPid) {
    throw new HostClientError(
      "PermissionDenied",
      `${method} may only be invoked by the active workbench process`,
    );
  }
}

export function buildFilteredProcessEnv(
  appEnv: Record<string, unknown>,
  proc: {
    capabilities: readonly string[];
    mounts?: readonly Pick<FsMountInfo, "mountPoint">[];
    personalSpaceHex?: string | null;
  },
): Record<string, unknown> {
  const caps = new Set(proc.capabilities);
  const env: Record<string, unknown> = {};

  for (const key of SAFE_DISPLAY_ENV_KEYS) {
    if (key in appEnv) {
      env[key] = appEnv[key];
    }
  }

  const canReadSpaces =
    caps.has("srv:connect:kernel.spaces.read@1") ||
    caps.has("srv:connect:kernel.domains.all.read@1");
  if (canReadSpaces) {
    for (const key of SPACE_ENV_KEYS) {
      if (key in appEnv) {
        env[key] = appEnv[key];
      }
    }
  } else {
    env.activeSpace = null;
  }

  const canReadIdentity =
    canReadSpaces ||
    caps.has("srv:connect:kernel.domains.read@1") ||
    caps.has("srv:connect:kernel.domains.governance@1") ||
    caps.has("srv:connect:kernel.host.node@1");
  if (canReadIdentity && "userHex" in appEnv) {
    env.userHex = appEnv.userHex;
  }

  const hasSpaceMount = (proc.mounts ?? []).some(
    (m) => m.mountPoint === "/spaces" || m.mountPoint.startsWith("/spaces/"),
  );
  if ((canReadSpaces || hasSpaceMount) && proc.personalSpaceHex) {
    env.personalSpaceHex = proc.personalSpaceHex;
  }

  const canReadPrefs =
    caps.has("srv:connect:kernel.host.prefs.read@1") ||
    caps.has("srv:connect:kernel.host.prefs.write@1");
  if (canReadPrefs && "surfacePrefs" in appEnv) {
    env.surfacePrefs = appEnv.surfacePrefs;
  }

  const canReadAssets =
    caps.has("srv:connect:kernel.host.assets.read@1") ||
    caps.has("srv:connect:kernel.host.assets.write@1");
  if (canReadAssets && "hostAssets" in appEnv) {
    env.hostAssets = appEnv.hostAssets;
  } else {
    env.hostAssets = {};
  }

  const canReadStorage =
    caps.has("srv:connect:kernel.host.storage@1") ||
    caps.has("srv:connect:kernel.host.prefs.read@1");
  if (canReadStorage && "storagePersistence" in appEnv) {
    env.storagePersistence = appEnv.storagePersistence;
  }

  return env;
}

export function assertSurfaceOwnsSeatForModal(args: {
  callerPid: number;
  surface: { surfaceId: string; inert: boolean } | null;
  surfaceVisible: boolean;
  seatTarget: string;
  hostModalActive: boolean;
}): void {
  if (args.hostModalActive) {
    throw new HostClientError("Conflict", "another host modal is already active");
  }
  if (!args.surface) {
    throw new HostClientError(
      "PermissionDenied",
      `process ${args.callerPid} is not a mounted GUI surface and cannot open interactive host modals`,
    );
  }
  if (!args.surfaceVisible || args.surface.inert) {
    throw new HostClientError(
      "PermissionDenied",
      `surface ${args.surface.surfaceId} is hidden or inert and cannot open interactive host modals`,
    );
  }
  if (args.seatTarget !== args.surface.surfaceId) {
    throw new HostClientError(
      "PermissionDenied",
      `surface ${args.surface.surfaceId} does not hold seat focus`,
    );
  }
}

/**
 * Walks an outgoing MessagePort payload and returns deduplicated owned
 * `ArrayBuffer`s to pass in the `transfer` list. Sub-views of shared buffers
 * are sliced into owned buffers first so transferring never detaches siblings.
 */
export function preparePortTransferables(root: unknown): Transferable[] {
  const transfers: Transferable[] = [];
  const seenBuffers = new Set<ArrayBuffer>();
  const visited = new WeakSet<object>();

  function visit(val: unknown, container: Record<string, unknown> | unknown[] | null, key: string | number | null): void {
    if (val === null || val === undefined || typeof val !== "object") return;
    if (val instanceof ArrayBuffer) {
      if (!seenBuffers.has(val)) {
        seenBuffers.add(val);
        transfers.push(val);
      }
      return;
    }
    if (ArrayBuffer.isView(val)) {
      const view = val as ArrayBufferView;
      const buf = view.buffer;
      if (!(buf instanceof ArrayBuffer)) return;
      const isFullBuffer = view.byteOffset === 0 && view.byteLength === buf.byteLength;
      if (isFullBuffer && !seenBuffers.has(buf)) {
        seenBuffers.add(buf);
        transfers.push(buf);
      } else if (val instanceof Uint8Array && container !== null && key !== null) {
        const owned = val.slice();
        if (Array.isArray(container)) {
          container[key as number] = owned;
        } else {
          container[key as string] = owned;
        }
        seenBuffers.add(owned.buffer);
        transfers.push(owned.buffer);
      }
      return;
    }
    if (visited.has(val)) return;
    visited.add(val);
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        visit(val[i], val, i);
      }
      return;
    }
    const rec = val as Record<string, unknown>;
    for (const k of Object.keys(rec)) {
      visit(rec[k], rec, k);
    }
  }

  visit(root, null, null);
  return transfers;
}
