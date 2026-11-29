import type {
  KernelContract,
  SpaceKernelApi,
  SpaceKernelErrorCode,
  SpaceScope,
  SpaceTreeNodeKind,
  VfsMountMode,
} from "./types.ts";

export type * from "./types.ts";
export * from "./errors.ts";
export * from "./localizedText.ts";
export * from "./memberDisplay.ts";
export * from "./pathUtil.ts";
export * from "./transferables.ts";
export * from "./prefs.ts";
export * from "./crdtBundle.ts";
export * from "./hostAssets.ts";
export * from "./avatarLoader.ts";

export const CONTRACT_SURFACE_WM = "sys.surface.wm@1" as const;
export const CONTRACT_SURFACE_FILES = "sys.surface.files@1" as const;
export const CONTRACT_BUILDER_STATIC = "sys.builder.static@1" as const;
export const CONTRACT_BUILDER_TSX = "sys.builder.tsx@1" as const;

export const SRV_DOMAINS = "sys.domains@1" as const;
export const SRV_PUBSUB = "sys.pubsub@1" as const;

export const SLOT_WORKBENCH_BACKDROP = "workbench.backdrop" as const;

export function srvConnectCapKey<C extends KernelContract | string>(
  contract: C,
): `srv:connect:${C}` {
  return `srv:connect:${contract}`;
}

export function vfsMountCapKey<
  S extends SpaceScope,
  N extends SpaceTreeNodeKind,
  M extends VfsMountMode,
>(scope: S, node: N, mode: M): `vfs:mount:${S}:${N}:${M}` {
  return `vfs:mount:${scope}:${node}:${mode}`;
}

export const CAP_SRV_WM = "srv:connect:kernel.wm@1" as const;
export const CAP_SRV_PKG_READ = "srv:connect:kernel.pkg.read@1" as const;
export const CAP_SRV_PKG_MANAGE = "srv:connect:kernel.pkg.manage@1" as const;
export const CAP_SRV_SPACES_READ = "srv:connect:kernel.spaces.read@1" as const;
export const CAP_SRV_HOST_PREFS_READ = "srv:connect:kernel.host.prefs.read@1" as const;
export const CAP_SRV_HOST_PREFS_WRITE = "srv:connect:kernel.host.prefs.write@1" as const;
export const CAP_SRV_HOST_ASSETS_READ = "srv:connect:kernel.host.assets.read@1" as const;
export const CAP_SRV_HOST_ASSETS_WRITE = "srv:connect:kernel.host.assets.write@1" as const;
export const CAP_SRV_HOST_NODE = "srv:connect:kernel.host.node@1" as const;
export const CAP_SRV_HOST_STORAGE = "srv:connect:kernel.host.storage@1" as const;
export const CAP_SRV_DOMAINS_CHILDREN_READ =
  "srv:connect:kernel.domains.children.read@1" as const;
export const CAP_SRV_DOMAINS_CHILDREN_MANAGE =
  "srv:connect:kernel.domains.children.manage@1" as const;
export const CAP_SRV_DOMAINS_READ = "srv:connect:kernel.domains.read@1" as const;
export const CAP_SRV_DOMAINS_ALL_READ = "srv:connect:kernel.domains.all.read@1" as const;
export const CAP_SRV_DOMAINS_GOVERNANCE =
  "srv:connect:kernel.domains.governance@1" as const;
export const CAP_SRV_PUBSUB_WATCH = "srv:connect:kernel.pubsub.watch@1" as const;
export const CAP_SRV_PUBSUB_EPHEMERAL = "srv:connect:kernel.pubsub.ephemeral@1" as const;
export const CAP_SRV_PORTAL_OPEN = "srv:connect:kernel.portal.open@1" as const;
export const CAP_SRV_PORTAL_PICK = "srv:connect:kernel.portal.pick@1" as const;
export const CAP_SRV_PORTAL_SAVE_AS = "srv:connect:kernel.portal.save_as@1" as const;
export const CAP_SRV_PORTAL_HOST_ASSET = "srv:connect:kernel.portal.host_asset@1" as const;
export const CAP_SRV_PORTAL_SECURITY_SPACE =
  "srv:connect:kernel.portal.security.space@1" as const;
export const CAP_SRV_PORTAL_SECURITY_ACCOUNT =
  "srv:connect:kernel.portal.security.account@1" as const;

export const CAP_IO_HTTP_PREFIX = "io:http:" as const;
export const CAP_IO_MEDIA_MICROPHONE = "io:media:microphone" as const;
export const CAP_IO_SHELL = "io:shell" as const;

export const CAP_VFS_LOCAL = "vfs:local" as const;
export const CAP_VFS_MOUNT_CURRENT_OWN_DATA_RW =
  "vfs:mount:current_space:own_data:rw" as const;
export const CAP_VFS_MOUNT_CURRENT_MEMBERS_RO =
  "vfs:mount:current_space:members:ro" as const;
export const CAP_VFS_MOUNT_CURRENT_ROOT_RW =
  "vfs:mount:current_space:root:rw" as const;
export const CAP_VFS_MOUNT_ALL_FILES_RW = "vfs:mount:all_spaces:files:rw" as const;
export const CAP_VFS_MOUNT_ALL_ROOT_RW = "vfs:mount:all_spaces:root:rw" as const;
export const CAP_VFS_MOUNT_ALL_OWN_DATA_RW =
  "vfs:mount:all_spaces:own_data:rw" as const;
export const CAP_VFS_MOUNT_ALL_APPS_RW = "vfs:mount:all_spaces:apps:rw" as const;
export const CAP_VFS_MOUNT_ALL_MEMBERS_RW = "vfs:mount:all_spaces:members:rw" as const;
export const CAP_VFS_MOUNT_ALL_MEMBERS_RO = "vfs:mount:all_spaces:members:ro" as const;

export class SpaceKernelError extends Error {
  readonly code: SpaceKernelErrorCode;

  constructor(code: SpaceKernelErrorCode, message: string) {
    super(message);
    this.name = "SpaceKernelError";
    this.code = code;
  }

  static override [Symbol.hasInstance](instance: unknown): boolean {
    return (
      typeof instance === "object" &&
      instance !== null &&
      instance instanceof Error &&
      instance.name === "SpaceKernelError" &&
      typeof (instance as { code?: unknown }).code === "string"
    );
  }
}

export function isSpaceKernelError(
  err: unknown,
  code?: SpaceKernelErrorCode,
): err is SpaceKernelError {
  if (!(err instanceof SpaceKernelError)) return false;
  return code === undefined || err.code === code;
}

export function getSpaceKernel(): SpaceKernelApi {
  const api = (globalThis as unknown as { spacekernel?: SpaceKernelApi }).spacekernel;
  if (!api) {
    throw new Error("spacekernel runtime SDK is not initialized");
  }
  return api;
}

export const spacekernel: SpaceKernelApi = new Proxy({} as SpaceKernelApi, {
  get(_target, prop) {
    const api = getSpaceKernel();
    return Reflect.get(api, prop);
  },
});
