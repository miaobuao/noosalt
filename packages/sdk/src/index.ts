import type {
  SpaceKernelApi,
  SpaceKernelErrorCode,
  VfsMountMode,
  VfsMountPartition,
  VfsMountScope,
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

export const PKG_WORKBENCH = "sys.workbench" as const;
export const PKG_FILES = "sys.files" as const;
export const PKG_MARKDOWN = "sys.markdown" as const;
export const PKG_TEXT_EDITOR = "sys.text-editor" as const;
export const PKG_MEDIA_VIEWER = "sys.media-viewer" as const;
export const PKG_MEMBERS = "sys.members" as const;
export const PKG_APP_STORE = "sys.app-store" as const;
export const PKG_TERMINAL = "sys.terminal" as const;
export const PKG_AGENT = "sys.agent" as const;
export const PKG_CHAT = "sys.chat" as const;
export const PKG_SETTINGS = "sys.settings" as const;

export const CONTRACT_SURFACE_WM = "sys.surface.wm@1" as const;
export const CONTRACT_SURFACE_FILES = "sys.surface.files@1" as const;
export const CONTRACT_BUILDER_STATIC = "sys.builder.static@1" as const;
export const CONTRACT_BUILDER_TSX = "sys.builder.tsx@1" as const;

export const SRV_DOMAINS = "sys.domains@1" as const;
export const SRV_PUBSUB = "sys.pubsub@1" as const;

export const SLOT_WORKBENCH_BACKDROP = "workbench.backdrop" as const;

export const CAP_SYS_WM = "sys:wm" as const;
export const CAP_SYS_PKG_READ = "sys:pkg:read" as const;
export const CAP_SYS_PKG_MANAGE = "sys:pkg:manage" as const;
export const CAP_SYS_SPACES_READ = "sys:spaces:read" as const;
export const CAP_SYS_SERVICE_BACKGROUND = "sys:service:background" as const;

export const CAP_SYS_HOST_PREFS_READ = "sys:host:prefs_read" as const;
export const CAP_SYS_HOST_PREFS_WRITE = "sys:host:prefs_write" as const;
export const CAP_SYS_HOST_ASSET_READ = "sys:host:asset_read" as const;
export const CAP_SYS_HOST_ASSET_WRITE = "sys:host:asset_write" as const;
export const CAP_SYS_HOST_NODE_READ = "sys:host:node_read" as const;

export const CAP_ACTIONS_INVOKE = "actions:invoke" as const;

export const CAP_DOMAIN_READ_APP_CHILDREN = "domain:read:app_children" as const;
export const CAP_DOMAIN_READ_CURRENT_SPACE = "domain:read:current_space" as const;
export const CAP_DOMAIN_READ_ALL_SPACES = "domain:read:all_spaces" as const;
export const CAP_DOMAIN_MANAGE_APP_CHILDREN = "domain:manage:app_children" as const;
export const CAP_DOMAIN_MANAGE_SPACE_GOVERNANCE = "domain:manage:space_governance" as const;

export const CAP_PUBSUB_WATCH = "pubsub:watch" as const;
export const CAP_PUBSUB_EPHEMERAL = "pubsub:ephemeral" as const;

export const CAP_IO_HTTP = "io:http" as const;
export const CAP_IO_MEDIA_MICROPHONE = "io:media:microphone" as const;
export const CAP_IO_SHELL = "io:shell" as const;

export const CAP_INTENT_OPEN = "intent:open" as const;
export const CAP_INTENT_PICK_FILES = "intent:pick_files" as const;
export const CAP_INTENT_SAVE_AS = "intent:save_as" as const;
export const CAP_INTENT_SET_HOST_ASSET_BACKDROP =
  "intent:set_host_asset:workbench.backdrop" as const;
export const CAP_INTENT_SECURITY_SPACE_LIFECYCLE =
  "intent:security:space_lifecycle" as const;
export const CAP_INTENT_SECURITY_ACCOUNT_AND_DEVICE =
  "intent:security:account_and_device" as const;

export function vfsMountCapKey<
  S extends VfsMountScope,
  P extends VfsMountPartition,
  M extends VfsMountMode,
>(scope: S, partition: P, mode: M): `vfs:mount:${S}:${P}:${M}` {
  return `vfs:mount:${scope}:${partition}:${mode}`;
}

export const CAP_VFS_MOUNT_CURRENT_OWN_DATA_RW =
  "vfs:mount:current_space:own_data:rw" as const;
export const CAP_VFS_MOUNT_CURRENT_ETC_MEMBERS_RO =
  "vfs:mount:current_space:etc_members:ro" as const;
export const CAP_VFS_MOUNT_ALL_FILES_RW = "vfs:mount:all_spaces:files:rw" as const;
export const CAP_VFS_MOUNT_ALL_OWN_DATA_RW =
  "vfs:mount:all_spaces:own_data:rw" as const;
export const CAP_VFS_MOUNT_ALL_APPS_RW = "vfs:mount:all_spaces:apps:rw" as const;
export const CAP_VFS_MOUNT_ALL_ETC_MEMBERS_RW =
  "vfs:mount:all_spaces:etc_members:rw" as const;
export const CAP_VFS_MOUNT_ALL_ETC_MEMBERS_RO =
  "vfs:mount:all_spaces:etc_members:ro" as const;
export const CAP_VFS_MOUNT_HOME_ETC_MEMBERS_RO =
  "vfs:mount:home_space:etc_members:ro" as const;
export const CAP_VFS_MOUNT_HOME_ETC_MEMBERS_RW =
  "vfs:mount:home_space:etc_members:rw" as const;
export const CAP_VFS_MOUNT_HOME_ALIASES_RO =
  "vfs:mount:home_space:etc_member_aliases:ro" as const;
export const CAP_VFS_MOUNT_HOME_ALIASES_RW =
  "vfs:mount:home_space:etc_member_aliases:rw" as const;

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
