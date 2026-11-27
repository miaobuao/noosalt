import type { SpaceKernelApi, SpaceKernelErrorCode } from "./types.ts";

export type * from "./types.ts";
export * from "./errors.ts";
export * from "./localizedText.ts";
export * from "./memberDisplay.ts";
export * from "./pathUtil.ts";
export * from "./transferables.ts";
export * from "./prefs.ts";
export * from "./crdtBundle.ts";
export * from "./wallpaper.ts";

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

export const CONTRACT_SURFACE_WORKBENCH = "sys.surface.workbench@1" as const;
export const CONTRACT_SURFACE_FILES = "sys.surface.files@1" as const;
export const CONTRACT_BUILDER_STATIC = "sys.builder.static@1" as const;
export const CONTRACT_BUILDER_TSX = "sys.builder.tsx@1" as const;

export const CAP_WM = "sys.wm@1" as const;
export const CAP_COMPOSITOR = "sys.compositor@1" as const;
export const CAP_SPACES_READ = "sys.spaces@1:read" as const;
export const CAP_SPACES_MOUNT_FILES = "sys.spaces@1:mount_files" as const;
export const CAP_SPACES_MOUNT_APPS = "sys.spaces@1:mount_apps" as const;
export const CAP_SPACES_MOUNT_OWN_DATA = "sys.spaces@1:mount_own_data" as const;
export const CAP_ACTIONS_INVOKE = "sys.actions@1:invoke" as const;
export const CAP_PKG_READ = "sys.pkg@1:read" as const;
export const CAP_PKG_MANAGE = "sys.pkg@1:manage" as const;
export const CAP_BINDINGS_MANAGE = "sys.bindings@1" as const;
export const CAP_INTENT_OPEN = "sys.intent@1:open" as const;
export const CAP_INTENT_SAVE_AS = "sys.intent@1:save_as" as const;
export const CAP_INTENT_PICK_FILES = "sys.intent@1:pick_files" as const;
export const CAP_INTENT_SET_WALLPAPER = "sys.intent@1:set_wallpaper" as const;
export const CAP_SHELL_EXEC = "sys.shell@1" as const;
export const CAP_SERVICE_BACKGROUND = "sys.service@1:background" as const;
export const CAP_MEMBERS_READ = "sys.members@1:read" as const;
export const CAP_MEMBERS_MANAGE = "sys.members@1:manage" as const;
export const CAP_NET_HTTP = "sys.net@1:http" as const;
export const CAP_MEDIA_MICROPHONE = "sys.media@1:microphone" as const;
export const CAP_HOST_PREFERENCES_READ = "sys.host.preferences@1:read" as const;
export const CAP_HOST_PREFERENCES_WRITE = "sys.host.preferences@1:write" as const;
export const CAP_HOST_NODE_READ = "sys.host.node@1:read" as const;
export const CAP_HOST_SECURITY_ACTION = "sys.host.security@1:invoke" as const;
export const SRV_DOMAINS = "sys.domains@1" as const;
export const SRV_PUBSUB = "sys.pubsub@1" as const;
export const CAP_DOMAINS_READ = "sys.domains@1:read" as const;
export const CAP_DOMAINS_MANAGE = "sys.domains@1:manage" as const;
export const CAP_PUBSUB_WATCH = "sys.pubsub@1:watch" as const;
export const CAP_PUBSUB_EPHEMERAL = "sys.pubsub@1:ephemeral" as const;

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
