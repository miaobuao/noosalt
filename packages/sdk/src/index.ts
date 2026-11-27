import type { NoosaltApi, NoosaltErrorCode } from "./types.ts";

export type * from "./types.ts";
export * from "./localizedText.ts";
export * from "./memberDisplay.ts";
export * from "./pathUtil.ts";
export * from "./transferables.ts";
export * from "./prefs.ts";
export * from "./crdtBundle.ts";
export * from "./wallpaper.ts";

export const PKG_WORKBENCH = "com.noosalt.workbench" as const;
export const PKG_FILES = "com.noosalt.files" as const;
export const PKG_MARKDOWN = "com.noosalt.markdown" as const;
export const PKG_TEXT_EDITOR = "com.noosalt.text-editor" as const;
export const PKG_MEDIA_VIEWER = "com.noosalt.media-viewer" as const;
export const PKG_MEMBERS = "com.noosalt.members" as const;
export const PKG_APP_STORE = "com.noosalt.app-store" as const;
export const PKG_TERMINAL = "com.noosalt.terminal" as const;
export const PKG_AGENT = "com.noosalt.agent" as const;
export const PKG_CHAT = "com.noosalt.chat" as const;
export const PKG_SETTINGS = "com.noosalt.settings" as const;

export const CONTRACT_SURFACE_WORKBENCH = "com.noosalt.surface.workbench@1" as const;
export const CONTRACT_SURFACE_FILES = "com.noosalt.surface.files@1" as const;
export const CONTRACT_BUILDER_STATIC = "com.noosalt.builder.static@1" as const;
export const CONTRACT_BUILDER_TSX = "com.noosalt.builder.tsx@1" as const;

export const CAP_WM = "com.noosalt.wm@1" as const;
export const CAP_COMPOSITOR = "com.noosalt.compositor@1" as const;
export const CAP_SPACES_READ = "com.noosalt.spaces@1:read" as const;
export const CAP_SPACES_MOUNT_FILES = "com.noosalt.spaces@1:mount_files" as const;
export const CAP_SPACES_MOUNT_APPS = "com.noosalt.spaces@1:mount_apps" as const;
export const CAP_SPACES_MOUNT_OWN_DATA = "com.noosalt.spaces@1:mount_own_data" as const;
export const CAP_ACTIONS_INVOKE = "com.noosalt.actions@1:invoke" as const;
export const CAP_PKG_READ = "com.noosalt.pkg@1:read" as const;
export const CAP_PKG_MANAGE = "com.noosalt.pkg@1:manage" as const;
export const CAP_BINDINGS_MANAGE = "com.noosalt.bindings@1" as const;
export const CAP_INTENT_OPEN = "com.noosalt.intent@1:open" as const;
export const CAP_INTENT_SAVE_AS = "com.noosalt.intent@1:save_as" as const;
export const CAP_INTENT_PICK_FILES = "com.noosalt.intent@1:pick_files" as const;
export const CAP_INTENT_SET_WALLPAPER = "com.noosalt.intent@1:set_wallpaper" as const;
export const CAP_SHELL_EXEC = "com.noosalt.shell@1" as const;
export const CAP_SERVICE_BACKGROUND = "com.noosalt.service@1:background" as const;
export const CAP_MEMBERS_READ = "com.noosalt.members@1:read" as const;
export const CAP_MEMBERS_MANAGE = "com.noosalt.members@1:manage" as const;
export const CAP_NET_HTTP = "com.noosalt.net@1:http" as const;
export const CAP_MEDIA_MICROPHONE = "com.noosalt.media@1:microphone" as const;
export const CAP_HOST_PREFERENCES_READ = "com.noosalt.host.preferences@1:read" as const;
export const CAP_HOST_PREFERENCES_WRITE = "com.noosalt.host.preferences@1:write" as const;
export const CAP_HOST_NODE_READ = "com.noosalt.host.node@1:read" as const;
export const CAP_HOST_SECURITY_ACTION = "com.noosalt.host.security@1:invoke" as const;
export const SRV_DOMAINS = "com.noosalt.domains@1" as const;
export const SRV_PUBSUB = "com.noosalt.pubsub@1" as const;
export const CAP_DOMAINS_READ = "com.noosalt.domains@1:read" as const;
export const CAP_DOMAINS_MANAGE = "com.noosalt.domains@1:manage" as const;
export const CAP_PUBSUB_WATCH = "com.noosalt.pubsub@1:watch" as const;
export const CAP_PUBSUB_EPHEMERAL = "com.noosalt.pubsub@1:ephemeral" as const;

export class NoosaltError extends Error {
  readonly code: NoosaltErrorCode;

  constructor(code: NoosaltErrorCode, message: string) {
    super(message);
    this.name = "NoosaltError";
    this.code = code;
  }

  static override [Symbol.hasInstance](instance: unknown): boolean {
    return (
      typeof instance === "object" &&
      instance !== null &&
      instance instanceof Error &&
      instance.name === "NoosaltError" &&
      typeof (instance as { code?: unknown }).code === "string"
    );
  }
}

export function isNoosaltError(
  err: unknown,
  code?: NoosaltErrorCode,
): err is NoosaltError {
  if (!(err instanceof NoosaltError)) return false;
  return code === undefined || err.code === code;
}

export function getNoosalt(): NoosaltApi {
  const api = (globalThis as unknown as { noosalt?: NoosaltApi }).noosalt;
  if (!api) {
    throw new Error("noosalt runtime SDK is not initialized");
  }
  return api;
}

export const noosalt: NoosaltApi = new Proxy({} as NoosaltApi, {
  get(_target, prop) {
    const api = getNoosalt();
    return Reflect.get(api, prop);
  },
});
