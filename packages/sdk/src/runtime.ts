import type {
  AppEnv,
  PartialSessionMeta,
  SpaceKernelApi,
} from "./types.ts";
import {
  SPACEKERNEL_FRAME_MIME,
  createRuntimeCore,
  decodeBinaryRpcFrame,
  encodeBinaryRpcFrame,
  extractRequestBinaryParam,
  parseSurfaceIntPref,
  tokensToCss,
  type NativeBootConfig,
  type RuntimeWebSocketLike,
} from "./runtimeCore.ts";

export {
  SPACEKERNEL_FRAME_MIME,
  createRuntimeCore,
  decodeBinaryRpcFrame,
  encodeBinaryRpcFrame,
  extractRequestBinaryParam,
  type NativeBootConfig,
  type RuntimeWebSocketLike,
};

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

declare const __SPACEKERNEL_BOOT__: NativeBootConfig | undefined;
declare const __SPACEKERNEL_STAGE_ATTACH_NONCE__: string | undefined;

export interface RuntimeHostEnv {
  globalTarget?: { spacekernel?: SpaceKernelApi };
  win?: Pick<Window, "addEventListener" | "removeEventListener" | "parent"> & {
    top?: Pick<Window, "postMessage"> | null;
    history?: Pick<History, "replaceState">;
  };
  doc?: Pick<Document, "documentElement" | "head" | "getElementById" | "createElement">;
  nativeBoot?: NativeBootConfig;
  stageAttachNonce?: string;
  fetchImpl?: typeof fetch;
  webSocketFactory?: (url: string) => RuntimeWebSocketLike;
  messageChannelFactory?: () => { port1: MessagePort; port2: MessagePort };
}

export function installSpaceKernelRuntime(hostEnv?: RuntimeHostEnv): SpaceKernelApi {
  const g =
    hostEnv?.globalTarget ??
    (globalThis as unknown as { spacekernel?: SpaceKernelApi });
  if (g.spacekernel) return g.spacekernel;

  const win = (hostEnv?.win ?? window) as RuntimeHostEnv["win"] & {
    addEventListener: Window["addEventListener"];
    removeEventListener: Window["removeEventListener"];
    parent: Window["parent"];
  };
  const doc = hostEnv?.doc ?? document;

  const nativeBoot =
    hostEnv?.nativeBoot ??
    (typeof __SPACEKERNEL_BOOT__ !== "undefined" ? __SPACEKERNEL_BOOT__ : undefined);
  const stageAttachNonce =
    hostEnv?.stageAttachNonce ??
    (typeof __SPACEKERNEL_STAGE_ATTACH_NONCE__ !== "undefined"
      ? __SPACEKERNEL_STAGE_ATTACH_NONCE__
      : undefined);

  function applyDesignTokens(tokens: Record<string, string>, env: AppEnv): void {
    const root = doc.documentElement;
    if (!root) return;
    root.dataset.theme = env.isDark ? "dark" : "light";
    if (env.locale) {
      root.dataset.locale = env.locale;
      root.lang = env.locale.startsWith("zh") ? "zh-CN" : "en";
    }
    root.dataset.pointer = env.pointer;
    const winOpacityPct = parseSurfaceIntPref(env, "windowOpacityPct", 20, 100, 100);
    root.dataset.surfaceMaterial = winOpacityPct < 100 ? "translucent" : "solid";

    const css = tokensToCss(tokens, env);
    let styleEl = doc.getElementById("spacekernel-tokens");
    if (!styleEl) {
      styleEl = doc.createElement("style");
      styleEl.id = "spacekernel-tokens";
      (doc.head || root).appendChild(styleEl);
    }
    styleEl.textContent = css;
    const tokensLink = doc.getElementById("spacekernel-tokens-link") as
      | (Element & { parentNode?: { removeChild?: (node: unknown) => void } })
      | null;
    if (tokensLink) {
      if (typeof tokensLink.remove === "function") {
        tokensLink.remove();
      } else {
        tokensLink.parentNode?.removeChild?.(tokensLink);
      }
    }
  }

  const core = createRuntimeCore({
    fetchImpl: hostEnv?.fetchImpl,
    webSocketFactory: hostEnv?.webSocketFactory,
    onApplyTokens: applyDesignTokens,
  });

  function attachDomPort(port: MessagePort, meta: PartialSessionMeta): void {
    if (!core.attachPort(port, meta)) return;
    const notifySurfaceInteracted = (ev: Event): void => {
      if (!ev.isTrusted) return;
      try {
        port.postMessage({
          type: "spacekernel:surface-interacted",
          eventType: ev.type,
        });
      } catch {
        // Ignore notifications if the host port is closing.
      }
    };
    win.addEventListener("pointerdown", notifySurfaceInteracted, true);
    win.addEventListener("contextmenu", notifySurfaceInteracted, true);
    win.addEventListener("focus", notifySurfaceInteracted, true);
  }

  if (nativeBoot) {
    try {
      win.history?.replaceState(null, "", "/");
    } catch {
      // Ignore environments without history.replaceState.
    }
    win.addEventListener(
      "pagehide",
      () => {
        core.dispose();
      },
      { once: true },
    );
    core.attachNative(nativeBoot);
  } else if (stageAttachNonce) {
    const chFactory =
      hostEnv?.messageChannelFactory ?? (() => new MessageChannel());
    const ch = chFactory();
    ch.port1.onmessage = (ev: MessageEvent) => {
      if (core.isInitialized()) return;
      const data = isPlainRecord(ev.data) ? ev.data : {};
      if (data.type === "spacekernel:init") {
        attachDomPort(
          ch.port1,
          isPlainRecord(data.meta) ? (data.meta as PartialSessionMeta) : {},
        );
      }
    };
    if (typeof ch.port1.start === "function") ch.port1.start();
    win.parent?.postMessage(
      { type: "spacekernel:stage-attach", attachNonce: stageAttachNonce },
      "*",
      [ch.port2],
    );
  } else {
    function onInitMessage(ev: MessageEvent): void {
      if (ev.source !== win.parent) return;
      if (core.isInitialized()) return;
      const data = isPlainRecord(ev.data) ? ev.data : {};
      if (
        (data.type === "spacekernel:init" || data.type === "spacekernel:desktop-init") &&
        ev.ports &&
        ev.ports[0]
      ) {
        win.removeEventListener("message", onInitMessage);
        attachDomPort(
          ev.ports[0],
          isPlainRecord(data.meta) ? (data.meta as PartialSessionMeta) : {},
        );
      }
    }
    win.addEventListener("message", onInitMessage);
  }

  g.spacekernel = core.api;
  return core.api;
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  installSpaceKernelRuntime();
}
