import {
  NOTIFICATION_CLICK_MSG_TYPE,
  PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE,
  sanitizeLocalRouteRef,
} from "./pushWorker.ts";

export interface PwaUpdateHandle {
  applyUpdateAndReload: () => void;
  dispose: () => void;
}

export interface RegisterHostServiceWorkerCallbacks {
  onUpdateReady: () => void;
  onNotificationClick?: (routeRef: string) => void;
  onPushSubscriptionChanged?: () => void;
}

/**
 * Registers the atomic build-versioned PWA Service Worker on Web deployments.
 * Never activates a waiting worker behind a live WASM Worker's back, and never
 * reloads the page on initial `clients.claim()` — only reloads after the user
 * explicitly triggers `applyUpdateAndReload()`.
 */
export function registerHostServiceWorker(
  callbacks: (() => void) | RegisterHostServiceWorkerCallbacks,
): PwaUpdateHandle {
  const opts: RegisterHostServiceWorkerCallbacks =
    typeof callbacks === "function" ? { onUpdateReady: callbacks } : callbacks;

  let waitingWorker: ServiceWorker | null = null;
  let userRequestedReload = false;
  let reloading = false;

  const onControllerChange = () => {
    if (!userRequestedReload || reloading) return;
    reloading = true;
    window.location.reload();
  };

  const onServiceWorkerMessage = (event: MessageEvent<unknown>) => {
    const data = event.data;
    if (!data || typeof data !== "object") return;
    const msg = data as { type?: unknown; routeRef?: unknown };
    if (msg.type === NOTIFICATION_CLICK_MSG_TYPE) {
      opts.onNotificationClick?.(sanitizeLocalRouteRef(msg.routeRef));
    } else if (msg.type === PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE) {
      opts.onPushSubscriptionChanged?.();
    }
  };

  if (typeof window === "undefined" || !("serviceWorker" in navigator)) {
    return {
      applyUpdateAndReload: () => window.location.reload(),
      dispose: () => {},
    };
  }

  navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);
  navigator.serviceWorker.addEventListener("message", onServiceWorkerMessage);

  const register = async () => {
    try {
      const reg = await navigator.serviceWorker.register("/sw.js", {
        scope: "/",
        updateViaCache: "none",
      });
      if (reg.waiting && navigator.serviceWorker.controller) {
        waitingWorker = reg.waiting;
        opts.onUpdateReady();
      }
      reg.addEventListener("updatefound", () => {
        const installing = reg.installing;
        if (!installing) return;
        installing.addEventListener("statechange", () => {
          if (installing.state === "installed" && navigator.serviceWorker.controller) {
            waitingWorker = installing;
            opts.onUpdateReady();
          }
        });
      });
    } catch {
      // Dev server or restricted context without sw.js — continue cleanly.
    }
  };

  void register();

  return {
    applyUpdateAndReload: () => {
      userRequestedReload = true;
      if (waitingWorker) {
        waitingWorker.postMessage({ type: "SKIP_WAITING" });
      } else {
        window.location.reload();
      }
    },
    dispose: () => {
      navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
      navigator.serviceWorker.removeEventListener("message", onServiceWorkerMessage);
    },
  };
}
