import {
  NOTIFICATION_CLICK_MSG_TYPE,
  PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE,
  sanitizeLocalRouteRef,
} from "./pushWorker.ts";

export interface PwaUpdateHandle {
  applyUpdateAndReload: () => void;
  checkForUpdate: () => Promise<void>;
  dispose: () => void;
}

export interface RegisterHostServiceWorkerCallbacks {
  onUpdateReady: () => void;
  onNotificationClick?: (routeRef: string) => void;
  onPushSubscriptionChanged?: () => void;
}

const SW_WAIT_INSTALL_TIMEOUT_MS = 4000;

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

  let registration: ServiceWorkerRegistration | null = null;
  let waitingWorker: ServiceWorker | null = null;
  let userRequestedReload = false;
  let reloading = false;

  const triggerReloadOnce = () => {
    if (reloading) return;
    reloading = true;
    window.location.reload();
  };

  const onControllerChange = () => {
    if (!userRequestedReload || reloading) return;
    triggerReloadOnce();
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
      checkForUpdate: async () => {},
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
      registration = reg;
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

  const activateOrReload = async () => {
    userRequestedReload = true;
    if (waitingWorker) {
      waitingWorker.postMessage({ type: "SKIP_WAITING" });
      window.setTimeout(triggerReloadOnce, 1500);
      return;
    }

    if (registration) {
      try {
        await registration.update();
        if (registration.waiting) {
          waitingWorker = registration.waiting;
          waitingWorker.postMessage({ type: "SKIP_WAITING" });
          window.setTimeout(triggerReloadOnce, 1500);
          return;
        }
        const installing = registration.installing;
        if (installing) {
          const readyWorker = await new Promise<ServiceWorker | null>((resolve) => {
            const timer = window.setTimeout(() => resolve(null), SW_WAIT_INSTALL_TIMEOUT_MS);
            installing.addEventListener("statechange", () => {
              if (installing.state === "installed" || installing.state === "redundant") {
                window.clearTimeout(timer);
                resolve(installing.state === "installed" ? installing : null);
              }
            });
          });
          if (readyWorker) {
            waitingWorker = readyWorker;
            readyWorker.postMessage({ type: "SKIP_WAITING" });
            window.setTimeout(triggerReloadOnce, 1500);
            return;
          }
        }
      } catch {
        // Fall through to full page reload when SW update check fails.
      }
    }

    triggerReloadOnce();
  };

  return {
    applyUpdateAndReload: () => {
      void activateOrReload();
    },
    checkForUpdate: async () => {
      try {
        await registration?.update();
      } catch {
        // Offline or restricted SW environment — stay silent.
      }
    },
    dispose: () => {
      navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
      navigator.serviceWorker.removeEventListener("message", onServiceWorkerMessage);
    },
  };
}
