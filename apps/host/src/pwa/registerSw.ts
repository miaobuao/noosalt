export interface PwaUpdateHandle {
  applyUpdateAndReload: () => void;
  dispose: () => void;
}

/**
 * Registers the atomic build-versioned PWA Service Worker on Web deployments.
 * Never activates a waiting worker behind a live WASM Worker's back, and never
 * reloads the page on initial `clients.claim()` — only reloads after the user
 * explicitly triggers `applyUpdateAndReload()`.
 */
export function registerHostServiceWorker(
  onUpdateReady: () => void,
): PwaUpdateHandle {
  let waitingWorker: ServiceWorker | null = null;
  let userRequestedReload = false;
  let reloading = false;

  const onControllerChange = () => {
    if (!userRequestedReload || reloading) return;
    reloading = true;
    window.location.reload();
  };

  if (typeof window === "undefined" || !("serviceWorker" in navigator)) {
    return {
      applyUpdateAndReload: () => window.location.reload(),
      dispose: () => {},
    };
  }

  navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);

  const register = async () => {
    try {
      const reg = await navigator.serviceWorker.register("/sw.js", {
        scope: "/",
        updateViaCache: "none",
      });
      if (reg.waiting && navigator.serviceWorker.controller) {
        waitingWorker = reg.waiting;
        onUpdateReady();
      }
      reg.addEventListener("updatefound", () => {
        const installing = reg.installing;
        if (!installing) return;
        installing.addEventListener("statechange", () => {
          if (installing.state === "installed" && navigator.serviceWorker.controller) {
            waitingWorker = installing;
            onUpdateReady();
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
    },
  };
}
