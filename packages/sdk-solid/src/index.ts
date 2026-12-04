import {
  createEffect,
  createMemo,
  createRoot,
  createSignal,
  onCleanup,
  type Accessor,
} from "solid-js";
import { createStore, reconcile } from "solid-js/store";
import {
  getSpaceKernel,
  type AppEnv,
  type FsWatchEvent,
  type OpenTarget,
  type SessionMeta,
  type SpaceKernelApi,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";

interface SharedSessionState {
  api: SpaceKernelApi;
  meta: SessionMeta;
  locale: Accessor<"zh" | "en">;
  dispose: () => void;
}

let sharedSession: SharedSessionState | null = null;

function ensureSharedSession(): SharedSessionState {
  const api = getSpaceKernel();
  if (sharedSession && sharedSession.api === api) {
    return sharedSession;
  }
  if (sharedSession) {
    sharedSession.dispose();
    sharedSession = null;
  }

  let disposeRoot!: () => void;
  let offEnv: (() => void) | null = null;

  const created = createRoot((dispose) => {
    disposeRoot = dispose;
    const [meta, setMeta] = createStore<SessionMeta>(api.info());
    let initializing = true;
    offEnv = api.onEnvChange((next) => {
      if (initializing) return;
      setMeta(reconcile(next, { merge: true }));
    });
    initializing = false;

    const locale = createMemo<"zh" | "en">(() =>
      String(meta.env.locale || "en").startsWith("zh") ? "zh" : "en",
    );

    return { meta, locale };
  });

  const state: SharedSessionState = {
    api,
    meta: created.meta,
    locale: created.locale,
    dispose: () => {
      offEnv?.();
      offEnv = null;
      disposeRoot();
    },
  };
  sharedSession = state;
  return state;
}

/**
 * Resets the module-level shared Solid session store (primarily for isolated tests).
 */
export function resetSpaceKernelSolidStore(): void {
  if (sharedSession) {
    sharedSession.dispose();
    sharedSession = null;
  }
}

export function useSpaceKernelMeta(): Accessor<SessionMeta> {
  const session = ensureSharedSession();
  return () => session.meta;
}

export function useSpaceKernelEnv(): Accessor<AppEnv> {
  const session = ensureSharedSession();
  return () => session.meta.env;
}

export function useLocale(): Accessor<"zh" | "en"> {
  const session = ensureSharedSession();
  return session.locale;
}

function resolveMaybeAccessor<T>(val: T | Accessor<T>): T {
  return typeof val === "function" ? (val as Accessor<T>)() : val;
}

export interface CreateFsWatchOptions {
  recursive?: boolean | Accessor<boolean>;
  enabled?: boolean | Accessor<boolean>;
  api?: Pick<SpaceKernelApi, "fs">;
}

/**
 * Owner-scoped reactive filesystem watch with automatic `onCleanup` teardown
 * and stale-registration cancellation when the watched path changes or unmounts.
 */
export function createFsWatch(
  path: string | null | undefined | Accessor<string | null | undefined>,
  onChange: (ev: FsWatchEvent) => void,
  opts?: CreateFsWatchOptions,
): () => void {
  const [stoppedManually, setStoppedManually] = createSignal(false);

  createEffect(() => {
    if (stoppedManually()) return;
    const enabled = opts?.enabled !== undefined ? resolveMaybeAccessor(opts.enabled) : true;
    if (!enabled) return;
    const targetPath = resolveMaybeAccessor(path);
    if (!targetPath || !targetPath.trim()) return;
    const recursive =
      opts?.recursive !== undefined ? Boolean(resolveMaybeAccessor(opts.recursive)) : false;

    const api = opts?.api ?? getSpaceKernel();
    const ac = new AbortController();
    let disposed = false;
    let stopWatch: (() => Promise<void>) | null = null;

    const teardown = () => {
      if (disposed) return;
      disposed = true;
      ac.abort();
      const fn = stopWatch;
      stopWatch = null;
      if (fn) {
        void fn().catch(() => {});
      }
    };

    onCleanup(teardown);

    void api.fs
      .watch(
        targetPath,
        (ev) => {
          if (disposed || ac.signal.aborted) return;
          onChange(ev);
        },
        { recursive, signal: ac.signal },
      )
      .then((stop) => {
        if (disposed || ac.signal.aborted) {
          void stop().catch(() => {});
          return;
        }
        stopWatch = stop;
      })
      .catch(() => {
        // Ignore watch registration errors on cancelled or unavailable mounts.
      });
  });

  return () => {
    setStoppedManually(true);
  };
}

export interface CreateSpacesOptions {
  api?: Pick<SpaceKernelApi, "spaces">;
}

export interface ReactiveSpacesResult {
  spaces: Accessor<SpaceStatusSummary[]>;
  loading: Accessor<boolean>;
  error: Accessor<unknown>;
  refresh: () => Promise<SpaceStatusSummary[]>;
}

/**
 * Owner-scoped reactive Spaces list backed by `api.spaces.subscribe` + initial
 * `api.spaces.list`, with automatic cleanup and stale-response cancellation.
 */
export function createSpaces(opts?: CreateSpacesOptions): ReactiveSpacesResult {
  const api = opts?.api ?? getSpaceKernel();
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<unknown>(null);

  let disposed = false;
  let seq = 0;
  let activeAbort: AbortController | null = null;

  const offSub = api.spaces.subscribe((next) => {
    if (disposed) return;
    seq += 1;
    setSpaces(next);
    setLoading(false);
    setError(null);
  });

  const refresh = async (): Promise<SpaceStatusSummary[]> => {
    if (disposed) return spaces();
    activeAbort?.abort();
    const ac = new AbortController();
    activeAbort = ac;
    const reqSeq = ++seq;
    setLoading(true);
    try {
      const list = await api.spaces.list({ signal: ac.signal });
      if (disposed || ac.signal.aborted || reqSeq !== seq) {
        return spaces();
      }
      setSpaces(list);
      setError(null);
      setLoading(false);
      return list;
    } catch (err) {
      if (disposed || ac.signal.aborted || reqSeq !== seq) {
        return spaces();
      }
      setError(err);
      setLoading(false);
      return spaces();
    } finally {
      if (activeAbort === ac) {
        activeAbort = null;
      }
    }
  };

  onCleanup(() => {
    disposed = true;
    activeAbort?.abort();
    activeAbort = null;
    offSub();
  });

  void refresh();

  return { spaces, loading, error, refresh };
}

export interface CreateOpenTargetOptions {
  api?: Pick<SpaceKernelApi, "sys" | "onOpenTarget">;
}

/**
 * Owner-scoped reactive `OpenTarget` signal synced with `sys.launchTarget()`
 * and live `onOpenTarget` host notifications.
 */
export function createOpenTarget(
  opts?: CreateOpenTargetOptions,
): Accessor<OpenTarget | null> {
  const api = opts?.api ?? getSpaceKernel();
  const [target, setTarget] = createSignal<OpenTarget | null>(api.sys.launchTarget());
  const off = api.onOpenTarget((next) => {
    setTarget(next);
  });
  onCleanup(off);
  return target;
}
