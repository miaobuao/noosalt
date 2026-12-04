export interface WorkerLockdownOptions {
  /**
   * True for ephemeral computation sandboxes (`codemode`) that disallow timers.
   * False for long-lived plugin workers (`userExtensions`) that may schedule timers.
   */
  blockTimers: boolean;
  /**
   * Optional global names that the worker bootstrapper intentionally binds as
   * immutable host entrypoints (e.g. `onmessage` in Node VM shims lacking
   * `addEventListener`) and therefore must not be overwritten with `undefined`.
   */
  preserveGlobals?: ReadonlyArray<string>;
}

export type WorkerSandboxWireMessage =
  | { __wsb: 1; kind: "load_user_module"; url: string }
  | { __wsb: 1; kind: "module_error"; name: string; message: string }
  | { __wsb: 1; kind: "rpc_req"; id: number; method: string; params: unknown }
  | { __wsb: 1; kind: "rpc_res"; id: number; ok: true; value: unknown }
  | { __wsb: 1; kind: "rpc_res"; id: number; ok: false; error: string }
  | { __wsb: 1; kind: "event"; event: string; payload: unknown };

function parseWorkerSandboxWireMessage(raw: unknown): WorkerSandboxWireMessage | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (obj.__wsb !== 1) return null;
  if (obj.kind === "module_error") {
    return {
      __wsb: 1,
      kind: "module_error",
      name: typeof obj.name === "string" && obj.name ? obj.name : "Error",
      message: typeof obj.message === "string" ? obj.message : String(obj.message ?? ""),
    };
  }
  if (obj.kind === "rpc_req") {
    if (
      typeof obj.id !== "number" ||
      !Number.isSafeInteger(obj.id) ||
      typeof obj.method !== "string"
    ) {
      return null;
    }
    return {
      __wsb: 1,
      kind: "rpc_req",
      id: obj.id,
      method: obj.method,
      params: obj.params,
    };
  }
  if (obj.kind === "rpc_res") {
    if (
      typeof obj.id !== "number" ||
      !Number.isSafeInteger(obj.id) ||
      typeof obj.ok !== "boolean"
    ) {
      return null;
    }
    if (obj.ok) {
      return { __wsb: 1, kind: "rpc_res", id: obj.id, ok: true, value: obj.value };
    }
    return {
      __wsb: 1,
      kind: "rpc_res",
      id: obj.id,
      ok: false,
      error: typeof obj.error === "string" ? obj.error : String(obj.error ?? ""),
    };
  }
  if (obj.kind === "event") {
    if (typeof obj.event !== "string") return null;
    return {
      __wsb: 1,
      kind: "event",
      event: obj.event,
      payload: obj.payload,
    };
  }
  return null;
}

export interface WorkerLike {
  postMessage(data: WorkerSandboxWireMessage): void;
  terminate(): void;
  onmessage: ((ev: MessageEvent<unknown>) => void) | null;
  onerror: ((ev: ErrorEvent) => void) | null;
}

export interface SealedWorkerBundle {
  readonly __sealedWorkerBundle: 1;
  /**
   * Trusted bootstrap compilation unit.
   * Sets up lockdown, host messaging, and runtime bridge without interpolating
   * any untrusted user source text.
   */
  readonly bootstrapSource: string;
  /**
   * Isolated ES module compilation unit for browser module workers, exporting
   * the user entrypoint as `export default`.
   */
  readonly userModuleSource: string;
  /**
   * Isolated classic script compilation unit for non-ESM VM test harnesses,
   * evaluating to the user entrypoint function in a separate compile step.
   */
  readonly userScriptSource: string;
}

export function isSealedWorkerBundle(value: unknown): value is SealedWorkerBundle {
  return (
    Boolean(value) &&
    typeof value === "object" &&
    (value as Record<string, unknown>).__sealedWorkerBundle === 1 &&
    typeof (value as Record<string, unknown>).bootstrapSource === "string" &&
    typeof (value as Record<string, unknown>).userModuleSource === "string" &&
    typeof (value as Record<string, unknown>).userScriptSource === "string"
  );
}

export type WorkerFactory = (workerBundle: SealedWorkerBundle) => {
  worker: WorkerLike;
  cleanupUrl?: () => void;
};

export interface SealedWorkerUserWrapper {
  /** Whether the user entrypoint function is `async`. Defaults to `true`. */
  async?: boolean;
  /** Trusted parameter names exposed to the user entrypoint function. */
  params?: ReadonlyArray<string>;
  /** Trusted prelude statements placed before `userSource` inside the user function body. */
  bodyPrelude?: string;
  /** Trusted epilogue statements placed after `userSource` inside the user function body. */
  bodyEpilogue?: string;
}

export interface SealedWorkerBundleOptions {
  userSource: string;
  blockTimers: boolean;
  preserveGlobals?: ReadonlyArray<string>;
  config?: unknown;
  runtimeBody: string;
  userWrapper?: SealedWorkerUserWrapper;
}

export interface WorkerSandboxCallOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

export type WorkerHostCallHandler = (
  params: unknown,
  signal: AbortSignal,
) => Promise<unknown> | unknown;

export type WorkerSandboxEventHandler = (payload: unknown) => void;

export type WorkerSandboxErrorInfo =
  | {
      kind: "error";
      name?: string;
      message: string;
      event?: ErrorEvent;
    }
  | {
      kind: "timeout";
      message: string;
    }
  | {
      kind: "aborted";
      message: string;
    };

export type WorkerSandboxErrorHandler = (error: WorkerSandboxErrorInfo) => void;

export interface SpawnWorkerSandboxOptions {
  source: SealedWorkerBundle;
  workerFactory?: WorkerFactory;
  timeoutMs?: number;
  signal?: AbortSignal;
  label?: string;
}

export interface WorkerSandboxHost {
  readonly disposed: boolean;
  readonly signal: AbortSignal;
  call<T = unknown>(
    method: string,
    params?: unknown,
    options?: WorkerSandboxCallOptions,
  ): Promise<T>;
  onCall(method: string, handler: WorkerHostCallHandler): () => void;
  emit(event: string, payload?: unknown): void;
  onEvent(event: string, handler: WorkerSandboxEventHandler): () => void;
  onError(handler: WorkerSandboxErrorHandler): () => void;
  dispose(reason?: string | Error): void;
}

const BASE_BLOCKED_GLOBALS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "WebTransport",
  "EventSource",
  "importScripts",
  "navigator",
  "location",
  "indexedDB",
  "caches",
  "CacheStorage",
  "BroadcastChannel",
  "MessageChannel",
  "MessagePort",
  "Worker",
  "SharedWorker",
  "postMessage",
  "onmessage",
  "onmessageerror",
  "onerror",
  "onunhandledrejection",
  "addEventListener",
  "removeEventListener",
  "dispatchEvent",
  "close",
  "queueMicrotask",
  "scheduler",
  "requestAnimationFrame",
  "cancelAnimationFrame",
  "FileReader",
  "FileReaderSync",
  "Notification",
  "WebAssembly",
  "self",
] as const;

const TIMER_GLOBALS = [
  "setTimeout",
  "clearTimeout",
  "setInterval",
  "clearInterval",
] as const;

/**
 * Generates an inline worker prelude that strips network/storage/IPC globals
 * across the `globalThis` prototype chain and freezes shared built-in prototypes
 * while installing override-mistake setters on common property names.
 */
export function buildWorkerLockdownPrelude(opts: WorkerLockdownOptions): string {
  const preserve = new Set(opts.preserveGlobals ?? []);
  const blocked = [
    ...BASE_BLOCKED_GLOBALS,
    ...(opts.blockTimers ? TIMER_GLOBALS : []),
  ].filter((name) => !preserve.has(name));

  return `
  const __blocked = ${JSON.stringify(blocked)};
  const __targets = [];
  let __proto = globalThis;
  while (__proto && __proto !== Object.prototype) {
    __targets.push(__proto);
    __proto = Object.getPrototypeOf(__proto);
  }
  for (const __t of __targets) {
    for (const __k of __blocked) {
      try {
        if (__k in __t) {
          Object.defineProperty(__t, __k, {
            value: undefined,
            writable: false,
            configurable: false,
            enumerable: false,
          });
        }
      } catch {}
    }
  }
  ${
    opts.blockTimers
      ? `try {
    if (typeof globalThis.AbortSignal === "function" && "timeout" in globalThis.AbortSignal) {
      Object.defineProperty(globalThis.AbortSignal, "timeout", {
        value: undefined,
        writable: false,
        configurable: false,
        enumerable: false,
      });
    }
  } catch {}`
      : ""
  }

  (function lockdown() {
    const OVERRIDABLE = new Set(["constructor", "name", "message", "toString", "toLocaleString", "valueOf", "toJSON"]);
    const seen = new Set([globalThis]);
    const queue = [];
    const __LockdownTypeError = TypeError;
    const add = (value) => {
      if ((typeof value === "object" && value !== null) || typeof value === "function") {
        if (!seen.has(value)) {
          seen.add(value);
          queue.push(value);
        }
      }
    };
    function allowOverride(object, key, value, enumerable) {
      const desc = Object.getOwnPropertyDescriptor(
        {
          get accessor() { return value; },
          set accessor(next) {
            if (this === object) {
              throw new __LockdownTypeError("Cannot assign to read only property '" + String(key) + "'");
            }
            if ((typeof this !== "object" || this === null) && typeof this !== "function") return;
            Object.defineProperty(this, key, { value: next, writable: true, enumerable: true, configurable: true });
          },
        },
        "accessor",
      );
      try {
        Object.defineProperty(object, key, { get: desc.get, set: desc.set, enumerable, configurable: false });
        add(desc.get);
        add(desc.set);
      } catch {}
    }
    for (const root of [Object, Array, Function, Promise, Error, TypeError, RangeError, Map, Set, RegExp, Date, JSON, Math, String, Number, Boolean, Symbol, globalThis.AbortSignal, globalThis.AbortController]) {
      if (root) {
        add(root);
        if (root.prototype) add(root.prototype);
      }
    }
    while (queue.length > 0) {
      const obj = queue.pop();
      try { add(Object.getPrototypeOf(obj)); } catch {}
      let descs;
      try { descs = Object.getOwnPropertyDescriptors(obj); } catch { continue; }
      for (const key of Reflect.ownKeys(descs)) {
        const d = descs[key];
        if ("value" in d) {
          add(d.value);
          if (d.writable && d.configurable && (obj === Object.prototype || OVERRIDABLE.has(key))) {
            allowOverride(obj, key, d.value, d.enumerable);
          }
        } else {
          add(d.get);
          add(d.set);
        }
      }
      try { Object.freeze(obj); } catch {}
    }
  })();
`.trim();
}

/**
 * Default browser worker factory backed by two isolated CSP-compatible `blob:`
 * ES module URLs:
 * 1. `bootstrapBlobUrl` runs trusted lockdown + RPC runtime inside a module Worker.
 * 2. `userBlobUrl` is dynamically imported as a separate ES module compilation unit
 *    after lockdown completes, so untrusted user code is never lexically
 *    concatenated into the privileged bootstrap scope.
 */
export const defaultBlobWorkerFactory: WorkerFactory = (bundle: SealedWorkerBundle) => {
  if (typeof Worker === "undefined" || typeof Blob === "undefined") {
    throw new Error("Web Worker sandbox is unavailable in this environment.");
  }
  const bootstrapBlob = new Blob([bundle.bootstrapSource], { type: "text/javascript" });
  const userBlob = new Blob([bundle.userModuleSource], { type: "text/javascript" });
  const bootstrapBlobUrl = URL.createObjectURL(bootstrapBlob);
  let userBlobUrl: string;
  try {
    userBlobUrl = URL.createObjectURL(userBlob);
  } catch (err) {
    try {
      URL.revokeObjectURL(bootstrapBlobUrl);
    } catch {
      // Ignore revoke race
    }
    throw err;
  }

  let revoked = false;
  const cleanupUrl = () => {
    if (revoked) return;
    revoked = true;
    for (const url of [bootstrapBlobUrl, userBlobUrl]) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revoke race
      }
    }
  };

  let worker: WorkerLike | null = null;
  try {
    worker = new Worker(bootstrapBlobUrl, { type: "module" }) as unknown as WorkerLike;
    worker.postMessage({
      __wsb: 1,
      kind: "load_user_module",
      url: userBlobUrl,
    });
    return { worker, cleanupUrl };
  } catch (err) {
    if (worker) {
      try {
        worker.terminate();
      } catch {
        // Ignore terminate race
      }
    }
    cleanupUrl();
    throw err;
  }
};

const JS_IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/**
 * Produces a two-unit sealed worker bundle that strictly isolates trusted
 * bootstrap/RPC runtime code from untrusted user source:
 * - `bootstrapSource` (Unit #1): captures host messaging and pristine intrinsics,
 *   executes `buildWorkerLockdownPrelude(...)`, installs closure-private RPC/events,
 *   evaluates `runtimeBody`, and loads the user entrypoint from a separate module
 *   (`import(blobUrl)`) or second VM compilation unit.
 * - `userModuleSource` / `userScriptSource` (Unit #2): standalone compilation unit
 *   containing user source with zero lexical access to privileged bootstrap bindings.
 */
export function createSealedWorkerBundle(
  opts: SealedWorkerBundleOptions,
): SealedWorkerBundle {
  const lockdownPrelude = buildWorkerLockdownPrelude({
    blockTimers: opts.blockTimers,
    preserveGlobals: opts.preserveGlobals,
  });

  const isAsync = opts.userWrapper?.async ?? true;
  const rawParams = opts.userWrapper?.params ?? [];
  for (const param of rawParams) {
    if (!JS_IDENTIFIER_RE.test(param)) {
      throw new Error(`Invalid sandbox user wrapper parameter identifier: "${param}"`);
    }
  }
  const paramsList = rawParams.join(", ");
  const fnPrefix = isAsync ? "async function" : "function";
  const bodyParts: string[] = [];
  if (opts.userWrapper?.bodyPrelude) bodyParts.push(opts.userWrapper.bodyPrelude);
  bodyParts.push(opts.userSource);
  if (opts.userWrapper?.bodyEpilogue) bodyParts.push(opts.userWrapper.bodyEpilogue);
  const userBody = bodyParts.join("\n");

  let serializedConfig = "undefined";
  if (opts.config !== undefined) {
    const rawJson = JSON.stringify(opts.config);
    if (rawJson !== undefined) {
      serializedConfig = JSON.stringify(rawJson);
    }
  }

  const bootstrapSource = `"use strict";
(function (__configJson) {
  const __origPostMessage = globalThis.postMessage.bind(globalThis);
  const __post = (msg) => __origPostMessage(msg);
  const __origAddEventListener =
    typeof globalThis.addEventListener === "function"
      ? globalThis.addEventListener.bind(globalThis)
      : null;

  const __Error = Error;
  const __TypeError = TypeError;
  const __RangeError = RangeError;
  const __Promise = Promise;
  const __promiseResolve = Promise.resolve.bind(Promise);
  const __promiseThen = Promise.prototype.then;
  const __stringify = JSON.stringify;
  const __parse = JSON.parse;
  const __Map = Map;
  const __Set = Set;
  const __ArrayFrom = Array.from;

  const __pendingRpc = new __Map();
  const __eventListeners = new __Map();
  let __rpcSeq = 0;
  let __hostCallHandler = null;
  let __moduleLoadStarted = false;
  let __booted = false;
  let __boot = null;

  function __errMsg(err) {
    if (err instanceof __Error) return err.message;
    if (err && typeof err === "object" && typeof err.message === "string") return err.message;
    return String(err);
  }

  function __errName(err) {
    if (err instanceof __Error && typeof err.name === "string" && err.name) return err.name;
    if (err && typeof err === "object" && typeof err.name === "string" && err.name) return err.name;
    return "Error";
  }

  function __runBoot(userEntry) {
    if (__booted) return;
    __booted = true;
    __moduleLoadStarted = true;
    if (typeof __boot === "function") return __boot(userEntry);
    if (typeof userEntry === "function") return userEntry();
  }

  function __dispatchHostMessage(ev) {
    const msg = ev && ev.data;
    if (!msg || typeof msg !== "object" || msg.__wsb !== 1) return;

    if (msg.kind === "load_user_module") {
      if (__moduleLoadStarted) return;
      __moduleLoadStarted = true;
      const url = typeof msg.url === "string" ? msg.url : "";
      if (!url.startsWith("blob:")) {
        __post({
          __wsb: 1,
          kind: "module_error",
          name: "TypeError",
          message: "Invalid sandbox user module URL",
        });
        return;
      }
      __promiseThen.call(
        import(url),
        (mod) => {
          try {
            const entry = mod && typeof mod.default === "function" ? mod.default : undefined;
            __runBoot(entry);
          } catch (err) {
            __post({
              __wsb: 1,
              kind: "module_error",
              name: __errName(err),
              message: __errMsg(err),
            });
          }
        },
        (err) => {
          __post({
            __wsb: 1,
            kind: "module_error",
            name: __errName(err),
            message: __errMsg(err),
          });
        },
      );
      return;
    }

    if (msg.kind === "rpc_res") {
      const entry = __pendingRpc.get(msg.id);
      if (!entry) return;
      __pendingRpc.delete(msg.id);
      if (msg.ok) {
        entry.resolve(msg.value);
      } else {
        entry.reject(new __Error(String(msg.error || "Host RPC failed")));
      }
      return;
    }

    if (msg.kind === "rpc_req") {
      const id = msg.id;
      const handler = __hostCallHandler;
      if (!handler) {
        __post({ __wsb: 1, kind: "rpc_res", id, ok: false, error: "No host call handler registered" });
        return;
      }
      let resultPromise;
      try {
        resultPromise = __promiseResolve(handler(String(msg.method ?? ""), msg.params));
      } catch (err) {
        __post({ __wsb: 1, kind: "rpc_res", id, ok: false, error: __errMsg(err) });
        return;
      }
      __promiseThen.call(
        resultPromise,
        (value) => {
          try {
            __post({ __wsb: 1, kind: "rpc_res", id, ok: true, value });
          } catch (err) {
            __post({ __wsb: 1, kind: "rpc_res", id, ok: false, error: __errMsg(err) });
          }
        },
        (err) => {
          __post({ __wsb: 1, kind: "rpc_res", id, ok: false, error: __errMsg(err) });
        },
      );
      return;
    }

    if (msg.kind === "event") {
      const set = __eventListeners.get(String(msg.event ?? ""));
      if (!set) return;
      for (const fn of __ArrayFrom(set)) {
        try {
          const maybePromise = fn(msg.payload);
          if (maybePromise && typeof maybePromise.then === "function") {
            __promiseThen.call(maybePromise, undefined, () => {});
          }
        } catch {
          // Isolate event handler errors
        }
      }
    }
  }

  if (__origAddEventListener) {
    __origAddEventListener("message", __dispatchHostMessage);
  } else {
    Object.defineProperty(globalThis, "onmessage", {
      value: __dispatchHostMessage,
      writable: false,
      configurable: false,
      enumerable: false,
    });
  }

  ${lockdownPrelude}

  const __config = __configJson === undefined ? undefined : __parse(__configJson);

  function callHost(method, params) {
    return new __Promise((resolve, reject) => {
      const id = ++__rpcSeq;
      __pendingRpc.set(id, { resolve, reject });
      try {
        __post({ __wsb: 1, kind: "rpc_req", id, method: String(method), params });
      } catch (err) {
        __pendingRpc.delete(id);
        reject(err);
      }
    });
  }

  function onHostCall(handler) {
    __hostCallHandler = typeof handler === "function" ? handler : null;
  }

  function emit(event, payload) {
    __post({ __wsb: 1, kind: "event", event: String(event), payload });
  }

  function onEvent(event, handler) {
    if (typeof handler !== "function") return () => {};
    const key = String(event);
    let set = __eventListeners.get(key);
    if (!set) {
      set = new __Set();
      __eventListeners.set(key, set);
    }
    set.add(handler);
    return () => {
      const cur = __eventListeners.get(key);
      if (!cur) return;
      cur.delete(handler);
      if (cur.size === 0) __eventListeners.delete(key);
    };
  }

  __boot = (function () {
${opts.runtimeBody}
  })();

  return __runBoot;
})(${serializedConfig});
`;

  const userModuleSource = `"use strict";
export default ${fnPrefix} (${paramsList}) {
${userBody}
}
`;

  const userScriptSource = `"use strict";
{
  ${fnPrefix} __wsbUserEntry(${paramsList}) {
${userBody}
  }
  __wsbUserEntry;
}
`;

  return {
    __sealedWorkerBundle: 1,
    bootstrapSource,
    userModuleSource,
    userScriptSource,
  };
}

/**
 * Spawns a sandboxed Web Worker and exposes bidirectional RPC, one-way events,
 * overall timeout / `AbortSignal` preemptive termination, and idempotent disposal.
 */
export function spawnWorkerSandbox(opts: SpawnWorkerSandboxOptions): WorkerSandboxHost {
  const prefix = opts.label ?? "Worker sandbox";
  const abortController = new AbortController();
  const pendingCalls = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (err: Error) => void;
    }
  >();
  const hostCallHandlers = new Map<string, WorkerHostCallHandler>();
  const eventListeners = new Map<string, Set<WorkerSandboxEventHandler>>();
  const errorListeners = new Set<WorkerSandboxErrorHandler>();

  let nextRpcId = 0;
  let disposed = false;
  let disposeErr = new Error(`${prefix} terminated`);
  let terminalError: WorkerSandboxErrorInfo | null = null;
  let overallTimer: ReturnType<typeof setTimeout> | undefined;
  let worker: WorkerLike | null = null;
  let cleanupUrl: (() => void) | undefined;

  const dispose = (reason?: string | Error) => {
    if (disposed) return;
    disposed = true;
    disposeErr = reason instanceof Error ? reason : new Error(reason ?? `${prefix} terminated`);

    if (overallTimer !== undefined) {
      clearTimeout(overallTimer);
      overallTimer = undefined;
    }
    opts.signal?.removeEventListener("abort", onOverallAbort);
    abortController.abort(disposeErr);

    const toReject = [...pendingCalls.values()];
    pendingCalls.clear();
    for (const entry of toReject) {
      entry.reject(disposeErr);
    }

    hostCallHandlers.clear();
    eventListeners.clear();
    errorListeners.clear();

    if (worker) {
      worker.onmessage = null;
      worker.onerror = null;
      try {
        worker.terminate();
      } catch {
        // Ignore terminate race
      }
    }
    if (cleanupUrl) {
      try {
        cleanupUrl();
      } catch {
        // Ignore URL cleanup race
      }
    }
  };

  const fail = (info: WorkerSandboxErrorInfo) => {
    if (disposed) return;
    terminalError = info;
    const listeners = [...errorListeners];
    dispose(new Error(info.message));
    for (const fn of listeners) {
      try {
        fn(info);
      } catch {
        // Isolate error listener failures
      }
    }
  };

  const onOverallAbort = () => {
    fail({ kind: "aborted", message: "Execution aborted by user" });
  };

  if (opts.signal?.aborted) {
    disposed = true;
    disposeErr = new Error("Execution aborted by user");
    abortController.abort(disposeErr);
    terminalError = { kind: "aborted", message: "Execution aborted by user" };
  } else {
    const factory = opts.workerFactory ?? defaultBlobWorkerFactory;
    const created = factory(opts.source);
    worker = created.worker;
    cleanupUrl = created.cleanupUrl;

    opts.signal?.addEventListener("abort", onOverallAbort, { once: true });

    if (opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0) {
      overallTimer = setTimeout(() => {
        fail({ kind: "timeout", message: `${prefix} timed out after ${opts.timeoutMs} ms` });
      }, opts.timeoutMs);
    }

    worker.onerror = (ev: ErrorEvent) => {
      fail({ kind: "error", message: ev?.message || `${prefix} worker error`, event: ev });
    };

    worker.onmessage = (ev: MessageEvent<unknown>) => {
      if (disposed) return;
      const msg = parseWorkerSandboxWireMessage(ev?.data);
      if (!msg) return;

      if (msg.kind === "module_error") {
        fail({
          kind: "error",
          name: msg.name,
          message: msg.message || `${prefix} module load error`,
        });
        return;
      }

      if (msg.kind === "rpc_res") {
        const entry = pendingCalls.get(msg.id);
        if (!entry) return;
        pendingCalls.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.value);
        } else {
          entry.reject(new Error(msg.error || `${prefix} RPC failed`));
        }
        return;
      }

      if (msg.kind === "rpc_req") {
        const { id, method } = msg;
        const handler = hostCallHandlers.get(method);
        if (!handler) {
          try {
            worker!.postMessage({
              __wsb: 1,
              kind: "rpc_res",
              id,
              ok: false,
              error: `Unknown host method "${method}"`,
            });
          } catch {
            // Ignore post race
          }
          return;
        }
        void Promise.resolve()
          .then(() => handler(msg.params, abortController.signal))
          .then(
            (value) => {
              if (disposed) return;
              try {
                worker!.postMessage({ __wsb: 1, kind: "rpc_res", id, ok: true, value });
              } catch (err) {
                if (disposed) return;
                try {
                  worker!.postMessage({
                    __wsb: 1,
                    kind: "rpc_res",
                    id,
                    ok: false,
                    error: err instanceof Error ? err.message : String(err),
                  });
                } catch {
                  // Ignore post race
                }
              }
            },
            (err) => {
              if (disposed) return;
              try {
                worker!.postMessage({
                  __wsb: 1,
                  kind: "rpc_res",
                  id,
                  ok: false,
                  error: err instanceof Error ? err.message : String(err),
                });
              } catch {
                // Ignore post race
              }
            },
          );
        return;
      }

      if (msg.kind !== "event") return;

      const set = eventListeners.get(msg.event);
      if (!set) return;
      for (const fn of Array.from(set)) {
        if (disposed) break;
        try {
          fn(msg.payload);
        } catch {
          // Isolate event listener errors
        }
      }
    };
  }

  return {
    get disposed() {
      return disposed;
    },
    get signal() {
      return abortController.signal;
    },
    call<T = unknown>(
      method: string,
      params?: unknown,
      callOpts?: WorkerSandboxCallOptions,
    ): Promise<T> {
      if (disposed) {
        return Promise.reject(disposeErr);
      }
      if (callOpts?.signal?.aborted) {
        return Promise.reject(new Error(`${prefix} call aborted`));
      }
      return new Promise<T>((resolve, reject) => {
        const id = ++nextRpcId;
        let settled = false;
        let timer: ReturnType<typeof setTimeout> | undefined;

        const finishPending = () => {
          if (settled) return false;
          settled = true;
          pendingCalls.delete(id);
          if (timer !== undefined) clearTimeout(timer);
          callOpts?.signal?.removeEventListener("abort", onCallAbort);
          return true;
        };

        const onCallAbort = () => {
          if (!finishPending()) return;
          reject(new Error(`${prefix} call aborted`));
        };

        if (callOpts?.signal) {
          callOpts.signal.addEventListener("abort", onCallAbort, { once: true });
        }

        const timeoutMs = callOpts?.timeoutMs;
        if (timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > 0) {
          timer = setTimeout(() => {
            if (!finishPending()) return;
            reject(new Error(`${prefix} timed out after ${timeoutMs}ms`));
          }, timeoutMs);
        }

        pendingCalls.set(id, {
          resolve: (val) => {
            if (!finishPending()) return;
            resolve(val as T);
          },
          reject: (err) => {
            if (!finishPending()) return;
            reject(err);
          },
        });

        try {
          worker!.postMessage({ __wsb: 1, kind: "rpc_req", id, method, params });
        } catch (err) {
          if (!finishPending()) return;
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    },
    onCall(method: string, handler: WorkerHostCallHandler): () => void {
      if (disposed) return () => {};
      hostCallHandlers.set(method, handler);
      return () => {
        if (hostCallHandlers.get(method) === handler) {
          hostCallHandlers.delete(method);
        }
      };
    },
    emit(event: string, payload?: unknown): void {
      if (disposed || !worker) return;
      try {
        worker.postMessage({ __wsb: 1, kind: "event", event, payload });
      } catch {
        // Ignore emit errors on closing worker
      }
    },
    onEvent(event: string, handler: WorkerSandboxEventHandler): () => void {
      if (disposed) return () => {};
      let set = eventListeners.get(event);
      if (!set) {
        set = new Set();
        eventListeners.set(event, set);
      }
      set.add(handler);
      return () => {
        const cur = eventListeners.get(event);
        if (!cur) return;
        cur.delete(handler);
        if (cur.size === 0) eventListeners.delete(event);
      };
    },
    onError(handler: WorkerSandboxErrorHandler): () => void {
      if (terminalError) {
        try {
          handler(terminalError);
        } catch {
          // Isolate error listener failures
        }
        return () => {};
      }
      if (disposed) return () => {};
      errorListeners.add(handler);
      return () => {
        errorListeners.delete(handler);
      };
    },
    dispose,
  };
}
