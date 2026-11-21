import type {
  AppEnv,
  CallOptions,
  NoosaltApi,
  NoosaltErrorCode,
  OpenTarget,
  PickedFilePayload,
  SessionMeta,
  ShellPtyOpenResult,
  ShellPtyPollResult,
  VfsReadChunk,
} from "./types.ts";
import { collectTransferables } from "./transferables.ts";

export interface RuntimeHostEnv {
  globalTarget?: { noosalt?: NoosaltApi };
  win?: Pick<Window, "addEventListener" | "removeEventListener" | "parent">;
  doc?: Pick<Document, "documentElement" | "head" | "getElementById" | "createElement">;
}

export function installNoosaltRuntime(hostEnv?: RuntimeHostEnv): NoosaltApi {
  const g =
    hostEnv?.globalTarget ??
    (globalThis as unknown as { noosalt?: NoosaltApi });
  if (g.noosalt) return g.noosalt;

  const win = hostEnv?.win ?? window;
  const doc = hostEnv?.doc ?? document;
  const textEncoder = new TextEncoder();

  class RuntimeNoosaltError extends Error {
    readonly code: NoosaltErrorCode;

    constructor(code: NoosaltErrorCode, message: string) {
      super(message);
      this.name = "NoosaltError";
      this.code = code;
    }
  }

  function toUint8Array(raw: unknown): Uint8Array {
    if (raw instanceof Uint8Array) return raw;
    if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
    if (ArrayBuffer.isView(raw)) {
      return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    }
    if (Array.isArray(raw)) return Uint8Array.from(raw as number[]);
    if (typeof raw === "string") {
      const bin = atob(raw);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
      }
      return out;
    }
    return new Uint8Array(0);
  }

  function normalizeContentBytes(content: Uint8Array | string): Uint8Array {
    return typeof content === "string" ? textEncoder.encode(content) : toUint8Array(content);
  }

  function stripCallOptions<T extends Record<string, unknown>>(
    opts?: T,
  ): { rest: Record<string, unknown>; callOpts: CallOptions | undefined } {
    if (!opts || typeof opts !== "object") {
      return { rest: {}, callOpts: undefined };
    }
    const { signal, ...rest } = opts as T & { signal?: AbortSignal };
    return {
      rest,
      callOpts: signal !== undefined ? { signal } : undefined,
    };
  }

  let hostPort: MessagePort | null = null;
  let sessionMeta: SessionMeta = { abiVersion: 1 };
  let nextId = 1;
  const pending = new Map<
    number,
    { resolve: (v: unknown) => void; reject: (err: Error) => void; cleanup?: () => void }
  >();
  const envListeners = new Set<(meta: SessionMeta) => void>();
  const spaceChangeListeners = new Set<(msg: unknown) => void>();
  const openTargetListeners = new Set<(target: OpenTarget) => void>();
  const packagesChangeListeners = new Set<(msg: unknown) => void>();
  let readyResolve!: (meta: SessionMeta) => void;
  const readyPromise = new Promise<SessionMeta>((resolve) => {
    readyResolve = resolve;
  });

  function isSafeTokenKey(key: string): boolean {
    return typeof key === "string" && /^--ns-[a-z0-9-]+$/.test(key);
  }

  function isSafeTokenValue(val: unknown): val is string {
    return typeof val === "string" && val.length > 0 && !/[;{}<>]/.test(val);
  }

  function tokensToCss(
    tokens: Record<string, string>,
    env?: Partial<AppEnv>,
  ): string {
    const lines: string[] = [];
    const isDark = env && typeof env.isDark === "boolean" ? env.isDark : false;
    lines.push(`color-scheme: ${isDark ? "dark" : "light"};`);
    if (tokens && typeof tokens === "object") {
      for (const key of Object.keys(tokens)) {
        const val = tokens[key];
        if (isSafeTokenKey(key) && isSafeTokenValue(val)) {
          lines.push(`${key}: ${val};`);
        }
      }
    }
    return `:root {\n  ${lines.join("\n  ")}\n}`;
  }

  function applyDesignTokens(
    tokens: Record<string, string> | undefined,
    env: Partial<AppEnv> | undefined,
  ): void {
    const root = doc.documentElement;
    if (!root) return;
    const e: Partial<AppEnv> = env || sessionMeta.env || {};
    if (typeof e.isDark === "boolean") {
      root.dataset.nsTheme = e.isDark ? "dark" : "light";
      root.dataset.theme = e.isDark ? "dark" : "light";
    }
    if (typeof e.locale === "string" && e.locale) {
      root.dataset.nsLocale = e.locale;
      root.lang = e.locale.startsWith("zh") ? "zh-CN" : "en";
    }
    if (typeof e.pointer === "string" && e.pointer) {
      root.dataset.nsPointer = e.pointer;
    }

    const css = tokensToCss(tokens || {}, e);
    let styleEl = doc.getElementById("noosalt-tokens");
    if (!styleEl) {
      styleEl = doc.createElement("style");
      styleEl.id = "noosalt-tokens";
      (doc.head || root).appendChild(styleEl);
    }
    styleEl.textContent = css;
  }

  function currentEnvCopy(): AppEnv {
    const defaults: AppEnv = {
      locale: "en",
      isDark: false,
      pointer: "fine",
      spaceHex: "",
      spaceName: "",
      spaceRole: "Viewer",
      canWriteSpace: false,
    };
    return Object.assign(defaults, sessionMeta.env || {});
  }

  function notifyEnvListeners(): void {
    const metaCopy: SessionMeta = { ...sessionMeta, env: currentEnvCopy() };
    for (const fn of envListeners) {
      try {
        fn(metaCopy);
      } catch {
        // Isolate listener failures.
      }
    }
  }

  function notifySet<T>(listeners: Set<(payload: T) => void>, payload: T): void {
    for (const fn of listeners) {
      try {
        fn(payload);
      } catch {
        // Isolate listener failures.
      }
    }
  }

  function attachPort(port: MessagePort, meta: Partial<SessionMeta>): void {
    if (hostPort !== null) return;
    hostPort = port;
    sessionMeta = Object.assign({ abiVersion: 1 as const }, meta || {});
    applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
    port.onmessage = (ev: MessageEvent) => {
      const msg = ev.data as Record<string, unknown> | null;
      if (!msg) return;
      if (msg.event === "host-update") {
        const nextMeta = (msg.meta as Partial<SessionMeta>) || {};
        if (nextMeta.env) {
          sessionMeta.env = Object.assign({}, sessionMeta.env || {}, nextMeta.env);
        }
        if (nextMeta.tokens) {
          sessionMeta.tokens = Object.assign(
            {},
            sessionMeta.tokens || {},
            nextMeta.tokens,
          );
        }
        if (Array.isArray(nextMeta.mounts)) {
          sessionMeta.mounts = nextMeta.mounts;
        }
        applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
        notifyEnvListeners();
        return;
      }
      if (msg.event === "space-changed") {
        notifySet(spaceChangeListeners, msg);
        return;
      }
      if (msg.event === "open-target") {
        const tgt = (msg.target as OpenTarget) || null;
        sessionMeta.launchTarget = tgt;
        if (tgt) notifySet(openTargetListeners, tgt);
        return;
      }
      if (msg.event === "packages-changed") {
        notifySet(packagesChangeListeners, msg);
        return;
      }
      if (typeof msg.id !== "number") return;
      const waiter = pending.get(msg.id);
      if (!waiter) return;
      pending.delete(msg.id);
      waiter.cleanup?.();
      if (msg.ok) {
        waiter.resolve(msg.result);
      } else {
        const rawCode =
          typeof msg.errorCode === "string" && msg.errorCode
            ? (msg.errorCode as NoosaltErrorCode)
            : "Internal";
        const errMsg = String(msg.errorMessage ?? msg.error ?? "rpc error");
        waiter.reject(new RuntimeNoosaltError(rawCode, errMsg));
      }
    };
    if (typeof port.start === "function") port.start();
    readyResolve(sessionMeta);
    notifyEnvListeners();
    if (sessionMeta.launchTarget) {
      notifySet(openTargetListeners, sessionMeta.launchTarget);
    }
  }

  function onInitMessage(ev: MessageEvent): void {
    if (ev.source !== win.parent) return;
    if (hostPort !== null) return;
    const data = (ev.data || {}) as { type?: string; meta?: Partial<SessionMeta> };
    if (
      (data.type === "noosalt:init" || data.type === "noosalt:desktop-init") &&
      ev.ports &&
      ev.ports[0]
    ) {
      win.removeEventListener("message", onInitMessage);
      attachPort(ev.ports[0], data.meta || {});
    }
  }
  win.addEventListener("message", onInitMessage);

  async function call<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    extra?: Record<string, unknown>,
    opts?: CallOptions,
  ): Promise<T> {
    const signal = opts?.signal;
    if (signal?.aborted) {
      throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
    }
    await readyPromise;
    if (signal?.aborted) {
      throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
    }
    return new Promise<T>((resolve, reject) => {
      const id = nextId++;
      let cleaned = false;
      const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        if (signal && onAbort) {
          signal.removeEventListener("abort", onAbort);
        }
      };
      const onAbort = () => {
        if (pending.delete(id)) {
          cleanup();
          reject(new RuntimeNoosaltError("Cancelled", "operation cancelled"));
        }
      };
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        cleanup,
      });
      const payload = Object.assign(
        { id, method, params: params || {} },
        extra || {},
      );
      const transferables = collectTransferables(payload);
      if (transferables.length > 0) {
        hostPort!.postMessage(payload, transferables);
      } else {
        hostPort!.postMessage(payload);
      }
    });
  }

  const api: NoosaltApi = {
    abiVersion: 1,
    ready: () => readyPromise,
    info: () => ({ ...sessionMeta }),
    env: currentEnvCopy,
    tokens: () => Object.assign({}, sessionMeta.tokens || {}),
    capabilities: () =>
      Array.isArray(sessionMeta.capabilities)
        ? sessionMeta.capabilities.slice()
        : [],
    tokensToCss,
    onEnvChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      envListeners.add(fn);
      if (hostPort) {
        try {
          fn({ ...sessionMeta, env: currentEnvCopy() });
        } catch {
          // Ignore listener init errors.
        }
      }
      return () => envListeners.delete(fn);
    },
    onHostUpdate: (fn) => api.onEnvChange(fn),
    onSpaceChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      spaceChangeListeners.add(fn);
      return () => spaceChangeListeners.delete(fn);
    },
    onOpenTarget: (fn) => {
      if (typeof fn !== "function") return () => {};
      openTargetListeners.add(fn);
      if (hostPort && sessionMeta.launchTarget) {
        try {
          fn(sessionMeta.launchTarget);
        } catch {
          // Ignore listener init errors.
        }
      }
      return () => openTargetListeners.delete(fn);
    },
    onPackagesChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      packagesChangeListeners.add(fn);
      return () => packagesChangeListeners.delete(fn);
    },
    connect: async (serviceId, versionRange, opts) => {
      const res = await call<{ connectionId?: string }>(
        "sys.connect",
        { serviceId, versionRange },
        undefined,
        opts,
      );
      const connectionId = res?.connectionId || serviceId;
      return {
        serviceId,
        call: <T = unknown>(
          method: string,
          params?: Record<string, unknown>,
          callOpts?: CallOptions,
        ) => call<T>(method, params, { connectionId }, callOpts),
        close: () => call<void>("sys.disconnect", { connectionId }),
      };
    },
    vfs: {
      stat: (path, opts) => call("vfs.stat", { path }, undefined, opts),
      readdir: (path, opts) => call("vfs.readdir", { path }, undefined, opts),
      readText: async (path, opts) => {
        const res = await call<{ text: string }>(
          "vfs.read",
          { path, encoding: "utf8" },
          undefined,
          opts,
        );
        return res.text;
      },
      readBytes: async (path, opts) => {
        const res = await call<Uint8Array | { bytes?: unknown }>(
          "vfs.read",
          { path, encoding: "bytes" },
          undefined,
          opts,
        );
        if (res && typeof res === "object" && "bytes" in res && res.bytes !== undefined) {
          return toUint8Array(res.bytes);
        }
        return toUint8Array(res);
      },
      writeText: (path, text, opts) =>
        call("vfs.write", { path, text }, undefined, opts),
      writeBytes: (path, bytes, opts) =>
        call("vfs.write", { path, bytes: toUint8Array(bytes) }, undefined, opts),
      open: (path, opts) =>
        call(
          "vfs.open",
          { path, writable: !!opts?.writable },
          undefined,
          opts,
        ),
      readRange: async (handleId, offset, len, opts) => {
        const res = await call<VfsReadChunk>(
          "vfs.readRange",
          { handleId, offset, len },
          undefined,
          opts,
        );
        return {
          data: toUint8Array(res.data),
          totalSize: Number(res.totalSize || 0),
          eof: !!res.eof,
        };
      },
      writeCas: (path, content, expectedVersionHex, opts) =>
        call(
          "vfs.writeCas",
          {
            path,
            bytes: normalizeContentBytes(content),
            expectedVersionHex,
          },
          undefined,
          opts,
        ),
      close: (handleId, opts) => call("vfs.close", { handleId }, undefined, opts),
      readTips: (path, opts) => call("vfs.readTips", { path }, undefined, opts),
      mergeWrite: (path, parentVersionHexes, content, opts) =>
        call(
          "vfs.mergeWrite",
          {
            path,
            parentVersionHexes,
            bytes: normalizeContentBytes(content),
          },
          undefined,
          opts,
        ),
      mkdir: (path, opts) => call("vfs.mkdir", { path }, undefined, opts),
      remove: (path, opts) => call("vfs.remove", { path }, undefined, opts),
      rename: (from, to, opts) => call("vfs.rename", { from, to }, undefined, opts),
      mounts: (opts) => call("vfs.mounts", {}, undefined, opts),
      history: (path, opts) => call("vfs.history", { path }, undefined, opts),
    },
    crdt: {
      open: (path, opts) => call("crdt.open", { path }, undefined, opts),
      edit: (path, edit, opts) => call("crdt.edit", { path, edit }, undefined, opts),
      shallowSnapshot: (path, destPath, opts) =>
        call("crdt.shallowSnapshot", { path, destPath }, undefined, opts),
      cleanSnapshot: (path, destPath, opts) =>
        call("crdt.cleanSnapshot", { path, destPath }, undefined, opts),
    },
    sys: {
      open: (path, opts) =>
        call(
          "sys.open",
          { path, action: opts?.action, forceChooser: opts?.forceChooser },
          undefined,
          opts,
        ),
      saveAs: (suggestedName, content, opts) => {
        const params: Record<string, unknown> = {
          suggestedName: suggestedName || "untitled.txt",
        };
        if (typeof content === "string") {
          params.text = content;
        } else if (content instanceof Uint8Array || ArrayBuffer.isView(content)) {
          params.bytes = toUint8Array(content);
        } else if (content && typeof content === "object") {
          if (content.bytes !== undefined) {
            params.bytes = toUint8Array(content.bytes);
          } else if (content.text !== undefined) {
            params.text = content.text;
          }
        }
        const { rest, callOpts } = stripCallOptions(opts);
        Object.assign(params, rest);
        return call("sys.saveAs", params, undefined, callOpts);
      },
      requestMount: (mountPointOrOpts, spaceSubpath, writable, appName, opts) => {
        if (mountPointOrOpts && typeof mountPointOrOpts === "object") {
          const { rest, callOpts } = stripCallOptions(
            mountPointOrOpts as Record<string, unknown>,
          );
          return call(
            "sys.requestMount",
            rest,
            undefined,
            callOpts ?? (opts?.signal ? { signal: opts.signal } : undefined),
          );
        }
        return call(
          "sys.requestMount",
          {
            mountPoint: mountPointOrOpts,
            spaceSubpath,
            writable: !!writable,
            appName,
          },
          undefined,
          opts?.signal ? { signal: opts.signal } : undefined,
        );
      },
      pickFiles: async (opts) => {
        const list = await call<PickedFilePayload[]>(
          "sys.pickFiles",
          {},
          undefined,
          opts,
        );
        return (list || []).map((f) => ({
          name: f.name,
          bytes: toUint8Array((f as unknown as { bytes?: unknown; base64?: string }).bytes ?? (f as unknown as { base64?: string }).base64),
        }));
      },
      launchTarget: () => sessionMeta.launchTarget || null,
    },
    pkg: {
      listInstalled: (opts) => call("pkg.listInstalled", {}, undefined, opts),
      listCatalog: (opts) => call("pkg.listCatalog", {}, undefined, opts),
      inspect: (appId, opts) => call("pkg.inspect", { appId }, undefined, opts),
      install: (appId, opts) => call("pkg.install", { appId }, undefined, opts),
      update: (appId, opts) => call("pkg.update", { appId }, undefined, opts),
      uninstall: (appId, opts) => call("pkg.uninstall", { appId }, undefined, opts),
    },
    bindings: {
      list: (opts) => call("bindings.list", {}, undefined, opts),
      set: (input, opts) => call("bindings.set", { ...input }, undefined, opts),
      clear: (scope, matchKind, key, opts) =>
        call("bindings.clear", { scope, matchKind, key }, undefined, opts),
    },
    proc: {
      spawn: (appId, opts) => {
        const { rest, callOpts } = stripCallOptions(opts);
        return call("proc.spawn", Object.assign({ appId }, rest), undefined, callOpts);
      },
      list: (opts) => call("proc.list", {}, undefined, opts),
      kill: (pid, opts) => call("proc.kill", { pid }, undefined, opts),
      proxy: <T = unknown>(
        targetPid: number,
        method: string,
        params?: Record<string, unknown>,
        opts?: CallOptions,
      ) => call<T>(method, params, { proxyPid: targetPid }, opts),
    },
    shell: {
      exec: (cwd, command, opts) =>
        call("shell.exec", { cwd: cwd ?? null, command }, undefined, opts),
      ptyOpen: async (opts) => {
        const res = await call<ShellPtyOpenResult>(
          "shell.ptyOpen",
          {
            initialCwd: opts?.initialCwd ?? null,
            rows: opts?.rows ?? 24,
            cols: opts?.cols ?? 80,
          },
          undefined,
          opts,
        );
        return {
          ptyId: Number(res.ptyId),
          status: res.status,
          exitCode: res.exitCode ?? null,
          output: toUint8Array(res.output),
        };
      },
      ptyWrite: async (ptyId, input, opts) => {
        const res = await call<ShellPtyPollResult>(
          "shell.ptyWrite",
          { ptyId, input: toUint8Array(input) },
          undefined,
          opts,
        );
        return {
          status: res.status,
          exitCode: res.exitCode ?? null,
          output: toUint8Array(res.output),
        };
      },
      ptyResize: (ptyId, rows, cols, opts) =>
        call("shell.ptyResize", { ptyId, rows, cols }, undefined, opts),
      ptyTranscript: (ptyId, opts) =>
        call("shell.ptyTranscript", { ptyId }, undefined, opts),
      ptyClose: (ptyId, opts) =>
        call("shell.ptyClose", { ptyId }, undefined, opts),
    },
    members: {
      list: (opts) => call("members.list", {}, undefined, opts),
      createInvite: (opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call("members.createInvite", rest, undefined, callOpts);
      },
      listGrants: (opts) => call("members.listGrants", {}, undefined, opts),
      revokeGrant: (grantIdHex, opts) =>
        call("members.revokeGrant", { grantIdHex }, undefined, opts),
    },
  };

  g.noosalt = api;
  return api;
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  installNoosaltRuntime();
}
