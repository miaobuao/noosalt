import type {
  AppEnv,
  BeginSaveAsOptions,
  CallOptions,
  HttpFetchResponse,
  HttpRequest,
  HttpStreamMeta,
  NoosaltApi,
  NoosaltErrorCode,
  OpenTarget,
  PickedFilePayload,
  SaveAsStreamSession,
  ServiceEvent,
  SessionMeta,
  ShellPtyOpenResult,
  ShellPtyPollResult,
  VfsBeginWriteOptions,
  VfsLogEvent,
  VfsLogMutationOp,
  VfsReadChunk,
  VfsWriteChunkAck,
  VfsWriteSession,
  WmEvent,
} from "./types.ts";
import { collectTransferables } from "./transferables.ts";

export const NOOSALT_FRAME_MIME = "application/x-noosalt-frame";

export interface NativeBootConfig {
  rpcUrl: string;
  httpProxyUrl?: string;
  eventsUrl: string;
  rpcToken: string;
  meta: Partial<SessionMeta>;
}

declare const __NOOSALT_BOOT__: NativeBootConfig | undefined;
declare const __NOOSALT_WEB_ATTACH_NONCE__: string | undefined;

export interface RuntimeWebSocketLike {
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  send(data: string): void;
  close(): void;
}

export interface RuntimeHostEnv {
  globalTarget?: { noosalt?: NoosaltApi };
  win?: Pick<Window, "addEventListener" | "removeEventListener" | "parent"> & {
    top?: Pick<Window, "postMessage"> | null;
    history?: Pick<History, "replaceState">;
  };
  doc?: Pick<Document, "documentElement" | "head" | "getElementById" | "createElement">;
  nativeBoot?: NativeBootConfig;
  webAttachNonce?: string;
  fetchImpl?: typeof fetch;
  webSocketFactory?: (url: string) => RuntimeWebSocketLike;
  messageChannelFactory?: () => { port1: MessagePort; port2: MessagePort };
}

export function encodeBinaryRpcFrame(
  header: Record<string, unknown>,
  payload: Uint8Array,
): Uint8Array {
  const headerBytes = new TextEncoder().encode(JSON.stringify(header));
  const out = new Uint8Array(4 + headerBytes.byteLength + payload.byteLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(0, headerBytes.byteLength, false);
  out.set(headerBytes, 4);
  out.set(payload, 4 + headerBytes.byteLength);
  return out;
}

export function decodeBinaryRpcFrame(buf: ArrayBuffer): {
  header: Record<string, unknown>;
  payload: Uint8Array;
} {
  if (buf.byteLength < 4) {
    throw new Error("truncated noosalt binary frame");
  }
  const view = new DataView(buf);
  const metaLen = view.getUint32(0, false);
  if (4 + metaLen > buf.byteLength) {
    throw new Error("invalid noosalt binary frame metadata length");
  }
  const headerJson = new TextDecoder("utf-8").decode(
    new Uint8Array(buf, 4, metaLen),
  );
  const header = JSON.parse(headerJson) as Record<string, unknown>;
  const payload = new Uint8Array(buf.slice(4 + metaLen));
  return { header, payload };
}

function isBinaryLike(val: unknown): val is ArrayBufferView | ArrayBuffer {
  return val instanceof Uint8Array || ArrayBuffer.isView(val) || val instanceof ArrayBuffer;
}

function binaryLikeToUint8Array(val: ArrayBufferView | ArrayBuffer): Uint8Array {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
}

export function extractRequestBinaryParam(
  params: Record<string, unknown>,
): { binaryKey: string; payload: Uint8Array; scalarParams: Record<string, unknown> } | null {
  for (const key of ["bytes", "input", "data", "payload"]) {
    const val = params[key];
    if (isBinaryLike(val)) {
      const scalarParams: Record<string, unknown> = {};
      for (const k of Object.keys(params)) {
        if (k !== key) scalarParams[k] = params[k];
      }
      return {
        binaryKey: key,
        payload: binaryLikeToUint8Array(val),
        scalarParams,
      };
    }
  }

  const nested = params.payload;
  if (
    nested !== null &&
    typeof nested === "object" &&
    !Array.isArray(nested) &&
    !isBinaryLike(nested)
  ) {
    const nestedObj = nested as Record<string, unknown>;
    for (const subKey of ["bytes", "data", "input"]) {
      const subVal = nestedObj[subKey];
      if (isBinaryLike(subVal)) {
        const restNested: Record<string, unknown> = {};
        for (const k of Object.keys(nestedObj)) {
          if (k !== subKey) restNested[k] = nestedObj[k];
        }
        const scalarParams: Record<string, unknown> = {};
        for (const k of Object.keys(params)) {
          if (k !== "payload") scalarParams[k] = params[k];
        }
        if (Object.keys(restNested).length > 0) {
          scalarParams.payload = restNested;
        }
        return {
          binaryKey: subKey,
          payload: binaryLikeToUint8Array(subVal),
          scalarParams,
        };
      }
    }
  }

  return null;
}

export function installNoosaltRuntime(hostEnv?: RuntimeHostEnv): NoosaltApi {
  const g =
    hostEnv?.globalTarget ??
    (globalThis as unknown as { noosalt?: NoosaltApi });
  if (g.noosalt) return g.noosalt;

  const win = (hostEnv?.win ?? window) as RuntimeHostEnv["win"] & {
    addEventListener: Window["addEventListener"];
    removeEventListener: Window["removeEventListener"];
    parent: Window["parent"];
  };
  const doc = hostEnv?.doc ?? document;
  const textEncoder = new TextEncoder();

  const nativeBoot =
    hostEnv?.nativeBoot ??
    (typeof __NOOSALT_BOOT__ !== "undefined" ? __NOOSALT_BOOT__ : undefined);
  const webAttachNonce =
    hostEnv?.webAttachNonce ??
    (typeof __NOOSALT_WEB_ATTACH_NONCE__ !== "undefined"
      ? __NOOSALT_WEB_ATTACH_NONCE__
      : undefined);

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
    return typeof content === "string"
      ? textEncoder.encode(content)
      : toUint8Array(content);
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
  let transportReady = false;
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
  const wmEventListeners = new Set<(ev: WmEvent) => void>();
  let nextStreamSeq = 1;
  const activeHttpStreams = new Map<
    string,
    {
      onChunk: (chunk: Uint8Array) => void;
      resolve: (meta: HttpStreamMeta) => void;
      reject: (err: Error) => void;
      meta: HttpStreamMeta;
      cleanup: () => void;
    }
  >();
  const serviceEventListeners = new Map<string, Set<(ev: ServiceEvent) => void>>();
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

  function handleHostEvent(msg: Record<string, unknown>): boolean {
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
      return true;
    }
    if (msg.event === "space-changed") {
      notifySet(spaceChangeListeners, msg);
      return true;
    }
    if (msg.event === "open-target") {
      const tgt = (msg.target as OpenTarget) || null;
      sessionMeta.launchTarget = tgt;
      if (tgt) notifySet(openTargetListeners, tgt);
      return true;
    }
    if (msg.event === "packages-changed") {
      notifySet(packagesChangeListeners, msg);
      return true;
    }
    if (msg.event === "wm-event") {
      const ev = (msg.payload ?? msg) as WmEvent;
      if (ev && typeof ev.kind === "string") {
        notifySet(wmEventListeners, ev);
      }
      return true;
    }
    if (msg.event === "http-stream") {
      const streamId = typeof msg.streamId === "string" ? msg.streamId : "";
      const entry = activeHttpStreams.get(streamId);
      if (!entry) return true;
      const kind = typeof msg.kind === "string" ? msg.kind : "";
      if (kind === "meta") {
        entry.meta = {
          status: typeof msg.status === "number" ? msg.status : 200,
          contentType: typeof msg.contentType === "string" ? msg.contentType : "",
        };
      } else if (kind === "chunk") {
        const bytes =
          msg.bytes !== undefined
            ? toUint8Array(msg.bytes)
            : typeof msg.text === "string"
              ? textEncoder.encode(msg.text)
              : new Uint8Array(0);
        if (bytes.byteLength > 0) {
          try {
            entry.onChunk(bytes);
          } catch {
            // Isolate consumer callback errors.
          }
        }
      } else if (kind === "done") {
        activeHttpStreams.delete(streamId);
        entry.cleanup();
        entry.resolve(entry.meta);
      } else if (kind === "error") {
        activeHttpStreams.delete(streamId);
        entry.cleanup();
        const code =
          typeof msg.errorCode === "string" && msg.errorCode
            ? (msg.errorCode as NoosaltErrorCode)
            : "NetworkError";
        const message = String(msg.errorMessage ?? "http stream failed");
        entry.reject(new RuntimeNoosaltError(code, message));
      }
      return true;
    }
    if (msg.event === "srv-event") {
      const connectionId =
        typeof msg.connectionId === "string" ? msg.connectionId : "";
      if (!connectionId) return true;
      const listeners = serviceEventListeners.get(connectionId);
      if (!listeners || listeners.size === 0) return true;
      const serviceId =
        typeof msg.serviceId === "string" ? msg.serviceId : "";
      const rawData =
        msg.data && typeof msg.data === "object"
          ? (msg.data as Record<string, unknown>)
          : {};
      const payload =
        msg.payload !== undefined
          ? toUint8Array(msg.payload)
          : msg.payloadBase64 !== undefined
            ? toUint8Array(msg.payloadBase64)
            : new Uint8Array(0);
      const ev: ServiceEvent = {
        connectionId,
        serviceId,
        appId: typeof rawData.appId === "string" ? rawData.appId : undefined,
        channel:
          typeof rawData.channel === "string" ? rawData.channel : undefined,
        senderUserHex:
          typeof rawData.authorUserHex === "string"
            ? rawData.authorUserHex
            : typeof rawData.senderUserHex === "string"
              ? rawData.senderUserHex
              : undefined,
        senderDeviceHex:
          typeof rawData.authorDeviceHex === "string"
            ? rawData.authorDeviceHex
            : typeof rawData.senderDeviceHex === "string"
              ? rawData.senderDeviceHex
              : undefined,
        payload,
        raw: rawData,
      };
      notifySet(listeners, ev);
      return true;
    }
    return false;
  }

  function finalizeSessionInit(meta: Partial<SessionMeta>): void {
    transportReady = true;
    sessionMeta = Object.assign({ abiVersion: 1 as const }, meta || {});
    applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
    readyResolve(sessionMeta);
    notifyEnvListeners();
    if (sessionMeta.launchTarget) {
      notifySet(openTargetListeners, sessionMeta.launchTarget);
    }
  }

  // ---- Transport 1: Native Per-Process Loopback HTTP/WS Direct Binary RPC ----
  let nativeWs: RuntimeWebSocketLike | null = null;
  let nativeDisposed = false;
  let wsReconnectDelayMs = 250;

  function connectNativeEvents(boot: NativeBootConfig): void {
    if (nativeDisposed) return;
    const factory =
      hostEnv?.webSocketFactory ??
      (typeof WebSocket !== "undefined"
        ? (url: string) => new WebSocket(url) as unknown as RuntimeWebSocketLike
        : null);
    if (!factory) return;

    let ws: RuntimeWebSocketLike;
    try {
      ws = factory(boot.eventsUrl);
    } catch {
      return;
    }
    nativeWs = ws;
    ws.onopen = () => {
      wsReconnectDelayMs = 250;
      try {
        ws.send(JSON.stringify({ type: "auth", token: boot.rpcToken }));
      } catch {
        // Ignore send errors on closing socket.
      }
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data !== "string") return;
      try {
        const msg = JSON.parse(ev.data) as Record<string, unknown>;
        if (msg && typeof msg === "object") {
          handleHostEvent(msg);
        }
      } catch {
        // Ignore malformed event payloads.
      }
    };
    ws.onclose = () => {
      if (nativeWs === ws) nativeWs = null;
      if (nativeDisposed) return;
      const delay = wsReconnectDelayMs;
      wsReconnectDelayMs = Math.min(2000, wsReconnectDelayMs * 2);
      setTimeout(() => connectNativeEvents(boot), delay);
    };
    ws.onerror = () => {
      // Handled by onclose reconnect.
    };
  }

  async function callNative<T = unknown>(
    boot: NativeBootConfig,
    method: string,
    params?: Record<string, unknown>,
    extra?: Record<string, unknown>,
    opts?: CallOptions,
  ): Promise<T> {
    const signal = opts?.signal;
    if (signal?.aborted) {
      throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
    }
    const fetchFn = hostEnv?.fetchImpl ?? fetch;
    const mergedParams = Object.assign({}, params || {});
    const binaryPart = extractRequestBinaryParam(mergedParams);
    const headers: Record<string, string> = {
      "X-Noosalt-Token": boot.rpcToken,
    };
    let body: BodyInit;
    if (binaryPart) {
      headers["Content-Type"] = NOOSALT_FRAME_MIME;
      const frame = encodeBinaryRpcFrame(
        Object.assign(
          {
            method,
            params: binaryPart.scalarParams,
            binaryKey: binaryPart.binaryKey,
          },
          extra || {},
        ),
        binaryPart.payload,
      );
      body = frame.buffer.slice(
        frame.byteOffset,
        frame.byteOffset + frame.byteLength,
      ) as ArrayBuffer;
    } else {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(
        Object.assign({ method, params: mergedParams }, extra || {}),
      );
    }

    let response: Response;
    try {
      response = await fetchFn(boot.rpcUrl, {
        method: "POST",
        headers,
        body,
        signal,
      });
    } catch (err) {
      if (
        signal?.aborted ||
        (err instanceof Error && err.name === "AbortError")
      ) {
        throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
      }
      throw new RuntimeNoosaltError(
        "NetworkError",
        err instanceof Error ? err.message : String(err),
      );
    }

    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    if (!response.ok) {
      if (response.status === 403) {
        throw new RuntimeNoosaltError("PermissionDenied", "permission denied");
      }
      throw new RuntimeNoosaltError(
        "Internal",
        `rpc http error: ${response.status}`,
      );
    }

    if (contentType.startsWith(NOOSALT_FRAME_MIME)) {
      const buf = await response.arrayBuffer();
      const { header, payload } = decodeBinaryRpcFrame(buf);
      if (!header.ok) {
        const rawCode =
          typeof header.errorCode === "string" && header.errorCode
            ? (header.errorCode as NoosaltErrorCode)
            : "Internal";
        const errMsg = String(header.errorMessage ?? header.error ?? "rpc error");
        throw new RuntimeNoosaltError(rawCode, errMsg);
      }
      if (header.binaryMode === "files") {
        const metaFiles = Array.isArray(header.files)
          ? (header.files as Array<{ name: string; offset: number; length: number }>)
          : [];
        return metaFiles.map((f) => ({
          name: f.name,
          bytes: payload.slice(f.offset, f.offset + f.length),
        })) as unknown as T;
      }
      const binaryKey =
        typeof header.binaryKey === "string" ? header.binaryKey : "bytes";
      const baseResult =
        header.result && typeof header.result === "object"
          ? Object.assign({}, header.result as Record<string, unknown>)
          : {};
      baseResult[binaryKey] = payload;
      return baseResult as unknown as T;
    }

    const json = (await response.json()) as Record<string, unknown>;
    if (json.ok) {
      return json.result as T;
    }
    const rawCode =
      typeof json.errorCode === "string" && json.errorCode
        ? (json.errorCode as NoosaltErrorCode)
        : "Internal";
    const errMsg = String(json.errorMessage ?? json.error ?? "rpc error");
    throw new RuntimeNoosaltError(rawCode, errMsg);
  }

  // ---- Transport 2: Web MessagePort (Direct to window.top or parent) ----
  function wirePort(port: MessagePort): void {
    port.onmessage = (ev: MessageEvent) => {
      const msg = ev.data as Record<string, unknown> | null;
      if (!msg) return;
      if (handleHostEvent(msg)) {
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
  }

  function attachPort(port: MessagePort, meta: Partial<SessionMeta>): void {
    if (hostPort !== null) return;
    hostPort = port;
    wirePort(port);
    finalizeSessionInit(meta);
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
        nativeDisposed = true;
        try {
          nativeWs?.close();
        } catch {
          // Ignore close errors on unload.
        }
      },
      { once: true },
    );
    finalizeSessionInit(nativeBoot.meta || {});
    connectNativeEvents(nativeBoot);
  } else if (webAttachNonce) {
    const chFactory =
      hostEnv?.messageChannelFactory ?? (() => new MessageChannel());
    const ch = chFactory();
    const topTarget = win.top ?? win.parent;
    let initialized = false;
    ch.port1.onmessage = (ev: MessageEvent) => {
      const data = (ev.data || {}) as {
        type?: string;
        meta?: Partial<SessionMeta>;
      };
      if (initialized) return;
      if (data.type === "noosalt:init") {
        initialized = true;
        attachPort(ch.port1, data.meta || {});
      }
    };
    if (typeof ch.port1.start === "function") ch.port1.start();
    topTarget?.postMessage(
      { type: "noosalt:attach", attachNonce: webAttachNonce },
      "*",
      [ch.port2],
    );
  } else {
    function onInitMessage(ev: MessageEvent): void {
      if (ev.source !== win.parent) return;
      if (hostPort !== null) return;
      const data = (ev.data || {}) as {
        type?: string;
        meta?: Partial<SessionMeta>;
      };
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
  }

  async function call<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    extra?: Record<string, unknown>,
    opts?: CallOptions,
  ): Promise<T> {
    if (nativeBoot) {
      await readyPromise;
      return callNative<T>(nativeBoot, method, params, extra, opts);
    }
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

  async function streamHttpNative(
    boot: NativeBootConfig,
    req: HttpRequest,
    onChunk: (chunk: Uint8Array) => void,
    opts?: CallOptions,
  ): Promise<HttpStreamMeta> {
    const signal = opts?.signal;
    if (signal?.aborted) {
      throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
    }
    const fetchFn = hostEnv?.fetchImpl ?? fetch;
    const proxyUrl = boot.httpProxyUrl || "/_noosalt/http/proxy";
    let response: Response;
    try {
      response = await fetchFn(proxyUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Noosalt-Token": boot.rpcToken,
        },
        body: JSON.stringify({
          url: req.url,
          method: req.method || "GET",
          headers: req.headers || {},
          body: req.body,
        }),
        signal,
      });
    } catch (err) {
      if (
        signal?.aborted ||
        (err instanceof Error && err.name === "AbortError")
      ) {
        throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
      }
      throw new RuntimeNoosaltError(
        "NetworkError",
        err instanceof Error ? err.message : String(err),
      );
    }

    const contentType = response.headers.get("content-type") || "";
    if (response.body) {
      const reader = response.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            onChunk(value);
          }
        }
      } catch (err) {
        if (
          signal?.aborted ||
          (err instanceof Error && err.name === "AbortError")
        ) {
          throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
        }
        throw new RuntimeNoosaltError(
          "NetworkError",
          err instanceof Error ? err.message : String(err),
        );
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // Ignore release errors.
        }
      }
    } else {
      const buf = new Uint8Array(await response.arrayBuffer());
      if (buf.byteLength > 0) {
        onChunk(buf);
      }
    }

    return { status: response.status, contentType };
  }

  async function streamHttpWeb(
    req: HttpRequest,
    onChunk: (chunk: Uint8Array) => void,
    opts?: CallOptions,
  ): Promise<HttpStreamMeta> {
    const signal = opts?.signal;
    if (signal?.aborted) {
      throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
    }
    await readyPromise;
    if (signal?.aborted) {
      throw new RuntimeNoosaltError("Cancelled", "operation cancelled");
    }
    const streamId = `http-${nextStreamSeq++}`;
    return new Promise<HttpStreamMeta>((resolve, reject) => {
      let cleaned = false;
      const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        if (signal && onAbort) {
          signal.removeEventListener("abort", onAbort);
        }
      };
      const onAbort = () => {
        if (activeHttpStreams.delete(streamId)) {
          cleanup();
          call("http.streamAbort", { streamId }).catch(() => {});
          reject(new RuntimeNoosaltError("Cancelled", "operation cancelled"));
        }
      };
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      activeHttpStreams.set(streamId, {
        onChunk,
        resolve,
        reject,
        meta: { status: 200, contentType: "" },
        cleanup,
      });
      call(
        "http.streamStart",
        {
          streamId,
          url: req.url,
          method: req.method || "GET",
          headers: req.headers || {},
          body: req.body,
        },
        undefined,
        opts,
      ).catch((err) => {
        if (activeHttpStreams.delete(streamId)) {
          cleanup();
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });
  }

  async function streamHttp(
    req: HttpRequest,
    onChunk: (chunk: Uint8Array) => void,
    opts?: CallOptions,
  ): Promise<HttpStreamMeta> {
    if (nativeBoot) {
      await readyPromise;
      return streamHttpNative(nativeBoot, req, onChunk, opts);
    }
    return streamHttpWeb(req, onChunk, opts);
  }

  async function fetchHttp(
    req: HttpRequest,
    opts?: CallOptions,
  ): Promise<HttpFetchResponse> {
    const chunks: Uint8Array[] = [];
    let total = 0;
    const meta = await streamHttp(
      req,
      (chunk) => {
        chunks.push(chunk);
        total += chunk.byteLength;
      },
      opts,
    );
    const body = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      body.set(c, offset);
      offset += c.byteLength;
    }
    let decodedText: string | undefined;
    const getText = () => {
      if (decodedText === undefined) {
        decodedText = new TextDecoder("utf-8").decode(body);
      }
      return decodedText;
    };
    return {
      status: meta.status,
      ok: meta.status >= 200 && meta.status < 300,
      contentType: meta.contentType,
      body,
      text: getText,
      json: <T = unknown>() => JSON.parse(getText()) as T,
    };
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
      if (transportReady) {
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
      if (transportReady && sessionMeta.launchTarget) {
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
      const res = await call<{ connectionId?: string; serviceId?: string }>(
        "sys.connect",
        { serviceId, versionRange },
        undefined,
        opts,
      );
      const connectionId = res?.connectionId || serviceId;
      const resolvedServiceId = res?.serviceId || serviceId;
      return {
        serviceId: resolvedServiceId,
        connectionId,
        call: <T = unknown>(
          method: string,
          params?: Record<string, unknown>,
          callOpts?: CallOptions,
        ) => call<T>(method, params, { connectionId }, callOpts),
        onEvent: (fn) => {
          if (typeof fn !== "function") return () => {};
          let set = serviceEventListeners.get(connectionId);
          if (!set) {
            set = new Set();
            serviceEventListeners.set(connectionId, set);
          }
          set.add(fn);
          return () => {
            const current = serviceEventListeners.get(connectionId);
            if (!current) return;
            current.delete(fn);
            if (current.size === 0) {
              serviceEventListeners.delete(connectionId);
            }
          };
        },
        close: async () => {
          serviceEventListeners.delete(connectionId);
          await call<void>("sys.disconnect", { connectionId });
        },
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
        if (
          res &&
          typeof res === "object" &&
          "bytes" in res &&
          res.bytes !== undefined
        ) {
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
      beginWrite: async (path: string, opts?: VfsBeginWriteOptions) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        const params: Record<string, unknown> = { path };
        if (rest.expectedVersionHex !== undefined && rest.expectedVersionHex !== null) {
          params.expectedVersionHex = rest.expectedVersionHex;
        }
        if (rest.totalSize !== undefined && rest.totalSize !== null) {
          params.totalSize = rest.totalSize;
        }
        const res = await call<VfsWriteSession>(
          "vfs.beginWrite",
          params,
          undefined,
          callOpts,
        );
        return {
          sessionId: String(res.sessionId),
          maxChunkBytes: Number(res.maxChunkBytes),
          chunkBytesHint: Number(res.chunkBytesHint),
        };
      },
      writeChunk: async (
        sessionId: string,
        offset: number,
        data: Uint8Array,
        opts?: CallOptions,
      ) => {
        const chunk = toUint8Array(data).slice();
        const res = await call<VfsWriteChunkAck>(
          "vfs.writeChunk",
          { sessionId, offset, data: chunk },
          undefined,
          opts,
        );
        return {
          sessionId: String(res.sessionId),
          receivedBytes: Number(res.receivedBytes ?? 0),
        };
      },
      commitWrite: (sessionId: string, opts?: CallOptions) =>
        call<string | null>("vfs.commitWrite", { sessionId }, undefined, opts),
      abortWrite: (sessionId: string, opts?: CallOptions) =>
        call<void>("vfs.abortWrite", { sessionId }, undefined, opts),
      close: (handleId, opts) => call("vfs.close", { handleId }, undefined, opts),
      readTips: (path, opts) => call("vfs.readTips", { path }, undefined, opts),
      readVersionBytes: async (path, versionHex, opts) => {
        const res = await call<Uint8Array | { bytes?: unknown }>(
          "vfs.readVersion",
          { path, versionHex, encoding: "bytes" },
          undefined,
          opts,
        );
        if (
          res &&
          typeof res === "object" &&
          "bytes" in res &&
          res.bytes !== undefined
        ) {
          return toUint8Array(res.bytes);
        }
        return toUint8Array(res);
      },
      readVersionText: async (path, versionHex, opts) => {
        const res = await call<{ text: string }>(
          "vfs.readVersion",
          { path, versionHex, encoding: "utf8" },
          undefined,
          opts,
        );
        return res.text;
      },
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
      mkdir: (path, opts) =>
        call(
          "vfs.mkdir",
          opts?.writePolicy !== undefined
            ? { path, writePolicy: opts.writePolicy }
            : { path },
          undefined,
          opts,
        ),
      remove: (path, opts) => call("vfs.remove", { path }, undefined, opts),
      rename: (from, to, opts) => call("vfs.rename", { from, to }, undefined, opts),
      mounts: (opts) => call("vfs.mounts", {}, undefined, opts),
      history: (path, opts) => call("vfs.history", { path }, undefined, opts),
      createLog: (path, opts) =>
        call(
          "vfs.createLog",
          opts?.flags !== undefined ? { path, flags: opts.flags } : { path },
          undefined,
          opts,
        ),
      appendLog: async (path, content, opts) => {
        const res = await call<VfsLogEvent & { body?: unknown }>(
          "vfs.appendLog",
          { path, bytes: normalizeContentBytes(content) },
          undefined,
          opts,
        );
        return {
          ...res,
          body: res.body !== null && res.body !== undefined ? toUint8Array(res.body) : null,
        };
      },
      mutateLog: (path, ownerHex, nonceHex, parentRecordHexes, op: VfsLogMutationOp, opts) => {
        const params: Record<string, unknown> = {
          path,
          ownerHex,
          nonceHex,
          parentRecordHexes,
          kind: op.kind,
        };
        if (op.kind === "Edit") {
          params.bytes = normalizeContentBytes(op.body);
        }
        return call<string>("vfs.mutateLog", params, undefined, opts);
      },
      readLog: async (path, opts) => {
        const params: Record<string, unknown> = { path };
        if (opts?.cursor !== undefined && opts.cursor !== null) {
          params.cursor = opts.cursor;
        }
        if (opts?.limit !== undefined) {
          params.limit = opts.limit;
        }
        if (opts?.direction !== undefined) {
          params.direction = opts.direction;
        }
        const res = await call<{
          events: Array<VfsLogEvent & { body?: unknown }>;
          nextCursor?: string | null;
        }>("vfs.readLog", params, undefined, opts);
        return {
          events: (res.events || []).map((ev) => ({
            ...ev,
            body: ev.body !== null && ev.body !== undefined ? toUint8Array(ev.body) : null,
          })),
          nextCursor: res.nextCursor ?? null,
        };
      },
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
      beginSaveAs: async (suggestedName: string, opts?: BeginSaveAsOptions) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        const params: Record<string, unknown> = {
          suggestedName: suggestedName || "untitled.txt",
        };
        if (rest.totalSize !== undefined && rest.totalSize !== null) {
          params.totalSize = rest.totalSize;
        }
        const res = await call<SaveAsStreamSession | null>(
          "sys.beginSaveAs",
          params,
          undefined,
          callOpts,
        );
        if (!res) return null;
        return {
          sessionId: String(res.sessionId),
          maxChunkBytes: Number(res.maxChunkBytes),
          chunkBytesHint: Number(res.chunkBytesHint),
        };
      },
      writeSaveAsChunk: async (
        sessionId: string,
        offset: number,
        data: Uint8Array,
        opts?: CallOptions,
      ) => {
        const chunk = toUint8Array(data).slice();
        const res = await call<VfsWriteChunkAck>(
          "sys.writeSaveAsChunk",
          { sessionId, offset, data: chunk },
          undefined,
          opts,
        );
        return {
          sessionId: String(res.sessionId),
          receivedBytes: Number(res.receivedBytes ?? 0),
        };
      },
      commitSaveAsStream: (sessionId: string, opts?: CallOptions) =>
        call<OpenTarget>("sys.commitSaveAsStream", { sessionId }, undefined, opts),
      abortSaveAs: (sessionId: string, opts?: CallOptions) =>
        call<void>("sys.abortSaveAs", { sessionId }, undefined, opts),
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
      requestSpaceMount: (opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as unknown as Record<string, unknown>,
        );
        return call("sys.requestSpaceMount", rest, undefined, callOpts);
      },
      revokeMount: (mountPoint, opts) =>
        call("sys.revokeMount", { mountPoint }, undefined, opts),
      pickFiles: async (opts) => {
        const list = await call<PickedFilePayload[]>(
          "sys.pickFiles",
          {},
          undefined,
          opts,
        );
        return (list || []).map((f) => ({
          name: f.name,
          bytes: toUint8Array((f as unknown as { bytes?: unknown }).bytes),
        }));
      },
      launchTarget: () => sessionMeta.launchTarget || null,
    },
    pkg: {
      listInstalled: (opts) => call("pkg.listInstalled", {}, undefined, opts),
      listCatalog: (opts) => call("pkg.listCatalog", {}, undefined, opts),
      inspect: (appId, opts) => {
        const { rest, callOpts } = stripCallOptions(opts as Record<string, unknown> | undefined);
        return call("pkg.inspect", Object.assign({ appId }, rest), undefined, callOpts);
      },
      install: (appId, opts) => {
        const { rest, callOpts } = stripCallOptions(opts as Record<string, unknown> | undefined);
        return call("pkg.install", Object.assign({ appId }, rest), undefined, callOpts);
      },
      update: (appId, opts) => {
        const { rest, callOpts } = stripCallOptions(opts as Record<string, unknown> | undefined);
        return call("pkg.update", Object.assign({ appId }, rest), undefined, callOpts);
      },
      uninstall: (appId, opts) => {
        const { rest, callOpts } = stripCallOptions(opts as Record<string, unknown> | undefined);
        return call("pkg.uninstall", Object.assign({ appId }, rest), undefined, callOpts);
      },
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
    },
    wm: {
      setActiveWindow: (pid, opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call(
          "wm.setActiveWindow",
          Object.assign({ pid }, rest),
          undefined,
          callOpts,
        );
      },
      grantMount: (targetPid, opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call(
          "wm.grantMount",
          Object.assign({ targetPid }, rest),
          undefined,
          callOpts,
        );
      },
      onWindowEvent: (fn) => {
        if (typeof fn !== "function") return () => {};
        wmEventListeners.add(fn);
        return () => wmEventListeners.delete(fn);
      },
    },
    shell: {
      exec: (cwd, command, opts) =>
        call(
          "shell.exec",
          {
            cwd: cwd ?? null,
            command,
            ...(opts?.readOnly ? { readOnly: true } : {}),
          },
          undefined,
          opts,
        ),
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
      reset: (opts) => call("shell.reset", {}, undefined, opts),
    },
    http: {
      fetch: fetchHttp,
      stream: streamHttp,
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
