import type {
  AppEnv,
  BeginSaveAsOptions,
  CallOptions,
  CapturedAudioResult,
  CompositorEvent,
  CompositorFrameAck,
  CompositorFrameCommit,
  CompositorViewportInfo,
  DomainsServiceConnection,
  GlobalShortcutSpec,
  HostSecurityAction,
  HttpFetchResponse,
  HttpRequest,
  HttpStreamMeta,
  InstanceId,
  InstanceRecord,
  InstanceWmEvent,
  LaunchedProcess,
  LaunchedProcessBase,
  ListInstalledOptions,
  MediaCaptureLevelEvent,
  SpaceKernelApi,
  SpaceKernelErrorCode,
  SpaceKernelServiceConnection,
  OpenTarget,
  PackagesChangeEvent,
  PartialSessionMeta,
  PickedFilePayload,
  ProfilePatch,
  PubsubServiceConnection,
  PubsubWatchEvent,
  SafeRasterImage,
  SaveAsStreamSession,
  ServiceEvent,
  SessionMeta,
  SessionSnapshot,
  ShellPtyOpenResult,
  ShellPtyPollResult,
  SpaceChangeEvent,
  SpaceStatusSummary,
  VfsBeginWriteOptions,
  VfsLogEvent,
  VfsLogMutationOp,
  VfsMountInfo,
  VfsReadChunk,
  VfsWriteChunkAck,
  VfsWriteSession,
  WindowMeta,
  WmEvent,
  WmLaunchOptions,
  WmLaunchResult,
} from "./types.ts";
import { collectTransferables } from "./transferables.ts";

export const SPACEKERNEL_FRAME_MIME = "application/x-spacekernel-frame";

const VALID_ERROR_CODES: ReadonlySet<SpaceKernelErrorCode> = new Set<SpaceKernelErrorCode>([
  "InvalidInput",
  "NotFound",
  "AlreadyExists",
  "DuplicateAccount",
  "PermissionDenied",
  "WrongPassword",
  "UnsupportedCardType",
  "KeyHostUnavailable",
  "StorageBusy",
  "StorageCorrupt",
  "StorageVersionTooNew",
  "StorageError",
  "MissingObject",
  "NetworkError",
  "DeviceRetired",
  "Conflict",
  "ReadOnly",
  "NotADirectory",
  "IsADirectory",
  "SessionInvalidated",
  "StaleFocusGrant",
  "Cancelled",
  "Unsupported",
  "Internal",
]);

function normalizeErrorCode(
  raw: unknown,
  fallback: SpaceKernelErrorCode = "Internal",
): SpaceKernelErrorCode {
  if (typeof raw === "string" && VALID_ERROR_CODES.has(raw as SpaceKernelErrorCode)) {
    return raw as SpaceKernelErrorCode;
  }
  return fallback;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

export interface NativeBootConfig {
  rpcUrl: string;
  httpProxyUrl?: string;
  eventsUrl: string;
  rpcToken: string;
  meta: PartialSessionMeta;
}

declare const __SPACEKERNEL_BOOT__: NativeBootConfig | undefined;
declare const __SPACEKERNEL_STAGE_ATTACH_NONCE__: string | undefined;

export interface RuntimeWebSocketLike {
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  send(data: string): void;
  close(): void;
}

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

type RuntimeTransport =
  | { kind: "uninitialized" }
  | {
      kind: "native";
      boot: NativeBootConfig;
      ws: RuntimeWebSocketLike | null;
      disposed: boolean;
    }
  | { kind: "port"; port: MessagePort };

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
    throw new Error("truncated spacekernel binary frame");
  }
  const view = new DataView(buf);
  const metaLen = view.getUint32(0, false);
  if (4 + metaLen > buf.byteLength) {
    throw new Error("invalid spacekernel binary frame metadata length");
  }
  const headerJson = new TextDecoder("utf-8").decode(
    new Uint8Array(buf, 4, metaLen),
  );
  const parsed: unknown = JSON.parse(headerJson);
  if (!isPlainRecord(parsed)) {
    throw new Error("invalid spacekernel binary frame header");
  }
  const payload = new Uint8Array(buf.slice(4 + metaLen));
  return { header: parsed, payload };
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
  if (isPlainRecord(nested) && !isBinaryLike(nested)) {
    for (const subKey of ["bytes", "data", "input"]) {
      const subVal = nested[subKey];
      if (isBinaryLike(subVal)) {
        const restNested: Record<string, unknown> = {};
        for (const k of Object.keys(nested)) {
          if (k !== subKey) restNested[k] = nested[k];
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

function parsePubsubWatchEvent(raw: Record<string, unknown>): PubsubWatchEvent | null {
  switch (raw.kind) {
    case "recordAccepted":
      if (
        typeof raw.domainHex !== "string" ||
        typeof raw.objectHex !== "string" ||
        typeof raw.recordHex !== "string"
      ) {
        return null;
      }
      return {
        kind: "recordAccepted",
        domainHex: raw.domainHex,
        objectHex: raw.objectHex,
        recordHex: raw.recordHex,
        publishedAtMs: typeof raw.publishedAtMs === "number" ? raw.publishedAtMs : 0,
      };
    case "domainUpdated":
      if (typeof raw.domainHex !== "string" || typeof raw.controlHex !== "string") {
        return null;
      }
      return {
        kind: "domainUpdated",
        domainHex: raw.domainHex,
        controlHex: raw.controlHex,
        publishedAtMs: typeof raw.publishedAtMs === "number" ? raw.publishedAtMs : 0,
      };
    case "domainsChanged":
      if (typeof raw.parentDomainHex !== "string") {
        return null;
      }
      return {
        kind: "domainsChanged",
        parentDomainHex: raw.parentDomainHex,
        publishedAtMs: typeof raw.publishedAtMs === "number" ? raw.publishedAtMs : 0,
      };
    case "ephemeral":
      if (
        typeof raw.channel !== "string" ||
        (raw.class !== "Presence" && raw.class !== "EditDelta")
      ) {
        return null;
      }
      return {
        kind: "ephemeral",
        domainHex: typeof raw.domainHex === "string" ? raw.domainHex : "",
        channel: raw.channel,
        class: raw.class,
        path: typeof raw.path === "string" ? raw.path : null,
        objectHex: typeof raw.objectHex === "string" ? raw.objectHex : null,
        authorUserHex: typeof raw.authorUserHex === "string" ? raw.authorUserHex : "",
        authorDeviceHex: typeof raw.authorDeviceHex === "string" ? raw.authorDeviceHex : "",
        publishedAtMs: typeof raw.publishedAtMs === "number" ? raw.publishedAtMs : 0,
      };
    case "topic":
      if (typeof raw.topic !== "string") {
        return null;
      }
      return {
        kind: "topic",
        topic: raw.topic,
        senderAppId: typeof raw.senderAppId === "string" ? raw.senderAppId : "",
        senderPid: typeof raw.senderPid === "number" ? raw.senderPid : 0,
        spaceHex: typeof raw.spaceHex === "string" ? raw.spaceHex : "",
        publishedAtMs: typeof raw.publishedAtMs === "number" ? raw.publishedAtMs : 0,
        payload: raw.payload ?? null,
      };
    default:
      return null;
  }
}

function normalizeLaunchedProcess(raw: unknown): LaunchedProcess {
  if (!isPlainRecord(raw)) {
    throw new Error("invalid launched process payload");
  }
  const launchUrl =
    typeof raw.launchUrl === "string" && raw.launchUrl.length > 0
      ? raw.launchUrl
      : null;
  const attachNonce =
    typeof raw.attachNonce === "string" && raw.attachNonce.length > 0
      ? raw.attachNonce
      : null;
  if (launchUrl !== null && attachNonce !== null) {
    throw new Error("launched process cannot specify both launchUrl and attachNonce");
  }
  if (launchUrl === null && attachNonce === null) {
    throw new Error("launched process requires either launchUrl or attachNonce");
  }
  const { launchUrl: _l, attachNonce: _a, ...rest } = raw;
  const base = rest as unknown as LaunchedProcessBase;
  return {
    ...base,
    transport:
      launchUrl !== null
        ? { kind: "native", launchUrl }
        : { kind: "web", attachNonce: attachNonce! },
  };
}

function parseWmEvent(raw: unknown): WmEvent | null {
  if (!isPlainRecord(raw) || typeof raw.kind !== "string") return null;
  switch (raw.kind) {
    case "window-opened": {
      if (typeof raw.reusedExisting !== "boolean" || !isPlainRecord(raw.process)) {
        return null;
      }
      const target = isPlainRecord(raw.target)
        ? (raw.target as unknown as OpenTarget)
        : null;
      if (raw.reusedExisting) {
        if (typeof raw.process.pid !== "number") return null;
        return {
          kind: "window-opened",
          reusedExisting: true,
          process: {
            ...(raw.process as Partial<LaunchedProcessBase>),
            pid: raw.process.pid,
          },
          target,
        };
      }
      try {
        return {
          kind: "window-opened",
          reusedExisting: false,
          process: normalizeLaunchedProcess(raw.process),
          target,
        };
      } catch {
        return null;
      }
    }
    case "target-updated":
      if (typeof raw.pid !== "number" || !isPlainRecord(raw.target)) return null;
      return {
        kind: "target-updated",
        pid: raw.pid,
        target: raw.target as unknown as OpenTarget,
      };
    case "mounts-updated":
      if (typeof raw.pid !== "number" || !Array.isArray(raw.mounts)) return null;
      return {
        kind: "mounts-updated",
        pid: raw.pid,
        mounts: raw.mounts as VfsMountInfo[],
      };
    case "navigate-back":
      return { kind: "navigate-back" };
    default:
      return null;
  }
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
  const textEncoder = new TextEncoder();

  const nativeBoot =
    hostEnv?.nativeBoot ??
    (typeof __SPACEKERNEL_BOOT__ !== "undefined" ? __SPACEKERNEL_BOOT__ : undefined);
  const stageAttachNonce =
    hostEnv?.stageAttachNonce ??
    (typeof __SPACEKERNEL_STAGE_ATTACH_NONCE__ !== "undefined"
      ? __SPACEKERNEL_STAGE_ATTACH_NONCE__
      : undefined);

  class RuntimeSpaceKernelError extends Error {
    readonly code: SpaceKernelErrorCode;

    constructor(code: SpaceKernelErrorCode, message: string) {
      super(message);
      this.name = "SpaceKernelError";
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

  function normalizeLogEvent(raw: Record<string, unknown>): VfsLogEvent {
    const base = {
      subkeyOwnerHex: String(raw.subkeyOwnerHex ?? ""),
      subkeyNonceHex: String(raw.subkeyNonceHex ?? ""),
      subkeyIdHex: String(raw.subkeyIdHex ?? ""),
      authorUserHex: String(raw.authorUserHex ?? ""),
      storageEpoch: Number(raw.storageEpoch ?? 0),
      latestCausalHeight: Number(raw.latestCausalHeight ?? 0),
      latestRecordHex: String(raw.latestRecordHex ?? ""),
      activeRecordHexes: Array.isArray(raw.activeRecordHexes)
        ? raw.activeRecordHexes.map((x) => String(x))
        : [],
      hasConflict: Boolean(raw.hasConflict),
    };
    if (raw.redacted === true) {
      return { ...base, redacted: true };
    }
    return {
      ...base,
      redacted: false,
      body: toUint8Array(raw.body),
    };
  }

  function normalizeSafeRasterImage(raw: Record<string, unknown>): SafeRasterImage {
    const bytes = toUint8Array(raw.bytes);
    const creator =
      typeof raw.creatorUserHex === "string" && raw.creatorUserHex.trim().length > 0
        ? raw.creatorUserHex.trim()
        : null;
    return {
      bytes,
      mime: String(raw.mime ?? ""),
      digest: String(raw.digest ?? ""),
      width: Number(raw.width ?? 0),
      height: Number(raw.height ?? 0),
      sizeBytes: Number(raw.sizeBytes ?? bytes.byteLength),
      frames: Number(raw.frames ?? 1),
      animated: Boolean(raw.animated),
      creatorUserHex: creator,
    };
  }

  function buildProfilePatchParams(patch: ProfilePatch): Record<string, unknown> {
    const params: Record<string, unknown> = {};
    if (patch.displayName !== undefined) {
      if (patch.displayName === null) {
        params.clearDisplayName = true;
      } else {
        params.displayName = patch.displayName;
      }
    }
    if (patch.avatarBytes !== undefined) {
      if (patch.avatarBytes === null) {
        params.clearAvatar = true;
      } else {
        params.bytes = toUint8Array(patch.avatarBytes).slice();
      }
    }
    return params;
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

  function mergeEnv(base: AppEnv, patch?: Partial<AppEnv>): AppEnv {
    if (!patch) return { ...base };
    const pointer =
      patch.pointer === "coarse" || patch.pointer === "fine"
        ? patch.pointer
        : base.pointer;
    return { ...base, ...patch, pointer };
  }

  const defaultEnv: AppEnv = {
    locale: "en",
    isDark: false,
    pointer: "fine",
    spaceHex: "",
    spaceName: "",
    spaceRole: "Viewer",
    canWriteSpace: false,
  };

  let transport: RuntimeTransport = { kind: "uninitialized" };
  let sessionMeta: SessionMeta = {
    abiVersion: 1,
    mounts: [],
    capabilities: [],
    launchTarget: null,
    env: { ...defaultEnv },
    tokens: {},
  };
  let nextId = 1;
  const pending = new Map<
    number,
    { resolve: (v: unknown) => void; reject: (err: Error) => void; cleanup?: () => void }
  >();
  const envListeners = new Set<(meta: SessionMeta) => void>();
  const spaceChangeListeners = new Set<(ev: SpaceChangeEvent) => void>();
  const openTargetListeners = new Set<(target: OpenTarget) => void>();
  const packagesChangeListeners = new Set<(ev: PackagesChangeEvent) => void>();
  const wmEventListeners = new Set<(ev: WmEvent) => void>();
  const wmInstanceListeners = new Set<(ev: InstanceWmEvent) => void>();
  const compositorListeners = new Set<(ev: CompositorEvent) => void>();
  const spacesListeners = new Set<(spaces: SpaceStatusSummary[]) => void>();
  const beforeSuspendListeners = new Set<() => void | Promise<void>>();
  const suspendCancelledListeners = new Set<() => void>();
  const navBackListeners = new Set<() => void>();
  const mediaCaptureLevelListeners = new Set<(ev: MediaCaptureLevelEvent) => void>();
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
  const serviceEventListeners = new Map<
    string,
    Set<(ev: ServiceEvent<unknown>) => void>
  >();
  let readyResolve!: (meta: SessionMeta) => void;
  const readyPromise = new Promise<SessionMeta>((resolve) => {
    readyResolve = resolve;
  });

  function isSafeTokenKey(key: string): boolean {
    return typeof key === "string" && /^--ui-[a-z0-9-]+$/.test(key);
  }

  function isSafeTokenValue(val: unknown): val is string {
    return typeof val === "string" && val.length > 0 && !/[;{}<>]/.test(val);
  }

  function parseSurfaceIntPref(
    env: Partial<AppEnv> | undefined,
    key: string,
    min: number,
    max: number,
    fallback: number,
  ): number {
    const raw = env?.surfacePrefs?.[key];
    if (typeof raw !== "string") return fallback;
    const n = Number.parseInt(raw, 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
  }

  function tokensToCss(
    tokens: Record<string, string>,
    env?: Partial<AppEnv>,
  ): string {
    const lines: string[] = [];
    const isDark = env && typeof env.isDark === "boolean" ? env.isDark : false;
    lines.push(`color-scheme: ${isDark ? "dark" : "light"};`);
    lines.push("font-size: calc(16px * var(--ui-scale, 1));");
    const dockOpacityPct = parseSurfaceIntPref(env, "dockOpacityPct", 0, 100, 84);
    const dockBlurPx = parseSurfaceIntPref(env, "dockBlurPx", 0, 40, 20);
    const winOpacityPct = parseSurfaceIntPref(env, "windowOpacityPct", 20, 100, 100);
    const winBlurPx = parseSurfaceIntPref(env, "windowBlurPx", 0, 40, 20);
    const translucent = winOpacityPct < 100;
    const alphaBoostByKey: Record<string, number> = {
      "--ui-bg": 0,
      "--ui-surface": 0,
      "--ui-surface-low": 0,
      "--ui-surface-container": 0,
      "--ui-surface-high": 6,
      "--ui-surface-highest": 10,
      "--ui-surface-recessed": 0,
      "--ui-surface-elevated": 14,
      "--ui-surface-floating": 16,
    };
    if (tokens && typeof tokens === "object") {
      for (const key of Object.keys(tokens)) {
        const val = tokens[key];
        if (isSafeTokenKey(key) && isSafeTokenValue(val)) {
          if (translucent && key in alphaBoostByKey) {
            const pct = Math.min(100, winOpacityPct + alphaBoostByKey[key]!);
            lines.push(`${key}: color-mix(in srgb, ${val} ${pct}%, transparent);`);
          } else {
            lines.push(`${key}: ${val};`);
          }
        }
      }
    }
    lines.push(`--ui-dock-opacity: ${(dockOpacityPct / 100).toFixed(2)};`);
    lines.push(`--ui-dock-blur: ${dockBlurPx}px;`);
    lines.push(`--ui-window-opacity: ${(winOpacityPct / 100).toFixed(2)};`);
    lines.push(`--ui-window-blur: ${winBlurPx}px;`);
    return `:root {\n  ${lines.join("\n  ")}\n}`;
  }

  function applyDesignTokens(
    tokens: Record<string, string>,
    env: AppEnv,
  ): void {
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

  function currentEnvCopy(): AppEnv {
    return { ...sessionMeta.env };
  }

  function snapshotSessionMeta(): SessionMeta {
    return {
      ...sessionMeta,
      env: currentEnvCopy(),
      tokens: { ...sessionMeta.tokens },
      mounts: sessionMeta.mounts.slice(),
      capabilities: sessionMeta.capabilities.slice(),
    };
  }

  function notifyEnvListeners(): void {
    const metaCopy = snapshotSessionMeta();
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
      const nextMeta = isPlainRecord(msg.meta)
        ? (msg.meta as PartialSessionMeta)
        : {};
      if (nextMeta.env) {
        sessionMeta.env = mergeEnv(sessionMeta.env, nextMeta.env);
      }
      if (nextMeta.tokens) {
        sessionMeta.tokens = Object.assign({}, sessionMeta.tokens, nextMeta.tokens);
      }
      if (Array.isArray(nextMeta.mounts)) {
        sessionMeta.mounts = nextMeta.mounts;
      }
      applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
      notifyEnvListeners();
      return true;
    }
    if (msg.event === "space-changed") {
      notifySet(spaceChangeListeners, {
        event: "space-changed",
        seq: typeof msg.seq === "number" ? msg.seq : 0,
      });
      return true;
    }
    if (msg.event === "open-target") {
      const tgt = isPlainRecord(msg.target)
        ? (msg.target as unknown as OpenTarget)
        : null;
      sessionMeta.launchTarget = tgt;
      if (tgt) notifySet(openTargetListeners, tgt);
      return true;
    }
    if (msg.event === "packages-changed") {
      notifySet(packagesChangeListeners, {
        event: "packages-changed",
        seq: typeof msg.seq === "number" ? msg.seq : 0,
      });
      return true;
    }
    if (msg.event === "wm-event") {
      const ev = parseWmEvent(msg.payload ?? msg);
      if (ev) {
        notifySet(wmEventListeners, ev);
      }
      return true;
    }
    if (msg.event === "wm-instance-event") {
      const payload = isPlainRecord(msg.payload) ? msg.payload : msg;
      if (typeof payload.kind === "string") {
        notifySet(wmInstanceListeners, payload as unknown as InstanceWmEvent);
      }
      return true;
    }
    if (msg.event === "compositor-event") {
      const payload = isPlainRecord(msg.payload) ? msg.payload : msg;
      if (typeof payload.kind === "string") {
        notifySet(compositorListeners, payload as unknown as CompositorEvent);
      }
      return true;
    }
    if (msg.event === "spaces-changed") {
      const list = Array.isArray(msg.spaces)
        ? (msg.spaces as SpaceStatusSummary[])
        : [];
      notifySet(spacesListeners, list);
      return true;
    }
    if (msg.event === "lifecycle-before-suspend") {
      const suspendReqId =
        typeof msg.suspendReqId === "string" ? msg.suspendReqId : "";
      const tasks: Promise<void>[] = [];
      for (const fn of beforeSuspendListeners) {
        try {
          tasks.push(Promise.resolve(fn()).catch(() => {}));
        } catch {
          // Isolate listener errors.
        }
      }
      void Promise.all(tasks).finally(() => {
        if (suspendReqId) {
          call("lifecycle.ackSuspend", { suspendReqId }).catch(() => {});
        }
      });
      return true;
    }
    if (msg.event === "lifecycle-suspend-cancelled") {
      for (const fn of suspendCancelledListeners) {
        try {
          fn();
        } catch {
          // Isolate listener errors.
        }
      }
      return true;
    }
    if (msg.event === "nav-back") {
      for (const fn of navBackListeners) {
        try {
          fn();
        } catch {
          // Isolate listener errors.
        }
      }
      return true;
    }
    if (msg.event === "media-capture-level") {
      const elapsedMs = Number(msg.elapsedMs ?? 0);
      const level = Number(msg.level ?? 0);
      notifySet(mediaCaptureLevelListeners, {
        elapsedMs: Number.isFinite(elapsedMs) ? Math.max(0, elapsedMs) : 0,
        level: Number.isFinite(level) ? Math.max(0, Math.min(1, level)) : 0,
      });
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
        const code = normalizeErrorCode(msg.errorCode, "NetworkError");
        const message = String(msg.errorMessage ?? "http stream failed");
        entry.reject(new RuntimeSpaceKernelError(code, message));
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
      const rawData = isPlainRecord(msg.data) ? msg.data : {};
      const parsedData: unknown =
        serviceId === "sys.pubsub@1"
          ? parsePubsubWatchEvent(rawData)
          : rawData;
      if (serviceId === "sys.pubsub@1" && parsedData === null) {
        return true;
      }
      const payload =
        msg.payload !== undefined
          ? toUint8Array(msg.payload)
          : msg.payloadBase64 !== undefined
            ? toUint8Array(msg.payloadBase64)
            : new Uint8Array(0);
      const ev: ServiceEvent<unknown> = {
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
        raw: parsedData,
      };
      notifySet(listeners, ev);
      return true;
    }
    return false;
  }

  function finalizeSessionInit(meta: PartialSessionMeta): void {
    const nextEnv = mergeEnv(defaultEnv, meta.env);
    const nextTokens = meta.tokens ? { ...meta.tokens } : {};
    const nextMounts = Array.isArray(meta.mounts) ? meta.mounts : [];
    const nextCaps = Array.isArray(meta.capabilities) ? meta.capabilities : [];
    sessionMeta = {
      ...meta,
      abiVersion: 1,
      env: nextEnv,
      tokens: nextTokens,
      mounts: nextMounts,
      capabilities: nextCaps,
      launchTarget: meta.launchTarget ?? null,
    };
    applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
    readyResolve(snapshotSessionMeta());
    notifyEnvListeners();
    if (sessionMeta.launchTarget) {
      notifySet(openTargetListeners, sessionMeta.launchTarget);
    }
  }

  // ---- Transport 1: Native Per-Process Loopback HTTP/WS Direct Binary RPC ----
  let wsReconnectDelayMs = 250;

  function connectNativeEvents(boot: NativeBootConfig): void {
    if (transport.kind !== "native" || transport.disposed) return;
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
    transport.ws = ws;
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
        const msg: unknown = JSON.parse(ev.data);
        if (isPlainRecord(msg)) {
          handleHostEvent(msg);
        }
      } catch {
        // Ignore malformed event payloads.
      }
    };
    ws.onclose = () => {
      if (transport.kind !== "native") return;
      if (transport.ws === ws) transport.ws = null;
      if (transport.disposed) return;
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
      throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
    }
    const fetchFn = hostEnv?.fetchImpl ?? fetch;
    const mergedParams = Object.assign({}, params || {});
    const binaryPart = extractRequestBinaryParam(mergedParams);
    const headers: Record<string, string> = {
      "X-SpaceKernel-Token": boot.rpcToken,
    };
    let body: BodyInit;
    if (binaryPart) {
      headers["Content-Type"] = SPACEKERNEL_FRAME_MIME;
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
        throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
      }
      throw new RuntimeSpaceKernelError(
        "NetworkError",
        err instanceof Error ? err.message : String(err),
      );
    }

    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    if (!response.ok) {
      if (response.status === 403) {
        throw new RuntimeSpaceKernelError("PermissionDenied", "permission denied");
      }
      throw new RuntimeSpaceKernelError(
        "Internal",
        `rpc http error: ${response.status}`,
      );
    }

    if (contentType.startsWith(SPACEKERNEL_FRAME_MIME)) {
      const buf = await response.arrayBuffer();
      const { header, payload } = decodeBinaryRpcFrame(buf);
      if (header.ok !== true) {
        const rawCode = normalizeErrorCode(header.errorCode, "Internal");
        const errMsg = String(header.errorMessage ?? header.error ?? "rpc error");
        throw new RuntimeSpaceKernelError(rawCode, errMsg);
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
      const baseResult = isPlainRecord(header.result)
        ? Object.assign({}, header.result)
        : {};
      baseResult[binaryKey] = payload;
      return baseResult as unknown as T;
    }

    const json: unknown = await response.json();
    if (!isPlainRecord(json)) {
      throw new RuntimeSpaceKernelError("Internal", "malformed rpc response");
    }
    if (json.ok === true) {
      return json.result as T;
    }
    const rawCode = normalizeErrorCode(json.errorCode, "Internal");
    const errMsg = String(json.errorMessage ?? json.error ?? "rpc error");
    throw new RuntimeSpaceKernelError(rawCode, errMsg);
  }

  // ---- Transport 2: Web MessagePort (Direct to window.top or parent) ----
  function wirePort(port: MessagePort): void {
    port.onmessage = (ev: MessageEvent) => {
      if (!isPlainRecord(ev.data)) return;
      const msg = ev.data;
      if (handleHostEvent(msg)) {
        return;
      }
      if (typeof msg.id !== "number") return;
      const waiter = pending.get(msg.id);
      if (!waiter) return;
      pending.delete(msg.id);
      waiter.cleanup?.();
      if (msg.ok === true) {
        waiter.resolve(msg.result);
      } else {
        const rawCode = normalizeErrorCode(msg.errorCode, "Internal");
        const errMsg = String(msg.errorMessage ?? msg.error ?? "rpc error");
        waiter.reject(new RuntimeSpaceKernelError(rawCode, errMsg));
      }
    };
    if (typeof port.start === "function") port.start();
  }

  function attachPort(port: MessagePort, meta: PartialSessionMeta): void {
    if (transport.kind !== "uninitialized") return;
    transport = { kind: "port", port };
    wirePort(port);
    const notifySurfaceInteracted = (ev: Event): void => {
      if (!ev.isTrusted || transport.kind !== "port") return;
      try {
        transport.port.postMessage({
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
    finalizeSessionInit(meta);
  }

  if (nativeBoot) {
    transport = { kind: "native", boot: nativeBoot, ws: null, disposed: false };
    try {
      win.history?.replaceState(null, "", "/");
    } catch {
      // Ignore environments without history.replaceState.
    }
    win.addEventListener(
      "pagehide",
      () => {
        if (transport.kind !== "native") return;
        transport.disposed = true;
        try {
          transport.ws?.close();
        } catch {
          // Ignore close errors on unload.
        }
      },
      { once: true },
    );
    finalizeSessionInit(nativeBoot.meta || {});
    connectNativeEvents(nativeBoot);
  } else if (stageAttachNonce) {
    const chFactory =
      hostEnv?.messageChannelFactory ?? (() => new MessageChannel());
    const ch = chFactory();
    ch.port1.onmessage = (ev: MessageEvent) => {
      if (transport.kind !== "uninitialized") return;
      const data = isPlainRecord(ev.data) ? ev.data : {};
      if (data.type === "spacekernel:init") {
        attachPort(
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
      if (transport.kind !== "uninitialized") return;
      const data = isPlainRecord(ev.data) ? ev.data : {};
      if (
        (data.type === "spacekernel:init" || data.type === "spacekernel:desktop-init") &&
        ev.ports &&
        ev.ports[0]
      ) {
        win.removeEventListener("message", onInitMessage);
        attachPort(
          ev.ports[0],
          isPlainRecord(data.meta) ? (data.meta as PartialSessionMeta) : {},
        );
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
    const signal = opts?.signal;
    if (signal?.aborted) {
      throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
    }
    await readyPromise;
    if (signal?.aborted) {
      throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
    }
    if (transport.kind === "native") {
      return callNative<T>(transport.boot, method, params, extra, opts);
    }
    if (transport.kind !== "port") {
      throw new RuntimeSpaceKernelError("SessionInvalidated", "host transport is not attached");
    }
    const activePort = transport.port;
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
          reject(new RuntimeSpaceKernelError("Cancelled", "operation cancelled"));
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
        activePort.postMessage(payload, transferables);
      } else {
        activePort.postMessage(payload);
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
      throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
    }
    const fetchFn = hostEnv?.fetchImpl ?? fetch;
    const proxyUrl = boot.httpProxyUrl || "/_spacekernel/http/proxy";
    let response: Response;
    try {
      response = await fetchFn(proxyUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-SpaceKernel-Token": boot.rpcToken,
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
        throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
      }
      throw new RuntimeSpaceKernelError(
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
          throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
        }
        throw new RuntimeSpaceKernelError(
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
      throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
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
          reject(new RuntimeSpaceKernelError("Cancelled", "operation cancelled"));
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
    await readyPromise;
    if (transport.kind === "native") {
      return streamHttpNative(transport.boot, req, onChunk, opts);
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

  async function connectImpl(
    serviceId: "sys.domains@1",
    versionRange?: string,
    opts?: CallOptions,
  ): Promise<DomainsServiceConnection>;
  async function connectImpl(
    serviceId: "sys.pubsub@1",
    versionRange?: string,
    opts?: CallOptions,
  ): Promise<PubsubServiceConnection>;
  async function connectImpl(
    serviceId: string,
    versionRange?: string,
    opts?: CallOptions,
  ): Promise<SpaceKernelServiceConnection>;
  async function connectImpl(
    serviceId: string,
    versionRange?: string,
    opts?: CallOptions,
  ): Promise<
    SpaceKernelServiceConnection | DomainsServiceConnection | PubsubServiceConnection
  > {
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
      onEvent: (fn: (ev: ServiceEvent<unknown>) => void) => {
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
    } as SpaceKernelServiceConnection;
  }

  const api: SpaceKernelApi = {
    abiVersion: 1,
    ready: () => readyPromise,
    info: snapshotSessionMeta,
    env: currentEnvCopy,
    tokens: () => Object.assign({}, sessionMeta.tokens),
    capabilities: () => sessionMeta.capabilities.slice(),
    tokensToCss,
    onEnvChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      envListeners.add(fn);
      if (transport.kind !== "uninitialized") {
        try {
          fn(snapshotSessionMeta());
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
      if (transport.kind !== "uninitialized" && sessionMeta.launchTarget) {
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
    connect: connectImpl,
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
      mounts: async (opts) => {
        const list = await call<VfsMountInfo[]>("vfs.mounts", {}, undefined, opts);
        if (Array.isArray(list)) {
          sessionMeta.mounts = list;
        }
        return list;
      },
      history: (path, opts) => call("vfs.history", { path }, undefined, opts),
      createLog: (path, opts) =>
        call(
          "vfs.createLog",
          opts?.flags !== undefined ? { path, flags: opts.flags } : { path },
          undefined,
          opts,
        ),
      appendLog: async (path, content, opts) => {
        const res = await call<Record<string, unknown>>(
          "vfs.appendLog",
          { path, bytes: normalizeContentBytes(content) },
          undefined,
          opts,
        );
        return normalizeLogEvent(res);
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
          events: Array<Record<string, unknown>>;
          nextCursor?: string | null;
        }>("vfs.readLog", params, undefined, opts);
        return {
          events: (res.events || []).map((ev) => normalizeLogEvent(ev)),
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
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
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
      setHostAsset: (slot, path, opts) =>
        call("sys.setHostAsset", { slot, path }, undefined, opts),
      launchTarget: () => sessionMeta.launchTarget,
    },
    pkg: {
      listInstalled: (opts?: ListInstalledOptions) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call("pkg.listInstalled", rest, undefined, callOpts);
      },
      inspectSource: (sourcePath, opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call(
          "pkg.inspectSource",
          Object.assign({ sourcePath }, rest),
          undefined,
          callOpts,
        );
      },
      installFromSource: (sourcePath, opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call(
          "pkg.installFromSource",
          Object.assign({ sourcePath }, rest),
          undefined,
          callOpts,
        );
      },
      updateIfNotExpanded: (sourcePath, opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call(
          "pkg.updateIfNotExpanded",
          Object.assign({ sourcePath }, rest),
          undefined,
          callOpts,
        );
      },
      uninstall: (appId, opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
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
      kill: (pid, opts) => call("proc.kill", { pid }, undefined, opts),
    },
    wm: {
      snapshot: (opts) => call<SessionSnapshot>("wm.snapshot", {}, undefined, opts),
      launch: (opts: WmLaunchOptions) => {
        const { rest, callOpts } = stripCallOptions(
          opts as unknown as Record<string, unknown>,
        );
        return call<WmLaunchResult>("wm.launch", rest, undefined, callOpts);
      },
      close: (instanceId: InstanceId, opts) =>
        call<void>("wm.close", { instanceId }, undefined, opts),
      resume: (instanceId: InstanceId, opts) =>
        call<InstanceRecord>("wm.resume", { instanceId }, undefined, opts),
      subscribe: (fn) => {
        if (typeof fn !== "function") return () => {};
        wmInstanceListeners.add(fn);
        return () => wmInstanceListeners.delete(fn);
      },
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
      onWindowEvent: (fn) => {
        if (typeof fn !== "function") return () => {};
        wmEventListeners.add(fn);
        return () => wmEventListeners.delete(fn);
      },
    },
    compositor: {
      getViewport: (opts) =>
        call<CompositorViewportInfo>("compositor.getViewport", {}, undefined, opts),
      commitFrame: (frame: CompositorFrameCommit, opts) =>
        call<CompositorFrameAck>(
          "compositor.commitFrame",
          frame as unknown as Record<string, unknown>,
          undefined,
          opts,
        ),
      registerGlobalShortcuts: (shortcuts: GlobalShortcutSpec[], opts) =>
        call<void>("compositor.registerGlobalShortcuts", { shortcuts }, undefined, opts),
      setCanHandleBack: (canHandle: boolean, opts) =>
        call<void>("compositor.setCanHandleBack", { canHandle }, undefined, opts),
      subscribe: (fn) => {
        if (typeof fn !== "function") return () => {};
        compositorListeners.add(fn);
        return () => compositorListeners.delete(fn);
      },
    },
    spaces: {
      list: (opts) => call<SpaceStatusSummary[]>("spaces.list", {}, undefined, opts),
      subscribe: (fn) => {
        if (typeof fn !== "function") return () => {};
        spacesListeners.add(fn);
        return () => spacesListeners.delete(fn);
      },
    },
    lifecycle: {
      setSuspendable: (suspendable: boolean, opts) =>
        call<void>("lifecycle.setSuspendable", { suspendable }, undefined, opts),
      onBeforeSuspend: (fn) => {
        if (typeof fn !== "function") return () => {};
        beforeSuspendListeners.add(fn);
        return () => beforeSuspendListeners.delete(fn);
      },
      onSuspendCancelled: (fn) => {
        if (typeof fn !== "function") return () => {};
        suspendCancelledListeners.add(fn);
        return () => suspendCancelledListeners.delete(fn);
      },
    },
    nav: {
      setCanGoBack: (canGoBack: boolean, opts) =>
        call<void>("nav.setCanGoBack", { canGoBack }, undefined, opts),
      onBack: (fn) => {
        if (typeof fn !== "function") return () => {};
        navBackListeners.add(fn);
        return () => navBackListeners.delete(fn);
      },
    },
    window: {
      setMeta: (meta: WindowMeta, opts) => {
        const payload: Record<string, unknown> = {};
        if (meta.title !== undefined) payload.title = meta.title;
        if (meta.subtitle !== undefined) payload.subtitle = meta.subtitle;
        if (meta.dirty !== undefined) payload.dirty = Boolean(meta.dirty);
        return call<void>("window.setMeta", payload, undefined, opts);
      },
    },
    host: {
      openSecurityAction: (action: HostSecurityAction, opts) =>
        call<void>(
          "host.openSecurityAction",
          opts?.spaceHex ? { action, spaceHex: opts.spaceHex } : { action },
          undefined,
          opts,
        ),
      getPreferences: (opts) => call("host.getPreferences", {}, undefined, opts),
      getNodeStatus: (opts) =>
        call(
          "host.getNodeStatus",
          opts?.refreshDevices ? { refreshDevices: true } : {},
          undefined,
          opts,
        ),
      getStorageOverview: (opts) =>
        call("host.getStorageOverview", {}, undefined, opts),
      setStorageQuota: (quotaBytes, opts) =>
        call("host.setStorageQuota", { quotaBytes }, undefined, opts),
      reclaimStorage: (opts) =>
        call("host.reclaimStorage", {}, undefined, opts),
      updatePreferences: (patch, opts) =>
        call(
          "host.updatePreferences",
          {
            ...(patch.themeMode !== undefined ? { themeMode: patch.themeMode } : {}),
            ...(patch.locale !== undefined ? { locale: patch.locale } : {}),
            ...(patch.uiScaleMode !== undefined ? { uiScaleMode: patch.uiScaleMode } : {}),
            ...(patch.uiScalePct !== undefined ? { uiScalePct: patch.uiScalePct } : {}),
            ...(patch.surfacePrefs !== undefined
              ? { surfacePrefs: patch.surfacePrefs }
              : {}),
          },
          undefined,
          opts,
        ),
      getAssetMeta: (slot, opts) =>
        call("host.getAssetMeta", { slot }, undefined, opts),
      readAssetRange: async (slot, offset, len, opts) => {
        const res = await call<Record<string, unknown>>(
          "host.readAssetRange",
          { slot, offset, len },
          undefined,
          opts,
        );
        return {
          data: toUint8Array(res.data),
          totalSize: Number(res.totalSize ?? 0),
          eof: Boolean(res.eof),
        };
      },
      setAssetBytes: (slot, fileName, bytes, opts) =>
        call(
          "host.setAssetBytes",
          { slot, fileName, bytes: toUint8Array(bytes).slice() },
          undefined,
          opts,
        ),
      clearAsset: (slot, opts) =>
        call<void>("host.clearAsset", { slot }, undefined, opts),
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
      ptyOpen: async (opts): Promise<ShellPtyOpenResult> => {
        const res = await call<Record<string, unknown>>(
          "shell.ptyOpen",
          {
            initialCwd: opts?.initialCwd ?? null,
            rows: opts?.rows ?? 24,
            cols: opts?.cols ?? 80,
          },
          undefined,
          opts,
        );
        const ptyId = Number(res.ptyId);
        const output = toUint8Array(res.output);
        if (res.status === "Exited") {
          return {
            ptyId,
            status: "Exited",
            exitCode: typeof res.exitCode === "number" ? res.exitCode : 0,
            output,
          };
        }
        return { ptyId, status: "Idle", output };
      },
      ptyWrite: async (ptyId, input, opts): Promise<ShellPtyPollResult> => {
        const res = await call<Record<string, unknown>>(
          "shell.ptyWrite",
          { ptyId, input: toUint8Array(input) },
          undefined,
          opts,
        );
        const output = toUint8Array(res.output);
        if (res.status === "Exited") {
          return {
            status: "Exited",
            exitCode: typeof res.exitCode === "number" ? res.exitCode : 0,
            output,
          };
        }
        return { status: "Idle", output };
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
    media: {
      startAudioCapture: async (opts) => {
        const res = await call<Record<string, unknown>>(
          "media.startAudioCapture",
          {},
          undefined,
          opts,
        );
        return {
          sampleRate: Number(res?.sampleRate ?? 16000) || 16000,
        };
      },
      stopAudioCapture: async (opts): Promise<CapturedAudioResult | null> => {
        const res = await call<Record<string, unknown> | null>(
          "media.stopAudioCapture",
          {},
          undefined,
          opts,
        );
        if (!res || typeof res !== "object") return null;
        return {
          name: String(res.name ?? "voice.wav"),
          mime: String(res.mime ?? "audio/wav"),
          sampleRate: Number(res.sampleRate ?? 16000) || 16000,
          durationMs: Math.max(0, Number(res.durationMs ?? 0) || 0),
          bytes: toUint8Array(res.bytes),
        };
      },
      cancelAudioCapture: (opts) =>
        call<void>("media.cancelAudioCapture", {}, undefined, opts),
      onAudioCaptureLevel: (fn) => {
        if (typeof fn !== "function") return () => {};
        mediaCaptureLevelListeners.add(fn);
        return () => mediaCaptureLevelListeners.delete(fn);
      },
      sanitizeRaster: async (bytes, bounds, opts) => {
        const params: Record<string, unknown> = {
          bytes: toUint8Array(bytes).slice(),
        };
        if (bounds !== undefined) {
          params.bounds = bounds;
        }
        const res = await call<Record<string, unknown>>(
          "media.sanitizeRaster",
          params,
          undefined,
          opts,
        );
        return normalizeSafeRasterImage(res);
      },
      readSafeImage: async (path, bounds, opts) => {
        const params: Record<string, unknown> = { path };
        if (bounds !== undefined) {
          params.bounds = bounds;
        }
        const res = await call<Record<string, unknown>>(
          "media.readSafeImage",
          params,
          undefined,
          opts,
        );
        return normalizeSafeRasterImage(res);
      },
    },
    members: {
      list: (opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.list", rest, undefined, callOpts);
      },
      getSelfProfile: (opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.getSelfProfile", rest, undefined, callOpts);
      },
      setSelfProfile: (patch, opts) =>
        call("members.setSelfProfile", buildProfilePatchParams(patch), undefined, opts),
      setSpaceProfile: (patch, opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call(
          "members.setSpaceProfile",
          { ...rest, ...buildProfilePatchParams(patch) },
          undefined,
          callOpts,
        );
      },
      setAlias: (targetUserHex, alias, opts) =>
        call("members.setAlias", { targetUserHex, alias }, undefined, opts),
      createInvite: (opts) => {
        const { rest, callOpts } = stripCallOptions(
          opts as unknown as Record<string, unknown>,
        );
        return call("members.createInvite", rest, undefined, callOpts);
      },
      listGrants: (opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.listGrants", rest, undefined, callOpts);
      },
      revokeGrant: (grantIdHex, opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.revokeGrant", { grantIdHex, ...rest }, undefined, callOpts);
      },
      setRole: (userHex, role, opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.setRole", { userHex, role, ...rest }, undefined, callOpts);
      },
      removeMember: (userHex, opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.removeMember", { userHex, ...rest }, undefined, callOpts);
      },
      transferOwnership: (newOwnerHex, opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call(
          "members.transferOwnership",
          { newOwnerHex, ...rest },
          undefined,
          callOpts,
        );
      },
    },
  };

  g.spacekernel = api;
  return api;
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  installSpaceKernelRuntime();
}
