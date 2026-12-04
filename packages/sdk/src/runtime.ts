import type {
  AppEnv,
  CallOptions,
  CapturedAudioResult,
  CompositorEvent,
  CompositorFrameAck,
  CompositorFrameCommit,
  CompositorViewportInfo,
  DevMountsDoc,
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
  MemberInfo,
  SpaceKernelApi,
  SpaceKernelErrorCode,
  SpaceKernelServiceConnection,
  OpenTarget,
  PackageSummary,
  PackagesChangeEvent,
  PartialSessionMeta,
  PermissionResult,
  PermissionTarget,
  PickedHandle,
  PortalPickOptions,
  PubsubEphemeralEvent,
  PubsubServiceConnection,
  SafeRasterImage,
  ServiceEvent,
  SessionMeta,
  SessionSnapshot,
  SetPermissionByHostRequest,
  ShellPtyOpenResult,
  ShellPtyPollResult,
  SpaceStatusSummary,
  SrvCallChunk,
  SrvCallOptions,
  SrvCallRequest,
  SrvCallResult,
  SrvCallStream,
  SrvCallerIdentity,
  SrvConnectTarget,
  SrvConnection,
  SrvConnectionContext,
  SrvHandlerReply,
  SrvInstanceInfo,
  SrvMountedHandle,
  SrvServeHandler,
  StreamEvent,
  StreamServiceConnection,
  SubjectPermissions,
  SysPackagesDoc,
  SysSpacesDoc,
  FsBeginWriteOptions,
  FsCopyStreamOptions,
  FsCopyStreamResult,
  FsLogEvent,
  FsLogMutationOp,
  FsMountInfo,
  FsReadChunk,
  FsWatchEvent,
  FsWatchOptions,
  FsWriteChunkAck,
  FsWriteSession,
  WindowMeta,
  WmEvent,
  WmLaunchOptions,
  WmLaunchResult,
} from "./types.ts";
import { collectTransferables } from "./transferables.ts";
import {
  CONTRACT_MEMBERS_DIRECTORY,
  readSelfProfileFromFs,
  resolveSpaceMembersFromFs,
  setSelfProfileFs,
  setSpaceMemberProfileFs,
} from "./memberProfiles.ts";
import {
  readSpaceMetaFromFs,
  resolveSpaceDisplayName,
  spaceInfoPath,
} from "./spaceMeta.ts";

export const SPACEKERNEL_FRAME_MIME = "application/x-spacekernel-frame";

const VALID_ERROR_CODES: ReadonlySet<SpaceKernelErrorCode> = new Set<SpaceKernelErrorCode>([
  "InvalidInput",
  "NotFound",
  "AlreadyExists",
  "DuplicateAccount",
  "PermissionDenied",
  "PermissionPromptRequired",
  "ResourceExhausted",
  "Timeout",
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
  binaryType?: string;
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

function parsePubsubEphemeralEvent(raw: Record<string, unknown>): PubsubEphemeralEvent | null {
  if (
    raw.kind !== "ephemeral" ||
    typeof raw.subId !== "string" ||
    typeof raw.path !== "string" ||
    typeof raw.channel !== "string" ||
    (raw.mode !== "read" && raw.mode !== "write")
  ) {
    return null;
  }
  return {
    kind: "ephemeral",
    subId: raw.subId,
    path: raw.path,
    channel: raw.channel,
    mode: raw.mode,
    authorUserHex: typeof raw.authorUserHex === "string" ? raw.authorUserHex : "",
    authorDeviceHex: typeof raw.authorDeviceHex === "string" ? raw.authorDeviceHex : "",
    publishedAtMs: typeof raw.publishedAtMs === "number" ? raw.publishedAtMs : 0,
  };
}

function parseStreamEvent(raw: Record<string, unknown>): StreamEvent | null {
  switch (raw.kind) {
    case "stream.incoming":
      if (
        typeof raw.listenerId !== "string" ||
        typeof raw.streamId !== "string" ||
        typeof raw.path !== "string" ||
        typeof raw.channel !== "string" ||
        (raw.mode !== "read" && raw.mode !== "write")
      ) {
        return null;
      }
      return {
        kind: "stream.incoming",
        listenerId: raw.listenerId,
        streamId: raw.streamId,
        path: raw.path,
        channel: raw.channel,
        mode: raw.mode,
        peerUserHex: typeof raw.peerUserHex === "string" ? raw.peerUserHex : "",
        peerDeviceHex: typeof raw.peerDeviceHex === "string" ? raw.peerDeviceHex : "",
        peerEndpointHex: typeof raw.peerEndpointHex === "string" ? raw.peerEndpointHex : "",
      };
    case "stream.data":
      if (typeof raw.streamId !== "string") {
        return null;
      }
      return {
        kind: "stream.data",
        streamId: raw.streamId,
      };
    case "stream.closed":
      if (typeof raw.streamId !== "string") {
        return null;
      }
      return {
        kind: "stream.closed",
        streamId: raw.streamId,
        reason: typeof raw.reason === "string" ? raw.reason : "closed",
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
        mounts: raw.mounts as FsMountInfo[],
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

  function normalizeLogEvent(raw: Record<string, unknown>): FsLogEvent {
    const base = {
      subkeyOwnerHex: String(raw.subkeyOwnerHex ?? ""),
      subkeyNonceHex: String(raw.subkeyNonceHex ?? ""),
      subkeyIdHex: String(raw.subkeyIdHex ?? ""),
      authorUserHex: String(raw.authorUserHex ?? ""),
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
    personalSpaceHex: "",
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
  const fsWatchListeners = new Map<string, { path: string; fn: (ev: FsWatchEvent) => void }>();
  const openTargetListeners = new Set<(target: OpenTarget) => void>();
  const packagesChangeListeners = new Set<(ev: PackagesChangeEvent) => void>();
  let packagesWatchStop: (() => Promise<void>) | null = null;
  let packagesWatchStarting = false;
  let packagesChangeSeq = 0;
  const wmEventListeners = new Set<(ev: WmEvent) => void>();
  const wmInstanceListeners = new Set<(ev: InstanceWmEvent) => void>();
  const compositorListeners = new Set<(ev: CompositorEvent) => void>();
  const spacesListeners = new Set<(spaces: SpaceStatusSummary[]) => void>();
  let spacesSysWatchStop: (() => Promise<void>) | null = null;
  let spacesWatchStarting = false;
  let spacesRefreshInFlight = false;
  let spacesRefreshQueued = false;
  const spacesMetaWatchStops = new Map<string, () => Promise<void>>();
  const spacesMetaWatchPending = new Set<string>();
  let desiredSpacesMetaHexes = new Set<string>();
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
  interface ActiveSrvClientStream {
    connectionId: string;
    callId: string;
    pushChunk: (chunk: SrvCallChunk) => void;
    resolveReply: (reply: SrvCallResult) => void;
    rejectError: (err: Error) => void;
    cleanup: () => void;
  }
  const activeSrvClientStreams = new Map<string, ActiveSrvClientStream>();
  const earlySrvClientFrames = new Map<
    string,
    Array<{ kind: string; rawData: Record<string, unknown>; payload: Uint8Array }>
  >();
  const srvServeHandlers = new Map<string, SrvServeHandler>();
  const srvServerContexts = new Map<string, SrvConnectionContext>();
  const srvServerCallAborts = new Map<string, AbortController>();
  const srvPendingAckByConn = new Map<string, { frames: number; bytes: number }>();

  function scheduleSrvAck(connectionId: string, byteCount: number): void {
    const cur = srvPendingAckByConn.get(connectionId) ?? { frames: 0, bytes: 0 };
    cur.frames += 1;
    cur.bytes += byteCount;
    if (cur.frames >= 16 || cur.bytes >= 256 * 1024) {
      srvPendingAckByConn.delete(connectionId);
      void call("srv.ack", {
        connectionId,
        frameCount: cur.frames,
        byteCount: cur.bytes,
      }).catch(() => {});
    } else {
      srvPendingAckByConn.set(connectionId, cur);
    }
  }

  function normalizeSrvCaller(raw: unknown): SrvCallerIdentity {
    const m = isPlainRecord(raw) ? raw : {};
    return {
      pid: typeof m.pid === "number" ? m.pid : 0,
      appId: typeof m.appId === "string" ? m.appId : "",
      sourceSpaceHex:
        typeof m.sourceSpaceHex === "string" ? m.sourceSpaceHex : null,
      packageRefKey: typeof m.packageRefKey === "string" ? m.packageRefKey : "",
      unitId: typeof m.unitId === "string" ? m.unitId : "",
      instanceId: typeof m.instanceId === "string" ? m.instanceId : null,
    };
  }

  function normalizeSrvMountedHandles(raw: unknown): SrvMountedHandle[] {
    if (!Array.isArray(raw)) return [];
    const out: SrvMountedHandle[] = [];
    for (const item of raw) {
      if (!isPlainRecord(item)) continue;
      const handleId = typeof item.handleId === "string" ? item.handleId : "";
      const path = typeof item.path === "string" ? item.path : "";
      if (!handleId || !path) continue;
      out.push({
        handleId,
        path,
        displayName:
          typeof item.displayName === "string" ? item.displayName : "",
        kind: item.kind === "directory" ? "directory" : "file",
        writable: item.writable === true,
        scope:
          item.scope === "connection"
            ? "connection"
            : item.scope === "call"
              ? "call"
              : undefined,
      });
    }
    return out;
  }

  function normalizeHandlerReply(val: unknown): SrvHandlerReply {
    if (val === undefined || val === null) {
      return { data: null };
    }
    if (
      isPlainRecord(val) &&
      ("data" in val || "bytes" in val || "handles" in val)
    ) {
      const reply: SrvHandlerReply = {};
      if ("data" in val) reply.data = val.data;
      if (val.bytes !== undefined) reply.bytes = toUint8Array(val.bytes);
      if (Array.isArray(val.handles)) {
        reply.handles = val.handles as SrvHandlerReply["handles"];
      }
      return reply;
    }
    return { data: val };
  }

  function applySrvClientFrame(
    entry: ActiveSrvClientStream,
    kind: string,
    rawData: Record<string, unknown>,
    payload: Uint8Array,
  ): void {
    const key = `${entry.connectionId}:${entry.callId}`;
    if (kind === "srv.chunk") {
      entry.pushChunk({
        data: rawData.data,
        bytes: payload.byteLength > 0 ? payload : undefined,
      });
      return;
    }
    if (kind === "srv.reply") {
      activeSrvClientStreams.delete(key);
      entry.cleanup();
      entry.resolveReply({
        data: rawData.data,
        bytes: payload.byteLength > 0 ? payload : undefined,
        handles: normalizeSrvMountedHandles(rawData.handles),
      });
      return;
    }
    if (kind === "srv.error") {
      activeSrvClientStreams.delete(key);
      entry.cleanup();
      const code = normalizeErrorCode(rawData.errorCode, "Internal");
      const message =
        typeof rawData.message === "string" ? rawData.message : "service error";
      entry.rejectError(new RuntimeSpaceKernelError(code, message));
    }
  }

  function makeServerConnectionContext(
    connectionId: string,
    contract: string,
    caller: SrvCallerIdentity,
  ): SrvConnectionContext {
    return {
      connectionId,
      contract,
      caller,
      emit: (event: string, data?: unknown, bytes?: Uint8Array) => {
        const params: Record<string, unknown> = {
          connectionId,
          event,
          data: data === undefined ? null : data,
        };
        if (bytes !== undefined) params.bytes = toUint8Array(bytes);
        return call<void>("srv.emit", params);
      },
    };
  }

  async function runServerCall(
    handler: SrvServeHandler,
    ctx: SrvConnectionContext,
    callId: string,
    method: string,
    params: Record<string, unknown>,
    handles: SrvMountedHandle[],
    callDepth: number,
    bytes: Uint8Array,
  ): Promise<void> {
    const abortKey = `${ctx.connectionId}:${callId}`;
    const ac = new AbortController();
    srvServerCallAborts.set(abortKey, ac);
    const req: SrvCallRequest = {
      ...ctx,
      callId,
      method,
      params,
      bytes: bytes.byteLength > 0 ? bytes : undefined,
      handles,
      callDepth,
      signal: ac.signal,
    };
    try {
      const returned = handler.onCall(req);
      if (
        returned !== null &&
        typeof returned === "object" &&
        Symbol.asyncIterator in returned &&
        typeof (returned as { [Symbol.asyncIterator]?: unknown })[
          Symbol.asyncIterator
        ] === "function"
      ) {
        const iter = (
          returned as AsyncGenerator<SrvCallChunk, SrvHandlerReply | void, unknown>
        )[Symbol.asyncIterator]();
        let finalReply: SrvHandlerReply = { data: null };
        while (true) {
          if (ac.signal.aborted) {
            try {
              await iter.return?.(undefined);
            } catch {
              // Ignore iterator cleanup error on cancel.
            }
            return;
          }
          const step = await iter.next();
          if (ac.signal.aborted) return;
          if (step.done) {
            finalReply = normalizeHandlerReply(step.value);
            break;
          }
          const chunk = isPlainRecord(step.value)
            ? (step.value as SrvCallChunk)
            : { data: step.value };
          const chunkParams: Record<string, unknown> = {
            connectionId: ctx.connectionId,
            callId,
            data: chunk.data === undefined ? null : chunk.data,
          };
          if (chunk.bytes !== undefined) {
            chunkParams.bytes = toUint8Array(chunk.bytes);
          }
          await call<void>("srv.callChunk", chunkParams);
        }
        if (ac.signal.aborted) return;
        const replyParams: Record<string, unknown> = {
          connectionId: ctx.connectionId,
          callId,
          data: finalReply.data === undefined ? null : finalReply.data,
        };
        if (finalReply.bytes !== undefined) {
          replyParams.bytes = toUint8Array(finalReply.bytes);
        }
        if (finalReply.handles && finalReply.handles.length > 0) {
          replyParams.handles = finalReply.handles;
        }
        await call<void>("srv.callReply", replyParams);
      } else {
        const awaited = await returned;
        if (ac.signal.aborted) return;
        const finalReply = normalizeHandlerReply(awaited);
        const replyParams: Record<string, unknown> = {
          connectionId: ctx.connectionId,
          callId,
          data: finalReply.data === undefined ? null : finalReply.data,
        };
        if (finalReply.bytes !== undefined) {
          replyParams.bytes = toUint8Array(finalReply.bytes);
        }
        if (finalReply.handles && finalReply.handles.length > 0) {
          replyParams.handles = finalReply.handles;
        }
        await call<void>("srv.callReply", replyParams);
      }
    } catch (err) {
      if (ac.signal.aborted) return;
      const code =
        err instanceof RuntimeSpaceKernelError
          ? err.code
          : isPlainRecord(err) && typeof err.code === "string"
            ? normalizeErrorCode(err.code, "Internal")
            : "Internal";
      const message =
        err instanceof Error ? err.message : String(err ?? "service call failed");
      await call<void>("srv.callError", {
        connectionId: ctx.connectionId,
        callId,
        errorCode: code,
        message,
      }).catch(() => {});
    } finally {
      srvServerCallAborts.delete(abortKey);
    }
  }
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
      if (Array.isArray(nextMeta.capabilities)) {
        sessionMeta.capabilities = nextMeta.capabilities;
      }
      applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
      notifyEnvListeners();
      return true;
    }
    if (msg.event === "fs-watch") {
      const lagged = Boolean(msg.lagged);
      if (typeof msg.watchId === "string" && msg.watchId.length > 0) {
        const entry = fsWatchListeners.get(msg.watchId);
        if (entry) {
          try {
            entry.fn({
              watchId: msg.watchId,
              path: typeof msg.path === "string" ? msg.path : entry.path,
              lagged,
            });
          } catch {
            // Isolate watcher errors.
          }
        }
      } else if (lagged) {
        for (const [watchId, entry] of fsWatchListeners.entries()) {
          try {
            entry.fn({ watchId, path: entry.path, lagged: true });
          } catch {
            // Isolate watcher errors.
          }
        }
      }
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
      const serviceId =
        typeof msg.serviceId === "string" ? msg.serviceId : "";
      const rawData = isPlainRecord(msg.data) ? msg.data : {};
      const payload =
        msg.payload !== undefined
          ? toUint8Array(msg.payload)
          : msg.payloadBase64 !== undefined
            ? toUint8Array(msg.payloadBase64)
            : new Uint8Array(0);
      const srvKind = typeof rawData.kind === "string" ? rawData.kind : "";

      if (srvKind === "srv.connected") {
        const contract =
          typeof rawData.contract === "string" ? rawData.contract : serviceId;
        const handler = srvServeHandlers.get(contract);
        const caller = normalizeSrvCaller(rawData.caller);
        const ctx = makeServerConnectionContext(connectionId, contract, caller);
        srvServerContexts.set(connectionId, ctx);
        if (handler?.onConnect) {
          try {
            void Promise.resolve(handler.onConnect(ctx)).catch(() => {});
          } catch {
            // Isolate provider onConnect errors.
          }
        }
        return true;
      }

      if (srvKind === "srv.call") {
        scheduleSrvAck(connectionId, payload.byteLength);
        const handler = srvServeHandlers.get(serviceId);
        const callId = typeof rawData.callId === "string" ? rawData.callId : "";
        const methodName =
          typeof rawData.method === "string" ? rawData.method : "";
        const callParams = isPlainRecord(rawData.params) ? rawData.params : {};
        const caller = normalizeSrvCaller(rawData.caller);
        const handles = normalizeSrvMountedHandles(rawData.handles);
        const callDepth =
          typeof rawData.callDepth === "number" ? rawData.callDepth : 1;
        const ctx =
          srvServerContexts.get(connectionId) ??
          makeServerConnectionContext(connectionId, serviceId, caller);
        srvServerContexts.set(connectionId, ctx);
        if (!handler) {
          void call("srv.callError", {
            connectionId,
            callId,
            errorCode: "NotFound",
            message: `no handler registered for '${serviceId}'`,
          }).catch(() => {});
          return true;
        }
        void runServerCall(
          handler,
          ctx,
          callId,
          methodName,
          callParams,
          handles,
          callDepth,
          payload,
        );
        return true;
      }

      if (srvKind === "srv.cancel") {
        const callId = typeof rawData.callId === "string" ? rawData.callId : "";
        const ac = srvServerCallAborts.get(`${connectionId}:${callId}`);
        if (ac) {
          ac.abort();
        }
        return true;
      }

      if (
        srvKind === "srv.chunk" ||
        srvKind === "srv.reply" ||
        srvKind === "srv.error"
      ) {
        if (srvKind === "srv.chunk") {
          scheduleSrvAck(connectionId, payload.byteLength);
        }
        const callId = typeof rawData.callId === "string" ? rawData.callId : "";
        const key = `${connectionId}:${callId}`;
        const active = activeSrvClientStreams.get(key);
        if (active) {
          applySrvClientFrame(active, srvKind, rawData, payload);
        } else if (callId) {
          const list = earlySrvClientFrames.get(key) ?? [];
          list.push({ kind: srvKind, rawData, payload });
          earlySrvClientFrames.set(key, list);
        }
        return true;
      }

      if (srvKind === "srv.disconnected") {
        const reason =
          typeof rawData.reason === "string" ? rawData.reason : "disconnected";
        // Abort any server calls on this connection and notify onDisconnect.
        const prefix = `${connectionId}:`;
        for (const [k, ac] of Array.from(srvServerCallAborts.entries())) {
          if (k.startsWith(prefix)) {
            ac.abort();
            srvServerCallAborts.delete(k);
          }
        }
        const ctx = srvServerContexts.get(connectionId);
        if (ctx) {
          srvServerContexts.delete(connectionId);
          const handler = srvServeHandlers.get(ctx.contract);
          if (handler?.onDisconnect) {
            try {
              void Promise.resolve(handler.onDisconnect(ctx, reason)).catch(
                () => {},
              );
            } catch {
              // Isolate provider onDisconnect errors.
            }
          }
        }
        // Reject any in-flight client calls on this connection.
        for (const [k, stream] of Array.from(activeSrvClientStreams.entries())) {
          if (stream.connectionId === connectionId) {
            activeSrvClientStreams.delete(k);
            stream.cleanup();
            stream.rejectError(
              new RuntimeSpaceKernelError("Cancelled", reason),
            );
          }
        }
        srvPendingAckByConn.delete(connectionId);
      }

      if (srvKind === "srv.emit") {
        scheduleSrvAck(connectionId, payload.byteLength);
      }

      const listeners = serviceEventListeners.get(connectionId);
      if (!listeners || listeners.size === 0) return true;
      const parsedData: unknown =
        serviceId === "sys.pubsub@1" || serviceId === "kernel.pubsub@1"
          ? parsePubsubEphemeralEvent(rawData)
          : serviceId === "sys.stream@1" || serviceId === "kernel.stream@1"
            ? parseStreamEvent(rawData)
            : rawData;
      if (
        (serviceId === "sys.pubsub@1" ||
          serviceId === "kernel.pubsub@1" ||
          serviceId === "sys.stream@1" ||
          serviceId === "kernel.stream@1") &&
        parsedData === null
      ) {
        return true;
      }
      const ev: ServiceEvent<unknown> = {
        connectionId,
        serviceId,
        appId: typeof rawData.appId === "string" ? rawData.appId : undefined,
        channel:
          typeof rawData.channel === "string"
            ? rawData.channel
            : typeof rawData.event === "string"
              ? rawData.event
              : undefined,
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
    try {
      ws.binaryType = "arraybuffer";
    } catch {
      // Ignore mock WebSockets with read-only binaryType.
    }
    ws.onopen = () => {
      wsReconnectDelayMs = 250;
      try {
        ws.send(JSON.stringify({ type: "auth", token: boot.rpcToken }));
      } catch {
        // Ignore send errors on closing socket.
      }
    };
    const ALLOWED_BINARY_KEYS = new Set(["payload", "bytes", "data", "output"]);
    const dispatchBinaryWsFrame = (buf: ArrayBuffer) => {
      try {
        const { header, payload } = decodeBinaryRpcFrame(buf);
        const binaryKey =
          typeof header.binaryKey === "string" && ALLOWED_BINARY_KEYS.has(header.binaryKey)
            ? header.binaryKey
            : "payload";
        header[binaryKey] = payload;
        handleHostEvent(header);
      } catch {
        // Ignore malformed binary event frame.
      }
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data === "string") {
        try {
          const msg: unknown = JSON.parse(ev.data);
          if (isPlainRecord(msg)) {
            handleHostEvent(msg);
          }
        } catch {
          // Ignore malformed event payloads.
        }
        return;
      }
      if (ev.data instanceof ArrayBuffer) {
        dispatchBinaryWsFrame(ev.data);
        return;
      }
      if (ArrayBuffer.isView(ev.data)) {
        const view = ev.data;
        const copy = new Uint8Array(view.byteLength);
        copy.set(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
        dispatchBinaryWsFrame(copy.buffer);
        return;
      }
      if (typeof Blob !== "undefined" && ev.data instanceof Blob) {
        void ev.data.arrayBuffer().then(dispatchBinaryWsFrame).catch(() => {});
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
      const binaryKey =
        typeof header.binaryKey === "string" &&
        (header.binaryKey === "bytes" ||
          header.binaryKey === "data" ||
          header.binaryKey === "payload" ||
          header.binaryKey === "output")
          ? header.binaryKey
          : "bytes";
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
    serviceId: "sys.stream@1",
    versionRange?: string,
    opts?: CallOptions,
  ): Promise<StreamServiceConnection>;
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
    | SpaceKernelServiceConnection
    | DomainsServiceConnection
    | PubsubServiceConnection
    | StreamServiceConnection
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

  const MAX_AUTO_SPACE_META_WATCHES = 32;

  function canReadPathWithMounts(mounts: readonly FsMountInfo[], targetPath: string): boolean {
    return mounts.some((m) => {
      const mp = m.mountPoint.replace(/\/+$/, "") || "/";
      return mp === "/" || targetPath === mp || targetPath.startsWith(`${mp}/`);
    });
  }

  function ensurePackagesWatch(): void {
    if (packagesWatchStop || packagesWatchStarting || packagesChangeListeners.size === 0) {
      return;
    }
    packagesWatchStarting = true;
    void api.fs
      .watch("/sys/packages", () => {
        packagesChangeSeq += 1;
        notifySet(packagesChangeListeners, {
          event: "packages-changed",
          seq: packagesChangeSeq,
        });
      })
      .then((stop) => {
        packagesWatchStarting = false;
        if (packagesChangeListeners.size === 0) {
          void stop().catch(() => {});
          return;
        }
        packagesWatchStop = stop;
      })
      .catch(() => {
        packagesWatchStarting = false;
      });
  }

  function stopPackagesWatch(): void {
    const stop = packagesWatchStop;
    packagesWatchStop = null;
    if (stop) {
      void stop().catch(() => {});
    }
  }

  function triggerSpacesRefresh(): void {
    if (spacesListeners.size === 0) return;
    if (spacesRefreshInFlight) {
      spacesRefreshQueued = true;
      return;
    }
    spacesRefreshInFlight = true;
    void (async () => {
      try {
        do {
          spacesRefreshQueued = false;
          if (spacesListeners.size === 0) break;
          const list = await api.spaces.list();
          if (spacesListeners.size === 0) break;
          notifySet(spacesListeners, list);
        } while (spacesRefreshQueued && spacesListeners.size > 0);
      } catch {
        // Keep active watches running; transient read failures recover on next change.
      } finally {
        spacesRefreshInFlight = false;
      }
    })();
  }

  function syncSpacesMetaWatches(spaceHexes: readonly string[], mounts: readonly FsMountInfo[]): void {
    if (spacesListeners.size === 0) return;
    const desired = new Set<string>();
    for (const rawHex of spaceHexes) {
      if (desired.size >= MAX_AUTO_SPACE_META_WATCHES) break;
      const hex = rawHex.trim().toLowerCase();
      if (!hex) continue;
      if (canReadPathWithMounts(mounts, spaceInfoPath(hex))) {
        desired.add(hex);
      }
    }
    desiredSpacesMetaHexes = desired;
    for (const [hex, stop] of Array.from(spacesMetaWatchStops.entries())) {
      if (!desired.has(hex)) {
        spacesMetaWatchStops.delete(hex);
        void stop().catch(() => {});
      }
    }
    for (const hex of desired) {
      if (spacesMetaWatchStops.has(hex) || spacesMetaWatchPending.has(hex)) continue;
      spacesMetaWatchPending.add(hex);
      const spaceMetaDir = `/spaces/${hex}/.meta/space`;
      const rootMetaDir = `/spaces/${hex}/.meta`;
      const watchTarget = async (): Promise<() => Promise<void>> => {
        try {
          return await api.fs.watch(spaceMetaDir, () => {
            triggerSpacesRefresh();
          });
        } catch {
          if (canReadPathWithMounts(mounts, rootMetaDir)) {
            return await api.fs.watch(
              rootMetaDir,
              () => {
                triggerSpacesRefresh();
              },
              { recursive: true },
            );
          }
          throw new Error("space meta directory unavailable");
        }
      };
      void watchTarget()
        .then((stop) => {
          spacesMetaWatchPending.delete(hex);
          if (
            spacesListeners.size === 0 ||
            !desiredSpacesMetaHexes.has(hex) ||
            spacesMetaWatchStops.has(hex)
          ) {
            void stop().catch(() => {});
            return;
          }
          spacesMetaWatchStops.set(hex, stop);
        })
        .catch(() => {
          spacesMetaWatchPending.delete(hex);
        });
    }
  }

  function extractMountedSpaceHexes(mounts: readonly FsMountInfo[]): string[] {
    const out = new Set<string>();
    for (const m of mounts) {
      const match = /^\/spaces\/([0-9a-f]{64})(?:\/|$)/i.exec(m.mountPoint);
      if (match?.[1]) {
        out.add(match[1].toLowerCase());
      }
    }
    return Array.from(out);
  }

  function ensureSpacesWatch(): void {
    if (spacesSysWatchStop || spacesWatchStarting || spacesListeners.size === 0) {
      return;
    }
    spacesWatchStarting = true;
    void api.fs
      .watch("/sys/spaces", () => {
        triggerSpacesRefresh();
      })
      .then((stop) => {
        spacesWatchStarting = false;
        if (spacesListeners.size === 0) {
          void stop().catch(() => {});
          return;
        }
        spacesSysWatchStop = stop;
        syncSpacesMetaWatches(extractMountedSpaceHexes(sessionMeta.mounts), sessionMeta.mounts);
      })
      .catch(() => {
        spacesWatchStarting = false;
      });
  }

  function stopSpacesWatch(): void {
    spacesRefreshQueued = false;
    const stop = spacesSysWatchStop;
    spacesSysWatchStop = null;
    if (stop) {
      void stop().catch(() => {});
    }
    spacesMetaWatchPending.clear();
    desiredSpacesMetaHexes = new Set();
    for (const metaStop of spacesMetaWatchStops.values()) {
      void metaStop().catch(() => {});
    }
    spacesMetaWatchStops.clear();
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
      ensurePackagesWatch();
      return () => {
        packagesChangeListeners.delete(fn);
        if (packagesChangeListeners.size === 0) {
          stopPackagesWatch();
        }
      };
    },
    connect: connectImpl,
    srv: {
      listInstances: (contract: string, opts?: CallOptions) =>
        call<SrvInstanceInfo[]>("srv.listInstances", { contract }, undefined, opts),
      connect: async (
        target: SrvConnectTarget,
        opts?: CallOptions & { versionRange?: string },
      ): Promise<SrvConnection> => {
        const normalizedTarget =
          typeof target === "string"
            ? { kind: "contract", contract: target }
            : target;
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        const res = await call<{
          connectionId: string;
          serviceId: string;
          endpointKind?: "kernel" | "userland";
          providerPid?: number;
          providerAppId?: string;
        }>(
          "srv.connect",
          Object.assign({ target: normalizedTarget }, rest),
          undefined,
          callOpts,
        );
        const connectionId = res.connectionId;
        const serviceId = res.serviceId;
        const endpointKind = res.endpointKind === "userland" ? "userland" : "kernel";

        const startStream = <TChunk = unknown, TReply = unknown>(
          method: string,
          params?: Record<string, unknown>,
          callOptions?: SrvCallOptions,
        ): SrvCallStream<TChunk, TReply> => {
          const chunkQueue: SrvCallChunk<TChunk>[] = [];
          let chunkWaiter: ((r: IteratorResult<SrvCallChunk<TChunk>>) => void) | null =
            null;
          let chunkRejecter: ((err: Error) => void) | null = null;
          let done = false;
          let terminalError: Error | null = null;
          let resolveResult!: (val: SrvCallResult<TReply>) => void;
          let rejectResult!: (err: Error) => void;
          const resultPromise = new Promise<SrvCallResult<TReply>>((resolve, reject) => {
            resolveResult = resolve;
            rejectResult = reject;
          });
          // Avoid unhandled rejection if caller iterates via `for await` instead of awaiting `.result`.
          resultPromise.catch(() => {});

          let resolveCallId!: (id: string) => void;
          let rejectCallId!: (err: Error) => void;
          const callIdPromise = new Promise<string>((resolve, reject) => {
            resolveCallId = resolve;
            rejectCallId = reject;
          });
          callIdPromise.catch(() => {});

          let boundCallId: string | null = null;
          let cancelled = false;
          const signal = callOptions?.signal;

          const finishWithError = (err: Error) => {
            if (done) return;
            done = true;
            terminalError = err;
            if (chunkRejecter) {
              const r = chunkRejecter;
              chunkWaiter = null;
              chunkRejecter = null;
              r(err);
            }
            rejectResult(err);
          };

          const finishWithReply = (reply: SrvCallResult<TReply>) => {
            if (done) return;
            done = true;
            if (chunkWaiter) {
              const w = chunkWaiter;
              chunkWaiter = null;
              chunkRejecter = null;
              w({ value: undefined, done: true });
            }
            resolveResult(reply);
          };

          const pushChunk = (chunk: SrvCallChunk<TChunk>) => {
            if (done) return;
            if (chunkWaiter) {
              const w = chunkWaiter;
              chunkWaiter = null;
              chunkRejecter = null;
              w({ value: chunk, done: false });
            } else {
              chunkQueue.push(chunk);
            }
          };

          let onAbort: (() => void) | null = null;
          const cleanup = () => {
            if (signal && onAbort) {
              signal.removeEventListener("abort", onAbort);
              onAbort = null;
            }
          };

          const cancelCall = async (): Promise<void> => {
            if (cancelled || done) return;
            cancelled = true;
            cleanup();
            const cid = boundCallId;
            if (cid) {
              activeSrvClientStreams.delete(`${connectionId}:${cid}`);
              await call<void>("srv.callCancel", {
                connectionId,
                callId: cid,
              }).catch(() => {});
            }
            finishWithError(new RuntimeSpaceKernelError("Cancelled", "operation cancelled"));
          };

          if (signal?.aborted) {
            void cancelCall();
          } else if (signal) {
            onAbort = () => {
              void cancelCall();
            };
            signal.addEventListener("abort", onAbort, { once: true });
          }

          if (endpointKind === "kernel") {
            const rpcParams: Record<string, unknown> = Object.assign({}, params ?? {});
            if (callOptions?.bytes !== undefined) {
              rpcParams.bytes = toUint8Array(callOptions.bytes);
            }
            resolveCallId("kernel");
            void call<TReply>(method, rpcParams, { connectionId }, callOptions).then(
              (val) => {
                cleanup();
                finishWithReply({ data: val, handles: [] });
              },
              (err) => {
                cleanup();
                finishWithError(
                  err instanceof Error ? err : new Error(String(err)),
                );
              },
            );
          } else {
            const rpcParams: Record<string, unknown> = {
              connectionId,
              method,
              params: params ?? {},
            };
            if (callOptions?.handles && callOptions.handles.length > 0) {
              rpcParams.handles = callOptions.handles;
            }
            if (callOptions?.bytes !== undefined) {
              rpcParams.bytes = toUint8Array(callOptions.bytes);
            }
            void call<{ callId?: string }>("srv.call", rpcParams, undefined, callOptions).then(
              (resp) => {
                const cid = typeof resp?.callId === "string" ? resp.callId : "";
                if (!cid) {
                  cleanup();
                  const err = new RuntimeSpaceKernelError(
                    "Internal",
                    "missing callId from srv.call",
                  );
                  rejectCallId(err);
                  finishWithError(err);
                  return;
                }
                boundCallId = cid;
                resolveCallId(cid);
                if (cancelled) {
                  void call<void>("srv.callCancel", {
                    connectionId,
                    callId: cid,
                  }).catch(() => {});
                  return;
                }
                const key = `${connectionId}:${cid}`;
                const entry: ActiveSrvClientStream = {
                  connectionId,
                  callId: cid,
                  pushChunk: pushChunk as (c: SrvCallChunk) => void,
                  resolveReply: finishWithReply as (r: SrvCallResult) => void,
                  rejectError: finishWithError,
                  cleanup,
                };
                activeSrvClientStreams.set(key, entry);
                const buffered = earlySrvClientFrames.get(key);
                if (buffered) {
                  earlySrvClientFrames.delete(key);
                  for (const frame of buffered) {
                    applySrvClientFrame(entry, frame.kind, frame.rawData, frame.payload);
                  }
                }
              },
              (err) => {
                cleanup();
                const error = err instanceof Error ? err : new Error(String(err));
                rejectCallId(error);
                finishWithError(error);
              },
            );
          }

          return {
            callId: callIdPromise,
            result: resultPromise,
            cancel: cancelCall,
            [Symbol.asyncIterator](): AsyncIterator<SrvCallChunk<TChunk>> {
              return {
                next(): Promise<IteratorResult<SrvCallChunk<TChunk>>> {
                  if (chunkQueue.length > 0) {
                    return Promise.resolve({
                      value: chunkQueue.shift()!,
                      done: false,
                    });
                  }
                  if (terminalError) {
                    return Promise.reject(terminalError);
                  }
                  if (done) {
                    return Promise.resolve({ value: undefined, done: true });
                  }
                  return new Promise((resolve, reject) => {
                    chunkWaiter = resolve;
                    chunkRejecter = reject;
                  });
                },
                async return(): Promise<IteratorResult<SrvCallChunk<TChunk>>> {
                  await cancelCall();
                  return { value: undefined, done: true };
                },
              };
            },
          };
        };

        const disconnect = async (): Promise<void> => {
          serviceEventListeners.delete(connectionId);
          srvPendingAckByConn.delete(connectionId);
          for (const [k, stream] of Array.from(activeSrvClientStreams.entries())) {
            if (stream.connectionId === connectionId) {
              activeSrvClientStreams.delete(k);
              stream.cleanup();
              stream.rejectError(
                new RuntimeSpaceKernelError("Cancelled", "connection closed"),
              );
            }
          }
          await call<void>("srv.disconnect", { connectionId });
        };

        return {
          serviceId,
          connectionId,
          endpointKind,
          providerPid: res.providerPid,
          providerAppId: res.providerAppId,
          call: <T = unknown>(
            method: string,
            params?: Record<string, unknown>,
            callOptions?: SrvCallOptions,
          ) => startStream<unknown, T>(method, params, callOptions).result,
          callStream: startStream,
          onEvent: (fn: (ev: ServiceEvent) => void) => {
            if (typeof fn !== "function") return () => {};
            let set = serviceEventListeners.get(connectionId);
            if (!set) {
              set = new Set();
              serviceEventListeners.set(connectionId, set);
            }
            set.add(fn as (ev: ServiceEvent<unknown>) => void);
            return () => {
              const current = serviceEventListeners.get(connectionId);
              if (!current) return;
              current.delete(fn as (ev: ServiceEvent<unknown>) => void);
              if (current.size === 0) {
                serviceEventListeners.delete(connectionId);
              }
            };
          },
          disconnect,
          close: disconnect,
        };
      },
      serve: async (
        contract: string,
        handler: SrvServeHandler,
        opts?: CallOptions,
      ): Promise<() => Promise<void>> => {
        srvServeHandlers.set(contract, handler);
        try {
          await call<void>("srv.ready", { contracts: [contract] }, undefined, opts);
        } catch (err) {
          srvServeHandlers.delete(contract);
          throw err;
        }
        return async () => {
          srvServeHandlers.delete(contract);
          await call<void>("srv.unready", { contracts: [contract] });
        };
      },
    },
    fs: {
      stat: (path, opts) => call("fs.stat", { path }, undefined, opts),
      readdir: (path, opts) => call("fs.readdir", { path }, undefined, opts),
      readText: async (path, opts) => {
        const res = await call<{ text: string }>(
          "fs.read",
          { path, encoding: "utf8" },
          undefined,
          opts,
        );
        return res.text;
      },
      readBytes: async (path, opts) => {
        const res = await call<Uint8Array | { bytes?: unknown }>(
          "fs.read",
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
        call(
          "fs.write",
          opts?.writePolicy !== undefined
            ? { path, text, writePolicy: opts.writePolicy }
            : { path, text },
          undefined,
          opts,
        ),
      writeBytes: (path, bytes, opts) =>
        call(
          "fs.write",
          opts?.writePolicy !== undefined
            ? { path, bytes: toUint8Array(bytes), writePolicy: opts.writePolicy }
            : { path, bytes: toUint8Array(bytes) },
          undefined,
          opts,
        ),
      open: (path, opts) =>
        call(
          "fs.open",
          { path, writable: !!opts?.writable },
          undefined,
          opts,
        ),
      readRange: async (handleId, offset, len, opts) => {
        const res = await call<FsReadChunk>(
          "fs.readRange",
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
      getReadUrl: async (handleId, opts) => {
        const res = await call<{ url?: unknown } | string | null>(
          "fs.getReadUrl",
          { handleId },
          undefined,
          opts,
        );
        if (typeof res === "string" && res.length > 0) return res;
        if (res && typeof res === "object" && typeof res.url === "string" && res.url.length > 0) {
          return res.url;
        }
        return null;
      },
      beginWrite: async (path: string, opts?: FsBeginWriteOptions) => {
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
        const res = await call<FsWriteSession>(
          "fs.beginWrite",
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
        const res = await call<FsWriteChunkAck>(
          "fs.writeChunk",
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
        call<string | null>("fs.commitWrite", { sessionId }, undefined, opts),
      abortWrite: (sessionId: string, opts?: CallOptions) =>
        call<void>("fs.abortWrite", { sessionId }, undefined, opts),
      copyStream: async (
        srcPath: string,
        dstPath: string,
        opts?: FsCopyStreamOptions,
      ): Promise<FsCopyStreamResult> => {
        const signal = opts?.signal;
        if (signal?.aborted) {
          throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
        }
        const callOpts: CallOptions | undefined = signal ? { signal } : undefined;
        let expectedTotal =
          typeof opts?.totalSize === "number" && Number.isFinite(opts.totalSize) && opts.totalSize >= 0
            ? opts.totalSize
            : null;
        if (expectedTotal === null) {
          try {
            const st = await api.fs.stat(srcPath, callOpts);
            if (typeof st.size === "number" && Number.isFinite(st.size) && st.size >= 0) {
              expectedTotal = st.size;
            }
          } catch {
            // Optional size hint; readRange reports totalSize on first chunk.
          }
        }
        const readHandle = await api.fs.open(srcPath, { writable: false, signal });
        let sessionId: string | null = null;
        let committed = false;
        try {
          const session = await api.fs.beginWrite(dstPath, {
            expectedVersionHex: opts?.expectedVersionHex ?? null,
            totalSize: expectedTotal,
            signal,
          });
          sessionId = session.sessionId;
          const requestedChunk =
            typeof opts?.chunkBytes === "number" && opts.chunkBytes > 0
              ? opts.chunkBytes
              : session.chunkBytesHint || 512 * 1024;
          const chunkSize = Math.max(
            64 * 1024,
            Math.min(requestedChunk, session.maxChunkBytes || 1024 * 1024),
          );
          let offset = 0;
          let knownTotal = expectedTotal;
          opts?.onProgress?.(0, knownTotal);
          while (true) {
            if (signal?.aborted) {
              throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
            }
            const chunk = await api.fs.readRange(readHandle, offset, chunkSize, callOpts);
            if (knownTotal === null && typeof chunk.totalSize === "number") {
              knownTotal = chunk.totalSize;
            }
            if (chunk.data.byteLength > 0) {
              await api.fs.writeChunk(session.sessionId, offset, chunk.data, callOpts);
              offset += chunk.data.byteLength;
              opts?.onProgress?.(offset, knownTotal);
            }
            if (chunk.eof || chunk.data.byteLength === 0) {
              break;
            }
          }
          const versionHex = await api.fs.commitWrite(session.sessionId, callOpts);
          committed = true;
          return { bytesCopied: offset, versionHex };
        } finally {
          if (sessionId !== null && !committed) {
            await api.fs.abortWrite(sessionId).catch(() => {});
          }
          await api.fs.close(readHandle).catch(() => {});
        }
      },
      close: (handleId, opts) => call("fs.close", { handleId }, undefined, opts),
      mkdir: (path, opts) =>
        call(
          "fs.mkdir",
          opts?.writePolicy !== undefined
            ? { path, writePolicy: opts.writePolicy }
            : { path },
          undefined,
          opts,
        ),
      remove: (path, opts) => call("fs.remove", { path }, undefined, opts),
      rename: (from, to, opts) => call("fs.rename", { from, to }, undefined, opts),
      mounts: async (opts) => {
        const text = await api.fs.readText("/dev/mounts", opts);
        const parsed = JSON.parse(text) as Partial<DevMountsDoc>;
        const list: FsMountInfo[] = Array.isArray(parsed.mounts)
          ? parsed.mounts.map((m) => ({
              mountPoint: String(m.mountPoint ?? ""),
              writable:
                typeof m.writable === "boolean" ? m.writable : !m.readonly,
              source: String(m.source ?? ""),
            }))
          : [];
        sessionMeta.mounts = list;
        return list;
      },
      versions: {
        list: (path, opts) => call("fs.history", { path }, undefined, opts),
        tips: (path, opts) => call("fs.readTips", { path }, undefined, opts),
        readBytes: async (path, versionHex, opts) => {
          const res = await call<Uint8Array | { bytes?: unknown }>(
            "fs.readVersion",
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
        readText: async (path, versionHex, opts) => {
          const res = await call<{ text: string }>(
            "fs.readVersion",
            { path, versionHex, encoding: "utf8" },
            undefined,
            opts,
          );
          return res.text;
        },
        writeCas: (path, content, expectedVersionHex, opts) =>
          call(
            "fs.writeCas",
            {
              path,
              bytes: normalizeContentBytes(content),
              expectedVersionHex,
            },
            undefined,
            opts,
          ),
        merge: (path, parentVersionHexes, content, opts) =>
          call(
            "fs.mergeWrite",
            {
              path,
              parentVersionHexes,
              bytes: normalizeContentBytes(content),
            },
            undefined,
            opts,
          ),
      },
      log: {
        create: (path, opts) => {
          const params: Record<string, unknown> = { path };
          if (opts?.flags !== undefined) params.flags = opts.flags;
          if (opts?.writePolicy !== undefined) params.writePolicy = opts.writePolicy;
          return call("fs.createLog", params, undefined, opts);
        },
        append: async (path, content, opts) => {
          const res = await call<Record<string, unknown>>(
            "fs.appendLog",
            { path, bytes: normalizeContentBytes(content) },
            undefined,
            opts,
          );
          return normalizeLogEvent(res);
        },
        mutate: (path, ownerHex, nonceHex, parentRecordHexes, op: FsLogMutationOp, opts) => {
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
          return call<string>("fs.mutateLog", params, undefined, opts);
        },
        read: async (path, opts) => {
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
          }>("fs.readLog", params, undefined, opts);
          return {
            events: (res.events || []).map((ev) => normalizeLogEvent(ev)),
            nextCursor: res.nextCursor ?? null,
          };
        },
      },
      watch: async (
        path: string,
        onChange: (ev: FsWatchEvent) => void,
        opts?: FsWatchOptions,
      ): Promise<() => Promise<void>> => {
        const signal = opts?.signal;
        if (signal?.aborted) {
          throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
        }
        // Do not pass `signal` to the in-flight RPC so an abort during registration never
        // drops `watchId` and leaks a kernel watch slot; unwind immediately if aborted below.
        const res = await call<{ watchId: string; path: string; recursive: boolean }>(
          "fs.watch",
          { path, recursive: Boolean(opts?.recursive) },
        );
        const watchId = String(res.watchId);
        const resolvedPath = typeof res.path === "string" ? res.path : path;
        if (signal?.aborted) {
          await call("fs.unwatch", { watchId }).catch(() => {});
          throw new RuntimeSpaceKernelError("Cancelled", "operation cancelled");
        }
        let active = true;
        fsWatchListeners.set(watchId, { path: resolvedPath, fn: onChange });
        const onAbort = () => {
          void unwatch();
        };
        const unwatch = async (): Promise<void> => {
          if (!active) return;
          active = false;
          if (signal) {
            signal.removeEventListener("abort", onAbort);
          }
          fsWatchListeners.delete(watchId);
          await call("fs.unwatch", { watchId }).catch(() => {});
        };
        if (signal) {
          signal.addEventListener("abort", onAbort, { once: true });
        }
        return unwatch;
      },
    },
    sys: {
      open: (target, opts) => {
        if (typeof target === "object" && target !== null && typeof target.url === "string") {
          return call("sys.open", { url: target.url }, undefined, opts);
        }
        return call(
          "sys.open",
          { path: target, action: opts?.action, forceChooser: opts?.forceChooser },
          undefined,
          opts,
        );
      },
      launchTarget: () => sessionMeta.launchTarget,
    },
    portal: {
      pick: async (opts?: PortalPickOptions) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        const list = await call<PickedHandle[]>(
          "portal.pick",
          rest,
          undefined,
          callOpts,
        );
        return Array.isArray(list) ? list : [];
      },
    },
    permissions: {
      query: (target: PermissionTarget, opts?: CallOptions) =>
        call<PermissionResult>("permissions.query", { target }, undefined, opts),
      request: (
        target: PermissionTarget,
        opts?: CallOptions & { reason?: string },
      ) => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        return call<PermissionResult>(
          "permissions.request",
          Object.assign({ target }, rest),
          undefined,
          callOpts,
        );
      },
      revoke: (target: PermissionTarget, opts?: CallOptions) =>
        call<PermissionResult>(
          "permissions.revoke",
          { target },
          undefined,
          opts,
        ),
      listForActor: (opts?: CallOptions) =>
        call<SubjectPermissions[]>(
          "permissions.listForActor",
          {},
          undefined,
          opts,
        ),
      setByHost: (req: SetPermissionByHostRequest, opts?: CallOptions) =>
        call<PermissionResult>(
          "permissions.setByHost",
          req as unknown as Record<string, unknown>,
          undefined,
          opts,
        ),
    },
    pkg: {
      listInstalled: async (opts?: ListInstalledOptions): Promise<PackageSummary[]> => {
        const { rest, callOpts } = stripCallOptions(
          opts as Record<string, unknown> | undefined,
        );
        const text = await api.fs.readText("/sys/packages", callOpts);
        const parsed = JSON.parse(text) as Partial<SysPackagesDoc>;
        const list = Array.isArray(parsed.packages) ? parsed.packages : [];
        const filterSpace =
          typeof rest.spaceHex === "string" && rest.spaceHex.trim().length > 0
            ? rest.spaceHex.trim().toLowerCase()
            : null;
        if (!filterSpace) return list;
        return list.filter(
          (pkg) => (pkg.sourceSpaceHex ?? "").toLowerCase() === filterSpace,
        );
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
      list: async (opts) => {
        const text = await api.fs.readText("/sys/spaces", opts);
        const parsed = JSON.parse(text) as Partial<SysSpacesDoc>;
        const raw = Array.isArray(parsed.spaces) ? parsed.spaces : [];
        const mounts = await api.fs.mounts(opts).catch(() => sessionMeta.mounts);
        const result = await Promise.all(
          raw.map(async (item) => {
            const targetInfoPath = spaceInfoPath(item.spaceHex);
            const canReadMeta = canReadPathWithMounts(mounts, targetInfoPath);
            let metaName: string | null = null;
            if (canReadMeta) {
              const meta = await readSpaceMetaFromFs(api.fs, item.spaceHex, opts).catch(
                () => null,
              );
              metaName = meta?.name ?? null;
            }
            return {
              spaceHex: item.spaceHex,
              domainHex: item.domainHex,
              rootResourceHex: item.rootResourceHex,
              ownerHex: item.ownerHex,
              role: item.role ?? "Viewer",
              canWrite: Boolean(item.canWrite),
              isPersonal: Boolean(item.isPersonal),
              cryptoReady: item.cryptoReady,
              memberCount: Number(item.memberCount ?? 0),
              syncState: item.syncState ?? "idle",
              syncProgress: item.syncProgress ?? null,
              name: resolveSpaceDisplayName(item.spaceHex, Boolean(item.isPersonal), metaName),
            } as SpaceStatusSummary;
          }),
        );
        if (spacesListeners.size > 0) {
          syncSpacesMetaWatches(
            result.map((s) => s.spaceHex),
            mounts,
          );
        }
        return result;
      },
      subscribe: (fn) => {
        if (typeof fn !== "function") return () => {};
        spacesListeners.add(fn);
        ensureSpacesWatch();
        return () => {
          spacesListeners.delete(fn);
          if (spacesListeners.size === 0) {
            stopSpacesWatch();
          }
        };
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
            ...(patch.network !== undefined ? { network: patch.network } : {}),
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
      commitAssetFromFs: (slot, path, opts) =>
        call("host.commitAssetFromFs", { slot, path }, undefined, opts),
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
            ...(opts?.allowedRoots !== undefined
              ? { allowedRoots: opts.allowedRoots }
              : {}),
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
      list: async (opts) => {
        const capKey = `srv:connect:${CONTRACT_MEMBERS_DIRECTORY}`;
        if (sessionMeta.capabilities.includes(capKey)) {
          try {
            const conn = await api.srv.connect(
              { kind: "contract", contract: CONTRACT_MEMBERS_DIRECTORY },
              opts,
            );
            try {
              const reply = await conn.call<{ members?: MemberInfo[] }>(
                "listMembers",
                opts?.spaceHex ? { spaceHex: opts.spaceHex } : {},
                opts,
              );
              if (Array.isArray(reply.data?.members)) {
                return reply.data.members;
              }
            } finally {
              await conn.close().catch(() => {});
            }
          } catch {
            // Fall back to direct FS + cryptographic domain roster if provider is unavailable or revoked.
          }
        }
        return resolveSpaceMembersFromFs(api, opts);
      },
      getSelfProfile: (opts) => readSelfProfileFromFs(api, opts),
      setSelfProfile: (patch, opts) => setSelfProfileFs(api, patch, opts),
      setSpaceProfile: (patch, opts) => setSpaceMemberProfileFs(api, patch, opts),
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
      showInviteCode: (grantIdHex, opts) => {
        const { rest, callOpts } = stripCallOptions(
          (opts ?? {}) as Record<string, unknown>,
        );
        return call("members.showInviteCode", { grantIdHex, ...rest }, undefined, callOpts);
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
