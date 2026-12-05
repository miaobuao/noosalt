import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";
import {
  type ClientErrorCode,
  type HostBridge,
  HostClientError,
  type HostInvokeResponse,
  type NativeCommittedOpenResult,
  type NativeSpawnedInstanceResult,
  type NativeSpawnedSurface,
  type NativeSpawnedWorker,
  type NativeUiRpcRequest,
  type PickedHandleInfo,
  type FsMountInfo,
  type WatchBatch,
} from "./types.ts";

interface TauriInvokeResultWire {
  ok: boolean;
  result?: unknown;
  binaryBase64?: string | null;
  code?: ClientErrorCode;
  message?: string;
}

const MAX_BUFFERED_SUB_EVENTS = 4096;
const BINARY_RESULT_KEYS = ["bytes", "data", "output", "payload"] as const;

function base64ToBytes(b64: string): Uint8Array {
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

export function encodeSpacekernelFrame(
  header: Record<string, unknown>,
  binary: Uint8Array | null = null,
): Uint8Array {
  const headerBytes = new TextEncoder().encode(JSON.stringify(header));
  const binLen = binary ? binary.byteLength : 0;
  const out = new Uint8Array(4 + headerBytes.byteLength + binLen);
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(
    0,
    headerBytes.byteLength,
    false,
  );
  out.set(headerBytes, 4);
  if (binary && binLen > 0) {
    out.set(binary, 4 + headerBytes.byteLength);
  }
  return out;
}

export function decodeSpacekernelFrame(raw: ArrayBuffer | Uint8Array): {
  header: TauriInvokeResultWire;
  binary: Uint8Array | null;
} {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength < 4) {
    throw new HostClientError("Internal", "truncated native IPC response frame");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const headerLen = view.getUint32(0, false);
  const headerEnd = 4 + headerLen;
  if (headerLen === 0 || headerEnd > bytes.byteLength) {
    throw new HostClientError("Internal", "malformed native IPC response frame header");
  }
  const headerText = new TextDecoder("utf-8").decode(bytes.subarray(4, headerEnd));
  const header = JSON.parse(headerText) as TauriInvokeResultWire;
  const binary = headerEnd < bytes.byteLength ? bytes.slice(headerEnd) : null;
  return { header, binary };
}

function toUint8Array(val: unknown): Uint8Array | null {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  return null;
}

export function extractBinaryFromUiReply(result: unknown): {
  sanitizedResult: unknown;
  binaryKey: string | null;
  binary: Uint8Array | null;
} {
  const direct = toUint8Array(result);
  if (direct !== null) {
    return { sanitizedResult: {}, binaryKey: "bytes", binary: direct };
  }
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    return { sanitizedResult: result, binaryKey: null, binary: null };
  }
  const rec = result as Record<string, unknown>;
  for (const key of BINARY_RESULT_KEYS) {
    const bin = toUint8Array(rec[key]);
    if (bin !== null) {
      const rest: Record<string, unknown> = {};
      for (const k of Object.keys(rec)) {
        if (k !== key) rest[k] = rec[k];
      }
      return { sanitizedResult: rest, binaryKey: key, binary: bin };
    }
  }
  for (const key of Object.keys(rec)) {
    const bin = toUint8Array(rec[key]);
    if (bin !== null) {
      const rest: Record<string, unknown> = {};
      for (const k of Object.keys(rec)) {
        if (k !== key) rest[k] = rec[k];
      }
      return { sanitizedResult: rest, binaryKey: key, binary: bin };
    }
  }
  return { sanitizedResult: result, binaryKey: null, binary: null };
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export class TauriHostBridge implements HostBridge {
  readonly kind = "tauri" as const;

  async init(): Promise<void> {
    await tauriInvoke("host_init");
  }

  async defaultRootDir(): Promise<string> {
    return tauriInvoke<string>("host_default_root_dir");
  }

  async invoke<T = unknown>(
    command: string,
    params: Record<string, unknown> = {},
    binary: Uint8Array | null = null,
  ): Promise<HostInvokeResponse<T>> {
    const frame = encodeSpacekernelFrame({ command, params }, binary);
    const raw = await tauriInvoke<ArrayBuffer | Uint8Array>("host_invoke", frame);
    const { header, binary: respBinary } = decodeSpacekernelFrame(raw);
    if (!header.ok) {
      throw new HostClientError(
        header.code ?? "Internal",
        header.message ?? `command '${command}' failed`,
      );
    }
    return {
      result: header.result as T,
      binary: respBinary,
    };
  }

  async subscribeEvents(
    nodeId: number,
    cursor: number,
    onBatch: (batch: WatchBatch) => void,
  ): Promise<() => void> {
    let resolvedSubId: string | null = null;
    let disposed = false;
    const buffered: Array<{ subId: string; batch: WatchBatch }> = [];

    // Register the event listener before starting the Rust subscription so early
    // batches emitted before `host_subscribe_events` resolves are never lost.
    const unlisten = await tauriListen<{ subId: string; batch: WatchBatch }>(
      "host://batch",
      (ev) => {
        if (disposed) return;
        if (resolvedSubId === null) {
          if (buffered.length < MAX_BUFFERED_SUB_EVENTS) {
            buffered.push(ev.payload);
          }
          return;
        }
        if (ev.payload.subId === resolvedSubId) {
          onBatch(ev.payload.batch);
        }
      },
    );

    let subId: string;
    try {
      subId = await tauriInvoke<string>("host_subscribe_events", { nodeId, cursor });
    } catch (err) {
      disposed = true;
      buffered.length = 0;
      unlisten();
      throw err;
    }

    resolvedSubId = subId;
    if (buffered.length > 0) {
      const toReplay = buffered.splice(0, buffered.length);
      for (const item of toReplay) {
        if (disposed) break;
        if (item.subId === subId) {
          onBatch(item.batch);
        }
      }
    }

    return () => {
      disposed = true;
      buffered.length = 0;
      unlisten();
      void tauriInvoke("host_unsubscribe_events", { subId }).catch(() => {});
    };
  }

  async spawnNativeWorkbench(args: {
    nodeId: number;
    targetKind: "sessionGraphical" | "sessionRescue";
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeSpawnedSurface> {
    return tauriInvoke<NativeSpawnedSurface>("origin_spawn_workbench", { req: args });
  }

  async spawnNativeInstance(args: {
    nodeId: number;
    callerPid: number;
    appId: string;
    sourceSpaceHex?: string | null;
    unitId?: string | null;
    domainHex?: string | null;
    launchOrigin?: string;
    instanceKey?: string | null;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeSpawnedInstanceResult> {
    return tauriInvoke<NativeSpawnedInstanceResult>("origin_spawn_instance", { req: args });
  }

  async spawnNativeWorker(args: {
    nodeId: number;
    appId: string;
    sourceSpaceHex?: string | null;
    unitId: string;
    preludeJs: string;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeSpawnedWorker> {
    return tauriInvoke<NativeSpawnedWorker>("origin_spawn_worker", { req: args });
  }

  async commitNativeOpen(args: {
    nodeId: number;
    callerPid: number;
    desktopPid: number;
    path: string;
    action: "view" | "edit";
    targetAppId: string;
    targetSourceSpaceHex: string | null;
    saveBinding?: Record<string, unknown> | null;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeCommittedOpenResult> {
    return tauriInvoke<NativeCommittedOpenResult>("origin_commit_open", { req: args });
  }

  async pickNativeOsHandles(args: {
    nodeId: number;
    pid: number;
    kind: "file" | "directory";
    intent: "open" | "save";
    multiple: boolean;
    suggestedName?: string | null;
  }): Promise<{
    status: "granted" | "cancelled" | "unsupported";
    handles: PickedHandleInfo[];
    mounts: FsMountInfo[];
  }> {
    return tauriInvoke("host_pick_and_grant_os_handles", { req: args });
  }

  async closeNativeSurface(nodeId: number, pid: number): Promise<void> {
    await tauriInvoke("origin_close_surface", { nodeId, pid });
  }

  async pushNativeEvent(
    nodeId: number,
    pid: number,
    eventName: string,
    payload: Record<string, unknown>,
  ): Promise<void> {
    await tauriInvoke("origin_push_event", {
      nodeId,
      pid,
      eventName,
      payloadJson: JSON.stringify(payload),
    });
  }

  async updateNativeTokens(args: {
    nodeId?: number;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<void> {
    await tauriInvoke("origin_update_tokens", { req: args });
  }

  async clearOriginData(origin: string): Promise<void> {
    await tauriInvoke("host_clear_origin_data", { origin });
  }

  async openExternalUrl(url: string): Promise<void> {
    await tauriInvoke("open_external_url", { url });
  }

  async getNativeUpdateEnv(): Promise<{
    currentVersion: string;
    platform: "desktop" | "android" | "ios";
    updateConfigured: boolean;
    autoInstallConfigured: boolean;
    releasePageUrl: string | null;
  }> {
    return tauriInvoke("host_app_update_env");
  }

  async checkNativeAppUpdate(): Promise<{
    currentVersion: string;
    platform: "desktop" | "android" | "ios";
    manifest: unknown;
    changelog: unknown;
    autoInstallReady: boolean;
  }> {
    return tauriInvoke("host_check_app_update");
  }

  async installDesktopUpdate(): Promise<void> {
    await tauriInvoke("host_install_desktop_update");
  }

  async onUpdateProgress(
    handler: (progress: {
      phase: "downloading" | "installing";
      downloadedBytes?: number;
      totalBytes?: number | null;
    }) => void,
  ): Promise<() => void> {
    return tauriListen<{
      phase: "downloading" | "installing";
      downloadedBytes?: number;
      totalBytes?: number | null;
    }>("host://update-progress", (ev) => {
      handler(ev.payload);
    });
  }

  async teardownForAccountSwitch(): Promise<void> {
    await tauriInvoke("host_switch_account_teardown");
  }

  async replyNativeUiRpc(args: {
    requestId: string;
    ok: boolean;
    result?: unknown;
    errorCode?: ClientErrorCode;
    errorMessage?: string;
  }): Promise<void> {
    const extracted =
      args.ok && args.result !== undefined
        ? extractBinaryFromUiReply(args.result)
        : { sanitizedResult: undefined, binaryKey: null, binary: null };
    const header: Record<string, unknown> = {
      requestId: args.requestId,
      ok: args.ok,
      errorCode: args.errorCode ?? null,
      errorMessage: args.errorMessage ?? null,
    };
    if (args.ok && args.result !== undefined) {
      header.result = extracted.sanitizedResult;
    }
    if (extracted.binaryKey !== null) {
      header.binaryKey = extracted.binaryKey;
    }
    const frame = encodeSpacekernelFrame(header, extracted.binary);
    await tauriInvoke("host_rpc_ui_reply", frame);
  }

  async onNativeSafeMode(handler: () => void): Promise<() => void> {
    const unlisten = await tauriListen("host://safe-mode", () => handler());
    return unlisten;
  }

  async onNativeUiRpc(handler: (req: NativeUiRpcRequest) => void): Promise<() => void> {
    const unlisten = await tauriListen<{
      requestId: string;
      nodeId?: number;
      pid: number;
      method: string;
      paramsJson: string;
      connectionId?: string | null;
      binaryBase64?: string | null;
    }>("host://rpc-ui", (ev) => {
      let params: Record<string, unknown> = {};
      try {
        const parsed: unknown = JSON.parse(ev.payload.paramsJson || "{}");
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          params = parsed as Record<string, unknown>;
        }
      } catch {
        params = {};
      }
      if (
        typeof ev.payload.binaryBase64 === "string" &&
        ev.payload.binaryBase64.length > 0 &&
        params.bytes === undefined &&
        params.data === undefined &&
        params.payload === undefined
      ) {
        try {
          params.bytes = base64ToBytes(ev.payload.binaryBase64);
        } catch {
          // Leave params untouched if incoming base64 is malformed.
        }
      }
      handler({
        requestId: ev.payload.requestId,
        nodeId: ev.payload.nodeId,
        pid: ev.payload.pid,
        method: ev.payload.method,
        params,
        connectionId: ev.payload.connectionId,
      });
    });
    return unlisten;
  }
}
