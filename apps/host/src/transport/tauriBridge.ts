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

function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    out += String.fromCharCode(...slice);
  }
  return btoa(out);
}

function base64ToBytes(b64: string): Uint8Array {
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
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
    const response = await tauriInvoke<TauriInvokeResultWire>("host_invoke", {
      command,
      paramsJson: JSON.stringify(params),
      binaryBase64: binary !== null ? bytesToBase64(binary) : null,
    });
    if (!response.ok) {
      throw new HostClientError(
        response.code ?? "Internal",
        response.message ?? `command '${command}' failed`,
      );
    }
    return {
      result: response.result as T,
      binary:
        response.binaryBase64 !== undefined && response.binaryBase64 !== null
          ? base64ToBytes(response.binaryBase64)
          : null,
    };
  }

  async subscribeEvents(
    nodeId: number,
    cursor: number,
    onBatch: (batch: WatchBatch) => void,
  ): Promise<() => void> {
    const subId = await tauriInvoke<string>("host_subscribe_events", { nodeId, cursor });
    const unlisten = await tauriListen<{ subId: string; batch: WatchBatch }>(
      "host://batch",
      (ev) => {
        if (ev.payload.subId === subId) {
          onBatch(ev.payload.batch);
        }
      },
    );
    return () => {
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
    await tauriInvoke("host_rpc_ui_reply", {
      reply: {
        requestId: args.requestId,
        ok: args.ok,
        resultJson: args.result !== undefined ? JSON.stringify(args.result) : null,
        errorCode: args.errorCode ?? null,
        errorMessage: args.errorMessage ?? null,
      },
    });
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
