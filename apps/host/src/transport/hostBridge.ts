import { isRemoteServerRuntime, RemoteHostBridge } from "./remoteBridge.ts";
import { isTauriRuntime, TauriHostBridge } from "./tauriBridge.ts";
import type { HostBridge } from "./types.ts";
import { WasmHostBridge } from "./wasmBridge.ts";

let singleton: HostBridge | null = null;

export function getHostBridge(): HostBridge {
  if (!singleton) {
    if (isTauriRuntime()) {
      singleton = new TauriHostBridge();
    } else if (isRemoteServerRuntime()) {
      singleton = new RemoteHostBridge();
    } else {
      singleton = new WasmHostBridge();
    }
  }
  return singleton;
}
