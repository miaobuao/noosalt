import { isTauriRuntime, TauriHostBridge } from "./tauriBridge.ts";
import type { HostBridge } from "./types.ts";
import { WasmHostBridge } from "./wasmBridge.ts";

let singleton: HostBridge | null = null;

export function getHostBridge(): HostBridge {
  if (!singleton) {
    singleton = isTauriRuntime() ? new TauriHostBridge() : new WasmHostBridge();
  }
  return singleton;
}
