import {
  type ClientErrorCode,
  type HostBridge,
  HostClientError,
  type HostInvokeResponse,
  type HostVersionManifest,
  type WatchBatch,
} from "./types.ts";

interface PendingCall {
  resolve: (value: HostInvokeResponse) => void;
  reject: (reason: Error) => void;
}

interface PendingSubAck {
  resolve: () => void;
  reject: (reason: Error) => void;
}

const DEFAULT_MANIFEST: HostVersionManifest = {
  buildId: "dev",
  workerScript: "/host_worker.js",
  hostWasmJs: "/pkg/host_wasm.js",
  hostWasmBg: "/pkg/host_wasm_bg.wasm",
  shellWasmJs: "/pkg/space_shell_wasm.js",
  shellWasmBg: "/pkg/space_shell_wasm_bg.wasm",
};

async function fetchVersionManifest(): Promise<HostVersionManifest | null> {
  try {
    const res = await fetch("/version.json", { cache: "no-store" });
    if (!res.ok) return null;
    const raw: unknown = await res.json();
    if (!raw || typeof raw !== "object") return null;
    const rec = raw as Record<string, unknown>;
    if (
      typeof rec.buildId === "string" &&
      typeof rec.workerScript === "string" &&
      typeof rec.hostWasmJs === "string" &&
      typeof rec.hostWasmBg === "string"
    ) {
      return {
        version: typeof rec.version === "string" ? rec.version : undefined,
        buildId: rec.buildId,
        workerScript: rec.workerScript,
        hostWasmJs: rec.hostWasmJs,
        hostWasmBg: rec.hostWasmBg,
        shellWasmJs: typeof rec.shellWasmJs === "string" ? rec.shellWasmJs : undefined,
        shellWasmBg: typeof rec.shellWasmBg === "string" ? rec.shellWasmBg : undefined,
        pushSwWasmBg: typeof rec.pushSwWasmBg === "string" ? rec.pushSwWasmBg : undefined,
      };
    }
  } catch {
    // Dev server or offline boot without version.json falls back to default paths.
  }
  return null;
}

export class WasmHostBridge implements HostBridge {
  readonly kind = "web" as const;

  private worker: Worker | null = null;
  private initPromise: Promise<void> | null = null;
  private nextCallId = 1;
  private nextSubId = 1;
  private readonly pendingCalls = new Map<number, PendingCall>();
  private readonly pendingSubAcks = new Map<number, PendingSubAck>();
  private readonly subscriptions = new Map<number, (batch: WatchBatch) => void>();
  private manifest: HostVersionManifest = DEFAULT_MANIFEST;
  private readonly versionListeners = new Set<(latestBuildId: string) => void>();
  private versionPollTimer: number | null = null;
  private focusHandler: (() => void) | null = null;
  private mismatchNotified = false;

  getManifest(): HostVersionManifest {
    return this.manifest;
  }

  async init(): Promise<void> {
    if (this.initPromise) return this.initPromise;
    this.initPromise = this.bootWorker();
    return this.initPromise;
  }

  private failAllAndReset(code: ClientErrorCode, message: string, targetWorker?: Worker): void {
    const err = new HostClientError(code, message);
    for (const [, pending] of this.pendingCalls) {
      pending.reject(err);
    }
    this.pendingCalls.clear();
    for (const [, pendingSub] of this.pendingSubAcks) {
      pendingSub.reject(err);
    }
    this.pendingSubAcks.clear();
    this.subscriptions.clear();
    const w = targetWorker ?? this.worker;
    if (w) {
      w.onerror = null;
      w.onmessage = null;
      try {
        w.terminate();
      } catch {
        // Ignore termination failures on an already-crashed worker.
      }
    }
    if (!targetWorker || this.worker === targetWorker) {
      this.worker = null;
      this.initPromise = null;
    }
  }

  private async bootWorker(): Promise<void> {
    const loaded = await fetchVersionManifest();
    if (loaded) {
      this.manifest = loaded;
    }

    const workerUrl = new URL(this.manifest.workerScript, window.location.href).href;
    const worker = new Worker(workerUrl);
    this.worker = worker;

    await new Promise<void>((resolve, reject) => {
      let settled = false;

      worker.onerror = (ev) => {
        const message = ev.message || "Web Worker crashed";
        if (!settled) {
          settled = true;
          reject(new HostClientError("Internal", message));
        }
        this.failAllAndReset("Internal", message, worker);
      };

      worker.onmessage = (ev: MessageEvent<unknown>) => {
        const msg = ev.data;
        if (!msg || typeof msg !== "object") return;
        const rec = msg as Record<string, unknown>;
        const type = rec.type;

        if (type === "ready") {
          if (!settled) {
            settled = true;
            resolve();
          }
          return;
        }
        if (type === "init-error") {
          const message = typeof rec.message === "string" ? rec.message : "WASM worker init failed";
          if (!settled) {
            settled = true;
            reject(new HostClientError("Internal", message));
          }
          this.failAllAndReset("Internal", message, worker);
          return;
        }
        if (type === "subscribe-ack") {
          const subId = Number(rec.subId);
          const pendingSub = this.pendingSubAcks.get(subId);
          if (!pendingSub) return;
          this.pendingSubAcks.delete(subId);
          const resultJson = typeof rec.resultJson === "string" ? rec.resultJson : "";
          try {
            const parsed = JSON.parse(resultJson) as {
              ok?: boolean;
              code?: ClientErrorCode;
              message?: string;
            };
            if (parsed.ok === false) {
              this.subscriptions.delete(subId);
              pendingSub.reject(
                new HostClientError(
                  parsed.code ?? "Internal",
                  parsed.message ?? "event subscription failed",
                ),
              );
            } else {
              pendingSub.resolve();
            }
          } catch (err) {
            this.subscriptions.delete(subId);
            pendingSub.reject(
              new HostClientError("Internal", `malformed subscribe-ack: ${String(err)}`),
            );
          }
          return;
        }
        if (type === "response") {
          const id = Number(rec.id);
          const pending = this.pendingCalls.get(id);
          if (!pending) return;
          this.pendingCalls.delete(id);
          const headerJson = typeof rec.headerJson === "string" ? rec.headerJson : "";
          const binary = rec.binary instanceof Uint8Array ? rec.binary : null;
          try {
            const parsed = JSON.parse(headerJson) as {
              ok: boolean;
              result?: unknown;
              code?: ClientErrorCode;
              message?: string;
            };
            if (parsed.ok) {
              pending.resolve({ result: parsed.result, binary });
            } else {
              pending.reject(
                new HostClientError(
                  parsed.code ?? "Internal",
                  parsed.message ?? "host command failed",
                ),
              );
            }
          } catch (err) {
            pending.reject(new HostClientError("Internal", `malformed bridge response: ${String(err)}`));
          }
          return;
        }
        if (type === "event") {
          const subId = Number(rec.subId);
          const handler = this.subscriptions.get(subId);
          if (!handler) return;
          const batchJson = typeof rec.batchJson === "string" ? rec.batchJson : "";
          const binaries = Array.isArray(rec.binaries) ? rec.binaries : null;
          try {
            const batch = JSON.parse(batchJson) as WatchBatch;
            if (binaries && Array.isArray(batch.serviceEvents)) {
              for (let i = 0; i < batch.serviceEvents.length && i < binaries.length; i++) {
                const bin = binaries[i];
                const sev = batch.serviceEvents[i];
                if (sev && bin instanceof Uint8Array) {
                  sev.binaryPayload = bin;
                }
              }
            }
            handler(batch);
          } catch {
            // Ignore malformed event batch.
          }
        }
      };

      worker.postMessage({
        type: "init",
        jsUrl: this.manifest.hostWasmJs,
        wasmUrl: this.manifest.hostWasmBg,
      });
    });

    this.startVersionWatcher();
  }

  private startVersionWatcher(): void {
    if (this.manifest.buildId === "dev") return;
    const checkVersion = async () => {
      if (this.mismatchNotified) return;
      const latest = await fetchVersionManifest();
      if (latest && latest.buildId !== this.manifest.buildId) {
        this.mismatchNotified = true;
        for (const listener of this.versionListeners) {
          listener(latest.buildId);
        }
      }
    };
    this.focusHandler = () => {
      void checkVersion();
    };
    window.addEventListener("focus", this.focusHandler);
    this.versionPollTimer = window.setInterval(() => {
      void checkVersion();
    }, 60_000);
  }

  onVersionMismatch(handler: (latestBuildId: string) => void): () => void {
    this.versionListeners.add(handler);
    return () => {
      this.versionListeners.delete(handler);
    };
  }

  async defaultRootDir(): Promise<string> {
    try {
      const params = new URLSearchParams(window.location.search || "");
      const raw = (params.get("profile") ?? "").replace(/[^a-zA-Z0-9_-]/g, "");
      const profile = raw.length > 0 ? raw : "default";
      return `web-${profile}`;
    } catch {
      return "web-default";
    }
  }

  async invoke<T = unknown>(
    command: string,
    params: Record<string, unknown> = {},
    binary: Uint8Array | null = null,
  ): Promise<HostInvokeResponse<T>> {
    await this.init();
    const worker = this.worker;
    if (!worker) {
      throw new HostClientError("Internal", "host worker unavailable");
    }
    const id = this.nextCallId++;
    const paramsJson = JSON.stringify(params);

    return new Promise<HostInvokeResponse<T>>((resolve, reject) => {
      this.pendingCalls.set(id, {
        resolve: resolve as (value: HostInvokeResponse) => void,
        reject,
      });
      if (binary !== null) {
        const owned = binary.slice();
        worker.postMessage(
          { type: "invoke", id, command, paramsJson, binary: owned },
          owned.byteLength > 0 ? [owned.buffer] : [],
        );
      } else {
        worker.postMessage({ type: "invoke", id, command, paramsJson, binary: null });
      }
    });
  }

  async subscribeEvents(
    nodeId: number,
    cursor: number,
    onBatch: (batch: WatchBatch) => void,
  ): Promise<() => void> {
    await this.init();
    const worker = this.worker;
    if (!worker) {
      throw new HostClientError("Internal", "host worker unavailable");
    }
    const subId = this.nextSubId++;
    this.subscriptions.set(subId, onBatch);
    await new Promise<void>((resolve, reject) => {
      this.pendingSubAcks.set(subId, { resolve, reject });
      worker.postMessage({ type: "subscribe", subId, nodeId, cursor });
    });
    return () => {
      this.subscriptions.delete(subId);
      if (this.worker === worker) {
        worker.postMessage({ type: "unsubscribe", subId });
      }
    };
  }

  releaseForHandover(): void {
    this.failAllAndReset("Cancelled", "workspace handed over to another tab");
  }

  dispose(): void {
    if (this.versionPollTimer !== null) {
      clearInterval(this.versionPollTimer);
      this.versionPollTimer = null;
    }
    if (this.focusHandler) {
      window.removeEventListener("focus", this.focusHandler);
      this.focusHandler = null;
    }
    this.failAllAndReset("Cancelled", "host bridge disposed");
  }
}
