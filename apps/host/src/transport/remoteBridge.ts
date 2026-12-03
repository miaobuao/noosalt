import {
  type ClientErrorCode,
  type HostBridge,
  HostClientError,
  type HostInvokeResponse,
  type RemoteAuthBridge,
  type RemoteAuthStatus,
  type WatchBatch,
} from "./types.ts";

const SPACEKERNEL_FRAME_MIME = "application/x-spacekernel-frame";
const CSRF_HEADER = "X-Host-Csrf";

export class RemoteAuthError extends Error {
  readonly code: "Unauthorized" | "RateLimited" | "Forbidden" | "NetworkError";
  readonly retryAfterSecs?: number;

  constructor(
    code: "Unauthorized" | "RateLimited" | "Forbidden" | "NetworkError",
    message: string,
    retryAfterSecs?: number,
  ) {
    super(message);
    this.name = "RemoteAuthError";
    this.code = code;
    this.retryAfterSecs = retryAfterSecs;
  }
}

export function isRemoteServerRuntime(): boolean {
  if (typeof document === "undefined") return false;
  return (
    document.querySelector('meta[name="space-host-mode"]')?.getAttribute("content") === "remote"
  );
}

function encodeInvokeFrame(
  command: string,
  params: Record<string, unknown>,
  binary: Uint8Array | null,
): ArrayBuffer {
  const headerBytes = new TextEncoder().encode(JSON.stringify({ command, params }));
  const binLen = binary ? binary.byteLength : 0;
  const buf = new ArrayBuffer(4 + headerBytes.byteLength + binLen);
  const view = new DataView(buf);
  view.setUint32(0, headerBytes.byteLength, false);
  const out = new Uint8Array(buf);
  out.set(headerBytes, 4);
  if (binary && binLen > 0) {
    out.set(binary, 4 + headerBytes.byteLength);
  }
  return buf;
}

function decodeInvokeFrame(buf: ArrayBuffer): {
  header: { ok: boolean; result?: unknown; code?: ClientErrorCode; message?: string };
  binary: Uint8Array | null;
} {
  if (buf.byteLength < 4) {
    throw new HostClientError("Internal", "truncated remote host response frame");
  }
  const view = new DataView(buf);
  const headerLen = view.getUint32(0, false);
  const headerEnd = 4 + headerLen;
  if (headerLen === 0 || headerEnd > buf.byteLength) {
    throw new HostClientError("Internal", "malformed remote host response frame header");
  }
  const headerText = new TextDecoder("utf-8").decode(new Uint8Array(buf, 4, headerLen));
  const header = JSON.parse(headerText) as {
    ok: boolean;
    result?: unknown;
    code?: ClientErrorCode;
    message?: string;
  };
  const binary =
    headerEnd < buf.byteLength ? new Uint8Array(buf.slice(headerEnd)) : null;
  return { header, binary };
}

export class RemoteHostBridge implements HostBridge {
  readonly kind = "remote" as const;

  private csrfToken: string | null = null;
  private rootDirValue = "remote-workspace";
  private readonly unauthorizedListeners = new Set<() => void>();

  readonly remoteAuth: RemoteAuthBridge = {
    status: async (): Promise<RemoteAuthStatus> => {
      let res: Response;
      try {
        res = await fetch("/_host/auth/status", {
          method: "GET",
          credentials: "same-origin",
          cache: "no-store",
        });
      } catch (err) {
        throw new RemoteAuthError(
          "NetworkError",
          err instanceof Error ? err.message : "Network error",
        );
      }
      if (!res.ok) {
        throw new RemoteAuthError("NetworkError", `Auth status failed (${res.status})`);
      }
      const data = (await res.json()) as RemoteAuthStatus;
      if (data.authenticated) {
        this.csrfToken = data.csrfToken ?? null;
        if (typeof data.rootDir === "string" && data.rootDir.length > 0) {
          this.rootDirValue = data.rootDir;
        }
      } else {
        this.csrfToken = null;
      }
      return data;
    },

    login: async (secret: string): Promise<RemoteAuthStatus> => {
      let res: Response;
      try {
        res = await fetch("/_host/auth/login", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ secret }),
        });
      } catch (err) {
        throw new RemoteAuthError(
          "NetworkError",
          err instanceof Error ? err.message : "Network error",
        );
      }

      const payload = (await res.json().catch(() => ({}))) as {
        authenticated?: boolean;
        csrfToken?: string;
        rootDir?: string;
        code?: string;
        message?: string;
        retryAfterSecs?: number;
      };

      if (res.status === 429) {
        const retryHeader = Number(res.headers.get("Retry-After") ?? "0");
        const retrySecs =
          typeof payload.retryAfterSecs === "number" && payload.retryAfterSecs > 0
            ? payload.retryAfterSecs
            : retryHeader > 0
              ? retryHeader
              : 60;
        throw new RemoteAuthError(
          "RateLimited",
          payload.message ?? "Too many failed attempts",
          retrySecs,
        );
      }
      if (res.status === 401) {
        throw new RemoteAuthError("Unauthorized", payload.message ?? "Invalid access secret");
      }
      if (res.status === 403) {
        throw new RemoteAuthError("Forbidden", payload.message ?? "Access denied");
      }
      if (!res.ok || !payload.authenticated) {
        throw new RemoteAuthError(
          "NetworkError",
          payload.message ?? `Login failed (${res.status})`,
        );
      }

      this.csrfToken = payload.csrfToken ?? null;
      if (typeof payload.rootDir === "string" && payload.rootDir.length > 0) {
        this.rootDirValue = payload.rootDir;
      }
      return {
        authenticated: true,
        csrfToken: payload.csrfToken,
        rootDir: payload.rootDir,
      };
    },

    logout: async (): Promise<void> => {
      try {
        await fetch("/_host/auth/logout", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          headers: this.csrfToken ? { [CSRF_HEADER]: this.csrfToken } : {},
        });
      } finally {
        this.csrfToken = null;
        this.notifyUnauthorized();
      }
    },

    onUnauthorized: (fn: () => void): (() => void) => {
      this.unauthorizedListeners.add(fn);
      return () => {
        this.unauthorizedListeners.delete(fn);
      };
    },
  };

  private notifyUnauthorized(): void {
    for (const listener of this.unauthorizedListeners) {
      try {
        listener();
      } catch {
        // Isolate listener failures.
      }
    }
  }

  async init(): Promise<void> {
    if (!this.csrfToken) {
      const status = await this.remoteAuth.status();
      if (!status.authenticated) {
        this.notifyUnauthorized();
        throw new HostClientError("SessionInvalidated", "Remote host authentication required");
      }
    }
  }

  async defaultRootDir(): Promise<string> {
    return this.rootDirValue;
  }

  async invoke<T = unknown>(
    command: string,
    params: Record<string, unknown> = {},
    binary: Uint8Array | null = null,
  ): Promise<HostInvokeResponse<T>> {
    return this.invokeWithRetry<T>(command, params, binary, true);
  }

  private async invokeWithRetry<T>(
    command: string,
    params: Record<string, unknown>,
    binary: Uint8Array | null,
    allowCsrfRetry: boolean,
  ): Promise<HostInvokeResponse<T>> {
    const body = encodeInvokeFrame(command, params, binary);
    let res: Response;
    try {
      res = await fetch("/_host/invoke", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: {
          "Content-Type": SPACEKERNEL_FRAME_MIME,
          [CSRF_HEADER]: this.csrfToken ?? "",
        },
        body,
      });
    } catch (err) {
      throw new HostClientError(
        "NetworkError",
        err instanceof Error ? err.message : `Remote invoke '${command}' failed`,
      );
    }

    if (res.status === 401) {
      this.csrfToken = null;
      this.notifyUnauthorized();
      throw new HostClientError("SessionInvalidated", "Remote session expired");
    }

    if (res.status === 403 && allowCsrfRetry) {
      const status = await this.remoteAuth.status().catch(() => ({ authenticated: false }));
      if (status.authenticated && this.csrfToken) {
        return this.invokeWithRetry<T>(command, params, binary, false);
      }
      this.csrfToken = null;
      this.notifyUnauthorized();
      throw new HostClientError("SessionInvalidated", "Remote session authentication required");
    }

    const contentType = res.headers.get("content-type") ?? "";
    if (!res.ok && !contentType.includes(SPACEKERNEL_FRAME_MIME)) {
      const errJson = (await res.json().catch(() => ({}))) as {
        code?: ClientErrorCode;
        message?: string;
      };
      throw new HostClientError(
        errJson.code ?? "Internal",
        errJson.message ?? `Remote command '${command}' failed (${res.status})`,
      );
    }

    const rawBuf = await res.arrayBuffer();
    const { header, binary: respBin } = decodeInvokeFrame(rawBuf);
    if (!header.ok) {
      throw new HostClientError(
        header.code ?? "Internal",
        header.message ?? `command '${command}' failed`,
      );
    }
    return {
      result: header.result as T,
      binary: respBin,
    };
  }

  async subscribeEvents(
    nodeId: number,
    cursor: number,
    onBatch: (batch: WatchBatch) => void,
  ): Promise<() => void> {
    let closed = false;
    let activeWs: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let nextCursor = cursor;
    let attempt = 0;

    const connect = () => {
      if (closed) return;
      const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${wsProto}//${window.location.host}/_host/events?nodeId=${encodeURIComponent(String(nodeId))}&cursor=${encodeURIComponent(String(nextCursor))}`;
      const ws = new WebSocket(wsUrl);
      activeWs = ws;

      ws.onopen = () => {
        attempt = 0;
      };

      ws.onmessage = (ev) => {
        if (closed || typeof ev.data !== "string") return;
        try {
          const parsed = JSON.parse(ev.data) as WatchBatch & { type?: string };
          if (parsed.type === "error") return;
          if (typeof parsed.nextCursor === "number") {
            nextCursor = parsed.nextCursor;
          }
          onBatch(parsed);
        } catch {
          // Ignore malformed event frames.
        }
      };

      ws.onclose = () => {
        if (activeWs === ws) {
          activeWs = null;
        }
        if (closed) return;
        attempt += 1;
        const delayMs = Math.min(1000 * 2 ** Math.min(attempt - 1, 4), 10_000);
        reconnectTimer = window.setTimeout(() => {
          reconnectTimer = null;
          if (closed) return;
          void this.remoteAuth
            .status()
            .then((st) => {
              if (closed) return;
              if (!st.authenticated) {
                this.notifyUnauthorized();
                return;
              }
              connect();
            })
            .catch(() => {
              if (!closed) connect();
            });
        }, delayMs);
      };
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (activeWs) {
        try {
          activeWs.close();
        } catch {
          // Ignore socket close errors on teardown.
        }
        activeWs = null;
      }
    };
  }
}
