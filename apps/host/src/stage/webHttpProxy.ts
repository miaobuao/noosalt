import { HostClientError } from "../transport/types.ts";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);
const STRIPPED_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "transfer-encoding",
  "origin",
  "cookie",
  "referer",
  "proxy-authorization",
]);

export interface SafeHttpRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
}

export interface HttpTargetPolicyDecision {
  allowed: boolean;
  allowExplicitLoopback?: boolean;
  denyReason?: string;
}

export type HttpTargetPolicyFn = (
  url: URL,
  isRedirect: boolean,
) => Promise<HttpTargetPolicyDecision>;

export function effectiveHttpPort(url: URL): number {
  if (url.port) {
    const parsed = Number(url.port);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) return parsed;
  }
  return url.protocol === "https:" ? 443 : 80;
}

function normalizedOrigin(url: URL): string {
  const scheme = url.protocol.replace(/:$/, "").toLowerCase();
  const port = effectiveHttpPort(url);
  const isDefault = (scheme === "https" && port === 443) || (scheme === "http" && port === 80);
  const host = url.hostname.toLowerCase();
  return isDefault ? `${scheme}://${host}` : `${scheme}://${host}:${port}`;
}

export function isPublicGlobalUnicastIpv4Bytes(a: number, b: number, c: number, _d: number): boolean {
  if (a === 0) return false;
  if (a === 10) return false;
  if (a === 100 && (b & 0xc0) === 64) return false;
  if (a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && c === 0) return false;
  if (a === 192 && b === 0 && c === 2) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a >= 224) return false;
  return true;
}

function parseSingleIpv4IntLiteral(normalized: string): number | null {
  if (!/^(0x[0-9a-f]+|[0-9]+)$/.test(normalized)) return null;
  const parsed = normalized.startsWith("0x")
    ? Number.parseInt(normalized.slice(2), 16)
    : Number.parseInt(normalized, 10);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 0xffffffff) return null;
  return parsed;
}

function parseWhatwgIpv4Part(raw: string): number | null {
  if (!raw) return null;
  if (raw.startsWith("0x") || raw.startsWith("0X")) {
    const rest = raw.slice(2);
    if (!rest) return 0;
    if (!/^[0-9a-fA-F]+$/.test(rest)) return null;
    return Number.parseInt(rest, 16);
  }
  if (raw.length > 1 && raw.startsWith("0")) {
    if (!/^[0-7]+$/.test(raw.slice(1))) return null;
    return Number.parseInt(raw.slice(1), 8);
  }
  if (!/^[0-9]+$/.test(raw)) return null;
  return Number.parseInt(raw, 10);
}

function parseWhatwgIpv4Bytes(normalized: string): [number, number, number, number] | null {
  const parts = normalized.split(".");
  if (parts.length === 0 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    const val = parseWhatwgIpv4Part(part);
    if (val === null || val < 0) return null;
    nums.push(val);
  }
  const lastIdx = nums.length - 1;
  for (let i = 0; i < lastIdx; i++) {
    if (nums[i]! > 255) return null;
  }
  const shiftBits = 8 * (5 - nums.length);
  const maxLast = 2 ** shiftBits;
  if (nums[lastIdx]! >= maxLast) return null;
  let value = nums[lastIdx]!;
  for (let i = 0; i < lastIdx; i++) {
    value += nums[i]! * 2 ** (8 * (3 - i));
  }
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}

function stripHostDecorations(host: string): string {
  let normalized = host.trim().toLowerCase();
  if (normalized.startsWith("[") && normalized.endsWith("]")) {
    normalized = normalized.slice(1, -1);
  }
  const zoneIdx = normalized.indexOf("%");
  if (zoneIdx >= 0) normalized = normalized.slice(0, zoneIdx);
  while (normalized.endsWith(".")) normalized = normalized.slice(0, -1);
  return normalized;
}

export function isLoopbackOrUnspecifiedHostLiteral(host: string): boolean {
  const normalized = stripHostDecorations(host);
  if (!normalized) return true;
  if (normalized === "localhost" || normalized.endsWith(".localhost")) return true;
  if (
    normalized === "::1" ||
    normalized === "::" ||
    normalized === "0:0:0:0:0:0:0:1" ||
    normalized === "0:0:0:0:0:0:0:0"
  ) {
    return true;
  }
  if (normalized.startsWith("::ffff:")) {
    const tail = normalized.slice("::ffff:".length);
    if (tail.includes(".")) return isLoopbackOrUnspecifiedHostLiteral(tail);
    const parts = tail.split(":");
    if (parts.length === 2) {
      const hi = Number.parseInt(parts[0]!, 16);
      const lo = Number.parseInt(parts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo) && hi <= 0xffff && lo <= 0xffff) {
        const firstOctet = (hi >> 8) & 0xff;
        return firstOctet === 127 || firstOctet === 0;
      }
    }
  }
  const ipv4 = parseWhatwgIpv4Bytes(normalized);
  if (ipv4) {
    return ipv4[0] === 127 || ipv4[0] === 0;
  }
  const singleInt = parseSingleIpv4IntLiteral(normalized);
  if (singleInt !== null) {
    const first = (singleInt >>> 24) & 0xff;
    return first === 127 || first === 0;
  }
  return false;
}

export function isPrivateOrReservedHostLiteral(host: string): boolean {
  if (isLoopbackOrUnspecifiedHostLiteral(host)) return true;
  const normalized = stripHostDecorations(host);
  if (normalized.startsWith("::ffff:")) {
    const tail = normalized.slice("::ffff:".length);
    if (tail.includes(".")) return isPrivateOrReservedHostLiteral(tail);
    const parts = tail.split(":");
    if (parts.length === 2) {
      const hi = Number.parseInt(parts[0]!, 16);
      const lo = Number.parseInt(parts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo) && hi <= 0xffff && lo <= 0xffff) {
        return !isPublicGlobalUnicastIpv4Bytes(
          (hi >> 8) & 0xff,
          hi & 0xff,
          (lo >> 8) & 0xff,
          lo & 0xff,
        );
      }
    }
  }
  const ipv4 = parseWhatwgIpv4Bytes(normalized);
  if (ipv4) {
    return !isPublicGlobalUnicastIpv4Bytes(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
  }
  const singleInt = parseSingleIpv4IntLiteral(normalized);
  if (singleInt !== null) {
    return !isPublicGlobalUnicastIpv4Bytes(
      (singleInt >>> 24) & 0xff,
      (singleInt >>> 16) & 0xff,
      (singleInt >>> 8) & 0xff,
      singleInt & 0xff,
    );
  }
  if (normalized.includes(":")) {
    const groups = normalized.split(":");
    const g0 = Number.parseInt(groups[0] ?? "", 16);
    if (!Number.isFinite(g0) || (g0 & 0xe000) !== 0x2000) return true;
    const g1 = groups.length > 1 ? Number.parseInt(groups[1] ?? "0", 16) || 0 : 0;
    if (g0 === 0x2001 && (g1 === 0x0db8 || g1 === 0x0000)) return true;
    if (g0 === 0x2002) {
      const g2 = groups.length > 2 ? Number.parseInt(groups[2] ?? "0", 16) || 0 : 0;
      return !isPublicGlobalUnicastIpv4Bytes(
        (g1 >> 8) & 0xff,
        g1 & 0xff,
        (g2 >> 8) & 0xff,
        g2 & 0xff,
      );
    }
  }
  return false;
}

export function parseSafeHttpRequest(args: {
  url: string;
  method?: string;
  headers?: Record<string, string>;
}): SafeHttpRequest {
  const trimmed = args.url.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new HostClientError("InvalidInput", `Invalid HTTP(S) URL: "${args.url}"`);
  }
  if ((parsed.protocol !== "https:" && parsed.protocol !== "http:") || !parsed.hostname) {
    throw new HostClientError("InvalidInput", `Invalid HTTP(S) URL: "${args.url}"`);
  }
  if (parsed.username || parsed.password) {
    throw new HostClientError("InvalidInput", "Credentials in HTTP(S) URL are forbidden");
  }
  const upperMethod = (args.method ?? "GET").trim().toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) {
    throw new HostClientError("InvalidInput", `Unsupported HTTP method: "${args.method}"`);
  }
  const cleanHeaders: Record<string, string> = {};
  for (const [rawKey, rawVal] of Object.entries(args.headers ?? {})) {
    const k = rawKey.trim();
    const v = String(rawVal ?? "");
    if (!k) continue;
    if (k.includes("\r") || k.includes("\n") || v.includes("\r") || v.includes("\n")) {
      throw new HostClientError("InvalidInput", "Header contains forbidden newline character");
    }
    const low = k.toLowerCase();
    if (
      STRIPPED_HEADERS.has(low) ||
      low.startsWith("x-spacekernel-") ||
      low.startsWith("sec-fetch-")
    ) {
      continue;
    }
    cleanHeaders[k] = v;
  }
  return { url: parsed.href, method: upperMethod, headers: cleanHeaders };
}

interface ActiveStream {
  pid: number;
  controller: AbortController;
  aborted: boolean;
  revoked: boolean;
  errorDelivered: boolean;
  onError: (errorCode: string, errorMessage: string) => void;
}

export class WebHostHttpProxy {
  private readonly streams = new Map<string, ActiveStream>();

  startStream(args: {
    pid: number;
    streamId: string;
    request: SafeHttpRequest;
    body: unknown;
    targetPolicy?: HttpTargetPolicyFn;
    onMeta: (status: number, contentType: string) => void;
    onChunk: (chunk: Uint8Array) => void;
    onDone: () => void;
    onError: (errorCode: string, errorMessage: string) => void;
  }): void {
    const key = `${args.pid}:${args.streamId}`;
    const controller = new AbortController();
    const active: ActiveStream = {
      pid: args.pid,
      controller,
      aborted: false,
      revoked: false,
      errorDelivered: false,
      onError: args.onError,
    };
    this.streams.set(key, active);

    const deliverError = (code: string, message: string) => {
      if (active.errorDelivered) return;
      active.errorDelivered = true;
      args.onError(code, message);
    };

    void (async () => {
      try {
        // Canonicalize via browser WHATWG URL parser first so octal/hex/shortened
        // IPv4 forms (0177.0.0.1, 127.1, 012.0.0.1) match fetch() behavior.
        const canonical = new URL(args.request.url);
        const pageOrigin = window.location.origin.trim().toLowerCase();
        if (
          pageOrigin &&
          (canonical.origin.trim().toLowerCase() === pageOrigin ||
            normalizedOrigin(canonical) === pageOrigin)
        ) {
          throw new HostClientError(
            "PermissionDenied",
            "Refused same-origin request targeting host web origin",
          );
        }

        let allowExplicitLoopback = false;
        if (args.targetPolicy) {
          const decision = await args.targetPolicy(canonical, false);
          if (!decision.allowed) {
            throw new HostClientError(
              "PermissionDenied",
              decision.denyReason ??
                `HTTP target "${canonical.hostname}:${effectiveHttpPort(canonical)}" denied by policy`,
            );
          }
          allowExplicitLoopback = Boolean(decision.allowExplicitLoopback);
        }

        if (isPrivateOrReservedHostLiteral(canonical.hostname)) {
          if (!allowExplicitLoopback || !isLoopbackOrUnspecifiedHostLiteral(canonical.hostname)) {
            throw new HostClientError(
              "PermissionDenied",
              `Refused request to non-public host literal "${canonical.hostname}"`,
            );
          }
        }

        const init: RequestInit = {
          method: args.request.method,
          headers: args.request.headers,
          signal: controller.signal,
          redirect: "error",
          credentials: "omit",
        };
        if (
          args.request.method !== "GET" &&
          args.request.method !== "HEAD" &&
          args.body !== null &&
          args.body !== undefined
        ) {
          if (typeof args.body === "string") {
            init.body = args.body;
          } else if (args.body instanceof Uint8Array) {
            init.body = args.body.slice().buffer;
          } else {
            init.body = JSON.stringify(args.body);
          }
        }

        const resp = await fetch(canonical.href, init).catch((fetchErr: unknown) => {
          if (active.aborted) throw fetchErr;
          const baseMsg = fetchErr instanceof Error ? fetchErr.message : String(fetchErr);
          const pageProto =
            typeof window !== "undefined" ? window.location.protocol.toLowerCase() : "";
          let hint: string;
          if (pageProto === "https:" && canonical.protocol === "http:") {
            hint =
              "Browser blocked mixed-content HTTP request from an HTTPS page. Use an HTTPS endpoint or the desktop app.";
          } else if (isLoopbackOrUnspecifiedHostLiteral(canonical.hostname)) {
            hint =
              "Local endpoint unreachable or blocked by browser CORS / Private Network Access. Enable CORS on the local server or use the desktop app.";
          } else {
            hint =
              "Browser blocked or could not complete the request (often due to remote CORS headers, a disallowed HTTP redirect, TLS error, or being offline). Use a CORS-enabled endpoint or the desktop app.";
          }
          throw new HostClientError("NetworkError", `${baseMsg}. ${hint}`);
        });
        if (active.aborted) return;

        args.onMeta(resp.status, resp.headers.get("content-type") ?? "");
        if (!resp.body) {
          const buf = new Uint8Array(await resp.arrayBuffer());
          if (!active.aborted) {
            if (buf.byteLength > 0) args.onChunk(buf);
            args.onDone();
          }
          return;
        }

        const reader = resp.body.getReader();
        try {
          while (!active.aborted) {
            const step = await reader.read();
            if (active.aborted || step.done) break;
            if (step.value && step.value.byteLength > 0) {
              args.onChunk(step.value);
            }
          }
        } finally {
          try {
            reader.releaseLock();
          } catch {
            // Ignore lock release failure.
          }
        }
        if (!active.aborted) {
          args.onDone();
        }
      } catch (err) {
        if (active.revoked) {
          deliverError("PermissionDenied", "HTTP permission revoked");
        } else if (!active.aborted) {
          if (err instanceof HostClientError) {
            deliverError(err.code, err.message);
          } else {
            deliverError("NetworkError", err instanceof Error ? err.message : String(err));
          }
        }
      } finally {
        this.streams.delete(key);
      }
    })();
  }

  abortStream(pid: number, streamId: string): void {
    const entry = this.streams.get(`${pid}:${streamId}`);
    if (!entry) return;
    this.streams.delete(`${pid}:${streamId}`);
    entry.aborted = true;
    try {
      entry.controller.abort();
    } catch {
      // Ignore abort error.
    }
  }

  abortAllForPid(pid: number): void {
    for (const [k, entry] of Array.from(this.streams.entries())) {
      if (entry.pid !== pid) continue;
      this.streams.delete(k);
      entry.aborted = true;
      entry.revoked = true;
      if (!entry.errorDelivered) {
        entry.errorDelivered = true;
        try {
          entry.onError("PermissionDenied", "HTTP permission revoked");
        } catch {
          // Ignore callback error.
        }
      }
      try {
        entry.controller.abort();
      } catch {
        // Ignore abort error.
      }
    }
  }

  disposeAll(): void {
    for (const entry of this.streams.values()) {
      entry.aborted = true;
      try {
        entry.controller.abort();
      } catch {
        // Ignore abort error.
      }
    }
    this.streams.clear();
  }
}
