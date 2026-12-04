// Cloudflare Worker for the equal-peer BlindDrop DHT Seed Directory.
//
// Free-tier design:
// - POST /v1/heartbeat: verifies self-signed BlindDhtNodeCardV1 (canonical CBOR + S/Kademlia
//   16-bit BLAKE3 PoW + Ed25519) at the edge BEFORE touching D1, hashes IPv4 /24 or IPv6 /48
//   subnet with HMAC-SHA256 (zero raw IP persistence), and executes a single atomic conditional
//   D1 UPSERT.
// - GET /v1/volunteers.json, GET /v1/relays.json & GET /v1/push-agents.json: serve CDN-cached
//   JSON snapshots (Cache-Control + caches.default + content-hashed ETag) with time-windowed
//   rotating stratified DHT seed sampling capped per subnet.
// - Cron (every 15 min): prunes stale rows (>24h) and optionally publishes static `volunteers.json`
//   to R2 (`SNAPSHOT_BUCKET`) so public reads never touch Worker invocations.

import {
  MAX_DHT_CARD_BYTES,
  bytesToHex,
  hexToBytes,
  verifyDhtNodeCardCbor,
} from "./card.ts";
import {
  DEFAULT_DIRECTORY_CONFIG,
  type D1DatabaseLike,
  type DirectoryConfig,
  buildDhtSeedSnapshot,
  ingestHeartbeat,
  listActivePushAgents,
  listActiveRelays,
  pruneStaleNodes,
} from "./store.ts";
import { canonicalSubnetPrefix, computeSubnetHash, requireSubnetHmacSalt } from "./subnet.ts";

export interface R2BucketLike {
  put(
    key: string,
    value: string | ArrayBuffer | Uint8Array,
    options?: {
      httpMetadata?: {
        contentType?: string;
        cacheControl?: string;
      };
    },
  ): Promise<unknown>;
  get(key: string): Promise<{ text(): Promise<string> } | null>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface DirectoryEnv {
  DB: D1DatabaseLike;
  SNAPSHOT_BUCKET?: R2BucketLike;
  SUBNET_HMAC_SALT?: string;
  ACTIVE_TTL_MS?: string;
  STALE_RETENTION_MS?: string;
  SUBNET_MAX_PER_SNAPSHOT?: string;
  SUBNET_MAX_ACTIVE_ENDPOINTS?: string;
  SNAPSHOT_LIMIT?: string;
  SNAPSHOT_CACHE_SECONDS?: string;
  MIN_REFRESH_WRITE_INTERVAL_MS?: string;
  ROTATION_WINDOW_MS?: string;
}

export interface DirectoryRequestOptions {
  /** Explicit test-only client IP override; never populated in production Worker `fetch`. */
  testClientIp?: string;
}

const MAX_HEARTBEAT_HTTP_BODY_BYTES = MAX_DHT_CARD_BYTES * 2 + 256;
const textEncoder = new TextEncoder();

function parsePositiveInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

export function resolveDirectoryConfig(env: DirectoryEnv): DirectoryConfig {
  return {
    activeTtlMs: parsePositiveInt(
      env.ACTIVE_TTL_MS,
      DEFAULT_DIRECTORY_CONFIG.activeTtlMs,
      60_000,
      7 * 24 * 60 * 60 * 1000,
    ),
    staleRetentionMs: parsePositiveInt(
      env.STALE_RETENTION_MS,
      DEFAULT_DIRECTORY_CONFIG.staleRetentionMs,
      60_000,
      30 * 24 * 60 * 60 * 1000,
    ),
    subnetMaxPerSnapshot: parsePositiveInt(
      env.SUBNET_MAX_PER_SNAPSHOT,
      DEFAULT_DIRECTORY_CONFIG.subnetMaxPerSnapshot,
      1,
      16,
    ),
    subnetMaxActiveEndpoints: parsePositiveInt(
      env.SUBNET_MAX_ACTIVE_ENDPOINTS,
      DEFAULT_DIRECTORY_CONFIG.subnetMaxActiveEndpoints,
      1,
      64,
    ),
    snapshotLimit: parsePositiveInt(
      env.SNAPSHOT_LIMIT,
      DEFAULT_DIRECTORY_CONFIG.snapshotLimit,
      1,
      256,
    ),
    snapshotCacheSeconds: parsePositiveInt(
      env.SNAPSHOT_CACHE_SECONDS,
      DEFAULT_DIRECTORY_CONFIG.snapshotCacheSeconds,
      10,
      3600,
    ),
    minRefreshWriteIntervalMs: parsePositiveInt(
      env.MIN_REFRESH_WRITE_INTERVAL_MS,
      DEFAULT_DIRECTORY_CONFIG.minRefreshWriteIntervalMs,
      0,
      60 * 60 * 1000,
    ),
    rotationWindowMs: parsePositiveInt(
      env.ROTATION_WINDOW_MS,
      DEFAULT_DIRECTORY_CONFIG.rotationWindowMs,
      60_000,
      24 * 60 * 60 * 1000,
    ),
  };
}

function publicReadHeaders(extra?: Record<string, string>): Headers {
  return new Headers({
    "X-Content-Type-Options": "nosniff",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "If-None-Match",
    ...extra,
  });
}

function privateHeaders(extra?: Record<string, string>): Headers {
  return new Headers({
    "X-Content-Type-Options": "nosniff",
    ...extra,
  });
}

function jsonResponse(
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
  { allowPublicCors = false }: { allowPublicCors?: boolean } = {},
): Response {
  const merged = {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  };
  return new Response(JSON.stringify(body), {
    status,
    headers: allowPublicCors ? publicReadHeaders(merged) : privateHeaders(merged),
  });
}

async function sha256Etag(stableContent: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(stableContent));
  return `"${bytesToHex(new Uint8Array(digest)).slice(0, 32)}"`;
}

function stripWeakEtagPrefix(tag: string): string {
  return tag.startsWith("W/") ? tag.slice(2) : tag;
}

export function ifNoneMatchMatches(header: string | null, etag: string): boolean {
  if (!header) return false;
  const trimmed = header.trim();
  if (!trimmed) return false;
  if (trimmed === "*") return true;

  const targetOpaque = stripWeakEtagPrefix(etag.trim());
  let i = 0;
  while (i < trimmed.length) {
    while (i < trimmed.length && (trimmed[i] === " " || trimmed[i] === "\t" || trimmed[i] === ",")) {
      i += 1;
    }
    if (i >= trimmed.length) break;

    const tokenStart = i;
    if (trimmed.startsWith("W/", i)) {
      i += 2;
    }
    if (trimmed[i] === '"') {
      i += 1;
      while (i < trimmed.length && trimmed[i] !== '"') {
        i += 1;
      }
      if (i >= trimmed.length) return false;
      i += 1;
      const token = trimmed.slice(tokenStart, i);
      while (i < trimmed.length && (trimmed[i] === " " || trimmed[i] === "\t")) {
        i += 1;
      }
      if (i < trimmed.length && trimmed[i] !== ",") {
        return false;
      }
      if (stripWeakEtagPrefix(token) === targetOpaque) {
        return true;
      }
    } else {
      while (i < trimmed.length && trimmed[i] !== ",") {
        i += 1;
      }
    }
  }
  return false;
}

function getEdgeCache(): Cache | null {
  const maybeCaches = (globalThis as { caches?: { default?: Cache } }).caches;
  return maybeCaches?.default ?? null;
}

function resolveValidatedSalt(env: DirectoryEnv): string | null {
  try {
    return requireSubnetHmacSalt(env.SUBNET_HMAC_SALT);
  } catch {
    return null;
  }
}

async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const trimmed = contentLength.trim();
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(parsed) || parsed > maxBytes) {
      return null;
    }
  }

  if (!request.body) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function handleHeartbeat(
  request: Request,
  env: DirectoryEnv,
  nowMs: number,
  options?: DirectoryRequestOptions,
): Promise<Response> {
  const salt = resolveValidatedSalt(env);
  if (!salt) {
    return jsonResponse(
      500,
      { ok: false, error: "server_misconfigured" },
      { "Cache-Control": "no-store" },
    );
  }

  // Require Cloudflare's trusted `cf-connecting-ip` header in production; never trust
  // client-spoofable `x-forwarded-for`. Tests may supply an explicit non-header override.
  const clientIp = request.headers.get("cf-connecting-ip") ?? options?.testClientIp ?? null;
  if (!clientIp || canonicalSubnetPrefix(clientIp) === "unknown") {
    return jsonResponse(
      400,
      { ok: false, error: "missing_client_ip" },
      { "Cache-Control": "no-store" },
    );
  }

  const rawBody = await readBoundedBytes(request, MAX_HEARTBEAT_HTTP_BODY_BYTES);
  if (!rawBody) {
    return jsonResponse(
      413,
      { ok: false, error: "payload_too_large" },
      { "Cache-Control": "no-store" },
    );
  }

  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  let cardBytes: Uint8Array | null = null;
  if (contentType.includes("application/cbor") || contentType.includes("application/octet-stream")) {
    cardBytes = rawBody;
  } else {
    try {
      const parsed = JSON.parse(new TextDecoder().decode(rawBody)) as { cardCborHex?: unknown };
      if (typeof parsed.cardCborHex === "string") {
        cardBytes = hexToBytes(parsed.cardCborHex);
      }
    } catch {
      return jsonResponse(
        400,
        { ok: false, error: "invalid_json" },
        { "Cache-Control": "no-store" },
      );
    }
  }

  if (!cardBytes) {
    return jsonResponse(
      400,
      { ok: false, error: "missing_card_cbor" },
      { "Cache-Control": "no-store" },
    );
  }

  // Strictly verify S/Kademlia PoW and Ed25519 signature at edge BEFORE touching D1.
  const verified = await verifyDhtNodeCardCbor(cardBytes);
  if (!verified.ok) {
    return jsonResponse(
      400,
      { ok: false, error: verified.reason },
      { "Cache-Control": "no-store" },
    );
  }

  const config = resolveDirectoryConfig(env);
  const subnetHash = await computeSubnetHash(clientIp, salt);
  const outcome = await ingestHeartbeat(env.DB, verified.card, subnetHash, nowMs, config);

  if (!outcome.ok) {
    return jsonResponse(
      outcome.status,
      { ok: false, error: outcome.reason },
      { "Cache-Control": "no-store" },
    );
  }
  return jsonResponse(
    200,
    { ok: true, action: outcome.action, dhtNodeIdHex: verified.card.dhtNodeIdHex },
    { "Cache-Control": "no-store" },
  );
}

async function handleGetVolunteers(
  request: Request,
  env: DirectoryEnv,
  ctx: ExecutionContextLike,
  nowMs: number,
): Promise<Response> {
  const salt = resolveValidatedSalt(env);
  if (!salt) {
    return jsonResponse(
      500,
      { ok: false, error: "server_misconfigured" },
      { "Cache-Control": "no-store" },
      { allowPublicCors: true },
    );
  }

  const config = resolveDirectoryConfig(env);
  const cache = getEdgeCache();
  const cacheKey = new Request(new URL("/v1/volunteers.json", request.url).toString(), {
    method: "GET",
  });

  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const etag = cached.headers.get("etag");
      if (etag && ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
        return new Response(null, {
          status: 304,
          headers: publicReadHeaders({
            ETag: etag,
            "Cache-Control": cached.headers.get("cache-control") ?? "",
          }),
        });
      }
      return cached;
    }
  }

  const snapshot = await buildDhtSeedSnapshot(env.DB, nowMs, config, salt);
  const body = JSON.stringify(snapshot);
  const stableEtagInput = JSON.stringify({
    version: snapshot.version,
    ttlSeconds: snapshot.ttlSeconds,
    relays: snapshot.relays,
    pushAgents: snapshot.pushAgents,
    volunteerCards: snapshot.volunteers.map((v) => ({
      dhtNodeIdHex: v.dhtNodeIdHex,
      cardCborHex: v.cardCborHex,
    })),
  });
  const etag = await sha256Etag(stableEtagInput);
  const cacheControl = `public, max-age=${config.snapshotCacheSeconds}, s-maxage=${config.snapshotCacheSeconds}, stale-while-revalidate=${config.snapshotCacheSeconds * 2}`;

  const response = new Response(body, {
    status: 200,
    headers: publicReadHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      ETag: etag,
    }),
  });

  if (cache) {
    ctx.waitUntil(cache.put(cacheKey, response.clone()));
  }

  if (ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
    return new Response(null, {
      status: 304,
      headers: publicReadHeaders({
        ETag: etag,
        "Cache-Control": cacheControl,
      }),
    });
  }
  return response;
}

async function handleGetRelays(
  request: Request,
  env: DirectoryEnv,
  ctx: ExecutionContextLike,
  nowMs: number,
): Promise<Response> {
  const config = resolveDirectoryConfig(env);
  const cache = getEdgeCache();
  const cacheKey = new Request(new URL("/v1/relays.json", request.url).toString(), {
    method: "GET",
  });

  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const etag = cached.headers.get("etag");
      if (etag && ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
        return new Response(null, {
          status: 304,
          headers: publicReadHeaders({
            ETag: etag,
            "Cache-Control": cached.headers.get("cache-control") ?? "",
          }),
        });
      }
      return cached;
    }
  }

  const relays = await listActiveRelays(env.DB);
  const stablePayload = {
    version: 1 as const,
    ttlSeconds: config.snapshotCacheSeconds,
    relays,
  };
  const body = JSON.stringify({
    version: stablePayload.version,
    generatedAtMs: nowMs,
    ttlSeconds: stablePayload.ttlSeconds,
    relays: stablePayload.relays,
  });
  const etag = await sha256Etag(JSON.stringify(stablePayload));
  const cacheControl = `public, max-age=${config.snapshotCacheSeconds}, s-maxage=${config.snapshotCacheSeconds}, stale-while-revalidate=${config.snapshotCacheSeconds * 2}`;

  const response = new Response(body, {
    status: 200,
    headers: publicReadHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      ETag: etag,
    }),
  });

  if (cache) {
    ctx.waitUntil(cache.put(cacheKey, response.clone()));
  }

  if (ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
    return new Response(null, {
      status: 304,
      headers: publicReadHeaders({ ETag: etag, "Cache-Control": cacheControl }),
    });
  }
  return response;
}

async function handleGetPushAgents(
  request: Request,
  env: DirectoryEnv,
  ctx: ExecutionContextLike,
  nowMs: number,
): Promise<Response> {
  const config = resolveDirectoryConfig(env);
  const cache = getEdgeCache();
  const cacheKey = new Request(new URL("/v1/push-agents.json", request.url).toString(), {
    method: "GET",
  });

  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const etag = cached.headers.get("etag");
      if (etag && ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
        return new Response(null, {
          status: 304,
          headers: publicReadHeaders({
            ETag: etag,
            "Cache-Control": cached.headers.get("cache-control") ?? "",
          }),
        });
      }
      return cached;
    }
  }

  const pushAgents = await listActivePushAgents(env.DB);
  const stablePayload = {
    version: 1 as const,
    ttlSeconds: config.snapshotCacheSeconds,
    pushAgents,
  };
  const body = JSON.stringify({
    version: stablePayload.version,
    generatedAtMs: nowMs,
    ttlSeconds: stablePayload.ttlSeconds,
    pushAgents: stablePayload.pushAgents,
  });
  const etag = await sha256Etag(JSON.stringify(stablePayload));
  const cacheControl = `public, max-age=${config.snapshotCacheSeconds}, s-maxage=${config.snapshotCacheSeconds}, stale-while-revalidate=${config.snapshotCacheSeconds * 2}`;

  const response = new Response(body, {
    status: 200,
    headers: publicReadHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      ETag: etag,
    }),
  });

  if (cache) {
    ctx.waitUntil(cache.put(cacheKey, response.clone()));
  }

  if (ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
    return new Response(null, {
      status: 304,
      headers: publicReadHeaders({ ETag: etag, "Cache-Control": cacheControl }),
    });
  }
  return response;
}

const PUBLIC_GET_PATHS = new Set([
  "/health",
  "/v1/health",
  "/v1/volunteers.json",
  "/v1/relays.json",
  "/v1/push-agents.json",
]);

export async function handleDirectoryRequest(
  request: Request,
  env: DirectoryEnv,
  ctx: ExecutionContextLike,
  nowMs = Date.now(),
  options?: DirectoryRequestOptions,
): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname;

  if (request.method === "OPTIONS") {
    if (PUBLIC_GET_PATHS.has(pathname)) {
      return new Response(null, { status: 204, headers: publicReadHeaders() });
    }
    return new Response(null, { status: 405, headers: privateHeaders() });
  }

  if (request.method === "GET" && (pathname === "/health" || pathname === "/v1/health")) {
    return jsonResponse(
      200,
      { ok: true },
      { "Cache-Control": "no-store" },
      { allowPublicCors: true },
    );
  }
  if (request.method === "POST" && pathname === "/v1/heartbeat") {
    return handleHeartbeat(request, env, nowMs, options);
  }
  if (request.method === "GET" && pathname === "/v1/volunteers.json") {
    return handleGetVolunteers(request, env, ctx, nowMs);
  }
  if (request.method === "GET" && pathname === "/v1/relays.json") {
    return handleGetRelays(request, env, ctx, nowMs);
  }
  if (request.method === "GET" && pathname === "/v1/push-agents.json") {
    return handleGetPushAgents(request, env, ctx, nowMs);
  }

  return jsonResponse(404, { ok: false, error: "not_found" });
}

export async function runDirectoryCron(
  env: DirectoryEnv,
  nowMs = Date.now(),
): Promise<{ pruned: number; publishedToR2: boolean; activeCount: number }> {
  const config = resolveDirectoryConfig(env);
  const pruned = await pruneStaleNodes(env.DB, nowMs, config.staleRetentionMs);
  if (!env.SNAPSHOT_BUCKET) {
    return { pruned, publishedToR2: false, activeCount: 0 };
  }
  const salt = requireSubnetHmacSalt(env.SUBNET_HMAC_SALT);
  const snapshot = await buildDhtSeedSnapshot(env.DB, nowMs, config, salt);
  const body = JSON.stringify(snapshot);
  await env.SNAPSHOT_BUCKET.put("v1/volunteers.json", body, {
    httpMetadata: {
      contentType: "application/json; charset=utf-8",
      cacheControl: `public, max-age=${config.snapshotCacheSeconds}, s-maxage=${config.snapshotCacheSeconds}`,
    },
  });
  return { pruned, publishedToR2: true, activeCount: snapshot.volunteers.length };
}

export default {
  fetch(request: Request, env: DirectoryEnv, ctx: ExecutionContextLike): Promise<Response> {
    return handleDirectoryRequest(request, env, ctx);
  },
  scheduled(_controller: unknown, env: DirectoryEnv, ctx: ExecutionContextLike): void {
    ctx.waitUntil(runDirectoryCron(env));
  },
};
