// Cloudflare Worker for the equal-peer BlindDrop Volunteer Directory.
//
// Free-tier design:
// - POST /v1/heartbeat: verifies self-signed BlindVolunteerCardV1 (CBOR + BLAKE3 PoW + Ed25519)
//   at the edge BEFORE touching D1, hashes IPv4 /24 or IPv6 /48 subnet with HMAC-SHA256 (zero raw
//   IP persistence), and executes a single D1 UPSERT row write.
// - GET /v1/volunteers.json: serves CDN-cached JSON snapshot (Cache-Control + caches.default + ETag)
//   capped at 2 volunteers per subnet and ranked by storage_class + continuous uptime.
// - GET /v1/network-manifest.json: optional pass-through for an offline-signed static Relay manifest.
// - Cron (every 15 min): prunes stale rows (>24h) and optionally publishes static `volunteers.json`
//   to R2 (`SNAPSHOT_BUCKET`) so public reads never touch Worker invocations.

import {
  MAX_VOLUNTEER_CARD_BYTES,
  bytesToHex,
  hexToBytes,
  verifyVolunteerCardCbor,
} from "./card.ts";
import {
  DEFAULT_DIRECTORY_CONFIG,
  type D1DatabaseLike,
  type DirectoryConfig,
  buildVolunteerSnapshot,
  ingestHeartbeat,
  listActiveRelays,
  pruneStaleVolunteers,
} from "./store.ts";
import { computeSubnetHash } from "./subnet.ts";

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
  STATIC_NETWORK_MANIFEST_JSON?: string;
  ACTIVE_TTL_MS?: string;
  STALE_RETENTION_MS?: string;
  SUBNET_MAX_PER_SNAPSHOT?: string;
  SUBNET_MAX_ACTIVE_ENDPOINTS?: string;
  SNAPSHOT_LIMIT?: string;
  SNAPSHOT_CACHE_SECONDS?: string;
  MIN_REFRESH_WRITE_INTERVAL_MS?: string;
}

const MAX_HEARTBEAT_HTTP_BODY_BYTES = MAX_VOLUNTEER_CARD_BYTES * 2 + 256;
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
  };
}

function baseHeaders(extra?: Record<string, string>): Headers {
  const headers = new Headers({
    "X-Content-Type-Options": "nosniff",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, If-None-Match",
    ...extra,
  });
  return headers;
}

function jsonResponse(
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: baseHeaders({
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    }),
  });
}

async function sha256Etag(body: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(body));
  return `"${bytesToHex(new Uint8Array(digest)).slice(0, 32)}"`;
}

function getEdgeCache(): Cache | null {
  const maybeCaches = (globalThis as { caches?: { default?: Cache } }).caches;
  return maybeCaches?.default ?? null;
}

async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsed = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      return null;
    }
  }
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.length > maxBytes) {
    return null;
  }
  return buf;
}

async function handleHeartbeat(
  request: Request,
  env: DirectoryEnv,
  nowMs: number,
): Promise<Response> {
  const rawBody = await readBoundedBytes(request, MAX_HEARTBEAT_HTTP_BODY_BYTES);
  if (!rawBody) {
    return jsonResponse(413, { ok: false, error: "payload_too_large" });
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
      return jsonResponse(400, { ok: false, error: "invalid_json" });
    }
  }

  if (!cardBytes) {
    return jsonResponse(400, { ok: false, error: "missing_card_cbor" });
  }

  // Strictly verify PoW and Ed25519 signature at edge BEFORE touching D1.
  const verified = await verifyVolunteerCardCbor(cardBytes);
  if (!verified.ok) {
    return jsonResponse(400, { ok: false, error: verified.reason });
  }

  const config = resolveDirectoryConfig(env);
  const clientIp =
    request.headers.get("cf-connecting-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    null;
  const subnetHash = await computeSubnetHash(clientIp, env.SUBNET_HMAC_SALT ?? "");
  const outcome = await ingestHeartbeat(env.DB, verified.card, subnetHash, nowMs, config);

  if (!outcome.ok) {
    return jsonResponse(outcome.status, { ok: false, error: outcome.reason });
  }
  return jsonResponse(
    200,
    { ok: true, action: outcome.action },
    { "Cache-Control": "no-store" },
  );
}

async function handleGetVolunteers(
  request: Request,
  env: DirectoryEnv,
  ctx: ExecutionContextLike,
  nowMs: number,
): Promise<Response> {
  const config = resolveDirectoryConfig(env);
  const cache = getEdgeCache();
  const cacheKey = new Request(new URL("/v1/volunteers.json", request.url).toString(), {
    method: "GET",
  });

  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const etag = cached.headers.get("etag");
      if (etag && request.headers.get("if-none-match") === etag) {
        return new Response(null, {
          status: 304,
          headers: baseHeaders({
            ETag: etag,
            "Cache-Control": cached.headers.get("cache-control") ?? "",
          }),
        });
      }
      return cached;
    }
  }

  const snapshot = await buildVolunteerSnapshot(env.DB, nowMs, config);
  const body = JSON.stringify(snapshot);
  const etag = await sha256Etag(body);
  const cacheControl = `public, max-age=${config.snapshotCacheSeconds}, s-maxage=${config.snapshotCacheSeconds}, stale-while-revalidate=${config.snapshotCacheSeconds * 2}`;

  const response = new Response(body, {
    status: 200,
    headers: baseHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      ETag: etag,
    }),
  });

  if (cache) {
    ctx.waitUntil(cache.put(cacheKey, response.clone()));
  }

  if (request.headers.get("if-none-match") === etag) {
    return new Response(null, {
      status: 304,
      headers: baseHeaders({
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
  nowMs: number,
): Promise<Response> {
  const config = resolveDirectoryConfig(env);
  const relays = await listActiveRelays(env.DB);
  const body = JSON.stringify({
    version: 1,
    generatedAtMs: nowMs,
    ttlSeconds: config.snapshotCacheSeconds,
    relays,
  });
  const etag = await sha256Etag(body);
  const cacheControl = `public, max-age=${config.snapshotCacheSeconds}, s-maxage=${config.snapshotCacheSeconds}, stale-while-revalidate=${config.snapshotCacheSeconds * 2}`;
  if (request.headers.get("if-none-match") === etag) {
    return new Response(null, {
      status: 304,
      headers: baseHeaders({ ETag: etag, "Cache-Control": cacheControl }),
    });
  }
  return new Response(body, {
    status: 200,
    headers: baseHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      ETag: etag,
    }),
  });
}

async function handleGetNetworkManifest(env: DirectoryEnv): Promise<Response> {
  let raw = env.STATIC_NETWORK_MANIFEST_JSON?.trim() ?? "";
  if (!raw && env.SNAPSHOT_BUCKET) {
    const obj = await env.SNAPSHOT_BUCKET.get("network-manifest.json");
    if (obj) {
      raw = (await obj.text()).trim();
    }
  }
  if (!raw) {
    return jsonResponse(404, { ok: false, error: "manifest_not_configured" });
  }
  const etag = await sha256Etag(raw);
  return new Response(raw, {
    status: 200,
    headers: baseHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=300, s-maxage=300, stale-while-revalidate=3600",
      ETag: etag,
    }),
  });
}

export async function handleDirectoryRequest(
  request: Request,
  env: DirectoryEnv,
  ctx: ExecutionContextLike,
  nowMs = Date.now(),
): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: baseHeaders() });
  }

  const url = new URL(request.url);
  const pathname = url.pathname;

  if (request.method === "GET" && (pathname === "/health" || pathname === "/v1/health")) {
    return jsonResponse(200, { ok: true }, { "Cache-Control": "no-store" });
  }
  if (request.method === "POST" && pathname === "/v1/heartbeat") {
    return handleHeartbeat(request, env, nowMs);
  }
  if (request.method === "GET" && pathname === "/v1/volunteers.json") {
    return handleGetVolunteers(request, env, ctx, nowMs);
  }
  if (request.method === "GET" && pathname === "/v1/relays.json") {
    return handleGetRelays(request, env, nowMs);
  }
  if (
    request.method === "GET" &&
    (pathname === "/v1/network-manifest.json" || pathname === "/network-manifest.json")
  ) {
    return handleGetNetworkManifest(env);
  }

  return jsonResponse(404, { ok: false, error: "not_found" });
}

export async function runDirectoryCron(
  env: DirectoryEnv,
  nowMs = Date.now(),
): Promise<{ pruned: number; publishedToR2: boolean; activeCount: number }> {
  const config = resolveDirectoryConfig(env);
  const pruned = await pruneStaleVolunteers(env.DB, nowMs, config.staleRetentionMs);
  if (!env.SNAPSHOT_BUCKET) {
    return { pruned, publishedToR2: false, activeCount: 0 };
  }
  const snapshot = await buildVolunteerSnapshot(env.DB, nowMs, config);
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
