// D1 storage operations for the equal-peer BlindDrop DHT seed directory.
// Optimized for Cloudflare Workers Free Tier quotas while resisting Sybil eclipse,
// endpoint pre-squatting, concurrent TOCTOU quota bypass, and write amplification:
// - 1 atomic conditional SQL UPSERT per accepted heartbeat (enforcing subnet quotas across
//   ALL modes, bidirectional TOFU cardVk pinning per endpoint, monotonic sequence numbers,
//   and refresh rate limits).
// - Time-windowed rotating stratified snapshot sampling keyed by the server's secret salt so
//   self-asserted Sybils can never permanently eclipse honest nodes.
// - Cron-driven stale row cleanup keeping database size < 1 MiB.

import { domainSeparatedHash } from "./blake3.ts";
import {
  MODE_ACTIVE,
  MODE_DRAINING,
  MODE_OFF,
  bytesToHex,
  hexToBytes,
  type VerifiedDhtNodeCard,
} from "./card.ts";
import {
  hasDisallowedControlOrFormatChars,
  requireSubnetHmacSalt,
  validatePublicTransportAddress,
} from "./subnet.ts";

const textEncoder = new TextEncoder();
const PURPOSE_SNAPSHOT_ROTATION = textEncoder.encode("spacekernel/directory-snapshot-rotation/v1");

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface DirectoryConfig {
  activeTtlMs: number;
  staleRetentionMs: number;
  subnetMaxPerSnapshot: number;
  subnetMaxActiveEndpoints: number;
  snapshotLimit: number;
  snapshotCacheSeconds: number;
  minRefreshWriteIntervalMs: number;
  rotationWindowMs: number;
}

export const DEFAULT_DIRECTORY_CONFIG: DirectoryConfig = {
  activeTtlMs: 3 * 60 * 60 * 1000, // 3 hours (4x a 45-minute heartbeat interval)
  staleRetentionMs: 24 * 60 * 60 * 1000, // 24 hours tombstone / key-pin horizon
  subnetMaxPerSnapshot: 2, // Anti-Sybil: at most 2 nodes per /24 or /48 subnet in snapshot
  subnetMaxActiveEndpoints: 8, // Anti-Sybil: hard cap on distinct endpoints per subnet across all modes
  snapshotLimit: 64,
  snapshotCacheSeconds: 300, // 5 min Edge CDN cache
  minRefreshWriteIntervalMs: 10 * 60 * 1000, // Avoid wasting D1 writes on rapid retries / seq spam
  rotationWindowMs: 60 * 60 * 1000, // 1 hour deterministic stratified rotation window
};

interface ExistingSeedRow {
  endpoint_hex: string;
  dht_node_id_hex: string;
  card_vk_hex: string;
  mode: number;
  seq: string;
  first_seen_ms: number;
  last_seen_ms: number;
  heartbeat_count: number;
}

export type HeartbeatIngestOutcome =
  | { ok: true; status: 200; action: "upserted" | "deduped" }
  | {
      ok: false;
      status: 403 | 404 | 409 | 429;
      reason:
        | "pinned_key_mismatch"
        | "unknown_endpoint"
        | "stale_sequence"
        | "subnet_quota_exceeded"
        | "rate_limited";
    };

export async function ingestHeartbeat(
  db: D1DatabaseLike,
  card: VerifiedDhtNodeCard,
  subnetHash: string,
  nowMs: number,
  config: DirectoryConfig,
): Promise<HeartbeatIngestOutcome> {
  const staleCutoff = nowMs - config.staleRetentionMs;
  const activeCutoff = nowMs - config.activeTtlMs;
  const refreshCutoff = nowMs - config.minRefreshWriteIntervalMs;
  const seqStr = card.seq.toString();

  // Single atomic conditional UPSERT prevents TOCTOU races on:
  // 1. Unknown/expired non-active (MODE_OFF / MODE_DRAINING) pre-squatting and D1 row flooding.
  // 2. Bidirectional 1:1 TOFU pinning between `endpoint_hex` and `card_vk_hex`.
  // 3. Per-subnet endpoint quota across ALL modes (active + draining + off tombstones).
  // 4. Exact unsigned-integer sequence monotonicity and per-endpoint refresh rate limiting.
  const upsertRes = await db
    .prepare(
      `INSERT INTO volunteers (
         endpoint_hex, dht_node_id_hex, card_vk_hex, storage_class, mode, seq,
         card_cbor_hex, subnet_hash, first_seen_ms, last_seen_ms, heartbeat_count
       )
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, 1
       WHERE
         (?5 = ?14 OR EXISTS (
           SELECT 1 FROM volunteers v
           WHERE v.endpoint_hex = ?1 AND v.last_seen_ms >= ?10
         ))
         AND NOT EXISTS (
           SELECT 1 FROM volunteers v
           WHERE v.card_vk_hex = ?3
             AND v.endpoint_hex != ?1
             AND v.last_seen_ms >= ?10
         )
         AND (
           SELECT COUNT(*) FROM volunteers v
           WHERE v.subnet_hash = ?8
             AND v.last_seen_ms >= ?10
             AND v.endpoint_hex != ?1
         ) < ?13
       ON CONFLICT(endpoint_hex) DO UPDATE SET
         dht_node_id_hex = excluded.dht_node_id_hex,
         card_vk_hex = excluded.card_vk_hex,
         storage_class = excluded.storage_class,
         mode = excluded.mode,
         seq = excluded.seq,
         card_cbor_hex = excluded.card_cbor_hex,
         subnet_hash = excluded.subnet_hash,
         first_seen_ms = CASE
           WHEN volunteers.last_seen_ms >= ?10
            AND volunteers.card_vk_hex = excluded.card_vk_hex
            AND volunteers.mode = ?14
            AND excluded.mode = ?14
            AND volunteers.last_seen_ms >= ?11
           THEN volunteers.first_seen_ms
           ELSE excluded.first_seen_ms
         END,
         last_seen_ms = excluded.last_seen_ms,
         heartbeat_count = CASE
           WHEN volunteers.last_seen_ms >= ?10
            AND volunteers.card_vk_hex = excluded.card_vk_hex
            AND volunteers.mode = ?14
            AND excluded.mode = ?14
            AND volunteers.last_seen_ms >= ?11
           THEN volunteers.heartbeat_count + 1
           ELSE 1
         END
       WHERE
         volunteers.last_seen_ms < ?10
         OR (
           volunteers.card_vk_hex = excluded.card_vk_hex
           AND (
             LENGTH(excluded.seq) > LENGTH(volunteers.seq)
             OR (LENGTH(excluded.seq) = LENGTH(volunteers.seq) AND excluded.seq >= volunteers.seq)
           )
           AND NOT (
             volunteers.mode != ?14
             AND excluded.mode = ?14
             AND excluded.seq = volunteers.seq
           )
           AND (
             volunteers.last_seen_ms <= ?12
             OR (volunteers.mode = ?14 AND excluded.mode IN (?15, ?16))
             OR (volunteers.mode = ?15 AND excluded.mode = ?16)
           )
         )`,
    )
    .bind(
      card.endpointHex,
      card.dhtNodeIdHex,
      card.cardVkHex,
      card.storageClass,
      card.mode,
      seqStr,
      card.cardCborHex,
      subnetHash,
      nowMs,
      staleCutoff,
      activeCutoff,
      refreshCutoff,
      config.subnetMaxActiveEndpoints,
      MODE_ACTIVE,
      MODE_DRAINING,
      MODE_OFF,
    )
    .run();

  if ((upsertRes.meta?.changes ?? 0) > 0) {
    return { ok: true, status: 200, action: "upserted" };
  }

  // Zero rows written — classify the exact rejection or dedupe reason with read-only lookups.
  const [existing, vkOwner, subnetCountRow] = await Promise.all([
    db
      .prepare(
        "SELECT endpoint_hex, dht_node_id_hex, card_vk_hex, mode, seq, first_seen_ms, last_seen_ms, heartbeat_count FROM volunteers WHERE endpoint_hex = ?1",
      )
      .bind(card.endpointHex)
      .first<ExistingSeedRow>(),
    db
      .prepare(
        "SELECT endpoint_hex FROM volunteers WHERE card_vk_hex = ?1 AND endpoint_hex != ?2 AND last_seen_ms >= ?3 LIMIT 1",
      )
      .bind(card.cardVkHex, card.endpointHex, staleCutoff)
      .first<{ endpoint_hex: string }>(),
    db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM volunteers WHERE subnet_hash = ?1 AND last_seen_ms >= ?2 AND endpoint_hex != ?3",
      )
      .bind(subnetHash, staleCutoff, card.endpointHex)
      .first<{ cnt: number }>(),
  ]);

  const subnetCount = subnetCountRow?.cnt ?? 0;
  const isExistingFresh = existing !== null && existing.last_seen_ms >= staleCutoff;

  if (existing !== null && isExistingFresh) {
    if (existing.card_vk_hex !== card.cardVkHex) {
      return { ok: false, status: 403, reason: "pinned_key_mismatch" };
    }
    if (vkOwner !== null) {
      return { ok: false, status: 403, reason: "pinned_key_mismatch" };
    }
    const existingSeq = BigInt(existing.seq);
    if (
      card.seq < existingSeq ||
      (existing.mode !== MODE_ACTIVE && card.mode === MODE_ACTIVE && card.seq === existingSeq)
    ) {
      return { ok: false, status: 409, reason: "stale_sequence" };
    }
    if (subnetCount >= config.subnetMaxActiveEndpoints) {
      return { ok: false, status: 429, reason: "subnet_quota_exceeded" };
    }
    if (
      card.seq === existingSeq &&
      card.mode === existing.mode &&
      nowMs - existing.last_seen_ms < config.minRefreshWriteIntervalMs
    ) {
      return { ok: true, status: 200, action: "deduped" };
    }
    return { ok: false, status: 429, reason: "rate_limited" };
  }

  if (vkOwner !== null) {
    return { ok: false, status: 403, reason: "pinned_key_mismatch" };
  }
  if (subnetCount >= config.subnetMaxActiveEndpoints) {
    return { ok: false, status: 429, reason: "subnet_quota_exceeded" };
  }
  if (card.mode !== MODE_ACTIVE) {
    return { ok: false, status: 404, reason: "unknown_endpoint" };
  }
  return { ok: false, status: 429, reason: "subnet_quota_exceeded" };
}

export const MAX_SNAPSHOT_RELAYS = 32;
export const MAX_SNAPSHOT_PUSH_AGENTS = 16;
export const MAX_PUSH_AGENT_ADDRS = 8;
export const MAX_PUSH_AGENT_ADDR_BYTES = 256;
export const MAX_PUSH_AGENT_LABEL_BYTES = 128;

const LOWERCASE_HEX_64_RE = /^[0-9a-f]{64}$/;
const UNCOMPRESSED_P256_HEX_RE = /^04[0-9a-f]{128}$/;
const ALL_ZERO_64_HEX = "0".repeat(64);

export function normalizeRelayUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    return null;
  }
  const host = parsed.hostname;
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    return null;
  }
  return trimmed.replace(/\/+$/, "");
}

export interface PublicPushAgentSnapshotItem {
  endpointHex: string;
  addrs: string[];
  vapidPublicKeyHex: string;
  label?: string;
}

export interface DhtSeedSnapshotItem {
  dhtNodeIdHex: string;
  cardCborHex: string;
  uptimeSec: number;
}

export interface DhtSeedSnapshotDocument {
  version: 1;
  generatedAtMs: number;
  ttlSeconds: number;
  relays: string[];
  pushAgents: PublicPushAgentSnapshotItem[];
  volunteers: DhtSeedSnapshotItem[];
}

interface SnapshotCandidateRow {
  endpoint_hex: string;
  dht_node_id_hex: string;
  subnet_hash: string;
  storage_class: number;
  card_cbor_hex: string;
  first_seen_ms: number;
  last_seen_ms: number;
}

interface RelayRow {
  url: string;
}

interface PushAgentRow {
  endpoint_hex: string;
  addrs_json: string;
  vapid_public_key_hex: string;
  label: string;
}

function u64BeBytes(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, value, false);
  return buf;
}

function computeUptimeTier(uptimeMs: number): number {
  if (uptimeMs >= 24 * 60 * 60 * 1000) return 3;
  if (uptimeMs >= 6 * 60 * 60 * 1000) return 2;
  if (uptimeMs >= 60 * 60 * 1000) return 1;
  return 0;
}

function computeRotationKeyHex(
  saltBytes: Uint8Array,
  windowBytes: Uint8Array,
  endpointHex: string,
): string {
  return bytesToHex(
    domainSeparatedHash(PURPOSE_SNAPSHOT_ROTATION, [
      saltBytes,
      windowBytes,
      textEncoder.encode(endpointHex),
    ]),
  );
}

export async function listActiveRelays(db: D1DatabaseLike): Promise<string[]> {
  const res = await db
    .prepare(
      "SELECT url FROM relays WHERE enabled = 1 ORDER BY priority ASC, url ASC LIMIT ?1",
    )
    .bind(MAX_SNAPSHOT_RELAYS)
    .all<RelayRow>();

  const seen = new Set<string>();
  const relays: string[] = [];
  for (const row of res.results) {
    const normalized = normalizeRelayUrl(row.url);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      relays.push(normalized);
    }
  }
  return relays;
}

async function isValidP256UncompressedPublicKey(raw65: Uint8Array): Promise<boolean> {
  if (raw65.length !== 65 || raw65[0] !== 0x04) {
    return false;
  }
  // `y == 0` is impossible on NIST P-256 (prime order curve has no points of order 2);
  // `x == 0` IS a valid coordinate on P-256 and WebCrypto validates full on-curve membership.
  let yNonZero = false;
  for (let i = 33; i < 65; i += 1) {
    if (raw65[i] !== 0) {
      yNonZero = true;
      break;
    }
  }
  if (!yNonZero) {
    return false;
  }
  try {
    await crypto.subtle.importKey(
      "raw",
      new Uint8Array(raw65),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return true;
  } catch {
    return false;
  }
}

async function validatePushAgentRow(row: PushAgentRow): Promise<PublicPushAgentSnapshotItem | null> {
  if (
    typeof row.endpoint_hex !== "string" ||
    !LOWERCASE_HEX_64_RE.test(row.endpoint_hex) ||
    row.endpoint_hex === ALL_ZERO_64_HEX
  ) {
    return null;
  }

  if (
    typeof row.vapid_public_key_hex !== "string" ||
    !UNCOMPRESSED_P256_HEX_RE.test(row.vapid_public_key_hex)
  ) {
    return null;
  }
  const vapidBytes = hexToBytes(row.vapid_public_key_hex);
  if (!vapidBytes || !(await isValidP256UncompressedPublicKey(vapidBytes))) {
    return null;
  }

  if (typeof row.addrs_json !== "string") {
    return null;
  }
  let parsedAddrs: unknown;
  try {
    parsedAddrs = JSON.parse(row.addrs_json);
  } catch {
    return null;
  }
  if (!Array.isArray(parsedAddrs) || parsedAddrs.length > MAX_PUSH_AGENT_ADDRS) {
    return null;
  }

  const seenAddrs = new Set<string>();
  const addrs: string[] = [];
  for (const rawAddr of parsedAddrs) {
    const validatedAddr = validatePublicTransportAddress(rawAddr, MAX_PUSH_AGENT_ADDR_BYTES);
    if (!validatedAddr) {
      return null;
    }
    if (!seenAddrs.has(validatedAddr)) {
      seenAddrs.add(validatedAddr);
      addrs.push(validatedAddr);
    }
  }

  let label: string | undefined;
  if (row.label !== null && row.label !== undefined) {
    if (typeof row.label !== "string" || hasDisallowedControlOrFormatChars(row.label)) {
      return null;
    }
    const trimmedLabel = row.label.trim();
    if (trimmedLabel.length > 0) {
      if (textEncoder.encode(trimmedLabel).length > MAX_PUSH_AGENT_LABEL_BYTES) {
        return null;
      }
      label = trimmedLabel;
    }
  }

  return label !== undefined
    ? {
        endpointHex: row.endpoint_hex,
        addrs,
        vapidPublicKeyHex: row.vapid_public_key_hex,
        label,
      }
    : {
        endpointHex: row.endpoint_hex,
        addrs,
        vapidPublicKeyHex: row.vapid_public_key_hex,
      };
}

export async function listActivePushAgents(
  db: D1DatabaseLike,
): Promise<PublicPushAgentSnapshotItem[]> {
  const res = await db
    .prepare(
      `SELECT endpoint_hex, addrs_json, vapid_public_key_hex, label
       FROM push_agents
       WHERE enabled = 1
       ORDER BY priority ASC, endpoint_hex ASC
       LIMIT ?1`,
    )
    .bind(MAX_SNAPSHOT_PUSH_AGENTS * 8)
    .all<PushAgentRow>();

  const seen = new Set<string>();
  const pushAgents: PublicPushAgentSnapshotItem[] = [];
  for (const row of res.results) {
    if (pushAgents.length >= MAX_SNAPSHOT_PUSH_AGENTS) break;
    const item = await validatePushAgentRow(row);
    if (item && !seen.has(item.endpointHex)) {
      seen.add(item.endpointHex);
      pushAgents.push(item);
    }
  }
  return pushAgents;
}

export async function buildDhtSeedSnapshot(
  db: D1DatabaseLike,
  nowMs: number,
  config: DirectoryConfig,
  rotationSalt: string,
): Promise<DhtSeedSnapshotDocument> {
  const validatedSalt = requireSubnetHmacSalt(rotationSalt);
  const saltBytes = textEncoder.encode(validatedSalt);
  const windowIndex = BigInt(Math.max(0, Math.floor(nowMs / config.rotationWindowMs)));
  const windowBytes = u64BeBytes(windowIndex);
  const pivotHex = bytesToHex(
    domainSeparatedHash(PURPOSE_SNAPSHOT_ROTATION, [saltBytes, windowBytes]),
  );

  const cutoffMs = nowMs - config.activeTtlMs;
  const poolLimit = Math.max(config.snapshotLimit * 8, 512);

  // Pull two bounded subnet-capped pools in parallel:
  // 1. Established uptime pool (favors continuous uptime diversity without trusting self-asserted storage_class).
  // 2. Rotating ring pool scanned from a secret-keyed per-window pivot (prevents large Sybil pools from
  //    eclipsing honest newcomers even at the SQL query boundary).
  const [uptimePool, rotatingPool, relays, pushAgents] = await Promise.all([
    db
      .prepare(
        `WITH ranked AS (
           SELECT
             endpoint_hex,
             dht_node_id_hex,
             subnet_hash,
             storage_class,
             card_cbor_hex,
             first_seen_ms,
             last_seen_ms,
             ROW_NUMBER() OVER (
               PARTITION BY subnet_hash
               ORDER BY first_seen_ms ASC, CASE WHEN endpoint_hex >= ?3 THEN 0 ELSE 1 END, endpoint_hex ASC
             ) AS subnet_rank
           FROM volunteers
           WHERE mode = ?1 AND last_seen_ms >= ?2
         )
         SELECT endpoint_hex, dht_node_id_hex, subnet_hash, storage_class, card_cbor_hex, first_seen_ms, last_seen_ms
         FROM ranked
         WHERE subnet_rank <= ?4
         ORDER BY first_seen_ms ASC, CASE WHEN endpoint_hex >= ?3 THEN 0 ELSE 1 END, endpoint_hex ASC
         LIMIT ?5`,
      )
      .bind(MODE_ACTIVE, cutoffMs, pivotHex, config.subnetMaxPerSnapshot, poolLimit)
      .all<SnapshotCandidateRow>(),
    db
      .prepare(
        `WITH ranked AS (
           SELECT
             endpoint_hex,
             dht_node_id_hex,
             subnet_hash,
             storage_class,
             card_cbor_hex,
             first_seen_ms,
             last_seen_ms,
             ROW_NUMBER() OVER (
               PARTITION BY subnet_hash
               ORDER BY CASE WHEN endpoint_hex >= ?3 THEN 0 ELSE 1 END, endpoint_hex ASC
             ) AS subnet_rank
           FROM volunteers
           WHERE mode = ?1 AND last_seen_ms >= ?2
         )
         SELECT endpoint_hex, dht_node_id_hex, subnet_hash, storage_class, card_cbor_hex, first_seen_ms, last_seen_ms
         FROM ranked
         WHERE subnet_rank <= ?4
         ORDER BY CASE WHEN endpoint_hex >= ?3 THEN 0 ELSE 1 END, endpoint_hex ASC
         LIMIT ?5`,
      )
      .bind(MODE_ACTIVE, cutoffMs, pivotHex, config.subnetMaxPerSnapshot, poolLimit)
      .all<SnapshotCandidateRow>(),
    listActiveRelays(db),
    listActivePushAgents(db),
  ]);

  // Deduplicate candidates across both pools and score each with deterministic keyed rotation hash.
  const mergedByEndpoint = new Map<
    string,
    SnapshotCandidateRow & { uptimeTier: number; rotationKey: string }
  >();
  for (const row of [...uptimePool.results, ...rotatingPool.results]) {
    if (mergedByEndpoint.has(row.endpoint_hex)) continue;
    const uptimeMs = Math.max(0, nowMs - row.first_seen_ms);
    mergedByEndpoint.set(row.endpoint_hex, {
      ...row,
      uptimeTier: computeUptimeTier(uptimeMs),
      rotationKey: computeRotationKeyHex(saltBytes, windowBytes, row.endpoint_hex),
    });
  }

  // Enforce strict per-subnet cap using (uptimeTier DESC, rotationKey ASC) so ties within a subnet
  // rotate across time windows rather than letting early Sybils monopolize a subnet forever.
  const bySubnet = new Map<
    string,
    Array<SnapshotCandidateRow & { uptimeTier: number; rotationKey: string }>
  >();
  for (const item of mergedByEndpoint.values()) {
    const list = bySubnet.get(item.subnet_hash) ?? [];
    list.push(item);
    bySubnet.set(item.subnet_hash, list);
  }

  const eligible: Array<SnapshotCandidateRow & { uptimeTier: number; rotationKey: string }> = [];
  for (const group of bySubnet.values()) {
    group.sort(
      (a, b) => b.uptimeTier - a.uptimeTier || a.rotationKey.localeCompare(b.rotationKey),
    );
    for (let i = 0; i < Math.min(group.length, config.subnetMaxPerSnapshot); i += 1) {
      eligible.push(group[i]!);
    }
  }

  // Stratified selection across two equal strata:
  // - Uptime diversity stratum (up to floor(limit / 2) slots): ranked by coarse uptime tier + keyed rotation hash.
  // - Exploration stratum (remaining slots, at least ceil(limit / 2)): ranked purely by keyed rotation hash,
  //   completely independent of self-asserted `storage_class` and `first_seen_ms`.
  const limit = config.snapshotLimit;
  const anchorQuota = Math.floor(limit / 2);
  const pickedEndpoints = new Set<string>();
  const selected: Array<SnapshotCandidateRow & { uptimeTier: number; rotationKey: string }> = [];

  const anchorSorted = eligible
    .slice()
    .sort((a, b) => b.uptimeTier - a.uptimeTier || a.rotationKey.localeCompare(b.rotationKey));
  for (const cand of anchorSorted) {
    if (selected.length >= anchorQuota) break;
    selected.push(cand);
    pickedEndpoints.add(cand.endpoint_hex);
  }

  const rotatingSorted = eligible
    .filter((cand) => !pickedEndpoints.has(cand.endpoint_hex))
    .sort((a, b) => a.rotationKey.localeCompare(b.rotationKey));
  for (const cand of rotatingSorted) {
    if (selected.length >= limit) break;
    selected.push(cand);
    pickedEndpoints.add(cand.endpoint_hex);
  }

  const volunteers: DhtSeedSnapshotItem[] = selected.map((row) => ({
    dhtNodeIdHex: row.dht_node_id_hex,
    cardCborHex: row.card_cbor_hex,
    uptimeSec: Math.max(0, Math.floor((nowMs - row.first_seen_ms) / 1000)),
  }));

  return {
    version: 1,
    generatedAtMs: nowMs,
    ttlSeconds: config.snapshotCacheSeconds,
    relays,
    pushAgents,
    volunteers,
  };
}

export async function pruneStaleNodes(
  db: D1DatabaseLike,
  nowMs: number,
  retentionMs: number,
): Promise<number> {
  const cutoffMs = nowMs - retentionMs;
  const res = await db
    .prepare("DELETE FROM volunteers WHERE last_seen_ms < ?1")
    .bind(cutoffMs)
    .run();
  return res.meta?.changes ?? 0;
}
