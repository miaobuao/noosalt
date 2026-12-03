// D1 storage operations for the equal-peer BlindDrop volunteer directory.
// Optimized strictly for Cloudflare Workers Free Tier quotas:
// - 1 single UPSERT row write per accepted heartbeat (deduping rapid identical pings with 0 writes).
// - Subnet-capped active volunteer ranking in 1 SQL window query.
// - Cron-driven stale row cleanup keeping database size < 1 MiB.

import { MODE_ACTIVE, type VerifiedVolunteerCard } from "./card.ts";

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
}

export const DEFAULT_DIRECTORY_CONFIG: DirectoryConfig = {
  activeTtlMs: 3 * 60 * 60 * 1000, // 3 hours (4x a 45-minute heartbeat interval)
  staleRetentionMs: 24 * 60 * 60 * 1000, // 24 hours tombstone / key-pin horizon
  subnetMaxPerSnapshot: 2, // Anti-Sybil: at most 2 volunteers per /24 or /48 subnet in snapshot
  subnetMaxActiveEndpoints: 8, // Anti-Sybil: hard cap on distinct active endpoints per subnet
  snapshotLimit: 64,
  snapshotCacheSeconds: 300, // 5 min Edge CDN cache
  minRefreshWriteIntervalMs: 10 * 60 * 1000, // Avoid wasting D1 writes on rapid identical retries
};

interface ExistingVolunteerRow {
  endpoint_hex: string;
  volunteer_vk_hex: string;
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
      status: 403 | 409 | 429;
      reason: "pinned_key_mismatch" | "stale_sequence" | "subnet_quota_exceeded";
    };

export async function ingestHeartbeat(
  db: D1DatabaseLike,
  card: VerifiedVolunteerCard,
  subnetHash: string,
  nowMs: number,
  config: DirectoryConfig,
): Promise<HeartbeatIngestOutcome> {
  const existing = await db
    .prepare(
      "SELECT endpoint_hex, volunteer_vk_hex, mode, seq, first_seen_ms, last_seen_ms, heartbeat_count FROM volunteers WHERE endpoint_hex = ?1",
    )
    .bind(card.endpointHex)
    .first<ExistingVolunteerRow>();

  const isExistingFresh =
    existing !== null && nowMs - existing.last_seen_ms <= config.staleRetentionMs;

  if (existing !== null && isExistingFresh) {
    if (existing.volunteer_vk_hex !== card.volunteerVkHex) {
      return { ok: false, status: 403, reason: "pinned_key_mismatch" };
    }
    const existingSeq = BigInt(existing.seq);
    if (card.seq < existingSeq) {
      return { ok: false, status: 409, reason: "stale_sequence" };
    }
    if (
      card.seq === existingSeq &&
      card.mode === existing.mode &&
      nowMs - existing.last_seen_ms < config.minRefreshWriteIntervalMs
    ) {
      return { ok: true, status: 200, action: "deduped" };
    }
  }

  const becomingNewActive =
    card.mode === MODE_ACTIVE &&
    (existing === null ||
      existing.mode !== MODE_ACTIVE ||
      nowMs - existing.last_seen_ms > config.activeTtlMs);

  if (becomingNewActive) {
    const activeCutoff = nowMs - config.activeTtlMs;
    const countRow = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM volunteers WHERE subnet_hash = ?1 AND mode = ?2 AND last_seen_ms >= ?3 AND endpoint_hex != ?4",
      )
      .bind(subnetHash, MODE_ACTIVE, activeCutoff, card.endpointHex)
      .first<{ cnt: number }>();
    if ((countRow?.cnt ?? 0) >= config.subnetMaxActiveEndpoints) {
      return { ok: false, status: 429, reason: "subnet_quota_exceeded" };
    }
  }

  const keepStreak =
    existing !== null &&
    isExistingFresh &&
    existing.volunteer_vk_hex === card.volunteerVkHex &&
    existing.mode === MODE_ACTIVE &&
    card.mode === MODE_ACTIVE &&
    nowMs - existing.last_seen_ms <= config.activeTtlMs;

  const firstSeenMs = keepStreak ? existing.first_seen_ms : nowMs;
  const heartbeatCount = keepStreak ? existing.heartbeat_count + 1 : 1;

  await db
    .prepare(
      `INSERT INTO volunteers (
         endpoint_hex, volunteer_vk_hex, storage_class, mode, seq,
         card_cbor_hex, subnet_hash, first_seen_ms, last_seen_ms, heartbeat_count
       ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
       ON CONFLICT(endpoint_hex) DO UPDATE SET
         volunteer_vk_hex = excluded.volunteer_vk_hex,
         storage_class = excluded.storage_class,
         mode = excluded.mode,
         seq = excluded.seq,
         card_cbor_hex = excluded.card_cbor_hex,
         subnet_hash = excluded.subnet_hash,
         first_seen_ms = excluded.first_seen_ms,
         last_seen_ms = excluded.last_seen_ms,
         heartbeat_count = excluded.heartbeat_count`,
    )
    .bind(
      card.endpointHex,
      card.volunteerVkHex,
      card.storageClass,
      card.mode,
      card.seq.toString(),
      card.cardCborHex,
      subnetHash,
      firstSeenMs,
      nowMs,
      heartbeatCount,
    )
    .run();

  return { ok: true, status: 200, action: "upserted" };
}

export interface VolunteerSnapshotItem {
  cardCborHex: string;
  uptimeSec: number;
}

export interface VolunteerSnapshotDocument {
  version: 1;
  generatedAtMs: number;
  ttlSeconds: number;
  volunteers: VolunteerSnapshotItem[];
}

interface SnapshotRow {
  card_cbor_hex: string;
  first_seen_ms: number;
}

export async function buildVolunteerSnapshot(
  db: D1DatabaseLike,
  nowMs: number,
  config: DirectoryConfig,
): Promise<VolunteerSnapshotDocument> {
  const cutoffMs = nowMs - config.activeTtlMs;
  const res = await db
    .prepare(
      `WITH ranked AS (
         SELECT
           card_cbor_hex,
           storage_class,
           first_seen_ms,
           last_seen_ms,
           endpoint_hex,
           ROW_NUMBER() OVER (
             PARTITION BY subnet_hash
             ORDER BY storage_class DESC, first_seen_ms ASC, last_seen_ms DESC, endpoint_hex ASC
           ) AS subnet_rank
         FROM volunteers
         WHERE mode = ?1 AND last_seen_ms >= ?2
       )
       SELECT card_cbor_hex, first_seen_ms
       FROM ranked
       WHERE subnet_rank <= ?3
       ORDER BY storage_class DESC, first_seen_ms ASC, last_seen_ms DESC, endpoint_hex ASC
       LIMIT ?4`,
    )
    .bind(MODE_ACTIVE, cutoffMs, config.subnetMaxPerSnapshot, config.snapshotLimit)
    .all<SnapshotRow>();

  const volunteers: VolunteerSnapshotItem[] = res.results.map((row) => ({
    cardCborHex: row.card_cbor_hex,
    uptimeSec: Math.max(0, Math.floor((nowMs - row.first_seen_ms) / 1000)),
  }));

  return {
    version: 1,
    generatedAtMs: nowMs,
    ttlSeconds: config.snapshotCacheSeconds,
    volunteers,
  };
}

export async function pruneStaleVolunteers(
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
