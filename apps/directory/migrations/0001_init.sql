-- Equal-peer BlindDrop volunteer directory schema (D1 / SQLite).
-- Stores ONLY self-signed BlindVolunteerCardV1 records and salted subnet hashes.
-- Never stores raw IP addresses, Space IDs, or User IDs.

CREATE TABLE IF NOT EXISTS volunteers (
  endpoint_hex TEXT PRIMARY KEY NOT NULL,
  volunteer_vk_hex TEXT NOT NULL,
  storage_class INTEGER NOT NULL,
  mode INTEGER NOT NULL,
  seq TEXT NOT NULL,
  card_cbor_hex TEXT NOT NULL,
  subnet_hash TEXT NOT NULL,
  first_seen_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL,
  heartbeat_count INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_volunteers_active_rank
  ON volunteers (mode, last_seen_ms, storage_class, first_seen_ms);

CREATE INDEX IF NOT EXISTS idx_volunteers_subnet
  ON volunteers (subnet_hash, last_seen_ms);

-- Support fast bidirectional volunteer key pinning lookups across active and tombstone records.
CREATE INDEX IF NOT EXISTS idx_volunteers_vk
  ON volunteers (volunteer_vk_hex, last_seen_ms);

-- Operator-managed Iroh Relay endpoints served alongside active volunteers.
-- Managed directly via `wrangler d1 execute` or the Cloudflare D1 console.
CREATE TABLE IF NOT EXISTS relays (
  url TEXT PRIMARY KEY NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  note TEXT NOT NULL DEFAULT '',
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_relays_enabled_order
  ON relays (enabled, priority, url);
