-- Equal-peer BlindDrop DHT seed directory schema (D1 / SQLite).
-- Stores ONLY self-signed BlindDhtNodeCardV1 records, derived S/Kademlia DHT node IDs,
-- and salted subnet hashes. Never stores raw IP addresses, Space IDs, or User IDs.

CREATE TABLE IF NOT EXISTS volunteers (
  endpoint_hex TEXT PRIMARY KEY NOT NULL,
  dht_node_id_hex TEXT NOT NULL,
  card_vk_hex TEXT NOT NULL,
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

-- Support fast bidirectional card verifying-key pinning lookups across active and tombstone records.
CREATE INDEX IF NOT EXISTS idx_volunteers_card_vk
  ON volunteers (card_vk_hex, last_seen_ms);

CREATE INDEX IF NOT EXISTS idx_volunteers_dht_node_id
  ON volunteers (dht_node_id_hex, last_seen_ms);

-- Operator-managed Iroh Relay endpoints served alongside active DHT seed nodes.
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

-- Operator-managed Blind Push Agent endpoints served alongside active DHT seed nodes.
-- Structurally token-free (no URI or bearer credential columns) and managed directly via
-- `wrangler d1 execute` or the Cloudflare D1 console.
CREATE TABLE IF NOT EXISTS push_agents (
  endpoint_hex TEXT PRIMARY KEY NOT NULL,
  addrs_json TEXT NOT NULL,
  vapid_public_key_hex TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_push_agents_enabled_order
  ON push_agents (enabled, priority, endpoint_hex);
