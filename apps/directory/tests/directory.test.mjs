import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { blake3, concatBytes, domainSeparatedHash } from "../src/blake3.ts";
import {
  DEFAULT_VOLUNTEER_POW_BITS,
  MAX_VOLUNTEER_CARD_BYTES,
  MODE_ACTIVE,
  MODE_DRAINING,
  MODE_OFF,
  STORAGE_CLASS_ALWAYS_ON,
  STORAGE_CLASS_DURABLE,
  STORAGE_CLASS_EPHEMERAL,
  bytesToHex,
  encodeSignableVolunteerCard,
  encodeSignedVolunteerCard,
  hexToBytes,
  verifyVolunteerCardCbor,
  verifyVolunteerPow,
} from "../src/card.ts";
import { handleDirectoryRequest, runDirectoryCron } from "../src/index.ts";
import { canonicalSubnetPrefix, computeSubnetHash } from "../src/subnet.ts";

const DIR_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MIGRATION_SQLS = fs
  .readdirSync(path.join(DIR_ROOT, "migrations"))
  .filter((f) => f.endsWith(".sql"))
  .sort()
  .map((f) => fs.readFileSync(path.join(DIR_ROOT, "migrations", f), "utf8"));

const TEST_SALT = "test-secret-salt-2026";

// Exact canonical CBOR produced by Rust `peer-fabric` (`BlindVolunteerCardV1::sign`):
// endpoint = [0x11; 32], signer seed = [0x22; 32], AlwaysOn (3), Active (1), seq = 7,
// addrs = ["https://relay.example.com/"].
const RUST_INTEROP_CARD_HEX =
  "890158201111111111111111111111111111111111111111111111111111111111111111" +
  "03010781781a68747470733a2f2f72656c61792e6578616d706c652e636f6d2f5820a09a" +
  "a5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f01911ad5840e1" +
  "51a155c052f0f1da0772fe203b6c48f94f741edf412ef4dd025d4a33ddc10848e44f6dc7" +
  "828ea7112ae0d56c1e372fcda00f932aa084e581b520cd2d4f0904";

const PURPOSE_SIG = new TextEncoder().encode("spacekernel/blind-volunteer-sig/v1");

function createSqliteD1Adapter() {
  const sqlite = new DatabaseSync(":memory:");
  for (const sql of MIGRATION_SQLS) {
    sqlite.exec(sql);
  }
  let queryCount = 0;

  return {
    sqlite,
    getQueryCount() {
      return queryCount;
    },
    resetQueryCount() {
      queryCount = 0;
    },
    db: {
      prepare(query) {
        const stmt = sqlite.prepare(query);
        let params = [];
        return {
          bind(...values) {
            params = values;
            return this;
          },
          async first() {
            queryCount += 1;
            const row = stmt.get(...params);
            return row === undefined ? null : row;
          },
          async all() {
            queryCount += 1;
            return { results: stmt.all(...params) };
          },
          async run() {
            queryCount += 1;
            const res = stmt.run(...params);
            return { success: true, meta: { changes: Number(res.changes ?? 0) } };
          },
        };
      },
    },
  };
}

async function generateSignedCard({
  endpointByte,
  endpointBytes,
  keyPair,
  storageClass = STORAGE_CLASS_DURABLE,
  mode = MODE_ACTIVE,
  seq = 1n,
  addrs = [],
  overridePowNonce = null,
}) {
  const kp = keyPair ?? (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));
  const vk = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const endpoint = endpointBytes ? new Uint8Array(endpointBytes) : new Uint8Array(32).fill(endpointByte);

  let powNonce = 0n;
  if (overridePowNonce !== null) {
    powNonce = overridePowNonce;
  } else {
    while (!verifyVolunteerPow(endpoint, vk, seq, powNonce, DEFAULT_VOLUNTEER_POW_BITS)) {
      powNonce += 1n;
    }
  }
  const signable = encodeSignableVolunteerCard(endpoint, storageClass, mode, seq, addrs, vk, powNonce);
  const digest = blake3(concatBytes([PURPOSE_SIG, signable]));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, digest));
  const cbor = encodeSignedVolunteerCard(endpoint, storageClass, mode, seq, addrs, vk, powNonce, sig);
  return { kp, cbor, cborHex: bytesToHex(cbor), endpointHex: bytesToHex(endpoint), vkHex: bytesToHex(vk) };
}

function makeEndpointBytes(tag, idx) {
  const buf = new Uint8Array(32);
  buf[0] = tag & 0xff;
  buf[1] = (idx >> 8) & 0xff;
  buf[2] = idx & 0xff;
  buf[31] = 0x01;
  return buf;
}

test("pure TS BLAKE3 matches official BLAKE3 test vectors (empty, abc, multi-chunk)", () => {
  assert.equal(
    bytesToHex(blake3(new Uint8Array(0))),
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
  );
  assert.equal(
    bytesToHex(blake3(new TextEncoder().encode("abc"))),
    "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
  );
  // Cross-checked multi-chunk (2056 bytes = 3 BLAKE3 chunks) vector directly from Rust `blake3`.
  const multi = new Uint8Array(2048);
  for (let i = 0; i < multi.length; i += 1) {
    multi[i] = i % 251;
  }
  assert.equal(
    bytesToHex(domainSeparatedHash(new Uint8Array(0), [multi])),
    "17c43cad501ddd45c77b0ee37fcd4e98d73dde883f081dff6d61f35920bb639d",
  );
});

test("cross-language interop: Worker verifies exact Rust BlindVolunteerCardV1 CBOR vector", async () => {
  const raw = hexToBytes(RUST_INTEROP_CARD_HEX);
  assert.ok(raw);
  const verified = await verifyVolunteerCardCbor(raw);
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.card.endpointHex, "11".repeat(32));
    assert.equal(verified.card.storageClass, STORAGE_CLASS_ALWAYS_ON);
    assert.equal(verified.card.mode, MODE_ACTIVE);
    assert.equal(verified.card.seq, 7n);
    assert.deepEqual(verified.card.addrs, ["https://relay.example.com/"]);
  }

  // Flipping 1 bit in signature MUST fail verification.
  const tampered = raw.slice();
  tampered[tampered.length - 1] ^= 0x01;
  const tamperedRes = await verifyVolunteerCardCbor(tampered);
  assert.equal(tamperedRes.ok, false);

  // Trailing byte MUST fail strict canonical CBOR decoding.
  const trailing = new Uint8Array(raw.length + 1);
  trailing.set(raw, 0);
  trailing[raw.length] = 0x00;
  const trailingRes = await verifyVolunteerCardCbor(trailing);
  assert.equal(trailingRes.ok, false);

  // All-zero endpoint and control characters in address hints MUST be rejected.
  const zeroEpCard = await generateSignedCard({
    endpointByte: 0x00,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
  });
  const zeroEpRes = await verifyVolunteerCardCbor(zeroEpCard.cbor);
  assert.equal(zeroEpRes.ok, false);
  if (!zeroEpRes.ok) assert.equal(zeroEpRes.reason, "invalid_endpoint");

  const ctrlAddrCard = await generateSignedCard({
    endpointByte: 0x33,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: ["https://relay.example.com/\r\nX-Injected: 1"],
  });
  const ctrlAddrRes = await verifyVolunteerCardCbor(ctrlAddrCard.cbor);
  assert.equal(ctrlAddrRes.ok, false);
  if (!ctrlAddrRes.ok) assert.equal(ctrlAddrRes.reason, "invalid_addr");
});

test("canonicalSubnetPrefix buckets IPv4 /24, IPv6 /48, and IPv4-mapped IPv6 cleanly; computeSubnetHash fails closed without salt", async () => {
  assert.equal(canonicalSubnetPrefix("203.0.113.42"), "v4:203.0.113.0/24");
  assert.equal(canonicalSubnetPrefix("203.0.113.99"), "v4:203.0.113.0/24");
  assert.equal(canonicalSubnetPrefix("::ffff:203.0.113.7"), "v4:203.0.113.0/24");
  assert.equal(canonicalSubnetPrefix("2001:db8:abcd:1234::1"), "v6:2001:0db8:abcd::/48");
  assert.equal(canonicalSubnetPrefix("2001:db8:abcd:9999::f"), "v6:2001:0db8:abcd::/48");

  await assert.rejects(() => computeSubnetHash("203.0.113.42", ""), /SUBNET_HMAC_SALT/);
  await assert.rejects(() => computeSubnetHash("203.0.113.42", "too-short"), /SUBNET_HMAC_SALT/);
  const h1 = await computeSubnetHash("203.0.113.42", TEST_SALT);
  const h2 = await computeSubnetHash("203.0.113.99", TEST_SALT);
  assert.equal(h1, h2);
  assert.equal(h1.length, 32);
});

test("end-to-end Worker + D1: heartbeat auth, anti-griefing, anti-Sybil subnet cap, ETag & R2 cron", async () => {
  const { sqlite, db } = createSqliteD1Adapter();
  const r2Objects = new Map();
  const env = {
    DB: db,
    SUBNET_HMAC_SALT: TEST_SALT,
    SUBNET_MAX_PER_SNAPSHOT: "2",
    SUBNET_MAX_ACTIVE_ENDPOINTS: "4",
    SNAPSHOT_LIMIT: "64",
    SNAPSHOT_CACHE_SECONDS: "300",
    SNAPSHOT_BUCKET: {
      async put(key, value) {
        r2Objects.set(key, String(value));
      },
      async get(key) {
        const val = r2Objects.get(key);
        return val === undefined ? null : { text: async () => val };
      },
    },
  };
  const ctx = { waitUntil() {} };
  const t0 = 1_760_000_000_000;

  // 1. Invalid PoW (with valid Ed25519 signature) MUST be rejected at edge with 0 D1 writes.
  const sybilKp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const sybilVk = new Uint8Array(await crypto.subtle.exportKey("raw", sybilKp.publicKey));
  const sybilEp = new Uint8Array(32).fill(0xfe);
  let badNonce = 0n;
  while (verifyVolunteerPow(sybilEp, sybilVk, 1n, badNonce, DEFAULT_VOLUNTEER_POW_BITS)) {
    badNonce += 1n;
  }
  const badPowCard = await generateSignedCard({
    endpointByte: 0xfe,
    keyPair: sybilKp,
    seq: 1n,
    overridePowNonce: badNonce,
  });
  const badPowResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ cardCborHex: badPowCard.cborHex }),
    }),
    env,
    ctx,
    t0,
  );
  assert.equal(badPowResp.status, 400);
  assert.equal(badPowResp.headers.get("access-control-allow-origin"), null);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 0);

  // 2. Ephemeral storage class MUST be rejected with 400.
  const ephCard = await generateSignedCard({
    endpointByte: 0xfd,
    storageClass: STORAGE_CLASS_EPHEMERAL,
    seq: 1n,
  });
  const ephResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.11" },
      body: JSON.stringify({ cardCborHex: ephCard.cborHex }),
    }),
    env,
    ctx,
    t0,
  );
  assert.equal(ephResp.status, 400);

  // 3. Accept Rust interop card + check privacy (raw IP NEVER stored in D1) + rapid duplicate dedup
  //    + NO permissive CORS header on POST /v1/heartbeat.
  const rustResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.55" },
      body: JSON.stringify({ cardCborHex: RUST_INTEROP_CARD_HEX }),
    }),
    env,
    ctx,
    t0,
  );
  assert.equal(rustResp.status, 200);
  assert.equal(rustResp.headers.get("access-control-allow-origin"), null);
  const rustJson = await rustResp.json();
  assert.equal(rustJson.action, "upserted");

  const storedRow = sqlite
    .prepare("SELECT subnet_hash FROM volunteers WHERE endpoint_hex = ?")
    .get("11".repeat(32));
  assert.ok(storedRow.subnet_hash && !storedRow.subnet_hash.includes("203.0.113"));

  const dupResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.55" },
      body: JSON.stringify({ cardCborHex: RUST_INTEROP_CARD_HEX }),
    }),
    env,
    ctx,
    t0 + 30_000,
  );
  assert.equal(dupResp.status, 200);
  assert.equal((await dupResp.json()).action, "deduped");

  // 4. Pinned volunteer_vk anti-griefing: attacker tries to send Draining for endpoint 0x11 -> 403!
  const attackerDrain = await generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_ALWAYS_ON,
    mode: MODE_DRAINING,
    seq: 99n,
  });
  const griefResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.9" },
      body: JSON.stringify({ cardCborHex: attackerDrain.cborHex }),
    }),
    env,
    ctx,
    t0 + 60_000,
  );
  assert.equal(griefResp.status, 403);

  // 5. Anti-Sybil subnet cap: 4 endpoints from same /24 subnet accepted, 5th returns 429,
  //    and GET /v1/volunteers.json only exposes AT MOST 2 from that /24!
  const sameSubnetCards = [];
  for (let i = 0; i < 5; i += 1) {
    const c = await generateSignedCard({
      endpointByte: 0x20 + i,
      storageClass: STORAGE_CLASS_DURABLE,
      mode: MODE_ACTIVE,
      seq: 1n,
    });
    sameSubnetCards.push(c);
    const resp = await handleDirectoryRequest(
      new Request("https://dir.example/v1/heartbeat", {
        method: "POST",
        headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": `198.51.100.${10 + i}` },
        body: c.cbor,
      }),
      env,
      ctx,
      t0 + 1000 * i,
    );
    if (i < 4) {
      assert.equal(resp.status, 200);
    } else {
      assert.equal(resp.status, 429);
    }
  }

  // 6. Seed D1 relays table (enabled/disabled/invalid URL) and verify GET /v1/volunteers.json
  //    returns ordered valid relays + Rust card + at most 2 from 198.51.100.0/24,
  //    with Cache-Control, read-only CORS, and stable ETag/304 support across timestamps!
  sqlite
    .prepare(
      "INSERT INTO relays (url, enabled, priority, note, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
    )
    .run("https://relay-b.example.com:8443/", 1, 20, "backup", t0);
  sqlite
    .prepare(
      "INSERT INTO relays (url, enabled, priority, note, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
    )
    .run("https://relay-a.example.com:8443", 1, 10, "primary", t0);
  sqlite
    .prepare(
      "INSERT INTO relays (url, enabled, priority, note, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
    )
    .run("https://relay-disabled.example.com", 0, 1, "paused", t0);
  sqlite
    .prepare(
      "INSERT INTO relays (url, enabled, priority, note, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
    )
    .run("http://insecure.example.com", 1, 5, "invalid-http", t0);

  const snapResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/volunteers.json", { method: "GET" }),
    env,
    ctx,
    t0 + 120_000,
  );
  assert.equal(snapResp.status, 200);
  assert.equal(snapResp.headers.get("access-control-allow-origin"), "*");
  assert.equal(snapResp.headers.get("access-control-allow-methods"), "GET, OPTIONS");
  const etag = snapResp.headers.get("etag");
  assert.ok(etag);
  const snap = await snapResp.json();
  assert.equal(snap.version, 1);
  assert.deepEqual(snap.relays, [
    "https://relay-a.example.com:8443",
    "https://relay-b.example.com:8443",
  ]);
  assert.equal(snap.volunteers.length, 3); // 1 Rust card + 2 capped Durable from same /24
  const returnedHexes = new Set(snap.volunteers.map((v) => v.cardCborHex));
  assert.equal(returnedHexes.has(RUST_INTEROP_CARD_HEX), true);
  const sameSubnetCount = sameSubnetCards
    .slice(0, 4)
    .filter((c) => returnedHexes.has(c.cborHex)).length;
  assert.equal(sameSubnetCount, 2);

  // Even at a later timestamp within the same rotation window, ETag MUST remain stable -> 304!
  const notModResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/volunteers.json", {
      method: "GET",
      headers: { "If-None-Match": etag },
    }),
    env,
    ctx,
    t0 + 125_000,
  );
  assert.equal(notModResp.status, 304);

  // 7. Genuine Draining from same pinned key removes volunteer from snapshot; old seq returns 409!
  const drain0 = await generateSignedCard({
    endpointByte: 0x20,
    keyPair: sameSubnetCards[0].kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_DRAINING,
    seq: 2n,
  });
  const drainResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ cardCborHex: drain0.cborHex }),
    }),
    env,
    ctx,
    t0 + 150_000,
  );
  assert.equal(drainResp.status, 200);

  const replayResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ cardCborHex: sameSubnetCards[0].cborHex }),
    }),
    env,
    ctx,
    t0 + 160_000,
  );
  assert.equal(replayResp.status, 409);

  // 8. Cron publishes fresh snapshot to optional R2 bucket & prunes >24h stale rows!
  const cronRes1 = await runDirectoryCron(env, t0 + 180_000);
  assert.equal(cronRes1.publishedToR2, true);
  assert.equal(cronRes1.activeCount, 3); // Rust + 2 of remaining 3 from 198.51.100.0/24 (0x20 drained!)
  assert.ok(r2Objects.has("v1/volunteers.json"));

  const cronRes2 = await runDirectoryCron(env, t0 + 25 * 60 * 60 * 1000);
  assert.equal(cronRes2.pruned, 5);
  assert.equal(cronRes2.activeCount, 0);
});

test("anti-pre-squatting, ALL-mode subnet quota, bidirectional key pinning, atomic TOCTOU, and write-amp rate limit", async () => {
  const { sqlite, db } = createSqliteD1Adapter();
  const env = {
    DB: db,
    SUBNET_HMAC_SALT: TEST_SALT,
    SUBNET_MAX_ACTIVE_ENDPOINTS: "3",
    MIN_REFRESH_WRITE_INTERVAL_MS: "600000",
  };
  const ctx = { waitUntil() {} };
  const t0 = 1_760_100_000_000;

  // 1. Unknown MODE_OFF and MODE_DRAINING heartbeats MUST NOT insert rows into D1 (blocks invisible
  //    tombstone pre-squatting and unbounded D1 row flooding).
  for (let i = 0; i < 6; i += 1) {
    const mode = i % 2 === 0 ? MODE_OFF : MODE_DRAINING;
    const card = await generateSignedCard({
      endpointBytes: makeEndpointBytes(0x90, i),
      storageClass: STORAGE_CLASS_DURABLE,
      mode,
      seq: 1n,
    });
    const resp = await handleDirectoryRequest(
      new Request("https://dir.example/v1/heartbeat", {
        method: "POST",
        headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "198.51.100.50" },
        body: card.cbor,
      }),
      env,
      ctx,
      t0 + i * 100,
    );
    assert.equal(resp.status, 404);
    assert.equal((await resp.json()).error, "unknown_endpoint");
  }
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 0);

  // 2. Concurrent burst exceeding subnetMaxActiveEndpoints (3) MUST enforce quota atomically!
  const burstCards = await Promise.all(
    Array.from({ length: 6 }, (_, i) =>
      generateSignedCard({
        endpointBytes: makeEndpointBytes(0xa0, i),
        storageClass: STORAGE_CLASS_DURABLE,
        mode: MODE_ACTIVE,
        seq: 1n,
      }),
    ),
  );
  const burstResponses = await Promise.all(
    burstCards.map((c, i) =>
      handleDirectoryRequest(
        new Request("https://dir.example/v1/heartbeat", {
          method: "POST",
          headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": `198.51.100.${10 + i}` },
          body: c.cbor,
        }),
        env,
        ctx,
        t0 + 1000,
      ),
    ),
  );
  const accepted = burstResponses.filter((r) => r.status === 200);
  const throttled = burstResponses.filter((r) => r.status === 429);
  assert.equal(accepted.length, 3);
  assert.equal(throttled.length, 3);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 3);

  // 3. Bidirectional key pinning: reusing an already-bound volunteer_vk to claim a DIFFERENT
  //    endpoint from a DIFFERENT subnet MUST be rejected with 403!
  const acceptedIndices = burstResponses
    .map((r, idx) => (r.status === 200 ? idx : -1))
    .filter((idx) => idx >= 0);
  const firstAccepted = burstCards[acceptedIndices[0]];
  const squatterCard = await generateSignedCard({
    endpointBytes: makeEndpointBytes(0xb0, 99),
    keyPair: firstAccepted.kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
  });
  const reuseVkResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "203.0.113.77" },
      body: squatterCard.cbor,
    }),
    env,
    ctx,
    t0 + 2000,
  );
  assert.equal(reuseVkResp.status, 403);
  assert.equal((await reuseVkResp.json()).error, "pinned_key_mismatch");

  // 4. Write-amplification defense: rapid seq-bumping in MODE_ACTIVE within minRefreshWriteIntervalMs
  //    MUST be rejected with 429 rate_limited (0 D1 writes).
  const seqBumpCard = await generateSignedCard({
    endpointBytes: makeEndpointBytes(0xa0, acceptedIndices[0]),
    keyPair: firstAccepted.kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 2n,
  });
  const seqBumpResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "198.51.100.10" },
      body: seqBumpCard.cbor,
    }),
    env,
    ctx,
    t0 + 5000,
  );
  assert.equal(seqBumpResp.status, 429);
  assert.equal((await seqBumpResp.json()).error, "rate_limited");

  // 5. Transition ALL 3 active endpoints on 198.51.100.0/24 to MODE_OFF -> subnet quota MUST STILL
  //    count those MODE_OFF tombstones across ALL modes (preventing active->off->active quota churn)!
  for (const idx of acceptedIndices) {
    const offCard = await generateSignedCard({
      endpointBytes: makeEndpointBytes(0xa0, idx),
      keyPair: burstCards[idx].kp,
      storageClass: STORAGE_CLASS_DURABLE,
      mode: MODE_OFF,
      seq: 2n,
    });
    const offResp = await handleDirectoryRequest(
      new Request("https://dir.example/v1/heartbeat", {
        method: "POST",
        headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "198.51.100.10" },
        body: offCard.cbor,
      }),
      env,
      ctx,
      t0 + 10_000,
    );
    assert.equal(offResp.status, 200);
  }

  // Rapid reactivation flapping (MODE_OFF -> MODE_ACTIVE within cooldown) MUST also be rate-limited.
  const reactivateCard = await generateSignedCard({
    endpointBytes: makeEndpointBytes(0xa0, acceptedIndices[0]),
    keyPair: firstAccepted.kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 3n,
  });
  const reactivateResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "198.51.100.10" },
      body: reactivateCard.cbor,
    }),
    env,
    ctx,
    t0 + 15_000,
  );
  assert.equal(reactivateResp.status, 429);
  assert.equal((await reactivateResp.json()).error, "rate_limited");

  // Trying to register a 4th new endpoint from 198.51.100.0/24 after setting the 3 existing rows
  // to MODE_OFF MUST STILL hit 429 subnet_quota_exceeded!
  const fourthCard = await generateSignedCard({
    endpointBytes: makeEndpointBytes(0xc0, 1),
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
  });
  const fourthResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "198.51.100.99" },
      body: fourthCard.cbor,
    }),
    env,
    ctx,
    t0 + 20_000,
  );
  assert.equal(fourthResp.status, 429);
  assert.equal((await fourthResp.json()).error, "subnet_quota_exceeded");
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 3);
});

test("security hardening: chunked body cap, no x-forwarded-for trust, fail-closed salt, restricted POST CORS", async () => {
  const { sqlite, db } = createSqliteD1Adapter();
  const ctx = { waitUntil() {} };
  const t0 = 1_760_200_000_000;
  const card = await generateSignedCard({
    endpointByte: 0x44,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
  });

  // 1. Missing SUBNET_HMAC_SALT fails closed with 500 on heartbeat, volunteers snapshot, and R2 cron.
  const noSaltEnv = {
    DB: db,
    SNAPSHOT_BUCKET: {
      async put() {},
      async get() {
        return null;
      },
    },
  };
  const noSaltHb = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "203.0.113.10" },
      body: card.cbor,
    }),
    noSaltEnv,
    ctx,
    t0,
  );
  assert.equal(noSaltHb.status, 500);
  assert.equal(noSaltHb.headers.get("access-control-allow-origin"), null);
  assert.equal((await noSaltHb.json()).error, "server_misconfigured");

  const noSaltVols = await handleDirectoryRequest(
    new Request("https://dir.example/v1/volunteers.json", { method: "GET" }),
    noSaltEnv,
    ctx,
    t0,
  );
  assert.equal(noSaltVols.status, 500);
  await assert.rejects(() => runDirectoryCron(noSaltEnv, t0), /SUBNET_HMAC_SALT/);

  const env = { DB: db, SUBNET_HMAC_SALT: TEST_SALT };

  // 2. Untrusted x-forwarded-for without cf-connecting-ip MUST be rejected with 400 (0 D1 writes).
  const xffResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "X-Forwarded-For": "203.0.113.10" },
      body: card.cbor,
    }),
    env,
    ctx,
    t0,
  );
  assert.equal(xffResp.status, 400);
  assert.equal((await xffResp.json()).error, "missing_client_ip");
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 0);

  // Explicit non-header testClientIp override works only when passed programmatically by tests.
  const testOverrideResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor" },
      body: card.cbor,
    }),
    env,
    ctx,
    t0,
    { testClientIp: "203.0.113.10" },
  );
  assert.equal(testOverrideResp.status, 200);
  assert.equal(testOverrideResp.headers.get("access-control-allow-origin"), null);

  // 3. OPTIONS /v1/heartbeat MUST NOT grant CORS access (405, no Access-Control-Allow-Origin).
  const optHeartbeat = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", { method: "OPTIONS" }),
    env,
    ctx,
    t0,
  );
  assert.equal(optHeartbeat.status, 405);
  assert.equal(optHeartbeat.headers.get("access-control-allow-origin"), null);

  const optVolunteers = await handleDirectoryRequest(
    new Request("https://dir.example/v1/volunteers.json", { method: "OPTIONS" }),
    env,
    ctx,
    t0,
  );
  assert.equal(optVolunteers.status, 204);
  assert.equal(optVolunteers.headers.get("access-control-allow-origin"), "*");
  assert.equal(optVolunteers.headers.get("access-control-allow-methods"), "GET, OPTIONS");

  // 4. Chunked streaming body WITHOUT Content-Length exceeding byte cap MUST cancel stream early
  //    and return 413 payload_too_large.
  let chunksProduced = 0;
  let streamCancelled = false;
  const oversizedStream = new ReadableStream({
    pull(controller) {
      chunksProduced += 1;
      if (chunksProduced > 100) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(2048).fill(0xaa));
    },
    cancel() {
      streamCancelled = true;
    },
  });
  const chunkedReq = new Request("https://dir.example/v1/heartbeat", {
    method: "POST",
    headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "203.0.113.20" },
    body: oversizedStream,
    duplex: "half",
  });
  assert.equal(chunkedReq.headers.get("content-length"), null);
  const chunkedResp = await handleDirectoryRequest(chunkedReq, env, ctx, t0);
  assert.equal(chunkedResp.status, 413);
  assert.equal(chunkedResp.headers.get("access-control-allow-origin"), null);
  assert.equal(streamCancelled, true);
  assert.ok(
    chunksProduced <= Math.ceil((MAX_VOLUNTEER_CARD_BYTES * 2 + 256) / 2048) + 2,
    `Stream should abort immediately after exceeding byte cap, got ${chunksProduced} chunks`,
  );
});

test("rotating stratified sampling prevents 64 ancient AlwaysOn Sybils from eclipsing honest volunteers", async () => {
  const { sqlite, db } = createSqliteD1Adapter();
  const env = {
    DB: db,
    SUBNET_HMAC_SALT: TEST_SALT,
    SUBNET_MAX_PER_SNAPSHOT: "2",
    SNAPSHOT_LIMIT: "64",
    ROTATION_WINDOW_MS: String(60 * 60 * 1000),
  };
  const ctx = { waitUntil() {} };
  const t0 = 1_760_300_000_000;

  const insertStmt = sqlite.prepare(
    `INSERT INTO volunteers (
       endpoint_hex, volunteer_vk_hex, storage_class, mode, seq,
       card_cbor_hex, subnet_hash, first_seen_ms, last_seen_ms, heartbeat_count
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  // 64 Sybils across 64 subnets, all self-asserting AlwaysOn (3) with 48h continuous uptime.
  const sybilCards = new Set();
  for (let i = 0; i < 64; i += 1) {
    const ep = bytesToHex(makeEndpointBytes(0xe1, i));
    const vk = bytesToHex(makeEndpointBytes(0xe2, i));
    const cardHex = `aa${String(i).padStart(4, "0")}`;
    sybilCards.add(cardHex);
    insertStmt.run(
      ep,
      vk,
      STORAGE_CLASS_ALWAYS_ON,
      MODE_ACTIVE,
      "10",
      cardHex,
      `sybil-subnet-${i}`,
      t0 - 48 * 60 * 60 * 1000 + i,
      t0 - 60_000,
      48,
    );
  }

  // 64 honest newcomers across 64 subnets, Durable (2), joined 10 minutes ago.
  const honestCards = new Set();
  for (let i = 0; i < 64; i += 1) {
    const ep = bytesToHex(makeEndpointBytes(0x51, i));
    const vk = bytesToHex(makeEndpointBytes(0x52, i));
    const cardHex = `bb${String(i).padStart(4, "0")}`;
    honestCards.add(cardHex);
    insertStmt.run(
      ep,
      vk,
      STORAGE_CLASS_DURABLE,
      MODE_ACTIVE,
      "1",
      cardHex,
      `honest-subnet-${i}`,
      t0 - 10 * 60 * 1000 + i,
      t0 - 30_000,
      1,
    );
  }

  const getWindowCards = async (ts) => {
    const resp = await handleDirectoryRequest(
      new Request("https://dir.example/v1/volunteers.json", { method: "GET" }),
      env,
      ctx,
      ts,
    );
    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.equal(body.volunteers.length, 64);
    return body.volunteers.map((v) => v.cardCborHex);
  };

  // Same time window MUST be 100% deterministic.
  const w0a = await getWindowCards(t0);
  const w0b = await getWindowCards(t0 + 5 * 60 * 1000);
  assert.deepEqual(w0a, w0b);

  // Even against 64 ancient AlwaysOn Sybils, honest newcomers MUST appear in every window and
  // rotate across windows!
  const seenHonestAcrossWindows = new Set();
  const windowSnapshots = [];
  for (let w = 0; w < 4; w += 1) {
    const ts = t0 + w * 60 * 60 * 1000;
    // Keep rows active across simulated window shifts.
    sqlite.prepare("UPDATE volunteers SET last_seen_ms = ?").run(ts - 10_000);
    const cards = await getWindowCards(ts);
    windowSnapshots.push(cards);
    const honestInWindow = cards.filter((c) => honestCards.has(c));
    assert.ok(
      honestInWindow.length >= 10,
      `Expected honest volunteers to survive Sybil eclipse in window ${w}, got only ${honestInWindow.length}/64`,
    );
    for (const c of honestInWindow) seenHonestAcrossWindows.add(c);
  }

  assert.notDeepEqual(windowSnapshots[0], windowSnapshots[1], "Snapshots must rotate across time windows");
  assert.ok(
    seenHonestAcrossWindows.size > 35,
    `Expected broad honest volunteer rotation across 4 windows, saw ${seenHonestAcrossWindows.size}/64`,
  );
});

test("/v1/relays.json caches through caches.default and hashes stable content for 304 Not Modified", async () => {
  const { sqlite, db, getQueryCount, resetQueryCount } = createSqliteD1Adapter();
  const env = { DB: db, SUBNET_HMAC_SALT: TEST_SALT, SNAPSHOT_CACHE_SECONDS: "300" };
  const t0 = 1_760_400_000_000;

  sqlite
    .prepare("INSERT INTO relays (url, enabled, priority, note, updated_at_ms) VALUES (?, ?, ?, ?, ?)")
    .run("https://relay-1.example.com", 1, 10, "primary", t0);

  // Install a mock caches.default to verify Worker edge caching behavior.
  const store = new Map();
  const pending = [];
  const ctx = {
    waitUntil(p) {
      pending.push(p);
    },
  };
  const prevCaches = globalThis.caches;
  globalThis.caches = {
    default: {
      async match(req) {
        const hit = store.get(req.url);
        return hit ? hit.clone() : undefined;
      },
      async put(req, resp) {
        store.set(req.url, resp.clone());
      },
    },
  };

  try {
    resetQueryCount();
    const res1 = await handleDirectoryRequest(
      new Request("https://dir.example/v1/relays.json", { method: "GET" }),
      env,
      ctx,
      t0,
    );
    await Promise.all(pending.splice(0));
    assert.equal(res1.status, 200);
    assert.equal(getQueryCount(), 1);
    const etag1 = res1.headers.get("etag");
    assert.ok(etag1);
    assert.deepEqual((await res1.json()).relays, ["https://relay-1.example.com"]);

    // Second GET hits caches.default with 0 D1 queries!
    const res2 = await handleDirectoryRequest(
      new Request("https://dir.example/v1/relays.json", { method: "GET" }),
      env,
      ctx,
      t0 + 60_000,
    );
    assert.equal(res2.status, 200);
    assert.equal(getQueryCount(), 1);
    assert.equal(res2.headers.get("etag"), etag1);

    // Conditional GET against cached entry returns 304 with 0 D1 queries.
    const res304Cached = await handleDirectoryRequest(
      new Request("https://dir.example/v1/relays.json", {
        method: "GET",
        headers: { "If-None-Match": etag1 },
      }),
      env,
      ctx,
      t0 + 90_000,
    );
    assert.equal(res304Cached.status, 304);
    assert.equal(getQueryCount(), 1);

    // Clear edge cache & advance nowMs: ETag MUST STILL match because generatedAtMs is NOT hashed!
    store.clear();
    const res304Miss = await handleDirectoryRequest(
      new Request("https://dir.example/v1/relays.json", {
        method: "GET",
        headers: { "If-None-Match": etag1 },
      }),
      env,
      ctx,
      t0 + 999_000,
    );
    await Promise.all(pending.splice(0));
    assert.equal(res304Miss.status, 304);
    assert.equal(getQueryCount(), 2);

    // Updating the relays table MUST change ETag and return 200 even with old If-None-Match.
    store.clear();
    sqlite
      .prepare("INSERT INTO relays (url, enabled, priority, note, updated_at_ms) VALUES (?, ?, ?, ?, ?)")
      .run("https://relay-2.example.com", 1, 20, "secondary", t0 + 1_000_000);
    const resChanged = await handleDirectoryRequest(
      new Request("https://dir.example/v1/relays.json", {
        method: "GET",
        headers: { "If-None-Match": etag1 },
      }),
      env,
      ctx,
      t0 + 1_000_000,
    );
    assert.equal(resChanged.status, 200);
    assert.notEqual(resChanged.headers.get("etag"), etag1);
    assert.deepEqual((await resChanged.json()).relays, [
      "https://relay-1.example.com",
      "https://relay-2.example.com",
    ]);
  } finally {
    if (prevCaches === undefined) {
      delete globalThis.caches;
    } else {
      globalThis.caches = prevCaches;
    }
  }
});
