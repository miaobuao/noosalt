import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { blake3, concatBytes, domainSeparatedHash } from "../src/blake3.ts";
import {
  DEFAULT_VOLUNTEER_POW_BITS,
  MODE_ACTIVE,
  MODE_DRAINING,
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
import { canonicalSubnetPrefix } from "../src/subnet.ts";

const DIR_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const INIT_SQL = fs.readFileSync(path.join(DIR_ROOT, "migrations/0001_init.sql"), "utf8");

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
  sqlite.exec(INIT_SQL);

  function adaptQuery(sql) {
    // D1 uses `?1`, `?2`, ...; SQLite natively supports `?1`, `?2`, ...!
    return sql;
  }

  return {
    sqlite,
    db: {
      prepare(query) {
        const stmt = sqlite.prepare(adaptQuery(query));
        let params = [];
        return {
          bind(...values) {
            params = values;
            return this;
          },
          async first() {
            const row = stmt.get(...params);
            return row === undefined ? null : row;
          },
          async all() {
            return { results: stmt.all(...params) };
          },
          async run() {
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
  keyPair,
  storageClass = STORAGE_CLASS_DURABLE,
  mode = MODE_ACTIVE,
  seq = 1n,
  addrs = [],
  overridePowNonce = null,
}) {
  const kp = keyPair ?? (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));
  const vk = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const endpoint = new Uint8Array(32).fill(endpointByte);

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
});

test("canonicalSubnetPrefix buckets IPv4 /24, IPv6 /48, and IPv4-mapped IPv6 cleanly", () => {
  assert.equal(canonicalSubnetPrefix("203.0.113.42"), "v4:203.0.113.0/24");
  assert.equal(canonicalSubnetPrefix("203.0.113.99"), "v4:203.0.113.0/24");
  assert.equal(canonicalSubnetPrefix("::ffff:203.0.113.7"), "v4:203.0.113.0/24");
  assert.equal(canonicalSubnetPrefix("2001:db8:abcd:1234::1"), "v6:2001:0db8:abcd::/48");
  assert.equal(canonicalSubnetPrefix("2001:db8:abcd:9999::f"), "v6:2001:0db8:abcd::/48");
});

test("end-to-end Worker + D1: heartbeat auth, anti-griefing, anti-Sybil subnet cap, uptime ranking, ETag & R2 cron", async () => {
  const { sqlite, db } = createSqliteD1Adapter();
  const r2Objects = new Map();
  const env = {
    DB: db,
    SUBNET_HMAC_SALT: "test-secret-salt-2026",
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

  // 3. Accept Rust interop card + check privacy (raw IP NEVER stored in D1) + rapid duplicate dedup.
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
  //    returns ordered valid relays + AlwaysOn Rust card first + at most 2 from 198.51.100.0/24,
  //    with Cache-Control, CORS, and ETag/304 support!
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
  const etag = snapResp.headers.get("etag");
  assert.ok(etag);
  const snap = await snapResp.json();
  assert.equal(snap.version, 1);
  assert.deepEqual(snap.relays, [
    "https://relay-a.example.com:8443",
    "https://relay-b.example.com:8443",
  ]);
  assert.equal(snap.volunteers.length, 3); // 1 AlwaysOn + 2 capped Durable from same /24
  assert.equal(snap.volunteers[0].cardCborHex, RUST_INTEROP_CARD_HEX);
  assert.equal(snap.volunteers[1].cardCborHex, sameSubnetCards[0].cborHex); // longest uptime first!
  assert.equal(snap.volunteers[2].cardCborHex, sameSubnetCards[1].cborHex);

  const relaysResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/relays.json", { method: "GET" }),
    env,
    ctx,
    t0 + 120_000,
  );
  assert.equal(relaysResp.status, 200);
  assert.deepEqual((await relaysResp.json()).relays, [
    "https://relay-a.example.com:8443",
    "https://relay-b.example.com:8443",
  ]);

  const notModResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/volunteers.json", {
      method: "GET",
      headers: { "If-None-Match": etag },
    }),
    env,
    ctx,
    t0 + 120_000,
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
  assert.equal(cronRes1.activeCount, 3); // Rust + sameSubnetCards[1] + sameSubnetCards[2] (0x20 drained!)
  assert.ok(r2Objects.has("v1/volunteers.json"));

  const cronRes2 = await runDirectoryCron(env, t0 + 25 * 60 * 60 * 1000);
  assert.equal(cronRes2.pruned, 5);
  assert.equal(cronRes2.activeCount, 0);
});
