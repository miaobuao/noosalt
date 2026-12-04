import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { blake3, domainSeparatedHash } from "../src/blake3.ts";
import {
  DEFAULT_DHT_ID_POW_BITS,
  MAX_DHT_CARD_ADDRS,
  MAX_DHT_CARD_ADDR_BYTES,
  MAX_DHT_CARD_BYTES,
  MODE_ACTIVE,
  MODE_DRAINING,
  MODE_OFF,
  STORAGE_CLASS_ALWAYS_ON,
  STORAGE_CLASS_DURABLE,
  STORAGE_CLASS_EPHEMERAL,
  bytesToHex,
  computeDhtIdPowHash,
  computeDhtNodeCardSigDigest,
  deriveDhtNodeId,
  encodeSignableDhtNodeCard,
  encodeSignedDhtNodeCard,
  hexToBytes,
  verifyDhtIdPow,
  verifyDhtNodeCardCbor,
} from "../src/card.ts";
import { CanonicalCborEncoder } from "../src/cbor.ts";
import { handleDirectoryRequest, runDirectoryCron } from "../src/index.ts";
import { canonicalSubnetPrefix, computeSubnetHash } from "../src/subnet.ts";

const DIR_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MIGRATION_SQLS = fs
  .readdirSync(path.join(DIR_ROOT, "migrations"))
  .filter((f) => f.endsWith(".sql"))
  .sort()
  .map((f) => fs.readFileSync(path.join(DIR_ROOT, "migrations", f), "utf8"));

const TEST_SALT = "test-secret-salt-2026";
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

// Deterministic canonical CBOR vector for cross-language verification with Rust `BlindDhtNodeCardV1`:
// endpoint = [0x11; 32], signer seed = [0x22; 32], StorageClass::AlwaysOn (3),
// mode = Active (1), seq = 1, addrs = ["198.51.100.7:4433"], dhtPowNonce = 12224.
const DETERMINISTIC_DHT_CARD_HEX =
  "890158201111111111111111111111111111111111111111111111111111111111111111" +
  "03010181713139382e35312e3130302e373a343433335820a09aa5f47a6759802ff955f8" +
  "dc2d2a14a5c99d23be97f864127ff9383455a4f0192fc05840be0db6efb9358237b4d816" +
  "be7716cf2ad3f4e41272cc7a816eba1caa72eb1d567cd508f42e100a2bddc394dbafaf15" +
  "1d99a962dba0354916678d9d7c12379803";
const DETERMINISTIC_DHT_POW_NONCE = 12224n;
const DETERMINISTIC_DHT_NODE_ID_HEX =
  "cbc5ebf39e4b8f798bfdbb28657afc9275e3bc1cdc838509b3d9204902a9cd32";
const DETERMINISTIC_CARD_VK_HEX =
  "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

// Static S/Kademlia PoW depends only on `endpoint`, so caching solved nonces per endpoint keeps
// repeated seq/mode updates for the same endpoint instant.
const solvedPowCache = new Map();

function solveDhtIdPow(endpoint, difficultyBits = DEFAULT_DHT_ID_POW_BITS) {
  const cacheKey = `${bytesToHex(endpoint)}:${difficultyBits}`;
  const cached = solvedPowCache.get(cacheKey);
  if (cached !== undefined) return cached;
  let nonce = 0n;
  while (!verifyDhtIdPow(endpoint, nonce, difficultyBits)) {
    nonce += 1n;
  }
  solvedPowCache.set(cacheKey, nonce);
  return nonce;
}

function keyPairFromSeed(seedBytes) {
  const pkcs8 = Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seedBytes)]);
  const privateKey = nodeCrypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = nodeCrypto.createPublicKey(privateKey);
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPublicKey = new Uint8Array(spki.subarray(spki.length - 32));
  return {
    privateKey,
    publicKey,
    rawPublicKey,
    sign(digest) {
      return new Uint8Array(nodeCrypto.sign(null, digest, privateKey));
    },
  };
}

function randomKeyPair() {
  return keyPairFromSeed(nodeCrypto.randomBytes(32));
}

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

function generateSignedCard({
  endpointByte,
  endpointBytes,
  keyPair,
  seedByte,
  storageClass = STORAGE_CLASS_DURABLE,
  mode = MODE_ACTIVE,
  seq = 1n,
  addrs = [],
  overridePowNonce = null,
  overrideCardVk = null,
  overrideSig = null,
}) {
  const kp =
    keyPair ??
    (seedByte !== undefined ? keyPairFromSeed(new Uint8Array(32).fill(seedByte)) : randomKeyPair());
  const cardVk = overrideCardVk ? new Uint8Array(overrideCardVk) : kp.rawPublicKey;
  const endpoint = endpointBytes
    ? new Uint8Array(endpointBytes)
    : new Uint8Array(32).fill(endpointByte);

  const dhtPowNonce =
    overridePowNonce !== null ? overridePowNonce : solveDhtIdPow(endpoint, DEFAULT_DHT_ID_POW_BITS);
  const signable = encodeSignableDhtNodeCard(
    endpoint,
    storageClass,
    mode,
    seq,
    addrs,
    cardVk,
    dhtPowNonce,
  );
  const digest = computeDhtNodeCardSigDigest(signable);
  const sig = overrideSig ? new Uint8Array(overrideSig) : kp.sign(digest);
  const cbor = encodeSignedDhtNodeCard(
    endpoint,
    storageClass,
    mode,
    seq,
    addrs,
    cardVk,
    dhtPowNonce,
    sig,
  );
  const dhtNodeId = deriveDhtNodeId(endpoint, dhtPowNonce);
  return {
    kp,
    cbor,
    cborHex: bytesToHex(cbor),
    endpointHex: bytesToHex(endpoint),
    dhtNodeIdHex: bytesToHex(dhtNodeId),
    cardVkHex: bytesToHex(cardVk),
    dhtPowNonce,
  };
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

test("deterministic cross-language BlindDhtNodeCardV1 vector & cryptographic validation checks", async () => {
  const deterministicCard = generateSignedCard({
    endpointByte: 0x11,
    seedByte: 0x22,
    storageClass: STORAGE_CLASS_ALWAYS_ON,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: ["198.51.100.7:4433"],
  });
  assert.equal(deterministicCard.dhtPowNonce, DETERMINISTIC_DHT_POW_NONCE);
  assert.equal(deterministicCard.cardVkHex, DETERMINISTIC_CARD_VK_HEX);
  assert.equal(deterministicCard.dhtNodeIdHex, DETERMINISTIC_DHT_NODE_ID_HEX);
  assert.equal(deterministicCard.cborHex, DETERMINISTIC_DHT_CARD_HEX);

  const powHash = computeDhtIdPowHash(new Uint8Array(32).fill(0x11), DETERMINISTIC_DHT_POW_NONCE);
  assert.equal(powHash[0], 0);
  assert.equal(powHash[1], 0);
  assert.equal(verifyDhtIdPow(new Uint8Array(32).fill(0x11), DETERMINISTIC_DHT_POW_NONCE), true);

  const raw = hexToBytes(DETERMINISTIC_DHT_CARD_HEX);
  assert.ok(raw);
  const verified = await verifyDhtNodeCardCbor(raw);
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.card.endpointHex, "11".repeat(32));
    assert.equal(verified.card.dhtNodeIdHex, DETERMINISTIC_DHT_NODE_ID_HEX);
    assert.equal(verified.card.cardVkHex, DETERMINISTIC_CARD_VK_HEX);
    assert.equal(verified.card.storageClass, STORAGE_CLASS_ALWAYS_ON);
    assert.equal(verified.card.mode, MODE_ACTIVE);
    assert.equal(verified.card.seq, 1n);
    assert.deepEqual(verified.card.addrs, ["198.51.100.7:4433"]);
    assert.equal(verified.card.dhtPowNonce, DETERMINISTIC_DHT_POW_NONCE);
  }

  // Static S/Kademlia PoW property: updating seq/mode for the same endpoint reuses the same
  // `dhtPowNonce` and preserves the exact same `dhtNodeIdHex`.
  const updatedSeqCard = generateSignedCard({
    endpointByte: 0x11,
    keyPair: deterministicCard.kp,
    storageClass: STORAGE_CLASS_ALWAYS_ON,
    mode: MODE_DRAINING,
    seq: 2n,
    addrs: ["198.51.100.7:4433"],
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const updatedVerified = await verifyDhtNodeCardCbor(updatedSeqCard.cbor);
  assert.equal(updatedVerified.ok, true);
  if (updatedVerified.ok) {
    assert.equal(updatedVerified.card.dhtNodeIdHex, DETERMINISTIC_DHT_NODE_ID_HEX);
  }

  // Flipping 1 bit in Ed25519 signature MUST fail verification.
  const tamperedSig = raw.slice();
  tamperedSig[tamperedSig.length - 1] ^= 0x01;
  const tamperedSigRes = await verifyDhtNodeCardCbor(tamperedSig);
  assert.equal(tamperedSigRes.ok, false);
  if (!tamperedSigRes.ok) assert.equal(tamperedSigRes.reason, "invalid_signature");

  // Re-signing with a nonce that fails 16-bit S/Kademlia PoW MUST fail with `invalid_pow`.
  let badNonce = 0n;
  while (verifyDhtIdPow(new Uint8Array(32).fill(0x11), badNonce, DEFAULT_DHT_ID_POW_BITS)) {
    badNonce += 1n;
  }
  const badPowCard = generateSignedCard({
    endpointByte: 0x11,
    keyPair: deterministicCard.kp,
    storageClass: STORAGE_CLASS_ALWAYS_ON,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: ["198.51.100.7:4433"],
    overridePowNonce: badNonce,
  });
  const badPowRes = await verifyDhtNodeCardCbor(badPowCard.cbor);
  assert.equal(badPowRes.ok, false);
  if (!badPowRes.ok) assert.equal(badPowRes.reason, "invalid_pow");

  // Ephemeral storage class (even with valid 16-bit PoW + valid signature) MUST be rejected.
  const ephemeralCard = generateSignedCard({
    endpointByte: 0x11,
    keyPair: deterministicCard.kp,
    storageClass: STORAGE_CLASS_EPHEMERAL,
    mode: MODE_ACTIVE,
    seq: 1n,
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const ephemeralRes = await verifyDhtNodeCardCbor(ephemeralCard.cbor);
  assert.equal(ephemeralRes.ok, false);
  if (!ephemeralRes.ok) assert.equal(ephemeralRes.reason, "ephemeral_not_allowed");

  // Trailing byte MUST fail strict canonical CBOR decoding.
  const trailing = new Uint8Array(raw.length + 1);
  trailing.set(raw, 0);
  trailing[raw.length] = 0x00;
  const trailingRes = await verifyDhtNodeCardCbor(trailing);
  assert.equal(trailingRes.ok, false);
  if (!trailingRes.ok) assert.equal(trailingRes.reason, "malformed_cbor");

  // Unsupported SchemaVersion != 1 MUST be rejected.
  const encV2 = new CanonicalCborEncoder();
  encV2.array(9);
  encV2.unsigned(2n);
  encV2.bytes(new Uint8Array(32).fill(0x11));
  encV2.unsigned(BigInt(STORAGE_CLASS_ALWAYS_ON));
  encV2.unsigned(BigInt(MODE_ACTIVE));
  encV2.unsigned(1n);
  encV2.array(0);
  encV2.bytes(deterministicCard.kp.rawPublicKey);
  encV2.unsigned(DETERMINISTIC_DHT_POW_NONCE);
  encV2.bytes(new Uint8Array(64).fill(0xaa));
  const v2Res = await verifyDhtNodeCardCbor(encV2.finish());
  assert.equal(v2Res.ok, false);
  if (!v2Res.ok) assert.equal(v2Res.reason, "unsupported_schema_version");

  // All-zero endpoint, all-zero cardVk, empty addr, oversized addrs, and control chars MUST fail.
  const zeroEpCard = generateSignedCard({
    endpointByte: 0x00,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    overridePowNonce: 0n,
  });
  const zeroEpRes = await verifyDhtNodeCardCbor(zeroEpCard.cbor);
  assert.equal(zeroEpRes.ok, false);
  if (!zeroEpRes.ok) assert.equal(zeroEpRes.reason, "invalid_endpoint");

  const zeroVkCard = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
    overrideCardVk: new Uint8Array(32),
  });
  const zeroVkRes = await verifyDhtNodeCardCbor(zeroVkCard.cbor);
  assert.equal(zeroVkRes.ok, false);
  if (!zeroVkRes.ok) assert.equal(zeroVkRes.reason, "invalid_card_vk");

  const emptyAddrCard = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: [""],
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const emptyAddrRes = await verifyDhtNodeCardCbor(emptyAddrCard.cbor);
  assert.equal(emptyAddrRes.ok, false);
  if (!emptyAddrRes.ok) assert.equal(emptyAddrRes.reason, "empty_addr");

  const tooManyAddrsCard = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: Array.from({ length: MAX_DHT_CARD_ADDRS + 1 }, (_, i) => `198.51.100.${i + 1}:4433`),
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const tooManyAddrsRes = await verifyDhtNodeCardCbor(tooManyAddrsCard.cbor);
  assert.equal(tooManyAddrsRes.ok, false);
  if (!tooManyAddrsRes.ok) assert.equal(tooManyAddrsRes.reason, "too_many_addrs");

  const overlongAddrCard = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: ["a".repeat(MAX_DHT_CARD_ADDR_BYTES + 1)],
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const overlongAddrRes = await verifyDhtNodeCardCbor(overlongAddrCard.cbor);
  assert.equal(overlongAddrRes.ok, false);
  if (!overlongAddrRes.ok) assert.equal(overlongAddrRes.reason, "malformed_cbor");

  const ctrlAddrCard = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 1n,
    addrs: ["https://relay.example.com/\r\nX-Injected: 1"],
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const ctrlAddrRes = await verifyDhtNodeCardCbor(ctrlAddrCard.cbor);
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

test("end-to-end Worker + D1: S/Kademlia PoW, Ed25519 sig, cardVk TOFU, /24 + /48 subnet caps, ETag & R2 cron", async () => {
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

  // 1. Invalid S/Kademlia PoW (with valid Ed25519 signature) MUST be rejected at edge with 0 D1 writes.
  const sybilEp = new Uint8Array(32).fill(0xfe);
  let badNonce = 0n;
  while (verifyDhtIdPow(sybilEp, badNonce, DEFAULT_DHT_ID_POW_BITS)) {
    badNonce += 1n;
  }
  const badPowCard = generateSignedCard({
    endpointByte: 0xfe,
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
  assert.equal((await badPowResp.json()).error, "invalid_pow");
  assert.equal(badPowResp.headers.get("access-control-allow-origin"), null);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 0);

  // 2. Invalid Ed25519 signature (with valid 16-bit S/Kademlia PoW) MUST be rejected at edge with 0 D1 writes.
  const badSigCard = generateSignedCard({
    endpointByte: 0x11,
    seq: 1n,
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
    overrideSig: new Uint8Array(64).fill(0x5a),
  });
  const badSigResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ cardCborHex: badSigCard.cborHex }),
    }),
    env,
    ctx,
    t0,
  );
  assert.equal(badSigResp.status, 400);
  assert.equal((await badSigResp.json()).error, "invalid_signature");
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 0);

  // 3. Ephemeral storage class (with valid 16-bit S/Kademlia PoW + signature) MUST be rejected with 400.
  const ephCard = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_EPHEMERAL,
    seq: 1n,
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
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
  assert.equal((await ephResp.json()).error, "ephemeral_not_allowed");
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS c FROM volunteers").get().c, 0);

  // 4. Accept deterministic BlindDhtNodeCardV1 + verify dht_node_id_hex & privacy (raw IP NEVER stored)
  //    + rapid duplicate dedup + NO permissive CORS header on POST /v1/heartbeat.
  const detResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.55" },
      body: JSON.stringify({ cardCborHex: DETERMINISTIC_DHT_CARD_HEX }),
    }),
    env,
    ctx,
    t0,
  );
  assert.equal(detResp.status, 200);
  assert.equal(detResp.headers.get("access-control-allow-origin"), null);
  const detJson = await detResp.json();
  assert.equal(detJson.action, "upserted");
  assert.equal(detJson.dhtNodeIdHex, DETERMINISTIC_DHT_NODE_ID_HEX);

  const storedRow = sqlite
    .prepare("SELECT dht_node_id_hex, card_vk_hex, subnet_hash FROM volunteers WHERE endpoint_hex = ?")
    .get("11".repeat(32));
  assert.equal(storedRow.dht_node_id_hex, DETERMINISTIC_DHT_NODE_ID_HEX);
  assert.equal(storedRow.card_vk_hex, DETERMINISTIC_CARD_VK_HEX);
  assert.ok(storedRow.subnet_hash && !storedRow.subnet_hash.includes("203.0.113"));

  const dupResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.55" },
      body: JSON.stringify({ cardCborHex: DETERMINISTIC_DHT_CARD_HEX }),
    }),
    env,
    ctx,
    t0 + 30_000,
  );
  assert.equal(dupResp.status, 200);
  const dupJson = await dupResp.json();
  assert.equal(dupJson.action, "deduped");
  assert.equal(dupJson.dhtNodeIdHex, DETERMINISTIC_DHT_NODE_ID_HEX);

  // 5. Forged cardVk swap / TOFU anti-griefing: attacker signs valid 16-bit PoW card for endpoint
  //    0x11 with a different cardVk (both Active and Draining) -> MUST be rejected with 403!
  const attackerActiveSwap = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_ALWAYS_ON,
    mode: MODE_ACTIVE,
    seq: 98n,
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
  });
  const activeSwapResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.8" },
      body: JSON.stringify({ cardCborHex: attackerActiveSwap.cborHex }),
    }),
    env,
    ctx,
    t0 + 50_000,
  );
  assert.equal(activeSwapResp.status, 403);
  assert.equal((await activeSwapResp.json()).error, "pinned_key_mismatch");

  const attackerDrain = generateSignedCard({
    endpointByte: 0x11,
    storageClass: STORAGE_CLASS_ALWAYS_ON,
    mode: MODE_DRAINING,
    seq: 99n,
    overridePowNonce: DETERMINISTIC_DHT_POW_NONCE,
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
  assert.equal((await griefResp.json()).error, "pinned_key_mismatch");

  // 6. Anti-Sybil IPv4 /24 subnet cap: 4 endpoints from same /24 accepted, 5th returns 429,
  //    and GET /v1/volunteers.json only exposes AT MOST 2 from that /24!
  const sameIpv4SubnetCards = [];
  for (let i = 0; i < 5; i += 1) {
    const c = generateSignedCard({
      endpointByte: 0x20 + i,
      storageClass: STORAGE_CLASS_DURABLE,
      mode: MODE_ACTIVE,
      seq: 1n,
    });
    sameIpv4SubnetCards.push(c);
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
      assert.equal((await resp.json()).error, "subnet_quota_exceeded");
    }
  }

  // 7. Anti-Sybil IPv6 /48 subnet cap: 4 endpoints from distinct /64s inside the SAME /48 accepted,
  //    5th returns 429, and GET /v1/volunteers.json only exposes AT MOST 2 from that /48!
  const sameIpv6SubnetCards = [];
  for (let i = 0; i < 5; i += 1) {
    const c = generateSignedCard({
      endpointByte: 0x30 + i,
      storageClass: STORAGE_CLASS_DURABLE,
      mode: MODE_ACTIVE,
      seq: 1n,
    });
    sameIpv6SubnetCards.push(c);
    const resp = await handleDirectoryRequest(
      new Request("https://dir.example/v1/heartbeat", {
        method: "POST",
        headers: {
          "Content-Type": "application/cbor",
          "CF-Connecting-IP": `2001:db8:abcd:${(i + 1).toString(16)}::42`,
        },
        body: c.cbor,
      }),
      env,
      ctx,
      t0 + 10_000 + 1000 * i,
    );
    if (i < 4) {
      assert.equal(resp.status, 200);
    } else {
      assert.equal(resp.status, 429);
      assert.equal((await resp.json()).error, "subnet_quota_exceeded");
    }
  }

  // 8. Seed D1 relays table (enabled/disabled/invalid URL) and verify GET /v1/volunteers.json
  //    returns ordered valid relays + deterministic card + at most 2 from /24 + at most 2 from /48,
  //    exposing `dhtNodeIdHex` alongside `cardCborHex` and `uptimeSec`, with Cache-Control,
  //    read-only CORS, and stable ETag/304 support across timestamps!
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
  assert.equal(snap.volunteers.length, 5); // 1 deterministic + 2 capped /24 + 2 capped /48
  const returnedByHex = new Map(snap.volunteers.map((v) => [v.cardCborHex, v]));
  assert.equal(
    returnedByHex.get(DETERMINISTIC_DHT_CARD_HEX)?.dhtNodeIdHex,
    DETERMINISTIC_DHT_NODE_ID_HEX,
  );
  const ipv4ReturnedCount = sameIpv4SubnetCards
    .slice(0, 4)
    .filter((c) => returnedByHex.get(c.cborHex)?.dhtNodeIdHex === c.dhtNodeIdHex).length;
  assert.equal(ipv4ReturnedCount, 2);
  const ipv6ReturnedCount = sameIpv6SubnetCards
    .slice(0, 4)
    .filter((c) => returnedByHex.get(c.cborHex)?.dhtNodeIdHex === c.dhtNodeIdHex).length;
  assert.equal(ipv6ReturnedCount, 2);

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

  // 9. Genuine Draining from same pinned cardVk removes node from snapshot; old seq returns 409!
  const drain0 = generateSignedCard({
    endpointByte: 0x20,
    keyPair: sameIpv4SubnetCards[0].kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_DRAINING,
    seq: 2n,
    overridePowNonce: sameIpv4SubnetCards[0].dhtPowNonce,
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
      body: JSON.stringify({ cardCborHex: sameIpv4SubnetCards[0].cborHex }),
    }),
    env,
    ctx,
    t0 + 160_000,
  );
  assert.equal(replayResp.status, 409);

  // 10. Cron publishes fresh snapshot to optional R2 bucket & prunes >24h stale rows!
  const cronRes1 = await runDirectoryCron(env, t0 + 180_000);
  assert.equal(cronRes1.publishedToR2, true);
  assert.equal(cronRes1.activeCount, 5); // deterministic + 2 of remaining 3 /24 + 2 of 4 /48
  assert.ok(r2Objects.has("v1/volunteers.json"));

  const cronRes2 = await runDirectoryCron(env, t0 + 25 * 60 * 60 * 1000);
  assert.equal(cronRes2.pruned, 9); // 1 deterministic + 4 /24 + 4 /48
  assert.equal(cronRes2.activeCount, 0);
});

test("anti-pre-squatting, ALL-mode subnet quota, bidirectional cardVk pinning, atomic TOCTOU, and write-amp rate limit", async () => {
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
  for (let i = 0; i < 4; i += 1) {
    const mode = i % 2 === 0 ? MODE_OFF : MODE_DRAINING;
    const card = generateSignedCard({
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
  const burstCards = Array.from({ length: 6 }, (_, i) =>
    generateSignedCard({
      endpointBytes: makeEndpointBytes(0xa0, i),
      storageClass: STORAGE_CLASS_DURABLE,
      mode: MODE_ACTIVE,
      seq: 1n,
    }),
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

  // 3. Bidirectional key pinning: reusing an already-bound cardVk to claim a DIFFERENT
  //    endpoint from a DIFFERENT subnet MUST be rejected with 403!
  const acceptedIndices = burstResponses
    .map((r, idx) => (r.status === 200 ? idx : -1))
    .filter((idx) => idx >= 0);
  const firstAccepted = burstCards[acceptedIndices[0]];
  const squatterCard = generateSignedCard({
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
  const seqBumpCard = generateSignedCard({
    endpointBytes: makeEndpointBytes(0xa0, acceptedIndices[0]),
    keyPair: firstAccepted.kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 2n,
    overridePowNonce: firstAccepted.dhtPowNonce,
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
    const offCard = generateSignedCard({
      endpointBytes: makeEndpointBytes(0xa0, idx),
      keyPair: burstCards[idx].kp,
      storageClass: STORAGE_CLASS_DURABLE,
      mode: MODE_OFF,
      seq: 2n,
      overridePowNonce: burstCards[idx].dhtPowNonce,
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

  // Replaying MODE_ACTIVE with the SAME seq as the MODE_OFF tombstone (even after cooldown)
  // MUST be rejected with 409 stale_sequence (parity with Rust TOFU tombstone rule).
  const sameSeqReplayCard = generateSignedCard({
    endpointBytes: makeEndpointBytes(0xa0, acceptedIndices[0]),
    keyPair: firstAccepted.kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 2n,
    overridePowNonce: firstAccepted.dhtPowNonce,
  });
  const sameSeqReplayResp = await handleDirectoryRequest(
    new Request("https://dir.example/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/cbor", "CF-Connecting-IP": "198.51.100.10" },
      body: sameSeqReplayCard.cbor,
    }),
    env,
    ctx,
    t0 + 120_000,
  );
  assert.equal(sameSeqReplayResp.status, 409);
  assert.equal((await sameSeqReplayResp.json()).error, "stale_sequence");

  // Rapid reactivation flapping (MODE_OFF -> MODE_ACTIVE within cooldown) MUST also be rate-limited.
  const reactivateCard = generateSignedCard({
    endpointBytes: makeEndpointBytes(0xa0, acceptedIndices[0]),
    keyPair: firstAccepted.kp,
    storageClass: STORAGE_CLASS_DURABLE,
    mode: MODE_ACTIVE,
    seq: 3n,
    overridePowNonce: firstAccepted.dhtPowNonce,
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
  const fourthCard = generateSignedCard({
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
  const card = generateSignedCard({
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
    chunksProduced <= Math.ceil((MAX_DHT_CARD_BYTES * 2 + 256) / 2048) + 2,
    `Stream should abort immediately after exceeding byte cap, got ${chunksProduced} chunks`,
  );
});

test("rotating stratified sampling prevents 64 ancient AlwaysOn Sybils from eclipsing honest nodes", async () => {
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
       endpoint_hex, dht_node_id_hex, card_vk_hex, storage_class, mode, seq,
       card_cbor_hex, subnet_hash, first_seen_ms, last_seen_ms, heartbeat_count
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  // 64 Sybils across 64 subnets, all self-asserting AlwaysOn (3) with 48h continuous uptime.
  const sybilCards = new Set();
  for (let i = 0; i < 64; i += 1) {
    const ep = bytesToHex(makeEndpointBytes(0xe1, i));
    const dhtId = bytesToHex(makeEndpointBytes(0xe3, i));
    const vk = bytesToHex(makeEndpointBytes(0xe2, i));
    const cardHex = `aa${String(i).padStart(4, "0")}`;
    sybilCards.add(cardHex);
    insertStmt.run(
      ep,
      dhtId,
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
    const dhtId = bytesToHex(makeEndpointBytes(0x53, i));
    const vk = bytesToHex(makeEndpointBytes(0x52, i));
    const cardHex = `bb${String(i).padStart(4, "0")}`;
    honestCards.add(cardHex);
    insertStmt.run(
      ep,
      dhtId,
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
    for (const item of body.volunteers) {
      assert.equal(typeof item.dhtNodeIdHex, "string");
      assert.equal(item.dhtNodeIdHex.length, 64);
    }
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
      `Expected honest nodes to survive Sybil eclipse in window ${w}, got only ${honestInWindow.length}/64`,
    );
    for (const c of honestInWindow) seenHonestAcrossWindows.add(c);
  }

  assert.notDeepEqual(windowSnapshots[0], windowSnapshots[1], "Snapshots must rotate across time windows");
  assert.ok(
    seenHonestAcrossWindows.size > 35,
    `Expected broad honest node rotation across 4 windows, saw ${seenHonestAcrossWindows.size}/64`,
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
