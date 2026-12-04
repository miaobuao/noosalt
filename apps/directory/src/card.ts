// Cryptographic verification and wire encoding for `BlindDhtNodeCardV1`.
// Matches `crates/peer-fabric` S/Kademlia DHT node card wire format byte-for-byte.

import { bytesToHex, hexToBytes as nobleHexToBytes } from "@noble/hashes/utils.js";
import { blake3, concatBytes, domainSeparatedHash } from "./blake3.ts";
import { CanonicalCborDecoder, CanonicalCborEncoder } from "./cbor.ts";

export { bytesToHex };

const textEncoder = new TextEncoder();

export const PURPOSE_BLIND_DHT_NODE_ID = "spacekernel/blind-dht-node-id/v1";
export const PURPOSE_BLIND_DHT_ID_POW = "spacekernel/blind-dht-id-pow/v1";
export const PURPOSE_BLIND_DHT_CARD_SIG = "spacekernel/blind-dht-card-sig/v1";

const PURPOSE_BLIND_DHT_NODE_ID_BYTES = textEncoder.encode(PURPOSE_BLIND_DHT_NODE_ID);
const PURPOSE_BLIND_DHT_ID_POW_BYTES = textEncoder.encode(PURPOSE_BLIND_DHT_ID_POW);
const PURPOSE_BLIND_DHT_CARD_SIG_BYTES = textEncoder.encode(PURPOSE_BLIND_DHT_CARD_SIG);

export const DEFAULT_DHT_ID_POW_BITS = 16;
export const MAX_DHT_CARD_BYTES = 4096;
export const MAX_DHT_CARD_ADDRS = 8;
export const MAX_DHT_CARD_ADDR_BYTES = 256;

export const STORAGE_CLASS_EPHEMERAL = 0;
export const STORAGE_CLASS_INTERMITTENT = 1;
export const STORAGE_CLASS_DURABLE = 2;
export const STORAGE_CLASS_ALWAYS_ON = 3;

export const MODE_OFF = 0;
export const MODE_ACTIVE = 1;
export const MODE_DRAINING = 2;

export interface VerifiedDhtNodeCard {
  endpointHex: string;
  dhtNodeIdHex: string;
  cardVkHex: string;
  storageClass: number;
  mode: number;
  seq: bigint;
  addrs: string[];
  dhtPowNonce: bigint;
  cardCborHex: string;
}

export function hexToBytes(hex: string): Uint8Array | null {
  const trimmed = hex.trim();
  if (trimmed.length === 0) return null;
  try {
    return nobleHexToBytes(trimmed);
  } catch {
    return null;
  }
}

function u64ToBeBytes(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, value, false);
  return buf;
}

function leadingZeroBits(hash: Uint8Array): number {
  let total = 0;
  for (let i = 0; i < hash.length; i += 1) {
    const byte = hash[i]!;
    if (byte === 0) {
      total += 8;
    } else {
      total += Math.clz32(byte) - 24;
      break;
    }
  }
  return total;
}

export function computeDhtIdPowHash(endpoint: Uint8Array, dhtPowNonce: bigint): Uint8Array {
  return domainSeparatedHash(PURPOSE_BLIND_DHT_ID_POW_BYTES, [
    endpoint,
    u64ToBeBytes(dhtPowNonce),
  ]);
}

export function verifyDhtIdPow(
  endpoint: Uint8Array,
  dhtPowNonce: bigint,
  difficultyBits = DEFAULT_DHT_ID_POW_BITS,
): boolean {
  return (
    difficultyBits === 0 ||
    leadingZeroBits(computeDhtIdPowHash(endpoint, dhtPowNonce)) >= difficultyBits
  );
}

export function deriveDhtNodeId(endpoint: Uint8Array, dhtPowNonce: bigint): Uint8Array {
  return domainSeparatedHash(PURPOSE_BLIND_DHT_NODE_ID_BYTES, [
    endpoint,
    u64ToBeBytes(dhtPowNonce),
  ]);
}

export function encodeSignableDhtNodeCard(
  endpoint: Uint8Array,
  storageClass: number,
  mode: number,
  seq: bigint,
  addrs: readonly string[],
  cardVk: Uint8Array,
  dhtPowNonce: bigint,
): Uint8Array {
  const enc = new CanonicalCborEncoder();
  enc.array(8);
  enc.unsigned(1n); // SchemaVersion = 1
  enc.bytes(endpoint);
  enc.unsigned(BigInt(storageClass));
  enc.unsigned(BigInt(mode));
  enc.unsigned(seq);
  enc.array(addrs.length);
  for (const addr of addrs) {
    enc.text(addr);
  }
  enc.bytes(cardVk);
  enc.unsigned(dhtPowNonce);
  return enc.finish();
}

export function encodeSignedDhtNodeCard(
  endpoint: Uint8Array,
  storageClass: number,
  mode: number,
  seq: bigint,
  addrs: readonly string[],
  cardVk: Uint8Array,
  dhtPowNonce: bigint,
  sig: Uint8Array,
): Uint8Array {
  const enc = new CanonicalCborEncoder();
  enc.array(9);
  enc.unsigned(1n); // SchemaVersion = 1
  enc.bytes(endpoint);
  enc.unsigned(BigInt(storageClass));
  enc.unsigned(BigInt(mode));
  enc.unsigned(seq);
  enc.array(addrs.length);
  for (const addr of addrs) {
    enc.text(addr);
  }
  enc.bytes(cardVk);
  enc.unsigned(dhtPowNonce);
  enc.bytes(sig);
  return enc.finish();
}

export function computeDhtNodeCardSigDigest(signableBytes: Uint8Array): Uint8Array {
  return blake3(concatBytes([PURPOSE_BLIND_DHT_CARD_SIG_BYTES, signableBytes]));
}

async function verifyEd25519Raw(
  publicKeyBytes: Uint8Array,
  digest32: Uint8Array,
  signature64: Uint8Array,
): Promise<boolean> {
  const keyCopy = new Uint8Array(publicKeyBytes);
  const sigCopy = new Uint8Array(signature64);
  const msgCopy = new Uint8Array(digest32);

  // Standard WebCrypto (`Ed25519`, supported in Node 22+ & modern Workers) with
  // automatic fallback to Cloudflare Workers' `NODE-ED25519` identifier.
  const algorithms: Array<AlgorithmIdentifier | { name: string; namedCurve: string }> = [
    { name: "Ed25519" },
    { name: "NODE-ED25519", namedCurve: "NODE-ED25519" },
  ];

  for (const alg of algorithms) {
    try {
      const key = await crypto.subtle.importKey("raw", keyCopy, alg, false, ["verify"]);
      return await crypto.subtle.verify(alg, key, sigCopy, msgCopy);
    } catch {
      // Try next algorithm identifier.
    }
  }
  return false;
}

function isAllZeroBytes(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

export async function verifyDhtNodeCardCbor(
  cborBytes: Uint8Array,
): Promise<{ ok: true; card: VerifiedDhtNodeCard } | { ok: false; reason: string }> {
  if (cborBytes.length === 0 || cborBytes.length > MAX_DHT_CARD_BYTES) {
    return { ok: false, reason: "invalid_card_size" };
  }

  let endpoint: Uint8Array;
  let storageClass: number;
  let mode: number;
  let seq: bigint;
  let addrs: string[];
  let cardVk: Uint8Array;
  let dhtPowNonce: bigint;
  let sig: Uint8Array;

  try {
    const dec = new CanonicalCborDecoder(cborBytes);
    dec.arrayLen(9);
    const schemaVersion = dec.unsigned();
    if (schemaVersion !== 1n) {
      return { ok: false, reason: "unsupported_schema_version" };
    }
    endpoint = dec.fixedBytes(32);
    const rawClass = dec.unsigned();
    if (rawClass > 3n) {
      return { ok: false, reason: "invalid_storage_class" };
    }
    storageClass = Number(rawClass);
    const rawMode = dec.unsigned();
    if (rawMode > 2n) {
      return { ok: false, reason: "invalid_mode" };
    }
    mode = Number(rawMode);
    seq = dec.unsigned();
    const addrCount = dec.arrayLen();
    if (addrCount > MAX_DHT_CARD_ADDRS) {
      return { ok: false, reason: "too_many_addrs" };
    }
    addrs = [];
    for (let i = 0; i < addrCount; i += 1) {
      const addr = dec.text(MAX_DHT_CARD_ADDR_BYTES);
      if (addr.length === 0) {
        return { ok: false, reason: "empty_addr" };
      }
      if (hasControlChars(addr)) {
        return { ok: false, reason: "invalid_addr" };
      }
      addrs.push(addr);
    }
    cardVk = dec.fixedBytes(32);
    dhtPowNonce = dec.unsigned();
    sig = dec.fixedBytes(64);
    dec.ensureFinished();
  } catch {
    return { ok: false, reason: "malformed_cbor" };
  }

  if (isAllZeroBytes(endpoint)) {
    return { ok: false, reason: "invalid_endpoint" };
  }
  if (isAllZeroBytes(cardVk)) {
    return { ok: false, reason: "invalid_card_vk" };
  }

  if (storageClass === STORAGE_CLASS_EPHEMERAL) {
    return { ok: false, reason: "ephemeral_not_allowed" };
  }

  if (!verifyDhtIdPow(endpoint, dhtPowNonce, DEFAULT_DHT_ID_POW_BITS)) {
    return { ok: false, reason: "invalid_pow" };
  }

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
  const sigValid = await verifyEd25519Raw(cardVk, digest, sig);
  if (!sigValid) {
    return { ok: false, reason: "invalid_signature" };
  }

  const dhtNodeId = deriveDhtNodeId(endpoint, dhtPowNonce);

  return {
    ok: true,
    card: {
      endpointHex: bytesToHex(endpoint),
      dhtNodeIdHex: bytesToHex(dhtNodeId),
      cardVkHex: bytesToHex(cardVk),
      storageClass,
      mode,
      seq,
      addrs,
      dhtPowNonce,
      cardCborHex: bytesToHex(cborBytes),
    },
  };
}
