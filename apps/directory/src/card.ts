// Cryptographic verification and wire encoding for `BlindVolunteerCardV1`.
// Matches `crates/peer-fabric/src/drop/volunteers.rs` byte-for-byte.

import { bytesToHex, hexToBytes as nobleHexToBytes } from "@noble/hashes/utils.js";
import { blake3, concatBytes, domainSeparatedHash } from "./blake3.ts";
import { CanonicalCborDecoder, CanonicalCborEncoder } from "./cbor.ts";

export { bytesToHex };

const textEncoder = new TextEncoder();

const PURPOSE_BLIND_VOLUNTEER_SIG = textEncoder.encode("spacekernel/blind-volunteer-sig/v1");
const PURPOSE_BLIND_VOLUNTEER_POW = textEncoder.encode("spacekernel/blind-volunteer-pow/v1");

export const DEFAULT_VOLUNTEER_POW_BITS = 12;
export const MAX_VOLUNTEER_CARD_BYTES = 4096;
export const MAX_VOLUNTEER_ADDRS = 8;
export const MAX_VOLUNTEER_ADDR_BYTES = 256;

export const STORAGE_CLASS_EPHEMERAL = 0;
export const STORAGE_CLASS_INTERMITTENT = 1;
export const STORAGE_CLASS_DURABLE = 2;
export const STORAGE_CLASS_ALWAYS_ON = 3;

export const MODE_OFF = 0;
export const MODE_ACTIVE = 1;
export const MODE_DRAINING = 2;

export interface VerifiedVolunteerCard {
  endpointHex: string;
  volunteerVkHex: string;
  storageClass: number;
  mode: number;
  seq: bigint;
  addrs: string[];
  powNonce: bigint;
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

export function verifyVolunteerPow(
  endpoint: Uint8Array,
  volunteerVk: Uint8Array,
  seq: bigint,
  powNonce: bigint,
  difficultyBits = DEFAULT_VOLUNTEER_POW_BITS,
): boolean {
  const hash = domainSeparatedHash(PURPOSE_BLIND_VOLUNTEER_POW, [
    endpoint,
    volunteerVk,
    u64ToBeBytes(seq),
    u64ToBeBytes(powNonce),
  ]);
  return difficultyBits === 0 || leadingZeroBits(hash) >= difficultyBits;
}

export function encodeSignableVolunteerCard(
  endpoint: Uint8Array,
  storageClass: number,
  mode: number,
  seq: bigint,
  addrs: readonly string[],
  volunteerVk: Uint8Array,
  powNonce: bigint,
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
  enc.bytes(volunteerVk);
  enc.unsigned(powNonce);
  return enc.finish();
}

export function encodeSignedVolunteerCard(
  endpoint: Uint8Array,
  storageClass: number,
  mode: number,
  seq: bigint,
  addrs: readonly string[],
  volunteerVk: Uint8Array,
  powNonce: bigint,
  sig: Uint8Array,
): Uint8Array {
  const enc = new CanonicalCborEncoder();
  enc.array(9);
  enc.unsigned(1n);
  enc.bytes(endpoint);
  enc.unsigned(BigInt(storageClass));
  enc.unsigned(BigInt(mode));
  enc.unsigned(seq);
  enc.array(addrs.length);
  for (const addr of addrs) {
    enc.text(addr);
  }
  enc.bytes(volunteerVk);
  enc.unsigned(powNonce);
  enc.bytes(sig);
  return enc.finish();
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

export async function verifyVolunteerCardCbor(
  cborBytes: Uint8Array,
): Promise<{ ok: true; card: VerifiedVolunteerCard } | { ok: false; reason: string }> {
  if (cborBytes.length === 0 || cborBytes.length > MAX_VOLUNTEER_CARD_BYTES) {
    return { ok: false, reason: "invalid_card_size" };
  }

  let endpoint: Uint8Array;
  let storageClass: number;
  let mode: number;
  let seq: bigint;
  let addrs: string[];
  let volunteerVk: Uint8Array;
  let powNonce: bigint;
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
    if (addrCount > MAX_VOLUNTEER_ADDRS) {
      return { ok: false, reason: "too_many_addrs" };
    }
    addrs = [];
    for (let i = 0; i < addrCount; i += 1) {
      const addr = dec.text(MAX_VOLUNTEER_ADDR_BYTES);
      if (addr.length === 0) {
        return { ok: false, reason: "empty_addr" };
      }
      if (hasControlChars(addr)) {
        return { ok: false, reason: "invalid_addr" };
      }
      addrs.push(addr);
    }
    volunteerVk = dec.fixedBytes(32);
    powNonce = dec.unsigned();
    sig = dec.fixedBytes(64);
    dec.ensureFinished();
  } catch {
    return { ok: false, reason: "malformed_cbor" };
  }

  if (isAllZeroBytes(endpoint)) {
    return { ok: false, reason: "invalid_endpoint" };
  }
  if (isAllZeroBytes(volunteerVk)) {
    return { ok: false, reason: "invalid_volunteer_vk" };
  }

  if (storageClass === STORAGE_CLASS_EPHEMERAL) {
    return { ok: false, reason: "ephemeral_not_allowed" };
  }

  if (!verifyVolunteerPow(endpoint, volunteerVk, seq, powNonce, DEFAULT_VOLUNTEER_POW_BITS)) {
    return { ok: false, reason: "invalid_pow" };
  }

  const signable = encodeSignableVolunteerCard(
    endpoint,
    storageClass,
    mode,
    seq,
    addrs,
    volunteerVk,
    powNonce,
  );
  const digest = blake3(concatBytes([PURPOSE_BLIND_VOLUNTEER_SIG, signable]));
  const sigValid = await verifyEd25519Raw(volunteerVk, digest, sig);
  if (!sigValid) {
    return { ok: false, reason: "invalid_signature" };
  }

  return {
    ok: true,
    card: {
      endpointHex: bytesToHex(endpoint),
      volunteerVkHex: bytesToHex(volunteerVk),
      storageClass,
      mode,
      seq,
      addrs,
      powNonce,
      cardCborHex: bytesToHex(cborBytes),
    },
  };
}
