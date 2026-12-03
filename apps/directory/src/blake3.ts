import { blake3 as nobleBlake3 } from "@noble/hashes/blake3.js";
import { concatBytes as nobleConcatBytes } from "@noble/hashes/utils.js";

export function blake3(input: Uint8Array): Uint8Array {
  return nobleBlake3(input);
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  return nobleConcatBytes(...parts);
}

/**
 * Matches Rust `protocol_core::domain_separated_hash(purpose, parts)` byte-for-byte:
 * `BLAKE3(purpose || u64_be(len(p0)) || p0 || ...)`
 */
export function domainSeparatedHash(
  purpose: Uint8Array,
  parts: readonly Uint8Array[],
): Uint8Array {
  const chunks: Uint8Array[] = [purpose];
  for (const part of parts) {
    const lenBuf = new Uint8Array(8);
    new DataView(lenBuf.buffer).setBigUint64(0, BigInt(part.length), false);
    chunks.push(lenBuf, part);
  }
  return blake3(concatBytes(chunks));
}
