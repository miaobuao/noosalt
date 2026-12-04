// Privacy-preserving subnet extraction and salted HMAC-SHA256 hashing.
// Extracts IPv4 /24 or IPv6 /48 prefixes so raw IP addresses are NEVER persisted to D1.

import { bytesToHex } from "@noble/hashes/utils.js";

const encoder = new TextEncoder();

function parseIpv4Prefix24(ip: string): string | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return `v4:${nums[0]}.${nums[1]}.${nums[2]}.0/24`;
}

function expandIpv6(ip: string): number[] | null {
  let normalized = ip.toLowerCase();
  const zoneIdx = normalized.indexOf("%");
  if (zoneIdx >= 0) {
    normalized = normalized.slice(0, zoneIdx);
  }
  // Handle IPv4-mapped suffix such as `::ffff:192.0.2.128`.
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon >= 0 && normalized.slice(lastColon + 1).includes(".")) {
    const v4 = normalized.slice(lastColon + 1).split(".");
    if (v4.length !== 4) return null;
    const octets = v4.map((p) => Number(p));
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const groups = segment.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseGroups(halves[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(halves[0]!);
  const right = parseGroups(halves[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array.from({ length: missing }, () => 0), ...right];
}

export function canonicalSubnetPrefix(rawIp: string | null | undefined): string {
  const trimmed = (rawIp ?? "").trim();
  if (!trimmed) return "unknown";

  const v4 = parseIpv4Prefix24(trimmed);
  if (v4) return v4;

  const groups = expandIpv6(trimmed);
  if (groups) {
    // Check IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> bucket under IPv4 /24.
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff
    ) {
      const a = (groups[6]! >> 8) & 0xff;
      const b = groups[6]! & 0xff;
      const c = (groups[7]! >> 8) & 0xff;
      return `v4:${a}.${b}.${c}.0/24`;
    }
    const g0 = groups[0]!.toString(16).padStart(4, "0");
    const g1 = groups[1]!.toString(16).padStart(4, "0");
    const g2 = groups[2]!.toString(16).padStart(4, "0");
    return `v6:${g0}:${g1}:${g2}::/48`;
  }

  return "unknown";
}

export const MIN_SUBNET_HMAC_SALT_CHARS = 16;

export function requireSubnetHmacSalt(salt: string | undefined | null): string {
  const trimmed = (salt ?? "").trim();
  if (trimmed.length < MIN_SUBNET_HMAC_SALT_CHARS) {
    throw new Error(
      `SUBNET_HMAC_SALT must be configured with at least ${MIN_SUBNET_HMAC_SALT_CHARS} characters`,
    );
  }
  return trimmed;
}

export async function computeSubnetHash(
  rawIp: string | null | undefined,
  salt: string,
): Promise<string> {
  const validatedSalt = requireSubnetHmacSalt(salt);
  const prefix = canonicalSubnetPrefix(rawIp);
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(validatedSalt),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(prefix));
  return bytesToHex(new Uint8Array(mac)).slice(0, 32);
}
