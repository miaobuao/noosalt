// Privacy-preserving subnet extraction and salted HMAC-SHA256 hashing.
// Extracts IPv4 /24 or IPv6 /48 prefixes so raw IP addresses are NEVER persisted to D1.

import { bytesToHex } from "@noble/hashes/utils.js";

const encoder = new TextEncoder();

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function parseWhatwgIpv4Part(raw: string): number | null {
  if (raw.length === 0) return null;
  if (/^0[xX][0-9a-fA-F]*$/.test(raw)) {
    const hexPart = raw.slice(2);
    if (hexPart.length === 0) return 0;
    const val = Number.parseInt(hexPart, 16);
    return Number.isSafeInteger(val) && val >= 0 && val <= 0xffffffff ? val : null;
  }
  if (raw.length > 1 && raw.startsWith("0")) {
    if (!/^[0-7]+$/.test(raw)) return null;
    const val = Number.parseInt(raw.slice(1), 8);
    return Number.isSafeInteger(val) && val >= 0 && val <= 0xffffffff ? val : null;
  }
  if (!/^\d+$/.test(raw)) return null;
  const val = Number.parseInt(raw, 10);
  return Number.isSafeInteger(val) && val >= 0 && val <= 0xffffffff ? val : null;
}

function isWhatwgIpv4Literal(host: string): boolean {
  const parts = host.split(".");
  if (parts.length === 0 || parts.length > 4) return false;
  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parseWhatwgIpv4Part(part);
    if (parsed === null) return false;
    nums.push(parsed);
  }
  const lastIdx = nums.length - 1;
  for (let i = 0; i < lastIdx; i += 1) {
    if (nums[i]! > 255) return false;
  }
  const lastLimit = 2 ** (8 * (5 - nums.length));
  return nums[lastIdx]! < lastLimit;
}

function parseIpv4Prefix24(ip: string): string | null {
  const octets = parseIpv4Octets(ip);
  if (!octets) return null;
  return `v4:${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
}

function expandIpv6(ip: string, allowZone = true): number[] | null {
  let normalized = ip.toLowerCase();
  const zoneIdx = normalized.indexOf("%");
  if (zoneIdx >= 0) {
    if (!allowZone) return null;
    normalized = normalized.slice(0, zoneIdx);
  }
  // Handle IPv4-mapped suffix such as `::ffff:192.0.2.128`.
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon >= 0 && normalized.slice(lastColon + 1).includes(".")) {
    const octets = parseIpv4Octets(normalized.slice(lastColon + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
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

export function isNonPublicIpv4Octets(octets: readonly [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  return (
    a === 0 || // 0.0.0.0/8 unspecified / "this network"
    a === 10 || // 10.0.0.0/8 RFC 1918
    (a === 100 && (b & 0xc0) === 64) || // 100.64.0.0/10 CGNAT
    a === 127 || // 127.0.0.0/8 loopback
    (a === 169 && b === 254) || // 169.254.0.0/16 link-local
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 RFC 1918
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // 192.0.2.0/24 TEST-NET-1
    (a === 192 && b === 168) || // 192.168.0.0/16 RFC 1918
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 benchmark
    (a === 198 && b === 51 && c === 100) || // 198.51.100.0/24 TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // 203.0.113.0/24 TEST-NET-3
    a >= 224 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
  );
}

export function isNonPublicIpv6Groups(groups: readonly number[]): boolean {
  if (groups.length !== 8) return true;
  const s0 = groups[0]!;
  const s1 = groups[1]!;
  const s2 = groups[2]!;
  // Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to its underlying IPv4 address.
  if (
    s0 === 0 &&
    s1 === 0 &&
    s2 === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const s6 = groups[6]!;
    const s7 = groups[7]!;
    return isNonPublicIpv4Octets([
      (s6 >> 8) & 0xff,
      s6 & 0xff,
      (s7 >> 8) & 0xff,
      s7 & 0xff,
    ]);
  }
  // 6to4 (`2002::/16`): validate embedded IPv4 address.
  if (s0 === 0x2002) {
    return isNonPublicIpv4Octets([
      (s1 >> 8) & 0xff,
      s1 & 0xff,
      (s2 >> 8) & 0xff,
      s2 & 0xff,
    ]);
  }
  // Strict global-unicast allowlist (`2000::/3`, excluding `2001:db8::/32` documentation
  // and `2001:0000::/32` Teredo).
  const isPublicGlobal =
    (s0 & 0xe000) === 0x2000 && !(s0 === 0x2001 && (s1 === 0x0db8 || s1 === 0x0000));
  return !isPublicGlobal;
}

const UNICODE_CONTROL_OR_FORMAT_RE = /[\p{Cc}\p{Cf}]/u;
const UNICODE_DISALLOWED_ADDR_CHAR_RE = /[\p{Cc}\p{Cf}\p{White_Space}]/u;
const ALPHA_TLD_RE = /^[a-z]{2,}$/;
const PUNYCODE_TLD_RE = /^xn--[a-z0-9-]+$/;

function isValidPortString(raw: string): boolean {
  if (!/^[1-9]\d{0,4}$/.test(raw)) return false;
  const port = Number(raw);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function isPublicPushAgentHost(rawHost: string): boolean {
  if (!rawHost || !/^[\x21-\x7e]+$/.test(rawHost) || UNICODE_DISALLOWED_ADDR_CHAR_RE.test(rawHost)) {
    return false;
  }

  if (rawHost.startsWith("[") || rawHost.endsWith("]")) {
    if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return false;
    const inner = rawHost.slice(1, -1);
    const groups = expandIpv6(inner, false);
    return groups !== null && !isNonPublicIpv6Groups(groups);
  }

  const rawLower = rawHost.toLowerCase();

  // Check IPv4, IPv6, and WHATWG IPv4 literals BEFORE stripping any trailing dot.
  const v4 = parseIpv4Octets(rawLower);
  if (v4) {
    return !isNonPublicIpv4Octets(v4);
  }

  if (rawLower.includes(":")) {
    const v6 = expandIpv6(rawLower, false);
    return v6 !== null && !isNonPublicIpv6Groups(v6);
  }

  // Reject non-canonical WHATWG IPv4 forms (octal/hex/shortened decimal) to prevent SSRF bypasses.
  if (isWhatwgIpv4Literal(rawLower)) {
    return false;
  }

  const hasTrailingDot = rawLower.endsWith(".");
  const lower = hasTrailingDot ? rawLower.slice(0, -1) : rawLower;

  // Reject trailing-dot IPv4 / WHATWG IPv4 literals (e.g. `93.184.216.34.`, `127.0.0.1.`, `0x7f.0.0.1.`).
  if (hasTrailingDot && (parseIpv4Octets(lower) !== null || isWhatwgIpv4Literal(lower))) {
    return false;
  }

  if (
    !lower ||
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower === "local" ||
    lower.endsWith(".local") ||
    lower === "internal" ||
    lower.endsWith(".internal") ||
    lower === "home.arpa" ||
    lower.endsWith(".home.arpa") ||
    lower === "localdomain" ||
    lower.endsWith(".localdomain")
  ) {
    return false;
  }

  // Require a syntactically valid multi-label DNS FQDN with a strictly alphabetic or punycode TLD.
  const labels = lower.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      !/^[a-z0-9-]+$/.test(label) ||
      label.startsWith("-") ||
      label.endsWith("-")
    ) {
      return false;
    }
  }
  const tld = labels[labels.length - 1]!;
  if (!ALPHA_TLD_RE.test(tld) && !PUNYCODE_TLD_RE.test(tld)) {
    return false;
  }
  return true;
}

function validateRawHttpsAuthority(rawAuthority: string): boolean {
  if (!rawAuthority) return false;
  if (rawAuthority.startsWith("[")) {
    const closeIdx = rawAuthority.indexOf("]");
    if (closeIdx < 0) return false;
    const rawHost = rawAuthority.slice(0, closeIdx + 1);
    const rest = rawAuthority.slice(closeIdx + 1);
    if (rest.length > 0) {
      if (!rest.startsWith(":")) return false;
      if (!isValidPortString(rest.slice(1))) return false;
    }
    return isPublicPushAgentHost(rawHost);
  }
  if (rawAuthority.includes("[") || rawAuthority.includes("]")) return false;
  const firstColon = rawAuthority.indexOf(":");
  if (firstColon >= 0) {
    if (rawAuthority.lastIndexOf(":") !== firstColon) return false;
    const rawHost = rawAuthority.slice(0, firstColon);
    const rawPort = rawAuthority.slice(firstColon + 1);
    if (!isValidPortString(rawPort)) return false;
    return isPublicPushAgentHost(rawHost);
  }
  return isPublicPushAgentHost(rawAuthority);
}

export function hasDisallowedControlOrFormatChars(text: string): boolean {
  return UNICODE_CONTROL_OR_FORMAT_RE.test(text);
}

export function validatePublicTransportAddress(raw: unknown, maxBytes = 256): string | null {
  if (typeof raw !== "string") return null;
  if (!raw || UNICODE_DISALLOWED_ADDR_CHAR_RE.test(raw)) return null;
  if (encoder.encode(raw).length > maxBytes) return null;

  if (raw.includes("://")) {
    if (/[\\@%?#]/.test(raw)) return null;
    if (!raw.startsWith("https://")) return null;
    const afterScheme = raw.slice("https://".length);
    if (!afterScheme || afterScheme.startsWith("/")) return null;

    const slashIdx = afterScheme.indexOf("/");
    let rawAuthority: string;
    if (slashIdx >= 0) {
      rawAuthority = afterScheme.slice(0, slashIdx);
      const rawPath = afterScheme.slice(slashIdx);
      if (rawPath !== "/") return null;
    } else {
      rawAuthority = afterScheme;
    }

    if (!validateRawHttpsAuthority(rawAuthority)) return null;

    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      return null;
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash ||
      parsed.pathname !== "/" ||
      parsed.port === "0"
    ) {
      return null;
    }
    if (!isPublicPushAgentHost(parsed.hostname)) return null;

    const canonicalHost = parsed.hostname.endsWith(".")
      ? parsed.hostname.slice(0, -1)
      : parsed.hostname;
    const canonicalOrigin = parsed.port
      ? `https://${canonicalHost}:${parsed.port}`
      : `https://${canonicalHost}`;
    return encoder.encode(canonicalOrigin).length <= maxBytes ? canonicalOrigin : null;
  }

  if (/[?#@/\\%]/u.test(raw)) return null;

  if (raw.startsWith("[")) {
    const match = /^\[([^\]]+)\](?::([^:]+))?$/.exec(raw);
    if (!match) return null;
    const inner = match[1]!;
    const portStr = match[2];
    if (portStr !== undefined && !isValidPortString(portStr)) return null;
    const groups = expandIpv6(inner, false);
    return groups !== null && !isNonPublicIpv6Groups(groups) ? raw : null;
  }

  const firstColon = raw.indexOf(":");
  if (firstColon >= 0) {
    const lastColon = raw.lastIndexOf(":");
    if (firstColon !== lastColon) {
      // Bare IPv6 literal without brackets.
      const groups = expandIpv6(raw, false);
      return groups !== null && !isNonPublicIpv6Groups(groups) ? raw : null;
    }
    const host = raw.slice(0, firstColon);
    const portStr = raw.slice(firstColon + 1);
    if (!isValidPortString(portStr)) return null;
    return isPublicPushAgentHost(host) ? raw : null;
  }

  return isPublicPushAgentHost(raw) ? raw : null;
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
