import type { MemberInfo } from "./types.ts";

export interface MemberDisplayParts {
  /** Resolved display name (local alias > space profile), or null when unnamed. */
  name: string | null;
  /** Short cryptographic fingerprint (6-hex suffix when named, 6…6 hex when unnamed). */
  fingerprint: string;
  /** Plain-text combined label (`Name · a1b2c3` or `a1b2c3…d4e5f6`). */
  fullLabel: string;
}

export function shortUserHex(hex: string): string {
  const clean = String(hex || "").trim().toLowerCase();
  if (clean.length <= 12) return clean;
  return `${clean.slice(0, 6)}…${clean.slice(-6)}`;
}

export function shortMemberFingerprint(hex: string): string {
  const clean = String(hex || "").trim().toLowerCase();
  if (clean.length <= 6) return clean;
  return clean.slice(0, 6);
}

/**
 * Formats a member's identity with an always-visible short fingerprint so every
 * surface consistently binds human-readable names to cryptographic identity.
 */
export function formatMemberDisplayParts(
  userHex: string,
  member?: Pick<MemberInfo, "displayName" | "profileName" | "localAlias"> | null,
): MemberDisplayParts {
  const cleanHex = String(userHex || "").trim().toLowerCase();
  const rawName = (
    member?.displayName ??
    member?.localAlias ??
    member?.profileName ??
    ""
  ).trim();
  if (rawName) {
    const fingerprint = shortMemberFingerprint(cleanHex);
    return {
      name: rawName,
      fingerprint,
      fullLabel: fingerprint ? `${rawName} · ${fingerprint}` : rawName,
    };
  }
  const fallback = shortUserHex(cleanHex);
  return {
    name: null,
    fingerprint: fallback,
    fullLabel: fallback,
  };
}
