export const MEMBER_AVATAR_TONE_COUNT = 10 as const;

export type MemberAvatarToneIndex = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9;

export interface MemberAvatarInitials {
  text: string;
  isHexFallback: boolean;
}

/**
 * Deterministic 32-bit FNV-1a hash over a normalized user identity hex string.
 */
export function hashMemberSeed(userHex: string): number {
  const clean = String(userHex || "").trim().toLowerCase();
  let hash = 0x811c9dc5;
  for (let i = 0; i < clean.length; i += 1) {
    hash ^= clean.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/**
 * Maps any member identity hex deterministically to a curated 10-tone palette slot.
 */
export function resolveMemberAvatarTone(userHex: string): MemberAvatarToneIndex {
  const clean = String(userHex || "").trim().toLowerCase();
  if (!clean) return 0;
  return (hashMemberSeed(clean) % MEMBER_AVATAR_TONE_COUNT) as MemberAvatarToneIndex;
}

const LATIN_WORD_RE = /^[A-Za-z0-9]/;

/**
 * Extracts crisp monogram initials for a member avatar:
 * - Multi-word Latin names ("Bob Chen") -> "BC"
 * - Single-word or CJK/Unicode names ("秋意", "Alice") -> first codepoint uppercased ("秋", "A")
 * - Unnamed members -> first two uppercase hex characters of `userHex` (monospace)
 */
export function resolveMemberAvatarInitials(
  name?: string | null,
  userHex?: string | null,
): MemberAvatarInitials {
  const trimmed = String(name || "").trim();
  if (trimmed.length > 0) {
    const words = trimmed.split(/\s+/).filter(Boolean);
    if (
      words.length >= 2 &&
      LATIN_WORD_RE.test(words[0]!) &&
      LATIN_WORD_RE.test(words[1]!)
    ) {
      const a = Array.from(words[0]!)[0] ?? "";
      const b = Array.from(words[1]!)[0] ?? "";
      return {
        text: `${a}${b}`.toUpperCase(),
        isHexFallback: false,
      };
    }
    const firstChar = Array.from(trimmed)[0] ?? "";
    if (firstChar) {
      return {
        text: firstChar.toUpperCase(),
        isHexFallback: false,
      };
    }
  }

  const cleanHex = String(userHex || "").trim().replace(/^0x/i, "");
  const hexMatch = /^[0-9a-fA-F]{2,}/.exec(cleanHex);
  if (hexMatch) {
    return {
      text: cleanHex.slice(0, 2).toUpperCase(),
      isHexFallback: true,
    };
  }

  return { text: "?", isHexFallback: false };
}
