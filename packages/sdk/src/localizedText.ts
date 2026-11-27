/**
 * Canonical locale map for user-facing manifest strings (`Record<Bcp47Locale, string>`).
 */
export type LocalizedText = Record<string, string>;

const BCP47_SEGMENT_RE = /^[a-zA-Z0-9]{1,8}$/;
const BCP47_PRIMARY_RE = /^[a-zA-Z]{2,3}$/;

export function canonicalizeBcp47Tag(raw: string): string | null {
  const trimmed = raw.trim().replaceAll("_", "-");
  if (!trimmed || trimmed.length > 35) return null;
  const parts = trimmed.split("-");
  if (parts.length === 0 || parts.length > 4) return null;
  const primary = parts[0]!;
  if (!BCP47_PRIMARY_RE.test(primary)) return null;
  const out = [primary.toLowerCase()];
  for (let i = 1; i < parts.length; i += 1) {
    const sub = parts[i]!;
    if (!BCP47_SEGMENT_RE.test(sub)) return null;
    if (i === 1 && sub.length === 4 && /^[a-zA-Z]+$/.test(sub)) {
      out.push(sub[0]!.toUpperCase() + sub.slice(1).toLowerCase());
    } else if (sub.length === 2 && /^[a-zA-Z]+$/.test(sub)) {
      out.push(sub.toUpperCase());
    } else {
      out.push(sub.toLowerCase());
    }
  }
  return out.join("-");
}

/**
 * Deterministically resolves a `LocalizedText` map for the requested BCP-47 locale:
 * exact match -> progressively drop trailing subtags (`zh-Hans-CN` -> `zh-Hans` -> `zh`)
 * -> `en` -> first `en-*` -> first sorted key -> `fallback`.
 */
export function resolveLocalizedText(
  text: LocalizedText | null | undefined,
  locale: string,
  fallback = "",
): string {
  if (!text || typeof text !== "object") return fallback;
  const keys = Object.keys(text).sort();
  if (keys.length === 0) return fallback;

  const lookup = (tag: string): string | null => {
    if (Object.hasOwn(text, tag)) {
      const val = text[tag]?.trim();
      if (val) return val;
    }
    const lower = tag.toLowerCase();
    for (const k of keys) {
      if (k.toLowerCase() === lower) {
        const val = text[k]?.trim();
        if (val) return val;
      }
    }
    return null;
  };

  const cleaned = locale.trim().replaceAll("_", "-");
  if (cleaned) {
    let candidate = canonicalizeBcp47Tag(cleaned) ?? cleaned;
    while (candidate) {
      const found = lookup(candidate);
      if (found) return found;
      const dash = candidate.lastIndexOf("-");
      if (dash <= 0) break;
      candidate = candidate.slice(0, dash);
    }
  }

  const enExact = lookup("en");
  if (enExact) return enExact;

  for (const k of keys) {
    if (k.toLowerCase().startsWith("en-")) {
      const val = text[k]?.trim();
      if (val) return val;
    }
  }

  for (const k of keys) {
    const val = text[k]?.trim();
    if (val) return val;
  }
  return fallback;
}

/**
 * Returns all unique non-empty localized strings in deterministic key order,
 * enabling cross-language fuzzy search (e.g. searching "term" or "终端").
 */
export function allLocalizedTextValues(
  text: LocalizedText | null | undefined,
): string[] {
  if (!text || typeof text !== "object") return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const k of Object.keys(text).sort()) {
    const val = text[k]?.trim();
    if (val && !seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
  }
  return out;
}
