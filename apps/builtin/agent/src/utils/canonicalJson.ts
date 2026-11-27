export function normalizeCanonicalJson(value: unknown): string {
  const canonicalize = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(canonicalize);
    if (v && typeof v === "object") {
      const obj = v as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(obj).sort()) {
        out[k] = canonicalize(obj[k]);
      }
      return out;
    }
    return v;
  };
  return JSON.stringify(canonicalize(value));
}
