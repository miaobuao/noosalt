export function normalizeEntryRel(entryPath?: string): string {
  const raw = (entryPath || "index.html").replace(/^\/+/, "");
  return raw.startsWith("app/") ? raw.slice(4) : raw;
}

export function dirOf(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? "" : relPath.slice(0, idx);
}

export function normalizeBundlePath(baseDir: string, rawRef: string): string | null {
  const clean = (rawRef.split("#")[0] ?? "").split("?")[0]?.trim() ?? "";
  if (!clean || /^(?:data:|blob:|https?:|\/\/|#|javascript:)/i.test(clean)) {
    return null;
  }
  const parts = (
    clean.startsWith("/") ? clean.slice(1) : baseDir ? `${baseDir}/${clean}` : clean
  ).split("/");
  const stack: string[] = [];
  for (const seg of parts) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length === 0) return null;
      stack.pop();
    } else {
      stack.push(seg);
    }
  }
  return stack.length > 0 ? stack.join("/") : null;
}

export function resolveInBundle(
  baseDir: string,
  rawRef: string,
  bundleMap: Record<string, unknown>,
): string | null {
  const normalized = normalizeBundlePath(baseDir, rawRef);
  if (!normalized) return null;
  return Object.prototype.hasOwnProperty.call(bundleMap, normalized)
    ? normalized
    : null;
}

const SPACE_HEX_RE = /^[0-9a-f]{64}$/;
const CONFIG_APP_SEGMENT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function personalConfigPath(
  personalSpaceHex: string,
  appSegment: string,
  relativePath?: string,
): string {
  const cleanHex = String(personalSpaceHex || "").trim().toLowerCase();
  if (!SPACE_HEX_RE.test(cleanHex)) {
    throw new Error(`invalid personalSpaceHex: ${personalSpaceHex}`);
  }
  const cleanApp = String(appSegment || "").trim();
  if (!CONFIG_APP_SEGMENT_RE.test(cleanApp)) {
    throw new Error(`invalid config app segment: ${appSegment}`);
  }
  const base = `/spaces/${cleanHex}/data/.config/${cleanApp}`;
  if (relativePath === undefined) return base;
  const cleanRel = String(relativePath).trim().replace(/^\/+/, "");
  if (!cleanRel || cleanRel.split("/").some((seg) => !seg || seg === "." || seg === "..")) {
    throw new Error(`invalid config relative path: ${relativePath}`);
  }
  return `${base}/${cleanRel}`;
}
