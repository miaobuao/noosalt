const READABLE_ROOTS = [
  "/ctx",
  "/data/scratch",
  "/var/scratch",
  "/app/skills",
  "/data/skills",
  "/data/extensions",
  "/data/attachments",
  "/var/attachments",
  "/data/plans",
  "/var/plans",
  "/var/spill",
] as const;

function sanitizeAbsolutePath(rawPath: string, defaultCwd?: string | null): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error("Path must not be empty");
  }
  const normalized = trimmed.startsWith("/")
    ? trimmed
    : defaultCwd && defaultCwd.trim().startsWith("/")
      ? `${defaultCwd.trim().replace(/\/+$/, "")}/${trimmed}`
      : `/${trimmed}`;
  const parts = normalized.split("/").filter((seg) => seg.length > 0);
  for (const seg of parts) {
    if (seg === "." || seg === "..") {
      throw new Error(`Invalid path segment "${seg}" in "${rawPath}"`);
    }
  }
  return `/${parts.join("/")}`;
}

export function isWithinRoot(cleanPath: string, root: string): boolean {
  const cleanRoot = root.replace(/\/+$/, "");
  return cleanPath === cleanRoot || cleanPath.startsWith(`${cleanRoot}/`);
}

export function normalizeCtxPath(rawPath: string, defaultCwd?: string | null): string {
  const clean = sanitizeAbsolutePath(rawPath, defaultCwd);
  if (
    !isWithinRoot(clean, "/ctx") &&
    !isWithinRoot(clean, "/data/scratch") &&
    !isWithinRoot(clean, "/var/scratch")
  ) {
    throw new Error(
      `Access denied: tool path "${clean}" is outside mounted workspace context (/ctx/*, /data/scratch/*, or /var/scratch/*).`,
    );
  }
  return clean;
}

export function normalizeCtxFilePath(rawPath: string, defaultCwd?: string | null): string {
  const clean = normalizeCtxPath(rawPath, defaultCwd);
  const parts = clean.split("/").filter((seg) => seg.length > 0);
  const minDepth =
    isWithinRoot(clean, "/data/scratch") || isWithinRoot(clean, "/var/scratch") ? 4 : 3;
  if (parts.length < minDepth) {
    throw new Error(
      `Invalid file path "${clean}": expected a path inside a mounted root (/ctx/<mount>/<file> or /(data|var)/scratch/<dir>/<file>).`,
    );
  }
  return clean;
}

/**
 * Allows read-only inspection of app-bundled skills (`/app/skills/*`), user global
 * skills (`/data/skills/*`), user extensions (`/data/extensions/*`), and per-thread
 * scratch folders (`/(data|var)/scratch/*`) in addition to `/ctx/*`, while keeping
 * `/data/config/*` and `/data/sessions/*` out of fs tool reads.
 */
export function normalizeReadablePath(rawPath: string, defaultCwd?: string | null): string {
  const clean = sanitizeAbsolutePath(rawPath, defaultCwd);
  if (READABLE_ROOTS.some((root) => isWithinRoot(clean, root))) {
    return clean;
  }
  throw new Error(
    `Access denied: read path "${clean}" is outside allowed /ctx/*, /(data|var)/scratch/*, /app/skills/*, /data/(skills|extensions|attachments|plans)/*, and /var/(attachments|plans|spill)/* roots.`,
  );
}

/**
 * Allows self-bootstrapping writes/edits to `/data/extensions/*.js` and
 * `/data/skills/<name>/SKILL.md` (subject to normal tool approval!), plus
 * `/ctx/*` and `/(data|var)/scratch/*`.
 */
export function normalizeWritablePath(rawPath: string, defaultCwd?: string | null): string {
  const clean = sanitizeAbsolutePath(rawPath, defaultCwd);
  if (
    clean.startsWith("/ctx/") ||
    clean.startsWith("/data/scratch/") ||
    clean.startsWith("/var/scratch/") ||
    (clean.startsWith("/data/extensions/") && clean.endsWith(".js")) ||
    /^\/data\/skills\/[^/]+\/SKILL\.md$/.test(clean)
  ) {
    return clean;
  }
  throw new Error(
    `Access denied: write path "${clean}" must be inside /ctx/*, /(data|var)/scratch/*, /data/extensions/*.js, or /data/skills/<name>/SKILL.md.`,
  );
}
