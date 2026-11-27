const READABLE_ROOTS = [
  "/ctx",
  "/app/skills",
  "/data/skills",
  "/data/extensions",
  "/data/attachments",
  "/var/attachments",
  "/data/plans",
  "/var/plans",
  "/var/spill",
] as const;

function sanitizeAbsolutePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error("Path must not be empty");
  }
  const normalized = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  const parts = normalized.split("/").filter((seg) => seg.length > 0);
  for (const seg of parts) {
    if (seg === "." || seg === "..") {
      throw new Error(`Invalid path segment "${seg}" in "${rawPath}"`);
    }
  }
  return `/${parts.join("/")}`;
}

function isWithinRoot(cleanPath: string, root: string): boolean {
  return cleanPath === root || cleanPath.startsWith(`${root}/`);
}

export function normalizeCtxPath(rawPath: string): string {
  const clean = sanitizeAbsolutePath(rawPath);
  if (!isWithinRoot(clean, "/ctx")) {
    throw new Error(
      `Access denied: tool path "${clean}" is outside mounted workspace context (/ctx/*).`,
    );
  }
  return clean;
}

export function normalizeCtxFilePath(rawPath: string): string {
  const clean = normalizeCtxPath(rawPath);
  const parts = clean.split("/").filter((seg) => seg.length > 0);
  if (parts.length < 3) {
    throw new Error(
      `Invalid file path "${clean}": expected a path inside a mounted root (/ctx/<mount>/<file>).`,
    );
  }
  return clean;
}

/**
 * Allows read-only inspection of app-bundled skills (`/app/skills/*`), user global
 * skills (`/data/skills/*`), and user extensions (`/data/extensions/*`) in addition
 * to `/ctx/*`, while keeping `/data/config/*` and `/data/sessions/*` strictly jailed.
 */
export function normalizeReadablePath(rawPath: string): string {
  const clean = sanitizeAbsolutePath(rawPath);
  if (READABLE_ROOTS.some((root) => isWithinRoot(clean, root))) {
    return clean;
  }
  throw new Error(
    `Access denied: read path "${clean}" is outside allowed /ctx/*, /app/skills/*, /data/(skills|extensions|attachments|plans)/*, and /var/(attachments|plans|spill)/* roots.`,
  );
}

/**
 * Allows self-bootstrapping writes/edits to `/data/extensions/*.js` and
 * `/data/skills/<name>/SKILL.md` (subject to normal tool approval!), while
 * keeping `/data/config/*` and `/data/sessions/*` strictly unreachable.
 */
export function normalizeWritablePath(rawPath: string): string {
  const clean = sanitizeAbsolutePath(rawPath);
  if (
    clean.startsWith("/ctx/") ||
    (clean.startsWith("/data/extensions/") && clean.endsWith(".js")) ||
    /^\/data\/skills\/[^/]+\/SKILL\.md$/.test(clean)
  ) {
    return clean;
  }
  throw new Error(
    `Access denied: write path "${clean}" must be inside /ctx/*, /data/extensions/*.js, or /data/skills/<name>/SKILL.md.`,
  );
}
