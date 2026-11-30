import {
  extractAgentHomeSubpath,
  isAgentHomeScratchPath,
} from "../../../config/homeRoot.ts";

const STATIC_READABLE_ROOTS = [
  "/open",
  "/var/scratch",
  "/app/.agents/skills",
  "/var/attachments",
  "/var/plans",
  "/var/spill",
] as const;

const HOME_READABLE_SUBPATHS = [
  "/scratch",
  "/skills",
  "/extensions",
  "/attachments",
  "/plans",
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
    !isWithinRoot(clean, "/open") &&
    !isAgentHomeScratchPath(clean) &&
    !isWithinRoot(clean, "/var/scratch")
  ) {
    throw new Error(
      `Access denied: tool path "${clean}" is outside mounted workspace context (/open/*, personal scratch, or /var/scratch/*).`,
    );
  }
  return clean;
}

export function normalizeCtxFilePath(rawPath: string, defaultCwd?: string | null): string {
  const clean = normalizeCtxPath(rawPath, defaultCwd);
  const parts = clean.split("/").filter((seg) => seg.length > 0);
  const minDepth = isAgentHomeScratchPath(clean)
    ? 8
    : isWithinRoot(clean, "/var/scratch")
      ? 4
      : 3;
  if (parts.length < minDepth) {
    throw new Error(
      `Invalid file path "${clean}": expected a path inside a mounted root (/open/<handle>/<file> or scratch/<dir>/<file>).`,
    );
  }
  return clean;
}

/**
 * Allows read-only inspection of app-bundled skills (`/app/.agents/skills/*`), user global
 * skills (`<homeRoot>/skills/*`), user extensions (`<homeRoot>/extensions/*`), and per-thread
 * scratch folders (`<homeRoot>/scratch/*` or `/var/scratch/*`) in addition to `/open/*`,
 * while keeping `<homeRoot>/config/*` and `<homeRoot>/sessions/*` out of fs tool reads.
 */
export function normalizeReadablePath(rawPath: string, defaultCwd?: string | null): string {
  const clean = sanitizeAbsolutePath(rawPath, defaultCwd);
  if (STATIC_READABLE_ROOTS.some((root) => isWithinRoot(clean, root))) {
    return clean;
  }
  const home = extractAgentHomeSubpath(clean);
  if (
    home &&
    HOME_READABLE_SUBPATHS.some((sub) => isWithinRoot(home.subpath, sub))
  ) {
    return clean;
  }
  throw new Error(
    `Access denied: read path "${clean}" is outside allowed /open/*, scratch/*, /app/.agents/skills/*, personal (skills|extensions|attachments|plans)/*, and /var/(attachments|plans|spill)/* roots.`,
  );
}

/**
 * Allows self-bootstrapping writes/edits to `<homeRoot>/extensions/*.js` and
 * `<homeRoot>/skills/<name>/SKILL.md` (subject to normal tool approval!), plus
 * `/open/*` and scratch folders.
 */
export function normalizeWritablePath(rawPath: string, defaultCwd?: string | null): string {
  const clean = sanitizeAbsolutePath(rawPath, defaultCwd);
  const home = extractAgentHomeSubpath(clean);
  if (
    clean.startsWith("/open/") ||
    clean.startsWith("/var/scratch/") ||
    (home !== null &&
      (home.subpath.startsWith("/scratch/") ||
        (home.subpath.startsWith("/extensions/") && home.subpath.endsWith(".js")) ||
        /^\/skills\/[^/]+\/SKILL\.md$/.test(home.subpath)))
  ) {
    return clean;
  }
  throw new Error(
    `Access denied: write path "${clean}" must be inside /open/*, scratch/*, personal extensions/*.js, or personal skills/<name>/SKILL.md.`,
  );
}
