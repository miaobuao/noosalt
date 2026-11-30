export const AGENT_HOME_ROOT_RE =
  /^\/spaces\/([0-9a-f]{64})\/data\/\.config\/agent$/;
const AGENT_HOME_SUBPATH_RE =
  /^(\/spaces\/[0-9a-f]{64}\/data\/\.config\/agent)(\/.*)?$/;
const SPACE_HEX_RE = /^[0-9a-f]{64}$/;

export function agentHomeRootForSpace(personalSpaceHex: string): string {
  const clean = personalSpaceHex.trim().toLowerCase();
  if (!SPACE_HEX_RE.test(clean)) {
    throw new Error(`invalid personalSpaceHex: ${personalSpaceHex}`);
  }
  return `/spaces/${clean}/data/.config/agent`;
}

export function normalizeAgentHomeRoot(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const clean = raw.trim().toLowerCase().replace(/\/+$/, "");
  return AGENT_HOME_ROOT_RE.test(clean) ? clean : null;
}

export function findAgentHomeMount(
  mounts: readonly { mountPoint: string; writable?: boolean }[] | null | undefined,
  personalSpaceHex?: string | null,
): { mountPoint: string; writable: boolean } | null {
  const list = mounts ?? [];
  const preferredHex = personalSpaceHex?.trim().toLowerCase() ?? "";
  if (SPACE_HEX_RE.test(preferredHex)) {
    const preferred = `/spaces/${preferredHex}/data/.config/agent`;
    const exact = list.find((m) => m.mountPoint.toLowerCase() === preferred);
    if (exact) {
      return {
        mountPoint: preferred,
        writable: Boolean(exact.writable),
      };
    }
  }
  for (const m of list) {
    const clean = normalizeAgentHomeRoot(m.mountPoint);
    if (clean) {
      return {
        mountPoint: clean,
        writable: Boolean(m.writable),
      };
    }
  }
  return null;
}

let activeAgentHomeRoot: string | null = null;

export function setActiveAgentHomeRoot(root: string | null): void {
  activeAgentHomeRoot = normalizeAgentHomeRoot(root);
}

export function getActiveAgentHomeRoot(): string | null {
  return activeAgentHomeRoot;
}

export function resolveHomeBase(homeRoot?: string | null): string {
  return normalizeAgentHomeRoot(homeRoot) ?? activeAgentHomeRoot ?? "/var";
}

export function extractAgentHomeSubpath(
  cleanPath: string,
): { root: string; subpath: string } | null {
  const lowerPrefix = cleanPath.replace(
    /^\/spaces\/([0-9a-fA-F]{64})\//,
    (_all, hex: string) => `/spaces/${hex.toLowerCase()}/`,
  );
  const m = AGENT_HOME_SUBPATH_RE.exec(lowerPrefix);
  if (!m) return null;
  return { root: m[1]!, subpath: m[2] ?? "" };
}

export function isAgentHomeScratchPath(cleanPath: string): boolean {
  const parsed = extractAgentHomeSubpath(cleanPath);
  if (!parsed) return false;
  return parsed.subpath === "/scratch" || parsed.subpath.startsWith("/scratch/");
}

export function isAnyScratchPath(cleanPath: string): boolean {
  return (
    cleanPath === "/var/scratch" ||
    cleanPath.startsWith("/var/scratch/") ||
    isAgentHomeScratchPath(cleanPath)
  );
}
