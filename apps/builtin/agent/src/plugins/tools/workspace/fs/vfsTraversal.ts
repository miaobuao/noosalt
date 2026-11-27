import type { SpaceKernelApi } from "@spacekernel/sdk";
import { Minimatch } from "minimatch";

/**
 * Compiles a glob pattern (*, **, ?, {a,b}, !negated) via `minimatch`.
 * Patterns without '/' match the basename at any depth (matching ripgrep & fd).
 */
export function compileGlobMatcher(rawPattern: string): {
  matches: (relPath: string) => boolean;
} {
  let pattern = rawPattern.trim().replaceAll("\\", "/").replace(/^(?:\.\/)+/, "");
  const negated = pattern.startsWith("!");
  if (negated) pattern = pattern.slice(1);
  const hasSlash = pattern.includes("/");
  const ignoreCase = pattern === pattern.toLowerCase();
  const mm = new Minimatch(pattern, {
    matchBase: !hasSlash,
    nocase: ignoreCase,
    dot: true,
  });

  return {
    matches(relPath: string) {
      const clean = relPath.replace(/^\/+/, "").replace(/\/+$/, "");
      const hit = mm.match(clean);
      return negated ? !hit : hit;
    },
  };
}

/**
 * Ensures all parent directories under a mounted /ctx/<mount>/... root exist
 * before writing a nested file.
 */
export async function ensureParentDirs(
  vfs: Pick<SpaceKernelApi["vfs"], "mkdir">,
  targetPath: string,
): Promise<void> {
  const parts = targetPath.split("/").filter(Boolean);
  if (parts.length <= 3) return;
  let current = `/${parts[0]}/${parts[1]}`;
  for (let i = 2; i < parts.length - 1; i += 1) {
    current = `${current}/${parts[i]}`;
    try {
      await vfs.mkdir(current);
    } catch {
      // Directory already exists or mount is read-only (writeText surfaces error)
    }
  }
}
