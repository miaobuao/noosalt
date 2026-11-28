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
 * Ensures all parent directories under a mounted `/ctx/<mount>/...` or
 * `/(data|var)/scratch/<dir>/...` root exist before writing a nested file.
 */
export async function ensureParentDirs(
  vfs: Pick<SpaceKernelApi["vfs"], "mkdir">,
  targetPath: string,
): Promise<void> {
  const parts = targetPath.split("/").filter(Boolean);
  // `/(data|var)/scratch/<dir>/<file>` needs `/(data|var)/scratch` and `/(data|var)/scratch/<dir>` created (start at idx 1);
  // `/ctx/<mount>/<sub...>/<file>` starts below the mount point (idx 2).
  const isScratch =
    (parts[0] === "data" || parts[0] === "var") && parts[1] === "scratch";
  const startIdx = isScratch ? 1 : 2;
  if (parts.length <= startIdx + 1) return;
  let current = `/${parts.slice(0, startIdx).join("/")}`;
  for (let i = startIdx; i < parts.length - 1; i += 1) {
    current = `${current}/${parts[i]}`;
    try {
      await vfs.mkdir(current);
    } catch {
      // Directory already exists or mount is read-only (writeText surfaces error)
    }
  }
}
