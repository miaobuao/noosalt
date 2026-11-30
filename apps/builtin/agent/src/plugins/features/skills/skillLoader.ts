/**
 * Skill discovery & frontmatter loader for `sys.agent`.
 *
 * Layered skill discovery:
 * 1. App-bundled read-only skills: `/app/.agents/skills/<name>/SKILL.md`
 * 2. User E2EE Personal Space global skills: `/data/skills/<name>/SKILL.md`
 * 3. Mounted workspace skills: `/ctx/<mount>/.pi/skills/<name>/SKILL.md`
 *    and `/ctx/<mount>/.agents/skills/<name>/SKILL.md`
 *
 * Higher-precedence tiers override lower tiers with the same `name`.
 */
import type { VfsMountInfo } from "@spacekernel/sdk";
import { parse as parseYaml } from "yaml";
import { resolveHomeBase } from "../../../config/homeRoot.ts";

export interface SkillVfsReader {
  readdir(path: string): Promise<Array<{ name: string; kind: string }>>;
  readText(path: string): Promise<string>;
}

export type SkillSourceTier = "builtin" | "home" | "workspace";

export interface DiscoveredSkill {
  name: string;
  description: string;
  path: string;
  source: SkillSourceTier;
  disableModelInvocation: boolean;
}

export function parseSkillFrontmatter(raw: string): {
  name?: string;
  description?: string;
  disableModelInvocation: boolean;
  body: string;
} {
  const normalized = raw.replace(/\r\n/g, "\n");
  const fmMatch = /^---\n([\s\S]*?)\n---\n?([\s\S]*)$/.exec(normalized);
  if (!fmMatch) {
    return { disableModelInvocation: false, body: normalized.trim() };
  }
  const body = (fmMatch[2] ?? "").trim();
  let name: string | undefined;
  let description: string | undefined;
  let disableModelInvocation = false;

  try {
    const parsed = parseYaml(fmMatch[1] ?? "");
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const entries = Object.entries(parsed as Record<string, unknown>);
      for (const [rawKey, rawVal] of entries) {
        const key = rawKey.trim().toLowerCase();
        if (key === "name" && typeof rawVal === "string" && rawVal.trim()) {
          name = rawVal.trim();
        } else if (key === "description" && typeof rawVal === "string" && rawVal.trim()) {
          description = rawVal.trim();
        } else if (key === "disable-model-invocation") {
          disableModelInvocation =
            rawVal === true ||
            (typeof rawVal === "string" && rawVal.trim().toLowerCase() === "true");
        }
      }
    }
  } catch {
    // Ignore malformed YAML frontmatter and fall back to folder name
  }
  return { name, description, disableModelInvocation, body };
}

async function scanSkillsDir(
  vfs: SkillVfsReader,
  baseDir: string,
  source: SkillSourceTier,
): Promise<DiscoveredSkill[]> {
  let entries: Array<{ name: string; kind: string }>;
  try {
    entries = await vfs.readdir(baseDir);
  } catch {
    return [];
  }
  const found: DiscoveredSkill[] = [];
  const sorted = entries.slice().sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of sorted) {
    if (entry.kind !== "Directory") continue;
    const skillPath = `${baseDir.replace(/\/+$/, "")}/${entry.name}/SKILL.md`;
    try {
      const raw = await vfs.readText(skillPath);
      const parsed = parseSkillFrontmatter(raw);
      const name = (parsed.name || entry.name).trim();
      const description = (parsed.description || `Skill "${name}"`).trim();
      found.push({
        name,
        description,
        path: skillPath,
        source,
        disableModelInvocation: parsed.disableModelInvocation,
      });
    } catch {
      // Skip folder without SKILL.md
    }
  }
  return found;
}

const SKILL_TIER_RANK: Record<SkillSourceTier, number> = {
  builtin: 3,
  home: 2,
  workspace: 1,
};

function escapeXmlText(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export async function discoverAllSkills(
  vfs: SkillVfsReader,
  opts: {
    hasHomeMount: boolean;
    ctxMounts: VfsMountInfo[];
    workspaceRoots?: ReadonlyArray<string>;
  },
): Promise<DiscoveredSkill[]> {
  const byName = new Map<string, DiscoveredSkill>();
  const ingest = (items: DiscoveredSkill[]) => {
    for (const item of items) {
      const existing = byName.get(item.name);
      // Higher-trust tiers (builtin > home > workspace) can never be shadowed by lower-trust tiers.
      if (existing && SKILL_TIER_RANK[existing.source] > SKILL_TIER_RANK[item.source]) {
        continue;
      }
      byName.set(item.name, item);
    }
  };

  // Tier 1: App-bundled read-only skills (/app/.agents/skills/*)
  ingest(await scanSkillsDir(vfs, "/app/.agents/skills", "builtin"));

  // Tier 2: User E2EE Personal Space global skills (<homeRoot>/skills/*)
  if (opts.hasHomeMount) {
    ingest(await scanSkillsDir(vfs, `${resolveHomeBase()}/skills`, "home"));
  }

  // Tier 3: Active workspace skills (<root>/.agents/skills & <root>/.pi/skills)
  const scanRoots =
    opts.workspaceRoots !== undefined
      ? opts.workspaceRoots.map((r) => r.replace(/\/+$/, "")).filter(Boolean)
      : opts.ctxMounts
          .filter(
            (m) =>
              m.mountPoint.startsWith("/open/") &&
              !m.source.startsWith("handle-import:"),
          )
          .map((m) => m.mountPoint.replace(/\/+$/, ""))
          .sort((a, b) => a.localeCompare(b));
  const seenRoots = new Set<string>();
  for (const root of scanRoots) {
    if (seenRoots.has(root)) continue;
    seenRoots.add(root);
    ingest(await scanSkillsDir(vfs, `${root}/.agents/skills`, "workspace"));
    ingest(await scanSkillsDir(vfs, `${root}/.pi/skills`, "workspace"));
  }

  return Array.from(byName.values()).sort((a, b) => a.name.localeCompare(b.name));
}

export function formatSkillsContextXml(skills: DiscoveredSkill[]): string {
  const visible = skills.filter((s) => !s.disableModelInvocation);
  if (visible.length === 0) return "";
  const lines = [
    "<available_skills>",
    "Use read(path) to load a skill's full SKILL.md when the task matches its description.",
  ];
  for (const s of visible) {
    lines.push(
      `- ${escapeXmlText(s.name)} [${s.source}] (${escapeXmlText(s.path)}): ${escapeXmlText(s.description)}`,
    );
  }
  lines.push("</available_skills>");
  return lines.join("\n");
}
