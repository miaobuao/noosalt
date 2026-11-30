import type { SpaceKernelApi } from "@spacekernel/sdk";
import type { Plugin } from "../../../kernel/kernel.ts";
import { TOKENS } from "../../../kernel/tokens.ts";
import {
  discoverAllSkills,
  formatSkillsContextXml,
  parseSkillFrontmatter,
  type DiscoveredSkill,
} from "./skillLoader.ts";

export interface SkillsService {
  getSkills(): DiscoveredSkill[];
  refresh(): Promise<DiscoveredSkill[]>;
}

const MAX_SKILLS_SECTION_BYTES = 6 * 1024;

export function createSkillsPlugin(
  vfs: Pick<SpaceKernelApi["vfs"], "readdir" | "readText">,
  opts?: { onUpdate?: () => void },
): Plugin {
  return {
    id: "feature:skills",
    name: "Layered Agent Skills Plugin",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const config = kernel.require(TOKENS.config);
      const contextRegistry = kernel.require(TOKENS.context);
      const delegation = kernel.require(TOKENS.delegation);
      const workspace = kernel.require(TOKENS.workspace);
      const tools = kernel.require(TOKENS.tools);

      let skills: DiscoveredSkill[] = [];
      let skillCmdDisposers: Array<() => void> = [];

      const registerSkillCommands = (list: DiscoveredSkill[]) => {
        for (const d of skillCmdDisposers) d();
        skillCmdDisposers = [];
        for (const skill of list) {
          const cmdName = `/skill:${skill.name}`;
          const disp = tools.registerCommand({
            name: cmdName,
            usage: cmdName,
            description: skill.description,
            pluginId: "feature:skills",
            handler: async (args, { threadId }) => {
              const raw = await vfs.readText(skill.path);
              const { body } = parseSkillFrontmatter(raw);
              const cleanArgs = args.trim();
              await delegation.sendUserMessage(threadId, {
                text: cleanArgs || `Run skill "${skill.name}".`,
                source: "skill",
                meta: {
                  skillName: skill.name,
                  skillPath: skill.path,
                  skillBody: body,
                },
              });
            },
          });
          skillCmdDisposers.push(disp);
        }
      };

      const refresh = async () => {
        const mounts = workspace.getMounts();
        try {
          skills = await discoverAllSkills(vfs, {
            hasHomeMount: config.hasHomeMount(),
            ctxMounts: mounts,
          });
        } catch {
          skills = [];
        }
        registerSkillCommands(skills);
        contextRegistry.markDirty("skills:refreshed", {
          layer: "instruction",
          sectionKey: "skills.catalog",
        });
        bus.emit("skills:changed", { count: skills.length });
        opts?.onUpdate?.();
        return skills;
      };

      const offSection = contextRegistry.registerSection({
        key: "skills.catalog",
        layer: "instruction",
        ownerPluginId: "feature:skills",
        priority: 20,
        maxBytes: MAX_SKILLS_SECTION_BYTES,
        render: async (ctx) => {
          const resolved = workspace.resolveThreadWorkspace(ctx.workspaceId, ctx.scratchDir);
          if (resolved.mountedRoots.length === 0 && resolved.isScratch && !ctx.scratchDir) {
            return formatSkillsContextXml(skills) || null;
          }
          try {
            const scoped = await discoverAllSkills(vfs, {
              hasHomeMount: config.hasHomeMount(),
              ctxMounts: workspace.getMounts(),
              workspaceRoots: resolved.mountedRoots,
            });
            return formatSkillsContextXml(scoped) || null;
          } catch {
            return formatSkillsContextXml(skills) || null;
          }
        },
      });

      const offCmd = tools.registerCommand({
        name: "/skills",
        usage: "/skills",
        description: "List discovered Skills (/app/.agents/skills, /data/skills, .agents/skills, .pi/skills)",
        pluginId: "feature:skills",
        handler: () => {
          bus.emit("ui:notify", {
            code: "cmd.skills.list",
            data: {
              skills: skills.map((s) => ({
                name: s.name,
                description: s.description,
                source: s.source,
                path: s.path,
              })),
            },
            message:
              skills.length === 0
                ? "No skills discovered in /app/.agents/skills, /data/skills, .agents/skills, or .pi/skills."
                : `Skills (${skills.length}): ${skills.map((s) => `${s.name} [${s.source}]`).join(" · ")}`,
            level: "info",
          });
        },
      });

      kernel.provide(TOKENS.skills, {
        getSkills: () => skills,
        refresh,
      });

      return () => {
        for (const d of skillCmdDisposers) d();
        skillCmdDisposers = [];
        offSection();
        offCmd();
      };
    },
  };
}
