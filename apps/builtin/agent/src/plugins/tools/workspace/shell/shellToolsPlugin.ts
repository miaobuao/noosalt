import { getActiveAgentHomeRoot } from "../../../../config/homeRoot.ts";
import type { Plugin } from "../../../../kernel/kernel.ts";
import { TOKENS } from "../../../../kernel/tokens.ts";
import {
  BASH_TOOL_DESCRIPTION,
  createBashTool,
  type BashToolShell,
} from "./bashTool.ts";

export function createShellToolsPlugin(shell: BashToolShell): Plugin {
  return {
    id: "tools:shell",
    name: "Workspace Shell Toolset",
    setup(kernel) {
      const registry = kernel.require(TOKENS.tools);
      const workspace = kernel.optional(TOKENS.workspace);
      const dispose = registry.registerTool({
        id: "tools:shell:bash",
        name: "bash",
        description: BASH_TOOL_DESCRIPTION,
        namespace: "shell",
        effect: "exec",
        exposure: "direct",
        readOnlyHint: false,
        supportsReadOnlySandbox: true,
        pluginId: "tools:shell",
        create: (ctx) => {
          const resolved = workspace?.resolveThreadWorkspace(
            ctx.workspaceId,
            ctx.scratchDir,
          );
          return createBashTool(shell, {
            readOnly:
              ctx.policy.interactionMode === "plan" ||
              ctx.policy.runtimeMode === "read-only",
            defaultCwd: resolved?.primaryRoot ?? null,
            homeRoot: getActiveAgentHomeRoot(),
            ensureDir: workspace
              ? async (dirPath) => {
                  await workspace.ensureScratchDir(dirPath);
                }
              : undefined,
          });
        },
      });
      return () => dispose();
    },
  };
}
