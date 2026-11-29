import type { SpaceKernelApi } from "@spacekernel/sdk";
import type { SessionStorageMode } from "./domain/types.ts";
import { createKernel, type Kernel } from "./kernel/kernel.ts";
import { agentLoopPlugin } from "./plugins/core/agentLoopPlugin.ts";
import { createConfigPlugin } from "./plugins/core/configPlugin.ts";
import { createContextRegistryPlugin } from "./plugins/core/contextRegistryPlugin.ts";
import { createDelegationPlugin } from "./plugins/core/delegationPlugin.ts";
import { eventBusPlugin } from "./plugins/core/eventBusPlugin.ts";
import { createLlmPlugin } from "./plugins/core/llmPlugin.ts";
import { permissionPlugin } from "./plugins/core/permissionPlugin.ts";
import { createThreadStorePlugin } from "./plugins/core/threadStorePlugin.ts";
import { createToolRegistryPlugin } from "./plugins/core/toolRegistryPlugin.ts";
import { createWorkspacePlugin } from "./plugins/core/workspacePlugin.ts";
import {
  createCodemodePlugin,
  type CodemodeMode,
} from "./plugins/features/codemode/codemodePlugin.ts";
import { createMcpPlugin } from "./plugins/features/mcp/mcpPlugin.ts";
import { createPlanPlugin } from "./plugins/features/plan/planPlugin.ts";
import {
  createSpaceServicesPlugin,
  type SpaceServicesApiSubset,
} from "./plugins/features/services/spaceServicesPlugin.ts";
import { createSkillsPlugin } from "./plugins/features/skills/skillsPlugin.ts";
import { createTokenSpeedPlugin } from "./plugins/features/tokenSpeedPlugin.ts";
import {
  createUserExtensionsPlugin,
  type WorkerLike,
} from "./plugins/features/userExtensionsPlugin.ts";
import { loadToolsPlugin } from "./plugins/tools/loadToolsTool.ts";
import { threadToolsPlugin } from "./plugins/tools/threadToolsPlugin.ts";
import { createFsToolsPlugin } from "./plugins/tools/workspace/fs/fsToolsPlugin.ts";
import { createShellToolsPlugin } from "./plugins/tools/workspace/shell/shellToolsPlugin.ts";
import { createLiveStreamPlugin } from "./runtime/liveStreamHub.ts";

export interface BootstrapAgentOptions {
  api: Pick<SpaceKernelApi, "vfs" | "http" | "shell"> & SpaceServicesApiSubset;
  initialStorageMode?: SessionStorageMode;
  initialCodemodeMode?: CodemodeMode;
  maxConcurrentBackground?: number;
  workerFactory?: (workerSource: string) => { worker: WorkerLike; cleanupUrl?: () => void };
  onConfigChange?: () => void;
  onSkillsChange?: () => void;
  onExtensionsChange?: () => void;
  onCodemodeChange?: (mode: CodemodeMode) => void;
}

/**
 * Pure composition root: wires every layer—EventBus, ContextRegistry, LiveStreamHub,
 * Config, LLM, Workspace, ThreadStore, Permissions/PolicyGate, ToolRegistry,
 * AgentLoop, Delegation, FsTools, ShellTools, LoadTools, Plan/AskUser,
 * ThreadTools, MCP, TokenSpeed, Skills, Codemode, and UserExtensions—onto one microkernel.
 */
export async function bootstrapAgentKernel(opts: BootstrapAgentOptions): Promise<Kernel> {
  const kernel = createKernel();

  await kernel.use(eventBusPlugin);
  await kernel.use(createContextRegistryPlugin());
  await kernel.use(createLiveStreamPlugin());
  await kernel.use(createConfigPlugin(opts.api, { onChange: opts.onConfigChange }));
  await kernel.use(createLlmPlugin(opts.api.http));
  await kernel.use(createWorkspacePlugin(opts.api));
  await kernel.use(
    createThreadStorePlugin(opts.api.vfs, opts.initialStorageMode ?? "local"),
  );
  await kernel.use(permissionPlugin);
  await kernel.use(createToolRegistryPlugin(opts.api.vfs));
  await kernel.use(agentLoopPlugin);
  await kernel.use(createDelegationPlugin(opts.maxConcurrentBackground));

  // All toolsets & extensions register declaratively via ToolCatalog + ContextRegistry + EventBus
  await kernel.use(createFsToolsPlugin(opts.api.vfs));
  await kernel.use(createShellToolsPlugin(opts.api.shell));
  await kernel.use(loadToolsPlugin);
  await kernel.use(createPlanPlugin(opts.api.vfs));
  await kernel.use(threadToolsPlugin);
  await kernel.use(createMcpPlugin(opts.api.http));
  await kernel.use(createSpaceServicesPlugin(opts.api));
  await kernel.use(createTokenSpeedPlugin());
  await kernel.use(createSkillsPlugin(opts.api.vfs, { onUpdate: opts.onSkillsChange }));
  await kernel.use(
    createCodemodePlugin(opts.initialCodemodeMode ?? "on", opts.onCodemodeChange),
  );
  await kernel.use(
    createUserExtensionsPlugin(opts.api.vfs, {
      onUpdate: opts.onExtensionsChange,
      workerFactory: opts.workerFactory,
    }),
  );

  return kernel;
}
