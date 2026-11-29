import type { AgentLoopService } from "../plugins/core/agentLoopPlugin.ts";
import type { ConfigService } from "../plugins/core/configPlugin.ts";
import type { ContextRegistryService } from "../plugins/core/contextRegistryPlugin.ts";
import type { DelegationService } from "../plugins/core/delegationPlugin.ts";
import type { EventBusService } from "../plugins/core/eventBusPlugin.ts";
import type { LlmService } from "../plugins/core/llmPlugin.ts";
import type { PermissionService } from "../plugins/core/permissionPlugin.ts";
import type { ThreadStoreService } from "../plugins/core/threadStorePlugin.ts";
import type { ToolRegistryService } from "../plugins/core/toolRegistryPlugin.ts";
import type { WorkspaceService } from "../plugins/core/workspacePlugin.ts";
import type { CodemodeService } from "../plugins/features/codemode/codemodePlugin.ts";
import type { McpService } from "../plugins/features/mcp/mcpPlugin.ts";
import type { PlanService } from "../plugins/features/plan/planPlugin.ts";
import type { SpaceServicesService } from "../plugins/features/services/spaceServicesPlugin.ts";
import type { SkillsService } from "../plugins/features/skills/skillsPlugin.ts";
import type { TokenSpeedService } from "../plugins/features/tokenSpeedPlugin.ts";
import type { UserExtensionsService } from "../plugins/features/userExtensionsPlugin.ts";
import type { LiveStreamService } from "../runtime/liveStreamHub.ts";
import { createToken } from "./kernel.ts";

export interface UiBridgeService {
  startNewChat(): void;
  getActiveThreadId(): string;
}

export const TOKENS = {
  eventBus: createToken<EventBusService>("core:eventBus"),
  config: createToken<ConfigService>("core:config"),
  llm: createToken<LlmService>("core:llm"),
  context: createToken<ContextRegistryService>("core:context"),
  workspace: createToken<WorkspaceService>("core:workspace"),
  threads: createToken<ThreadStoreService>("core:threads"),
  permissions: createToken<PermissionService>("core:permissions"),
  tools: createToken<ToolRegistryService>("core:tools"),
  liveStream: createToken<LiveStreamService>("runtime:liveStream"),
  agentLoop: createToken<AgentLoopService>("core:agentLoop"),
  delegation: createToken<DelegationService>("core:delegation"),
  plan: createToken<PlanService>("feature:plan"),
  tokenSpeed: createToken<TokenSpeedService>("feature:tokenSpeed"),
  skills: createToken<SkillsService>("feature:skills"),
  mcp: createToken<McpService>("feature:mcp"),
  spaceServices: createToken<SpaceServicesService>("feature:spaceServices"),
  codemode: createToken<CodemodeService>("feature:codemode"),
  userExtensions: createToken<UserExtensionsService>("feature:userExtensions"),
  uiBridge: createToken<UiBridgeService>("app:uiBridge"),
} as const;
