import type { SpaceKernelApi } from "@spacekernel/sdk";
import { QueryClient } from "@tanstack/solid-query";
import {
  deleteMcpServer,
  deleteProvider,
  loadMcpServers,
  loadProviders,
  upsertMcpServer,
  upsertProvider,
} from "../../config/agentConfigStore.ts";
import {
  getActiveAgentHomeRoot,
  normalizeAgentHomeRoot,
  resolveHomeBase,
  setActiveAgentHomeRoot,
} from "../../config/homeRoot.ts";
import type {
  AgentThinkingLevel,
  LlmProviderProfile,
  McpServerProfile,
} from "../../domain/types.ts";
import { setActiveModelsDevCatalog } from "../../llm/modelCatalog.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import {
  BUILTIN_LOGO_PROVIDER_IDS,
  MODELS_DEV_LOGO_TTL_MS,
  MODELS_DEV_TTL_MS,
  createAgentQueryClient,
  fetchModelsDevCatalogStrict,
  fetchModelsDevProviderLogosStrict,
  type ModelsDevCatalogMap,
} from "../../query/queryClient.ts";

export type ConfigErrorCode =
  | "no_enabled_providers"
  | "provider_not_found"
  | "provider_no_model";

export class ConfigError extends Error {
  readonly code: ConfigErrorCode;
  readonly providerName?: string;

  constructor(code: ConfigErrorCode, message: string, providerName?: string) {
    super(message);
    this.name = "ConfigError";
    this.code = code;
    this.providerName = providerName;
  }
}

export interface ConfigService {
  hasHomeMount(): boolean;
  getHomeRoot(): string | null;
  setHomeRoot(root: string | null): void;
  setHasHomeMount(hasHome: boolean): void;
  getProviders(): LlmProviderProfile[];
  getMcpServers(): McpServerProfile[];
  getCatalog(): ModelsDevCatalogMap;
  getProviderLogos(): Record<string, string>;
  getActiveProviderId(): string;
  getActiveModelId(): string;
  getActiveProvider(): LlmProviderProfile | null;
  getThinkingLevel(): AgentThinkingLevel;
  setActiveSelection(providerId: string, modelId: string): void;
  setThinkingLevel(level: AgentThinkingLevel): void;
  resolveTargetModel(input?: {
    providerId?: string;
    model?: string;
    thinkingLevel?: AgentThinkingLevel;
  }): {
    provider: LlmProviderProfile;
    modelId: string;
    thinkingLevel: AgentThinkingLevel;
  };
  refreshAll(): Promise<void>;
  refreshCatalogAndLogos(force?: boolean): Promise<void>;
  upsertProvider(profile: LlmProviderProfile): Promise<LlmProviderProfile[]>;
  deleteProvider(id: string): Promise<LlmProviderProfile[]>;
  upsertMcpServer(server: McpServerProfile): Promise<McpServerProfile[]>;
  deleteMcpServer(id: string): Promise<McpServerProfile[]>;
}

export function createConfigPlugin(
  api: Pick<SpaceKernelApi, "vfs" | "http">,
  opts?: {
    onChange?: () => void;
    initialHasHomeMount?: boolean;
    initialHomeRoot?: string | null;
  },
): Plugin {
  return {
    id: "core:config",
    name: "E2EE Providers, MCP Servers & Models Catalog Plugin",
    setup(kernel) {
      let homeRoot: string | null =
        normalizeAgentHomeRoot(opts?.initialHomeRoot) ??
        (opts?.initialHasHomeMount ? getActiveAgentHomeRoot() : null);
      if (homeRoot) setActiveAgentHomeRoot(homeRoot);
      let hasHomeMount = Boolean(homeRoot ?? opts?.initialHasHomeMount);
      let providers: LlmProviderProfile[] = [];
      let mcpServers: McpServerProfile[] = [];
      let catalog: ModelsDevCatalogMap = {};
      let logos: Record<string, string> = {};
      let activeProviderId = "";
      let activeModelId = "";
      let thinkingLevel: AgentThinkingLevel = "off";
      let queryHandle: {
        queryClient: QueryClient;
        restorePromise: Promise<void>;
        unsubscribe: () => void;
      } | null = null;

      const notifyChange = () => opts?.onChange?.();

      const ensureSelectionValid = () => {
        const enabled = providers.filter((p) => p.enabled);
        if (enabled.length === 0) {
          activeProviderId = "";
          activeModelId = "";
          return;
        }
        const cur = enabled.find((p) => p.id === activeProviderId);
        if (!cur) {
          const first = enabled[0]!;
          activeProviderId = first.id;
          activeModelId = first.defaultModel || first.models[0] || "";
        } else if (!activeModelId) {
          activeModelId = cur.defaultModel || cur.models[0] || "";
        }
      };

      const ensureQueryClient = () => {
        if (!queryHandle) {
          queryHandle = createAgentQueryClient(
            api.vfs,
            () => (hasHomeMount ? `${resolveHomeBase(homeRoot)}/.cache` : "/var/.cache"),
          );
        }
        return queryHandle;
      };

      const service: ConfigService = {
        hasHomeMount: () => hasHomeMount,
        getHomeRoot: () => homeRoot ?? getActiveAgentHomeRoot(),
        setHomeRoot(next) {
          const normalized = normalizeAgentHomeRoot(next);
          homeRoot = normalized;
          setActiveAgentHomeRoot(normalized);
          hasHomeMount = normalized !== null;
        },
        setHasHomeMount(next) {
          if (hasHomeMount !== next) {
            hasHomeMount = next;
          }
        },
        getProviders: () => providers,
        getMcpServers: () => mcpServers,
        getCatalog: () => catalog,
        getProviderLogos: () => logos,
        getActiveProviderId: () => activeProviderId,
        getActiveModelId: () => activeModelId,
        getActiveProvider() {
          const enabled = providers.filter((p) => p.enabled);
          return enabled.find((p) => p.id === activeProviderId) ?? enabled[0] ?? null;
        },
        getThinkingLevel: () => thinkingLevel,
        setActiveSelection(providerId, modelId) {
          activeProviderId = providerId;
          activeModelId = modelId;
          notifyChange();
        },
        setThinkingLevel(level) {
          thinkingLevel = level;
          notifyChange();
        },
        resolveTargetModel(input = {}) {
          const enabled = providers.filter((p) => p.enabled);
          if (enabled.length === 0) {
            throw new ConfigError(
              "no_enabled_providers",
              "No enabled AI providers configured. Open Agent -> AI Models to configure one.",
            );
          }
          const active = service.getActiveProvider() ?? enabled[0]!;
          let provider: LlmProviderProfile | undefined;
          if (input.providerId?.trim()) {
            const wanted = input.providerId.trim();
            provider = enabled.find((p) => p.id === wanted || p.name === wanted);
            if (!provider) {
              throw new ConfigError(
                "provider_not_found",
                `Provider "${wanted}" is not enabled or not found.`,
                wanted,
              );
            }
          } else if (input.model?.trim()) {
            const mId = input.model.trim();
            provider =
              enabled.find((p) => p.models.includes(mId) || p.defaultModel === mId) ?? active;
          } else {
            provider = active;
          }
          const modelId =
            input.model?.trim() ||
            (provider.id === active.id ? activeModelId : "") ||
            provider.defaultModel ||
            provider.models[0] ||
            "";
          if (!modelId) {
            throw new ConfigError(
              "provider_no_model",
              `Provider "${provider.name}" has no configured model.`,
              provider.name,
            );
          }
          return {
            provider,
            modelId,
            thinkingLevel: input.thinkingLevel ?? thinkingLevel,
          };
        },
        async refreshAll() {
          const [provList, mcpList] = await Promise.all([
            loadProviders(api.vfs, hasHomeMount),
            loadMcpServers(api.vfs, hasHomeMount),
          ]);
          providers = provList;
          mcpServers = mcpList;
          ensureSelectionValid();
          notifyChange();
        },
        async refreshCatalogAndLogos(force = false) {
          const { queryClient, restorePromise } = ensureQueryClient();
          await restorePromise;

          // Hydrate immediately from any persisted VFS cache (stale-if-error fallback)
          const cachedCatalog = queryClient.getQueryData<ModelsDevCatalogMap>([
            "models-dev",
            "catalog",
          ]);
          const cachedLogos = queryClient.getQueryData<Record<string, string>>([
            "models-dev",
            "logos",
          ]);
          if (cachedCatalog && Object.keys(cachedCatalog).length > 0) {
            catalog = cachedCatalog;
            setActiveModelsDevCatalog(cachedCatalog);
          }
          if (cachedLogos && Object.keys(cachedLogos).length > 0) {
            logos = cachedLogos;
          }
          if (cachedCatalog || cachedLogos) {
            notifyChange();
          }

          const [catalogRes, logoRes] = await Promise.allSettled([
            queryClient.fetchQuery({
              queryKey: ["models-dev", "catalog"],
              staleTime: force ? 0 : MODELS_DEV_TTL_MS,
              gcTime: Infinity,
              retry: false,
              queryFn: () => fetchModelsDevCatalogStrict(api.http),
            }),
            queryClient.fetchQuery({
              queryKey: ["models-dev", "logos"],
              staleTime: force ? 0 : MODELS_DEV_LOGO_TTL_MS,
              gcTime: Infinity,
              retry: false,
              queryFn: () =>
                fetchModelsDevProviderLogosStrict(api.http, BUILTIN_LOGO_PROVIDER_IDS),
            }),
          ]);

          if (
            catalogRes.status === "fulfilled" &&
            Object.keys(catalogRes.value).length > 0
          ) {
            catalog = catalogRes.value;
            setActiveModelsDevCatalog(catalogRes.value);
          }
          if (
            logoRes.status === "fulfilled" &&
            Object.keys(logoRes.value).length > 0
          ) {
            const mergedLogos = { ...cachedLogos, ...logoRes.value };
            logos = mergedLogos;
            if (
              cachedLogos &&
              Object.keys(cachedLogos).some((k) => !(k in logoRes.value))
            ) {
              queryClient.setQueryData(["models-dev", "logos"], mergedLogos);
            }
          }
          notifyChange();
        },
        async upsertProvider(profile) {
          providers = await upsertProvider(api.vfs, hasHomeMount, profile);
          if (profile.enabled) {
            activeProviderId = profile.id;
            activeModelId = profile.defaultModel || profile.models[0] || "";
          } else {
            ensureSelectionValid();
          }
          notifyChange();
          return providers;
        },
        async deleteProvider(id) {
          providers = await deleteProvider(api.vfs, hasHomeMount, id);
          if (activeProviderId === id) {
            activeProviderId = "";
            activeModelId = "";
          }
          ensureSelectionValid();
          notifyChange();
          return providers;
        },
        async upsertMcpServer(server) {
          mcpServers = await upsertMcpServer(api.vfs, hasHomeMount, server);
          notifyChange();
          kernel.optional(TOKENS.eventBus)?.emit("mcp:changed", { servers: mcpServers });
          return mcpServers;
        },
        async deleteMcpServer(id) {
          mcpServers = await deleteMcpServer(api.vfs, hasHomeMount, id);
          notifyChange();
          kernel.optional(TOKENS.eventBus)?.emit("mcp:changed", { servers: mcpServers });
          return mcpServers;
        },
      };

      kernel.provide(TOKENS.config, service);
      return () => {
        queryHandle?.unsubscribe();
        queryHandle = null;
      };
    },
  };
}
