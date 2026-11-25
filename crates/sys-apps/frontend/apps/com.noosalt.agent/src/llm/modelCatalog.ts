/**
 * Lightweight browser-safe model capability, display-name & context-window resolver.
 * Uses live/persisted `@opencode-ai/models` (`models.dev/api.json`) metadata
 * (cached via TanStack Query in VFS with 24h TTL) plus simple protocol defaults
 * when uncataloged so the embedded Agent bundle stays lean with zero static bloat.
 */
import type { Api, Model } from "@earendil-works/pi-ai";
import type {
  LlmApiKind,
  LlmProviderProfile,
} from "../config/agentConfigStore.ts";
import type {
  ProviderOptionDescriptor,
  WireModelCompat,
} from "../domain/types.ts";
import type {
  ModelsDevCatalogMap,
  ModelsDevEntry,
} from "../query/queryClient.ts";

export type AgentThinkingLevel = "off" | "minimal" | "low" | "medium" | "high";

export interface ModelSpec {
  contextWindow: number;
  maxTokens: number;
  reasoning: boolean;
  supportsAnthropicThinking?: boolean;
  cost: {
    input: number;
    output: number;
    cacheRead: number;
    cacheWrite: number;
  };
}

let activeModelsDevCatalog: ModelsDevCatalogMap = {};

export function setActiveModelsDevCatalog(catalog: ModelsDevCatalogMap): void {
  activeModelsDevCatalog = { ...catalog };
}

export function getActiveModelsDevCatalog(): ModelsDevCatalogMap {
  return activeModelsDevCatalog;
}

const BUILTIN_PROVIDER_HINT_ALIASES: Record<string, string> = {
  gemini: "google",
  ollama: "ollama-cloud",
};

export function lookupModelsDevEntry(
  modelId: string,
  providerHint?: string,
  catalog: ModelsDevCatalogMap = activeModelsDevCatalog,
): ModelsDevEntry | null {
  const clean = modelId.trim().toLowerCase();
  if (!clean) return null;
  if (providerHint) {
    const pLow = providerHint.trim().toLowerCase();
    const scoped = catalog[`${pLow}/${clean}`];
    if (scoped) return scoped;
    if (pLow.startsWith("builtin-")) {
      const stripped = pLow.replace(/^builtin-/, "");
      const mapped = BUILTIN_PROVIDER_HINT_ALIASES[stripped] ?? stripped;
      const builtinScoped =
        catalog[`${stripped}/${clean}`] ?? catalog[`${mapped}/${clean}`];
      if (builtinScoped) return builtinScoped;
    }
  }
  const direct = catalog[clean];
  if (direct) return direct;
  const slashIdx = clean.lastIndexOf("/");
  if (slashIdx >= 0) {
    const tail = clean.slice(slashIdx + 1);
    const tailHit = catalog[tail];
    if (tailHit) return tailHit;
  }
  return null;
}

/**
 * Resolves a human-readable Model Display Name (e.g. `gpt-4o-mini` -> `GPT-4o mini`,
 * `claude-sonnet-4-20250514` -> `Claude Sonnet 4`) from `models.dev` catalog or
 * clean formatting fallback.
 */
export function resolveModelDisplayName(
  modelId: string | undefined,
  providerHint?: string,
  catalog: ModelsDevCatalogMap = activeModelsDevCatalog,
): string {
  const raw = (modelId ?? "").trim();
  if (!raw) return "";
  const hit = lookupModelsDevEntry(raw, providerHint, catalog);
  if (hit?.name) return hit.name;
  const bare = raw.includes("/") ? raw.slice(raw.lastIndexOf("/") + 1) : raw;
  return bare;
}

export function formatContextWindowBadge(tokens: number): string {
  if (tokens >= 1_000_000) {
    const m = tokens / 1_000_000;
    return `${Number.isInteger(m) ? m : m.toFixed(1)}M`;
  }
  if (tokens >= 1_000) {
    return `${Math.round(tokens / 1_000)}K`;
  }
  return String(tokens);
}

function isLocalEndpoint(baseUrl: string): boolean {
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1";
  } catch {
    return false;
  }
}

export function resolveModelSpecs(
  provider: Pick<LlmProviderProfile, "apiKind" | "baseUrl"> & { id?: string },
  modelId: string,
): ModelSpec {
  const catalogHit = lookupModelsDevEntry(modelId, provider.id);
  if (catalogHit) {
    return {
      contextWindow: catalogHit.contextWindow,
      maxTokens: catalogHit.maxTokens,
      reasoning: catalogHit.reasoning,
      supportsAnthropicThinking: provider.apiKind === "anthropic_messages",
      cost: {
        input: catalogHit.costInput,
        output: catalogHit.costOutput,
        cacheRead: catalogHit.costCacheRead,
        cacheWrite: catalogHit.costCacheWrite,
      },
    };
  }
  const local = isLocalEndpoint(provider.baseUrl);
  const apiDefaultCtx =
    provider.apiKind === "anthropic_messages"
      ? 200_000
      : provider.apiKind === "google_generative_ai"
        ? 1_000_000
        : local
          ? 32_768
          : 128_000;
  return {
    contextWindow: apiDefaultCtx,
    maxTokens: 16_384,
    reasoning:
      provider.apiKind === "anthropic_messages" ||
      provider.apiKind === "google_generative_ai" ||
      /think|reason|r1/i.test(modelId),
    supportsAnthropicThinking: provider.apiKind === "anthropic_messages",
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  };
}

export function apiKindToPiApi(kind: LlmApiKind): Api {
  switch (kind) {
    case "open_ai_responses":
      return "openai-responses";
    case "anthropic_messages":
      return "anthropic-messages";
    case "google_generative_ai":
      return "google-generative-ai";
    case "open_ai_completions":
    default:
      return "openai-completions";
  }
}

export function supportsVisionInput(
  provider: Pick<LlmProviderProfile, "apiKind"> &
    Partial<Pick<LlmProviderProfile, "id" | "baseUrl">>,
  modelId: string,
): boolean {
  const normalized = modelId.trim().toLowerCase();
  if (!normalized) return false;
  const catalogHit = lookupModelsDevEntry(modelId, provider?.id);
  if (typeof catalogHit?.supportsImageInput === "boolean") {
    return catalogHit.supportsImageInput;
  }
  if (
    /^(?:o1-mini|deepseek-reasoner|deepseek-r1|deepseek-chat)/.test(normalized) ||
    /(?:text-embedding|embedding|whisper|tts|rerank|moderat)/.test(normalized)
  ) {
    return false;
  }
  return true;
}

/**
 * Resolves exact protocol compatibility flags per provider/API/model so WireCompiler
 * and `pi-ai` preserve KV cache prefixes wherever supported without hardcoding
 * mid-conversation system message suppression globally.
 */
export function resolveModelCompat(
  provider: Pick<LlmProviderProfile, "id" | "apiKind" | "baseUrl">,
  modelId: string,
): WireModelCompat {
  const normalized = modelId.trim().toLowerCase();
  const baseLower = provider.baseUrl.trim().toLowerCase();
  const isLocal = isLocalEndpoint(provider.baseUrl) || /ollama|lmstudio|vllm/.test(baseLower);

  switch (provider.apiKind) {
    case "anthropic_messages":
      return {
        supportsMidConvoSystemMessages: true,
        requiresNonEmptyTools: true,
        supportsThinkingSignature: true,
        supportsStrictJsonSchema: false,
      };
    case "open_ai_responses":
      return {
        supportsMidConvoSystemMessages: !isLocal,
        requiresNonEmptyTools: false,
        supportsThinkingSignature: false,
        supportsStrictJsonSchema: true,
        supportsDeveloperRole: true,
        supportsStore: false,
      };
    case "google_generative_ai":
      return {
        supportsMidConvoSystemMessages: false,
        requiresNonEmptyTools: false,
        supportsThinkingSignature: false,
        supportsStrictJsonSchema: false,
      };
    case "open_ai_completions":
    default: {
      const isDeepSeek =
        /deepseek/.test(baseLower) || /deepseek/.test(normalized);
      const isAnthropicProxied =
        /claude/.test(normalized) || /anthropic/.test(normalized);
      const isGeminiProxied = /gemini/.test(normalized);
      const isNativeOpenAi =
        !isLocal &&
        !isDeepSeek &&
        !isAnthropicProxied &&
        !isGeminiProxied &&
        (/openai\.com/.test(baseLower) || /^(?:gpt-|o1|o3|o4)/.test(normalized));
      const supportsMidConvo = isNativeOpenAi;
      return {
        supportsMidConvoSystemMessages: supportsMidConvo,
        requiresNonEmptyTools: isAnthropicProxied,
        supportsThinkingSignature: false,
        supportsStrictJsonSchema: isNativeOpenAi,
        supportsDeveloperRole: isNativeOpenAi,
        supportsStore: false,
        maxTokensField: isNativeOpenAi ? "max_completion_tokens" : "max_tokens",
      };
    }
  }
}

export function resolveProviderOptionDescriptors(
  provider: Pick<LlmProviderProfile, "id" | "apiKind" | "baseUrl">,
  modelId: string,
): ProviderOptionDescriptor[] {
  const spec = resolveModelSpecs(provider, modelId);
  const descriptors: ProviderOptionDescriptor[] = [];
  if (spec.reasoning) {
    descriptors.push({
      key: "thinkingLevel",
      label: "Thinking Level",
      type: "select",
      options: [
        { value: "off", label: "Off" },
        { value: "minimal", label: "Minimal" },
        { value: "low", label: "Low" },
        { value: "medium", label: "Medium" },
        { value: "high", label: "High" },
      ],
      defaultValue: "medium",
    });
  }
  return descriptors;
}

export function buildPiModel(
  provider: Pick<LlmProviderProfile, "id" | "apiKind" | "baseUrl">,
  modelId: string,
): Model<Api> {
  const spec = resolveModelSpecs(provider, modelId);
  const api = apiKindToPiApi(provider.apiKind);
  const wireCompat = resolveModelCompat(provider, modelId);

  const base = {
    id: modelId,
    name: resolveModelDisplayName(modelId, provider.id),
    provider: provider.id,
    baseUrl: provider.baseUrl,
    reasoning: spec.reasoning,
    input: supportsVisionInput(provider, modelId)
      ? (["text", "image"] as ("text" | "image")[])
      : (["text"] as ("text" | "image")[]),
    cost: spec.cost,
    contextWindow: spec.contextWindow,
    maxTokens: spec.maxTokens,
  };

  if (api === "anthropic-messages") {
    return {
      ...base,
      api: "anthropic-messages",
      compat: {
        supportsMidConvoSystemMessages: wireCompat.supportsMidConvoSystemMessages,
        supportsMidConvoToolChanges: true,
        supportsCacheControlOnTools: true,
      },
    } satisfies Model<"anthropic-messages">;
  }
  if (api === "openai-responses") {
    return {
      ...base,
      api: "openai-responses",
      compat: {
        supportsMidConvoSystemMessages: wireCompat.supportsMidConvoSystemMessages,
        supportsDeveloperRole: wireCompat.supportsDeveloperRole,
        supportsStrictMode: wireCompat.supportsStrictJsonSchema,
        supportsAdditionalTools: true,
      },
    } satisfies Model<"openai-responses">;
  }
  if (api === "openai-completions") {
    return {
      ...base,
      api: "openai-completions",
      compat: {
        supportsMidConvoSystemMessages: wireCompat.supportsMidConvoSystemMessages,
        supportsMidConvoToolAdditions: wireCompat.supportsMidConvoSystemMessages,
        supportsDeveloperRole: wireCompat.supportsDeveloperRole,
        supportsStore: wireCompat.supportsStore,
        supportsStrictMode: wireCompat.supportsStrictJsonSchema,
        maxTokensField: wireCompat.maxTokensField,
      },
    } satisfies Model<"openai-completions">;
  }
  return {
    ...base,
    api: "google-generative-ai",
  } satisfies Model<"google-generative-ai">;
}

export function thinkingLevelToBudgetTokens(level: AgentThinkingLevel): number {
  switch (level) {
    case "minimal":
      return 1024;
    case "low":
      return 4096;
    case "medium":
      return 10240;
    case "high":
      return 24576;
    case "off":
    default:
      return 0;
  }
}
