/**
 * TanStack Query client + VFS-persisted TTL cache for `sys.agent`.
 *
 * Uses:
 * - `@opencode-ai/models` (lightweight 2.7 KB typed client; NEVER imports
 *   `@opencode-ai/models/snapshot` so there is zero 8.5 MB bundle bloat)
 * - `@tanstack/solid-query` + `@tanstack/query-persist-client-core` with a
 *   custom Space Kernel VFS persister (`/data/.cache/tanstack-query.json` or
 *   `/var/.cache/tanstack-query.json`) so caching works cleanly inside strict
 *   `sandbox="allow-scripts"` iframes with stale-while-revalidate / stale-if-error
 *   persistence (`staleTime = 24h`, persistent offline fallback — never deletes
 *   expired cache when offline or revalidation fails).
 * - Official `models.dev/logos/{provider}.svg` brand logos fetched through
 *   `api.http.fetch`, sanitized into `data:image/svg+xml` URIs (100% CSP-safe
 *   under `img-src data: blob:`), and persisted in VFS via TanStack Query.
 */
import { Models, type ProviderMap } from "@opencode-ai/models";
import { QueryClient } from "@tanstack/solid-query";
import {
  persistQueryClient,
  type PersistedClient,
  type Persister,
} from "@tanstack/query-persist-client-core";
import type { SpaceKernelApi } from "@spacekernel/sdk";

export const MODELS_DEV_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const MODELS_DEV_LOGO_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const MODELS_DEV_BASE_URL = "https://models.dev";
export const MODELS_DEV_API_URL = `${MODELS_DEV_BASE_URL}/api.json`;

export interface ModelsDevEntry {
  id: string;
  name: string;
  providerId: string;
  reasoning: boolean;
  contextWindow: number;
  maxTokens: number;
  costInput: number;
  costOutput: number;
  costCacheRead: number;
  costCacheWrite: number;
  supportsImageInput?: boolean;
}

export type ModelsDevCatalogMap = Record<string, ModelsDevEntry>;

export function convertProviderMapToCatalog(
  providers: ProviderMap,
): ModelsDevCatalogMap {
  const out: ModelsDevCatalogMap = {};
  for (const [providerKey, provVal] of Object.entries(providers)) {
    const pKey = providerKey.trim().toLowerCase();
    if (!pKey || !provVal || typeof provVal !== "object" || !provVal.models || typeof provVal.models !== "object") {
      continue;
    }
    for (const [mKey, m] of Object.entries(provVal.models)) {
      if (!m || typeof m !== "object") continue;
      const id =
        typeof m.id === "string" && m.id.trim() ? m.id.trim() : mKey.trim();
      if (!id) continue;
      const name =
        typeof m.name === "string" && m.name.trim() ? m.name.trim() : id;
      const supportsImageInput = Array.isArray(m.modalities?.input)
        ? m.modalities.input.includes("image")
        : undefined;
      const entry: ModelsDevEntry = {
        id,
        name,
        providerId: pKey,
        reasoning: m.reasoning === true,
        contextWindow:
          typeof m.limit?.context === "number" && m.limit.context > 0
            ? m.limit.context
            : 128_000,
        maxTokens:
          typeof m.limit?.output === "number" && m.limit.output > 0
            ? m.limit.output
            : 16_384,
        costInput: typeof m.cost?.input === "number" ? m.cost.input : 0,
        costOutput: typeof m.cost?.output === "number" ? m.cost.output : 0,
        costCacheRead:
          typeof m.cost?.cache_read === "number" ? m.cost.cache_read : 0,
        costCacheWrite:
          typeof m.cost?.cache_write === "number" ? m.cost.cache_write : 0,
        ...(supportsImageInput !== undefined ? { supportsImageInput } : {}),
      };
      const idLower = id.toLowerCase();
      out[`${pKey}/${idLower}`] = entry;
      const existing = out[idLower];
      if (!idLower.includes("/")) {
        const hasPositiveCost = entry.costInput > 0 || entry.costOutput > 0;
        const existingHasZeroCost =
          existing !== undefined &&
          existing.costInput === 0 &&
          existing.costOutput === 0;
        if (!existing || (existingHasZeroCost && hasPositiveCost)) {
          out[idLower] = entry;
        }
      } else if (!existing) {
        out[idLower] = entry;
      }
    }
  }
  return out;
}

export function parseModelsDevApiJson(rawJson: string): ModelsDevCatalogMap {
  try {
    const parsed = JSON.parse(rawJson) as ProviderMap;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    return convertProviderMapToCatalog(parsed);
  } catch {
    return {};
  }
}

/**
 * Adapts `@spacekernel/sdk` `api.http.fetch` to a standard `fetch` function so the
 * official `@opencode-ai/models` client works natively inside strict CSP iframes.
 */
export function createSpaceKernelFetchAdapter(
  http: SpaceKernelApi["http"],
): typeof globalThis.fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const headers: Record<string, string> = {};
    if (init?.headers) {
      new Headers(init.headers).forEach((val, key) => {
        headers[key] = val;
      });
    }
    const res = await http.fetch(
      {
        url,
        method: (init?.method ?? "GET").toUpperCase() as
          | "GET"
          | "POST"
          | "PUT"
          | "PATCH"
          | "DELETE"
          | "HEAD",
        headers,
      },
      { signal: init?.signal ?? undefined },
    );
    const bodyText = res.text();
    return new Response(bodyText, {
      status: res.status,
      headers: {
        "content-type": res.contentType || "application/json",
      },
    });
  }) as typeof globalThis.fetch;
}

export async function fetchModelsDevCatalogStrict(
  http: SpaceKernelApi["http"],
  signal?: AbortSignal,
): Promise<ModelsDevCatalogMap> {
  const client = Models.make({
    baseUrl: MODELS_DEV_BASE_URL,
    fetch: createSpaceKernelFetchAdapter(http),
  });
  const providers = await client.providers({ signal });
  const catalog = convertProviderMapToCatalog(providers);
  if (Object.keys(catalog).length === 0) {
    throw new Error("models.dev catalog response was empty");
  }
  return catalog;
}

export async function fetchModelsDevCatalog(
  http: SpaceKernelApi["http"],
  signal?: AbortSignal,
): Promise<ModelsDevCatalogMap> {
  try {
    return await fetchModelsDevCatalogStrict(http, signal);
  } catch {
    return {};
  }
}

export const BUILTIN_LOGO_PROVIDER_IDS = [
  "openai",
  "anthropic",
  "google",
  "deepseek",
  "openrouter",
  "ollama",
  "lmstudio",
] as const;

export function resolveProviderLogoId(
  providerId: string | undefined,
  modelId?: string,
  catalog?: ModelsDevCatalogMap,
): string | null {
  const raw = (providerId ?? "").trim().toLowerCase();
  const normalized = raw.replace(/^builtin-/, "");
  const aliasMap: Record<string, string> = {
    openai: "openai",
    anthropic: "anthropic",
    gemini: "google",
    google: "google",
    deepseek: "deepseek",
    openrouter: "openrouter",
    ollama: "ollama",
    "ollama-cloud": "ollama",
    lmstudio: "lmstudio",
  };
  if (normalized && aliasMap[normalized]) {
    return aliasMap[normalized]!;
  }
  if (modelId && catalog) {
    const clean = modelId.trim().toLowerCase();
    const hit =
      catalog[clean] ??
      (clean.includes("/") ? catalog[clean.slice(clean.lastIndexOf("/") + 1)] : undefined);
    if (hit?.providerId) {
      return aliasMap[hit.providerId.toLowerCase()] ?? hit.providerId.toLowerCase();
    }
  }
  return normalized || null;
}

/**
 * Strictly validates & sanitizes a remote `models.dev` SVG logo into a CSP-safe
 * `data:image/svg+xml` URI (compatible with `img-src data: blob:` and CSS `mask-image`).
 */
export function sanitizeModelsDevSvgToDataUrl(rawSvg: string): string | null {
  const trimmed = rawSvg.trim();
  if (!trimmed || trimmed.length > 65_536) return null;
  if (!/^<svg[\s>]/i.test(trimmed) || !/<\/svg>\s*$/i.test(trimmed)) {
    return null;
  }
  if (
    /<(?:script|foreignObject|iframe|object|embed|link|style)\b/i.test(trimmed) ||
    /\bon[a-z]+\s*=/i.test(trimmed) ||
    /javascript\s*:/i.test(trimmed)
  ) {
    return null;
  }
  const withXmlns = /\bxmlns=/.test(trimmed)
    ? trimmed
    : trimmed.replace(/^<svg\b/i, '<svg xmlns="http://www.w3.org/2000/svg"');
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(withXmlns)}`;
}

export async function fetchModelsDevProviderLogos(
  http: SpaceKernelApi["http"],
  providerIds: readonly string[] = BUILTIN_LOGO_PROVIDER_IDS,
  signal?: AbortSignal,
): Promise<Record<string, string>> {
  const unique = Array.from(
    new Set(providerIds.map((p) => p.trim().toLowerCase()).filter(Boolean)),
  );
  const out: Record<string, string> = {};
  await Promise.all(
    unique.map(async (id) => {
      try {
        const res = await http.fetch(
          {
            url: `${MODELS_DEV_BASE_URL}/logos/${encodeURIComponent(id)}.svg`,
            method: "GET",
            headers: { Accept: "image/svg+xml,text/plain,*/*" },
          },
          { signal },
        );
        if (!res.ok) return;
        const dataUrl = sanitizeModelsDevSvgToDataUrl(res.text());
        if (dataUrl) out[id] = dataUrl;
      } catch {
        // Offline or unreachable -> graceful monogram fallback
      }
    }),
  );
  return out;
}

export async function fetchModelsDevProviderLogosStrict(
  http: SpaceKernelApi["http"],
  providerIds: readonly string[] = BUILTIN_LOGO_PROVIDER_IDS,
  signal?: AbortSignal,
): Promise<Record<string, string>> {
  const out = await fetchModelsDevProviderLogos(http, providerIds, signal);
  if (providerIds.length > 0 && Object.keys(out).length === 0) {
    throw new Error("Failed to fetch any models.dev provider logos");
  }
  return out;
}

export function createVfsQueryPersister(
  vfs: SpaceKernelApi["vfs"],
  cacheDir: () => string,
): Persister {
  const cachePath = () => `${cacheDir()}/tanstack-query.json`;
  return {
    async persistClient(client: PersistedClient): Promise<void> {
      try {
        try {
          await vfs.mkdir(cacheDir());
        } catch {
          // Directory exists
        }
        await vfs.writeText(cachePath(), JSON.stringify(client));
      } catch {
        // Ignore non-fatal cache write errors
      }
    },
    async restoreClient(): Promise<PersistedClient | undefined> {
      try {
        const raw = await vfs.readText(cachePath());
        const parsed = JSON.parse(raw) as PersistedClient;
        if (parsed && typeof parsed.timestamp === "number" && parsed.clientState) {
          return parsed;
        }
      } catch {
        // Cache miss
      }
      return undefined;
    },
    async removeClient(): Promise<void> {
      try {
        await vfs.remove(cachePath());
      } catch {
        // Ignore missing cache file
      }
    },
  };
}

export function createAgentQueryClient(
  vfs: SpaceKernelApi["vfs"],
  cacheDir: () => string,
): { queryClient: QueryClient; restorePromise: Promise<void>; unsubscribe: () => void } {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: MODELS_DEV_TTL_MS,
        gcTime: Infinity,
        retry: 1,
        refetchOnWindowFocus: false,
      },
    },
  });
  const persister = createVfsQueryPersister(vfs, cacheDir);
  const [unsubscribe, restorePromise] = persistQueryClient({
    queryClient,
    persister,
    maxAge: Infinity,
    buster: "spacekernel-agent-v2",
    dehydrateOptions: {
      // Preserve previously cached catalog/logos on disk even if a background
      // revalidation attempt fails while offline (`status === "error"` with prior `data`).
      shouldDehydrateQuery: (query) =>
        query.state.data !== undefined && query.state.dataUpdatedAt > 0,
    },
  });
  return { queryClient, restorePromise, unsubscribe };
}
