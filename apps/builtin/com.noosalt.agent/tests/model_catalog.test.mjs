import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { Kernel } from "../src/kernel/kernel.ts";
import { TOKENS } from "../src/kernel/tokens.ts";
import {
  buildPiModel,
  getActiveModelsDevCatalog,
  lookupModelsDevEntry,
  resolveModelSpecs,
  setActiveModelsDevCatalog,
  supportsVisionInput,
} from "../src/llm/modelCatalog.ts";
import { createConfigPlugin } from "../src/plugins/core/configPlugin.ts";
import {
  MODELS_DEV_TTL_MS,
  convertProviderMapToCatalog,
  fetchModelsDevCatalog,
  fetchModelsDevCatalogStrict,
  parseModelsDevApiJson,
} from "../src/query/queryClient.ts";

afterEach(() => {
  setActiveModelsDevCatalog({});
});

test("parseModelsDevApiJson accepts arbitrary providers and parses costs, limits, reasoning, and modalities", () => {
  const raw = JSON.stringify({
    "fireworks-ai": {
      id: "fireworks-ai",
      name: "Fireworks AI",
      models: {
        "accounts/fireworks/models/kimi-k2": {
          id: "accounts/fireworks/models/kimi-k2",
          name: "Kimi K2",
          reasoning: true,
          limit: { context: 262_144, output: 32_768 },
          cost: {
            input: 0.6,
            output: 2.5,
            cache_read: 0.15,
            cache_write: 0.75,
          },
          modalities: {
            input: ["text", "image"],
            output: ["text"],
          },
        },
      },
    },
    cerebras: {
      id: "cerebras",
      name: "Cerebras",
      models: {
        "llama-3.3-70b": {
          id: "llama-3.3-70b",
          name: "Llama 3.3 70B",
          reasoning: false,
          limit: { context: 128_000, output: 8_192 },
          cost: { input: 0.85, output: 1.2 },
          modalities: { input: ["text"], output: ["text"] },
        },
      },
    },
    "acme-custom": {
      id: "acme-custom",
      name: "Acme Custom",
      models: {
        "acme-no-modalities": {
          id: "acme-no-modalities",
          name: "Acme No Modalities",
          reasoning: false,
          limit: { context: 64_000, output: 4_096 },
        },
      },
    },
  });

  const cat = parseModelsDevApiJson(raw);

  const fireworks = cat["fireworks-ai/accounts/fireworks/models/kimi-k2"];
  assert.ok(fireworks);
  assert.equal(fireworks.providerId, "fireworks-ai");
  assert.equal(fireworks.reasoning, true);
  assert.equal(fireworks.contextWindow, 262_144);
  assert.equal(fireworks.maxTokens, 32_768);
  assert.equal(fireworks.costInput, 0.6);
  assert.equal(fireworks.costOutput, 2.5);
  assert.equal(fireworks.costCacheRead, 0.15);
  assert.equal(fireworks.costCacheWrite, 0.75);
  assert.equal(fireworks.supportsImageInput, true);

  const cerebras = cat["cerebras/llama-3.3-70b"];
  assert.ok(cerebras);
  assert.equal(cerebras.costCacheRead, 0);
  assert.equal(cerebras.costCacheWrite, 0);
  assert.equal(cerebras.supportsImageInput, false);

  const acme = cat["acme-custom/acme-no-modalities"];
  assert.ok(acme);
  assert.equal(acme.supportsImageInput, undefined);

  assert.deepEqual(parseModelsDevApiJson("not valid json"), {});
  assert.deepEqual(parseModelsDevApiJson("null"), {});
  assert.deepEqual(parseModelsDevApiJson("[]"), {});
});

test("convertProviderMapToCatalog preserves canonical provider pricing over zero-cost and slash-ID entries", () => {
  const cat = convertProviderMapToCatalog({
    "github-copilot": {
      id: "github-copilot",
      name: "GitHub Copilot",
      env: [],
      npm: "",
      doc: "",
      models: {
        "gpt-4o": {
          id: "gpt-4o",
          name: "GPT-4o (Copilot)",
          description: "",
          attachment: true,
          reasoning: false,
          tool_call: true,
          release_date: "",
          last_updated: "",
          open_weights: false,
          modalities: { input: ["text", "image"], output: ["text"] },
          limit: { context: 128_000, output: 16_384 },
          cost: { input: 0, output: 0 },
        },
      },
    },
    openai: {
      id: "openai",
      name: "OpenAI",
      env: [],
      npm: "",
      doc: "",
      models: {
        "gpt-4o": {
          id: "gpt-4o",
          name: "GPT-4o",
          description: "",
          attachment: true,
          reasoning: false,
          tool_call: true,
          release_date: "",
          last_updated: "",
          open_weights: false,
          modalities: { input: ["text", "image"], output: ["text"] },
          limit: { context: 128_000, output: 16_384 },
          cost: { input: 2.5, output: 10, cache_read: 1.25 },
        },
      },
    },
    openrouter: {
      id: "openrouter",
      name: "OpenRouter",
      env: [],
      npm: "",
      doc: "",
      models: {
        "openai/gpt-4o": {
          id: "openai/gpt-4o",
          name: "GPT-4o (OpenRouter)",
          description: "",
          attachment: true,
          reasoning: false,
          tool_call: true,
          release_date: "",
          last_updated: "",
          open_weights: false,
          modalities: { input: ["text", "image"], output: ["text"] },
          limit: { context: 128_000, output: 16_384 },
          cost: { input: 3.0, output: 12.0 },
        },
      },
    },
  });

  assert.equal(cat["gpt-4o"]?.providerId, "openai");
  assert.equal(cat["gpt-4o"]?.costInput, 2.5);
  assert.equal(cat["openai/gpt-4o"]?.providerId, "openai");
  assert.equal(cat["openai/gpt-4o"]?.costInput, 2.5);
  assert.equal(cat["openrouter/openai/gpt-4o"]?.costInput, 3.0);
  assert.equal(cat["github-copilot/gpt-4o"]?.costInput, 0);
});

test("fetchModelsDevCatalog parses live response for arbitrary providers and returns {} on failure", async () => {
  const okHttp = {
    async fetch() {
      return {
        ok: true,
        status: 200,
        contentType: "application/json",
        text: () =>
          JSON.stringify({
            togetherai: {
              id: "togetherai",
              name: "Together AI",
              models: {
                "qwen/qwen3-235b": {
                  id: "qwen/qwen3-235b",
                  name: "Qwen3 235B",
                  reasoning: true,
                  limit: { context: 131_072, output: 16_384 },
                  cost: { input: 0.2, output: 0.6, cache_read: 0.05, cache_write: 0.1 },
                  modalities: { input: ["text"], output: ["text"] },
                },
              },
            },
          }),
      };
    },
  };

  const fetched = await fetchModelsDevCatalog(okHttp);
  assert.equal(fetched["togetherai/qwen/qwen3-235b"]?.costCacheWrite, 0.1);
  assert.equal(fetched["togetherai/qwen/qwen3-235b"]?.supportsImageInput, false);

  const failingHttp = {
    async fetch() {
      throw new Error("offline");
    },
  };
  assert.deepEqual(await fetchModelsDevCatalog(failingHttp), {});
});

test("resolveModelSpecs uses catalog pricing/limits/reasoning and returns zero-cost protocol defaults when uncataloged", () => {
  assert.deepEqual(getActiveModelsDevCatalog(), {});

  // Uncataloged models (even previously regex-matched names) get 0 cost & clean protocol defaults
  const uncatalogedOpenAi = resolveModelSpecs(
    { id: "openai", apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1" },
    "gpt-5",
  );
  assert.deepEqual(uncatalogedOpenAi, {
    contextWindow: 128_000,
    maxTokens: 16_384,
    reasoning: false,
    supportsAnthropicThinking: false,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  });

  for (const [provider, modelId] of [
    [{ apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1" }, "gpt-4.1"],
    [{ apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com" }, "claude-sonnet-4-5"],
    [{ apiKind: "google_generative_ai", baseUrl: "https://generativelanguage.googleapis.com/v1beta" }, "gemini-2.5-pro"],
    [{ apiKind: "open_ai_completions", baseUrl: "https://api.x.ai/v1" }, "grok-4"],
  ]) {
    assert.deepEqual(resolveModelSpecs(provider, modelId).cost, {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
    });
  }

  assert.equal(
    resolveModelSpecs(
      { apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com" },
      "custom-claude",
    ).contextWindow,
    200_000,
  );
  assert.equal(
    resolveModelSpecs(
      { apiKind: "google_generative_ai", baseUrl: "https://generativelanguage.googleapis.com/v1beta" },
      "custom-gemini",
    ).contextWindow,
    1_000_000,
  );
  assert.equal(
    resolveModelSpecs(
      { apiKind: "open_ai_completions", baseUrl: "http://127.0.0.1:11434/v1" },
      "llama3.2",
    ).contextWindow,
    32_768,
  );
  assert.equal(
    resolveModelSpecs(
      { apiKind: "open_ai_completions", baseUrl: "https://api.example.com/v1" },
      "my-thinking-model",
    ).reasoning,
    true,
  );

  // Cataloged models return exact catalog metadata including cacheWrite and builtin-* aliases
  const catalog = parseModelsDevApiJson(
    JSON.stringify({
      anthropic: {
        models: {
          "claude-sonnet-4-20250514": {
            id: "claude-sonnet-4-20250514",
            name: "Claude Sonnet 4",
            reasoning: true,
            limit: { context: 200_000, output: 64_000 },
            cost: { input: 3, output: 15, cache_read: 0.3, cache_write: 3.75 },
            modalities: { input: ["text", "image"], output: ["text"] },
          },
        },
      },
      google: {
        models: {
          "gemini-2.5-pro": {
            id: "gemini-2.5-pro",
            name: "Gemini 2.5 Pro",
            reasoning: true,
            limit: { context: 1_048_576, output: 65_536 },
            cost: { input: 1.25, output: 10, cache_read: 0.31, cache_write: 0 },
            modalities: { input: ["text", "image"], output: ["text"] },
          },
        },
      },
      "fireworks-ai": {
        models: {
          "deepseek-v3": {
            id: "deepseek-v3",
            name: "DeepSeek V3",
            reasoning: false,
            limit: { context: 131_072, output: 16_384 },
            cost: { input: 0.9, output: 0.9, cache_read: 0.45, cache_write: 0.2 },
            modalities: { input: ["text"], output: ["text"] },
          },
        },
      },
    }),
  );
  setActiveModelsDevCatalog(catalog);

  const anthSpec = resolveModelSpecs(
    { id: "builtin-anthropic", apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com" },
    "claude-sonnet-4-20250514",
  );
  assert.deepEqual(anthSpec, {
    contextWindow: 200_000,
    maxTokens: 64_000,
    reasoning: true,
    supportsAnthropicThinking: true,
    cost: { input: 3, output: 15, cacheRead: 0.3, cacheWrite: 3.75 },
  });

  assert.equal(lookupModelsDevEntry("gemini-2.5-pro", "builtin-gemini")?.name, "Gemini 2.5 Pro");

  const fwSpec = resolveModelSpecs(
    { id: "fireworks-ai", apiKind: "open_ai_completions", baseUrl: "https://api.fireworks.ai/inference/v1" },
    "deepseek-v3",
  );
  assert.deepEqual(fwSpec.cost, {
    input: 0.9,
    output: 0.9,
    cacheRead: 0.45,
    cacheWrite: 0.2,
  });
});

test("supportsVisionInput and buildPiModel honor catalog modalities.input with clean uncataloged fallbacks", () => {
  // Uncataloged fallbacks
  assert.equal(supportsVisionInput({ apiKind: "open_ai_completions" }, "gpt-4o-mini"), true);
  assert.equal(supportsVisionInput({ apiKind: "open_ai_completions" }, "deepseek-reasoner"), false);
  assert.equal(supportsVisionInput({ apiKind: "open_ai_completions" }, "text-embedding-3-large"), false);
  assert.equal(supportsVisionInput({ apiKind: "open_ai_completions" }, ""), false);

  // Catalog overrides fallback cleanly
  const catalog = parseModelsDevApiJson(
    JSON.stringify({
      openai: {
        models: {
          "gpt-4o-mini": {
            id: "gpt-4o-mini",
            name: "GPT-4o mini (Text Only Override)",
            reasoning: false,
            limit: { context: 128_000, output: 16_384 },
            cost: { input: 0.15, output: 0.6, cache_read: 0.075, cache_write: 0 },
            modalities: { input: ["text"], output: ["text"] },
          },
        },
      },
      deepseek: {
        models: {
          "deepseek-reasoner": {
            id: "deepseek-reasoner",
            name: "DeepSeek Reasoner Multimodal",
            reasoning: true,
            limit: { context: 128_000, output: 32_768 },
            cost: { input: 0.55, output: 2.19, cache_read: 0.14, cache_write: 0.22 },
            modalities: { input: ["text", "image"], output: ["text"] },
          },
        },
      },
    }),
  );
  setActiveModelsDevCatalog(catalog);

  assert.equal(
    supportsVisionInput({ id: "openai", apiKind: "open_ai_completions" }, "gpt-4o-mini"),
    false,
  );
  assert.equal(
    supportsVisionInput({ id: "deepseek", apiKind: "open_ai_completions" }, "deepseek-reasoner"),
    true,
  );

  const piModel = buildPiModel(
    { id: "deepseek", apiKind: "open_ai_completions", baseUrl: "https://api.deepseek.com/v1" },
    "deepseek-reasoner",
  );
  assert.equal(piModel.name, "DeepSeek Reasoner Multimodal");
  assert.deepEqual(piModel.input, ["text", "image"]);
  assert.equal(piModel.contextWindow, 128_000);
  assert.equal(piModel.maxTokens, 32_768);
  assert.equal(piModel.reasoning, true);
  assert.deepEqual(piModel.cost, {
    input: 0.55,
    output: 2.19,
    cacheRead: 0.14,
    cacheWrite: 0.22,
  });
});

test("stale-while-revalidate: >24h expired VFS cache is never deleted on offline failure and recovers when online", async () => {
  const files = new Map();
  const removedPaths = [];
  const writeWaiters = [];

  const vfs = {
    async mkdir() {},
    async readText(path) {
      if (!files.has(path)) throw new Error(`ENOENT: ${path}`);
      return files.get(path);
    },
    async writeText(path, content) {
      files.set(path, content);
      while (writeWaiters.length > 0) writeWaiters.shift()();
    },
    async remove(path) {
      removedPaths.push(path);
      files.delete(path);
    },
  };

  const waitForNextCacheWrite = () =>
    new Promise((resolve) => {
      writeWaiters.push(resolve);
      setTimeout(resolve, 25);
    });

  let online = true;
  let priceInput = 2.0;
  let fetchCount = 0;

  const http = {
    async fetch(req) {
      fetchCount += 1;
      if (!online) {
        throw new Error("Network offline");
      }
      if (req.url.endsWith("/api.json")) {
        return {
          ok: true,
          status: 200,
          contentType: "application/json",
          text: () =>
            JSON.stringify({
              openai: {
                id: "openai",
                name: "OpenAI",
                models: {
                  "gpt-4.1": {
                    id: "gpt-4.1",
                    name: "GPT-4.1",
                    reasoning: false,
                    limit: { context: 1_047_576, output: 32_768 },
                    cost: {
                      input: priceInput,
                      output: 8.0,
                      cache_read: 0.5,
                      cache_write: 0.25,
                    },
                    modalities: { input: ["text", "image"], output: ["text"] },
                  },
                },
              },
            }),
        };
      }
      if (req.url.endsWith("/logos/openai.svg")) {
        return {
          ok: true,
          status: 200,
          contentType: "image/svg+xml",
          text: () => '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>',
        };
      }
      return { ok: false, status: 404, contentType: "text/plain", text: () => "" };
    },
  };

  // 1) Seed initial cache online via ConfigPlugin
  const k1 = new Kernel();
  await k1.use(createConfigPlugin({ vfs, http }));
  const writePromise1 = waitForNextCacheWrite();
  await k1.require(TOKENS.config).refreshCatalogAndLogos(false);
  await writePromise1;
  await k1.dispose();

  const cachePath = "/var/.cache/tanstack-query.json";
  assert.ok(files.has(cachePath), "initial cache should be written to VFS");

  // Strict fetcher rejects when offline instead of returning {}
  online = false;
  await assert.rejects(() => fetchModelsDevCatalogStrict(http), /Transport|Network offline/);

  // Backdate persisted snapshot + query dataUpdatedAt by 48 hours (> MODELS_DEV_TTL_MS)
  const persisted = JSON.parse(files.get(cachePath));
  const oldTs = Date.now() - Math.max(MODELS_DEV_TTL_MS * 2, 48 * 60 * 60 * 1000);
  persisted.timestamp = oldTs;
  for (const q of persisted.clientState.queries) {
    q.state.dataUpdatedAt = oldTs;
  }
  files.set(cachePath, JSON.stringify(persisted));

  // 2) Restart while OFFLINE with 48h-expired cache: must preserve old cache & NOT delete file
  setActiveModelsDevCatalog({});
  fetchCount = 0;
  const k2 = new Kernel();
  await k2.use(createConfigPlugin({ vfs, http }));
  const cfg2 = k2.require(TOKENS.config);

  await cfg2.refreshCatalogAndLogos(false);
  assert.ok(fetchCount >= 1, "expired cache should trigger background revalidation attempt");
  assert.equal(removedPaths.length, 0, "expired cache file must NOT be deleted on offline failure");
  assert.ok(files.has(cachePath), "VFS cache file must still exist");
  assert.equal(cfg2.getCatalog()["openai/gpt-4.1"]?.costInput, 2.0);
  assert.equal(
    resolveModelSpecs(
      { id: "builtin-openai", apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1" },
      "gpt-4.1",
    ).cost.input,
    2.0,
  );
  assert.ok(cfg2.getProviderLogos().openai?.startsWith("data:image/svg+xml"));

  // Explicit force refresh while offline also preserves cached pricing and logos
  await cfg2.refreshCatalogAndLogos(true);
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(removedPaths.length, 0);
  assert.equal(cfg2.getCatalog()["openai/gpt-4.1"]?.costInput, 2.0);
  assert.ok(cfg2.getProviderLogos().openai?.startsWith("data:image/svg+xml"));

  // Persisted JSON on VFS still holds the cached catalog entry (not wiped by error save)
  const afterOfflineJson = JSON.parse(files.get(cachePath));
  const persistedCatalogQuery = afterOfflineJson.clientState.queries.find(
    (q) => Array.isArray(q.queryKey) && q.queryKey[1] === "catalog",
  );
  assert.equal(persistedCatalogQuery?.state?.data?.["openai/gpt-4.1"]?.costInput, 2.0);

  // 3) Bring network back online with updated price -> updates catalog and VFS persistence
  online = true;
  priceInput = 1.5;
  const writePromise3 = waitForNextCacheWrite();
  await cfg2.refreshCatalogAndLogos(false);
  await writePromise3;
  assert.equal(cfg2.getCatalog()["openai/gpt-4.1"]?.costInput, 1.5);
  assert.equal(
    resolveModelSpecs(
      { id: "builtin-openai", apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1" },
      "gpt-4.1",
    ).cost.input,
    1.5,
  );
  await k2.dispose();

  // 4) Third restart offline (even across restarts after prior error/recovery) still keeps 1.5
  online = false;
  setActiveModelsDevCatalog({});
  const k3 = new Kernel();
  await k3.use(createConfigPlugin({ vfs, http }));
  await k3.require(TOKENS.config).refreshCatalogAndLogos(true);
  assert.equal(k3.require(TOKENS.config).getCatalog()["openai/gpt-4.1"]?.costInput, 1.5);
  assert.equal(removedPaths.length, 0);
  await k3.dispose();
});
