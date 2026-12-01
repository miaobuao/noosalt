/**
 * Self-contained E2EE Agent configuration store backed directly by Space Kernel VFS
 * (`/data/config/providers.json` & `/data/config/mcp.json` in Personal Space,
 * falling back to `/var/config/` when `/data` is unavailable).
 *
 * Uses `vfs.readTips` + `vfs.mergeWrite` for deterministic multi-device merge
 * (last-writer-wins per record id by `updatedAtMs` + tombstone preservation).
 */
import {
  compareCodeUnits,
  isSpaceKernelError,
  mergeUnknownJsonFields,
  parseVersionedJson,
  serializeVersionedJson,
  type SpaceKernelApi,
  type SpaceKernelErrorCode,
} from "@spacekernel/sdk";
import { readMergedSpaceFile, writeMergedSpaceFile } from "../storage/spaceSyncedFile.ts";

export type LlmApiKind =
  | "open_ai_completions"
  | "open_ai_responses"
  | "anthropic_messages"
  | "google_generative_ai";

export interface LlmProviderProfile {
  id: string;
  name: string;
  apiKind: LlmApiKind;
  baseUrl: string;
  apiKey: string;
  defaultModel: string;
  models: string[];
  enabled: boolean;
  updatedAtMs: number;
}

export interface McpHeaderEntry {
  key: string;
  value: string;
}

export interface McpServerProfile {
  id: string;
  name: string;
  url: string;
  headers: McpHeaderEntry[];
  enabled: boolean;
  /** When true, cataloged remote MCP tools expose directly in initial loadout instead of waiting in codemode/load_tools */
  directExpose?: boolean;
  /** Local opt-in to trust this server's `annotations.readOnlyHint` metadata; defaults to false (fail-closed). */
  trustReadOnlyTools?: boolean;
  updatedAtMs: number;
}

type StoredSyncRecord<T extends { id: string; updatedAtMs: number }> =
  | (T & { removed?: false })
  | { id: string; updatedAtMs: number; removed: true };

function isLiveSyncRecord<T extends { id: string; updatedAtMs: number }>(
  item: StoredSyncRecord<T>,
): item is T & { removed?: false } {
  return item.removed !== true;
}

function stripRemovedFlag<T extends { id: string; updatedAtMs: number }>(
  item: T & { removed?: false },
): T {
  const { removed: _ignored, ...live } = item;
  return live as unknown as T;
}

export interface BuiltinProviderPreset {
  key: string;
  id: string;
  name: string;
  monogram: string;
  accent: string;
  modelsDevId: string;
  apiKind: LlmApiKind;
  baseUrl: string;
  defaultModel: string;
  models: string[];
  requiresKey: boolean;
  supportsResponsesApi?: boolean;
}

export const BUILTIN_PROVIDER_PRESETS: BuiltinProviderPreset[] = [
  {
    key: "openai",
    id: "builtin-openai",
    name: "OpenAI",
    monogram: "OA",
    accent: "#10A37F",
    modelsDevId: "openai",
    apiKind: "open_ai_completions",
    baseUrl: "https://api.openai.com/v1",
    defaultModel: "gpt-4.1",
    models: ["gpt-4.1", "gpt-4o-mini", "o4-mini"],
    requiresKey: true,
    supportsResponsesApi: true,
  },
  {
    key: "anthropic",
    id: "builtin-anthropic",
    name: "Anthropic",
    monogram: "A",
    accent: "#D97757",
    modelsDevId: "anthropic",
    apiKind: "anthropic_messages",
    baseUrl: "https://api.anthropic.com",
    defaultModel: "claude-sonnet-4-20250514",
    models: ["claude-sonnet-4-20250514", "claude-3-7-sonnet-latest"],
    requiresKey: true,
  },
  {
    key: "gemini",
    id: "builtin-gemini",
    name: "Google Gemini",
    monogram: "G",
    accent: "#4285F4",
    modelsDevId: "google",
    apiKind: "google_generative_ai",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta",
    defaultModel: "gemini-2.5-flash",
    models: ["gemini-2.5-flash", "gemini-2.5-pro"],
    requiresKey: true,
  },
  {
    key: "deepseek",
    id: "builtin-deepseek",
    name: "DeepSeek",
    monogram: "DS",
    accent: "#4D6BFE",
    modelsDevId: "deepseek",
    apiKind: "open_ai_completions",
    baseUrl: "https://api.deepseek.com/v1",
    defaultModel: "deepseek-chat",
    models: ["deepseek-chat", "deepseek-reasoner"],
    requiresKey: true,
  },
  {
    key: "openrouter",
    id: "builtin-openrouter",
    name: "OpenRouter",
    monogram: "OR",
    accent: "#7C3AED",
    modelsDevId: "openrouter",
    apiKind: "open_ai_completions",
    baseUrl: "https://openrouter.ai/api/v1",
    defaultModel: "anthropic/claude-sonnet-4",
    models: [
      "anthropic/claude-sonnet-4",
      "openai/gpt-4.1",
      "google/gemini-2.5-pro",
    ],
    requiresKey: true,
  },
  {
    key: "ollama",
    id: "builtin-ollama",
    name: "Ollama",
    monogram: "OL",
    accent: "#475569",
    modelsDevId: "ollama-cloud",
    apiKind: "open_ai_completions",
    baseUrl: "http://127.0.0.1:11434/v1",
    defaultModel: "qwen3:8b",
    models: ["qwen3:8b", "llama3.2", "qwen2.5-coder"],
    requiresKey: false,
  },
  {
    key: "lmstudio",
    id: "builtin-lmstudio",
    name: "LM Studio",
    monogram: "LM",
    accent: "#6366F1",
    modelsDevId: "lmstudio",
    apiKind: "open_ai_completions",
    baseUrl: "http://127.0.0.1:1234/v1",
    defaultModel: "local-model",
    models: ["local-model"],
    requiresKey: false,
  },
];

export type McpAuthTier = "no_key" | "optional_key" | "key_required";

interface CuratedRemoteMcpServerBase {
  key: string;
  id: string;
  name: string;
  url: string;
  category: string;
  descriptionEn: string;
  descriptionZh: string;
  docsUrl: string;
}

export type CuratedRemoteMcpServer =
  | (CuratedRemoteMcpServerBase & {
      authTier: "no_key";
    })
  | (CuratedRemoteMcpServerBase & {
      authTier: "optional_key";
      optionalNoteEn: string;
      optionalNoteZh: string;
      authHeaderName: string;
      authHeaderPrefix: string;
    })
  | (CuratedRemoteMcpServerBase & {
      authTier: "key_required";
      authHeaderName: string;
      authHeaderPrefix: string;
    });

export const CURATED_REMOTE_MCP_SERVERS: CuratedRemoteMcpServer[] = [
  // 1. No Key Required (1-click instant add & hot reload)
  {
    key: "deepwiki",
    id: "mcp-deepwiki",
    name: "DeepWiki",
    url: "https://mcp.deepwiki.com/mcp",
    authTier: "no_key",
    category: "Docs",
    descriptionEn: "Ask questions and inspect architecture docs for any public GitHub repo.",
    descriptionZh: "直接查询任意开源 GitHub 仓库的文档结构与架构问答。",
    docsUrl: "https://docs.devin.ai/work-with-devin/deepwiki-mcp",
  },
  {
    key: "cloudflare-docs",
    id: "mcp-cloudflare-docs",
    name: "Cloudflare Docs",
    url: "https://docs.mcp.cloudflare.com/mcp",
    authTier: "no_key",
    category: "Docs",
    descriptionEn: "Search live Cloudflare Workers, Pages, R2, D1, and Zero Trust docs.",
    descriptionZh: "实时检索 Cloudflare Workers、R2、D1 与网络平台官方文档。",
    docsUrl: "https://developers.cloudflare.com/agents/model-context-protocol/",
  },
  {
    key: "gitmcp",
    id: "mcp-gitmcp",
    name: "GitMCP",
    url: "https://gitmcp.io/docs",
    authTier: "no_key",
    category: "Code",
    descriptionEn: "Instant up-to-date documentation and code search for public GitHub repositories.",
    descriptionZh: "无需密钥即可检索公开 GitHub 项目的最新文档与代码片段。",
    docsUrl: "https://gitmcp.io",
  },

  // 2. Optional Key (works immediately, higher limits or private tools with key)
  {
    key: "context7",
    id: "mcp-context7",
    name: "Context7",
    url: "https://mcp.context7.com/mcp",
    authTier: "optional_key",
    category: "Docs",
    descriptionEn: "Up-to-date, version-specific documentation and examples for thousands of libraries.",
    descriptionZh: "获取最新、精确到版本的开源库官方文档与代码示例。",
    optionalNoteEn: "Public tier rate-limited; add API key for higher limits & private repos.",
    optionalNoteZh: "无密钥有速率限制；配置 Key 后可提升配额并访问私有库。",
    authHeaderName: "CONTEXT7_API_KEY",
    authHeaderPrefix: "",
    docsUrl: "https://context7.com",
  },
  {
    key: "huggingface",
    id: "mcp-huggingface",
    name: "Hugging Face",
    url: "https://huggingface.co/mcp",
    authTier: "optional_key",
    category: "AI",
    descriptionEn: "Search models, datasets, papers, and Spaces across the Hugging Face Hub.",
    descriptionZh: "检索 Hugging Face Hub 上的模型、数据集、论文与 Spaces。",
    optionalNoteEn: "Works without token for public search; add Bearer token for private Hub & Spaces.",
    optionalNoteZh: "免密钥可公开检索；配置 Bearer Token 可访问私有仓库与 Spaces。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://huggingface.co/settings/mcp",
  },
  {
    key: "tavily",
    id: "mcp-tavily",
    name: "Tavily Search",
    url: "https://mcp.tavily.com/mcp",
    authTier: "optional_key",
    category: "Search",
    descriptionEn: "Real-time AI web search, content extraction, and deep crawl tools.",
    descriptionZh: "面向 Agent 优化的实时网页检索、正文提取与深度抓取。",
    optionalNoteEn: "Limited free quota without key; add Bearer API key for full search & extract.",
    optionalNoteZh: "未配置密钥时额度受限；填写 Bearer Key 可解锁完整检索与提取。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://docs.tavily.com/documentation/mcp",
  },

  // 3. Key Required (opens editor with pre-filled Header + prefix and auto-focuses caret)
  {
    key: "github",
    id: "mcp-github",
    name: "GitHub",
    url: "https://api.githubcopilot.com/mcp/",
    authTier: "key_required",
    category: "Dev",
    descriptionEn: "Official GitHub remote MCP for issues, pull requests, code search, and Actions.",
    descriptionZh: "GitHub 官方远程 MCP，支持 Issues、PR、代码检索与 Actions。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://github.com/github/github-mcp-server",
  },
  {
    key: "linear",
    id: "mcp-linear",
    name: "Linear",
    url: "https://mcp.linear.app/mcp",
    authTier: "key_required",
    category: "PM",
    descriptionEn: "Create, triage, and query Linear issues, projects, and cycles.",
    descriptionZh: "读取、创建与流转 Linear 任务、项目与迭代周期。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://linear.app/docs/mcp",
  },
  {
    key: "notion",
    id: "mcp-notion",
    name: "Notion",
    url: "https://mcp.notion.com/mcp",
    authTier: "key_required",
    category: "Docs",
    descriptionEn: "Search, read, and update Notion pages and databases.",
    descriptionZh: "检索、阅读并更新 Notion 页面与数据库。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://developers.notion.com/docs/mcp",
  },
  {
    key: "exa",
    id: "mcp-exa",
    name: "Exa Search",
    url: "https://mcp.exa.ai/mcp",
    authTier: "key_required",
    category: "Search",
    descriptionEn: "Neural web search, code context lookup, and company research.",
    descriptionZh: "语义神经搜索、代码上下文检索与资料调研。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://docs.exa.ai/reference/exa-mcp",
  },
  {
    key: "firecrawl",
    id: "mcp-firecrawl",
    name: "Firecrawl",
    url: "https://mcp.firecrawl.dev/v2/mcp",
    authTier: "key_required",
    category: "Search",
    descriptionEn: "Scrape, map, and convert web pages to clean LLM-ready Markdown.",
    descriptionZh: "抓取网页、站点地图解析并转换为干净的 Markdown。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://docs.firecrawl.dev/mcp-server",
  },
  {
    key: "sentry",
    id: "mcp-sentry",
    name: "Sentry",
    url: "https://mcp.sentry.dev/mcp",
    authTier: "key_required",
    category: "Ops",
    descriptionEn: "Inspect Sentry errors, stack traces, releases, and root-cause analysis.",
    descriptionZh: "排查 Sentry 异常堆栈、发布版本与根因分析。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://docs.sentry.io/product/sentry-mcp/",
  },
  {
    key: "supabase",
    id: "mcp-supabase",
    name: "Supabase",
    url: "https://mcp.supabase.com/mcp",
    authTier: "key_required",
    category: "DB",
    descriptionEn: "Inspect schemas, run read-only SQL, and manage Supabase projects.",
    descriptionZh: "查看数据库结构、执行 SQL 查询与管理 Supabase 项目。",
    authHeaderName: "Authorization",
    authHeaderPrefix: "Bearer ",
    docsUrl: "https://supabase.com/docs/guides/getting-started/mcp",
  },
];

const AGENT_CONFIG_KNOWN_KEYS = new Set(["schema_version", "items"]);

interface VersionedConfigDoc<T> {
  schema_version: 1;
  items: T[];
  unknownFields?: Record<string, unknown>;
}

import { resolveHomeBase } from "./homeRoot.ts";

function configRoot(hasHomeMount: boolean, homeRoot?: string | null): string {
  return hasHomeMount ? `${resolveHomeBase(homeRoot)}/config` : "/var/config";
}

function mergeByIdLww<T extends { id: string; updatedAtMs: number }>(
  docs: Array<VersionedConfigDoc<StoredSyncRecord<T>>>,
): StoredSyncRecord<T>[] {
  const byId = new Map<string, StoredSyncRecord<T>>();
  for (const doc of docs) {
    for (const item of doc.items ?? []) {
      if (!item || typeof item.id !== "string" || !item.id.trim()) continue;
      const existing = byId.get(item.id);
      if (
        !existing ||
        item.updatedAtMs > existing.updatedAtMs ||
        (item.updatedAtMs === existing.updatedAtMs && Boolean(item.removed) && !existing.removed)
      ) {
        byId.set(item.id, item);
      }
    }
  }
  return Array.from(byId.values()).sort((a, b) => compareCodeUnits(a.id, b.id));
}

function mergeConfigDocs<T extends { id: string; updatedAtMs: number }>(
  docs: Array<VersionedConfigDoc<StoredSyncRecord<T>>>,
): VersionedConfigDoc<StoredSyncRecord<T>> {
  return {
    schema_version: 1,
    items: mergeByIdLww<T>(docs),
    unknownFields: mergeUnknownJsonFields(docs.map((d) => d.unknownFields)),
  };
}

function parseConfigDoc<T extends { id: string; updatedAtMs: number }>(
  raw: string,
): VersionedConfigDoc<StoredSyncRecord<T>> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { schema_version: 1, items: [], unknownFields: {} };
  }
  const env = parseVersionedJson(trimmed, {
    documentName: "agent config",
    knownKeys: AGENT_CONFIG_KNOWN_KEYS,
    validate: (parsed) => {
      if (!Array.isArray(parsed.items)) {
        throw new Error("Invalid agent config document: missing items array");
      }
      return parsed.items as StoredSyncRecord<T>[];
    },
  });
  return {
    schema_version: 1,
    items: env.data,
    unknownFields: env.unknownFields,
  };
}

function serializeConfigDoc<T>(doc: VersionedConfigDoc<T>): string {
  return serializeVersionedJson(
    { schema_version: 1, items: doc.items },
    doc.unknownFields,
    true,
  );
}

const configKnownTips = new Map<string, string[]>();
const configUnknownFields = new Map<string, Record<string, unknown>>();

async function loadMergedConfigItems<
  T extends { id: string; updatedAtMs: number },
>(
  vfs: SpaceKernelApi["vfs"],
  path: string,
  useTips: boolean,
): Promise<StoredSyncRecord<T>[]> {
  const res = await readMergedSpaceFile<VersionedConfigDoc<StoredSyncRecord<T>>>({
    vfs,
    path,
    useTips,
    parse: parseConfigDoc<T>,
    merge: mergeConfigDocs<T>,
    serialize: serializeConfigDoc,
  });
  if (!res.exists) {
    configKnownTips.delete(path);
    configUnknownFields.delete(path);
    return [];
  }
  configKnownTips.set(path, res.tipHexes);
  configUnknownFields.set(path, res.value.unknownFields ?? {});
  return res.value.items;
}

async function saveMergedConfigItems<
  T extends { id: string; updatedAtMs: number },
>(
  vfs: SpaceKernelApi["vfs"],
  dir: string,
  path: string,
  useTips: boolean,
  items: StoredSyncRecord<T>[],
): Promise<StoredSyncRecord<T>[]> {
  const res = await writeMergedSpaceFile<VersionedConfigDoc<StoredSyncRecord<T>>>({
    vfs,
    dir,
    path,
    useTips,
    localValue: {
      schema_version: 1,
      items,
      unknownFields: configUnknownFields.get(path) ?? {},
    },
    knownTipHexes: configKnownTips.get(path) ?? [],
    parse: parseConfigDoc<T>,
    merge: mergeConfigDocs<T>,
    serialize: serializeConfigDoc,
  });
  configKnownTips.set(path, res.tipHexes);
  configUnknownFields.set(path, res.value.unknownFields ?? {});
  return res.value.items;
}

export async function loadProviders(
  vfs: SpaceKernelApi["vfs"],
  hasHomeMount: boolean,
): Promise<LlmProviderProfile[]> {
  const dir = configRoot(hasHomeMount);
  const all = await loadMergedConfigItems<LlmProviderProfile>(
    vfs,
    `${dir}/providers.json`,
    hasHomeMount,
  );
  return all.filter(isLiveSyncRecord).map(stripRemovedFlag);
}

export async function upsertProvider(
  vfs: SpaceKernelApi["vfs"],
  hasHomeMount: boolean,
  profile: LlmProviderProfile,
): Promise<LlmProviderProfile[]> {
  const dir = configRoot(hasHomeMount);
  const path = `${dir}/providers.json`;
  const existing = await loadMergedConfigItems<LlmProviderProfile>(
    vfs,
    path,
    hasHomeMount,
  );
  const updated: StoredSyncRecord<LlmProviderProfile> = {
    ...profile,
    updatedAtMs: Math.max(Date.now(), profile.updatedAtMs || 0),
    removed: false,
  };
  const merged = mergeByIdLww<LlmProviderProfile>([
    { schema_version: 1, items: existing },
    { schema_version: 1, items: [updated] },
  ]);
  const saved = await saveMergedConfigItems(vfs, dir, path, hasHomeMount, merged);
  return saved.filter(isLiveSyncRecord).map(stripRemovedFlag);
}

export async function deleteProvider(
  vfs: SpaceKernelApi["vfs"],
  hasHomeMount: boolean,
  id: string,
): Promise<LlmProviderProfile[]> {
  const dir = configRoot(hasHomeMount);
  const path = `${dir}/providers.json`;
  const existing = await loadMergedConfigItems<LlmProviderProfile>(
    vfs,
    path,
    hasHomeMount,
  );
  const tombstone: StoredSyncRecord<LlmProviderProfile> = {
    id,
    updatedAtMs: Date.now(),
    removed: true,
  };
  const merged = mergeByIdLww<LlmProviderProfile>([
    { schema_version: 1, items: existing },
    { schema_version: 1, items: [tombstone] },
  ]);
  const saved = await saveMergedConfigItems(vfs, dir, path, hasHomeMount, merged);
  return saved.filter(isLiveSyncRecord).map(stripRemovedFlag);
}

export async function loadMcpServers(
  vfs: SpaceKernelApi["vfs"],
  hasHomeMount: boolean,
): Promise<McpServerProfile[]> {
  const dir = configRoot(hasHomeMount);
  const all = await loadMergedConfigItems<McpServerProfile>(
    vfs,
    `${dir}/mcp.json`,
    hasHomeMount,
  );
  return all.filter(isLiveSyncRecord).map(stripRemovedFlag);
}

export async function upsertMcpServer(
  vfs: SpaceKernelApi["vfs"],
  hasHomeMount: boolean,
  server: McpServerProfile,
): Promise<McpServerProfile[]> {
  const dir = configRoot(hasHomeMount);
  const path = `${dir}/mcp.json`;
  const existing = await loadMergedConfigItems<McpServerProfile>(
    vfs,
    path,
    hasHomeMount,
  );
  const cleanHeaders = server.headers
    .map((h) => ({ key: h.key.trim(), value: h.value.trim() }))
    .filter((h) => h.key.length > 0 && h.value.length > 0);
  const updated: StoredSyncRecord<McpServerProfile> = {
    ...server,
    name: server.name.trim(),
    url: server.url.trim(),
    headers: cleanHeaders,
    updatedAtMs: Math.max(Date.now(), server.updatedAtMs || 0),
    removed: false,
  };
  const merged = mergeByIdLww<McpServerProfile>([
    { schema_version: 1, items: existing },
    { schema_version: 1, items: [updated] },
  ]);
  const saved = await saveMergedConfigItems(vfs, dir, path, hasHomeMount, merged);
  return saved.filter(isLiveSyncRecord).map(stripRemovedFlag);
}

export async function deleteMcpServer(
  vfs: SpaceKernelApi["vfs"],
  hasHomeMount: boolean,
  id: string,
): Promise<McpServerProfile[]> {
  const dir = configRoot(hasHomeMount);
  const path = `${dir}/mcp.json`;
  const existing = await loadMergedConfigItems<McpServerProfile>(
    vfs,
    path,
    hasHomeMount,
  );
  const tombstone: StoredSyncRecord<McpServerProfile> = {
    id,
    updatedAtMs: Date.now(),
    removed: true,
  };
  const merged = mergeByIdLww<McpServerProfile>([
    { schema_version: 1, items: existing },
    { schema_version: 1, items: [tombstone] },
  ]);
  const saved = await saveMergedConfigItems(vfs, dir, path, hasHomeMount, merged);
  return saved.filter(isLiveSyncRecord).map(stripRemovedFlag);
}

export type ProviderProbeResult =
  | {
      ok: true;
      latencyMs: number;
      models: string[];
    }
  | {
      ok: false;
      latencyMs: number;
      error: string;
      errorCode?: SpaceKernelErrorCode;
    };

export function buildProviderAuthHeaders(
  provider: Pick<LlmProviderProfile, "apiKind" | "apiKey">,
): Record<string, string> {
  const key = provider.apiKey.trim();
  const headers: Record<string, string> = {};
  if (provider.apiKind === "anthropic_messages") {
    if (key) headers["x-api-key"] = key;
    headers["anthropic-version"] = "2023-06-01";
    headers["anthropic-dangerous-direct-browser-access"] = "true";
  } else if (provider.apiKind === "google_generative_ai") {
    if (key) headers["x-goog-api-key"] = key;
  } else {
    if (key) headers["Authorization"] = `Bearer ${key}`;
  }
  return headers;
}

export function resolveProviderUrl(
  baseUrl: string,
  relPath: string,
): string {
  const base = baseUrl.trim().replace(/\/+$/, "");
  const cleanRel = relPath.startsWith("/") ? relPath : `/${relPath}`;
  if (
    base.endsWith("/v1") &&
    (cleanRel.startsWith("/v1/") || cleanRel === "/v1")
  ) {
    return `${base}${cleanRel.slice(3)}`;
  }
  return `${base}${cleanRel}`;
}

export function parseDiscoveredModels(
  apiKind: LlmApiKind,
  rawJson: string,
): string[] {
  try {
    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    const ids: string[] = [];
    const seen = new Set<string>();
    const add = (raw: unknown) => {
      if (typeof raw !== "string") return;
      let id = raw.trim();
      if (apiKind === "google_generative_ai" && id.startsWith("models/")) {
        id = id.slice("models/".length);
      }
      if (id && !seen.has(id)) {
        seen.add(id);
        ids.push(id);
      }
    };
    if (Array.isArray(parsed.data)) {
      for (const item of parsed.data) {
        if (item && typeof item === "object") {
          add((item as Record<string, unknown>).id);
        }
      }
    }
    if (Array.isArray(parsed.models)) {
      for (const item of parsed.models) {
        if (typeof item === "string") add(item);
        else if (item && typeof item === "object") {
          const obj = item as Record<string, unknown>;
          add(obj.name ?? obj.id);
        }
      }
    }
    ids.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return ids;
  } catch {
    return [];
  }
}

export async function probeProviderModels(
  http: SpaceKernelApi["http"],
  provider: Pick<LlmProviderProfile, "apiKind" | "baseUrl" | "apiKey">,
): Promise<ProviderProbeResult> {
  const started = performance.now();
  const relPath =
    provider.apiKind === "anthropic_messages" ? "/v1/models" : "/models";
  try {
    const url = resolveProviderUrl(provider.baseUrl, relPath);
    const res = await http.fetch({
      url,
      method: "GET",
      headers: {
        Accept: "application/json",
        ...buildProviderAuthHeaders(provider),
      },
    });
    const latencyMs = Math.max(1, Math.round(performance.now() - started));
    if (!res.ok) {
      return {
        ok: false,
        latencyMs,
        error: `HTTP ${res.status}: ${res.text().slice(0, 240)}`,
      };
    }
    const models = parseDiscoveredModels(provider.apiKind, res.text());
    return { ok: true, latencyMs, models };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      error: err instanceof Error ? err.message : String(err),
      ...(isSpaceKernelError(err) ? { errorCode: err.code } : {}),
    };
  }
}
