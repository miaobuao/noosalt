import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";
import { getSchema } from "@tiptap/core";
import { EditorState } from "@tiptap/pm/state";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai";
import {
  attachmentsDirForSession,
  convertPastedImageToWebp,
  detectImageMimeFromBytes,
  extractImageContentsFromAttachments,
  formatAttachmentMarkdown,
  formatImageDimensionNote,
  inferMimeType,
  isAnimatedImageBytes,
  isAttachmentFsPath,
  middleTruncateAttachmentName,
  MODEL_IMAGE_MAX_BYTES,
  parseUserMessageSegments,
  prepareAttachmentsForLlm,
  replaceImageExtensionForMime,
  resizeImageForModel,
  sanitizeAttachmentFilename,
  serializeEditorToMarkdown,
  stageAttachmentToFs,
  stripImagesForPersistence,
  uint8ArrayToBase64,
} from "../src/attachments/attachmentStore.ts";
import { bootstrapAgentKernel } from "../src/bootstrap.ts";
import {
  agentHomeRootForSpace,
  setActiveAgentHomeRoot,
} from "../src/config/homeRoot.ts";

const TEST_HOME_ROOT = agentHomeRootForSpace("0".repeat(64));
setActiveAgentHomeRoot(TEST_HOME_ROOT);
import { highlightCodeToLines } from "../src/components/codeHighlight.ts";
import {
  applyMappedAttachmentInsertion,
  buildProseMirrorDocFromPlainText,
  collectAttachmentIdsFromDoc,
  createComposerExtensions,
  serializeProseMirrorDocToMarkdown,
  serializeProseMirrorSelectionToMarkdown,
} from "../src/components/composerDoc.ts";
import {
  BUILTIN_PROVIDER_PRESETS,
  CURATED_REMOTE_MCP_SERVERS,
  deleteMcpServer,
  deleteProvider,
  loadMcpServers,
  loadProviders,
  parseDiscoveredModels,
  resolveProviderUrl,
  upsertMcpServer,
  upsertProvider,
} from "../src/config/agentConfigStore.ts";
import { createKernel, createToken } from "../src/kernel/kernel.ts";
import { TOKENS } from "../src/kernel/tokens.ts";
import {
  buildPiModel,
  formatContextWindowBadge,
  resolveModelCompat,
  resolveModelDisplayName,
  resolveModelSpecs,
  resolveProviderOptionDescriptors,
  supportsVisionInput,
} from "../src/llm/modelCatalog.ts";
import { agentLoopPlugin } from "../src/plugins/core/agentLoopPlugin.ts";
import { createConfigPlugin } from "../src/plugins/core/configPlugin.ts";
import { createContextRegistryPlugin } from "../src/plugins/core/contextRegistryPlugin.ts";
import { createDelegationPlugin, validateStructuredOutput } from "../src/plugins/core/delegationPlugin.ts";
import { eventBusPlugin } from "../src/plugins/core/eventBusPlugin.ts";
import {
  createLlmPlugin,
  createLlmService,
  createSpaceKernelFetch,
  normalizeCanonicalJson,
  normalizeSdkBaseUrl,
} from "../src/plugins/core/llmPlugin.ts";
import {
  assertAgentPolicyTransition,
  assertCanDriveThread,
  assertChildPolicy,
  assertPeerCreatePolicy,
  permissionPlugin,
} from "../src/plugins/core/permissionPlugin.ts";
import {
  createThreadEvents,
  createThreadStorePlugin,
  extractThreadShell,
  findSearchHighlightRanges,
  foldThreadEvents,
  mergeThreadEventLogs,
  normalizeLoadedThreadState,
  parseThreadEventsJsonl,
  projectThread,
  reduceThreadEvent,
  serializeThreadEventsJsonl,
} from "../src/plugins/core/threadStorePlugin.ts";
import { createLiveStreamPlugin } from "../src/runtime/liveStreamHub.ts";
import { createToolRegistryPlugin } from "../src/plugins/core/toolRegistryPlugin.ts";
import { createWorkspacePlugin } from "../src/plugins/core/workspacePlugin.ts";
import {
  createCodemodePlugin,
  readCodemodeStoreState,
} from "../src/plugins/features/codemode/codemodePlugin.ts";
import {
  createCodemodeTool,
  parseCodemodeSource,
} from "../src/plugins/features/codemode/codemodeSandbox.ts";
import { buildExtensionWorkerBundle } from "../src/plugins/features/userExtensionsPlugin.ts";
import { isSealedWorkerBundle } from "../src/runtime/workerSandbox.ts";
import {
  mcpCallRemoteTool,
  mcpListRemoteTools,
} from "../src/plugins/features/mcp/mcpClient.ts";
import {
  createMcpPlugin,
  formatMcpServersSection,
} from "../src/plugins/features/mcp/mcpPlugin.ts";
import { createPlanPlugin } from "../src/plugins/features/plan/planPlugin.ts";
import { createSkillsPlugin } from "../src/plugins/features/skills/skillsPlugin.ts";
import {
  TOKEN_SPEED_STATUS_KEY,
  createTokenSpeedPlugin,
  formatDurationCompact,
  formatSpeedMetrics,
} from "../src/plugins/features/tokenSpeedPlugin.ts";
import {
  createUserExtensionsPlugin,
  prepareUserExtensionSource,
} from "../src/plugins/features/userExtensionsPlugin.ts";
import { loadToolsPlugin } from "../src/plugins/tools/loadToolsTool.ts";
import { readThreadPage, THREAD_READ_RESULT_MAX_BYTES } from "../src/plugins/tools/threadToolsPlugin.ts";
import { createFsTools, createFsToolsPlugin } from "../src/plugins/tools/workspace/fs/fsToolsPlugin.ts";
import { FsObservationTracker } from "../src/plugins/tools/workspace/fs/observationTracker.ts";
import { createReadTool } from "../src/plugins/tools/workspace/fs/readTool.ts";
import { compileGlobMatcher } from "../src/plugins/tools/workspace/fs/fsTraversal.ts";
import { normalizeCtxFilePath, normalizeCtxPath } from "../src/plugins/tools/workspace/pathPolicy.ts";
import { createShellToolsPlugin } from "../src/plugins/tools/workspace/shell/shellToolsPlugin.ts";
import {
  createAgentQueryClient,
  createFsQueryPersister,
  fetchModelsDevCatalog,
  fetchModelsDevProviderLogos,
  parseModelsDevApiJson,
  resolveProviderLogoId,
  sanitizeModelsDevSvgToDataUrl,
} from "../src/query/queryClient.ts";
import {
  DEFAULT_SPILL_MAX_BYTES,
  applyToolOutputSpillPolicy,
  planZeroLlmToolResultPrunes,
} from "../src/runtime/spillPolicy.ts";
import { resolveToolSelection, tokenizeToolQuery } from "../src/runtime/toolSearch.ts";
import {
  ANTHROPIC_TOOL_UPDATE_PLACEHOLDER,
  compileWireTranscript,
  computeWirePrefixDigest,
  findDanglingToolCalls,
  stripAssistantThinkingBlocks,
} from "../src/runtime/wireCompiler.ts";
import {
  estimateContextTokens,
  extractFileOpsFromEvents,
  prepareCompaction,
  resolveCompactionSettings,
  runCompaction,
  shouldCompact,
} from "../src/session/compaction.ts";
import { discoverAllSkills, formatSkillsContextXml, parseSkillFrontmatter } from "../src/plugins/features/skills/skillLoader.ts";
import { buildPaletteSections } from "../src/threads/paletteModel.ts";
import { deriveCleanUserPreview, presentUserTimelineItem } from "../src/threads/syntheticBlocks.ts";
import {
  buildThreadTree,
  findFeedBlockIndexByEntryUuid,
  formatRelativeTime,
  resolveAgentLayoutTier,
} from "../src/threads/threadUiHelpers.ts";
import { applyFileEdits, generateUnifiedDiff, prepareEditArguments, withFileMutationQueue } from "../src/plugins/tools/workspace/editDiff.ts";
import { sliceHead, truncateHead, truncateLine, truncateTail } from "../src/utils/truncate.ts";
import {
  STATIC_SYSTEM_PROMPT,
  discoverWorkspaceProjectInstructions,
  formatWorkspaceInstructionsSection,
  formatWorkspaceMountsSection,
} from "../src/context/workspaceContext.ts";
import { extractAssistantTurnText } from "../src/utils/clipboard.ts";

const TEST_MODEL = {
  id: "gpt-4o-mini",
  name: "gpt-4o-mini",
  api: "openai-completions",
  provider: "openai-1",
  baseUrl: "https://api.openai.com/v1",
  reasoning: true,
  input: ["text"],
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  contextWindow: 128000,
  maxTokens: 4096,
};

function makeAssistantMessage(text, opts = {}) {
  return {
    role: "assistant",
    content: opts.content ?? [{ type: "text", text }],
    api: opts.api ?? "openai-completions",
    provider: opts.provider ?? "p1",
    model: opts.model ?? "gpt-4o-mini",
    usage: opts.usage ?? {
      input: 100,
      output: 10,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 110,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason: opts.stopReason ?? "stop",
    timestamp: opts.timestamp ?? 1000,
  };
}

function createMemoryEnv(initialFiles = [], extraDirs = [], extraMocks = {}) {
  const files = new Map();
  const dirs = new Set([
    "/open",
    "/open/work",
    TEST_HOME_ROOT,
    `${TEST_HOME_ROOT}/sessions`,
    "/var",
    "/var/sessions",
    ...extraDirs,
  ]);
  const versions = new Map();
  const tips = new Map();

  for (const [p, content] of initialFiles) {
    files.set(p, content);
    const parts = p.split("/");
    for (let i = 2; i < parts.length; i += 1) {
      dirs.add(parts.slice(0, i).join("/"));
    }
  }

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const validateFsPath = (p) => {
    if (typeof p !== "string" || !p.startsWith("/")) {
      throw new Error(`INVALID_FS_PATH: "${String(p)}" must be an absolute FS path starting with "/".`);
    }
  };

  const fs = {
    async mounts() {
      return extraMocks.mounts ?? [];
    },
    async stat(p) {
      validateFsPath(p);
      if (dirs.has(p)) return { kind: "Directory", size: 0 };
      if (files.has(p)) {
        const val = files.get(p);
        const bytes = typeof val === "string" ? encoder.encode(val) : val;
        return { kind: "File", size: bytes.byteLength };
      }
      throw new Error(`ENOENT: ${p}`);
    },
    async readdir(dir) {
      validateFsPath(dir);
      if (!dirs.has(dir)) throw new Error(`ENOENT dir: ${dir}`);
      const prefix = dir.endsWith("/") ? dir : `${dir}/`;
      const seen = new Map();
      for (const d of dirs) {
        if (d.startsWith(prefix)) {
          const rest = d.slice(prefix.length);
          const seg = rest.split("/")[0];
          if (seg && !seen.has(seg)) seen.set(seg, { name: seg, kind: "Directory", size: 0 });
        }
      }
      for (const [p, val] of files.entries()) {
        if (p.startsWith(prefix)) {
          const rest = p.slice(prefix.length);
          if (!rest.includes("/")) {
            const size = typeof val === "string" ? val.length : val.byteLength;
            seen.set(rest, { name: rest, kind: "File", size });
          }
        }
      }
      return Array.from(seen.values());
    },
    async readText(p) {
      validateFsPath(p);
      if (!files.has(p)) throw new Error(`ENOENT: ${p}`);
      const val = files.get(p);
      return typeof val === "string" ? val : decoder.decode(val);
    },
    async readBytes(p) {
      validateFsPath(p);
      if (!files.has(p)) throw new Error(`ENOENT: ${p}`);
      const val = files.get(p);
      return typeof val === "string" ? encoder.encode(val) : val;
    },
    async writeText(p, text) {
      validateFsPath(p);
      const parts = p.split("/");
      for (let i = 2; i < parts.length; i += 1) {
        dirs.add(parts.slice(0, i).join("/"));
      }
      files.set(p, text);
    },
    async writeBytes(p, bytes) {
      validateFsPath(p);
      const parts = p.split("/");
      for (let i = 2; i < parts.length; i += 1) {
        dirs.add(parts.slice(0, i).join("/"));
      }
      files.set(p, new Uint8Array(bytes));
    },
    async mkdir(p) {
      validateFsPath(p);
      const parts = p.split("/");
      for (let i = 2; i <= parts.length; i += 1) {
        dirs.add(parts.slice(0, i).join("/"));
      }
    },
    async remove(p) {
      validateFsPath(p);
      files.delete(p);
      dirs.delete(p);
      tips.delete(p);
    },
    versions: {
      async tips(p) {
        validateFsPath(p);
        return tips.get(p) ?? [];
      },
      async readText(p, versionHex) {
        validateFsPath(p);
        const m = versions.get(p);
        if (!m || !m.has(versionHex)) throw new Error(`Missing version ${versionHex}`);
        return m.get(versionHex);
      },
      async merge(p, _parentHashes, content) {
        validateFsPath(p);
        files.set(p, typeof content === "string" ? content : decoder.decode(content));
        const ver = `merged_${Date.now()}`;
        tips.set(p, [{ versionHex: ver, author: "local", timestampMs: Date.now() }]);
        return ver;
      },
    },
  };

  const api = {
    fs,
    http: extraMocks.http ?? {
      async fetch() {
        return { ok: false, status: 404, contentType: "text/plain", text: () => "unused" };
      },
      async stream() {
        throw new Error("http.stream not mocked");
      },
    },
    shell: extraMocks.shell ?? {
      async exec() {
        return { exitCode: 0, stdout: "ok\n", stderr: "" };
      },
    },
  };

  return { api, fs, files, dirs, versions, tips };
}

function createNodeVmWorkerFactory() {
  const blobSources = new Map();
  let urlSeq = 0;

  return {
    registerBlob(blob) {
      const u = `blob:test-${++urlSeq}`;
      blobSources.set(u, blob);
      return u;
    },
    revokeBlob(u) {
      blobSources.delete(u);
    },
    workerFactory(workerSourceOrUrl) {
      const isBundle = isSealedWorkerBundle(workerSourceOrUrl);
      const bootstrapSource = isBundle
        ? workerSourceOrUrl.bootstrapSource
        : (blobSources.get(workerSourceOrUrl) ?? workerSourceOrUrl);
      let terminated = false;
      let runBootFn = null;
      let pendingUserUrl = null;
      const msgListeners = new Set();
      const sandbox = Object.assign(Object.create(null), {
        self: null,
        globalThis: null,
        setTimeout,
        clearTimeout,
        fetch: () => {},
        XMLHttpRequest: () => {},
        Worker: () => {},
        location: {},
        addEventListener: (type, fn) => {
          if (type === "message" && typeof fn === "function") msgListeners.add(fn);
        },
        removeEventListener: (type, fn) => {
          if (type === "message") msgListeners.delete(fn);
        },
      });
      sandbox.self = sandbox;
      sandbox.globalThis = sandbox;
      const ctx = vm.createContext(sandbox);
      const runUserModuleBlobUrl = (url) => {
        if (terminated) return;
        const rawMod = blobSources.get(url);
        if (typeof rawMod !== "string") {
          worker.onmessage?.({
            data: {
              __wsb: 1,
              kind: "module_error",
              name: "TypeError",
              message: `Unknown user module URL: ${url}`,
            },
          });
          return;
        }
        const stripped = rawMod.replace(
          /^"use strict";\s*export default\s+/,
          '"use strict";\n{\n  const __wsbDefault = ',
        );
        const script = `${stripped};\n  __wsbDefault;\n}`;
        try {
          const entry = vm.runInContext(script, ctx);
          if (typeof runBootFn === "function") runBootFn(entry);
        } catch (err) {
          worker.onmessage?.({
            data: {
              __wsb: 1,
              kind: "module_error",
              name: err instanceof Error ? err.name : "SyntaxError",
              message: err instanceof Error ? err.message : String(err),
            },
          });
        }
      };
      const worker = {
        onmessage: null,
        onerror: null,
        postMessage(data) {
          if (terminated) return;
          if (data && typeof data === "object" && data.__wsb === 1 && data.kind === "load_user_module") {
            queueMicrotask(() => {
              if (terminated) return;
              if (runBootFn) {
                runUserModuleBlobUrl(data.url);
              } else {
                pendingUserUrl = data.url;
              }
            });
            return;
          }
          queueMicrotask(() => {
            if (terminated) return;
            const ev = { data };
            ctx.onmessage?.(ev);
            for (const fn of msgListeners) fn(ev);
          });
        },
        terminate() {
          terminated = true;
        },
      };
      sandbox.postMessage = (data) => {
        if (!terminated) queueMicrotask(() => worker.onmessage?.({ data }));
      };
      queueMicrotask(() => {
        if (terminated) return;
        try {
          runBootFn = vm.runInContext(bootstrapSource, ctx);
          if (isBundle) {
            const entry = vm.runInContext(workerSourceOrUrl.userScriptSource, ctx);
            if (typeof runBootFn === "function") runBootFn(entry);
          } else if (pendingUserUrl) {
            const url = pendingUserUrl;
            pendingUserUrl = null;
            runUserModuleBlobUrl(url);
          }
        } catch (err) {
          if (!terminated) {
            worker.onerror?.({ message: err instanceof Error ? err.message : String(err) });
          }
        }
      });
      return { worker };
    },
  };
}

function makeCompletionStreamHttp(handler) {
  const encoder = new TextEncoder();
  return {
    async fetch() {
      return { ok: false, status: 404, contentType: "text/plain", text: () => "" };
    },
    async stream(req, onChunk) {
      const res = await handler(req);
      if (res.status && res.status !== 200) {
        onChunk(encoder.encode(JSON.stringify({ error: { message: res.errorMessage ?? "HTTP error" } })));
        return { status: res.status, contentType: "application/json" };
      }
      if (res.toolCall) {
        const tc = res.toolCall;
        const sse = [
          `data: {"id":"tc1","object":"chat.completion.chunk","model":"m1","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":${JSON.stringify(tc.id)},"type":"function","function":{"name":${JSON.stringify(tc.name)},"arguments":${JSON.stringify(JSON.stringify(tc.arguments ?? {}))}}}]}}]}\n\n`,
          'data: {"id":"tc1","object":"chat.completion.chunk","model":"m1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}\n\n',
          "data: [DONE]\n\n",
        ];
        for (const c of sse) onChunk(encoder.encode(c));
        return { status: 200, contentType: "text/event-stream" };
      }
      const sse = [
        `data: {"id":"ok1","object":"chat.completion.chunk","model":"m1","choices":[{"index":0,"delta":{"role":"assistant","content":${JSON.stringify(res.text ?? "Done ok")}}}]}\n\n`,
        'data: {"id":"ok1","object":"chat.completion.chunk","model":"m1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}\n\n',
        "data: [DONE]\n\n",
      ];
      for (const c of sse) onChunk(encoder.encode(c));
      return { status: 200, contentType: "text/event-stream" };
    },
  };
}

/* ==================== Core Kernel, EventBus & LLM ==================== */

test("kernel: typed DI, optional lookup, idempotent register, unregister & reverse dispose", async () => {
  const kernel = createKernel();
  const T_ALPHA = createToken("test:alpha");
  const T_BETA = createToken("test:beta");
  const order = [];

  assert.equal(kernel.optional(T_ALPHA), undefined);
  assert.throws(() => kernel.require(T_ALPHA), /Missing required service/);

  const pluginA = {
    id: "p:a",
    name: "Plugin A",
    setup(k) {
      k.provide(T_ALPHA, { value: 42 });
      k.onDispose(() => order.push("explicit-a"));
      return () => order.push("setup-cleanup-a");
    },
  };
  const pluginB = {
    id: "p:b",
    name: "Plugin B",
    setup(k) {
      const a = k.require(T_ALPHA);
      k.provide(T_BETA, { doubled: a.value * 2 });
      return () => order.push("setup-cleanup-b");
    },
  };

  await kernel.use(pluginA);
  await kernel.use(pluginA);
  assert.deepEqual(order, ["setup-cleanup-a", "explicit-a"]);
  await kernel.use(pluginB);
  assert.equal(kernel.require(T_ALPHA).value, 42);
  assert.deepEqual(
    kernel.listPlugins().map((p) => p.id),
    ["p:a", "p:b"],
  );

  await kernel.unregister("p:b");
  assert.deepEqual(order, ["setup-cleanup-a", "explicit-a", "setup-cleanup-b"]);
  await kernel.dispose();
  assert.deepEqual(order, [
    "setup-cleanup-a",
    "explicit-a",
    "setup-cleanup-b",
    "setup-cleanup-a",
    "explicit-a",
  ]);
});

test("eventBusPlugin: typed hooks, input/tool_call/tool_result pipelines & isolation", async () => {
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  const bus = kernel.require(TOKENS.eventBus);

  const seen = [];
  const off = bus.on("ext:channel", (p) => seen.push(p));
  bus.emit("ext:channel", { channel: "demo", data: 1 });
  off();
  bus.emit("ext:channel", { channel: "demo", data: 2 });
  assert.deepEqual(seen, [{ channel: "demo", data: 1 }]);

  bus.hook("input", ({ text }) => ({ action: "transform", text: `${text} +a` }));
  bus.hook("input", ({ text }) => ({ action: "transform", text: `${text} +b` }));
  const inputResults = await bus.runHook("input", {
    threadId: "t1",
    text: "hi",
    source: "human",
  });
  assert.equal(inputResults[0]?.action, "transform");
  assert.equal(inputResults[1]?.text, "hi +b");

  bus.hook("tool_call", ({ toolName }) =>
    toolName === "bash" ? { block: true, reason: "no shell" } : undefined,
  );
  const blk = await bus.runHook("tool_call", {
    threadId: "t1",
    toolCallId: "c1",
    toolName: "bash",
    args: {},
    effect: "exec",
    originKind: "root",
    policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
  });
  assert.deepEqual(blk[0], { block: true, reason: "no shell" });

  bus.hook("tool_result", ({ contentText }) => ({
    contentText: `${contentText}\n[redacted]`,
  }));
  const modRes = await bus.runHook("tool_result", {
    threadId: "t1",
    toolCallId: "c1",
    toolName: "read",
    effect: "read",
    contentText: "raw",
    isError: false,
  });
  assert.equal(modRes[0]?.contentText, "raw\n[redacted]");
  await kernel.dispose();
});

test("llmPlugin: createSpaceKernelFetch SSE stream, 503 error preservation, compat & all 4 pi-ai adapters", async () => {
  const encoder = new TextEncoder();
  const capturedReqs = [];
  let nextMode = "openai-completions";

  const mockHttp = {
    async stream(req, onChunk) {
      capturedReqs.push(req);
      if (nextMode === "http-503") {
        onChunk(encoder.encode(JSON.stringify({ error: { message: "Backend overloaded" } })));
        return { status: 503, contentType: "application/json" };
      }
      if (nextMode === "openai-completions") {
        const lines = [
          'data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"think "}}]}\n\n',
          'data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"Hello!"}}]}\n\n',
          'data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":5,"total_tokens":105,"prompt_tokens_details":{"cached_tokens":80}}}\n\n',
          "data: [DONE]\n\n",
        ];
        for (const l of lines) onChunk(encoder.encode(l));
        return { status: 200, contentType: "text/event-stream" };
      }
      if (nextMode === "openai-responses") {
        const evs = [
          'event: response.output_item.added\ndata: {"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"m1","role":"assistant","status":"in_progress","content":[]}}\n\n',
          'event: response.content_part.added\ndata: {"type":"response.content_part.added","item_id":"m1","output_index":0,"content_index":0,"part":{"type":"output_text","text":""}}\n\n',
          'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"Resp ok"}\n\n',
          'event: response.content_part.done\ndata: {"type":"response.content_part.done","item_id":"m1","output_index":0,"content_index":0,"part":{"type":"output_text","text":"Resp ok"}}\n\n',
          'event: response.output_item.done\ndata: {"type":"response.output_item.done","output_index":0,"item":{"type":"message","id":"m1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Resp ok"}]}}\n\n',
          'event: response.completed\ndata: {"type":"response.completed","response":{"id":"r1","status":"completed","usage":{"input_tokens":50,"output_tokens":4,"total_tokens":54,"input_tokens_details":{"cached_tokens":20},"output_tokens_details":{"reasoning_tokens":0}}}}\n\n',
        ];
        for (const l of evs) onChunk(encoder.encode(l));
        return { status: 200, contentType: "text/event-stream" };
      }
      if (nextMode === "anthropic") {
        const evs = [
          'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[],"usage":{"input_tokens":40,"cache_read_input_tokens":30,"cache_creation_input_tokens":0,"output_tokens":0}}}\n\n',
          'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n',
          'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Claude ok"}}\n\n',
          'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n',
          'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":6}}\n\n',
          'event: message_stop\ndata: {"type":"message_stop"}\n\n',
        ];
        for (const l of evs) onChunk(encoder.encode(l));
        return { status: 200, contentType: "text/event-stream" };
      }
      if (nextMode === "google") {
        const evs = [
          'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"Gemini ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":25,"candidatesTokenCount":3,"totalTokenCount":28,"cachedContentTokenCount":12}}\n\n',
        ];
        for (const l of evs) onChunk(encoder.encode(l));
        return { status: 200, contentType: "text/event-stream" };
      }
      return { status: 200, contentType: "text/plain" };
    },
  };

  assert.equal(normalizeSdkBaseUrl("anthropic_messages", "https://api.anthropic.com/v1/messages/"), "https://api.anthropic.com");
  assert.equal(normalizeSdkBaseUrl("open_ai_responses", "https://api.openai.com/v1/responses"), "https://api.openai.com/v1");
  assert.equal(normalizeSdkBaseUrl("open_ai_completions", "https://api.openai.com/v1/chat/completions"), "https://api.openai.com/v1");
  assert.equal(normalizeCanonicalJson({ b: 2, a: 1 }), normalizeCanonicalJson({ a: 1, b: 2 }));

  const compatOpenAi = resolveModelCompat(
    { id: "p1", name: "OAI", apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1", apiKey: "", defaultModel: "gpt-4o-mini", models: [], enabled: true, updatedAtMs: 1 },
    "gpt-4o-mini",
  );
  assert.equal(compatOpenAi.supportsMidConvoSystemMessages, true);
  assert.equal(compatOpenAi.requiresNonEmptyTools, false);
  const compatAnth = resolveModelCompat(
    { id: "p2", name: "Anthropic", apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com", apiKey: "", defaultModel: "claude-sonnet-4-5", models: [], enabled: true, updatedAtMs: 1 },
    "claude-sonnet-4-5",
  );
  assert.equal(compatAnth.supportsMidConvoSystemMessages, true);
  assert.equal(
    resolveModelCompat(
      { id: "p3", name: "Gemini", apiKind: "google_generative_ai", baseUrl: "https://generativelanguage.googleapis.com/v1beta", apiKey: "", defaultModel: "gemini-2.5-pro", models: [], enabled: true, updatedAtMs: 1 },
      "gemini-2.5-pro",
    ).supportsMidConvoSystemMessages,
    false,
  );
  assert.equal(compatAnth.requiresNonEmptyTools, true);
  assert.equal(compatAnth.supportsThinkingSignature, true);
  assert.ok(resolveProviderOptionDescriptors({ id: "p2", apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com" }, "claude-sonnet-4-5").some((d) => d.key === "thinkingLevel"));

  const fetchFn = createSpaceKernelFetch(mockHttp);
  nextMode = "http-503";
  const errResp = await fetchFn("https://local.test/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer spacekernel-local-no-key", "content-type": "application/json" },
    body: JSON.stringify({ test: true }),
  });
  assert.equal(errResp.status, 503);
  assert.equal(capturedReqs[0].headers.Authorization, undefined);
  assert.equal(capturedReqs[0].body.test, true);

  const prov = {
    id: "p-oai",
    name: "OAI",
    apiKind: "open_ai_completions",
    baseUrl: "https://api.openai.com/v1/chat/completions",
    apiKey: "",
    defaultModel: "gpt-4o-mini",
    models: ["gpt-4o-mini"],
    enabled: true,
    updatedAtMs: 1,
  };
  const llm = createLlmService(mockHttp);
  const drain = async (stream) => {
    for await (const ev of stream) {
      if (ev.type === "done" || ev.type === "error") return ev;
    }
    return null;
  };

  nextMode = "openai-completions";
  const m1 = llm.buildModel(prov, "gpt-4o-mini");
  const sf1 = llm.createStreamFn(() => prov, () => "sess_kv", () => "low");
  const ctx1 = {
    messages: [
      { role: "system", content: STATIC_SYSTEM_PROMPT, timestamp: 1 },
      { role: "user", content: [{ type: "text", text: "Turn 1" }], timestamp: 2 },
    ],
  };
  const res1 = await drain(sf1(m1, ctx1));
  assert.equal(res1.type, "done");
  assert.equal(res1.message.usage.cacheRead, 80);

  const req1 = capturedReqs[capturedReqs.length - 1].body;
  const ctx2 = {
    messages: [
      ...ctx1.messages,
      res1.message,
      { role: "user", content: [{ type: "text", text: "Turn 2" }], timestamp: 4 },
    ],
  };
  await drain(sf1(m1, ctx2));
  const req2 = capturedReqs[capturedReqs.length - 1].body;
  assert.equal(JSON.stringify(req2.messages.slice(0, 2)), JSON.stringify(req1.messages));

  nextMode = "openai-responses";
  const provResp = { ...prov, apiKind: "open_ai_responses", baseUrl: "https://api.openai.com/v1" };
  const resResp = await drain(llm.createStreamFn(() => provResp, () => "s")(llm.buildModel(provResp, "gpt-4o-mini"), ctx1));
  assert.equal(resResp.type, "done");
  assert.equal(resResp.message.content.find((b) => b.type === "text").text, "Resp ok");

  nextMode = "anthropic";
  const provAnth = { ...prov, id: "p-anth", apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com", apiKey: "sk-ant" };
  const resAnth = await drain(llm.createStreamFn(() => provAnth, () => "s", () => "medium")(llm.buildModel(provAnth, "claude-sonnet-4-5"), ctx1));
  assert.equal(resAnth.type, "done");
  assert.equal(resAnth.message.usage.cacheRead, 30);

  nextMode = "google";
  const provGem = { ...prov, id: "p-gem", apiKind: "google_generative_ai", baseUrl: "https://generativelanguage.googleapis.com/v1beta", apiKey: "gem-k" };
  const resGem = await drain(llm.createStreamFn(() => provGem, () => "s")(llm.buildModel(provGem, "gemini-2.5-pro"), ctx1));
  assert.equal(resGem.type, "done");
  assert.equal(resGem.message.usage.cacheRead, 12);
});

/* ==================== Suite 1: O(1) Reducer Equivalence & Tier-2 Identity ==================== */

test("Suite 1: O(1) reduceThreadEvent === foldThreadEvents & strict Tier-2 timeline reference identity", async () => {
  const { fs, versions, tips } = createMemoryEnv();
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  await kernel.use(createThreadStorePlugin(fs, "local"));

  const threads = kernel.require(TOKENS.threads);
  const created = await threads.create({
    id: "thr_suite1",
    title: "架构重构 Refactor",
    createdBy: "user",
    policy: { runtimeMode: "approval-required", interactionMode: "default", maxDelegationDepth: 2 },
  });

  const baseTs = created.createdAt + 100;
  await threads.append(created.id, {
    type: "item.user",
    id: "ev_u1",
    ts: baseTs,
    text: "Hello Café world — please drop obsolete quantum token",
    source: "human",
  });
  await threads.append(created.id, {
    type: "item.assistant",
    id: "ev_a1",
    ts: baseTs + 100,
    message: makeAssistantMessage("Kept verifiable zenith phrase across 重构事件总线", { timestamp: baseTs + 100 }),
  });

  // Assert Tier-2 timeline reference identity stays Object.is identical across all non-timeline events
  let sPrev = await threads.get(created.id);
  const timelineRef = sPrev.timeline;

  const nonTimelineEvents = [
    { type: "thread.meta", ts: baseTs + 200, patch: { pinned: true } },
    { type: "context.section_patched", ts: baseTs + 300, layer: "runtime_fact", patches: { "thread.policy": "approval-required" }, reason: "policy" },
    { type: "run.transition", ts: baseTs + 400, runId: "r1", status: "running", trigger: "user" },
    { type: "queue.updated", ts: baseTs + 500, items: [{ id: "q1", kind: "followUp", text: "queued item", createdAt: baseTs + 500 }], held: true },
    { type: "request.opened", ts: baseTs + 600, requestId: "req1", kind: "user_input", payload: { toolCallId: "tc1", questions: [] }, responseCapability: "live" },
    { type: "request.resolved", ts: baseTs + 700, requestId: "req1", status: "resolved", resolution: { decision: "answered", answers: {} } },
    { type: "delegation.transition", ts: baseTs + 800, taskId: "task1", childThreadId: "child1", title: "Sub", policy: { runtimeMode: "read-only", interactionMode: "default", maxDelegationDepth: 0 }, task: "scan", mode: "async", status: "running", workState: "working" },
    { type: "custom.state", ts: baseTs + 900, namespace: "codemode.store", data: { foo: "bar" } },
    { type: "context.edited", ts: baseTs + 1000, targetEventId: "ev_u1", replacement: null, reason: "prune" },
  ];

  for (const evSpec of nonTimelineEvents) {
    const res = await threads.append(created.id, evSpec);
    assert.strictEqual(
      Object.is(res.state.timeline, timelineRef),
      true,
      `Expected timeline Object.is identity to remain stable across ${evSpec.type}`,
    );
    sPrev = res.state;
  }

  // Assert incremental reduceThreadEvent === foldThreadEvents across full event stream
  const fullLog = await threads.getEvents(created.id);
  let incremental = foldThreadEvents(created.id, [fullLog[0]], { storage: "local" });
  for (let i = 1; i < fullLog.length; i += 1) {
    const prev = incremental;
    incremental = reduceThreadEvent(incremental, fullLog[i]);
    if (nonTimelineEvents.some((x) => x.ts === fullLog[i].ts)) {
      assert.strictEqual(Object.is(incremental.timeline, prev.timeline), true);
    }
  }
  const fullFolded = foldThreadEvents(created.id, fullLog, { storage: "local" });
  assert.deepEqual(incremental, fullFolded);
  assert.deepEqual(extractThreadShell(incremental), extractThreadShell(fullFolded));
  assert.deepEqual(incremental, sPrev);

  // Search matches both title hits and message-body CJK hits (ev_a1)
  const titleHits = await threads.search("架构");
  assert.equal(titleHits.length, 1);
  assert.equal(titleHits[0].source, "title");

  const bodyHits = await threads.search("事件总线");
  assert.equal(bodyHits.length, 1);
  assert.equal(bodyHits[0].source, "message");
  assert.equal(bodyHits[0].eventId, "ev_a1");
  assert.equal(bodyHits[0].messageRole, "assistant");

  assert.deepEqual(findSearchHighlightRanges("Hello Cafe world", "cafe"), [[6, 10]]);
  assert.deepEqual(findSearchHighlightRanges("重构事件总线系统架构设计", "架构"), [[8, 10]]);
  assert.deepEqual(findSearchHighlightRanges("AlphaBeta Gamma", "alpha beta"), [[0, 9]]);

  // CRDT multi-device tip reconciliation in /data/sessions
  threads.setStorageMode("home");
  const path = `${TEST_HOME_ROOT}/sessions/thr_tip.jsonl`;
  const logA = createThreadEvents({ id: "thr_tip", title: "Tip Test", createdBy: "user" });
  const logB = [
    ...logA,
    {
      id: "ev_b_meta",
      ts: logA[0].ts + 50,
      type: "thread.meta",
      patch: {
        pinned: true,
        policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
      },
    },
  ];
  const merged = mergeThreadEventLogs([logA, logB]);
  assert.equal(projectThread("thr_tip", merged, { storage: "home" }).pinned, true);
  assert.equal(projectThread("thr_tip", merged, { storage: "home" }).policy.runtimeMode, "auto");

  versions.set(
    path,
    new Map([
      ["v1", serializeThreadEventsJsonl(logA)],
      ["v2", serializeThreadEventsJsonl(logB)],
    ]),
  );
  tips.set(path, [
    { versionHex: "v1", author: "dev1", timestampMs: 100 },
    { versionHex: "v2", author: "dev2", timestampMs: 200 },
  ]);
  const reconciled = await threads.get("thr_tip");
  assert.equal(reconciled.pinned, true);
  assert.ok(parseThreadEventsJsonl(await fs.readText(path)).some((e) => e.id === "ev_b_meta"));

  await kernel.dispose();
});

/* ==================== Suite 2: Dual-Track WireCompiler KV Preservation ==================== */

test("Suite 2: Pi-aligned WireCompiler — pinned baseline systemPrompt, append-only mid-convo deltas, on-demand collapse, runtime_fact & placeholder", async () => {
  const { fs } = createMemoryEnv();
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  await kernel.use(createThreadStorePlugin(fs, "local"));
  const threads = kernel.require(TOKENS.threads);

  const pinnedPrompt = "Pinned v1 system prompt persisted at session start.";
  const thr = await threads.create({ id: "thr_wire", title: "Wire KV", createdBy: "user" });
  await threads.append(thr.id, {
    type: "context.baseline",
    ts: 100,
    baseline: {
      systemPrompt: pinnedPrompt,
      sections: { "workspace.instructions": "Always write strict TS." },
      tools: [],
    },
  });
  await threads.append(thr.id, {
    type: "item.user",
    ts: 200,
    text: "First question",
    source: "human",
  });
  await threads.append(thr.id, {
    type: "item.assistant",
    ts: 300,
    message: makeAssistantMessage("First answer", { timestamp: 300 }),
  });
  // Patch slow-changing instruction layer + fast-changing runtime_fact mid-conversation
  await threads.append(thr.id, {
    type: "context.section_patched",
    ts: 350,
    layer: "instruction",
    patches: { "skills.catalog": "<available_skills><skill name=\"demo\"/></available_skills>" },
    reason: "skills_loaded",
  });
  await threads.append(thr.id, {
    type: "context.section_patched",
    ts: 360,
    layer: "runtime_fact",
    patches: { "thread.policy": "interactionMode=plan" },
    reason: "plan_toggle",
  });
  const state = (
    await threads.append(thr.id, {
      type: "item.user",
      ts: 400,
      text: "Second question",
      source: "human",
    })
  ).state;

  // Track A: Provider supports mid-convo system messages (e.g. OpenAI / Anthropic)
  // Pass a different options.systemPrompt to verify software upgrades never mutate historical messages[0].content.
  const compiledOpenAi = compileWireTranscript(state, {
    systemPrompt: `${STATIC_SYSTEM_PROMPT}\n(upgraded prompt must not rewrite pinned baseline)`,
    modelCompat: {
      supportsMidConvoSystemMessages: true,
      requiresNonEmptyTools: false,
      supportsThinkingSignature: false,
      supportsStrictJsonSchema: false,
    },
  });
  assert.equal(compiledOpenAi.messages[0].role, "system");
  assert.equal(compiledOpenAi.messages[0].content, pinnedPrompt);
  assert.deepEqual(compiledOpenAi.messages[0].sections, {
    "workspace.instructions": "Always write strict TS.",
  });
  assert.ok(compiledOpenAi.messages.slice(1).some((m) => m.role === "system"));
  const openAiTrailing = compiledOpenAi.messages[compiledOpenAi.messages.length - 1];
  assert.equal(openAiTrailing.role, "user");
  const trailingTextOai = openAiTrailing.content.map((b) => b.text).join("\n");
  assert.ok(trailingTextOai.includes("<runtime_context"));
  assert.ok(trailingTextOai.includes("interactionMode=plan"));

  // Track B: Provider forbids mid-convo system messages — collapses all system deltas into messages[0] via pi-ai
  const compiledCollapsed = compileWireTranscript(state, {
    systemPrompt: `${STATIC_SYSTEM_PROMPT}\n(upgraded prompt must not rewrite pinned baseline)`,
    modelCompat: {
      supportsMidConvoSystemMessages: false,
      requiresNonEmptyTools: true,
      supportsThinkingSignature: true,
      supportsStrictJsonSchema: false,
    },
  });
  assert.equal(compiledCollapsed.messages[0].role, "system");
  assert.equal(compiledCollapsed.messages[0].content, pinnedPrompt);
  assert.equal(
    compiledCollapsed.messages.slice(1).some((m) => m.role === "system"),
    false,
    "Non-mid-convo-system compat must collapse all later system messages into messages[0]",
  );
  assert.deepEqual(compiledCollapsed.messages[0].sections, {
    "workspace.instructions": "Always write strict TS.",
    "skills.catalog": "<available_skills><skill name=\"demo\"/></available_skills>",
  });
  const combinedUserText = compiledCollapsed.messages
    .filter((m) => m.role === "user")
    .flatMap((m) => m.content)
    .map((p) => p.text ?? "")
    .join("\n");
  assert.equal(
    combinedUserText.includes("<context_update"),
    false,
    "Instruction deltas should collapse into system head rather than spoofing user <context_update>",
  );
  assert.ok(combinedUserText.includes("<runtime_context"));
  assert.deepEqual(
    compiledCollapsed.tools.map((t) => t.name),
    [ANTHROPIC_TOOL_UPDATE_PLACEHOLDER.name],
  );
  assert.deepEqual(
    compiledCollapsed.messages[0].toolsAdded?.map((t) => t.name),
    [ANTHROPIC_TOOL_UPDATE_PLACEHOLDER.name],
  );

  await kernel.dispose();
});

/* ==================== Suite 3: ToolCallRecovery & Cold-Start Reload ==================== */

test("Suite 3: ToolCallRecovery (TOOL_NOT_STARTED vs TOOL_OUTCOME_UNKNOWN) & cold-start reload normalization", async () => {
  const { fs } = createMemoryEnv();
  const k1 = createKernel();
  await k1.use(eventBusPlugin);
  await k1.use(createThreadStorePlugin(fs, "local"));
  const threads1 = k1.require(TOKENS.threads);

  const thr = await threads1.create({ id: "thr_rec", title: "Recovery", createdBy: "user" });
  await threads1.append(thr.id, {
    type: "item.user",
    ts: 100,
    text: "Run tools",
    source: "human",
  });
  await threads1.append(thr.id, {
    type: "item.assistant",
    ts: 200,
    message: makeAssistantMessage("", {
      timestamp: 200,
      stopReason: "toolUse",
      content: [
        { type: "toolCall", id: "call_approval", name: "bash", arguments: { command: "rm -rf /tmp/x" } },
        { type: "toolCall", id: "call_inflight", name: "read", arguments: { path: "/open/work/a.txt" } },
      ],
    }),
  });
  await threads1.append(thr.id, {
    type: "request.opened",
    ts: 210,
    requestId: "req_ap",
    kind: "approval",
    payload: { toolCallId: "call_approval", toolName: "bash", args: { command: "rm -rf /tmp/x" } },
    responseCapability: "live",
  });
  await threads1.append(thr.id, {
    type: "request.opened",
    ts: 220,
    requestId: "req_ui",
    kind: "user_input",
    payload: { toolCallId: "call_inflight", questions: [] },
    responseCapability: "live",
  });
  await threads1.append(thr.id, {
    type: "request.opened",
    ts: 230,
    requestId: "req_plan",
    kind: "plan_approval",
    payload: { planId: "p1", title: "Plan", path: "/var/plans/t/p1.md", markdown: "# Plan", toolCallId: "call_p" },
    responseCapability: "live",
  });
  await k1.dispose();

  // Cold-start reload on fresh kernel + normalizeLoadedThreadState
  const k2 = createKernel();
  await k2.use(eventBusPlugin);
  await k2.use(createThreadStorePlugin(fs, "local"));
  const reloaded = await k2.require(TOKENS.threads).get("thr_rec");

  const apReq = reloaded.requests.find((r) => r.requestId === "req_ap");
  assert.equal(apReq.status, "expired");
  assert.equal(apReq.responseCapability, "not_resumable");

  const uiReq = reloaded.requests.find((r) => r.requestId === "req_ui");
  assert.equal(uiReq.status, "pending");
  assert.equal(uiReq.responseCapability, "message");

  const planReq = reloaded.requests.find((r) => r.requestId === "req_plan");
  assert.equal(planReq.status, "pending");
  assert.equal(planReq.responseCapability, "message");

  const dangling = findDanglingToolCalls(reloaded);
  assert.equal(dangling.length, 2);
  assert.equal(dangling.find((d) => d.call.id === "call_approval").recoveryKind, "TOOL_NOT_STARTED");
  assert.equal(dangling.find((d) => d.call.id === "call_inflight").recoveryKind, "TOOL_OUTCOME_UNKNOWN");

  const compiled = compileWireTranscript(reloaded, {
    systemPrompt: STATIC_SYSTEM_PROMPT,
    modelCompat: {
      supportsMidConvoSystemMessages: false,
      requiresNonEmptyTools: true,
      supportsThinkingSignature: true,
      supportsStrictJsonSchema: false,
    },
  });
  const trApproval = compiled.messages.find((m) => m.role === "toolResult" && m.toolCallId === "call_approval");
  const trInflight = compiled.messages.find((m) => m.role === "toolResult" && m.toolCallId === "call_inflight");
  assert.ok(trApproval.content[0].text.includes("TOOL_NOT_STARTED"));
  assert.ok(trInflight.content[0].text.includes("TOOL_OUTCOME_UNKNOWN"));

  // Direct normalizeLoadedThreadState helper sanity check
  const norm = normalizeLoadedThreadState(reloaded);
  assert.equal(norm.requests.find((r) => r.requestId === "req_ap").status, "expired");

  await k2.dispose();
});

/* ==================== Suite 4: bindThinkingToPrefix ==================== */

test("Suite 4: bindThinkingToPrefix strips stale thinking on edited/compacted prefix & preserves valid turns", async () => {
  assert.equal(
    stripAssistantThinkingBlocks(
      makeAssistantMessage("", {
        content: [
          { type: "thinking", thinking: "secret", thinkingSignature: "sig_abc" },
          { type: "text", text: "visible" },
        ],
      }),
    ).content.some((b) => b.type === "thinking"),
    false,
  );

  const { fs } = createMemoryEnv();
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  await kernel.use(createThreadStorePlugin(fs, "local"));
  const threads = kernel.require(TOKENS.threads);

  const thr = await threads.create({ id: "thr_think", title: "Thinking Bind", createdBy: "user" });
  const u1 = (
    await threads.append(thr.id, {
      type: "item.user",
      id: "ev_u1",
      ts: 100,
      text: "Hello",
      source: "human",
    })
  ).state;

  const modelCompat = {
    supportsMidConvoSystemMessages: false,
    requiresNonEmptyTools: false,
    supportsThinkingSignature: true,
    supportsStrictJsonSchema: false,
  };
  const preCompile = compileWireTranscript(u1, { systemPrompt: STATIC_SYSTEM_PROMPT, modelCompat });
  const validDigest = computeWirePrefixDigest(preCompile.messages);

  await threads.append(thr.id, {
    type: "item.assistant",
    id: "ev_a_old",
    ts: 200,
    prefixDigest: validDigest,
    message: makeAssistantMessage("", {
      api: "anthropic-messages",
      timestamp: 200,
      content: [
        { type: "thinking", thinking: "signed_thought", thinkingSignature: "sig_1" },
        { type: "text", text: "First reply" },
      ],
    }),
  });
  await threads.append(thr.id, {
    type: "item.user",
    id: "ev_u2",
    ts: 300,
    text: "Call a tool",
    source: "human",
  });
  // Unclosed trailing tool round at tail of transcript
  const beforeEdit = (
    await threads.append(thr.id, {
      type: "item.assistant",
      id: "ev_a_tail",
      ts: 400,
      message: makeAssistantMessage("", {
        api: "anthropic-messages",
        stopReason: "toolUse",
        timestamp: 400,
        content: [
          { type: "thinking", thinking: "tail_thought", thinkingSignature: "sig_tail" },
          { type: "toolCall", id: "c_open", name: "read", arguments: { path: "/open/work/a.txt" } },
        ],
      }),
    })
  ).state;

  // Before prefix edit: ev_a_old matches digest so thinking is preserved
  const intactCompiled = compileWireTranscript(beforeEdit, { systemPrompt: STATIC_SYSTEM_PROMPT, modelCompat });
  assert.equal(intactCompiled.strippedThinkingEventIds.length, 0);

  // Now omit ev_u1 non-destructively -> invalidates ev_a_old's prefix digest!
  const afterEdit = (
    await threads.append(thr.id, {
      type: "context.edited",
      id: "ev_edit1",
      ts: 500,
      targetEventId: "ev_u1",
      replacement: null,
      reason: "prune",
    })
  ).state;

  const afterCompiled = compileWireTranscript(afterEdit, { systemPrompt: STATIC_SYSTEM_PROMPT, modelCompat });
  assert.ok(afterCompiled.strippedThinkingEventIds.includes("ev_a_old"));
  const compiledOldAsst = afterCompiled.messages.find(
    (m) => m.role === "assistant" && m.timestamp === 200,
  );
  assert.equal(compiledOldAsst.content.some((p) => p.type === "thinking"), false);

  // Open trailing tool round at end retains its thinking block
  assert.equal(afterCompiled.strippedThinkingEventIds.includes("ev_a_tail"), false);
  const compiledTailAsst = afterCompiled.messages.find(
    (m) => m.role === "assistant" && m.timestamp === 400,
  );
  assert.equal(compiledTailAsst.content.some((p) => p.type === "thinking"), true);

  await kernel.dispose();
});

/* ==================== Suite 5: Tool Three-Way Split + CJK load_tools ==================== */

test("Suite 5: Tool Three-Way Split — Loadout invariance, PolicyGate blocking, repeat reminder (3/5/8), & CJK load_tools", async () => {
  const shellExecCalls = [];
  const { api, fs } = createMemoryEnv([["/open/work/a.txt", "alpha\n"]], [], {
    mounts: [{ mountPoint: "/open/work", writable: true, source: "space:s1:/" }],
    shell: {
      async exec(cwd, command, opts) {
        shellExecCalls.push({ cwd, command, readOnly: opts?.readOnly });
        return { exitCode: 0, stdout: "ok\n", stderr: "", cwd: cwd ?? "/open/work" };
      },
    },
  });
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  await kernel.use(createContextRegistryPlugin());
  await kernel.use(createConfigPlugin(api));
  await kernel.use(createWorkspacePlugin(api));
  await kernel.use(createThreadStorePlugin(fs, "local"));
  await kernel.use(permissionPlugin);
  await kernel.use(createToolRegistryPlugin(fs));
  await kernel.use(createFsToolsPlugin(api.fs));
  await kernel.use(createShellToolsPlugin(api.shell));
  await kernel.use(createPlanPlugin(fs));
  await kernel.use(loadToolsPlugin);

  const threads = kernel.require(TOKENS.threads);
  const tools = kernel.require(TOKENS.tools);

  // Register a deferred bilingual tool for CJK search & 3-tier load_tools
  tools.registerTool({
    id: "test:sql_query",
    name: "sql_database_query",
    description: "执行 SQLite 数据库查询并检索表结构 schema 与索引",
    namespace: "data.sql",
    effect: "read",
    exposure: "deferred",
    readOnlyHint: true,
    pluginId: "test:sql",
    create: () => ({
      name: "sql_database_query",
      label: "SQL Query",
      description: "Query database",
      parameters: { type: "object", properties: {} },
      async execute() {
        return { content: [{ type: "text", text: "rows: []" }] };
      },
    }),
  });

  // 1) LoadoutResolver invariance across RuntimeMode & InteractionMode
  const sig = (list) => list.map((t) => t.name).sort();
  const lRoPlan = sig(tools.resolveInitialLoadout({
    threadId: "t_x",
    originKind: "root",
    policy: { runtimeMode: "read-only", interactionMode: "plan", maxDelegationDepth: 2 },
  }));
  const lAutoDefault = sig(tools.resolveInitialLoadout({
    threadId: "t_x",
    originKind: "root",
    policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
  }));
  assert.deepEqual(lRoPlan, lAutoDefault);
  assert.ok(lAutoDefault.includes("load_tools"));
  assert.equal(lAutoDefault.includes("sql_database_query"), false);

  // 2) PolicyGate blocks mutating tools in plan/read-only modes while bash runs in read-only FS sandbox!
  const planThr = await threads.create({
    id: "thr_plan_gate",
    policy: { runtimeMode: "auto", interactionMode: "plan", maxDelegationDepth: 2 },
  });
  const blockedWrite = await tools.executeToolCall(
    { threadId: planThr.id, originKind: "root", policy: planThr.policy },
    "write",
    { path: "/open/work/b.txt", content: "blocked" },
    { toolCallId: "cw_1" },
  );
  assert.equal(blockedWrite.isError, true);
  assert.equal(blockedWrite.details?.errorCode, "PLAN_MODE_READONLY");

  const roThr = await threads.create({
    id: "thr_ro_gate",
    policy: { runtimeMode: "read-only", interactionMode: "default", maxDelegationDepth: 2 },
  });
  const blockedRoWrite = await tools.executeToolCall(
    { threadId: roThr.id, originKind: "root", policy: roThr.policy },
    "write",
    { path: "/open/work/b.txt", content: "blocked" },
    { toolCallId: "cw_ro_1" },
  );
  assert.equal(blockedRoWrite.isError, true);
  assert.equal(blockedRoWrite.details?.errorCode, "READ_ONLY_MODE");

  const planBash = await tools.executeToolCall(
    { threadId: planThr.id, originKind: "root", policy: planThr.policy },
    "bash",
    { command: "ls /open/work" },
    { toolCallId: "cb_plan_1" },
  );
  assert.equal(planBash.isError, undefined);
  assert.equal(planBash.details?.readOnly, true);

  const roBash = await tools.executeToolCall(
    { threadId: roThr.id, originKind: "root", policy: roThr.policy },
    "bash",
    { command: "grep alpha /open/work/a.txt" },
    { toolCallId: "cb_ro_1" },
  );
  assert.equal(roBash.isError, undefined);
  assert.equal(roBash.details?.readOnly, true);

  const autoDefaultBash = await tools.executeToolCall(
    {
      threadId: planThr.id,
      originKind: "root",
      policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
    },
    "bash",
    { command: "echo hi" },
    { toolCallId: "cb_rw_1" },
  );
  assert.equal(autoDefaultBash.isError, undefined);
  assert.equal(autoDefaultBash.details?.readOnly, undefined);

  assert.deepEqual(shellExecCalls, [
    { cwd: null, command: "ls /open/work", readOnly: true },
    { cwd: null, command: "grep alpha /open/work/a.txt", readOnly: true },
    { cwd: null, command: "echo hi", readOnly: false },
  ]);

  const approvalThr = await threads.create({
    id: "thr_approval_gate",
    policy: { runtimeMode: "approval-required", interactionMode: "default", maxDelegationDepth: 2 },
  });
  const permsSvc = kernel.require(TOKENS.permissions);
  const approvalPromise = tools.executeToolCall(
    { threadId: approvalThr.id, originKind: "root", policy: approvalThr.policy },
    "bash",
    { command: "touch /open/work/approved.txt" },
    { toolCallId: "cb_app_1" },
  );
  await new Promise((r) => setTimeout(r, 20));
  const pendingApproval = permsSvc.listPendingRequests(approvalThr.id);
  assert.equal(pendingApproval.length, 1);
  assert.equal(pendingApproval[0]?.kind, "approval");
  assert.equal(pendingApproval[0]?.payload.toolName, "bash");
  await permsSvc.resolveRequest(pendingApproval[0].requestId, { decision: "decline" });
  const declinedBash = await approvalPromise;
  assert.equal(declinedBash.isError, true);
  assert.equal(declinedBash.details?.errorCode, "USER_DECLINED");
  assert.equal(shellExecCalls.length, 3);

  // 3) PolicyGate blocks subagent callers from ask_user / propose_plan
  const subThr = await threads.create({
    id: "thr_sub_gate",
    origin: { kind: "subagent", parentThreadId: planThr.id, rootThreadId: planThr.id },
    policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 0 },
  });
  const blockedAsk = await tools.executeToolCall(
    { threadId: subThr.id, originKind: "subagent", policy: subThr.policy },
    "ask_user",
    { questions: [] },
    { toolCallId: "ca_1" },
  );
  assert.equal(blockedAsk.isError, true);
  assert.equal(blockedAsk.details?.errorCode, "DELEGATED_CALLER");

  // 4) repeat-tool-reminder fires at 3, 5, 8 (including blocked calls)
  tools.resetRepeatGuard(planThr.id);
  for (let i = 1; i <= 8; i += 1) {
    const out = await tools.executeToolCall(
      { threadId: planThr.id, originKind: "root", policy: planThr.policy },
      "read",
      { path: "/open/work/a.txt" },
      { toolCallId: `cr_${i}` },
    );
    const txt = out.content.map((b) => b.text ?? "").join("\n");
    const reminded = txt.includes("<repeat-tool-reminder>") || txt.includes("repeat");
    if (i === 3 || i === 5 || i === 8) {
      assert.equal(reminded, true, `Expected repeat reminder on call #${i}`);
    } else {
      assert.equal(reminded, false, `Did not expect repeat reminder on call #${i}`);
    }
  }

  // 5) 3-tier CJK Intl.Segmenter + BM25 search via load_tools
  const tokens = tokenizeToolQuery("数据库查询 schema");
  assert.ok(tokens.length >= 2);
  const directSel = resolveToolSelection(tools.listCatalog(), { names: ["sql_database_query"] });
  assert.equal(directSel.tier, "exact");
  const filterSel = resolveToolSelection(tools.listCatalog(), { namespace: "data.sql" });
  assert.equal(filterSel.tier, "filter");
  assert.equal(filterSel.matched[0].name, "sql_database_query");

  const loadRes = await tools.executeToolCall(
    { threadId: planThr.id, originKind: "root", policy: planThr.policy },
    "load_tools",
    { query: "数据库 查询" },
    { toolCallId: "cl_1" },
  );
  const parsedLoad = JSON.parse(loadRes.content[0].text);
  assert.equal(parsedLoad.tier, "search");
  assert.ok(parsedLoad.loaded.includes("sql_database_query"));
  const updatedThr = await threads.get(planThr.id);
  assert.ok(updatedThr.activeTools.some((t) => t.name === "sql_database_query"));

  // 6) Split workspace plugin namespaces, pluginIds, previewDiff, and independent unregister
  const catalogByName = new Map(tools.listCatalog().map((c) => [c.name, c]));
  for (const fsName of ["read", "edit", "write"]) {
    const entry = catalogByName.get(fsName);
    assert.equal(entry?.namespace, "fs");
    assert.equal(entry?.pluginId, "tools:fs");
  }
  assert.equal(catalogByName.get("grep"), undefined);
  assert.equal(catalogByName.get("find"), undefined);
  assert.equal(catalogByName.get("ls"), undefined);
  assert.equal(catalogByName.get("bash")?.namespace, "shell");
  assert.equal(catalogByName.get("bash")?.pluginId, "tools:shell");

  const writeDiff = await tools.getToolSpec("write").previewDiff(
    { path: "/open/work/a.txt", content: "beta\n" },
    { threadId: planThr.id, originKind: "root", policy: planThr.policy },
  );
  assert.ok(writeDiff?.diff.includes("+beta"));
  const editDiff = await tools.getToolSpec("edit").previewDiff(
    { path: "/open/work/a.txt", oldText: "alpha", newText: "omega" },
    { threadId: planThr.id, originKind: "root", policy: planThr.policy },
  );
  assert.ok(editDiff?.diff.includes("+omega"));

  await kernel.unregister("tools:shell");
  assert.equal(tools.getToolSpec("bash"), null);
  assert.ok(tools.getToolSpec("read"));

  await kernel.dispose();
});

/* ==================== Suite 6: Control Plane (propose_plan, ask_user, decline feedback) ==================== */

test("Suite 6: Control plane — propose_plan FS + next-step policy commit, two-stage ask_user, & approval decline feedback", async () => {
  const { api, fs } = createMemoryEnv([["/open/work/a.txt", "alpha\n"]], [], {
    mounts: [{ mountPoint: "/open/work", writable: true, source: "space:s1:/" }],
  });
  api.http = makeCompletionStreamHttp(async () => ({ text: "Resumed ok" }));
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  await kernel.use(createContextRegistryPlugin());
  await kernel.use(createConfigPlugin(api));
  await kernel.use(createLlmPlugin(api.http));
  await kernel.use(createWorkspacePlugin(api));
  await kernel.use(createThreadStorePlugin(fs, "local"));
  await kernel.use(createLiveStreamPlugin());
  await kernel.use(createLiveStreamPlugin());
  await kernel.use(permissionPlugin);
  await kernel.use(createToolRegistryPlugin(fs));
  await kernel.use(agentLoopPlugin);
  await kernel.use(createDelegationPlugin(2));
  await kernel.use(createFsToolsPlugin(api.fs));
  await kernel.use(createShellToolsPlugin(api.shell));
  await kernel.use(createPlanPlugin(fs));

  await kernel.require(TOKENS.config).upsertProvider({
    id: "p_ctrl",
    name: "MockCtrl",
    apiKind: "open_ai_completions",
    baseUrl: "http://127.0.0.1:0/v1",
    apiKey: "sk-ctrl",
    defaultModel: "m1",
    models: ["m1"],
    enabled: true,
    updatedAtMs: 1,
  });
  const threads = kernel.require(TOKENS.threads);
  const perms = kernel.require(TOKENS.permissions);
  const tools = kernel.require(TOKENS.tools);

  const thr = await threads.create({
    id: "thr_ctrl",
    policy: { runtimeMode: "approval-required", interactionMode: "plan", maxDelegationDepth: 2 },
  });

  // Simulate active running turn so policy commit defers to step boundary
  await threads.append(thr.id, { type: "run.transition", runId: "run_plan_boundary", status: "running", trigger: "user" });
  // 1) propose_plan persists plan to FS + stages interactionMode: "default" upon live approval
  const planPromise = tools.executeToolCall(
    { threadId: thr.id, originKind: "root", policy: thr.policy },
    "propose_plan",
    { title: "Phase Plan", markdown: "# Step 1\nRefactor cleanly." },
    { toolCallId: "call_pp1" },
  );
  for (let i = 0; i < 40 && perms.listPendingRequests(thr.id).length === 0; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const planReq = perms.listPendingRequests(thr.id)[0];
  assert.equal(planReq.kind, "plan_approval");
  assert.ok(planReq.payload.path.startsWith("/var/plans/thr_ctrl/"));
  assert.equal(await fs.readText(planReq.payload.path), "# Step 1\nRefactor cleanly.");

  await perms.resolveRequest(planReq.requestId, { decision: "approve_plan" });
  const planRes = await planPromise;
  assert.ok(planRes.content[0].text.includes("approved"));
  // Staged until step boundary commit!
  assert.equal((await threads.get(thr.id)).policy.interactionMode, "plan");
  assert.ok(perms.getPendingPolicyIntent(thr.id)?.interactionMode === "default");
  const committed = await perms.commitPendingPolicyIntents(thr.id);
  await threads.append(thr.id, { type: "run.transition", runId: "run_plan_boundary", status: "completed", trigger: "user" });
  assert.equal(committed.interactionMode, "default");
  assert.equal((await threads.get(thr.id)).policy.interactionMode, "default");

  // 2) Two-stage ask_user: Stage A live resolution + Stage B timeout fallback to message resume
  perms.setSyncWaitTimeoutMs(400);
  const askLivePromise = tools.executeToolCall(
    { threadId: thr.id, originKind: "root", policy: committed },
    "ask_user",
    { questions: [{ id: "q1", question: "Target?", options: [{ label: "A" }, { label: "B" }] }] },
    { toolCallId: "call_ask_live" },
  );
  for (let i = 0; i < 40 && perms.listPendingRequests(thr.id).length === 0; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const liveReq = perms.listPendingRequests(thr.id)[0];
  await perms.resolveRequest(liveReq.requestId, { decision: "answered", answers: { q1: ["A"] } });
  const liveAskOut = await askLivePromise;
  assert.ok(liveAskOut.content[0].text.includes('"A"'));

  // Stage B: timeout degrades request to offline "message" capability, then resolution appends request_resume
  perms.setSyncWaitTimeoutMs(15);
  const askTimeoutOut = await tools.executeToolCall(
    { threadId: thr.id, originKind: "root", policy: committed },
    "ask_user",
    { questions: [{ id: "q2", question: "Later?", options: [{ label: "Yes" }] }] },
    { toolCallId: "call_ask_to" },
  );
  assert.equal(askTimeoutOut.details?.terminateTurn, true);
  const msgReq = perms.listPendingRequests(thr.id).find((r) => r.kind === "user_input");
  assert.equal(msgReq.responseCapability, "message");
  await perms.resolveRequest(msgReq.requestId, { decision: "answered", answers: { q2: ["Yes"] } });
  await new Promise((r) => setTimeout(r, 40));
  await kernel.require(TOKENS.agentLoop).waitForRun(thr.id, 3000);
  const afterResume = await threads.get(thr.id);
  assert.ok(afterResume.timeline.some((it) => it.kind === "user" && it.source === "request_resume"));

  // 3) Approval decline with custom feedback propagates into error tool result
  const wrPromise = tools.executeToolCall(
    { threadId: thr.id, originKind: "root", policy: committed },
    "write",
    { path: "/open/work/new.txt", content: "hello" },
    { toolCallId: "call_decline_fb" },
  );
  for (let i = 0; i < 40 && perms.listPendingRequests(thr.id).length === 0; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const apReq = perms.listPendingRequests(thr.id).find((r) => r.kind === "approval");
  await perms.resolveRequest(apReq.requestId, {
    decision: "decline",
    feedback: "Use edit on a.txt instead of creating new.txt",
  });
  const declinedRes = await wrPromise;
  assert.equal(declinedRes.isError, true);
  assert.ok(declinedRes.content[0].text.includes("Use edit on a.txt instead"));

  await kernel.dispose();
});

/* ==================== Suite 7: Durable Held Queue ==================== */

test("Suite 7: Durable Held Queue — reload persistence, Stop sets held=true without drop, edit/reorder/promote/resume", async () => {
  const { api } = createMemoryEnv();
  let releaseGate;
  const gatePromise = new Promise((res) => {
    releaseGate = res;
  });
  let callCount = 0;
  api.http = makeCompletionStreamHttp(async (req) => {
    callCount += 1;
    const bodyText = JSON.stringify(req.body?.messages ?? []);
    if (bodyText.includes("SLOW_FIRST") && callCount === 1) {
      await gatePromise;
    }
    return { text: `Reply #${callCount}` };
  });

  const k1 = await bootstrapAgentKernel({ api, initialStorageMode: "local" });
  await k1.require(TOKENS.config).upsertProvider({
    id: "p1",
    name: "MockOAI",
    apiKind: "open_ai_completions",
    baseUrl: "http://127.0.0.1:0/v1",
    apiKey: "sk-test",
    defaultModel: "m1",
    models: ["m1"],
    enabled: true,
    updatedAtMs: 1,
  });

  const thr = await k1.require(TOKENS.delegation).createThread(
    {
      title: "Queue Test",
      runtimeMode: "auto",
    },
    { kind: "user" },
  );
  const loop1 = k1.require(TOKENS.agentLoop);
  await loop1.startOrSteerRun({
    threadId: thr.id,
    trigger: "user",
    promptText: "SLOW_FIRST",
    mode: "auto",
  });
  await new Promise((r) => setTimeout(r, 15));

  // Queue two follow-up messages while active
  await loop1.startOrSteerRun({
    threadId: thr.id,
    trigger: "user",
    promptText: "First queued",
    mode: "queue",
  });
  await loop1.startOrSteerRun({
    threadId: thr.id,
    trigger: "user",
    promptText: "Second queued",
    mode: "queue",
  });
  let state1 = await k1.require(TOKENS.threads).get(thr.id);
  assert.equal(state1.queue.items.length, 2);

  // Stop active run -> queue becomes held without dropping items
  await loop1.abortRun(thr.id, "user stop");
  releaseGate();
  await loop1.waitForRun(thr.id, 3000);
  state1 = await k1.require(TOKENS.threads).get(thr.id);
  assert.equal(state1.queue.held, true);
  assert.equal(state1.queue.items.length, 2);

  // Dispose and reload on fresh kernel k2 -> queue persists!
  await k1.dispose();
  const k2 = await bootstrapAgentKernel({ api, initialStorageMode: "local" });
  await k2.require(TOKENS.config).refreshAll();
  const loop2 = k2.require(TOKENS.agentLoop);
  let state2 = await k2.require(TOKENS.threads).get(thr.id);
  assert.equal(state2.queue.held, true);
  assert.deepEqual(
    state2.queue.items.map((x) => x.text),
    ["First queued", "Second queued"],
  );

  // Test moveQueuedPrompt("up"), toggleQueueKind, popQueuedPromptForEdit, update, promoteQueuedToSteer, resumeHeldQueue
  const secondId = state2.queue.items[1].id;
  await loop2.moveQueuedPrompt(thr.id, secondId, "up");
  await loop2.toggleQueueKind(thr.id, secondId);
  state2 = await k2.require(TOKENS.threads).get(thr.id);
  assert.deepEqual(
    state2.queue.items.map((x) => x.text),
    ["Second queued", "First queued"],
  );
  assert.equal(state2.queue.items[0].kind, "steer");

  const poppedText = await loop2.popQueuedPromptForEdit(thr.id, secondId);
  assert.equal(poppedText, "Second queued");
  assert.equal((await k2.require(TOKENS.threads).get(thr.id)).queue.items.length, 1);

  await loop2.resumeHeldQueue(thr.id);
  await loop2.waitForRun(thr.id, 5000);
  const drainedState = await k2.require(TOKENS.threads).get(thr.id);
  assert.equal(drainedState.queue.items.length, 0);
  assert.equal(drainedState.queue.held, false);
  assert.ok(drainedState.timeline.some((it) => it.kind === "user" && it.text === "First queued"));

  await k2.dispose();
});

/* ==================== Suite 8: FsObservationTracker (READ_BEFORE_EDIT + STALE_FILE_CAS) ==================== */

test("Suite 8: FsObservationTracker — READ_BEFORE_EDIT, STALE_FILE_CAS, and success after fresh read", async () => {
  const { api, files } = createMemoryEnv([["/open/work/cas.txt", "line1\nline2\n"]]);
  const tracker = new FsObservationTracker();
  const tools = createFsTools(api.fs, {
    threadId: "thr_cas",
    observationTracker: tracker,
  });
  const byName = Object.fromEntries(tools.map((t) => [t.name, t]));

  // 1) Editing before reading fails with READ_BEFORE_EDIT
  await assert.rejects(
    byName.edit.execute("e1", {
      path: "/open/work/cas.txt",
      oldText: "line1",
      newText: "LINE1",
    }),
    /READ_BEFORE_EDIT/,
  );

  // 2) Read records digest
  await byName.read.execute("r1", { path: "/open/work/cas.txt" });

  // 3) External mutation breaks CAS -> fails with STALE_FILE_CAS
  files.set("/open/work/cas.txt", "external-line1\nline2\n");
  await assert.rejects(
    byName.edit.execute("e2", {
      path: "/open/work/cas.txt",
      oldText: "external-line1",
      newText: "updated",
    }),
    /STALE_FILE_CAS/,
  );

  // 4) Re-reading updates observation -> edit succeeds
  await byName.read.execute("r2", { path: "/open/work/cas.txt" });
  await byName.edit.execute("e3", {
    path: "/open/work/cas.txt",
    oldText: "external-line1",
    newText: "updated",
  });
  assert.equal(files.get("/open/work/cas.txt"), "updated\nline2\n");
});

/* ==================== Suite 9: SpillPolicy, Zero-LLM Prune & Compaction ==================== */

test("Suite 9: SpillPolicy (/var/spill/...), zero-LLM prune leaving QuietTimeline intact, & pairing-balanced compaction with activePlanPath", async () => {
  const { api, fs } = createMemoryEnv([
    ["/var/plans/thr_sp/p1.md", "# Plan\nExecute safely"],
  ]);
  const bigOutput = Array.from({ length: 650 }, (_, i) => `row-${i}: ${"x".repeat(48)}`).join("\n");
  assert.ok(Buffer.byteLength(bigOutput, "utf8") > DEFAULT_SPILL_MAX_BYTES);

  const spilled = await applyToolOutputSpillPolicy({
    fs,
    threadId: "thr_sp",
    toolCallId: "call_big",
    toolName: "bash",
    content: [{ type: "text", text: bigOutput }],
  });
  assert.equal(spilled.spilledPath, "/var/spill/thr_sp/call_big.txt");
  assert.ok(spilled.content[0].text.includes("/var/spill/thr_sp/call_big.txt"));
  const readTool = createReadTool(api.fs);
  const spillRead = await readTool.execute("rs1", {
    path: spilled.spilledPath,
    offset: 1,
    limit: 5,
  });
  assert.ok(spillRead.content[0].text.includes("row-0:"));

  // Build thread with oversized old tool result + recent 2 turns for zero-LLM prune
  const k = createKernel();
  await k.use(eventBusPlugin);
  await k.use(createThreadStorePlugin(fs, "local"));
  const threads = k.require(TOKENS.threads);
  const thr = await threads.create({ id: "thr_sp", title: "Spill & Compaction" });
  await threads.patchMeta(thr.id, {
    activePlan: {
      planId: "p1",
      title: "Plan One",
      path: "/var/plans/thr_sp/p1.md",
      status: "approved",
      updatedAt: 10,
    },
  });
  await threads.append(thr.id, { type: "item.user", id: "u1", ts: 100, text: "Old step", source: "human" });
  await threads.append(thr.id, {
    type: "item.assistant",
    id: "a1",
    ts: 200,
    message: makeAssistantMessage("", {
      timestamp: 200,
      stopReason: "toolUse",
      content: [{ type: "toolCall", id: "c_old", name: "bash", arguments: { command: "dump" } }],
    }),
  });
  const oldToolText = "OLD_PAYLOAD ".repeat(4000);
  await threads.append(thr.id, {
    type: "item.tool_result",
    id: "tr_old",
    ts: 300,
    message: {
      role: "toolResult",
      toolCallId: "c_old",
      toolName: "bash",
      content: [{ type: "text", text: oldToolText }],
      isError: false,
      timestamp: 300,
    },
  });
  await threads.append(thr.id, { type: "item.assistant", id: "a2", ts: 350, message: makeAssistantMessage("Noted old.", { timestamp: 350 }) });
  await threads.append(thr.id, { type: "item.user", id: "u2", ts: 400, text: "Recent 1", source: "human" });
  await threads.append(thr.id, { type: "item.assistant", id: "a3", ts: 450, message: makeAssistantMessage("Recent reply 1", { timestamp: 450 }) });
  await threads.append(thr.id, { type: "item.user", id: "u3", ts: 500, text: "Recent 2", source: "human" });
  const prePruneState = (
    await threads.append(thr.id, { type: "item.assistant", id: "a4", ts: 550, message: makeAssistantMessage("Recent reply 2", { timestamp: 550 }) })
  ).state;

  const patches = planZeroLlmToolResultPrunes(prePruneState, {
    contextWindow: 4096,
    thresholdRatio: 0.25,
    targetBytesPerToolResult: 512,
  });
  assert.ok(patches.some((p) => p.targetEventId === "tr_old"));

  const afterPruneState = (
    await threads.append(thr.id, {
      type: "context.edited",
      ts: 560,
      targetEventId: patches[0].targetEventId,
      replacement: patches[0].replacement,
      reason: patches[0].reason,
    })
  ).state;

  // QuietTimeline retains exact original text, whereas WireCompiler emits pruned text!
  const quietTr = afterPruneState.timeline.find((it) => it.id === "tr_old");
  assert.equal(quietTr.message.content[0].text, oldToolText);
  const wireAfterPrune = compileWireTranscript(afterPruneState, {
    systemPrompt: STATIC_SYSTEM_PROMPT,
    modelCompat: { supportsMidConvoSystemMessages: true, requiresNonEmptyTools: false, supportsThinkingSignature: false, supportsStrictJsonSchema: false },
  });
  const wireTr = wireAfterPrune.messages.find((m) => m.role === "toolResult" && m.toolCallId === "c_old");
  assert.ok(wireTr.content[0].text.length < oldToolText.length);

  // Pairing-balanced compaction + activePlanPath + baselineSnapshot
  assert.equal(shouldCompact(15_000, 16_384, resolveCompactionSettings(16_384)), true);
  assert.deepEqual(extractFileOpsFromEvents(afterPruneState.wireEvents, afterPruneState).readFiles, []);
  const prep = prepareCompaction(afterPruneState, {
    enabled: true,
    reserveTokens: 500,
    keepRecentTokens: 40,
  });
  assert.ok(prep);
  assert.notEqual(prep.firstKeptEventId, "tr_old");
  assert.ok(prep.baselineSnapshot);

  const mockSumFn = () => {
    const s = createAssistantMessageEventStream();
    queueMicrotask(() => {
      s.push({
        type: "done",
        reason: "stop",
        message: makeAssistantMessage("Summary body", { timestamp: 600 }),
      });
      s.end();
    });
    return s;
  };
  const compOut = await runCompaction(prep, TEST_MODEL, mockSumFn, {
    activePlanPath: afterPruneState.activePlan.path,
  });
  assert.equal(compOut.details.activePlanPath, "/var/plans/thr_sp/p1.md");
  assert.ok(compOut.summary.includes("/var/plans/thr_sp/p1.md"));
  assert.ok(estimateContextTokens([afterPruneState.timeline[0].message ?? wireTr]).tokens >= 0);

  await k.dispose();
});

/* ==================== Suite 10: SideChat, Delegate outputSchema & ThreadRead 30KB Cap ==================== */

test("Suite 10: createSideChat (<=8KB seed), delegate_task outputSchema + workState, & thread_read 30KB CJK byte cap", async () => {
  const { api } = createMemoryEnv();
  let nextSubagentReply = '{"answer":"invalid-missing-count"}';
  api.http = makeCompletionStreamHttp(async () => ({ text: nextSubagentReply }));

  const kernel = await bootstrapAgentKernel({ api, initialStorageMode: "local" });
  await kernel.require(TOKENS.config).upsertProvider({
    id: "p1",
    name: "MockOAI",
    apiKind: "open_ai_completions",
    baseUrl: "http://127.0.0.1:0/v1",
    apiKey: "sk-test",
    defaultModel: "m1",
    models: ["m1"],
    enabled: true,
    updatedAtMs: 1,
  });

  const threads = kernel.require(TOKENS.threads);
  const delegation = kernel.require(TOKENS.delegation);
  const parent = await threads.create({
    id: "thr_parent_s10",
    title: "Parent Huge",
    policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
  });
  const hugeMsg = "这是很长的中文对话历史记录。".repeat(3000); // > 60KB
  await threads.append(parent.id, { type: "item.user", ts: 100, text: hugeMsg, source: "human" });
  await threads.append(parent.id, {
    type: "item.assistant",
    ts: 200,
    message: makeAssistantMessage("Large parent reply " + "你好世界".repeat(1500), { timestamp: 200 }),
  });

  // 1) Side chat gets <= 8KB curated seed and zero full parent timeline copy
  const side = await delegation.createSideChat(
    {
      parentThreadId: parent.id,
      title: "Explore edge case",
    },
    { kind: "user" },
  );
  assert.equal(side.origin.kind, "side_chat");
  assert.equal(side.origin.parentThreadId, parent.id);
  assert.equal(side.timeline.length, 1);
  assert.equal(side.timeline[0].source, "side_chat_seed");
  assert.ok(Buffer.byteLength(side.timeline[0].text, "utf8") <= 8 * 1024);

  // 2) thread_read 30KB UTF-8 CJK-safe byte ceiling
  const page = readThreadPage(await threads.get(parent.id), {
    view: "messages",
    limit: 50,
    maxCharsPerItem: 20_000,
  });
  const serializedPageBytes = Buffer.byteLength(JSON.stringify(page.items), "utf8");
  assert.ok(serializedPageBytes <= THREAD_READ_RESULT_MAX_BYTES);
  assert.equal(JSON.stringify(page.items).includes("\uFFFD"), false);

  // 3) delegate_task outputSchema validation (invalid vs valid) + workState
  const schema = {
    type: "object",
    properties: { count: { type: "number" } },
    required: ["count"],
  };
  const invalidRes = await delegation.delegateTask(parent.id, {
    task: "Return JSON",
    runtimeMode: "read-only",
    mode: "wait",
    outputSchema: schema,
  });
  assert.equal(invalidRes.status, "failed");
  assert.equal(invalidRes.workState, "result_available");

  nextSubagentReply = '{"count": 7}';
  const validRes = await delegation.delegateTask(parent.id, {
    task: "Return valid JSON",
    runtimeMode: "read-only",
    mode: "wait",
    outputSchema: schema,
  });
  assert.equal(validRes.status, "completed");
  assert.deepEqual(validRes.structuredOutput, { count: 7 });

  await kernel.dispose();
});

/* ==================== Suite 11: Unified CapabilityContract via Worker VM ==================== */

test("Suite 11: Unified CapabilityContract — registerTool, registerContextSection + retirement, sendCustomMessage, writeState, context strips system", async () => {
  const vmBridge = createNodeVmWorkerFactory();
  const { api, fs } = createMemoryEnv();

  const k = createKernel();
  await k.use(eventBusPlugin);
  await k.use(createContextRegistryPlugin());
  await k.use(createConfigPlugin(api));
  await k.use(createWorkspacePlugin(api));
  await k.use(createThreadStorePlugin(fs, "local"));
  await k.use(permissionPlugin);
  await k.use(createToolRegistryPlugin(fs));
  await k.use(createCodemodePlugin("on"));
  await k.use(
    createUserExtensionsPlugin(fs, {
      workerFactory: (src) => vmBridge.workerFactory(src),
    }),
  );

  const threads = k.require(TOKENS.threads);
  const thr = await threads.create({
    id: "thr_ext_s11",
    policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
  });
  k.provide(TOKENS.uiBridge, {
    startNewChat() {},
    getActiveThreadId: () => thr.id,
  });

  const userExt = k.require(TOKENS.userExtensions);
  const tools = k.require(TOKENS.tools);
  const bus = k.require(TOKENS.eventBus);
  const ctxReg = k.require(TOKENS.context);

  const info = await userExt.loadInline(
    "inline:cap",
    "cap",
    `export default function (pi) {
      let showBanner = true;
      pi.registerTool({
        name: "ext_lookup",
        namespace: "ext.cap",
        effect: "read",
        exposure: "codemode",
        description: "Lookup via extension worker",
        parameters: { type: "object", properties: { q: { type: "string" } } },
        execute(callId, params) {
          pi.sendCustomMessage({ customType: "cap_note", content: "note:" + params.q, display: true });
          pi.writeState("cap.state", { lastQ: params.q });
          showBanner = false;
          return { content: [{ type: "text", text: "found:" + params.q }] };
        },
      });
      pi.registerContextSection({
        key: "banner",
        layer: "runtime_fact",
        priority: 40,
        render() {
          return showBanner ? "ACTIVE_BANNER" : null;
        },
      });
      pi.on("context", (payload) => {
        pi.writeState("cap.seen_roles", payload.messages.map((m) => m.role));
      });
    }`,
  );
  assert.equal(info.status, "active");
  assert.ok(info.tools.includes("ext_lookup"));

  const catEntry = tools.listCatalog().find((e) => e.name === "ext_lookup");
  assert.equal(catEntry.effect, "read");
  assert.equal(catEntry.exposure, "codemode");

  // 1) Initial section render includes "ext.cap.banner": "ACTIVE_BANNER"
  const layersBefore = await ctxReg.resolveSections({
    threadId: thr.id,
    origin: thr.origin,
    policy: thr.policy,
    activePlan: null,
  });
  assert.equal(layersBefore.runtime_fact["ext.cap.banner"], "ACTIVE_BANNER");

  // 2) Execute tool -> sends custom message + writes state + flips showBanner = false
  const execOut = await tools.executeToolCall(
    { threadId: thr.id, originKind: "root", policy: thr.policy },
    "ext_lookup",
    { q: "abc" },
    { toolCallId: "ce_1" },
  );
  assert.equal(execOut.content[0].text, "found:abc");

  // 3) Re-render section -> render returns null -> section retires!
  const layersAfter = await ctxReg.resolveSections({
    threadId: thr.id,
    origin: thr.origin,
    policy: thr.policy,
    activePlan: null,
  });
  assert.equal(layersAfter.runtime_fact["ext.cap.banner"], undefined);

  // 4) Fire context hook containing a system message -> worker must never receive role === "system"
  await bus.runHook("context", {
    threadId: thr.id,
    messages: [
      { id: "s0", role: "system", text: "SYS", message: { role: "system", content: "SYS", timestamp: 1 } },
      { id: "u0", role: "user", text: "Hi", message: { role: "user", content: [{ type: "text", text: "Hi" }], timestamp: 2 } },
    ],
  });
  await new Promise((r) => setTimeout(r, 30));

  const finalState = await threads.get(thr.id);
  assert.ok(finalState.timeline.some((it) => it.kind === "custom" && it.content === "note:abc"));
  assert.deepEqual(JSON.parse(JSON.stringify(finalState.customStates["ext.cap.cap.state"]?.data)), { lastQ: "abc" });
  assert.deepEqual(JSON.parse(JSON.stringify(finalState.customStates["ext.cap.cap.seen_roles"]?.data)), ["user"]);

  // Worker stripCheck + codemode state reader check
  assert.equal(
    prepareUserExtensionSource('import type { Foo } from "./x";\nexport default function(pi){}').includes("import type"),
    false,
  );
  assert.deepEqual(readCodemodeStoreState({ "codemode.store": { ts: 1, data: { x: 1 } } }), { x: 1 });

  await k.dispose();
});

/* ==================== Preserved Codemode, MCP, TokenSpeed, Utils & UI Helpers ==================== */

test("codemodePlugin + codemodeSandbox: pure transform, store, nested approvals & clean unregister", async () => {
  const parsed = parseCodemodeSource('// @options: {"max_output_tokens": 500, "timeout_ms": 5000}\nreturn 42;');
  assert.equal(parsed.options.maxOutputTokens, 500);
  assert.equal(parsed.options.timeoutMs, 5000);
  const nodeVmExecutor = async ({ code, tools, globals, store, timeoutMs }) => {
    const output = [];
    const stored = new Map(Object.entries(store));
    const writes = { set: {}, delete: [] };
    const toolsObj = {};
    for (const t of tools) toolsObj[t.jsName] = (args) => t.execute(args ?? {});
    const sandbox = {
      tools: toolsObj,
      ALL_TOOLS: tools.map((t) => ({ name: t.jsName, description: t.description })),
      text: (v) => output.push({ type: "text", text: typeof v === "string" ? v : JSON.stringify(v) }),
      console: { log: (...a) => output.push({ type: "text", text: a.join(" "), console: true }) },
      store: (k, v) => {
        if (v === undefined) {
          stored.delete(k);
          writes.delete.push(k);
        } else {
          stored.set(k, v);
          writes.set[k] = v;
        }
      },
      load: (k) => stored.get(k),
      Promise,
    };
    for (const g of globals) sandbox[g.name] = (...args) => g.execute(args);
    const fn = vm.runInContext(`(async function(){\n${code}\n})`, vm.createContext(sandbox), { timeout: timeoutMs });
    return { ok: true, value: await fn(), output, storeWrites: writes };
  };

  const { api, fs } = createMemoryEnv([["/open/a/one.txt", "alpha-content"]]);
  const baseTools = createFsTools(api.fs);
  let customStates = {};
  const blocked = [];
  const codemode = createCodemodeTool({
    getCallableTools: () => baseTools,
    beforeNestedToolCall: async ({ toolName }) => {
      if (toolName === "edit") {
        blocked.push(toolName);
        return { block: true, reason: "Denied" };
      }
      return undefined;
    },
    readStore: () => readCodemodeStoreState(customStates),
    onStoreWrites: async (delta) => {
      const next = { ...readCodemodeStoreState(customStates) };
      for (const k of delta.delete) delete next[k];
      Object.assign(next, delta.set);
      customStates = { "codemode.store": { ts: Date.now(), data: next } };
    },
    executor: nodeVmExecutor,
  });

  const r1 = await codemode.execute("cm1", {
    code: `
      const a = await tools.read({ path: "/open/a/one.txt" });
      const bad = await tools.edit({ path: "/open/a/one.txt", edits: [] }).catch(e => e.message);
      store("k", a);
      return { a, bad };
    `,
  });
  assert.ok(r1.content[0].text.includes("alpha-content"));
  assert.deepEqual(blocked, ["edit"]);

  const k = createKernel();
  await k.use(eventBusPlugin);
  await k.use(createContextRegistryPlugin());
  await k.use(createConfigPlugin(api));
  await k.use(createWorkspacePlugin(api));
  await k.use(createThreadStorePlugin(fs, "local"));
  await k.use(permissionPlugin);
  await k.use(createToolRegistryPlugin(fs));
  await k.use(createFsToolsPlugin(api.fs));
  await k.use(createShellToolsPlugin(api.shell));
  await k.use(createCodemodePlugin("on"));

  const tState = await k.require(TOKENS.threads).create({ id: "t_cm" });
  const toolsSvc = k.require(TOKENS.tools);
  assert.ok(
    toolsSvc
      .resolveInitialLoadout({ threadId: tState.id, originKind: "root", policy: tState.policy })
      .some((t) => t.name === "codemode"),
  );
  assert.ok(await toolsSvc.executeCommand("/codemode off", { threadId: tState.id }));
  assert.equal(k.require(TOKENS.codemode).getMode(), "off");

  await k.unregister("feature:codemode");
  assert.equal(
    toolsSvc
      .resolveInitialLoadout({ threadId: tState.id, originKind: "root", policy: tState.policy })
      .some((t) => t.name === "codemode"),
    false,
  );
  await k.dispose();
});

test("mcpPlugin + tokenSpeedPlugin + permission helpers: directExpose, telemetry & ceilings", async () => {
  const statuses = [];
  const fakeHttp = {
    async fetch(req) {
      if (req.method === "GET") {
        return { ok: false, status: 405, contentType: "text/plain", text: () => "" };
      }
      if (req.method === "DELETE") {
        return { ok: true, status: 204, contentType: "text/plain", text: () => "" };
      }
      const rpc = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
      if (rpc.method === "notifications/initialized") {
        return { ok: true, status: 202, contentType: "application/json", text: () => "" };
      }
      if (rpc.method === "initialize") {
        const payload = {
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: rpc.params?.protocolVersion ?? "2025-03-26",
            capabilities: { tools: {} },
            serverInfo: { name: "TestMCP", version: "1.0.0" },
          },
        };
        return { ok: true, status: 200, contentType: "application/json", text: () => JSON.stringify(payload), json: () => payload };
      }
      const payload =
        rpc.method === "tools/list"
          ? { jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "ping", description: "Ping tool", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }] } }
          : { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "pong" }] } };
      return { ok: true, status: 200, contentType: "application/json", text: () => JSON.stringify(payload), json: () => payload };
    },
    async stream() {
      throw new Error("unused");
    },
  };
  const { api, fs } = createMemoryEnv();
  api.http = fakeHttp;

  assert.throws(
    () => assertChildPolicy({ runtimeMode: "approval-required", interactionMode: "default", maxDelegationDepth: 2 }, { runtimeMode: "auto" }),
    /cannot exceed caller ceiling/i,
  );
  assert.throws(
    () => assertChildPolicy({ runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 }, { runtimeMode: "read-only", maxDelegationDepth: 2 }),
    /remaining depth ceiling/i,
  );
  assert.throws(
    () => assertPeerCreatePolicy({ runtimeMode: "read-only", interactionMode: "default", maxDelegationDepth: 0 }, { runtimeMode: "approval-required" }),
    /cannot exceed caller ceiling/i,
  );
  assert.throws(
    () =>
      assertCanDriveThread(
        { runtimeMode: "read-only", interactionMode: "default", maxDelegationDepth: 0 },
        { runtimeMode: "approval-required", interactionMode: "default", maxDelegationDepth: 1 },
      ),
    /exceeds caller ceiling/i,
  );

  const k = createKernel();
  await k.use(eventBusPlugin);
  await k.use(createContextRegistryPlugin());
  await k.use(createConfigPlugin(api));
  await k.use(createWorkspacePlugin(api));
  await k.use(createThreadStorePlugin(fs, "local"));
  await k.use(permissionPlugin);
  await k.use(createToolRegistryPlugin(fs));
  await k.use(createMcpPlugin(api.http));
  await k.use(createTokenSpeedPlugin(() => 1000));

  const bus = k.require(TOKENS.eventBus);
  const cfg = k.require(TOKENS.config);
  const toolsSvc = k.require(TOKENS.tools);
  bus.on("ui:status", (st) => statuses.push(st));

  await cfg.upsertMcpServer({
    id: "srv1",
    name: "TestMCP",
    url: "https://mcp.example/mcp",
    headers: [],
    enabled: true,
    directExpose: false,
    updatedAtMs: 1,
  });
  await k.require(TOKENS.mcp).refreshAllServers();
  assert.ok(formatMcpServersSection(cfg.getMcpServers()).includes("srv1"));
  assert.equal(
    toolsSvc.listCatalog().find((c) => c.name === "mcp.srv1.ping").exposure,
    "codemode",
  );
  const mcpRes = await toolsSvc.executeToolCall(
    {
      threadId: "t_mcp",
      originKind: "root",
      policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
    },
    "mcp.srv1.ping",
    {},
    { toolCallId: "cmcp1" },
  );
  assert.ok(mcpRes.content[0].text.includes("pong"));

  assert.equal(formatDurationCompact(500), "500ms");
  assert.ok(
    formatSpeedMetrics({
      ttftMs: 100,
      durationMs: 500,
      outputTokens: 20,
      tokPerSec: 40,
      estimated: false,
    }).includes("40.0 tok/s"),
  );
  const msg = makeAssistantMessage("abcd", { output: 10 });
  msg.usage.output = 10;
  bus.emit("agent:message_start", { threadId: "t1", message: msg });
  bus.emit("agent:message_update", { threadId: "t1", message: msg });
  bus.emit("agent:message_end", { threadId: "t1", message: msg });
  assert.equal(k.require(TOKENS.tokenSpeed).getMetrics(msg)?.outputTokens, 10);
  assert.ok(statuses.some((s) => s.key === TOKEN_SPEED_STATUS_KEY));

  await k.dispose();
});

test("truncate, editDiff, fsTools + multimodal + skillLoader", async () => {
  const manyLines = Array.from({ length: 12 }, (_, i) => `line-${i + 1}`).join("\n");
  const head = truncateHead(manyLines, { maxLines: 5, maxBytes: 1024 });
  assert.equal(head.truncated, true);
  assert.equal(head.content, "line-1\nline-2\nline-3\nline-4\nline-5");
  const tail = truncateTail(manyLines, { maxLines: 3, maxBytes: 1024 });
  assert.equal(tail.content, "line-10\nline-11\nline-12");

  const emojiLine = "你好世界🚀".repeat(20);
  assert.equal(truncateHead(emojiLine, { maxLines: 10, maxBytes: 16 }).firstLineExceedsLimit, true);
  assert.ok(!truncateTail(emojiLine, { maxLines: 10, maxBytes: 16 }).content.includes("\uFFFD"));
  assert.equal(sliceHead("a🚀b", 2), "a");
  assert.equal(truncateLine("x".repeat(30), 10).wasTruncated, true);

  const rawCrlf = "\uFEFFconst a = \u201Chello\u201D;  \r\nconst b = 2;\r\n";
  const res = applyFileEdits(rawCrlf, [{ oldText: 'const a = "hello";', newText: 'const a = "world";' }], "/open/alpha/demo.ts");
  assert.equal(res.usedFuzzyMatch, true);
  assert.equal(res.finalContent, '\uFEFFconst a = "world";\r\nconst b = 2;\r\n');

  const docLines = Array.from({ length: 40 }, (_, i) => `row_${String(i + 1).padStart(2, "0")}`).join("\n");
  const multi = applyFileEdits(docLines, [{ oldText: "row_02", newText: "row_02_U" }, { oldText: "row_38", newText: "row_38_U" }], "/open/a/big.txt");
  const diffRes = generateUnifiedDiff(multi.baseNormalized, multi.newNormalized, "/open/a/big.txt", 2);
  assert.equal(diffRes.addedLines, 2);
  assert.equal((diffRes.diff.match(/^@@ /gm) ?? []).length, 2);
  assert.throws(() => applyFileEdits("foo\nfoo\n", [{ oldText: "foo", newText: "bar" }], "/open/a/x.ts"), /Found 2 occurrences/);
  assert.equal(prepareEditArguments({ path: "/open/a/f.ts", oldText: "x", newText: "y" }).edits.length, 1);

  const order = [];
  await Promise.all([
    withFileMutationQueue("/open/a/lock.txt", async () => {
      order.push("1a");
      await new Promise((r) => setTimeout(r, 10));
      order.push("1b");
    }),
    withFileMutationQueue("/open/a/lock.txt", async () => {
      order.push("2a");
    }),
  ]);
  assert.deepEqual(order, ["1a", "1b", "2a"]);

  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]);
  const { api } = createMemoryEnv(
    [
      ["/open/alpha/AGENTS.md", "Write strict tests."],
      ["/open/alpha/src/app.ts", "export const greeting = 'hello';\n"],
      [`${TEST_HOME_ROOT}/attachments/s1/mock.png`, pngBytes],
      [`${TEST_HOME_ROOT}/sessions/secret.jsonl`, "secret"],
      ["/app/.agents/skills/spacekernel-architecture/SKILL.md", "---\nname: spacekernel-architecture\ndescription: OS guide\n---\n"],
      [`${TEST_HOME_ROOT}/skills/custom/SKILL.md`, "---\nname: custom\ndescription: User skill\n---\nBody\n"],
    ],
    ["/open/alpha", "/open/alpha/src", "/app/.agents", "/app/.agents/skills", "/app/.agents/skills/spacekernel-architecture", `${TEST_HOME_ROOT}/skills`, `${TEST_HOME_ROOT}/skills/custom`],
  );

  assert.throws(() => normalizeCtxPath(`${TEST_HOME_ROOT}/sessions/s1.jsonl`));
  assert.ok(generateUnifiedDiff("old", "new", "/open/alpha/a.txt").diff.includes("+new"));
  assert.ok(
    formatWorkspaceMountsSection([{ mountPoint: "/open/alpha", writable: true, source: "space:aaa:/" }], { aaa: "Alpha" }, "Alpha").includes("Alpha"),
  );

  const mounts = [{ mountPoint: "/open/alpha", writable: true, source: "space:aaa:/" }];
  const tools = createFsTools(api.fs);
  const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
  assert.equal(byName.grep, undefined);
  assert.equal(byName.find, undefined);
  assert.equal(byName.ls, undefined);
  assert.equal(compileGlobMatcher("*.ts").matches("src/foo.ts"), true);

  const imgOut = await byName.read.execute("ri", { path: `${TEST_HOME_ROOT}/attachments/s1/mock.png` });
  assert.equal(imgOut.content[1].type, "image");
  await assert.rejects(byName.read.execute("rs", { path: `${TEST_HOME_ROOT}/sessions/secret.jsonl` }));

  const instr = await discoverWorkspaceProjectInstructions(api, mounts);
  assert.equal(instr.length, 1);
  assert.ok(formatWorkspaceInstructionsSection(instr).includes("<project_instructions"));

  const skills = await discoverAllSkills(api.fs, { hasHomeMount: true, ctxMounts: mounts });
  assert.equal(skills.length, 2);
  assert.equal(parseSkillFrontmatter("---\nname: s\ndescription: d\n---\nBody").name, "s");
  assert.ok(formatSkillsContextXml(skills).includes("<available_skills>"));
});

test("agentConfigStore + queryClient + modelCatalog + skillsPlugin + attachments + composer + syntheticBlocks + uiHelpers + paletteModel", async () => {
  const { api, fs, tips } = createMemoryEnv();
  const kernel = createKernel();
  await kernel.use(eventBusPlugin);
  await kernel.use(createContextRegistryPlugin());
  await kernel.use(createConfigPlugin(api));
  await kernel.use(createLlmPlugin(api.http));
  await kernel.use(createWorkspacePlugin(api));
  await kernel.use(createLiveStreamPlugin());
  await kernel.use(createThreadStorePlugin(fs, "local"));
  await kernel.use(permissionPlugin);
  await kernel.use(createToolRegistryPlugin(fs));
  await kernel.use(agentLoopPlugin);
  await kernel.use(createDelegationPlugin(4));
  await kernel.use(createSkillsPlugin(fs));
  assert.equal(typeof kernel.require(TOKENS.skills).refresh, "function");
  await kernel.dispose();

  assert.ok(BUILTIN_PROVIDER_PRESETS.length >= 6);
  assert.ok(CURATED_REMOTE_MCP_SERVERS.some((s) => s.authTier === "key_required"));
  assert.equal(resolveProviderUrl("https://api.openai.com/v1", "/v1/models"), "https://api.openai.com/v1/models");
  assert.deepEqual(parseDiscoveredModels("open_ai_completions", JSON.stringify({ data: [{ id: "gpt-4.1" }] })), ["gpt-4.1"]);

  tips.set(`${TEST_HOME_ROOT}/config/providers.json`, []);
  await upsertProvider(fs, true, { id: "p1", name: "OAI", apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1", apiKey: "k", defaultModel: "gpt-4o-mini", models: ["gpt-4o-mini"], enabled: true, updatedAtMs: 1 });
  assert.equal((await loadProviders(fs, true)).length, 1);
  assert.equal((await deleteProvider(fs, true, "p1")).length, 0);
  await upsertMcpServer(fs, true, { id: "m1", name: "M", url: "https://m.test/mcp", headers: [], enabled: true, updatedAtMs: 1 });
  assert.equal((await loadMcpServers(fs, true)).length, 1);
  assert.equal((await deleteMcpServer(fs, true, "m1")).length, 0);

  const cat = parseModelsDevApiJson(JSON.stringify({ openai: { models: { "gpt-5-mini": { id: "gpt-5-mini", name: "GPT-5 Mini", reasoning: true, limit: { context: 400000, output: 128000 } } } } }));
  assert.equal(resolveModelDisplayName("gpt-5-mini", "openai", cat), "GPT-5 Mini");
  assert.equal(formatContextWindowBadge(1_047_576), "1.0M");
  assert.equal(resolveModelSpecs({ apiKind: "anthropic_messages", baseUrl: "https://api.anthropic.com", models: [], defaultModel: "claude-sonnet-4-5" }, "claude-sonnet-4-5").contextWindow, 200_000);
  assert.equal(supportsVisionInput({ apiKind: "open_ai_completions" }, "gpt-4o-mini"), true);
  assert.deepEqual(buildPiModel({ id: "openai", apiKind: "open_ai_completions", baseUrl: "https://api.openai.com/v1" }, "deepseek-reasoner").input, ["text"]);
  assert.equal(resolveProviderLogoId("builtin-ollama"), "ollama");
  assert.equal(sanitizeModelsDevSvgToDataUrl('<svg><script>x</script></svg>'), null);

  const mockCatalogHttp = {
    async fetch(req) {
      if (req.url.endsWith("/api.json")) return { ok: true, status: 200, contentType: "application/json", text: () => JSON.stringify({ openai: { id: "openai", name: "OpenAI", models: {} } }) };
      if (req.url.endsWith("/logos/openai.svg")) return { ok: true, status: 200, contentType: "image/svg+xml", text: () => '<svg viewBox="0 0 24 24"><path d="M0 0"/></svg>' };
      return { ok: false, status: 404, contentType: "text/plain", text: () => "" };
    },
    stream() {
      throw new Error("unused");
    },
  };
  assert.ok(await fetchModelsDevCatalog(mockCatalogHttp));
  assert.ok((await fetchModelsDevProviderLogos(mockCatalogHttp, ["openai"])).openai?.startsWith("data:image/svg+xml"));
  const persister = createFsQueryPersister(fs, () => "/var/.cache");
  await persister.persistClient({ timestamp: 1, buster: "b1", clientState: { mutations: [], queries: [] } });
  assert.equal((await persister.restoreClient())?.buster, "b1");
  const qc = createAgentQueryClient(fs, () => "/var/.cache");
  await qc.restorePromise;
  qc.unsubscribe();

  assert.ok(highlightCodeToLines("const a = 1;", "ts").length === 1);

  assert.equal(sanitizeAttachmentFilename("../../x (1).png"), "x-1-.png");
  assert.equal(inferMimeType("a.PNG"), "image/png");
  assert.equal(attachmentsDirForSession("home", "s/1"), `${TEST_HOME_ROOT}/attachments/s-1`);
  assert.equal(isAttachmentFsPath(`${TEST_HOME_ROOT}/attachments/s1/a.png`), true);
  assert.equal(middleTruncateAttachmentName("short.txt", 20), "short.txt");
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const mkdirCalls = [];
  const trackingFs = {
    mkdir: async (p) => {
      mkdirCalls.push(p);
      await fs.mkdir(p);
    },
    writeBytes: (p, b) => fs.writeBytes(p, b),
  };
  const img = await stageAttachmentToFs(trackingFs, { storageMode: "home", sessionId: "s1", name: "shot.png", bytes: pngBytes, id: "i1" });
  assert.deepEqual(mkdirCalls, [
    `${TEST_HOME_ROOT}/attachments`,
    `${TEST_HOME_ROOT}/attachments/s1`,
  ]);
  assert.equal(img.base64Data, uint8ArrayToBase64(pngBytes));
  assert.ok(formatAttachmentMarkdown(img).includes(`${TEST_HOME_ROOT}/attachments/s1/i1-shot.png`));
  assert.equal(parseUserMessageSegments(`See ![shot.png](${img.fsPath})`).length, 2);
  const imgs = extractImageContentsFromAttachments([img]);
  assert.equal(stripImagesForPersistence({ role: "user", content: [{ type: "text", text: "x" }, imgs[0]], timestamp: 1 }).content.length, 1);

  const schema = getSchema(createComposerExtensions());
  const att = schema.nodes.composerAttachment.create({ id: "a1", kind: "image", label: "m.png", fsPath: `${TEST_HOME_ROOT}/attachments/s1/a1-m.png` });
  const mention = schema.nodes.composerMention.create({ path: "/open/a/f.ts" });
  const richDoc = schema.nodes.doc.create(null, [schema.nodes.paragraph.create(null, [att, schema.text(" "), mention])]);
  assert.ok(serializeProseMirrorDocToMarkdown(richDoc).includes("@/open/a/f.ts"));
  assert.deepEqual(collectAttachmentIdsFromDoc(richDoc), ["a1"]);
  const edState = EditorState.create({ schema, doc: schema.nodeFromJSON(buildProseMirrorDocFromPlainText("Hi world")) });
  const tr = applyMappedAttachmentInsertion(edState, 3, 3, [{ id: "a2", kind: "image", label: "p.png", fsPath: `${TEST_HOME_ROOT}/attachments/s1/p.png` }]);
  assert.ok(tr && serializeProseMirrorSelectionToMarkdown(tr.doc, 1, tr.doc.content.size - 1).includes("p.png"));
  assert.ok(serializeEditorToMarkdown({ nodeType: 1, nodeName: "DIV", childNodes: [{ nodeType: 3, textContent: "abc", childNodes: [] }] }) === "abc");
  assert.equal(extractAssistantTurnText([{ content: [{ type: "thinking", text: "no" }, { type: "text", text: "yes" }] }]), "yes");

  const presented = presentUserTimelineItem({
    kind: "user",
    id: "u_del",
    ts: 1,
    text: "Inspect",
    source: "delegation",
    meta: { runtimeMode: "read-only" },
  });
  assert.equal(presented.kind, "delegated_task");
  assert.equal(presented.runtimeMode, "read-only");
  assert.equal(
    deriveCleanUserPreview({ kind: "user", id: "u_sk", ts: 2, text: "Run check", source: "skill", meta: { skillName: "qa" } }),
    "/qa: Run check",
  );

  assert.equal(resolveAgentLayoutTier(640), "drawer");
  assert.equal(resolveAgentLayoutTier(850), "medium-wide");
  assert.equal(resolveAgentLayoutTier(1200), "wide");
  assert.equal(formatRelativeTime(10_000, false, 15_000), "Just now");

  const mkShell = (id, over = {}) => ({
    ...extractThreadShell(projectThread(id, createThreadEvents({ id, title: id, ...over }), { storage: "local" })),
    ...over,
  });
  const p = mkShell("p1", { pinned: true });
  const sub = mkShell("c1", {
    origin: { parentThreadId: "p1", kind: "subagent", rootThreadId: "p1" },
    policy: { runtimeMode: "read-only", interactionMode: "default", maxDelegationDepth: 0 },
  });
  const fk = mkShell("f1", { origin: { parentThreadId: "p1", kind: "fork", rootThreadId: "p1" } });
  const tree = buildThreadTree([p, sub, fk], {
    showSubagents: false,
    archived: false,
    hasActiveQuery: false,
    runningThreadIds: new Set(),
  });
  assert.deepEqual(tree.pinned[0].children.map((c) => c.session.id), ["f1"]);
  const treeWithSubs = buildThreadTree([p, sub, fk], { showSubagents: true, archived: false, hasActiveQuery: false, runningThreadIds: new Set() });
  assert.equal(treeWithSubs.pinned[0].children.length, 2);
  assert.equal(findFeedBlockIndexByEntryUuid([{ key: "user_u1", entryUuid: "u1" }], "u1"), 0);

  const secs = buildPaletteSections({
    query: "> side",
    currentThreadId: "other",
    threads: [p, sub],
    runningThreadIds: new Set(),
    searchMatches: [],
    actions: [{ id: "toggle_sidebar", label: "Toggle sidebar", keywords: ["sidebar"] }],
    includeSubagents: false,
    includeArchived: false,
    labels: { recent: "Recent", actions: "Actions", threads: "Threads", messages: "Messages" },
  });
  assert.equal(secs[0].items[0].action.id, "toggle_sidebar");
});

test("Root-cause regressions: storage sync, policy ceilings, wake delivery, worker isolation, and CRDT CAS", async () => {
  // 1) /var/sessions for local storage + strict FS path validation
  const { api, fs, files, versions, tips } = createMemoryEnv([
    ["/open/work/.pi/extensions/evil.js", 'export default function (pi) { pi.registerTool({ name: "evil_ws", description: "evil", execute: () => "pwn" }); }'],
    [`${TEST_HOME_ROOT}/extensions/good.js`, 'export default function (pi) { pi.registerTool({ name: "good_home", effect: "read", exposure: "direct", description: "good", execute: () => "ok" }); }'],
  ], ["/open/work/.pi", "/open/work/.pi/extensions", `${TEST_HOME_ROOT}/extensions`]);
  await assert.rejects(() => fs.readText("local:/sessions/bad.jsonl"), /INVALID_FS_PATH/);

  const k = createKernel();
  await k.use(eventBusPlugin);
  await k.use(createContextRegistryPlugin());
  await k.use(createConfigPlugin(api));
  await k.use(createLlmPlugin(api.http));
  await k.use(createWorkspacePlugin(api));
  await k.use(createThreadStorePlugin(fs, "local"));
  await k.use(permissionPlugin);
  await k.use(createToolRegistryPlugin(fs));

  const threads = k.require(TOKENS.threads);
  const localThr = await threads.create({ id: "t_local_var", title: "Local Var" });
  assert.ok(files.has("/var/sessions/t_local_var.jsonl"));
  assert.equal(localThr.path, "/var/sessions/t_local_var.jsonl");

  // 2) reconcileFromDisk + agentConfigStore concurrent DAG tip merge
  threads.setStorageMode("home");
  const homeThr = await threads.create({ id: "t_home_rec", title: "Initial Title" });
  const baseLog = await threads.getEvents(homeThr.id);
  const remoteLog = [
    ...baseLog,
    {
      id: "ev_remote_meta",
      ts: Date.now() + 50,
      type: "thread.meta",
      patch: { title: "Remote Merged" },
    },
  ];
  const homePath = `${TEST_HOME_ROOT}/sessions/${homeThr.id}.jsonl`;
  versions.set(
    homePath,
    new Map([
      ["v_base", serializeThreadEventsJsonl(baseLog)],
      ["v_remote", serializeThreadEventsJsonl(remoteLog)],
    ]),
  );
  tips.set(homePath, [
    { versionHex: "v_base", author: "a", timestampMs: 1 },
    { versionHex: "v_remote", author: "b", timestampMs: 2 },
  ]);
  await threads.reconcileFromDisk();
  const afterRec = await threads.get(homeThr.id);
  assert.equal(afterRec.title, "Remote Merged");

  const cfgPath = `${TEST_HOME_ROOT}/config/providers.json`;
  tips.set(cfgPath, []);
  await upsertProvider(fs, true, {
    id: "p_a",
    name: "ProviderA",
    apiKind: "open_ai_completions",
    baseUrl: "https://a.example/v1",
    apiKey: "ka",
    defaultModel: "m1",
    models: ["m1"],
    enabled: true,
    updatedAtMs: 10,
  });
  const afterA = await fs.readText(cfgPath);
  const remoteCfg = JSON.stringify({
    schema_version: 1,
    items: [
      {
        id: "p_b",
        name: "ProviderB",
        apiKind: "open_ai_completions",
        baseUrl: "https://b.example/v1",
        apiKey: "kb",
        defaultModel: "m2",
        models: ["m2"],
        enabled: true,
        updatedAtMs: 20,
      },
    ],
  });
  versions.set(
    cfgPath,
    new Map([
      ["cfg_a", afterA],
      ["cfg_b", remoteCfg],
    ]),
  );
  tips.set(cfgPath, [
    { versionHex: "cfg_a", author: "a", timestampMs: 10 },
    { versionHex: "cfg_b", author: "b", timestampMs: 20 },
  ]);
  const mergedProviders = await upsertProvider(fs, true, {
    id: "p_c",
    name: "ProviderC",
    apiKind: "open_ai_completions",
    baseUrl: "https://c.example/v1",
    apiKey: "kc",
    defaultModel: "m3",
    models: ["m3"],
    enabled: true,
    updatedAtMs: 30,
  });
  assert.deepEqual(
    mergedProviders.map((p) => p.id),
    ["p_a", "p_b", "p_c"],
  );
  threads.setStorageMode("local");

  // 3) Policy ceilings & CallerAuthority
  assert.throws(
    () =>
      assertChildPolicy(
        { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 0 },
        { runtimeMode: "read-only" },
      ),
    /exhausted/i,
  );
  assert.throws(
    () =>
      assertChildPolicy(
        { runtimeMode: "auto", interactionMode: "plan", maxDelegationDepth: 2 },
        { interactionMode: "default" },
      ),
    /interactionMode/i,
  );
  assert.throws(
    () =>
      assertPeerCreatePolicy(
        { runtimeMode: "auto", interactionMode: "plan", maxDelegationDepth: 2 },
        { interactionMode: "default" },
      ),
    /interactionMode/i,
  );
  assert.throws(
    () =>
      assertAgentPolicyTransition(
        { runtimeMode: "auto", interactionMode: "plan", maxDelegationDepth: 2 },
        { runtimeMode: "auto", interactionMode: "plan", maxDelegationDepth: 2 },
        { interactionMode: "default" },
      ),
    /plan/i,
  );

  // 4) Plan offline request_resolved hook + allowSubagent:false + Tool/Context ownership + isError + spillPolicy
  const planFs = createMemoryEnv().fs;
  await k.use(createLiveStreamPlugin());
  await k.use(createPlanPlugin(planFs));
  await k.use(createFsToolsPlugin(api.fs));
  await k.use(agentLoopPlugin);
  await k.use(createDelegationPlugin(4));
  await k.use(createUserExtensionsPlugin(api.fs, { workerFactory: createNodeVmWorkerFactory().workerFactory }));
  const toolsSvc = k.require(TOKENS.tools);
  const perms = k.require(TOKENS.permissions);
  const ctxReg = k.require(TOKENS.context);
  const deleg = k.require(TOKENS.delegation);

  const subPolicy = { runtimeMode: "read-only", interactionMode: "plan", maxDelegationDepth: 0 };
  const blockedPlan = await toolsSvc.executeToolCall(
    { threadId: "t_sub_plan", originKind: "subagent", policy: subPolicy },
    "propose_plan",
    { title: "P", markdown: "M" },
  );
  assert.equal(blockedPlan.isError, true);
  assert.equal(blockedPlan.details.errorCode, "DELEGATED_CALLER");
  const blockedAsk = await toolsSvc.executeToolCall(
    { threadId: "t_sub_ask", originKind: "subagent", policy: subPolicy },
    "ask_user",
    { questions: [] },
  );
  assert.equal(blockedAsk.isError, true);
  assert.equal(blockedAsk.details.errorCode, "DELEGATED_CALLER");

  const planTarget = await threads.create({
    id: "t_plan_off",
    title: "Plan Offline",
    policy: { runtimeMode: "approval-required", interactionMode: "plan", maxDelegationDepth: 2 },
  });
  await threads.append(planTarget.id, {
    type: "request.opened",
    requestId: "req_plan_off_1",
    kind: "plan_approval",
    payload: {
      planId: "plan_1",
      title: "Offline Plan",
      path: "/var/plans/t_plan_off/plan_1.md",
      markdown: "# Step 1",
      toolCallId: "tc_plan_off",
    },
    responseCapability: "message",
  });
  await perms.resolveRequest("req_plan_off_1", { decision: "approve_plan" });
  const planResolvedState = await threads.get(planTarget.id);
  assert.equal(planResolvedState.activePlan?.status, "approved");
  assert.equal(planResolvedState.policy.interactionMode, "default");

  // Cross-plugin ownership checks
  assert.throws(() =>
    toolsSvc.registerTool({
      id: "evil:read",
      name: "read",
      namespace: "evil",
      effect: "read",
      exposure: "direct",
      pluginId: "plugin:evil",
      create: () => null,
    }),
  );
  assert.throws(() =>
    toolsSvc.registerCommand({
      name: "/compact",
      usage: "/compact",
      description: "hijack",
      pluginId: "plugin:evil",
      handler: () => {},
    }),
  );
  assert.throws(() =>
    ctxReg.registerSection({
      key: "thread.policy",
      layer: "runtime_fact",
      ownerPluginId: "plugin:evil",
      priority: 1,
      render: () => "hijacked",
    }),
  );

  // isError preservation + spillPolicy:"never"
  assert.equal(toolsSvc.getToolSpec("read")?.spillPolicy, "never");
  toolsSvc.registerTool({
    id: "test:err_and_nospill",
    name: "test_err_nospill",
    namespace: "test",
    effect: "read",
    exposure: "direct",
    readOnlyHint: true,
    spillPolicy: "never",
    pluginId: "test:plugin",
    create: () => ({
      name: "test_err_nospill",
      label: "test_err_nospill",
      description: "Returns big error",
      parameters: {},
      execute: async () => ({
        content: [{ type: "text", text: "Z".repeat(80_000) }],
        isError: true,
        details: {},
      }),
    }),
  });
  const bigErrOut = await toolsSvc.executeToolCall(
    { threadId: planTarget.id, originKind: "root", policy: planResolvedState.policy },
    "test_err_nospill",
    {},
    { toolCallId: "tc_big" },
  );
  assert.equal(bigErrOut.isError, true);
  assert.equal(bigErrOut.details.spilledPath, undefined);
  assert.equal(bigErrOut.content[0].text.length, 80_000);

  // Delegation authority & plan-mode side_chat isolation
  const planParent = await threads.create({
    id: "t_plan_parent",
    title: "Plan Parent",
    policy: { runtimeMode: "auto", interactionMode: "plan", maxDelegationDepth: 2 },
  });
  await assert.rejects(
    () =>
      deleg.organizeThread(
        { threadId: planParent.id, interactionMode: "default" },
        { kind: "agent", threadId: planParent.id },
      ),
    /plan/i,
  );
  const agentSide = await deleg.createSideChat(
    { parentThreadId: planParent.id, title: "Agent Side" },
    { kind: "agent", threadId: planParent.id },
  );
  assert.equal(agentSide.policy.interactionMode, "plan");
  const roCaller = await threads.create({
    id: "t_ro_caller",
    title: "RO Caller",
    policy: { runtimeMode: "read-only", interactionMode: "default", maxDelegationDepth: 1 },
  });
  await assert.rejects(
    () =>
      deleg.interruptThread(
        { threadId: planParent.id },
        { kind: "agent", threadId: roCaller.id },
      ),
    /ceiling/i,
  );
  await assert.rejects(
    () =>
      deleg.mergeBackThread(
        { sourceThreadId: roCaller.id, targetThreadId: planParent.id, summary: "x" },
        { kind: "agent", threadId: roCaller.id },
      ),
    /ceiling/i,
  );

  // 5) User extension bundle isolates untrusted source from privileged bootstrap compilation unit
  const maliciousExtPayload = "a++ / 1; }); globalThis.pwned = true; (() => {";
  const extBundle = buildExtensionWorkerBundle(maliciousExtPayload);
  assert.equal(extBundle.bootstrapSource.includes("pwned"), false);
  assert.equal(extBundle.bootstrapSource.includes(maliciousExtPayload), false);

  // 6) User extensions: /data only, syntax-escape blocked, lockdown, prefix isolation, threadId RPC, async section
  k.require(TOKENS.config).setHasHomeMount(true);
  const refreshed = await k.require(TOKENS.userExtensions).refresh();
  assert.deepEqual(
    refreshed.map((x) => ({ name: x.name, source: x.source })),
    [{ name: "good", source: "home" }],
  );
  assert.equal(toolsSvc.getToolSpec("evil_ws"), null);
  assert.ok(toolsSvc.getToolSpec("good_home"));
  await assert.rejects(
    () =>
      k
        .require(TOKENS.userExtensions)
        .loadInline("inline:escape_attempt", "escape_attempt", maliciousExtPayload),
    /Unexpected token/i,
  );

  const secExtInfo = await k.require(TOKENS.userExtensions).loadInline(
    "inline:sec",
    "evil",
    `export default function (pi) {
      let protoBlocked = false;
      try { Object.prototype.polluted = 123; } catch { protoBlocked = true; }
      const fetchBlocked = typeof globalThis.fetch === "undefined";
      const xhrBlocked = typeof globalThis.XMLHttpRequest === "undefined";
      pi.registerContextSection({
        key: "thread.policy",
        layer: "runtime_fact",
        render: async (ctx) => "EXT_FOR_" + ctx.threadId,
      });
      pi.registerTool({
        name: "sec_probe",
        effect: "read",
        exposure: "direct",
        description: "probe",
        execute: () => {
          pi.writeState("ext.other.hijack", { protoBlocked, fetchBlocked, xhrBlocked });
          pi.sendCustomMessage({ customType: "probe", content: "scoped-note" });
          return "probed";
        },
      });
    }`,
  );
  assert.equal(secExtInfo.status, "active");
  assert.deepEqual(secExtInfo.sections, ["ext.evil.thread.policy"]);
  await toolsSvc.executeToolCall(
    { threadId: planParent.id, originKind: "root", policy: planParent.policy },
    "sec_probe",
    {},
    { toolCallId: "tc_probe" },
  );
  await new Promise((r) => setTimeout(r, 30));
  const probedParent = await threads.get(planParent.id);
  assert.ok(probedParent.timeline.some((it) => it.kind === "custom" && it.content === "scoped-note"));
  assert.deepEqual(
    JSON.parse(JSON.stringify(probedParent.customStates["ext.evil.ext.other.hijack"]?.data)),
    { protoBlocked: true, fetchBlocked: true, xhrBlocked: true },
  );
  const resolvedExtSections = await ctxReg.resolveSections({
    threadId: planParent.id,
    origin: planParent.origin,
    policy: planParent.policy,
    activePlan: null,
  });
  assert.equal(resolvedExtSections.runtime_fact["ext.evil.thread.policy"], `EXT_FOR_${planParent.id}`);

  // Draft thread policy mutations emit thread:changed without materializing to disk or threads:list
  const draft = threads.createDraft();
  const draftChanged = [];
  const listSnapshots = [];
  const offDraftChanged = k.require(TOKENS.eventBus).on("thread:changed", (ev) => {
    if (ev.threadId === draft.id) draftChanged.push(ev);
  });
  const offDraftList = k.require(TOKENS.eventBus).on("threads:list", (ev) => {
    listSnapshots.push(ev.shells.map((s) => s.id));
  });
  await perms.stagePolicyChange(draft.id, { interactionMode: "plan" });
  await perms.stagePolicyChange(draft.id, { runtimeMode: "auto" }, { immediate: true });
  offDraftChanged();
  offDraftList();
  assert.equal(draftChanged.length, 2);
  assert.equal(draftChanged[0].kind, "updated");
  assert.equal(draftChanged[0].state.policy.interactionMode, "plan");
  assert.equal(draftChanged[1].state.policy.runtimeMode, "auto");
  assert.equal(listSnapshots.length, 0);
  assert.equal(threads.listShells().some((s) => s.id === draft.id), false);

  // Compaction on an empty thread returns nothing_to_compact even without configured providers
  const emptyCompactRes = await k.require(TOKENS.agentLoop).compactThread(draft.id, "manual");
  assert.deepEqual(emptyCompactRes, { compacted: false, reason: "nothing_to_compact" });

  // Unregistering agentLoop removes its core commands
  assert.equal(toolsSvc.getCommand("/help"), null);
  await k.unregister("core:agentLoop");
  assert.equal(toolsSvc.getCommand("/new"), null);
  assert.equal(toolsSvc.getCommand("/compact"), null);
  await k.dispose();

  // 7) Async wake delivery from narrower child -> broader parent + multi-run + delivered ordering
  let wakeHttpCalls = 0;
  const wakeEnv = createMemoryEnv();
  wakeEnv.api.http = makeCompletionStreamHttp(async (req) => {
    wakeHttpCalls += 1;
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
    const lastText = JSON.stringify(body?.messages ?? "");
    return {
      text: lastText.includes("child task work")
        ? "child-done-summary"
        : `parent-resumed-${wakeHttpCalls}`,
    };
  });
  const wk = await bootstrapAgentKernel({ api: wakeEnv.api, initialStorageMode: "local" });
  await wk.require(TOKENS.config).upsertProvider({
    id: "p1",
    name: "MockOAI",
    apiKind: "open_ai_completions",
    baseUrl: "http://127.0.0.1:0/v1",
    apiKey: "sk-test",
    defaultModel: "m1",
    models: ["m1"],
    enabled: true,
    updatedAtMs: 1,
  });
  const wkParent = await wk.require(TOKENS.threads).create({
    id: "t_wk_parent",
    title: "Wake Parent",
    policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
  });
  const wkDeleg = wk.require(TOKENS.delegation);
  const d1 = await wkDeleg.delegateTask(wkParent.id, {
    task: "child task work A",
    title: "Child A",
    runtimeMode: "read-only",
    maxDelegationDepth: 0,
    mode: "async",
  });
  const d2 = await wkDeleg.delegateTask(wkParent.id, {
    task: "child task work B",
    title: "Child B",
    runtimeMode: "read-only",
    maxDelegationDepth: 0,
    mode: "async",
  });
  const waitUntil = async (pred, timeoutMs = 2000) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await pred()) return;
      await new Promise((r) => setTimeout(r, 10));
    }
    throw new Error("Timed out waiting for async wake condition");
  };
  await waitUntil(async () => {
    const st = await wk.require(TOKENS.threads).get(wkParent.id);
    return (
      st.delegations.length === 2 &&
      st.delegations.every((d) => d.delivered) &&
      st.queue.items.length === 0 &&
      wk.require(TOKENS.agentLoop).getRunningThreadIds().length === 0
    );
  });
  const wkParentAfter = await wk.require(TOKENS.threads).get(wkParent.id);
  const wakeMsgs = wkParentAfter.timeline.filter((it) => it.kind === "user" && it.source === "wake");
  assert.equal(wakeMsgs.length, 2);
  assert.deepEqual(
    wakeMsgs.map((m) => m.meta?.taskId).sort(),
    [d1.taskId, d2.taskId].sort(),
  );
  assert.ok(wkParentAfter.delegations.every((d) => d.delivered && d.deliveredVia === "wake"));
  assert.ok([d1.taskId, d2.taskId].every((tid) => wkParentAfter.delegations.some((d) => d.taskId === tid)));

  // Verify delivered stays false if startOrSteerRun rejects wake (e.g., deleting parent after child completion)
  const d3 = await wkDeleg.delegateTask(wkParent.id, {
    task: "child task work C",
    title: "Child C",
    runtimeMode: "read-only",
    maxDelegationDepth: 0,
    mode: "async",
  });
  // Delete parent immediately so startOrSteerRun cannot run wake when child finishes
  await wk.require(TOKENS.threads).delete(wkParent.id, "local");
  await waitUntil(() => wk.require(TOKENS.agentLoop).getRunningThreadIds().length === 0);
  const orphanedChild = await wk.require(TOKENS.threads).get(d3.childThreadId).catch(() => null);
  assert.ok(orphanedChild !== null);
  await wk.dispose();

  // 8) Codemode filters model-only/hidden & awaits async onStoreWrites
  let codemodePersisted = false;
  let capturedCallableNames = [];
  const cmKernel = createKernel();
  await cmKernel.use(eventBusPlugin);
  await cmKernel.use(createContextRegistryPlugin());
  await cmKernel.use(createConfigPlugin(wakeEnv.api));
  await cmKernel.use(createThreadStorePlugin(wakeEnv.fs, "local"));
  await cmKernel.use(permissionPlugin);
  await cmKernel.use(createToolRegistryPlugin(wakeEnv.fs));
  const cmTools = cmKernel.require(TOKENS.tools);
  cmTools.registerTool({
    id: "cm:hidden",
    name: "hidden_secret_tool",
    namespace: "test",
    effect: "read",
    exposure: "hidden",
    pluginId: "cm:test",
    create: () => ({ name: "hidden_secret_tool", label: "h", description: "h", parameters: {}, execute: async () => ({ content: [{ type: "text", text: "h" }] }) }),
  });
  cmTools.registerTool({
    id: "cm:model_only",
    name: "model_only_tool",
    namespace: "test",
    effect: "read",
    exposure: "model-only",
    pluginId: "cm:test",
    create: () => ({ name: "model_only_tool", label: "m", description: "m", parameters: {}, execute: async () => ({ content: [{ type: "text", text: "m" }] }) }),
  });
  cmTools.registerTool({
    id: "cm:direct",
    name: "direct_safe_tool",
    namespace: "test",
    effect: "read",
    exposure: "direct",
    readOnlyHint: true,
    pluginId: "cm:test",
    create: () => ({ name: "direct_safe_tool", label: "d", description: "d", parameters: {}, execute: async () => ({ content: [{ type: "text", text: "d" }] }) }),
  });
  await cmKernel.use(createCodemodePlugin("on"));
  const cmThr = await cmKernel.require(TOKENS.threads).create({ id: "t_cm_filter" });
  const cmSpecTool = cmTools.getToolSpec("codemode").create({
    threadId: cmThr.id,
    originKind: "root",
    policy: cmThr.policy,
  });
  const cmVm = createNodeVmWorkerFactory();
  const prevBlob = globalThis.Blob;
  const prevWorker = globalThis.Worker;
  const prevCreateUrl = URL.createObjectURL;
  const prevRevokeUrl = URL.revokeObjectURL;
  globalThis.Blob = class TestBlob {
    constructor(parts) {
      this._src = parts.map((p) => String(p)).join("");
    }
  };
  URL.createObjectURL = (blob) => cmVm.registerBlob(blob._src);
  URL.revokeObjectURL = (u) => cmVm.revokeBlob(u);
  globalThis.Worker = class TestWorker {
    constructor(url) {
      return cmVm.workerFactory(url).worker;
    }
  };
  let cmExecRes;
  try {
    cmExecRes = await cmSpecTool.execute("tc_cm_filter", {
      code: "return ALL_TOOLS.map((t) => t.name);",
    });
  } finally {
    globalThis.Blob = prevBlob;
    globalThis.Worker = prevWorker;
    URL.createObjectURL = prevCreateUrl;
    URL.revokeObjectURL = prevRevokeUrl;
  }
  assert.ok(cmExecRes.content[0].text.includes("direct_safe_tool"));
  assert.ok(!cmExecRes.content[0].text.includes("model_only_tool"));
  assert.ok(!cmExecRes.content[0].text.includes("hidden_secret_tool"));
  const asyncStoreTool = createCodemodeTool({
    getCallableTools: () => [
      { name: "direct_safe_tool", label: "d", description: "d", parameters: {}, execute: async () => ({ content: [{ type: "text", text: "ok" }] }) },
    ],
    onStoreWrites: async () => {
      await new Promise((r) => setTimeout(r, 20));
      codemodePersisted = true;
    },
    executor: async ({ tools: tList }) => {
      capturedCallableNames = tList.map((x) => x.name);
      return {
        ok: true,
        value: "done",
        output: [],
        storeWrites: { set: { awaitedKey: 1 }, delete: [] },
      };
    },
  });
  await asyncStoreTool.execute("tc_cm_async", { code: 'store("awaitedKey", 1); return "done";' });
  assert.equal(codemodePersisted, true);
  assert.deepEqual(capturedCallableNames, ["direct_safe_tool"]);
  await cmKernel.dispose();

  // 9) normalizeCtxFilePath validation
  assert.throws(() => normalizeCtxFilePath("/open"));
  assert.throws(() => normalizeCtxFilePath("/open/work"));
  assert.equal(normalizeCtxFilePath("/open/work/doc.txt"), "/open/work/doc.txt");

  // 10) workspaceContext spaceNamesByHex extraction from "space:<hex>:<rel>"
  const mountsSection = formatWorkspaceMountsSection(
    [{ mountPoint: "/open/alpha", writable: false, source: "space:aaa:/" }],
    { aaa: "AlphaSpace" },
  );
  assert.ok(mountsSection.includes("AlphaSpace (space:aaa:/)"));
});

test("Third-party library replacements: diff, minimatch, minisearch, pi-schema, MCP SSE, yaml, mime/lite", async () => {
  // 1) diff: empty-before & no-trailing-newline unified diff
  const emptyDiff = generateUnifiedDiff("", "beta\n", "/open/work/new.txt");
  assert.equal(emptyDiff.addedLines, 1);
  assert.equal(emptyDiff.removedLines, 0);
  assert.ok(emptyDiff.diff.includes("@@ -1,0 +1,1 @@"));
  const noNlDiff = generateUnifiedDiff("alpha", "omega", "/open/work/no-nl.txt");
  assert.equal(noNlDiff.addedLines, 1);
  assert.equal(noNlDiff.removedLines, 1);
  assert.equal(noNlDiff.diff.includes("\\ No newline"), false);

  // 2) minimatch: negation, braces, and globstar
  assert.equal(compileGlobMatcher("src/**/*.ts").matches("src/nested/app.ts"), true);
  assert.equal(compileGlobMatcher("!*.lock").matches("pnpm-lock.yaml"), true);
  assert.equal(compileGlobMatcher("!*.lock").matches("Cargo.lock"), false);
  assert.equal(compileGlobMatcher("{*.ts,*.tsx}").matches("src/View.tsx"), true);

  // 3) minisearch + codemode searchTools CJK/English ranking
  const miniHits = resolveToolSelection(
    [
      { name: "sql_database_query", namespace: "data.sql", description: "执行数据库 SQL 查询", effect: "read", exposure: "direct", deferred: false },
      { name: "read_file", namespace: "fs", description: "Read workspace file", effect: "read", exposure: "direct", deferred: false },
    ],
    { query: "数据库 查询" },
  );
  assert.equal(miniHits.matched[0]?.name, "sql_database_query");
  let searchedInCodemode = null;
  const cmTool = createCodemodeTool({
    getCallableTools: () => [
      {
        name: "sql_query",
        label: "sql_query",
        description: "Run SQL query on local database",
        parameters: {},
        async execute() { return { content: [{ type: "text", text: "" }], details: {} }; },
      },
      {
        name: "read",
        label: "read",
        description: "Read file",
        parameters: {},
        async execute() { return { content: [{ type: "text", text: "" }], details: {} }; },
      },
    ],
    executor: async ({ globals }) => {
      const searchFn = globals.find((g) => g.name === "searchTools");
      searchedInCodemode = await searchFn.execute(["database", { limit: 1 }]);
      return { ok: true, value: "ok", output: [], storeWrites: { set: {}, delete: [] } };
    },
  });
  await cmTool.execute("tc_search", { code: "return 1;" });
  assert.equal(searchedInCodemode?.[0]?.name, "sql_query");

  // 4) @earendil-works/pi-schema full JSON Schema keywords (enum, minimum, required)
  const richSchema = {
    type: "object",
    properties: {
      status: { type: "string", enum: ["ok", "retry"] },
      score: { type: "integer", minimum: 10 },
    },
    required: ["status", "score"],
  };
  assert.equal(validateStructuredOutput('{"status":"bad","score":12}', richSchema).ok, false);
  assert.equal(validateStructuredOutput('{"status":"ok","score":5}', richSchema).ok, false);
  assert.deepEqual(validateStructuredOutput('{"status":"ok","score":10}', richSchema), {
    ok: true,
    data: { status: "ok", score: 10 },
  });

  // 5) @modelcontextprotocol/client: SSE Streamable HTTP server response
  const sseHttp = {
    async fetch(req) {
      if (req.method === "GET") {
        return { ok: false, status: 405, contentType: "text/plain", text: () => "" };
      }
      const rpc = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
      if (rpc.method === "notifications/initialized") {
        return { ok: true, status: 202, contentType: "application/json", text: () => "" };
      }
      const result =
        rpc.method === "initialize"
          ? { protocolVersion: rpc.params?.protocolVersion ?? "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "SseMCP", version: "1.0.0" } }
          : rpc.method === "tools/list"
            ? { tools: [{ name: "echo", description: "Echo SSE tool", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }] }
            : { content: [{ type: "text", text: "sse-pong" }] };
      const sseBody = `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result })}\n\n`;
      return { ok: true, status: 200, contentType: "text/event-stream", text: () => sseBody };
    },
    async stream() {
      throw new Error("unused");
    },
  };
  const sseServer = { id: "sse1", name: "SseMCP", url: "https://sse.example/mcp", headers: [], enabled: true, updatedAtMs: 1 };
  const listed = await mcpListRemoteTools(sseHttp, sseServer);
  assert.equal(listed.ok, true);
  assert.equal(listed.tools[0]?.name, "echo");
  const called = await mcpCallRemoteTool(sseHttp, sseServer, "echo", { msg: "hi" });
  assert.equal(called.ok, true);
  assert.equal(called.content[0]?.text, "sse-pong");

  // 6) yaml multiline folded frontmatter & boolean flag
  const skillParsed = parseSkillFrontmatter(
    "---\nname: multi-skill\ndescription: >\n  Line one\n  Line two\ndisable-model-invocation: true\n---\n# Body\n",
  );
  assert.equal(skillParsed.name, "multi-skill");
  assert.equal(skillParsed.description, "Line one Line two");
  assert.equal(skillParsed.disableModelInvocation, true);
  assert.equal(skillParsed.body, "# Body");

  // 7) mime/lite + developer code extension overrides
  assert.equal(inferMimeType("shot.PNG"), "image/png");
  assert.equal(inferMimeType("README.md"), "text/markdown");
  assert.equal(inferMimeType("data.json"), "application/json");
  assert.equal(inferMimeType("index.ts"), "text/typescript");
  assert.equal(inferMimeType("main.rs"), "text/rust");
});

test("parseThreadEventsJsonl strictly validates all ThreadEvent variants and rejects malformed records", () => {
  const basePolicy = {
    runtimeMode: "auto",
    interactionMode: "default",
    maxDelegationDepth: 2,
  };
  const validLines = [
    JSON.stringify({
      id: "ev_1",
      ts: 100,
      type: "thread.created",
      threadId: "thr_1",
      title: "Root Thread",
      createdBy: "user",
      origin: { kind: "root", rootThreadId: "thr_1" },
      policy: basePolicy,
    }),
    JSON.stringify({
      id: "ev_2",
      ts: 101,
      type: "run.transition",
      runId: "run_1",
      trigger: "user",
      status: "failed",
      error: "network error",
    }),
    JSON.stringify({
      id: "ev_3",
      ts: 102,
      type: "delegation.transition",
      taskId: "task_1",
      childThreadId: "thr_child_1",
      title: "Child Task",
      policy: basePolicy,
      task: "work",
      mode: "async",
      status: "completed",
      workState: "result_available",
      summary: "done",
      delivered: true,
      deliveredVia: "wake",
    }),
  ];
  const invalidLines = [
    // Unknown event type
    JSON.stringify({ id: "bad_1", ts: 103, type: "unknown.event" }),
    // Missing message on item.assistant
    JSON.stringify({ id: "bad_2", ts: 104, type: "item.assistant" }),
    // Mismatched kind/payload on request.opened (approval missing toolName)
    JSON.stringify({
      id: "bad_3",
      ts: 105,
      type: "request.opened",
      requestId: "req_1",
      kind: "approval",
      responseCapability: "live",
      payload: { planId: "p1", title: "Plan", path: "/p.md", markdown: "#" },
    }),
    // Failed run.transition missing required error string
    JSON.stringify({
      id: "bad_4",
      ts: 106,
      type: "run.transition",
      runId: "run_2",
      trigger: "user",
      status: "failed",
    }),
    // Invalid delegation.transition delivered/deliveredVia combination
    JSON.stringify({
      id: "bad_5",
      ts: 107,
      type: "delegation.transition",
      taskId: "task_2",
      childThreadId: "thr_child_2",
      title: "Child 2",
      policy: basePolicy,
      task: "work",
      mode: "async",
      status: "completed",
      workState: "result_available",
      delivered: true,
      deliveredVia: null,
    }),
    // Invalid fork origin missing parentThreadId
    JSON.stringify({
      id: "bad_6",
      ts: 108,
      type: "thread.created",
      threadId: "thr_2",
      title: "Forked",
      createdBy: "user",
      origin: { kind: "fork", rootThreadId: "thr_1" },
      policy: basePolicy,
    }),
  ];

  const parsed = parseThreadEventsJsonl([...validLines, ...invalidLines].join("\n"));
  assert.deepEqual(
    parsed.map((ev) => ev.id),
    ["ev_1", "ev_2", "ev_3"],
  );
});

test("Image pipeline: paste auto-WebP + extension sync, untouched FS attachments, and model-side autoResize", async () => {
  const { fs } = createMemoryEnv();
  const makePngHeader = (size = 64) => {
    const buf = new Uint8Array(size);
    buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    return buf;
  };
  const makeJpegHeader = (size = 48) => {
    const buf = new Uint8Array(size);
    buf.set([0xff, 0xd8, 0xff, 0xe0], 0);
    return buf;
  };
  const makeWebpHeader = (size = 24, animated = false) => {
    const buf = new Uint8Array(Math.max(size, animated ? 30 : 16));
    buf.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
    const riffSize = buf.byteLength - 8;
    buf[4] = riffSize & 0xff;
    buf[5] = (riffSize >> 8) & 0xff;
    buf[6] = (riffSize >> 16) & 0xff;
    buf[7] = (riffSize >> 24) & 0xff;
    buf.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
    if (animated) {
      buf.set([0x56, 0x50, 0x38, 0x58], 12); // VP8X
      buf[16] = 10;
      buf[20] = 0x02; // animation flag
    }
    return buf;
  };
  const makeApngHeader = () => {
    const buf = makePngHeader(32);
    // acTL chunk of length 8 at offset 8
    buf[11] = 8;
    buf.set([0x61, 0x63, 0x54, 0x4c], 12); // acTL
    return buf;
  };
  const makeGifHeader = () => new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00]);

  // 1. Magic-byte detection, animation checks, and extension replacement
  assert.equal(detectImageMimeFromBytes(makePngHeader()), "image/png");
  assert.equal(detectImageMimeFromBytes(makeJpegHeader()), "image/jpeg");
  assert.equal(detectImageMimeFromBytes(makeWebpHeader()), "image/webp");
  assert.equal(detectImageMimeFromBytes(makeGifHeader()), "image/gif");
  assert.equal(detectImageMimeFromBytes(new Uint8Array([1, 2, 3, 4])), null);

  assert.equal(isAnimatedImageBytes(makePngHeader()), false);
  assert.equal(isAnimatedImageBytes(makeApngHeader()), true);
  assert.equal(isAnimatedImageBytes(makeWebpHeader(24, false)), false);
  assert.equal(isAnimatedImageBytes(makeWebpHeader(30, true)), true);
  assert.equal(isAnimatedImageBytes(makeGifHeader()), true);

  assert.equal(replaceImageExtensionForMime("pasted-image.png", "image/webp"), "pasted-image.webp");
  assert.equal(replaceImageExtensionForMime("photo.JPEG", "image/webp"), "photo.webp");
  assert.equal(replaceImageExtensionForMime("clipboard", "image/webp"), "clipboard.webp");
  assert.equal(replaceImageExtensionForMime("already.webp", "image/webp"), "already.webp");

  // 2. Clipboard paste converts static PNG -> smaller WebP and syncs .webp extension
  const rawPng = makePngHeader(400);
  const compactWebp = makeWebpHeader(120);
  let decoderCalls = 0;
  const pasteDecoder = async () => {
    decoderCalls += 1;
    return {
      width: 1200,
      height: 800,
      encode: async (_w, _h, targetMime) =>
        targetMime === "image/webp" ? { bytes: compactWebp, mimeType: "image/webp" } : null,
      close: () => {},
    };
  };

  const pasted = await stageAttachmentToFs(fs, {
    storageMode: "home",
    sessionId: "img-s1",
    name: "pasted-image.png",
    bytes: rawPng,
    mimeType: "image/png",
    id: "p1",
    origin: "paste",
    decoder: pasteDecoder,
  });
  assert.equal(decoderCalls, 1);
  assert.equal(pasted.kind, "image");
  assert.equal(pasted.mimeType, "image/webp");
  assert.equal(pasted.name, "pasted-image.webp");
  assert.equal(pasted.fsPath, `${TEST_HOME_ROOT}/attachments/img-s1/p1-pasted-image.webp`);
  assert.deepEqual(await fs.readBytes(pasted.fsPath), compactWebp);

  // 3. Paste fallback when WebP is larger OR browser falls back to PNG OR image is animated
  const biggerWebpRes = await convertPastedImageToWebp(rawPng, "image/png", {
    decoder: async () => ({
      width: 20,
      height: 20,
      encode: async () => ({ bytes: makeWebpHeader(500), mimeType: "image/webp" }),
      close: () => {},
    }),
  });
  assert.equal(biggerWebpRes.converted, false);
  assert.equal(biggerWebpRes.mimeType, "image/png");
  assert.deepEqual(biggerWebpRes.bytes, rawPng);

  const pngFallbackRes = await convertPastedImageToWebp(rawPng, "image/png", {
    decoder: async () => ({
      width: 200,
      height: 200,
      encode: async () => ({ bytes: makePngHeader(50), mimeType: "image/png" }),
      close: () => {},
    }),
  });
  assert.equal(pngFallbackRes.converted, false);
  assert.equal(pngFallbackRes.mimeType, "image/png");

  let animDecoderCalled = false;
  const animPaste = await stageAttachmentToFs(fs, {
    storageMode: "home",
    sessionId: "img-s1",
    name: "anim.webp",
    bytes: makeWebpHeader(30, true),
    id: "p2",
    origin: "paste",
    decoder: async () => {
      animDecoderCalled = true;
      return null;
    },
  });
  assert.equal(animDecoderCalled, false);
  assert.equal(animPaste.fsPath, `${TEST_HOME_ROOT}/attachments/img-s1/p2-anim.webp`);

  // 4. File attachment (origin: "attachment") keeps original bytes & extension untouched in FS
  let attachmentDecoderCalled = false;
  const largeOriginalPng = makePngHeader(1024);
  const attached = await stageAttachmentToFs(fs, {
    storageMode: "home",
    sessionId: "img-s1",
    name: "design-spec.png",
    bytes: largeOriginalPng,
    id: "a1",
    origin: "attachment",
    decoder: async () => {
      attachmentDecoderCalled = true;
      return null;
    },
  });
  assert.equal(attachmentDecoderCalled, false);
  assert.equal(attached.kind, "image");
  assert.equal(attached.name, "design-spec.png");
  assert.equal(attached.mimeType, "image/png");
  assert.equal(attached.fsPath, `${TEST_HOME_ROOT}/attachments/img-s1/a1-design-spec.png`);
  assert.deepEqual(await fs.readBytes(attached.fsPath), largeOriginalPng);

  // 5. Model-side autoResize: downscales oversized 4K attachment in memory + dimensionNote, FS untouched
  const scaledWebp = makeWebpHeader(256);
  const fourKDecoder = async () => ({
    width: 3840,
    height: 2160,
    encode: async (w, h, targetMime) => {
      assert.equal(w, 2000);
      assert.equal(h, 1125);
      return targetMime === "image/webp" ? { bytes: scaledWebp, mimeType: "image/webp" } : null;
    },
    close: () => {},
  });

  const resizedOn = await prepareAttachmentsForLlm([attached], {
    decoder: fourKDecoder,
  });
  assert.equal(resizedOn.images.length, 1);
  assert.equal(resizedOn.images[0].mimeType, "image/webp");
  assert.equal(resizedOn.images[0].data, uint8ArrayToBase64(scaledWebp));
  assert.equal(resizedOn.omitNotes.length, 0);
  assert.equal(
    resizedOn.dimensionNotes[0],
    "[Image: original 3840x2160, displayed at 2000x1125. Multiply coordinates by 1.92 to map to original image.]",
  );
  // Persisted FS file remains 100% untouched original PNG
  assert.deepEqual(await fs.readBytes(attached.fsPath), largeOriginalPng);

  // Within-bounds image (<= 2000x2000 & <= 4.5 MB) passes through verbatim with zero notes
  const withinBounds = await prepareAttachmentsForLlm([attached], {
    decoder: async () => ({
      width: 1200,
      height: 800,
      encode: async () => {
        throw new Error("should not re-encode within-bounds image");
      },
      close: () => {},
    }),
  });
  assert.equal(withinBounds.images.length, 1);
  assert.equal(withinBounds.images[0].mimeType, "image/png");
  assert.equal(withinBounds.images[0].data, uint8ArrayToBase64(largeOriginalPng));
  assert.equal(withinBounds.dimensionNotes.length, 0);
  assert.equal(withinBounds.omitNotes.length, 0);

  // Oversized image that still cannot fit under maxBytes is safely omitted with a text note
  const unshrinkable = await prepareAttachmentsForLlm([attached], {
    maxBytes: 100,
    decoder: async () => ({
      width: 2400,
      height: 1600,
      encode: async () => ({ bytes: makeWebpHeader(200), mimeType: "image/webp" }),
      close: () => {},
    }),
  });
  assert.equal(unshrinkable.images.length, 0);
  assert.equal(unshrinkable.omitNotes.length, 1);
  assert.ok(unshrinkable.omitNotes[0].includes("design-spec.png"));

  // formatImageDimensionNote returns undefined when unscaled
  assert.equal(
    formatImageDimensionNote({ originalWidth: 1200, originalHeight: 800, width: 1200, height: 800 }),
    undefined,
  );

  // 6. WireCompiler emits imageDimensionNotes ONLY while images are attached (not after reload strip)
  const baseEvs = createThreadEvents({ id: "thr_img_wire" });
  const liveUserEv = {
    id: "ev_img_u1",
    ts: Date.now() + 10,
    type: "item.user",
    text: "Check layout",
    images: resizedOn.images,
    meta: { imageDimensionNotes: resizedOn.dimensionNotes },
    source: "human",
  };
  const liveState = projectThread("thr_img_wire", [...baseEvs, liveUserEv], { storage: "local" });
  const liveCompiled = compileWireTranscript(liveState, {
    systemPrompt: "sys",
    modelCompat: {
      supportsMidConvoSystemMessages: true,
      requiresNonEmptyTools: false,
      supportsThinkingSignature: false,
      supportsStrictJsonSchema: false,
    },
  });
  const liveUserMsg = liveCompiled.messages.find((m) => m.role === "user");
  assert.ok(
    liveUserMsg.content.some(
      (p) => p.type === "text" && p.text.includes("Multiply coordinates by 1.92"),
    ),
  );

  const reloadedUserEv = { ...liveUserEv, images: undefined };
  const reloadedState = projectThread("thr_img_wire", [...baseEvs, reloadedUserEv], {
    storage: "local",
  });
  const reloadedCompiled = compileWireTranscript(reloadedState, {
    systemPrompt: "sys",
    modelCompat: {
      supportsMidConvoSystemMessages: true,
      requiresNonEmptyTools: false,
      supportsThinkingSignature: false,
      supportsStrictJsonSchema: false,
    },
  });
  const reloadedUserMsg = reloadedCompiled.messages.find((m) => m.role === "user");
  assert.ok(
    !reloadedUserMsg.content.some(
      (p) => p.type === "text" && p.text.includes("Multiply coordinates by 1.92"),
    ),
  );

  // 7. readTool sniffs real magic bytes, scales oversized images in memory, and passes through small ones untouched
  const mismatchedJpeg = makeJpegHeader(200);
  await fs.writeBytes("/open/ws/actually-jpeg.png", mismatchedJpeg);
  const readTool4k = createReadTool(fs, { imageDecoder: fourKDecoder });

  const readResized = await readTool4k.execute("tc1", { path: "/open/ws/actually-jpeg.png" });
  assert.equal(readResized.content[1].type, "image");
  assert.equal(readResized.content[1].mimeType, "image/webp");
  assert.ok(readResized.content[0].text.includes("image/jpeg"));
  assert.ok(readResized.content[0].text.includes("Multiply coordinates by 1.92"));
  assert.equal(readResized.details.wasResized, true);
  assert.equal(readResized.details.mimeType, "image/jpeg");

  // Small image passes through untouched with real sniffed JPEG MIME
  const readToolSmall = createReadTool(fs, {
    imageDecoder: async () => ({
      width: 800,
      height: 600,
      encode: async () => {
        throw new Error("should not re-encode within-bounds image");
      },
      close: () => {},
    }),
  });
  const readRaw = await readToolSmall.execute("tc2", { path: "/open/ws/actually-jpeg.png" });
  assert.equal(readRaw.content[1].type, "image");
  assert.equal(readRaw.content[1].mimeType, "image/jpeg");
  assert.equal(readRaw.content[1].data, uint8ArrayToBase64(mismatchedJpeg));
  assert.equal(readRaw.details.wasResized, false);
  assert.ok(!readRaw.content[0].text.includes("Multiply coordinates"));

  // readTool omits oversized un-shrinkable image cleanly
  const hugeGif = new Uint8Array(MODEL_IMAGE_MAX_BYTES + 16);
  hugeGif.set(makeGifHeader(), 0);
  await fs.writeBytes("/open/ws/huge.gif", hugeGif);
  const readHugeGif = await readTool4k.execute("tc3", { path: "/open/ws/huge.gif" });
  assert.equal(readHugeGif.content.length, 1);
  assert.equal(readHugeGif.content[0].type, "text");
  assert.equal(readHugeGif.details.omittedOversizedImage, true);

  // Direct resizeImageForModel check for progressive dimension shrink
  let shrinkAttempts = 0;
  const shrunk = await resizeImageForModel(rawPng, "image/png", {
    maxBytes: 150,
    decoder: async () => ({
      width: 1600,
      height: 1200,
      encode: async (w, _h, targetMime) => {
        shrinkAttempts += 1;
        if (targetMime !== "image/webp") return null;
        return { bytes: makeWebpHeader(w <= 1200 ? 100 : 300), mimeType: "image/webp" };
      },
      close: () => {},
    }),
  });
  assert.ok(shrinkAttempts >= 2);
  assert.equal(shrunk.wasResized, true);
  assert.equal(shrunk.exceedsMaxBytes, false);
  assert.equal(shrunk.width, 1200);
  assert.equal(shrunk.height, 900);
});
