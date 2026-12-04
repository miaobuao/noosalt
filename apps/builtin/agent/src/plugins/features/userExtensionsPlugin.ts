import type { AgentToolResult } from "@earendil-works/pi-agent-core";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import type {
  ContextLayer,
  ToolEffect,
  ToolExposure,
} from "../../domain/types.ts";
import { resolveHomeBase } from "../../config/homeRoot.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import {
  createSealedWorkerBundle,
  spawnWorkerSandbox,
  type SealedWorkerBundle,
  type WorkerFactory,
  type WorkerLike,
} from "../../runtime/workerSandbox.ts";
import type { HookMap } from "../core/eventBusPlugin.ts";

export type { WorkerLike };

type LoadedExtensionSource =
  | { source: "home"; path: string }
  | { source: "inline" };

type LoadedExtensionStatus =
  | { status: "active" }
  | { status: "error"; error: string };

interface LoadedExtensionBase {
  id: string;
  name: string;
  tools: string[];
  commands: string[];
  sections: string[];
}

export type LoadedExtensionInfo = LoadedExtensionBase &
  LoadedExtensionSource &
  LoadedExtensionStatus;

export interface UserExtensionsService {
  getLoaded(): LoadedExtensionInfo[];
  refresh(): Promise<LoadedExtensionInfo[]>;
  loadInline(id: string, name: string, rawSource: string): Promise<LoadedExtensionInfo>;
  unload(id: string): void;
}

const USER_EXT_INIT_TIMEOUT_MS = 4000;
const USER_EXT_RPC_TIMEOUT_MS = 10_000;

export function prepareUserExtensionSource(rawSource: string): string {
  let code = rawSource;
  code = code.replace(/^\s*import\s+[^;]+;\s*$/gm, "");
  const namedFnMatch = code.match(
    /\bexport\s+default\s+(?:async\s+)?function\s+([a-zA-Z0-9_$]+)\s*\(/,
  );
  if (namedFnMatch?.[1]) {
    code = code.replace(/\bexport\s+default\s+/, "");
    code += `\n__piDefault = ${namedFnMatch[1]};`;
  } else {
    code = code.replace(/\bexport\s+default\s+/, "__piDefault = ");
  }
  return code;
}

export function buildExtensionWorkerBundle(
  preparedUserSource: string,
): SealedWorkerBundle {
  const runtimeBody = `
  const __handlers = new Map();
  const __commands = new Map();
  const __tools = new Map();
  const __sections = new Map();
  const __busListeners = new Map();
  let __currentThreadId = null;
  let __started = false;

  const __makeCtx = (snap) => ({
    ui: {
      setStatus(key, text) {
        emit("ui_status", { key: String(key), text: text == null ? undefined : String(text) });
      },
      notify(message, level) {
        emit("ui_notify", { message: String(message), level: level || "info" });
      },
    },
    getModel() { return snap?.model ?? null; },
    getContextUsage() { return snap?.usage ?? { tokens: 0, contextWindow: 128000, percent: 0 }; },
  });

  const __events = Object.freeze({
    emit(channel, data) {
      emit("bus_emit", { channel: String(channel), data });
    },
    on(channel, fn) {
      if (typeof fn !== "function") return () => {};
      const ch = String(channel);
      let set = __busListeners.get(ch);
      if (!set) {
        set = new Set();
        __busListeners.set(ch, set);
        emit("bus_sub", { channel: ch });
      }
      set.add(fn);
      return () => {
        const cur = __busListeners.get(ch);
        if (!cur) return;
        cur.delete(fn);
        if (cur.size === 0) {
          __busListeners.delete(ch);
          emit("bus_unsub", { channel: ch });
        }
      };
    },
    clear() {
      for (const ch of Array.from(__busListeners.keys())) {
        emit("bus_unsub", { channel: ch });
      }
      __busListeners.clear();
    },
  });

  const pi = Object.freeze({
    events: __events,
    on(eventName, handler) {
      if (typeof handler !== "function") return;
      const list = __handlers.get(eventName) || [];
      list.push(handler);
      __handlers.set(eventName, list);
    },
    registerCommand(name, def) {
      if (!name || !def || typeof def.handler !== "function") return;
      const clean = String(name).replace(/^\\/+/, "").trim().toLowerCase();
      if (!clean) return;
      __commands.set(clean, {
        description: String(def.description || ""),
        usage: def.usage ? String(def.usage) : "/" + clean,
        handler: def.handler,
      });
    },
    registerTool(def) {
      if (!def || !def.name || typeof def.execute !== "function") return;
      const clean = String(def.name).trim();
      if (!clean) return;
      __tools.set(clean, {
        name: clean,
        label: def.label ? String(def.label) : clean,
        description: String(def.description || ""),
        namespace: def.namespace ? String(def.namespace) : undefined,
        effect: def.effect ? String(def.effect) : undefined,
        exposure: def.exposure ? String(def.exposure) : undefined,
        readOnlyHint: typeof def.readOnlyHint === "boolean" ? def.readOnlyHint : undefined,
        parameters: def.parameters && typeof def.parameters === "object"
          ? def.parameters
          : { type: "object", properties: {} },
        execute: def.execute,
      });
    },
    registerContextSection(def) {
      if (!def || !def.key || typeof def.render !== "function") return;
      const cleanKey = String(def.key).trim();
      if (!cleanKey) return;
      __sections.set(cleanKey, {
        key: cleanKey,
        layer: def.layer === "runtime_fact" ? "runtime_fact" : "instruction",
        priority: typeof def.priority === "number" ? def.priority : 50,
        maxBytes: typeof def.maxBytes === "number" ? def.maxBytes : undefined,
        render: def.render,
      });
    },
    sendCustomMessage(msg) {
      if (!msg || typeof msg !== "object") return;
      emit("send_custom_message", {
        threadId: __currentThreadId,
        customType: String(msg.customType || "extension"),
        content: String(msg.content || ""),
        display: msg.display !== false,
        details: msg.details,
      });
    },
    writeState(namespace, data) {
      emit("write_state", {
        threadId: __currentThreadId,
        namespace: String(namespace || "default"),
        data,
      });
    },
    appendEntry(customType, data) {
      emit("write_state", {
        threadId: __currentThreadId,
        namespace: String(customType || "default"),
        data,
      });
    },
  });

  onEvent("bus_deliver", async (msg) => {
    if (!msg || typeof msg !== "object") return;
    const prevThreadId = __currentThreadId;
    __currentThreadId = null;
    try {
      const set = __busListeners.get(msg.channel);
      if (set) {
        for (const fn of Array.from(set)) await fn(msg.data);
      }
    } finally {
      __currentThreadId = prevThreadId;
    }
  });

  onHostCall(async (method, rawMsg) => {
    const msg = rawMsg && typeof rawMsg === "object" ? rawMsg : {};
    const prevThreadId = __currentThreadId;
    __currentThreadId = typeof msg.threadId === "string" && msg.threadId ? msg.threadId : null;
    try {
      if (method === "render_section") {
        const sec = __sections.get(msg.key);
        if (!sec) return { value: null };
        const val = await sec.render(msg.sectionCtx || {});
        return { value: val == null ? null : String(val) };
      }
      if (method === "event") {
        const list = __handlers.get(msg.eventName) || [];
        const ctx = __makeCtx(msg.ctx);
        let payload = msg.payload;
        let result = undefined;
        for (const fn of list) {
          const r = await fn(payload, ctx);
          if (msg.eventName === "tool_call" && r && r.block) {
            result = { block: true, reason: typeof r.reason === "string" ? r.reason : "Blocked by extension" };
            break;
          }
          if (msg.eventName === "input" && r && typeof r === "object") {
            if (r.action === "handled") { result = { action: "handled" }; break; }
            if (r.action === "transform" && typeof r.text === "string") {
              payload = { ...payload, text: r.text };
              result = { action: "transform", text: r.text };
            }
          }
          if (msg.eventName === "tool_result" && r && typeof r === "object") {
            result = {
              ...(typeof r.contentText === "string" ? { contentText: r.contentText } : {}),
              ...(typeof r.isError === "boolean" ? { isError: r.isError } : {}),
            };
          }
          if (msg.eventName === "before_agent_start" && r && typeof r === "object") {
            result = {
              ...(r.systemSectionPatches ? { systemSectionPatches: r.systemSectionPatches } : {}),
              ...(r.customMessage ? { customMessage: r.customMessage } : {}),
            };
          }
          if (msg.eventName === "context" && r && typeof r === "object" && Array.isArray(r.edits)) {
            result = { edits: r.edits };
          }
        }
        return result;
      }
      if (method === "command") {
        const cmd = __commands.get(msg.name);
        if (!cmd) throw new __Error("Command not found");
        await cmd.handler(String(msg.args || ""), __makeCtx(msg.ctx));
        return null;
      }
      if (method === "tool") {
        const tool = __tools.get(msg.name);
        if (!tool) throw new __Error("Tool not found");
        return await tool.execute(
          String(msg.toolCallId || ""),
          msg.params && typeof msg.params === "object" ? msg.params : {},
          undefined,
          undefined,
          __makeCtx(msg.ctx),
        );
      }
      throw new __Error("Unknown extension RPC method: " + String(method));
    } finally {
      __currentThreadId = prevThreadId;
    }
  });

  return async function __bootExtension(userFactory) {
    if (__started) return;
    __started = true;
    try {
      const __piDefault = typeof userFactory === "function" ? userFactory() : null;
      if (typeof __piDefault === "function") await __piDefault(pi);
      emit("ready", {
        events: Array.from(__handlers.keys()),
        commands: Array.from(__commands.entries()).map(([name, c]) => ({
          name, description: c.description, usage: c.usage,
        })),
        tools: Array.from(__tools.values()).map((t) => ({
          name: t.name,
          label: t.label,
          description: t.description,
          namespace: t.namespace,
          effect: t.effect,
          exposure: t.exposure,
          readOnlyHint: t.readOnlyHint,
          parameters: t.parameters,
        })),
        sections: Array.from(__sections.values()).map((s) => ({
          key: s.key,
          layer: s.layer,
          priority: s.priority,
          maxBytes: s.maxBytes,
        })),
      });
    } catch (err) {
      emit("init_error", { error: err instanceof __Error ? err.message : String(err) });
    }
  };
`;

  return createSealedWorkerBundle({
    userSource: preparedUserSource,
    blockTimers: false,
    runtimeBody,
    userWrapper: {
      async: false,
      bodyPrelude: "  let __piDefault = null;",
      bodyEpilogue: "  return __piDefault;",
    },
  });
}

function normalizeToolResult(raw: unknown): AgentToolResult<unknown> & { isError?: boolean } {
  if (raw && typeof raw === "object" && Array.isArray((raw as { content?: unknown }).content)) {
    const r = raw as AgentToolResult<unknown> & { isError?: boolean };
    return {
      content: r.content,
      details: r.details ?? {},
      ...(typeof r.isError === "boolean" ? { isError: r.isError } : {}),
    };
  }
  const text = typeof raw === "string" ? raw : JSON.stringify(raw ?? "", null, 2);
  return { content: [{ type: "text", text }], details: {} };
}

function sanitizeExtKey(specName: string, rawKey: string): string {
  const cleanSpec = specName.replace(/[^a-zA-Z0-9._-]/g, "_") || "ext";
  const cleanKey = rawKey.replace(/[^a-zA-Z0-9._-]/g, "_") || "key";
  return `ext.${cleanSpec}.${cleanKey}`;
}

function normalizeToolEffect(raw: unknown): ToolEffect {
  if (raw === "read" || raw === "write" || raw === "exec" || raw === "external" || raw === "control") {
    return raw;
  }
  return "external";
}

function normalizeToolExposure(raw: unknown): ToolExposure {
  if (
    raw === "direct" ||
    raw === "model-only" ||
    raw === "codemode" ||
    raw === "deferred" ||
    raw === "hidden"
  ) {
    return raw;
  }
  return "direct";
}

export function createUserExtensionsPlugin(
  fs: Pick<SpaceKernelApi["fs"], "readdir" | "readText">,
  opts?: {
    onUpdate?: () => void;
    workerFactory?: WorkerFactory;
  },
): Plugin {
  return {
    id: "feature:userExtensions",
    name: "Sandboxed User JS Extensions (Unified Capability Contract)",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const config = kernel.require(TOKENS.config);
      const contextRegistry = kernel.require(TOKENS.context);
      const threads = kernel.require(TOKENS.threads);
      const tools = kernel.require(TOKENS.tools);
      const skills = kernel.optional(TOKENS.skills);

      const loaded = new Map<
        string,
        {
          info: LoadedExtensionInfo;
          dispose: () => void;
        }
      >();

      const unloadAll = () => {
        for (const rec of loaded.values()) rec.dispose();
        loaded.clear();
      };

      const unloadOne = (id: string) => {
        const rec = loaded.get(id);
        if (!rec) return;
        rec.dispose();
        loaded.delete(id);
      };

      const snapshotCtx = () => {
        const prov = config.getActiveProvider();
        return {
          model: prov ? { id: config.getActiveModelId(), provider: prov.id, api: prov.apiKind } : null,
          usage: { tokens: 0, contextWindow: 128_000, percent: 0 },
        };
      };

      type ExtensionLoadSpec =
        | { id: string; name: string; source: "home"; path: string; rawSource: string }
        | { id: string; name: string; source: "inline"; rawSource: string };

      const loadWorkerExtension = async (
        spec: ExtensionLoadSpec,
      ): Promise<LoadedExtensionInfo> => {
        unloadOne(spec.id);

        const prepared = prepareUserExtensionSource(spec.rawSource);
        const workerBundle = buildExtensionWorkerBundle(prepared);

        if (!opts?.workerFactory && (typeof Worker === "undefined" || typeof Blob === "undefined")) {
          throw new Error("Web Worker runtime unavailable for user extensions");
        }

        const sandbox = spawnWorkerSandbox({
          source: workerBundle,
          workerFactory: opts?.workerFactory,
          label: `Extension "${spec.name}"`,
        });

        const activeThreadRefCounts = new Map<string, number>();
        const disposers: Array<() => void> = [];
        const busSubs = new Map<string, () => void>();

        const retainThreadRef = (threadId?: string) => {
          if (!threadId) return;
          activeThreadRefCounts.set(threadId, (activeThreadRefCounts.get(threadId) ?? 0) + 1);
        };
        const releaseThreadRef = (threadId?: string) => {
          if (!threadId) return;
          const next = (activeThreadRefCounts.get(threadId) ?? 0) - 1;
          if (next <= 0) activeThreadRefCounts.delete(threadId);
          else activeThreadRefCounts.set(threadId, next);
        };
        const resolveScopedThreadId = (reported: unknown): string | undefined => {
          if (typeof reported === "string" && (activeThreadRefCounts.get(reported) ?? 0) > 0) {
            return reported;
          }
          if (activeThreadRefCounts.size === 1) {
            return activeThreadRefCounts.keys().next().value;
          }
          return kernel.optional(TOKENS.uiBridge)?.getActiveThreadId() ?? undefined;
        };

        const cleanup = () => {
          for (const u of disposers.splice(0)) u();
          for (const u of busSubs.values()) u();
          busSubs.clear();
          activeThreadRefCounts.clear();
          sandbox.dispose("Extension worker terminated");
        };

        const callWorker = async (
          method: string,
          params: Record<string, unknown>,
          timeoutMs = USER_EXT_RPC_TIMEOUT_MS,
          threadId?: string,
        ): Promise<unknown> => {
          retainThreadRef(threadId);
          try {
            return await sandbox.call(
              method,
              {
                ...params,
                ...(threadId ? { threadId } : {}),
                ctx: snapshotCtx(),
              },
              { timeoutMs },
            );
          } finally {
            releaseThreadRef(threadId);
          }
        };

        sandbox.onEvent("bus_emit", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          bus.emit("ext:channel", { channel: String(data.channel ?? ""), data: data.data });
        });
        sandbox.onEvent("bus_sub", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          const ch = String(data.channel ?? "");
          if (ch && !busSubs.has(ch)) {
            busSubs.set(
              ch,
              bus.on("ext:channel", (msg) => {
                if (msg.channel === ch) {
                  sandbox.emit("bus_deliver", { channel: ch, data: msg.data });
                }
              }),
            );
          }
        });
        sandbox.onEvent("bus_unsub", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          const ch = String(data.channel ?? "");
          const u = busSubs.get(ch);
          if (u) {
            u();
            busSubs.delete(ch);
          }
        });
        sandbox.onEvent("ui_status", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          bus.emit("ui:status", {
            key: `${spec.id}:${String(data.key ?? "")}`,
            text: typeof data.text === "string" && data.text ? data.text : null,
          });
        });
        sandbox.onEvent("ui_notify", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          const lvl =
            data.level === "error"
              ? "error"
              : data.level === "warn" || data.level === "warning"
                ? "warn"
                : "info";
          bus.emit("ui:notify", { message: String(data.message ?? ""), level: lvl });
        });
        sandbox.onEvent("send_custom_message", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          const tid = resolveScopedThreadId(data.threadId);
          if (tid) {
            void threads
              .append(tid, {
                type: "item.custom_message",
                customType: String(data.customType ?? "extension"),
                content: String(data.content ?? ""),
                display: data.display !== false,
                ...(data.details !== undefined ? { details: data.details } : {}),
              })
              .catch(() => {});
          }
        });
        sandbox.onEvent("write_state", (raw) => {
          const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          const tid = resolveScopedThreadId(data.threadId);
          if (tid) {
            const rawNs = String(data.namespace ?? "default").trim() || "default";
            const ns = sanitizeExtKey(spec.name, rawNs);
            void threads
              .append(tid, {
                type: "custom.state",
                namespace: ns,
                data: data.data,
              })
              .catch(() => {});
          }
        });

        let initialized = false;
        const initInfo = await new Promise<{
          events: string[];
          commands: Array<{ name: string; description: string; usage?: string }>;
          tools: Array<{
            name: string;
            label?: string;
            description: string;
            namespace?: string;
            effect?: unknown;
            exposure?: unknown;
            readOnlyHint?: boolean;
            parameters?: Record<string, unknown>;
          }>;
          sections: Array<{
            key: string;
            layer: ContextLayer;
            priority: number;
            maxBytes?: number;
          }>;
        }>((resolve, reject) => {
          const timer = setTimeout(() => {
            offReady();
            offInitError();
            cleanup();
            reject(new Error(`Extension "${spec.name}" initialization timed out`));
          }, USER_EXT_INIT_TIMEOUT_MS);

          const offReady = sandbox.onEvent("ready", (raw) => {
            initialized = true;
            clearTimeout(timer);
            offReady();
            offInitError();
            const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
            resolve({
              events: Array.isArray(data.events) ? (data.events as string[]) : [],
              commands: Array.isArray(data.commands) ? (data.commands as any[]) : [],
              tools: Array.isArray(data.tools) ? (data.tools as any[]) : [],
              sections: Array.isArray(data.sections) ? (data.sections as any[]) : [],
            });
          });

          const offInitError = sandbox.onEvent("init_error", (raw) => {
            clearTimeout(timer);
            offReady();
            offInitError();
            cleanup();
            const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
            reject(new Error(String(data.error || "Extension init error")));
          });

          sandbox.onError((info) => {
            clearTimeout(timer);
            offReady();
            offInitError();
            cleanup();
            if (!initialized) {
              const errMsg =
                info.kind === "error"
                  ? info.event?.message || info.message
                  : info.message;
              reject(new Error(errMsg || `Extension "${spec.name}" worker error`));
            }
          });
        });

        // Register Context Sections dynamically rendered per thread via async render_section RPC
        const sectionKeys: string[] = [];
        for (const sec of initInfo.sections) {
          const namespacedKey = sanitizeExtKey(spec.name, sec.key);
          sectionKeys.push(namespacedKey);
          disposers.push(
            contextRegistry.registerSection({
              key: namespacedKey,
              layer: sec.layer === "runtime_fact" ? "runtime_fact" : "instruction",
              ownerPluginId: spec.id,
              priority: sec.priority ?? 50,
              maxBytes: sec.maxBytes,
              render: async (sectionCtx) => {
                const res = (await callWorker(
                  "render_section",
                  { key: sec.key, sectionCtx },
                  USER_EXT_RPC_TIMEOUT_MS,
                  sectionCtx.threadId,
                )) as { value?: string | null } | undefined;
                return typeof res?.value === "string" ? res.value : null;
              },
            }),
          );
        }

        // Bind registered worker commands
        for (const cmd of initInfo.commands) {
          disposers.push(
            tools.registerCommand({
              name: cmd.name,
              usage: cmd.usage || `/${cmd.name}`,
              description: cmd.description || spec.name,
              pluginId: spec.id,
              handler: async (args, { threadId }) => {
                await callWorker(
                  "command",
                  { name: cmd.name, args },
                  USER_EXT_RPC_TIMEOUT_MS,
                  threadId,
                );
              },
            }),
          );
        }

        // Bind registered worker tools via CapabilityContract (namespace/effect/exposure)
        for (const t of initInfo.tools) {
          const effect = normalizeToolEffect(t.effect);
          const exposure = normalizeToolExposure(t.exposure);
          disposers.push(
            tools.registerTool({
              id: `${spec.id}:tool:${t.name}`,
              name: t.name,
              description: t.description,
              namespace: t.namespace || `ext.${spec.name}`,
              effect,
              exposure,
              readOnlyHint: t.readOnlyHint ?? effect === "read",
              pluginId: spec.id,
              create: (ctx) => ({
                name: t.name,
                label: t.label ?? t.name,
                description: t.description,
                parameters: (t.parameters ?? { type: "object", properties: {} }) as any,
                async execute(toolCallId, params) {
                  const raw = await callWorker(
                    "tool",
                    {
                      name: t.name,
                      toolCallId,
                      params,
                    },
                    USER_EXT_RPC_TIMEOUT_MS,
                    ctx.threadId,
                  );
                  return normalizeToolResult(raw);
                },
              }),
            }),
          );
        }

        // Bind unified lifecycle hooks
        const bindHook = <
          K extends "input" | "before_agent_start" | "tool_call" | "tool_result",
        >(
          hookName: K,
        ) => {
          disposers.push(
            bus.hook(hookName, (async (payload: Parameters<HookMap[K]>[0]) => {
              const res = await callWorker(
                "event",
                { eventName: hookName, payload },
                USER_EXT_RPC_TIMEOUT_MS,
                payload.threadId,
              );
              if (
                hookName === "before_agent_start" &&
                res &&
                typeof res === "object" &&
                "systemSectionPatches" in res &&
                res.systemSectionPatches &&
                typeof res.systemSectionPatches === "object"
              ) {
                const rawPatches = res.systemSectionPatches as Record<string, unknown>;
                const scopedPatches: Record<string, string | null> = Object.create(null);
                for (const [rawKey, rawVal] of Object.entries(rawPatches)) {
                  if (
                    rawKey === "__proto__" ||
                    rawKey === "constructor" ||
                    rawKey === "prototype"
                  ) {
                    continue;
                  }
                  const scopedKey = sanitizeExtKey(spec.name, rawKey);
                  if (rawVal === null || typeof rawVal === "string") {
                    scopedPatches[scopedKey] = rawVal;
                  }
                }
                return {
                  ...(res as Record<string, unknown>),
                  systemSectionPatches: scopedPatches,
                } as Awaited<ReturnType<HookMap[K]>>;
              }
              return res as Awaited<ReturnType<HookMap[K]>>;
            }) as HookMap[K]),
          );
        };

        const bindBusListener = (
          busEvent: "agent:turn_end" | "agent:message_end" | "session:compact",
          extEventName: string,
        ) => {
          disposers.push(
            bus.on(busEvent, (p) => {
              void callWorker(
                "event",
                { eventName: extEventName, payload: p },
                USER_EXT_RPC_TIMEOUT_MS,
                p.threadId,
              ).catch(() => {});
            }),
          );
        };

        for (const evName of initInfo.events) {
          if (
            evName === "input" ||
            evName === "before_agent_start" ||
            evName === "tool_call" ||
            evName === "tool_result"
          ) {
            bindHook(evName);
          } else if (evName === "context") {
            disposers.push(
              bus.hook("context", async (payload) => {
                // Invariant: context hook never passes role === "system" messages
                const safeMessages = payload.messages.filter(
                  (m) => (m.role as string) !== "system",
                );
                const res = await callWorker(
                  "event",
                  {
                    eventName: "context",
                    payload: { threadId: payload.threadId, messages: safeMessages },
                  },
                  USER_EXT_RPC_TIMEOUT_MS,
                  payload.threadId,
                );
                return res as any;
              }),
            );
          } else if (evName === "turn_end") {
            bindBusListener("agent:turn_end", "turn_end");
          } else if (evName === "message_end") {
            bindBusListener("agent:message_end", "message_end");
          } else if (evName === "session_compact") {
            bindBusListener("session:compact", "session_compact");
          }
        }

        const baseInfo = {
          id: spec.id,
          name: spec.name,
          tools: initInfo.tools.map((t) => t.name),
          commands: initInfo.commands.map((c) => c.name),
          sections: sectionKeys,
          status: "active" as const,
        };
        const info: LoadedExtensionInfo =
          spec.source === "home"
            ? { ...baseInfo, source: "home", path: spec.path }
            : { ...baseInfo, source: "inline" };
        loaded.set(spec.id, { info, dispose: cleanup });
        return info;
      };

      const discover = async (): Promise<LoadedExtensionInfo[]> => {
        unloadAll();
        if (config.hasHomeMount()) {
          const dir = `${resolveHomeBase(config.getHomeRoot())}/extensions`;
          let entries: Array<{ name: string; kind: string }> = [];
          try {
            entries = await fs.readdir(dir);
          } catch {
            entries = [];
          }
          const jsFiles = entries
            .filter((e) => e.kind === "File" && e.name.endsWith(".js"))
            .sort((a, b) => a.name.localeCompare(b.name));
          for (const file of jsFiles) {
            const fullPath = `${dir}/${file.name}`;
            const id = `home:${fullPath}`;
            const name = file.name.replace(/\.js$/i, "");
            try {
              const rawSource = await fs.readText(fullPath);
              await loadWorkerExtension({
                id,
                name,
                source: "home",
                path: fullPath,
                rawSource,
              });
            } catch (err) {
              loaded.set(id, {
                info: {
                  id,
                  name,
                  source: "home",
                  path: fullPath,
                  tools: [],
                  commands: [],
                  sections: [],
                  status: "error",
                  error: err instanceof Error ? err.message : String(err),
                },
                dispose: () => {},
              });
            }
          }
        }
        const summary = [...loaded.values()].map((r) => r.info);
        bus.emit("extensions:changed", { count: summary.length });
        opts?.onUpdate?.();
        return summary;
      };

      const offReload = tools.registerCommand({
        name: "/reload",
        usage: "/reload",
        description: "Reload user JS extensions (/data/extensions/*.js) & Skills",
        pluginId: "feature:userExtensions",
        handler: async () => {
          const list = await discover();
          const skillList = (await skills?.refresh()) ?? [];
          const errCount = list.filter((i) => i.status === "error").length;
          bus.emit("ui:notify", {
            code: "cmd.reload.done",
            data: {
              extensions: list.length,
              failed: errCount,
              skills: skillList.length,
            },
            message: `Reloaded ${list.length} extension(s)${errCount > 0 ? ` (${errCount} failed)` : ""} and ${skillList.length} skill(s).`,
            level: errCount > 0 ? "warn" : "info",
          });
        },
      });

      const service: UserExtensionsService = {
        getLoaded: () => [...loaded.values()].map((r) => r.info),
        refresh: discover,
        async loadInline(id, name, rawSource) {
          const info = await loadWorkerExtension({
            id,
            name,
            source: "inline",
            rawSource,
          });
          bus.emit("extensions:changed", { count: loaded.size });
          return info;
        },
        unload(id) {
          unloadOne(id);
          bus.emit("extensions:changed", { count: loaded.size });
          opts?.onUpdate?.();
        },
      };

      kernel.provide(TOKENS.userExtensions, service);

      return () => {
        offReload();
        unloadAll();
      };
    },
  };
}
