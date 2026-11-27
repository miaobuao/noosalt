import type { AgentTool, AgentToolResult } from "@earendil-works/pi-agent-core";
import type { ImageContent, TextContent, Tool } from "@earendil-works/pi-ai";
import { toToolDeclaration } from "@earendil-works/pi-ai/utils/transcript";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import type {
  SlashCommandSpec,
  ThreadState,
  ToolCatalogEntry,
  ToolRunContext,
  ToolSpec,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { applyToolOutputSpillPolicy } from "../../runtime/spillPolicy.ts";
import { normalizeCanonicalJson } from "../../utils/canonicalJson.ts";
import { generateUuid } from "../../utils/id.ts";

export interface ToolRegistryService {
  registerTool(spec: ToolSpec): () => void;
  unregisterPluginTools(pluginId: string): void;
  getToolSpec(name: string): ToolSpec | null;
  listCatalog(): ToolCatalogEntry[];
  resolveInitialLoadout(ctx: ToolRunContext): AgentTool<any>[];
  resolveThreadLoadout(state: ThreadState, ctx: ToolRunContext): AgentTool<any>[];
  patchLoadout(
    threadId: string,
    addedNames: ReadonlyArray<string>,
    removedNames?: ReadonlyArray<string>,
    reason?: string,
  ): Promise<{ added: string[]; removed: string[] }>;
  executeToolCall(
    ctx: ToolRunContext,
    toolName: string,
    args: Record<string, unknown>,
    opts?: {
      toolCallId?: string;
      parentToolCallId?: string;
      onUpdate?: (partial: AgentToolResult<unknown>) => void;
    },
  ): Promise<AgentToolResult<unknown> & { isError?: boolean }>;
  resetRepeatGuard(threadId: string): void;
  registerCommand(spec: SlashCommandSpec): () => void;
  listCommands(): SlashCommandSpec[];
  getCommand(name: string): SlashCommandSpec | null;
  executeCommand(rawLine: string, ctx: { threadId: string }): Promise<boolean>;
}

function toTextAndImageContent(
  raw: ReadonlyArray<{ type: string; text?: string; data?: string; mimeType?: string }> | undefined,
): (TextContent | ImageContent)[] {
  if (!raw || raw.length === 0) return [{ type: "text", text: "" }];
  const out: (TextContent | ImageContent)[] = [];
  for (const part of raw) {
    if (part.type === "text" && typeof part.text === "string") {
      out.push({ type: "text", text: part.text });
    } else if (
      part.type === "image" &&
      typeof part.data === "string" &&
      typeof part.mimeType === "string"
    ) {
      out.push({ type: "image", data: part.data, mimeType: part.mimeType });
    }
  }
  return out.length > 0 ? out : [{ type: "text", text: "" }];
}

function contentToPlainText(content: ReadonlyArray<TextContent | ImageContent>): string {
  return content
    .filter((p): p is TextContent => p.type === "text")
    .map((p) => p.text)
    .join("\n");
}

function shouldEmitRepeatReminder(streak: number): boolean {
  if (streak === 3 || streak === 5 || streak === 8) return true;
  return streak > 8 && (streak - 8) % 3 === 0;
}

/**
 * Three-way split (`ToolCatalog` != `LoadoutResolver` != `PolicyGate`) with
 * non-bypassable hardened `ToolExecutionPipeline` shared by direct tool calls
 * and nested `codemode` sandbox invocations.
 */
export function createToolRegistryPlugin(
  vfs?: Pick<SpaceKernelApi["vfs"], "mkdir" | "writeText">,
): Plugin {
  return {
    id: "core:tools",
    name: "Tool Catalog, Loadout Resolver & Hardened Pipeline",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const specs = new Map<string, ToolSpec>();
      const specOrder: string[] = [];
      const commands = new Map<string, SlashCommandSpec>();
      const repeatTracker = new Map<string, { sig: string; count: number }>();
      const offThreadDelete = bus.on("thread:changed", ({ threadId, kind }) => {
        if (kind === "deleted") {
          repeatTracker.delete(threadId);
        }
      });

      const recordRepeatAndMaybeRemind = (
        threadId: string,
        toolName: string,
        args: Record<string, unknown>,
      ): string | null => {
        const sig = `${toolName}:${normalizeCanonicalJson(args)}`;
        const prev = repeatTracker.get(threadId);
        const count = prev && prev.sig === sig ? prev.count + 1 : 1;
        repeatTracker.set(threadId, { sig, count });
        if (!shouldEmitRepeatReminder(count)) return null;
        return `\n\n<system_reminder>You have called "${toolName}" with identical arguments ${count} consecutive times (including blocked or failed calls). Stop repeating the exact same call; inspect earlier errors/outputs, verify paths or permissions, or choose a different approach.</system_reminder>`;
      };

      const executePipeline = async (
        ctx: ToolRunContext,
        toolName: string,
        rawArgs: Record<string, unknown>,
        opts?: {
          toolCallId?: string;
          parentToolCallId?: string;
          onUpdate?: (partial: AgentToolResult<unknown>) => void;
        },
      ): Promise<AgentToolResult<unknown> & { isError?: boolean }> => {
        const callId = opts?.toolCallId ?? ctx.toolCallId ?? `tc_${generateUuid()}`;
        const spec = specs.get(toolName);
        if (!spec) {
          const reminder = recordRepeatAndMaybeRemind(ctx.threadId, toolName, rawArgs);
          return {
            content: [
              {
                type: "text",
                text: `Unknown tool "${toolName}". Use load_tools or inspect available tools.${reminder ?? ""}`,
              },
            ],
            details: { errorCode: "UNKNOWN_TOOL" },
            isError: true,
          };
        }

        const rawTool = spec.create({ ...ctx, toolCallId: callId, parentToolCallId: opts?.parentToolCallId ?? ctx.parentToolCallId });
        if (!rawTool) {
          const reminder = recordRepeatAndMaybeRemind(ctx.threadId, toolName, rawArgs);
          return {
            content: [
              {
                type: "text",
                text: `Tool "${toolName}" is currently unavailable in this environment.${reminder ?? ""}`,
              },
            ],
            details: { errorCode: "TOOL_UNAVAILABLE" },
            isError: true,
          };
        }

        let args = rawArgs && typeof rawArgs === "object" ? { ...rawArgs } : {};

        // 2) External tool_call Hooks
        const hookResults = await bus.runHook("tool_call", {
          threadId: ctx.threadId,
          toolCallId: callId,
          parentToolCallId: opts?.parentToolCallId ?? ctx.parentToolCallId,
          toolName: spec.name,
          args,
          effect: spec.effect,
          originKind: ctx.originKind,
          policy: ctx.policy,
        });
        for (const hr of hookResults) {
          if (!hr) continue;
          if (hr.block) {
            const reminder = recordRepeatAndMaybeRemind(ctx.threadId, spec.name, args);
            return {
              content: [
                {
                  type: "text",
                  text: `${hr.reason || `Tool "${spec.name}" blocked by hook.`}${reminder ?? ""}`,
                },
              ],
              details: { errorCode: "HOOK_BLOCKED", blocked: true },
              isError: true,
            };
          }
          if (hr.args && typeof hr.args === "object") {
            args = { ...hr.args };
          }
        }

        // 3) Non-bypassable PolicyGate (computed diffPreview when applicable)
        const permissions = kernel.optional(TOKENS.permissions);
        if (permissions) {
          let diffPreview: { diff: string; addedLines: number; removedLines: number } | undefined;
          if (spec.previewDiff && (spec.effect === "write")) {
            try {
              diffPreview = await spec.previewDiff(args, ctx);
            } catch {
              diffPreview = undefined;
            }
          }
          const gate = await permissions.checkPolicyGate({
            threadId: ctx.threadId,
            originKind: ctx.originKind,
            policy: ctx.policy,
            toolCallId: callId,
            parentToolCallId: opts?.parentToolCallId ?? ctx.parentToolCallId,
            toolName: spec.name,
            effect: spec.effect,
            readOnlyHint: spec.readOnlyHint,
            supportsReadOnlySandbox: spec.supportsReadOnlySandbox,
            allowSubagent: spec.allowSubagent,
            args,
            diffPreview,
          });
          if (!gate.allowed) {
            const reminder = recordRepeatAndMaybeRemind(ctx.threadId, spec.name, args);
            return {
              content: [{ type: "text", text: `${gate.reason}${reminder ?? ""}` }],
              details: {
                errorCode: gate.code,
                blocked: true,
                ...(gate.feedback ? { feedback: gate.feedback } : {}),
              },
              isError: true,
            };
          }
        }

        // 4) Execute raw tool (forwarding partial updates to LiveStreamHub)
        const liveStream = kernel.optional(TOKENS.liveStream);
        let result: AgentToolResult<unknown>;
        let execIsError = false;
        try {
          result = await rawTool.execute(callId, args, ctx.signal, (partial) => {
            if (liveStream && partial.details && typeof partial.details === "object") {
              liveStream.setToolDetails(
                ctx.threadId,
                callId,
                partial.details as Record<string, unknown>,
              );
            }
            opts?.onUpdate?.(partial);
          });
          execIsError = Boolean((result as { isError?: unknown }).isError);
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          const reminder = recordRepeatAndMaybeRemind(ctx.threadId, spec.name, args);
          return {
            content: [{ type: "text", text: `Error: ${message}${reminder ?? ""}` }],
            details: { errorCode: "EXECUTION_ERROR" },
            isError: true,
          };
        }

        let normalizedContent = toTextAndImageContent(
          result.content as ReadonlyArray<{ type: string; text?: string; data?: string; mimeType?: string }>,
        );
        let details =
          result.details && typeof result.details === "object"
            ? { ...(result.details as Record<string, unknown>) }
            : result.details;

        // 5) SpillPolicy for oversized outputs
        if (spec.spillPolicy !== "never") {
          const spilled = await applyToolOutputSpillPolicy({
            vfs,
            threadId: ctx.threadId,
            toolCallId: callId,
            toolName: spec.name,
            content: normalizedContent,
          });
          normalizedContent = spilled.content;
          if (spilled.spilledPath) {
            details = {
              ...(typeof details === "object" && details ? details : {}),
              spilledPath: spilled.spilledPath,
              spilledTotalBytes: spilled.totalBytes,
            };
          }
        }

        // 6) External tool_result Hooks
        let plainText = contentToPlainText(normalizedContent);
        const resultHooks = await bus.runHook("tool_result", {
          threadId: ctx.threadId,
          toolCallId: callId,
          parentToolCallId: opts?.parentToolCallId ?? ctx.parentToolCallId,
          toolName: spec.name,
          effect: spec.effect,
          contentText: plainText,
          isError: execIsError,
          details,
        });
        for (const rh of resultHooks) {
          if (!rh) continue;
          if (typeof rh.contentText === "string") {
            plainText = rh.contentText;
            const images = normalizedContent.filter(
              (b): b is ImageContent => b.type === "image",
            );
            normalizedContent = [{ type: "text", text: plainText }, ...images];
          }
          if (typeof rh.isError === "boolean") execIsError = rh.isError;
          if (rh.details !== undefined) details = rh.details;
        }

        // 7) repeat-tool-reminder guard
        const reminder = recordRepeatAndMaybeRemind(ctx.threadId, spec.name, args);
        if (reminder) {
          const lastTextIdx = normalizedContent.findIndex((p) => p.type === "text");
          if (lastTextIdx >= 0) {
            const first = normalizedContent[lastTextIdx] as TextContent;
            normalizedContent = [
              ...normalizedContent.slice(0, lastTextIdx),
              { type: "text", text: `${first.text}${reminder}` },
              ...normalizedContent.slice(lastTextIdx + 1),
            ];
          } else {
            normalizedContent = [
              { type: "text", text: reminder.trim() },
              ...normalizedContent,
            ];
          }
        }

        return {
          content: normalizedContent,
          details,
          ...(execIsError ? { isError: true } : {}),
        };
      };

      const wrapAgentTool = (
        spec: ToolSpec,
        ctx: ToolRunContext,
      ): AgentTool<any> | null => {
        const raw = spec.create(ctx);
        if (!raw) return null;
        return {
          ...raw,
          execute: async (toolCallId, params, signal, onUpdate) => {
            return await executePipeline(
              { ...ctx, signal: signal ?? ctx.signal, toolCallId },
              spec.name,
              (params ?? {}) as Record<string, unknown>,
              { toolCallId, onUpdate },
            );
          },
        };
      };

      const service: ToolRegistryService = {
        registerTool(spec) {
          const existing = specs.get(spec.name);
          if (existing && existing.pluginId !== spec.pluginId) {
            throw new Error(
              `Tool "${spec.name}" is already registered by plugin "${existing.pluginId}" (cannot be overwritten by "${spec.pluginId}").`,
            );
          }
          specs.set(spec.name, spec);
          if (!specOrder.includes(spec.name)) {
            specOrder.push(spec.name);
          }
          bus.emit("tools:catalog_changed", {
            reason: `registered:${spec.name}`,
            pluginId: spec.pluginId,
          });
          return () => {
            const current = specs.get(spec.name);
            if (current && current.id === spec.id) {
              specs.delete(spec.name);
              const idx = specOrder.indexOf(spec.name);
              if (idx >= 0) specOrder.splice(idx, 1);
              bus.emit("tools:catalog_changed", {
                reason: `unregistered:${spec.name}`,
                pluginId: spec.pluginId,
              });
            }
          };
        },

        unregisterPluginTools(pluginId) {
          let removed = false;
          for (const [name, spec] of Array.from(specs.entries())) {
            if (spec.pluginId === pluginId) {
              specs.delete(name);
              const idx = specOrder.indexOf(name);
              if (idx >= 0) specOrder.splice(idx, 1);
              removed = true;
            }
          }
          if (removed) {
            bus.emit("tools:catalog_changed", {
              reason: `plugin_unregistered:${pluginId}`,
              pluginId,
            });
          }
        },

        getToolSpec(name) {
          return specs.get(name) ?? null;
        },

        listCatalog() {
          const entries: ToolCatalogEntry[] = [];
          for (const name of specOrder) {
            const spec = specs.get(name);
            if (!spec) continue;
            entries.push({
              name: spec.name,
              namespace: spec.namespace,
              description: spec.description ?? "",
              effect: spec.effect,
              exposure: spec.exposure,
              readOnlyHint: spec.readOnlyHint ?? spec.effect === "read",
              pluginId: spec.pluginId,
            });
          }
          return entries;
        },

        resolveInitialLoadout(ctx) {
          // Strict KV invariance: NEVER branch on ctx.policy.runtimeMode or interactionMode
          const tools: AgentTool<any>[] = [];
          for (const name of specOrder) {
            const spec = specs.get(name);
            if (!spec) continue;
            if (spec.exposure !== "direct" && spec.exposure !== "model-only") {
              continue;
            }
            const wrapped = wrapAgentTool(spec, ctx);
            if (wrapped) tools.push(wrapped);
          }
          return tools;
        },

        resolveThreadLoadout(state, ctx) {
          if (state.activeTools.length === 0) {
            return this.resolveInitialLoadout(ctx);
          }
          const tools: AgentTool<any>[] = [];
          const seen = new Set<string>();
          for (const decl of state.activeTools) {
            if (seen.has(decl.name)) continue;
            seen.add(decl.name);
            const spec = specs.get(decl.name);
            if (!spec) continue;
            const wrapped = wrapAgentTool(spec, ctx);
            if (wrapped) tools.push(wrapped);
          }
          return tools;
        },

        async patchLoadout(threadId, addedNames, removedNames = [], reason = "load_tools") {
          const threads = kernel.require(TOKENS.threads);
          const state = await threads.get(threadId);
          const currentNames = new Set(state.activeTools.map((t) => t.name));
          const dummyCtx: ToolRunContext = {
            threadId,
            originKind: state.origin.kind,
            policy: state.policy,
          };

          const addedDecls: Tool[] = [];
          const addedList: string[] = [];
          for (const name of addedNames) {
            if (currentNames.has(name)) continue;
            const spec = specs.get(name);
            if (!spec || spec.exposure === "hidden") continue;
            const created = spec.create(dummyCtx);
            if (!created) continue;
            currentNames.add(name);
            addedDecls.push(
              toToolDeclaration({
                name: created.name,
                description: created.description,
                parameters: created.parameters,
              }),
            );
            addedList.push(name);
          }

          const removedList = removedNames.filter((n) => currentNames.has(n));
          if (addedDecls.length === 0 && removedList.length === 0) {
            return { added: [], removed: [] };
          }

          await threads.append(threadId, {
            type: "tools.loadout_patched",
            ...(addedDecls.length > 0 ? { added: addedDecls } : {}),
            ...(removedList.length > 0 ? { removed: removedList } : {}),
            reason,
          });
          return { added: addedList, removed: removedList };
        },

        executeToolCall: executePipeline,

        resetRepeatGuard(threadId) {
          repeatTracker.delete(threadId);
        },

        registerCommand(spec) {
          const normalized = spec.name.startsWith("/") ? spec.name : `/${spec.name}`;
          const existing = commands.get(normalized);
          if (existing && existing.pluginId !== spec.pluginId) {
            throw new Error(
              `Slash command "${normalized}" is already registered by plugin "${existing.pluginId}" (cannot be overwritten by "${spec.pluginId}").`,
            );
          }
          commands.set(normalized, { ...spec, name: normalized });
          return () => {
            const current = commands.get(normalized);
            if (current && current.pluginId === spec.pluginId) {
              commands.delete(normalized);
            }
          };
        },

        listCommands() {
          return [...commands.values()].sort((a, b) => a.name.localeCompare(b.name));
        },

        getCommand(name) {
          const normalized = name.startsWith("/") ? name : `/${name}`;
          return commands.get(normalized) ?? null;
        },

        async executeCommand(rawLine, ctx) {
          const trimmed = rawLine.trim();
          if (!trimmed.startsWith("/")) return false;
          const spaceIdx = trimmed.indexOf(" ");
          const cmdName = (spaceIdx >= 0 ? trimmed.slice(0, spaceIdx) : trimmed).toLowerCase();
          const args = spaceIdx >= 0 ? trimmed.slice(spaceIdx + 1).trim() : "";
          const spec = commands.get(cmdName);
          if (!spec) return false;
          await spec.handler(args, ctx);
          return true;
        },
      };

      kernel.provide(TOKENS.tools, service);

      return () => {
        offThreadDelete();
        specs.clear();
        specOrder.length = 0;
        commands.clear();
        repeatTracker.clear();
      };
    },
  };
}
