import type { Plugin } from "../../../kernel/kernel.ts";
import { TOKENS } from "../../../kernel/tokens.ts";
import {
  CODEMODE_TOOL_NAME,
  createCodemodeTool,
  type CodemodeDetails,
  type CodemodeMode,
  type CodemodeNestedCallRecord,
  type CodemodeStoreDelta,
} from "./codemodeSandbox.ts";

export type { CodemodeDetails, CodemodeMode, CodemodeNestedCallRecord };

export const CODEMODE_STATE_NAMESPACE = "codemode.store";

export interface CodemodeService {
  getMode(): CodemodeMode;
  setMode(mode: CodemodeMode): void;
  toggleMode(): CodemodeMode;
}

export function readCodemodeStoreState(
  customStates: Readonly<Record<string, { ts: number; data: unknown }>>,
): Record<string, unknown> {
  const entry = customStates[CODEMODE_STATE_NAMESPACE];
  if (!entry || !entry.data || typeof entry.data !== "object") return {};
  return { ...(entry.data as Record<string, unknown>) };
}

export function createCodemodePlugin(
  initialMode: CodemodeMode = "on",
  onModeChange?: (mode: CodemodeMode) => void,
): Plugin {
  return {
    id: "feature:codemode",
    name: "Codemode JS Sandbox Plugin",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const threads = kernel.require(TOKENS.threads);
      const tools = kernel.require(TOKENS.tools);

      let mode: CodemodeMode = initialMode;

      const setMode = (next: CodemodeMode) => {
        if (next === mode) return;
        mode = next;
        bus.emit("codemode:mode_changed", { mode });
        onModeChange?.(mode);
      };

      const toggleMode = (): CodemodeMode => {
        setMode(mode === "on" ? "off" : "on");
        return mode;
      };

      const service: CodemodeService = {
        getMode: () => mode,
        setMode,
        toggleMode,
      };
      kernel.provide(TOKENS.codemode, service);

      const offTool = tools.registerTool({
        id: "feature:codemode:tool",
        name: CODEMODE_TOOL_NAME,
        description:
          "Execute sandboxed JavaScript that orchestrates loaded/cataloged tools in parallel (`Promise.allSettled`) or filters large outputs cleanly.",
        namespace: "meta",
        effect: "control",
        exposure: "model-only",
        readOnlyHint: false,
        pluginId: "feature:codemode",
        create: (ctx) => {
          if (mode === "off") return null;

          const getCallableTools = () => {
            const list: ReturnType<typeof tools.resolveInitialLoadout> = [];
            for (const entry of tools.listCatalog()) {
              if (
                entry.name === CODEMODE_TOOL_NAME ||
                entry.name === "load_tools" ||
                entry.exposure === "model-only" ||
                entry.exposure === "hidden"
              ) {
                continue;
              }
              const spec = tools.getToolSpec(entry.name);
              const built = spec?.create(ctx);
              if (built) list.push(built);
            }
            return list;
          };

          const cached = threads.getCachedState(ctx.threadId);
          let inMemoryStore = cached
            ? readCodemodeStoreState(cached.customStates)
            : {};

          const applyStoreDelta = async (delta: CodemodeStoreDelta) => {
            const nextStore = { ...inMemoryStore };
            if (Array.isArray(delta.delete)) {
              for (const k of delta.delete) delete nextStore[k];
            }
            if (delta.set && typeof delta.set === "object") {
              Object.assign(nextStore, delta.set);
            }
            inMemoryStore = nextStore;
            await threads.append(ctx.threadId, {
              type: "custom.state",
              namespace: CODEMODE_STATE_NAMESPACE,
              data: nextStore,
            });
          };

          return createCodemodeTool({
            getCallableTools,
            executeNestedTool: ({
              parentToolCallId,
              nestedCallId,
              toolName,
              args,
              signal,
            }) =>
              tools.executeToolCall(
                { ...ctx, signal: signal ?? ctx.signal },
                toolName,
                args,
                {
                  toolCallId: nestedCallId,
                  parentToolCallId,
                },
              ),
            readStore: () => ({ ...inMemoryStore }),
            onStoreWrites: applyStoreDelta,
          });
        },
      });

      const offCmd = tools.registerCommand({
        name: "/codemode",
        usage: "/codemode [on|off]",
        description: "Toggle sandboxed JS batching tool on or off",
        pluginId: "feature:codemode",
        handler: (args) => {
          const clean = args.trim().toLowerCase();
          if (clean === "on") setMode("on");
          else if (clean === "off") setMode("off");
          else toggleMode();
          bus.emit("ui:notify", {
            code: "cmd.codemode.changed",
            data: { mode },
            message: `Codemode ${mode === "on" ? "enabled" : "disabled"}.`,
            level: "info",
          });
        },
      });

      return () => {
        offTool();
        offCmd();
      };
    },
  };
}
