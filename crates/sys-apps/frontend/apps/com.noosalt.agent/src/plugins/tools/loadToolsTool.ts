import { arr, int, obj, opt, str } from "@earendil-works/pi-schema";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { resolveToolSelection } from "../../runtime/toolSearch.ts";

const loadToolsSchema = obj({
  names: opt(arr(str({ description: "Exact tool names to load into active loadout" }))),
  namespace: opt(str({ description: "Filter by exact namespace or prefix (e.g. mcp.github)" })),
  pattern: opt(str({ description: "Wildcard filter over tool name/namespace (e.g. *issue*)" })),
  query: opt(str({ description: "Natural-language CJK/English keywords for fallback search" })),
  limit: opt(int({ description: "Maximum number of matched tools to return/load (default 12)" })),
});

/**
 * Deterministic 3-tier `load_tools` plugin allowing the model to discover and load
 * deferred or codemode-cataloged tools (such as MCP server tools) into the active
 * append-only loadout without mutating prior declarations.
 */
export const loadToolsPlugin: Plugin = {
  id: "tools:load_tools",
  name: "Deterministic Load Tools Plugin",
  setup(kernel) {
    const tools = kernel.require(TOKENS.tools);
    const threads = kernel.require(TOKENS.threads);

    const unreg = tools.registerTool({
      id: "tools:load_tools",
      name: "load_tools",
      description:
        "Discover and load deferred or MCP cataloged tools into your active tool loadout (exact names, namespace/pattern filter, or CJK/English search).",
      namespace: "meta",
      effect: "control",
      exposure: "model-only",
      readOnlyHint: true,
      pluginId: "tools:load_tools",
      create: (ctx) => ({
        name: "load_tools",
        label: "Load Tools",
        description:
          "Load tools from catalog into the thread loadout. Prefer exact `names`, then `namespace`/`pattern`, then `query`.",
        parameters: loadToolsSchema,
        execute: async (_callId, rawParams) => {
          const input = (rawParams ?? {}) as {
            names?: string[];
            namespace?: string;
            pattern?: string;
            query?: string;
            limit?: number;
          };

          const catalog = tools
            .listCatalog()
            .filter((entry) => entry.exposure !== "hidden");
          const result = resolveToolSelection(catalog, input);

          const threadState = await threads.get(ctx.threadId);
          const alreadyActiveSet = new Set(threadState.activeTools.map((t) => t.name));
          const alreadyActive = result.matched
            .filter((m) => alreadyActiveSet.has(m.name))
            .map((m) => m.name);

          const toAdd = result.matched
            .filter((m) => !alreadyActiveSet.has(m.name))
            .map((m) => m.name);

          const patched =
            toAdd.length > 0
              ? await tools.patchLoadout(ctx.threadId, toAdd, undefined, "load_tools")
              : { added: [], removed: [] };

          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  tier: result.tier,
                  loaded: patched.added,
                  alreadyActive,
                  missingNames: result.missingNames,
                  matchedTools: result.matched.map((m) => ({
                    name: m.name,
                    namespace: m.namespace,
                    effect: m.effect,
                    description: m.description,
                  })),
                }),
              },
            ],
            details: {
              tier: result.tier,
              loadedCount: patched.added.length,
              matchedCount: result.matched.length,
            },
          };
        },
      }),
    });

    return () => unreg();
  },
};
