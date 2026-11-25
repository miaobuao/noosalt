import type { ToolSpec } from "../../../../domain/types.ts";
import type { Plugin } from "../../../../kernel/kernel.ts";
import { TOKENS } from "../../../../kernel/tokens.ts";
import {
  CRDT_EDIT_TOOL_DESCRIPTION,
  CRDT_READ_TOOL_DESCRIPTION,
  CrdtObservationTracker,
  createCrdtEditTool,
  createCrdtReadTool,
  previewCrdtEditDiff,
  type CrdtToolApi,
} from "./crdtTools.ts";

export function createCrdtToolsPlugin(crdt: CrdtToolApi): Plugin {
  return {
    id: "tools:crdt",
    name: "Workspace CRDT Toolset",
    setup(kernel) {
      const registry = kernel.require(TOKENS.tools);
      const bus = kernel.optional(TOKENS.eventBus);
      const observationTracker = new CrdtObservationTracker();

      const specs: ToolSpec[] = [
        {
          id: "tools:crdt:crdt_read",
          name: "crdt_read",
          description: CRDT_READ_TOOL_DESCRIPTION,
          namespace: "crdt",
          effect: "read",
          exposure: "direct",
          readOnlyHint: true,
          pluginId: "tools:crdt",
          create: (ctx) =>
            createCrdtReadTool(crdt, {
              threadId: ctx.threadId,
              observationTracker,
            }),
        },
        {
          id: "tools:crdt:crdt_edit",
          name: "crdt_edit",
          description: CRDT_EDIT_TOOL_DESCRIPTION,
          namespace: "crdt",
          effect: "write",
          exposure: "direct",
          readOnlyHint: false,
          pluginId: "tools:crdt",
          create: (ctx) =>
            createCrdtEditTool(crdt, {
              threadId: ctx.threadId,
              observationTracker,
            }),
          previewDiff: (args) => previewCrdtEditDiff(crdt, args),
        },
      ];

      const offThreadDelete = bus?.on("thread:changed", ({ threadId, kind }) => {
        if (kind === "deleted") {
          observationTracker.clearThread(threadId);
        }
      });
      const disposers = specs.map((spec) => registry.registerTool(spec));
      return () => {
        offThreadDelete?.();
        for (const d of disposers) d();
      };
    },
  };
}
