import type { AgentTool } from "@earendil-works/pi-agent-core";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import type { ToolSpec } from "../../../../domain/types.ts";
import type { Plugin } from "../../../../kernel/kernel.ts";
import { TOKENS } from "../../../../kernel/tokens.ts";
import {
  createEditTool,
  EDIT_TOOL_DESCRIPTION,
  previewEditDiff,
} from "./editTool.ts";
import { FsObservationTracker } from "./observationTracker.ts";
import { createReadTool, READ_TOOL_DESCRIPTION } from "./readTool.ts";
import {
  createWriteTool,
  previewWriteDiff,
  WRITE_TOOL_DESCRIPTION,
} from "./writeTool.ts";

export type FsToolsVfs = Pick<
  SpaceKernelApi["vfs"],
  "readText" | "readBytes" | "writeText" | "mkdir"
>;

export function createFsTools(
  vfs: FsToolsVfs,
  options: {
    threadId?: string;
    observationTracker?: FsObservationTracker;
  } = {},
): AgentTool<any>[] {
  const obsOpts = {
    threadId: options.threadId,
    observationTracker: options.observationTracker,
  };
  return [
    createReadTool(vfs, obsOpts),
    createEditTool(vfs, obsOpts),
    createWriteTool(vfs, obsOpts),
  ];
}

export function createFsToolsPlugin(vfs: FsToolsVfs): Plugin {
  return {
    id: "tools:fs",
    name: "Workspace Filesystem Toolset",
    setup(kernel) {
      const registry = kernel.require(TOKENS.tools);
      const bus = kernel.optional(TOKENS.eventBus);
      const observationTracker = new FsObservationTracker();

      const specs: ToolSpec[] = [
        {
          id: "tools:fs:read",
          name: "read",
          description: READ_TOOL_DESCRIPTION,
          namespace: "fs",
          effect: "read",
          exposure: "direct",
          readOnlyHint: true,
          spillPolicy: "never",
          pluginId: "tools:fs",
          create: (ctx) =>
            createReadTool(vfs, {
              threadId: ctx.threadId,
              observationTracker,
            }),
        },
        {
          id: "tools:fs:edit",
          name: "edit",
          description: EDIT_TOOL_DESCRIPTION,
          namespace: "fs",
          effect: "write",
          exposure: "direct",
          readOnlyHint: false,
          pluginId: "tools:fs",
          create: (ctx) =>
            createEditTool(vfs, {
              threadId: ctx.threadId,
              observationTracker,
            }),
          previewDiff: (args) => previewEditDiff(vfs, args),
        },
        {
          id: "tools:fs:write",
          name: "write",
          description: WRITE_TOOL_DESCRIPTION,
          namespace: "fs",
          effect: "write",
          exposure: "direct",
          readOnlyHint: false,
          pluginId: "tools:fs",
          create: (ctx) =>
            createWriteTool(vfs, {
              threadId: ctx.threadId,
              observationTracker,
            }),
          previewDiff: (args) => previewWriteDiff(vfs, args),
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
