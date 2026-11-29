import type { AgentTool } from "@earendil-works/pi-agent-core";
import { obj, str } from "@earendil-works/pi-schema";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import { utf8ByteLength } from "../../../../utils/truncate.ts";
import {
  generateUnifiedDiff,
  withFileMutationQueue,
  type UnifiedDiffResult,
} from "../editDiff.ts";
import { normalizeWritablePath } from "../pathPolicy.ts";
import type { FsObservationTracker } from "./observationTracker.ts";
import { ensureParentDirs } from "./vfsTraversal.ts";

export type WriteToolVfs = Pick<SpaceKernelApi["vfs"], "readText" | "writeText" | "mkdir">;

export interface WriteToolOptions {
  threadId?: string;
  defaultCwd?: string | null;
  observationTracker?: FsObservationTracker;
}

export const WRITE_TOOL_DESCRIPTION =
  "Create or overwrite a UTF-8 file inside a read-write /open/* or /(data|var)/scratch/* workspace folder. Relative paths resolve against the active workspace primary folder. Automatically creates missing parent directories.";

export const WRITE_TOOL_PARAMETERS = obj({
  path: str({ description: "File path under a writable /open/... or /(data|var)/scratch/... folder, or relative to the active workspace primary folder" }),
  content: str({ description: "Full UTF-8 file contents to write" }),
});

export async function previewWriteDiff(
  vfs: Pick<SpaceKernelApi["vfs"], "readText">,
  args: Record<string, unknown>,
  defaultCwd?: string | null,
): Promise<UnifiedDiffResult | undefined> {
  try {
    if (typeof args.path !== "string") return undefined;
    const target = normalizeWritablePath(args.path, defaultCwd);
    let before = "";
    try {
      before = await vfs.readText(target);
    } catch {
      before = "";
    }
    return generateUnifiedDiff(before, String(args.content ?? ""), target);
  } catch {
    return undefined;
  }
}

export function createWriteTool(
  vfs: WriteToolVfs,
  options: WriteToolOptions = {},
): AgentTool<any> {
  const observationThreadId = options.threadId ?? "default";
  return {
    name: "write",
    label: "write",
    description: WRITE_TOOL_DESCRIPTION,
    executionMode: "sequential",
    parameters: WRITE_TOOL_PARAMETERS,
    async execute(_id, params, signal) {
      const target = normalizeWritablePath(params.path, options.defaultCwd);
      return withFileMutationQueue(target, async () => {
        if (signal?.aborted) throw new Error("Operation aborted");
        let before = "";
        try {
          before = await vfs.readText(target);
        } catch {
          before = "";
        }
        await ensureParentDirs(vfs, target);
        if (signal?.aborted) throw new Error("Operation aborted");
        await vfs.writeText(target, params.content);
        options.observationTracker?.recordRead(observationThreadId, target, params.content);
        const diffRes = generateUnifiedDiff(before, params.content, target);
        return {
          content: [
            {
              type: "text",
              text: `Successfully wrote ${params.content.length} characters to ${target}.`,
            },
          ],
          details: {
            path: target,
            diff: diffRes.diff,
            addedLines: diffRes.addedLines,
            removedLines: diffRes.removedLines,
            bytes: utf8ByteLength(params.content),
          },
        };
      });
    },
  };
}
