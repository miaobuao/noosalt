import type { AgentTool } from "@earendil-works/pi-agent-core";
import { arr, obj, opt, str } from "@earendil-works/pi-schema";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import {
  applyFileEdits,
  generateUnifiedDiff,
  prepareEditArguments,
  withFileMutationQueue,
  type UnifiedDiffResult,
} from "../editDiff.ts";
import { normalizeWritablePath } from "../pathPolicy.ts";
import {
  computeFileDigest,
  type FsObservationTracker,
} from "./observationTracker.ts";

export type EditToolVfs = Pick<SpaceKernelApi["vfs"], "readText" | "writeText">;

export interface EditToolOptions {
  threadId?: string;
  defaultCwd?: string | null;
  observationTracker?: FsObservationTracker;
}

export const EDIT_TOOL_DESCRIPTION =
  "Edit a single file under a writable /open/* or /(data|var)/scratch/* workspace folder using targeted text replacement. Relative paths resolve against the active workspace primary folder. Supports one or multiple disjoint edits in `edits[]` (matched against the original file, preserving BOM and CRLF/LF endings).";

export const EDIT_ITEM_SCHEMA = obj({
  oldText: str({
    description:
      "Exact text for one targeted replacement. Must uniquely match the original file and not overlap other edits.",
  }),
  newText: str({ description: "Replacement text for this targeted edit." }),
});

export const EDIT_TOOL_PARAMETERS = obj({
  path: str({ description: "File path under /open/..., /(data|var)/scratch/..., or relative to the active workspace primary folder" }),
  edits: opt(
    arr(EDIT_ITEM_SCHEMA, {
      description:
        "One or more non-overlapping targeted replacements matched against the original file.",
    }),
  ),
  oldText: opt(
    str({ description: "Single-edit shorthand: exact substring to replace" }),
  ),
  newText: opt(str({ description: "Single-edit shorthand: replacement text" })),
});

export async function previewEditDiff(
  vfs: Pick<SpaceKernelApi["vfs"], "readText">,
  args: Record<string, unknown>,
  defaultCwd?: string | null,
): Promise<UnifiedDiffResult | undefined> {
  try {
    const { path, edits } = prepareEditArguments(args);
    const target = normalizeWritablePath(path, defaultCwd);
    const before = await vfs.readText(target);
    const applied = applyFileEdits(before, edits, target);
    return generateUnifiedDiff(
      applied.baseNormalized,
      applied.newNormalized,
      target,
    );
  } catch {
    return undefined;
  }
}

export function createEditTool(
  vfs: EditToolVfs,
  options: EditToolOptions = {},
): AgentTool<any> {
  const observationThreadId = options.threadId ?? "default";
  return {
    name: "edit",
    label: "edit",
    description: EDIT_TOOL_DESCRIPTION,
    executionMode: "sequential",
    parameters: EDIT_TOOL_PARAMETERS,
    async execute(_id, params, signal) {
      const { path, edits } = prepareEditArguments(params);
      const target = normalizeWritablePath(path, options.defaultCwd);
      return withFileMutationQueue(target, async () => {
        if (signal?.aborted) throw new Error("Operation aborted");
        const observed = options.observationTracker?.getObservation(
          observationThreadId,
          target,
        );
        if (options.observationTracker && !observed) {
          throw new Error(
            `READ_BEFORE_EDIT: Cannot edit "${target}" before reading it in this thread. Call read("${target}") first.`,
          );
        }
        const before = await vfs.readText(target);
        if (observed && computeFileDigest(before) !== observed.hash) {
          throw new Error(
            `STALE_FILE_CAS: "${target}" changed since it was last read (hash mismatch). Call read("${target}") again before editing.`,
          );
        }
        if (signal?.aborted) throw new Error("Operation aborted");
        const applied = applyFileEdits(before, edits, target);
        const diffRes = generateUnifiedDiff(
          applied.baseNormalized,
          applied.newNormalized,
          target,
        );
        if (signal?.aborted) throw new Error("Operation aborted");
        await vfs.writeText(target, applied.finalContent);
        options.observationTracker?.recordRead(
          observationThreadId,
          target,
          applied.finalContent,
        );
        return {
          content: [
            {
              type: "text",
              text: `Successfully replaced ${edits.length} block(s) in ${target}.\n\n${diffRes.diff}`,
            },
          ],
          details: {
            path: target,
            diff: diffRes.diff,
            addedLines: diffRes.addedLines,
            removedLines: diffRes.removedLines,
            firstChangedLine: diffRes.firstChangedLine,
            usedFuzzyMatch: applied.usedFuzzyMatch,
          },
        };
      });
    },
  };
}
