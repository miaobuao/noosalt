import type { AgentTool } from "@earendil-works/pi-agent-core";
import { arr, obj, opt, str } from "@earendil-works/pi-schema";
import type { NoosaltApi } from "@noosalt/sdk";
import {
  DEFAULT_MAX_BYTES,
  formatSize,
  truncateHead,
} from "../../../../utils/truncate.ts";
import {
  generateUnifiedDiff,
  normalizeToLF,
  prepareEditArguments,
  resolveFileEditSpans,
  withFileMutationQueue,
  type UnifiedDiffResult,
} from "../editDiff.ts";
import { EDIT_ITEM_SCHEMA } from "../fs/editTool.ts";
import { computeFileDigest } from "../fs/observationTracker.ts";
import { normalizeCtxFilePath } from "../pathPolicy.ts";

export type CrdtToolApi = Pick<NoosaltApi["crdt"], "open" | "edit">;

export interface CrdtObservationRecord {
  opCount: number;
  hash: string;
  observedAt: number;
}

export interface CrdtToolOptions {
  threadId?: string;
  observationTracker?: CrdtObservationTracker;
}

/**
 * Tracks per-thread CRDT reads/edits so `crdt_edit` enforces Read-Before-Edit
 * on non-empty collaborative documents and optimistic CAS checks on `opCount` + content hash.
 */
export class CrdtObservationTracker {
  private readonly records = new Map<string, CrdtObservationRecord>();

  private key(threadId: string, path: string): string {
    return `${threadId}::${path}`;
  }

  recordRead(
    threadId: string,
    path: string,
    state: { opCount: number; text: string },
  ): CrdtObservationRecord {
    const rec: CrdtObservationRecord = {
      opCount: state.opCount,
      hash: computeFileDigest(state.text),
      observedAt: Date.now(),
    };
    this.records.set(this.key(threadId, path), rec);
    return rec;
  }

  getObservation(threadId: string, path: string): CrdtObservationRecord | null {
    return this.records.get(this.key(threadId, path)) ?? null;
  }

  clearThread(threadId: string): void {
    const prefix = `${threadId}::`;
    for (const k of this.records.keys()) {
      if (k.startsWith(prefix)) this.records.delete(k);
    }
  }
}

export const CRDT_READ_TOOL_DESCRIPTION =
  "Read the text of a collaborative CRDT document inside a mounted /ctx/* workspace.";

export const CRDT_READ_TOOL_PARAMETERS = obj({
  path: str({ description: "CRDT document path under /ctx/<mount>/<file>" }),
});

export const CRDT_EDIT_TOOL_DESCRIPTION =
  "Apply targeted text replacements to a collaborative CRDT document inside /ctx/* (requires crdt_read first on non-empty docs, preserving concurrent collaborative edits cleanly). Supports one or multiple disjoint edits in `edits[]` or `oldText`/`newText`.";

export const CRDT_EDIT_TOOL_PARAMETERS = obj({
  path: str({ description: "CRDT document path under /ctx/<mount>/<file>" }),
  edits: opt(
    arr(EDIT_ITEM_SCHEMA, {
      description:
        "One or more non-overlapping targeted replacements matched against the current CRDT document.",
    }),
  ),
  oldText: opt(
    str({
      description:
        "Single-edit shorthand: exact substring to replace (may be empty only on an empty/new document)",
    }),
  ),
  newText: opt(str({ description: "Single-edit shorthand: replacement text" })),
});

export async function previewCrdtEditDiff(
  crdt: Pick<NoosaltApi["crdt"], "open">,
  args: Record<string, unknown>,
): Promise<UnifiedDiffResult | undefined> {
  try {
    const { path, edits } = prepareEditArguments(args);
    const target = normalizeCtxFilePath(path);
    let before = "";
    try {
      before = (await crdt.open(target)).text;
    } catch {
      before = "";
    }
    if (before.length === 0 && edits.length === 1 && edits[0]!.oldText === "") {
      return generateUnifiedDiff("", normalizeToLF(edits[0]!.newText), target);
    }
    const resolved = resolveFileEditSpans(before, edits, target);
    return generateUnifiedDiff(resolved.baseNormalized, resolved.newNormalized, target);
  } catch {
    return undefined;
  }
}

export function createCrdtReadTool(
  crdt: Pick<NoosaltApi["crdt"], "open">,
  options: CrdtToolOptions = {},
): AgentTool<any> {
  const observationThreadId = options.threadId ?? "default";
  return {
    name: "crdt_read",
    label: "crdt_read",
    description: CRDT_READ_TOOL_DESCRIPTION,
    parameters: CRDT_READ_TOOL_PARAMETERS,
    async execute(_id, params, signal) {
      if (signal?.aborted) throw new Error("Operation aborted");
      const target = normalizeCtxFilePath(params.path);
      const state = await crdt.open(target);
      options.observationTracker?.recordRead(observationThreadId, target, state);
      const truncation = truncateHead(state.text);
      const text = truncation.truncated
        ? `${truncation.content}\n\n[Truncated to ${truncation.outputLines} lines / ${formatSize(DEFAULT_MAX_BYTES)}]`
        : truncation.content;
      return {
        content: [{ type: "text", text }],
        details: {
          path: target,
          length: state.text.length,
          opCount: state.opCount,
          truncated: truncation.truncated,
        },
      };
    },
  };
}

export function createCrdtEditTool(
  crdt: CrdtToolApi,
  options: CrdtToolOptions = {},
): AgentTool<any> {
  const observationThreadId = options.threadId ?? "default";
  return {
    name: "crdt_edit",
    label: "crdt_edit",
    description: CRDT_EDIT_TOOL_DESCRIPTION,
    executionMode: "sequential",
    parameters: CRDT_EDIT_TOOL_PARAMETERS,
    async execute(_id, params, signal) {
      const { path, edits } = prepareEditArguments(params);
      const target = normalizeCtxFilePath(path);
      return withFileMutationQueue(target, async () => {
        if (signal?.aborted) throw new Error("Operation aborted");
        let state: { text: string; opCount: number };
        try {
          state = await crdt.open(target);
        } catch {
          state = { text: "", opCount: 0 };
        }
        const before = state.text;
        const observed = options.observationTracker?.getObservation(
          observationThreadId,
          target,
        );

        if (options.observationTracker && before.length > 0) {
          if (!observed) {
            throw new Error(
              `READ_BEFORE_EDIT: Cannot edit "${target}" before reading it in this thread. Call crdt_read("${target}") first.`,
            );
          }
          if (
            state.opCount !== observed.opCount ||
            computeFileDigest(before) !== observed.hash
          ) {
            throw new Error(
              `STALE_CRDT_CAS: "${target}" changed since it was last read (opCount/hash mismatch). Call crdt_read("${target}") again before editing.`,
            );
          }
        }

        if (signal?.aborted) throw new Error("Operation aborted");

        let diffRes: UnifiedDiffResult;
        let usedFuzzyMatch = false;
        let opsSent = 0;

        if (before.length === 0 && edits.length === 1 && edits[0]!.oldText === "") {
          const insertText = edits[0]!.newText;
          if (!insertText) {
            throw new Error(`No changes made to ${target}. The replacement produced identical content.`);
          }
          await crdt.edit(target, {
            kind: "text_insert",
            pos: 0,
            text: insertText,
          });
          opsSent = 1;
          diffRes = generateUnifiedDiff("", normalizeToLF(insertText), target);
        } else {
          const resolved = resolveFileEditSpans(before, edits, target);
          usedFuzzyMatch = resolved.usedFuzzyMatch;
          const cpSpans = resolved.originalSpans.map((span) => ({
            pos: Array.from(before.slice(0, span.start)).length,
            deleteLen: Array.from(before.slice(span.start, span.start + span.length)).length,
            insertText: span.newText,
          }));

          // Apply in descending start-position order so earlier CRDT codepoint offsets stay intact
          for (let i = cpSpans.length - 1; i >= 0; i -= 1) {
            const span = cpSpans[i]!;
            if (span.deleteLen > 0) {
              await crdt.edit(target, {
                kind: "text_delete",
                pos: span.pos,
                len: span.deleteLen,
              });
              opsSent += 1;
            }
            if (span.insertText.length > 0) {
              await crdt.edit(target, {
                kind: "text_insert",
                pos: span.pos,
                text: span.insertText,
              });
              opsSent += 1;
            }
          }
          diffRes = generateUnifiedDiff(
            resolved.baseNormalized,
            resolved.newNormalized,
            target,
          );
        }

        let updatedState: { text: string; opCount: number };
        try {
          updatedState = await crdt.open(target);
        } catch {
          updatedState = { text: "", opCount: state.opCount + opsSent };
        }
        options.observationTracker?.recordRead(
          observationThreadId,
          target,
          updatedState,
        );

        return {
          content: [
            {
              type: "text",
              text: `Successfully updated CRDT document ${target} (${edits.length} block(s)).\n\n${diffRes.diff}`,
            },
          ],
          details: {
            path: target,
            diff: diffRes.diff,
            addedLines: diffRes.addedLines,
            removedLines: diffRes.removedLines,
            firstChangedLine: diffRes.firstChangedLine,
            usedFuzzyMatch,
            opCount: updatedState.opCount,
          },
        };
      });
    },
  };
}
