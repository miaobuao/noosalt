import type { ImageContent, TextContent } from "@earendil-works/pi-ai";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import type { ThreadEvent, ThreadState } from "../domain/types.ts";
import {
  formatSize,
  truncateHead,
  truncateTail,
  utf8ByteLength,
} from "../utils/truncate.ts";

export const DEFAULT_SPILL_MAX_BYTES = 24 * 1024;
export const DEFAULT_SPILL_MAX_LINES = 400;
export const PRUNER_MAX_TOOL_RESULT_BYTES = 6 * 1024;
export const PRUNER_THRESHOLD_RATIO = 0.72;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8");

export function truncateUtf8BytesSafe(
  text: string,
  maxBytes: number,
): { text: string; truncated: boolean; totalBytes: number; outputBytes: number } {
  const encoded = utf8Encoder.encode(text);
  const totalBytes = encoded.byteLength;
  if (totalBytes <= maxBytes) {
    return { text, truncated: false, totalBytes, outputBytes: totalBytes };
  }
  let end = Math.max(0, maxBytes);
  while (end > 0 && (encoded[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  const clipped = utf8Decoder.decode(encoded.subarray(0, end));
  return {
    text: clipped,
    truncated: true,
    totalBytes,
    outputBytes: end,
  };
}

function sanitizePathSegment(raw: string): string {
  const clean = raw.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^_+|_+$/g, "");
  return clean || "item";
}

function splitTextAndImages(
  content: ReadonlyArray<TextContent | ImageContent>,
): { joinedText: string; images: ImageContent[] } {
  const texts: string[] = [];
  const images: ImageContent[] = [];
  for (const part of content) {
    if (part.type === "text") texts.push(part.text);
    else if (part.type === "image") images.push(part);
  }
  return { joinedText: texts.join("\n"), images };
}

/**
 * Spills oversized tool outputs to `/var/spill/<threadId>/<callId>.txt` and returns
 * a compact head+tail summary referencing exact read offsets instead of bloating the
 * conversation transcript.
 */
export async function applyToolOutputSpillPolicy(opts: {
  vfs?: Pick<SpaceKernelApi["vfs"], "mkdir" | "writeText">;
  threadId: string;
  toolCallId: string;
  toolName: string;
  content: ReadonlyArray<TextContent | ImageContent>;
  maxBytes?: number;
  maxLines?: number;
}): Promise<{
  content: (TextContent | ImageContent)[];
  spilledPath?: string;
  totalBytes: number;
}> {
  const maxBytes = opts.maxBytes ?? DEFAULT_SPILL_MAX_BYTES;
  const maxLines = opts.maxLines ?? DEFAULT_SPILL_MAX_LINES;
  const { joinedText, images } = splitTextAndImages(opts.content);
  const totalBytes = utf8ByteLength(joinedText);
  const lines = joinedText.length === 0 ? 0 : joinedText.split("\n").length;

  if (totalBytes <= maxBytes && lines <= maxLines) {
    return { content: [...opts.content], totalBytes };
  }

  let spilledPath: string | undefined;
  if (opts.vfs) {
    const dirThread = `/var/spill/${sanitizePathSegment(opts.threadId)}`;
    const candidate = `${dirThread}/${sanitizePathSegment(opts.toolCallId)}.txt`;
    try {
      await opts.vfs.mkdir("/var").catch(() => {});
      await opts.vfs.mkdir("/var/spill").catch(() => {});
      await opts.vfs.mkdir(dirThread).catch(() => {});
      await opts.vfs.writeText(candidate, joinedText);
      spilledPath = candidate;
    } catch {
      spilledPath = undefined;
    }
  }

  const headBudget = Math.floor(maxBytes * 0.55);
  const tailBudget = Math.floor(maxBytes * 0.3);
  const head = truncateHead(joinedText, {
    maxLines: Math.max(40, Math.floor(maxLines * 0.5)),
    maxBytes: headBudget,
  });
  const tail = truncateTail(joinedText, {
    maxLines: Math.max(20, Math.floor(maxLines * 0.25)),
    maxBytes: tailBudget,
  });

  const locationHint = spilledPath
    ? `[Output of "${opts.toolName}" (${formatSize(totalBytes)}, ${lines} lines) spilled to ${spilledPath} — inspect ranges with read("${spilledPath}", offset, limit).]`
    : `[Output of "${opts.toolName}" truncated from ${formatSize(totalBytes)}, ${lines} lines to stay within context budget.]`;

  const previewText =
    head.content && tail.content && head.content !== tail.content
      ? `${head.content}\n\n... [middle omitted — ${locationHint}] ...\n\n${tail.content}\n\n${locationHint}`
      : `${truncateUtf8BytesSafe(joinedText, maxBytes - 512).text}\n\n${locationHint}`;

  return {
    content: [{ type: "text", text: previewText }, ...images],
    spilledPath,
    totalBytes,
  };
}

export interface ZeroLlmPrunePatch {
  targetEventId: string;
  replacement: { content: string };
  reason: string;
}

function estimateEventTokens(
  ev: ThreadEvent,
  edits: Readonly<Record<string, { content: string } | null>>,
): number {
  const edit = edits[ev.id];
  if (edit === null) return 0;
  if (edit) return Math.ceil(edit.content.length / 4);

  switch (ev.type) {
    case "item.user":
      return (
        Math.ceil(ev.text.length / 4) +
        (ev.images?.length ?? 0) * 1600
      );
    case "item.assistant": {
      let chars = 0;
      for (const block of ev.message.content) {
        if (block.type === "text") chars += block.text.length;
        else if (block.type === "thinking") chars += block.thinking.length;
        else if (block.type === "toolCall") chars += JSON.stringify(block.arguments).length + 40;
      }
      return Math.ceil(chars / 4);
    }
    case "item.tool_result": {
      let chars = 0;
      let imgs = 0;
      for (const block of ev.message.content) {
        if (block.type === "text") chars += block.text.length;
        else if (block.type === "image") imgs += 1;
      }
      return Math.ceil(chars / 4) + imgs * 1600;
    }
    case "item.custom_message":
      return Math.ceil(ev.content.length / 4);
    case "context.compacted":
      return Math.ceil(ev.summary.length / 4);
    default:
      return 0;
  }
}

/**
 * Zero-LLM pre-compaction pruner: when wire token volume crosses threshold,
 * generates non-destructive `context.edited` patches stripping oldest inline
 * tool images first, then UTF-8-safe truncating oldest oversized tool outputs,
 * while strictly leaving `QuietTimeline` and the recent 2 user/assistant turns untouched.
 */
export function planZeroLlmToolResultPrunes(
  state: ThreadState,
  opts: {
    contextWindow: number;
    thresholdRatio?: number;
    targetBytesPerToolResult?: number;
  },
): ZeroLlmPrunePatch[] {
  const thresholdTokens = Math.floor(
    Math.max(4096, opts.contextWindow) *
      (opts.thresholdRatio ?? PRUNER_THRESHOLD_RATIO),
  );
  const maxResultBytes =
    opts.targetBytesPerToolResult ?? PRUNER_MAX_TOOL_RESULT_BYTES;

  let estimatedTokens = 0;
  for (const ev of state.wireEvents) {
    estimatedTokens += estimateEventTokens(ev, state.editsByTargetId);
  }
  if (estimatedTokens <= thresholdTokens) return [];

  // Protect the most recent 2 user turns (and any open trailing tool round)
  let protectedStartIdx = state.wireEvents.length;
  let userTurnsSeen = 0;
  for (let i = state.wireEvents.length - 1; i >= 0; i -= 1) {
    const ev = state.wireEvents[i]!;
    if (ev.type === "item.user" && state.editsByTargetId[ev.id] !== null) {
      userTurnsSeen += 1;
      protectedStartIdx = i;
      if (userTurnsSeen >= 2) break;
    }
  }
  // Never prune past the last assistant message either
  for (let i = state.wireEvents.length - 1; i >= 0; i -= 1) {
    if (state.wireEvents[i]!.type === "item.assistant") {
      protectedStartIdx = Math.min(protectedStartIdx, i);
      break;
    }
  }

  const patches: ZeroLlmPrunePatch[] = [];
  const editedIds = new Set(Object.keys(state.editsByTargetId));

  // Pass 1: Strip oldest historical ImageContent from tool results first
  for (let i = 0; i < protectedStartIdx && estimatedTokens > thresholdTokens; i += 1) {
    const ev = state.wireEvents[i]!;
    if (ev.type !== "item.tool_result" || editedIds.has(ev.id)) continue;
    const images = ev.message.content.filter((b) => b.type === "image");
    if (images.length === 0) continue;

    const textOnly = ev.message.content
      .filter((b): b is TextContent => b.type === "text")
      .map((b) => b.text)
      .join("\n")
      .trim();
    const note = `[Pruned ${images.length} historical image output(s) from tool "${ev.message.toolName}" to conserve context window]`;
    const nextContent = textOnly ? `${textOnly}\n${note}` : note;

    patches.push({
      targetEventId: ev.id,
      replacement: { content: nextContent },
      reason: "zero_llm_prune_image",
    });
    editedIds.add(ev.id);
    estimatedTokens -= images.length * 1600;
  }

  // Pass 2: Truncate oldest oversized text tool results
  for (let i = 0; i < protectedStartIdx && estimatedTokens > thresholdTokens; i += 1) {
    const ev = state.wireEvents[i]!;
    if (ev.type !== "item.tool_result" || editedIds.has(ev.id)) continue;
    const textOnly = ev.message.content
      .filter((b): b is TextContent => b.type === "text")
      .map((b) => b.text)
      .join("\n");
    const totalBytes = utf8ByteLength(textOnly);
    if (totalBytes <= maxResultBytes) continue;

    const headBudget = Math.max(512, maxResultBytes - 160);
    const sliced = truncateUtf8BytesSafe(textOnly, headBudget);
    const notice = `\n\n[Pruned older output from "${ev.message.toolName}" (${formatSize(totalBytes)} -> ${formatSize(sliced.outputBytes)})]`;
    const replacement = `${sliced.text}${notice}`;

    patches.push({
      targetEventId: ev.id,
      replacement: { content: replacement },
      reason: "zero_llm_prune_text",
    });
    editedIds.add(ev.id);
    estimatedTokens -= Math.max(
      0,
      Math.ceil((textOnly.length - replacement.length) / 4),
    );
  }

  return patches;
}
