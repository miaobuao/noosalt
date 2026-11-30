import type { AgentMessage, StreamFn } from "@earendil-works/pi-agent-core";
import {
  contentText,
  normalizeContext,
  retryAssistantCall,
  type Api,
  type AssistantMessage,
  type Model,
  type Usage,
} from "@earendil-works/pi-ai";
import { toToolDeclaration } from "@earendil-works/pi-ai/utils/transcript";
import type {
  CompactionDetails,
  ContextBaselineSnapshot,
  ThreadEvent,
  ThreadState,
} from "../domain/types.ts";
import { sliceHead } from "../utils/truncate.ts";

export interface CompactionSettings {
  enabled: boolean;
  reserveTokens: number;
  keepRecentTokens: number;
}

export const DEFAULT_COMPACTION_SETTINGS: CompactionSettings = {
  enabled: true,
  reserveTokens: 16_384,
  keepRecentTokens: 20_000,
};

export function resolveCompactionSettings(
  contextWindow: number,
  enabled = true,
): CompactionSettings {
  if (contextWindow <= 0) {
    return { ...DEFAULT_COMPACTION_SETTINGS, enabled };
  }
  const reserveTokens = Math.min(
    DEFAULT_COMPACTION_SETTINGS.reserveTokens,
    Math.max(2048, Math.floor(contextWindow * 0.18)),
  );
  const keepRecentTokens = Math.min(
    DEFAULT_COMPACTION_SETTINGS.keepRecentTokens,
    Math.max(2048, Math.floor(contextWindow * 0.25)),
  );
  return { enabled, reserveTokens, keepRecentTokens };
}

export function calculateContextTokens(usage: Usage): number {
  return (
    usage.totalTokens ||
    usage.input + usage.output + usage.cacheRead + usage.cacheWrite
  );
}

export function estimateTokens(message: AgentMessage): number {
  let chars = 0;
  if (message.role === "system") {
    const content = message.content;
    chars += typeof content === "string" ? content.length : contentText(content).length;
    if (message.toolsAdded) chars += JSON.stringify(message.toolsAdded).length;
    return Math.ceil(chars / 4);
  }
  if (message.role === "user" || message.role === "toolResult") {
    const content = message.content;
    if (typeof content === "string") {
      chars += content.length;
    } else if (Array.isArray(content)) {
      for (const b of content) {
        if (b.type === "text" && b.text) chars += b.text.length;
        else if (b.type === "image") chars += 4800;
      }
    }
    return Math.ceil(chars / 4);
  }
  if (message.role === "assistant") {
    for (const block of message.content) {
      if (block.type === "text") chars += block.text.length;
      else if (block.type === "thinking") chars += block.thinking.length;
      else if (block.type === "toolCall") {
        chars += block.name.length + JSON.stringify(block.arguments ?? {}).length;
      }
    }
    return Math.ceil(chars / 4);
  }
  return 0;
}

export interface ContextTokenEstimate {
  tokens: number;
  usageTokens: number;
  trailingTokens: number;
  lastUsageIndex: number | null;
}

export function estimateContextTokens(
  messages: ReadonlyArray<AgentMessage>,
): ContextTokenEstimate {
  let lastUsageIdx: number | null = null;
  let lastUsage: Usage | null = null;
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const m = messages[i];
    if (
      m &&
      m.role === "assistant" &&
      m.stopReason !== "error" &&
      m.stopReason !== "aborted" &&
      m.usage &&
      calculateContextTokens(m.usage) > 0
    ) {
      lastUsageIdx = i;
      lastUsage = m.usage;
      break;
    }
  }

  if (lastUsageIdx === null || !lastUsage) {
    let estimated = 0;
    for (const m of messages) estimated += estimateTokens(m);
    return {
      tokens: estimated,
      usageTokens: 0,
      trailingTokens: estimated,
      lastUsageIndex: null,
    };
  }

  const usageTokens = calculateContextTokens(lastUsage);
  let trailingTokens = 0;
  for (let i = lastUsageIdx + 1; i < messages.length; i += 1) {
    trailingTokens += estimateTokens(messages[i]!);
  }
  return {
    tokens: usageTokens + trailingTokens,
    usageTokens,
    trailingTokens,
    lastUsageIndex: lastUsageIdx,
  };
}

export function shouldCompact(
  contextTokens: number,
  contextWindow: number,
  settings: CompactionSettings,
): boolean {
  if (!settings.enabled || contextWindow <= 0) return false;
  return contextTokens > contextWindow - settings.reserveTokens;
}

export function extractFileOpsFromEvents(
  events: ReadonlyArray<ThreadEvent>,
  state: Pick<ThreadState, "latestCompaction" | "activePlan">,
): CompactionDetails {
  const read = new Set<string>(state.latestCompaction?.details?.readFiles ?? []);
  const modified = new Set<string>(
    state.latestCompaction?.details?.modifiedFiles ?? [],
  );

  for (const ev of events) {
    if (ev.type !== "item.assistant") continue;
    for (const block of ev.message.content) {
      if (block.type !== "toolCall") continue;
      const args = (block.arguments ?? {}) as Record<string, unknown>;
      const filePath = typeof args.path === "string" ? args.path : "";
      if (!filePath) continue;
      if (block.name === "read") {
        read.add(filePath);
      } else if (block.name === "write" || block.name === "edit") {
        modified.add(filePath);
      }
    }
  }

  const activePlanPath =
    state.activePlan?.path ?? state.latestCompaction?.details?.activePlanPath;

  return {
    readFiles: [...read].filter((f) => !modified.has(f)).sort(),
    modifiedFiles: [...modified].sort(),
    ...(activePlanPath ? { activePlanPath } : {}),
  };
}

export function formatFileOperations(
  readFiles: string[],
  modifiedFiles: string[],
  activePlanPath?: string,
): string {
  const sections: string[] = [];
  if (readFiles.length > 0) {
    sections.push(`<read-files>\n${readFiles.join("\n")}\n</read-files>`);
  }
  if (modifiedFiles.length > 0) {
    sections.push(`<modified-files>\n${modifiedFiles.join("\n")}\n</modified-files>`);
  }
  if (activePlanPath) {
    sections.push(`<active-plan-path>\n${activePlanPath}\n</active-plan-path>`);
  }
  return sections.length > 0 ? `\n\n${sections.join("\n\n")}` : "";
}

const TOOL_RESULT_SUMMARY_MAX_CHARS = 2000;

function estimateWireEventTokens(
  ev: ThreadEvent,
  edits: Readonly<Record<string, { content: string } | null>>,
): number {
  const edit = edits[ev.id];
  if (edit === null) return 0;
  if (edit) return Math.ceil(edit.content.length / 4);
  if (ev.type === "item.user") return Math.ceil(ev.text.length / 4) + (ev.images?.length ?? 0) * 1600;
  if (ev.type === "item.assistant") return estimateTokens(ev.message);
  if (ev.type === "item.tool_result") return estimateTokens(ev.message);
  if (ev.type === "item.custom_message") return Math.ceil(ev.content.length / 4);
  if (ev.type === "context.compacted") return Math.ceil(ev.summary.length / 4);
  return 0;
}

export function serializeEventsForSummary(
  events: ReadonlyArray<ThreadEvent>,
  edits: Readonly<Record<string, { content: string } | null>> = {},
): string {
  const parts: string[] = [];
  for (const ev of events) {
    const edit = edits[ev.id];
    if (edit === null) continue;
    if (ev.type === "item.user") {
      const text = edit ? edit.content : ev.text;
      if (text) parts.push(`[User]: ${text}`);
    } else if (ev.type === "item.custom_message") {
      const text = edit ? edit.content : ev.content;
      if (text) parts.push(`[Custom (${ev.customType})]: ${text}`);
    } else if (ev.type === "item.assistant") {
      const text = edit ? edit.content : contentText(ev.message.content, "");
      if (text) parts.push(`[Assistant]: ${text}`);
      const calls: string[] = [];
      for (const block of ev.message.content) {
        if (block.type === "toolCall") {
          const args = (block.arguments ?? {}) as Record<string, unknown>;
          const argsStr = Object.entries(args)
            .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
            .join(", ");
          calls.push(`${block.name}(${argsStr})`);
        }
      }
      if (calls.length > 0) {
        parts.push(`[Assistant tool calls]: ${calls.join("; ")}`);
      }
    } else if (ev.type === "item.tool_result") {
      const text = edit ? edit.content : contentText(ev.message.content, "");
      if (text) {
        const clipped =
          text.length <= TOOL_RESULT_SUMMARY_MAX_CHARS
            ? text
            : `${sliceHead(text, TOOL_RESULT_SUMMARY_MAX_CHARS)}\n\n[... ${text.length - TOOL_RESULT_SUMMARY_MAX_CHARS} more characters truncated]`;
        parts.push(`[Tool result (${ev.message.toolName})]: ${clipped}`);
      }
    }
  }
  return parts.join("\n\n");
}

export const SUMMARIZATION_SYSTEM_PROMPT = `You are a context summarization assistant. Your task is to read a conversation between a user and an AI coding assistant, then produce a structured context checkpoint summary following the exact format specified.

Do NOT continue the conversation. Do NOT respond to any questions in the conversation. ONLY output the structured summary.`;

const SUMMARIZATION_PROMPT = `The messages above are a conversation to summarize. Create a structured context checkpoint summary that another LLM will use to continue the work seamlessly.

Use this exact format:

## Goal
[What goal(s) the user is trying to accomplish]

## Constraints & Preferences
- [Requirements, constraints, or preferences mentioned by the user]

## Progress
### Done
- [x] [Completed tasks/changes]

### In Progress
- [ ] [Current work]

## Key Decisions
- **[Decision]**: [Brief rationale]

## Next Steps
1. [Ordered list of what should happen next]

## Critical Context
- [File paths, symbol names, active plan path, error messages needed to continue]`;

const UPDATE_SUMMARIZATION_PROMPT = `The messages above are NEW messages after an earlier checkpoint summary in <previous-summary>. Merge new progress, decisions, and context into an updated checkpoint summary in the same structure. Preserve exact /open/... file paths, active plan paths, function names, and error messages.

${SUMMARIZATION_PROMPT}`;

export interface CompactionPreparation {
  eventsToSummarize: ThreadEvent[];
  firstKeptEventId: string;
  previousSummary?: string;
  tokensBefore: number;
  baselineSnapshot: ContextBaselineSnapshot;
  fileDetails: CompactionDetails;
}

/**
 * Ensures the compaction cut index never severs an `item.tool_result` from its
 * corresponding `item.assistant` `toolCall` batch (or vice-versa).
 * Walks backward first to include the originating `item.assistant`; if that would
 * leave nothing before the cut, returns null (unsafe to compact).
 */
export function ensureBalancedCompactionCut(
  wireEvents: ReadonlyArray<ThreadEvent>,
  rawCutIdx: number,
): number | null {
  const minCut = wireEvents[0]?.type === "context.compacted" ? 1 : 0;
  let cutIdx = Math.max(minCut, Math.min(rawCutIdx, wireEvents.length - 1));

  // Build toolCallId -> assistant index lookup
  const assistantIndexByCallId = new Map<string, number>();
  for (let i = 0; i < wireEvents.length; i += 1) {
    const ev = wireEvents[i]!;
    if (ev.type === "item.assistant") {
      for (const b of ev.message.content) {
        if (b.type === "toolCall") {
          assistantIndexByCallId.set(b.id, i);
        }
      }
    }
  }

  // Pull cutIdx back whenever any kept item.tool_result's parent item.assistant is < cutIdx
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = cutIdx; i < wireEvents.length; i += 1) {
      const ev = wireEvents[i]!;
      if (ev.type === "item.tool_result") {
        const parentIdx = assistantIndexByCallId.get(ev.message.toolCallId);
        if (parentIdx !== undefined && parentIdx < cutIdx) {
          cutIdx = parentIdx;
          changed = true;
          break;
        }
      }
    }
  }

  // Never land on a bare tool_result; step back to its assistant if needed
  while (cutIdx > minCut && wireEvents[cutIdx]?.type === "item.tool_result") {
    cutIdx -= 1;
  }

  // Must leave at least one conversation item before cutIdx
  const hasContentBefore = wireEvents
    .slice(minCut, cutIdx)
    .some(
      (e) =>
        e.type === "item.user" ||
        e.type === "item.assistant" ||
        e.type === "item.tool_result" ||
        e.type === "item.custom_message",
    );
  if (!hasContentBefore) {
    // Try advancing forward to the next clean user turn boundary so later turns stay kept cleanly
    for (let j = cutIdx + 1; j < wireEvents.length; j += 1) {
      if (wireEvents[j]!.type === "item.user") {
        return j;
      }
    }
    return null;
  }

  return cutIdx;
}

export function prepareCompaction(
  state: ThreadState,
  settings: CompactionSettings,
  currentTokensBefore?: number,
  fallbackSystemPrompt = "",
): CompactionPreparation | null {
  const wireEvents = state.wireEvents;
  const startOffset = wireEvents[0]?.type === "context.compacted" ? 1 : 0;
  if (wireEvents.length - startOffset < 2) return null;

  const candidateIndices: number[] = [];
  for (let i = startOffset; i < wireEvents.length; i += 1) {
    const ev = wireEvents[i]!;
    if (state.editsByTargetId[ev.id] === null) continue;
    if (ev.type === "item.user" || ev.type === "item.assistant") {
      candidateIndices.push(i);
    }
  }
  if (candidateIndices.length < 2) return null;

  let accumulated = 0;
  let rawCutIdx = candidateIndices[0]!;
  for (let i = wireEvents.length - 1; i >= startOffset; i -= 1) {
    accumulated += estimateWireEventTokens(wireEvents[i]!, state.editsByTargetId);
    if (accumulated >= settings.keepRecentTokens) {
      rawCutIdx =
        candidateIndices.find((c) => c >= i) ??
        candidateIndices[candidateIndices.length - 1]!;
      break;
    }
  }

  if (rawCutIdx <= startOffset) {
    const userCuts = candidateIndices.filter(
      (idx) => idx > startOffset && wireEvents[idx]!.type === "item.user",
    );
    rawCutIdx =
      userCuts.length > 0
        ? userCuts[Math.floor(userCuts.length / 2)]!
        : candidateIndices[Math.max(1, Math.floor(candidateIndices.length / 2))]!;
  }

  const balancedCut = ensureBalancedCompactionCut(wireEvents, rawCutIdx);
  if (balancedCut === null || balancedCut >= wireEvents.length) return null;

  const eventsToSummarize = wireEvents.slice(startOffset, balancedCut);
  const firstKeptEventId = wireEvents[balancedCut]!.id;
  const tokensBefore =
    currentTokensBefore ??
    wireEvents
      .slice(startOffset)
      .reduce(
        (sum, ev) => sum + estimateWireEventTokens(ev, state.editsByTargetId),
        0,
      );

  const fileDetails = extractFileOpsFromEvents(eventsToSummarize, state);
  const baselineSnapshot: ContextBaselineSnapshot = {
    systemPrompt: state.baseline?.systemPrompt ?? fallbackSystemPrompt,
    sections: { ...state.instructionSections },
    tools: state.activeTools.map(toToolDeclaration),
  };

  return {
    eventsToSummarize,
    firstKeptEventId,
    previousSummary: state.latestCompaction?.summary,
    tokensBefore,
    baselineSnapshot,
    fileDetails,
  };
}

export interface CompactionOutput {
  summary: string;
  firstKeptEventId: string;
  tokensBefore: number;
  baselineSnapshot: ContextBaselineSnapshot;
  details: CompactionDetails;
  usage: Usage;
}

export type CompactionErrorCode =
  | "no_content"
  | "aborted"
  | "llm_failed"
  | "output_cap"
  | "empty_summary";

export class CompactionError extends Error {
  readonly code: CompactionErrorCode;

  constructor(code: CompactionErrorCode, message: string) {
    super(message);
    this.name = "CompactionError";
    this.code = code;
  }
}

export async function runCompaction(
  preparation: CompactionPreparation,
  model: Model<Api>,
  streamFn: StreamFn,
  options: { customInstructions?: string; signal?: AbortSignal } = {},
  edits: Readonly<Record<string, { content: string } | null>> = {},
): Promise<CompactionOutput> {
  const conversationText = serializeEventsForSummary(
    preparation.eventsToSummarize,
    edits,
  );
  if (!conversationText.trim()) {
    throw new CompactionError(
      "no_content",
      "No conversation content available to compact.",
    );
  }

  let promptText = `<conversation>\n${conversationText}\n</conversation>\n\n`;
  if (preparation.previousSummary) {
    promptText += `<previous-summary>\n${preparation.previousSummary}\n</previous-summary>\n\n`;
    promptText += UPDATE_SUMMARIZATION_PROMPT;
  } else {
    promptText += SUMMARIZATION_PROMPT;
  }
  if (options.customInstructions?.trim()) {
    promptText += `\n\nAdditional user focus instructions:\n${options.customInstructions.trim()}`;
  }

  const context = normalizeContext({
    systemPrompt: SUMMARIZATION_SYSTEM_PROMPT,
    messages: [
      { role: "user", content: [{ type: "text", text: promptText }], timestamp: Date.now() },
    ],
  });

  const produce = async (): Promise<AssistantMessage> => {
    const stream = await streamFn(model, context, {
      signal: options.signal,
      maxTokens: Math.min(4096, model.maxTokens || 4096),
      temperature: 0.2,
    });
    return await stream.result();
  };

  const response = await retryAssistantCall(
    produce,
    { enabled: true, maxRetries: 2, baseDelayMs: 1200 },
    options.signal,
  );

  if (response.stopReason === "aborted") {
    throw new CompactionError("aborted", "Compaction aborted");
  }
  if (response.stopReason === "error") {
    throw new CompactionError(
      "llm_failed",
      response.errorMessage || "Compaction LLM call failed",
    );
  }
  if (response.stopReason === "length") {
    throw new CompactionError(
      "output_cap",
      "Compaction failed: summary generation hit the output token cap.",
    );
  }

  const baseSummary = contentText(response.content, "").trim();
  if (!baseSummary) {
    throw new CompactionError(
      "empty_summary",
      "Compaction produced an empty summary.",
    );
  }

  const fileOpsBlock = formatFileOperations(
    preparation.fileDetails.readFiles,
    preparation.fileDetails.modifiedFiles,
    preparation.fileDetails.activePlanPath,
  );

  return {
    summary: `${baseSummary}${fileOpsBlock}`,
    firstKeptEventId: preparation.firstKeptEventId,
    tokensBefore: preparation.tokensBefore,
    baselineSnapshot: preparation.baselineSnapshot,
    details: preparation.fileDetails,
    usage: response.usage,
  };
}
