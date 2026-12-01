import type { AgentMessage } from "@earendil-works/pi-agent-core";
import { obj } from "@earendil-works/pi-schema";
import type {
  AssistantMessage,
  ImageContent,
  SystemMessage,
  TextContent,
  Tool,
  ToolCall,
  ToolReference,
  ToolResultMessage,
  TranscriptContext,
  UserMessage,
} from "@earendil-works/pi-ai";
import { resolveTranscript, toToolDeclaration } from "@earendil-works/pi-ai/utils/transcript";
import { compareCodeUnits } from "@spacekernel/sdk";
import type {
  ThreadEvent,
  ThreadState,
  ToolRecoveryKind,
  WireModelCompat,
} from "../domain/types.ts";

/**
 * Placeholder tool injected on Anthropic and providers requiring non-empty tool lists
 * whenever a thread has `tool_use` history or requires tools while its active loadout is empty.
 */
export const ANTHROPIC_TOOL_UPDATE_PLACEHOLDER: Tool = {
  name: "__tool_loadout_placeholder",
  description:
    "Internal no-op placeholder when active tool loadout is empty on providers requiring non-empty tool arrays.",
  parameters: obj({}),
};

export interface DanglingToolCallInfo {
  assistantEventId: string;
  call: ToolCall;
  recoveryKind: ToolRecoveryKind;
}

export interface CompileWireOptions {
  systemPrompt: string;
  modelCompat: WireModelCompat;
}

export interface CompiledWireTranscript {
  messages: AgentMessage[];
  tools: Tool[];
  prefixDigestsByEventId: Record<string, string>;
  recoveredToolCalls: DanglingToolCallInfo[];
  strippedThinkingEventIds: string[];
  runtimeContextEmittedCount: number;
}

/**
 * Synchronous deterministic 64-bit hex digest over an ordered list of wire messages.
 * Used for Anthropic `thinkingSignature` prefix-integrity verification and KV prefix checks.
 */
export function computeWirePrefixDigest(messages: ReadonlyArray<AgentMessage>): string {
  const serialized = JSON.stringify(messages);
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < serialized.length; i += 1) {
    const code = serialized.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= code + (h1 & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return `pfx_${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

function stableFactsCanonical(facts: Readonly<Record<string, string>>): string {
  const entries = Object.entries(facts).sort(([a], [b]) => compareCodeUnits(a, b));
  return JSON.stringify(entries);
}

function formatRuntimeContextBlock(
  facts: Readonly<Record<string, string>>,
  version: number,
): string {
  const entries = Object.entries(facts).sort(([a], [b]) => compareCodeUnits(a, b));
  const attrs =
    version > 1
      ? `version="${version}" supersedes="v${version - 1}"`
      : `version="${version}"`;
  const body = entries
    .map(([key, content]) => `<fact key="${key}">\n${content}\n</fact>`)
    .join("\n\n");
  return `<runtime_context ${attrs}>\n${body}\n</runtime_context>`;
}

function resolveRecoveryKindForCall(
  state: Pick<ThreadState, "requests">,
  toolCallId: string,
): ToolRecoveryKind {
  const req = state.requests.find(
    (r) => r.kind === "approval" && r.payload.toolCallId === toolCallId,
  );
  if (req && (req.status === "pending" || req.status === "expired")) {
    return "TOOL_NOT_STARTED";
  }
  return "TOOL_OUTCOME_UNKNOWN";
}

function synthesizeRecoveryToolResult(
  call: ToolCall,
  recoveryKind: ToolRecoveryKind,
  timestamp: number,
): ToolResultMessage {
  const reason =
    recoveryKind === "TOOL_NOT_STARTED"
      ? `[Recovered interrupted tool call "${call.name}" (${call.id}): TOOL_NOT_STARTED — execution had not started because pending approval was interrupted on reload/abort.]`
      : `[Recovered interrupted tool call "${call.name}" (${call.id}): TOOL_OUTCOME_UNKNOWN — run was interrupted before tool completion; inspect current workspace/state before retrying.]`;
  return {
    role: "toolResult",
    toolCallId: call.id,
    toolName: call.name,
    content: [{ type: "text", text: reason }],
    isError: true,
    timestamp,
  };
}

/**
 * Inspects active `wireEvents` for any `item.assistant` `toolCall` lacking a matching
 * `item.tool_result` (unless omitted via `context.edited`).
 */
export function findDanglingToolCalls(state: ThreadState): DanglingToolCallInfo[] {
  const resolvedIds = new Set<string>();
  const pendingCalls: Array<{ assistantEventId: string; call: ToolCall }> = [];

  for (const ev of state.wireEvents) {
    if (state.editsByTargetId[ev.id] === null) continue;
    if (ev.type === "item.assistant") {
      for (const block of ev.message.content) {
        if (block.type === "toolCall") {
          pendingCalls.push({ assistantEventId: ev.id, call: block });
        }
      }
    } else if (ev.type === "item.tool_result") {
      resolvedIds.add(ev.message.toolCallId);
    }
  }

  return pendingCalls
    .filter((entry) => !resolvedIds.has(entry.call.id))
    .map((entry) => ({
      ...entry,
      recoveryKind: resolveRecoveryKindForCall(state, entry.call.id),
    }));
}

/**
 * Strips Anthropic signed / redacted thinking blocks from an `AssistantMessage`
 * when its historical prefix bytes changed after compaction or non-destructive edits.
 */
export function stripAssistantThinkingBlocks(message: AssistantMessage): AssistantMessage {
  const filtered = message.content.filter((part) => part.type !== "thinking");
  if (filtered.length === message.content.length) return message;
  return {
    ...message,
    content: filtered.length > 0 ? filtered : [{ type: "text", text: "" }],
  };
}

function appendOrCoalesceUserMessage(
  messages: AgentMessage[],
  nextUser: UserMessage,
): void {
  const prev = messages[messages.length - 1];
  if (prev && prev.role === "user") {
    const prevParts: Array<TextContent | ImageContent> =
      typeof prev.content === "string"
        ? [{ type: "text", text: prev.content }]
        : [...prev.content];
    const nextParts: Array<TextContent | ImageContent> =
      typeof nextUser.content === "string"
        ? [{ type: "text", text: nextUser.content }]
        : [...nextUser.content];
    messages[messages.length - 1] = {
      ...prev,
      content: [...prevParts, ...nextParts],
      timestamp: nextUser.timestamp,
    };
    return;
  }
  messages.push(nextUser);
}

function buildUserContent(
  text: string,
  images?: ImageContent[],
): Array<TextContent | ImageContent> {
  const parts: Array<TextContent | ImageContent> = [];
  if (text.length > 0) parts.push({ type: "text", text });
  if (images && images.length > 0) parts.push(...images);
  if (parts.length === 0) parts.push({ type: "text", text: "" });
  return parts;
}

function applyEditedContentToToolResult(
  msg: ToolResultMessage,
  editedText: string,
): ToolResultMessage {
  return {
    ...msg,
    content: [{ type: "text", text: editedText }],
  };
}

/**
 * KV-preserving + protocol-safe transcript compiler aligned with pi-ai:
 * 1. Pins `messages[0]` baseline `SystemMessage` (`systemPrompt`, `sections`, `tools`) from log history.
 * 2. Appends `instruction` section deltas & tool loadout patches in place as mid-convo `SystemMessage`s.
 * 3. Collapses mid-convo `SystemMessage`s into `messages[0]` via `pi-ai`'s `resolveTranscript` ONLY when
 *    `!modelCompat.supportsMidConvoSystemMessages`.
 * 4. Emits `runtime_fact` sections ONLY on change or post-compaction inside `<runtime_context>`.
 * 5. Recovers dangling `toolCall`s (`TOOL_NOT_STARTED` / `TOOL_OUTCOME_UNKNOWN`).
 * 6. Strips stale Anthropic `thinkingSignature` / `redacted` blocks on modified historical prefixes.
 * 7. Injects `ANTHROPIC_TOOL_UPDATE_PLACEHOLDER` when `requiresNonEmptyTools && tools.length === 0`.
 */
export function compileWireTranscript(
  state: ThreadState,
  options: CompileWireOptions,
): CompiledWireTranscript {
  const messages: AgentMessage[] = [];
  const prefixDigestsByEventId: Record<string, string> = {};
  const recoveredToolCalls: DanglingToolCallInfo[] = [];
  const strippedThinkingEventIds: string[] = [];

  const hasLoadoutPatches = state.wireEvents.some(
    (e) => e.type === "tools.loadout_patched",
  );
  const baseSystemPrompt = state.baseline?.systemPrompt ?? options.systemPrompt;
  const baselineSections = state.baseline?.sections ?? {};
  const baselineToolsRaw =
    state.baseline?.tools ?? (hasLoadoutPatches ? [] : state.activeTools);
  const normalizedBaselineTools = baselineToolsRaw.map(toToolDeclaration);

  // Compute final active tools for the request
  let resolvedTools =
    state.activeTools.length > 0
      ? state.activeTools.map(toToolDeclaration)
      : [...normalizedBaselineTools];

  if (options.modelCompat.requiresNonEmptyTools && resolvedTools.length === 0) {
    resolvedTools = [ANTHROPIC_TOOL_UPDATE_PLACEHOLDER];
  }

  const initialTools =
    options.modelCompat.requiresNonEmptyTools && normalizedBaselineTools.length === 0
      ? [ANTHROPIC_TOOL_UPDATE_PLACEHOLDER]
      : normalizedBaselineTools;

  const baselineTimestamp =
    state.compactions[state.compactions.length - 1]?.ts ?? state.createdAt ?? 0;

  const initialSystem: SystemMessage = {
    role: "system",
    content: baseSystemPrompt,
    ...(Object.keys(baselineSections).length > 0
      ? { sections: { ...baselineSections } }
      : {}),
    ...(initialTools.length > 0 ? { toolsAdded: initialTools } : {}),
    timestamp: baselineTimestamp,
  };
  messages.push(initialSystem);

  const wireEvents = state.wireEvents;
  const editsByTarget = state.editsByTargetId;

  // Detect indices affected by non-destructive `context.edited` or `context.compacted`
  // so `bindThinkingToPrefix` still catches stale signatures even when `prefixDigest` wasn't recorded.
  const eventIndexById = new Map<string, number>();
  for (let i = 0; i < wireEvents.length; i += 1) {
    eventIndexById.set(wireEvents[i]!.id, i);
  }
  let earliestEditedIdx = Number.POSITIVE_INFINITY;
  for (const targetId of Object.keys(editsByTarget)) {
    const idx = eventIndexById.get(targetId);
    if (idx !== undefined && idx < earliestEditedIdx) {
      earliestEditedIdx = idx;
    }
  }
  const hasCompactionAtStart = wireEvents[0]?.type === "context.compacted";
  const compactionTs = hasCompactionAtStart ? wireEvents[0]!.ts : 0;

  // Identify open trailing tool loop index if last events are assistant(toolCall) + toolResults
  let lastAssistantIdx = -1;
  for (let i = wireEvents.length - 1; i >= 0; i -= 1) {
    const ev = wireEvents[i]!;
    if (editsByTarget[ev.id] === null) continue;
    if (ev.type === "item.user" || ev.type === "item.custom_message") break;
    if (ev.type === "item.assistant") {
      lastAssistantIdx = i;
      break;
    }
  }
  const isTrailingOpenToolAssistant = (idx: number): boolean => {
    if (idx !== lastAssistantIdx) return false;
    const ev = wireEvents[idx];
    if (!ev || ev.type !== "item.assistant") return false;
    return ev.message.content.some((b) => b.type === "toolCall");
  };

  let currentRuntimeFacts: Record<string, string> = {};
  let lastEmittedRuntimeFactsJson: string | null = null;
  let needsRuntimeFacts = false;
  let runtimeContextVersion = 0;

  if (wireEvents.length === 0 && Object.keys(state.runtimeFactSections).length > 0) {
    currentRuntimeFacts = { ...state.runtimeFactSections };
  }

  let openAssistantCalls: Array<{ assistantEventId: string; call: ToolCall }> = [];
  const emittedAssistants: Array<{
    evId: string;
    savedPrefixDigest?: string;
    evTs: number;
    wireIdx: number;
  }> = [];
  const flushOpenToolCalls = (ts: number) => {
    for (const pending of openAssistantCalls) {
      const recoveryKind = resolveRecoveryKindForCall(state, pending.call.id);
      recoveredToolCalls.push({
        assistantEventId: pending.assistantEventId,
        call: pending.call,
        recoveryKind,
      });
      messages.push(synthesizeRecoveryToolResult(pending.call, recoveryKind, ts));
    }
    openAssistantCalls = [];
  };

  for (let i = 0; i < wireEvents.length; i += 1) {
    const ev: ThreadEvent = wireEvents[i]!;
    const edit = editsByTarget[ev.id];
    if (edit === null) continue;

    switch (ev.type) {
      case "context.compacted": {
        flushOpenToolCalls(ev.ts);
        needsRuntimeFacts =
          Object.keys(currentRuntimeFacts).length > 0 ||
          Object.keys(state.runtimeFactSections).length > 0;
        if (Object.keys(currentRuntimeFacts).length === 0) {
          currentRuntimeFacts = { ...state.runtimeFactSections };
        }
        appendOrCoalesceUserMessage(messages, {
          role: "user",
          content: [
            {
              type: "text",
              text: `<summary>\n${ev.summary}\n</summary>`,
            },
          ],
          timestamp: ev.ts,
        });
        break;
      }

      case "context.section_patched": {
        if (ev.layer === "runtime_fact") {
          const nextFacts = { ...currentRuntimeFacts };
          for (const [key, val] of Object.entries(ev.patches)) {
            if (val === null) delete nextFacts[key];
            else nextFacts[key] = val;
          }
          currentRuntimeFacts = nextFacts;
          if (stableFactsCanonical(currentRuntimeFacts) !== lastEmittedRuntimeFactsJson) {
            needsRuntimeFacts = true;
          }
        } else {
          const sysDelta: SystemMessage = {
            role: "system",
            content: "",
            sections: { ...ev.patches },
            timestamp: ev.ts,
          };
          messages.push(sysDelta);
        }
        break;
      }

      case "tools.loadout_patched": {
        const added = (ev.added ?? []).map(toToolDeclaration);
        const removed: ToolReference[] = (ev.removed ?? []).map((name) => ({ name }));
        if (added.length > 0 || removed.length > 0) {
          const sysToolDelta: SystemMessage = {
            role: "system",
            content: "",
            ...(added.length > 0 ? { toolsAdded: added } : {}),
            ...(removed.length > 0 ? { toolsRemoved: removed } : {}),
            timestamp: ev.ts,
          };
          messages.push(sysToolDelta);
        }
        break;
      }

      case "item.user": {
        flushOpenToolCalls(ev.ts);
        let text = edit ? edit.content : ev.text;
        if (
          !edit &&
          ev.source === "skill" &&
          ev.meta &&
          typeof ev.meta.skillBody === "string"
        ) {
          const skillName =
            typeof ev.meta.skillName === "string" ? ev.meta.skillName : "skill";
          const skillPath =
            typeof ev.meta.skillPath === "string" ? ev.meta.skillPath : "";
          text = `<skill name="${skillName}" path="${skillPath}">\n${ev.meta.skillBody}\n</skill>\n\n${text}`;
        }
        if (!edit && ev.meta) {
          const notes: string[] = [];
          if (ev.images?.length && Array.isArray(ev.meta.imageDimensionNotes)) {
            for (const note of ev.meta.imageDimensionNotes) {
              if (typeof note === "string" && note.trim()) notes.push(note);
            }
          }
          if (Array.isArray(ev.meta.imageOmitNotes)) {
            for (const note of ev.meta.imageOmitNotes) {
              if (typeof note === "string" && note.trim()) notes.push(note);
            }
          }
          if (notes.length > 0) {
            const joined = notes.join("\n");
            text = text ? `${text}\n\n${joined}` : joined;
          }
        }
        const factsToCheck = currentRuntimeFacts;
        const factsCanonical = stableFactsCanonical(factsToCheck);
        if (
          Object.keys(factsToCheck).length > 0 &&
          (needsRuntimeFacts || factsCanonical !== lastEmittedRuntimeFactsJson)
        ) {
          runtimeContextVersion += 1;
          const block = formatRuntimeContextBlock(factsToCheck, runtimeContextVersion);
          text = text ? `${block}\n\n${text}` : block;
          lastEmittedRuntimeFactsJson = factsCanonical;
          needsRuntimeFacts = false;
        }
        appendOrCoalesceUserMessage(messages, {
          role: "user",
          content: buildUserContent(text, edit ? undefined : ev.images),
          timestamp: ev.ts,
        });
        break;
      }

      case "item.custom_message": {
        flushOpenToolCalls(ev.ts);
        const text = edit ? edit.content : ev.content;
        appendOrCoalesceUserMessage(messages, {
          role: "user",
          content: [{ type: "text", text }],
          timestamp: ev.ts,
        });
        break;
      }

      case "item.assistant": {
        flushOpenToolCalls(ev.ts);
        const prefixDigest = computeWirePrefixDigest(messages);
        prefixDigestsByEventId[ev.id] = prefixDigest;

        let assistantMsg = ev.message;
        const hasThinking = assistantMsg.content.some((p) => p.type === "thinking");
        if (hasThinking) {
          const digestChanged = Boolean(ev.prefixDigest && ev.prefixDigest !== prefixDigest);
          const structurallyShifted =
            i > earliestEditedIdx ||
            (hasCompactionAtStart && i > 0 && !ev.prefixDigest && ev.ts < compactionTs);
          const prefixChanged = digestChanged || structurallyShifted;

          if (prefixChanged && !isTrailingOpenToolAssistant(i)) {
            assistantMsg = stripAssistantThinkingBlocks(assistantMsg);
            strippedThinkingEventIds.push(ev.id);
          }
        }

        messages.push(assistantMsg);
        emittedAssistants.push({
          evId: ev.id,
          savedPrefixDigest: ev.prefixDigest,
          evTs: ev.ts,
          wireIdx: i,
        });
        const toolCalls = assistantMsg.content.filter(
          (b): b is ToolCall => b.type === "toolCall",
        );
        if (toolCalls.length > 0) {
          openAssistantCalls = toolCalls.map((call) => ({
            assistantEventId: ev.id,
            call,
          }));
        }
        break;
      }

      case "item.tool_result": {
        const msg = edit
          ? applyEditedContentToToolResult(ev.message, edit.content)
          : ev.message;
        openAssistantCalls = openAssistantCalls.filter(
          (pending) => pending.call.id !== msg.toolCallId,
        );
        messages.push(msg);
        break;
      }
    }
  }

  // Close any dangling toolCalls left at the tail of the log
  flushOpenToolCalls(state.updatedAt || Date.now());

  // Check if runtime_fact changed mid-tool-loop (e.g. next-step plan -> default commit after last item.user)
  const finalFacts =
    Object.keys(currentRuntimeFacts).length > 0
      ? currentRuntimeFacts
      : state.runtimeFactSections;
  const finalFactsCanonical = stableFactsCanonical(finalFacts);
  if (
    Object.keys(finalFacts).length > 0 &&
    (needsRuntimeFacts || finalFactsCanonical !== lastEmittedRuntimeFactsJson)
  ) {
    // Only append trailing <runtime_context> when the compiled transcript already has non-system conversation turns
    const hasConversationMessage = messages.some((m) => m.role !== "system");
    if (hasConversationMessage) {
      runtimeContextVersion += 1;
      appendOrCoalesceUserMessage(messages, {
        role: "user",
        content: [
          {
            type: "text",
            text: formatRuntimeContextBlock(finalFacts, runtimeContextVersion),
          },
        ],
        timestamp: state.updatedAt || Date.now(),
      });
      lastEmittedRuntimeFactsJson = finalFactsCanonical;
    }
  }

  const hadMidConvoSystem = messages.slice(1).some((m) => m.role === "system");
  let finalMessages: AgentMessage[] = messages;
  if (!options.modelCompat.supportsMidConvoSystemMessages && hadMidConvoSystem) {
    finalMessages = resolveTranscript(
      { messages } as unknown as TranscriptContext,
      false,
    ).messages as AgentMessage[];

    // Recompute wire prefix digests against the collapsed transcript and strip stale thinking blocks if needed
    let assistantCursor = 0;
    for (let mIdx = 0; mIdx < finalMessages.length; mIdx += 1) {
      const msg = finalMessages[mIdx]!;
      if (msg.role !== "assistant") continue;
      const meta = emittedAssistants[assistantCursor++];
      if (!meta) continue;
      const digest = computeWirePrefixDigest(finalMessages.slice(0, mIdx));
      prefixDigestsByEventId[meta.evId] = digest;
      const hasThinking = msg.content.some((p) => p.type === "thinking");
      if (hasThinking) {
        const digestChanged = Boolean(meta.savedPrefixDigest && meta.savedPrefixDigest !== digest);
        const structurallyShifted =
          meta.wireIdx > earliestEditedIdx ||
          (hasCompactionAtStart && meta.wireIdx > 0 && !meta.savedPrefixDigest && meta.evTs < compactionTs);
        if ((digestChanged || structurallyShifted) && !isTrailingOpenToolAssistant(meta.wireIdx)) {
          finalMessages[mIdx] = stripAssistantThinkingBlocks(msg);
          if (!strippedThinkingEventIds.includes(meta.evId)) {
            strippedThinkingEventIds.push(meta.evId);
          }
        }
      }
    }
  }

  // Ensure leading system message's declared tools stay synchronized when empty loadout needs placeholder
  const headSystem = finalMessages[0];
  if (
    headSystem &&
    headSystem.role === "system" &&
    options.modelCompat.requiresNonEmptyTools &&
    resolvedTools.length === 1 &&
    resolvedTools[0]?.name === ANTHROPIC_TOOL_UPDATE_PLACEHOLDER.name &&
    (!headSystem.toolsAdded || headSystem.toolsAdded.length === 0)
  ) {
    finalMessages[0] = { ...headSystem, toolsAdded: resolvedTools };
  }

  return {
    messages: finalMessages,
    tools: resolvedTools,
    prefixDigestsByEventId,
    recoveredToolCalls,
    strippedThinkingEventIds,
    runtimeContextEmittedCount: runtimeContextVersion,
  };
}
