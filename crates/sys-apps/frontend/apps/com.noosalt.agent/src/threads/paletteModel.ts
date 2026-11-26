import type { ThreadSearchMatch, ThreadShell } from "../domain/types.ts";

export type PaletteActionId =
  | "new_chat"
  | "open_side_chat"
  | "toggle_plan"
  | "toggle_sidebar"
  | "compact_context"
  | "open_settings"
  | "cycle_thinking"
  | "toggle_auto_approve";

export interface PaletteActionItem {
  id: PaletteActionId;
  label: string;
  subtitle?: string;
  badge?: string;
  shortcut?: string;
  disabled?: boolean;
  keywords: string[];
}

export type PaletteItem =
  | { kind: "action"; itemId: string; action: PaletteActionItem }
  | {
      kind: "thread";
      itemId: string;
      threadId: string;
      thread: ThreadShell;
      isRunning: boolean;
      isRecent: boolean;
      isCurrent: boolean;
    }
  | {
      kind: "message";
      itemId: string;
      match: Extract<ThreadSearchMatch, { source: "message" }>;
      thread?: ThreadShell;
    };

export interface PaletteSection {
  key: "actions" | "recent" | "threads" | "messages";
  label: string;
  items: PaletteItem[];
}

export interface BuildPaletteSectionsInput {
  query: string;
  currentThreadId: string;
  threads: ReadonlyArray<ThreadShell>;
  runningThreadIds: ReadonlySet<string>;
  searchMatches: ReadonlyArray<ThreadSearchMatch>;
  actions: ReadonlyArray<PaletteActionItem>;
  includeSubagents: boolean;
  includeArchived: boolean;
  labels: {
    recent: string;
    actions: string;
    threads: string;
    messages: string;
  };
}

export function buildPaletteSections(input: BuildPaletteSectionsInput): PaletteSection[] {
  const raw = input.query.trim();
  const isCommandOnly = raw.startsWith(">");
  const cleanQuery = (isCommandOnly ? raw.slice(1) : raw).trim().toLowerCase();

  const matchingActions: PaletteItem[] = input.actions
    .filter(
      (a) =>
        !cleanQuery ||
        a.label.toLowerCase().includes(cleanQuery) ||
        (a.subtitle && a.subtitle.toLowerCase().includes(cleanQuery)) ||
        a.keywords.some((kw) => kw.toLowerCase().includes(cleanQuery)),
    )
    .map((action) => ({
      kind: "action" as const,
      itemId: `action:${action.id}`,
      action,
    }));

  if (isCommandOnly) {
    return matchingActions.length > 0
      ? [{ key: "actions", label: input.labels.actions, items: matchingActions }]
      : [];
  }

  const byId = new Map(input.threads.map((t) => [t.id, t]));
  const eligible = (t: ThreadShell | undefined): t is ThreadShell => {
    if (!t) return false;
    if (!input.includeArchived && t.archived) return false;
    if (!input.includeSubagents && t.origin.kind === "subagent") return false;
    return true;
  };

  if (!cleanQuery) {
    const sections: PaletteSection[] = [];
    if (matchingActions.length > 0) {
      sections.push({ key: "actions", label: input.labels.actions, items: matchingActions });
    }
    const recentAndAll = input.threads
      .filter(eligible)
      .slice()
      .sort((a, b) => b.updatedAt - a.updatedAt);

    const recentThreads = recentAndAll.slice(0, 4);
    if (recentThreads.length > 0) {
      sections.push({
        key: "recent",
        label: input.labels.recent,
        items: recentThreads.map((t) => ({
          kind: "thread" as const,
          itemId: `recent:${t.id}`,
          threadId: t.id,
          thread: t,
          isRunning: t.status === "running" || input.runningThreadIds.has(t.id),
          isRecent: true,
          isCurrent: t.id === input.currentThreadId,
        })),
      });
    }

    const restThreads = recentAndAll.slice(4, 16);
    if (restThreads.length > 0) {
      sections.push({
        key: "threads",
        label: input.labels.threads,
        items: restThreads.map((t) => ({
          kind: "thread" as const,
          itemId: `thread:${t.id}`,
          threadId: t.id,
          thread: t,
          isRunning: t.status === "running" || input.runningThreadIds.has(t.id),
          isRecent: false,
          isCurrent: t.id === input.currentThreadId,
        })),
      });
    }
    return sections;
  }

  const sections: PaletteSection[] = [];
  if (matchingActions.length > 0) {
    sections.push({ key: "actions", label: input.labels.actions, items: matchingActions });
  }

  const titleMatches = input.searchMatches.filter((m) => m.source === "title");
  const titleItems: PaletteItem[] = [];
  for (const m of titleMatches) {
    const t = byId.get(m.threadId);
    if (!eligible(t)) continue;
    titleItems.push({
      kind: "thread",
      itemId: `title:${t.id}`,
      threadId: t.id,
      thread: t,
      isRunning: t.status === "running" || input.runningThreadIds.has(t.id),
      isRecent: false,
      isCurrent: t.id === input.currentThreadId,
    });
  }
  if (titleItems.length > 0) {
    sections.push({ key: "threads", label: input.labels.threads, items: titleItems });
  }

  const msgMatches = input.searchMatches.filter(
    (m): m is Extract<ThreadSearchMatch, { source: "message" }> => m.source === "message",
  );
  const msgItems: PaletteItem[] = [];
  for (const m of msgMatches) {
    const t = byId.get(m.threadId);
    if (!eligible(t)) continue;
    msgItems.push({
      kind: "message",
      itemId: `msg:${m.threadId}:${m.eventId}`,
      match: m,
      thread: t,
    });
  }
  if (msgItems.length > 0) {
    sections.push({ key: "messages", label: input.labels.messages, items: msgItems });
  }

  return sections;
}
