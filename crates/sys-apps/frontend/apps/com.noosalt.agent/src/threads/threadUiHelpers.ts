import type { ThreadShell, TimelineItem } from "../domain/types.ts";

export type AgentLayoutTier = "drawer" | "medium-wide" | "wide";

export function resolveAgentLayoutTier(widthPx: number): AgentLayoutTier {
  if (widthPx >= 1120) return "wide";
  if (widthPx >= 720) return "medium-wide";
  return "drawer";
}

export function formatRelativeTime(ts: number, isZh: boolean, now = Date.now()): string {
  if (!ts || !Number.isFinite(ts)) return isZh ? "刚刚" : "Just now";
  const diffSec = Math.max(0, Math.floor((now - ts) / 1000));
  if (diffSec < 45) return isZh ? "刚刚" : "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return isZh ? `${diffMin}分钟前` : `${diffMin}m`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return isZh ? `${diffHour}小时前` : `${diffHour}h`;
  const diffDay = Math.floor(diffHour / 24);
  if (diffDay < 7) return isZh ? `${diffDay}天前` : `${diffDay}d`;
  const d = new Date(ts);
  const mon = d.getMonth() + 1;
  const day = d.getDate();
  if (isZh) return `${mon}月${day}日`;
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${months[d.getMonth()] ?? ""} ${day}`;
}

export interface ThreadTreeNode<T extends ThreadShell = ThreadShell> {
  session: T;
  children: ThreadTreeNode<T>[];
  depth: number;
  hasRunningDescendant: boolean;
}

export function buildThreadTree<T extends ThreadShell>(
  items: ReadonlyArray<T>,
  opts: {
    showSubagents: boolean;
    archived: boolean;
    hasActiveQuery: boolean;
    runningThreadIds?: ReadonlySet<string>;
  },
): {
  pinned: ThreadTreeNode<T>[];
  roots: ThreadTreeNode<T>[];
} {
  const byId = new Map<string, T>();
  for (const s of items) {
    byId.set(s.id, s);
  }

  const visible = items.filter((s) => {
    if (s.archived !== opts.archived) return false;
    if (!opts.showSubagents && s.origin.kind === "subagent") return false;
    return true;
  });

  if (opts.hasActiveQuery) {
    const flatNodes: ThreadTreeNode<T>[] = visible.map((session) => ({
      session,
      children: [],
      depth: 0,
      hasRunningDescendant:
        session.status === "running" ||
        session.status === "waiting" ||
        Boolean(opts.runningThreadIds?.has(session.id)),
    }));
    return { pinned: [], roots: flatNodes };
  }

  const visibleSet = new Set(visible.map((v) => v.id));
  const childrenByParent = new Map<string, T[]>();
  const topLevel: T[] = [];

  for (const s of visible) {
    const pid = s.origin.parentThreadId;
    if (
      pid &&
      visibleSet.has(pid) &&
      (s.origin.kind === "subagent" ||
        s.origin.kind === "fork" ||
        s.origin.kind === "side_chat")
    ) {
      const list = childrenByParent.get(pid);
      if (list) list.push(s);
      else childrenByParent.set(pid, [s]);
    } else {
      topLevel.push(s);
    }
  }

  const buildNode = (session: T, depth: number, visited: Set<string>): ThreadTreeNode<T> => {
    const rawChildren = visited.has(session.id) ? [] : (childrenByParent.get(session.id) ?? []);
    visited.add(session.id);
    rawChildren.sort((a, b) => b.updatedAt - a.updatedAt);
    const children = rawChildren.map((child) => buildNode(child, depth + 1, visited));
    const selfActive =
      session.status === "running" ||
      session.status === "waiting" ||
      Boolean(opts.runningThreadIds?.has(session.id));
    const hasRunningDescendant = selfActive || children.some((c) => c.hasRunningDescendant);
    return { session, children, depth, hasRunningDescendant };
  };

  topLevel.sort((a, b) => b.updatedAt - a.updatedAt);

  const pinned: ThreadTreeNode<T>[] = [];
  const roots: ThreadTreeNode<T>[] = [];
  const visited = new Set<string>();
  for (const s of topLevel) {
    const node = buildNode(s, 0, visited);
    if (s.pinned && !opts.archived) pinned.push(node);
    else roots.push(node);
  }

  return { pinned, roots };
}

export function findFeedBlockIndexByEntryUuid<
  T extends { key: string; entryUuid?: string },
>(blocks: ReadonlyArray<T>, targetId: string): number {
  const clean = targetId.trim();
  if (!clean) return -1;
  return blocks.findIndex(
    (b) => b.entryUuid === clean || b.key === clean || b.key === `u_${clean}`,
  );
}

export function findTimelineItemIndexById(
  timeline: ReadonlyArray<TimelineItem>,
  targetId: string,
): number {
  return timeline.findIndex((item) => item.id === targetId);
}
