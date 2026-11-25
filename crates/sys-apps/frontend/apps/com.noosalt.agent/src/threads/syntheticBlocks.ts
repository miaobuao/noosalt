import type { TimelineItem, UserItemSource } from "../domain/types.ts";

export type PresentedUserItem =
  | { kind: "normal"; text: string }
  | {
      kind: "delegated_task";
      runtimeMode: string;
      taskId?: string;
      parentThreadId?: string;
      text: string;
    }
  | {
      kind: "delegated_completed";
      taskId: string;
      childThreadId: string;
      title: string;
      runtimeMode: string;
      status: string;
      text: string;
    }
  | {
      kind: "merge_back";
      sourceThreadId: string;
      sourceTitle: string;
      text: string;
    }
  | {
      kind: "side_chat_seed";
      parentThreadId: string;
      parentTitle: string;
      text: string;
    }
  | {
      kind: "request_resume";
      requestId: string;
      requestKind: string;
      decision: string;
      text: string;
    }
  | {
      kind: "skill";
      skillName: string;
      skillPath: string;
      args: string;
    };

export type UserTimelineItem = Extract<TimelineItem, { kind: "user" }>;

/**
 * Cleanly maps structured v3 `item.user` `source` and `meta` fields into
 * typed UI presentation blocks without any XML parsing or regex heuristics.
 */
export function presentUserTimelineItem(item: UserTimelineItem): PresentedUserItem {
  const meta = item.meta ?? {};
  const source: UserItemSource = item.source;

  if (source === "delegation") {
    return {
      kind: "delegated_task",
      runtimeMode: typeof meta.runtimeMode === "string" ? meta.runtimeMode : "approval-required",
      taskId: typeof meta.taskId === "string" ? meta.taskId : undefined,
      parentThreadId:
        typeof meta.parentThreadId === "string" ? meta.parentThreadId : undefined,
      text: item.text,
    };
  }

  if (source === "wake") {
    return {
      kind: "delegated_completed",
      taskId: typeof meta.taskId === "string" ? meta.taskId : "",
      childThreadId: typeof meta.childThreadId === "string" ? meta.childThreadId : "",
      title: typeof meta.title === "string" ? meta.title : "Delegated task",
      runtimeMode: typeof meta.runtimeMode === "string" ? meta.runtimeMode : "approval-required",
      status: typeof meta.status === "string" ? meta.status : "completed",
      text: item.text,
    };
  }

  if (source === "merge_back") {
    return {
      kind: "merge_back",
      sourceThreadId:
        typeof meta.sourceThreadId === "string" ? meta.sourceThreadId : "",
      sourceTitle: typeof meta.sourceTitle === "string" ? meta.sourceTitle : "",
      text: item.text,
    };
  }

  if (source === "side_chat_seed") {
    return {
      kind: "side_chat_seed",
      parentThreadId:
        typeof meta.parentThreadId === "string" ? meta.parentThreadId : "",
      parentTitle: typeof meta.parentTitle === "string" ? meta.parentTitle : "",
      text: item.text,
    };
  }

  if (source === "request_resume") {
    const res =
      meta.resolution && typeof meta.resolution === "object"
        ? (meta.resolution as Record<string, unknown>)
        : {};
    return {
      kind: "request_resume",
      requestId: typeof meta.requestId === "string" ? meta.requestId : "",
      requestKind: typeof meta.kind === "string" ? meta.kind : "",
      decision: typeof res.decision === "string" ? res.decision : "",
      text: item.text,
    };
  }

  if (source === "skill") {
    return {
      kind: "skill",
      skillName: typeof meta.skillName === "string" ? meta.skillName : "skill",
      skillPath: typeof meta.skillPath === "string" ? meta.skillPath : "",
      args: item.text,
    };
  }

  return { kind: "normal", text: item.text };
}

export function deriveCleanUserPreview(item: UserTimelineItem): string {
  const presented = presentUserTimelineItem(item);
  if (presented.kind === "skill") {
    return presented.args
      ? `/${presented.skillName}: ${presented.args}`
      : `/${presented.skillName}`;
  }
  return item.text;
}
