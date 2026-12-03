import { isImageFileName } from "@spacekernel/media-viewer";
import { isAudioFileName } from "./audioCodec.ts";
import {
  localCalendarDayKey,
  type ConversationMessage,
} from "./chatModel.ts";
import {
  normalizeDraftAttachments,
  type FailedOutgoingDraft,
} from "./draftStore.ts";

export interface ScrollStickSnapshot {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
  lastScrollTop: number;
  wasSticking: boolean;
}

export const STICK_REENGAGE_THRESHOLD_PX = 32;
export const STICK_BREAKOUT_THRESHOLD_PX = 24;
export const AUTO_LOAD_OLDER_THRESHOLD_PX = 120;
const MESSAGE_GROUP_WINDOW_MS = 120_000;

/**
 * Pure state transition for chat auto-follow stickiness.
 *
 * Invariants:
 * 1. When sticking (`wasSticking === true`):
 *    - Scrolling upward past the breakout margin immediately detaches auto-follow.
 *    - Content growing below while `scrollTop` does not move upward keeps sticking.
 * 2. When detached (`wasSticking === false`):
 *    - Only an intentional downward scroll back within `STICK_REENGAGE_THRESHOLD_PX`
 *      of the bottom re-engages auto-follow.
 */
export function computeNextStickState(snap: ScrollStickSnapshot): boolean {
  const distance = Math.max(
    0,
    snap.scrollHeight - snap.scrollTop - snap.clientHeight,
  );
  const scrolledUp = snap.scrollTop < snap.lastScrollTop - 1;
  const scrolledDown = snap.scrollTop > snap.lastScrollTop + 1;

  if (snap.wasSticking) {
    if (scrolledUp && distance > STICK_BREAKOUT_THRESHOLD_PX) {
      return false;
    }
    return true;
  }

  if (scrolledDown && distance <= STICK_REENGAGE_THRESHOLD_PX) {
    return true;
  }
  return false;
}

export interface AutoLoadOlderSnapshot {
  scrollTop: number;
  lastScrollTop: number;
  isSticking: boolean;
  hasOlder: boolean;
  loadingOlder: boolean;
}

/**
 * Triggers automatic older-history loading only when the user is actively
 * scrolling upward near the top edge (never on initial mount at the bottom).
 */
export function shouldAutoLoadOlder(snap: AutoLoadOlderSnapshot): boolean {
  if (!snap.hasOlder || snap.loadingOlder || snap.isSticking) {
    return false;
  }
  const scrolledUp = snap.scrollTop < snap.lastScrollTop - 1;
  return scrolledUp && snap.scrollTop <= AUTO_LOAD_OLDER_THRESHOLD_PX;
}

export type MessageClusterPos = "single" | "first" | "middle" | "last";

export type ChatThreadRow =
  | {
      kind: "loadOlder";
      key: string;
    }
  | {
      kind: "dateDivider";
      key: string;
      dayKey: string;
      timestampMs: number;
    }
  | {
      kind: "message";
      key: string;
      message: ConversationMessage;
      messageIndex: number;
      isOwn: boolean;
      isGrouped: boolean;
      isLastInGroup: boolean;
      clusterPos: MessageClusterPos;
    }
  | {
      kind: "failed";
      key: string;
      draft: FailedOutgoingDraft;
    };

export function messageRowKey(
  conversationId: string,
  msg: Pick<ConversationMessage, "authorUserHex" | "messageId">,
): string {
  const author = (msg.authorUserHex || "").trim().toLowerCase();
  return `${conversationId}:msg:${author}:${msg.messageId}`;
}

export function buildChatThreadRows(params: {
  conversationId: string;
  messages: readonly ConversationMessage[];
  failedDrafts: readonly FailedOutgoingDraft[];
  selfUserHex: string;
  hasOlderMessages: boolean;
  includeDateDividers?: boolean;
}): ChatThreadRow[] {
  const {
    conversationId,
    messages,
    failedDrafts,
    hasOlderMessages,
    includeDateDividers = false,
  } = params;
  if (messages.length === 0 && failedDrafts.length === 0) {
    return [];
  }
  const self = params.selfUserHex.trim().toLowerCase();
  const rows: ChatThreadRow[] = [];

  if (hasOlderMessages && messages.length > 0) {
    rows.push({
      kind: "loadOlder",
      key: `${conversationId}:load-older`,
    });
  }

  let lastDayKey = "";

  for (let i = 0; i < messages.length; i += 1) {
    const msg = messages[i]!;
    const author = msg.authorUserHex.trim().toLowerCase();
    const prev = messages[i - 1];
    const next = messages[i + 1];
    const dayKey = includeDateDividers ? localCalendarDayKey(msg.sentAtMs) : "";
    const prevDayKey =
      includeDateDividers && prev ? localCalendarDayKey(prev.sentAtMs) : "";
    const nextDayKey =
      includeDateDividers && next ? localCalendarDayKey(next.sentAtMs) : "";

    if (includeDateDividers && dayKey && dayKey !== lastDayKey) {
      rows.push({
        kind: "dateDivider",
        key: `${conversationId}:date:${dayKey}`,
        dayKey,
        timestampMs: msg.sentAtMs,
      });
      lastDayKey = dayKey;
    }

    const sameDayAsPrev = !includeDateDividers || dayKey === prevDayKey;
    const sameDayAsNext = !includeDateDividers || dayKey === nextDayKey;

    const isOwn = Boolean(self) && author === self;
    const isGrouped = Boolean(
      prev &&
        sameDayAsPrev &&
        prev.authorUserHex.trim().toLowerCase() === author &&
        Math.abs(msg.sentAtMs - prev.sentAtMs) < MESSAGE_GROUP_WINDOW_MS,
    );
    const isLastInGroup =
      !next ||
      !sameDayAsNext ||
      next.authorUserHex.trim().toLowerCase() !== author ||
      Math.abs(next.sentAtMs - msg.sentAtMs) >= MESSAGE_GROUP_WINDOW_MS;
    const clusterPos: MessageClusterPos = !isGrouped
      ? isLastInGroup
        ? "single"
        : "first"
      : isLastInGroup
        ? "last"
        : "middle";

    rows.push({
      kind: "message",
      key: messageRowKey(conversationId, msg),
      message: msg,
      messageIndex: i,
      isOwn,
      isGrouped,
      isLastInGroup,
      clusterPos,
    });
  }

  for (const draft of failedDrafts) {
    rows.push({
      kind: "failed",
      key: `${conversationId}:failed:${draft.clientMessageId}`,
      draft,
    });
  }

  return rows;
}

export function estimateChatThreadRowHeight(
  row: ChatThreadRow,
  reactionCount: number,
  rowIndex: number,
): number {
  if (row.kind === "loadOlder") {
    return 44;
  }
  if (row.kind === "dateDivider") {
    return 38;
  }
  if (row.kind === "failed") {
    const bodyLines = row.draft.body
      ? Math.max(1, Math.min(8, Math.ceil(row.draft.body.length / 44)))
      : 0;
    const atts = normalizeDraftAttachments(row.draft);
    const attHeight = atts.length * 28;
    return (rowIndex > 0 ? 12 : 0) + 46 + bodyLines * 20 + attHeight;
  }

  const msg = row.message;
  let height = rowIndex > 0 ? (row.isGrouped ? 3 : 16) : 0;
  if (!row.isOwn && !row.isGrouped) {
    height += 20;
  }

  if (msg.redacted) {
    return Math.max(40, height + 40);
  }

  if (msg.replyTo) {
    height += 44;
  }

  if (msg.content.kind === "board") {
    height += 248;
  } else {
    const body = msg.content.body;
    const attachments = msg.content.attachments;
    const isMediaOnlyImage =
      !msg.replyTo &&
      body.length === 0 &&
      attachments.length > 0 &&
      attachments.every((a) => isImageFileName(a.name));

    if (!isMediaOnlyImage) {
      height += 22; // bubble vertical padding + borders
    }
    if (body.length > 0) {
      const explicitLines = body.split("\n").length;
      const wrappedLines = Math.ceil(body.length / 44);
      const lines = Math.max(explicitLines, wrappedLines);
      height += Math.min(18, Math.max(1, lines)) * 21;
    }
    for (const att of attachments) {
      if (isAudioFileName(att.name)) {
        height += 126;
      } else if (isImageFileName(att.name)) {
        const w = att.imageMeta?.width ?? 0;
        const h = att.imageMeta?.height ?? 0;
        if (w > 0 && h > 0) {
          const scaled = Math.round((Math.min(280, w) * h) / w);
          height += Math.max(96, Math.min(320, scaled));
        } else {
          height += 210;
        }
      } else {
        height += 76;
      }
    }
    if (body.length > 0 && attachments.length > 0) {
      height += 8;
    }
  }

  if (reactionCount > 0) {
    height += 30;
  }
  return Math.max(40, height);
}

export function computePrependAnchorScrollTop(params: {
  anchorKey: string;
  anchorOffsetWithinItem: number;
  rows: readonly ChatThreadRow[];
  getItemStart: (index: number) => number | undefined;
}): number | null {
  const idx = params.rows.findIndex((r) => r.key === params.anchorKey);
  if (idx < 0) return null;
  const start = params.getItemStart(idx);
  if (start === undefined || !Number.isFinite(start)) return null;
  return Math.max(0, start + params.anchorOffsetWithinItem);
}
