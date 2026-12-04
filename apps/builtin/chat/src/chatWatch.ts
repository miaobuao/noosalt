import type { FsWatchEvent } from "@spacekernel/sdk";

export interface WatchableConversationRef {
  conversationId: string;
  kind: "SpaceChannel" | "Dm" | "PrivateGroup";
  rootPath: string;
}

export type ChatFsWatchAction =
  | { kind: "ignore" }
  | { kind: "full_refresh" }
  | { kind: "refresh_members"; spaceHex: string }
  | { kind: "refresh_conversations" }
  | { kind: "refresh_conversation_messages"; conversationId: string }
  | { kind: "refresh_conversation_reactions"; conversationId: string }
  | { kind: "refresh_conversation_receipts"; conversationId: string }
  | { kind: "refresh_conversation_meta"; conversationId: string }
  | { kind: "bump_attachments"; conversationId: string }
  | { kind: "bump_board"; conversationId: string; boardId: string };

const SPACE_MEMBERS_META_RE = /^\/spaces\/([0-9a-f]{64})\/\.meta\/members(?:\/|$)/;

function normalizeWatchPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (trimmed === "/") return "/";
  return trimmed.replace(/\/+$/, "");
}

/**
 * Routes an `fs.watch` event to the narrowest incremental refresh action so
 * high-frequency chat writes (messages, reactions, receipts, attachments, board
 * strokes) never trigger redundant full-space member list reloads.
 */
export function classifyChatFsWatchEvent(
  event: Pick<FsWatchEvent, "path" | "lagged">,
  context: {
    activeSpaceHex: string;
    channelsRoot: string;
    conversations: readonly WatchableConversationRef[];
  },
): ChatFsWatchAction {
  if (event.lagged) {
    return { kind: "full_refresh" };
  }
  const path = normalizeWatchPath(event.path);
  if (!path) {
    return { kind: "ignore" };
  }

  const lowerPath = path.toLowerCase();
  const membersMatch = SPACE_MEMBERS_META_RE.exec(lowerPath);
  if (membersMatch) {
    return { kind: "refresh_members", spaceHex: membersMatch[1]! };
  }

  const activeSpHex = context.activeSpaceHex.trim().toLowerCase();
  if (activeSpHex) {
    const activeMembersRoot = `/spaces/${activeSpHex}/.meta/members`;
    if (lowerPath === activeMembersRoot || lowerPath.startsWith(`${activeMembersRoot}/`)) {
      return { kind: "refresh_members", spaceHex: activeSpHex };
    }
  }

  // Match against known conversation roots (prefer longest matching root).
  let matchedConv: WatchableConversationRef | null = null;
  let matchedRootLen = -1;
  for (const conv of context.conversations) {
    const root = normalizeWatchPath(conv.rootPath);
    if (!root) continue;
    if (path === root || path.startsWith(`${root}/`)) {
      if (root.length > matchedRootLen) {
        matchedConv = conv;
        matchedRootLen = root.length;
      }
    }
  }

  if (matchedConv) {
    const root = normalizeWatchPath(matchedConv.rootPath);
    if (path === root) {
      return {
        kind: "refresh_conversation_messages",
        conversationId: matchedConv.conversationId,
      };
    }
    const rel = path.slice(root.length + 1);
    if (rel === "messages" || rel.startsWith("messages/")) {
      return {
        kind: "refresh_conversation_messages",
        conversationId: matchedConv.conversationId,
      };
    }
    if (rel === "reactions" || rel.startsWith("reactions/")) {
      return {
        kind: "refresh_conversation_reactions",
        conversationId: matchedConv.conversationId,
      };
    }
    if (rel === "receipts" || rel.startsWith("receipts/")) {
      return {
        kind: "refresh_conversation_receipts",
        conversationId: matchedConv.conversationId,
      };
    }
    if (rel === "meta.json") {
      return {
        kind: "refresh_conversation_meta",
        conversationId: matchedConv.conversationId,
      };
    }
    if (rel === "attachments" || rel.startsWith("attachments/")) {
      return {
        kind: "bump_attachments",
        conversationId: matchedConv.conversationId,
      };
    }
    if (rel.startsWith("boards/")) {
      const boardId = rel.slice("boards/".length).split("/")[0]?.trim() ?? "";
      if (boardId) {
        return {
          kind: "bump_board",
          conversationId: matchedConv.conversationId,
          boardId,
        };
      }
      return { kind: "ignore" };
    }
    return { kind: "ignore" };
  }

  const normalizedChannelsRoot = normalizeWatchPath(context.channelsRoot);
  if (
    normalizedChannelsRoot &&
    (path === normalizedChannelsRoot || path.startsWith(`${normalizedChannelsRoot}/`))
  ) {
    return { kind: "refresh_conversations" };
  }

  return { kind: "ignore" };
}
