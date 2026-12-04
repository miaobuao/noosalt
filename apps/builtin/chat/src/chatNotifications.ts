import {
  sendNotificationHint,
  type CallOptions,
  type MemberInfo,
  type NotificationHintClient,
  type NotificationHintInput,
} from "@spacekernel/sdk";
import {
  conversationDomainHex,
  formatMessagePreviewText,
  type ConversationMessage,
  type ConversationSummary,
  type MessagePreviewLabels,
} from "./chatModel.ts";

export const LARGE_GROUP_MEMBER_THRESHOLD = 64;
export const MAX_NOTIFICATION_HINT_BATCH = 64;
const SAFE_ROUTE_REF_MAX_BYTES = 128;
const HEX_64_RE = /^[0-9a-f]{64}$/;

export interface ChatNotificationPlanParams {
  conv: ConversationSummary;
  message: ConversationMessage;
  selfUserHex: string;
  spaceMembers: readonly Pick<MemberInfo, "userHex">[];
  spaceTitle: string;
  senderLabel: string;
  previewLabels?: Partial<MessagePreviewLabels>;
}

function normalizeHex64(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim().toLowerCase();
  return HEX_64_RE.test(clean) ? clean : null;
}

function sanitizeRouteSegment(raw: string, fallback: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/^-+|-+$/g, "");
  if (!cleaned || cleaned === "." || cleaned === "..") {
    return fallback;
  }
  return cleaned;
}

/**
 * Builds a relative, injection-safe `routeRef` matching the kernel `NotificationHintV1`
 * route grammar (`^/[A-Za-z0-9/._?=&-]+$`, no `..`, no `//`, no `:`, `<= 128` bytes).
 */
export function buildChatRouteRef(conv: ConversationSummary): string {
  if (conv.kind === "SpaceChannel") {
    const spaceHex = normalizeHex64(conv.parentSpaceHex);
    const rawSlug = conv.conversationId.startsWith("channel:")
      ? conv.conversationId.slice("channel:".length)
      : conv.rootPath.split("/").filter(Boolean).pop() || conv.title;
    const slug = sanitizeRouteSegment(rawSlug, "general");
    if (spaceHex) {
      const prefix = `/space/${spaceHex}/chat/`;
      const maxSlugLen = SAFE_ROUTE_REF_MAX_BYTES - prefix.length;
      if (maxSlugLen >= 1) {
        return `${prefix}${slug.slice(0, maxSlugLen)}`;
      }
    }
    return `/chat/${slug.slice(0, SAFE_ROUTE_REF_MAX_BYTES - "/chat/".length)}`;
  }

  const domainHex = normalizeHex64(conv.domainHex);
  if (domainHex) {
    return `/chat/${domainHex}`;
  }
  const fallback = sanitizeRouteSegment(conv.conversationId, "thread");
  return `/chat/${fallback.slice(0, SAFE_ROUTE_REF_MAX_BYTES - "/chat/".length)}`;
}

function chunkList<T>(items: readonly T[], chunkSize: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    out.push(items.slice(i, i + chunkSize));
  }
  return out;
}

function resolveConversationMembers(
  conv: ConversationSummary,
  spaceMembers: readonly Pick<MemberInfo, "userHex">[],
): string[] {
  const removed = new Set<string>();
  if (conv.kind !== "SpaceChannel") {
    for (const h of conv.removedParticipantHexes ?? []) {
      const norm = normalizeHex64(h);
      if (norm) removed.add(norm);
    }
  }

  const seen = new Set<string>();
  const ordered: string[] = [];
  const push = (raw: string | null | undefined) => {
    const norm = normalizeHex64(raw);
    if (!norm || removed.has(norm) || seen.has(norm)) return;
    seen.add(norm);
    ordered.push(norm);
  };

  if (conv.kind === "SpaceChannel") {
    // Use active Space members directly so stale conv.participantUserHexes cannot re-introduce
    // removed Space members.
    for (const m of spaceMembers) {
      push(m.userHex);
    }
  } else {
    // For private DMs/groups, never fall back to all parent Space members when participants are
    // not hydrated yet.
    for (const p of conv.participantUserHexes ?? []) {
      push(p);
    }
  }
  return ordered;
}

/**
 * Plans end-to-end encrypted notification hints for a newly sent chat message:
 * - DM: `direct_message` to non-self peer(s).
 * - Small group (`<= 64` total members): `mention` to explicitly `@mentioned` or directly
 *   replied-to non-self members, and `group_message` to remaining non-self members.
 * - Large group (`> 64` total members): `mention` ONLY to explicitly `@mentioned` or directly
 *   replied-to non-self members; zero fan-out for ordinary messages.
 *
 * Self is always excluded. Never call this for reactions, read receipts, typing, edits, or deletes.
 */
export function planChatNotificationHints(
  params: ChatNotificationPlanParams,
): NotificationHintInput[] {
  if (params.message.redacted) {
    return [];
  }

  const domainId = normalizeHex64(conversationDomainHex(params.conv));
  if (!domainId) {
    return [];
  }

  const selfHex = normalizeHex64(params.selfUserHex);
  const allMembers = resolveConversationMembers(params.conv, params.spaceMembers);
  const totalMemberSet = new Set(allMembers);
  if (selfHex) {
    totalMemberSet.add(selfHex);
  }
  const otherMembers = allMembers.filter((u) => u !== selfHex);
  if (otherMembers.length === 0) {
    return [];
  }

  const spaceTitle = params.spaceTitle.trim();
  const senderLabel = params.senderLabel.trim();
  const excerpt = formatMessagePreviewText(
    params.message,
    params.previewLabels,
    140,
  ).trim();
  const routeRef = buildChatRouteRef(params.conv);
  const channelTitle =
    params.conv.kind === "Dm"
      ? undefined
      : params.conv.title.trim() || undefined;

  const basePayload = {
    domainId,
    spaceTitle,
    ...(channelTitle ? { channelTitle } : {}),
    senderLabel,
    excerpt,
    routeRef,
  };

  if (params.conv.kind === "Dm") {
    return chunkList(otherMembers, MAX_NOTIFICATION_HINT_BATCH).map(
      (recipients) => ({
        ...basePayload,
        kind: "direct_message" as const,
        recipients,
      }),
    );
  }

  const otherSet = new Set(otherMembers);
  const mentionSet = new Set<string>();
  for (const mentioned of params.message.mentions ?? []) {
    const norm = normalizeHex64(mentioned);
    if (norm && norm !== selfHex && otherSet.has(norm)) {
      mentionSet.add(norm);
    }
  }
  const replyAuthor = normalizeHex64(params.message.replyTo?.authorUserHex);
  if (replyAuthor && replyAuthor !== selfHex && otherSet.has(replyAuthor)) {
    mentionSet.add(replyAuthor);
  }

  const mentionRecipients = otherMembers.filter((u) => mentionSet.has(u));
  const regularRecipients = otherMembers.filter((u) => !mentionSet.has(u));
  const plans: NotificationHintInput[] = [];

  for (const recipients of chunkList(
    mentionRecipients,
    MAX_NOTIFICATION_HINT_BATCH,
  )) {
    plans.push({
      ...basePayload,
      kind: "mention",
      recipients,
    });
  }

  if (totalMemberSet.size <= LARGE_GROUP_MEMBER_THRESHOLD) {
    for (const recipients of chunkList(
      regularRecipients,
      MAX_NOTIFICATION_HINT_BATCH,
    )) {
      plans.push({
        ...basePayload,
        kind: "group_message",
        recipients,
      });
    }
  }

  return plans;
}

/**
 * Best-effort async emission of planned chat notification hints via the unified
 * `kernel.notifications.hint@1` capability. Never throws or blocks message sending.
 */
export async function emitChatNotificationHints(
  client: NotificationHintClient | null,
  params: ChatNotificationPlanParams,
  opts?: CallOptions,
): Promise<void> {
  if (!client) return;
  const hints = planChatNotificationHints(params);
  if (hints.length === 0) return;
  await Promise.allSettled(
    hints.map((hint) => sendNotificationHint(client, hint, opts)),
  );
}
