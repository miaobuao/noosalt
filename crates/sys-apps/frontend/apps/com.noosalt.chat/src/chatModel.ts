export type ConversationKind = "SpaceChannel" | "Dm" | "PrivateGroup";
export type ConversationDeliveryStatus = "Pending" | "CustodianStored" | "Delivered";
export type EffectiveMessageDeliveryStatus = ConversationDeliveryStatus | "Read";

export interface ConversationReceiptWatermark {
  userHex: string;
  upToMessageId: string;
  upToSentAtMs: number;
}

export interface ConversationReceiptsResult {
  delivered: ConversationReceiptWatermark[];
  read: ConversationReceiptWatermark[];
}

export interface ConversationAttachmentRef {
  name: string;
  path: string;
  size: number;
}

interface ConversationSummaryBase {
  conversationId: string;
  parentSpaceHex: string;
  rootPath: string;
  title: string;
  participantUserHexes: string[];
  createdAtMs: number;
}

export interface SpaceChannelSummary extends ConversationSummaryBase {
  kind: "SpaceChannel";
}

export interface PrivateConversationSummary extends ConversationSummaryBase {
  kind: "Dm" | "PrivateGroup";
  domainHex: string;
  parentAccessBlocked: boolean;
  removedParticipantHexes: string[];
  inviteDeliveryStatus?: ConversationDeliveryStatus;
}

export type ConversationSummary =
  | SpaceChannelSummary
  | PrivateConversationSummary;

export function conversationDomainHex(conv: ConversationSummary): string {
  return conv.kind === "SpaceChannel" ? conv.parentSpaceHex : conv.domainHex;
}

export function isConversationBlocked(conv: ConversationSummary): boolean {
  return conv.kind !== "SpaceChannel" && conv.parentAccessBlocked;
}

export interface ConversationMessage {
  messageId: string;
  recordHex: string;
  authorUserHex: string;
  body: string;
  sentAtMs: number;
  attachments: ConversationAttachmentRef[];
  deliveryStatus: ConversationDeliveryStatus;
}

export const DEFAULT_MESSAGE_PAGE_LIMIT = 50;
export const MAX_MESSAGE_PAGE_LIMIT = 200;

export interface ConversationGroups {
  channels: SpaceChannelSummary[];
  dms: PrivateConversationSummary[];
  groups: PrivateConversationSummary[];
}

let msgSeq = 0;

export function shortHex(hex: string): string {
  const clean = String(hex || "").trim();
  if (clean.length <= 12) return clean;
  return `${clean.slice(0, 6)}…${clean.slice(-6)}`;
}

export function generateClientMessageId(): string {
  msgSeq += 1;
  let randPart = "";
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const bytes = new Uint8Array(6);
    globalThis.crypto.getRandomValues(bytes);
    randPart = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  } else {
    randPart = Math.floor(Math.random() * 0xffffffff)
      .toString(16)
      .padStart(8, "0");
  }
  return `m_${Date.now().toString(36)}_${msgSeq.toString(36)}_${randPart}`;
}

export function slugifyChannelName(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^#+/, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return cleaned || `channel-${Date.now().toString(36)}`;
}

export function groupConversations(items: ConversationSummary[]): ConversationGroups {
  const channels: SpaceChannelSummary[] = [];
  const dms: PrivateConversationSummary[] = [];
  const groups: PrivateConversationSummary[] = [];

  for (const item of items) {
    if (item.kind === "SpaceChannel") {
      channels.push(item);
    } else if (item.kind === "Dm") {
      dms.push(item);
    } else {
      groups.push(item);
    }
  }

  channels.sort((a, b) => {
    const aGen = a.conversationId === "channel:general";
    const bGen = b.conversationId === "channel:general";
    if (aGen !== bGen) return aGen ? -1 : 1;
    return a.title.localeCompare(b.title);
  });

  dms.sort((a, b) => b.createdAtMs - a.createdAtMs || a.conversationId.localeCompare(b.conversationId));
  groups.sort(
    (a, b) => b.createdAtMs - a.createdAtMs || a.conversationId.localeCompare(b.conversationId),
  );

  return { channels, dms, groups };
}

export function findExistingUnblockedDm(
  items: ConversationSummary[],
  targetUserHex: string,
  selfUserHex: string,
): PrivateConversationSummary | null {
  const target = targetUserHex.trim().toLowerCase();
  const self = selfUserHex.trim().toLowerCase();
  if (!target) return null;

  for (const item of items) {
    if (item.kind !== "Dm" || item.parentAccessBlocked) continue;
    const participants = (item.participantUserHexes || []).map((u) => u.trim().toLowerCase());
    if (!participants.includes(target)) continue;
    if (self && !participants.includes(self)) continue;
    return item;
  }
  return null;
}

export function resolveConversationDisplayTitle(
  conv: ConversationSummary,
  selfUserHex: string,
  fallbackDmLabel: string,
  fallbackGroupLabel: string,
): string {
  if (conv.kind === "SpaceChannel") {
    return conv.title || conv.conversationId;
  }
  if (conv.kind === "Dm") {
    const self = selfUserHex.trim().toLowerCase();
    const peer = (conv.participantUserHexes || []).find(
      (u) => u.trim().toLowerCase() !== self,
    );
    const trimmed = (conv.title || "").trim();
    if (!trimmed || trimmed === "Direct Message") {
      return peer ? shortHex(peer) : fallbackDmLabel;
    }
    return trimmed;
  }
  const trimmed = (conv.title || "").trim();
  return trimmed || fallbackGroupLabel;
}

export function pruneExpiredTyping(
  map: Record<string, number>,
  nowMs: number,
  ttlMs = 4000,
): Record<string, number> {
  const next: Record<string, number> = {};
  for (const [userHex, ts] of Object.entries(map)) {
    if (nowMs - ts < ttlMs) {
      next[userHex] = ts;
    }
  }
  return next;
}

export function formatByteSize(bytes: number): string {
  const n = Math.max(0, Number(bytes) || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatMessageTime(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "";
  const d = new Date(tsMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function clampMessageLimit(limit?: number): number {
  if (limit === undefined || !Number.isFinite(limit)) {
    return DEFAULT_MESSAGE_PAGE_LIMIT;
  }
  const floored = Math.floor(limit);
  if (floored < 1) return 1;
  if (floored > MAX_MESSAGE_PAGE_LIMIT) return MAX_MESSAGE_PAGE_LIMIT;
  return floored;
}

export function sortMessagesChronologically(
  items: ConversationMessage[],
): ConversationMessage[] {
  const deduped = new Map<string, ConversationMessage>();
  for (const item of items) {
    if (item && typeof item.messageId === "string" && item.messageId.length > 0) {
      const authorKey = (item.authorUserHex || "").trim().toLowerCase();
      deduped.set(`${authorKey}:${item.messageId}`, item);
    }
  }
  return Array.from(deduped.values()).sort((a, b) => {
    if (a.sentAtMs !== b.sentAtMs) return a.sentAtMs - b.sentAtMs;
    if (a.messageId !== b.messageId) return a.messageId < b.messageId ? -1 : 1;
    const aAuth = (a.authorUserHex || "").trim().toLowerCase();
    const bAuth = (b.authorUserHex || "").trim().toLowerCase();
    return aAuth < bAuth ? -1 : aAuth > bAuth ? 1 : 0;
  });
}

export function mergeConversationMessage(
  existing: ConversationMessage[],
  incoming: ConversationMessage,
): ConversationMessage[] {
  return sortMessagesChronologically([...existing, incoming]);
}

function watermarkCoversMessage(
  watermark: ConversationReceiptWatermark,
  msg: ConversationMessage,
): boolean {
  if (watermark.upToMessageId === msg.messageId) {
    return true;
  }
  return (
    watermark.upToSentAtMs > msg.sentAtMs ||
    (watermark.upToSentAtMs === msg.sentAtMs &&
      watermark.upToMessageId >= msg.messageId)
  );
}

export function resolveEffectiveDeliveryStatus(
  msg: ConversationMessage,
  receipts: ConversationReceiptsResult | undefined,
  selfUserHex: string,
): EffectiveMessageDeliveryStatus {
  const self = selfUserHex.trim().toLowerCase();
  if (receipts) {
    const hasPeerRead = (receipts.read || []).some(
      (w) =>
        w.userHex.trim().toLowerCase() !== self &&
        watermarkCoversMessage(w, msg),
    );
    if (hasPeerRead) {
      return "Read";
    }
    if (
      msg.deliveryStatus !== "Delivered" &&
      (receipts.delivered || []).some(
        (w) =>
          w.userHex.trim().toLowerCase() !== self &&
          watermarkCoversMessage(w, msg),
      )
    ) {
      return "Delivered";
    }
  }
  return msg.deliveryStatus;
}

export function findLatestPeerMessage(
  messages: ConversationMessage[],
  selfUserHex: string,
): ConversationMessage | null {
  const self = selfUserHex.trim().toLowerCase();
  let latest: ConversationMessage | null = null;
  for (const msg of messages) {
    if (msg.authorUserHex.trim().toLowerCase() === self) {
      continue;
    }
    if (
      !latest ||
      msg.sentAtMs > latest.sentAtMs ||
      (msg.sentAtMs === latest.sentAtMs && msg.messageId > latest.messageId)
    ) {
      latest = msg;
    }
  }
  return latest;
}
