import type { BoardBackground } from "@spacekernel/board";
import { isImageFileName, type ImageMeta } from "@spacekernel/media-viewer";
import {
  compareCodeUnits,
  type MemberInfo,
  type MemberRole,
} from "@spacekernel/sdk";
import {
  isAudioFileName,
  isVoiceMessageFileName,
  type ConversationAudioMeta,
} from "./audioCodec.ts";

export type ConversationKind = "SpaceChannel" | "Dm" | "PrivateGroup";
export type ConversationDeliveryStatus = "Pending" | "CustodianStored" | "Delivered";
export type EffectiveMessageDeliveryStatus = ConversationDeliveryStatus | "Read";

export type ReactionOp = "add" | "remove";

export interface UnicodeReactionToken {
  kind: "unicode";
  value: string;
}

export interface CustomReactionToken {
  kind: "custom";
  id: string;
  label?: string;
  assetPath?: string;
}

/**
 * Extensible discriminated union for message reactions:
 * - `unicode`: standard Unicode emoji glyph
 * - `custom`: Space-scoped custom emoji / sticker asset referenced by stable id
 */
export type ReactionToken = UnicodeReactionToken | CustomReactionToken;

export interface ConversationReactionEvent {
  recordHex: string;
  targetMessageId: string;
  reaction: ReactionToken;
  reactionKey: string;
  op: ReactionOp;
  authorUserHex: string;
  sentAtMs: number;
  subkeyOwnerHex?: string;
  subkeyNonceHex?: string;
  activeRecordHexes?: string[];
}

export interface AggregatedReaction {
  key: string;
  reaction: ReactionToken;
  count: number;
  reactedBySelf: boolean;
  authors: string[];
  firstOrder: number;
}

export const QUICK_REACTION_TOKENS: readonly UnicodeReactionToken[] = [
  { kind: "unicode", value: "👍" },
  { kind: "unicode", value: "❤️" },
  { kind: "unicode", value: "🔥" },
  { kind: "unicode", value: "😂" },
  { kind: "unicode", value: "👀" },
];

export const PICKER_REACTION_TOKENS: readonly UnicodeReactionToken[] = [
  { kind: "unicode", value: "👍" },
  { kind: "unicode", value: "❤️" },
  { kind: "unicode", value: "🔥" },
  { kind: "unicode", value: "🎉" },
  { kind: "unicode", value: "🚀" },
  { kind: "unicode", value: "✨" },
  { kind: "unicode", value: "😂" },
  { kind: "unicode", value: "😮" },
  { kind: "unicode", value: "🤔" },
  { kind: "unicode", value: "👀" },
  { kind: "unicode", value: "✅" },
  { kind: "unicode", value: "🎵" },
];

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
  audioMeta?: ConversationAudioMeta;
  imageMeta?: ImageMeta;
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

export interface TextMessageContent {
  kind: "text";
  body: string;
  attachments: ConversationAttachmentRef[];
}

export interface BoardMessageContent {
  kind: "board";
  boardId: string;
  title: string;
  bundlePath: string;
  background: BoardBackground;
}

export type MessageContent = TextMessageContent | BoardMessageContent;

export interface MessageReplyRef {
  messageId: string;
  authorUserHex: string;
  excerpt: string;
}

export interface ConversationMessage {
  messageId: string;
  recordHex: string;
  authorUserHex: string;
  sentAtMs: number;
  editedAtMs?: number;
  redacted?: boolean;
  replyTo?: MessageReplyRef;
  mentions?: string[];
  content: MessageContent;
  deliveryStatus: ConversationDeliveryStatus;
  subkeyOwnerHex?: string;
  subkeyNonceHex?: string;
  activeRecordHexes?: string[];
}

export const MAX_REPLY_EXCERPT_CHARS = 200;
export const MAX_MESSAGE_MENTIONS = 50;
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

export function groupConversations(
  items: ConversationSummary[],
  activityByConv?: Record<string, { lastActivityAtMs?: number }>,
): ConversationGroups {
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

  const activityMs = (conv: ConversationSummary): number => {
    const raw = activityByConv?.[conv.conversationId]?.lastActivityAtMs;
    return typeof raw === "number" && Number.isFinite(raw) && raw > 0 ? raw : 0;
  };

  channels.sort((a, b) => {
    const aGen = a.conversationId === "channel:general";
    const bGen = b.conversationId === "channel:general";
    if (aGen !== bGen) return aGen ? -1 : 1;
    const actDiff = activityMs(b) - activityMs(a);
    if (actDiff !== 0) return actDiff;
    return compareCodeUnits(a.title, b.title);
  });

  dms.sort((a, b) => {
    const aTs = Math.max(activityMs(a), a.createdAtMs);
    const bTs = Math.max(activityMs(b), b.createdAtMs);
    return bTs - aTs || compareCodeUnits(a.conversationId, b.conversationId);
  });
  groups.sort((a, b) => {
    const aTs = Math.max(activityMs(a), a.createdAtMs);
    const bTs = Math.max(activityMs(b), b.createdAtMs);
    return bTs - aTs || compareCodeUnits(a.conversationId, b.conversationId);
  });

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
  formatPeerLabel?: (userHex: string) => string,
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
      return peer ? (formatPeerLabel ? formatPeerLabel(peer) : shortHex(peer)) : fallbackDmLabel;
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

export function mergeConversationMessages(
  existing: readonly ConversationMessage[],
  incoming: readonly ConversationMessage[],
): ConversationMessage[] {
  if (existing.length === 0) {
    return sortMessagesChronologically([...incoming]);
  }
  if (incoming.length === 0) {
    return sortMessagesChronologically([...existing]);
  }
  return sortMessagesChronologically([...existing, ...incoming]);
}

export function mergeReactionEventsForMessages(
  existing: readonly ConversationReactionEvent[],
  incoming: readonly ConversationReactionEvent[],
  refreshedMessageIds: ReadonlySet<string>,
): ConversationReactionEvent[] {
  const kept = existing.filter((ev) => !refreshedMessageIds.has(ev.targetMessageId));
  return kept.length === 0 ? [...incoming] : [...kept, ...incoming];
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

const CUSTOM_REACTION_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const SHARD_MESSAGE_ID_RE = /^[a-zA-Z0-9._-]{1,96}$/;
const BOARD_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const MONTH_BUCKET_RE = /^\d{4}-\d{2}$/;

let boardSeq = 0;

export function generateBoardId(): string {
  boardSeq += 1;
  let rand = "";
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const bytes = new Uint8Array(5);
    globalThis.crypto.getRandomValues(bytes);
    rand = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  } else {
    rand = Math.floor(Math.random() * 0xffffffff)
      .toString(16)
      .padStart(8, "0");
  }
  return `b_${Date.now().toString(36)}_${boardSeq.toString(36)}_${rand}`;
}

export function sanitizeBoardId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim();
  if (!clean || clean === "." || clean === "..") return null;
  return BOARD_ID_RE.test(clean) ? clean : null;
}

export function relativeBoardBundlePath(
  sentAtMs: number,
  boardId: string,
): string | null {
  const safeId = sanitizeBoardId(boardId);
  if (!safeId) return null;
  return `boards/${formatReactionMonthBucket(sentAtMs)}/${safeId}`;
}

export function boardShardDir(
  conversationRootPath: string,
  sentAtMs: number,
): string {
  const root = conversationRootPath.trim().replace(/\/+$/, "");
  return `${root}/boards/${formatReactionMonthBucket(sentAtMs)}`;
}

export function boardBundlePath(
  conversationRootPath: string,
  sentAtMs: number,
  boardId: string,
): string | null {
  const safeId = sanitizeBoardId(boardId);
  if (!safeId) return null;
  return `${boardShardDir(conversationRootPath, sentAtMs)}/${safeId}`;
}

export function resolveWireBoardBundlePath(
  rawPath: unknown,
  conversationRootPath: string,
): string | null {
  if (
    typeof rawPath !== "string" ||
    !rawPath ||
    rawPath.startsWith("/") ||
    rawPath.includes("\\") ||
    rawPath.includes("\0") ||
    rawPath.includes("//")
  ) {
    return null;
  }
  const root = conversationRootPath.trim().replace(/\/+$/, "");
  if (!root || !root.startsWith("/")) return null;
  if (!rawPath.startsWith("boards/")) return null;
  const rest = rawPath.slice("boards/".length).split("/");
  if (rest.length !== 2) return null;
  const [bucket, boardId] = rest;
  if (!bucket || !MONTH_BUCKET_RE.test(bucket) || !sanitizeBoardId(boardId)) {
    return null;
  }
  return `${root}/${rawPath}`;
}

export function isSafeConversationBoardBundlePath(
  path: unknown,
  conversationRootPath: string,
): path is string {
  if (
    typeof path !== "string" ||
    !path ||
    path.includes("\\") ||
    path.includes("\0") ||
    path.includes("//")
  ) {
    return false;
  }
  const root = conversationRootPath.trim().replace(/\/+$/, "");
  if (!root || !root.startsWith("/")) return false;
  const prefix = `${root}/boards/`;
  if (!path.startsWith(prefix)) return false;
  const rest = path.slice(prefix.length).split("/");
  if (rest.length !== 2) return false;
  const [bucket, boardId] = rest;
  return Boolean(bucket && MONTH_BUCKET_RE.test(bucket) && sanitizeBoardId(boardId));
}

export function formatReactionMonthBucket(sentAtMs: number): string {
  if (!Number.isFinite(sentAtMs) || sentAtMs <= 0) {
    return "0000-00";
  }
  const d = new Date(sentAtMs);
  const year = d.getUTCFullYear();
  const month = d.getUTCMonth() + 1;
  if (!Number.isFinite(year) || year < 1970 || year > 9999) {
    return "0000-00";
  }
  return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}`;
}

export function sanitizeReactionShardMessageId(messageId: string): string | null {
  const clean = String(messageId || "").trim();
  if (!clean || clean === "." || clean === "..") return null;
  if (!SHARD_MESSAGE_ID_RE.test(clean)) return null;
  return clean;
}

export function reactionShardDir(
  conversationRootPath: string,
  sentAtMs: number,
): string {
  const root = conversationRootPath.trim().replace(/\/+$/, "");
  return `${root}/reactions/${formatReactionMonthBucket(sentAtMs)}`;
}

export function reactionShardPath(
  conversationRootPath: string,
  sentAtMs: number,
  messageId: string,
): string | null {
  const safeId = sanitizeReactionShardMessageId(messageId);
  if (!safeId) return null;
  return `${reactionShardDir(conversationRootPath, sentAtMs)}/${safeId}`;
}

export function findOwnReactionEvent(
  events: ConversationReactionEvent[],
  targetMessageId: string,
  reactionKey: string,
  selfUserHex: string,
): ConversationReactionEvent | null {
  const self = selfUserHex.trim().toLowerCase();
  if (!self || !targetMessageId || !reactionKey) return null;
  let best: ConversationReactionEvent | null = null;
  for (const ev of events) {
    if (
      ev.targetMessageId !== targetMessageId ||
      ev.reactionKey !== reactionKey ||
      ev.authorUserHex.trim().toLowerCase() !== self ||
      !ev.subkeyOwnerHex ||
      !ev.subkeyNonceHex ||
      !Array.isArray(ev.activeRecordHexes) ||
      ev.activeRecordHexes.length === 0
    ) {
      continue;
    }
    if (
      !best ||
      ev.sentAtMs > best.sentAtMs ||
      (ev.sentAtMs === best.sentAtMs && ev.recordHex > best.recordHex)
    ) {
      best = ev;
    }
  }
  return best;
}

export function sanitizeUnicodeReactionValue(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 32) return null;
  if (/[\s\r\n\t\0]/.test(trimmed)) return null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  return trimmed;
}

function isSafeCustomReactionAssetPath(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.length > 256 ||
    trimmed.includes("\\") ||
    trimmed.includes("\0") ||
    trimmed.includes("//")
  ) {
    return false;
  }
  return !trimmed.split("/").some((seg) => seg === "." || seg === "..");
}

export function sanitizeReactionToken(raw: unknown): ReactionToken | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (obj.kind === "unicode") {
    const value = sanitizeUnicodeReactionValue(obj.value);
    return value ? { kind: "unicode", value } : null;
  }
  if (obj.kind === "custom") {
    const id = typeof obj.id === "string" ? obj.id.trim() : "";
    if (!CUSTOM_REACTION_ID_RE.test(id)) return null;
    const rawLabel = typeof obj.label === "string" ? obj.label.trim() : "";
    const label =
      rawLabel.length > 0 && rawLabel.length <= 48 && !/[\r\n\0]/.test(rawLabel)
        ? rawLabel
        : undefined;
    const assetPath = isSafeCustomReactionAssetPath(obj.assetPath)
      ? obj.assetPath.trim()
      : undefined;
    return {
      kind: "custom",
      id,
      ...(label ? { label } : {}),
      ...(assetPath ? { assetPath } : {}),
    };
  }
  return null;
}

export function reactionTokenKey(token: ReactionToken): string {
  return token.kind === "unicode" ? `u:${token.value}` : `c:${token.id}`;
}

export function reactionDisplayLabel(token: ReactionToken): string {
  if (token.kind === "unicode") return token.value;
  return token.label || `:${token.id}:`;
}

/**
 * Deterministic LWW reducer for append-only reaction events, keyed strictly by
 * `(targetMessageId, signedAuthorUserHex, reactionKey)` so out-of-order decentralized
 * sync always converges to the exact same reaction counts and user state across
 * both Unicode and custom reactions.
 */
export function reduceMessageReactions(
  events: ConversationReactionEvent[],
  selfUserHex: string,
): Record<string, AggregatedReaction[]> {
  const self = selfUserHex.trim().toLowerCase();
  const latestByTriple = new Map<string, ConversationReactionEvent>();

  for (const ev of events) {
    if (!ev || typeof ev.targetMessageId !== "string" || !ev.targetMessageId) continue;
    const reaction = sanitizeReactionToken(ev.reaction);
    const author = String(ev.authorUserHex || "").trim().toLowerCase();
    if (!reaction || !author || (ev.op !== "add" && ev.op !== "remove")) continue;

    const rKey = reactionTokenKey(reaction);
    const key = `${ev.targetMessageId}\u0000${author}\u0000${rKey}`;
    const prev = latestByTriple.get(key);
    if (
      !prev ||
      ev.sentAtMs > prev.sentAtMs ||
      (ev.sentAtMs === prev.sentAtMs && ev.recordHex > prev.recordHex)
    ) {
      latestByTriple.set(key, {
        ...ev,
        reaction,
        reactionKey: rKey,
        authorUserHex: author,
      });
    }
  }

  const byMsg = new Map<
    string,
    Map<string, { reaction: ReactionToken; authors: Set<string>; firstOrder: number }>
  >();

  for (const ev of latestByTriple.values()) {
    if (ev.op !== "add") continue;
    let tokenMap = byMsg.get(ev.targetMessageId);
    if (!tokenMap) {
      tokenMap = new Map();
      byMsg.set(ev.targetMessageId, tokenMap);
    }
    let bucket = tokenMap.get(ev.reactionKey);
    if (!bucket) {
      bucket = {
        reaction: ev.reaction,
        authors: new Set(),
        firstOrder: ev.sentAtMs,
      };
      tokenMap.set(ev.reactionKey, bucket);
    } else if (ev.sentAtMs < bucket.firstOrder) {
      bucket.firstOrder = ev.sentAtMs;
      bucket.reaction = ev.reaction;
    }
    bucket.authors.add(ev.authorUserHex);
  }

  const out: Record<string, AggregatedReaction[]> = {};
  for (const [msgId, tokenMap] of byMsg.entries()) {
    const items: AggregatedReaction[] = [];
    for (const [rKey, bucket] of tokenMap.entries()) {
      const authors = Array.from(bucket.authors).sort();
      items.push({
        key: rKey,
        reaction: bucket.reaction,
        count: authors.length,
        reactedBySelf: Boolean(self) && bucket.authors.has(self),
        authors,
        firstOrder: bucket.firstOrder,
      });
    }
    items.sort(
      (a, b) =>
        a.firstOrder - b.firstOrder ||
        (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
    );
    out[msgId] = items;
  }
  return out;
}

export interface MessagePreviewLabels {
  image: string;
  voice: string;
  audio: string;
  file: string;
  board: string;
  recalled: string;
}

export const DEFAULT_PREVIEW_LABELS: MessagePreviewLabels = {
  image: "[Image]",
  voice: "[Voice]",
  audio: "[Audio]",
  file: "[File]",
  board: "[Board]",
  recalled: "[Recalled]",
};

export interface ReadWatermark {
  upToMessageId: string;
  upToSentAtMs: number;
}

export interface ConversationActivitySummary {
  lastMessageId: string | null;
  lastMessagePreview: string;
  lastActivityAtMs: number;
  unreadCount: number;
}

function truncateText(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  if (text.length <= maxChars) return text;
  if (maxChars === 1) return "…";
  return `${text.slice(0, maxChars - 1).trimEnd()}…`;
}

function normalizeInlineExcerpt(raw: string): string {
  let out = "";
  let prevSpace = false;
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      if (!prevSpace && out.length > 0) {
        out += " ";
        prevSpace = true;
      }
      continue;
    }
    const ch = raw[i]!;
    if (/\s/.test(ch)) {
      if (!prevSpace && out.length > 0) {
        out += " ";
        prevSpace = true;
      }
    } else {
      out += ch;
      prevSpace = false;
    }
  }
  return out.trim();
}

export function canEditMessage(
  msg: ConversationMessage,
  selfUserHex: string,
): boolean {
  const self = selfUserHex.trim().toLowerCase();
  if (!self || msg.redacted || msg.content.kind !== "text") {
    return false;
  }
  return msg.authorUserHex.trim().toLowerCase() === self;
}

export function canRedactMessage(
  msg: ConversationMessage,
  selfUserHex: string,
  canManageSpace: boolean,
): boolean {
  if (msg.redacted) return false;
  if (canManageSpace) return true;
  const self = selfUserHex.trim().toLowerCase();
  return Boolean(self) && msg.authorUserHex.trim().toLowerCase() === self;
}

export function sanitizeMessageReplyRef(raw: unknown): MessageReplyRef | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const messageId =
    typeof obj.messageId === "string" ? obj.messageId.trim() : "";
  const authorUserHex =
    typeof obj.authorUserHex === "string"
      ? obj.authorUserHex.trim().toLowerCase()
      : "";
  if (
    !messageId ||
    messageId.length > 128 ||
    /[\r\n\0]/.test(messageId) ||
    !authorUserHex ||
    authorUserHex.length > 128 ||
    /[\s\r\n\0]/.test(authorUserHex)
  ) {
    return null;
  }
  const rawExcerpt = typeof obj.excerpt === "string" ? obj.excerpt : "";
  const excerpt = truncateText(
    normalizeInlineExcerpt(rawExcerpt),
    MAX_REPLY_EXCERPT_CHARS,
  );
  return {
    messageId,
    authorUserHex,
    excerpt,
  };
}

export function sanitizeMentionUserHexes(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const clean = item.trim().toLowerCase();
    if (!clean || clean.length > 128 || /[\s\r\n\0]/.test(clean)) continue;
    if (seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= MAX_MESSAGE_MENTIONS) break;
  }
  return out;
}

export function formatMessagePreviewText(
  msg: ConversationMessage,
  labels?: Partial<MessagePreviewLabels>,
  maxChars = 80,
): string {
  const l: MessagePreviewLabels = { ...DEFAULT_PREVIEW_LABELS, ...labels };
  if (msg.redacted) {
    return truncateText(l.recalled, maxChars);
  }
  if (msg.content.kind === "board") {
    const title = normalizeInlineExcerpt(msg.content.title);
    const combined = title ? `${l.board} ${title}` : l.board;
    return truncateText(combined, maxChars);
  }
  const body = normalizeInlineExcerpt(msg.content.body);
  const firstAtt = msg.content.attachments[0];
  if (firstAtt) {
    const tag = isImageFileName(firstAtt.name)
      ? l.image
      : isVoiceMessageFileName(firstAtt.name)
        ? l.voice
        : isAudioFileName(firstAtt.name)
          ? l.audio
          : l.file;
    if (body) {
      return truncateText(`${tag} ${body}`, maxChars);
    }
    if (tag === l.file && firstAtt.name.trim()) {
      return truncateText(`${tag} ${firstAtt.name.trim()}`, maxChars);
    }
    return truncateText(tag, maxChars);
  }
  return truncateText(body, maxChars);
}

export function buildMessageReplyRef(
  msg: ConversationMessage,
  labels?: Partial<MessagePreviewLabels>,
): MessageReplyRef {
  return {
    messageId: msg.messageId,
    authorUserHex: msg.authorUserHex.trim().toLowerCase(),
    excerpt: formatMessagePreviewText(msg, labels, MAX_REPLY_EXCERPT_CHARS),
  };
}

export function isMessageNewerThanWatermark(
  msg: Pick<ConversationMessage, "messageId" | "sentAtMs">,
  watermark: ReadWatermark | null | undefined,
): boolean {
  if (!watermark || !watermark.upToMessageId) {
    return true;
  }
  if (msg.messageId === watermark.upToMessageId) {
    return false;
  }
  if (msg.sentAtMs !== watermark.upToSentAtMs) {
    return msg.sentAtMs > watermark.upToSentAtMs;
  }
  return compareCodeUnits(msg.messageId, watermark.upToMessageId) > 0;
}

export function pickNewerReadWatermark(
  a: ReadWatermark | null | undefined,
  b: ReadWatermark | null | undefined,
): ReadWatermark | null {
  if (!a?.upToMessageId) return b?.upToMessageId ? b : null;
  if (!b?.upToMessageId) return a;
  if (a.upToSentAtMs !== b.upToSentAtMs) {
    return a.upToSentAtMs > b.upToSentAtMs ? a : b;
  }
  return compareCodeUnits(a.upToMessageId, b.upToMessageId) >= 0 ? a : b;
}

export function countUnreadMessages(
  messages: readonly ConversationMessage[],
  selfUserHex: string,
  watermark?: ReadWatermark | null,
): number {
  const self = selfUserHex.trim().toLowerCase();
  let count = 0;
  for (const msg of messages) {
    if (msg.redacted) continue;
    if (self && msg.authorUserHex.trim().toLowerCase() === self) continue;
    if (isMessageNewerThanWatermark(msg, watermark)) {
      count += 1;
    }
  }
  return count;
}

export function computeConversationActivitySummary(params: {
  conv: ConversationSummary;
  messages: readonly ConversationMessage[];
  selfUserHex: string;
  readWatermark?: ReadWatermark | null;
  isActiveAtBottom?: boolean;
  previewLabels?: Partial<MessagePreviewLabels>;
}): ConversationActivitySummary {
  const { conv, messages, selfUserHex, readWatermark, isActiveAtBottom, previewLabels } =
    params;
  let latest: ConversationMessage | null = null;
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const m = messages[i];
    if (m && !m.redacted) {
      latest = m;
      break;
    }
  }
  return {
    lastMessageId: latest?.messageId ?? null,
    lastMessagePreview: latest
      ? formatMessagePreviewText(latest, previewLabels)
      : "",
    lastActivityAtMs: latest ? latest.sentAtMs : conv.createdAtMs,
    unreadCount: isActiveAtBottom
      ? 0
      : countUnreadMessages(messages, selfUserHex, readWatermark),
  };
}

export function localCalendarDayKey(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "0000-00-00";
  const d = new Date(tsMs);
  const y = d.getFullYear();
  const m = d.getMonth() + 1;
  const day = d.getDate();
  return `${String(y).padStart(4, "0")}-${String(m).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

export function formatDateDividerLabel(
  tsMs: number,
  nowMs: number,
  locale: "en" | "zh",
  labels: { today: string; yesterday: string },
): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "";
  const targetKey = localCalendarDayKey(tsMs);
  const nowDate = new Date(nowMs);
  const todayKey = localCalendarDayKey(nowMs);
  if (targetKey === todayKey) return labels.today;

  const yesterdayDate = new Date(
    nowDate.getFullYear(),
    nowDate.getMonth(),
    nowDate.getDate() - 1,
  );
  if (targetKey === localCalendarDayKey(yesterdayDate.getTime())) {
    return labels.yesterday;
  }

  const targetDate = new Date(tsMs);
  const sameYear = targetDate.getFullYear() === nowDate.getFullYear();
  const tag = locale === "zh" ? "zh-CN" : "en-US";
  try {
    return new Intl.DateTimeFormat(tag, {
      ...(sameYear ? {} : { year: "numeric" }),
      month: "short",
      day: "numeric",
      weekday: "short",
    }).format(targetDate);
  } catch {
    return targetKey;
  }
}

export function formatConversationListTime(
  tsMs: number,
  nowMs: number,
  locale: "en" | "zh",
  labels: { yesterday: string },
): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "";
  const targetKey = localCalendarDayKey(tsMs);
  const nowDate = new Date(nowMs);
  if (targetKey === localCalendarDayKey(nowMs)) {
    return formatMessageTime(tsMs);
  }
  const yesterdayDate = new Date(
    nowDate.getFullYear(),
    nowDate.getMonth(),
    nowDate.getDate() - 1,
  );
  if (targetKey === localCalendarDayKey(yesterdayDate.getTime())) {
    return labels.yesterday;
  }
  const targetDate = new Date(tsMs);
  const sameYear = targetDate.getFullYear() === nowDate.getFullYear();
  const tag = locale === "zh" ? "zh-CN" : "en-US";
  try {
    return new Intl.DateTimeFormat(tag, {
      ...(sameYear ? {} : { year: "numeric" }),
      month: "short",
      day: "numeric",
    }).format(targetDate);
  } catch {
    return targetKey;
  }
}

export interface ActiveMentionQuery {
  start: number;
  end: number;
  query: string;
}

export interface MentionCandidate {
  userHex: string;
  displayName: string;
  alias: string | null;
  shortHex: string;
  insertLabel: string;
  role: MemberRole;
  isSelf: boolean;
}

function isEmailPredecessorChar(ch: string): boolean {
  return /[A-Za-z0-9._+-]/.test(ch);
}

export function detectActiveMentionQuery(
  text: string,
  cursorPos: number,
): ActiveMentionQuery | null {
  if (!text) return null;
  const end = Math.max(0, Math.min(text.length, Math.floor(cursorPos)));
  if (end === 0) return null;
  let i = end - 1;
  let scanned = 0;
  while (i >= 0 && scanned <= 32) {
    const ch = text[i]!;
    if (ch === "@") {
      if (i > 0 && isEmailPredecessorChar(text[i - 1]!)) {
        return null;
      }
      return {
        start: i,
        end,
        query: text.slice(i + 1, end),
      };
    }
    if (/\s/.test(ch)) {
      return null;
    }
    i -= 1;
    scanned += 1;
  }
  return null;
}

export function resolveMentionInsertLabel(
  member: Pick<MemberInfo, "userHex" | "displayName" | "localAlias" | "profileName">,
): string {
  const raw =
    member.localAlias?.trim() ||
    member.displayName?.trim() ||
    member.profileName?.trim() ||
    "";
  const cleaned = normalizeInlineExcerpt(raw).replace(/^@+/, "").trim();
  return cleaned || shortHex(member.userHex);
}

export function filterMentionCandidates(
  members: readonly MemberInfo[],
  query: string,
  selfUserHex = "",
  limit = 8,
): MentionCandidate[] {
  const self = selfUserHex.trim().toLowerCase();
  const q = query.trim().toLowerCase();
  const scored: Array<{ rank: number; candidate: MentionCandidate }> = [];

  for (const m of members) {
    const userHex = String(m.userHex || "").trim().toLowerCase();
    if (!userHex) continue;
    const fp = shortHex(userHex);
    const alias = m.localAlias?.trim() || null;
    const displayName = m.displayName?.trim() || m.profileName?.trim() || "";
    const insertLabel = resolveMentionInsertLabel(m);
    const isSelf = Boolean(self) && userHex === self;
    const fields = [alias, displayName, m.profileName?.trim() || null, fp, userHex].filter(
      (v): v is string => Boolean(v),
    );

    let matchRank = 3;
    if (!q) {
      matchRank = 0;
    } else {
      for (const field of fields) {
        const lower = field.toLowerCase();
        if (lower.startsWith(q)) {
          matchRank = Math.min(matchRank, 0);
        } else if (lower.includes(q)) {
          matchRank = Math.min(matchRank, 1);
        }
      }
      if (matchRank > 1) continue;
    }

    const selfPenalty = isSelf ? 10 : 0;
    scored.push({
      rank: matchRank + selfPenalty,
      candidate: {
        userHex,
        displayName: displayName || fp,
        alias,
        shortHex: fp,
        insertLabel,
        role: m.role,
        isSelf,
      },
    });
  }

  scored.sort(
    (a, b) =>
      a.rank - b.rank ||
      compareCodeUnits(
        a.candidate.insertLabel.toLowerCase(),
        b.candidate.insertLabel.toLowerCase(),
      ) ||
      compareCodeUnits(a.candidate.userHex, b.candidate.userHex),
  );
  return scored.slice(0, Math.max(1, limit)).map((s) => s.candidate);
}

export function applyMentionSelection(
  text: string,
  match: Pick<ActiveMentionQuery, "start" | "end">,
  insertLabel: string,
): { text: string; nextCursor: number } {
  const cleanLabel = normalizeInlineExcerpt(insertLabel).replace(/^@+/, "").trim();
  const inserted = `@${cleanLabel} `;
  const before = text.slice(0, match.start);
  const after = text.slice(match.end);
  const trimmedAfter = after.startsWith(" ") ? after.slice(1) : after;
  return {
    text: `${before}${inserted}${trimmedAfter}`,
    nextCursor: before.length + inserted.length,
  };
}

export function extractMentionedUserHexes(
  text: string,
  members: readonly MemberInfo[],
  explicitHexes?: readonly string[],
): string[] {
  if (!text) return [];
  const lowerText = text.toLowerCase();
  const out = new Set<string>();
  const memberMap = new Map<string, MemberInfo>();
  for (const m of members) {
    const hex = String(m.userHex || "").trim().toLowerCase();
    if (hex) memberMap.set(hex, m);
  }
  const hasLabel = (label: string | null | undefined): boolean => {
    const clean = label ? normalizeInlineExcerpt(label).replace(/^@+/, "").trim() : "";
    if (!clean) return false;
    const needle = `@${clean.toLowerCase()}`;
    let searchFrom = 0;
    while (searchFrom < lowerText.length) {
      const idx = lowerText.indexOf(needle, searchFrom);
      if (idx < 0) return false;
      const prevOk = idx === 0 || !isEmailPredecessorChar(lowerText[idx - 1]!);
      const nextOk = isMentionTrailingBoundary(lowerText[idx + needle.length]);
      if (prevOk && nextOk) {
        return true;
      }
      searchFrom = idx + 1;
    }
    return false;
  };
  for (const m of members) {
    const hex = String(m.userHex || "").trim().toLowerCase();
    if (!hex) continue;
    if (
      hasLabel(m.localAlias) ||
      hasLabel(m.displayName) ||
      hasLabel(m.profileName) ||
      hasLabel(shortHex(hex))
    ) {
      out.add(hex);
    }
  }
  if (explicitHexes) {
    for (const rawHex of explicitHexes) {
      const hex = String(rawHex || "").trim().toLowerCase();
      if (!hex || out.has(hex)) continue;
      const m = memberMap.get(hex);
      if (
        !m ||
        hasLabel(m.localAlias) ||
        hasLabel(m.displayName) ||
        hasLabel(m.profileName) ||
        hasLabel(shortHex(hex))
      ) {
        out.add(hex);
      }
    }
  }
  return Array.from(out).slice(0, MAX_MESSAGE_MENTIONS);
}

export type MessageTextSegment =
  | { kind: "text"; text: string }
  | { kind: "link"; text: string; url: string }
  | { kind: "mention"; text: string; label: string; userHex?: string; isSelf: boolean };

const URL_TOKEN_RE = /https?:\/\/[^\s<>"'`]+/gi;
const GENERIC_MENTION_RE = /^[A-Za-z0-9_\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af.-]{1,32}/;

function trimUrlTrailingPunct(raw: string): string {
  let out = raw;
  while (out.length > 0) {
    const last = out[out.length - 1]!;
    if (/[.,;:!?'"\u3002\uff0c\uff1b\uff1a\uff01\uff1f\u3001]/.test(last)) {
      out = out.slice(0, -1);
      continue;
    }
    if (last === ")") {
      const opens = (out.match(/\(/g) ?? []).length;
      const closes = (out.match(/\)/g) ?? []).length;
      if (closes > opens) {
        out = out.slice(0, -1);
        continue;
      }
    }
    if (last === "]") {
      const opens = (out.match(/\[/g) ?? []).length;
      const closes = (out.match(/\]/g) ?? []).length;
      if (closes > opens) {
        out = out.slice(0, -1);
        continue;
      }
    }
    if (last === "}") {
      const opens = (out.match(/\{/g) ?? []).length;
      const closes = (out.match(/\}/g) ?? []).length;
      if (closes > opens) {
        out = out.slice(0, -1);
        continue;
      }
    }
    break;
  }
  return out;
}

function isValidHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function isMentionTrailingBoundary(ch: string | undefined): boolean {
  if (!ch) return true;
  return /[\s,.;:!?()[\]{}"'`<>/\u3000-\u303f\uff00-\uffef]/.test(ch);
}

function tokenizeMentionsInPlainText(
  chunk: string,
  sortedKnown: ReadonlyArray<{ label: string; lowerLabel: string; userHex: string }>,
  selfLower: string,
): MessageTextSegment[] {
  if (!chunk) return [];
  const out: MessageTextSegment[] = [];
  let cursor = 0;
  let plainStart = 0;

  while (cursor < chunk.length) {
    const atIdx = chunk.indexOf("@", cursor);
    if (atIdx < 0) break;

    if (atIdx > 0 && isEmailPredecessorChar(chunk[atIdx - 1]!)) {
      cursor = atIdx + 1;
      continue;
    }

    const rest = chunk.slice(atIdx + 1);
    const restLower = rest.toLowerCase();
    let matchedLabel = "";
    let matchedUserHex: string | undefined;

    for (const item of sortedKnown) {
      if (
        restLower.startsWith(item.lowerLabel) &&
        isMentionTrailingBoundary(rest[item.label.length])
      ) {
        matchedLabel = rest.slice(0, item.label.length);
        matchedUserHex = item.userHex;
        break;
      }
    }

    if (!matchedLabel) {
      const m = GENERIC_MENTION_RE.exec(rest);
      if (m && m[0]) {
        const cleaned = m[0].replace(/[.-]+$/, "");
        if (cleaned.length > 0 && isMentionTrailingBoundary(rest[cleaned.length])) {
          matchedLabel = cleaned;
        }
      }
    }

    if (!matchedLabel) {
      cursor = atIdx + 1;
      continue;
    }

    if (atIdx > plainStart) {
      out.push({ kind: "text", text: chunk.slice(plainStart, atIdx) });
    }
    const tokenEnd = atIdx + 1 + matchedLabel.length;
    out.push({
      kind: "mention",
      text: chunk.slice(atIdx, tokenEnd),
      label: matchedLabel,
      ...(matchedUserHex ? { userHex: matchedUserHex } : {}),
      isSelf: Boolean(selfLower) && matchedUserHex === selfLower,
    });
    plainStart = tokenEnd;
    cursor = tokenEnd;
  }

  if (plainStart < chunk.length) {
    out.push({ kind: "text", text: chunk.slice(plainStart) });
  }
  return out;
}

export function tokenizeMessageBody(
  body: string,
  opts?: {
    knownMentions?: ReadonlyArray<{ label: string; userHex: string }>;
    selfUserHex?: string;
  },
): MessageTextSegment[] {
  if (!body) return [];
  const selfLower = (opts?.selfUserHex ?? "").trim().toLowerCase();
  const sortedKnown = (opts?.knownMentions ?? [])
    .map((item) => ({
      label: item.label.trim().replace(/^@+/, ""),
      lowerLabel: item.label.trim().replace(/^@+/, "").toLowerCase(),
      userHex: item.userHex.trim().toLowerCase(),
    }))
    .filter((item) => item.label.length > 0 && item.userHex.length > 0)
    .sort((a, b) => b.label.length - a.label.length);

  const out: MessageTextSegment[] = [];
  URL_TOKEN_RE.lastIndex = 0;
  let lastIdx = 0;

  while (true) {
    const match = URL_TOKEN_RE.exec(body);
    if (!match) break;
    const start = match.index;
    const rawUrl = match[0];
    const cleanUrl = trimUrlTrailingPunct(rawUrl);
    if (!cleanUrl || !isValidHttpUrl(cleanUrl)) {
      continue;
    }
    if (start > lastIdx) {
      out.push(
        ...tokenizeMentionsInPlainText(
          body.slice(lastIdx, start),
          sortedKnown,
          selfLower,
        ),
      );
    }
    out.push({ kind: "link", text: cleanUrl, url: cleanUrl });
    lastIdx = start + cleanUrl.length;
    URL_TOKEN_RE.lastIndex = lastIdx;
  }

  if (lastIdx < body.length) {
    out.push(
      ...tokenizeMentionsInPlainText(
        body.slice(lastIdx),
        sortedKnown,
        selfLower,
      ),
    );
  }
  return out;
}

export function splitSearchHighlight(
  text: string,
  query: string,
): Array<{ text: string; hit: boolean }> {
  const clean = query.trim();
  if (!text || !clean) {
    return text ? [{ text, hit: false }] : [];
  }
  const lowerText = text.toLowerCase();
  const lowerQuery = clean.toLowerCase();
  const out: Array<{ text: string; hit: boolean }> = [];
  let cursor = 0;
  while (cursor < text.length) {
    const idx = lowerText.indexOf(lowerQuery, cursor);
    if (idx < 0) {
      out.push({ text: text.slice(cursor), hit: false });
      break;
    }
    if (idx > cursor) {
      out.push({ text: text.slice(cursor, idx), hit: false });
    }
    out.push({ text: text.slice(idx, idx + clean.length), hit: true });
    cursor = idx + clean.length;
  }
  return out;
}

export function findMatchingMessageIds(
  messages: readonly ConversationMessage[],
  query: string,
): string[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const matches: string[] = [];
  for (const msg of messages) {
    if (msg.redacted) continue;
    let hay = "";
    if (msg.content.kind === "board") {
      hay = msg.content.title;
    } else {
      const attNames = msg.content.attachments.map((a) => a.name).join(" ");
      hay = `${msg.content.body} ${attNames}`;
    }
    if (msg.replyTo?.excerpt) {
      hay = `${hay} ${msg.replyTo.excerpt}`;
    }
    if (hay.toLowerCase().includes(q)) {
      matches.push(msg.messageId);
    }
  }
  return matches;
}

export function filterConversationsByQuery<T extends ConversationSummary>(
  items: readonly T[],
  query: string,
  opts: {
    getTitle: (conv: T) => string;
    getPreview?: (conv: T) => string;
    getMessages?: (conv: T) => readonly ConversationMessage[] | undefined;
  },
): T[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...items];
  return items.filter((conv) => {
    if (opts.getTitle(conv).toLowerCase().includes(q)) return true;
    if (conv.conversationId.toLowerCase().includes(q)) return true;
    const preview = opts.getPreview?.(conv) ?? "";
    if (preview.toLowerCase().includes(q)) return true;
    const msgs = opts.getMessages?.(conv);
    if (msgs && findMatchingMessageIds(msgs, q).length > 0) return true;
    return false;
  });
}
