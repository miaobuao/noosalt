import type { BoardBackground } from "@spacekernel/board";
import type { ImageMeta } from "@spacekernel/media-viewer";
import { compareCodeUnits } from "@spacekernel/sdk";
import type { ConversationAudioMeta } from "./audioCodec.ts";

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

export interface ConversationMessage {
  messageId: string;
  recordHex: string;
  authorUserHex: string;
  sentAtMs: number;
  content: MessageContent;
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
    return compareCodeUnits(a.title, b.title);
  });

  dms.sort(
    (a, b) =>
      b.createdAtMs - a.createdAtMs ||
      compareCodeUnits(a.conversationId, b.conversationId),
  );
  groups.sort(
    (a, b) =>
      b.createdAtMs - a.createdAtMs ||
      compareCodeUnits(a.conversationId, b.conversationId),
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
