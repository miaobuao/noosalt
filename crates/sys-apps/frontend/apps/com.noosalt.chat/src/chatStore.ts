import type {
  CallOptions,
  DomainsServiceConnection,
  MemberInfo,
  NoosaltApi,
  VfsLogEvent,
} from "@noosalt/sdk";
import {
  clampMessageLimit,
  slugifyChannelName,
  sortMessagesChronologically,
  type ConversationAttachmentRef,
  type ConversationKind,
  type ConversationMessage,
  type ConversationReceiptWatermark,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type PrivateConversationSummary,
  type SpaceChannelSummary,
} from "./chatModel.ts";

export const CHAT_APP_TAG = "com.noosalt.chat";
export const SPACE_CHANNELS_ROOT = "/data/channels";
const MAX_FUTURE_CLOCK_SKEW_MS = 5 * 60 * 1000;
const textDecoder = new TextDecoder();
const HEX_64_RE = /^[0-9a-f]{64}$/;

const mountedChildCacheByConn = new WeakMap<
  DomainsServiceConnection,
  Map<string, { mountPoint: string; writable: boolean }>
>();

function getMountedChildCache(
  conn: DomainsServiceConnection,
): Map<string, { mountPoint: string; writable: boolean }> {
  let map = mountedChildCacheByConn.get(conn);
  if (!map) {
    map = new Map();
    mountedChildCacheByConn.set(conn, map);
  }
  return map;
}

function isNotFoundError(err: unknown): boolean {
  if (!err) return false;
  const code = (err as { code?: unknown }).code;
  if (code === "NotFound") return true;
  return String(err).includes("NotFound");
}

export function isSafeConversationAttachmentPath(
  path: string,
  conversationRootPath: string,
): boolean {
  if (!path || path.includes("\\") || path.includes("\0") || path.includes("//")) {
    return false;
  }
  const root = conversationRootPath.trim().replace(/\/+$/, "");
  if (!root || !root.startsWith("/")) return false;
  const prefix = `${root}/attachments/`;
  if (!path.startsWith(prefix)) return false;
  const fileSegment = path.slice(prefix.length);
  if (
    !fileSegment ||
    fileSegment === "." ||
    fileSegment === ".." ||
    fileSegment.includes("/")
  ) {
    return false;
  }
  return true;
}

export type ChatVfs = Pick<
  NoosaltApi["vfs"],
  "mkdir" | "readdir" | "readText" | "writeText" | "createLog" | "appendLog" | "readLog"
>;

interface ChannelMetaV1 {
  schema_version: 1;
  conversationId: string;
  kind: ConversationKind;
  title: string;
  createdAtMs: number;
}

interface MessagePayloadV1 {
  schema_version: 1;
  messageId: string;
  body: string;
  sentAtMs: number;
  attachments?: ConversationAttachmentRef[];
}

interface ReceiptFileV1 {
  schema_version: 1;
  userHex: string;
  upToMessageId: string;
  upToSentAtMs: number;
  updatedAtMs: number;
}

async function ensureDir(vfs: Pick<ChatVfs, "mkdir">, path: string): Promise<void> {
  try {
    await vfs.mkdir(path);
  } catch {
    // Directory already exists or read-only.
  }
}

async function ensureLog(vfs: Pick<ChatVfs, "createLog">, path: string): Promise<void> {
  try {
    await vfs.createLog(path, { flags: 0 });
  } catch {
    // AppendLog already exists.
  }
}

function clampSentAtMs(raw: unknown, nowMs: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return 0;
  const maxAllowed = nowMs + MAX_FUTURE_CLOCK_SKEW_MS;
  return n > maxAllowed ? maxAllowed : n;
}

function parseLogEventToMessage(
  ev: VfsLogEvent,
  conversationRootPath: string,
  selfUserHex?: string,
  nowMs = Date.now(),
): ConversationMessage | null {
  if (ev.redacted || ev.body.byteLength === 0) {
    return null;
  }
  try {
    const parsed = JSON.parse(textDecoder.decode(ev.body)) as Partial<MessagePayloadV1>;
    if (!parsed || typeof parsed.messageId !== "string" || !parsed.messageId) {
      return null;
    }
    const attachments: ConversationAttachmentRef[] = Array.isArray(parsed.attachments)
      ? parsed.attachments
          .filter(
            (a): a is ConversationAttachmentRef =>
              Boolean(a) &&
              typeof a.name === "string" &&
              typeof a.path === "string" &&
              isSafeConversationAttachmentPath(a.path, conversationRootPath),
          )
          .map((a) => ({
            name: a.name,
            path: a.path,
            size: Number(a.size) || 0,
          }))
      : [];
    const cleanSelf = (selfUserHex ?? "").trim().toLowerCase();
    const isSelfAuthor =
      Boolean(cleanSelf) && ev.authorUserHex.trim().toLowerCase() === cleanSelf;
    return {
      messageId: parsed.messageId,
      recordHex: ev.latestRecordHex,
      authorUserHex: ev.authorUserHex,
      body: typeof parsed.body === "string" ? parsed.body : "",
      sentAtMs: clampSentAtMs(parsed.sentAtMs, nowMs),
      attachments,
      deliveryStatus: isSelfAuthor ? "Pending" : "Delivered",
    };
  } catch {
    return null;
  }
}

async function ensureGeneralChannel(
  vfs: ChatVfs,
  canWriteSpace: boolean,
  channelsRoot = SPACE_CHANNELS_ROOT,
): Promise<void> {
  if (!canWriteSpace) return;
  await ensureDir(vfs, channelsRoot);
  const genDir = `${channelsRoot}/general`;
  await ensureDir(vfs, genDir);
  try {
    await vfs.readText(`${genDir}/meta.json`);
  } catch {
    const meta: ChannelMetaV1 = {
      schema_version: 1,
      conversationId: "channel:general",
      kind: "SpaceChannel",
      title: "#general",
      createdAtMs: Date.now(),
    };
    await vfs.writeText(`${genDir}/meta.json`, JSON.stringify(meta)).catch(() => {});
  }
  await ensureLog(vfs, `${genDir}/messages`);
}

export async function listAllConversations(params: {
  vfs: ChatVfs;
  domainsConn: DomainsServiceConnection;
  spaceHex: string;
  canWriteSpace: boolean;
  members: MemberInfo[];
  channelsRoot?: string;
}): Promise<ConversationSummary[]> {
  const { vfs, domainsConn, spaceHex, canWriteSpace, members } = params;
  const channelsRoot = params.channelsRoot ?? SPACE_CHANNELS_ROOT;
  await ensureGeneralChannel(vfs, canWriteSpace, channelsRoot);

  const memberHexes = members.map((m) => m.userHex.trim().toLowerCase());
  const out: ConversationSummary[] = [];

  // 1. Space Channels under <channelsRoot>/<slug>/
  try {
    const entries = await vfs.readdir(channelsRoot);
    for (const entry of entries) {
      if (entry.kind !== "Directory") continue;
      if (
        !entry.name ||
        entry.name === "." ||
        entry.name === ".." ||
        entry.name.includes(":") ||
        entry.name.includes("/") ||
        entry.name.includes("\\")
      ) {
        continue;
      }
      const rootPath = `${channelsRoot}/${entry.name}`;
      let title = `#${entry.name}`;
      let createdAtMs = 0;
      const conversationId = `channel:${entry.name}`;
      try {
        const raw = await vfs.readText(`${rootPath}/meta.json`);
        const meta = JSON.parse(raw) as Partial<ChannelMetaV1>;
        if (typeof meta.title === "string" && meta.title.trim()) {
          title = meta.title.trim();
        }
        if (typeof meta.createdAtMs === "number") {
          createdAtMs = meta.createdAtMs;
        }
      } catch {
        // Use directory fallback metadata.
      }
      out.push({
        conversationId,
        kind: "SpaceChannel",
        parentSpaceHex: spaceHex,
        rootPath,
        title,
        participantUserHexes: memberHexes,
        createdAtMs,
      });
    }
  } catch (err) {
    if (!isNotFoundError(err)) {
      throw err;
    }
  }

  // 2. Private DM & Group child domains via com.noosalt.domains@1
  const mountCache = getMountedChildCache(domainsConn);
  const res = await domainsConn.call("listChildren", {
    appTag: CHAT_APP_TAG,
    ...(spaceHex ? { spaceHex } : {}),
  });
  const children = Array.isArray(res?.domains) ? res.domains : [];
  for (const child of children) {
    const domainHex = String(child.domainHex || "").trim().toLowerCase();
    if (!domainHex) continue;
    const desiredWritable = !child.parentAccessBlocked && !child.frozen;
    const cached = mountCache.get(domainHex);
    let mountPoint = cached?.mountPoint || child.mountPoint || `/domains/${domainHex}`;
    if (!cached || cached.writable !== desiredWritable) {
      try {
        const mounted = await domainsConn.call("mountChild", {
          domainHex,
          writable: desiredWritable,
          ...(spaceHex ? { spaceHex } : {}),
        });
        if (mounted?.mountPoint) {
          mountPoint = mounted.mountPoint;
        }
        mountCache.set(domainHex, {
          mountPoint,
          writable:
            typeof mounted?.writable === "boolean" ? mounted.writable : desiredWritable,
        });
      } catch {
        // Keep default mount path if read-only or not yet mountable.
      }
    }
    const participants = (child.members || []).map((m) =>
      String(m.userHex || "").trim().toLowerCase(),
    );
    let kind: "Dm" | "PrivateGroup" = participants.length <= 2 ? "Dm" : "PrivateGroup";
    let title = child.label?.trim() || (kind === "Dm" ? "Direct Message" : "Private Group");
    let createdAtMs = 0;
    try {
      const raw = await vfs.readText(`${mountPoint}/meta.json`);
      const meta = JSON.parse(raw) as Partial<ChannelMetaV1>;
      let metaCreatorTrusted = true;
      const ownerHex = (child.ownerHex || "").trim().toLowerCase();
      if (ownerHex) {
        try {
          const rootEntries = await vfs.readdir(mountPoint);
          const metaEntry = rootEntries.find((e) => e.name === "meta.json");
          const creator = (metaEntry?.creatorUserHex || "").trim().toLowerCase();
          if (creator && creator !== ownerHex) {
            metaCreatorTrusted = false;
          }
        } catch {
          // Ignore readdir error; keep default participant-count kind.
        }
      }
      if (
        participants.length <= 2 &&
        metaCreatorTrusted &&
        (meta.kind === "Dm" || meta.kind === "PrivateGroup")
      ) {
        kind = meta.kind;
      }
      if (typeof meta.title === "string" && meta.title.trim()) {
        title = meta.title.trim();
      }
      if (typeof meta.createdAtMs === "number") {
        createdAtMs = meta.createdAtMs;
      }
    } catch {
      // Child domain may still be syncing metadata.
    }
    out.push({
      conversationId: `priv:${domainHex}`,
      kind,
      domainHex,
      parentSpaceHex: spaceHex,
      rootPath: mountPoint,
      title,
      participantUserHexes: participants,
      createdAtMs,
      parentAccessBlocked: Boolean(child.parentAccessBlocked || child.frozen),
      removedParticipantHexes: Array.isArray(child.removedMembers)
        ? child.removedMembers
        : [],
    });
  }

  return out;
}

export async function createSpaceChannel(params: {
  vfs: ChatVfs;
  spaceHex: string;
  rawTitle: string;
  members: MemberInfo[];
  channelsRoot?: string;
}): Promise<SpaceChannelSummary> {
  const { vfs, spaceHex, rawTitle, members } = params;
  const channelsRoot = params.channelsRoot ?? SPACE_CHANNELS_ROOT;
  const slug = slugifyChannelName(rawTitle);
  const title = rawTitle.trim().startsWith("#") ? rawTitle.trim() : `#${rawTitle.trim() || slug}`;
  await ensureDir(vfs, channelsRoot);
  const rootPath = `${channelsRoot}/${slug}`;
  await ensureDir(vfs, rootPath);
  let createdAtMs = Date.now();
  const conversationId = `channel:${slug}`;
  let resolvedTitle = title;
  let existingFound = false;
  try {
    const existingRaw = await vfs.readText(`${rootPath}/meta.json`);
    const existingMeta = JSON.parse(existingRaw) as Partial<ChannelMetaV1>;
    if (existingMeta && existingMeta.schema_version === 1) {
      existingFound = true;
      if (typeof existingMeta.title === "string" && existingMeta.title.trim()) {
        resolvedTitle = existingMeta.title.trim();
      }
      if (typeof existingMeta.createdAtMs === "number") {
        createdAtMs = existingMeta.createdAtMs;
      }
    }
  } catch (err) {
    if (!isNotFoundError(err)) {
      throw err;
    }
  }
  if (!existingFound) {
    const meta: ChannelMetaV1 = {
      schema_version: 1,
      conversationId,
      kind: "SpaceChannel",
      title: resolvedTitle,
      createdAtMs,
    };
    await vfs.writeText(`${rootPath}/meta.json`, JSON.stringify(meta));
  }
  await ensureLog(vfs, `${rootPath}/messages`);
  return {
    conversationId,
    kind: "SpaceChannel",
    parentSpaceHex: spaceHex,
    rootPath,
    title: resolvedTitle,
    participantUserHexes: members.map((m) => m.userHex.trim().toLowerCase()),
    createdAtMs,
  };
}

export async function createPrivateConversation(params: {
  vfs: ChatVfs;
  domainsConn: DomainsServiceConnection;
  spaceHex: string;
  kind: "Dm" | "PrivateGroup";
  title?: string | null;
  participantUserHexes: string[];
}): Promise<PrivateConversationSummary> {
  const { vfs, domainsConn, spaceHex, kind, participantUserHexes } = params;
  const label =
    (params.title || "").trim() ||
    (kind === "Dm" ? "Direct Message" : "Private Group");
  const snap = await domainsConn.call("createChild", {
    label,
    appTag: CHAT_APP_TAG,
    memberUserHexes: participantUserHexes,
    mount: true,
    ...(spaceHex ? { spaceHex } : {}),
  });
  const domainHex = String(snap.domainHex || "").trim().toLowerCase();
  const rootPath = snap.mountPoint || `/domains/${domainHex}`;
  if (domainHex) {
    getMountedChildCache(domainsConn).set(domainHex, {
      mountPoint: rootPath,
      writable: !snap.parentAccessBlocked && !snap.frozen,
    });
  }
  const createdAtMs = Date.now();
  const conversationId = `priv:${domainHex}`;
  const meta: ChannelMetaV1 = {
    schema_version: 1,
    conversationId,
    kind,
    title: label,
    createdAtMs,
  };
  await vfs.writeText(`${rootPath}/meta.json`, JSON.stringify(meta));
  await ensureLog(vfs, `${rootPath}/messages`);
  const participants = (snap.members || []).map((m) =>
    String(m.userHex || "").trim().toLowerCase(),
  );
  return {
    conversationId,
    kind,
    domainHex,
    parentSpaceHex: spaceHex,
    rootPath,
    title: label,
    participantUserHexes: participants,
    createdAtMs,
    parentAccessBlocked: Boolean(snap.parentAccessBlocked || snap.frozen),
    removedParticipantHexes: Array.isArray(snap.removedMembers)
      ? snap.removedMembers
      : [],
  };
}

export async function listConversationMessages(
  vfs: ChatVfs,
  conv: ConversationSummary,
  limit?: number,
  selfUserHex?: string,
): Promise<ConversationMessage[]> {
  const safeLimit = clampMessageLimit(limit);
  try {
    const page = await vfs.readLog(`${conv.rootPath}/messages`, {
      limit: safeLimit,
      direction: "Backward",
    });
    const parsed: ConversationMessage[] = [];
    for (const ev of page.events || []) {
      const msg = parseLogEventToMessage(ev, conv.rootPath, selfUserHex);
      if (msg) parsed.push(msg);
    }
    return sortMessagesChronologically(parsed);
  } catch (err) {
    if (isNotFoundError(err)) {
      return [];
    }
    throw err;
  }
}

export async function appendConversationMessage(
  vfs: ChatVfs,
  conv: ConversationSummary,
  input: {
    clientMessageId: string;
    body: string;
    attachments?: ConversationAttachmentRef[];
  },
  opts?: CallOptions,
): Promise<ConversationMessage> {
  const messagesPath = `${conv.rootPath}/messages`;
  await ensureLog(vfs, messagesPath);
  const sentAtMs = Date.now();
  const safeAttachments = (input.attachments ?? []).filter((a) =>
    isSafeConversationAttachmentPath(a.path, conv.rootPath),
  );
  const payload: MessagePayloadV1 = {
    schema_version: 1,
    messageId: input.clientMessageId,
    body: input.body,
    sentAtMs,
    ...(safeAttachments.length > 0 ? { attachments: safeAttachments } : {}),
  };
  const ev = await vfs.appendLog(messagesPath, JSON.stringify(payload), opts);
  return {
    messageId: payload.messageId,
    recordHex: ev.latestRecordHex,
    authorUserHex: ev.authorUserHex,
    body: payload.body,
    sentAtMs,
    attachments: safeAttachments,
    deliveryStatus: "Pending",
  };
}

export async function readConversationReceipts(
  vfs: ChatVfs,
  conv: ConversationSummary,
): Promise<ConversationReceiptsResult> {
  const receiptsDir = `${conv.rootPath}/receipts`;
  const read: ConversationReceiptWatermark[] = [];
  try {
    const entries = await vfs.readdir(receiptsDir);
    for (const entry of entries) {
      if (entry.kind !== "File" || !entry.name.endsWith(".json")) continue;
      try {
        const raw = await vfs.readText(`${receiptsDir}/${entry.name}`);
        const parsed = JSON.parse(raw) as Partial<ReceiptFileV1>;
        const userHex =
          typeof parsed?.userHex === "string" ? parsed.userHex.trim().toLowerCase() : "";
        const entryCreator = (entry.creatorUserHex ?? "").trim().toLowerCase();
        if (
          parsed &&
          parsed.schema_version === 1 &&
          HEX_64_RE.test(userHex) &&
          entry.name.toLowerCase() === `${userHex}.json` &&
          (!entryCreator || entryCreator === userHex) &&
          typeof parsed.upToMessageId === "string"
        ) {
          read.push({
            userHex,
            upToMessageId: parsed.upToMessageId,
            upToSentAtMs: Number(parsed.upToSentAtMs) || 0,
          });
        }
      } catch {
        // Ignore malformed receipt files.
      }
    }
  } catch (err) {
    if (!isNotFoundError(err)) {
      throw err;
    }
  }
  return { delivered: read, read };
}

export async function writeConversationReadReceipt(
  vfs: ChatVfs,
  conv: PrivateConversationSummary,
  selfUserHex: string,
  upToMessageId: string,
  upToSentAtMs: number,
): Promise<void> {
  const cleanSelf = selfUserHex.trim().toLowerCase();
  if (!cleanSelf || conv.parentAccessBlocked) return;
  const receiptsDir = `${conv.rootPath}/receipts`;
  await ensureDir(vfs, receiptsDir);
  const record: ReceiptFileV1 = {
    schema_version: 1,
    userHex: cleanSelf,
    upToMessageId,
    upToSentAtMs,
    updatedAtMs: Date.now(),
  };
  await vfs.writeText(`${receiptsDir}/${cleanSelf}.json`, JSON.stringify(record));
}
