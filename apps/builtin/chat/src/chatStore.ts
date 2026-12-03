import {
  sanitizeBoardBackground,
  type BoardBackground,
} from "@spacekernel/board";
import { sanitizeImageMeta } from "@spacekernel/media-viewer";
import {
  SpaceKernelError,
  compareCodeUnits,
  isConflictFsError,
  isNotFoundFsError,
  isVersionTooNewError,
  parseVersionedJson,
  serializeVersionedJson,
  type CallOptions,
  type DomainsServiceConnection,
  type MemberInfo,
  type SpaceKernelApi,
  type SpaceStatusSummary,
  type FsLogEvent,
} from "@spacekernel/sdk";
import { sanitizeAudioMeta } from "./audioCodec.ts";
import {
  boardBundlePath,
  boardShardDir,
  canEditMessage,
  canRedactMessage,
  clampMessageLimit,
  findOwnReactionEvent,
  formatReactionMonthBucket,
  generateBoardId,
  pickNewerReadWatermark,
  reactionShardDir,
  reactionShardPath,
  reactionTokenKey,
  relativeBoardBundlePath,
  resolveWireBoardBundlePath,
  sanitizeBoardId,
  sanitizeMentionUserHexes,
  sanitizeMessageReplyRef,
  sanitizeReactionShardMessageId,
  sanitizeReactionToken,
  slugifyChannelName,
  sortMessagesChronologically,
  type ConversationAttachmentRef,
  type ConversationKind,
  type ConversationMessage,
  type ConversationReactionEvent,
  type ConversationReceiptWatermark,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type MessageContent,
  type MessageReplyRef,
  type PrivateConversationSummary,
  type ReactionOp,
  type ReactionToken,
  type ReadWatermark,
  type SpaceChannelSummary,
} from "./chatModel.ts";

export const SPACE_CHANNELS_ROOT = "/data/Chats";

export function spaceChannelsRoot(spaceHex: string): string {
  return `/spaces/${spaceHex.trim().toLowerCase()}/data/Chats`;
}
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

function isSafeSingleAttachmentSegment(fileSegment: string): boolean {
  return Boolean(
    fileSegment &&
      fileSegment !== "." &&
      fileSegment !== ".." &&
      !fileSegment.includes("/") &&
      !fileSegment.includes("\\") &&
      !fileSegment.includes("\0"),
  );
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
  return isSafeSingleAttachmentSegment(path.slice(prefix.length));
}

export function toWireConversationAttachmentPath(
  path: string,
  conversationRootPath: string,
): string | null {
  if (!path || path.includes("\\") || path.includes("\0") || path.includes("//")) {
    return null;
  }
  if (path.startsWith("attachments/")) {
    const seg = path.slice("attachments/".length);
    return isSafeSingleAttachmentSegment(seg) ? `attachments/${seg}` : null;
  }
  if (!isSafeConversationAttachmentPath(path, conversationRootPath)) {
    return null;
  }
  const root = conversationRootPath.trim().replace(/\/+$/, "");
  const seg = path.slice(`${root}/attachments/`.length);
  return `attachments/${seg}`;
}

export function resolveWireConversationAttachmentPath(
  rawPath: string,
  conversationRootPath: string,
): string | null {
  if (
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
  if (!rawPath.startsWith("attachments/")) return null;
  const seg = rawPath.slice("attachments/".length);
  if (!isSafeSingleAttachmentSegment(seg)) return null;
  return `${root}/attachments/${seg}`;
}

export type ChatFs = Pick<
  SpaceKernelApi["fs"],
  | "mkdir"
  | "readdir"
  | "readText"
  | "writeText"
  | "log"
> &
  Partial<Pick<SpaceKernelApi["fs"], "stat">> & {
    versions?: Partial<Pick<SpaceKernelApi["fs"]["versions"], "writeCas">>;
  };

const CHANNEL_META_KNOWN_KEYS = new Set([
  "schema_version",
  "conversationId",
  "kind",
  "title",
  "createdAtMs",
]);

const RECEIPT_FILE_KNOWN_KEYS = new Set([
  "schema_version",
  "userHex",
  "upToMessageId",
  "upToSentAtMs",
  "updatedAtMs",
]);

const MAX_RECEIPT_CAS_RETRIES = 6;

interface ChannelMetaV1 {
  schema_version: 1;
  conversationId: string;
  kind: ConversationKind;
  title: string;
  createdAtMs: number;
}

type WireMessageContentV1 =
  | {
      kind: "text";
      body: string;
      attachments?: ConversationAttachmentRef[];
    }
  | {
      kind: "board";
      boardId: string;
      title: string;
      bundlePath: string;
      background: BoardBackground;
    };

interface MessagePayloadV1 {
  schema_version: 1;
  messageId: string;
  sentAtMs: number;
  editedAtMs?: number;
  replyTo?: MessageReplyRef;
  mentions?: string[];
  content: WireMessageContentV1;
}

interface ReactionPayloadV1 {
  schema_version: 1;
  targetMessageId: string;
  reaction: ReactionToken;
  op: ReactionOp;
  sentAtMs: number;
}

interface ReceiptFileV1 {
  schema_version: 1;
  userHex: string;
  upToMessageId: string;
  upToSentAtMs: number;
  updatedAtMs: number;
}

async function ensureDir(fs: Pick<ChatFs, "mkdir">, path: string): Promise<void> {
  try {
    await fs.mkdir(path);
  } catch {
    // Directory already exists or read-only.
  }
}

async function ensureLog(fs: Pick<ChatFs, "log">, path: string): Promise<void> {
  try {
    await fs.log.create(path, { flags: 0 });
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

function sanitizeWireContent(
  raw: unknown,
  conversationRootPath: string,
): MessageContent | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (obj.kind === "text") {
    const attachments: ConversationAttachmentRef[] = [];
    if (Array.isArray(obj.attachments)) {
      for (const a of obj.attachments) {
        if (!a || typeof a !== "object") continue;
        const rec = a as Record<string, unknown>;
        if (typeof rec.name !== "string" || typeof rec.path !== "string") continue;
        const resolvedPath = resolveWireConversationAttachmentPath(
          rec.path,
          conversationRootPath,
        );
        if (!resolvedPath) continue;
        const audioMeta = sanitizeAudioMeta(rec.audioMeta);
        const imageMeta = sanitizeImageMeta(rec.imageMeta);
        attachments.push({
          name: rec.name,
          path: resolvedPath,
          size: Number(rec.size) || 0,
          ...(audioMeta ? { audioMeta } : {}),
          ...(imageMeta ? { imageMeta } : {}),
        });
      }
    }
    return {
      kind: "text",
      body: typeof obj.body === "string" ? obj.body : "",
      attachments,
    };
  }
  if (obj.kind === "board") {
    const boardId = sanitizeBoardId(obj.boardId);
    if (!boardId) return null;
    const resolvedBundlePath = resolveWireBoardBundlePath(
      obj.bundlePath,
      conversationRootPath,
    );
    if (!resolvedBundlePath) {
      return null;
    }
    const rawTitle = typeof obj.title === "string" ? obj.title.trim() : "";
    const title = rawTitle.slice(0, 96);
    return {
      kind: "board",
      boardId,
      title,
      bundlePath: resolvedBundlePath,
      background: sanitizeBoardBackground(obj.background),
    };
  }
  return null;
}

function parseLogEventToMessage(
  ev: FsLogEvent,
  conversationRootPath: string,
  selfUserHex?: string,
  nowMs = Date.now(),
): ConversationMessage | null {
  if (ev.redacted || ev.body.byteLength === 0) {
    return null;
  }
  try {
    const parsed = JSON.parse(textDecoder.decode(ev.body)) as Partial<MessagePayloadV1>;
    if (
      !parsed ||
      parsed.schema_version !== 1 ||
      typeof parsed.messageId !== "string" ||
      !parsed.messageId
    ) {
      return null;
    }
    const content = sanitizeWireContent(parsed.content, conversationRootPath);
    if (!content) return null;
    const cleanSelf = (selfUserHex ?? "").trim().toLowerCase();
    const isSelfAuthor =
      Boolean(cleanSelf) && ev.authorUserHex.trim().toLowerCase() === cleanSelf;
    const editedAtMs =
      typeof parsed.editedAtMs === "number" &&
      Number.isFinite(parsed.editedAtMs) &&
      parsed.editedAtMs > 0
        ? clampSentAtMs(parsed.editedAtMs, nowMs)
        : undefined;
    const replyTo = sanitizeMessageReplyRef(parsed.replyTo) ?? undefined;
    const mentions = sanitizeMentionUserHexes(parsed.mentions);
    return {
      messageId: parsed.messageId,
      recordHex: ev.latestRecordHex,
      authorUserHex: ev.authorUserHex,
      sentAtMs: clampSentAtMs(parsed.sentAtMs, nowMs),
      ...(editedAtMs !== undefined ? { editedAtMs } : {}),
      ...(replyTo ? { replyTo } : {}),
      ...(mentions.length > 0 ? { mentions } : {}),
      content,
      deliveryStatus: isSelfAuthor ? "Pending" : "Delivered",
      subkeyOwnerHex: String(ev.subkeyOwnerHex || "").trim().toLowerCase(),
      subkeyNonceHex: String(ev.subkeyNonceHex || "").trim().toLowerCase(),
      activeRecordHexes: Array.isArray(ev.activeRecordHexes)
        ? ev.activeRecordHexes.map((h) => String(h))
        : ev.latestRecordHex
          ? [ev.latestRecordHex]
          : [],
    };
  } catch {
    return null;
  }
}

function normalizeDefaultChannelTitle(raw?: string): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "#general";
  return trimmed.startsWith("#") ? trimmed : `#${trimmed}`;
}

function parseChannelMetaJson(raw: string): Partial<ChannelMetaV1> {
  return parseVersionedJson(raw, {
    documentName: "channel meta",
    knownKeys: CHANNEL_META_KNOWN_KEYS,
    validate: (obj) => obj as Partial<ChannelMetaV1>,
  }).data;
}

const inflightGeneralInitByFs = new WeakMap<object, Map<string, Promise<void>>>();

async function ensureGeneralChannel(
  fs: ChatFs,
  canWriteSpace: boolean,
  channelsRoot = SPACE_CHANNELS_ROOT,
  defaultChannelTitle?: string,
): Promise<void> {
  if (!canWriteSpace) return;
  let perRoot = inflightGeneralInitByFs.get(fs as object);
  if (!perRoot) {
    perRoot = new Map();
    inflightGeneralInitByFs.set(fs as object, perRoot);
  }
  const existing = perRoot.get(channelsRoot);
  if (existing) {
    return existing;
  }
  const task = (async () => {
    await ensureDir(fs, channelsRoot);
    const genDir = `${channelsRoot}/general`;
    await ensureDir(fs, genDir);
    let shouldWriteMeta = false;
    try {
      await fs.readText(`${genDir}/meta.json`);
    } catch (err) {
      if (isNotFoundFsError(err)) {
        shouldWriteMeta = true;
      }
    }
    if (shouldWriteMeta) {
      const meta: ChannelMetaV1 = {
        schema_version: 1,
        conversationId: "channel:general",
        kind: "SpaceChannel",
        title: normalizeDefaultChannelTitle(defaultChannelTitle),
        createdAtMs: Date.now(),
      };
      await fs
        .writeText(
          `${genDir}/meta.json`,
          serializeVersionedJson(meta as unknown as Record<string, unknown>),
        )
        .catch(() => {});
    }
    await ensureLog(fs, `${genDir}/messages`);
  })().finally(() => {
    perRoot?.delete(channelsRoot);
  });
  perRoot.set(channelsRoot, task);
  return task;
}

export async function listDirectMessageSpaces(params: {
  fs: ChatFs;
  spaces: SpaceStatusSummary[];
  listSpaceMembers: (spaceHex: string) => Promise<MemberInfo[]>;
  defaultChannelTitle?: string;
}): Promise<PrivateConversationSummary[]> {
  const { fs, spaces, listSpaceMembers } = params;
  const out: PrivateConversationSummary[] = [];
  for (const sp of spaces) {
    if (sp.isPersonal || sp.memberCount !== 2) continue;
    const hex = String(sp.spaceHex || "").trim().toLowerCase();
    if (!HEX_64_RE.test(hex)) continue;
    const channelsRoot = spaceChannelsRoot(hex);
    const rootPath = `${channelsRoot}/general`;
    let createdAtMs = 0;
    try {
      const raw = await fs.readText(`${rootPath}/meta.json`);
      const meta = parseChannelMetaJson(raw);
      if (typeof meta.createdAtMs === "number") {
        createdAtMs = meta.createdAtMs;
      }
    } catch {
      // Metadata may still be syncing.
    }
    const members = await listSpaceMembers(hex).catch(() => [] as MemberInfo[]);
    const participants = members
      .map((m) => String(m.userHex || "").trim().toLowerCase())
      .filter(Boolean);
    out.push({
      conversationId: `dm-space:${hex}`,
      kind: "Dm",
      domainHex: hex,
      parentSpaceHex: hex,
      rootPath,
      title: sp.name?.trim() || "Direct Message",
      participantUserHexes: participants,
      createdAtMs,
      parentAccessBlocked: false,
      removedParticipantHexes: [],
    });
  }
  return out;
}

export async function listAllConversations(params: {
  fs: ChatFs;
  domainsConn: DomainsServiceConnection;
  spaceHex: string;
  canWriteSpace: boolean;
  members: MemberInfo[];
  channelsRoot?: string;
  defaultChannelTitle?: string;
  dmSpaces?: PrivateConversationSummary[];
}): Promise<ConversationSummary[]> {
  const {
    fs,
    domainsConn,
    spaceHex,
    canWriteSpace,
    members,
    defaultChannelTitle,
    dmSpaces = [],
  } = params;
  const channelsRoot = params.channelsRoot ?? SPACE_CHANNELS_ROOT;
  await ensureGeneralChannel(fs, canWriteSpace, channelsRoot, defaultChannelTitle);

  const memberHexes = members.map((m) => m.userHex.trim().toLowerCase());
  const out: ConversationSummary[] = [];

  // 1. Space Channels under <channelsRoot>/<slug>/
  try {
    const entries = await fs.readdir(channelsRoot);
    const seenChannelIds = new Set<string>();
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
      const conversationId = `channel:${entry.name}`;
      if (seenChannelIds.has(conversationId)) continue;
      seenChannelIds.add(conversationId);
      const rootPath = `${channelsRoot}/${entry.name}`;
      let title = `#${entry.name}`;
      let createdAtMs = 0;
      try {
        const raw = await fs.readText(`${rootPath}/meta.json`);
        const meta = parseChannelMetaJson(raw);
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
    if (!isNotFoundFsError(err)) {
      throw err;
    }
  }

  // 2. Space private channels via sys.domains@1 (ManagedChild)
  const mountCache = getMountedChildCache(domainsConn);
  const res = await domainsConn.call(
    "listChildren",
    spaceHex ? { spaceHex } : {},
  );
  const children = Array.isArray(res?.domains) ? res.domains : [];
  for (const child of children) {
    const domainHex = String(child.domainHex || "").trim().toLowerCase();
    if (!domainHex) continue;
    const desiredWritable = !child.parentAccessBlocked;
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
      const raw = await fs.readText(`${mountPoint}/meta.json`);
      const meta = parseChannelMetaJson(raw);
      let metaCreatorTrusted = true;
      const ownerHex = (child.ownerHex || "").trim().toLowerCase();
      if (ownerHex) {
        try {
          const rootEntries = await fs.readdir(mountPoint);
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
      parentAccessBlocked: Boolean(child.parentAccessBlocked),
      removedParticipantHexes: Array.isArray(child.removedMembers)
        ? child.removedMembers
        : [],
    });
  }

  // 3. Sovereign 1:1 Direct Message Root Spaces (aggregated under Direct Messages)
  const seenIds = new Set(out.map((c) => c.conversationId));
  for (const dm of dmSpaces) {
    if (!seenIds.has(dm.conversationId)) {
      seenIds.add(dm.conversationId);
      out.push(dm);
    }
  }

  return out;
}

export async function createSpaceChannel(params: {
  fs: ChatFs;
  spaceHex: string;
  rawTitle: string;
  members: MemberInfo[];
  channelsRoot?: string;
}): Promise<SpaceChannelSummary> {
  const { fs, spaceHex, rawTitle, members } = params;
  const channelsRoot = params.channelsRoot ?? SPACE_CHANNELS_ROOT;
  const slug = slugifyChannelName(rawTitle);
  const title = rawTitle.trim().startsWith("#") ? rawTitle.trim() : `#${rawTitle.trim() || slug}`;
  await ensureDir(fs, channelsRoot);
  const rootPath = `${channelsRoot}/${slug}`;
  await ensureDir(fs, rootPath);
  let createdAtMs = Date.now();
  const conversationId = `channel:${slug}`;
  let resolvedTitle = title;
  let existingFound = false;
  try {
    const existingRaw = await fs.readText(`${rootPath}/meta.json`);
    const existingMeta = parseChannelMetaJson(existingRaw);
    existingFound = true;
    if (typeof existingMeta.title === "string" && existingMeta.title.trim()) {
      resolvedTitle = existingMeta.title.trim();
    }
    if (typeof existingMeta.createdAtMs === "number") {
      createdAtMs = existingMeta.createdAtMs;
    }
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    if (!isNotFoundFsError(err)) {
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
    await fs.writeText(
      `${rootPath}/meta.json`,
      serializeVersionedJson(meta as unknown as Record<string, unknown>),
    );
  }
  await ensureLog(fs, `${rootPath}/messages`);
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
  fs: ChatFs;
  domainsConn: DomainsServiceConnection;
  spaceHex: string;
  kind: "Dm" | "PrivateGroup";
  title?: string | null;
  participantUserHexes: string[];
}): Promise<PrivateConversationSummary> {
  const { fs, domainsConn, spaceHex, kind, participantUserHexes } = params;
  const label =
    (params.title || "").trim() ||
    (kind === "Dm" ? "Direct Message" : "Private Group");
  const snap = await domainsConn.call("createChild", {
    label,
    memberUserHexes: participantUserHexes,
    mount: true,
    ...(spaceHex ? { spaceHex } : {}),
  });
  const domainHex = String(snap.domainHex || "").trim().toLowerCase();
  const rootPath = snap.mountPoint || `/domains/${domainHex}`;
  if (domainHex) {
    getMountedChildCache(domainsConn).set(domainHex, {
      mountPoint: rootPath,
      writable: !snap.parentAccessBlocked,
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
  await fs.writeText(
    `${rootPath}/meta.json`,
    serializeVersionedJson(meta as unknown as Record<string, unknown>),
  );
  await ensureLog(fs, `${rootPath}/messages`);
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
    parentAccessBlocked: Boolean(snap.parentAccessBlocked),
    removedParticipantHexes: Array.isArray(snap.removedMembers)
      ? snap.removedMembers
      : [],
  };
}

export interface ConversationMessagesPage {
  messages: ConversationMessage[];
  nextCursor: string | null;
}

const MAX_EMPTY_CURSOR_SKIPS = 5;

export async function listConversationMessagesPage(
  fs: ChatFs,
  conv: ConversationSummary,
  opts?: {
    limit?: number;
    cursor?: string | null;
    selfUserHex?: string;
  },
): Promise<ConversationMessagesPage> {
  const safeLimit = clampMessageLimit(opts?.limit);
  let cursor = opts?.cursor ?? undefined;
  try {
    for (let attempt = 0; attempt <= MAX_EMPTY_CURSOR_SKIPS; attempt += 1) {
      const page = await fs.log.read(`${conv.rootPath}/messages`, {
        limit: safeLimit,
        direction: "Backward",
        ...(cursor ? { cursor } : {}),
      });
      const parsed: ConversationMessage[] = [];
      for (const ev of page.events || []) {
        const msg = parseLogEventToMessage(ev, conv.rootPath, opts?.selfUserHex);
        if (msg) parsed.push(msg);
      }
      const nextCursor =
        typeof page.nextCursor === "string" &&
        page.nextCursor.length > 0 &&
        page.nextCursor !== cursor
          ? page.nextCursor
          : null;
      if (parsed.length > 0 || !nextCursor) {
        return {
          messages: sortMessagesChronologically(parsed),
          nextCursor,
        };
      }
      cursor = nextCursor;
    }
    return { messages: [], nextCursor: cursor ?? null };
  } catch (err) {
    if (isNotFoundFsError(err)) {
      return { messages: [], nextCursor: null };
    }
    throw err;
  }
}

export async function listConversationMessages(
  fs: ChatFs,
  conv: ConversationSummary,
  limit?: number,
  selfUserHex?: string,
): Promise<ConversationMessage[]> {
  const page = await listConversationMessagesPage(fs, conv, {
    limit,
    selfUserHex,
  });
  return page.messages;
}

export type AppendMessageInput =
  | {
      clientMessageId: string;
      kind?: "text";
      body: string;
      attachments?: ConversationAttachmentRef[];
      replyTo?: MessageReplyRef | null;
      mentions?: string[];
    }
  | {
      clientMessageId: string;
      kind: "board";
      boardId?: string;
      title: string;
      background?: BoardBackground;
    };

function buildWireAttachmentsForConversation(
  attachments: readonly ConversationAttachmentRef[] | undefined,
  conversationRootPath: string,
): {
  wireAttachments: ConversationAttachmentRef[];
  resolvedAttachments: ConversationAttachmentRef[];
} {
  const wireAttachments: ConversationAttachmentRef[] = [];
  const resolvedAttachments: ConversationAttachmentRef[] = [];
  for (const a of attachments ?? []) {
    const wireRelPath = toWireConversationAttachmentPath(
      a.path,
      conversationRootPath,
    );
    if (!wireRelPath) continue;
    const resolvedPath = resolveWireConversationAttachmentPath(
      wireRelPath,
      conversationRootPath,
    );
    if (!resolvedPath) continue;
    const audioMeta = sanitizeAudioMeta(a.audioMeta);
    const imageMeta = sanitizeImageMeta(a.imageMeta);
    const common = {
      name: a.name,
      size: Number(a.size) || 0,
      ...(audioMeta ? { audioMeta } : {}),
      ...(imageMeta ? { imageMeta } : {}),
    };
    wireAttachments.push({ ...common, path: wireRelPath });
    resolvedAttachments.push({ ...common, path: resolvedPath });
  }
  return { wireAttachments, resolvedAttachments };
}

export async function appendConversationMessage(
  fs: ChatFs,
  conv: ConversationSummary,
  input: AppendMessageInput,
  opts?: CallOptions,
): Promise<ConversationMessage> {
  const cleanRoot = conv.rootPath.trim().replace(/\/+$/, "");
  if (cleanRoot.endsWith("/data/Chats/general")) {
    await ensureDir(fs, cleanRoot.slice(0, -"/general".length));
    await ensureDir(fs, cleanRoot);
  }
  const messagesPath = `${cleanRoot}/messages`;
  await ensureLog(fs, messagesPath);
  const sentAtMs = Date.now();

  let wireContent: WireMessageContentV1;
  let content: MessageContent;
  let replyTo: MessageReplyRef | undefined;
  let mentions: string[] = [];

  if (input.kind === "board") {
    const boardId = sanitizeBoardId(input.boardId) ?? generateBoardId();
    const root = conv.rootPath.trim().replace(/\/+$/, "");
    const shardDir = boardShardDir(root, sentAtMs);
    const bundleDir = boardBundlePath(root, sentAtMs, boardId);
    const wireBundlePath = relativeBoardBundlePath(sentAtMs, boardId);
    if (!bundleDir || !wireBundlePath) {
      throw new SpaceKernelError("InvalidInput", "Invalid board bundle path");
    }
    await ensureDir(fs, `${root}/boards`);
    await ensureDir(fs, shardDir);
    await ensureDir(fs, bundleDir);
    await ensureLog(fs, `${bundleDir}/ops`);
    const cleanTitle = input.title.trim().slice(0, 96);
    const background = sanitizeBoardBackground(input.background);
    wireContent = {
      kind: "board",
      boardId,
      title: cleanTitle,
      bundlePath: wireBundlePath,
      background,
    };
    content = {
      kind: "board",
      boardId,
      title: cleanTitle,
      bundlePath: bundleDir,
      background,
    };
  } else {
    const { wireAttachments, resolvedAttachments } =
      buildWireAttachmentsForConversation(input.attachments, conv.rootPath);
    replyTo = sanitizeMessageReplyRef(input.replyTo) ?? undefined;
    mentions = sanitizeMentionUserHexes(input.mentions);
    wireContent = {
      kind: "text",
      body: input.body,
      ...(wireAttachments.length > 0 ? { attachments: wireAttachments } : {}),
    };
    content = {
      kind: "text",
      body: input.body,
      attachments: resolvedAttachments,
    };
  }

  const payload: MessagePayloadV1 = {
    schema_version: 1,
    messageId: input.clientMessageId,
    sentAtMs,
    ...(replyTo ? { replyTo } : {}),
    ...(mentions.length > 0 ? { mentions } : {}),
    content: wireContent,
  };
  const ev = await fs.log.append(messagesPath, JSON.stringify(payload), opts);
  return {
    messageId: payload.messageId,
    recordHex: ev.latestRecordHex,
    authorUserHex: ev.authorUserHex,
    sentAtMs,
    ...(replyTo ? { replyTo } : {}),
    ...(mentions.length > 0 ? { mentions } : {}),
    content,
    deliveryStatus: "Pending",
    subkeyOwnerHex: String(ev.subkeyOwnerHex || "").trim().toLowerCase(),
    subkeyNonceHex: String(ev.subkeyNonceHex || "").trim().toLowerCase(),
    activeRecordHexes: Array.isArray(ev.activeRecordHexes)
      ? ev.activeRecordHexes.map((h) => String(h))
      : ev.latestRecordHex
        ? [ev.latestRecordHex]
        : [],
  };
}

const MAX_MESSAGE_LOOKUP_PAGES = 6;

function hasMutableSubkey(
  msg: Pick<
    ConversationMessage,
    "subkeyOwnerHex" | "subkeyNonceHex" | "activeRecordHexes"
  >,
): boolean {
  return Boolean(
    msg.subkeyOwnerHex &&
      msg.subkeyNonceHex &&
      Array.isArray(msg.activeRecordHexes) &&
      msg.activeRecordHexes.length > 0,
  );
}

async function findFreshMessageInLog(
  fs: ChatFs,
  conv: ConversationSummary,
  messageId: string,
  authorUserHex: string,
  selfUserHex?: string,
): Promise<ConversationMessage | null> {
  const cleanRoot = conv.rootPath.trim().replace(/\/+$/, "");
  const messagesPath = `${cleanRoot}/messages`;
  const targetAuthor = authorUserHex.trim().toLowerCase();
  let cursor: string | undefined;
  for (let pageIdx = 0; pageIdx < MAX_MESSAGE_LOOKUP_PAGES; pageIdx += 1) {
    const page = await fs.log.read(messagesPath, {
      limit: 200,
      direction: "Backward",
      ...(cursor ? { cursor } : {}),
    });
    for (const ev of page.events || []) {
      const msg = parseLogEventToMessage(ev, conv.rootPath, selfUserHex);
      if (
        msg &&
        msg.messageId === messageId &&
        msg.authorUserHex.trim().toLowerCase() === targetAuthor &&
        hasMutableSubkey(msg)
      ) {
        return msg;
      }
    }
    const nextCursor =
      typeof page.nextCursor === "string" &&
      page.nextCursor.length > 0 &&
      page.nextCursor !== cursor
        ? page.nextCursor
        : null;
    if (!nextCursor) break;
    cursor = nextCursor;
  }
  return null;
}

export async function editConversationMessage(
  fs: ChatFs,
  conv: ConversationSummary,
  input: {
    targetMessage: ConversationMessage;
    body: string;
    selfUserHex: string;
    mentions?: string[];
  },
  opts?: CallOptions,
): Promise<ConversationMessage> {
  const target = input.targetMessage;
  if (!canEditMessage(target, input.selfUserHex) || target.content.kind !== "text") {
    throw new SpaceKernelError(
      "PermissionDenied",
      "Only the author can edit a text message",
    );
  }
  const nextBody = input.body.trim();
  if (!nextBody && target.content.attachments.length === 0) {
    throw new SpaceKernelError("InvalidInput", "Edited message cannot be empty");
  }

  const cleanRoot = conv.rootPath.trim().replace(/\/+$/, "");
  const messagesPath = `${cleanRoot}/messages`;

  const mutateWithSource = async (
    source: ConversationMessage,
  ): Promise<ConversationMessage> => {
    if (source.content.kind !== "text") {
      throw new SpaceKernelError("InvalidInput", "Cannot edit non-text message");
    }
    const { wireAttachments, resolvedAttachments } =
      buildWireAttachmentsForConversation(source.content.attachments, conv.rootPath);
    const replyTo = sanitizeMessageReplyRef(source.replyTo) ?? undefined;
    const mentions =
      input.mentions !== undefined
        ? sanitizeMentionUserHexes(input.mentions)
        : sanitizeMentionUserHexes(source.mentions);
    const editedAtMs = Math.max(
      Date.now(),
      source.sentAtMs,
      (source.editedAtMs ?? 0) + 1,
    );
    const payload: MessagePayloadV1 = {
      schema_version: 1,
      messageId: source.messageId,
      sentAtMs: source.sentAtMs,
      editedAtMs,
      ...(replyTo ? { replyTo } : {}),
      ...(mentions.length > 0 ? { mentions } : {}),
      content: {
        kind: "text",
        body: nextBody,
        ...(wireAttachments.length > 0 ? { attachments: wireAttachments } : {}),
      },
    };
    const newRecordHex = await fs.log.mutate(
      messagesPath,
      source.subkeyOwnerHex!,
      source.subkeyNonceHex!,
      source.activeRecordHexes!,
      { kind: "Edit", body: JSON.stringify(payload) },
      opts,
    );
    return {
      ...source,
      recordHex: newRecordHex,
      editedAtMs,
      ...(replyTo ? { replyTo } : {}),
      ...(mentions.length > 0 ? { mentions } : { mentions: undefined }),
      content: {
        kind: "text",
        body: nextBody,
        attachments: resolvedAttachments,
      },
      activeRecordHexes: [newRecordHex],
    };
  };

  if (hasMutableSubkey(target)) {
    try {
      return await mutateWithSource(target);
    } catch (err) {
      if (!isConflictFsError(err)) {
        throw err;
      }
      const fresh = await findFreshMessageInLog(
        fs,
        conv,
        target.messageId,
        target.authorUserHex,
        input.selfUserHex,
      );
      if (!fresh) {
        throw err;
      }
      return await mutateWithSource(fresh);
    }
  }

  const fresh = await findFreshMessageInLog(
    fs,
    conv,
    target.messageId,
    target.authorUserHex,
    input.selfUserHex,
  );
  if (!fresh) {
    throw new SpaceKernelError("NotFound", "Target message was not found in log");
  }
  return await mutateWithSource(fresh);
}

export async function redactConversationMessage(
  fs: ChatFs,
  conv: ConversationSummary,
  input: {
    targetMessage: ConversationMessage;
    selfUserHex: string;
    canManageSpace?: boolean;
  },
  opts?: CallOptions,
): Promise<{ messageId: string; recordHex: string }> {
  const target = input.targetMessage;
  if (
    !canRedactMessage(target, input.selfUserHex, Boolean(input.canManageSpace))
  ) {
    throw new SpaceKernelError(
      "PermissionDenied",
      "Only the message author or a Space manager can recall this message",
    );
  }
  const cleanRoot = conv.rootPath.trim().replace(/\/+$/, "");
  const messagesPath = `${cleanRoot}/messages`;

  const redactWithSource = async (
    source: ConversationMessage,
  ): Promise<{ messageId: string; recordHex: string }> => {
    const newRecordHex = await fs.log.mutate(
      messagesPath,
      source.subkeyOwnerHex!,
      source.subkeyNonceHex!,
      source.activeRecordHexes!,
      { kind: "Redact" },
      opts,
    );
    return { messageId: source.messageId, recordHex: newRecordHex };
  };

  if (hasMutableSubkey(target)) {
    try {
      return await redactWithSource(target);
    } catch (err) {
      if (!isConflictFsError(err)) {
        throw err;
      }
      const fresh = await findFreshMessageInLog(
        fs,
        conv,
        target.messageId,
        target.authorUserHex,
        input.selfUserHex,
      );
      if (!fresh) {
        throw err;
      }
      return await redactWithSource(fresh);
    }
  }

  const fresh = await findFreshMessageInLog(
    fs,
    conv,
    target.messageId,
    target.authorUserHex,
    input.selfUserHex,
  );
  if (!fresh) {
    throw new SpaceKernelError("NotFound", "Target message was not found in log");
  }
  return await redactWithSource(fresh);
}

export const READ_WATERMARKS_PATH = "/var/chat_read_watermarks.json";

const READ_WATERMARKS_KNOWN_KEYS = new Set([
  "schema_version",
  "watermarks",
  "updatedAtMs",
]);

interface ReadWatermarksDocV1 {
  schema_version: 1;
  watermarks: Record<string, ReadWatermark>;
  updatedAtMs: number;
}

function sanitizeWatermarksMap(raw: unknown): Record<string, ReadWatermark> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const out: Record<string, ReadWatermark> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!k || !v || typeof v !== "object" || Array.isArray(v)) continue;
    const rec = v as Record<string, unknown>;
    const msgId =
      typeof rec.upToMessageId === "string" ? rec.upToMessageId.trim() : "";
    const ts =
      typeof rec.upToSentAtMs === "number" &&
      Number.isFinite(rec.upToSentAtMs) &&
      rec.upToSentAtMs >= 0
        ? Math.floor(rec.upToSentAtMs)
        : 0;
    if (!msgId) continue;
    out[k] = { upToMessageId: msgId, upToSentAtMs: ts };
  }
  return out;
}

export async function loadLocalReadWatermarks(
  fs: Pick<ChatFs, "readText">,
): Promise<Record<string, ReadWatermark>> {
  try {
    const raw = await fs.readText(READ_WATERMARKS_PATH);
    if (!raw.trim()) return {};
    const env = parseVersionedJson(raw, {
      documentName: "chat read watermarks",
      knownKeys: READ_WATERMARKS_KNOWN_KEYS,
      validate: (obj) => sanitizeWatermarksMap(obj.watermarks),
    });
    return env.data;
  } catch (err) {
    if (isNotFoundFsError(err) || isVersionTooNewError(err)) {
      return {};
    }
    return {};
  }
}

export async function saveLocalReadWatermark(
  fs: Pick<ChatFs, "mkdir" | "readText" | "writeText">,
  key: string,
  watermark: ReadWatermark,
): Promise<Record<string, ReadWatermark>> {
  const cleanKey = key.trim();
  if (!cleanKey || !watermark.upToMessageId.trim()) return {};
  await ensureDir(fs, "/var");
  let existingMap: Record<string, ReadWatermark> = {};
  let unknownFields: Record<string, unknown> = {};
  try {
    const raw = await fs.readText(READ_WATERMARKS_PATH);
    if (raw.trim()) {
      const env = parseVersionedJson(raw, {
        documentName: "chat read watermarks",
        knownKeys: READ_WATERMARKS_KNOWN_KEYS,
        validate: (obj) => sanitizeWatermarksMap(obj.watermarks),
      });
      existingMap = env.data;
      unknownFields = env.unknownFields;
    }
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    if (!isNotFoundFsError(err)) {
      existingMap = {};
    }
  }
  const merged = pickNewerReadWatermark(existingMap[cleanKey], {
    upToMessageId: watermark.upToMessageId.trim(),
    upToSentAtMs: Math.max(0, Math.floor(watermark.upToSentAtMs || 0)),
  });
  if (!merged) return existingMap;
  const prev = existingMap[cleanKey];
  if (
    prev &&
    prev.upToMessageId === merged.upToMessageId &&
    prev.upToSentAtMs === merged.upToSentAtMs
  ) {
    return existingMap;
  }
  const nextMap = { ...existingMap, [cleanKey]: merged };
  const doc: ReadWatermarksDocV1 = {
    schema_version: 1,
    watermarks: nextMap,
    updatedAtMs: Date.now(),
  };
  await fs.writeText(
    READ_WATERMARKS_PATH,
    serializeVersionedJson(
      doc as unknown as Record<string, unknown>,
      unknownFields,
    ),
  );
  return nextMap;
}

function isReceiptAheadOrEqual(
  existing: Pick<ReceiptFileV1, "upToMessageId" | "upToSentAtMs">,
  candidateMessageId: string,
  candidateSentAtMs: number,
): boolean {
  if (existing.upToSentAtMs > candidateSentAtMs) return true;
  if (
    existing.upToSentAtMs === candidateSentAtMs &&
    compareCodeUnits(existing.upToMessageId, candidateMessageId) >= 0
  ) {
    return true;
  }
  return false;
}

export async function readConversationReceipts(
  fs: ChatFs,
  conv: ConversationSummary,
): Promise<ConversationReceiptsResult> {
  const receiptsDir = `${conv.rootPath}/receipts`;
  const read: ConversationReceiptWatermark[] = [];
  try {
    const entries = await fs.readdir(receiptsDir);
    for (const entry of entries) {
      if (entry.kind !== "File" || !entry.name.endsWith(".json")) continue;
      try {
        const raw = await fs.readText(`${receiptsDir}/${entry.name}`);
        const env = parseVersionedJson(raw, {
          documentName: "read receipt",
          knownKeys: RECEIPT_FILE_KNOWN_KEYS,
          validate: (obj) => obj as Partial<ReceiptFileV1>,
        });
        const parsed = env.data;
        const userHex =
          typeof parsed.userHex === "string" ? parsed.userHex.trim().toLowerCase() : "";
        const entryCreator = (entry.creatorUserHex ?? "").trim().toLowerCase();
        if (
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
        // Ignore malformed or newer-schema peer receipt files during read.
      }
    }
  } catch (err) {
    if (!isNotFoundFsError(err)) {
      throw err;
    }
  }
  return { delivered: read, read };
}

export async function writeConversationReadReceipt(
  fs: ChatFs,
  conv: PrivateConversationSummary,
  selfUserHex: string,
  upToMessageId: string,
  upToSentAtMs: number,
): Promise<void> {
  const cleanSelf = selfUserHex.trim().toLowerCase();
  if (!cleanSelf || conv.parentAccessBlocked) return;
  const receiptsDir = `${conv.rootPath}/receipts`;
  await ensureDir(fs, receiptsDir);
  const receiptPath = `${receiptsDir}/${cleanSelf}.json`;
  const cleanSentAtMs =
    Number.isFinite(upToSentAtMs) && upToSentAtMs >= 0 ? Math.floor(upToSentAtMs) : 0;

  for (let attempt = 0; attempt < MAX_RECEIPT_CAS_RETRIES; attempt += 1) {
    let existingVersionHex: string | null = null;
    let existingReceipt: ReceiptFileV1 | null = null;
    let unknownFields: Record<string, unknown> = {};
    let fileExists = false;

    try {
      if (fs.stat) {
        const st = await fs.stat(receiptPath);
        existingVersionHex = st.kind === "File" ? (st.versionHex ?? null) : null;
      }
      const raw = await fs.readText(receiptPath);
      fileExists = true;
      if (raw.trim().length > 0) {
        const env = parseVersionedJson(raw, {
          documentName: "read receipt",
          knownKeys: RECEIPT_FILE_KNOWN_KEYS,
          validate: (obj) => {
            const upToMsg = typeof obj.upToMessageId === "string" ? obj.upToMessageId : "";
            const upToTs =
              typeof obj.upToSentAtMs === "number" && Number.isFinite(obj.upToSentAtMs)
                ? obj.upToSentAtMs
                : 0;
            return {
              schema_version: 1 as const,
              userHex:
                typeof obj.userHex === "string" ? obj.userHex.trim().toLowerCase() : cleanSelf,
              upToMessageId: upToMsg,
              upToSentAtMs: upToTs,
              updatedAtMs:
                typeof obj.updatedAtMs === "number" && Number.isFinite(obj.updatedAtMs)
                  ? obj.updatedAtMs
                  : 0,
            };
          },
        });
        existingReceipt = env.data;
        unknownFields = env.unknownFields;
      }
    } catch (err) {
      if (isVersionTooNewError(err)) {
        throw err;
      }
      if (!isNotFoundFsError(err)) {
        throw err;
      }
    }

    if (
      existingReceipt &&
      isReceiptAheadOrEqual(existingReceipt, upToMessageId, cleanSentAtMs)
    ) {
      return;
    }

    const record: ReceiptFileV1 = {
      schema_version: 1,
      userHex: cleanSelf,
      upToMessageId,
      upToSentAtMs: cleanSentAtMs,
      updatedAtMs: Math.max(Date.now(), (existingReceipt?.updatedAtMs ?? 0) + 1),
    };
    const body = serializeVersionedJson(
      record as unknown as Record<string, unknown>,
      unknownFields,
    );

    try {
      if (!fileExists) {
        await fs.writeText(receiptPath, body, { writePolicy: "author_only" });
        return;
      }
      if (fs.versions?.writeCas && existingVersionHex) {
        await fs.versions.writeCas(receiptPath, body, existingVersionHex);
        return;
      }
      await fs.writeText(receiptPath, body, { writePolicy: "author_only" });
      return;
    } catch (err) {
      if (
        (isConflictFsError(err) ||
          (err &&
            typeof err === "object" &&
            "code" in err &&
            (err as { code?: unknown }).code === "AlreadyExists")) &&
        attempt + 1 < MAX_RECEIPT_CAS_RETRIES
      ) {
        continue;
      }
      throw err;
    }
  }
}

function parseLogEventToReaction(
  ev: FsLogEvent,
  expectedMessageId?: string,
  nowMs = Date.now(),
): ConversationReactionEvent | null {
  if (ev.redacted || ev.body.byteLength === 0) return null;
  try {
    const parsed = JSON.parse(textDecoder.decode(ev.body)) as Partial<ReactionPayloadV1>;
    if (!parsed || parsed.schema_version !== 1) return null;
    if (typeof parsed.targetMessageId !== "string" || !parsed.targetMessageId.trim()) {
      return null;
    }
    const targetMessageId = parsed.targetMessageId.trim();
    if (expectedMessageId && targetMessageId !== expectedMessageId) {
      return null;
    }
    const reaction = sanitizeReactionToken(parsed.reaction);
    if (!reaction) return null;
    if (parsed.op !== "add" && parsed.op !== "remove") return null;
    const authorUserHex = String(ev.authorUserHex || "").trim().toLowerCase();
    if (!authorUserHex) return null;
    return {
      recordHex: ev.latestRecordHex,
      targetMessageId,
      reaction,
      reactionKey: reactionTokenKey(reaction),
      op: parsed.op,
      authorUserHex,
      sentAtMs: clampSentAtMs(parsed.sentAtMs, nowMs),
      subkeyOwnerHex: String(ev.subkeyOwnerHex || "").trim().toLowerCase(),
      subkeyNonceHex: String(ev.subkeyNonceHex || "").trim().toLowerCase(),
      activeRecordHexes: Array.isArray(ev.activeRecordHexes)
        ? ev.activeRecordHexes.map((h) => String(h))
        : ev.latestRecordHex
          ? [ev.latestRecordHex]
          : [],
    };
  } catch {
    return null;
  }
}

export async function readMessageReactions(
  fs: ChatFs,
  conv: ConversationSummary,
  message: Pick<ConversationMessage, "messageId" | "sentAtMs">,
  limit = 500,
): Promise<ConversationReactionEvent[]> {
  const shardPath = reactionShardPath(conv.rootPath, message.sentAtMs, message.messageId);
  if (!shardPath) return [];
  const safeLimit = Math.max(1, Math.min(2000, Math.floor(limit)));
  try {
    const page = await fs.log.read(shardPath, {
      limit: safeLimit,
      direction: "Backward",
    });
    const out: ConversationReactionEvent[] = [];
    for (const ev of page.events || []) {
      const parsed = parseLogEventToReaction(ev, message.messageId);
      if (parsed) out.push(parsed);
    }
    return out;
  } catch (err) {
    if (isNotFoundFsError(err)) {
      return [];
    }
    throw err;
  }
}

/**
 * Loads reactions strictly for the visible page of messages using two-level sharding
 * (`${conv.rootPath}/reactions/<YYYY-MM>/<messageId>`):
 * 1. One `readdir` per distinct month bucket present in `messages` identifies which
 *    messages actually have reaction shards (zero `NotFound` fan-out for unreacted messages).
 * 2. Reads only those existing per-message reaction logs in parallel, completely isolating
 *    old messages from high-volume reactions on newer messages.
 */
export async function listReactionsForMessages(
  fs: ChatFs,
  conv: ConversationSummary,
  messages: ReadonlyArray<Pick<ConversationMessage, "messageId" | "sentAtMs">>,
  perMessageLimit = 500,
): Promise<ConversationReactionEvent[]> {
  if (messages.length === 0) return [];
  const byBucket = new Map<
    string,
    Array<Pick<ConversationMessage, "messageId" | "sentAtMs">>
  >();
  for (const msg of messages) {
    if (!sanitizeReactionShardMessageId(msg.messageId)) continue;
    const bucket = formatReactionMonthBucket(msg.sentAtMs);
    let list = byBucket.get(bucket);
    if (!list) {
      list = [];
      byBucket.set(bucket, list);
    }
    list.push(msg);
  }

  const root = conv.rootPath.trim().replace(/\/+$/, "");
  const targetsToRead: Array<Pick<ConversationMessage, "messageId" | "sentAtMs">> = [];
  await Promise.all(
    Array.from(byBucket.entries()).map(async ([bucket, bucketMsgs]) => {
      try {
        const entries = await fs.readdir(`${root}/reactions/${bucket}`);
        const existingNames = new Set(entries.map((e) => e.name));
        for (const msg of bucketMsgs) {
          const safeId = sanitizeReactionShardMessageId(msg.messageId);
          if (safeId && existingNames.has(safeId)) {
            targetsToRead.push(msg);
          }
        }
      } catch (err) {
        if (!isNotFoundFsError(err)) {
          throw err;
        }
      }
    }),
  );

  if (targetsToRead.length === 0) return [];
  const perMsgResults = await Promise.all(
    targetsToRead.map((msg) =>
      readMessageReactions(fs, conv, msg, perMessageLimit).catch(
        () => [] as ConversationReactionEvent[],
      ),
    ),
  );
  const combined: ConversationReactionEvent[] = [];
  for (const list of perMsgResults) {
    for (const ev of list) {
      combined.push(ev);
    }
  }
  return combined;
}

/**
 * Upserts the caller's reaction state inside the target message's shard
 * (`${conv.rootPath}/reactions/<YYYY-MM>/<messageId>`):
 * - First reaction for `(author, targetMessage, reactionKey)` lazily creates the shard and
 *   appends a single subkey entry.
 * - Subsequent toggles (`add` <-> `remove`) mutate that exact subkey in place via
 *   `fs.log.mutate(..., { kind: "Edit" })`, preventing unbounded log growth on repeated toggles.
 */
export async function upsertConversationReaction(
  fs: ChatFs,
  conv: ConversationSummary,
  input: {
    targetMessage: Pick<ConversationMessage, "messageId" | "sentAtMs">;
    reaction: ReactionToken;
    op: ReactionOp;
    selfUserHex: string;
    existingEvent?: ConversationReactionEvent | null;
  },
  opts?: CallOptions,
): Promise<ConversationReactionEvent> {
  const reaction = sanitizeReactionToken(input.reaction);
  const targetMessageId = input.targetMessage.messageId.trim();
  const shardPath = reactionShardPath(
    conv.rootPath,
    input.targetMessage.sentAtMs,
    targetMessageId,
  );
  if (!reaction || !targetMessageId || !shardPath) {
    throw new SpaceKernelError("InvalidInput", "Invalid reaction target or token");
  }
  const rKey = reactionTokenKey(reaction);
  const sentAtMs = Date.now();
  const payload: ReactionPayloadV1 = {
    schema_version: 1,
    targetMessageId,
    reaction,
    op: input.op,
    sentAtMs,
  };
  const bodyJson = JSON.stringify(payload);
  const self = input.selfUserHex.trim().toLowerCase();

  const tryMutateExisting = async (
    existing: ConversationReactionEvent,
  ): Promise<ConversationReactionEvent> => {
    const newRecordHex = await fs.log.mutate(
      shardPath,
      existing.subkeyOwnerHex!,
      existing.subkeyNonceHex!,
      existing.activeRecordHexes!,
      { kind: "Edit", body: bodyJson },
      opts,
    );
    return {
      recordHex: newRecordHex,
      targetMessageId,
      reaction,
      reactionKey: rKey,
      op: input.op,
      authorUserHex: existing.authorUserHex,
      sentAtMs,
      subkeyOwnerHex: existing.subkeyOwnerHex,
      subkeyNonceHex: existing.subkeyNonceHex,
      activeRecordHexes: [newRecordHex],
    };
  };

  const canMutate = (ev: ConversationReactionEvent | null | undefined): ev is ConversationReactionEvent =>
    Boolean(
      ev &&
        ev.subkeyOwnerHex &&
        ev.subkeyNonceHex &&
        Array.isArray(ev.activeRecordHexes) &&
        ev.activeRecordHexes.length > 0 &&
        (!self || ev.authorUserHex.trim().toLowerCase() === self),
    );

  if (canMutate(input.existingEvent)) {
    try {
      return await tryMutateExisting(input.existingEvent);
    } catch (err) {
      if (!isConflictFsError(err)) {
        throw err;
      }
      // Refresh this single message's shard once to merge any concurrent multi-device tip.
      const fresh = await readMessageReactions(fs, conv, input.targetMessage);
      const latest = findOwnReactionEvent(fresh, targetMessageId, rKey, self);
      if (canMutate(latest)) {
        return await tryMutateExisting(latest);
      }
    }
  }

  const root = conv.rootPath.trim().replace(/\/+$/, "");
  await ensureDir(fs, `${root}/reactions`);
  await ensureDir(fs, reactionShardDir(conv.rootPath, input.targetMessage.sentAtMs));
  await ensureLog(fs, shardPath);
  const ev = await fs.log.append(shardPath, bodyJson, opts);
  return {
    recordHex: ev.latestRecordHex,
    targetMessageId,
    reaction,
    reactionKey: rKey,
    op: input.op,
    authorUserHex: String(ev.authorUserHex || "").trim().toLowerCase(),
    sentAtMs,
    subkeyOwnerHex: String(ev.subkeyOwnerHex || "").trim().toLowerCase(),
    subkeyNonceHex: String(ev.subkeyNonceHex || "").trim().toLowerCase(),
    activeRecordHexes: Array.isArray(ev.activeRecordHexes)
      ? ev.activeRecordHexes.map((h) => String(h))
      : ev.latestRecordHex
        ? [ev.latestRecordHex]
        : [],
  };
}
